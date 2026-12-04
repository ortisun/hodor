//! The audit log on PostgreSQL: the contract, the chain under concurrent
//! delivery, and the things that keep a record from being changed.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{AuditChainHeads, AuditRetention, OutboxDispatcher, PgAuditLog};
use hodor_audit::api::{AuditHandler, AuditLog, AuditRecord, AuditService, ChainBreak, ChainHead};
use hodor_audit::testing::{
    Ports, run_contract, run_posture_contract, run_search_contract, sample_event,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    Clock, SystemClock, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::sync::Arc;

fn service(database: &TestDatabase) -> AuditService {
    AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(FakeDigest),
        Arc::new(SystemClock),
    )
}

fn dispatcher(database: &TestDatabase) -> OutboxDispatcher {
    OutboxDispatcher::new(
        database.platform().clone(),
        database.app().clone(),
        vec![Arc::new(AuditHandler::new(service(database)))],
    )
}

async fn begin(database: &TestDatabase, tenant: &TenantContext) -> Box<dyn UnitOfWork> {
    UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin")
}

/// Announces events the way a context does: with a change, in the outbox.
async fn announce(database: &TestDatabase, tenant: &TenantContext, count: u64) {
    let mut uow = begin(database, tenant).await;
    for number in 0..count {
        uow.record_event(sample_event(tenant.tenant_id(), "test.happened", number));
    }
    uow.commit().await.expect("commit");
}

async fn deliver_everything(database: &TestDatabase) {
    let dispatcher = dispatcher(database);
    loop {
        let report = dispatcher.dispatch_batch(100).await.expect("dispatch");
        assert_eq!(report.failed, 0, "no delivery should fail");
        if report.delivered == 0 {
            break;
        }
    }
}

#[tokio::test]
async fn the_postgres_log_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_contract(Ports {
        units_of_work: database.app(),
        log: &PgAuditLog,
    })
    .await;
}

#[tokio::test]
async fn an_append_that_is_not_committed_leaves_nothing_behind() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());

    let mut uow = begin(&database, &tenant).await;
    let head = PgAuditLog.lock_head(uow.as_mut()).await.expect("lock");
    let record = AuditRecord::next(
        tenant.tenant_id(),
        &head,
        &sample_event(tenant.tenant_id(), "test.abandoned", 0),
        Timestamp::UNIX_EPOCH,
        &FakeDigest,
    );
    PgAuditLog
        .append(uow.as_mut(), &record)
        .await
        .expect("append");
    // Ended without committing: what it wrote is never visible to anyone.
    drop(uow);

    let mut uow = begin(&database, &tenant).await;
    assert_eq!(
        PgAuditLog.head(uow.as_mut()).await.expect("head"),
        ChainHead::EMPTY
    );
    assert!(
        PgAuditLog
            .list(uow.as_mut(), 0, 10)
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_event_is_recorded_once_in_order_while_several_workers_deliver() {
    let database = TestDatabase::start().await;
    let busy = TenantContext::assume(TenantId::generate());
    let quiet = TenantContext::assume(TenantId::generate());
    for _ in 0..6 {
        announce(&database, &busy, 10).await;
    }
    announce(&database, &quiet, 7).await;

    // Three workers at once, each taking batches until nothing is left.
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let dispatcher = dispatcher(&database);
            tokio::spawn(async move {
                loop {
                    let report = dispatcher.dispatch_batch(20).await.expect("dispatch");
                    if report.delivered + report.failed + report.skipped == 0 {
                        break;
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.await.expect("worker");
    }
    deliver_everything(&database).await;

    let audit = service(&database);
    for (tenant, expected) in [(&busy, 60_u64), (&quiet, 7)] {
        let verification = audit.verify(tenant).await.expect("verify");
        assert_eq!(verification.records(), expected);
        assert!(verification.is_intact(), "{verification:?}");
    }
    // One record per event, and no event left waiting.
    let (records, events, recorded_events, pending): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM audit.record),
                (SELECT count(*) FROM platform.outbox),
                (SELECT count(DISTINCT event_id) FROM audit.record),
                (SELECT count(*) FROM platform.outbox WHERE dispatched_at IS NULL)",
    )
    .fetch_one(database.owner())
    .await
    .expect("count");
    assert_eq!((records, events, recorded_events, pending), (67, 67, 67, 0));
}

#[tokio::test]
async fn nobody_can_change_or_remove_a_record() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 3).await;
    deliver_everything(&database).await;

    let changes = [
        "UPDATE audit.record SET action = 'something.else'",
        "DELETE FROM audit.record",
    ];
    // The application's role, inside the tenant: not permitted.
    for change in changes {
        let mut tx = database.app().begin(&tenant).await.expect("begin");
        let error = sqlx::query(change)
            .execute(tx.connection())
            .await
            .expect_err("refused");
        assert!(error.to_string().contains("permission denied"), "{error}");
    }
    // The role that works across tenants: not permitted either.
    for change in changes {
        let error = sqlx::query(change)
            .execute(database.platform())
            .await
            .expect_err("refused");
        assert!(error.to_string().contains("permission denied"), "{error}");
    }
    // The owner of the table is permitted, and is stopped by the trigger.
    for change in [changes[0], changes[1], "TRUNCATE audit.record"] {
        let error = sqlx::query(change)
            .execute(database.owner())
            .await
            .expect_err("refused");
        assert!(
            error
                .to_string()
                .contains("audit records cannot be changed or removed"),
            "{change}: {error}"
        );
    }

    let verification = service(&database).verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 3);
    assert!(verification.is_intact());
}

/// Does what only someone who owns the table and disables its protection
/// can do, so that verification has something to find.
async fn force(database: &TestDatabase, change: &'static str) {
    for statement in [
        "ALTER TABLE audit.record DISABLE TRIGGER record_is_append_only",
        change,
        "ALTER TABLE audit.record ENABLE TRIGGER record_is_append_only",
    ] {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .expect("forced change");
    }
}

#[tokio::test]
async fn a_record_changed_behind_the_protections_is_found_by_verifying() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 8).await;
    deliver_everything(&database).await;
    let audit = service(&database);
    assert!(audit.verify(&tenant).await.expect("verify").is_intact());

    force(
        &database,
        "UPDATE audit.record SET details = jsonb_set(details, '{flag}', 'false') WHERE sequence = 5",
    )
    .await;
    let verification = audit.verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 4);
    assert_eq!(verification.broken, Some((5, ChainBreak::ContentsChanged)));
}

#[tokio::test]
async fn a_record_removed_behind_the_protections_is_found_by_verifying() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 8).await;
    deliver_everything(&database).await;
    let audit = service(&database);

    // From the middle: the gap is found.
    force(&database, "DELETE FROM audit.record WHERE sequence = 3").await;
    assert_eq!(
        audit.verify(&tenant).await.expect("verify").broken,
        Some((4, ChainBreak::SequenceOutOfOrder))
    );
}

#[tokio::test]
async fn records_removed_from_the_end_are_found_through_the_chain_head() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 8).await;
    deliver_everything(&database).await;

    force(&database, "DELETE FROM audit.record WHERE sequence > 6").await;

    let verification = service(&database).verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 6);
    assert_eq!(verification.broken, Some((8, ChainBreak::HeadMismatch)));
}

#[tokio::test]
async fn a_chain_head_that_was_moved_is_found_whichever_way_it_was_moved() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 8).await;
    deliver_everything(&database).await;
    let audit = service(&database);

    // Moved back to an earlier record, to pass the newest ones off as if
    // they had never been recorded. Every record is still read.
    sqlx::query(
        "UPDATE audit.chain_head SET sequence = 5,
             hash = (SELECT hash FROM audit.record WHERE sequence = 5)",
    )
    .execute(database.owner())
    .await
    .expect("forced change");
    let verification = audit.verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 8);
    assert_eq!(verification.broken, Some((5, ChainBreak::HeadMismatch)));

    // Moved past the last record.
    sqlx::query("UPDATE audit.chain_head SET sequence = 11")
        .execute(database.owner())
        .await
        .expect("forced change");
    let verification = audit.verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 8);
    assert_eq!(verification.broken, Some((11, ChainBreak::HeadMismatch)));

    // A head for a tenant that has no records at all.
    let empty = TenantContext::assume(TenantId::generate());
    sqlx::query("INSERT INTO audit.chain_head (tenant_id, sequence, hash) VALUES ($1, 3, $2)")
        .bind(empty.tenant_id().as_uuid())
        .bind([7_u8; 32].as_slice())
        .execute(database.owner())
        .await
        .expect("forced change");
    let verification = audit.verify(&empty).await.expect("verify");
    assert_eq!(verification.records(), 0);
    assert_eq!(verification.broken, Some((3, ChainBreak::HeadMismatch)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verifying_while_records_are_appended_never_reports_a_break() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    announce(&database, &tenant, 200).await;
    let audit = service(&database);

    let appending = {
        let dispatcher = dispatcher(&database);
        tokio::spawn(async move {
            while dispatcher
                .dispatch_batch(10)
                .await
                .expect("dispatch")
                .delivered
                > 0
            {}
        })
    };
    let mut checks = 0;
    while !appending.is_finished() {
        let verification = audit.verify(&tenant).await.expect("verify");
        assert!(verification.is_intact(), "{verification:?}");
        checks += 1;
    }
    appending.await.expect("appending");

    let verification = audit.verify(&tenant).await.expect("verify");
    assert_eq!(verification.records(), 200);
    assert!(verification.is_intact());
    assert!(checks > 0, "the chain was verified while it grew");
}

#[tokio::test]
async fn the_postgres_log_passes_the_search_contract() {
    let database = TestDatabase::start().await;
    run_search_contract(Ports {
        units_of_work: database.app(),
        log: &PgAuditLog,
    })
    .await;
}

#[tokio::test]
async fn the_postgres_log_passes_the_posture_contract() {
    let database = TestDatabase::start().await;
    run_posture_contract(Ports {
        units_of_work: database.app(),
        log: &PgAuditLog,
    })
    .await;
}

#[tokio::test]
async fn the_address_of_an_event_reaches_its_record_and_the_client_and_targets_are_computed() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let mut event = sample_event(tenant.tenant_id(), "oauth.token_issued", 0);
    event.metadata.address = Some("2001:db8::7".parse().expect("an address"));
    event.payload = serde_json::json!({ "client_id": "billing", "user_id": "u-1", "count": 3 });
    let mut uow = begin(&database, &tenant).await;
    uow.record_event(event);
    uow.commit().await.expect("commit");
    deliver_everything(&database).await;

    let mut uow = begin(&database, &tenant).await;
    let records = PgAuditLog.list(uow.as_mut(), 0, 10).await.expect("list");
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].address,
        Some("2001:db8::7".parse().expect("an address"))
    );
    assert_eq!(
        records[0].computed_hash(tenant.tenant_id(), &FakeDigest),
        records[0].hash
    );
    let (client, targets): (Option<String>, Vec<String>) =
        sqlx::query_as("SELECT client_id, targets FROM audit.record WHERE tenant_id = $1")
            .bind(tenant.tenant_id().as_uuid())
            .fetch_one(database.owner())
            .await
            .expect("read");
    assert_eq!(client.as_deref(), Some("billing"));
    assert_eq!(targets, ["billing", "u-1"]);
    assert_eq!(records[0].client().as_deref(), Some("billing"));
    assert_eq!(records[0].targets(), targets);
}

/// A tenant's row, with a retention of audit records when given, so that
/// the cut function has something to read.
async fn tenant_with_retention(database: &TestDatabase, days: Option<i32>) -> TenantContext {
    let tenant = TenantContext::assume(TenantId::generate());
    let settings = match days {
        Some(days) => serde_json::json!({ "retention": { "audit_records_days": days } }),
        None => serde_json::json!({}),
    };
    sqlx::query(
        "INSERT INTO tenant.tenant
             (tenant_id, id, slug, display_name, status, settings, created_at, updated_at)
         VALUES ($1, $1, $2, 'A tenant', 'active', $3, now(), now())",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(format!("t-{}", tenant.tenant_id().as_uuid().simple()))
    .bind(settings)
    .execute(database.owner())
    .await
    .expect("a tenant");
    tenant
}

/// Records events as if the worker had recorded them `days_ago`.
async fn recorded_days_ago(
    database: &TestDatabase,
    tenant: &TenantContext,
    count: u64,
    days_ago: i64,
) {
    let then = SystemClock.now() - time::Duration::days(days_ago);
    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(FakeDigest),
        Arc::new(FixedClock::at(then)),
    );
    for number in 0..count {
        let mut uow = begin(database, tenant).await;
        let event = sample_event(tenant.tenant_id(), "test.happened", number);
        audit.record(uow.as_mut(), &event).await.expect("recorded");
        uow.commit().await.expect("commit");
    }
}

async fn sequences(database: &TestDatabase, tenant: &TenantContext) -> Vec<u64> {
    let mut uow = begin(database, tenant).await;
    PgAuditLog
        .list(uow.as_mut(), 0, 1_000)
        .await
        .expect("list")
        .into_iter()
        .map(|record| record.sequence)
        .collect()
}

#[tokio::test]
async fn retention_cuts_the_start_of_one_chain_through_the_function_and_it_verifies_from_its_anchor()
 {
    let database = TestDatabase::start().await;
    let tenant = tenant_with_retention(&database, Some(365)).await;
    let other = tenant_with_retention(&database, None).await;
    recorded_days_ago(&database, &tenant, 4, 400).await;
    recorded_days_ago(&database, &tenant, 2, 40).await;
    recorded_days_ago(&database, &tenant, 2, 0).await;
    recorded_days_ago(&database, &other, 3, 400).await;
    let audit = service(&database);

    // Asked to cut everything up to now, the function keeps to the
    // tenant's own 365 days.
    let mut uow = begin(&database, &tenant).await;
    let anchor = PgAuditLog
        .cut(uow.as_mut(), SystemClock.now(), 100)
        .await
        .expect("cut")
        .expect("an anchor");
    uow.commit().await.expect("commit");
    assert_eq!((anchor.through.sequence, anchor.removed), (4, 4));
    assert_eq!(sequences(&database, &tenant).await, [5, 6, 7, 8]);
    assert!(audit.verify(&tenant).await.expect("verify").is_intact());

    // The tenant shortens its retention; the worker's job cuts in batches
    // and records the cut in the chain.
    sqlx::query(
        "UPDATE tenant.tenant SET settings = jsonb_set(settings, '{retention,audit_records_days}', '30')
         WHERE id = $1",
    )
    .bind(tenant.tenant_id().as_uuid())
    .execute(database.owner())
    .await
    .expect("shortened");
    let job = AuditRetention::new(database.platform().clone(), audit.clone());
    let first = job.run(SystemClock.now(), 1).await.expect("run");
    assert_eq!((first.tenants, first.removed, first.refused), (1, 1, 0));
    let second = job.run(SystemClock.now(), 100).await.expect("run");
    assert_eq!((second.tenants, second.removed), (1, 1));
    let third = job.run(SystemClock.now(), 100).await.expect("run");
    assert_eq!(third.tenants, 0, "nothing is old enough any more");
    deliver_everything(&database).await;

    assert_eq!(sequences(&database, &tenant).await, [7, 8, 9, 10]);
    let verification = audit.verify(&tenant).await.expect("verify");
    assert!(verification.is_intact(), "{verification:?}");
    assert_eq!((verification.start, verification.last), (6, 10));
    let mut uow = begin(&database, &tenant).await;
    let cut = PgAuditLog.list(uow.as_mut(), 8, 10).await.expect("list");
    assert_eq!(cut[0].action, "audit.chain_cut");
    assert_eq!(cut[1].details["through_sequence"], 6);

    // The other tenant, which keeps its records forever, lost none, and
    // its own chain cannot be cut.
    assert_eq!(sequences(&database, &other).await, [1, 2, 3]);
    let mut uow = begin(&database, &other).await;
    let error = PgAuditLog
        .cut(uow.as_mut(), SystemClock.now(), 100)
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "audit.retention_not_set");
}

#[tokio::test]
async fn a_retention_under_thirty_days_stored_behind_the_settings_is_refused_by_the_function() {
    let database = TestDatabase::start().await;
    let tenant = tenant_with_retention(&database, Some(1)).await;
    recorded_days_ago(&database, &tenant, 2, 10).await;
    let mut uow = begin(&database, &tenant).await;
    let error = PgAuditLog
        .cut(uow.as_mut(), SystemClock.now(), 100)
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "audit.retention_not_set");
    assert_eq!(sequences(&database, &tenant).await, [1, 2]);
}

#[tokio::test]
async fn a_chain_cut_outside_the_function_does_not_verify() {
    let database = TestDatabase::start().await;
    let tenant = tenant_with_retention(&database, Some(30)).await;
    recorded_days_ago(&database, &tenant, 5, 100).await;

    // The application's role cannot remove a record, whatever it sets.
    let mut tx = database.app().begin(&tenant).await.expect("begin");
    sqlx::query("SELECT set_config('hodor.audit_cut', $1 || ':5', true)")
        .bind(tenant.tenant_id().to_string())
        .execute(tx.connection())
        .await
        .expect("any role may set a setting");
    let error = sqlx::query("DELETE FROM audit.record WHERE sequence <= 2")
        .execute(tx.connection())
        .await
        .expect_err("refused");
    assert!(error.to_string().contains("permission denied"), "{error}");
    drop(tx);

    // Removed from the start behind the protections, with no anchor: the
    // first record kept does not follow the empty head.
    force(&database, "DELETE FROM audit.record WHERE sequence <= 2").await;
    assert_eq!(
        service(&database)
            .verify(&tenant)
            .await
            .expect("verify")
            .broken,
        Some((3, ChainBreak::SequenceOutOfOrder))
    );
}

#[tokio::test]
async fn the_trigger_lets_through_only_the_records_the_cut_names() {
    let database = TestDatabase::start().await;
    let tenant = tenant_with_retention(&database, Some(30)).await;
    let other = tenant_with_retention(&database, Some(30)).await;
    recorded_days_ago(&database, &tenant, 4, 100).await;
    recorded_days_ago(&database, &other, 4, 100).await;
    let mut uow = begin(&database, &tenant).await;
    PgAuditLog
        .cut(uow.as_mut(), SystemClock.now(), 1)
        .await
        .expect("cut")
        .expect("an anchor");
    uow.commit().await.expect("commit");

    // Even the owner, with a cut named in its transaction, removes only
    // that tenant's records up to that sequence, and never an anchor.
    let named = format!("{}:3", tenant.tenant_id());
    for (statement, allowed) in [
        (
            "DELETE FROM audit.record WHERE tenant_id = $1 AND sequence = 4",
            false,
        ),
        (
            "DELETE FROM audit.record WHERE tenant_id = $2 AND sequence = 1",
            false,
        ),
        (
            "UPDATE audit.record SET action = 'x' WHERE tenant_id = $1 AND sequence = 2",
            false,
        ),
        ("DELETE FROM audit.chain_anchor WHERE tenant_id = $1", false),
        (
            "UPDATE audit.chain_anchor SET removed = 9 WHERE tenant_id = $1",
            false,
        ),
        (
            "DELETE FROM audit.record WHERE tenant_id = $1 AND sequence <= 3",
            true,
        ),
    ] {
        let mut tx = database.owner().begin().await.expect("begin");
        sqlx::query("SELECT set_config('hodor.audit_cut', $1, true)")
            .bind(&named)
            .execute(&mut *tx)
            .await
            .expect("set");
        let result = sqlx::query(statement)
            .bind(tenant.tenant_id().as_uuid())
            .bind(other.tenant_id().as_uuid())
            .execute(&mut *tx)
            .await;
        assert_eq!(result.is_ok(), allowed, "{statement}: {result:?}");
        tx.rollback().await.expect("rollback");
    }

    // The purge of a deleted tenant, named the same way, keeps its own
    // clause beside the cut's: that tenant's records and anchors go, and
    // another tenant's stay.
    let mut uow = begin(&database, &other).await;
    PgAuditLog
        .cut(uow.as_mut(), SystemClock.now(), 1)
        .await
        .expect("cut")
        .expect("an anchor");
    uow.commit().await.expect("commit");
    for (statement, allowed) in [
        ("DELETE FROM audit.record WHERE tenant_id = $2", false),
        ("DELETE FROM audit.chain_anchor WHERE tenant_id = $2", false),
        (
            "UPDATE audit.record SET action = 'x' WHERE tenant_id = $1",
            false,
        ),
        ("DELETE FROM audit.record WHERE tenant_id = $1", true),
        ("DELETE FROM audit.chain_anchor WHERE tenant_id = $1", true),
    ] {
        let mut tx = database.owner().begin().await.expect("begin");
        sqlx::query("SELECT set_config('hodor.purged_tenant', $1, true)")
            .bind(tenant.tenant_id().as_uuid().to_string())
            .execute(&mut *tx)
            .await
            .expect("set");
        let result = sqlx::query(statement)
            .bind(tenant.tenant_id().as_uuid())
            .bind(other.tenant_id().as_uuid())
            .execute(&mut *tx)
            .await;
        assert_eq!(result.is_ok(), allowed, "{statement}: {result:?}");
        tx.rollback().await.expect("rollback");
    }
    let error = sqlx::query("TRUNCATE audit.chain_anchor")
        .execute(database.owner())
        .await
        .expect_err("refused");
    assert!(error.to_string().contains("cannot be changed"), "{error}");
}

#[tokio::test]
async fn the_heads_of_every_chain_are_read_for_the_hashes_kept_outside() {
    let database = TestDatabase::start().await;
    let one = tenant_with_retention(&database, None).await;
    let two = tenant_with_retention(&database, None).await;
    let quiet = tenant_with_retention(&database, None).await;
    recorded_days_ago(&database, &one, 3, 0).await;
    recorded_days_ago(&database, &two, 1, 0).await;

    let heads = AuditChainHeads::new(database.platform().clone())
        .read(SystemClock.now(), None)
        .await
        .expect("heads");
    let found: Vec<(TenantId, u64)> = heads
        .iter()
        .map(|kept| (kept.tenant_id, kept.head.sequence))
        .collect();
    assert!(found.contains(&(one.tenant_id(), 3)));
    assert!(found.contains(&(two.tenant_id(), 1)));
    assert!(found.iter().all(|(tenant, _)| *tenant != quiet.tenant_id()));
    let ones = heads
        .iter()
        .find(|kept| kept.tenant_id == one.tenant_id())
        .expect("one");
    assert!(ones.slug.starts_with("t-"));
    let mut uow = begin(&database, &one).await;
    assert_eq!(
        PgAuditLog.head(uow.as_mut()).await.expect("head"),
        ones.head
    );
}
