//! The audit use cases, run against the in-memory log.

use hodor_audit::api::{AuditHandler, AuditService, ChainBreak, Verification};
use hodor_audit::testing::{
    InMemoryAuditLog, Ports, run_contract, run_posture_contract, run_search_contract, sample_event,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, Caller, CorrelationId, EventHandler, TenantContext, TenantId, Timestamp,
    UnitOfWorkFactory, UserId,
};
use std::sync::Arc;
use time::Duration;

struct World {
    service: AuditService,
    handler: AuditHandler,
    log: InMemoryAuditLog,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let log = InMemoryAuditLog::default();
    let service = AuditService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(log.clone()),
        Arc::new(FakeDigest),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH + Duration::days(1))),
    );
    World {
        handler: AuditHandler::new(service.clone()),
        service,
        log,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

impl World {
    /// Hands events to the handler as the outbox dispatcher does: each in
    /// a unit of work of its tenant.
    async fn happen(&self, tenant: &TenantContext, count: u64) {
        for number in 0..count {
            let event = sample_event(tenant.tenant_id(), "test.happened", number);
            let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
            self.handler
                .handle(uow.as_mut(), &event)
                .await
                .expect("recorded");
            uow.commit().await.expect("commit");
        }
    }

    /// Hands one event to the handler, as the dispatcher does.
    async fn happen_event(&self, event: &hodor_kernel::EventEnvelope) {
        let tenant = TenantContext::assume(event.metadata.tenant_id);
        let mut uow = self.units_of_work.begin(&tenant).await.expect("begin");
        self.handler
            .handle(uow.as_mut(), event)
            .await
            .expect("recorded");
        uow.commit().await.expect("commit");
    }

    async fn verify(&self) -> Verification {
        self.service.verify(&self.tenant).await.expect("verify")
    }
}

#[tokio::test]
async fn the_in_memory_log_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let log = InMemoryAuditLog::default();
    run_contract(Ports {
        units_of_work: &units_of_work,
        log: &log,
    })
    .await;
}

#[tokio::test]
async fn the_in_memory_log_passes_the_search_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let log = InMemoryAuditLog::default();
    run_search_contract(Ports {
        units_of_work: &units_of_work,
        log: &log,
    })
    .await;
}

#[tokio::test]
async fn the_in_memory_log_passes_the_posture_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let log = InMemoryAuditLog::default();
    run_posture_contract(Ports {
        units_of_work: &units_of_work,
        log: &log,
    })
    .await;
}

#[tokio::test]
async fn every_event_becomes_one_record_carrying_what_the_event_carried() {
    let world = world();
    let event = sample_event(world.tenant.tenant_id(), "identity.user_created", 4);
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");

    assert!(world.handler.handles("identity.user_created"));
    assert!(world.handler.handles("anything.at_all"));
    world
        .handler
        .handle(uow.as_mut(), &event)
        .await
        .expect("recorded");
    uow.commit().await.expect("commit");

    let records = world
        .service
        .list(&world.tenant, 0, 10)
        .await
        .expect("list");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.sequence, 1);
    assert_eq!(record.event_id, event.metadata.event_id);
    assert_eq!(record.action, "identity.user_created");
    assert_eq!(record.actor, event.metadata.actor);
    assert_eq!(record.correlation_id, event.metadata.correlation_id);
    assert_eq!(record.details, event.payload);
    assert_eq!(
        record.recorded_at,
        Timestamp::UNIX_EPOCH + Duration::days(1)
    );
    // Recording announces nothing itself: an audit record of an audit
    // record would never end.
    assert!(world.units_of_work.committed_events().is_empty());
}

#[tokio::test]
async fn a_chain_of_many_records_verifies_and_is_listed_a_page_at_a_time() {
    let world = world();
    // More than one page of verification.
    world.happen(&world.tenant, 1_203).await;

    assert_eq!(
        world.verify().await,
        Verification {
            start: 0,
            last: 1_203,
            kept_agreed: 0,
            broken: None
        }
    );
    let page = world
        .service
        .list(&world.tenant, 1_000, 5_000)
        .await
        .expect("list");
    assert_eq!(page.len(), 200, "a list returns at most 200 records");
    assert_eq!(page[0].sequence, 1_001);
}

#[tokio::test]
async fn a_tenant_with_no_records_verifies() {
    let world = world();
    assert_eq!(
        world.verify().await,
        Verification {
            start: 0,
            last: 0,
            kept_agreed: 0,
            broken: None
        }
    );
}

#[tokio::test]
async fn each_tenant_has_a_chain_of_its_own() {
    let world = world();
    let other = TenantContext::assume(TenantId::generate());
    world.happen(&world.tenant, 3).await;
    world.happen(&other, 2).await;

    let mine = world
        .service
        .list(&world.tenant, 0, 10)
        .await
        .expect("list");
    let theirs = world.service.list(&other, 0, 10).await.expect("list");
    assert_eq!(mine.len(), 3);
    assert_eq!(theirs.len(), 2);
    assert_eq!(theirs[0].sequence, 1);
    assert_eq!(theirs[0].previous_hash, [0; 32]);
    assert!(
        world
            .service
            .verify(&other)
            .await
            .expect("verify")
            .is_intact()
    );
}

#[tokio::test]
async fn an_event_of_another_tenant_is_refused() {
    let world = world();
    let foreign = sample_event(TenantId::generate(), "test.happened", 0);
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");

    let error = world
        .handler
        .handle(uow.as_mut(), &foreign)
        .await
        .expect_err("refused");

    assert_eq!(error.code(), "audit.foreign_event");
}

#[tokio::test]
async fn the_same_event_is_not_recorded_twice() {
    let world = world();
    let event = sample_event(world.tenant.tenant_id(), "test.happened", 0);
    for expected_ok in [true, false] {
        let mut uow = world
            .units_of_work
            .begin(&world.tenant)
            .await
            .expect("begin");
        let result = world.handler.handle(uow.as_mut(), &event).await;
        assert_eq!(result.is_ok(), expected_ok);
        if expected_ok {
            uow.commit().await.expect("commit");
        }
    }
    assert_eq!(world.verify().await.records(), 1);
}

#[tokio::test]
async fn a_changed_record_is_found_at_its_place() {
    let world = world();
    world.happen(&world.tenant, 10).await;

    world.log.tamper(world.tenant.tenant_id(), 6, |record| {
        record.details = serde_json::json!({ "zeta": "something else" });
    });

    assert_eq!(
        world.verify().await,
        Verification {
            start: 0,
            last: 6,
            kept_agreed: 0,
            broken: Some((7, ChainBreak::ContentsChanged))
        }
    );
}

#[tokio::test]
async fn a_changed_record_with_a_recomputed_hash_breaks_the_next_link() {
    let world = world();
    world.happen(&world.tenant, 10).await;
    let tenant = world.tenant.tenant_id();

    // Someone who can also recompute the hash of the record they changed
    // is given away by the record that follows it.
    world.log.tamper(tenant, 6, |record| {
        record.action = "test.something_else".to_owned();
        record.hash = record.computed_hash(tenant, &FakeDigest);
    });

    assert_eq!(
        world.verify().await.broken,
        Some((8, ChainBreak::PreviousHashMismatch))
    );
}

#[tokio::test]
async fn a_removed_record_is_found_where_the_gap_is() {
    let world = world();
    world.happen(&world.tenant, 10).await;

    world.log.remove(world.tenant.tenant_id(), 3);

    assert_eq!(
        world.verify().await,
        Verification {
            start: 0,
            last: 3,
            kept_agreed: 0,
            broken: Some((5, ChainBreak::SequenceOutOfOrder))
        }
    );
}

#[tokio::test]
async fn records_are_read_a_page_at_a_time_with_a_cursor() {
    use hodor_kernel::{Cursor, PageRequest};
    let world = world();
    world.happen(&world.tenant, 5).await;

    let first = world
        .service
        .page(&world.tenant, &PageRequest::new(Some(2), None))
        .await
        .expect("page");
    assert_eq!(
        first.items.iter().map(|r| r.sequence).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(first.next_cursor, Some(Cursor::new("2")));

    let last = world
        .service
        .page(
            &world.tenant,
            &PageRequest::new(Some(3), Some(Cursor::new("2"))),
        )
        .await
        .expect("page");
    assert_eq!(
        last.items.iter().map(|r| r.sequence).collect::<Vec<_>>(),
        [3, 4, 5]
    );
    assert_eq!(last.next_cursor, None, "the last page has no cursor");

    let error = world
        .service
        .page(
            &world.tenant,
            &PageRequest::new(None, Some(Cursor::new("not a cursor"))),
        )
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "request.cursor_invalid");
}

/// A world whose clock is far enough past the records to cut them.
fn world_at(days: i64) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let log = InMemoryAuditLog::default();
    let service = AuditService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(log.clone()),
        Arc::new(FakeDigest),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH + Duration::days(days))),
    );
    World {
        handler: AuditHandler::new(service.clone()),
        service,
        log,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

#[tokio::test]
async fn retention_cuts_the_start_records_an_anchor_and_the_chain_verifies_from_it() {
    // Records are recorded at day 100; the clock reads day 200.
    let world = world_at(200);
    let shared = AuditService::new(
        Arc::new(world.units_of_work.clone()),
        Arc::new(world.log.clone()),
        Arc::new(FakeDigest),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH + Duration::days(100))),
    );
    for number in 0..7 {
        let event = sample_event(world.tenant.tenant_id(), "test.happened", number);
        let mut uow = world
            .units_of_work
            .begin(&world.tenant)
            .await
            .expect("begin");
        shared.record(uow.as_mut(), &event).await.expect("recorded");
        uow.commit().await.expect("commit");
    }

    let error = world
        .service
        .apply_retention(&world.tenant, 29, 100)
        .await
        .expect_err("too short");
    assert_eq!(error.code(), "audit.retention_too_short");
    // Younger than the retention: nothing goes.
    assert_eq!(
        world
            .service
            .apply_retention(&world.tenant, 365, 100)
            .await
            .expect("nothing"),
        None
    );
    assert!(world.units_of_work.committed_events().is_empty());

    let anchor = world
        .service
        .apply_retention(&world.tenant, 30, 4)
        .await
        .expect("cut")
        .expect("an anchor");
    assert_eq!((anchor.through.sequence, anchor.removed), (4, 4));
    let events = world.units_of_work.committed_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "audit.chain_cut");
    assert_eq!(events[0].payload["through_sequence"], 4);
    assert_eq!(events[0].payload["removed"], 4);
    assert_eq!(
        events[0].payload["through_hash"].as_str().map(str::len),
        Some(64)
    );

    let verification = world.verify().await;
    assert!(verification.is_intact(), "{verification:?}");
    assert_eq!((verification.start, verification.last), (4, 7));
    let (head, kept_anchor) = world.service.chain(&world.tenant).await.expect("chain");
    assert_eq!(head.sequence, 7);
    assert_eq!(kept_anchor, Some(anchor));

    // A record removed after the anchor, outside the cut, is found.
    world.log.remove(world.tenant.tenant_id(), 0);
    assert_eq!(
        world.verify().await.broken,
        Some((6, ChainBreak::SequenceOutOfOrder))
    );
}

#[tokio::test]
async fn an_export_is_a_run_without_gaps_that_verifies_on_its_own() {
    use hodor_audit::api::{end_line, record_line, start_line, verify_export};
    let world = world();
    world.happen(&world.tenant, 12).await;

    let whole = world
        .service
        .export(&world.tenant, "acme", None, None, Caller::system())
        .await
        .expect("export");
    assert_eq!(whole.records.len(), 12);
    assert_eq!(whole.start.after.sequence, 0);
    assert_eq!(whole.next, None);

    let part = world
        .service
        .export(&world.tenant, "acme", Some(5), Some(8), Caller::system())
        .await
        .expect("export");
    assert_eq!(
        part.records
            .iter()
            .map(|record| record.sequence)
            .collect::<Vec<_>>(),
        [5, 6, 7, 8]
    );
    assert_eq!(part.start.after.sequence, 4);
    assert_eq!(part.last.sequence, 8);
    let mut lines = vec![start_line(&part.start)];
    lines.extend(part.records.iter().map(record_line));
    lines.push(end_line(part.records.len() as u64, part.last, part.next));
    let found = verify_export(&lines.join("\n"), &[], &FakeDigest).expect("readable");
    assert!(found.verification.is_intact(), "{found:?}");

    // Past the end is kept within the chain; from after to is refused.
    let clamped = world
        .service
        .export(&world.tenant, "acme", Some(10), Some(500), Caller::system())
        .await
        .expect("export");
    assert_eq!(clamped.records.len(), 3);
    let error = world
        .service
        .export(&world.tenant, "acme", Some(9), Some(3), Caller::system())
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "request.query_invalid");

    // Another tenant's export holds only its own records.
    let other = TenantContext::assume(TenantId::generate());
    let theirs = world
        .service
        .export(&other, "other", None, None, Caller::system())
        .await
        .expect("export");
    assert!(theirs.records.is_empty());
    assert_eq!(theirs.start.tenant_id, other.tenant_id());
}

#[tokio::test]
async fn every_export_records_who_asked_which_run_and_how_many_in_its_own_tenant() {
    let world = world();
    world.happen(&world.tenant, 6).await;
    let administrator = UserId::generate();
    let caller = Caller {
        actor: Actor::User(administrator),
        correlation_id: CorrelationId::generate(),
    };
    let part = world
        .service
        .export(&world.tenant, "acme", Some(2), Some(4), caller)
        .await
        .expect("export");
    let events = world.units_of_work.committed_events();
    let exported: Vec<_> = events
        .iter()
        .filter(|event| event.event_type == "audit.exported")
        .collect();
    assert_eq!(exported.len(), 1);
    let event = exported[0];
    assert_eq!(event.metadata.tenant_id, world.tenant.tenant_id());
    assert_eq!(event.metadata.actor, Actor::User(administrator));
    assert_eq!(event.metadata.correlation_id, caller.correlation_id);
    assert_eq!(
        event.payload,
        serde_json::json!({
            "first_sequence": 2,
            "last_sequence": 4,
            "records": 3,
            "next_sequence": null,
        })
    );
    assert_eq!(part.records.len(), 3);

    // Recorded, the export joins the chain after the run, and the next
    // export holds it; the chain still verifies.
    world.happen_event(event).await;
    let next = world
        .service
        .export(&world.tenant, "acme", None, None, Caller::system())
        .await
        .expect("export");
    assert_eq!(next.records.len(), 7);
    assert_eq!(next.records[6].action, "audit.exported");
    assert!(world.verify().await.is_intact());

    // An export of another tenant records nothing here; an empty run says
    // so with no sequences.
    let other = TenantContext::assume(TenantId::generate());
    world
        .service
        .export(&other, "other", None, None, Caller::system())
        .await
        .expect("export");
    let theirs: Vec<_> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type == "audit.exported")
        .collect();
    assert_eq!(theirs.len(), 3);
    assert_eq!(
        theirs
            .iter()
            .filter(|event| event.metadata.tenant_id == world.tenant.tenant_id())
            .count(),
        2
    );
    let empty = &theirs[2];
    assert_eq!(empty.metadata.tenant_id, other.tenant_id());
    assert_eq!(empty.payload["first_sequence"], serde_json::Value::Null);
    assert_eq!(empty.payload["records"], 0);
    assert_eq!(
        world
            .service
            .list(&world.tenant, 0, 50)
            .await
            .expect("list")
            .len(),
        7
    );
}

#[tokio::test]
async fn a_chain_is_verified_against_the_hashes_kept_outside() {
    let world = world();
    world.happen(&world.tenant, 6).await;
    let records = world
        .service
        .list(&world.tenant, 0, 10)
        .await
        .expect("list");
    let kept: std::collections::BTreeMap<u64, [u8; 32]> =
        [(3, records[2].hash), (6, records[5].hash)].into();
    let verification = world
        .service
        .verify_against(&world.tenant, kept.clone())
        .await
        .expect("verify");
    assert!(verification.is_intact());
    assert_eq!(verification.kept_agreed, 2);

    let mut later = kept;
    later.insert(9, [1; 32]);
    assert_eq!(
        world
            .service
            .verify_against(&world.tenant, later)
            .await
            .expect("verify")
            .broken,
        Some((9, ChainBreak::EndsBeforeKeptHash))
    );
}

#[tokio::test]
async fn a_search_reads_a_page_and_a_cursor_in_its_order() {
    use hodor_audit::api::AuditQuery;
    let world = world();
    world.happen(&world.tenant, 5).await;
    let query = AuditQuery::read([("sort", "-sequence"), ("limit", "2")]).expect("query");
    let first = world
        .service
        .search(&world.tenant, &query)
        .await
        .expect("search");
    assert_eq!(
        first
            .items
            .iter()
            .map(|record| record.sequence)
            .collect::<Vec<_>>(),
        [5, 4]
    );
    let cursor = first.next_cursor.expect("more");
    assert_eq!(cursor.as_str(), "-4");
    let next = AuditQuery::read([
        ("sort", "-sequence"),
        ("limit", "2"),
        ("cursor", cursor.as_str()),
    ])
    .expect("query");
    let second = world
        .service
        .search(&world.tenant, &next)
        .await
        .expect("search");
    assert_eq!(
        second
            .items
            .iter()
            .map(|record| record.sequence)
            .collect::<Vec<_>>(),
        [3, 2]
    );
}

impl World {
    /// Records one event with `actor` and `details`, as the dispatcher
    /// would.
    async fn record_one(&self, tenant: &TenantContext, actor: Actor, details: serde_json::Value) {
        let mut event = sample_event(tenant.tenant_id(), "identity.profile_changed", 0);
        event.metadata.actor = actor;
        event.payload = details;
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.handler
            .handle(uow.as_mut(), &event)
            .await
            .expect("recorded");
        uow.commit().await.expect("commit");
    }
}

#[tokio::test]
async fn the_records_about_a_person_are_those_they_caused_and_those_naming_them() {
    let world = world();
    let (ana, bia) = (UserId::generate(), UserId::generate());
    world
        .record_one(&world.tenant, Actor::User(ana), serde_json::json!({}))
        .await;
    world
        .record_one(
            &world.tenant,
            Actor::User(bia),
            serde_json::json!({ "user_id": ana.to_string() }),
        )
        .await;
    world
        .record_one(
            &world.tenant,
            Actor::User(bia),
            serde_json::json!({ "user_id": bia.to_string() }),
        )
        .await;
    world
        .record_one(
            &world.tenant,
            Actor::Anonymous,
            serde_json::json!({ "user_id": ana.to_string() }),
        )
        .await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    world
        .record_one(
            &elsewhere,
            Actor::User(ana),
            serde_json::json!({ "user_id": ana.to_string() }),
        )
        .await;

    let about = world
        .service
        .records_about(&world.tenant, ana)
        .await
        .expect("about");

    assert_eq!(
        about
            .records
            .iter()
            .map(|record| record.sequence)
            .collect::<Vec<_>>(),
        [4, 2, 1],
        "newest first, once each, of this tenant only"
    );
    assert!(!about.more);
    assert_eq!(about.candidates(ana), [bia]);
}
