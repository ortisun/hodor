//! Purging deleted tenants, run against the in-memory ports.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, Digest, TenantContext, TenantId, Timestamp, UserId};
use hodor_tenant::api::{
    AuditChain, AuditChainEnd, CreateTenant, PurgePorts, TableRows, TenantPurgeService,
    TenantService, TenantStatus,
};
use hodor_tenant::testing::{
    InMemoryPurgeStore, InMemoryTenants, ReversingSigner, ReversingVerifier,
};
use std::sync::Arc;
use time::Duration;

const TABLES: [&str; 4] = [
    "identity.credential",
    "identity.user",
    "audit.record",
    "tenant.tenant",
];

/// A digest good enough to tell two reports apart in a test.
struct FirstBytes;

impl Digest for FirstBytes {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut digest = [0; 32];
        for (slot, byte) in digest.iter_mut().zip(data) {
            *slot = *byte;
        }
        digest
    }

    fn sha512(&self, _data: &[u8]) -> [u8; 64] {
        [0; 64]
    }
}

struct World {
    tenants: TenantService,
    purge: TenantPurgeService,
    store: InMemoryPurgeStore,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    system: TenantId,
    acme: TenantId,
    globex: TenantId,
}

fn create(slug: &str, system: bool) -> CreateTenant {
    CreateTenant {
        slug: slug.to_owned(),
        display_name: "Example".to_owned(),
        open_registration: false,
        system,
    }
}

/// A system tenant and two others, `acme` and `globex`, each with rows in
/// every table.
async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let tenants = InMemoryTenants::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let store = InMemoryPurgeStore::new(tenants.clone(), &TABLES);
    let service = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(tenants.clone()),
        Arc::new(tenants.clone()),
        clock.clone(),
    );
    let purge = TenantPurgeService::new(PurgePorts {
        units_of_work: Arc::new(units_of_work.clone()),
        tenants: Arc::new(tenants.clone()),
        directory: Arc::new(tenants),
        store: Arc::new(store.clone()),
        signer: Arc::new(ReversingSigner),
        verifier: Arc::new(ReversingVerifier),
        digest: Arc::new(FirstBytes),
        clock: clock.clone(),
    });
    let system = service
        .create(create("system", true), Caller::system())
        .await
        .expect("system")
        .id();
    let acme = service
        .create(create("acme", false), Caller::system())
        .await
        .expect("acme")
        .id();
    let globex = service
        .create(create("globex", false), Caller::system())
        .await
        .expect("globex")
        .id();
    for tenant in [system, acme, globex] {
        store.put_rows("identity.user", tenant, 3);
        store.put_rows("identity.credential", tenant, 2);
        store.put_rows("audit.record", tenant, 7);
    }
    World {
        tenants: service,
        purge,
        store,
        clock,
        units_of_work,
        system,
        acme,
        globex,
    }
}

async fn schedule(world: &World, tenant: TenantId, actor: Actor) {
    world
        .tenants
        .schedule_deletion(
            &TenantContext::assume(tenant),
            Some(Duration::days(1)),
            Caller {
                actor,
                ..Caller::system()
            },
        )
        .await
        .expect("schedule");
}

#[tokio::test]
async fn a_tenant_past_its_deletion_date_is_purged_with_a_report_that_verifies() {
    let world = world().await;
    let administrator = Actor::User(UserId::generate());
    world.store.set_audit_chain_end(
        world.acme,
        AuditChainEnd {
            sequence: 7,
            hash: [0x5a; 32],
        },
    );
    world
        .store
        .set_keys_held_elsewhere(world.acme, &["tenant-acme-version-1"]);
    schedule(&world, world.acme, administrator).await;
    world.clock.advance(Duration::days(1));

    let run = world.purge.run(10).await.expect("run");
    assert!(run.failures.is_empty(), "{:?}", run.failures);
    assert_eq!((run.tenants, run.finished, run.removed), (1, 1, 13));

    // Nothing of the tenant is left; the others keep every row.
    assert_eq!(world.store.rows_of(world.acme), 0);
    assert_eq!(world.store.rows_of(world.globex), 13);
    assert_eq!(world.store.rows_of(world.system), 13);

    let checked = world.purge.report("acme").await.expect("report");
    assert!(checked.verified);
    assert_eq!(checked.key_id, "reversing");
    let report = checked.report;
    assert_eq!(report.tenant_id, world.acme);
    assert_eq!(report.slug, "acme");
    assert_eq!(report.deletion_requested_by, administrator);
    assert_eq!(report.deleted_at, Timestamp::UNIX_EPOCH + Duration::days(1));
    assert_eq!(
        report.tables,
        [
            ("identity.credential", 2),
            ("identity.user", 3),
            ("audit.record", 7),
            ("tenant.tenant", 1)
        ]
        .map(|(table, rows)| TableRows {
            table: table.to_owned(),
            rows
        })
    );
    assert_eq!(report.rows, 13);
    assert_eq!(
        report.audit_chain,
        Some(AuditChain {
            records: 7,
            last_hash: "5a".repeat(32)
        })
    );
    assert_eq!(report.keys_held_elsewhere, ["tenant-acme-version-1"]);

    // The system tenant's log holds the tombstone and the end.
    let events: Vec<_> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.metadata.tenant_id == world.system)
        .map(|event| (event.event_type, event.payload))
        .collect();
    let types: Vec<&str> = events.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        types,
        [
            "tenant.created",
            "tenant.activated",
            "tenant.deleted",
            "tenant.purged"
        ]
    );
    assert_eq!(events[2].1["slug"], "acme");
    assert_eq!(events[3].1["rows"], 13);
    assert_eq!(
        events[3].1["report_sha256"].as_str().map(str::len),
        Some(64)
    );

    // The next run finds nothing to do.
    let again = world.purge.run(10).await.expect("run");
    assert_eq!(again.tenants, 0);
}

#[tokio::test]
async fn nothing_is_purged_before_the_deletion_date_or_after_a_cancellation() {
    let world = world().await;
    schedule(&world, world.acme, Actor::System).await;
    schedule(&world, world.globex, Actor::System).await;
    world
        .tenants
        .cancel_deletion(&TenantContext::assume(world.globex), Caller::system())
        .await
        .expect("cancel");

    let run = world.purge.run(10).await.expect("run");
    assert_eq!(run.tenants, 0);
    let early = world.purge.purge(world.acme).await.expect_err("too early");
    assert_eq!(early.code(), "tenant.deletion_date_not_reached");

    world.clock.advance(Duration::days(2));
    let cancelled = world
        .purge
        .purge(world.globex)
        .await
        .expect_err("cancelled");
    assert_eq!(cancelled.code(), "tenant.not_deleted");
    assert_eq!(world.store.rows_of(world.globex), 13);
}

#[tokio::test]
async fn the_system_tenant_is_never_deleted_nor_purged() {
    let world = world().await;
    let refused = world
        .tenants
        .schedule_deletion(&TenantContext::assume(world.system), None, Caller::system())
        .await
        .expect_err("system");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
    let refused = world.purge.purge(world.system).await.expect_err("system");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
    assert_eq!(world.store.rows_of(world.system), 13);
}

#[tokio::test]
async fn a_purge_killed_halfway_finishes_on_the_next_run_with_every_row_counted() {
    let world = world().await;
    schedule(&world, world.acme, Actor::System).await;
    world.clock.advance(Duration::days(1));

    // Two tables are emptied, then the worker stops.
    world.store.fail_after(2);
    let run = world.purge.run(10).await.expect("run");
    assert_eq!(run.failures.len(), 1);
    assert_eq!(world.store.rows_of(world.acme), 8);
    let unfinished = world.purge.report("acme").await.expect_err("not finished");
    assert_eq!(unfinished.code(), "tenant.purge_report_not_found");
    // Its address already answers as a deleted tenant's.
    let entry = world
        .tenants
        .find_by_slug("acme")
        .await
        .expect("find")
        .expect("entry");
    assert_eq!(entry.status, TenantStatus::Deleted);

    world.store.stop_failing();
    let run = world.purge.run(10).await.expect("run");
    assert!(run.failures.is_empty(), "{:?}", run.failures);
    assert_eq!(run.finished, 1);
    assert_eq!(world.store.rows_of(world.acme), 0);
    let report = world.purge.report("acme").await.expect("report");
    assert!(report.verified);
    assert_eq!(report.report.rows, 13);
    assert_eq!(world.store.rows_of(world.globex), 13);
}

#[tokio::test]
async fn a_deleted_tenant_keeps_its_slug_and_unknown_slugs_have_no_report() {
    let world = world().await;
    schedule(&world, world.acme, Actor::System).await;
    world.clock.advance(Duration::days(1));
    world.purge.run(10).await.expect("run");

    let taken = world
        .tenants
        .create(create("acme", false), Caller::system())
        .await
        .expect_err("slug taken");
    assert_eq!(taken.code(), "tenant.slug_taken");

    let unknown = world.purge.report("initech").await.expect_err("unknown");
    assert_eq!(unknown.code(), "tenant.not_found");
    let live = world.purge.report("globex").await.expect_err("live");
    assert_eq!(live.code(), "tenant.purge_report_not_found");
}

#[tokio::test]
async fn only_the_system_tenant_schedules_another_tenants_deletion_by_its_slug() {
    let world = world().await;
    let system = TenantContext::assume(world.system);
    let acme = TenantContext::assume(world.acme);
    assert!(world.purge.is_system(&system).await.expect("system"));
    assert!(!world.purge.is_system(&acme).await.expect("acme"));

    let administrator = Actor::User(UserId::generate());
    let caller = Caller {
        actor: administrator,
        ..Caller::system()
    };
    let refused = world
        .purge
        .schedule_deletion(&acme, "globex", None, caller)
        .await
        .expect_err("from another tenant");
    assert_eq!(refused.code(), "tenant.not_found");
    let refused = world
        .purge
        .schedule_deletion(&system, "system", None, caller)
        .await
        .expect_err("the system tenant");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
    let unknown = world
        .purge
        .schedule_deletion(&system, "initech", None, caller)
        .await
        .expect_err("unknown");
    assert_eq!(unknown.code(), "tenant.not_found");

    let scheduled = world
        .purge
        .schedule_deletion(&system, "acme", Some(Duration::days(1)), caller)
        .await
        .expect("scheduled");
    assert_eq!(scheduled.id(), world.acme);
    assert_eq!(scheduled.status(), TenantStatus::PendingDeletion);
    assert_eq!(
        scheduled.snapshot().deletion_requested_by,
        Some(administrator)
    );

    world.clock.advance(Duration::days(1));
    world.purge.run(10).await.expect("run");
    let again = world
        .purge
        .schedule_deletion(&system, "acme", None, caller)
        .await
        .expect_err("deleted");
    assert_eq!(again.code(), "tenant.invalid_transition");
}
