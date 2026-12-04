//! Deleting a tenant on PostgreSQL: the purge driven by the catalog, its
//! resumption after a crash, the tenant left untouched beside it, and the
//! signed report. See `docs/architecture/contexts/tenant.md`, "Deletion and
//! the purge".

use hodor_adapters_crypto::{AwsLcVerifier, LocalKeyProvider, OsRandom, SecretKeys, Sha256Digest};
use hodor_adapters_postgres::testing::{TestDatabase, tenant_rows, tenant_tables};
use hodor_adapters_postgres::{
    KeyReportSigner, OutboxDispatcher, PgAuditLog, PgKeyStore, PgSealingStateStore,
    PgTenantDirectory, PgTenantPurgeStore, PgTenantRepository, PgUserRepository, TenantPurgeJob,
    tenant_tables_in_purge_order,
};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{
    Actor, Caller, DomainError, Secret, SecretBox as _, SignatureVerifier, SystemClock,
    TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_keys::api::{
    KeyAlgorithm, KeyProvider, KeyService, KeyUse, SealingStateStore as _, TenantSecretBox,
};
use hodor_tenant::api::{
    AuditChainEnd, CreateTenant, PurgePorts, SignedReport, TenantPurge, TenantPurgeService,
    TenantPurgeStore, TenantService, TenantStatus,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::Duration;

/// A tenant table that no migration made, added the way a later migration
/// would: the purge must find it in the catalog without being told.
const PROBE_TABLE: [&str; 2] = [
    "CREATE TABLE platform.purge_probe (
         tenant_id uuid NOT NULL,
         id integer NOT NULL,
         sealed bytea NOT NULL,
         PRIMARY KEY (tenant_id, id)
     )",
    "SELECT platform.enable_tenant_rls('platform.purge_probe')",
];

struct World {
    database: TestDatabase,
    clock: Arc<FixedClock>,
    tenants: TenantService,
    keys: KeyService,
    system: TenantId,
    acme: TenantId,
    globex: TenantId,
}

fn local_provider() -> Arc<dyn KeyProvider> {
    let setting = Secret::new(format!("root:{}", SecretKeys::generate(&OsRandom).expose()));
    Arc::new(LocalKeyProvider::new(Arc::new(
        SecretKeys::parse(&setting).expect("root keys"),
    )))
}

async fn create(
    tenants: &TenantService,
    slug: &str,
    system: bool,
) -> Result<TenantId, DomainError> {
    tenants
        .create(
            CreateTenant {
                slug: slug.to_owned(),
                display_name: "Example".to_owned(),
                open_registration: false,
                system,
            },
            Caller::system(),
        )
        .await
        .map(|tenant| tenant.id())
}

/// The system tenant and two others, `acme` and `globex`, each with people,
/// one of them deleted, keys, a sealed secret, its sealing state, a row in
/// the probe table and the audit records of everything that happened.
async fn world() -> World {
    let database = TestDatabase::start().await;
    for statement in PROBE_TABLE {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .expect("probe table");
    }
    let units = || -> Arc<dyn UnitOfWorkFactory> { Arc::new(database.app().clone()) };
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    );
    let provider = local_provider();
    let keys = KeyService::new(
        units(),
        Arc::new(PgKeyStore),
        provider.clone(),
        clock.clone(),
    );
    let secrets = TenantSecretBox::new(
        units(),
        Arc::new(PgKeyStore),
        provider,
        Arc::new(PgSealingStateStore),
        None,
        clock.clone(),
    );
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());

    let system = create(&tenants, "system", true).await.expect("system");
    let acme = create(&tenants, "acme", false).await.expect("acme");
    let globex = create(&tenants, "globex", false).await.expect("globex");
    for tenant in [system, acme, globex] {
        let context = TenantContext::assume(tenant);
        for name in ["ana", "bruno"] {
            let user = identity
                .create(
                    &context,
                    CreateUser {
                        kind: UserKind::Human,
                        identifiers: vec![(IdentifierKind::Email, format!("{name}@example.com"))],
                        profile: Profile::default(),
                        confirmed: true,
                    },
                    Caller::system(),
                )
                .await
                .expect("user");
            if name == "bruno" {
                identity
                    .deactivate(&context, user.id(), Caller::system())
                    .await
                    .expect("deactivated user");
                identity
                    .mark_deleted(&context, user.id(), Caller::system())
                    .await
                    .expect("deleted user");
            }
        }
        keys.ensure_active(&context, KeyAlgorithm::Es256, Caller::system())
            .await
            .expect("signing key");
        let sealed = secrets
            .seal(&context, "test.purge", &Secret::new(b"a secret".to_vec()))
            .await
            .expect("sealed");
        let mut uow = UnitOfWorkFactory::begin(database.app(), &context)
            .await
            .expect("begin");
        PgSealingStateStore
            .refuse_first_format(uow.as_mut(), Timestamp::UNIX_EPOCH)
            .await
            .expect("sealing state");
        uow.commit().await.expect("commit");
        let mut transaction = database.app().begin(&context).await.expect("begin");
        sqlx::query("INSERT INTO platform.purge_probe (tenant_id, id, sealed) VALUES ($1, 1, $2)")
            .bind(tenant.as_uuid())
            .bind(sealed.as_bytes())
            .execute(transaction.connection())
            .await
            .expect("probe row");
        transaction.commit().await.expect("commit");
    }
    deliver_events(&database).await;
    World {
        database,
        clock,
        tenants,
        keys,
        system,
        acme,
        globex,
    }
}

/// Turns every event waiting in the outbox into an audit record.
async fn deliver_events(database: &TestDatabase) {
    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    );
    let dispatcher = OutboxDispatcher::new(
        database.platform().clone(),
        database.app().clone(),
        vec![Arc::new(AuditHandler::new(audit))],
    );
    while dispatcher
        .dispatch_batch(100)
        .await
        .expect("dispatch")
        .delivered
        > 0
    {}
}

impl World {
    fn purge_service(&self, store: Arc<dyn TenantPurgeStore>) -> TenantPurgeService {
        TenantPurgeService::new(PurgePorts {
            units_of_work: Arc::new(self.database.app().clone()),
            tenants: Arc::new(PgTenantRepository),
            directory: Arc::new(PgTenantDirectory::new(self.database.app().clone())),
            store,
            signer: Arc::new(KeyReportSigner::new(
                self.keys.clone(),
                self.database.app().clone(),
            )),
            verifier: Arc::new(AwsLcVerifier),
            digest: Arc::new(Sha256Digest),
            clock: self.clock.clone(),
        })
    }

    fn store(&self) -> PgTenantPurgeStore {
        PgTenantPurgeStore::new(self.database.platform().clone())
    }

    fn job(&self) -> TenantPurgeJob {
        TenantPurgeJob::new(
            self.database.platform().clone(),
            self.purge_service(Arc::new(self.store())),
        )
    }

    async fn schedule(&self, tenant: TenantId, actor: Actor) {
        self.tenants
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

    async fn rows(&self, tenant: TenantId) -> BTreeMap<String, i64> {
        tenant_rows(self.database.owner(), tenant)
            .await
            .into_iter()
            .collect()
    }
}

#[tokio::test]
async fn the_purge_visits_every_table_the_schema_rules_check_and_children_first() {
    let world = world().await;
    let purged = tenant_tables_in_purge_order(world.database.platform())
        .await
        .expect("tables");
    let mut sorted = purged.clone();
    sorted.sort();
    let checked = tenant_tables(world.database.owner()).await;
    let missing: Vec<&String> = checked
        .iter()
        .filter(|table| !purged.contains(table))
        .collect();
    assert!(
        missing.is_empty(),
        "tenant tables the purge does not visit: {missing:?}"
    );
    assert_eq!(sorted, checked);
    assert!(purged.contains(&"platform.purge_probe".to_owned()));
    assert!(purged.contains(&"audit.record".to_owned()));

    // Every foreign key between tenant tables goes from a table the purge
    // empties earlier to one it empties later: no cycle stands in its way.
    let references: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT cn.nspname || '.' || c.relname, pn.nspname || '.' || p.relname
         FROM pg_constraint k
         JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace cn ON cn.oid = c.relnamespace
         JOIN pg_class p ON p.oid = k.confrelid JOIN pg_namespace pn ON pn.oid = p.relnamespace
         WHERE k.contype = 'f' AND k.conrelid <> k.confrelid",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("foreign keys");
    let position = |table: &str| purged.iter().position(|known| known == table);
    for (child, parent) in references {
        if let (Some(child_at), Some(parent_at)) = (position(&child), position(&parent)) {
            assert!(
                child_at < parent_at,
                "{child} refers to {parent} but is emptied after it"
            );
        }
    }
}

#[tokio::test]
async fn a_deleted_tenant_leaves_no_row_and_another_tenant_keeps_every_row() {
    let world = world().await;
    let administrator = Actor::User(UserId::generate());
    let acme_before = world.rows(world.acme).await;
    for table in [
        "tenant.tenant",
        "identity.user",
        "keys.key_version",
        "keys.sealing_state",
        "audit.record",
        "audit.chain_head",
        "platform.purge_probe",
    ] {
        assert!(
            acme_before.contains_key(table),
            "acme has no row in {table}"
        );
    }
    let globex_before = world.rows(world.globex).await;
    world.schedule(world.acme, administrator).await;
    let acme_before = world.rows(world.acme).await;

    // Before the deletion date, nothing happens.
    let pass = world.job().run().await.expect("pass");
    assert_eq!(pass.run.tenants, 0);

    world.clock.advance(Duration::days(1));
    let pass = world.job().run().await.expect("pass");
    assert!(pass.run.failures.is_empty(), "{:?}", pass.run.failures);
    assert_eq!(pass.run.finished, 1);

    // The catalog check finds no row of the tenant in any tenant table.
    assert_eq!(world.rows(world.acme).await, BTreeMap::new());
    // The other tenant is untouched.
    assert_eq!(world.rows(world.globex).await, globex_before);
    // The directory keeps the deleted tenant, and so its slug.
    let entry = world
        .tenants
        .find_by_slug("acme")
        .await
        .expect("find")
        .expect("kept");
    assert_eq!(entry.status, TenantStatus::Deleted);
    let taken = create(&world.tenants, "acme", false)
        .await
        .expect_err("slug taken");
    assert_eq!(taken.code(), "tenant.slug_taken");

    // The report counts every row, verifies, and fails once changed.
    let service = world.purge_service(Arc::new(world.store()));
    let checked = service.report("acme").await.expect("report");
    assert!(checked.verified);
    let report = &checked.report;
    assert_eq!(report.deletion_requested_by, administrator);
    let counted: BTreeMap<String, i64> = report
        .tables
        .iter()
        .filter(|table| table.rows > 0)
        .map(|table| {
            (
                table.table.clone(),
                i64::try_from(table.rows).expect("rows"),
            )
        })
        .collect();
    assert_eq!(counted, acme_before);
    assert_eq!(
        report.tables.len(),
        tenant_tables(world.database.owner()).await.len()
    );
    let audit_records = acme_before["audit.record"];
    assert_eq!(
        report.audit_chain.as_ref().map(|chain| chain.records),
        Some(u64::try_from(audit_records).expect("records"))
    );

    let signed = SignedReport::parse(&checked.signed_report).expect("parse");
    let system = TenantContext::assume(world.system);
    let key = world
        .keys
        .key_set(&system, KeyUse::Signing)
        .await
        .expect("keys")
        .versions()
        .iter()
        .find(|version| version.id().to_string() == signed.key_id)
        .and_then(|version| version.public_key().cloned())
        .expect("the key that signed");
    assert!(signed.verify(&key, &AwsLcVerifier));
    let (head, rest) = checked.signed_report.split_once('.').expect("compact form");
    let (_, signature) = rest.rsplit_once('.').expect("signature");
    let mut changed = report.clone();
    changed.rows -= 1;
    let forged = format!(
        "{head}.{}.{signature}",
        base64_url(&serde_json::to_vec(&changed).expect("json"))
    );
    assert!(
        !SignedReport::parse(&forged)
            .expect("parse")
            .verify(&key, &AwsLcVerifier)
    );
    assert!(!AwsLcVerifier.verify(
        hodor_kernel::SignatureAlgorithm::Es256,
        &key,
        b"anything else",
        signature.as_bytes()
    ));
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The store of PostgreSQL, failing every removal after `left`, as a
/// worker killed in the middle of a purge would.
struct Killed {
    store: PgTenantPurgeStore,
    left: AtomicUsize,
}

#[async_trait::async_trait]
impl TenantPurgeStore for Killed {
    async fn due(&self, now: Timestamp, limit: u32) -> Result<Vec<TenantId>, DomainError> {
        self.store.due(now, limit).await
    }

    async fn tables(&self) -> Result<Vec<String>, DomainError> {
        self.store.tables().await
    }

    async fn audit_chain_end(
        &self,
        tenant: TenantId,
    ) -> Result<Option<AuditChainEnd>, DomainError> {
        self.store.audit_chain_end(tenant).await
    }

    async fn keys_held_elsewhere(&self, tenant: TenantId) -> Result<Vec<String>, DomainError> {
        self.store.keys_held_elsewhere(tenant).await
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
    ) -> Result<Option<TenantPurge>, DomainError> {
        self.store.get(uow, tenant).await
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        self.store.insert(uow, purge).await
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        self.store.update(uow, purge).await
    }

    async fn remove_rows(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
        table: &str,
    ) -> Result<u64, DomainError> {
        let removed = self.store.remove_rows(uow, tenant, table).await?;
        // The rows are gone in the transaction, then the worker dies
        // before it commits: nothing of this table is removed or counted.
        if self
            .left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_err()
        {
            return Err(DomainError::internal("worker.killed", "the worker stopped"));
        }
        Ok(removed)
    }
}

#[tokio::test]
async fn a_purge_killed_halfway_finishes_on_the_next_run_with_every_row_counted() {
    let world = world().await;
    world.schedule(world.acme, Actor::System).await;
    let acme_before = world.rows(world.acme).await;
    let total: i64 = acme_before.values().sum();
    world.clock.advance(Duration::days(1));

    let killed = world.purge_service(Arc::new(Killed {
        store: world.store(),
        left: AtomicUsize::new(40),
    }));
    let run = killed.run(10).await.expect("run");
    assert_eq!(run.failures.len(), 1);
    assert_eq!(run.failures[0].1.code(), "worker.killed");
    let halfway: i64 = world.rows(world.acme).await.values().sum();
    assert!(halfway > 0 && halfway < total, "{halfway} of {total} left");
    let unfinished = killed.report("acme").await.expect_err("unfinished");
    assert_eq!(unfinished.code(), "tenant.purge_report_not_found");

    let pass = world.job().run().await.expect("pass");
    assert!(pass.run.failures.is_empty(), "{:?}", pass.run.failures);
    assert_eq!(pass.run.finished, 1);
    assert_eq!(world.rows(world.acme).await, BTreeMap::new());

    let checked = world
        .purge_service(Arc::new(world.store()))
        .report("acme")
        .await
        .expect("report");
    assert!(checked.verified);
    assert_eq!(checked.report.rows, u64::try_from(total).expect("total"));
}

#[tokio::test]
async fn the_purge_function_refuses_a_live_tenant_another_caller_and_a_platform_table() {
    let world = world().await;
    let call = |caller: TenantId, table: &'static str, purged: TenantId| {
        let database = world.database.app().clone();
        async move {
            let mut transaction = database
                .begin(&TenantContext::assume(caller))
                .await
                .expect("begin");
            sqlx::query_scalar::<_, i64>("SELECT platform.purge_tenant_rows($1::regclass, $2)")
                .bind(table)
                .bind(purged.as_uuid())
                .fetch_one(transaction.connection())
                .await
        }
    };
    // A tenant that is not deleted.
    assert!(
        call(world.system, "identity.user", world.acme)
            .await
            .is_err()
    );

    world.schedule(world.acme, Actor::System).await;
    world.clock.advance(Duration::days(1));
    let store = world.store();
    let system = TenantContext::assume(world.system);
    // Marked deleted by the purge itself, with a store that removes nothing.
    let killed = world.purge_service(Arc::new(Killed {
        store,
        left: AtomicUsize::new(0),
    }));
    let _ = killed.run(10).await.expect("run");
    // From inside another tenant.
    assert!(
        call(world.globex, "identity.user", world.acme)
            .await
            .is_err()
    );
    // A table that is not a tenant table.
    assert!(
        call(world.system, "platform.tenant_directory", world.acme)
            .await
            .is_err()
    );
    // The system tenant itself.
    assert!(
        call(world.system, "identity.user", world.system)
            .await
            .is_err()
    );
    // The application role still cannot remove an audit record, setting or
    // not.
    let mut transaction = world.database.app().begin(&system).await.expect("begin");
    sqlx::query("SELECT set_config('hodor.purged_tenant', $1, true)")
        .bind(world.system.as_uuid().to_string())
        .execute(transaction.connection())
        .await
        .expect("setting");
    let removed = sqlx::query("DELETE FROM audit.record WHERE tenant_id = $1")
        .bind(world.system.as_uuid())
        .execute(transaction.connection())
        .await;
    assert!(removed.is_err());
    // And from inside the system tenant, for the deleted tenant, it works.
    assert!(
        call(world.system, "identity.user", world.acme)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn the_system_tenant_is_never_scheduled_for_deletion() {
    let world = world().await;
    let refused = world
        .tenants
        .schedule_deletion(&TenantContext::assume(world.system), None, Caller::system())
        .await
        .expect_err("system");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
    let refused = world
        .purge_service(Arc::new(world.store()))
        .purge(world.system)
        .await
        .expect_err("system");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
}
