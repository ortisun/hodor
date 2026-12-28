//! The issuers of assertions and the assertions of the JWT bearer grant,
//! kept in memory; a stand-in for the people, workloads and identity
//! providers a subject rule names; and the contracts every store of them
//! passes.

use super::{InMemoryAccessTokenRecords, StandingOf, lock};
use crate::api::{
    AccessTokenRecord, AccessTokenRecordStore, Application, ApplicationSettings, ApplicationStore,
    AssertionIssuer, AssertionIssuerId, AssertionIssuerPorts, AssertionIssuerService,
    AssertionIssuerSettings, AssertionIssuerStore, AssertionSubject, AssertionSubjects,
    BindingForm, Client, ClientSecret, ClientSettings, ClientStore, ClientType, FoundSubject,
    GrantType, IssuerKeys, JwtBearerAssertionStore, LinkedProviderId, PersonStanding,
    SubjectRuleForm, assertion_issuer_not_found, assertion_issuer_taken,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

type IssuerRows = BTreeMap<(TenantId, AssertionIssuerId), AssertionIssuer>;

/// The issuers of assertions of every tenant, kept in memory. Given the
/// register, removing an issuer removes the records of its tokens, as the
/// database's reference does.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAssertionIssuers {
    rows: Arc<Mutex<IssuerRows>>,
    register: Option<InMemoryAccessTokenRecords>,
}

impl InMemoryAssertionIssuers {
    /// The issuers, whose removal removes the records of their tokens from
    /// `register`.
    #[must_use]
    pub fn with_register(register: &InMemoryAccessTokenRecords) -> Self {
        Self {
            rows: Arc::default(),
            register: Some(register.clone()),
        }
    }
}

#[async_trait::async_trait]
impl AssertionIssuerStore for InMemoryAssertionIssuers {
    async fn lock(&self, _uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        Ok(())
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        if rows
            .iter()
            .any(|((owner, _), other)| *owner == tenant && other.issuer() == issuer.issuer())
        {
            return Err(assertion_issuer_taken());
        }
        rows.insert((tenant, issuer.id()), issuer.clone());
        Ok(())
    }

    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), issuer.id());
        let mut rows = lock(&self.rows);
        if !rows.contains_key(&key) {
            return Err(assertion_issuer_not_found());
        }
        rows.insert(key, issuer.clone());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        Ok(lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        self.get(uow, id).await
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, _), kept)| *owner == tenant && kept.issuer() == issuer)
            .map(|(_, kept)| kept.clone()))
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<AssertionIssuer> = lock(&self.rows)
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, issuer)| issuer.clone())
            .collect();
        found.sort_by_key(|issuer| std::cmp::Reverse((issuer.snapshot().created_at, issuer.id())));
        Ok(found)
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = lock(&self.rows).remove(&(tenant, id)).is_some();
        if removed && let Some(register) = &self.register {
            register.forget_issuer(tenant, id);
        }
        Ok(removed)
    }
}

type AssertionRows = BTreeMap<(TenantId, String, String), Timestamp>;

/// The assertions of the JWT bearer grant presented in every tenant, kept
/// in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryJwtBearerAssertions {
    rows: Arc<Mutex<AssertionRows>>,
}

impl InMemoryJwtBearerAssertions {
    /// How many assertions `tenant` remembers, for tests that look behind
    /// the use cases.
    #[must_use]
    pub fn count(&self, tenant: TenantId) -> usize {
        lock(&self.rows)
            .keys()
            .filter(|(owner, _, _)| *owner == tenant)
            .count()
    }
}

#[async_trait::async_trait]
impl JwtBearerAssertionStore for InMemoryJwtBearerAssertions {
    async fn remember(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
        assertion_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, DomainError> {
        let key = (
            uow.tenant().tenant_id(),
            issuer.to_owned(),
            assertion_id.to_owned(),
        );
        let mut rows = lock(&self.rows);
        if rows.contains_key(&key) {
            return Ok(false);
        }
        rows.insert(key, expires_at);
        Ok(true)
    }
}

/// The people each identity provider links, by the subject it gives them.
type Links = BTreeMap<(TenantId, LinkedProviderId, String), UserId>;

/// [`AssertionSubjects`] answered from what a test sets: no person, link,
/// workload or identity provider until a test adds one. Whether they may
/// act is asked of the [`StandingOf`] it is given, so that barring one
/// there bars it here too.
#[derive(Debug, Clone)]
pub struct AssertionSubjectsOf {
    standing: StandingOf,
    people: Arc<Mutex<BTreeMap<(TenantId, UserId), ()>>>,
    workloads: Arc<Mutex<BTreeMap<(TenantId, UserId), &'static str>>>,
    providers: Arc<Mutex<BTreeMap<(TenantId, LinkedProviderId), bool>>>,
    links: Arc<Mutex<Links>>,
}

impl AssertionSubjectsOf {
    /// Nobody yet, the standing of whom `standing` says.
    #[must_use]
    pub fn new(standing: &StandingOf) -> Self {
        Self {
            standing: standing.clone(),
            people: Arc::default(),
            workloads: Arc::default(),
            providers: Arc::default(),
            links: Arc::default(),
        }
    }

    /// Makes `user` a person of `tenant`.
    pub fn person(&self, tenant: TenantId, user: UserId) {
        lock(&self.people).insert((tenant, user), ());
    }

    /// Makes `workload` a workload of `tenant` of `kind`, `service_account`
    /// or `agent`.
    pub fn workload(&self, tenant: TenantId, workload: UserId, kind: &'static str) {
        lock(&self.workloads).insert((tenant, workload), kind);
        self.standing.workload(workload, kind);
    }

    /// Deletes a workload: it is nobody's any more.
    pub fn delete_workload(&self, tenant: TenantId, workload: UserId) {
        lock(&self.workloads).remove(&(tenant, workload));
    }

    /// Gives `tenant` the identity provider `provider`, enabled or not.
    pub fn provider(&self, tenant: TenantId, provider: LinkedProviderId, enabled: bool) {
        lock(&self.providers).insert((tenant, provider), enabled);
    }

    /// Links `subject` of `provider` to the person `user`.
    pub fn link(&self, tenant: TenantId, provider: LinkedProviderId, subject: &str, user: UserId) {
        lock(&self.links).insert((tenant, provider, subject.to_owned()), user);
        self.person(tenant, user);
    }
}

#[async_trait::async_trait]
impl AssertionSubjects for AssertionSubjectsOf {
    async fn person(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        if !lock(&self.people).contains_key(&(tenant.tenant_id(), user)) {
            return Ok(None);
        }
        Ok(Some(FoundSubject {
            subject: AssertionSubject::Person(user),
            may_act: self.standing.may_sign_in(tenant, user).await?,
        }))
    }

    async fn linked_person(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
        subject: &str,
    ) -> Result<Option<FoundSubject>, DomainError> {
        let enabled = lock(&self.providers)
            .get(&(tenant.tenant_id(), provider))
            .copied()
            .unwrap_or(false);
        if !enabled {
            return Ok(None);
        }
        let linked = lock(&self.links)
            .get(&(tenant.tenant_id(), provider, subject.to_owned()))
            .copied();
        match linked {
            Some(user) => AssertionSubjects::person(self, tenant, user).await,
            None => Ok(None),
        }
    }

    async fn workload(
        &self,
        tenant: &TenantContext,
        workload: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        let kind = lock(&self.workloads)
            .get(&(tenant.tenant_id(), workload))
            .copied();
        let Some(kind) = kind else {
            return Ok(None);
        };
        Ok(Some(FoundSubject {
            subject: AssertionSubject::Workload { id: workload, kind },
            may_act: self
                .standing
                .workload_that_may_act(tenant, workload)
                .await?
                .is_some(),
        }))
    }

    async fn identity_provider(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
    ) -> Result<bool, DomainError> {
        Ok(lock(&self.providers).contains_key(&(tenant.tenant_id(), provider)))
    }
}

/// [`AssertionIssuerService`] on in-memory issuers, the clients of
/// `stores` and `subjects`, with the stand-in destination check.
#[must_use]
pub fn assertion_issuer_service(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    stores: &super::InMemoryStores,
    subjects: &AssertionSubjectsOf,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> AssertionIssuerService {
    AssertionIssuerService::new(AssertionIssuerPorts {
        units_of_work,
        issuers: Arc::new(InMemoryAssertionIssuers::default()),
        clients: Arc::new(stores.clients.clone()),
        subjects: Arc::new(subjects.clone()),
        destinations: Some(Arc::new(super::FakeDestinations)),
        clock,
    })
}

/// The ports of the contract of issuers of assertions.
#[derive(Clone, Copy)]
pub struct AssertionIssuerStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the applications of the clients are stored.
    pub applications: &'a dyn ApplicationStore,
    /// Where the clients the issuers list are stored.
    pub clients: &'a dyn ClientStore,
    /// The register of access tokens, whose records go with their issuer.
    pub access_tokens: &'a dyn AccessTokenRecordStore,
    /// The store under test.
    pub issuers: &'a dyn AssertionIssuerStore,
}

impl std::fmt::Debug for AssertionIssuerStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionIssuerStorePorts")
            .finish_non_exhaustive()
    }
}

/// A moment whole to the microsecond, as PostgreSQL keeps it.
fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

/// A public P-256 key with `kid`, as a JSON Web Key written as JSON.
fn jwk(kid: &str) -> String {
    serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    })
    .to_string()
}

async fn a_client(ports: AssertionIssuerStorePorts<'_>, tenant: &TenantContext) -> Client {
    let application = Application::create(
        ApplicationSettings {
            name: "Partner".to_owned(),
            first_party: false,
        },
        moment(),
    )
    .expect("application");
    let client = Client::create(
        application.id(),
        ClientType::Confidential,
        ClientSettings::new(
            "Partner token service",
            ClientType::Confidential,
            vec![GrantType::JwtBearer],
            Vec::new(),
        ),
        ClientSecret::DEFAULT_LIFETIME,
        moment(),
        &super::DistinctRandom,
        &FakeDigest,
    )
    .expect("client")
    .0;
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .applications
        .insert(uow.as_mut(), &application)
        .await
        .expect("application");
    ports
        .clients
        .insert(uow.as_mut(), &client)
        .await
        .expect("client");
    uow.commit().await.expect("commit");
    client
}

fn settings(clients: &[&Client], rule: SubjectRuleForm, address: bool) -> AssertionIssuerSettings {
    AssertionIssuerSettings {
        name: "Partner token service".to_owned(),
        keys: if address {
            Vec::new()
        } else {
            vec![jwk("one"), jwk("two")]
        },
        jwks_uri: address.then(|| "https://tokens.partner.example/jwks".to_owned()),
        algorithms: Some(vec!["ES256".to_owned(), "PS256".to_owned()]),
        client_ids: clients
            .iter()
            .map(|client| client.id().to_string())
            .collect(),
        scopes: vec!["invoices:read".to_owned(), "invoices:write".to_owned()],
        max_lifetime_seconds: Some(600),
        subject_rule: rule,
    }
}

fn user_id() -> SubjectRuleForm {
    SubjectRuleForm {
        kind: "user_id".to_owned(),
        identity_provider_id: None,
        bindings: None,
    }
}

fn an_issuer(
    issuer: &str,
    clients: &[&Client],
    rule: SubjectRuleForm,
    at: Timestamp,
    address: bool,
) -> AssertionIssuer {
    AssertionIssuer::create(
        issuer,
        &settings(clients, rule, address),
        "https://id.example.com/tenants/acme",
        at,
    )
    .expect("valid")
    .0
}

async fn store(
    ports: AssertionIssuerStorePorts<'_>,
    tenant: &TenantContext,
    issuer: &AssertionIssuer,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.issuers.lock(uow.as_mut()).await.expect("lock");
    ports.issuers.insert(uow.as_mut(), issuer).await?;
    uow.commit().await.expect("commit");
    Ok(())
}

/// Runs every rule a store of issuers of assertions must obey. Each case
/// uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_assertion_issuer_contract(ports: AssertionIssuerStorePorts<'_>) {
    an_issuer_is_stored_whole_and_found_by_its_identifier_and_its_iss(ports).await;
    an_iss_is_named_once_per_tenant(ports).await;
    an_issuer_is_replaced_whole(ports).await;
    issuers_are_listed_newest_first_and_removed_with_their_tokens(ports).await;
    another_tenant_sees_no_issuer(ports).await;
}

async fn an_issuer_is_stored_whole_and_found_by_its_identifier_and_its_iss(
    ports: AssertionIssuerStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let (one, two) = (
        a_client(ports, &tenant).await,
        a_client(ports, &tenant).await,
    );
    let with_keys = an_issuer("Partner", &[&one, &two], user_id(), moment(), false);
    let linked = an_issuer(
        "https://tokens.partner.example",
        &[&one],
        SubjectRuleForm {
            kind: "linked_identity".to_owned(),
            identity_provider_id: Some(LinkedProviderId::generate().to_string()),
            bindings: None,
        },
        moment(),
        true,
    );
    let bound = an_issuer(
        "https://ci.example.com",
        &[&two],
        SubjectRuleForm {
            kind: "workload_bindings".to_owned(),
            identity_provider_id: None,
            bindings: Some(vec![
                BindingForm {
                    subject: "repo:acme/billing:ref:refs/heads/main".to_owned(),
                    workload_id: UserId::generate().to_string(),
                },
                BindingForm {
                    subject: "repo:acme/payroll:ref:refs/heads/main".to_owned(),
                    workload_id: UserId::generate().to_string(),
                },
            ]),
        },
        moment(),
        false,
    );
    for issuer in [&with_keys, &linked, &bound] {
        store(ports, &tenant, issuer).await.expect("stored");
    }
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for issuer in [&with_keys, &linked, &bound] {
        assert_eq!(
            ports
                .issuers
                .get(uow.as_mut(), issuer.id())
                .await
                .expect("get"),
            Some(issuer.clone())
        );
        assert_eq!(
            ports
                .issuers
                .find(uow.as_mut(), issuer.issuer())
                .await
                .expect("find"),
            Some(issuer.clone())
        );
    }
    assert!(matches!(
        ports
            .issuers
            .get(uow.as_mut(), linked.id())
            .await
            .expect("get")
            .expect("named")
            .snapshot()
            .keys,
        IssuerKeys::Address(_)
    ));
    // Compared exactly: neither case nor a trailing slash is forgiven.
    for other in ["partner", "Partner ", "https://tokens.partner.example/"] {
        assert_eq!(
            ports.issuers.find(uow.as_mut(), other).await.expect("find"),
            None,
            "{other}"
        );
    }
}

async fn an_iss_is_named_once_per_tenant(ports: AssertionIssuerStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    store(
        ports,
        &tenant,
        &an_issuer("Partner", &[&client], user_id(), moment(), false),
    )
    .await
    .expect("stored");
    let again = store(
        ports,
        &tenant,
        &an_issuer("Partner", &[&client], user_id(), moment(), true),
    )
    .await
    .expect_err("named once");
    assert_eq!(again.code(), "oauth.assertion_issuer_taken");
    // Another tenant names the same `iss` for itself.
    let other = TenantContext::assume(TenantId::generate());
    let theirs = a_client(ports, &other).await;
    store(
        ports,
        &other,
        &an_issuer("Partner", &[&theirs], user_id(), moment(), false),
    )
    .await
    .expect("its own");
}

async fn an_issuer_is_replaced_whole(ports: AssertionIssuerStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let (one, two) = (
        a_client(ports, &tenant).await,
        a_client(ports, &tenant).await,
    );
    let issuer = an_issuer("Partner", &[&one], user_id(), moment(), false);
    store(ports, &tenant, &issuer).await.expect("stored");
    let mut changed_settings = settings(
        &[&two],
        SubjectRuleForm {
            kind: "workload_bindings".to_owned(),
            identity_provider_id: None,
            bindings: Some(vec![BindingForm {
                subject: "job".to_owned(),
                workload_id: UserId::generate().to_string(),
            }]),
        },
        true,
    );
    changed_settings.scopes = vec!["deployments:write".to_owned()];
    changed_settings.algorithms = None;
    let (changed, _) = issuer
        .replaced(&changed_settings, moment() + Duration::minutes(5))
        .expect("changed");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let locked = ports
        .issuers
        .get_for_update(uow.as_mut(), issuer.id())
        .await
        .expect("locked");
    assert_eq!(locked, Some(issuer.clone()));
    ports
        .issuers
        .replace(uow.as_mut(), &changed)
        .await
        .expect("replaced");
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .issuers
            .get(uow.as_mut(), issuer.id())
            .await
            .expect("get"),
        Some(changed)
    );
    // One the tenant does not name is not replaced.
    let stranger = an_issuer("Stranger", &[&one], user_id(), moment(), false);
    assert_eq!(
        ports
            .issuers
            .replace(uow.as_mut(), &stranger)
            .await
            .expect_err("not named")
            .code(),
        "oauth.assertion_issuer_not_found"
    );
}

async fn issuers_are_listed_newest_first_and_removed_with_their_tokens(
    ports: AssertionIssuerStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let older = an_issuer("Older", &[&client], user_id(), moment(), false);
    let newer = an_issuer(
        "Newer",
        &[&client],
        user_id(),
        moment() + Duration::hours(1),
        true,
    );
    for issuer in [&older, &newer] {
        store(ports, &tenant, issuer).await.expect("stored");
    }
    let person = UserId::generate();
    let later = moment() + Duration::days(1);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for (token, issuer) in [
        ("of-older", Some(&older)),
        ("of-newer", Some(&newer)),
        ("of-none", None),
    ] {
        let mut record =
            AccessTokenRecord::issued(token.to_owned(), client.id(), None, None, later)
                .for_principal(Some(person));
        if let Some(issuer) = issuer {
            record = record.for_assertion_of(issuer.id());
        }
        ports
            .access_tokens
            .record(uow.as_mut(), &record)
            .await
            .expect("recorded");
    }
    assert_eq!(
        ports.issuers.list(uow.as_mut()).await.expect("list"),
        vec![newer.clone(), older.clone()]
    );
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .access_tokens
            .find(uow.as_mut(), "of-older")
            .await
            .expect("find")
            .and_then(|record| record.assertion_issuer_id),
        Some(older.id())
    );
    assert!(
        ports
            .issuers
            .remove(uow.as_mut(), older.id())
            .await
            .expect("remove")
    );
    assert!(
        !ports
            .issuers
            .remove(uow.as_mut(), older.id())
            .await
            .expect("once")
    );
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports.issuers.list(uow.as_mut()).await.expect("list"),
        vec![newer]
    );
    assert_eq!(
        ports
            .issuers
            .find(uow.as_mut(), "Older")
            .await
            .expect("find"),
        None
    );
    // The records of its tokens went with it; the others stay.
    assert_eq!(
        ports
            .access_tokens
            .find(uow.as_mut(), "of-older")
            .await
            .expect("find"),
        None
    );
    for kept in ["of-newer", "of-none"] {
        assert!(
            ports
                .access_tokens
                .find(uow.as_mut(), kept)
                .await
                .expect("find")
                .is_some(),
            "{kept}"
        );
    }
}

async fn another_tenant_sees_no_issuer(ports: AssertionIssuerStorePorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &acme).await;
    let issuer = an_issuer("Acme's partner", &[&client], user_id(), moment(), false);
    store(ports, &acme, &issuer).await.expect("stored");
    let mut uow = ports.units_of_work.begin(&globex).await.expect("begin");
    assert_eq!(
        ports
            .issuers
            .get(uow.as_mut(), issuer.id())
            .await
            .expect("get"),
        None
    );
    assert_eq!(
        ports
            .issuers
            .get_for_update(uow.as_mut(), issuer.id())
            .await
            .expect("get"),
        None
    );
    assert_eq!(
        ports
            .issuers
            .find(uow.as_mut(), "Acme's partner")
            .await
            .expect("find"),
        None
    );
    assert!(
        ports
            .issuers
            .list(uow.as_mut())
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        !ports
            .issuers
            .remove(uow.as_mut(), issuer.id())
            .await
            .expect("remove")
    );
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&acme).await.expect("begin");
    assert_eq!(
        ports
            .issuers
            .get(uow.as_mut(), issuer.id())
            .await
            .expect("get"),
        Some(issuer),
        "still named where it belongs"
    );
}

/// Runs every rule a store of the assertions of the JWT bearer grant must
/// obey. Each case uses tenants of its own, so runs can share one
/// database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_jwt_bearer_assertion_contract(
    units: &dyn UnitOfWorkFactory,
    assertions: &dyn JwtBearerAssertionStore,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let until = moment() + Duration::minutes(6);
    let remember = |tenant: TenantContext, issuer: &'static str, jti: &'static str| async move {
        let mut uow = units.begin(&tenant).await.expect("begin");
        let first = assertions
            .remember(uow.as_mut(), issuer, jti, until)
            .await
            .expect("remember");
        uow.commit().await.expect("commit");
        first
    };
    assert!(remember(tenant.clone(), "https://ci.example.com", "one").await);
    assert!(
        !remember(tenant.clone(), "https://ci.example.com", "one").await,
        "used once"
    );
    // Per issuer, compared exactly, and per tenant.
    assert!(remember(tenant.clone(), "https://ci.example.com/", "one").await);
    assert!(remember(tenant.clone(), "https://ci.example.com", "One").await);
    assert!(remember(other.clone(), "https://ci.example.com", "one").await);
    assert!(!remember(other, "https://ci.example.com", "one").await);
}
