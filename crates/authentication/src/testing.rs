//! In-memory stores and the contracts every implementation of them passes.

use crate::api::{
    AttemptCounter, AttemptStore, AttemptSubject, AuthFlow, AuthTransaction, Authenticator,
    AuthenticatorTraits, EmailMethod, EmailSecretHash, EmailSignIn, EmailSignInStore, EmailUse,
    Factor, LockoutRules, RoutingQuestion, SignInRouting, StepInput, StepOutcome, TextMessageCode,
    TextMessageCodeHash, TextMessageCodeId, TextMessageCodeStore, TextMessagePurpose,
    TextMessageUse, TokenPurpose, TransactionId, TransactionStore, VerificationSecret,
    VerificationToken, VerificationTokenHash, VerificationTokenId, VerificationTokenStore,
};
use hodor_kernel::Digest;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use hodor_kernel::{RandomSource, UserId};
use hodor_session::api::ClientInfo;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use time::Duration;
use uuid::Uuid;

mod flows;
pub use flows::{FlowStorePorts, InMemoryFlows, NamedAdministrators, run_flow_contract};

/// A question the routing rules were asked, as [`StubRouting`] keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedRoute {
    /// The address given, or what was typed.
    pub address: Option<String>,
    /// The application of the sign-in.
    pub application: Option<Uuid>,
    /// Where the request came from.
    pub client_address: Option<String>,
}

/// Routing rules as a test sets them: Hodor's own ways refused for the
/// addresses of some domains, and for every sign-in of some applications.
/// Every question is kept, so that a test sees what a way in asked.
#[derive(Debug, Clone, Default)]
pub struct StubRouting {
    refused_domains: Arc<Mutex<BTreeSet<String>>>,
    refused_applications: Arc<Mutex<BTreeSet<Uuid>>>,
    asked: Arc<Mutex<Vec<AskedRoute>>>,
}

impl StubRouting {
    /// Refuses Hodor's own ways to every address of `domain`.
    pub fn refuse_domain(&self, domain: &str) {
        self.refused_domains
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(domain.to_lowercase());
    }

    /// Refuses Hodor's own ways to every sign-in of `application`.
    pub fn refuse_application(&self, application: Uuid) {
        self.refused_applications
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(application);
    }

    /// Every question asked so far, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<AskedRoute> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait::async_trait]
impl SignInRouting for StubRouting {
    async fn own_ways_allowed(
        &self,
        _tenant: &TenantContext,
        question: RoutingQuestion<'_>,
    ) -> Result<bool, DomainError> {
        self.asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(AskedRoute {
                address: question.address.map(str::to_owned),
                application: question.application,
                client_address: question.client_address.map(str::to_owned),
            });
        let domain = question
            .address
            .and_then(|address| address.trim().rsplit_once('@'))
            .map(|(_, domain)| domain.to_lowercase());
        let by_domain = domain.is_some_and(|domain| {
            self.refused_domains
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&domain)
        });
        let by_application = question.application.is_some_and(|application| {
            self.refused_applications
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&application)
        });
        Ok(!by_domain && !by_application)
    }
}

/// A stand-in second factor, until real ones exist: something the person
/// has, which only the people enrolled in it have the means for. It is
/// satisfied by the field `code` holding [`TestSecondFactor::CODE`].
#[derive(Debug, Clone, Default)]
pub struct TestSecondFactor {
    enrolled: Arc<Mutex<BTreeSet<UserId>>>,
    turned_off: Arc<std::sync::atomic::AtomicBool>,
}

impl TestSecondFactor {
    /// The kind flows name it by.
    pub const KIND: &'static str = "test-second-factor";
    /// The method recorded for a satisfied step.
    pub const METHOD: &'static str = "test-second-factor";
    /// The one code it accepts.
    pub const CODE: &'static str = "246810";

    /// Gives a person the means for this factor.
    ///
    /// # Panics
    ///
    /// Panics if the lock is poisoned.
    pub fn enroll(&self, user: UserId) {
        self.enrolled.lock().expect("enrolled").insert(user);
    }

    fn is_enrolled(&self, user: Option<UserId>) -> bool {
        user.is_some_and(|user| self.enrolled.lock().expect("enrolled").contains(&user))
    }

    /// Turns it off for every tenant, as a tenant turns a method off.
    pub fn turn_off(&self) {
        self.turned_off
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Authenticator for TestSecondFactor {
    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn traits(&self) -> AuthenticatorTraits {
        AuthenticatorTraits {
            identifies: false,
            factor: Some(Factor::Possession),
            second_factor: None,
            method: Some(Self::METHOD),
        }
    }

    async fn perform(
        &self,
        _tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &StepInput,
    ) -> Result<StepOutcome, DomainError> {
        let right = matches!(
            input,
            StepInput::External(external)
                if external.field("code").is_some_and(|code| code.expose() == Self::CODE)
        );
        Ok(if right && self.is_enrolled(transaction.candidate()) {
            StepOutcome::Proven
        } else {
            StepOutcome::Rejected
        })
    }

    async fn has_means(
        &self,
        _tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        Ok(self.is_enrolled(transaction.candidate()))
    }

    async fn offered(&self, _tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(!self.turned_off.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// A stand-in security key: like [`TestSecondFactor`], something the
/// person has, but one that resists phishing, as the WebAuthn step does. It
/// is satisfied by the field `code` holding [`TestSecurityKey::CODE`].
#[derive(Debug, Clone, Default)]
pub struct TestSecurityKey {
    enrolled: Arc<Mutex<BTreeSet<UserId>>>,
}

impl TestSecurityKey {
    /// The kind flows name it by, and the method recorded for it.
    pub const KIND: &'static str = "test-security-key";
    /// The one answer it accepts.
    pub const CODE: &'static str = "135790";

    /// Gives a person the means for this factor.
    ///
    /// # Panics
    ///
    /// Panics if the lock is poisoned.
    pub fn enroll(&self, user: UserId) {
        self.enrolled.lock().expect("enrolled").insert(user);
    }

    fn is_enrolled(&self, user: Option<UserId>) -> bool {
        user.is_some_and(|user| self.enrolled.lock().expect("enrolled").contains(&user))
    }
}

#[async_trait::async_trait]
impl Authenticator for TestSecurityKey {
    fn kind(&self) -> &'static str {
        Self::KIND
    }

    fn traits(&self) -> AuthenticatorTraits {
        AuthenticatorTraits {
            identifies: false,
            factor: Some(Factor::Possession),
            second_factor: None,
            method: Some(Self::KIND),
        }
    }

    fn resists_phishing(&self) -> bool {
        true
    }

    async fn perform(
        &self,
        _tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &StepInput,
    ) -> Result<StepOutcome, DomainError> {
        let right = matches!(
            input,
            StepInput::External(external)
                if external.field("code").is_some_and(|code| code.expose() == Self::CODE)
        );
        Ok(if right && self.is_enrolled(transaction.candidate()) {
            StepOutcome::Proven
        } else {
            StepOutcome::Rejected
        })
    }

    async fn has_means(
        &self,
        _tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        Ok(self.is_enrolled(transaction.candidate()))
    }
}

/// Attempt counters kept in memory. It does not serialize concurrent
/// access; tests that need that run against PostgreSQL.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAttempts {
    rows: Arc<Mutex<BTreeMap<(TenantId, AttemptSubject), AttemptCounter>>>,
}

impl InMemoryAttempts {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, AttemptSubject), AttemptCounter>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl AttemptStore for InMemoryAttempts {
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
        now: Timestamp,
    ) -> Result<AttemptCounter, DomainError> {
        Ok(self
            .rows()
            .entry((uow.tenant().tenant_id(), *subject))
            .or_insert_with(|| AttemptCounter::new(*subject, now))
            .clone())
    }

    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &AttemptCounter,
    ) -> Result<(), DomainError> {
        self.rows().insert(
            (uow.tenant().tenant_id(), *counter.subject()),
            counter.clone(),
        );
        Ok(())
    }

    async fn clear(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
    ) -> Result<(), DomainError> {
        self.rows().remove(&(uow.tenant().tenant_id(), *subject));
        Ok(())
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct AttemptPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub attempts: &'a dyn AttemptStore,
}

impl std::fmt::Debug for AttemptPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptPorts").finish_non_exhaustive()
    }
}

/// A fixed, whole-second moment, so that stored timestamps compare equal
/// after a round trip through any storage.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;
const RULES: LockoutRules = LockoutRules {
    max_failures: 3,
    window: Duration::minutes(15),
    first_lockout: Duration::minutes(1),
    longest_lockout: Duration::hours(1),
};

async fn lock(
    ports: &AttemptPorts<'_>,
    tenant: &TenantContext,
    subject: &AttemptSubject,
) -> AttemptCounter {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let counter = ports
        .attempts
        .lock(uow.as_mut(), subject, MOMENT)
        .await
        .expect("lock");
    uow.commit().await.expect("commit");
    counter
}

async fn count(
    ports: &AttemptPorts<'_>,
    tenant: &TenantContext,
    subject: &AttemptSubject,
) -> AttemptCounter {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let mut counter = ports
        .attempts
        .lock(uow.as_mut(), subject, MOMENT)
        .await
        .expect("lock");
    counter.count(&RULES, MOMENT);
    ports
        .attempts
        .save(uow.as_mut(), &counter)
        .await
        .expect("save");
    uow.commit().await.expect("commit");
    counter
}

/// Runs the whole contract of an attempt store. Each case uses a tenant of
/// its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_attempt_contract(ports: AttemptPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let identifier = AttemptSubject::Identifier([1; 32]);
    let address = AttemptSubject::Address([1; 32]);

    // A subject never seen before has an empty counter.
    let fresh = lock(&ports, &tenant, &identifier).await;
    assert_eq!(fresh, AttemptCounter::new(identifier, MOMENT));

    // What is saved is what is loaded next, lockout included.
    count(&ports, &tenant, &identifier).await;
    count(&ports, &tenant, &identifier).await;
    let locked = count(&ports, &tenant, &identifier).await;
    assert_eq!(locked.lockouts(), 1);
    assert_eq!(lock(&ports, &tenant, &identifier).await, locked);
    assert_eq!(
        locked.locked_until(MOMENT),
        Some(MOMENT + Duration::minutes(1))
    );

    // An identifier and an address with the same digest are different
    // subjects.
    assert_eq!(lock(&ports, &tenant, &address).await.failures(), 0);

    // Another tenant has its own counters.
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert_eq!(lock(&ports, &elsewhere, &identifier).await.lockouts(), 0);

    // Clearing forgets everything about one subject and nothing else.
    count(&ports, &tenant, &address).await;
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .attempts
        .clear(uow.as_mut(), &identifier)
        .await
        .expect("clear");
    uow.commit().await.expect("commit");
    assert_eq!(
        lock(&ports, &tenant, &identifier).await,
        AttemptCounter::new(identifier, MOMENT)
    );
    assert_eq!(lock(&ports, &tenant, &address).await.failures(), 1);
}

/// Sign-ins in progress kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTransactions {
    rows: Arc<Mutex<BTreeMap<(TenantId, TransactionId), AuthTransaction>>>,
    /// The host each was begun at.
    hosts: hodor_kernel::tenant::testing::RowHosts<(TenantId, TransactionId)>,
}

impl InMemoryTransactions {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, TransactionId), AuthTransaction>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn next_version(transaction: &AuthTransaction) -> AuthTransaction {
    let mut state = transaction.snapshot().clone();
    state.version += 1;
    AuthTransaction::from_snapshot(state)
}

#[async_trait::async_trait]
impl TransactionStore for InMemoryTransactions {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), transaction.id());
        self.rows().insert(key, transaction.clone());
        self.hosts.record(key, uow.tenant());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TransactionId,
    ) -> Result<Option<AuthTransaction>, DomainError> {
        let key = (uow.tenant().tenant_id(), id);
        let same_host = self.hosts.same(&key, uow.tenant());
        Ok(self.rows().get(&key).filter(|_| same_host).cloned())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), transaction.id());
        let mut rows = self.rows();
        let stored = rows.get(&key).ok_or_else(|| {
            DomainError::not_found(
                "authentication.transaction_not_found",
                "this sign-in does not exist; start again",
            )
        })?;
        if stored.snapshot().version != transaction.snapshot().version {
            return Err(DomainError::conflict(
                "authentication.transaction_modified_concurrently",
                "this sign-in was advanced by another request",
            ));
        }
        rows.insert(key, next_version(transaction));
        Ok(())
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct TransactionPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub transactions: &'a dyn TransactionStore,
}

impl std::fmt::Debug for TransactionPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionPorts").finish_non_exhaustive()
    }
}

async fn stored(
    ports: &TransactionPorts<'_>,
    tenant: &TenantContext,
    id: TransactionId,
) -> Option<AuthTransaction> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.transactions.get(uow.as_mut(), id).await.expect("get")
}

async fn update(
    ports: &TransactionPorts<'_>,
    tenant: &TenantContext,
    transaction: &AuthTransaction,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await?;
    ports.transactions.update(uow.as_mut(), transaction).await?;
    uow.commit().await
}

/// Runs the whole contract of a transaction store. Each run uses tenants
/// of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_transaction_contract(ports: TransactionPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let flow = AuthFlow::built_in();
    let client = ClientInfo {
        address: Some("203.0.113.9".to_owned()),
        description: Some("Example Browser 1.0".to_owned()),
    };
    let transaction = AuthTransaction::start(&flow, client, [9; 32], MOMENT);

    // A stored transaction is loaded unchanged, within its tenant only.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .transactions
        .insert(uow.as_mut(), &transaction)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    assert_eq!(
        stored(&ports, &tenant, transaction.id()).await,
        Some(transaction.clone())
    );
    assert_eq!(stored(&ports, &elsewhere, transaction.id()).await, None);
    assert_eq!(
        stored(&ports, &tenant, TransactionId::generate()).await,
        None
    );

    // Begun at a tenant's host, it is found there only, and the other way
    // round.
    let at_host = tenant.clone().at_host(Some("login.example.com".to_owned()));
    let on_host = AuthTransaction::start(
        &flow,
        transaction.snapshot().client.clone(),
        [6; 32],
        MOMENT,
    );
    let mut uow = ports.units_of_work.begin(&at_host).await.expect("begin");
    ports
        .transactions
        .insert(uow.as_mut(), &on_host)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    assert_eq!(
        stored(&ports, &at_host, on_host.id()).await,
        Some(on_host.clone())
    );
    assert_eq!(stored(&ports, &tenant, on_host.id()).await, None);
    assert_eq!(stored(&ports, &at_host, transaction.id()).await, None);

    // The application a sign-in is made for is stored with it; one made
    // without stays without.
    let application = Uuid::now_v7();
    let for_application = AuthTransaction::start(
        &flow,
        transaction.snapshot().client.clone(),
        [7; 32],
        MOMENT,
    )
    .for_application(Some(application));
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .transactions
        .insert(uow.as_mut(), &for_application)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    let reloaded = stored(&ports, &tenant, for_application.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.application(), Some(application));
    assert_eq!(reloaded, for_application);
    assert_eq!(
        stored(&ports, &tenant, transaction.id())
            .await
            .expect("exists")
            .application(),
        None
    );

    // Waiting for a new password is stored, and so is its end.
    let mut waiting = AuthTransaction::start(
        &flow,
        transaction.snapshot().client.clone(),
        [8; 32],
        MOMENT,
    );
    waiting.record_new_password_required();
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .transactions
        .insert(uow.as_mut(), &waiting)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    let reloaded = stored(&ports, &tenant, waiting.id()).await.expect("exists");
    assert!(reloaded.snapshot().new_password_required);
    let mut chosen = reloaded.clone();
    chosen.record_new_password_chosen();
    update(&ports, &tenant, &chosen).await.expect("update");
    let reloaded = stored(&ports, &tenant, waiting.id()).await.expect("exists");
    assert!(!reloaded.snapshot().new_password_required);

    // Progress is stored, and raises the version.
    let mut advanced = transaction.clone();
    advanced.record_identified(Some(hodor_kernel::UserId::generate()), [5; 32]);
    advanced.record_rejection();
    update(&ports, &tenant, &advanced).await.expect("update");
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.snapshot().version, 1);
    assert_eq!(reloaded.snapshot().current_step, 1);
    assert_eq!(reloaded.snapshot().candidate, advanced.snapshot().candidate);
    assert_eq!(reloaded.snapshot().identifier_key, Some([5; 32]));
    assert_eq!(reloaded.snapshot().rejections, 1);
    assert!(reloaded.snapshot().identified);
    assert!(reloaded.is_bound_to(&[9; 32]), "the binding is stored");

    // A challenge is stored, and its removal too.
    let mut challenged = reloaded.clone();
    challenged.record_challenge([6; 32]);
    update(&ports, &tenant, &challenged).await.expect("update");
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.challenge(), Some(&[6; 32]));
    let mut answered = reloaded.clone();
    answered.record_rejection();
    update(&ports, &tenant, &answered).await.expect("update");
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.challenge(), None);
    assert_eq!(reloaded.snapshot().version, 3);

    // What the enrollment step began is stored, in place of what it began
    // before, and is kept through a rejection.
    let mut enrolling = reloaded.clone();
    enrolling.record_enrollment(crate::api::BegunEnrollment::AuthenticatorApplication(
        hodor_credential::api::TotpId::generate(),
    ));
    let begun = crate::api::BegunEnrollment::Passkey(
        hodor_credential::api::WebAuthnRegistrationId::generate(),
    );
    enrolling.record_enrollment(begun);
    update(&ports, &tenant, &enrolling).await.expect("update");
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.begun_enrollment(), Some(begun));
    let mut mistyped = reloaded.clone();
    mistyped.record_rejection();
    update(&ports, &tenant, &mistyped).await.expect("update");
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(reloaded.begun_enrollment(), Some(begun));
    for other in [
        crate::api::BegunEnrollment::SecurityKey(
            hodor_credential::api::WebAuthnRegistrationId::generate(),
        ),
        crate::api::BegunEnrollment::AuthenticatorApplication(
            hodor_credential::api::TotpId::generate(),
        ),
    ] {
        let mut replaced = stored(&ports, &tenant, transaction.id())
            .await
            .expect("exists");
        replaced.record_enrollment(other);
        update(&ports, &tenant, &replaced).await.expect("update");
        assert_eq!(
            stored(&ports, &tenant, transaction.id())
                .await
                .expect("exists")
                .begun_enrollment(),
            Some(other)
        );
    }
    let reloaded = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");

    // Of two requests working from the same version, the second is
    // refused. This is what makes completion happen once.
    let (mut first, mut second) = (reloaded.clone(), reloaded.clone());
    first.record_satisfied(Some("password"));
    second.record_satisfied(Some("password"));
    first.complete(&flow, MOMENT).expect("complete");
    second.complete(&flow, MOMENT).expect("complete");
    update(&ports, &tenant, &first).await.expect("first");
    let error = update(&ports, &tenant, &second).await.expect_err("second");
    assert_eq!(
        error.code(),
        "authentication.transaction_modified_concurrently"
    );
    let ended = stored(&ports, &tenant, transaction.id())
        .await
        .expect("exists");
    assert_eq!(ended.snapshot().satisfied_methods, ["password"]);
    assert_eq!(ended.snapshot().status, first.snapshot().status);
    assert_eq!(
        ended.begun_enrollment(),
        None,
        "a satisfied step empties what it began"
    );

    // A transaction cannot be updated from another tenant.
    let error = update(&ports, &elsewhere, &ended)
        .await
        .expect_err("cross-tenant");
    assert_eq!(error.code(), "authentication.transaction_not_found");

    // A step-up keeps what it carries, what it demands and the session it
    // raises, through its updates.
    let step_up = AuthTransaction::start_step_up(
        &flow,
        ClientInfo::default(),
        [8; 32],
        MOMENT,
        hodor_session::api::SessionId::generate(),
        hodor_kernel::UserId::generate(),
        [6; 32],
        vec!["password".to_owned()],
        2,
        Some(hodor_session::api::Assurance::PhishingResistant),
    );
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .transactions
        .insert(uow.as_mut(), &step_up)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    assert_eq!(
        stored(&ports, &tenant, step_up.id()).await,
        Some(step_up.clone())
    );
    let mut raised = step_up.clone();
    raised.record_satisfied(Some("webauthn"));
    update(&ports, &tenant, &raised).await.expect("update");
    let reloaded = stored(&ports, &tenant, step_up.id()).await.expect("exists");
    assert_eq!(reloaded.snapshot().carried_methods, ["password"]);
    assert_eq!(reloaded.snapshot().satisfied_methods, ["webauthn"]);
    assert_eq!(
        reloaded.snapshot().demanded,
        Some(hodor_session::api::Assurance::PhishingResistant)
    );
    assert_eq!(
        reloaded.snapshot().raised_session,
        step_up.snapshot().raised_session
    );
}

/// Verification tokens kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryVerificationTokens {
    rows: Arc<Mutex<BTreeMap<(TenantId, VerificationTokenId), VerificationToken>>>,
}

impl InMemoryVerificationTokens {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, VerificationTokenId), VerificationToken>>
    {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl VerificationTokenStore for InMemoryVerificationTokens {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        token: &VerificationToken,
    ) -> Result<(), DomainError> {
        self.rows()
            .insert((uow.tenant().tenant_id(), token.id()), token.clone());
        Ok(())
    }

    async fn replace_earlier(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        email: &str,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        for ((owner, _), token) in self.rows().iter_mut() {
            let state = token.snapshot();
            if *owner == tenant
                && state.purpose == purpose
                && state.email == email
                && state.used_at.is_none()
                && state.replaced_at.is_none()
            {
                token.mark_replaced(now);
            }
        }
        Ok(())
    }

    async fn replace_earlier_of_user(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        user: UserId,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        for ((owner, _), token) in self.rows().iter_mut() {
            let state = token.snapshot();
            if *owner == tenant
                && state.purpose == purpose
                && state.user_id == Some(user)
                && state.used_at.is_none()
                && state.replaced_at.is_none()
            {
                token.mark_replaced(now);
            }
        }
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), token)| {
                *owner == tenant
                    && token.snapshot().purpose == purpose
                    && &token.snapshot().token_hash == hash
            })
            .map(|(_, token)| token.clone()))
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
        now: Timestamp,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let found = rows.iter_mut().find(|((owner, _), token)| {
            *owner == tenant
                && token.snapshot().purpose == purpose
                && &token.snapshot().token_hash == hash
                && token.is_good_at(now)
        });
        Ok(found.map(|(_, token)| {
            token.mark_used(now);
            token.clone()
        }))
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct VerificationTokenPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub tokens: &'a dyn VerificationTokenStore,
}

impl std::fmt::Debug for VerificationTokenPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerificationTokenPorts")
            .finish_non_exhaustive()
    }
}

/// A random source for the contract whose every call gives different
/// bytes, so that every token made with it is different.
struct ContractRandom;

impl RandomSource for ContractRandom {
    fn fill(&self, buffer: &mut [u8]) {
        let unique = VerificationTokenId::generate().as_uuid();
        for (byte, source) in buffer
            .iter_mut()
            .zip(unique.as_bytes().iter().rev().cycle())
        {
            *byte = *source;
        }
    }
}

fn issue(
    purpose: TokenPurpose,
    email: &str,
    user_id: Option<UserId>,
) -> (VerificationToken, VerificationSecret) {
    VerificationToken::issue(
        purpose,
        email,
        user_id,
        "pt-BR",
        MOMENT,
        &ContractRandom,
        &FakeDigest,
    )
}

fn hash_of(secret: &VerificationSecret) -> VerificationTokenHash {
    VerificationTokenHash::of_presented(secret.expose(), &FakeDigest).expect("well formed")
}

async fn store_token(
    ports: &VerificationTokenPorts<'_>,
    tenant: &TenantContext,
    token: &VerificationToken,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .tokens
        .insert(uow.as_mut(), token)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
}

async fn find_token(
    ports: &VerificationTokenPorts<'_>,
    tenant: &TenantContext,
    secret: &VerificationSecret,
    purpose: TokenPurpose,
) -> Option<VerificationToken> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .tokens
        .find(uow.as_mut(), &hash_of(secret), purpose)
        .await
        .expect("find")
}

async fn use_token(
    ports: &VerificationTokenPorts<'_>,
    tenant: &TenantContext,
    secret: &VerificationSecret,
    purpose: TokenPurpose,
    now: Timestamp,
) -> Option<VerificationToken> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let used = ports
        .tokens
        .use_up(uow.as_mut(), &hash_of(secret), purpose, now)
        .await
        .expect("use up");
    uow.commit().await.expect("commit");
    used
}

/// Runs the whole contract of a verification token store. Each run uses
/// tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_verification_token_contract(ports: VerificationTokenPorts<'_>) {
    use TokenPurpose::{EmailChange, PasswordRecovery, Registration};
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let soon = MOMENT + Duration::minutes(5);

    // A stored token is loaded unchanged, by its own tenant and purpose only.
    let user = UserId::generate();
    let (recovery, recovery_secret) = issue(PasswordRecovery, "ana@example.com", Some(user));
    store_token(&ports, &tenant, &recovery).await;
    assert_eq!(
        find_token(&ports, &tenant, &recovery_secret, PasswordRecovery).await,
        Some(recovery.clone())
    );
    assert_eq!(
        find_token(&ports, &tenant, &recovery_secret, Registration).await,
        None
    );
    assert_eq!(
        find_token(&ports, &elsewhere, &recovery_secret, PasswordRecovery).await,
        None
    );

    // It cannot be used up by another tenant or for another purpose.
    assert_eq!(
        use_token(&ports, &elsewhere, &recovery_secret, PasswordRecovery, soon).await,
        None
    );
    assert_eq!(
        use_token(&ports, &tenant, &recovery_secret, Registration, soon).await,
        None
    );

    // It is used up once, and the use is remembered.
    let used = use_token(&ports, &tenant, &recovery_secret, PasswordRecovery, soon)
        .await
        .expect("good");
    assert_eq!(used.snapshot().user_id, Some(user));
    assert_eq!(used.snapshot().used_at, Some(soon));
    assert_eq!(
        use_token(&ports, &tenant, &recovery_secret, PasswordRecovery, soon).await,
        None
    );
    let stored = find_token(&ports, &tenant, &recovery_secret, PasswordRecovery)
        .await
        .expect("still stored");
    assert_eq!(stored.snapshot().used_at, Some(soon));

    // An expired token cannot be used up, and stays unused.
    let (expiring, expiring_secret) = issue(Registration, "bia@example.com", None);
    store_token(&ports, &tenant, &expiring).await;
    let too_late = MOMENT + Registration.lifetime();
    assert_eq!(
        use_token(&ports, &tenant, &expiring_secret, Registration, too_late).await,
        None
    );
    assert!(
        use_token(
            &ports,
            &tenant,
            &expiring_secret,
            Registration,
            too_late - Duration::seconds(1)
        )
        .await
        .is_some()
    );

    // Replacing touches only unused tokens of the same purpose and address,
    // in the same tenant.
    let (first, first_secret) = issue(Registration, "caio@example.com", None);
    let (other_address, other_address_secret) = issue(Registration, "dora@example.com", None);
    let (other_purpose, other_purpose_secret) =
        issue(PasswordRecovery, "caio@example.com", Some(user));
    let (other_tenant, other_tenant_secret) = issue(Registration, "caio@example.com", None);
    for token in [&first, &other_address, &other_purpose] {
        store_token(&ports, &tenant, token).await;
    }
    store_token(&ports, &elsewhere, &other_tenant).await;

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .tokens
        .replace_earlier(uow.as_mut(), Registration, "caio@example.com", soon)
        .await
        .expect("replace");
    uow.commit().await.expect("commit");

    let replaced = find_token(&ports, &tenant, &first_secret, Registration)
        .await
        .expect("still stored");
    assert_eq!(replaced.snapshot().replaced_at, Some(soon));
    assert_eq!(
        use_token(&ports, &tenant, &first_secret, Registration, soon).await,
        None
    );
    assert!(
        use_token(&ports, &tenant, &other_address_secret, Registration, soon)
            .await
            .is_some()
    );
    assert!(
        use_token(
            &ports,
            &tenant,
            &other_purpose_secret,
            PasswordRecovery,
            soon
        )
        .await
        .is_some()
    );
    assert!(
        use_token(&ports, &elsewhere, &other_tenant_secret, Registration, soon)
            .await
            .is_some()
    );

    // A token made after the replacement is good.
    let (second, second_secret) = issue(Registration, "caio@example.com", None);
    store_token(&ports, &tenant, &second).await;
    assert!(
        use_token(&ports, &tenant, &second_secret, Registration, soon)
            .await
            .is_some()
    );

    // Replacing the tokens of a user touches only that user's unused
    // tokens of the purpose, whatever their address, in the same tenant.
    let person = UserId::generate();
    let someone_else = UserId::generate();
    let (to_one, to_one_secret) = issue(EmailChange, "eva@example.com", Some(person));
    let (to_another, to_another_secret) = issue(EmailChange, "eva@example.org", Some(person));
    let (of_another, of_another_secret) = issue(EmailChange, "eva@example.com", Some(someone_else));
    let (recovering, recovering_secret) = issue(PasswordRecovery, "eva@example.net", Some(person));
    let (abroad, abroad_secret) = issue(EmailChange, "eva@example.com", Some(person));
    for token in [&to_one, &to_another, &of_another, &recovering] {
        store_token(&ports, &tenant, token).await;
    }
    store_token(&ports, &elsewhere, &abroad).await;

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .tokens
        .replace_earlier_of_user(uow.as_mut(), EmailChange, person, soon)
        .await
        .expect("replace");
    uow.commit().await.expect("commit");

    for secret in [&to_one_secret, &to_another_secret] {
        assert_eq!(
            use_token(&ports, &tenant, secret, EmailChange, soon).await,
            None
        );
    }
    assert!(
        use_token(&ports, &tenant, &of_another_secret, EmailChange, soon)
            .await
            .is_some()
    );
    assert!(
        use_token(&ports, &tenant, &recovering_secret, PasswordRecovery, soon)
            .await
            .is_some()
    );
    assert!(
        use_token(&ports, &elsewhere, &abroad_secret, EmailChange, soon)
            .await
            .is_some()
    );
}

/// What was sent to sign in by email, kept in memory. One lock serves
/// every call, so using up is atomic here as it is on PostgreSQL.
#[derive(Debug, Clone, Default)]
pub struct InMemoryEmailSignIns {
    rows: Arc<Mutex<BTreeMap<(TenantId, TransactionId), EmailSignIn>>>,
}

impl InMemoryEmailSignIns {
    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, TransactionId), EmailSignIn>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many sign-ins of every tenant have something sent for them.
    #[must_use]
    pub fn count(&self) -> usize {
        self.rows().len()
    }
}

#[async_trait::async_trait]
impl EmailSignInStore for InMemoryEmailSignIns {
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        sent: &EmailSignIn,
    ) -> Result<(), DomainError> {
        self.rows().insert(
            (uow.tenant().tenant_id(), sent.snapshot().transaction_id),
            sent.clone(),
        );
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<EmailSignIn>, DomainError> {
        Ok(self
            .rows()
            .get(&(uow.tenant().tenant_id(), transaction))
            .cloned())
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        method: EmailMethod,
        presented: &EmailSecretHash,
        now: Timestamp,
    ) -> Result<EmailUse, DomainError> {
        let mut rows = self.rows();
        let Some(sent) = rows.get_mut(&(uow.tenant().tenant_id(), transaction)) else {
            return Ok(EmailUse::Refused);
        };
        if sent.accepts(method, presented, now) {
            sent.mark_used(now);
            let user = sent.snapshot().user_id.ok_or_else(|| {
                DomainError::internal("authentication.stored_data_invalid", "unreachable")
            })?;
            return Ok(EmailUse::Accepted(user));
        }
        let state = sent.snapshot();
        Ok(
            if state.used_at.is_some() && state.method == method && &state.secret_hash == presented
            {
                EmailUse::AlreadyUsed
            } else {
                EmailUse::Refused
            },
        )
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct EmailSignInPortsUnderTest<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub sent: &'a dyn EmailSignInStore,
}

impl std::fmt::Debug for EmailSignInPortsUnderTest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailSignInPortsUnderTest")
            .finish_non_exhaustive()
    }
}

fn sent_for(
    transaction: &AuthTransaction,
    method: EmailMethod,
    user: Option<UserId>,
) -> (EmailSignIn, EmailSecretHash) {
    let (sent, secret) = EmailSignIn::issue(
        transaction,
        method,
        [4; 32],
        user,
        MOMENT,
        &ContractRandom,
        &FakeDigest,
    );
    let hash =
        EmailSecretHash::of_presented(method, secret.expose(), &FakeDigest).expect("well formed");
    (sent, hash)
}

async fn replace_sent(
    ports: &EmailSignInPortsUnderTest<'_>,
    tenant: &TenantContext,
    sent: &EmailSignIn,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .sent
        .replace(uow.as_mut(), sent)
        .await
        .expect("replace");
    uow.commit().await.expect("commit");
}

async fn sent_of(
    ports: &EmailSignInPortsUnderTest<'_>,
    tenant: &TenantContext,
    transaction: TransactionId,
) -> Option<EmailSignIn> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .sent
        .get(uow.as_mut(), transaction)
        .await
        .expect("get")
}

async fn use_sent(
    ports: &EmailSignInPortsUnderTest<'_>,
    tenant: &TenantContext,
    transaction: TransactionId,
    method: EmailMethod,
    hash: &EmailSecretHash,
    now: Timestamp,
) -> EmailUse {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let used = ports
        .sent
        .use_up(uow.as_mut(), transaction, method, hash, now)
        .await
        .expect("use up");
    uow.commit().await.expect("commit");
    used
}

/// Runs the whole contract of a store of what is sent to sign in by
/// email. Each run uses tenants of its own, so runs can share one
/// database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_email_sign_in_contract(ports: EmailSignInPortsUnderTest<'_>) {
    use EmailMethod::{Code, Link};
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let flow = AuthFlow::built_in();
    let transaction = AuthTransaction::start(&flow, ClientInfo::default(), [9; 32], MOMENT);
    let soon = MOMENT + Duration::minutes(1);
    let user = UserId::generate();

    // What is stored is loaded unchanged, within its tenant only.
    let (code, code_hash) = sent_for(&transaction, Code, Some(user));
    replace_sent(&ports, &tenant, &code).await;
    assert_eq!(
        sent_of(&ports, &tenant, transaction.id()).await,
        Some(code.clone())
    );
    assert_eq!(sent_of(&ports, &elsewhere, transaction.id()).await, None);
    assert_eq!(
        sent_of(&ports, &tenant, TransactionId::generate()).await,
        None
    );

    // Another tenant, another sign-in, the other method or another secret
    // use nothing up.
    assert_eq!(
        use_sent(&ports, &elsewhere, transaction.id(), Code, &code_hash, soon).await,
        EmailUse::Refused
    );
    assert_eq!(
        use_sent(
            &ports,
            &tenant,
            TransactionId::generate(),
            Code,
            &code_hash,
            soon
        )
        .await,
        EmailUse::Refused
    );
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Link, &code_hash, soon).await,
        EmailUse::Refused
    );
    let (_, other_hash) = sent_for(&transaction, Code, Some(user));
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Code, &other_hash, soon).await,
        EmailUse::Refused
    );
    assert_eq!(
        sent_of(&ports, &tenant, transaction.id())
            .await
            .expect("kept")
            .snapshot()
            .used_at,
        None,
        "a wrong secret does not spend the right one"
    );

    // It is used up once; the same secret again is known to be used.
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Code, &code_hash, soon).await,
        EmailUse::Accepted(user)
    );
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Code, &code_hash, soon).await,
        EmailUse::AlreadyUsed
    );
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Code, &other_hash, soon).await,
        EmailUse::Refused
    );
    assert_eq!(
        sent_of(&ports, &tenant, transaction.id())
            .await
            .expect("kept")
            .snapshot()
            .used_at,
        Some(soon)
    );

    // Asking again replaces what was sent, used or not: only the newest
    // is good.
    let (link, link_hash) = sent_for(&transaction, Link, Some(user));
    replace_sent(&ports, &tenant, &link).await;
    assert_eq!(
        sent_of(&ports, &tenant, transaction.id()).await,
        Some(link.clone())
    );
    let (newer, newer_hash) = sent_for(&transaction, Link, Some(user));
    replace_sent(&ports, &tenant, &newer).await;
    assert_eq!(
        use_sent(&ports, &tenant, transaction.id(), Link, &link_hash, soon).await,
        EmailUse::Refused
    );

    // An expired one is not used up, and stays unused.
    let too_late = newer.snapshot().expires_at;
    assert_eq!(
        use_sent(
            &ports,
            &tenant,
            transaction.id(),
            Link,
            &newer_hash,
            too_late
        )
        .await,
        EmailUse::Refused
    );
    assert_eq!(
        use_sent(
            &ports,
            &tenant,
            transaction.id(),
            Link,
            &newer_hash,
            too_late - Duration::seconds(1)
        )
        .await,
        EmailUse::Accepted(user)
    );

    // One sent to nobody is never used up, even with its own secret.
    let nobodys_sign_in = AuthTransaction::start(&flow, ClientInfo::default(), [8; 32], MOMENT);
    let (nobodys, nobodys_hash) = sent_for(&nobodys_sign_in, Code, None);
    replace_sent(&ports, &tenant, &nobodys).await;
    assert_eq!(
        sent_of(&ports, &tenant, nobodys_sign_in.id()).await,
        Some(nobodys.clone())
    );
    assert_eq!(
        use_sent(
            &ports,
            &tenant,
            nobodys_sign_in.id(),
            Code,
            &nobodys_hash,
            soon
        )
        .await,
        EmailUse::Refused
    );

    // The same sign-in identifier in another tenant is a row of its own.
    let (theirs, theirs_hash) = sent_for(&transaction, Code, Some(user));
    replace_sent(&ports, &elsewhere, &theirs).await;
    assert_eq!(
        use_sent(
            &ports,
            &elsewhere,
            transaction.id(),
            Code,
            &theirs_hash,
            soon
        )
        .await,
        EmailUse::Accepted(user)
    );
    assert_eq!(
        sent_of(&ports, &tenant, transaction.id())
            .await
            .expect("kept")
            .snapshot()
            .method,
        Link,
        "the first tenant's row is untouched"
    );
}

/// The codes by text message, kept in memory. One lock serves every call,
/// so using up is atomic here as it is on PostgreSQL.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTextMessageCodes {
    rows: Arc<Mutex<BTreeMap<(TenantId, TextMessageCodeId), TextMessageCode>>>,
}

impl InMemoryTextMessageCodes {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, TextMessageCodeId), TextMessageCode>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every code kept, of every tenant.
    #[must_use]
    pub fn all(&self) -> Vec<TextMessageCode> {
        self.rows().values().cloned().collect()
    }
}

fn same_place(kept: &TextMessageCode, code: &TextMessageCode) -> bool {
    let (kept, code) = (kept.snapshot(), code.snapshot());
    match code.transaction_id {
        Some(transaction) => kept.transaction_id == Some(transaction),
        None => {
            kept.purpose == TextMessagePurpose::PhoneVerification
                && code.purpose == TextMessagePurpose::PhoneVerification
                && kept.user_id == code.user_id
        }
    }
}

#[async_trait::async_trait]
impl TextMessageCodeStore for InMemoryTextMessageCodes {
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        code: &TextMessageCode,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        rows.retain(|(owner, _), kept| *owner != tenant || !same_place(kept, code));
        rows.insert((tenant, code.snapshot().id), code.clone());
        Ok(())
    }

    async fn of_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<TextMessageCode>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), code)| {
                *owner == tenant && code.snapshot().transaction_id == Some(transaction)
            })
            .map(|(_, code)| code.clone()))
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        purpose: TextMessagePurpose,
        presented: &TextMessageCodeHash,
        now: Timestamp,
    ) -> Result<TextMessageUse, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let Some(code) = rows.iter_mut().find_map(|((owner, _), code)| {
            (*owner == tenant && code.snapshot().transaction_id == Some(transaction))
                .then_some(code)
        }) else {
            return Ok(TextMessageUse::Refused);
        };
        if code.accepts(purpose, presented, now) {
            code.mark_used(now);
            let user = code.snapshot().user_id.ok_or_else(|| {
                DomainError::internal("authentication.stored_data_invalid", "unreachable")
            })?;
            return Ok(TextMessageUse::Accepted(user));
        }
        let state = code.snapshot();
        Ok(
            if state.used_at.is_some()
                && state.purpose == purpose
                && state.code_hash.matches(presented)
            {
                TextMessageUse::AlreadyUsed
            } else {
                TextMessageUse::Refused
            },
        )
    }

    async fn verification(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Option<TextMessageCode>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), code)| {
                *owner == tenant
                    && code.snapshot().purpose == TextMessagePurpose::PhoneVerification
                    && code.snapshot().user_id == Some(user)
            })
            .map(|(_, code)| code.clone()))
    }

    async fn reject_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
    ) -> Result<Option<u8>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self.rows().get_mut(&(tenant, id)).map(|code| {
            code.record_rejection();
            code.snapshot().rejections
        }))
    }

    async fn use_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(match self.rows().get_mut(&(tenant, id)) {
            Some(code) if code.waits_at(now) => {
                code.mark_used(now);
                true
            }
            _ => false,
        })
    }

    async fn drop_verifications_of_number(
        &self,
        uow: &mut dyn UnitOfWork,
        number_key: [u8; 32],
        holder: UserId,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        self.rows().retain(|(owner, _), code| {
            let state = code.snapshot();
            *owner != tenant
                || state.purpose != TextMessagePurpose::PhoneVerification
                || state.number_key != number_key
                || state.user_id == Some(holder)
        });
        Ok(())
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct TextMessageCodePortsUnderTest<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub codes: &'a dyn TextMessageCodeStore,
}

impl std::fmt::Debug for TextMessageCodePortsUnderTest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextMessageCodePortsUnderTest")
            .finish_non_exhaustive()
    }
}

fn code_for(
    transaction: &AuthTransaction,
    purpose: TextMessagePurpose,
    user: Option<UserId>,
) -> (TextMessageCode, TextMessageCodeHash) {
    let (code, sent) = TextMessageCode::issue_for_sign_in(
        transaction,
        purpose,
        [5; 32],
        user,
        MOMENT,
        &ContractRandom,
        &FakeDigest,
    );
    let hash = TextMessageCodeHash::of_presented(&sent, &FakeDigest).expect("six digits");
    (code, hash)
}

fn verification_for(user: UserId, number: &str) -> (TextMessageCode, TextMessageCodeHash) {
    let key = FakeDigest.sha256(format!("phone:{number}").as_bytes());
    let (code, sent) = TextMessageCode::issue_for_verification(
        user,
        number,
        key,
        MOMENT,
        &ContractRandom,
        &FakeDigest,
    );
    let hash = TextMessageCodeHash::of_presented(&sent, &FakeDigest).expect("six digits");
    (code, hash)
}

/// Runs the whole contract of a store of codes by text message. Each run
/// uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_text_message_code_contract(ports: TextMessageCodePortsUnderTest<'_>) {
    use TextMessagePurpose::{SecondFactor, SignIn};
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let flow = AuthFlow::built_in();
    let transaction = AuthTransaction::start(&flow, ClientInfo::default(), [9; 32], MOMENT);
    let soon = MOMENT + Duration::minutes(1);
    let user = UserId::generate();
    let codes = ports.codes;
    let begin = |tenant: TenantContext| async move {
        ports.units_of_work.begin(&tenant).await.expect("begin")
    };

    // What is stored is loaded unchanged, within its tenant only.
    let (code, hash) = code_for(&transaction, SignIn, Some(user));
    let mut uow = begin(tenant.clone()).await;
    codes.replace(uow.as_mut(), &code).await.expect("replace");
    uow.commit().await.expect("commit");
    let mut uow = begin(tenant.clone()).await;
    assert_eq!(
        codes
            .of_sign_in(uow.as_mut(), transaction.id())
            .await
            .expect("load"),
        Some(code.clone())
    );
    let mut other = begin(elsewhere.clone()).await;
    assert_eq!(
        codes
            .of_sign_in(other.as_mut(), transaction.id())
            .await
            .expect("load"),
        None
    );
    assert_eq!(
        codes
            .use_up(other.as_mut(), transaction.id(), SignIn, &hash, soon)
            .await
            .expect("use"),
        TextMessageUse::Refused
    );
    drop(other);

    // The other purpose or a wrong code use nothing up; the right code is
    // used once.
    assert_eq!(
        codes
            .use_up(uow.as_mut(), transaction.id(), SecondFactor, &hash, soon)
            .await
            .expect("use"),
        TextMessageUse::Refused
    );
    let (_, wrong) = code_for(&transaction, SignIn, Some(user));
    assert_eq!(
        codes
            .use_up(uow.as_mut(), transaction.id(), SignIn, &wrong, soon)
            .await
            .expect("use"),
        TextMessageUse::Refused
    );
    assert_eq!(
        codes
            .use_up(uow.as_mut(), transaction.id(), SignIn, &hash, soon)
            .await
            .expect("use"),
        TextMessageUse::Accepted(user)
    );
    assert_eq!(
        codes
            .use_up(uow.as_mut(), transaction.id(), SignIn, &hash, soon)
            .await
            .expect("use"),
        TextMessageUse::AlreadyUsed
    );
    uow.commit().await.expect("commit");

    // Asking again replaces the code of the sign-in; a code for nobody or
    // an expired one is never used up.
    let (newer, newer_hash) = code_for(&transaction, SecondFactor, None);
    let mut uow = begin(tenant.clone()).await;
    codes.replace(uow.as_mut(), &newer).await.expect("replace");
    assert_eq!(
        codes
            .of_sign_in(uow.as_mut(), transaction.id())
            .await
            .expect("load"),
        Some(newer.clone())
    );
    assert_eq!(
        codes
            .use_up(
                uow.as_mut(),
                transaction.id(),
                SecondFactor,
                &newer_hash,
                soon
            )
            .await
            .expect("use"),
        TextMessageUse::Refused
    );
    let (latest, latest_hash) = code_for(&transaction, SecondFactor, Some(user));
    codes.replace(uow.as_mut(), &latest).await.expect("replace");
    let too_late = latest.snapshot().expires_at;
    assert_eq!(
        codes
            .use_up(
                uow.as_mut(),
                transaction.id(),
                SecondFactor,
                &latest_hash,
                too_late
            )
            .await
            .expect("use"),
        TextMessageUse::Refused
    );
    uow.commit().await.expect("commit");

    // A verification waits per person, is replaced by the next asking,
    // counts its wrong codes and is used once.
    let (first, _) = verification_for(user, "+5511912345678");
    let (second, _) = verification_for(user, "+351912345678");
    let mut uow = begin(tenant.clone()).await;
    codes.replace(uow.as_mut(), &first).await.expect("replace");
    codes.replace(uow.as_mut(), &second).await.expect("replace");
    let waiting = codes
        .verification(uow.as_mut(), user)
        .await
        .expect("load")
        .expect("waiting");
    assert_eq!(waiting, second);
    assert_eq!(
        waiting.snapshot().phone_number.as_deref(),
        Some("+351912345678")
    );
    assert_eq!(
        codes
            .reject_verification(uow.as_mut(), second.snapshot().id)
            .await
            .expect("reject"),
        Some(1)
    );
    assert_eq!(
        codes
            .reject_verification(uow.as_mut(), first.snapshot().id)
            .await
            .expect("reject"),
        None,
        "the replaced verification is gone"
    );
    assert!(
        codes
            .use_verification(uow.as_mut(), second.snapshot().id, soon)
            .await
            .expect("use")
    );
    assert!(
        !codes
            .use_verification(uow.as_mut(), second.snapshot().id, soon)
            .await
            .expect("use"),
        "used once"
    );
    uow.commit().await.expect("commit");
    let mut other = begin(elsewhere.clone()).await;
    assert_eq!(
        codes
            .verification(other.as_mut(), user)
            .await
            .expect("load"),
        None
    );
    drop(other);

    // Giving a number drops the verifications of it that others wait for.
    let (bia, carlos) = (UserId::generate(), UserId::generate());
    let (bias, _) = verification_for(bia, "+5521987654321");
    let (carloss, _) = verification_for(carlos, "+5521987654321");
    let mut uow = begin(tenant.clone()).await;
    codes.replace(uow.as_mut(), &bias).await.expect("replace");
    codes
        .replace(uow.as_mut(), &carloss)
        .await
        .expect("replace");
    codes
        .drop_verifications_of_number(uow.as_mut(), bias.snapshot().number_key, carlos)
        .await
        .expect("drop");
    assert_eq!(
        codes.verification(uow.as_mut(), bia).await.expect("load"),
        None
    );
    assert!(
        codes
            .verification(uow.as_mut(), carlos)
            .await
            .expect("load")
            .is_some()
    );
    uow.commit().await.expect("commit");
}
