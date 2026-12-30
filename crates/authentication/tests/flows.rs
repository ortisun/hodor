//! Editing a tenant's sign-in flow: versions, their reports, simulation,
//! publication and rollback, the check against locking administrators
//! out, report-only, and sign-ins that run on the version in force. The
//! real engine and use cases over the real identity, credential, session
//! and tenant contexts on their in-memory ports, with stand-ins for a code
//! and a security key.

use hodor_authentication::api::{
    Administrators, AttemptGuard, AuthFlow, AuthenticationService, CaseContext, CasePerson,
    Comparison, Condition, DraftSource, ExternalInput, FlowApplications, FlowDocument, FlowEngine,
    FlowPorts, FlowRef, FlowService, IdentifierAuthenticator, PasswordAuthenticator, RecordBudget,
    RecordWork, Refusal, Requirement, ResultsFilter, SignIn, SimulationCase, StepInput,
    TransactionId,
};
use hodor_authentication::testing::{
    FlowStorePorts, InMemoryAttempts, InMemoryFlows, InMemoryTransactions, TestSecondFactor,
    TestSecurityKey, run_flow_contract,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_credential::testing::{FakeHasher, InMemoryPasswords};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, Caller, Clock as _, CorrelationId, Digest as _, DomainError, PageRequest, Secret,
    TenantContext, Timestamp, UserId,
};
use hodor_session::api::{ClientInfo, SessionService};
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::Duration;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const KEY: &str = TestSecurityKey::KIND;
const CODE: &str = TestSecondFactor::KIND;

/// The administrators a test names.
#[derive(Clone, Default)]
struct Named(Arc<Mutex<Vec<UserId>>>);

#[async_trait::async_trait]
impl Administrators for Named {
    async fn who_edit_flows(
        &self,
        _tenant: &TenantContext,
        limit: usize,
    ) -> Result<Vec<UserId>, DomainError> {
        Ok(self
            .0
            .lock()
            .expect("named")
            .iter()
            .take(limit)
            .copied()
            .collect())
    }
}

/// Applications: those a test names exist.
#[derive(Clone, Default)]
struct Applications(Arc<Mutex<Vec<Uuid>>>);

#[async_trait::async_trait]
impl FlowApplications for Applications {
    async fn existing(
        &self,
        _tenant: &TenantContext,
        named: &[Uuid],
    ) -> Result<Vec<Uuid>, DomainError> {
        let known = self.0.lock().expect("applications");
        Ok(named
            .iter()
            .filter(|one| known.contains(one))
            .copied()
            .collect())
    }
}

/// The server's budget, with a timer, or one that never lets a record be
/// made in time.
#[derive(Clone, Default)]
struct Budget {
    exhausted: Arc<AtomicBool>,
    skipped: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl RecordBudget for Budget {
    async fn within(
        &self,
        budget: std::time::Duration,
        work: RecordWork<'_>,
    ) -> Option<Result<(), DomainError>> {
        if self.exhausted.load(Ordering::SeqCst) {
            return None;
        }
        tokio::time::timeout(budget, work).await.ok()
    }

    fn skipped(&self, _reason: &str) {
        self.skipped.fetch_add(1, Ordering::SeqCst);
    }
}

struct World {
    service: AuthenticationService,
    flows: FlowService,
    stores: InMemoryFlows,
    units_of_work: InMemoryUnitOfWorkFactory,
    administrators: Named,
    applications: Applications,
    budget: Budget,
    key: TestSecurityKey,
    code: TestSecondFactor,
    clock: Arc<FixedClock>,
    acme: TenantContext,
    globex: TenantContext,
    ana: UserId,
    bea: UserId,
}

async fn person(
    identity: &IdentityService,
    credentials: &CredentialService,
    tenant: &TenantContext,
    address: &str,
) -> UserId {
    let user = identity
        .create(
            tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, address.to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    credentials
        .set_password(
            tenant,
            user,
            NewPassword {
                password: &Secret::from(PASSWORD.to_owned()),
                rules: PasswordRules {
                    min_length: 12,
                    max_length: 128,
                    history_depth: 5,
                    reject_breached: false,
                    refuse_when_unreachable: false,
                },
                own_names: &[],
            },
            false,
            Caller::system(),
        )
        .await
        .expect("password");
    user
}

#[allow(clippy::too_many_lines)]
async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let digest = Arc::new(FakeDigest);
    let factory = || Arc::new(units_of_work.clone());
    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        factory(),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows),
        clock.clone(),
    );
    let users = InMemoryUsers::default();
    let identity = IdentityService::new(factory(), Arc::new(users), clock.clone());
    let credentials = CredentialService::new(
        factory(),
        Arc::new(InMemoryPasswords::default()),
        Arc::new(FakeHasher::default()),
        clock.clone(),
    );
    let sessions = SessionService::new(
        factory(),
        Arc::new(InMemorySessions::default()),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let guard = AttemptGuard::new(
        factory(),
        Arc::new(InMemoryAttempts::default()),
        digest.clone(),
        clock.clone(),
    );
    let key = TestSecurityKey::default();
    let code = TestSecondFactor::default();
    let engine = FlowEngine::new()
        .with_risk(Arc::new(sessions.clone()))
        .with(Arc::new(IdentifierAuthenticator::new(
            identity.clone(),
            digest.clone(),
        )))
        .with(Arc::new(PasswordAuthenticator::new(
            credentials.clone(),
            identity.clone(),
            tenants.clone(),
            guard,
        )))
        .with(Arc::new(key.clone()))
        .with(Arc::new(code.clone()));
    let built_in = AuthFlow::built_in().with_step(
        KEY,
        KEY,
        Requirement::Conditional(Condition::StrongerAssuranceNeeded),
    );
    let stores = InMemoryFlows::default();
    let administrators = Named::default();
    let applications = Applications::default();
    let budget = Budget::default();
    let flows = FlowService::new(
        FlowPorts {
            units_of_work: factory(),
            flows: Arc::new(stores.clone()),
            reports: Arc::new(stores.clone()),
            administrators: Arc::new(administrators.clone()),
            applications: Some(Arc::new(applications.clone())),
            identity: identity.clone(),
            groups: None,
            tenants: tenants.clone(),
            digest: digest.clone(),
            clock: clock.clone(),
        },
        engine.clone(),
        built_in.clone(),
    )
    .with_budget(Arc::new(budget.clone()));
    let service = AuthenticationService::new(
        factory(),
        Arc::new(InMemoryTransactions::default()),
        engine,
        built_in,
        identity.clone(),
        sessions,
        tenants.clone(),
        digest,
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    )
    .expect("the flow is valid")
    .with_flows(flows.clone());

    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let created = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_uppercase(),
                    open_registration: false,
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(created.id()));
    }
    let (acme, globex) = (contexts[0].clone(), contexts[1].clone());
    let ana = person(&identity, &credentials, &acme, "ana@example.com").await;
    let bea = person(&identity, &credentials, &acme, "bea@example.com").await;
    administrators.0.lock().expect("named").push(ana);
    World {
        service,
        flows,
        stores,
        units_of_work,
        administrators,
        applications,
        budget,
        key,
        code,
        clock,
        acme,
        globex,
        ana,
        bea,
    }
}

fn as_person(user: UserId) -> Caller {
    Caller {
        actor: Actor::User(user),
        correlation_id: CorrelationId::generate(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A version with the key always asked after the password.
fn key_always() -> FlowDocument {
    FlowDocument::from_value(json!({
        "description": "Security keys for everyone",
        "minimum_assurance": "single_factor",
        "steps": [
            { "authenticator": "identifier", "requirement": "required" },
            { "authenticator": "password", "requirement": "required" },
            { "authenticator": KEY, "requirement": "required" }
        ],
        "alternatives": []
    }))
    .expect("a document")
}

/// A version with a choice of second factor.
fn choice() -> FlowDocument {
    FlowDocument::from_value(json!({
        "description": "A second factor of the person's choice",
        "minimum_assurance": "single_factor",
        "steps": [
            { "authenticator": "identifier", "requirement": "required" },
            { "authenticator": "password", "requirement": "required" },
            { "key": "second_factor", "choice": [KEY, CODE], "requirement": "conditional",
              "condition": { "fact": "multi_factor_not_reached" } }
        ],
        "alternatives": []
    }))
    .expect("a document")
}

impl World {
    async fn draft(&self, document: FlowDocument) -> u32 {
        self.flows
            .draft(
                &self.acme,
                DraftSource::Document(document),
                as_person(self.ana),
            )
            .await
            .expect("draft")
            .version
            .number()
    }

    async fn digest(&self, number: u32) -> String {
        let read = self.flows.version(&self.acme, number).await.expect("read");
        hex(&read.version.snapshot().digest)
    }

    async fn publish(&self, number: u32) -> Result<FlowRef, Refusal> {
        let digest = self.digest(number).await;
        self.flows
            .publish(&self.acme, number, &digest, as_person(self.ana))
            .await
            .expect("publish")
            .map(|read| read.in_force)
    }

    /// Signs `address` in with the password; answers the sign-in after it.
    async fn sign_in(&self, address: &str) -> (TransactionId, String, SignIn) {
        let started = self
            .service
            .start(&self.acme, ClientInfo::default())
            .await
            .expect("start");
        let secret = started.secret.expose().clone();
        let id = started.transaction_id;
        self.service
            .submit(
                &self.acme,
                id,
                &secret,
                StepInput::Identifier(address.to_owned()),
            )
            .await
            .expect("identifier");
        let after = self
            .service
            .submit(
                &self.acme,
                id,
                &secret,
                StepInput::Password(Secret::from(PASSWORD.to_owned())),
            )
            .await
            .expect("password");
        (id, secret, after)
    }

    fn events(&self) -> Vec<String> {
        self.units_of_work.committed_event_types()
    }
}

fn answer(kind: &str) -> StepInput {
    let code = if kind == KEY {
        TestSecurityKey::CODE
    } else {
        TestSecondFactor::CODE
    };
    StepInput::External(ExternalInput {
        step: kind.to_owned(),
        fields: vec![("code".to_owned(), Secret::from(code.to_owned()))],
    })
}

#[tokio::test]
async fn memory_stores_keep_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryFlows::default();
    run_flow_contract(FlowStorePorts {
        units_of_work: &units_of_work,
        flows: &stores,
        reports: &stores,
    })
    .await;
}

#[tokio::test]
async fn a_tenant_runs_the_built_in_flow_until_it_publishes_a_version() {
    let world = world().await;
    let read = world.flows.read(&world.acme).await.expect("read");
    assert_eq!(read.in_force, FlowRef::BuiltIn);
    assert_eq!(read.report_only, None);
    assert_eq!(read.latest_publication, None);
    let built_in = world.flows.built_in();
    assert_eq!(
        built_in.to_flow(0).steps.len(),
        AuthFlow::built_in().steps.len() + 1
    );
}

#[tokio::test]
async fn a_draft_is_kept_with_its_report_and_changes_until_it_runs() {
    let world = world().await;
    let number = world.draft(key_always()).await;
    assert_eq!(number, 1);
    let read = world
        .flows
        .version(&world.acme, number)
        .await
        .expect("read");
    assert!(!read.version.is_final());
    assert!(!read.in_force);
    assert_eq!(
        read.version.snapshot().digest,
        FakeDigest.sha256(&key_always().canonical())
    );
    let report = world
        .flows
        .report(&world.acme, number)
        .await
        .expect("report");
    // Ana has no key: she would be locked out, which the report warns of,
    // naming her.
    assert!(report.valid());
    let locked: Vec<(&str, Vec<UserId>)> = report
        .problems
        .iter()
        .map(|problem| (problem.code, problem.people.clone()))
        .collect();
    assert_eq!(locked, [("administrators_locked_out", vec![world.ana])]);

    // A draft with errors is kept, its report naming them.
    let broken = FlowDocument::from_value(json!({
        "minimum_assurance": "single_factor",
        "steps": [ { "authenticator": "password", "requirement": "required" } ],
        "alternatives": []
    }))
    .expect("in shape");
    world
        .flows
        .change(&world.acme, number, broken, as_person(world.ana))
        .await
        .expect("a draft changes");
    let report = world
        .flows
        .report(&world.acme, number)
        .await
        .expect("report");
    assert!(
        report
            .problems
            .iter()
            .any(|problem| problem.is_error() && problem.code != "administrators_locked_out")
    );

    // Drafted from a version or from the built-in flow.
    let copy = world
        .flows
        .draft(
            &world.acme,
            DraftSource::From(FlowRef::BuiltIn),
            as_person(world.ana),
        )
        .await
        .expect("from the built-in flow");
    assert_eq!(copy.version.number(), 2);
    assert_eq!(copy.version.snapshot().drafted_from, Some(FlowRef::BuiltIn));
    let error = world
        .flows
        .draft(
            &world.acme,
            DraftSource::From(FlowRef::Version(9)),
            as_person(world.ana),
        )
        .await
        .expect_err("no such version");
    assert_eq!(error.code(), "authentication.flow_version_not_found");

    // Another tenant sees none of it.
    let error = world
        .flows
        .version(&world.globex, number)
        .await
        .expect_err("elsewhere");
    assert_eq!(error.code(), "authentication.flow_version_not_found");

    // A draft is removed; the events say what happened.
    world
        .flows
        .remove(&world.acme, 2, as_person(world.ana))
        .await
        .expect("remove");
    let events = world.events();
    for expected in [
        "authentication.flow_version_drafted",
        "authentication.flow_version_changed",
        "authentication.flow_version_removed",
    ] {
        assert!(events.iter().any(|event| event == expected), "{expected}");
    }
}

#[tokio::test]
async fn a_tenant_holds_at_most_twenty_drafts() {
    let world = world().await;
    for _ in 0..20 {
        world.draft(choice()).await;
    }
    let error = world
        .flows
        .draft(
            &world.acme,
            DraftSource::Document(choice()),
            as_person(world.ana),
        )
        .await
        .expect_err("too many");
    assert_eq!(error.code(), "authentication.too_many_flow_versions");
}

#[tokio::test]
async fn a_version_that_would_lock_the_publisher_out_is_not_published() {
    let world = world().await;
    let number = world.draft(key_always()).await;
    match world.publish(number).await {
        Err(Refusal::LockedOut(people)) => assert_eq!(people, [world.ana]),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(
        world.flows.read(&world.acme).await.expect("read").in_force,
        FlowRef::BuiltIn
    );

    // Another administrator with a key is not enough: Ana publishes.
    world.key.enroll(world.bea);
    world
        .administrators
        .0
        .lock()
        .expect("named")
        .push(world.bea);
    assert!(matches!(
        world.publish(number).await,
        Err(Refusal::LockedOut(_))
    ));

    // Once Ana has a key, she may.
    world.key.enroll(world.ana);
    assert_eq!(world.publish(number).await, Ok(FlowRef::Version(number)));
    let read = world
        .flows
        .version(&world.acme, number)
        .await
        .expect("read");
    assert!(read.version.is_final());
    assert!(read.in_force);
    let error = world
        .flows
        .change(&world.acme, number, choice(), as_person(world.ana))
        .await
        .expect_err("final");
    assert_eq!(error.code(), "authentication.flow_version_final");
    let error = world
        .flows
        .remove(&world.acme, number, as_person(world.ana))
        .await
        .expect_err("final");
    assert_eq!(error.code(), "authentication.flow_version_final");
}

#[tokio::test]
async fn a_version_with_errors_or_changed_since_read_is_not_published() {
    let world = world().await;
    let broken = FlowDocument::from_value(json!({
        "minimum_assurance": "single_factor",
        "steps": [ { "authenticator": "password", "requirement": "required" } ],
        "alternatives": []
    }))
    .expect("in shape");
    let number = world.draft(broken).await;
    assert!(matches!(
        world.publish(number).await,
        Err(Refusal::Invalid(errors)) if !errors.is_empty()
    ));

    let number = world.draft(choice()).await;
    let error = world
        .flows
        .publish(&world.acme, number, &hex(&[0; 32]), as_person(world.ana))
        .await
        .expect_err("another digest");
    assert_eq!(error.code(), "authentication.flow_version_changed");
}

#[tokio::test]
async fn a_sign_in_runs_on_the_version_in_force_when_it_started() {
    let world = world().await;
    world.code.enroll(world.ana);
    // Started on the built-in flow: one factor is enough.
    let (before, before_secret) = {
        let started = world
            .service
            .start(&world.acme, ClientInfo::default())
            .await
            .expect("start");
        (started.transaction_id, started.secret.expose().clone())
    };
    let number = world.draft(choice()).await;
    assert_eq!(world.publish(number).await, Ok(FlowRef::Version(number)));

    // A new sign-in asks the choice, offering what Ana has the means for.
    let (id, secret, after) = world.sign_in("ana@example.com").await;
    match &after {
        SignIn::Pending { step, options, .. } => {
            assert_eq!(step, "second_factor");
            assert_eq!(options, &[CODE.to_owned()]);
        }
        other => panic!("expected the choice, got {other:?}"),
    }
    let described = world
        .service
        .describe(&world.acme, id, &secret)
        .await
        .expect("describe");
    assert!(matches!(described, SignIn::Pending { options, .. } if options == [CODE]));
    // The option is answered under its own kind; another is refused.
    let error = world
        .service
        .submit(&world.acme, id, &secret, answer(KEY))
        .await
        .expect_err("not offered");
    assert_eq!(error.code(), "authentication.unexpected_step");
    let done = world
        .service
        .submit(&world.acme, id, &secret, answer(CODE))
        .await
        .expect("code");
    assert!(matches!(done, SignIn::Completed { .. }));

    // The sign-in started before keeps the built-in flow.
    world
        .service
        .submit(
            &world.acme,
            before,
            &before_secret,
            StepInput::Identifier("ana@example.com".to_owned()),
        )
        .await
        .expect("identifier");
    let done = world
        .service
        .submit(
            &world.acme,
            before,
            &before_secret,
            StepInput::Password(Secret::from(PASSWORD.to_owned())),
        )
        .await
        .expect("password");
    assert!(matches!(done, SignIn::Completed { .. }));

    // Another tenant still runs the built-in flow.
    assert_eq!(
        world
            .flows
            .read(&world.globex)
            .await
            .expect("read")
            .in_force,
        FlowRef::BuiltIn
    );
}

#[tokio::test]
async fn a_rollback_puts_back_what_was_in_force_and_the_built_in_flow_always() {
    let world = world().await;
    world.code.enroll(world.ana);
    let error = world
        .flows
        .rollback(&world.acme, None, as_person(world.ana))
        .await
        .expect_err("nothing yet");
    assert_eq!(error.code(), "authentication.flow_nothing_to_roll_back");
    let first = world.draft(choice()).await;
    world.publish(first).await.expect("first");
    let second = world
        .flows
        .draft(
            &world.acme,
            DraftSource::From(FlowRef::Version(first)),
            as_person(world.ana),
        )
        .await
        .expect("second")
        .version
        .number();
    world.publish(second).await.expect("second");
    let back = world
        .flows
        .rollback(&world.acme, None, as_person(world.ana))
        .await
        .expect("rollback")
        .expect("allowed");
    assert_eq!(back.in_force, FlowRef::Version(first));
    let latest = back.latest_publication.expect("recorded");
    assert!(latest.rollback);
    assert_eq!(latest.previous_version, FlowRef::Version(second));

    // Even when it would lock everybody out, the built-in flow is allowed.
    world.administrators.0.lock().expect("named").clear();
    let floor = world
        .flows
        .rollback(&world.acme, Some(FlowRef::BuiltIn), Caller::system())
        .await
        .expect("rollback")
        .expect("allowed");
    assert_eq!(floor.in_force, FlowRef::BuiltIn);
    let page = world
        .flows
        .publications(&world.acme, &PageRequest::new(Some(2), None))
        .await
        .expect("history");
    assert_eq!(page.items.len(), 2);
    assert!(page.next_cursor.is_some());
    let rest = world
        .flows
        .publications(&world.acme, &PageRequest::new(Some(2), page.next_cursor))
        .await
        .expect("history");
    assert_eq!(
        rest.items
            .iter()
            .map(|one| one.sequence)
            .collect::<Vec<_>>(),
        [2, 1]
    );

    // A version never in force is not rolled back to.
    let never = world.draft(choice()).await;
    let error = world
        .flows
        .rollback(&world.acme, Some(FlowRef::Version(never)), Caller::system())
        .await
        .expect_err("never in force");
    assert_eq!(error.code(), "authentication.flow_nothing_to_roll_back");
}

#[tokio::test]
async fn a_simulation_compares_a_version_with_the_flow_in_force_and_changes_nothing() {
    let world = world().await;
    let number = world.draft(key_always()).await;
    let application = Uuid::now_v7();
    world
        .applications
        .0
        .lock()
        .expect("applications")
        .push(application);
    let events_before = world.events().len();
    let results = world
        .flows
        .simulate(
            &world.acme,
            number,
            vec![
                SimulationCase {
                    person: CasePerson::Described {
                        means: vec!["password".to_owned(), KEY.to_owned()],
                        groups: Vec::new(),
                    },
                    context: CaseContext {
                        application: Some(application),
                        ..CaseContext::default()
                    },
                },
                SimulationCase {
                    person: CasePerson::Described {
                        means: vec!["password".to_owned()],
                        groups: Vec::new(),
                    },
                    context: CaseContext::default(),
                },
            ],
            as_person(world.ana),
        )
        .await
        .expect("simulate");
    // With a key, both ask for it; without, only the version cannot
    // complete.
    assert!(results[0].version.simulated.outcome.is_ok());
    assert_eq!(
        results[0].version.simulated.asked,
        ["password".to_owned(), KEY.to_owned()]
    );
    assert!(!results[0].differs);
    assert!(results[1].version.simulated.outcome.is_err());
    assert!(results[1].in_force.simulated.outcome.is_ok());
    assert!(results[1].differs);
    // Described people are nobody: nothing is recorded.
    assert_eq!(world.events().len(), events_before);

    // Naming a person of the tenant reads their means, and is recorded.
    let results = world
        .flows
        .simulate(
            &world.acme,
            number,
            vec![SimulationCase {
                person: CasePerson::User(world.ana),
                context: CaseContext::default(),
            }],
            as_person(world.ana),
        )
        .await
        .expect("simulate");
    assert!(results[0].version.simulated.outcome.is_err());
    let events = world.units_of_work.committed_events();
    let simulated = events
        .iter()
        .find(|event| event.event_type == "authentication.flow_simulated")
        .expect("recorded");
    assert_eq!(simulated.payload["targets"], json!([world.ana.to_string()]));

    // What the tenant does not have is refused.
    for case in [
        SimulationCase {
            person: CasePerson::User(UserId::generate()),
            context: CaseContext::default(),
        },
        SimulationCase {
            person: CasePerson::Described {
                means: Vec::new(),
                groups: Vec::new(),
            },
            context: CaseContext {
                application: Some(Uuid::now_v7()),
                ..CaseContext::default()
            },
        },
        SimulationCase {
            person: CasePerson::Described {
                means: Vec::new(),
                groups: Vec::new(),
            },
            context: CaseContext {
                address: Some("not an address".to_owned()),
                ..CaseContext::default()
            },
        },
    ] {
        let error = world
            .flows
            .simulate(&world.acme, number, vec![case], as_person(world.ana))
            .await
            .expect_err("refused");
        assert_eq!(error.code(), "authentication.flow_simulation_invalid");
    }
    let error = world
        .flows
        .simulate(&world.acme, number, Vec::new(), as_person(world.ana))
        .await
        .expect_err("no case");
    assert_eq!(error.code(), "authentication.flow_simulation_invalid");
}

#[tokio::test]
async fn report_only_records_what_a_version_would_have_asked_without_changing_sign_ins() {
    let world = world().await;
    let number = world.draft(choice()).await;
    // Report-only is no publication: nobody's means are checked.
    world
        .flows
        .start_report_only(&world.acme, number, Some(3), as_person(world.ana))
        .await
        .expect("start")
        .expect("allowed");
    let read = world.flows.read(&world.acme).await.expect("read");
    let run = read.report_only.expect("running");
    assert_eq!(run.version, number);
    assert_eq!(run.until, world.clock.now() + Duration::days(3));
    assert!(
        world
            .flows
            .version(&world.acme, number)
            .await
            .expect("read")
            .version
            .is_final()
    );
    let error = world
        .flows
        .start_report_only(&world.acme, number, None, as_person(world.ana))
        .await
        .expect_err("running");
    assert_eq!(error.code(), "authentication.flow_report_only_running");

    // Ana signs in with her password as before; the version would have
    // asked the same, as she has no second factor.
    let (_, _, after) = world.sign_in("ana@example.com").await;
    assert!(matches!(after, SignIn::Completed { .. }));
    // Bea has a code: it would have asked for more.
    world.code.enroll(world.bea);
    let (_, _, after) = world.sign_in("bea@example.com").await;
    assert!(matches!(after, SignIn::Completed { .. }));

    let results = world
        .flows
        .results(
            &world.acme,
            ResultsFilter::default(),
            &PageRequest::new(None, None),
        )
        .await
        .expect("results");
    assert_eq!(results.page.items.len(), 2);
    let count = |of: Comparison| {
        results
            .summary
            .iter()
            .find(|(comparison, _)| *comparison == of)
            .map_or(0, |(_, count)| *count)
    };
    assert_eq!(count(Comparison::Same), 1);
    assert_eq!(count(Comparison::AsksMore), 1);
    let bea = results
        .page
        .items
        .iter()
        .find(|record| record.user_id == world.bea)
        .expect("Bea's");
    assert_eq!(bea.asked, ["password".to_owned()]);
    assert_eq!(bea.would_ask, ["password".to_owned(), CODE.to_owned()]);
    assert_eq!(bea.in_force_version, None);
    let filtered = world
        .flows
        .results(
            &world.acme,
            ResultsFilter {
                comparison: Some(Comparison::AsksMore),
                application: None,
            },
            &PageRequest::new(None, None),
        )
        .await
        .expect("results");
    assert_eq!(filtered.page.items.len(), 1);

    // Another tenant has no records.
    let elsewhere = world
        .flows
        .results(
            &world.globex,
            ResultsFilter::default(),
            &PageRequest::new(None, None),
        )
        .await
        .expect("results");
    assert!(elsewhere.run.is_none());
    assert!(elsewhere.page.items.is_empty());

    // A record not made in time is counted and the sign-in goes on.
    world.budget.exhausted.store(true, Ordering::SeqCst);
    let (_, _, after) = world.sign_in("ana@example.com").await;
    assert!(matches!(after, SignIn::Completed { .. }));
    assert_eq!(world.budget.skipped.load(Ordering::SeqCst), 1);
    assert_eq!(world.stores.records(), 2);

    // Ended, it records nothing more; its records stay readable.
    world.budget.exhausted.store(false, Ordering::SeqCst);
    world
        .flows
        .stop_report_only(&world.acme, as_person(world.ana))
        .await
        .expect("stop");
    let error = world
        .flows
        .stop_report_only(&world.acme, as_person(world.ana))
        .await
        .expect_err("not running");
    assert_eq!(error.code(), "authentication.flow_report_only_not_running");
    world.sign_in("ana@example.com").await;
    assert_eq!(world.stores.records(), 2);
    let after_stop = world
        .flows
        .results(
            &world.acme,
            ResultsFilter::default(),
            &PageRequest::new(None, None),
        )
        .await
        .expect("results");
    assert_eq!(after_stop.page.items.len(), 2);
    assert!(
        world
            .flows
            .read(&world.acme)
            .await
            .expect("read")
            .report_only
            .is_none()
    );
    let events = world.events();
    assert!(
        events
            .iter()
            .any(|event| event == "authentication.flow_report_only_ended")
    );

    // Its days over, a run is no longer running.
    let second = world.draft(key_always()).await;
    world
        .flows
        .start_report_only(&world.acme, second, Some(1), as_person(world.ana))
        .await
        .expect("start")
        .expect("allowed");
    world.clock.advance(Duration::days(2));
    assert!(
        world
            .flows
            .read(&world.acme)
            .await
            .expect("read")
            .report_only
            .is_none()
    );
    let error = world
        .flows
        .start_report_only(&world.acme, second, Some(31), as_person(world.ana))
        .await
        .expect_err("too long");
    assert_eq!(error.code(), "request.body_invalid");
}

#[tokio::test]
async fn a_method_the_tenant_turns_off_under_the_version_in_force_is_reported() {
    let world = world().await;
    let document = FlowDocument::from_value(json!({
        "description": "A code for whoever has one",
        "minimum_assurance": "single_factor",
        "steps": [
            { "authenticator": "identifier", "requirement": "required" },
            { "authenticator": "password", "requirement": "required" },
            { "authenticator": CODE, "requirement": "optional" }
        ]
    }))
    .expect("a document");
    assert_eq!(
        world
            .flows
            .turned_off_in_force(&world.acme)
            .await
            .expect("read"),
        None,
        "the built-in flow is in force"
    );
    let drafted = world
        .flows
        .draft(
            &world.acme,
            DraftSource::Document(document),
            as_person(world.ana),
        )
        .await
        .expect("drafted");
    let number = drafted.version.number();
    let digest = hex(&drafted.version.snapshot().digest);
    world
        .flows
        .publish(&world.acme, number, &digest, as_person(world.ana))
        .await
        .expect("published")
        .expect("not refused");
    assert_eq!(
        world
            .flows
            .turned_off_in_force(&world.acme)
            .await
            .expect("read"),
        None
    );

    world.code.turn_off();
    assert_eq!(
        world
            .flows
            .turned_off_in_force(&world.acme)
            .await
            .expect("read"),
        Some((number, vec![CODE.to_owned()]))
    );
    assert_eq!(
        world
            .flows
            .turned_off_in_force(&world.globex)
            .await
            .expect("read"),
        None,
        "another tenant runs the built-in flow"
    );
}

#[tokio::test]
async fn a_flow_can_request_another_factor_when_the_place_is_unknown() {
    let world = world().await;
    world.code.enroll(world.ana);
    let (_, _, plain) = world.sign_in("ana@example.com").await;
    assert!(matches!(plain, SignIn::Completed { .. }));
    let flow = FlowDocument::from_value(json!({
        "description":"Verify unknown places",
        "minimum_assurance":"single_factor",
        "steps":[
        {"authenticator":"identifier","requirement":"required"},
        {"authenticator":"password","requirement":"required"},
        {"key":"second_factor","choice":[KEY,CODE],"requirement":"conditional",
         "condition":{"all":[{"fact":"place_unknown"},{"fact":"multi_factor_not_reached"}]}}
        ],"alternatives":[]
    }))
    .expect("valid flow");
    let number = world.draft(flow).await;
    assert_eq!(world.publish(number).await, Ok(FlowRef::Version(number)));
    let (_, _, after) = world.sign_in("ana@example.com").await;
    assert!(matches!(after,SignIn::Pending{step,..} if step=="second_factor"));
}
