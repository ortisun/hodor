//! The server holds every way in to the routing rules: the identifier
//! step, the password, a code or a link by email, registration and
//! recovery, and the sign-in at their end. Over the real contexts on their
//! in-memory ports, with routing rules a test sets. See
//! `docs/architecture/contexts/federation.md`, "How the server holds the
//! route".

use hodor_authentication::api::{
    AccountRequest, AccountService, AttemptGuard, AuthFlow, AuthenticationService,
    EmailAuthenticator, EmailSignInPorts, ExternalInput, FlowEngine, IdentifierAuthenticator,
    PasswordAuthenticator, ProvenSignIn, SignIn, StepInput, TransactionId,
};
use hodor_authentication::testing::{
    InMemoryAttempts, InMemoryEmailSignIns, InMemoryTransactions, InMemoryVerificationTokens,
    StubRouting,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_credential::testing::{FakeHasher, InMemoryPasswords};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, DomainError, ErrorKind, Secret, TenantContext, Timestamp, UserId};
use hodor_notification::api::Notifier;
use hodor_notification::testing::InMemoryMessages;
use hodor_session::api::{ClientInfo, SessionService};
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::Duration;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const CLIENT_ADDRESS: &str = "203.0.113.1";

struct World {
    service: AuthenticationService,
    accounts: AccountService,
    identity: IdentityService,
    credentials: CredentialService,
    routing: StubRouting,
    messages: InMemoryMessages,
    sent: InMemoryEmailSignIns,
    tenant: TenantContext,
    secrets: Mutex<HashMap<TransactionId, String>>,
}

fn rules(password: &Secret<String>) -> NewPassword<'_> {
    NewPassword {
        password,
        rules: PasswordRules {
            min_length: 12,
            max_length: 128,
            history_depth: 5,
            reject_breached: false,
            refuse_when_unreachable: false,
        },
        own_names: &[],
    }
}

/// The built-in flow with both email alternatives, every way in held to
/// `routing` when `routed`.
async fn world_routed(routed: bool) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let digest = Arc::new(FakeDigest);
    let factory = || Arc::new(units_of_work.clone());
    let routing = StubRouting::default();

    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        factory(),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows),
        clock.clone(),
    );
    let identity =
        IdentityService::new(factory(), Arc::new(InMemoryUsers::default()), clock.clone());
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
    let messages = InMemoryMessages::default();
    let sent = InMemoryEmailSignIns::default();
    let notifier = Notifier::new(Arc::new(messages.clone()), clock.clone());
    let ports = EmailSignInPorts {
        units_of_work: factory(),
        sent: Arc::new(sent.clone()),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: notifier.clone(),
        guard: guard.clone(),
        digest: digest.clone(),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
        public_url: "https://login.example.com/".to_owned(),
    };
    let held = Arc::new(routing.clone());
    let mut password = PasswordAuthenticator::new(
        credentials.clone(),
        identity.clone(),
        tenants.clone(),
        guard.clone(),
    );
    let mut code = EmailAuthenticator::code(ports.clone());
    let mut link = EmailAuthenticator::link(ports);
    let mut accounts = AccountService::new(
        factory(),
        Arc::new(InMemoryVerificationTokens::default()),
        identity.clone(),
        credentials.clone(),
        sessions.clone(),
        tenants.clone(),
        notifier,
        guard,
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
        "https://login.example.com/",
    );
    if routed {
        password = password.with_routing(held.clone());
        code = code.with_routing(held.clone());
        link = link.with_routing(held.clone());
        accounts = accounts.with_routing(held.clone());
    }
    let engine = FlowEngine::new()
        .with(Arc::new(IdentifierAuthenticator::new(
            identity.clone(),
            digest.clone(),
        )))
        .with(Arc::new(password))
        .with(Arc::new(code))
        .with(Arc::new(link));
    let flow = AuthFlow::built_in()
        .with_alternative(EmailAuthenticator::CODE_KIND, EmailAuthenticator::CODE_KIND)
        .with_alternative(EmailAuthenticator::LINK_KIND, EmailAuthenticator::LINK_KIND);
    let mut service = AuthenticationService::new(
        factory(),
        Arc::new(InMemoryTransactions::default()),
        engine,
        flow,
        identity.clone(),
        sessions,
        tenants.clone(),
        digest,
        Arc::new(SequentialRandom::default()),
        clock,
    )
    .expect("the flow is valid");
    if routed {
        service = service.with_routing(held);
    }

    let created = tenants
        .create(
            CreateTenant {
                slug: "acme".to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: true,
                system: false,
            },
            Caller::system(),
        )
        .await
        .expect("tenant");
    let tenant = TenantContext::assume(created.id());
    let mut settings = tenants
        .get(&tenant)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.email_sign_in.code = true;
    settings.authentication.email_sign_in.link = true;
    tenants
        .change_settings(&tenant, settings, Caller::system())
        .await
        .expect("email sign-in on");
    World {
        service,
        accounts,
        identity,
        credentials,
        routing,
        messages,
        sent,
        tenant,
        secrets: Mutex::new(HashMap::new()),
    }
}

async fn world() -> World {
    world_routed(true).await
}

impl World {
    /// A person with this address, the username `username` when given, and
    /// the password.
    async fn person(&self, email: &str, username: Option<&str>) -> UserId {
        let mut identifiers = vec![(IdentifierKind::Email, email.to_owned())];
        if let Some(username) = username {
            identifiers.push((IdentifierKind::Username, username.to_owned()));
        }
        let user = self
            .identity
            .create(
                &self.tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers,
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("user")
            .id();
        let password = Secret::from(PASSWORD.to_owned());
        self.credentials
            .set_password(
                &self.tenant,
                user,
                rules(&password),
                false,
                Caller::system(),
            )
            .await
            .expect("password");
        user
    }

    async fn start(&self, application: Option<Uuid>) -> TransactionId {
        let client = ClientInfo {
            address: Some(CLIENT_ADDRESS.to_owned()),
            description: None,
        };
        let started = self
            .service
            .start_for(&self.tenant, client, application)
            .await
            .expect("start");
        self.secrets
            .lock()
            .expect("secrets")
            .insert(started.transaction_id, started.secret.expose().clone());
        started.transaction_id
    }

    fn secret(&self, id: TransactionId) -> String {
        self.secrets.lock().expect("secrets")[&id].clone()
    }

    async fn submit(&self, id: TransactionId, input: StepInput) -> Result<SignIn, DomainError> {
        self.service
            .submit(&self.tenant, id, &self.secret(id), input)
            .await
    }

    async fn identifier(&self, id: TransactionId, typed: &str) -> Result<SignIn, DomainError> {
        self.submit(id, StepInput::Identifier(typed.to_owned()))
            .await
    }

    async fn password(&self, id: TransactionId) -> Result<SignIn, DomainError> {
        self.submit(id, StepInput::Password(Secret::from(PASSWORD.to_owned())))
            .await
    }

    async fn step_of(&self, id: TransactionId) -> String {
        match self
            .service
            .describe(&self.tenant, id, &self.secret(id))
            .await
            .expect("described")
        {
            SignIn::Pending { step, .. } => step,
            other => panic!("not pending: {other:?}"),
        }
    }

    async fn ask_for_code(&self, id: TransactionId, email: &str) -> Result<(), DomainError> {
        self.service
            .challenge(
                &self.tenant,
                id,
                &self.secret(id),
                ExternalInput {
                    step: EmailAuthenticator::CODE_KIND.to_owned(),
                    fields: vec![("email".to_owned(), Secret::from(email.to_owned()))],
                },
            )
            .await
            .map(|_| ())
    }

    fn messages(&self) -> usize {
        self.messages.of_tenant(self.tenant.tenant_id()).len()
    }
}

fn refused_as_not_offered(result: Result<impl std::fmt::Debug, DomainError>) {
    let error = result.expect_err("refused");
    assert_eq!(error.code(), "authentication.method_not_offered");
    assert_eq!(error.kind(), ErrorKind::Forbidden);
}

#[tokio::test]
async fn the_identifier_step_refuses_every_address_of_a_routed_domain_alike() {
    let world = world().await;
    world.person("ana@example.com", None).await;
    world.routing.refuse_domain("example.com");

    // One address has an account and the other none: both are refused
    // with the same answer, and the sign-in stays where it was.
    for typed in ["ana@example.com", "nobody@Example.COM"] {
        let id = world.start(None).await;
        refused_as_not_offered(world.identifier(id, typed).await);
        assert_eq!(world.step_of(id).await, "identifier", "{typed}");
    }

    // An address of another domain goes on to the password as before.
    let id = world.start(None).await;
    let next = world.identifier(id, "bob@other.example").await.expect("on");
    assert!(matches!(next, SignIn::Pending { step, .. } if step == "password"));
}

#[tokio::test]
async fn a_username_of_a_routed_person_reaches_the_password_and_is_rejected_as_a_wrong_one() {
    let world = world().await;
    world.person("ana@example.com", Some("ana.souza")).await;
    world.routing.refuse_domain("example.com");

    let id = world.start(None).await;
    let next = world.identifier(id, "ana.souza").await.expect("a username");
    assert!(matches!(next, SignIn::Pending { step, .. } if step == "password"));
    let rejected = world.password(id).await.expect("answered");
    assert!(
        matches!(
            rejected,
            SignIn::Rejected {
                attempts_left: 4,
                ..
            }
        ),
        "the right password is rejected and counted as a wrong one: {rejected:?}"
    );
    let asked = world.routing.asked();
    assert_eq!(
        asked
            .last()
            .and_then(|question| question.address.as_deref()),
        Some("ana@example.com"),
        "the password asks the route of the person's own address"
    );
    assert_eq!(
        asked
            .last()
            .and_then(|question| question.client_address.as_deref()),
        Some(CLIENT_ADDRESS)
    );
}

#[tokio::test]
async fn without_a_rule_the_same_person_signs_in_with_the_password() {
    let world = world().await;
    world.person("ana@example.com", Some("ana.souza")).await;
    let id = world.start(None).await;
    world.identifier(id, "ana.souza").await.expect("a username");
    let completed = world.password(id).await.expect("answered");
    assert!(
        matches!(completed, SignIn::Completed { .. }),
        "{completed:?}"
    );
}

#[tokio::test]
async fn without_routing_nothing_is_asked_and_nothing_is_refused() {
    let world = world_routed(false).await;
    world.person("ana@example.com", None).await;
    world.routing.refuse_domain("example.com");
    let id = world.start(None).await;
    world
        .identifier(id, "ana@example.com")
        .await
        .expect("identified");
    let completed = world.password(id).await.expect("answered");
    assert!(
        matches!(completed, SignIn::Completed { .. }),
        "{completed:?}"
    );
    assert!(world.routing.asked().is_empty());
}

#[tokio::test]
async fn the_sign_in_carries_its_application_to_every_question() {
    let world = world().await;
    world.person("ana@example.com", None).await;
    let application = Uuid::now_v7();
    world.routing.refuse_application(application);

    let id = world.start(Some(application)).await;
    refused_as_not_offered(world.identifier(id, "ana@example.com").await);
    assert_eq!(
        world
            .routing
            .asked()
            .last()
            .and_then(|asked| asked.application),
        Some(application)
    );

    // The same person, in a sign-in of another application, goes on.
    let id = world.start(Some(Uuid::now_v7())).await;
    world
        .identifier(id, "ana@example.com")
        .await
        .expect("identified");
    let completed = world.password(id).await.expect("answered");
    assert!(
        matches!(completed, SignIn::Completed { .. }),
        "{completed:?}"
    );
}

#[tokio::test]
async fn asking_for_a_code_of_a_routed_address_sends_nothing() {
    let world = world().await;
    world.person("ana@example.com", None).await;
    world.routing.refuse_domain("example.com");

    for email in ["ana@example.com", "nobody@example.com"] {
        let id = world.start(None).await;
        refused_as_not_offered(world.ask_for_code(id, email).await);
    }
    assert_eq!(world.messages(), 0);
    assert_eq!(world.sent.count(), 0, "nothing is kept either");

    let id = world.start(None).await;
    world
        .ask_for_code(id, "bob@other.example")
        .await
        .expect("another domain is asked as before");
}

#[tokio::test]
async fn registration_and_recovery_of_a_routed_address_are_refused_with_nothing_sent() {
    let world = world().await;
    world.person("ana@example.com", None).await;
    world.routing.refuse_domain("example.com");
    for email in ["ana@example.com", "new@example.com"] {
        let request = AccountRequest {
            email,
            locale: None,
            address: Some(CLIENT_ADDRESS),
        };
        refused_as_not_offered(
            world
                .accounts
                .request_registration(&world.tenant, request, Caller::system())
                .await,
        );
        refused_as_not_offered(
            world
                .accounts
                .request_recovery(&world.tenant, request, Caller::system())
                .await,
        );
    }
    assert_eq!(world.messages(), 0);
    assert!(
        world
            .routing
            .asked()
            .iter()
            .all(|asked| asked.application.is_none()),
        "registration and recovery have no application"
    );

    let other = AccountRequest {
        email: "new@other.example",
        locale: None,
        address: Some(CLIENT_ADDRESS),
    };
    world
        .accounts
        .request_registration(&world.tenant, other, Caller::system())
        .await
        .expect("another domain registers as before");
    assert_eq!(world.messages(), 1);
}

#[tokio::test]
async fn a_routed_person_is_not_signed_in_at_the_end_of_a_registration_or_a_recovery() {
    let world = world().await;
    let ana = world.person("ana@example.com", None).await;
    let client = ClientInfo {
        address: Some(CLIENT_ADDRESS.to_owned()),
        description: None,
    };
    let signed_in = world
        .service
        .start_proven(
            &world.tenant,
            client.clone(),
            ana,
            vec!["password".to_owned()],
        )
        .await
        .expect("answered");
    assert!(matches!(signed_in, ProvenSignIn::Completed { .. }));

    world.routing.refuse_domain("example.com");
    let refused = world
        .service
        .start_proven(&world.tenant, client, ana, vec!["password".to_owned()])
        .await
        .expect("answered");
    assert!(matches!(refused, ProvenSignIn::Unreachable), "{refused:?}");
    let asked = world.routing.asked();
    assert_eq!(
        asked
            .last()
            .map(|asked| (asked.address.as_deref(), asked.application)),
        Some((Some("ana@example.com"), None))
    );
}
