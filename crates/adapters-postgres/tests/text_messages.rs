//! Codes by text message on PostgreSQL: the store passes the contract, a
//! code presented many times at once signs in exactly once, only hashes
//! are stored, and asking is limited by the tenant's endpoint
//! `text_message`. See `docs/architecture/contexts/authentication.md`,
//! "Codes by text message".

use hodor_adapters_crypto::{OsRandom, Sha256Digest};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAttemptStore, PgMessageQueue, PgRequestLimiter, PgSessionStore, PgTenantDirectory,
    PgTenantRepository, PgTextMessageCodeStore, PgTransactionStore, PgUserRepository,
};
use hodor_authentication::api::{
    AttemptGuard, AuthFlow, AuthenticationService, ExternalInput, FlowEngine, FlowStep,
    IdentifierAuthenticator, Requirement, SignIn, StepInput, TextMessageAuthenticator,
    TextMessagePorts, TransactionId,
};
use hodor_authentication::testing::{
    TestSecondFactor, TextMessageCodePortsUnderTest, run_text_message_code_contract,
};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{
    Caller, Digest as _, Secret, SystemClock, TenantContext, UnitOfWorkFactory, UserId,
};
use hodor_notification::api::Notifier;
use hodor_session::api::{ClientInfo, SessionService};
use hodor_tenant::api::{CreateTenant, RequestLimitCeilings, RequestLimits, TenantService};
use std::sync::Arc;

const ANA: &str = "ana@example.com";
const ANA_PHONE: &str = "+5511912345678";

struct World {
    database: TestDatabase,
    service: AuthenticationService,
    tenant: TenantContext,
    ana: UserId,
}

async fn world() -> World {
    let database = TestDatabase::start().await;
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    );
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    let sessions = SessionService::new(
        units(),
        Arc::new(PgSessionStore),
        digest.clone(),
        random.clone(),
        clock.clone(),
    );
    let guard = AttemptGuard::new(
        units(),
        Arc::new(PgAttemptStore),
        digest.clone(),
        clock.clone(),
    );
    let ports = Arc::new(TextMessagePorts {
        units_of_work: units(),
        codes: Arc::new(PgTextMessageCodeStore),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard,
        limits: RequestLimits::new(
            units(),
            Arc::new(PgTenantRepository),
            Arc::new(PgRequestLimiter),
            RequestLimitCeilings::default(),
            clock.clone(),
        ),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
        host: "login.example.com".to_owned(),
    });
    let engine = FlowEngine::new()
        .with(Arc::new(IdentifierAuthenticator::new(
            identity.clone(),
            digest.clone(),
        )))
        .with(Arc::new(TestSecondFactor::default()))
        .with(Arc::new(TextMessageAuthenticator::sign_in(ports)));
    // The identifier alone is no flow; a stand-in step proves the factor
    // the built-in flow's password would.
    let flow = AuthFlow {
        steps: vec![
            AuthFlow::built_in().steps[0].clone(),
            FlowStep {
                key: TestSecondFactor::KIND.to_owned(),
                authenticator: TestSecondFactor::KIND.to_owned(),
                requirement: Requirement::Required,
                substitutes: Vec::new(),
                options: Vec::new(),
            },
        ],
        ..AuthFlow::built_in()
    }
    .with_alternative(
        TextMessageAuthenticator::SIGN_IN_KIND,
        TextMessageAuthenticator::SIGN_IN_KIND,
    );
    let service = AuthenticationService::new(
        units(),
        Arc::new(PgTransactionStore),
        engine,
        flow,
        identity.clone(),
        sessions,
        tenants.clone(),
        digest,
        random,
        clock,
    )
    .expect("the flow is valid");

    let created = tenants
        .create(
            CreateTenant {
                slug: "acme".to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: false,
                system: false,
            },
            Caller::system(),
        )
        .await
        .expect("tenant");
    let tenant = TenantContext::assume(created.id());
    let mut settings = created.snapshot().settings.clone();
    let policy = &mut settings.authentication.text_messages;
    policy.phone_numbers = true;
    policy.sign_in = true;
    policy.countries = vec!["55".to_owned()];
    tenants
        .change_settings(&tenant, settings, Caller::system())
        .await
        .expect("settings");
    let ana = identity
        .create(
            &tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, ANA.to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    identity
        .give_verified_phone_in(uow.as_mut(), ana, ANA_PHONE, Caller::system())
        .await
        .expect("phone");
    uow.commit().await.expect("commit");
    World {
        database,
        service,
        tenant,
        ana,
    }
}

impl World {
    /// Starts a sign-in from `address` and asks for a code to `number`.
    async fn ask(
        &self,
        number: &str,
        address: &str,
    ) -> (TransactionId, String, Result<(), hodor_kernel::DomainError>) {
        let started = self
            .service
            .start(
                &self.tenant,
                ClientInfo {
                    address: Some(address.to_owned()),
                    description: None,
                },
            )
            .await
            .expect("start");
        let secret = started.secret.expose().clone();
        let asked = self
            .service
            .challenge(
                &self.tenant,
                started.transaction_id,
                &secret,
                ExternalInput {
                    step: TextMessageAuthenticator::SIGN_IN_KIND.to_owned(),
                    fields: vec![("phone_number".to_owned(), Secret::from(number.to_owned()))],
                },
            )
            .await
            .map(|_| ());
        (started.transaction_id, secret, asked)
    }

    async fn last_code(&self) -> String {
        sqlx::query_scalar(
            "SELECT variables->>'code' FROM notification.message
             WHERE tenant_id = $1 AND channel = 'text_message'
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(self.tenant.tenant_id().as_uuid())
        .fetch_one(self.database.owner())
        .await
        .expect("a text")
    }
}

fn code_input(code: &str) -> StepInput {
    StepInput::External(ExternalInput {
        step: TextMessageAuthenticator::SIGN_IN_KIND.to_owned(),
        fields: vec![("code".to_owned(), Secret::from(code.to_owned()))],
    })
}

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_text_message_code_contract(TextMessageCodePortsUnderTest {
        units_of_work: database.app(),
        codes: &PgTextMessageCodeStore,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_code_presented_many_times_at_once_signs_in_once() {
    let world = world().await;
    let (id, secret, asked) = world.ask("+55 11 91234-5678", "203.0.113.1").await;
    asked.expect("asked");
    let code = world.last_code().await;
    let attempts: Vec<_> = (0..12)
        .map(|_| {
            let (service, tenant, secret, input) = (
                world.service.clone(),
                world.tenant.clone(),
                secret.clone(),
                code_input(&code),
            );
            tokio::spawn(async move { service.submit(&tenant, id, &secret, input).await })
        })
        .collect();
    let mut completed = 0;
    for attempt in attempts {
        match attempt.await.expect("task") {
            // The code takes the place of every required step.
            Ok(SignIn::Completed { session, .. }) => {
                assert_eq!(session.snapshot().methods, ["text_message_code"]);
                completed += 1;
            }
            Ok(other) => panic!("a refusal must change nothing: {other:?}"),
            Err(error) => assert!(
                [
                    "authentication.transaction_modified_concurrently",
                    // Arriving after another attempt completed the sign-in.
                    "authentication.transaction_not_active",
                    "authentication.unexpected_step",
                    "authentication.too_many_attempts",
                ]
                .contains(&error.code()),
                "{error:?}"
            ),
        }
    }
    assert_eq!(completed, 1, "exactly one of the twelve signs in");
    let (user, used): (Option<sqlx::types::Uuid>, Option<hodor_kernel::Timestamp>) = sqlx::query_as(
        "SELECT user_id, used_at FROM authentication.text_message_code WHERE transaction_id = $1",
    )
    .bind(id.as_uuid())
    .fetch_one(world.database.owner())
    .await
    .expect("the row");
    assert_eq!(user, Some(world.ana.as_uuid()));
    assert!(used.is_some());
}

#[tokio::test]
async fn only_hashes_are_stored_and_a_number_of_nobody_keeps_a_row_and_sends_nothing() {
    let world = world().await;
    let (id, _, asked) = world.ask(ANA_PHONE, "203.0.113.2").await;
    asked.expect("asked");
    let code = world.last_code().await;
    let (hash, key, number): (Vec<u8>, Vec<u8>, Option<String>) = sqlx::query_as(
        "SELECT code_hash, number_key, phone_number FROM authentication.text_message_code
         WHERE transaction_id = $1",
    )
    .bind(id.as_uuid())
    .fetch_one(world.database.owner())
    .await
    .expect("the row");
    assert_eq!(hash, Sha256Digest.sha256(code.as_bytes()).to_vec());
    assert_eq!(
        key,
        Sha256Digest
            .sha256(format!("phone:{ANA_PHONE}").as_bytes())
            .to_vec()
    );
    assert_eq!(number, None, "the number of a sign-in is not stored");

    let (nobodys, _, asked) = world.ask("+5521987654321", "203.0.113.2").await;
    asked.expect("the same answer");
    let (user,): (Option<sqlx::types::Uuid>,) = sqlx::query_as(
        "SELECT user_id FROM authentication.text_message_code WHERE transaction_id = $1",
    )
    .bind(nobodys.as_uuid())
    .fetch_one(world.database.owner())
    .await
    .expect("a row all the same");
    assert_eq!(user, None);
    let texts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM notification.message WHERE tenant_id = $1 AND recipient = $2",
    )
    .bind(world.tenant.tenant_id().as_uuid())
    .bind("+5521987654321")
    .fetch_one(world.database.owner())
    .await
    .expect("count");
    assert_eq!(texts, 0, "nothing is texted to a number of nobody");
}

#[tokio::test]
async fn an_address_asks_for_ten_texts_a_minute_at_most() {
    let world = world().await;
    for index in 0..10 {
        let (_, _, asked) = world
            .ask(&format!("+55119000000{index:02}"), "198.51.100.7")
            .await;
        asked.expect("within the limit");
    }
    let (_, _, refused) = world.ask("+5511900000099", "198.51.100.7").await;
    let refused = refused.expect_err("the eleventh");
    assert_eq!(refused.code(), "authentication.too_many_attempts");
    assert!(refused.retry_after_seconds().is_some());
    // Another address is not held back.
    let (_, _, asked) = world.ask("+5511900000098", "198.51.100.8").await;
    asked.expect("another address");
    let counted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tenant.request_counter WHERE endpoint = 'text_message'",
    )
    .fetch_one(world.database.owner())
    .await
    .expect("count");
    assert!(counted > 0, "the endpoint `text_message` is counted");
}

#[tokio::test]
async fn the_text_names_the_host_the_request_reached() {
    let world = world().await;
    let (_, _, asked) = world.ask(ANA_PHONE, "203.0.113.3").await;
    asked.expect("asked at the installation's address");
    let on_host = world
        .tenant
        .clone()
        .at_host(Some("login.acme.test".to_owned()));
    let started = world
        .service
        .start(
            &on_host,
            ClientInfo {
                address: Some("203.0.113.3".to_owned()),
                description: None,
            },
        )
        .await
        .expect("start");
    world
        .service
        .challenge(
            &on_host,
            started.transaction_id,
            started.secret.expose(),
            ExternalInput {
                step: TextMessageAuthenticator::SIGN_IN_KIND.to_owned(),
                fields: vec![(
                    "phone_number".to_owned(),
                    Secret::from(ANA_PHONE.to_owned()),
                )],
            },
        )
        .await
        .expect("asked at the tenant's host");
    let hosts: Vec<String> = sqlx::query_scalar(
        "SELECT variables->>'host' FROM notification.message
         WHERE tenant_id = $1 AND channel = 'text_message'
         ORDER BY created_at, id",
    )
    .bind(world.tenant.tenant_id().as_uuid())
    .fetch_all(world.database.owner())
    .await
    .expect("the texts");
    assert_eq!(hosts, ["login.example.com", "login.acme.test"]);
}
