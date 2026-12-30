//! The console interface, exercised over HTTP against the real contexts
//! running on their in-memory ports.
//!
//! It has the routes of the administration interface and knows who is
//! asking by their session. What is tested here is that difference: the
//! handlers behind the routes are tested in `admin.rs`.

#[path = "support/personal_data.rs"]
mod personal_data_support;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use hodor_audit::api::AuditService;
use hodor_audit::testing::InMemoryAuditLog;
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_authorization::testing::InMemoryRoleAssignments;
use hodor_credential::api::AccessTokenService;
use hodor_credential::testing::InMemoryAccessTokens;
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, DomainError, TenantContext, Timestamp, UserId};
use hodor_protocol_http::{
    ADMIN_CONDITIONAL_CHANGES, ADMIN_OPERATIONS, ADMIN_RECENT_AUTHENTICATION, AdminState,
    ConsoleState, Limits, ResolvedTenant, TenantResolver, TenantStatus, admin_routes,
    console_routes, public_router,
};
use hodor_session::api::{
    AdministratorSessionService, Assurance, ClientInfo, SessionService, SessionTimeouts,
    StartSession,
};
use hodor_session::testing::{InMemoryAdministratorSessions, InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use http_body_util::BodyExt as _;
use std::sync::Arc;
use time::Duration;
use tower::ServiceExt as _;

struct Tenants {
    acme: TenantContext,
    globex: TenantContext,
}

#[async_trait::async_trait]
impl TenantResolver for Tenants {
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError> {
        let context = match slug {
            "acme" => self.acme.clone(),
            "globex" => self.globex.clone(),
            _ => return Ok(None),
        };
        Ok(Some(ResolvedTenant {
            context,
            status: TenantStatus::Active,
        }))
    }
}

struct World {
    router: Router,
    clock: Arc<FixedClock>,
    identity: IdentityService,
    tokens: AccessTokenService,
    authorization: AuthorizationService,
    sessions: SessionService,
    /// The tenants, for their administrator session policy.
    tenants: TenantService,
    /// People's passwords, for a step-up to check.
    credentials: hodor_credential::api::CredentialService,
    /// Completing a step-up, as the interaction interface would.
    authentication: hodor_authentication::api::AuthenticationService,
    /// People's security keys and passkeys.
    keys_of_people: hodor_credential::testing::InMemoryWebAuthn,
    units_of_work: InMemoryUnitOfWorkFactory,
    acme: TenantContext,
    globex: TenantContext,
    /// The tenants' versions of the templates and the previews kept.
    tenant_messages: hodor_notification::testing::tenant_messages::InMemoryTenantMessages,
}

/// The password every person of this world is given.
const PASSWORD: &str = "a long enough password";

/// Someone signed in: the cookie their browser sends and the CSRF token
/// the console read from `/me`.
struct SignedIn {
    user: UserId,
    cookie: String,
    csrf_token: String,
}

/// The applications use cases on in-memory stores.
fn applications(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
) -> (
    hodor_oauth::api::ApplicationService,
    hodor_oauth::api::ConsentService,
    hodor_oauth::api::ClaimMapperService,
    hodor_oauth::api::ClientRegistrationService,
    hodor_oauth::api::AssertionIssuerService,
) {
    let stores = hodor_oauth::testing::InMemoryStores::default();
    let assertion_issuers = hodor_oauth::testing::assertion_issuer_service(
        Arc::new(units_of_work.clone()),
        &stores,
        &hodor_oauth::testing::AssertionSubjectsOf::new(
            &hodor_oauth::testing::StandingOf::default(),
        ),
        clock.clone(),
    );
    let client_registration = hodor_oauth::testing::client_registration_service(
        Arc::new(units_of_work.clone()),
        &stores,
        clock.clone(),
    );
    let claim_mappers =
        hodor_oauth::api::ClaimMapperService::new(hodor_oauth::api::ClaimMapperPorts {
            units_of_work: Arc::new(units_of_work.clone()),
            clients: Arc::new(stores.clients.clone()),
            mappers: Arc::new(hodor_oauth::testing::InMemoryClaimMappers::new(
                &stores.clients,
            )),
            clock: clock.clone(),
        });
    let consents = hodor_oauth::testing::consent_service(
        Arc::new(units_of_work.clone()),
        &stores,
        clock.clone(),
    );
    let applications =
        hodor_oauth::api::ApplicationService::new(hodor_oauth::api::ApplicationPorts {
            units_of_work: Arc::new(units_of_work.clone()),
            applications: Arc::new(stores.applications),
            clients: Arc::new(stores.clients),
            resource_servers: Arc::new(stores.resource_servers),
            digest: Arc::new(FakeDigest),
            random: Arc::new(hodor_oauth::testing::DistinctRandom),
            clock,
        })
        .with_authorization_details_types(Arc::new(stores.authorization_details_types));
    (
        applications,
        consents,
        claim_mappers,
        client_registration,
        assertion_issuers,
    )
}

/// The use cases of people's factors on in-memory stores, with
/// authenticator applications. Returns the key store too, for a test to
/// give someone a key as a finished registration would.
fn factors(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    identity: &IdentityService,
    tenants: &hodor_tenant::api::TenantService,
) -> (
    hodor_authentication::api::FactorService,
    hodor_credential::testing::InMemoryWebAuthn,
    hodor_credential::api::WebAuthnService,
) {
    let units = || Arc::new(units_of_work.clone());
    let keys = hodor_credential::testing::InMemoryWebAuthn::default();
    let webauthn = hodor_credential::api::WebAuthnService::new(
        units(),
        Arc::new(keys.clone()),
        hodor_credential::api::RelyingParty::from_public_address("https://auth.example")
            .expect("valid"),
        Arc::new(hodor_adapters_crypto::Sha256Digest),
        Arc::new(hodor_adapters_crypto::AwsLcVerifier),
        Arc::new(hodor_adapters_crypto::OsRandom),
        clock.clone(),
    );
    let recovery_codes = hodor_credential::api::RecoveryCodeService::new(
        units(),
        Arc::new(hodor_credential::testing::InMemoryRecoveryCodes::default()),
        Arc::new(hodor_adapters_crypto::Sha256Digest),
        Arc::new(hodor_adapters_crypto::OsRandom),
        clock.clone(),
    );
    let totp = hodor_credential::api::TotpService::new(
        units(),
        Arc::new(hodor_credential::testing::InMemoryTotps::default()),
        Arc::new(hodor_kernel::sealing::testing::FakeSecretBox),
        Arc::new(hodor_credential::testing::FakeHmacSha1),
        Arc::new(hodor_adapters_crypto::OsRandom),
        clock,
    );
    let service = hodor_authentication::api::FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn.clone(),
        recovery_codes,
    )
    .with_totp(totp);
    (service, keys, webauthn)
}

/// The use cases of roles, bindings and policy versions on in-memory
/// stores, with the native engine registered.
fn authorization_services(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
) -> (
    hodor_authorization::api::RoleService,
    hodor_authorization::api::EvaluationService,
    hodor_authorization_opa::api::PolicyService,
    hodor_authorization::api::AccessListService,
) {
    use hodor_authorization::testing::{
        InMemoryEngineBindings, InMemoryNativeRoles, StaticSubjectAttributes,
    };
    use hodor_authorization_opa::testing::{
        InMemoryBundles, InMemoryInstances, InMemoryPolicyVersions, InMemoryPublications,
        InMemorySimulations, InMemoryStatuses, InMemoryUploadedDecisions,
    };
    let units = || -> Arc<dyn hodor_kernel::UnitOfWorkFactory> { Arc::new(units_of_work.clone()) };
    let assignments = hodor_authorization::testing::InMemoryRoleAssignments::default();
    let roles = InMemoryNativeRoles::default();
    let engine = hodor_authorization::api::NativeEngine::new(
        units(),
        Arc::new(assignments.clone()),
        Arc::new(roles.clone()),
        clock.clone(),
    )
    .with_access_lists(Arc::new(roles.clone()));
    let mut registry = hodor_authorization::api::EngineRegistry::new();
    registry.register(Arc::new(engine)).expect("register");
    let evaluation = hodor_authorization::api::EvaluationService::new(
        units(),
        Arc::new(assignments),
        Arc::new(InMemoryEngineBindings::default()),
        Arc::new(StaticSubjectAttributes::default()),
        registry,
        clock.clone(),
    );
    let bundles = hodor_authorization_opa::api::BundleService::new(
        Arc::new(InMemoryInstances::default()),
        Arc::new(InMemoryBundles::default()),
        Arc::new(InMemoryStatuses::default()),
        Arc::new(InMemoryUploadedDecisions::default()),
        units(),
        Arc::new(hodor_adapters_crypto::Sha256Digest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let policies = hodor_authorization_opa::api::PolicyService::new(
        Arc::new(InMemoryPolicyVersions::default()),
        Arc::new(InMemoryPublications::default()),
        Arc::new(InMemorySimulations::default()),
        bundles,
        units(),
        Arc::new(hodor_adapters_crypto::Sha256Digest),
        clock.clone(),
    );
    (
        hodor_authorization::api::RoleService::new(units(), Arc::new(roles.clone()), clock.clone()),
        evaluation,
        policies,
        hodor_authorization::api::AccessListService::new(
            units(),
            Arc::new(roles.clone()),
            Arc::new(roles),
            clock,
        ),
    )
}

async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let digest = Arc::new(FakeDigest);
    let units = || Arc::new(units_of_work.clone());

    let users = Arc::new(InMemoryUsers::default());
    let identity = IdentityService::new(units(), users.clone(), clock.clone());
    let tokens = AccessTokenService::new(
        units(),
        Arc::new(InMemoryAccessTokens::default()),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let authorization = AuthorizationService::new(
        units(),
        Arc::new(InMemoryRoleAssignments::default()),
        clock.clone(),
    );
    let session_rows = InMemorySessions::default();
    let sessions = SessionService::new(
        units(),
        Arc::new(session_rows.clone()),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let audit = AuditService::new(
        units(),
        Arc::new(InMemoryAuditLog::default()),
        digest.clone(),
        clock.clone(),
    );

    let oauth = applications(&units_of_work, clock.clone());
    let authorization_parts = authorization_services(&units_of_work, clock.clone());
    let tenant_rows = InMemoryTenants::default();
    let domain_rows = hodor_tenant::testing::InMemoryDomains::default();
    let tenants = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows.clone()),
        clock.clone(),
    );
    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let created = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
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
    let (factor_service, keys_of_people, webauthn) =
        factors(&units_of_work, clock.clone(), &identity, &tenants);
    let credentials = hodor_credential::api::CredentialService::new(
        units(),
        Arc::new(hodor_credential::testing::InMemoryPasswords::default()),
        Arc::new(hodor_credential::testing::FakeHasher::default()),
        clock.clone(),
    );
    let authentication = sign_ins(
        &units_of_work,
        clock.clone(),
        &identity,
        &credentials,
        &sessions,
        &tenants,
        webauthn,
    );
    let groups_and_organizations = memberships(
        &units_of_work,
        clock.clone(),
        users.clone(),
        &identity,
        &tenants,
    );
    let idempotency_keys = hodor_tenant::testing::InMemoryIdempotencyKeys::default();
    let resource_locks = hodor_tenant::testing::InMemoryResourceLocks::default();
    let tenant_messages =
        hodor_notification::testing::tenant_messages::InMemoryTenantMessages::default();
    let administration = AdminState {
        flows: None,
        tokens: tokens.clone(),
        authorization: authorization.clone(),
        identity: identity.clone(),
        attributes: hodor_identity::api::AttributeService::new(
            units(),
            Arc::new(hodor_identity::testing::InMemoryAttributeSchema::default()),
            users.clone(),
            identity.clone(),
            clock.clone(),
        ),
        sessions: sessions.clone(),
        audit,
        // Identity providers are tested in `admin.rs`; here they are not configured.
        federation: None,
        keys: None,
        key_rotation: hodor_keys::api::RotationPolicy::DEFAULT,
        // Trust domains are tested in `admin.rs`; here none is fetched.
        authority: None,
        workload_access: None,
        trust_domains: hodor_keys::api::TrustDomainService::new(
            hodor_keys::api::TrustDomainPorts {
                units_of_work: units(),
                store: Arc::new(hodor_keys::testing::InMemoryTrustDomains::default()),
                destinations: Arc::new(hodor_keys::testing::FakeBundleEndpoints::default()),
                http: Arc::new(hodor_keys::testing::FakeBundleEndpoints::default()),
                digest: Arc::new(FakeDigest),
                clock: clock.clone(),
            },
        ),
        applications: oauth.0,
        claim_mappers: oauth.2.clone(),
        client_registration: oauth.3.clone(),
        assertion_issuers: oauth.4.clone(),
        client_certificate_authorities: hodor_oauth::api::ClientCertificateAuthorityService::new(
            hodor_oauth::api::ClientCertificateAuthorityPorts {
                units_of_work: units(),
                authorities: Arc::new(
                    hodor_oauth::testing::InMemoryClientCertificateAuthorities::default(),
                ),
                certificates: Arc::new(hodor_adapters_crypto::X509CertificateCheck),
                clock: clock.clone(),
            },
        ),
        consents: oauth.1,
        tenants: tenants.clone(),
        // People's factors are tested in `admin.rs`; here they count for
        // the rule of a security key or a passkey.
        factors: factor_service.clone(),
        decisions: hodor_authorization::api::DecisionLog::new(
            Arc::new(units_of_work.clone()),
            Arc::new(hodor_authorization::testing::InMemoryDecisionLog::default()),
            Arc::new(SequentialRandom::default()),
            clock.clone(),
        ),
        roles: authorization_parts.0,
        access_lists: authorization_parts.3,
        evaluation: authorization_parts.1,
        policies: Some(authorization_parts.2),
        public_url: "https://auth.example".to_owned(),
        groups: groups_and_organizations.0,
        organizations: groups_and_organizations.1,
        invitations: groups_and_organizations.2,
        workloads: hodor_identity::api::WorkloadService::new(
            units(),
            identity.clone(),
            Arc::new(hodor_identity::testing::InMemoryWorkloads::over(
                (*users).clone(),
            )),
            Arc::new(hodor_identity::testing::RecordingWorkloadAccess::default()),
            clock.clone(),
        ),
        // Webhooks are tested in `admin.rs`; here they are not configured.
        webhooks: None,
        alerts: hodor_webhooks::api::AlertService::new(
            units(),
            Arc::new(hodor_webhooks::testing::InMemoryAlertSettings::default()),
            clock.clone(),
        ),
        audit_streams: {
            let streams = hodor_webhooks::testing::InMemoryStreams::default();
            hodor_webhooks::api::AuditStreamService::new(hodor_webhooks::api::AuditStreamPorts {
                units_of_work: units(),
                streams: Arc::new(streams.clone()),
                records: Arc::new(streams),
                secrets: None,
                destinations: Arc::new(hodor_webhooks::testing::FakeDestinations),
                syslog: Arc::new(hodor_webhooks::testing::RecordingSyslog::default()),
                random: Arc::new(SequentialRandom::default()),
                clock: clock.clone(),
            })
        },
        api_keys: hodor_credential::api::ApiKeyService::new(
            units(),
            Arc::new(hodor_credential::testing::InMemoryApiKeys::default()),
            Arc::new(FakeDigest),
            Arc::new(SequentialRandom::default()),
            clock.clone(),
        )
        .retired(),
        backchannel_answers: {
            let stores = hodor_oauth::testing::InMemoryStores::default();
            hodor_oauth::api::BackchannelAnswers::new(hodor_oauth::api::BackchannelAnswerPorts {
                units_of_work: units(),
                requests: Arc::new(hodor_oauth::testing::InMemoryBackchannelRequests::default()),
                clients: Arc::new(stores.clients),
                applications: Arc::new(stores.applications),
                resource_servers: Arc::new(stores.resource_servers),
                clock: clock.clone(),
            })
        },
        request_limit_ceilings: hodor_tenant::api::RequestLimitCeilings::default(),
        guards: hodor_tenant::api::InterfaceGuards::new(hodor_tenant::api::InterfaceGuardPorts {
            units_of_work: Arc::new(units_of_work.clone()),
            keys: Arc::new(idempotency_keys.clone()),
            locks: Arc::new(resource_locks.clone()),
            secrets: Some(Arc::new(hodor_kernel::sealing::testing::FakeSecretBox)),
            digest: Arc::new(FakeDigest),
            clock: clock.clone(),
        }),
        tenant_purge: hodor_tenant::testing::in_memory_purge(
            Arc::new(units_of_work.clone()),
            InMemoryTenants::default(),
            clock.clone(),
        ),
        break_glass: hodor_identity::api::BreakGlassService::new(
            units(),
            Arc::new(hodor_identity::testing::InMemoryBreakGlassAccounts::over(
                (*users).clone(),
            )),
            users.clone(),
            clock.clone(),
        ),
        support_grants: hodor_tenant::testing::in_memory_support_grants(
            units(),
            hodor_tenant::testing::InMemorySupportGrants::default(),
            tenant_rows.clone(),
            clock.clone(),
        ),
        domains: hodor_tenant::testing::in_memory_domains(
            units(),
            domain_rows.clone(),
            hodor_tenant::testing::FakeResolver::default(),
            clock.clone(),
        ),
        hosts: hodor_tenant::testing::in_memory_hosts(
            units(),
            domain_rows,
            tenant_rows.clone(),
            clock.clone(),
            hodor_tenant::api::HostOffer::none(),
        ),
        routing: hodor_federation::api::RoutingService::new(hodor_federation::api::RoutingPorts {
            units_of_work: units(),
            rules: Arc::new(hodor_federation::testing::InMemoryRoutingRules::default()),
            providers: Arc::new(hodor_federation::testing::InMemoryFederation::default()),
            verified: Arc::new(hodor_federation::testing::InMemoryVerifiedDomains::default()),
            clock: clock.clone(),
        }),
        branding: hodor_tenant::testing::in_memory_branding(
            units(),
            tenant_rows.clone(),
            hodor_tenant::testing::InMemoryLogos::default(),
            clock.clone(),
        ),
        messages: hodor_notification::api::MessageService::new(
            hodor_notification::api::MessagePorts {
                units_of_work: units(),
                templates: Arc::new(tenant_messages.clone()),
                senders: Arc::new(tenant_messages.clone()),
                brand: Arc::new(
                    hodor_notification::testing::tenant_messages::FixedBrand::default(),
                ),
                domains: Arc::new(
                    hodor_notification::testing::tenant_messages::HeldDomains::default(),
                ),
                clock: clock.clone(),
            },
            false,
        ),
        posture: hodor_tenant::testing::in_memory_posture(
            units(),
            hodor_tenant::testing::InMemoryPosture::default(),
            tenant_rows,
            clock.clone(),
        ),
        personal_data: personal_data_support::personal_data(
            &units_of_work,
            &clock,
            &identity,
            &factor_service,
            &sessions,
        ),
        accounts: hodor_authentication::api::AccountService::new(
            units(),
            Arc::new(hodor_authentication::testing::InMemoryVerificationTokens::default()),
            identity.clone(),
            credentials.clone(),
            sessions.clone(),
            tenants.clone(),
            hodor_notification::api::Notifier::new(
                Arc::new(hodor_notification::testing::InMemoryMessages::default()),
                clock.clone(),
            ),
            hodor_authentication::api::AttemptGuard::new(
                units(),
                Arc::new(hodor_authentication::testing::InMemoryAttempts::default()),
                digest.clone(),
                clock.clone(),
            ),
            digest.clone(),
            Arc::new(SequentialRandom::default()),
            clock.clone(),
            "https://auth.example",
        ),
    };
    let router = public_router(
        Arc::new(Tenants {
            acme: acme.clone(),
            globex: globex.clone(),
        }),
        Router::new()
            .nest(
                "/api/v1/administration",
                admin_routes(administration.clone()),
            )
            .nest(
                "/console/api",
                console_routes(ConsoleState {
                    administration,
                    digest,
                    clock: clock.clone(),
                    administrators: AdministratorSessionService::new(
                        units(),
                        Arc::new(InMemoryAdministratorSessions::new(session_rows)),
                        clock.clone(),
                    ),
                    authentication: authentication.clone(),
                }),
            ),
        Router::new(),
        Limits::default(),
    );

    World {
        router,
        clock,
        identity,
        tokens,
        authorization,
        sessions,
        tenants,
        credentials,
        authentication,
        keys_of_people,
        units_of_work,
        acme,
        globex,
        tenant_messages,
    }
}

/// Signing in on in-memory stores: an identifier, a password, and a
/// security key or a passkey when the person has one and must, as the
/// server runs it.
fn sign_ins(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    identity: &IdentityService,
    credentials: &hodor_credential::api::CredentialService,
    sessions: &SessionService,
    tenants: &TenantService,
    webauthn: hodor_credential::api::WebAuthnService,
) -> hodor_authentication::api::AuthenticationService {
    use hodor_authentication::api::{
        AuthFlow, Condition, FlowEngine, IdentifierAuthenticator, PasswordAuthenticator,
        Requirement, WebAuthnAuthenticator,
    };
    let units = || Arc::new(units_of_work.clone());
    let digest = Arc::new(FakeDigest);
    let guard = hodor_authentication::api::AttemptGuard::new(
        units(),
        Arc::new(hodor_authentication::testing::InMemoryAttempts::default()),
        digest.clone(),
        clock.clone(),
    );
    let engine = FlowEngine::new()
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
        .with(Arc::new(WebAuthnAuthenticator::new(webauthn)));
    hodor_authentication::api::AuthenticationService::new(
        units(),
        Arc::new(hodor_authentication::testing::InMemoryTransactions::default()),
        engine,
        AuthFlow::built_in().with_step(
            WebAuthnAuthenticator::KIND,
            WebAuthnAuthenticator::KIND,
            Requirement::Conditional(Condition::MultiFactorNotReached),
        ),
        identity.clone(),
        sessions.clone(),
        tenants.clone(),
        digest,
        Arc::new(SequentialRandom::default()),
        clock,
    )
    .expect("the flow is valid")
}

struct Reply {
    status: StatusCode,
    /// The `ETag` of the answer, if it has one.
    tag: Option<String>,
    /// The cookies the answer sets.
    cookies: Vec<String>,
    body: serde_json::Value,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

/// What a request carries besides its method and path.
#[derive(Default)]
struct With<'a> {
    cookie: Option<&'a str>,
    csrf_token: Option<&'a str>,
    origin: Option<&'a str>,
    authorization: Option<&'a str>,
    if_match: Option<&'a str>,
    support_grant: Option<&'a str>,
    body: Option<serde_json::Value>,
}

impl World {
    async fn user(&self, tenant: &TenantContext, email: &str, roles: &[Role]) -> UserId {
        let user = self
            .identity
            .create(
                tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("user")
            .id();
        let password = hodor_kernel::Secret::from(PASSWORD.to_owned());
        self.credentials
            .set_password(
                tenant,
                user,
                hodor_credential::api::NewPassword {
                    password: &password,
                    rules: hodor_credential::api::PasswordRules {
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
        for role in roles {
            self.authorization
                .assign(tenant, user, *role, Caller::system())
                .await
                .expect("role");
        }
        user
    }

    /// Signs a user in, with a session the tenant lets live for a day.
    async fn cookie_for(&self, tenant: &TenantContext, user: UserId) -> String {
        let token = self
            .sessions
            .start(
                tenant,
                StartSession {
                    user_id: user,
                    assurance: Assurance::SingleFactor,
                    methods: vec!["password".to_owned()],
                    timeouts: SessionTimeouts {
                        idle: Duration::hours(24),
                        absolute: Duration::hours(24),
                    },
                    client: ClientInfo {
                        address: Some("203.0.113.9".to_owned()),
                        description: Some("Example Browser".to_owned()),
                    },
                },
                Caller::system(),
            )
            .await
            .expect("session")
            .1;
        format!("__Secure-hodor_session={}", token.expose())
    }

    /// A person of Acme with the given roles, signed in, as the console
    /// knows them after asking `/me`.
    async fn signed_in(&self, email: &str, roles: &[Role]) -> SignedIn {
        let user = self.user(&self.acme, email, roles).await;
        let cookie = self.cookie_for(&self.acme, user).await;
        let me = self
            .send(
                Method::GET,
                "/tenants/acme/console/api/me",
                With {
                    cookie: Some(&cookie),
                    ..With::default()
                },
            )
            .await;
        assert_eq!(me.status, StatusCode::OK, "{}", me.body);
        SignedIn {
            user,
            cookie,
            csrf_token: me.body["csrf_token"].as_str().expect("token").to_owned(),
        }
    }

    async fn send(&self, method: Method, path: &str, with: With<'_>) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "auth.example");
        if let Some(cookie) = with.cookie {
            request = request.header(header::COOKIE, cookie);
        }
        if let Some(token) = with.csrf_token {
            request = request.header("x-csrf-token", token);
        }
        if let Some(origin) = with.origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some(value) = with.authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        if let Some(value) = with.if_match {
            request = request.header(header::IF_MATCH, value);
        }
        if let Some(value) = with.support_grant {
            request = request.header("hodor-support-grant", value);
        }
        let request = match with.body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes();
        Reply {
            status: parts.status,
            tag: parts
                .headers
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned),
            cookies: parts
                .headers
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .map(str::to_owned)
                .collect(),
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }
}

/// A path of the table of operations, with identifiers in place of its
/// parameters.
fn concrete(path: &str) -> String {
    path.replace("{user_id}", &UserId::generate().to_string())
        .replace("{session_id}", "0193f1c2-0000-7000-8000-000000000000")
}

fn console(path: &str) -> String {
    format!("/tenants/acme/console/api{path}")
}

fn new_user() -> Option<serde_json::Value> {
    Some(serde_json::json!({ "email": "new@example.com" }))
}

#[tokio::test]
async fn every_operation_is_refused_without_a_session() {
    let world = world().await;
    for (method, path, _) in ADMIN_OPERATIONS {
        let method: Method = method.parse().expect("method");
        let reply = world
            .send(method.clone(), &console(&concrete(path)), With::default())
            .await;
        // The certificate authority is off in this world: its operations
        // are not routed at all.
        if path.starts_with("/certificate-authority") {
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
            continue;
        }
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.code(), "console.not_authenticated", "{method} {path}");
    }
    let me = world
        .send(Method::GET, &console("/me"), With::default())
        .await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.code(), "console.not_authenticated");
}

#[tokio::test]
async fn me_says_who_the_person_is_and_what_they_may_do() {
    let world = world().await;
    let ana = world
        .signed_in("ana@example.com", &[Role::TenantAuditor])
        .await;

    let me = world
        .send(
            Method::GET,
            &console("/me"),
            With {
                cookie: Some(&ana.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["id"], ana.user.to_string());
    assert_eq!(me.body["roles"], serde_json::json!(["tenant_auditor"]));
    let permissions: Vec<&str> = me.body["permissions"]
        .as_array()
        .expect("permissions")
        .iter()
        .filter_map(|permission| permission.as_str())
        .collect();
    assert!(permissions.contains(&"audit:read"), "{permissions:?}");
    assert!(!permissions.contains(&"users:write"), "{permissions:?}");
    // The auditor holds it, but the authority is off in this world.
    assert!(
        !permissions.contains(&"certificate-authority:read"),
        "{permissions:?}"
    );
    assert_eq!(me.body["signed_in_at"], "1970-01-01T00:00:00Z");
    // The tenant lets the session live for a day; the console does not.
    assert_eq!(
        me.body["console_session"],
        serde_json::json!({
            "state": "active",
            "started_at": "1970-01-01T00:00:00Z",
            "until": "1970-01-01T12:00:00Z",
            "idle_timeout_seconds": 900,
        })
    );
}

#[tokio::test]
async fn a_person_without_a_role_is_known_and_may_do_nothing() {
    let world = world().await;
    let bia = world.signed_in("bia@example.com", &[]).await;

    let me = world
        .send(
            Method::GET,
            &console("/me"),
            With {
                cookie: Some(&bia.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(me.body["roles"], serde_json::json!([]));
    assert_eq!(me.body["permissions"], serde_json::json!([]));

    let users = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&bia.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(users.status, StatusCode::FORBIDDEN);
    assert_eq!(users.code(), "admin.forbidden");
}

#[tokio::test]
async fn a_session_reads_and_with_its_token_changes() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;

    let users = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&root.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.body);
    assert_eq!(users.body["items"].as_array().map(Vec::len), Some(1));

    let created = world
        .send(
            Method::POST,
            &console("/users"),
            With {
                cookie: Some(&root.cookie),
                csrf_token: Some(&root.csrf_token),
                origin: Some("https://auth.example"),
                body: new_user(),
                ..With::default()
            },
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["identifiers"][0]["value"], "new@example.com");
}

#[tokio::test]
async fn a_change_without_the_token_of_the_session_is_refused() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;

    for csrf_token in [None, Some("not-the-token")] {
        let reply = world
            .send(
                Method::POST,
                &console("/users"),
                With {
                    cookie: Some(&root.cookie),
                    csrf_token,
                    body: new_user(),
                    ..With::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{csrf_token:?}");
        assert_eq!(reply.code(), "request.csrf_token_invalid", "{csrf_token:?}");
    }

    let users = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&root.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(
        users.body["items"].as_array().map(Vec::len),
        Some(1),
        "nobody was created"
    );
}

#[tokio::test]
async fn a_change_from_another_site_is_refused_even_with_the_token() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;

    let reply = world
        .send(
            Method::POST,
            &console("/users"),
            With {
                cookie: Some(&root.cookie),
                csrf_token: Some(&root.csrf_token),
                origin: Some("https://elsewhere.example"),
                body: new_user(),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.code(), "request.cross_origin");
}

#[tokio::test]
async fn a_role_without_the_permission_is_refused() {
    let world = world().await;
    let auditor = world
        .signed_in("auditor@example.com", &[Role::TenantAuditor])
        .await;

    let reply = world
        .send(
            Method::POST,
            &console("/users"),
            With {
                cookie: Some(&auditor.cookie),
                csrf_token: Some(&auditor.csrf_token),
                body: new_user(),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.code(), "admin.forbidden");
}

impl World {
    fn reading(cookie: &str) -> With<'_> {
        With {
            cookie: Some(cookie),
            ..With::default()
        }
    }

    fn changing<'a>(person: &'a SignedIn, body: serde_json::Value) -> With<'a> {
        With {
            cookie: Some(&person.cookie),
            csrf_token: Some(&person.csrf_token),
            origin: Some("https://auth.example"),
            body: Some(body),
            ..With::default()
        }
    }

    /// Starts a step-up through the console interface and completes it
    /// with the password, as the console's dialog would through the
    /// interaction interface. Answers the cookie of the raised session.
    async fn step_up(&self, person: &SignedIn) -> String {
        use hodor_authentication::api::{SignIn, StepInput, TransactionId};
        let started = self
            .send(
                Method::POST,
                &console("/step-up"),
                World::changing(person, serde_json::json!({})),
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{}", started.body);
        assert_eq!(started.body["status"], "pending");
        assert_eq!(started.body["step"], "password");
        assert!(started.body["csrf_token"].is_string());
        let cookie = started
            .cookies
            .iter()
            .find(|cookie| cookie.starts_with("__Secure-hodor_signin="))
            .expect("the sign-in cookie of the step-up");
        assert!(
            cookie.contains("Path=/tenants/acme/interaction"),
            "{cookie}"
        );
        let value = cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value)
            .expect("a value");
        let (id, secret) = value.split_once('.').expect("id.secret");
        let id: TransactionId = id.parse().expect("a transaction");
        let completed = self
            .authentication
            .submit(
                &self.acme,
                id,
                secret,
                StepInput::Password(hodor_kernel::Secret::from(PASSWORD.to_owned())),
            )
            .await
            .expect("the password");
        let SignIn::Completed { token, .. } = completed else {
            panic!("the step-up completes with the password: {completed:?}");
        };
        format!("__Secure-hodor_session={}", token.expose())
    }

    /// The CSRF token and the state of the administrator session `GET /me`
    /// answers for a cookie.
    async fn me(&self, cookie: &str) -> Reply {
        self.send(Method::GET, &console("/me"), World::reading(cookie))
            .await
    }

    async fn change_policy(&self, tenant: &TenantContext, idle_minutes: u32, rule: bool) {
        let mut settings = self
            .tenants
            .get(tenant)
            .await
            .expect("tenant")
            .snapshot()
            .settings
            .clone();
        settings.administrator_sessions.idle_timeout_seconds = idle_minutes * 60;
        settings.administrator_sessions.phishing_resistant_required = rule;
        self.tenants
            .change_settings(tenant, settings, Caller::system())
            .await
            .expect("settings");
    }

    /// Gives a person a key, as a finished registration would.
    async fn give_key(&self, user: UserId) {
        use hodor_credential::api::WebAuthnStore as _;
        use hodor_kernel::Clock as _;
        use hodor_kernel::UnitOfWorkFactory as _;
        let key = hodor_credential::testing::stored_credential(
            user,
            hodor_credential::api::WebAuthnCredentialId::generate()
                .as_uuid()
                .as_bytes()
                .to_vec(),
            self.clock.now(),
        );
        let mut uow = self.units_of_work.begin(&self.acme).await.expect("begin");
        self.keys_of_people
            .insert(uow.as_mut(), &key)
            .await
            .expect("insert");
        uow.commit().await.expect("commit");
    }
}

#[tokio::test]
async fn an_idle_console_session_is_refused_while_the_persons_session_still_works() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let token = root.cookie.trim_start_matches("__Secure-hodor_session=");

    world
        .clock
        .advance(Duration::minutes(15) - Duration::seconds(1));
    let still = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(still.status, StatusCode::OK, "{}", still.body);

    world.clock.advance(Duration::minutes(15));
    let idle = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(idle.status, StatusCode::UNAUTHORIZED);
    assert_eq!(idle.code(), "console.reauthentication_required");
    assert!(idle.body.get("assurance").is_none(), "{}", idle.body);
    let me = world.me(&root.cookie).await;
    assert_eq!(me.status, StatusCode::OK, "/me is never refused for it");
    assert_eq!(
        me.body["console_session"],
        serde_json::json!({ "state": "reauthentication_required" })
    );
    // The person's own session, which the account pages use, still works.
    let session = world
        .sessions
        .find_by_token(&world.acme, token)
        .await
        .expect("find");
    assert!(session.is_some(), "the person's session is still active");
}

#[tokio::test]
async fn console_requests_keep_it_and_12_hours_end_it_whatever_the_activity() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let mut minutes = 0;
    while minutes < 12 * 60 - 14 {
        world.clock.advance(Duration::minutes(14));
        minutes += 14;
        let reply = world
            .send(
                Method::GET,
                &console("/users"),
                World::reading(&root.cookie),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "after {minutes} minutes");
    }
    world.clock.advance(Duration::minutes(12 * 60 - minutes));
    let late = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(late.code(), "console.reauthentication_required");
}

#[tokio::test]
async fn a_shorter_idle_limit_of_the_tenant_applies_at_once_and_to_it_only() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    world.change_policy(&world.globex, 5, true).await;
    world.clock.advance(Duration::minutes(6));
    let reply = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "another tenant's policy does not reach Acme: {}",
        reply.body
    );

    world.change_policy(&world.acme, 5, false).await;
    world.clock.advance(Duration::minutes(5));
    let reply = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(reply.code(), "console.reauthentication_required");
}

#[tokio::test]
async fn a_step_up_inside_the_console_starts_a_new_console_session() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    world.clock.advance(Duration::minutes(20));
    let idle = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(idle.code(), "console.reauthentication_required");

    let raised = world.step_up(&root).await;
    let old = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(
        old.code(),
        "console.not_authenticated",
        "the raised session has a new token"
    );
    let me = world.me(&raised).await;
    assert_eq!(me.body["console_session"]["state"], "active", "{}", me.body);
    assert_eq!(
        me.body["console_session"]["started_at"],
        "1970-01-01T00:20:00Z"
    );
    let users = world
        .send(Method::GET, &console("/users"), World::reading(&raised))
        .await;
    assert_eq!(users.status, StatusCode::OK, "{}", users.body);
}

#[tokio::test]
async fn a_step_up_needs_the_token_of_the_session() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let refused = world
        .send(
            Method::POST,
            &console("/step-up"),
            With {
                cookie: Some(&root.cookie),
                origin: Some("https://auth.example"),
                ..With::default()
            },
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "request.csrf_token_invalid");
    let anonymous = world
        .send(Method::POST, &console("/step-up"), With::default())
        .await;
    assert_eq!(anonymous.code(), "console.not_authenticated");
}

#[tokio::test]
async fn a_sensitive_action_without_a_recent_sign_in_is_refused_by_the_server() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let ana = world.user(&world.acme, "ana@example.com", &[]).await;
    let suspend = console(&format!("/users/{ana}:suspend"));
    let reason = || serde_json::json!({ "reason": "left" });

    world
        .clock
        .advance(Duration::minutes(5) + Duration::seconds(1));
    let refused = world
        .send(Method::POST, &suspend, World::changing(&root, reason()))
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.code(), "console.step_up_required");
    assert_eq!(refused.body["max_age"], 300);
    let still = world
        .identity
        .get(&world.acme, ana)
        .await
        .expect("ana")
        .may_sign_in();
    assert!(still, "nothing was done");
    // An action of level 1 needs no recent sign-in.
    let renamed = world
        .send(
            Method::PATCH,
            &console(&format!("/users/{ana}")),
            World::changing(&root, serde_json::json!({ "display_name": "Ana" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);

    let raised = world.step_up(&root).await;
    let me = world.me(&raised).await;
    let after = SignedIn {
        user: root.user,
        cookie: raised,
        csrf_token: me.body["csrf_token"].as_str().expect("token").to_owned(),
    };
    let suspended = world
        .send(Method::POST, &suspend, World::changing(&after, reason()))
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);
}

#[tokio::test]
async fn every_operation_that_needs_a_recent_sign_in_is_refused_without_one() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    world.clock.advance(Duration::minutes(6));
    for (method, path) in ADMIN_RECENT_AUTHENTICATION {
        // The authority is off in this world: its operations are not
        // routed.
        if path.starts_with("/certificate-authority") {
            continue;
        }
        let concrete_path = concrete(path)
            .replace("{key_id}", "k")
            .replace("{name}", "n")
            .replace("{slug}", "globex");
        let method: Method = method.parse().expect("method");
        let reply = world
            .send(
                method.clone(),
                &console(&concrete_path),
                World::changing(&root, serde_json::json!({})),
            )
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNAUTHORIZED, "console.step_up_required"),
            "{method} {path}: {}",
            reply.body
        );
    }
}

#[tokio::test]
async fn a_person_without_the_permission_learns_nothing_of_a_recent_sign_in() {
    let world = world().await;
    let audit = world
        .signed_in("audit@example.com", &[Role::TenantAuditor])
        .await;
    world.clock.advance(Duration::minutes(6));
    let reply = world
        .send(
            Method::POST,
            &console(&format!("/users/{}:suspend", UserId::generate())),
            World::changing(&audit, serde_json::json!({ "reason": "x" })),
        )
        .await;
    assert_eq!(reply.code(), "admin.forbidden");
}

#[tokio::test]
async fn the_administration_interface_does_not_ask_for_a_recent_sign_in() {
    let world = world().await;
    let root = world
        .user(
            &world.acme,
            "root@example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let ana = world.user(&world.acme, "ana@example.com", &[]).await;
    let (_, secret) = world
        .tokens
        .issue(
            &world.acme,
            root,
            "test",
            Duration::hours(1),
            Caller::system(),
        )
        .await
        .expect("token");
    world.clock.advance(Duration::minutes(30));
    let bearer = format!("Bearer {}", secret.expose());
    let reply = world
        .send(
            Method::POST,
            &format!("/tenants/acme/api/v1/administration/users/{ana}:suspend"),
            With {
                authorization: Some(&bearer),
                body: Some(serde_json::json!({ "reason": "left" })),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn under_the_rule_an_administrator_without_a_key_reaches_only_enrollment() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    world.change_policy(&world.acme, 15, true).await;

    let users = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(users.status, StatusCode::FORBIDDEN);
    assert_eq!(users.code(), "console.enrollment_required");
    let me = world.me(&root.cookie).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(
        me.body["console_session"],
        serde_json::json!({ "state": "enrollment_required" })
    );
    let step_up = world
        .send(
            Method::POST,
            &console("/step-up"),
            World::changing(&root, serde_json::json!({})),
        )
        .await;
    assert_eq!(step_up.status, StatusCode::CONFLICT);
    assert_eq!(step_up.code(), "console.step_up_unreachable");

    // With a key, the person is asked to prove who they are with it.
    world.give_key(root.user).await;
    let users = world
        .send(
            Method::GET,
            &console("/users"),
            World::reading(&root.cookie),
        )
        .await;
    assert_eq!(users.status, StatusCode::UNAUTHORIZED);
    assert_eq!(users.code(), "console.reauthentication_required");
    assert_eq!(users.body["assurance"], "phishing_resistant");
    let me = world.me(&root.cookie).await;
    assert_eq!(
        me.body["console_session"],
        serde_json::json!({
            "state": "reauthentication_required",
            "assurance": "phishing_resistant",
        })
    );
    let step_up = world
        .send(
            Method::POST,
            &console("/step-up"),
            World::changing(&root, serde_json::json!({})),
        )
        .await;
    assert_eq!(step_up.status, StatusCode::OK, "{}", step_up.body);
    assert_eq!(step_up.body["step"], "password");
}

#[tokio::test]
async fn the_catalog_of_the_console_names_its_operations_and_only_dangerous_ones_need_a_recent_sign_in()
 {
    let catalog = include_str!("../../../frontend/admin-console/src/actions.ts");
    let start = catalog.find("export const ACTIONS").expect("the catalog");
    let end = catalog[start..].find("} as const").expect("its end") + start;
    let mut checked = 0;
    let mut rest = &catalog[start + "export const ACTIONS = {".len()..end];
    // Each entry is `name: { … }`, on one line or several, with comments
    // between them.
    while let Some(open) = rest.find(": {") {
        let name = rest[..open]
            .rsplit(|character: char| !character.is_alphanumeric())
            .next()
            .unwrap_or_default();
        // The entry ends at the first brace outside a string: a path
        // has braces of its own.
        let mut quoted = false;
        let close = rest[open + 3..]
            .char_indices()
            .find(|(_, character)| {
                if *character == '"' {
                    quoted = !quoted;
                }
                !quoted && *character == '}'
            })
            .map(|(at, _)| at + open + 3)
            .expect("an entry ends");
        let entry = &rest[open + 3..close];
        rest = &rest[close + 1..];
        let level: u8 = entry
            .split("level:")
            .nth(1)
            .and_then(|after| after.split(',').next())
            .and_then(|level| level.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name} has a level"));
        let operations: Vec<&str> = entry
            .split("operations:")
            .nth(1)
            .and_then(|after| after.split('[').nth(1))
            .and_then(|after| after.split(']').next())
            .map(|list| {
                list.split(',')
                    .map(|operation| operation.trim().trim_matches('"'))
                    .filter(|operation| !operation.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        assert!(!operations.is_empty(), "{name} names no operation");
        for operation in operations {
            let (method, path) = operation
                .split_once(' ')
                .unwrap_or_else(|| panic!("{operation} is a method and a path"));
            assert!(
                ADMIN_OPERATIONS
                    .iter()
                    .any(|(m, p, _)| *m == method && *p == path),
                "{name}: {operation} is not an operation of the interface"
            );
            // Decision 0118: an action of level 2 and above needs a recent
            // sign-in, and one below does not.
            if level >= 2 {
                assert!(
                    ADMIN_RECENT_AUTHENTICATION.contains(&(method, path)),
                    "{name}: {operation} is not in the table of operations that need a recent sign-in"
                );
            } else {
                assert!(
                    !ADMIN_RECENT_AUTHENTICATION.contains(&(method, path)),
                    "{name} is below level 2, and {operation} needs a recent sign-in"
                );
            }
            checked += 1;
        }
    }
    assert!(checked >= 90, "only {checked} operations were read");
    for (method, path) in ADMIN_RECENT_AUTHENTICATION {
        assert!(
            ADMIN_OPERATIONS
                .iter()
                .any(|(m, p, _)| m == method && p == path),
            "{method} {path} is not an operation of the interface"
        );
    }
}

#[tokio::test]
async fn the_console_sends_each_change_with_the_tag_of_the_read_the_server_checks() {
    // `READ_OF` in the console's `src/operations.ts` names, for each change
    // that takes `If-Match`, the read whose tag it sends: the server's
    // table of conditional changes, written again (Decision 0118).
    let operations = include_str!("../../../frontend/admin-console/src/operations.ts");
    let start = operations.find("export const READ_OF").expect("the table");
    let body = &operations[start..];
    let body = &body[body.find("= {").expect("its start") + 3..body.find("\n};").expect("its end")];
    let mut console: Vec<(String, String, String)> = Vec::new();
    let mut quoted: Vec<&str> = body.split('"').skip(1).step_by(2).collect();
    while quoted.len() >= 2 {
        let read = quoted.remove(1);
        let change = quoted.remove(0);
        let (method, path) = change
            .split_once(' ')
            .unwrap_or_else(|| panic!("{change} is a method and a path"));
        console.push((method.to_owned(), path.to_owned(), read.to_owned()));
    }
    assert!(
        console.len() >= 40,
        "only {} changes were read",
        console.len()
    );
    for (method, path, read) in &console {
        assert!(
            ADMIN_CONDITIONAL_CHANGES
                .iter()
                .any(|(m, p, r, _)| m == method && p == path && r == read),
            "{method} {path} sends the tag of {read}, which the server does not check it against"
        );
    }
}

#[tokio::test]
async fn a_session_of_another_tenant_is_not_known_here() {
    let world = world().await;
    let user = world
        .user(
            &world.globex,
            "root@example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let cookie = world.cookie_for(&world.globex, user).await;

    let there = world
        .send(
            Method::GET,
            "/tenants/globex/console/api/users",
            With {
                cookie: Some(&cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(there.status, StatusCode::OK);

    let here = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(here.status, StatusCode::UNAUTHORIZED);
    assert_eq!(here.code(), "console.not_authenticated");
}

#[tokio::test]
async fn a_suspended_administrator_loses_the_console() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let other = world
        .signed_in("other@example.com", &[Role::TenantAdministrator])
        .await;

    let suspended = world
        .send(
            Method::POST,
            &console(&format!("/users/{}:suspend", other.user)),
            With {
                cookie: Some(&root.cookie),
                csrf_token: Some(&root.csrf_token),
                body: Some(serde_json::json!({ "reason": "left the company" })),
                ..With::default()
            },
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);

    let reply = world
        .send(
            Method::GET,
            &console("/me"),
            With {
                cookie: Some(&other.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "console.not_authenticated");
}

#[tokio::test]
async fn each_interface_knows_people_in_its_own_way_only() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let (_, secret) = world
        .tokens
        .issue(
            &world.acme,
            root.user,
            "test",
            Duration::hours(1),
            Caller::system(),
        )
        .await
        .expect("token");
    let bearer = format!("Bearer {}", secret.expose());

    // An access token opens the administration interface, not the console's.
    let reply = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                authorization: Some(&bearer),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "console.not_authenticated");

    // A session opens the console's, not the administration interface.
    let reply = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/users",
            With {
                cookie: Some(&root.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "admin.not_authenticated");

    // Who is asking is a question for the console interface alone, and the
    // description for programs is served to programs.
    for path in [
        "/tenants/acme/api/v1/administration/me",
        "/tenants/acme/console/api/openapi.json",
    ] {
        let reply = world
            .send(
                Method::GET,
                path,
                With {
                    cookie: Some(&root.cookie),
                    authorization: Some(&bearer),
                    ..With::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
}

/// Groups, organizations and invitations over the given users.
fn memberships(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    users: Arc<InMemoryUsers>,
    identity: &IdentityService,
    tenants: &TenantService,
) -> (
    hodor_identity::api::GroupService,
    hodor_identity::api::OrganizationService,
    hodor_authentication::api::InvitationService,
) {
    let units = || Arc::new(units_of_work.clone());
    let groups = hodor_identity::api::GroupService::new(
        units(),
        Arc::new(hodor_identity::testing::InMemoryGroups::default()),
        users.clone(),
        Arc::new(hodor_identity::testing::FixedGroupPolicy(5)),
        clock.clone(),
    );
    let organizations = hodor_identity::api::OrganizationService::new(
        units(),
        Arc::new(hodor_identity::testing::InMemoryOrganizations::default()),
        Arc::new(hodor_identity::testing::InMemoryInvitations::default()),
        users,
        clock.clone(),
    );
    let invitations = hodor_authentication::api::InvitationService::new(
        units(),
        hodor_authentication::api::InvitationContexts {
            organizations: organizations.clone(),
            identity: identity.clone(),
            credentials: hodor_credential::api::CredentialService::new(
                units(),
                Arc::new(hodor_credential::testing::InMemoryPasswords::default()),
                Arc::new(hodor_credential::testing::FakeHasher::default()),
                clock.clone(),
            ),
            tenants: tenants.clone(),
            notifier: hodor_notification::api::Notifier::new(
                Arc::new(hodor_notification::testing::InMemoryMessages::default()),
                clock,
            ),
        },
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        "https://auth.example",
    );
    (groups, organizations, invitations)
}

#[tokio::test]
async fn the_console_follows_the_conventions_of_the_interface() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let ana = world.user(&world.acme, "ana@example.com", &[]).await;
    let path = console(&format!("/users/{ana}"));
    let read = world
        .send(
            Method::GET,
            &path,
            With {
                cookie: Some(&root.cookie),
                ..With::default()
            },
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let tag = read.tag.clone().expect("a read answers its tag");
    let change = |if_match: Option<&'static str>, body: serde_json::Value| With {
        cookie: Some(&root.cookie),
        csrf_token: Some(&root.csrf_token),
        origin: Some("https://auth.example"),
        if_match,
        body: Some(body),
        ..With::default()
    };
    let reason = serde_json::json!({ "reason": "left" });
    let stale = world
        .send(
            Method::POST,
            &format!("{path}:suspend"),
            change(Some("\"stale\""), reason.clone()),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale.tag.as_deref(), Some(tag.as_str()));
    let suspended = world
        .send(
            Method::POST,
            &format!("{path}:suspend"),
            With {
                if_match: Some(&tag),
                ..change(None, reason)
            },
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);
    assert_ne!(
        suspended.tag.as_deref(),
        Some(tag.as_str()),
        "a new version"
    );

    let missing = world
        .send(
            Method::PUT,
            &console("/assurance-levels"),
            change(None, serde_json::json!({ "levels": [] })),
        )
        .await;
    assert_eq!(missing.status, StatusCode::PRECONDITION_REQUIRED);
}

#[tokio::test]
async fn the_console_ignores_a_support_grant_header() {
    // A support grant is read through with an access token of the system
    // tenant only; a console session answers as its own person, whatever
    // the header says.
    let world = world().await;
    let grant = UserId::generate().to_string();
    let nobody = world.signed_in("nobody@example.com", &[]).await;
    let refused = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&nobody.cookie),
                support_grant: Some(&grant),
                ..With::default()
            },
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "admin.forbidden");
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let read = world
        .send(
            Method::GET,
            &console("/users"),
            With {
                cookie: Some(&root.cookie),
                support_grant: Some(&grant),
                ..With::default()
            },
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
}

#[tokio::test]
async fn the_posture_is_the_same_through_the_console_and_accepting_needs_a_recent_sign_in() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let (_, secret) = world
        .tokens
        .issue(
            &world.acme,
            root.user,
            "test",
            Duration::hours(1),
            Caller::system(),
        )
        .await
        .expect("token");
    let bearer = format!("Bearer {}", secret.expose());
    let through_the_interface = |path: &'static str| {
        let world = &world;
        let bearer = bearer.clone();
        async move {
            world
                .send(
                    Method::GET,
                    &format!("/tenants/acme/api/v1/administration{path}"),
                    With {
                        authorization: Some(&bearer),
                        ..With::default()
                    },
                )
                .await
        }
    };
    for path in ["/posture", "/posture/findings"] {
        let console_reply = world
            .send(Method::GET, &console(path), World::reading(&root.cookie))
            .await;
        assert_eq!(
            console_reply.status,
            StatusCode::OK,
            "{}",
            console_reply.body
        );
        let interface_reply = through_the_interface(path).await;
        assert_eq!(interface_reply.status, StatusCode::OK);
        let mut console_body = console_reply.body.clone();
        let mut interface_body = interface_reply.body.clone();
        for body in [&mut console_body, &mut interface_body] {
            if let Some(object) = body.as_object_mut() {
                object.remove("computed_at");
            }
        }
        assert_eq!(console_body, interface_body, "{path}");
    }

    // Accepting is refused five minutes after the sign-in, and given once
    // the person proves who they are again.
    let tenant = world.acme.tenant_id().to_string();
    let acceptance = serde_json::json!({
        "check": "fewer_than_two_break_glass_accounts",
        "object_id": tenant,
        "reason": "The accounts are sealed tomorrow",
        "days": 1,
    });
    world.clock.advance(Duration::minutes(6));
    let refused = world
        .send(
            Method::POST,
            &console("/posture/acceptances"),
            World::changing(&root, acceptance.clone()),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::UNAUTHORIZED, "console.step_up_required"),
        "{}",
        refused.body
    );
    let raised = world.step_up(&root).await;
    let me = world.me(&raised).await;
    let after = SignedIn {
        user: root.user,
        cookie: raised,
        csrf_token: me.body["csrf_token"].as_str().expect("token").to_owned(),
    };
    let accepted = world
        .send(
            Method::POST,
            &console("/posture/acceptances"),
            World::changing(&after, acceptance),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.body);
    let posture = world
        .send(
            Method::GET,
            &console("/posture"),
            World::reading(&after.cookie),
        )
        .await;
    assert_eq!(posture.body["findings"]["accepted"], 1);

    // Withdrawing needs the permission only.
    world.clock.advance(Duration::minutes(6));
    let withdrawn = world
        .send(
            Method::DELETE,
            &console(&format!(
                "/posture/acceptances/{}",
                accepted.body["id"].as_str().expect("id")
            )),
            World::changing(&after, serde_json::Value::Null),
        )
        .await;
    assert_eq!(
        withdrawn.status,
        StatusCode::NO_CONTENT,
        "{}",
        withdrawn.body
    );
}

/// A read of the console answered as it is, its headers and its bytes.
async fn raw_get(
    world: &World,
    path: &str,
    cookie: &str,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let request = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header(header::HOST, "auth.example")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("request");
    let response = world
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8(bytes.to_vec()).expect("text"),
    )
}

#[tokio::test]
async fn the_console_shows_a_preview_from_an_answer_of_its_own_to_the_person_who_asked() {
    let world = world().await;
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let version = serde_json::json!({
        "subject": "Confirm your address at {{tenant_name}}",
        "body": "Hello,\n\n[Confirm your address]({{link}})\n"
    });
    let preview = world
        .send(
            Method::POST,
            &console("/message-templates/email_verification/en:preview"),
            World::changing(&root, version.clone()),
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    let address = preview.body["html_address"]
        .as_str()
        .expect("the console's preview has an address")
        .to_owned();
    assert!(
        address.starts_with("/tenants/acme/console/api/message-previews/"),
        "{address}"
    );
    assert_eq!(world.tenant_messages.previews_kept(), 1);

    // The HTML, inert, framed only by the console.
    let (status, headers, html) = raw_get(&world, &address, &root.cookie).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(html, preview.body["html"].as_str().expect("html"));
    let header_of = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(header_of("content-type"), "text/html; charset=utf-8");
    assert_eq!(
        header_of("content-security-policy"),
        hodor_protocol_http::PREVIEW_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        header_of("content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox"
    );
    assert_eq!(header_of("x-content-type-options"), "nosniff");
    assert_eq!(header_of("cache-control"), "no-store");
    assert_eq!(header_of("cross-origin-resource-policy"), "same-origin");
    assert_eq!(header_of("x-frame-options"), "SAMEORIGIN");

    // Another administrator of the tenant does not read it.
    let other = world
        .signed_in("other@example.com", &[Role::TenantAdministrator])
        .await;
    let (status, _, _) = raw_get(&world, &address, &other.cookie).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // An auditor may not preview, and so reads no preview.
    let auditor = world
        .signed_in("auditor@example.com", &[Role::TenantAuditor])
        .await;
    let (status, _, _) = raw_get(&world, &address, &auditor.cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Nobody reads it in another tenant.
    let elsewhere = address.replace("/tenants/acme/", "/tenants/globex/");
    let (status, _, _) = raw_get(&world, &elsewhere, &root.cookie).await;
    assert_ne!(status, StatusCode::OK);
    // Without a session, nothing.
    let (status, _, _) = raw_get(&world, &address, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Five minutes later it is gone.
    world
        .clock
        .advance(Duration::minutes(5) + Duration::seconds(1));
    let (status, _, _) = raw_get(&world, &address, &root.cookie).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A tenant's sender is refused while the installation does not allow
    // it.
    let refused = world
        .send(
            Method::PUT,
            &console("/message-sender"),
            World::changing(
                &root,
                serde_json::json!({ "display_name": "Acme", "address": "no-reply@acme.example" }),
            ),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        refused.body["code"],
        "notification.tenant_senders_not_allowed"
    );
}
