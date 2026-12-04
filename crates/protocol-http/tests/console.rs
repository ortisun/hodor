//! The console interface, exercised over HTTP against the real contexts
//! running on their in-memory ports.
//!
//! It has the routes of the administration interface and knows who is
//! asking by their session. What is tested here is that difference: the
//! handlers behind the routes are tested in `admin.rs`.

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
use hodor_kernel::{Caller, DomainError, TenantContext, TenantId, Timestamp, UserId};
use hodor_protocol_http::{
    ADMIN_OPERATIONS, AdminState, CONSOLE_SESSION_HOURS, ConsoleState, Limits, ResolvedTenant,
    TenantResolver, TenantStatus, admin_routes, console_routes, public_router,
};
use hodor_session::api::{Assurance, ClientInfo, SessionService, SessionTimeouts, StartSession};
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::TenantService;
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
    acme: TenantContext,
    globex: TenantContext,
}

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
) {
    let stores = hodor_oauth::testing::InMemoryStores::default();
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
        });
    (applications, consents, claim_mappers, client_registration)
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
    hodor_credential::api::TotpService,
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
        webauthn,
        recovery_codes,
    )
    .with_totp(totp.clone());
    (service, keys, totp)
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

fn world() -> World {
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
    let sessions = SessionService::new(
        units(),
        Arc::new(InMemorySessions::default()),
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

    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let oauth = applications(&units_of_work, clock.clone());
    let authorization_parts = authorization_services(&units_of_work, clock.clone());
    let tenants = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(InMemoryTenants::default()),
        Arc::new(InMemoryTenants::default()),
        clock.clone(),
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
    let administration = AdminState {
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
        certificate_signing: None,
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
        tenants: TenantService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(InMemoryTenants::default()),
            Arc::new(InMemoryTenants::default()),
            clock.clone(),
        ),
        // People's factors are tested in `admin.rs`; here no tenant has a
        // row, so only the routes' refusals are reached.
        factors: factors(
            &units_of_work,
            clock.clone(),
            &identity,
            &hodor_tenant::api::TenantService::new(
                units(),
                Arc::new(hodor_tenant::testing::InMemoryTenants::default()),
                Arc::new(hodor_tenant::testing::InMemoryTenants::default()),
                clock.clone(),
            ),
        )
        .0,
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
        api_keys: hodor_credential::api::ApiKeyService::new(
            units(),
            Arc::new(hodor_credential::testing::InMemoryApiKeys::default()),
            Arc::new(FakeDigest),
            Arc::new(SequentialRandom::default()),
            clock.clone(),
        ),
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
        accounts: hodor_authentication::api::AccountService::new(
            units(),
            Arc::new(hodor_authentication::testing::InMemoryVerificationTokens::default()),
            identity.clone(),
            hodor_credential::api::CredentialService::new(
                units(),
                Arc::new(hodor_credential::testing::InMemoryPasswords::default()),
                Arc::new(hodor_credential::testing::FakeHasher::default()),
                clock.clone(),
            ),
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
            .nest("/api/v1/admin", admin_routes(administration.clone()))
            .nest(
                "/console/api",
                console_routes(ConsoleState {
                    administration,
                    digest,
                    clock: clock.clone(),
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
        acme,
        globex,
    }
}

struct Reply {
    status: StatusCode,
    /// The `ETag` of the answer, if it has one.
    tag: Option<String>,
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
                "/t/acme/console/api/me",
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
    format!("/t/acme/console/api{path}")
}

fn new_user() -> Option<serde_json::Value> {
    Some(serde_json::json!({ "email": "new@example.com" }))
}

#[tokio::test]
async fn every_operation_is_refused_without_a_session() {
    let world = world();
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
    let world = world();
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
    assert_eq!(me.body["console_until"], "1970-01-01T12:00:00Z");
}

#[tokio::test]
async fn a_person_without_a_role_is_known_and_may_do_nothing() {
    let world = world();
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
    let world = world();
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
    let world = world();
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
    let world = world();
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
    let world = world();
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

#[tokio::test]
async fn a_sign_in_older_than_the_console_allows_is_refused() {
    let world = world();
    let root = world
        .signed_in("root@example.com", &[Role::TenantAdministrator])
        .await;
    let with = || With {
        cookie: Some(&root.cookie),
        ..With::default()
    };

    world
        .clock
        .advance(Duration::hours(CONSOLE_SESSION_HOURS) - Duration::seconds(1));
    let still = world.send(Method::GET, &console("/users"), with()).await;
    assert_eq!(still.status, StatusCode::OK);

    world.clock.advance(Duration::seconds(1));
    for path in ["/users", "/me"] {
        let late = world.send(Method::GET, &console(path), with()).await;
        assert_eq!(late.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(late.code(), "console.not_authenticated", "{path}");
    }
}

#[tokio::test]
async fn a_session_of_another_tenant_is_not_known_here() {
    let world = world();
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
            "/t/globex/console/api/users",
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
    let world = world();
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
    let world = world();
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
            "/t/acme/api/v1/admin/users",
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
        "/t/acme/api/v1/admin/me",
        "/t/acme/console/api/openapi.json",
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
    let world = world();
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
