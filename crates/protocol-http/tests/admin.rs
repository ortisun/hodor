//! The administration interface, exercised over HTTP against the real
//! contexts running on their in-memory ports.
//!
//! The refusals are generated from the OpenAPI document: every operation
//! it lists is tried without a token, with tokens that are not good, with
//! a role that lacks the permission and with another tenant's token.

#[path = "support/held_keys.rs"]
mod held_keys_support;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_audit::testing::InMemoryAuditLog;
use hodor_authorization::api::{AuthorizationService, Permission, Role};
use hodor_authorization::testing::InMemoryRoleAssignments;
use hodor_credential::api::AccessTokenService;
use hodor_credential::testing::InMemoryAccessTokens;
use hodor_federation::api::FederationService;
use hodor_federation::testing::InMemoryFederation;
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, DomainError, EventHandler, TenantContext, Timestamp, UnitOfWorkFactory, UserId,
};
use hodor_keys::api::{KeyService, RotationPolicy};
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_protocol_http::{
    ADMIN_OPENAPI, ADMIN_OPERATIONS, AdminState, BrandingState, Limits, ResolvedTenant,
    TenantResolver, TenantStatus, admin_routes, branding_routes, public_router,
    tenant_description_routes,
};
use hodor_session::api::{
    Assurance, ClientInfo, SessionService, SessionTimeouts, SessionToken, StartSession,
};
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use http_body_util::BodyExt as _;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::Duration;
use tower::ServiceExt as _;

struct Tenants {
    acme: TenantContext,
    globex: TenantContext,
    system: TenantContext,
}

#[async_trait::async_trait]
impl TenantResolver for Tenants {
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError> {
        let context = match slug {
            "acme" => self.acme.clone(),
            "globex" => self.globex.clone(),
            "system" => self.system.clone(),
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
    units_of_work: InMemoryUnitOfWorkFactory,
    identity: IdentityService,
    tokens: AccessTokenService,
    authorization: AuthorizationService,
    sessions: SessionService,
    consents: hodor_oauth::api::ConsentService,
    audit: AuditHandler,
    recorded: AtomicUsize,
    acme: TenantContext,
    globex: TenantContext,
    /// The system tenant, the only one that deletes others.
    system: TenantContext,
    /// The tenants, for changing their policy.
    tenants: hodor_tenant::api::TenantService,
    /// People's keys, given as a finished registration would.
    keys_of_people: hodor_credential::testing::InMemoryWebAuthn,
    /// People's authenticator applications.
    totp: hodor_credential::api::TotpService,
    /// People's HOTP tokens.
    hotp: hodor_credential::api::HotpService,
    /// The record of decisions.
    decisions: hodor_authorization::testing::InMemoryDecisionLog,
    /// The webhooks of every tenant, and the outbound client their
    /// deliveries go through.
    webhooks: hodor_webhooks::testing::InMemoryWebhooks,
    endpoints: hodor_webhooks::testing::RecordingEndpoints,
    /// How many committed events were handed to the webhooks fan-out.
    fanned_out: AtomicUsize,
    /// The audit streams of every tenant with the records they read, and
    /// the syslog receivers they write to.
    streams: hodor_webhooks::testing::InMemoryStreams,
    syslog: hodor_webhooks::testing::RecordingSyslog,
    /// The bundle endpoints trust domains are fetched from.
    bundle_endpoints: hodor_keys::testing::FakeBundleEndpoints,
    /// The idempotency keys and locks of the conventions of the interface.
    idempotency_keys: hodor_tenant::testing::InMemoryIdempotencyKeys,
    resource_locks: hodor_tenant::testing::InMemoryResourceLocks,
    /// The administrator of Acme and their token.
    administrator: UserId,
    administrator_token: String,
    /// The messages queued for people, such as a link to a new address.
    messages: hodor_notification::testing::InMemoryMessages,
    /// People's passwords.
    credentials: hodor_credential::api::CredentialService,
    /// People's change of address, as the account page finishes it.
    accounts: hodor_authentication::api::AccountService,
    /// The tenants' break-glass accounts, whose uses a sign-in records.
    break_glass: hodor_identity::api::BreakGlassService,
    /// The support grants of every tenant, which can be made to fail.
    support_grants: hodor_tenant::testing::InMemorySupportGrants,
    /// The domains of every tenant, and the records DNS answers.
    domains: hodor_tenant::testing::InMemoryDomains,
    dns: hodor_tenant::testing::FakeResolver,
    /// The administrators the check against locking out the flow reads.
    flow_administrators: hodor_authentication::testing::NamedAdministrators,
    /// The tenants' versions of the message templates, previews and
    /// senders, and the domains each holds for a sender.
    tenant_messages: hodor_notification::testing::tenant_messages::InMemoryTenantMessages,
    sender_domains: hodor_notification::testing::tenant_messages::HeldDomains,
}

/// Ends a person's sessions when they are suspended or removed, as the
/// server's revoker does with their sessions and grants.
struct EndSessions(SessionService);

#[async_trait::async_trait]
impl hodor_identity::api::PersonAccess for EndSessions {
    async fn revoke_access(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        person: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.0
            .revoke_all_for_user_in(uow, person, None, reason, caller)
            .await
            .map(|_| ())
    }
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
        .with_authorization_details_types(Arc::new(stores.authorization_details_types))
        .with_destinations(Arc::new(hodor_oauth::testing::FakeDestinations))
        .with_sector_documents(Arc::new(sector_documents()));
    (
        applications,
        consents,
        claim_mappers,
        client_registration,
        assertion_issuers,
    )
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
    hodor_credential::api::HotpService,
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
        Arc::new(FakeSecretBox),
        Arc::new(hodor_credential::testing::FakeHmacSha1),
        Arc::new(hodor_adapters_crypto::OsRandom),
        clock.clone(),
    );
    let hotp = hodor_credential::api::HotpService::new(
        units(),
        Arc::new(hodor_credential::testing::InMemoryHotps::default()),
        Arc::new(FakeSecretBox),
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
    .with_totp(totp.clone())
    .with_hotp(hotp.clone());
    (service, keys, totp, hotp)
}

async fn world() -> World {
    world_with_keys(true).await
}

/// The tenants' flows on in-memory stores, signing in with an identifier
/// and a password as the built-in flow of these tests does.
fn flow_service(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    identity: &IdentityService,
    credentials: &hodor_credential::api::CredentialService,
    tenants: &hodor_tenant::api::TenantService,
    administrators: &hodor_authentication::testing::NamedAdministrators,
) -> hodor_authentication::api::FlowService {
    use hodor_authentication::api::{
        AuthFlow, FlowEngine, FlowPorts, FlowService, IdentifierAuthenticator,
        PasswordAuthenticator,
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
        )));
    let stores = hodor_authentication::testing::InMemoryFlows::default();
    FlowService::new(
        FlowPorts {
            units_of_work: units(),
            flows: Arc::new(stores.clone()),
            reports: Arc::new(stores),
            administrators: Arc::new(administrators.clone()),
            applications: None,
            identity: identity.clone(),
            groups: None,
            tenants: tenants.clone(),
            digest,
            clock,
        },
        engine,
        AuthFlow::built_in(),
    )
}

async fn world_with_keys(with_keys: bool) -> World {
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
    let identity = identity.with_person_access(Arc::new(EndSessions(sessions.clone())));

    let providers = InMemoryFederation::default();
    let routing = hodor_federation::api::RoutingService::new(hodor_federation::api::RoutingPorts {
        units_of_work: units(),
        rules: Arc::new(hodor_federation::testing::InMemoryRoutingRules::default()),
        providers: Arc::new(providers.clone()),
        verified: Arc::new(hodor_federation::testing::InMemoryVerifiedDomains::default()),
        clock: clock.clone(),
    });
    let federation = FederationService::new(
        units(),
        Arc::new(providers.clone()),
        Arc::new(providers.clone()),
        Arc::new(FakeSecretBox),
        clock.clone(),
    )
    .allowing_directory_hosts(&["ldap.example.com:636".to_owned()])
    .with_held_keys(Arc::new(held_keys_support::Held::new()));

    let keys = with_keys.then(|| {
        KeyService::new(
            units(),
            Arc::new(InMemoryKeys::default()),
            Arc::new(FakeKeyProvider),
            clock.clone(),
        )
    });

    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        units(),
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
    let system = tenants
        .create(
            CreateTenant {
                slug: "system".to_owned(),
                display_name: "System".to_owned(),
                open_registration: false,
                system: true,
            },
            Caller::system(),
        )
        .await
        .expect("system tenant");
    let system = TenantContext::assume(system.id());
    let (factor_service, keys_of_people, totp, hotp) =
        factors(&units_of_work, clock.clone(), &identity, &tenants);
    let oauth = applications(&units_of_work, clock.clone());
    let decision_store = hodor_authorization::testing::InMemoryDecisionLog::default();
    let authorization_parts = authorization_services(&units_of_work, clock.clone());
    let groups_and_organizations = memberships(
        &units_of_work,
        clock.clone(),
        users.clone(),
        &identity,
        &tenants,
    );
    // The groups a provider's mappings give are the tenant's own.
    let federation =
        federation.with_mapped_groups(Arc::new(providers), groups_and_organizations.0.clone());
    let webhook_rows = hodor_webhooks::testing::InMemoryWebhooks::default();
    let webhooks = with_keys.then(|| {
        hodor_webhooks::api::WebhookService::new(
            units(),
            Arc::new(webhook_rows.clone()),
            Arc::new(webhook_rows.clone()),
            Arc::new(FakeSecretBox),
            Arc::new(hodor_webhooks::testing::FakeDestinations),
            Arc::new(SequentialRandom::default()),
            clock.clone(),
        )
    });
    let streams = hodor_webhooks::testing::InMemoryStreams::default();
    let syslog = hodor_webhooks::testing::RecordingSyslog::default();
    let alerts = hodor_webhooks::api::AlertService::new(
        units(),
        Arc::new(hodor_webhooks::testing::InMemoryAlertSettings::default()),
        clock.clone(),
    );
    let audit_streams =
        hodor_webhooks::api::AuditStreamService::new(hodor_webhooks::api::AuditStreamPorts {
            units_of_work: units(),
            streams: Arc::new(streams.clone()),
            records: Arc::new(streams.clone()),
            secrets: with_keys.then(|| Arc::new(FakeSecretBox) as Arc<dyn hodor_kernel::SecretBox>),
            destinations: Arc::new(hodor_webhooks::testing::FakeDestinations),
            syslog: Arc::new(syslog.clone()),
            random: Arc::new(SequentialRandom::default()),
            clock: clock.clone(),
        });
    let bundle_endpoints = hodor_keys::testing::FakeBundleEndpoints::default();
    let trust_domain_rows = hodor_keys::testing::InMemoryTrustDomains::default();
    // The certificate authority is on, for development, wherever the
    // installation has keys: its key is made by the local provider.
    let authority = with_keys.then(|| {
        let root = hodor_adapters_crypto::SecretKeys::generate(&hodor_adapters_crypto::OsRandom);
        let root = hodor_adapters_crypto::SecretKeys::parse(&hodor_kernel::Secret::new(format!(
            "root:{}",
            root.expose()
        )))
        .expect("root keys");
        let provider = Arc::new(hodor_adapters_crypto::LocalKeyProvider::new(Arc::new(root)));
        hodor_keys::api::AuthorityService::new(
            hodor_keys::api::AuthorityPorts {
                units_of_work: units(),
                store: Arc::new(hodor_keys::testing::InMemoryAuthorities::default()),
                trust_domains: Arc::new(trust_domain_rows.clone()),
                intermediates: Arc::new(hodor_keys::testing::InMemoryIntermediates::default()),
                maker: provider.clone(),
                signer: provider,
                certificates: Arc::new(hodor_adapters_crypto::X509Certificates),
                digest: Arc::new(FakeDigest),
                clock: clock.clone(),
            },
            true,
        )
    });
    let trust_domains =
        hodor_keys::api::TrustDomainService::new(hodor_keys::api::TrustDomainPorts {
            units_of_work: units(),
            store: Arc::new(trust_domain_rows),
            destinations: Arc::new(bundle_endpoints.clone()),
            http: Arc::new(bundle_endpoints.clone()),
            digest: Arc::new(FakeDigest),
            clock: clock.clone(),
        });
    let idempotency_keys = hodor_tenant::testing::InMemoryIdempotencyKeys::default();
    let resource_locks = hodor_tenant::testing::InMemoryResourceLocks::default();
    let messages = hodor_notification::testing::InMemoryMessages::default();
    let credentials = hodor_credential::api::CredentialService::new(
        units(),
        Arc::new(hodor_credential::testing::InMemoryPasswords::default()),
        Arc::new(hodor_credential::testing::FakeHasher::default()),
        clock.clone(),
    );
    let accounts = hodor_authentication::api::AccountService::new(
        units(),
        Arc::new(hodor_authentication::testing::InMemoryVerificationTokens::default()),
        identity.clone(),
        credentials.clone(),
        sessions.clone(),
        tenants.clone(),
        hodor_notification::api::Notifier::new(Arc::new(messages.clone()), clock.clone()),
        hodor_authentication::api::AttemptGuard::new(
            units(),
            Arc::new(hodor_authentication::testing::InMemoryAttempts::default()),
            digest.clone(),
            clock.clone(),
        ),
        digest,
        Arc::new(SequentialRandom::default()),
        clock.clone(),
        "https://auth.example",
    );
    let break_glass = hodor_identity::api::BreakGlassService::new(
        units(),
        Arc::new(hodor_identity::testing::InMemoryBreakGlassAccounts::over(
            (*users).clone(),
        )),
        users.clone(),
        clock.clone(),
    );
    let support_grants = hodor_tenant::testing::InMemorySupportGrants::default();
    let domains = hodor_tenant::testing::InMemoryDomains::default();
    let dns = hodor_tenant::testing::FakeResolver::default();
    let personal_data = hodor_protocol_http::PersonalData {
        identity: identity.clone(),
        groups: groups_and_organizations.0.clone(),
        organizations: groups_and_organizations.1.clone(),
        factors: factor_service.clone(),
        sessions: sessions.clone(),
        consents: Some(oauth.1.clone()),
        federation: Some(federation.clone()),
        audit: audit.clone(),
        clock: clock.clone(),
    };
    let branding = hodor_tenant::testing::in_memory_branding(
        units(),
        tenant_rows.clone(),
        hodor_tenant::testing::InMemoryLogos::default(),
        clock.clone(),
    );
    let flow_administrators = hodor_authentication::testing::NamedAdministrators::default();
    let flows = flow_service(
        &units_of_work,
        clock.clone(),
        &identity,
        &credentials,
        &tenants,
        &flow_administrators,
    );
    let tenant_messages =
        hodor_notification::testing::tenant_messages::InMemoryTenantMessages::default();
    let sender_domains = hodor_notification::testing::tenant_messages::HeldDomains::default();
    let message_service = hodor_notification::api::MessageService::new(
        hodor_notification::api::MessagePorts {
            units_of_work: units(),
            templates: Arc::new(tenant_messages.clone()),
            senders: Arc::new(tenant_messages.clone()),
            brand: Arc::new(hodor_notification::testing::tenant_messages::FixedBrand::default()),
            domains: Arc::new(sender_domains.clone()),
            clock: clock.clone(),
        },
        true,
    );
    let state = AdminState {
        flows: Some(flows),
        accounts: accounts.clone(),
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
        audit: audit.clone(),
        federation: Some(federation),
        keys,
        key_rotation: RotationPolicy::DEFAULT,
        trust_domains,
        authority,
        certificate_signing: None,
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
        consents: oauth.1.clone(),
        tenants: tenants.clone(),
        factors: factor_service,
        decisions: hodor_authorization::api::DecisionLog::new(
            units(),
            Arc::new(decision_store.clone()),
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
        webhooks,
        alerts,
        audit_streams,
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
            secrets: Some(Arc::new(FakeSecretBox)),
            digest: Arc::new(FakeDigest),
            clock: clock.clone(),
        }),
        tenant_purge: hodor_tenant::testing::in_memory_purge(
            units(),
            tenant_rows.clone(),
            clock.clone(),
        ),
        break_glass: break_glass.clone(),
        support_grants: hodor_tenant::testing::in_memory_support_grants(
            units(),
            support_grants.clone(),
            tenant_rows.clone(),
            clock.clone(),
        ),
        domains: hodor_tenant::testing::in_memory_domains(
            units(),
            domains.clone(),
            dns.clone(),
            clock.clone(),
        ),
        hosts: hodor_tenant::testing::in_memory_hosts(
            units(),
            domains.clone(),
            tenant_rows.clone(),
            clock.clone(),
            host_offer(),
        ),
        routing,
        branding: branding.clone(),
        messages: message_service,
        posture: hodor_tenant::testing::in_memory_posture(
            units(),
            hodor_tenant::testing::InMemoryPosture::default(),
            tenant_rows,
            clock.clone(),
        ),
        personal_data,
    };
    let router = public_router(
        Arc::new(Tenants {
            acme: acme.clone(),
            globex: globex.clone(),
            system: system.clone(),
        }),
        Router::new()
            .nest("/api/v1/administration", admin_routes(state))
            .nest(
                "/interaction",
                tenant_description_routes(BrandingState {
                    branding: branding.clone(),
                }),
            )
            .merge(branding_routes(BrandingState { branding })),
        Router::new(),
        Limits::default(),
    );

    let mut world = World {
        router,
        clock,
        units_of_work,
        identity,
        tokens,
        authorization,
        sessions,
        consents: oauth.1,
        audit: AuditHandler::new(audit),
        recorded: AtomicUsize::new(0),
        acme,
        globex,
        system,
        tenants,
        keys_of_people,
        totp,
        hotp,
        decisions: decision_store,
        webhooks: webhook_rows,
        endpoints: hodor_webhooks::testing::RecordingEndpoints::default(),
        fanned_out: AtomicUsize::new(0),
        streams,
        syslog,
        bundle_endpoints,
        idempotency_keys,
        resource_locks,
        administrator: UserId::generate(),
        administrator_token: String::new(),
        messages,
        credentials,
        accounts,
        break_glass,
        support_grants,
        domains,
        dns,
        flow_administrators,
        tenant_messages,
        sender_domains,
    };
    let acme = world.acme.clone();
    let (administrator, token) = world
        .person(&acme, "root@example.com", &[Role::TenantAdministrator])
        .await;
    world.administrator = administrator;
    world.administrator_token = token;
    world
}

impl World {
    /// Creates a user in a tenant with the given roles and a token.
    async fn person(
        &self,
        tenant: &TenantContext,
        email: &str,
        roles: &[Role],
    ) -> (UserId, String) {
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
        (user, self.token_for(tenant, user, Duration::hours(1)).await)
    }

    async fn token_for(&self, tenant: &TenantContext, user: UserId, lifetime: Duration) -> String {
        let (_, secret) = self
            .tokens
            .issue(tenant, user, "test", lifetime, Caller::system())
            .await
            .expect("token");
        secret.expose().to_owned()
    }

    async fn start_session(&self, user: UserId) -> SessionToken {
        self.sessions
            .start(
                &self.acme,
                StartSession {
                    user_id: user,
                    assurance: Assurance::SingleFactor,
                    methods: vec!["password".to_owned()],
                    timeouts: SessionTimeouts {
                        idle: Duration::minutes(30),
                        absolute: Duration::hours(12),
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
            .1
    }

    /// Does the worker's part: turns the events announced so far into
    /// audit records.
    async fn record_audit(&self) {
        let events = self.units_of_work.committed_events();
        let from = self.recorded.swap(events.len(), Ordering::SeqCst);
        for event in &events[from..] {
            let tenant = TenantContext::assume(event.metadata.tenant_id);
            let mut uow = self.units_of_work.begin(&tenant).await.expect("begin");
            self.audit
                .handle(uow.as_mut(), event)
                .await
                .expect("recorded");
            uow.commit().await.expect("commit");
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        authorization: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "auth.example");
        if let Some(value) = authorization {
            request = request.header(header::AUTHORIZATION, value);
        }
        let request = match body {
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
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }

    /// A request to Acme's interface as its administrator.
    async fn as_administrator(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Reply {
        self.send(
            method,
            &format!("/tenants/acme/api/v1/administration{path}"),
            Some(&format!("Bearer {}", self.administrator_token)),
            body,
        )
        .await
    }
    /// A request to Acme's interface as its administrator, with headers.
    async fn as_administrator_with(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<serde_json::Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/tenants/acme/api/v1/administration{path}"))
            .header(header::HOST, "auth.example")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.administrator_token),
            );
        for (name, value) in headers {
            // Send wire bytes so the application also sees non-ASCII idempotency keys.
            request = request.header(*name, value.as_bytes());
        }
        let request = match body {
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
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }

    /// A request with a token of someone else, a body and headers.
    async fn send_with(
        &self,
        method: Method,
        path: &str,
        token: &str,
        headers: &[(&str, &str)],
        body: serde_json::Value,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "auth.example")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }

    /// Replaces a document that requires `If-Match`, with the tag of the
    /// document as it is now, as a caller that read it first does.
    async fn replace(&self, path: &str, body: Option<serde_json::Value>) -> Reply {
        let read = self.as_administrator(Method::GET, path, None).await;
        let tag = read
            .headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .expect("the read answers a tag")
            .to_owned();
        self.as_administrator_with(Method::PUT, path, &[("if-match", &tag)], body)
            .await
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: serde_json::Value,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

/// One operation of the OpenAPI document.
struct Operation {
    method: Method,
    /// The path as the document writes it.
    template: String,
    permission: Permission,
}

impl Operation {
    /// A path that fits the template, naming things that do not exist.
    fn path(&self) -> String {
        format!(
            "/tenants/acme/api/v1/administration{}",
            self.template
                .replace("{user_id}", &UserId::generate().to_string())
                .replace("{device_id}", &UserId::generate().to_string())
                .replace("{session_id}", &UserId::generate().to_string())
                .replace("{provider_id}", &UserId::generate().to_string())
                .replace("{key_set}", "sig")
                .replace("{version_id}", &UserId::generate().to_string())
                .replace("{application_id}", &UserId::generate().to_string())
                .replace("{client_id}", &UserId::generate().to_string())
                .replace("{claim_mapper_id}", &UserId::generate().to_string())
                .replace("{secret_id}", &UserId::generate().to_string())
                .replace("{key_id}", "a-key")
                .replace("{resource_server_id}", &UserId::generate().to_string())
                .replace("{permission}", "document:read")
                .replace("{role}", "editor")
                .replace("{number}", "7")
                .replace("{simulation_id}", &UserId::generate().to_string())
                .replace("{endpoint_id}", &UserId::generate().to_string())
                .replace("{delivery_id}", &UserId::generate().to_string())
                .replace("{entry_id}", &UserId::generate().to_string())
                .replace("{trust_domain_id}", &UserId::generate().to_string())
                .replace("{intermediate_id}", &UserId::generate().to_string())
                .replace("{token_id}", &UserId::generate().to_string())
                .replace("{request_id}", &UserId::generate().to_string())
                .replace("{grant_id}", &UserId::generate().to_string())
                .replace("{type_id}", &UserId::generate().to_string())
                .replace("{template}", "email_verification")
                .replace("{language}", "pt-BR")
        )
    }
}

fn documented_operations() -> Vec<Operation> {
    let document: serde_json::Value = serde_json::from_str(ADMIN_OPENAPI).expect("valid JSON");
    let mut operations = Vec::new();
    for (template, methods) in document["paths"].as_object().expect("paths") {
        for (method, operation) in methods.as_object().expect("operations") {
            let permission = operation["x-hodor-permission"]
                .as_str()
                .and_then(Permission::from_name)
                .unwrap_or_else(|| panic!("{method} {template} names no known permission"));
            operations.push(Operation {
                method: method.to_uppercase().parse().expect("method"),
                template: template.clone(),
                permission,
            });
        }
    }
    operations
}

#[test]
fn the_document_and_the_routes_list_the_same_operations_and_permissions() {
    let documented: BTreeSet<(String, String, &str)> = documented_operations()
        .iter()
        .map(|o| {
            (
                o.method.to_string(),
                o.template.clone(),
                o.permission.as_str(),
            )
        })
        .collect();
    let served: BTreeSet<(String, String, &str)> = ADMIN_OPERATIONS
        .iter()
        .map(|(method, path, permission)| {
            (
                (*method).to_owned(),
                (*path).to_owned(),
                permission.as_str(),
            )
        })
        .collect();
    assert_eq!(documented, served);
    assert_eq!(served.len(), 302);

    // Every operation says how it refuses.
    let document: serde_json::Value = serde_json::from_str(ADMIN_OPENAPI).expect("valid JSON");
    for (template, methods) in document["paths"].as_object().expect("paths") {
        for (method, operation) in methods.as_object().expect("operations") {
            for status in ["401", "403"] {
                assert!(
                    operation["responses"][status].is_object(),
                    "{method} {template} does not document {status}"
                );
            }
        }
    }
}

#[tokio::test]
async fn the_document_is_served_without_a_token() {
    let world = world().await;
    let reply = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/openapi.json",
            None,
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.body,
        serde_json::from_str::<serde_json::Value>(ADMIN_OPENAPI).expect("valid JSON")
    );
}

#[tokio::test]
async fn with_the_authority_off_the_document_does_not_name_it() {
    // Without keys there is no authority.
    let world = world_with_keys(false).await;
    let reply = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/openapi.json",
            None,
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body["openapi"], "3.1.0");
    // The certificate authority is off in this world: the document is the
    // whole one without its operations and the schemas only they use.
    let mut whole: serde_json::Value = serde_json::from_str(ADMIN_OPENAPI).expect("valid JSON");
    let paths = whole["paths"].as_object_mut().expect("paths");
    assert!(paths.remove("/certificate-authority").is_some());
    assert!(paths.remove("/certificate-authority:install").is_some());
    assert!(
        paths
            .remove("/certificate-authority/intermediates")
            .is_some()
    );
    assert!(
        paths
            .remove("/certificate-authority/intermediates/{intermediate_id}")
            .is_some()
    );
    assert!(
        paths
            .remove("/certificate-authority/intermediates/{intermediate_id}:withdraw")
            .is_some()
    );
    let schemas = whole["components"]["schemas"]
        .as_object_mut()
        .expect("schemas");
    for schema in [
        "CertificateAuthority",
        "NewCertificateAuthority",
        "CertificateAuthorityCertificate",
        "Intermediate",
        "NewIntermediate",
        "IntermediateWithdrawal",
    ] {
        assert!(schemas.remove(schema).is_some(), "{schema}");
    }
    // Nor does a support grant's scope offer its permission.
    let scope = schemas["SupportGrantRequest"]["properties"]["scope"]["items"]["enum"]
        .as_array_mut()
        .expect("the permissions a grant may hold");
    let before = scope.len();
    scope.retain(|name| name != "certificate-authority:read");
    assert_eq!(scope.len(), before - 1);
    assert_eq!(reply.body, whole);
    let written = reply
        .body
        .to_string()
        .replace("client-certificate-authorit", "");
    assert!(!written.contains("certificate-authority"));
}

#[tokio::test]
async fn with_the_authority_off_its_operations_are_not_routed() {
    let world = world_with_keys(false).await;
    let (_, token) = world
        .person(
            &world.acme,
            "root@acme.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let bearer = format!("Bearer {token}");
    for (method, path) in [
        (Method::GET, "/certificate-authority"),
        (Method::POST, "/certificate-authority"),
        (Method::POST, "/certificate-authority:install"),
        (Method::DELETE, "/certificate-authority"),
        (Method::GET, "/certificate-authority/intermediates"),
        (Method::POST, "/certificate-authority/intermediates"),
        (
            Method::GET,
            "/certificate-authority/intermediates/0193f3b1-0000-7000-8000-000000000000",
        ),
        (
            Method::POST,
            "/certificate-authority/intermediates/0193f3b1-0000-7000-8000-000000000000:withdraw",
        ),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("/tenants/acme/api/v1/administration{path}"),
                Some(&bearer),
                Some(serde_json::json!({ "kind": "root", "trust_domains": ["a.example"] })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
async fn every_operation_refuses_a_request_that_is_not_authenticated_in_one_way() {
    let world = world().await;
    let (globex_administrator, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let acme = world.acme.clone();
    // An administrator who was suspended, one whose token expired and one
    // whose token was revoked.
    let (suspended, suspended_token) = world
        .person(&acme, "gone@example.com", &[Role::TenantAdministrator])
        .await;
    world
        .identity
        .suspend(&acme, suspended, "left", Caller::system())
        .await
        .expect("suspended");
    let expired_token = world
        .token_for(&acme, world.administrator, Duration::minutes(1))
        .await;
    let (revoked, revoked_secret) = world
        .tokens
        .issue(
            &acme,
            world.administrator,
            "test",
            Duration::hours(1),
            Caller::system(),
        )
        .await
        .expect("token");
    world
        .tokens
        .revoke(&acme, revoked.id(), Caller::system())
        .await
        .expect("revoked");
    world.clock.advance(Duration::minutes(2));
    assert_ne!(globex_administrator, world.administrator);

    let not_good = [
        ("no token", None),
        ("an empty header", Some(String::new())),
        (
            "another scheme",
            Some(format!("Basic {}", world.administrator_token)),
        ),
        ("no scheme", Some(world.administrator_token.clone())),
        ("a malformed token", Some("Bearer not-a-token".to_owned())),
        (
            "an unknown token",
            Some(format!("Bearer hodor_at_{}", "0".repeat(64))),
        ),
        (
            "another tenant's token",
            Some(format!("Bearer {globex_token}")),
        ),
        (
            "a suspended user's token",
            Some(format!("Bearer {suspended_token}")),
        ),
        ("an expired token", Some(format!("Bearer {expired_token}"))),
        (
            "a revoked token",
            Some(format!("Bearer {}", revoked_secret.expose())),
        ),
    ];
    let mut answers = BTreeSet::new();
    for operation in documented_operations() {
        for (what, authorization) in &not_good {
            // A body that would be refused if it were read: it must not be.
            let reply = world
                .send(
                    operation.method.clone(),
                    &operation.path(),
                    authorization.as_deref(),
                    Some(serde_json::json!({ "unexpected": true })),
                )
                .await;
            let label = format!("{} {} with {what}", operation.method, operation.template);
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{label}");
            assert_eq!(reply.code(), "admin.not_authenticated", "{label}");
            assert_eq!(
                reply
                    .headers
                    .get(header::WWW_AUTHENTICATE)
                    .map(|v| v.as_bytes()),
                Some(b"Bearer".as_slice()),
                "{label}"
            );
            answers.insert(reply.body["detail"].to_string());
        }
    }
    assert_eq!(answers.len(), 1, "every refusal says the same: {answers:?}");
    // Nothing was done by any of them: the tenant still has the two users
    // this test made, and the one who was suspended is the only one.
    let users = world.as_administrator(Method::GET, "/users", None).await;
    assert_eq!(users.status, StatusCode::OK);
    let statuses: Vec<&str> = users.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|user| user["status"].as_str())
        .collect();
    assert_eq!(statuses, ["active", "suspended"]);
}

#[tokio::test]
async fn every_operation_is_refused_to_a_user_without_the_permission() {
    let world = world().await;
    let acme = world.acme.clone();
    let (_, nobody) = world.person(&acme, "nobody@example.com", &[]).await;
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    // An administrator of another tenant who is also a user here, without
    // a role here: a role in one tenant means nothing in another.
    let (visitor, _) = world.person(&acme, "visitor@example.com", &[]).await;
    world
        .authorization
        .assign(
            &world.globex,
            visitor,
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("role elsewhere");
    let visitor = world.token_for(&acme, visitor, Duration::hours(1)).await;

    for operation in documented_operations() {
        let label = format!("{} {}", operation.method, operation.template);
        for token in [&nobody, &visitor] {
            let reply = world
                .send(
                    operation.method.clone(),
                    &operation.path(),
                    Some(&format!("Bearer {token}")),
                    Some(serde_json::json!({ "unexpected": true })),
                )
                .await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{label}");
            assert_eq!(reply.code(), "admin.forbidden", "{label}");
        }

        // An auditor may read and may change nothing.
        let reply = world
            .send(
                operation.method.clone(),
                &operation.path(),
                Some(&format!("Bearer {auditor}")),
                None,
            )
            .await;
        if Role::TenantAuditor.allows(operation.permission) {
            assert_ne!(reply.status, StatusCode::FORBIDDEN, "{label}");
            assert_ne!(reply.status, StatusCode::UNAUTHORIZED, "{label}");
            // The one `POST` a reader sends is the check of a sample detail
            // against a type of authorization details, which changes
            // nothing.
            let check = operation.method == Method::POST
                && operation
                    .template
                    .ends_with("/authorization-details-types/{type_id}:check");
            assert!(operation.method == Method::GET || check, "{label}");
        } else {
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{label}");
            // The reads an auditor may not make: the requests waiting for
            // a person, which only who answers them reads, and the export
            // of a person's data, on their request.
            if !matches!(
                operation.permission,
                Permission::BackchannelAuthenticationAnswer | Permission::UsersExport
            ) {
                assert_ne!(operation.method, Method::GET, "{label}");
            }
        }
    }
}

#[tokio::test]
async fn every_documented_operation_is_answered_for_an_administrator() {
    let world = world().await;
    for operation in documented_operations() {
        let reply = world
            .send(
                operation.method.clone(),
                &operation.path(),
                Some(&format!("Bearer {}", world.administrator_token)),
                Some(serde_json::json!({ "email": "new@example.com", "reason": "test" })),
            )
            .await;
        let label = format!(
            "{} {}: {}",
            operation.method, operation.template, reply.status
        );
        assert_ne!(reply.status, StatusCode::UNAUTHORIZED, "{label}");
        assert_ne!(reply.status, StatusCode::FORBIDDEN, "{label}");
        assert_ne!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{label}");
        // Deleting tenants is served only in the system tenant.
        if operation.template.starts_with("/tenants/") {
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{label}");
            assert_eq!(reply.code(), "route.not_found", "{label}");
            continue;
        }
        assert_ne!(reply.code(), "route.not_found", "{label}");
        assert!(!reply.status.is_server_error(), "{label}");
    }
}

#[tokio::test]
async fn an_administrator_creates_reads_and_suspends_a_user() {
    let world = world().await;

    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({
                "email": "Ana@Example.com", "display_name": "Ana Silva", "locale": "pt-BR"
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let user = &created.body;
    assert_eq!(user["status"], "active");
    assert_eq!(user["kind"], "human");
    assert_eq!(user["display_name"], "Ana Silva");
    assert_eq!(user["locale"], "pt-BR");
    assert_eq!(user["identifiers"][0]["kind"], "email");
    assert_eq!(user["identifiers"][0]["verified"], false);
    assert_eq!(user["identifiers"][0]["primary"], true);
    let id = user["id"].as_str().expect("identifier").to_owned();

    let read = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, created.body);

    // The same address again is a conflict, and this interface may say so.
    let again = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "identity.identifier_taken");

    let suspended = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:suspend"),
            Some(serde_json::json!({ "reason": "left the company" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK);
    assert_eq!(suspended.body["status"], "suspended");
    assert_eq!(suspended.body["status_reason"], "left the company");

    let twice = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:suspend"),
            Some(serde_json::json!({ "reason": "again" })),
        )
        .await;
    assert_eq!(twice.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_administrator_replaces_a_persons_standard_claims() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com", "username": "Ana.Silva" })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let kinds: Vec<&str> = created.body["identifiers"]
        .as_array()
        .expect("identifiers")
        .iter()
        .filter_map(|identifier| identifier["kind"].as_str())
        .collect();
    assert_eq!(kinds, ["email", "username"]);
    assert_eq!(
        created.body["claims"],
        serde_json::json!({ "phone_number_verified": false }),
        "a new person has no claims"
    );
    let id = created.body["id"].as_str().expect("identifier").to_owned();

    let replaced = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/claims"),
            Some(serde_json::json!({
                "given_name": " Ana ",
                "family_name": "Silva",
                "birthdate": "1960-04-12",
                "zoneinfo": "America/Sao_Paulo",
                "phone_number": "+55 11 91234-5678",
                "phone_number_verified": true,
                "address": { "locality": "São Paulo", "country": "BR", "region": "" },
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body["claims"],
        serde_json::json!({
            "given_name": "Ana",
            "family_name": "Silva",
            "birthdate": "1960-04-12",
            "zoneinfo": "America/Sao_Paulo",
            "phone_number": "+5511912345678",
            "phone_number_verified": true,
            "address": { "locality": "São Paulo", "country": "BR" },
        })
    );
    let read = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(read.body["claims"], replaced.body["claims"]);

    // What is left out is removed.
    let fewer = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/claims"),
            Some(serde_json::json!({ "nickname": "Aninha" })),
        )
        .await;
    assert_eq!(
        fewer.body["claims"],
        serde_json::json!({ "nickname": "Aninha", "phone_number_verified": false })
    );

    let broken = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/claims"),
            Some(serde_json::json!({ "birthdate": "31/12/1999" })),
        )
        .await;
    assert_eq!(broken.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(broken.code(), "identity.claim_invalid");
    assert!(!broken.body.to_string().contains("1999"), "{}", broken.body);
    let unknown = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/claims"),
            Some(serde_json::json!({ "shoe_size": "42" })),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    let missing = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{}/claims", UserId::generate()),
            Some(serde_json::json!({})),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "identity.user_not_found");

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let everything = records.body.to_string();
    assert!(everything.contains("identity.profile_changed"));
    for value in ["Silva", "5511912345678", "Aninha", "Sao_Paulo"] {
        assert!(!everything.contains(value), "{value} is in the audit log");
    }
}

#[tokio::test]
async fn an_administrator_defines_custom_attributes_and_sets_a_persons_values() {
    let world = world().await;
    let defined = world
        .as_administrator(
            Method::PUT,
            "/custom-attributes/department",
            Some(serde_json::json!({
                "type": "text",
                "display_name": "Department",
                "allowed_values": ["Sales", "Support"],
                "required": true,
                "scim_attribute": "department"
            })),
        )
        .await;
    assert_eq!(defined.status, StatusCode::CREATED, "{}", defined.body);
    assert_eq!(
        defined.body,
        serde_json::json!({
            "name": "department",
            "display_name": "Department",
            "type": "text",
            "max_length": 200,
            "allowed_values": ["Sales", "Support"],
            "minimum": null,
            "maximum": null,
            "required": true,
            "editable_by": "administrators",
            "scim_attribute": "department",
            "created_at": defined.body["created_at"],
            "updated_at": defined.body["updated_at"],
        })
    );
    let tag = defined.headers[header::ETAG]
        .to_str()
        .expect("a tag")
        .to_owned();
    let badge = world
        .as_administrator(
            Method::PUT,
            "/custom-attributes/badge_number",
            Some(serde_json::json!({ "type": "integer", "minimum": 1, "editable_by": "person" })),
        )
        .await;
    assert_eq!(badge.status, StatusCode::CREATED, "{}", badge.body);
    for (body, status, code) in [
        (
            serde_json::json!({ "type": "boolean", "max_length": 10 }),
            422,
            "identity.attribute_definition_invalid",
        ),
        (
            serde_json::json!({ "type": "colour" }),
            422,
            "identity.attribute_definition_invalid",
        ),
        (
            serde_json::json!({ "type": "integer" }),
            409,
            "identity.attribute_type_fixed",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/custom-attributes/department", Some(body))
            .await;
        assert_eq!(refused.status.as_u16(), status, "{}", refused.body);
        assert_eq!(refused.code(), code);
    }
    let reserved = world
        .as_administrator(
            Method::PUT,
            "/custom-attributes/groups",
            Some(serde_json::json!({ "type": "text" })),
        )
        .await;
    assert_eq!(reserved.code(), "identity.attribute_name_reserved");

    let ana = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    assert_eq!(ana.body["attributes"], serde_json::json!({}));
    let id = ana.body["id"].as_str().expect("identifier").to_owned();
    let set = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/attributes"),
            Some(serde_json::json!({ "department": "Sales", "badge_number": 739182465 })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(
        set.body["attributes"],
        serde_json::json!({ "department": "Sales", "badge_number": 739182465 })
    );
    // A value that breaks the schema is refused, naming the attribute and
    // never the value.
    for (body, code) in [
        (
            serde_json::json!({ "department": "Marketing" }),
            "identity.attribute_invalid",
        ),
        (
            serde_json::json!({ "department": "Sales", "badge_number": "739182465" }),
            "identity.attribute_invalid",
        ),
        (
            serde_json::json!({ "department": "Sales", "shoe_size": 42 }),
            "identity.attribute_unknown",
        ),
        (
            serde_json::json!({ "badge_number": 7 }),
            "identity.attribute_required",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, &format!("/users/{id}/attributes"), Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), code);
    }
    let marketing = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{id}/attributes"),
            Some(serde_json::json!({ "department": "Marketing" })),
        )
        .await;
    assert!(
        marketing.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.starts_with("department ")),
        "{}",
        marketing.body
    );
    assert!(!marketing.body.to_string().contains("Marketing"));

    // A narrowing below what Ana holds is refused; the tag of the read is
    // needed to replace an attribute that changed since.
    let narrowed = world
        .as_administrator_with(
            Method::PUT,
            "/custom-attributes/department",
            &[("if-match", &tag)],
            Some(serde_json::json!({ "type": "text", "allowed_values": ["Support"], "required": true })),
        )
        .await;
    assert_eq!(narrowed.status, StatusCode::CONFLICT, "{}", narrowed.body);
    assert_eq!(narrowed.code(), "identity.attribute_values_out_of_bounds");
    let widened = world
        .as_administrator_with(
            Method::PUT,
            "/custom-attributes/department",
            &[("if-match", &tag)],
            Some(serde_json::json!({
                "type": "text",
                "display_name": "Department",
                "allowed_values": ["Sales", "Support", "Engineering"],
                "required": true,
                "scim_attribute": "department"
            })),
        )
        .await;
    assert_eq!(widened.status, StatusCode::OK, "{}", widened.body);
    let stale = world
        .as_administrator_with(
            Method::PUT,
            "/custom-attributes/department",
            &[("if-match", &tag)],
            Some(serde_json::json!({ "type": "text", "required": true })),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let listed = world
        .as_administrator(
            Method::GET,
            "/custom-attributes?filter[editable_by]=person",
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed_names(&listed), ["badge_number"]);
    let searched = world
        .as_administrator(
            Method::GET,
            "/custom-attributes?search=dep&sort=-name",
            None,
        )
        .await;
    assert_eq!(listed_names(&searched), ["department"]);

    let removed = world
        .as_administrator(Method::DELETE, "/custom-attributes/badge_number", None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let read = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(
        read.body["attributes"],
        serde_json::json!({ "department": "Sales" })
    );
    let gone = world
        .as_administrator(Method::GET, "/custom-attributes/badge_number", None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "identity.attribute_not_found");

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let everything = records.body.to_string();
    for event in [
        "identity.attribute_defined",
        "identity.attribute_changed",
        "identity.attribute_removed",
        "identity.attributes_changed",
    ] {
        assert!(everything.contains(event), "{event}");
    }
    for value in ["Sales", "739182465", "Marketing"] {
        assert!(!everything.contains(value), "{value} is in the audit log");
    }
}

fn listed_names(reply: &Reply) -> Vec<String> {
    reply.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn one_tenants_custom_attributes_are_out_of_reach_of_another() {
    let world = world().await;
    let defined = world
        .as_administrator(
            Method::PUT,
            "/custom-attributes/clearance",
            Some(serde_json::json!({ "type": "text" })),
        )
        .await;
    assert_eq!(defined.status, StatusCode::CREATED);
    let ana = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let id = ana.body["id"].as_str().expect("identifier").to_owned();
    let (_, globex) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let bearer = format!("Bearer {globex}");
    let as_globex = |method: Method, path: &str, body: Option<serde_json::Value>| {
        let path = format!("/tenants/globex/api/v1/administration{path}");
        let bearer = bearer.clone();
        let world = &world;
        async move { world.send(method, &path, Some(&bearer), body).await }
    };
    let list = as_globex(Method::GET, "/custom-attributes", None).await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(listed_names(&list).is_empty());
    for (method, path, body, code) in [
        (
            Method::GET,
            "/custom-attributes/clearance".to_owned(),
            None,
            "identity.attribute_not_found",
        ),
        (
            Method::DELETE,
            "/custom-attributes/clearance".to_owned(),
            None,
            "identity.attribute_not_found",
        ),
        (
            Method::PUT,
            format!("/users/{id}/attributes"),
            Some(serde_json::json!({})),
            "identity.user_not_found",
        ),
    ] {
        let reply = as_globex(method, &path, body).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.code(), code, "{path}");
    }
    // Globex defines the same name for itself; Acme's is untouched.
    let own = as_globex(
        Method::PUT,
        "/custom-attributes/clearance",
        Some(serde_json::json!({ "type": "integer" })),
    )
    .await;
    assert_eq!(own.status, StatusCode::CREATED);
    let acme = world
        .as_administrator(Method::GET, "/custom-attributes/clearance", None)
        .await;
    assert_eq!(acme.body["type"], "text");
}

#[tokio::test]
async fn requests_that_are_allowed_and_wrong_are_refused_for_what_is_wrong() {
    let world = world().await;
    let missing = UserId::generate();
    let cases = [
        (
            Method::GET,
            format!("/users/{missing}"),
            None,
            404,
            "identity.user_not_found",
        ),
        (
            Method::GET,
            "/users/not-an-identifier".to_owned(),
            None,
            404,
            "identity.user_not_found",
        ),
        (
            Method::POST,
            format!("/users/{missing}:suspend"),
            Some(serde_json::json!({ "reason": "x" })),
            404,
            "identity.user_not_found",
        ),
        (
            Method::POST,
            format!("/users/{missing}:promote"),
            Some(serde_json::json!({})),
            404,
            "route.not_found",
        ),
        (
            Method::POST,
            format!("/users/{}:suspend", world.administrator),
            Some(serde_json::json!({})),
            422,
            "request.body_invalid",
        ),
        (
            Method::POST,
            "/users".to_owned(),
            Some(serde_json::json!({ "mail": "x" })),
            422,
            "request.body_invalid",
        ),
        (
            Method::GET,
            format!("/users/{missing}/sessions"),
            None,
            404,
            "identity.user_not_found",
        ),
        (
            Method::DELETE,
            format!("/sessions/{missing}"),
            None,
            404,
            "session.not_found",
        ),
        (
            Method::DELETE,
            "/sessions/nope".to_owned(),
            None,
            404,
            "session.not_found",
        ),
        (
            Method::GET,
            "/users?limit=0".to_owned(),
            None,
            422,
            "request.query_invalid",
        ),
        (
            Method::GET,
            "/users?limit=201".to_owned(),
            None,
            422,
            "request.query_invalid",
        ),
        (
            Method::GET,
            "/users?limit=many".to_owned(),
            None,
            422,
            "request.query_invalid",
        ),
        (
            Method::GET,
            "/users?cursor=nope".to_owned(),
            None,
            422,
            "request.cursor_invalid",
        ),
        (
            Method::GET,
            "/audit-records?cursor=nope".to_owned(),
            None,
            422,
            "request.cursor_invalid",
        ),
    ];
    for (method, path, body, status, code) in cases {
        let reply = world.as_administrator(method.clone(), &path, body).await;
        assert_eq!(reply.status.as_u16(), status, "{method} {path}");
        assert_eq!(reply.code(), code, "{method} {path}");
    }

    let invalid = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "not an address" })),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn users_are_listed_a_page_at_a_time_in_the_order_they_were_created() {
    let world = world().await;
    for index in 0..4 {
        let created = world
            .as_administrator(
                Method::POST,
                "/users",
                Some(serde_json::json!({ "email": format!("person{index}@example.com") })),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
    }
    // Another tenant's users are not this tenant's.
    world
        .person(&world.globex, "other@globex.example", &[])
        .await;

    let mut seen = Vec::new();
    let mut path = "/users?limit=2".to_owned();
    for _ in 0..10 {
        let page = world.as_administrator(Method::GET, &path, None).await;
        assert_eq!(page.status, StatusCode::OK);
        let items = page.body["items"].as_array().expect("items");
        assert!(items.len() <= 2);
        seen.extend(items.iter().map(|user| {
            user["identifiers"][0]["value"]
                .as_str()
                .expect("value")
                .to_owned()
        }));
        match page.body["next_cursor"].as_str() {
            Some(cursor) => path = format!("/users?limit=2&cursor={cursor}"),
            None => break,
        }
    }
    assert_eq!(
        seen,
        [
            "root@example.com",
            "person0@example.com",
            "person1@example.com",
            "person2@example.com",
            "person3@example.com"
        ]
    );
}

#[tokio::test]
async fn an_administrator_sees_and_ends_a_users_sessions() {
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let token = world.start_session(ana).await;
    world.start_session(ana).await;

    let listed = world
        .as_administrator(Method::GET, &format!("/users/{ana}/sessions"), None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let sessions = listed.body["items"].as_array().expect("items");
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0]["address"], "203.0.113.9");
    assert!(sessions[0].get("current").is_none());
    // Started at the installation's address, on no tenant's host.
    assert_eq!(sessions[0]["host"], serde_json::Value::Null);
    assert!(
        sessions[0]
            .as_object()
            .expect("a session")
            .contains_key("host")
    );
    // No token of any session is in the list.
    assert!(!listed.body.to_string().contains(token.expose()));

    // The first session started is the last in the list.
    let first = sessions[1]["session_id"].as_str().expect("identifier");
    let ended = world
        .as_administrator(Method::DELETE, &format!("/sessions/{first}"), None)
        .await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
    let found = world
        .sessions
        .find_by_token(&world.acme, token.expose())
        .await
        .expect("find");
    assert!(found.is_none(), "the session is ended");
    // Ending it again changes nothing.
    let again = world
        .as_administrator(Method::DELETE, &format!("/sessions/{first}"), None)
        .await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);

    let remaining = world
        .as_administrator(Method::GET, &format!("/users/{ana}/sessions"), None)
        .await;
    assert_eq!(remaining.body["items"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn what_an_administrator_does_is_in_the_audit_log_under_their_name() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let id = created.body["id"].as_str().expect("identifier").to_owned();
    world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:suspend"),
            Some(serde_json::json!({ "reason": "left the company" })),
        )
        .await;
    world.record_audit().await;

    let mut records = Vec::new();
    let mut path = "/audit-records?limit=3".to_owned();
    for _ in 0..20 {
        let page = world.as_administrator(Method::GET, &path, None).await;
        assert_eq!(page.status, StatusCode::OK);
        records.extend(page.body["items"].as_array().expect("items").clone());
        match page.body["next_cursor"].as_str() {
            Some(cursor) => path = format!("/audit-records?limit=3&cursor={cursor}"),
            None => break,
        }
    }

    // In order, without gaps, each following the one before.
    for (index, record) in records.iter().enumerate() {
        assert_eq!(record["sequence"], index as u64 + 1);
        assert_eq!(record["hash"].as_str().map(str::len), Some(64));
        if index > 0 {
            assert_eq!(record["previous_hash"], records[index - 1]["hash"]);
        }
    }
    let suspended = records
        .iter()
        .find(|record| record["action"] == "identity.user_suspended")
        .expect("the suspension is recorded");
    assert_eq!(suspended["actor"]["kind"], "user");
    assert_eq!(suspended["actor"]["id"], world.administrator.to_string());
    assert_eq!(suspended["details"]["user_id"], id.as_str());
    assert_eq!(suspended["details"]["reason"], "left the company");
    // Issuing the administrator's token was recorded; the token was not.
    let everything = serde_json::Value::Array(records).to_string();
    assert!(everything.contains("credential.access_token_issued"));
    assert!(!everything.contains(&world.administrator_token));
    assert!(!everything.contains(&world.administrator_token[9..]));
    // Another tenant's log is not this tenant's.
    assert!(!everything.contains(&world.globex.tenant_id().to_string()));
}

const CLIENT_SECRET: &str = "the-client-secret-of-the-provider";

/// A change to the body that adds a provider.
type Change = fn(&mut serde_json::Value);

fn new_provider(alias: &str) -> serde_json::Value {
    serde_json::json!({
        "alias": alias,
        "display_name": "Example",
        "issuer": "https://accounts.example.com",
        "client_id": "hodor",
        "client_secret": CLIENT_SECRET,
    })
}

#[tokio::test]
async fn an_administrator_adds_changes_and_disables_an_identity_provider() {
    let world = world().await;

    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let provider = &created.body;
    assert_eq!(provider["alias"], "example");
    assert_eq!(provider["kind"], "openid_connect");
    assert_eq!(provider["status"], "enabled");
    assert_eq!(provider["creates_users"], true);
    assert_eq!(
        provider["scopes"],
        serde_json::json!(["openid", "email", "profile"])
    );
    assert_eq!(
        provider["callback_address"],
        "https://auth.example/tenants/acme/account/providers/example/callback",
        "the address to register at the provider"
    );
    let id = provider["id"].as_str().expect("id").to_owned();
    let path = format!("/identity-providers/{id}");

    // What is left out of a change stays as it is.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "display_name": "Another name", "creates_users": false })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(changed.body["display_name"], "Another name");
    assert_eq!(changed.body["creates_users"], false);
    assert_eq!(changed.body["issuer"], "https://accounts.example.com");
    assert_eq!(changed.body["alias"], "example");

    let disabled = world
        .as_administrator(Method::POST, &format!("{path}:disable"), None)
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.body["status"], "disabled");
    let enabled = world
        .as_administrator(Method::POST, &format!("{path}:enable"), None)
        .await;
    assert_eq!(enabled.body["status"], "enabled");

    let replaced = world
        .as_administrator(
            Method::PUT,
            &format!("{path}/client-secret"),
            Some(serde_json::json!({ "client_secret": "a brand new secret" })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::NO_CONTENT);

    let read = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["display_name"], "Another name");
    let listed = world
        .as_administrator(Method::GET, "/identity-providers", None)
        .await;
    assert_eq!(listed.body["items"].as_array().expect("items").len(), 1);

    // Each change was made by the administrator, and is announced as theirs.
    let said = format!("{:?}", world.units_of_work.committed_events());
    for event in [
        "federation.provider_created",
        "federation.provider_changed",
        "federation.provider_disabled",
        "federation.provider_enabled",
        "federation.provider_secret_changed",
    ] {
        assert!(said.contains(event), "{event}");
    }
    assert!(said.contains(&world.administrator.to_string()));
}

#[tokio::test]
async fn a_provider_names_the_domains_it_links_by_itself_and_a_change_replaces_them() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(
        created.body["automatic_linking_domains"],
        serde_json::json!([]),
        "none unless named"
    );
    let path = format!(
        "/identity-providers/{}",
        created.body["id"].as_str().expect("id")
    );

    let named = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "automatic_linking_domains": ["Example.COM.", "staff.example.org"] })),
        )
        .await;
    assert_eq!(named.status, StatusCode::OK, "{:?}", named.body);
    assert_eq!(
        named.body["automatic_linking_domains"],
        serde_json::json!(["example.com", "staff.example.org"])
    );
    // Left out, it stays; given, it replaces the list whole.
    let kept = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "display_name": "Example staff" })),
        )
        .await;
    assert_eq!(
        kept.body["automatic_linking_domains"],
        serde_json::json!(["example.com", "staff.example.org"])
    );
    let emptied = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "automatic_linking_domains": [] })),
        )
        .await;
    assert_eq!(
        emptied.body["automatic_linking_domains"],
        serde_json::json!([])
    );

    for broken in [
        serde_json::json!(["example.com", "EXAMPLE.com"]),
        serde_json::json!(["not a domain"]),
        serde_json::json!(["localhost"]),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &path,
                Some(serde_json::json!({ "automatic_linking_domains": broken })),
            )
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{broken}");
        assert_eq!(
            refused.body["code"], "federation.automatic_linking_invalid",
            "{broken}"
        );
    }
    let mut body = new_provider("other");
    body["automatic_linking_domains"] = serde_json::json!(["example.com"]);
    let added = world
        .as_administrator(Method::POST, "/identity-providers", Some(body))
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    assert_eq!(
        added.body["automatic_linking_domains"],
        serde_json::json!(["example.com"])
    );
}

#[tokio::test]
async fn a_provider_says_what_it_keeps_up_to_date_what_it_gives_and_how_it_is_disabled() {
    let world = world().await;
    let finance = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "Finance" })),
        )
        .await;
    assert_eq!(finance.status, StatusCode::CREATED, "{}", finance.body);
    let finance = finance.body["id"].as_str().expect("id").to_owned();

    let mut given = new_provider("corporate");
    given["custom_attributes"] = serde_json::json!({ "department": "dept" });
    given["precedence"] =
        serde_json::json!({ "given_name": "provider", "custom_attributes.department": "person" });
    given["group_mappings"] =
        serde_json::json!([{ "claim": "groups", "value": "finance-staff", "group_id": finance }]);
    given["on_disable"] = serde_json::json!("end_sessions");
    let created = world
        .as_administrator(Method::POST, "/identity-providers", Some(given))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["precedence"],
        serde_json::json!({ "custom_attributes.department": "person", "given_name": "provider" })
    );
    assert_eq!(
        created.body["group_mappings"][0]["group_id"],
        finance.as_str()
    );
    assert_eq!(created.body["on_disable"], "end_sessions");
    assert_eq!(created.body["policy_run"], serde_json::Value::Null);
    let path = format!(
        "/identity-providers/{}",
        created.body["id"].as_str().expect("id")
    );

    // A change replaces what it gives, whole, and leaves the rest.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "precedence": { "name": "once" }, "on_disable": "unlink" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["precedence"],
        serde_json::json!({ "name": "once" })
    );
    assert_eq!(changed.body["on_disable"], "unlink");
    assert_eq!(
        changed.body["group_mappings"].as_array().map(Vec::len),
        Some(1)
    );

    // Disabled with its own policy, or with the one of this time.
    let disabled = world
        .as_administrator(Method::POST, &format!("{path}:disable"), None)
        .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(disabled.body["policy_run"]["policy"], "unlink");
    assert_eq!(disabled.body["policy_run"]["people"], 0);
    assert!(disabled.body["policy_run"]["started_at"].is_string());
    let again = world
        .as_administrator(
            Method::POST,
            &format!("{path}:disable"),
            Some(serde_json::json!({ "policy": "end_sessions" })),
        )
        .await;
    assert_eq!(again.body["policy_run"]["policy"], "end_sessions");
    let refused = world
        .as_administrator(
            Method::POST,
            &format!("{path}:disable"),
            Some(serde_json::json!({ "policy": "forget" })),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.disable_policy_invalid"
        )
    );
    let enabled = world
        .as_administrator(Method::POST, &format!("{path}:enable"), None)
        .await;
    assert_eq!(enabled.body["policy_run"], serde_json::Value::Null);
    let said = format!("{:?}", world.units_of_work.committed_events());
    assert!(
        said.contains("federation.provider_policy_applied"),
        "{said}"
    );

    // What breaks a rule is refused with its code.
    for (body, code) in [
        (
            serde_json::json!({ "precedence": { "email": "provider" } }),
            "federation.precedence_invalid",
        ),
        (
            serde_json::json!({ "precedence": { "name": "always" } }),
            "federation.precedence_invalid",
        ),
        (
            serde_json::json!({ "on_disable": "forget" }),
            "federation.disable_policy_invalid",
        ),
        (
            serde_json::json!({ "group_mappings": [
                { "claim": "groups", "value": "sales", "group_id": UserId::generate().to_string() }
            ] }),
            "federation.group_mappings_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PATCH, &path, Some(body.clone()))
            .await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, code),
            "{body}"
        );
    }
}

#[tokio::test]
async fn giving_group_mappings_needs_the_permission_to_give_groups() {
    let world = world().await;
    let finance = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "Finance" })),
        )
        .await;
    let finance = finance.body["id"].as_str().expect("id").to_owned();
    let (ana, _) = world.person(&world.acme, "ana@example.com", &[]).await;
    let account = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Provisioner", "owners": [ana.to_string()] })),
        )
        .await;
    let account = account.body["id"].as_str().expect("id").to_owned();
    let key = world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{account}/api-keys"),
            Some(serde_json::json!({
                "name": "Providers only",
                "scopes": ["identity-providers:read", "identity-providers:write"]
            })),
        )
        .await;
    assert_eq!(key.status, StatusCode::CREATED, "{}", key.body);
    let bearer = format!("Bearer {}", key.body["api_key"].as_str().expect("the key"));
    world
        .authorization
        .assign(
            &world.acme,
            account.parse().expect("an identifier"),
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("a role");
    let mapped = |alias: &str| {
        let mut given = new_provider(alias);
        given["group_mappings"] = serde_json::json!([
            { "claim": "groups", "value": "finance-staff", "group_id": finance }
        ]);
        given
    };

    let refused = world
        .send(
            Method::POST,
            "/tenants/acme/api/v1/administration/identity-providers",
            Some(&bearer),
            Some(mapped("corporate")),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::FORBIDDEN, "admin.forbidden")
    );
    let created = world
        .send(
            Method::POST,
            "/tenants/acme/api/v1/administration/identity-providers",
            Some(&bearer),
            Some(new_provider("corporate")),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let path = format!(
        "/tenants/acme/api/v1/administration/identity-providers/{}",
        created.body["id"].as_str().expect("id")
    );
    let refused = world
        .send(
            Method::PATCH,
            &path,
            Some(&bearer),
            Some(serde_json::json!({ "group_mappings": [] })),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::FORBIDDEN, "admin.forbidden")
    );
    let changed = world
        .send(
            Method::PATCH,
            &path,
            Some(&bearer),
            Some(serde_json::json!({ "on_disable": "unlink" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    // The administrator holds both.
    let created = world
        .as_administrator(Method::POST, "/identity-providers", Some(mapped("partner")))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

#[tokio::test]
async fn a_client_secret_is_never_part_of_an_answer() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    let id = created.body["id"].as_str().expect("id").to_owned();
    let path = format!("/identity-providers/{id}");

    let answers = [
        created,
        world.as_administrator(Method::GET, &path, None).await,
        world
            .as_administrator(Method::GET, "/identity-providers", None)
            .await,
        world
            .as_administrator(
                Method::PATCH,
                &path,
                Some(serde_json::json!({ "client_id": "other" })),
            )
            .await,
        world
            .as_administrator(Method::POST, &format!("{path}:disable"), None)
            .await,
        world
            .as_administrator(
                Method::PUT,
                &format!("{path}/client-secret"),
                Some(serde_json::json!({ "client_secret": "replaced-secret-value" })),
            )
            .await,
        world.as_administrator(Method::GET, &path, None).await,
    ];
    for answer in &answers {
        let body = answer.body.to_string();
        assert!(!body.contains(CLIENT_SECRET), "{body}");
        assert!(!body.contains("replaced-secret-value"), "{body}");
        assert!(
            !body.contains("secret"),
            "no field is named for it either: {body}"
        );
    }
    // Nor of what is announced.
    let said = format!("{:?}", world.units_of_work.committed_events());
    assert!(!said.contains(CLIENT_SECRET));
    assert!(!said.contains("replaced-secret-value"));

    // The secret cannot be slipped into a change of settings.
    let slipped = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "client_secret": "x", "alias": "renamed" })),
        )
        .await;
    assert_eq!(slipped.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn what_breaks_a_rule_of_identity_providers_is_refused_with_its_code() {
    let world = world().await;
    let with = |change: Change| {
        let mut body = new_provider("example");
        change(&mut body);
        body
    };
    let cases: [(Change, StatusCode, &str); 6] = [
        (
            |b| b["alias"] = "Not An Alias".into(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.alias_invalid",
        ),
        (
            |b| b["issuer"] = "http://plain.example.com".into(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.issuer_invalid",
        ),
        (
            |b| b["client_secret"] = "".into(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.client_secret_invalid",
        ),
        (
            |b| b["scopes"] = serde_json::json!(["email"]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.scopes_invalid",
        ),
        (
            |b| {
                b.as_object_mut().expect("object").remove("client_id");
            },
            // A SAML provider has none, so the body may leave it out; an
            // OpenID Connect provider is refused without one.
            StatusCode::UNPROCESSABLE_ENTITY,
            "federation.client_id_invalid",
        ),
        (
            |b| b["unexpected"] = true.into(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ];
    for (change, status, code) in cases {
        let reply = world
            .as_administrator(Method::POST, "/identity-providers", Some(with(change)))
            .await;
        assert_eq!(reply.status, status, "{code}: {:?}", reply.body);
        assert_eq!(reply.code(), code);
    }

    let first = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED);
    let again = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "federation.alias_taken");

    for path in [
        format!("/identity-providers/{}", UserId::generate()),
        "/identity-providers/not-an-identifier".to_owned(),
        format!("/identity-providers/{}:disable", UserId::generate()),
    ] {
        let method = if path.ends_with(":disable") {
            Method::POST
        } else {
            Method::GET
        };
        let reply = world.as_administrator(method, &path, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.code(), "federation.provider_not_found", "{path}");
    }
    let id = first.body["id"].as_str().expect("id");
    let unknown_action = world
        .as_administrator(
            Method::POST,
            &format!("/identity-providers/{id}:delete"),
            None,
        )
        .await;
    assert_eq!(unknown_action.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_action.code(), "route.not_found");
}

#[tokio::test]
async fn the_identity_providers_of_one_tenant_do_not_exist_for_another() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    let id = created.body["id"].as_str().expect("id").to_owned();
    let globex = world.globex.clone();
    let (_, theirs) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let authorization = format!("Bearer {theirs}");

    let listed = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/identity-providers",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"], serde_json::json!([]));
    for (method, suffix) in [
        (Method::GET, ""),
        (Method::POST, ":disable"),
        (Method::PATCH, ""),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("/tenants/globex/api/v1/administration/identity-providers/{id}{suffix}"),
                Some(&authorization),
                Some(serde_json::json!({})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {suffix}");
        assert_eq!(reply.code(), "federation.provider_not_found");
    }
    // The same alias is theirs to use.
    let own = world
        .send(
            Method::POST,
            "/tenants/globex/api/v1/administration/identity-providers",
            Some(&authorization),
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(own.status, StatusCode::CREATED);
    assert_eq!(
        own.body["callback_address"],
        "https://auth.example/tenants/globex/account/providers/example/callback"
    );
    let still = world
        .as_administrator(Method::GET, &format!("/identity-providers/{id}"), None)
        .await;
    assert_eq!(still.body["status"], "enabled");
}

#[tokio::test]
async fn a_provider_is_of_a_kind_and_may_be_trusted_with_addresses() {
    let world = world().await;

    // GitHub has an issuer and scopes of its own.
    let github = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "github", "kind": "github", "display_name": "GitHub",
                "client_id": "github-client", "client_secret": CLIENT_SECRET,
            })),
        )
        .await;
    assert_eq!(github.status, StatusCode::CREATED, "{:?}", github.body);
    assert_eq!(github.body["kind"], "github");
    assert_eq!(github.body["issuer"], "https://github.com");
    assert_eq!(
        github.body["scopes"],
        serde_json::json!(["read:user", "user:email"])
    );
    assert_eq!(github.body["trusts_email"], false);

    // An OpenID Connect provider has neither.
    let mut without_issuer = new_provider("example");
    without_issuer
        .as_object_mut()
        .expect("object")
        .remove("issuer");
    let refused = world
        .as_administrator(Method::POST, "/identity-providers", Some(without_issuer))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "federation.issuer_invalid");
    let mut unknown = new_provider("example");
    unknown["kind"] = "kerberos".into();
    let refused = world
        .as_administrator(Method::POST, "/identity-providers", Some(unknown))
        .await;
    assert_eq!(refused.code(), "federation.kind_invalid");

    // Trust in addresses is off unless asked for, and can be changed.
    let mut trusted = new_provider("entra");
    trusted["trusts_email"] = true.into();
    let created = world
        .as_administrator(Method::POST, "/identity-providers", Some(trusted))
        .await;
    assert_eq!(created.body["trusts_email"], true);
    let id = created.body["id"].as_str().expect("id");
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "trusts_email": false })),
        )
        .await;
    assert_eq!(changed.body["trusts_email"], false);

    // The kind is not something a change can touch.
    let rekinded = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "kind": "github" })),
        )
        .await;
    assert_eq!(rekinded.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_administrator_adds_and_changes_a_directory() {
    let world = world().await;
    let directory = |issuer: &str| {
        serde_json::json!({
            "alias": "company", "kind": "ldap", "display_name": "Company directory",
            "issuer": issuer,
            "client_id": "cn=hodor,ou=services,dc=example,dc=com",
            "client_secret": CLIENT_SECRET,
            "trusts_email": true,
            "directory": { "base": "ou=people,dc=example,dc=com", "filter": "(uid={identifier})" },
        })
    };

    // A directory that is not on the installation's list.
    let refused = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(directory("ldaps://ldap.elsewhere.example")),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{:?}", refused.body);
    assert_eq!(refused.code(), "federation.directory_not_allowed");

    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(directory("ldaps://ldap.example.com")),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["kind"], "ldap");
    assert_eq!(created.body["callback_address"], serde_json::Value::Null);
    assert_eq!(created.body["scopes"], serde_json::json!([]));
    assert_eq!(
        created.body["directory"],
        serde_json::json!({
            "base": "ou=people,dc=example,dc=com", "filter": "(uid={identifier})",
            "subject_attribute": "entryUUID", "email_attribute": "mail", "name_attribute": "cn",
            "claim_attributes": {},
        })
    );
    assert!(!created.body.to_string().contains(CLIENT_SECRET));

    // A change of one field keeps the others.
    let id = created.body["id"].as_str().expect("id");
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({
                "directory": { "filter": "(sAMAccountName={identifier})", "subject_attribute": "objectGUID" }
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(
        changed.body["directory"]["filter"],
        "(sAMAccountName={identifier})"
    );
    assert_eq!(changed.body["directory"]["subject_attribute"], "objectGUID");
    assert_eq!(
        changed.body["directory"]["base"],
        "ou=people,dc=example,dc=com"
    );

    // The claim attributes are replaced whole, and a claim that is not one
    // is refused.
    let claims = serde_json::json!({ "given_name": "givenName", "address.locality": "l" });
    let mapped = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "directory": { "claim_attributes": claims } })),
        )
        .await;
    assert_eq!(mapped.status, StatusCode::OK, "{:?}", mapped.body);
    assert_eq!(mapped.body["directory"]["claim_attributes"], claims);
    assert_eq!(mapped.body["directory"]["subject_attribute"], "objectGUID");
    let unknown = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "directory": { "claim_attributes": { "shoe_size": "x" } } })),
        )
        .await;
    assert_eq!(unknown.code(), "federation.directory_invalid");

    // A filter that would match without what is typed is refused.
    let broken = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "directory": { "filter": "(objectClass=*)" } })),
        )
        .await;
    assert_eq!(broken.code(), "federation.directory_invalid");

    // Another kind cannot be given a directory, nor a directory left without one.
    let mut misplaced = new_provider("example");
    misplaced["directory"] = serde_json::json!({ "base": "dc=x", "filter": "(uid={identifier})" });
    let refused = world
        .as_administrator(Method::POST, "/identity-providers", Some(misplaced))
        .await;
    assert_eq!(refused.code(), "federation.directory_invalid");
    let mut bare = directory("ldaps://ldap.example.com");
    bare["alias"] = "bare".into();
    bare.as_object_mut().expect("object").remove("directory");
    let refused = world
        .as_administrator(Method::POST, "/identity-providers", Some(bare))
        .await;
    assert_eq!(refused.code(), "federation.directory_invalid");
}

#[tokio::test]
async fn an_administrator_adds_and_changes_a_saml_provider() {
    let world = world().await;
    let identity_provider = hodor_saml::testing::TestIdentityProvider::rsa("urn:corp:idp");
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "corp",
                "kind": "saml",
                "display_name": "Corp",
                "issuer": "urn:corp:idp",
                "trusts_email": true,
                "saml": {
                    "single_sign_on_address": "https://idp.corp.example/sso",
                    "certificate": identity_provider.certificate_pem(),
                },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["kind"], "saml");
    assert_eq!(created.body["client_id"], "");
    assert_eq!(created.body["saml"]["email_attribute"], "email");
    assert_eq!(created.body["saml"]["name_attribute"], "name");
    assert_eq!(
        created.body["metadata_address"],
        "https://auth.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
        "what to give the identity provider"
    );
    assert_eq!(
        created.body["callback_address"],
        serde_json::Value::Null,
        "a SAML provider is given Hodor's metadata, not a callback page"
    );
    let path = format!(
        "/identity-providers/{}",
        created.body["id"].as_str().expect("id")
    );

    // What is left out of a change stays as it is, its SAML settings too.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({
                "display_name": "Corp SSO",
                "trusts_email": false,
                "saml": { "email_attribute": "mail" },
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(changed.body["display_name"], "Corp SSO");
    assert_eq!(changed.body["trusts_email"], false);
    assert_eq!(changed.body["saml"]["email_attribute"], "mail");
    assert_eq!(
        changed.body["saml"]["single_sign_on_address"],
        "https://idp.corp.example/sso"
    );

    let broken = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "saml": { "certificate": "not a certificate" } })),
        )
        .await;
    assert_eq!(broken.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(broken.code(), "federation.saml_invalid");
    assert!(
        broken.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("certificate_unreadable")),
        "{:?}",
        broken.body
    );

    let secret = world
        .as_administrator(
            Method::PUT,
            &format!("{path}/client-secret"),
            Some(serde_json::json!({ "client_secret": "a secret" })),
        )
        .await;
    assert_eq!(secret.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(secret.code(), "federation.client_secret_invalid");
}

#[tokio::test]
async fn an_administrator_rotates_a_signing_key_of_each_algorithm() {
    let world = world().await;
    for algorithm in ["ES256", "RS256", "PS256", "EdDSA"] {
        let rotated = world
            .as_administrator(
                Method::POST,
                "/keys/sig:rotate",
                Some(serde_json::json!({ "algorithm": algorithm })),
            )
            .await;
        assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);
        assert_eq!(rotated.body["algorithm"], algorithm);
        assert_eq!(rotated.body["state"], "active");
        assert_eq!(rotated.body["key_use"], "sig");
    }
    let listed = world.as_administrator(Method::GET, "/keys/sig", None).await;
    assert_eq!(listed.body["items"].as_array().expect("items").len(), 4);
    let refused = world
        .as_administrator(
            Method::POST,
            "/keys/sig:rotate",
            Some(serde_json::json!({ "algorithm": "Ed25519" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "keys.algorithm_unsuitable");
}

#[tokio::test]
async fn an_administrator_rotates_and_revokes_an_encryption_key() {
    let world = world().await;
    let empty = world.as_administrator(Method::GET, "/keys/enc", None).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body["items"], serde_json::json!([]));
    let first = world
        .as_administrator(Method::POST, "/keys/enc:rotate", None)
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    assert_eq!(first.body["algorithm"], "RSA-OAEP-256");
    assert_eq!(first.body["key_use"], "enc");
    assert_eq!(first.body["state"], "active");
    let point = world
        .as_administrator(
            Method::POST,
            "/keys/enc:rotate",
            Some(serde_json::json!({ "algorithm": "ECDH-ES" })),
        )
        .await;
    assert_eq!(point.status, StatusCode::OK, "{:?}", point.body);
    assert_eq!(point.body["algorithm"], "ECDH-ES");
    let point_id = point.body["id"].as_str().expect("id").to_owned();
    let listed = world.as_administrator(Method::GET, "/keys/enc", None).await;
    assert_eq!(listed.body["items"].as_array().expect("items").len(), 2);
    let signing = world.as_administrator(Method::GET, "/keys/sig", None).await;
    assert_eq!(
        signing.body["items"],
        serde_json::json!([]),
        "an encryption key is not in the signing key set"
    );
    let revoked = world
        .as_administrator(
            Method::POST,
            &format!("/keys/enc/versions/{point_id}:revoke"),
            Some(serde_json::json!({ "reason": "no longer trusted" })),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.body["state"], "revoked");
    for body in [&first.body, &point.body, &listed.body, &revoked.body] {
        let written = body.to_string();
        for member in ["material", "public", "\"x\"", "\"n\""] {
            assert!(!written.contains(member), "{member} in {written}");
        }
    }
}

#[tokio::test]
async fn an_administrator_rotates_and_revokes_a_signing_key_and_it_is_audited() {
    let world = world().await;
    let empty = world.as_administrator(Method::GET, "/keys/sig", None).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body["items"], serde_json::json!([]));

    let first = world
        .as_administrator(Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    assert_eq!(first.body["state"], "active");
    assert_eq!(first.body["algorithm"], "ES256");
    assert_eq!(first.body["key_use"], "sig");
    let first_id = first.body["id"].as_str().expect("id").to_owned();

    let second = world
        .as_administrator(
            Method::POST,
            "/keys/sig:rotate",
            Some(serde_json::json!({ "algorithm": "ES256" })),
        )
        .await;
    assert_eq!(second.status, StatusCode::OK);
    let listed = world.as_administrator(Method::GET, "/keys/sig", None).await;
    let items = listed.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["id"], second.body["id"]);
    assert_eq!(items[0]["state"], "active");
    assert_eq!(items[1]["id"], first_id.as_str());
    assert_eq!(items[1]["state"], "retiring");
    // A day of overlap, the installation's.
    assert_eq!(items[1]["retire_after"], "1970-01-02T00:00:00Z");

    let revoked = world
        .as_administrator(
            Method::POST,
            &format!("/keys/sig/versions/{first_id}:revoke"),
            Some(serde_json::json!({ "reason": "the laptop was stolen" })),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.body["state"], "revoked");
    assert_eq!(revoked.body["revocation_reason"], "the laptop was stolen");

    // Nothing of a key is in any answer.
    for body in [&first.body, &second.body, &listed.body, &revoked.body] {
        let written = body.to_string();
        for member in ["material", "public", "\"x\"", "\"n\""] {
            assert!(!written.contains(member), "{member} in {written}");
        }
    }

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let actions: Vec<&serde_json::Value> = records.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|record| {
            record["action"]
                .as_str()
                .is_some_and(|action| action.starts_with("keys."))
        })
        .collect();
    assert_eq!(actions.len(), 5, "two made, two activated, one revoked");
    for record in actions {
        assert_eq!(record["actor"]["id"], world.administrator.to_string());
    }
}

#[tokio::test]
async fn what_breaks_a_rule_of_keys_is_refused_with_its_code() {
    let world = world().await;
    let rotated = world
        .as_administrator(Method::POST, "/keys/sig:rotate", None)
        .await;
    let id = rotated.body["id"].as_str().expect("id").to_owned();
    let cases = [
        (
            Method::GET,
            "/keys/everything".to_owned(),
            None,
            StatusCode::NOT_FOUND,
            "keys.key_set_not_found",
        ),
        (
            Method::POST,
            "/keys/data:rotate".to_owned(),
            None,
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.rotation_not_offered",
        ),
        (
            Method::POST,
            "/keys/sig:explode".to_owned(),
            None,
            StatusCode::NOT_FOUND,
            "route.not_found",
        ),
        (
            Method::POST,
            "/keys/sig:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "none" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.algorithm_unsuitable",
        ),
        (
            Method::POST,
            "/keys/sig:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "A256GCM" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.algorithm_unsuitable",
        ),
        (
            Method::POST,
            "/keys/sig:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "ECDH-ES" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.algorithm_unsuitable",
        ),
        (
            Method::POST,
            "/keys/enc:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "ES256" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.algorithm_unsuitable",
        ),
        (
            Method::POST,
            "/keys/enc:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "RSA-OAEP" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.algorithm_unsuitable",
        ),
        (
            Method::POST,
            format!("/keys/enc/versions/{id}:revoke"),
            Some(serde_json::json!({ "reason": "wrong set" })),
            StatusCode::NOT_FOUND,
            "keys.version_not_found",
        ),
        (
            Method::POST,
            "/keys/sig:rotate".to_owned(),
            Some(serde_json::json!({ "algorithm": "ES256", "overlap": 0 })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
        (
            Method::POST,
            format!("/keys/sig/versions/{id}:revoke"),
            Some(serde_json::json!({ "reason": "" })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.reason_invalid",
        ),
        (
            Method::POST,
            format!("/keys/sig/versions/{id}:revoke"),
            Some(serde_json::json!({ "reason": "x".repeat(201) })),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.reason_invalid",
        ),
        (
            Method::POST,
            format!("/keys/sig/versions/{id}:revoke"),
            None,
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
        (
            Method::POST,
            format!("/keys/data/versions/{id}:revoke"),
            Some(serde_json::json!({ "reason": "wrong set" })),
            StatusCode::NOT_FOUND,
            "keys.version_not_found",
        ),
        (
            Method::POST,
            format!("/keys/sig/versions/{}:revoke", UserId::generate()),
            Some(serde_json::json!({ "reason": "unknown" })),
            StatusCode::NOT_FOUND,
            "keys.version_not_found",
        ),
        (
            Method::POST,
            "/keys/sig/versions/not-an-identifier:revoke".to_owned(),
            Some(serde_json::json!({ "reason": "malformed" })),
            StatusCode::NOT_FOUND,
            "keys.version_not_found",
        ),
        (
            Method::POST,
            format!("/keys/sig/versions/{id}:destroy"),
            Some(serde_json::json!({ "reason": "no such action" })),
            StatusCode::NOT_FOUND,
            "route.not_found",
        ),
    ];
    for (method, path, body, status, code) in cases {
        let reply = world.as_administrator(method.clone(), &path, body).await;
        assert_eq!(reply.status, status, "{method} {path}: {:?}", reply.body);
        assert_eq!(reply.code(), code, "{method} {path}");
    }
    // The version is still active: nothing above changed it.
    let listed = world.as_administrator(Method::GET, "/keys/sig", None).await;
    assert_eq!(listed.body["items"][0]["state"], "active");
}

#[tokio::test]
async fn the_keys_of_one_tenant_do_not_exist_for_another() {
    let world = world().await;
    let rotated = world
        .as_administrator(Method::POST, "/keys/sig:rotate", None)
        .await;
    let id = rotated.body["id"].as_str().expect("id").to_owned();
    let (_, globex) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let authorization = format!("Bearer {globex}");

    let listed = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/keys/sig",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"], serde_json::json!([]));
    let revoked = world
        .send(
            Method::POST,
            &format!("/tenants/globex/api/v1/administration/keys/sig/versions/{id}:revoke"),
            Some(&authorization),
            Some(serde_json::json!({ "reason": "not ours" })),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NOT_FOUND);
    assert_eq!(revoked.code(), "keys.version_not_found");
    // Globex's token means nothing at Acme.
    let elsewhere = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/keys/sig",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED);

    let acme = world.as_administrator(Method::GET, "/keys/sig", None).await;
    assert_eq!(acme.body["items"][0]["state"], "active");
}

#[tokio::test]
async fn without_keys_to_wrap_them_with_the_key_routes_say_so() {
    let world = world_with_keys(false).await;
    for (method, path) in [
        (Method::GET, "/keys/sig".to_owned()),
        (Method::POST, "/keys/sig:rotate".to_owned()),
        (
            Method::POST,
            format!("/keys/sig/versions/{}:revoke", UserId::generate()),
        ),
    ] {
        let reply = world
            .as_administrator(
                method.clone(),
                &path,
                Some(serde_json::json!({ "reason": "test" })),
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path}"
        );
        assert_eq!(reply.code(), "keys.not_configured", "{method} {path}");
    }
}

// Applications, clients and resource servers.

/// Registers an application in Acme and answers its identifier.
async fn new_application(world: &World, name: &str, first_party: bool) -> String {
    let created = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": name, "first_party": first_party })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().expect("id").to_owned()
}

/// The sector identifier address of the tests, which lists the redirect
/// addresses of the clients of `billing.example.com` and
/// `billing.example.net`.
const SECTOR_DOCUMENT: &str = "https://sector.example.org/redirect_uris.json";

fn sector_documents() -> hodor_oauth::testing::SectorDocuments {
    let documents = hodor_oauth::testing::SectorDocuments::default();
    documents.answer(
        SECTOR_DOCUMENT,
        200,
        r#"["https://billing.example.com/callback", "https://billing.example.net/callback"]"#,
    );
    documents.answer(
        "https://sector.example.org/short.json",
        200,
        r#"["https://billing.example.com/callback"]"#,
    );
    documents.answer("https://sector.example.org/object.json", 200, "{}");
    documents.answer("https://sector.example.org/gone.json", 404, "");
    documents
}

fn web_client() -> serde_json::Value {
    serde_json::json!({
        "name": "Billing web site",
        "type": "confidential",
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": ["https://billing.example.com/callback"],
        "allowed_scopes": ["openid", "email"],
    })
}

#[tokio::test]
async fn an_administrator_registers_an_application_with_its_clients_and_resource_server() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let read = world
        .as_administrator(Method::GET, &format!("/applications/{application}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["name"], "Billing");
    assert_eq!(read.body["first_party"], true);
    assert_eq!(read.body["status"], "enabled");

    // A change leaves out what stays.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/applications/{application}"),
            Some(serde_json::json!({ "name": "Billing and invoices" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body["name"], "Billing and invoices");
    assert_eq!(changed.body["first_party"], true);

    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["type"], "confidential");
    assert_eq!(created.body["authentication_method"], "client_secret_basic");
    assert_eq!(created.body["require_pkce"], true);
    assert_eq!(created.body["token_policy"]["access_token_seconds"], 300);
    assert!(
        created.body["client_secret"]
            .as_str()
            .is_some_and(|secret| secret.starts_with("hodor_cs_")),
        "the first secret, once: {}",
        created.body
    );
    let client = created.body["id"].as_str().expect("client").to_owned();

    let listed = world
        .as_administrator(
            Method::GET,
            &format!("/applications/{application}/clients"),
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["id"], client.as_str());

    // Changed settings are checked as a whole; the token policy takes
    // any of its fields.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "redirect_uris": ["https://billing.example.com/callback", "https://billing.example.com/other"],
                "post_logout_redirect_uris": ["https://billing.example.com/signed-out"],
                "token_policy": { "access_token_seconds": 600 },
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["redirect_uris"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        changed.body["post_logout_redirect_uris"],
        serde_json::json!(["https://billing.example.com/signed-out"])
    );
    assert_eq!(changed.body["token_policy"]["access_token_seconds"], 600);
    assert_eq!(changed.body["token_policy"]["id_token_seconds"], 300);

    // A new secret is shown once; the newest previous keeps working.
    let rotated = world
        .as_administrator(Method::POST, &format!("/clients/{client}/secrets"), None)
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED, "{}", rotated.body);
    let new_secret = rotated.body["id"].as_str().expect("secret").to_owned();
    let now = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(now.body["secrets"].as_array().map(Vec::len), Some(2));
    let revoked = world
        .as_administrator(
            Method::DELETE,
            &format!("/clients/{client}/secrets/{new_secret}"),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    let now = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(now.body["secrets"].as_array().map(Vec::len), Some(1));

    let disabled = world
        .as_administrator(Method::POST, &format!("/clients/{client}:disable"), None)
        .await;
    assert_eq!(disabled.body["status"], "disabled");
    let enabled = world
        .as_administrator(Method::POST, &format!("/clients/{client}:enable"), None)
        .await;
    assert_eq!(enabled.body["status"], "enabled");
    let disabled = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}:disable"),
            None,
        )
        .await;
    assert_eq!(disabled.body["status"], "disabled");
    let unknown = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}:archive"),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "route.not_found");

    let server = world
        .as_administrator(
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application,
                "audience": "https://api.billing.example.com",
                "name": "Billing interface",
                "scopes": [{ "name": "invoices:read", "description": "Read your invoices" }],
            })),
        )
        .await;
    assert_eq!(server.status, StatusCode::CREATED, "{}", server.body);
    let id = server.body["id"].as_str().expect("id").to_owned();
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/resource-servers/{id}"),
            Some(serde_json::json!({
                "scopes": [
                    { "name": "invoices:read", "description": "Read your invoices" },
                    { "name": "invoices:write" },
                ],
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["audience"], "https://api.billing.example.com");
    assert_eq!(changed.body["scopes"][1]["name"], "invoices:write");
    let listed = world
        .as_administrator(Method::GET, "/resource-servers", None)
        .await;
    assert_eq!(listed.body["items"][0]["id"], id.as_str());
    // The audience can never change: the field is not taken.
    let refused = world
        .as_administrator(
            Method::PATCH,
            &format!("/resource-servers/{id}"),
            Some(serde_json::json!({ "audience": "https://elsewhere.example.com" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Every change is announced, under the administrator's name.
    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let said = records.body.to_string();
    for event in [
        "oauth.application_created",
        "oauth.application_changed",
        "oauth.application_disabled",
        "oauth.client_created",
        "oauth.client_changed",
        "oauth.client_secret_issued",
        "oauth.client_secret_revoked",
        "oauth.client_disabled",
        "oauth.client_enabled",
        "oauth.resource_server_created",
        "oauth.resource_server_changed",
    ] {
        assert!(said.contains(event), "{event}");
    }
    assert!(said.contains(&world.administrator.to_string()));
}

#[tokio::test]
async fn a_client_secret_is_shown_only_in_the_answers_that_make_it() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    let first = created.body["client_secret"]
        .as_str()
        .expect("first secret")
        .to_owned();
    let client = created.body["id"].as_str().expect("client").to_owned();
    let rotated = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/secrets"),
            Some(serde_json::json!({ "lifetime_days": 30, "keep_previous_days": 0 })),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED, "{}", rotated.body);
    let second = rotated.body["client_secret"]
        .as_str()
        .expect("second secret")
        .to_owned();
    assert_ne!(first, second);
    // Ending the previous at once leaves one secret.
    let path = format!("/clients/{client}");
    let now = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(now.body["secrets"].as_array().map(Vec::len), Some(1));

    let answers = [
        now,
        world
            .as_administrator(
                Method::GET,
                &format!("/applications/{application}/clients"),
                None,
            )
            .await,
        world
            .as_administrator(
                Method::PATCH,
                &path,
                Some(serde_json::json!({ "name": "Renamed" })),
            )
            .await,
        world
            .as_administrator(Method::POST, &format!("{path}:disable"), None)
            .await,
    ];
    for answer in &answers {
        let body = answer.body.to_string();
        assert_eq!(answer.status, StatusCode::OK, "{body}");
        assert!(!body.contains(&first), "{body}");
        assert!(!body.contains(&second), "{body}");
        assert!(!body.contains("\"client_secret\":"), "{body}");
        assert!(!body.contains("hash"), "{body}");
    }
    // Nor is either secret announced.
    let said = format!("{:?}", world.units_of_work.committed_events());
    assert!(!said.contains(&first));
    assert!(!said.contains(&second));

    // A public client has no secret, so its answer has none.
    let public = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(serde_json::json!({
                "name": "Billing mobile application",
                "type": "public",
                "grant_types": ["authorization_code"],
                "redirect_uris": ["com.example.billing:/callback"],
            })),
        )
        .await;
    assert_eq!(public.status, StatusCode::CREATED, "{}", public.body);
    assert_eq!(public.body["authentication_method"], "none");
    assert!(public.body.get("client_secret").is_none());
    let public_id = public.body["id"].as_str().expect("id").to_owned();
    let refused = world
        .as_administrator(Method::POST, &format!("/clients/{public_id}/secrets"), None)
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_secret_not_allowed");
}

#[tokio::test]
async fn keys_are_added_without_a_private_part_and_removed_by_their_kid() {
    let world = world().await;
    let application = new_application(&world, "Reports", true).await;
    let mut settings = web_client();
    settings["authentication_method"] = "private_key_jwt".into();
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(settings),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    // A client that proves itself with a key gets no secret.
    assert!(created.body.get("client_secret").is_none());
    let client = created.body["id"].as_str().expect("client").to_owned();
    let key = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "2026/11+a",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    let mut private = key.clone();
    private["d"] = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI".into();
    let refused = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": private })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_key_invalid");

    let added = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": key })),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    assert_eq!(added.body["keys"][0]["kid"], "2026/11+a");
    assert_eq!(added.body["keys"][0]["jwk"]["crv"], "P-256");
    let again = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": key })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "oauth.client_key_taken");

    // The `kid` is written in the path with percent-encoding.
    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/clients/{client}/keys/2026%2F11%2Ba"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let now = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(now.body["keys"].as_array().map(Vec::len), Some(0));
    let gone = world
        .as_administrator(
            Method::DELETE,
            &format!("/clients/{client}/keys/2026%2F11%2Ba"),
            None,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "oauth.client_key_not_found");
}

#[tokio::test]
async fn a_client_publishes_its_keys_at_an_address_or_has_them_kept_never_both() {
    let world = world().await;
    let application = new_application(&world, "Reports", true).await;
    let path = format!("/applications/{application}/clients");
    let mut settings = web_client();
    settings["authentication_method"] = "private_key_jwt".into();
    settings["jwks_uri"] = "https://reports.example.com/jwks".into();
    let created = world
        .as_administrator(Method::POST, &path, Some(settings))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["jwks_uri"], "https://reports.example.com/jwks");
    assert_eq!(created.body["keys"].as_array().map(Vec::len), Some(0));
    let client = created.body["id"].as_str().expect("client").to_owned();
    let key = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "2026-11",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    let refused = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": key })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_keys_at_address");

    for (address, code) in [
        ("https://localhost/jwks", "oauth.client_jwks_uri_forbidden"),
        (
            "https://nowhere.example/jwks",
            "oauth.client_jwks_uri_unresolvable",
        ),
        (
            "http://reports.example.com/jwks",
            "oauth.client_jwks_uri_invalid",
        ),
        (
            "https://reports.example.com/jwks#now",
            "oauth.client_jwks_uri_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "jwks_uri": address })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}"
        );
        assert_eq!(refused.code(), code, "{address}");
    }

    // Without its address the client takes a key, and with a key no
    // address.
    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "jwks_uri": null })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(removed.body["jwks_uri"], serde_json::Value::Null);
    let added = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": key })),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let both = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "jwks_uri": "https://reports.example.com/jwks" })),
        )
        .await;
    assert_eq!(both.status, StatusCode::CONFLICT);
    assert_eq!(both.code(), "oauth.client_jwks_uri_with_keys");

    // A client of another method has an address only for its keys for
    // encryption, and loses it when it moves to one without asking for
    // encrypted answers.
    let mut secret = web_client();
    secret["jwks_uri"] = "https://reports.example.com/jwks".into();
    let accepted = world
        .as_administrator(Method::POST, &path, Some(secret))
        .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.body);
    let mut at_address = web_client();
    at_address["authentication_method"] = "private_key_jwt".into();
    at_address["jwks_uri"] = "https://reports.example.com/jwks".into();
    let other = world
        .as_administrator(Method::POST, &path, Some(at_address))
        .await;
    let other = other.body["id"].as_str().expect("client").to_owned();
    let moved = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{other}"),
            Some(serde_json::json!({ "authentication_method": "client_secret_basic" })),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{}", moved.body);
    assert_eq!(moved.body["jwks_uri"], serde_json::Value::Null);
}

#[tokio::test]
async fn a_client_names_how_its_answers_and_its_request_objects_are_encrypted() {
    let world = world().await;
    let application = new_application(&world, "Reports", true).await;
    let path = format!("/applications/{application}/clients");

    // Asking without a key to encrypt to is refused; so is a name Hodor
    // does not offer, or an `_enc` alone.
    let mut asking = web_client();
    asking["id_token_encrypted_response_alg"] = "ECDH-ES".into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(asking))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_encryption_key_required");
    for (member, value) in [
        ("id_token_encrypted_response_alg", "RSA1_5"),
        ("userinfo_encrypted_response_alg", "dir"),
        ("userinfo_encrypted_response_enc", "A128GCM"),
        ("authorization_encrypted_response_alg", "RSA1_5"),
        ("authorization_encrypted_response_enc", "A256GCM"),
        ("introspection_encrypted_response_alg", "A128KW"),
        ("introspection_encrypted_response_enc", "A128GCM"),
        ("request_object_encryption_alg", "RSA-OAEP"),
    ] {
        let mut wrong = web_client();
        wrong[member] = value.into();
        let refused = world
            .as_administrator(Method::POST, &path, Some(wrong))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{member}");
        assert_eq!(
            refused.code(),
            "oauth.client_encryption_invalid",
            "{member}"
        );
    }

    // A client of a secret method is given a key for encryption, and then
    // asks for its answers encrypted.
    let created = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["id_token_encrypted_response_alg"],
        serde_json::Value::Null
    );
    let client = created.body["id"].as_str().expect("client").to_owned();
    let key = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "receiving",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    let signing = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": key })),
        )
        .await;
    assert_eq!(signing.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(signing.code(), "oauth.client_key_not_allowed");
    let mut receiving = key.clone();
    receiving["use"] = "enc".into();
    let added = world
        .as_administrator(
            Method::POST,
            &format!("/clients/{client}/keys"),
            Some(serde_json::json!({ "jwk": receiving })),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "id_token_encrypted_response_alg": "ECDH-ES+A128KW",
                "userinfo_encrypted_response_alg": "ECDH-ES",
                "userinfo_encrypted_response_enc": "A256GCM",
                "authorization_encrypted_response_alg": "ECDH-ES+A256KW",
                "authorization_encrypted_response_enc": "A128GCM",
                "introspection_encrypted_response_alg": "ECDH-ES",
                "request_object_encryption_alg": "RSA-OAEP-256",
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["id_token_encrypted_response_alg"],
        "ECDH-ES+A128KW"
    );
    assert_eq!(
        changed.body["id_token_encrypted_response_enc"], "A128CBC-HS256",
        "the default"
    );
    assert_eq!(changed.body["userinfo_encrypted_response_enc"], "A256GCM");
    assert_eq!(
        changed.body["authorization_encrypted_response_alg"],
        "ECDH-ES+A256KW"
    );
    assert_eq!(
        changed.body["authorization_encrypted_response_enc"],
        "A128GCM"
    );
    assert_eq!(
        changed.body["introspection_encrypted_response_alg"],
        "ECDH-ES"
    );
    assert_eq!(
        changed.body["introspection_encrypted_response_enc"],
        "A128CBC-HS256"
    );
    assert_eq!(
        changed.body["request_object_encryption_alg"],
        "RSA-OAEP-256"
    );

    // An RSA algorithm has no key; its last key cannot be removed.
    let rsa = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "userinfo_encrypted_response_alg": "RSA-OAEP" })),
        )
        .await;
    assert_eq!(rsa.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(rsa.code(), "oauth.client_encryption_key_required");
    let last = world
        .as_administrator(
            Method::DELETE,
            &format!("/clients/{client}/keys/receiving"),
            None,
        )
        .await;
    assert_eq!(last.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(last.code(), "oauth.client_encryption_key_required");

    // `null` removes an algorithm with its content encryption; the key may
    // then go.
    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "id_token_encrypted_response_alg": null,
                "userinfo_encrypted_response_alg": null,
                "authorization_encrypted_response_alg": null,
                "introspection_encrypted_response_alg": null,
            })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["id_token_encrypted_response_enc"],
        serde_json::Value::Null
    );
    assert_eq!(
        removed.body["authorization_encrypted_response_enc"],
        serde_json::Value::Null
    );
    assert_eq!(
        removed.body["introspection_encrypted_response_enc"],
        serde_json::Value::Null
    );
    assert_eq!(
        removed.body["request_object_encryption_alg"],
        "RSA-OAEP-256"
    );
    let gone = world
        .as_administrator(
            Method::DELETE,
            &format!("/clients/{client}/keys/receiving"),
            None,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn what_breaks_a_rule_of_a_client_is_refused_with_its_code() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let cases: [(&str, Change, &str); 6] = [
        (
            "a kind of client that does not exist",
            |body| body["type"] = "trusted".into(),
            "oauth.client_type_invalid",
        ),
        (
            "a public client with a secret",
            |body| {
                body["type"] = "public".into();
                body["authentication_method"] = "client_secret_basic".into();
            },
            "oauth.client_authentication_method_invalid",
        ),
        (
            "a redirect address over plain HTTP",
            |body| {
                body["redirect_uris"] = serde_json::json!(["http://billing.example.com/callback"])
            },
            "oauth.client_redirect_uri_invalid",
        ),
        (
            "a grant that does not exist",
            |body| body["grant_types"] = serde_json::json!(["password"]),
            "oauth.client_grants_invalid",
        ),
        (
            "an access token that lives a day",
            |body| body["token_policy"] = serde_json::json!({ "access_token_seconds": 86400 }),
            "oauth.token_policy_invalid",
        ),
        (
            "a secret that lives ten years",
            |body| body["secret_lifetime_days"] = 3650.into(),
            "oauth.client_secret_lifetime_invalid",
        ),
    ];
    for (what, change, code) in cases {
        let mut body = web_client();
        change(&mut body);
        let reply = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{what}: {}",
            reply.body
        );
        assert_eq!(reply.code(), code, "{what}");
    }
    // Nothing was created by any of them.
    let listed = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(0));

    // Whether an application is first party is never assumed.
    let missing = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Billing" })),
        )
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing.code(), "request.body_invalid");
}

#[tokio::test]
async fn a_client_names_how_it_signs_its_request_objects() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");

    // None chosen unless given.
    let created = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["request_object_signing_alg"],
        serde_json::Value::Null
    );
    let client = created.body["id"].as_str().expect("id").to_owned();
    let client_path = format!("/clients/{client}");

    // Given when it is made.
    let mut body = web_client();
    body["request_object_signing_alg"] = "PS256".into();
    let named = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(named.status, StatusCode::CREATED, "{}", named.body);
    assert_eq!(named.body["request_object_signing_alg"], "PS256");

    // Changed to `none`, kept through a change of something else, and
    // removed with `null`.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "request_object_signing_alg": "none" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["request_object_signing_alg"], "none");
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "name": "Billing site" })),
        )
        .await;
    assert_eq!(renamed.body["request_object_signing_alg"], "none");
    let removed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "request_object_signing_alg": null })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["request_object_signing_alg"],
        serde_json::Value::Null
    );
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(
        read.body["request_object_signing_alg"],
        serde_json::Value::Null
    );

    // An algorithm Hodor does not check is refused, when it is made and
    // when it is changed, and changes nothing.
    for refused in ["HS256", "None", "EdDSA"] {
        let mut body = web_client();
        body["request_object_signing_alg"] = refused.into();
        let reply = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(
            reply.code(),
            "oauth.client_request_object_algorithm_invalid"
        );
        let reply = world
            .as_administrator(
                Method::PATCH,
                &client_path,
                Some(serde_json::json!({ "request_object_signing_alg": refused })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(
            reply.code(),
            "oauth.client_request_object_algorithm_invalid"
        );
    }
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(
        read.body["request_object_signing_alg"],
        serde_json::Value::Null
    );
}

#[tokio::test]
async fn a_client_names_how_its_id_tokens_userinfo_and_introspection_answers_are_signed() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");

    // ES256 and answers in JSON unless given.
    let created = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["id_token_signed_response_alg"], "ES256");
    assert_eq!(
        created.body["userinfo_signed_response_alg"],
        serde_json::Value::Null
    );
    assert_eq!(created.body["introspection_signed_response_alg"], "ES256");
    let client = created.body["id"].as_str().expect("id").to_owned();
    let client_path = format!("/clients/{client}");

    // Each of the four, when the client is made.
    for algorithm in ["ES256", "RS256", "PS256", "EdDSA"] {
        let mut body = web_client();
        body["id_token_signed_response_alg"] = algorithm.into();
        body["userinfo_signed_response_alg"] = algorithm.into();
        body["introspection_signed_response_alg"] = algorithm.into();
        let named = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(named.status, StatusCode::CREATED, "{}", named.body);
        assert_eq!(named.body["id_token_signed_response_alg"], algorithm);
        assert_eq!(named.body["userinfo_signed_response_alg"], algorithm);
        assert_eq!(named.body["introspection_signed_response_alg"], algorithm);
    }

    // Changed, kept through a change of something else, and removed with
    // `null`, which leaves the ID token's as it is.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({
                "id_token_signed_response_alg": "EdDSA",
                "userinfo_signed_response_alg": "PS256",
                "introspection_signed_response_alg": "RS256",
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["id_token_signed_response_alg"], "EdDSA");
    assert_eq!(changed.body["userinfo_signed_response_alg"], "PS256");
    assert_eq!(changed.body["introspection_signed_response_alg"], "RS256");
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "name": "Billing site" })),
        )
        .await;
    assert_eq!(renamed.body["userinfo_signed_response_alg"], "PS256");
    assert_eq!(renamed.body["introspection_signed_response_alg"], "RS256");
    let removed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "userinfo_signed_response_alg": null })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["userinfo_signed_response_alg"],
        serde_json::Value::Null
    );
    assert_eq!(removed.body["id_token_signed_response_alg"], "EdDSA");

    // An algorithm no tenant signs with is refused, when the client is made
    // and when it is changed, and changes nothing.
    for (field, code) in [
        (
            "id_token_signed_response_alg",
            "oauth.client_id_token_algorithm_invalid",
        ),
        (
            "userinfo_signed_response_alg",
            "oauth.client_userinfo_algorithm_invalid",
        ),
        (
            "introspection_signed_response_alg",
            "oauth.client_introspection_algorithm_invalid",
        ),
    ] {
        for refused in ["HS256", "none", "ES384", "Ed25519", "rs256"] {
            let mut body = web_client();
            body[field] = refused.into();
            let reply = world
                .as_administrator(Method::POST, &path, Some(body))
                .await;
            assert_eq!(
                reply.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{field} {refused}"
            );
            assert_eq!(reply.code(), code);
            let reply = world
                .as_administrator(
                    Method::PATCH,
                    &client_path,
                    Some(serde_json::json!({ field: refused })),
                )
                .await;
            assert_eq!(
                reply.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{field} {refused}"
            );
            assert_eq!(reply.code(), code);
        }
    }
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(read.body["id_token_signed_response_alg"], "EdDSA");
    assert_eq!(
        read.body["userinfo_signed_response_alg"],
        serde_json::Value::Null
    );
    assert_eq!(read.body["introspection_signed_response_alg"], "RS256");
}

#[tokio::test]
async fn a_client_names_how_its_signed_answers_are_signed() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");

    // ES256 unless given.
    let created = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["authorization_signed_response_alg"], "ES256");
    let client = created.body["id"].as_str().expect("id").to_owned();
    let client_path = format!("/clients/{client}");

    // Each of the four, when the client is made.
    for algorithm in ["ES256", "RS256", "PS256", "EdDSA"] {
        let mut body = web_client();
        body["authorization_signed_response_alg"] = algorithm.into();
        let named = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(named.status, StatusCode::CREATED, "{}", named.body);
        assert_eq!(named.body["authorization_signed_response_alg"], algorithm);
    }

    // Changed, and kept through a change of something else.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "authorization_signed_response_alg": "PS256" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["authorization_signed_response_alg"], "PS256");
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "name": "Billing site" })),
        )
        .await;
    assert_eq!(renamed.body["authorization_signed_response_alg"], "PS256");

    // An algorithm no tenant signs with, `none` among them, is refused,
    // when the client is made and when it is changed, and changes nothing.
    for refused in ["none", "HS256", "ES384", "rs256"] {
        let mut body = web_client();
        body["authorization_signed_response_alg"] = refused.into();
        let reply = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(reply.code(), "oauth.client_authorization_algorithm_invalid");
        let reply = world
            .as_administrator(
                Method::PATCH,
                &client_path,
                Some(serde_json::json!({ "authorization_signed_response_alg": refused })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(reply.code(), "oauth.client_authorization_algorithm_invalid");
    }
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(read.body["authorization_signed_response_alg"], "PS256");
}

#[tokio::test]
async fn a_client_gets_a_back_channel_logout_address_checked_as_a_webhook_endpoint() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let mut body = web_client();
    body["backchannel_logout_uri"] = "https://billing.example.com/backchannel-logout".into();
    body["backchannel_logout_session_required"] = true.into();
    let created = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["backchannel_logout_uri"],
        "https://billing.example.com/backchannel-logout"
    );
    assert_eq!(created.body["backchannel_logout_session_required"], true);
    let client = created.body["id"].as_str().expect("client").to_owned();

    // Unless given, a client has none.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(
        plain.body["backchannel_logout_uri"],
        serde_json::Value::Null
    );
    assert_eq!(plain.body["backchannel_logout_session_required"], false);

    for (address, code) in [
        (
            "https://localhost/logout",
            "oauth.client_backchannel_logout_uri_forbidden",
        ),
        (
            "https://10.0.0.7/logout",
            "oauth.client_backchannel_logout_uri_forbidden",
        ),
        (
            "https://nowhere.example/logout",
            "oauth.client_backchannel_logout_uri_unresolvable",
        ),
        (
            "http://billing.example.com/logout",
            "oauth.client_backchannel_logout_uri_invalid",
        ),
        (
            "https://billing.example.com/logout#fragment",
            "oauth.client_backchannel_logout_uri_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "backchannel_logout_uri": address })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}: {}",
            refused.body
        );
        assert_eq!(refused.code(), code, "{address}");
    }

    // Removing the address while `sid` is still required breaks a rule;
    // removing both is a change.
    let alone = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "backchannel_logout_uri": null })),
        )
        .await;
    assert_eq!(alone.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(alone.code(), "oauth.client_backchannel_logout_uri_invalid");
    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "backchannel_logout_uri": null,
                "backchannel_logout_session_required": false,
            })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["backchannel_logout_uri"],
        serde_json::Value::Null
    );
    assert_eq!(removed.body["backchannel_logout_session_required"], false);

    // A client that signs nobody in has no address.
    let mut service = web_client();
    service["grant_types"] = serde_json::json!(["client_credentials"]);
    service
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    service["backchannel_logout_uri"] = "https://billing.example.com/logout".into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(service))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.code(),
        "oauth.client_backchannel_logout_uri_invalid"
    );
}

#[tokio::test]
async fn a_client_lists_the_origins_a_browser_calls_from() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let mut body = web_client();
    body["allowed_origins"] = serde_json::json!([
        "HTTPS://Billing.Example.com:443",
        "https://billing.example.com",
        "http://127.0.0.1:5173"
    ]);
    let created = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["allowed_origins"],
        serde_json::json!(["https://billing.example.com", "http://127.0.0.1:5173"]),
        "kept as a browser writes them, the repeat removed"
    );
    let client = created.body["id"].as_str().expect("client").to_owned();

    // Unless given, a client has none.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(plain.body["allowed_origins"], serde_json::json!([]));

    // A wildcard, a path, plain HTTP to a name, or eleven are refused when
    // saved, and nothing changes.
    let eleven: Vec<String> = (0..11)
        .map(|n| format!("https://app{n}.example.com"))
        .collect();
    for origins in [
        serde_json::json!(["https://*.example.com"]),
        serde_json::json!(["*"]),
        serde_json::json!(["https://billing.example.com/"]),
        serde_json::json!(["https://billing.example.com/app"]),
        serde_json::json!(["http://localhost:5173"]),
        serde_json::json!(["null"]),
        serde_json::json!(eleven),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "allowed_origins": origins })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{origins}: {}",
            refused.body
        );
        assert_eq!(
            refused.code(),
            "oauth.client_allowed_origin_invalid",
            "{origins}"
        );
    }
    let unchanged = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(
        unchanged.body["allowed_origins"],
        serde_json::json!(["https://billing.example.com", "http://127.0.0.1:5173"])
    );

    // A change replaces the list; a change that leaves it out keeps it.
    let replaced = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(
                serde_json::json!({ "allowed_origins": ["https://app.billing.example.com:8443"] }),
            ),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body["allowed_origins"],
        serde_json::json!(["https://app.billing.example.com:8443"])
    );
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "name": "Billing in the browser" })),
        )
        .await;
    assert_eq!(
        renamed.body["allowed_origins"],
        serde_json::json!(["https://app.billing.example.com:8443"])
    );
}

#[tokio::test]
async fn a_client_gets_a_front_channel_logout_address_on_the_site_of_a_redirect_address() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let mut body = web_client();
    body["frontchannel_logout_uri"] = "https://billing.example.com/frontchannel-logout".into();
    body["frontchannel_logout_session_required"] = true.into();
    let created = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["frontchannel_logout_uri"],
        "https://billing.example.com/frontchannel-logout"
    );
    assert_eq!(created.body["frontchannel_logout_session_required"], true);
    let client = created.body["id"].as_str().expect("client").to_owned();

    // Unless given, a client has none.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(
        plain.body["frontchannel_logout_uri"],
        serde_json::Value::Null
    );
    assert_eq!(plain.body["frontchannel_logout_session_required"], false);

    // Hodor never calls it, so an address it could not reach is accepted,
    // as long as it is on the client's own site.
    for address in [
        "https://evil.example.net/logout",
        "https://billing.example.com:8443/logout",
        "http://billing.example.com/logout",
        "https://billing.example.com/logout#fragment",
        "com.example.billing:/logout",
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "frontchannel_logout_uri": address })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}: {}",
            refused.body
        );
        assert_eq!(
            refused.code(),
            "oauth.client_frontchannel_logout_uri_invalid",
            "{address}"
        );
    }

    // Moving the redirect addresses to another site leaves the address on
    // none of them.
    let moved = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "redirect_uris": ["https://billing.example.net/callback"] })),
        )
        .await;
    assert_eq!(moved.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(moved.code(), "oauth.client_frontchannel_logout_uri_invalid");

    // Removing the address while `iss` and `sid` are still required breaks
    // a rule; removing both is a change.
    let alone = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "frontchannel_logout_uri": null })),
        )
        .await;
    assert_eq!(alone.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(alone.code(), "oauth.client_frontchannel_logout_uri_invalid");
    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "frontchannel_logout_uri": null,
                "frontchannel_logout_session_required": false,
            })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["frontchannel_logout_uri"],
        serde_json::Value::Null
    );

    // A client that signs nobody in has no address.
    let mut service = web_client();
    service["grant_types"] = serde_json::json!(["client_credentials"]);
    service
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    service["frontchannel_logout_uri"] = "https://billing.example.com/logout".into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(service))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.code(),
        "oauth.client_frontchannel_logout_uri_invalid"
    );
}

#[tokio::test]
async fn a_client_has_defaults_for_a_sign_in() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let mut body = web_client();
    body["default_max_age"] = 3600.into();
    body["default_acr_values"] = serde_json::json!(["urn:hodor:acr:mfa", "urn:hodor:acr:mfa"]);
    body["require_auth_time"] = true.into();
    let created = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["default_max_age"], 3600);
    assert_eq!(
        created.body["default_acr_values"],
        serde_json::json!(["urn:hodor:acr:mfa"])
    );
    assert_eq!(created.body["require_auth_time"], true);
    let client = created.body["id"].as_str().expect("client").to_owned();

    // Unless given, a client has none.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(plain.body["default_max_age"], serde_json::Value::Null);
    assert_eq!(plain.body["default_acr_values"], serde_json::json!([]));
    assert_eq!(plain.body["require_auth_time"], false);

    // Left out stays, `null` removes, a list replaces.
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "name": "Billing" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["default_max_age"], 3600);
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "default_max_age": null,
                "default_acr_values": ["urn:example:gold"],
                "require_auth_time": false,
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["default_max_age"], serde_json::Value::Null);
    assert_eq!(
        changed.body["default_acr_values"],
        serde_json::json!(["urn:example:gold"])
    );
    assert_eq!(changed.body["require_auth_time"], false);

    for (change, code) in [
        (
            serde_json::json!({ "default_max_age": 31_536_001 }),
            "oauth.client_default_max_age_invalid",
        ),
        (
            serde_json::json!({ "default_acr_values": ["two words"] }),
            "oauth.client_default_acr_values_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PATCH, &format!("/clients/{client}"), Some(change))
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            refused.body
        );
        assert_eq!(refused.code(), code);
    }

    // A client that signs nobody in has none of them.
    let mut service = web_client();
    service["grant_types"] = serde_json::json!(["client_credentials"]);
    service
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    service["require_auth_time"] = true.into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(service))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_require_auth_time_invalid");
}

#[tokio::test]
async fn a_client_is_made_pairwise_with_its_sector_checked_and_fetched() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");

    // Unless given, a client is public.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    assert_eq!(plain.body["subject_type"], "public");
    assert_eq!(plain.body["sector_identifier_uri"], serde_json::Value::Null);

    // One host is a sector.
    let mut body = web_client();
    body["subject_type"] = "pairwise".into();
    let pairwise = world
        .as_administrator(Method::POST, &path, Some(body.clone()))
        .await;
    assert_eq!(pairwise.status, StatusCode::CREATED, "{}", pairwise.body);
    assert_eq!(pairwise.body["subject_type"], "pairwise");

    // Two hosts need a sector identifier address that lists both.
    body["redirect_uris"] = serde_json::json!([
        "https://billing.example.com/callback",
        "https://billing.example.net/callback"
    ]);
    let refused = world
        .as_administrator(Method::POST, &path, Some(body.clone()))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.code(),
        "oauth.client_sector_identifier_uri_required"
    );
    body["sector_identifier_uri"] = SECTOR_DOCUMENT.into();
    let named = world
        .as_administrator(Method::POST, &path, Some(body.clone()))
        .await;
    assert_eq!(named.status, StatusCode::CREATED, "{}", named.body);
    assert_eq!(named.body["sector_identifier_uri"], SECTOR_DOCUMENT);
    let client = named.body["id"].as_str().expect("client").to_owned();

    for (address, code) in [
        (
            "https://sector.example.org/short.json",
            "oauth.client_sector_identifier_uri_mismatch",
        ),
        (
            "https://sector.example.org/object.json",
            "oauth.client_sector_identifier_uri_document_invalid",
        ),
        (
            "https://sector.example.org/gone.json",
            "oauth.client_sector_identifier_uri_unreachable",
        ),
        (
            "https://sector.example.org/unanswered.json",
            "oauth.client_sector_identifier_uri_unreachable",
        ),
        (
            "https://localhost/uris.json",
            "oauth.client_sector_identifier_uri_forbidden",
        ),
        (
            "https://nowhere.example/uris.json",
            "oauth.client_sector_identifier_uri_unresolvable",
        ),
        (
            "ftp://sector.example.org/uris.json",
            "oauth.client_sector_identifier_uri_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "sector_identifier_uri": address })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}: {}",
            refused.body
        );
        assert_eq!(refused.code(), code, "{address}");
    }

    // Back to one host, without the address, then public again.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "redirect_uris": ["https://billing.example.com/callback"],
                "sector_identifier_uri": null,
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["sector_identifier_uri"],
        serde_json::Value::Null
    );
    let public = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "subject_type": "public" })),
        )
        .await;
    assert_eq!(public.status, StatusCode::OK, "{}", public.body);
    assert_eq!(public.body["subject_type"], "public");

    // An unknown subject type, an address on a public client, and a
    // client that signs nobody in.
    let mut unknown = web_client();
    unknown["subject_type"] = "secret".into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(unknown))
        .await;
    assert_eq!(refused.code(), "oauth.client_subject_type_invalid");
    let mut public_with_address = web_client();
    public_with_address["sector_identifier_uri"] = SECTOR_DOCUMENT.into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(public_with_address))
        .await;
    assert_eq!(refused.code(), "oauth.client_sector_identifier_uri_invalid");
    let mut service = web_client();
    service["grant_types"] = serde_json::json!(["client_credentials"]);
    service
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    service["subject_type"] = "pairwise".into();
    let refused = world
        .as_administrator(Method::POST, &path, Some(service))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_subject_type_invalid");
}

#[tokio::test]
async fn the_applications_of_one_tenant_do_not_exist_for_another() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    let client = created.body["id"].as_str().expect("client").to_owned();
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let as_globex = |method: Method, path: String, body: Option<serde_json::Value>| {
        let token = format!("Bearer {globex_token}");
        let world = &world;
        async move {
            world
                .send(
                    method,
                    &format!("/tenants/globex/api/v1/administration{path}"),
                    Some(&token),
                    body,
                )
                .await
        }
    };
    for (method, path, code) in [
        (
            Method::GET,
            format!("/applications/{application}"),
            "oauth.application_not_found",
        ),
        (
            Method::POST,
            format!("/applications/{application}:disable"),
            "oauth.application_not_found",
        ),
        (
            Method::GET,
            format!("/applications/{application}/clients"),
            "oauth.application_not_found",
        ),
        (
            Method::GET,
            format!("/clients/{client}"),
            "oauth.client_not_found",
        ),
        (
            Method::POST,
            format!("/clients/{client}/secrets"),
            "oauth.client_not_found",
        ),
        (
            Method::POST,
            format!("/clients/{client}:disable"),
            "oauth.client_not_found",
        ),
    ] {
        let reply = as_globex(method.clone(), path.clone(), None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(reply.code(), code, "{method} {path}");
    }
    let listed = as_globex(Method::GET, "/applications".to_owned(), None).await;
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(0));
    // A client of Globex cannot be put in Acme's application either.
    let foreign = as_globex(
        Method::POST,
        format!("/applications/{application}/clients"),
        Some(web_client()),
    )
    .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    // And Acme's client is as it was.
    let still = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(still.body["status"], "enabled");
    assert_eq!(still.body["secrets"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn an_administrator_reads_and_replaces_the_assurance_levels_of_their_tenant_only() {
    let world = world().await;
    let defaults = world
        .as_administrator(Method::GET, "/assurance-levels", None)
        .await;
    assert_eq!(defaults.status, StatusCode::OK, "{:?}", defaults.body);
    assert_eq!(
        defaults.body,
        serde_json::json!({ "levels": [
            { "acr": "urn:hodor:acr:single-factor", "requirement": "single_factor" },
            { "acr": "urn:hodor:acr:mfa", "requirement": "multi_factor" },
        ]})
    );

    let replaced = world
        .replace(
            "/assurance-levels",
            Some(serde_json::json!({ "levels": [
                { "acr": "urn:acme:strong", "requirement": "phishing_resistant" },
                { "acr": "urn:acme:mfa", "requirement": "multi_factor" },
            ]})),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{:?}", replaced.body);
    assert_eq!(
        replaced.body["levels"][0]["acr"], "urn:acme:mfa",
        "weakest first"
    );
    let read = world
        .as_administrator(Method::GET, "/assurance-levels", None)
        .await;
    assert_eq!(read.body, replaced.body);

    // Globex keeps its own.
    let (_, globex) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/assurance-levels",
            Some(&format!("Bearer {globex}")),
            None,
        )
        .await;
    assert_eq!(theirs.body, defaults.body);

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records", None)
        .await;
    assert!(
        records.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .any(|record| record["action"] == "tenant.settings_changed"),
        "{:?}",
        records.body
    );
}

#[tokio::test]
async fn levels_that_break_a_rule_are_refused_and_an_auditor_only_reads_them() {
    let world = world().await;
    for levels in [
        serde_json::json!({ "levels": [] }),
        serde_json::json!({ "levels": [{ "acr": "has space", "requirement": "single_factor" }] }),
        serde_json::json!({ "levels": [
            { "acr": "same", "requirement": "single_factor" },
            { "acr": "same", "requirement": "multi_factor" },
        ]}),
    ] {
        let refused = world.replace("/assurance-levels", Some(levels)).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), "tenant.settings_invalid");
    }
    let unknown = world
        .replace(
            "/assurance-levels",
            Some(serde_json::json!({ "levels": [{ "acr": "x", "requirement": "very_strong" }] })),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unknown.code(), "request.body_invalid");

    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let authorization = format!("Bearer {auditor}");
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/assurance-levels",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let written = world
        .send(
            Method::PUT,
            "/tenants/acme/api/v1/administration/assurance-levels",
            Some(&authorization),
            Some(serde_json::json!({ "levels": [{ "acr": "x", "requirement": "single_factor" }] })),
        )
        .await;
    assert_eq!(written.status, StatusCode::FORBIDDEN);
}

impl World {
    /// Gives a person an authenticator application in use, as their pages
    /// would, and moves past the step of the code that confirmed it.
    async fn give_application(&self, user: UserId) {
        use hodor_kernel::Clock as _;
        let enrollment = self
            .totp
            .begin_enrollment(&self.acme, user, "acme", "ana@example.com")
            .await
            .expect("begin");
        let code = hodor_credential::api::totp_code_at(
            &hodor_credential::testing::FakeHmacSha1,
            &hodor_credential::testing::base32_secret(enrollment.secret()),
            self.clock.now(),
        );
        self.totp
            .confirm_enrollment(
                &self.acme,
                user,
                &hodor_kernel::Secret::from(code),
                Caller::system(),
            )
            .await
            .expect("confirm");
        self.clock
            .advance(Duration::seconds(hodor_credential::api::STEP_SECONDS));
    }

    /// Gives a person a key, as a finished registration would.
    async fn give_key(&self, user: UserId) -> hodor_credential::api::WebAuthnCredentialId {
        use hodor_credential::api::WebAuthnStore as _;
        use hodor_kernel::Clock as _;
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
        key.id()
    }
}

#[tokio::test]
async fn an_administrator_sees_and_removes_a_persons_factors_whatever_the_policy() {
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    world.give_application(ana).await;
    let key = world.give_key(ana).await;
    // The policy requires a second factor: it holds the person back, not
    // an administrator.
    let mut settings = world
        .tenants
        .get(&acme)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.second_factor = hodor_tenant::api::SecondFactorPolicy::Required;
    world
        .tenants
        .change_settings(&acme, settings, Caller::system())
        .await
        .expect("settings");
    let listed = world
        .as_administrator(Method::GET, &format!("/users/{ana}/factors"), None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["authenticator_application"]["in_use"], true);
    assert_eq!(listed.body["second_factor_required"], true);
    assert_eq!(listed.body["keys"][0]["id"], key.to_string());
    assert_eq!(listed.body["keys"][0]["name"], "Blue key");
    assert_eq!(listed.body["keys"][0]["passkey"], true);
    assert!(listed.body.get("recent_sign_in_until").is_none());
    // Nothing of a key's material is in the answer.
    assert!(listed.body["keys"][0].get("public_key").is_none());
    assert!(listed.body["keys"][0].get("credential_id").is_none());

    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/factors/authenticator-application"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let again = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/factors/authenticator-application"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "credential.totp_not_found");

    // The last second factor goes too, for an administrator.
    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/factors/keys/{key}"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let left = world
        .as_administrator(Method::GET, &format!("/users/{ana}/factors"), None)
        .await;
    assert_eq!(left.body["authenticator_application"]["in_use"], false);
    assert_eq!(left.body["keys"].as_array().map(Vec::len), Some(0));
    assert_eq!(left.body["recovery_codes"]["remaining"], 0);

    let none = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/factors/recovery-codes"),
            None,
        )
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);
    assert_eq!(none.code(), "credential.recovery_codes_not_found");
    let unknown = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/factors/keys/{key}"),
            None,
        )
        .await;
    assert_eq!(unknown.code(), "credential.webauthn_credential_not_found");
}

#[tokio::test]
async fn the_factors_of_a_person_do_not_exist_for_another_tenants_administrator() {
    let world = world().await;
    let acme = world.acme.clone();
    let globex = world.globex.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let key = world.give_key(ana).await;
    let (_, theirs) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let bearer = format!("Bearer {theirs}");
    for (method, path) in [
        (
            Method::GET,
            format!("/tenants/globex/api/v1/administration/users/{ana}/factors"),
        ),
        (
            Method::DELETE,
            format!("/tenants/globex/api/v1/administration/users/{ana}/factors/keys/{key}"),
        ),
        (
            Method::DELETE,
            format!("/tenants/globex/api/v1/administration/users/{ana}/factors/recovery-codes"),
        ),
    ] {
        let reply = world.send(method.clone(), &path, Some(&bearer), None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(reply.code(), "identity.user_not_found", "{method} {path}");
    }
    // Ana's key is still hers.
    let listed = world
        .as_administrator(Method::GET, &format!("/users/{ana}/factors"), None)
        .await;
    assert_eq!(listed.body["keys"].as_array().map(Vec::len), Some(1));
}

/// Ana agrees, as the consent page would, to what `client` asks for.
async fn agreed(world: &World, user: UserId, client: &str) {
    let request = hodor_oauth::api::AuthorizationRequest {
        authorization_details: hodor_oauth::api::AuthorizationDetails::none(),
        client_id: client.parse().expect("client"),
        redirect_uri: "https://billing.example.com/callback".to_owned(),
        scopes: vec!["openid".to_owned(), "email".to_owned()],
        audiences: Vec::new(),
        code_challenge: None,
        state: None,
        nonce: None,
        prompt: Vec::new(),
        max_age: None,
        login_hint: None,
        domain_hint: None,
        ui_locales: None,
        acr_values: None,
        first_party: false,
        organization: None,
        id_token_hint: None,
        given_hint: None,
        claims: hodor_oauth::api::ClaimsRequest::default(),
        claims_locales: None,
        response_type: hodor_oauth::api::ResponseType::Code,
        response_mode: hodor_oauth::api::ResponseMode::Query,
        dpop_key: None,
    };
    let person = hodor_oauth::api::SignedInPerson {
        user_id: user,
        session_id: hodor_session::api::SessionId::generate(),
        signed_in_at: Timestamp::UNIX_EPOCH,
        methods: vec!["password".to_owned()],
        acr: None,
    };
    let (id, secret) = world
        .consents
        .hold(&world.acme, request, &person)
        .await
        .expect("held");
    assert!(
        world
            .consents
            .answer(
                &world.acme,
                id,
                secret.expose(),
                &person,
                hodor_oauth::api::ConsentAnswer::Agreed,
                Caller::system(),
            )
            .await
            .expect("answered")
    );
}

#[tokio::test]
async fn an_administrator_sees_and_withdraws_a_users_consent() {
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let application = new_application(&world, "Billing", false).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["token_policy"]["consent_seconds"],
        365 * 86400,
        "a consent lasts a year unless the client says otherwise"
    );
    let client = created.body["id"].as_str().expect("client").to_owned();
    agreed(&world, ana, &client).await;

    let listed = world
        .as_administrator(Method::GET, &format!("/users/{ana}/consents"), None)
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let items = listed.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["client_id"], client.as_str());
    assert_eq!(items[0]["application"], "Billing");
    assert_eq!(items[0]["scopes"], serde_json::json!(["openid", "email"]));

    let withdrawn = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/consents/{client}"),
            None,
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    let again = world
        .as_administrator(
            Method::DELETE,
            &format!("/users/{ana}/consents/{client}"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "oauth.consent_not_found");
    let remaining = world
        .as_administrator(Method::GET, &format!("/users/{ana}/consents"), None)
        .await;
    assert_eq!(remaining.body["items"].as_array().map(Vec::len), Some(0));

    let nobody = UserId::generate();
    let unknown = world
        .as_administrator(Method::GET, &format!("/users/{nobody}/consents"), None)
        .await;
    assert_eq!(unknown.code(), "identity.user_not_found");
    let events = world.units_of_work.committed_events();
    let withdrawal = events
        .iter()
        .find(|event| event.event_type == "oauth.consent_withdrawn")
        .expect("recorded");
    assert_eq!(withdrawal.payload["by"], "administrator");
}

#[tokio::test]
async fn an_administrator_sets_and_reads_the_record_of_decisions_of_their_tenant_only() {
    use hodor_authorization::api::{DecisionLogStore as _, Effect};
    use hodor_authorization::testing::sample_decision_record;

    let world = world().await;
    let defaults = world
        .as_administrator(Method::GET, "/decision-log", None)
        .await;
    assert_eq!(defaults.status, StatusCode::OK, "{:?}", defaults.body);
    assert_eq!(
        defaults.body,
        serde_json::json!({ "mode": "full", "masks": [], "retention_days": 30 })
    );
    let settings = serde_json::json!({
        "mode": "sampled",
        "allow_sample_percent": 10,
        "masks": ["subject.attributes.email"],
        "retention_days": 90
    });
    let replaced = world
        .as_administrator(Method::PUT, "/decision-log", Some(settings.clone()))
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{:?}", replaced.body);
    assert_eq!(replaced.body, settings);

    for bad in [
        serde_json::json!({ "mode": "sampled", "retention_days": 30 }),
        serde_json::json!({ "mode": "full", "allow_sample_percent": 5, "retention_days": 30 }),
        serde_json::json!({ "mode": "full", "masks": ["subject.id"], "retention_days": 30 }),
        serde_json::json!({ "mode": "full", "retention_days": 401 }),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/decision-log", Some(bad))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), "authorization.decision_log_invalid");
    }
    let unknown = world
        .as_administrator(
            Method::PUT,
            "/decision-log",
            Some(serde_json::json!({ "mode": "everything", "retention_days": 30 })),
        )
        .await;
    assert_eq!(unknown.code(), "request.body_invalid");

    let older = sample_decision_record(1, Effect::Allow, "ana");
    let newer = sample_decision_record(2, Effect::Deny, "ana");
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(&world.units_of_work, &world.acme)
        .await
        .expect("begin");
    world
        .decisions
        .append(uow.as_mut(), &[older.clone(), newer.clone()])
        .await
        .expect("append");
    uow.commit().await.expect("commit");

    let page = world
        .as_administrator(Method::GET, "/decisions?limit=1", None)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    assert_eq!(
        page.body["items"][0]["decision_id"],
        newer.decision_id.to_string()
    );
    assert_eq!(page.body["items"][0]["effect"], "deny");
    assert_eq!(page.body["items"][0]["subject"]["kind"], "user");
    assert_eq!(page.body["items"][0]["resource"]["type"], "document");
    let cursor = page.body["next_cursor"]
        .as_str()
        .expect("a cursor")
        .to_owned();
    let rest = world
        .as_administrator(
            Method::GET,
            &format!("/decisions?limit=1&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(
        rest.body["items"][0]["decision_id"],
        older.decision_id.to_string()
    );
    let filtered = world
        .as_administrator(
            Method::GET,
            "/decisions?effect=allow&namespace=https%3A%2F%2Fdocuments.example.com&subject_kind=user&subject_id=ana",
            None,
        )
        .await;
    assert_eq!(filtered.body["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        filtered.body["items"][0]["decision_id"],
        older.decision_id.to_string()
    );
    for bad in ["effect=maybe", "from=yesterday", "subject_kind=user"] {
        let refused = world
            .as_administrator(Method::GET, &format!("/decisions?{bad}"), None)
            .await;
        assert_eq!(refused.code(), "request.query_invalid", "{bad}");
    }

    // Globex sees neither the records nor the settings of Acme.
    let (_, globex) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/decisions",
            Some(&format!("Bearer {globex}")),
            None,
        )
        .await;
    assert_eq!(theirs.body["items"], serde_json::json!([]));
    let their_settings = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/decision-log",
            Some(&format!("Bearer {globex}")),
            None,
        )
        .await;
    assert_eq!(their_settings.body, defaults.body);

    // An auditor reads the record and may not change what it keeps.
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let authorization = format!("Bearer {auditor}");
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/decisions",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let refused = world
        .send(
            Method::PUT,
            "/tenants/acme/api/v1/administration/decision-log",
            Some(&authorization),
            Some(settings),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_administrator_manages_roles_assignments_bindings_and_policy_versions() {
    let world = world().await;
    let application = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Documents", "first_party": true })),
        )
        .await;
    assert_eq!(
        application.status,
        StatusCode::CREATED,
        "{}",
        application.body
    );
    let application = application.body["id"].as_str().expect("id").to_owned();
    let server = world
        .as_administrator(
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application,
                "audience": "https://api.documents.example.com",
                "name": "Documents interface",
            })),
        )
        .await;
    assert_eq!(server.status, StatusCode::CREATED, "{}", server.body);
    let server = server.body["id"].as_str().expect("id").to_owned();
    let namespace = "https://api.documents.example.com";

    // Permissions, then a role that holds them and one that includes it.
    for permission in ["document:read", "document:write"] {
        let declared = world
            .as_administrator(
                Method::PUT,
                &format!("/resource-servers/{server}/permissions/{permission}"),
                Some(serde_json::json!({ "description": "A document" })),
            )
            .await;
        assert_eq!(declared.status, StatusCode::OK, "{}", declared.body);
    }
    let listed = world
        .as_administrator(
            Method::GET,
            &format!("/resource-servers/{server}/permissions"),
            None,
        )
        .await;
    assert_eq!(listed.body["items"][0]["name"], "document:read");
    let reader = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/roles/reader"),
            Some(serde_json::json!({ "permissions": [{ "name": "document:read" }] })),
        )
        .await;
    assert_eq!(reader.status, StatusCode::OK, "{}", reader.body);
    let editor = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/roles/editor"),
            Some(serde_json::json!({
                "description": "Edits documents",
                "permissions": [{ "name": "document:write" }],
                "includes": [{ "namespace": namespace, "name": "reader" }],
            })),
        )
        .await;
    assert_eq!(editor.status, StatusCode::OK, "{}", editor.body);
    assert_eq!(editor.body["includes"][0]["name"], "reader");

    // A role leading back to itself, and one holding an undeclared
    // permission, are refused.
    let cycle = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/roles/reader"),
            Some(serde_json::json!({
                "includes": [{ "namespace": namespace, "name": "editor" }],
            })),
        )
        .await;
    assert_eq!(cycle.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(cycle.code(), "authorization.role_cycle");
    let undeclared = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/roles/deleter"),
            Some(serde_json::json!({ "permissions": [{ "name": "document:delete" }] })),
        )
        .await;
    assert_eq!(undeclared.code(), "authorization.permission_not_declared");
    // A role another includes cannot be removed.
    let in_use = world
        .as_administrator(
            Method::DELETE,
            &format!("/resource-servers/{server}/roles/reader"),
            None,
        )
        .await;
    assert_eq!(in_use.status, StatusCode::CONFLICT);

    // A role given to a person, for one application, then taken away.
    let given = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "user", "id": world.administrator.to_string() },
                "role": { "namespace": namespace, "name": "editor" },
                "application_id": application,
                "valid_until": "2099-01-01T00:00:00Z",
            })),
        )
        .await;
    assert_eq!(given.status, StatusCode::CREATED, "{}", given.body);
    let held = world
        .as_administrator(
            Method::GET,
            &format!("/users/{}/role-assignments", world.administrator),
            None,
        )
        .await;
    assert_eq!(held.body["items"][0]["role"]["name"], "editor");
    assert_eq!(
        held.body["items"][0]["application_id"],
        application.as_str()
    );

    // A role given to a group, and one scoped to an organization.
    let group = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "writers" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("a group")
        .to_owned();
    let to_group = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "group", "id": group },
                "role": { "namespace": namespace, "name": "reader" },
            })),
        )
        .await;
    assert_eq!(to_group.status, StatusCode::CREATED, "{}", to_group.body);
    let of_group = world
        .as_administrator(
            Method::GET,
            &format!("/groups/{group}/role-assignments"),
            None,
        )
        .await;
    assert_eq!(of_group.body["items"][0]["principal"]["kind"], "group");
    let organization = world
        .as_administrator(
            Method::POST,
            "/organizations",
            Some(serde_json::json!({ "name": "Acme" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("an organization")
        .to_owned();
    let scoped = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "group", "id": group },
                "role": { "namespace": namespace, "name": "editor" },
                "organization_id": organization,
            })),
        )
        .await;
    assert_eq!(scoped.status, StatusCode::CREATED, "{}", scoped.body);
    assert_eq!(scoped.body["organization_id"], organization.as_str());
    let both = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "group", "id": group },
                "role": { "namespace": namespace, "name": "editor" },
                "organization_id": organization,
                "application_id": application,
            })),
        )
        .await;
    assert_eq!(both.code(), "authorization.scope_invalid");
    let no_group = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "group", "id": UserId::generate().to_string() },
                "role": { "namespace": namespace, "name": "reader" },
            })),
        )
        .await;
    assert_eq!(no_group.code(), "identity.group_not_found");
    let revoked = world
        .as_administrator(
            Method::POST,
            "/role-assignments:revoke",
            Some(serde_json::json!({
                "principal": { "kind": "group", "id": group },
                "role": { "namespace": namespace, "name": "editor" },
                "organization_id": organization,
            })),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);

    let nobody = world
        .as_administrator(
            Method::POST,
            "/role-assignments",
            Some(serde_json::json!({
                "principal": { "kind": "user", "id": UserId::generate().to_string() },
                "role": { "namespace": namespace, "name": "editor" },
            })),
        )
        .await;
    assert_eq!(nobody.status, StatusCode::NOT_FOUND);
    let revoke = serde_json::json!({
        "principal": { "kind": "user", "id": world.administrator.to_string() },
        "role": { "namespace": namespace, "name": "editor" },
        "application_id": application,
    });
    let taken = world
        .as_administrator(
            Method::POST,
            "/role-assignments:revoke",
            Some(revoke.clone()),
        )
        .await;
    assert_eq!(taken.status, StatusCode::NO_CONTENT, "{}", taken.body);
    let again = world
        .as_administrator(Method::POST, "/role-assignments:revoke", Some(revoke))
        .await;
    assert_eq!(again.code(), "authorization.assignment_not_found");

    // The resource server bound to the native engine, then unbound.
    let missing = world
        .as_administrator(
            Method::GET,
            &format!("/resource-servers/{server}/binding"),
            None,
        )
        .await;
    assert_eq!(missing.code(), "authorization.binding_not_found");
    let bound = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/binding"),
            Some(serde_json::json!({ "engine": "native", "time_limit_milliseconds": 300 })),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    assert_eq!(bound.body["time_limit_milliseconds"], 300);
    let unknown = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/binding"),
            Some(serde_json::json!({ "engine": "elsewhere" })),
        )
        .await;
    assert_eq!(unknown.code(), "authorization.unknown_engine");
    let bindings = world.as_administrator(Method::GET, "/bindings", None).await;
    assert_eq!(bindings.body["items"][0]["namespace"], namespace);
    let unbound = world
        .as_administrator(
            Method::DELETE,
            &format!("/resource-servers/{server}/binding"),
            None,
        )
        .await;
    assert_eq!(unbound.status, StatusCode::NO_CONTENT);

    // A policy version is drafted and asked to be checked; nothing is
    // published, so the status names no revision.
    let package = format!(
        "hodor.tenants.t{}",
        world.acme.tenant_id().to_string().replace('-', "")
    );
    let drafted = world
        .as_administrator(
            Method::POST,
            "/policy-versions",
            Some(serde_json::json!({
                "files": [{ "path": "policy.rego", "contents": format!("package {package}\n\ndefault allow := false\n") }],
            })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED, "{}", drafted.body);
    assert_eq!(drafted.body["state"], "draft");
    assert_eq!(drafted.body["written_by"], "tenant");
    let number = drafted.body["number"].as_u64().expect("number");
    let asked = world
        .as_administrator(
            Method::POST,
            &format!("/policy-versions/{number}:validate"),
            None,
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    assert_eq!(asked.body["state"], "validating");
    let status = world
        .as_administrator(Method::GET, "/policy-status", None)
        .await;
    assert_eq!(status.status, StatusCode::OK);
    assert!(status.body.get("latest").is_none());

    // Every change is announced.
    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let said = records.body.to_string();
    for event in [
        "authorization.permission_declared",
        "authorization.role_defined",
        "authorization.principal_role_assigned",
        "authorization.principal_role_revoked",
        "authorization.engine_bound",
        "authorization.engine_unbound",
    ] {
        assert!(said.contains(event), "{event} is not in the audit log");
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
async fn an_administrator_manages_groups_and_their_members() {
    let world = world().await;
    let person = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let ana = person.body["id"].as_str().expect("a user").to_owned();

    let finance = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "finance", "description": "Bills" })),
        )
        .await;
    assert_eq!(finance.status, StatusCode::CREATED);
    let finance = finance.body["id"].as_str().expect("a group").to_owned();
    let payables = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "payables" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("a group")
        .to_owned();
    let taken = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "FINANCE" })),
        )
        .await;
    assert_eq!(
        (taken.status, taken.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("identity.group_name_taken"))
    );

    let nested = world
        .as_administrator(
            Method::POST,
            &format!("/groups/{finance}/members"),
            Some(serde_json::json!({ "kind": "group", "id": payables })),
        )
        .await;
    assert_eq!(nested.status, StatusCode::NO_CONTENT);
    let added = world
        .as_administrator(
            Method::POST,
            &format!("/groups/{payables}/members"),
            Some(serde_json::json!({ "kind": "user", "id": ana })),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT);
    let cycle = world
        .as_administrator(
            Method::POST,
            &format!("/groups/{payables}/members"),
            Some(serde_json::json!({ "kind": "group", "id": finance })),
        )
        .await;
    assert_eq!(
        (cycle.status, cycle.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("identity.group_cycle"))
    );

    let of = world
        .as_administrator(Method::GET, &format!("/users/{ana}/groups"), None)
        .await;
    assert_eq!(of.status, StatusCode::OK);
    let mut seen: Vec<(String, bool)> = of.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| {
            (
                item["id"].as_str().unwrap_or_default().to_owned(),
                item["direct"] == true,
            )
        })
        .collect();
    seen.sort();
    let mut expected = vec![(finance.clone(), false), (payables.clone(), true)];
    expected.sort();
    assert_eq!(seen, expected);

    let members = world
        .as_administrator(Method::GET, &format!("/groups/{finance}/members"), None)
        .await;
    assert_eq!(
        members.body["items"],
        serde_json::json!([{ "kind": "group", "id": payables }])
    );
    let removed = world
        .as_administrator(
            Method::POST,
            &format!("/groups/{finance}/members:remove"),
            Some(serde_json::json!({ "kind": "group", "id": payables })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &format!("/groups/{finance}"),
            Some(serde_json::json!({ "name": "Finance" })),
        )
        .await;
    assert_eq!(renamed.body["name"], "Finance");
    assert!(
        renamed.body.get("description").is_none(),
        "a missing description removes it"
    );
    let deleted = world
        .as_administrator(Method::DELETE, &format!("/groups/{finance}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = world
        .as_administrator(Method::GET, &format!("/groups/{finance}"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_manages_organizations_units_members_and_invitations() {
    let world = world().await;
    let person = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let ana = person.body["id"].as_str().expect("a user").to_owned();
    let acme = world
        .as_administrator(
            Method::POST,
            "/organizations",
            Some(serde_json::json!({ "name": "Acme" })),
        )
        .await;
    assert_eq!(acme.status, StatusCode::CREATED);
    let acme = acme.body["id"]
        .as_str()
        .expect("an organization")
        .to_owned();

    let engineering = world
        .as_administrator(
            Method::POST,
            &format!("/organizations/{acme}/units"),
            Some(serde_json::json!({ "name": "Engineering", "kind": "unit" })),
        )
        .await;
    assert_eq!(engineering.status, StatusCode::CREATED);
    let engineering = engineering.body["id"].as_str().expect("a unit").to_owned();
    let platform = world
        .as_administrator(
            Method::POST,
            &format!("/organizations/{acme}/units"),
            Some(serde_json::json!({ "parent_id": engineering, "name": "Platform", "kind": "department" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("a unit")
        .to_owned();
    let cycle = world
        .as_administrator(
            Method::PUT,
            &format!("/organizations/{acme}/units/{engineering}"),
            Some(
                serde_json::json!({ "parent_id": platform, "name": "Engineering", "kind": "unit" }),
            ),
        )
        .await;
    assert_eq!(
        (cycle.status, cycle.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("identity.unit_cycle"))
    );
    let not_empty = world
        .as_administrator(
            Method::DELETE,
            &format!("/organizations/{acme}/units/{engineering}"),
            None,
        )
        .await;
    assert_eq!(not_empty.status, StatusCode::CONFLICT);
    let units = world
        .as_administrator(Method::GET, &format!("/organizations/{acme}/units"), None)
        .await;
    assert_eq!(units.body["items"].as_array().map(Vec::len), Some(2));

    let joined = world
        .as_administrator(
            Method::PUT,
            &format!("/organizations/{acme}/members/{ana}"),
            Some(serde_json::json!({ "unit_ids": [platform] })),
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK);
    assert_eq!(joined.body["unit_ids"], serde_json::json!([platform]));
    let moved = world
        .as_administrator(
            Method::PUT,
            &format!("/organizations/{acme}/members/{ana}"),
            Some(serde_json::json!({ "unit_ids": [engineering] })),
        )
        .await;
    assert_eq!(moved.body["unit_ids"], serde_json::json!([engineering]));
    let of = world
        .as_administrator(Method::GET, &format!("/users/{ana}/organizations"), None)
        .await;
    assert_eq!(of.body["items"][0]["organization_id"], acme.as_str());

    let invited = world
        .as_administrator(
            Method::POST,
            &format!("/organizations/{acme}/invitations"),
            Some(serde_json::json!({ "email": "bruno@example.com", "unit_ids": [platform], "locale": "pt-BR" })),
        )
        .await;
    assert_eq!(invited.status, StatusCode::ACCEPTED);
    let pending = world
        .as_administrator(
            Method::GET,
            &format!("/organizations/{acme}/invitations"),
            None,
        )
        .await;
    let pending = pending.body["items"].as_array().expect("items").clone();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["email"], "bruno@example.com");
    assert!(
        pending[0].get("token").is_none() && pending[0].get("token_hash").is_none(),
        "no secret is shown"
    );
    let invitation = pending[0]["id"].as_str().expect("an invitation").to_owned();
    let withdrawn = world
        .as_administrator(
            Method::DELETE,
            &format!("/organizations/{acme}/invitations/{invitation}"),
            None,
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    let again = world
        .as_administrator(
            Method::DELETE,
            &format!("/organizations/{acme}/invitations/{invitation}"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    let left = world
        .as_administrator(
            Method::DELETE,
            &format!("/organizations/{acme}/members/{ana}"),
            None,
        )
        .await;
    assert_eq!(left.status, StatusCode::NO_CONTENT);
    let deleted = world
        .as_administrator(Method::DELETE, &format!("/organizations/{acme}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_administrator_reads_and_sets_the_scim_deprovisioning_policy() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/scim-deprovisioning", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({ "deprovisioning": "deactivate" })
    );
    let set = world
        .as_administrator(
            Method::PUT,
            "/scim-deprovisioning",
            Some(serde_json::json!({ "deprovisioning": "delete" })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(set.body, serde_json::json!({ "deprovisioning": "delete" }));
    let read = world
        .as_administrator(Method::GET, "/scim-deprovisioning", None)
        .await;
    assert_eq!(read.body["deprovisioning"], "delete");
    for refused in [
        serde_json::json!({ "deprovisioning": "suspend" }),
        serde_json::json!({ "deprovisioning": "delete", "other": 1 }),
    ] {
        let answer = world
            .as_administrator(Method::PUT, "/scim-deprovisioning", Some(refused))
            .await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer.body["code"], "request.body_invalid");
    }
}

#[tokio::test]
async fn an_administrator_reads_and_sets_the_email_sign_in_policy() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/email-sign-in", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({ "code": false, "link": false })
    );
    let set = world
        .as_administrator(
            Method::PUT,
            "/email-sign-in",
            Some(serde_json::json!({ "code": true, "link": false })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(set.body, serde_json::json!({ "code": true, "link": false }));
    let read = world
        .as_administrator(Method::GET, "/email-sign-in", None)
        .await;
    assert_eq!(
        read.body,
        serde_json::json!({ "code": true, "link": false })
    );
    for refused in [
        serde_json::json!({ "code": true }),
        serde_json::json!({ "code": "yes", "link": false }),
        serde_json::json!({ "code": true, "link": false, "sms": true }),
    ] {
        let answer = world
            .as_administrator(Method::PUT, "/email-sign-in", Some(refused))
            .await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer.body["code"], "request.body_invalid");
    }
    let read = world
        .as_administrator(Method::GET, "/email-sign-in", None)
        .await;
    assert_eq!(
        read.body,
        serde_json::json!({ "code": true, "link": false })
    );
}

#[tokio::test]
async fn an_administrator_reads_and_replaces_the_tenant_s_bounds_on_requests() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/request-limits", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(read.body["limits"], serde_json::json!([]));
    let in_force = read.body["in_force"].as_array().expect("every bound");
    assert_eq!(
        in_force.len(),
        34,
        "thirteen endpoints, eight with a bound per client"
    );
    assert_eq!(
        in_force[0],
        serde_json::json!({ "endpoint": "token", "bound": "tenant", "per_minute": 30000, "ceiling": 30000 })
    );

    let set = world
        .replace(
            "/request-limits",
            Some(serde_json::json!({ "limits": [
                { "endpoint": "token", "bound": "address", "per_minute": 100 },
                { "endpoint": "token", "bound": "client", "per_minute": 9000 }
            ] })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    let bound = |body: &serde_json::Value, endpoint: &str, which: &str| {
        body["in_force"]
            .as_array()
            .expect("in force")
            .iter()
            .find(|entry| entry["endpoint"] == endpoint && entry["bound"] == which)
            .cloned()
            .expect("listed")
    };
    assert_eq!(bound(&set.body, "token", "address")["per_minute"], 100);
    // Above the ceiling: kept, and the ceiling is in force.
    assert_eq!(bound(&set.body, "token", "client")["per_minute"], 3000);
    assert_eq!(set.body["limits"].as_array().map(Vec::len), Some(2));

    // What GET answered may be sent back whole.
    let mut again = world
        .as_administrator(Method::GET, "/request-limits", None)
        .await
        .body;
    again["limits"] = serde_json::json!([]);
    let cleared = world.replace("/request-limits", Some(again)).await;
    assert_eq!(cleared.status, StatusCode::OK, "{:?}", cleared.body);
    assert_eq!(bound(&cleared.body, "token", "address")["per_minute"], 600);

    for (refused, code) in [
        (
            serde_json::json!({ "limits": [{ "endpoint": "token", "bound": "address", "per_minute": 0 }] }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "limits": [{ "endpoint": "interaction", "bound": "client", "per_minute": 5 }] }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "limits": [
                { "endpoint": "token", "bound": "address", "per_minute": 5 },
                { "endpoint": "token", "bound": "address", "per_minute": 6 }
            ] }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "limits": [{ "endpoint": "userinfo", "bound": "address", "per_minute": 5 }] }),
            "request.body_invalid",
        ),
        (serde_json::json!({}), "request.body_invalid"),
    ] {
        let answer = world.replace("/request-limits", Some(refused)).await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer.body["code"], code);
    }
}

#[tokio::test]
async fn an_administrator_reads_and_sets_the_policy_on_breached_passwords() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/breached-passwords", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({ "reject": true, "when_unreachable": "allow" })
    );
    let set = world
        .as_administrator(
            Method::PUT,
            "/breached-passwords",
            Some(serde_json::json!({ "reject": true, "when_unreachable": "refuse" })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(
        set.body,
        serde_json::json!({ "reject": true, "when_unreachable": "refuse" })
    );
    for refused in [
        serde_json::json!({ "reject": false }),
        serde_json::json!({ "reject": true, "when_unreachable": "maybe" }),
        serde_json::json!({ "reject": "yes", "when_unreachable": "allow" }),
        serde_json::json!({ "reject": true, "when_unreachable": "allow", "source": "file" }),
    ] {
        let answer = world
            .as_administrator(Method::PUT, "/breached-passwords", Some(refused))
            .await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer.body["code"], "request.body_invalid");
    }
    let read = world
        .as_administrator(Method::GET, "/breached-passwords", None)
        .await;
    assert_eq!(
        read.body,
        serde_json::json!({ "reject": true, "when_unreachable": "refuse" })
    );
}

#[tokio::test]
async fn an_administrator_reads_and_sets_the_pushed_request_policy() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/pushed-authorization-requests", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({ "lifetime_seconds": 60, "required": false })
    );
    let set = world
        .as_administrator(
            Method::PUT,
            "/pushed-authorization-requests",
            Some(serde_json::json!({ "lifetime_seconds": 600, "required": true })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(
        set.body,
        serde_json::json!({ "lifetime_seconds": 600, "required": true })
    );
    for (refused, code) in [
        (
            serde_json::json!({ "lifetime_seconds": 9, "required": false }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "lifetime_seconds": 601, "required": false }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "lifetime_seconds": 60 }),
            "request.body_invalid",
        ),
        (
            serde_json::json!({ "lifetime_seconds": -1, "required": false }),
            "request.body_invalid",
        ),
        (
            serde_json::json!({ "lifetime_seconds": 60, "required": false, "per_client": 5 }),
            "request.body_invalid",
        ),
    ] {
        let answer = world
            .as_administrator(Method::PUT, "/pushed-authorization-requests", Some(refused))
            .await;
        assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(answer.body["code"], code);
    }
    let read = world
        .as_administrator(Method::GET, "/pushed-authorization-requests", None)
        .await;
    assert_eq!(
        read.body,
        serde_json::json!({ "lifetime_seconds": 600, "required": true }),
        "a refusal changes nothing"
    );
}

#[tokio::test]
async fn a_client_may_be_required_to_push_its_requests() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let created = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["require_pushed_authorization_requests"], false,
        "not unless given"
    );
    let mut body = web_client();
    body["require_pushed_authorization_requests"] = true.into();
    let strict = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(strict.status, StatusCode::CREATED, "{}", strict.body);
    assert_eq!(strict.body["require_pushed_authorization_requests"], true);

    let client_path = format!("/clients/{}", created.body["id"].as_str().expect("id"));
    let changed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "require_pushed_authorization_requests": true })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["require_pushed_authorization_requests"], true);
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "name": "Billing site" })),
        )
        .await;
    assert_eq!(
        renamed.body["require_pushed_authorization_requests"], true,
        "kept through a change of something else"
    );
    let refused = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "require_pushed_authorization_requests": "yes" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(read.body["require_pushed_authorization_requests"], true);
}

#[tokio::test]
async fn a_client_registers_request_object_addresses_checked_as_it_would_be_called() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    assert_eq!(
        plain.body["request_uris"],
        serde_json::json!([]),
        "none unless given"
    );

    let mut body = web_client();
    body["request_uris"] = serde_json::json!([
        "https://billing.example.com/requests/",
        "https://billing.example.com/object.jwt?version=2"
    ]);
    let created = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["request_uris"],
        serde_json::json!([
            "https://billing.example.com/requests/",
            "https://billing.example.com/object.jwt?version=2"
        ])
    );
    let client_path = format!("/clients/{}", created.body["id"].as_str().expect("id"));

    for (address, code) in [
        (
            "https://localhost/requests/",
            "oauth.client_request_uri_forbidden",
        ),
        (
            "https://10.0.0.7/requests/",
            "oauth.client_request_uri_forbidden",
        ),
        (
            "https://nowhere.example/requests/",
            "oauth.client_request_uri_unresolvable",
        ),
        (
            "http://billing.example.com/requests/",
            "oauth.client_request_uri_invalid",
        ),
        (
            "https://billing.example.com",
            "oauth.client_request_uri_invalid",
        ),
        (
            "https://billing.example.com/requests/#hash",
            "oauth.client_request_uri_invalid",
        ),
    ] {
        let mut body = web_client();
        body["request_uris"] = serde_json::json!([address]);
        let refused = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}"
        );
        assert_eq!(refused.body["code"], code, "{address}");
        let changed = world
            .as_administrator(
                Method::PATCH,
                &client_path,
                Some(serde_json::json!({ "request_uris": [address] })),
            )
            .await;
        assert_eq!(
            changed.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{address}"
        );
        assert_eq!(changed.body["code"], code, "{address}");
    }
    let eleven: Vec<String> = (0..11)
        .map(|index| format!("https://billing.example.com/{index}/"))
        .collect();
    let refused = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "request_uris": eleven })),
        )
        .await;
    assert_eq!(refused.body["code"], "oauth.client_request_uri_invalid");

    // Kept through a change of something else; replaced as a list.
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "name": "Billing site" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["request_uris"], created.body["request_uris"]);
    let replaced = world
        .as_administrator(
            Method::PATCH,
            &client_path,
            Some(serde_json::json!({ "request_uris": ["https://billing.example.com/next/"] })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    let read = world
        .as_administrator(Method::GET, &client_path, None)
        .await;
    assert_eq!(
        read.body["request_uris"],
        serde_json::json!(["https://billing.example.com/next/"])
    );

    // A client of client credentials alone has none.
    let mut machine = serde_json::json!({
        "name": "Billing job",
        "type": "confidential",
        "grant_types": ["client_credentials"],
    });
    machine["request_uris"] = serde_json::json!(["https://billing.example.com/requests/"]);
    let refused = world
        .as_administrator(Method::POST, &path, Some(machine))
        .await;
    assert_eq!(refused.body["code"], "oauth.client_request_uri_invalid");
}

#[tokio::test]
async fn an_administrator_manages_service_accounts_and_agents_and_binds_clients_to_them() {
    let world = world().await;
    let (ana, _) = world.person(&world.acme, "ana@example.com", &[]).await;
    let (bob, _) = world.person(&world.acme, "bob@example.com", &[]).await;

    let created = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Nightly export", "owners": [ana.to_string()] })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["kind"], "service_account");
    assert_eq!(created.body["status"], "active");
    assert_eq!(created.body["owners"], serde_json::json!([ana.to_string()]));
    let id = created.body["id"].as_str().expect("identifier").to_owned();

    // It is a user, without a login identifier, and it is not an agent.
    let as_user = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(as_user.body["kind"], "service_account");
    assert_eq!(as_user.body["identifiers"], serde_json::json!([]));
    let not_an_agent = world
        .as_administrator(Method::GET, &format!("/agents/{id}"), None)
        .await;
    assert_eq!(not_an_agent.status, StatusCode::NOT_FOUND);
    assert_eq!(not_an_agent.code(), "identity.workload_not_found");
    let listed = world
        .as_administrator(Method::GET, "/service-accounts", None)
        .await;
    assert_eq!(listed.body["items"][0]["id"], id.as_str());
    let agents = world.as_administrator(Method::GET, "/agents", None).await;
    assert_eq!(agents.body["items"], serde_json::json!([]));

    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/service-accounts/{id}"),
            Some(serde_json::json!({ "name": "Export", "owners": [bob.to_string()] })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["name"], "Export");
    assert_eq!(changed.body["owners"], serde_json::json!([bob.to_string()]));
    for (owners, status, code) in [
        (
            serde_json::json!([]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "identity.workload_owner_required",
        ),
        (
            serde_json::json!([id]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "identity.workload_owner_invalid",
        ),
        (
            serde_json::json!(["not an identifier"]),
            StatusCode::NOT_FOUND,
            "identity.user_not_found",
        ),
    ] {
        let refused = world
            .as_administrator(
                Method::PATCH,
                &format!("/service-accounts/{id}"),
                Some(serde_json::json!({ "owners": owners })),
            )
            .await;
        assert_eq!((refused.status, refused.code()), (status, code));
    }

    // A client of the client credentials grant is bound to it; a person
    // and another grant are refused.
    let application = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Billing", "first_party": true })),
        )
        .await;
    let application = application.body["id"].as_str().expect("id").to_owned();
    let clients = format!("/applications/{application}/clients");
    let bound = world
        .as_administrator(
            Method::POST,
            &clients,
            Some(serde_json::json!({
                "name": "Export", "type": "confidential",
                "grant_types": ["client_credentials"], "principal": id
            })),
        )
        .await;
    assert_eq!(bound.status, StatusCode::CREATED, "{}", bound.body);
    assert_eq!(bound.body["principal"], id.as_str());
    let client = bound.body["id"].as_str().expect("id").to_owned();
    for (body, code) in [
        (
            serde_json::json!({
                "name": "Person", "type": "confidential",
                "grant_types": ["client_credentials"], "principal": ana.to_string()
            }),
            "oauth.client_principal_invalid",
        ),
        (
            serde_json::json!({
                "name": "Web", "type": "confidential",
                "grant_types": ["authorization_code"],
                "redirect_uris": ["https://billing.example.com/callback"],
                "principal": id
            }),
            "oauth.client_grants_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &clients, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), code);
    }
    let unbound = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "principal": null })),
        )
        .await;
    assert_eq!(unbound.status, StatusCode::OK, "{}", unbound.body);
    assert_eq!(unbound.body["principal"], serde_json::Value::Null);
    let kept = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "name": "Nightly export" })),
        )
        .await;
    assert_eq!(
        kept.body["principal"],
        serde_json::Value::Null,
        "left out, kept"
    );

    let disabled = world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{id}:disable"),
            None,
        )
        .await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(disabled.body["status"], "disabled");
    let enabled = world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{id}:enable"),
            None,
        )
        .await;
    assert_eq!(enabled.body["status"], "active");
    let unknown = world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{id}:rename"),
            None,
        )
        .await;
    assert_eq!(unknown.code(), "route.not_found");

    let deleted = world
        .as_administrator(Method::DELETE, &format!("/service-accounts/{id}"), None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = world
        .as_administrator(Method::GET, &format!("/service-accounts/{id}"), None)
        .await;
    assert_eq!(gone.code(), "identity.workload_not_found");
    let rebound = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "principal": id })),
        )
        .await;
    assert_eq!(
        rebound.code(),
        "oauth.client_principal_invalid",
        "a deleted one"
    );

    // An agent of the same shape, under its own path.
    let agent = world
        .as_administrator(
            Method::POST,
            "/agents",
            Some(serde_json::json!({ "name": "Support helper", "owners": [ana.to_string()] })),
        )
        .await;
    assert_eq!(agent.status, StatusCode::CREATED);
    assert_eq!(agent.body["kind"], "agent");
}

impl World {
    /// Does the worker's part for webhooks: makes the deliveries of the
    /// events announced in Acme since it last did, then sends what is due,
    /// once.
    async fn deliver_webhooks(&self, retry: hodor_webhooks::api::RetryPolicy) {
        let fan_out = hodor_webhooks::api::WebhookFanOut::new(
            Arc::new(self.webhooks.clone()),
            Arc::new(self.webhooks.clone()),
            self.clock.clone(),
        );
        let events = self.units_of_work.committed_events();
        let from = self.fanned_out.swap(events.len(), Ordering::SeqCst);
        for event in &events[from..] {
            if event.metadata.tenant_id != self.acme.tenant_id()
                || !fan_out.handles(&event.event_type)
            {
                continue;
            }
            let mut uow = self.units_of_work.begin(&self.acme).await.expect("begin");
            fan_out.handle(uow.as_mut(), event).await.expect("fan out");
            uow.commit().await.expect("commit");
        }
        let sender = hodor_webhooks::api::WebhookSender::new(
            hodor_webhooks::api::SenderPorts {
                units_of_work: Arc::new(self.units_of_work.clone()),
                endpoints: Arc::new(self.webhooks.clone()),
                deliveries: Arc::new(self.webhooks.clone()),
                due: Arc::new(self.webhooks.clone()),
                secrets: Arc::new(FakeSecretBox),
                http: Arc::new(self.endpoints.clone()),
                hmac: Arc::new(hodor_webhooks::testing::FakeHmac),
                clock: self.clock.clone(),
            },
            hodor_webhooks::api::DeliverySettings {
                retry,
                ..hodor_webhooks::api::DeliverySettings::default()
            },
        );
        for lease in sender.lease_due(100).await.expect("lease") {
            sender.send(lease).await.expect("send");
        }
    }
}

#[tokio::test]
async fn an_administrator_registers_subscribes_rotates_and_removes_a_webhook_endpoint() {
    let world = world().await;
    let types = world
        .as_administrator(Method::GET, "/webhook-event-types", None)
        .await;
    assert_eq!(types.status, StatusCode::OK);
    assert!(
        types.body["items"]
            .as_array()
            .expect("items")
            .contains(&serde_json::json!("session.started"))
    );

    let registered = world
        .as_administrator(
            Method::POST,
            "/webhook-endpoints",
            Some(serde_json::json!({
                "url": "https://hooks.example.com/hodor?token=receiver",
                "description": "Our directory",
                "event_types": ["session.started"],
            })),
        )
        .await;
    assert_eq!(registered.status, StatusCode::CREATED);
    assert_eq!(
        registered
            .headers
            .get(header::CACHE_CONTROL)
            .map(|value| value.as_bytes()),
        Some(b"no-store".as_slice())
    );
    let secret = registered.body["secret"]
        .as_str()
        .expect("secret")
        .to_owned();
    assert!(secret.starts_with("whsec_"));
    let endpoint = registered.body["endpoint"]["id"]
        .as_str()
        .expect("an endpoint")
        .to_owned();
    assert_eq!(
        registered.body["endpoint"]["event_types"],
        serde_json::json!(["session.started"])
    );
    assert_eq!(
        registered.body["endpoint"]["secrets"],
        serde_json::json!([{ "created_at": "1970-01-01T00:00:00Z", "expires_at": null }])
    );

    // The secret is never shown again.
    let listed = world
        .as_administrator(Method::GET, "/webhook-endpoints", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(1));
    let read = world
        .as_administrator(Method::GET, &format!("/webhook-endpoints/{endpoint}"), None)
        .await;
    assert_eq!(read.body, registered.body["endpoint"]);
    for reply in [&listed, &read] {
        assert!(!reply.body.to_string().contains(&secret));
    }

    let changed = world
        .as_administrator(
            Method::PUT,
            &format!("/webhook-endpoints/{endpoint}/subscriptions"),
            Some(
                serde_json::json!({ "event_types": ["session.revoked", "identity.user_created"] }),
            ),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(
        changed.body["event_types"],
        serde_json::json!(["identity.user_created", "session.revoked"])
    );

    world.clock.advance(Duration::minutes(30));
    let rotated = world
        .as_administrator(
            Method::POST,
            &format!("/webhook-endpoints/{endpoint}:rotate-secret"),
            Some(serde_json::json!({ "overlap_hours": 2 })),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let new_secret = rotated.body["secret"].as_str().expect("secret");
    assert_ne!(new_secret, secret);
    assert_eq!(
        rotated.body["endpoint"]["secrets"],
        serde_json::json!([
            { "created_at": "1970-01-01T00:30:00Z", "expires_at": null },
            { "created_at": "1970-01-01T00:00:00Z", "expires_at": "1970-01-01T02:30:00Z" },
        ])
    );
    let default_overlap = world
        .as_administrator(
            Method::POST,
            &format!("/webhook-endpoints/{endpoint}:rotate-secret"),
            None,
        )
        .await;
    assert_eq!(default_overlap.status, StatusCode::OK);

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records", None)
        .await;
    let actions: Vec<&str> = records.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|record| record["action"].as_str())
        .filter(|action| action.starts_with("webhooks."))
        .collect();
    assert_eq!(
        actions.len(),
        4,
        "registered, subscriptions changed, rotated twice: {actions:?}"
    );
    assert!(!records.body.to_string().contains("hooks.example.com"));

    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/webhook-endpoints/{endpoint}"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = world
        .as_administrator(Method::GET, &format!("/webhook-endpoints/{endpoint}"), None)
        .await;
    assert_eq!(
        (gone.status, gone.code()),
        (StatusCode::NOT_FOUND, "webhooks.endpoint_not_found")
    );
}

#[tokio::test]
async fn an_endpoint_that_may_not_be_called_or_names_no_known_type_is_refused() {
    let world = world().await;
    for (body, code) in [
        (
            serde_json::json!({ "url": "https://169.254.169.254/latest/meta-data" }),
            "webhooks.endpoint_address_forbidden",
        ),
        (
            serde_json::json!({ "url": "https://localhost:8443/" }),
            "webhooks.endpoint_address_forbidden",
        ),
        (
            serde_json::json!({ "url": "http://hooks.example.com/" }),
            "webhooks.endpoint_address_invalid",
        ),
        (
            serde_json::json!({ "url": "https://nowhere.example/" }),
            "webhooks.endpoint_address_unresolvable",
        ),
        (
            serde_json::json!({ "url": "https://hooks.example.com/", "event_types": ["keys.version_created"] }),
            "webhooks.event_type_unknown",
        ),
        (
            serde_json::json!({ "url": "https://hooks.example.com/", "secret": "mine" }),
            "request.body_invalid",
        ),
    ] {
        let reply = world
            .as_administrator(Method::POST, "/webhook-endpoints", Some(body.clone()))
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, code),
            "{body}"
        );
    }
    let listed = world
        .as_administrator(Method::GET, "/webhook-endpoints", None)
        .await;
    assert_eq!(listed.body["items"], serde_json::json!([]));
    let action = world
        .as_administrator(
            Method::POST,
            &format!("/webhook-endpoints/{}:frobnicate", UserId::generate()),
            None,
        )
        .await;
    assert_eq!(
        (action.status, action.code()),
        (StatusCode::NOT_FOUND, "route.not_found")
    );
}

#[tokio::test]
async fn deliveries_are_listed_and_a_set_aside_one_is_delivered_again_in_its_tenant_only() {
    let world = world().await;
    // What happened before the endpoint existed is not sent to it.
    world
        .deliver_webhooks(hodor_webhooks::api::RetryPolicy::DEFAULT)
        .await;
    let registered = world
        .as_administrator(
            Method::POST,
            "/webhook-endpoints",
            Some(serde_json::json!({
                "url": "https://down.example.com/",
                "event_types": ["identity.user_created"],
            })),
        )
        .await;
    let endpoint = registered.body["endpoint"]["id"]
        .as_str()
        .expect("an endpoint")
        .to_owned();
    // An event of a subscribed type: a user is created.
    world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    world.endpoints.answer(
        "https://down.example.com/",
        hodor_webhooks::testing::Answer::Status(500),
    );
    world
        .deliver_webhooks(
            hodor_webhooks::api::RetryPolicy::new(1, Duration::seconds(1)).expect("policy"),
        )
        .await;

    let set_aside = world
        .as_administrator(
            Method::GET,
            &format!("/webhook-deliveries?status=set_aside&endpoint_id={endpoint}"),
            None,
        )
        .await;
    assert_eq!(set_aside.status, StatusCode::OK);
    let items = set_aside.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    let delivery = &items[0];
    assert_eq!(delivery["status"], "set_aside");
    assert_eq!(delivery["event_type"], "identity.user_created");
    assert_eq!(delivery["attempts"], 1);
    assert_eq!(delivery["last_response_status"], 500);
    assert_eq!(delivery["next_attempt_at"], serde_json::Value::Null);
    assert!(delivery.get("payload").is_none(), "the body is never shown");
    let id = delivery["id"].as_str().expect("an id").to_owned();

    // Another tenant's administrator sees nothing of it.
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/webhook-deliveries",
            Some(&format!("Bearer {globex_token}")),
            None,
        )
        .await;
    assert_eq!(theirs.body["items"], serde_json::json!([]));
    let refused = world
        .send(
            Method::POST,
            &format!("/tenants/globex/api/v1/administration/webhook-deliveries/{id}:redeliver"),
            Some(&format!("Bearer {globex_token}")),
            None,
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::NOT_FOUND, "webhooks.delivery_not_found")
    );

    let again = world
        .as_administrator(
            Method::POST,
            &format!("/webhook-deliveries/{id}:redeliver"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["status"], "pending");
    assert_eq!(again.body["attempts"], 0);
    let twice = world
        .as_administrator(
            Method::POST,
            &format!("/webhook-deliveries/{id}:redeliver"),
            None,
        )
        .await;
    assert_eq!(
        (twice.status, twice.code()),
        (StatusCode::CONFLICT, "webhooks.delivery_not_set_aside")
    );

    world.endpoints.answer(
        "https://down.example.com/",
        hodor_webhooks::testing::Answer::Status(204),
    );
    world
        .deliver_webhooks(hodor_webhooks::api::RetryPolicy::DEFAULT)
        .await;
    let delivered = world
        .as_administrator(Method::GET, "/webhook-deliveries?status=delivered", None)
        .await;
    assert_eq!(delivered.body["items"].as_array().map(Vec::len), Some(1));

    for query in ["status=lost", "endpoint_id=not-an-identifier"] {
        let reply = world
            .as_administrator(Method::GET, &format!("/webhook-deliveries?{query}"), None)
            .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "request.query_invalid"),
            "{query}"
        );
    }
}

#[tokio::test]
async fn without_keys_webhooks_are_not_offered() {
    let world = world_with_keys(false).await;
    let reply = world
        .as_administrator(
            Method::POST,
            "/webhook-endpoints",
            Some(serde_json::json!({ "url": "https://hooks.example.com/" })),
        )
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (StatusCode::SERVICE_UNAVAILABLE, "webhooks.not_configured")
    );
    let types = world
        .as_administrator(Method::GET, "/webhook-event-types", None)
        .await;
    assert_eq!(types.status, StatusCode::OK);
}

#[tokio::test]
async fn a_workloads_api_key_is_shown_once_and_does_no_more_than_its_scopes_and_its_roles() {
    let world = world().await;
    let (ana, _) = world.person(&world.acme, "ana@example.com", &[]).await;
    let created = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Reports", "owners": [ana.to_string()] })),
        )
        .await;
    let account = created.body["id"].as_str().expect("id").to_owned();
    let keys = format!("/service-accounts/{account}/api-keys");

    // What breaks a rule is refused with its code.
    for (body, code) in [
        (
            serde_json::json!({ "name": "x", "scopes": ["users:delete"] }),
            "authorization.scope_unknown",
        ),
        (
            serde_json::json!({ "name": "x", "scopes": ["authz:evaluate"] }),
            "authorization.scope_needs_application",
        ),
        (
            serde_json::json!({ "name": "x", "scopes": ["users:read"], "lifetime_days": 400 }),
            "credential.api_key_lifetime_invalid",
        ),
        (
            serde_json::json!({
                "name": "x", "scopes": ["authz:evaluate"],
                "application_id": UserId::generate().to_string()
            }),
            "credential.api_key_application_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &keys, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{code}");
        assert_eq!(refused.code(), code);
    }

    let made = world
        .as_administrator(
            Method::POST,
            &keys,
            Some(serde_json::json!({ "name": "Reports on the build server", "scopes": ["users:read"] })),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let secret = made.body["api_key"].as_str().expect("the key").to_owned();
    assert!(
        secret.starts_with("hodor_ak_") && secret.len() == 73,
        "{secret}"
    );
    assert_eq!(made.body["status"], "active");
    assert_eq!(
        made.body["hint"],
        format!("…{}", &secret[secret.len() - 4..])
    );
    let key_id = made.body["id"].as_str().expect("id").to_owned();

    // Never shown again.
    let listed = world.as_administrator(Method::GET, &keys, None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["id"], key_id.as_str());
    assert!(!listed.body.to_string().contains(&secret[9..]));
    assert!(listed.body["items"][0].get("api_key").is_none());

    // The key does nothing until its holder holds a role, and then only
    // what its scopes say.
    let bearer = format!("Bearer {secret}");
    let with_key = |method: Method, path: &str| {
        let path = format!("/tenants/acme/api/v1/administration{path}");
        let bearer = bearer.clone();
        let world = &world;
        async move {
            world
                .send(
                    method,
                    &path,
                    Some(&bearer),
                    Some(serde_json::json!({ "email": "new@example.com" })),
                )
                .await
        }
    };
    let reply = with_key(Method::GET, "/users").await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "no role yet");
    world
        .authorization
        .assign(
            &world.acme,
            account.parse().expect("an identifier"),
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("a role");
    assert_eq!(with_key(Method::GET, "/users").await.status, StatusCode::OK);
    for (method, path) in [(Method::GET, "/groups"), (Method::POST, "/users")] {
        let reply = with_key(method.clone(), path).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(reply.code(), "admin.forbidden");
    }
    let elsewhere = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/users",
            Some(&format!("Bearer {secret}")),
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED, "another tenant");

    // Rotated: both work for the overlap.
    let rotated = world
        .as_administrator(
            Method::POST,
            &format!("{keys}/{key_id}:rotate"),
            Some(serde_json::json!({ "keep_previous_days": 1 })),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::CREATED, "{}", rotated.body);
    let next = rotated.body["api_key"]
        .as_str()
        .expect("the key")
        .to_owned();
    assert_ne!(next, secret);
    let next_id = rotated.body["id"].as_str().expect("id").to_owned();
    assert_eq!(with_key(Method::GET, "/users").await.status, StatusCode::OK);
    let reply = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/users",
            Some(&format!("Bearer {next}")),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let again = world
        .as_administrator(Method::POST, &format!("{keys}/{key_id}:rotate"), None)
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "credential.api_key_not_rotatable");

    // Disabling the holder stops its keys; enabling lets them work again.
    world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{account}:disable"),
            None,
        )
        .await;
    let reply = with_key(Method::GET, "/users").await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.code(), "admin.not_authenticated");
    world
        .as_administrator(
            Method::POST,
            &format!("/service-accounts/{account}:enable"),
            None,
        )
        .await;
    assert_eq!(with_key(Method::GET, "/users").await.status, StatusCode::OK);

    // Revoked: refused at once, and listed as revoked.
    let revoked = world
        .as_administrator(Method::DELETE, &format!("{keys}/{key_id}"), None)
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        with_key(Method::GET, "/users").await.status,
        StatusCode::UNAUTHORIZED
    );
    let listed = world.as_administrator(Method::GET, &keys, None).await;
    let statuses: Vec<(&str, &str)> = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|key| {
            (
                key["id"].as_str().expect("id"),
                key["status"].as_str().expect("status"),
            )
        })
        .collect();
    assert_eq!(
        statuses,
        [(next_id.as_str(), "active"), (key_id.as_str(), "revoked")]
    );

    // A key is reached only under its own workload and kind.
    let agent_path = format!("/agents/{account}/api-keys");
    assert_eq!(
        world
            .as_administrator(Method::GET, &agent_path, None)
            .await
            .code(),
        "identity.workload_not_found"
    );
    let other = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Other", "owners": [ana.to_string()] })),
        )
        .await;
    let other = other.body["id"].as_str().expect("id").to_owned();
    let missing = world
        .as_administrator(
            Method::DELETE,
            &format!("/service-accounts/{other}/api-keys/{next_id}"),
            None,
        )
        .await;
    assert_eq!(missing.code(), "credential.api_key_not_found");

    // Deleting the holder revokes its keys.
    world
        .as_administrator(
            Method::DELETE,
            &format!("/service-accounts/{account}"),
            None,
        )
        .await;
    let reply = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/users",
            Some(&format!("Bearer {next}")),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn only_an_agents_client_is_given_the_token_exchange_grant_with_its_rules() {
    let world = world().await;
    let (ana, _) = world.person(&world.acme, "ana@example.com", &[]).await;
    let owners = serde_json::json!([ana.to_string()]);
    let agent = world
        .as_administrator(
            Method::POST,
            "/agents",
            Some(serde_json::json!({ "name": "Assistant", "owners": owners })),
        )
        .await;
    let agent = agent.body["id"].as_str().expect("id").to_owned();
    let account = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Export", "owners": owners })),
        )
        .await;
    let account = account.body["id"].as_str().expect("id").to_owned();
    let application = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Assistant", "first_party": true })),
        )
        .await;
    let clients = format!(
        "/applications/{}/clients",
        application.body["id"].as_str().expect("id")
    );
    let body = |principal: &str, rules: serde_json::Value| {
        serde_json::json!({
            "name": "Assistant", "type": "confidential",
            "grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
            "principal": principal,
            "exchange_rules": rules
        })
    };
    let rules = serde_json::json!([
        { "subject_audience": "urn:example:assistant", "audience": "https://api.example.com" }
    ]);
    let made = world
        .as_administrator(Method::POST, &clients, Some(body(&agent, rules.clone())))
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.body["exchange_rules"], rules);
    for (principal, rules, code) in [
        (
            account.as_str(),
            rules.clone(),
            "oauth.client_principal_invalid",
        ),
        (
            agent.as_str(),
            serde_json::json!([]),
            "oauth.client_exchange_rules_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &clients, Some(body(principal, rules)))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), code);
    }
    // A service account's client cannot be given the grant afterwards.
    let plain = world
        .as_administrator(
            Method::POST,
            &clients,
            Some(serde_json::json!({
                "name": "Export", "type": "confidential",
                "grant_types": ["client_credentials"], "principal": account
            })),
        )
        .await;
    let refused = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{}", plain.body["id"].as_str().expect("id")),
            Some(serde_json::json!({
                "grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
                "exchange_rules": rules
            })),
        )
        .await;
    assert_eq!(refused.code(), "oauth.client_principal_invalid");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn an_administrator_grants_lists_and_removes_entries_of_access_control_lists() {
    let world = world().await;
    let application = world
        .as_administrator(
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Documents", "first_party": true })),
        )
        .await;
    let application = application.body["id"].as_str().expect("id").to_owned();
    let server = world
        .as_administrator(
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application,
                "audience": "https://api.documents.example.com",
                "name": "Documents interface",
            })),
        )
        .await;
    let server = server.body["id"].as_str().expect("id").to_owned();
    let declared = world
        .as_administrator(
            Method::PUT,
            &format!("/resource-servers/{server}/permissions/document:read"),
            Some(serde_json::json!({ "description": "Read a document" })),
        )
        .await;
    assert_eq!(declared.status, StatusCode::OK, "{}", declared.body);
    let group = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "finance" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("a group")
        .to_owned();
    let entries = format!("/resource-servers/{server}/access-entries");

    // Granted once, answered again the second time.
    let share = serde_json::json!({
        "permission": "document:read",
        "resource_id": "d-42",
        "principal": { "kind": "group", "id": group },
    });
    let granted = world
        .as_administrator(Method::POST, &entries, Some(share.clone()))
        .await;
    assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    assert_eq!(
        granted.body["namespace"],
        "https://api.documents.example.com"
    );
    assert_eq!(granted.body["resource_kind"], "document");
    assert_eq!(granted.body["resource_id"], "d-42");
    assert_eq!(granted.body["principal"]["kind"], "group");
    let entry = granted.body["id"].as_str().expect("id").to_owned();
    let again = world
        .as_administrator(Method::POST, &entries, Some(share))
        .await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["id"], entry.as_str());
    let to_ana = world
        .as_administrator(
            Method::POST,
            &entries,
            Some(serde_json::json!({
                "permission": "document:read",
                "resource_id": "d-43",
                "principal": { "kind": "user", "id": world.administrator.to_string() },
            })),
        )
        .await;
    assert_eq!(to_ana.status, StatusCode::CREATED, "{}", to_ana.body);

    // What the rules refuse.
    let globex = world.globex.clone();
    let (stranger, globex_token) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    for (asked, status, code) in [
        (
            serde_json::json!({
                "permission": "document:write", "resource_id": "d-42",
                "principal": { "kind": "group", "id": group },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "authorization.permission_not_declared",
        ),
        (
            serde_json::json!({
                "permission": "read", "resource_id": "d-42",
                "principal": { "kind": "group", "id": group },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "authorization.permission_invalid",
        ),
        (
            serde_json::json!({
                "permission": "document:read", "resource_id": "",
                "principal": { "kind": "group", "id": group },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "authorization.resource_invalid",
        ),
        (
            serde_json::json!({
                "permission": "document:read", "resource_id": "d-42",
                "principal": { "kind": "organization", "id": group },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "authorization.principal_kind_invalid",
        ),
        (
            serde_json::json!({
                "permission": "document:read", "resource_id": "d-42",
                "principal": { "kind": "user", "id": stranger.to_string() },
            }),
            StatusCode::NOT_FOUND,
            "identity.user_not_found",
        ),
        (
            serde_json::json!({
                "permission": "document:read", "resource_id": "d-42",
                "principal": { "kind": "group", "id": UserId::generate().to_string() },
            }),
            StatusCode::NOT_FOUND,
            "identity.group_not_found",
        ),
        (
            serde_json::json!({ "permission": "document:read" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &entries, Some(asked))
            .await;
        assert_eq!(refused.status, status, "{code}: {}", refused.body);
        assert_eq!(refused.code(), code);
    }
    let nowhere = world
        .as_administrator(
            Method::GET,
            &format!("/resource-servers/{}/access-entries", UserId::generate()),
            None,
        )
        .await;
    assert_eq!(nowhere.code(), "oauth.resource_server_not_found");

    // Listed oldest first, a page at a time, and narrowed.
    let listed = world.as_administrator(Method::GET, &entries, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(listed.body["items"][0]["id"], entry.as_str());
    let first = world
        .as_administrator(Method::GET, &format!("{entries}?limit=1"), None)
        .await;
    let cursor = first.body["next_cursor"].as_str().expect("more").to_owned();
    let second = world
        .as_administrator(
            Method::GET,
            &format!("{entries}?limit=1&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(second.body["items"][0]["resource_id"], "d-43");
    assert!(second.body.get("next_cursor").is_none());
    for (query, expected) in [
        ("resource_id=d-42", 1),
        ("resource_kind=document", 2),
        ("resource_kind=folder", 0),
        (&*format!("principal_kind=group&principal_id={group}"), 1),
    ] {
        let narrowed = world
            .as_administrator(Method::GET, &format!("{entries}?{query}"), None)
            .await;
        assert_eq!(
            narrowed.body["items"].as_array().map(Vec::len),
            Some(expected),
            "{query}"
        );
    }
    for query in [
        "principal_kind=group",
        "principal_kind=team&principal_id=x",
        "cursor=nonsense",
        "limit=0",
    ] {
        let refused = world
            .as_administrator(Method::GET, &format!("{entries}?{query}"), None)
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{query}");
        assert_eq!(refused.code(), "request.query_invalid", "{query}");
    }

    // Read, and out of reach of another tenant's administrator.
    let one = world
        .as_administrator(Method::GET, &format!("/access-entries/{entry}"), None)
        .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.body, granted.body);
    for method in [Method::GET, Method::DELETE] {
        let theirs = world
            .send(
                method.clone(),
                &format!("/tenants/globex/api/v1/administration/access-entries/{entry}"),
                Some(&format!("Bearer {globex_token}")),
                None,
            )
            .await;
        assert_eq!(theirs.status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(theirs.code(), "authorization.access_entry_not_found");
    }
    let unknown = world
        .as_administrator(Method::GET, "/access-entries/not-an-identifier", None)
        .await;
    assert_eq!(unknown.code(), "authorization.access_entry_not_found");

    // An auditor reads entries and may not grant or remove them.
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let as_auditor = format!("Bearer {auditor}");
    let read = world
        .send(
            Method::GET,
            &format!("/tenants/acme/api/v1/administration/access-entries/{entry}"),
            Some(&as_auditor),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let refused = world
        .send(
            Method::DELETE,
            &format!("/tenants/acme/api/v1/administration/access-entries/{entry}"),
            Some(&as_auditor),
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // Removed once.
    let removed = world
        .as_administrator(Method::DELETE, &format!("/access-entries/{entry}"), None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = world
        .as_administrator(Method::DELETE, &format!("/access-entries/{entry}"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "authorization.access_entry_not_found");

    // Both changes are in the audit log; granting again is not.
    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let said = records.body.to_string();
    assert_eq!(
        said.matches("authorization.access_entry_granted").count(),
        2
    );
    assert_eq!(
        said.matches("authorization.access_entry_removed").count(),
        1
    );
}

#[tokio::test]
async fn an_administrator_manages_the_claim_mappers_of_a_client() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    let client = created.body["id"].as_str().expect("client").to_owned();
    let group = world
        .as_administrator(
            Method::POST,
            "/groups",
            Some(serde_json::json!({ "name": "finance" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("a group")
        .to_owned();
    let mappers = format!("/clients/{client}/claim-mappers");

    let member = world
        .as_administrator(
            Method::POST,
            &mappers,
            Some(serde_json::json!({
                "claim": "in_finance",
                "targets": ["access_token", "id_token"],
                "source": { "kind": "group_member", "group_id": group },
            })),
        )
        .await;
    assert_eq!(member.status, StatusCode::CREATED, "{}", member.body);
    assert_eq!(member.body["client_id"], client.as_str());
    assert_eq!(
        member.body["targets"],
        serde_json::json!(["id_token", "access_token"])
    );
    assert_eq!(member.body["scope"], serde_json::Value::Null);
    assert_eq!(member.body["source"]["group_id"], group.as_str());
    let member_id = member.body["id"].as_str().expect("id").to_owned();

    // A mapper that names a claim Hodor sets is refused.
    for name in ["sub", "iss", "acr"] {
        let refused = world
            .as_administrator(
                Method::POST,
                &mappers,
                Some(serde_json::json!({
                    "claim": name,
                    "targets": ["id_token"],
                    "source": { "kind": "constant", "value": "x" },
                })),
            )
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{name}");
        assert_eq!(refused.code(), "oauth.claim_mapper_name_reserved", "{name}");
    }
    // A token past the bound is refused when the mapper is saved.
    let teams = world
        .as_administrator(
            Method::POST,
            &mappers,
            Some(serde_json::json!({
                "claim": "teams",
                "targets": ["id_token"],
                "source": { "kind": "groups" },
            })),
        )
        .await;
    assert_eq!(teams.status, StatusCode::CREATED, "{}", teams.body);
    let too_large = world
        .as_administrator(
            Method::POST,
            &mappers,
            Some(serde_json::json!({
                "claim": "full_name",
                "targets": ["id_token"],
                "source": { "kind": "attribute", "attribute": "display_name" },
            })),
        )
        .await;
    assert_eq!(too_large.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(too_large.code(), "oauth.claim_mapper_token_too_large");

    for (case, body, status, code) in [
        (
            "a group of no tenant",
            serde_json::json!({
                "claim": "in_payables",
                "targets": ["id_token"],
                "source": { "kind": "group_member", "group_id": UserId::generate().to_string() },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.claim_mapper_group_unknown",
        ),
        (
            "an unknown target",
            serde_json::json!({
                "claim": "plan",
                "targets": ["logout_token"],
                "source": { "kind": "groups" },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.claim_mapper_targets_invalid",
        ),
        (
            "an unknown source",
            serde_json::json!({
                "claim": "plan",
                "targets": ["userinfo"],
                "source": { "kind": "roles" },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.claim_mapper_source_invalid",
        ),
        (
            "a scope the client may not ask for",
            serde_json::json!({
                "claim": "plan",
                "targets": ["userinfo"],
                "scope": "invoices:read",
                "source": { "kind": "groups" },
            }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.claim_mapper_scope_not_allowed",
        ),
        (
            "a claim taken without regard to case",
            serde_json::json!({
                "claim": "TEAMS",
                "targets": ["userinfo"],
                "source": { "kind": "groups" },
            }),
            StatusCode::CONFLICT,
            "oauth.claim_mapper_name_taken",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &mappers, Some(body))
            .await;
        assert_eq!(refused.status, status, "{case}: {}", refused.body);
        assert_eq!(refused.code(), code, "{case}");
    }

    let listed = world.as_administrator(Method::GET, &mappers, None).await;
    assert_eq!(listed.status, StatusCode::OK);
    let claims: Vec<&str> = listed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["claim"].as_str())
        .collect();
    assert_eq!(claims, ["in_finance", "teams"], "only what was accepted");

    let one = format!("{mappers}/{member_id}");
    let replaced = world
        .as_administrator(
            Method::PUT,
            &one,
            Some(serde_json::json!({
                "claim": "plan",
                "targets": ["userinfo"],
                "scope": "email",
                "source": { "kind": "constant", "value": { "tier": "gold" } },
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    let read = world.as_administrator(Method::GET, &one, None).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["claim"], "plan");
    assert_eq!(read.body["source"]["value"]["tier"], "gold");

    let deleted = world.as_administrator(Method::DELETE, &one, None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = world.as_administrator(Method::GET, &one, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "oauth.claim_mapper_not_found");
    let unknown = world
        .as_administrator(
            Method::GET,
            &format!("/clients/{}/claim-mappers", UserId::generate()),
            None,
        )
        .await;
    assert_eq!(unknown.code(), "oauth.client_not_found");

    // Another tenant's administrator reads and changes nothing of it.
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let teams_id = teams.body["id"].as_str().expect("id");
    for (method, path) in [
        (Method::GET, mappers.clone()),
        (Method::GET, format!("{mappers}/{teams_id}")),
        (Method::DELETE, format!("{mappers}/{teams_id}")),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("/tenants/globex/api/v1/administration{path}"),
                Some(&format!("Bearer {globex_token}")),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(reply.code(), "oauth.client_not_found", "{method} {path}");
    }
    let still = world.as_administrator(Method::GET, &mappers, None).await;
    assert_eq!(still.body["items"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn an_administrator_names_changes_and_removes_issuers_of_assertions() {
    let world = world().await;
    let application = new_application(&world, "Partner", false).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(serde_json::json!({
                "name": "Partner token service",
                "type": "confidential",
                "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
                "allowed_scopes": ["invoices:read"],
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["grant_types"],
        serde_json::json!(["urn:ietf:params:oauth:grant-type:jwt-bearer"])
    );
    let client = created.body["id"].as_str().expect("client").to_owned();
    let key = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": "partner-1",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    let issuer = |iss: &str| {
        serde_json::json!({
            "issuer": iss,
            "name": "Partner token service",
            "keys": [key.clone()],
            "client_ids": [client.clone()],
            "scopes": ["invoices:read"],
            "subject_rule": { "kind": "user_id" },
        })
    };

    let named = world
        .as_administrator(
            Method::POST,
            "/assertion-issuers",
            Some(issuer("https://tokens.partner.example")),
        )
        .await;
    assert_eq!(named.status, StatusCode::CREATED, "{}", named.body);
    assert_eq!(named.body["issuer"], "https://tokens.partner.example");
    assert_eq!(
        named.body["algorithms"],
        serde_json::json!(["ES256", "RS256", "PS256"])
    );
    assert_eq!(named.body["max_lifetime_seconds"], 300);
    assert_eq!(named.body["jwks_uri"], serde_json::Value::Null);
    assert_eq!(named.body["keys"][0]["kid"], "partner-1");
    assert_eq!(named.body["client_ids"], serde_json::json!([client]));
    assert_eq!(
        named.body["subject_rule"],
        serde_json::json!({ "kind": "user_id" })
    );
    let id = named.body["id"].as_str().expect("id").to_owned();
    let one = format!("/assertion-issuers/{id}");

    for (case, body, status, code) in [
        (
            "the tenant's own issuer",
            issuer("https://auth.example/tenants/acme"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.assertion_issuer_invalid",
        ),
        (
            "named already",
            issuer("https://tokens.partner.example"),
            StatusCode::CONFLICT,
            "oauth.assertion_issuer_taken",
        ),
        (
            "a client of no tenant",
            {
                let mut body = issuer("https://a.example");
                body["client_ids"] = serde_json::json!([UserId::generate().to_string()]);
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.assertion_issuer_client_invalid",
        ),
        (
            "a rule of another kind",
            {
                let mut body = issuer("https://b.example");
                body["subject_rule"] = serde_json::json!({ "kind": "email" });
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.assertion_issuer_subject_invalid",
        ),
        (
            "a scope of OpenID Connect",
            {
                let mut body = issuer("https://c.example");
                body["scopes"] = serde_json::json!(["openid"]);
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.assertion_issuer_invalid",
        ),
        (
            "an address Hodor may not call",
            {
                let mut body = issuer("https://d.example");
                body["keys"] = serde_json::json!([]);
                body["jwks_uri"] = serde_json::json!("https://internal.example/jwks");
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.client_jwks_uri_forbidden",
        ),
        (
            "a member it does not know",
            {
                let mut body = issuer("https://e.example");
                body["act"] = serde_json::json!(true);
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, "/assertion-issuers", Some(body))
            .await;
        assert_eq!(refused.status, status, "{case}: {}", refused.body);
        assert_eq!(refused.code(), code, "{case}");
    }

    // Changed whole, its issuer kept, under the tag read.
    let mut changed = issuer("https://tokens.partner.example");
    changed.as_object_mut().expect("body").remove("issuer");
    changed["name"] = serde_json::json!("Partner, renamed");
    changed["algorithms"] = serde_json::json!(["ES256"]);
    let replaced = world.replace(&one, Some(changed.clone())).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["name"], "Partner, renamed");
    assert_eq!(replaced.body["issuer"], "https://tokens.partner.example");
    assert_eq!(replaced.body["algorithms"], serde_json::json!(["ES256"]));
    let stale = world
        .as_administrator_with(
            Method::PUT,
            &one,
            &[("if-match", "\"stale\"")],
            Some(changed.clone()),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let mut with_issuer = changed.clone();
    with_issuer["issuer"] = serde_json::json!("https://other.example");
    let refused = world
        .as_administrator(Method::PUT, &one, Some(with_issuer))
        .await;
    assert_eq!(
        refused.code(),
        "request.body_invalid",
        "the issuer is never changed"
    );

    let listed = world
        .as_administrator(Method::GET, "/assertion-issuers", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(1));

    // Another tenant's administrator sees none of it.
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    for (method, path) in [(Method::GET, one.clone()), (Method::DELETE, one.clone())] {
        let reply = world
            .send(
                method.clone(),
                &format!("/tenants/globex/api/v1/administration{path}"),
                Some(&format!("Bearer {globex_token}")),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(reply.code(), "oauth.assertion_issuer_not_found");
    }
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/assertion-issuers",
            Some(&format!("Bearer {globex_token}")),
            None,
        )
        .await;
    assert_eq!(theirs.body["items"], serde_json::json!([]));

    let removed = world.as_administrator(Method::DELETE, &one, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = world.as_administrator(Method::GET, &one, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "oauth.assertion_issuer_not_found");

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let said = records.body.to_string();
    for action in [
        "oauth.assertion_issuer_added",
        "oauth.assertion_issuer_changed",
        "oauth.assertion_issuer_removed",
    ] {
        assert_eq!(said.matches(action).count(), 1, "{action}");
    }
}

/// A resource server of a new application of Acme: its identifier.
async fn payments_server(world: &World, audience: &str) -> String {
    let application = new_application(world, "Payments", false).await;
    let created = world
        .as_administrator(
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application,
                "audience": audience,
                "name": "Payments interface",
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["id"].as_str().expect("id").to_owned()
}

fn payment_type(type_name: &str) -> serde_json::Value {
    serde_json::json!({
        "type": type_name,
        "display": {
            "en": {
                "name": "Payment",
                "summary": "Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}"
            },
            "pt-BR": {
                "name": "Pagamento",
                "summary": "Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}"
            }
        },
        "schema": {
            "type": "object",
            "required": ["instructedAmount", "creditorName"],
            "properties": {
                "instructedAmount": {
                    "type": "object",
                    "required": ["currency", "amount"],
                    "properties": {
                        "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
                        "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
                    }
                },
                "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 }
            }
        }
    })
}

#[tokio::test]
async fn an_administrator_registers_checks_changes_and_removes_types_of_authorization_details() {
    let world = world().await;
    let server = payments_server(&world, "https://payments.example.com").await;
    let types = format!("/resource-servers/{server}/authorization-details-types");
    let registered = world
        .as_administrator(
            Method::POST,
            &types,
            Some(payment_type("payment_initiation")),
        )
        .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.body
    );
    assert_eq!(registered.body["type"], "payment_initiation");
    assert_eq!(registered.body["resource_server_id"], server.as_str());
    assert_eq!(registered.body["display"]["pt-BR"]["name"], "Pagamento");
    assert_eq!(
        registered.body["schema"],
        payment_type("payment_initiation")["schema"]
    );
    assert!(registered.body.get("version").is_none());
    let id = registered.body["id"].as_str().expect("id").to_owned();
    let one = format!("{types}/{id}");

    // Taken in the tenant, and refused when it breaks a rule.
    for (body, status, code) in [
        (
            payment_type("payment_initiation"),
            StatusCode::CONFLICT,
            "oauth.authorization_details_type_taken",
        ),
        (
            payment_type("payment initiation"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.authorization_details_type_invalid",
        ),
        (
            {
                let mut body = payment_type("file_access");
                body["schema"]["anyOf"] = serde_json::json!([]);
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.authorization_details_schema_unsupported",
        ),
        (
            {
                let mut body = payment_type("file_access");
                body["display"]["en"]["summary"] = serde_json::json!("Pay {/remittance}");
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.authorization_details_display_invalid",
        ),
        (
            {
                let mut body = payment_type("file_access");
                body["display"]["en"]["colour"] = serde_json::json!("red");
                body
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &types, Some(body))
            .await;
        assert_eq!(refused.status, status, "{code}: {}", refused.body);
        assert_eq!(refused.code(), code);
        // The place and the keyword are named, as the console shows them.
        if code == "oauth.authorization_details_schema_unsupported" {
            let detail = refused.body["detail"].as_str().expect("a detail");
            assert!(detail.contains("anyOf"), "{detail}");
        }
    }

    let read = world.as_administrator(Method::GET, &one, None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body, registered.body);
    let first = tag(&read);
    let listed = world.as_administrator(Method::GET, &types, None).await;
    assert_eq!(listed.body["items"], serde_json::json!([registered.body]));

    // A sample detail, as the consent page would show it.
    let sample = serde_json::json!({
        "type": "payment_initiation",
        "instructedAmount": { "currency": "EUR", "amount": "45.00" },
        "creditorName": "Merchant A"
    });
    let checked = world
        .as_administrator(
            Method::POST,
            &format!("{one}:check"),
            Some(serde_json::json!({ "detail": sample })),
        )
        .await;
    assert_eq!(checked.status, StatusCode::OK, "{}", checked.body);
    assert_eq!(
        checked.body,
        serde_json::json!({
            "valid": true,
            "summaries": {
                "en": [
                    { "text": "Pay " },
                    { "value": "45.00" },
                    { "text": " " },
                    { "value": "EUR" },
                    { "text": " to " },
                    { "value": "Merchant A" }
                ],
                "pt-BR": [
                    { "text": "Pagar " },
                    { "value": "45.00" },
                    { "text": " " },
                    { "value": "EUR" },
                    { "text": " a " },
                    { "value": "Merchant A" }
                ]
            }
        })
    );
    let mut wrong = sample.clone();
    wrong["instructedAmount"]["currency"] = serde_json::json!("euro");
    let failed = world
        .as_administrator(
            Method::POST,
            &format!("{one}:check"),
            Some(serde_json::json!({ "detail": wrong })),
        )
        .await;
    assert_eq!(failed.status, StatusCode::OK, "{}", failed.body);
    assert_eq!(failed.body["valid"], false);
    assert_eq!(
        failed.body["error"]["pointer"],
        "/instructedAmount/currency"
    );
    assert!(!failed.body.to_string().contains("euro"), "{}", failed.body);
    let unknown = world
        .as_administrator(
            Method::POST,
            &format!("{one}:inspect"),
            Some(serde_json::json!({ "detail": sample })),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "route.not_found");

    // A type of another resource server is not found under this one.
    let files = payments_server(&world, "https://files.example.com").await;
    let elsewhere = format!("/resource-servers/{files}/authorization-details-types/{id}");
    for (method, path, body) in [
        (Method::GET, elsewhere.clone(), None),
        (
            Method::PUT,
            elsewhere.clone(),
            Some(serde_json::json!({
                "display": payment_type("x")["display"],
                "schema": payment_type("x")["schema"],
            })),
        ),
        (Method::DELETE, elsewhere.clone(), None),
        (
            Method::POST,
            format!("{elsewhere}:check"),
            Some(serde_json::json!({ "detail": sample })),
        ),
    ] {
        let reply = world.as_administrator(method.clone(), &path, body).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(
            reply.code(),
            "oauth.authorization_details_type_not_found",
            "{method} {path}"
        );
    }
    let nowhere = world
        .as_administrator(
            Method::GET,
            &format!(
                "/resource-servers/{}/authorization-details-types",
                UserId::generate()
            ),
            None,
        )
        .await;
    assert_eq!(nowhere.status, StatusCode::NOT_FOUND);
    assert_eq!(nowhere.code(), "oauth.resource_server_not_found");

    // A client asks for the tenant's types only.
    let application = new_application(&world, "Shop", false).await;
    let mut client = web_client();
    client["authorization_details_types"] = serde_json::json!(["file_access"]);
    let refused = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(client.clone()),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );
    client["authorization_details_types"] = serde_json::json!(["payment_initiation"]);
    let shop = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(client),
        )
        .await;
    assert_eq!(shop.status, StatusCode::CREATED, "{}", shop.body);
    assert_eq!(
        shop.body["authorization_details_types"],
        serde_json::json!(["payment_initiation"])
    );
    let shop = format!("/clients/{}", shop.body["id"].as_str().expect("id"));

    // A change with the tag it was read with; then a stale tag is refused.
    let mut narrower = payment_type("payment_initiation");
    narrower["schema"]["properties"]["creditorName"]["maxLength"] = serde_json::json!(40);
    let settings = serde_json::json!({
        "display": narrower["display"],
        "schema": narrower["schema"],
    });
    let changed = world
        .as_administrator_with(
            Method::PUT,
            &one,
            &[("if-match", first.as_str())],
            Some(settings.clone()),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(changed.body["schema"], narrower["schema"]);
    assert_ne!(tag(&changed), first);
    let stale = world
        .as_administrator_with(Method::DELETE, &one, &[("if-match", first.as_str())], None)
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let missing_schema = world
        .as_administrator(
            Method::PUT,
            &one,
            Some(serde_json::json!({ "display": narrower["display"] })),
        )
        .await;
    assert_eq!(missing_schema.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(missing_schema.code(), "request.body_invalid");

    let removed = world.as_administrator(Method::DELETE, &one, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let gone = world.as_administrator(Method::GET, &one, None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "oauth.authorization_details_type_not_found");
    let client = world.as_administrator(Method::GET, &shop, None).await;
    assert_eq!(
        client.body["authorization_details_types"],
        serde_json::json!([])
    );

    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records?limit=200", None)
        .await;
    let said = records.body.to_string();
    for action in [
        "oauth.authorization_details_type_created",
        "oauth.authorization_details_type_changed",
        "oauth.authorization_details_type_removed",
    ] {
        assert_eq!(said.matches(action).count(), 1, "{action}");
    }
}

#[tokio::test]
async fn an_auditor_reads_and_checks_types_of_authorization_details_and_changes_none() {
    let world = world().await;
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let server = payments_server(&world, "https://payments.example.com").await;
    let types = format!("/resource-servers/{server}/authorization-details-types");
    let registered = world
        .as_administrator(
            Method::POST,
            &types,
            Some(payment_type("payment_initiation")),
        )
        .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.body
    );
    let one = format!("{types}/{}", registered.body["id"].as_str().expect("id"));
    let bearer = format!("Bearer {auditor}");
    let path = |path: &str| format!("/tenants/acme/api/v1/administration{path}");
    for (method, at, body) in [
        (Method::GET, types.clone(), None),
        (Method::GET, one.clone(), None),
        (
            Method::POST,
            format!("{one}:check"),
            Some(serde_json::json!({ "detail": { "type": "payment_initiation" } })),
        ),
    ] {
        let reply = world
            .send(method.clone(), &path(&at), Some(&bearer), body)
            .await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "{method} {at}: {}",
            reply.body
        );
    }
    for (method, at, body) in [
        (
            Method::POST,
            types.clone(),
            Some(payment_type("file_access")),
        ),
        (Method::DELETE, one.clone(), None),
    ] {
        let reply = world
            .send(method.clone(), &path(&at), Some(&bearer), body)
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {at}");
    }
}

#[tokio::test]
async fn an_administrator_adds_reads_replaces_and_removes_trust_domains() {
    let world = world().await;
    let bundle = hodor_keys::testing::sample_bundle(Some(3), &["one"]);
    let added = world
        .as_administrator(
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({
                "name": "prod.example.com",
                "source": "uploaded",
                "bundle": bundle,
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    let id = added.body["id"].as_str().expect("id").to_owned();
    assert_eq!(added.body["source"], "uploaded");
    assert_eq!(added.body["bundle"]["spiffe_sequence"], 3);
    assert_eq!(
        added.body["bundle"]["keys"].as_array().map(Vec::len),
        Some(2)
    );
    assert!(added.body.get("refresh").is_none());
    assert!(added.body.get("bundle_endpoint_url").is_none());

    // From a bundle endpoint: fetched once when it is saved.
    let url = "https://spire.example.com/bundle?token=receiver";
    world.bundle_endpoints.serve(
        url,
        &hodor_keys::testing::sample_bundle(Some(1), &["spire"]),
    );
    let fetched = world
        .as_administrator(
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({
                "name": "spire.example",
                "source": "bundle_endpoint",
                "bundle_endpoint_url": url,
            })),
        )
        .await;
    assert_eq!(fetched.status, StatusCode::CREATED, "{}", fetched.body);
    assert_eq!(fetched.body["bundle_endpoint_url"], url);
    assert_eq!(
        fetched.body["refresh"]["fetched_at"],
        "1970-01-01T00:00:00Z"
    );
    assert_eq!(fetched.body["refresh"]["next_at"], "1970-01-01T00:05:00Z");
    assert_eq!(
        fetched.body["refresh"]["failing_since"],
        serde_json::Value::Null
    );
    let mesh = world
        .as_administrator(
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({ "name": "cluster.local", "source": "mesh" })),
        )
        .await;
    assert_eq!(mesh.status, StatusCode::CREATED);
    assert!(mesh.body.get("bundle").is_none());

    let listed = world
        .as_administrator(Method::GET, "/trust-domains?limit=2", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(2));
    assert!(listed.body["next_cursor"].is_string());

    // A replacement that does not read is refused, and the bundle stays.
    let refused = world
        .as_administrator(
            Method::PUT,
            &format!("/trust-domains/{id}"),
            Some(serde_json::json!({
                "source": "uploaded",
                "bundle": { "keys": [{ "use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": "k", "x": "AA", "y": "AA" }] },
            })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.body["code"], "keys.trust_bundle_invalid");
    let read = world
        .as_administrator(Method::GET, &format!("/trust-domains/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["bundle"], added.body["bundle"]);

    let replaced = world
        .as_administrator(
            Method::PUT,
            &format!("/trust-domains/{id}"),
            Some(serde_json::json!({ "source": "mesh" })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK);
    assert_eq!(replaced.body["name"], "prod.example.com");
    assert!(replaced.body.get("bundle").is_none());

    let removed = world
        .as_administrator(Method::DELETE, &format!("/trust-domains/{id}"), None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let gone = world
        .as_administrator(Method::GET, &format!("/trust-domains/{id}"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.body["code"], "keys.trust_domain_not_found");

    // Every change is an event for the audit log, and none names the
    // address.
    let types: Vec<String> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type.starts_with("keys.trust"))
        .map(|event| {
            assert!(!event.payload.to_string().contains("spire.example.com"));
            event.event_type
        })
        .collect();
    assert_eq!(
        types,
        [
            "keys.trust_domain_added",
            "keys.trust_domain_added",
            "keys.trust_domain_added",
            "keys.trust_domain_replaced",
            "keys.trust_domain_removed",
        ]
    );
}

#[tokio::test]
async fn each_refusal_of_a_trust_domain_has_its_code() {
    let world = world().await;
    world.bundle_endpoints.forbid("https://10.0.0.1/bundle");
    world
        .bundle_endpoints
        .answer("https://moved.example/bundle", 302, b"");
    let cases = [
        (
            serde_json::json!({ "name": "Prod", "source": "mesh" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.trust_domain_name_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "other" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.trust_domain_source_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "uploaded" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.trust_domain_source_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "mesh", "bundle_endpoint_url": "https://e.example/b" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.trust_domain_source_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "uploaded", "bundle": [] }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.trust_bundle_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "bundle_endpoint", "bundle_endpoint_url": "ftp://e.example/b" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.bundle_endpoint_invalid",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "bundle_endpoint", "bundle_endpoint_url": "https://10.0.0.1/bundle" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.bundle_endpoint_forbidden",
        ),
        (
            serde_json::json!({ "name": "prod", "source": "bundle_endpoint", "bundle_endpoint_url": "https://moved.example/bundle" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys.bundle_endpoint_unreachable",
        ),
    ];
    for (body, status, code) in cases {
        let reply = world
            .as_administrator(Method::POST, "/trust-domains", Some(body.clone()))
            .await;
        assert_eq!(reply.status, status, "{body}");
        assert_eq!(reply.body["code"], code, "{body}");
    }
    let first = world
        .as_administrator(
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({ "name": "cluster.local", "source": "mesh" })),
        )
        .await;
    assert_eq!(first.status, StatusCode::CREATED);
    let again = world
        .as_administrator(
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({ "name": "cluster.local", "source": "mesh" })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "keys.trust_domain_name_taken");
    // The name cannot be changed.
    let renamed = world
        .as_administrator(
            Method::PUT,
            &format!("/trust-domains/{}", first.body["id"].as_str().expect("id")),
            Some(serde_json::json!({ "name": "other", "source": "mesh" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::UNPROCESSABLE_ENTITY);
    // Nothing was fetched from a forbidden address.
    assert!(
        !world
            .bundle_endpoints
            .asked()
            .iter()
            .any(|url| url.contains("10.0.0.1"))
    );

    // An auditor reads trust domains and changes none.
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/trust-domains",
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let write = world
        .send(
            Method::POST,
            "/tenants/acme/api/v1/administration/trust-domains",
            Some(&format!("Bearer {auditor}")),
            Some(serde_json::json!({ "name": "x", "source": "mesh" })),
        )
        .await;
    assert_eq!(write.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_administrator_turns_client_registration_on_and_hands_out_initial_access_tokens() {
    let world = world().await;
    // Off until turned on: the defaults, and no token can be made.
    let read = world
        .as_administrator(Method::GET, "/client-registration", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({
            "enabled": false,
            "application_id": null,
            "ways": ["initial_access_token"],
            "max_clients": 100,
            "policy": {
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "scopes": ["openid", "profile", "email"],
                "token_endpoint_auth_methods": ["client_secret_basic", "private_key_jwt"],
                "subject_types": ["public"],
                "hosts": null,
                "confidential_clients_without_pkce": false,
            },
            "updated_at": null,
        })
    );
    let tokens = "/client-registration/initial-access-tokens";
    let refused = world
        .as_administrator(
            Method::POST,
            tokens,
            Some(serde_json::json!({ "name": "Too early" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.code(), "oauth.client_registration_off");

    // A first-party application cannot hold registered clients.
    let first_party = new_application(&world, "Console", true).await;
    let refused = world
        .replace(
            "/client-registration",
            Some(serde_json::json!({ "enabled": true, "application_id": first_party })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        refused.code(),
        "oauth.client_registration_application_invalid"
    );
    for (body, code) in [
        (
            serde_json::json!({ "enabled": true }),
            "oauth.client_registration_application_invalid",
        ),
        (
            serde_json::json!({ "enabled": true, "application_id": "not-an-identifier" }),
            "oauth.client_registration_application_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "ways": ["anyone"] }),
            "oauth.client_registration_ways_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "max_clients": 1001 }),
            "oauth.client_registration_most_clients_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "policy": { "grant_types": ["client_credentials"] } }),
            "oauth.client_registration_policy_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "policy": { "token_endpoint_auth_methods": ["spiffe_jwt"] } }),
            "oauth.client_registration_policy_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "policy": { "hosts": ["Example.com:443"] } }),
            "oauth.client_registration_policy_invalid",
        ),
        (
            serde_json::json!({ "enabled": false, "policy": { "colors": ["red"] } }),
            "oauth.client_registration_policy_invalid",
        ),
        (serde_json::json!({ "on": true }), "request.body_invalid"),
    ] {
        let refused = world
            .replace("/client-registration", Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), code, "{body}");
    }

    let partners = new_application(&world, "Partners", false).await;
    let on = world
        .replace(
            "/client-registration",
            Some(serde_json::json!({
                "enabled": true,
                "application_id": partners,
                "ways": ["initial_access_token", "open"],
                "max_clients": 250,
                "policy": {
                    "grant_types": ["authorization_code", "refresh_token"],
                    "scopes": ["openid", "offline_access"],
                    "hosts": ["partner.example.com"],
                    "confidential_clients_without_pkce": true,
                },
            })),
        )
        .await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.body);
    assert_eq!(on.body["enabled"], true);
    assert_eq!(on.body["application_id"], partners.as_str());
    assert_eq!(
        on.body["ways"],
        serde_json::json!(["initial_access_token", "open"])
    );
    assert_eq!(on.body["max_clients"], 250);
    assert_eq!(
        on.body["policy"]["grant_types"],
        serde_json::json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        on.body["policy"]["response_types"],
        serde_json::json!(["code"])
    );
    assert_eq!(
        on.body["policy"]["hosts"],
        serde_json::json!(["partner.example.com"])
    );
    assert_eq!(on.body["policy"]["confidential_clients_without_pkce"], true);
    assert!(on.body["updated_at"].is_string());
    let read = world
        .as_administrator(Method::GET, "/client-registration", None)
        .await;
    assert_eq!(read.body, on.body);

    // A token is shown once, with its hint, and listed without it.
    let made = world
        .as_administrator(
            Method::POST,
            tokens,
            Some(serde_json::json!({
                "name": "Partner portal team",
                "lifetime_hours": 24,
                "max_registrations": 3,
            })),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let value = made.body["initial_access_token"]
        .as_str()
        .expect("the token")
        .to_owned();
    assert!(
        value.starts_with("hodor_iat_") && value.len() == 74,
        "{value}"
    );
    assert_eq!(made.body["hint"], format!("…{}", &value[70..]));
    assert_eq!(made.body["status"], "active");
    assert_eq!(made.body["max_registrations"], 3);
    assert_eq!(made.body["registrations"], 0);
    assert_eq!(made.body["created_at"], "1970-01-01T00:00:00Z");
    assert_eq!(made.body["expires_at"], "1970-01-02T00:00:00Z");
    let id = made.body["id"].as_str().expect("id").to_owned();
    let listed = world.as_administrator(Method::GET, tokens, None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(1));
    assert!(
        !listed.body.to_string().contains(&value),
        "never shown again"
    );
    let one = world
        .as_administrator(Method::GET, &format!("{tokens}/{id}"), None)
        .await;
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.body, listed.body["items"][0]);

    for (body, code) in [
        (
            serde_json::json!({ "name": "" }),
            "oauth.initial_access_token_name_invalid",
        ),
        (
            serde_json::json!({ "name": "Team", "lifetime_hours": 2161 }),
            "oauth.initial_access_token_lifetime_invalid",
        ),
        (
            serde_json::json!({ "name": "Team", "lifetime_hours": 0 }),
            "oauth.initial_access_token_lifetime_invalid",
        ),
        (
            serde_json::json!({ "name": "Team", "lifetime_hours": i64::MAX }),
            "oauth.initial_access_token_lifetime_invalid",
        ),
        (
            serde_json::json!({ "name": "Team", "max_registrations": 0 }),
            "oauth.initial_access_token_registrations_invalid",
        ),
        (
            serde_json::json!({ "name": "Team", "uses": 2 }),
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, tokens, Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), code, "{body}");
    }

    // Revoked, it says so; revoking again changes nothing.
    for _ in 0..2 {
        let revoked = world
            .as_administrator(Method::DELETE, &format!("{tokens}/{id}"), None)
            .await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    }
    let one = world
        .as_administrator(Method::GET, &format!("{tokens}/{id}"), None)
        .await;
    assert_eq!(one.body["status"], "revoked");
    assert_eq!(one.body["revoked_at"], "1970-01-01T00:00:00Z");
    let unknown = format!("{tokens}/{}", UserId::generate());
    for method in [Method::GET, Method::DELETE] {
        let missing = world.as_administrator(method.clone(), &unknown, None).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(missing.code(), "oauth.initial_access_token_not_found");
    }
    let malformed = world
        .as_administrator(Method::GET, &format!("{tokens}/not-an-identifier"), None)
        .await;
    assert_eq!(malformed.status, StatusCode::NOT_FOUND);

    // Without the way of tokens, none is made.
    let open_only = world
        .replace(
            "/client-registration",
            Some(serde_json::json!({
                "enabled": true,
                "application_id": partners,
                "ways": ["open"],
            })),
        )
        .await;
    assert_eq!(open_only.status, StatusCode::OK);
    let refused = world
        .as_administrator(
            Method::POST,
            tokens,
            Some(serde_json::json!({ "name": "Not now" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.code(), "oauth.initial_access_tokens_not_allowed");

    // Globex is as it was.
    let globex = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/client-registration",
            Some(&format!("Bearer {}", world.administrator_token)),
            None,
        )
        .await;
    assert_eq!(globex.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_client_registers_the_response_types_it_is_answered_with() {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");

    // `code` unless chosen.
    let plain = world
        .as_administrator(Method::POST, &path, Some(web_client()))
        .await;
    assert_eq!(plain.status, StatusCode::CREATED, "{}", plain.body);
    assert_eq!(plain.body["response_types"], serde_json::json!(["code"]));
    let client = plain.body["id"].as_str().expect("id").to_owned();

    // Every one offered, in any order of its words, kept in one order.
    let mut body = web_client();
    body["response_types"] = serde_json::json!(["none", "id_token code", "id_token", "code"]);
    let every = world
        .as_administrator(Method::POST, &path, Some(body))
        .await;
    assert_eq!(every.status, StatusCode::CREATED, "{}", every.body);
    assert_eq!(
        every.body["response_types"],
        serde_json::json!(["code", "id_token", "code id_token", "none"])
    );

    // Refused: a type that returns an access token, an unknown one, none
    // at all for a client of the code, and one for a client without it.
    let mut service = web_client();
    service["grant_types"] = serde_json::json!(["client_credentials"]);
    service
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    let service_with_type = {
        let mut body = service.clone();
        body["response_types"] = serde_json::json!(["id_token"]);
        body
    };
    let with_types = |types: serde_json::Value| {
        let mut body = web_client();
        body["response_types"] = types;
        body
    };
    for (what, body) in [
        (
            "an access token through the browser",
            with_types(serde_json::json!(["id_token token"])),
        ),
        (
            "an unknown type",
            with_types(serde_json::json!(["device_code"])),
        ),
        ("no type with the code", with_types(serde_json::json!([]))),
        ("a type without the code", service_with_type),
    ] {
        let refused = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{what}");
        assert_eq!(
            refused.code(),
            "oauth.client_response_types_invalid",
            "{what}"
        );
    }
    let machine = world
        .as_administrator(Method::POST, &path, Some(service))
        .await;
    assert_eq!(machine.status, StatusCode::CREATED, "{}", machine.body);
    assert_eq!(machine.body["response_types"], serde_json::json!([]));

    // A change that names them replaces them; one that takes the grant
    // away drops them, and one that gives it back gives `code`.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "response_types": ["id_token", "code id_token"] })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["response_types"],
        serde_json::json!(["id_token", "code id_token"])
    );
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "name": "Billing web site" })),
        )
        .await;
    assert_eq!(
        renamed.body["response_types"],
        serde_json::json!(["id_token", "code id_token"]),
        "kept by a change that does not name them"
    );
    let machine_id = machine.body["id"].as_str().expect("id");
    let gained = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{machine_id}"),
            Some(serde_json::json!({
                "grant_types": ["authorization_code"],
                "redirect_uris": ["https://billing.example.com/callback"]
            })),
        )
        .await;
    assert_eq!(gained.status, StatusCode::OK, "{}", gained.body);
    assert_eq!(gained.body["response_types"], serde_json::json!(["code"]));
    let lost = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{machine_id}"),
            Some(serde_json::json!({
                "grant_types": ["client_credentials"],
                "redirect_uris": [],
                "post_logout_redirect_uris": []
            })),
        )
        .await;
    assert_eq!(lost.status, StatusCode::OK, "{}", lost.body);
    assert_eq!(lost.body["response_types"], serde_json::json!([]));
}

#[tokio::test]
async fn an_administrator_marks_a_client_for_access_tokens_through_the_browser_and_the_posture_finds_it()
 {
    let world = world().await;
    let application = new_application(&world, "Billing", true).await;
    let path = format!("/applications/{application}/clients");
    let findings = || async {
        let mut reply = world
            .as_administrator(Method::GET, "/posture/findings", None)
            .await;
        reply.body["items"] = of_check(&reply.body, "client_marked_for_browser_access_tokens");
        reply
    };
    let none = findings().await;
    assert_eq!(none.status, StatusCode::OK, "{}", none.body);
    assert_eq!(none.body["items"], serde_json::json!([]));

    // A type that returns an access token needs the mark.
    let mut unmarked = web_client();
    unmarked["response_types"] = serde_json::json!(["code", "code id_token token"]);
    let refused = world
        .as_administrator(Method::POST, &path, Some(unmarked.clone()))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_response_types_invalid");

    let mut marked = unmarked;
    marked["browser_access_tokens"] = serde_json::json!({ "scopes": ["invoices:read"] });
    let created = world
        .as_administrator(Method::POST, &path, Some(marked.clone()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(
        created.body["response_types"],
        serde_json::json!(["code", "code id_token token"])
    );
    let mark = &created.body["browser_access_tokens"];
    assert_eq!(mark["scopes"], serde_json::json!(["invoices:read"]));
    assert_eq!(
        mark["marked_by"],
        serde_json::json!({ "kind": "user", "id": world.administrator.to_string() }),
        "recorded with who set it"
    );
    let marked_at = mark["marked_at"].as_str().expect("when").to_owned();
    let client = created.body["id"].as_str().expect("id").to_owned();

    // The posture finds it, for an auditor too.
    let found = findings().await;
    assert_eq!(found.status, StatusCode::OK);
    let items = found.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["check"], "client_marked_for_browser_access_tokens");
    assert_eq!(items[0]["severity"], "medium");
    assert_eq!(items[0]["object"]["type"], "client");
    assert_eq!(items[0]["object"]["id"], client);
    assert_eq!(items[0]["object"]["application_id"], application);
    assert_eq!(
        items[0]["detail"]["scopes"],
        serde_json::json!(["invoices:read"])
    );
    assert_eq!(items[0]["set_by"], mark["marked_by"]);
    assert_eq!(items[0]["since"], marked_at);
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/posture/findings",
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(
        of_check(&read.body, "client_marked_for_browser_access_tokens"),
        found.body["items"]
    );

    // Refused marks: one asking for a refresh token, one on a client that
    // never comes to the authorization endpoint, one whose tokens are
    // bound, and one that names who set it.
    let with_mark = |mut body: serde_json::Value, mark: serde_json::Value| {
        body["browser_access_tokens"] = mark;
        body
    };
    let mut machine = web_client();
    machine["grant_types"] = serde_json::json!(["client_credentials"]);
    machine
        .as_object_mut()
        .expect("object")
        .remove("redirect_uris");
    let mut bound = web_client();
    bound["tls_client_certificate_bound_access_tokens"] = serde_json::json!(true);
    for (what, body) in [
        (
            "offline_access",
            with_mark(
                web_client(),
                serde_json::json!({ "scopes": ["offline_access"] }),
            ),
        ),
        (
            "a client of client credentials",
            with_mark(machine, serde_json::json!({ "scopes": [] })),
        ),
        (
            "bound access tokens",
            with_mark(bound, serde_json::json!({})),
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{what}");
        assert_eq!(
            refused.code(),
            "oauth.client_browser_access_tokens_invalid",
            "{what}"
        );
    }
    let named = world
        .as_administrator(
            Method::POST,
            &path,
            Some(with_mark(
                web_client(),
                serde_json::json!({ "scopes": [], "marked_by": { "kind": "system" } }),
            )),
        )
        .await;
    assert!(named.status.is_client_error(), "{}", named.body);

    // A change that keeps the scopes keeps who set the mark and when.
    world.clock.advance(Duration::minutes(5));
    let renamed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "name": "Billing in the browser",
                "browser_access_tokens": { "scopes": ["invoices:read"] }
            })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(
        renamed.body["browser_access_tokens"]["marked_at"],
        marked_at
    );

    // Removing it drops the type that needed it, and the finding.
    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "browser_access_tokens": null })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.body);
    assert_eq!(
        removed.body["browser_access_tokens"],
        serde_json::Value::Null
    );
    assert_eq!(removed.body["response_types"], serde_json::json!(["code"]));
    assert_eq!(findings().await.body["items"], serde_json::json!([]));

    // Globex's posture never names Acme's client.
    let again = world
        .as_administrator(Method::POST, &path, Some(marked))
        .await;
    assert_eq!(again.status, StatusCode::CREATED);
    let globex = world.globex.clone();
    let (_, globex_administrator) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture/findings",
            Some(&format!("Bearer {globex_administrator}")),
            None,
        )
        .await;
    assert_eq!(theirs.status, StatusCode::OK, "{}", theirs.body);
    assert_eq!(
        of_check(&theirs.body, "client_marked_for_browser_access_tokens"),
        serde_json::json!([])
    );
}

/// The findings of one check, from an answer of `GET /posture/findings`.
fn of_check(body: &serde_json::Value, check: &str) -> serde_json::Value {
    serde_json::Value::Array(
        body["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|finding| finding["check"] == check)
            .cloned()
            .collect(),
    )
}

#[tokio::test]
async fn the_posture_names_every_administrator_without_a_security_key_or_a_passkey() {
    let world = world().await;
    let acme = world.acme.clone();
    let check = "administrator_without_phishing_resistant_factor";
    let findings = || async {
        let reply = world
            .as_administrator(Method::GET, "/posture/findings", None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        of_check(&reply.body, check)
    };
    // The administrator of this world has no key.
    let found = findings().await;
    let found = found.as_array().expect("findings");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["severity"], "high");
    assert_eq!(found[0]["object"]["type"], "user");
    assert_eq!(found[0]["object"]["id"], world.administrator.to_string());
    assert_eq!(
        found[0]["detail"]["roles"],
        serde_json::json!(["tenant_administrator"])
    );
    assert_eq!(found[0]["set_by"], serde_json::Value::Null);
    assert!(found[0]["since"].is_string());

    // An auditor counts, a person without a role does not, and a
    // suspended administrator cannot sign in.
    world.clock.advance(time::Duration::minutes(1));
    let (auditor, _) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    world.person(&acme, "ana@example.com", &[]).await;
    let (gone, _) = world
        .person(&acme, "gone@example.com", &[Role::TenantAdministrator])
        .await;
    let suspended = world
        .as_administrator(
            Method::POST,
            &format!("/users/{gone}:suspend"),
            Some(serde_json::json!({ "reason": "left" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);
    let named: Vec<String> = findings()
        .await
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["object"]["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(
        named,
        [world.administrator.to_string(), auditor.to_string()],
        "oldest first"
    );
    assert_eq!(findings().await[1]["object"]["name"], "auditor@example.com");

    // A key takes the finding away.
    world.give_key(auditor).await;
    let named: Vec<String> = findings()
        .await
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["object"]["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(named, [world.administrator.to_string()]);

    // Another tenant's administrators are its own.
    let globex = world.globex.clone();
    let (theirs, globex_administrator) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let reply = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture/findings",
            Some(&format!("Bearer {globex_administrator}")),
            None,
        )
        .await;
    let ids: Vec<String> = of_check(&reply.body, check)
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["object"]["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(ids, [theirs.to_string()]);
}

#[tokio::test]
async fn the_administrator_session_policy_is_read_and_replaced() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/administrator-sessions", None)
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(
        read.body,
        serde_json::json!({ "idle_minutes": 15, "phishing_resistant_required": false })
    );
    let replaced = world
        .replace(
            "/administrator-sessions",
            Some(serde_json::json!({ "idle_minutes": 10, "phishing_resistant_required": true })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body,
        serde_json::json!({ "idle_minutes": 10, "phishing_resistant_required": true })
    );
    for minutes in [4, 16] {
        let refused = world
            .replace(
                "/administrator-sessions",
                Some(serde_json::json!({
                    "idle_minutes": minutes, "phishing_resistant_required": false
                })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{minutes}"
        );
        assert_eq!(refused.code(), "tenant.settings_invalid");
    }
    let partial = world
        .replace(
            "/administrator-sessions",
            Some(serde_json::json!({ "idle_minutes": 10 })),
        )
        .await;
    assert_eq!(partial.code(), "request.body_invalid");

    let settings = world.tenants.get(&world.acme).await.expect("tenant");
    let policy = settings.snapshot().settings.administrator_sessions;
    assert_eq!(policy.idle_timeout_seconds, 600);
    assert!(policy.phishing_resistant_required);
    // Globex keeps its own.
    let globex = world.tenants.get(&world.globex).await.expect("tenant");
    assert_eq!(
        globex.snapshot().settings.administrator_sessions,
        hodor_tenant::api::AdministratorSessionPolicy::default()
    );
}

#[tokio::test]
async fn an_administrator_holds_a_client_to_fapi_1_0_advanced_and_it_must_keep_it() {
    let world = world().await;
    let application = new_application(&world, "Bank", true).await;
    let path = format!("/applications/{application}/clients");
    let held = || {
        let mut body = web_client();
        body["authentication_method"] = serde_json::json!("private_key_jwt");
        body["response_types"] = serde_json::json!(["code", "code id_token"]);
        body["require_pkce"] = serde_json::json!(false);
        body["tls_client_certificate_bound_access_tokens"] = serde_json::json!(true);
        body["id_token_signed_response_alg"] = serde_json::json!("PS256");
        body["security_profile"] = serde_json::json!("fapi1_advanced");
        body
    };

    // Each rule refuses the client that breaks it, and the detail names it.
    let breaking = |field: &str, value: serde_json::Value| {
        let mut body = held();
        body[field] = value;
        body
    };
    for (body, rule) in [
        (
            breaking(
                "authentication_method",
                serde_json::json!("client_secret_post"),
            ),
            "`private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`",
        ),
        (
            breaking("response_types", serde_json::json!(["code", "id_token"])),
            "`code id_token` or `code` only",
        ),
        (
            breaking(
                "tls_client_certificate_bound_access_tokens",
                serde_json::json!(false),
            ),
            "binds its tokens to its certificate",
        ),
        (
            breaking("id_token_signed_response_alg", serde_json::json!("EdDSA")),
            "`PS256` or `ES256`",
        ),
        (
            breaking(
                "authorization_signed_response_alg",
                serde_json::json!("RS256"),
            ),
            "`PS256` or `ES256`",
        ),
        (
            breaking("request_object_signing_alg", serde_json::json!("none")),
            "request objects",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{rule}");
        assert_eq!(
            refused.code(),
            "oauth.client_security_profile_unkept",
            "{rule}"
        );
        let detail = refused.body["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(rule), "{rule}: {detail}");
    }

    // Neither PKCE nor pushed requests are required of it.
    let created = world
        .as_administrator(Method::POST, &path, Some(held()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["security_profile"], "fapi1_advanced");
    assert_eq!(created.body["require_pushed_authorization_requests"], false);
    let client = created.body["id"].as_str().expect("id").to_owned();

    // A change that would break a rule is refused, and nothing changes.
    let unbound = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "tls_client_certificate_bound_access_tokens": false })),
        )
        .await;
    assert_eq!(unbound.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unbound.code(), "oauth.client_security_profile_unkept");
    let read = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(
        read.body["tls_client_certificate_bound_access_tokens"],
        true
    );
    assert_eq!(read.body["security_profile"], "fapi1_advanced");

    // Held to the FAPI 2.0 Security Profile instead, it would have to push.
    let moved = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "security_profile": "fapi2_security" })),
        )
        .await;
    assert_eq!(moved.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(moved.code(), "oauth.client_security_profile_unkept");
}

#[tokio::test]
async fn an_administrator_holds_a_client_to_the_fapi_2_0_security_profile_and_it_must_keep_it() {
    let world = world().await;
    let application = new_application(&world, "Bank", true).await;
    let path = format!("/applications/{application}/clients");
    let held = || {
        let mut body = web_client();
        body["authentication_method"] = serde_json::json!("private_key_jwt");
        body["require_pushed_authorization_requests"] = serde_json::json!(true);
        body["dpop_bound_access_tokens"] = serde_json::json!(true);
        body["id_token_signed_response_alg"] = serde_json::json!("PS256");
        body["security_profile"] = serde_json::json!("fapi2_security");
        body
    };

    // Each rule refuses the client that breaks it, and the detail names it.
    let breaking = |field: &str, value: serde_json::Value| {
        let mut body = held();
        body[field] = value;
        body
    };
    for (body, rule) in [
        (
            breaking(
                "authentication_method",
                serde_json::json!("client_secret_basic"),
            ),
            "`private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`",
        ),
        (
            breaking(
                "require_pushed_authorization_requests",
                serde_json::json!(false),
            ),
            "pushes its requests",
        ),
        (
            breaking("dpop_bound_access_tokens", serde_json::json!(false)),
            "binds its tokens",
        ),
        (
            breaking("id_token_signed_response_alg", serde_json::json!("RS256")),
            "`PS256`, `ES256` or `EdDSA`",
        ),
        (
            breaking(
                "authorization_signed_response_alg",
                serde_json::json!("RS256"),
            ),
            "`PS256`, `ES256` or `EdDSA`",
        ),
        (
            breaking(
                "introspection_signed_response_alg",
                serde_json::json!("RS256"),
            ),
            "`PS256`, `ES256` or `EdDSA`",
        ),
        (
            breaking("request_object_signing_alg", serde_json::json!("RS256")),
            "request objects",
        ),
        (
            breaking(
                "response_types",
                serde_json::json!(["code", "code id_token"]),
            ),
            "`code` only",
        ),
        (breaking("require_pkce", serde_json::json!(false)), "PKCE"),
    ] {
        let refused = world
            .as_administrator(Method::POST, &path, Some(body))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{rule}");
        assert_eq!(
            refused.code(),
            "oauth.client_security_profile_unkept",
            "{rule}"
        );
        let detail = refused.body["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(rule), "{rule}: {detail}");
    }
    let unknown = world
        .as_administrator(
            Method::POST,
            &path,
            Some(breaking("security_profile", serde_json::json!("fapi2"))),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unknown.code(), "oauth.client_security_profile_invalid");

    let created = world
        .as_administrator(Method::POST, &path, Some(held()))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["security_profile"], "fapi2_security");
    let client = created.body["id"].as_str().expect("id").to_owned();

    // A change that would break a rule is refused, and nothing changes.
    let unbound = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({ "dpop_bound_access_tokens": false })),
        )
        .await;
    assert_eq!(unbound.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unbound.code(), "oauth.client_security_profile_unkept");
    let marked = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "dpop_bound_access_tokens": false,
                "browser_access_tokens": { "scopes": [] }
            })),
        )
        .await;
    assert_eq!(marked.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(marked.code(), "oauth.client_security_profile_unkept");
    let read = world
        .as_administrator(Method::GET, &format!("/clients/{client}"), None)
        .await;
    assert_eq!(read.body["dpop_bound_access_tokens"], true);

    // Released from the profile, the same change is accepted.
    let released = world
        .as_administrator(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(serde_json::json!({
                "security_profile": null,
                "dpop_bound_access_tokens": false
            })),
        )
        .await;
    assert_eq!(released.status, StatusCode::OK, "{}", released.body);
    assert_eq!(released.body["security_profile"], serde_json::Value::Null);
}

#[tokio::test]
async fn an_administrator_holds_a_client_to_fapi_2_0_message_signing() {
    let world = world().await;
    let application = new_application(&world, "Bank", true).await;
    let path = format!("/applications/{application}/clients");
    let held = |profile: &str| {
        let mut body = web_client();
        body["authentication_method"] = serde_json::json!("private_key_jwt");
        body["require_pushed_authorization_requests"] = serde_json::json!(true);
        body["dpop_bound_access_tokens"] = serde_json::json!(true);
        body["id_token_signed_response_alg"] = serde_json::json!("PS256");
        body["authorization_signed_response_alg"] = serde_json::json!("EdDSA");
        body["security_profile"] = serde_json::json!(profile);
        body
    };

    // Every rule of the Security Profile holds, named as that profile's.
    let mut unbound = held("fapi2_message_signing");
    unbound["dpop_bound_access_tokens"] = serde_json::json!(false);
    let refused = world
        .as_administrator(Method::POST, &path, Some(unbound))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "oauth.client_security_profile_unkept");
    assert!(
        refused.body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("binds its tokens"),
        "{}",
        refused.body
    );
    let mut answered_with_rs256 = held("fapi2_message_signing");
    answered_with_rs256["authorization_signed_response_alg"] = serde_json::json!("RS256");
    let refused = world
        .as_administrator(Method::POST, &path, Some(answered_with_rs256))
        .await;
    assert_eq!(refused.code(), "oauth.client_security_profile_unkept");

    // JARM signed with `EdDSA` is one of the profile's algorithms.
    let created = world
        .as_administrator(Method::POST, &path, Some(held("fapi2_message_signing")))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    assert_eq!(created.body["security_profile"], "fapi2_message_signing");

    // A client of the Security Profile moves to Message Signing and back
    // without changing anything else.
    let moved = world
        .as_administrator(Method::POST, &path, Some(held("fapi2_security")))
        .await;
    assert_eq!(moved.status, StatusCode::CREATED, "{}", moved.body);
    let client = moved.body["id"].as_str().expect("id").to_owned();
    for profile in ["fapi2_message_signing", "fapi2_security"] {
        let changed = world
            .as_administrator(
                Method::PATCH,
                &format!("/clients/{client}"),
                Some(serde_json::json!({ "security_profile": profile })),
            )
            .await;
        assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
        assert_eq!(changed.body["security_profile"], profile);
    }
}

// The conventions of the interface: versions of a resource and repeating
// a request safely. See `docs/api/admin-conventions.md`.

fn tag(reply: &Reply) -> String {
    reply
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("no ETag: {} {}", reply.status, reply.body))
        .to_owned()
}

/// A client of a new application of Acme, and the path of its read.
async fn a_client(world: &World) -> String {
    let application = new_application(world, "Shop", false).await;
    let created = world
        .as_administrator(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(web_client()),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    format!("/clients/{}", created.body["id"].as_str().expect("id"))
}

#[test]
fn the_tables_say_what_every_change_takes_and_the_document_says_the_same() {
    use hodor_protocol_http::{ADMIN_CHANGES_WITHOUT_A_READ, ADMIN_CONDITIONAL_CHANGES, IfMatch};
    let operations: BTreeSet<(&str, &str)> = ADMIN_OPERATIONS
        .iter()
        .map(|(method, path, _)| (*method, *path))
        .collect();
    let conditional: BTreeSet<(&str, &str)> = ADMIN_CONDITIONAL_CHANGES
        .iter()
        .map(|(method, path, _, _)| (*method, *path))
        .collect();
    let without: BTreeSet<(&str, &str)> = ADMIN_CHANGES_WITHOUT_A_READ
        .iter()
        .map(|(method, path, _)| (*method, *path))
        .collect();
    let changes: BTreeSet<(&str, &str)> = operations
        .iter()
        .filter(|(method, _)| *method != "GET")
        .copied()
        .collect();
    assert!(
        conditional.is_disjoint(&without),
        "a change is in both tables"
    );
    let listed: BTreeSet<(&str, &str)> = conditional.union(&without).copied().collect();
    assert_eq!(listed, changes, "every change is in exactly one table");
    assert_eq!(conditional.len(), ADMIN_CONDITIONAL_CHANGES.len());
    for (_, change, read, _) in ADMIN_CONDITIONAL_CHANGES {
        assert!(
            operations.contains(&("GET", *read)),
            "{change} reads {read}, not routed"
        );
    }

    let document: serde_json::Value = serde_json::from_str(ADMIN_OPENAPI).expect("valid JSON");
    let parameter = |operation: &serde_json::Value, name: &str| {
        operation["parameters"]
            .as_array()
            .is_some_and(|parameters| {
                parameters
                    .iter()
                    .any(|p| p["$ref"] == format!("#/components/parameters/{name}"))
            })
    };
    let reads: BTreeSet<&str> = ADMIN_CONDITIONAL_CHANGES
        .iter()
        .map(|(_, _, read, _)| *read)
        .collect();
    for read in &reads {
        let operation = &document["paths"][read]["get"];
        assert!(parameter(operation, "IfNoneMatch"), "GET {read}");
        assert!(operation["responses"]["304"].is_object(), "GET {read}");
        assert!(
            operation["responses"]["200"]["headers"]["ETag"].is_object(),
            "GET {read}"
        );
    }
    for (method, change, _, if_match) in ADMIN_CONDITIONAL_CHANGES {
        let operation = &document["paths"][change][method.to_lowercase()];
        let label = format!("{method} {change}");
        let required = *if_match == IfMatch::Required;
        assert!(
            parameter(
                operation,
                if required {
                    "IfMatchRequired"
                } else {
                    "IfMatch"
                }
            ),
            "{label}"
        );
        assert!(operation["responses"]["412"].is_object(), "{label}");
        assert_eq!(
            operation["responses"]["428"].is_object(),
            required,
            "{label}"
        );
    }
    for (path, methods) in document["paths"].as_object().expect("paths") {
        let Some(operation) = methods.get("post") else {
            continue;
        };
        assert!(parameter(operation, "IdempotencyKey"), "POST {path}");
        for status in ["409", "422"] {
            assert!(
                operation["responses"][status].is_object(),
                "POST {path} {status}"
            );
        }
        for (method, _) in methods.as_object().expect("operations") {
            if method != "post" {
                assert!(
                    !parameter(&methods[method], "IdempotencyKey"),
                    "{method} {path} takes no key"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_change_with_a_stale_tag_changes_nothing() {
    let world = world().await;
    let client = a_client(&world).await;

    let read = world.as_administrator(Method::GET, &client, None).await;
    assert_eq!(read.status, StatusCode::OK);
    let first = tag(&read);
    let again = world.as_administrator(Method::GET, &client, None).await;
    assert_eq!(tag(&again), first, "the same version has the same tag");

    let changed = world
        .as_administrator_with(
            Method::PATCH,
            &client,
            &[("if-match", &first)],
            Some(serde_json::json!({ "name": "Shop on the web" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let second = tag(&changed);
    assert_ne!(second, first);

    // Another administrator, who read the first version, is refused.
    let stale = world
        .as_administrator_with(
            Method::PATCH,
            &client,
            &[("if-match", &first)],
            Some(serde_json::json!({ "name": "Shop, overwritten" })),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale.code(), "request.precondition_failed");
    assert_eq!(tag(&stale), second, "the refusal names the current version");
    for action in [":disable", "/secrets"] {
        let refused = world
            .as_administrator_with(
                Method::POST,
                &format!("{client}{action}"),
                &[("if-match", &first)],
                Some(serde_json::json!({})),
            )
            .await;
        assert_eq!(refused.status, StatusCode::PRECONDITION_FAILED, "{action}");
    }
    let now = world.as_administrator(Method::GET, &client, None).await;
    assert_eq!(now.body["name"], "Shop on the web");
    assert_eq!(now.body["status"], "enabled");
    assert_eq!(now.body["secrets"].as_array().map(Vec::len), Some(1));
    assert_eq!(tag(&now), second);

    // A read that names the version it holds is answered without a body.
    let unchanged = world
        .as_administrator_with(Method::GET, &client, &[("if-none-match", &second)], None)
        .await;
    assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED);
    assert_eq!(tag(&unchanged), second);
    let changed_since = world
        .as_administrator_with(Method::GET, &client, &[("if-none-match", &first)], None)
        .await;
    assert_eq!(changed_since.status, StatusCode::OK);

    // `*` matches any version; a change without If-Match is still made.
    let any = world
        .as_administrator_with(
            Method::POST,
            &format!("{client}:disable"),
            &[("if-match", "*")],
            None,
        )
        .await;
    assert_eq!(any.status, StatusCode::OK, "{}", any.body);
    let blind = world
        .as_administrator(Method::POST, &format!("{client}:enable"), None)
        .await;
    assert_eq!(blind.status, StatusCode::OK);
    assert_ne!(tag(&blind), tag(&any));
    assert_eq!(world.resource_locks.held(), 0, "every lock was given back");
}

#[tokio::test]
async fn two_changes_sent_at_once_with_one_tag_are_not_both_made() {
    let world = world().await;
    let client = a_client(&world).await;
    let read = world.as_administrator(Method::GET, &client, None).await;
    let first = tag(&read);
    let precondition = [("if-match", first.as_str())];
    let (one, other) = tokio::join!(
        world.as_administrator_with(
            Method::PATCH,
            &client,
            &precondition,
            Some(serde_json::json!({ "name": "One" })),
        ),
        world.as_administrator_with(
            Method::PATCH,
            &client,
            &precondition,
            Some(serde_json::json!({ "name": "Other" })),
        ),
    );
    let mut statuses = [one.status, other.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);
    let made = if one.status == StatusCode::OK {
        "One"
    } else {
        "Other"
    };
    let now = world.as_administrator(Method::GET, &client, None).await;
    assert_eq!(now.body["name"], made);
}

#[tokio::test(start_paused = true)]
async fn a_change_waits_for_another_of_the_same_resource_then_gives_up() {
    use hodor_kernel::UnitOfWorkFactory as _;
    use hodor_tenant::api::{LockHolderId, ResourceLocks as _};
    let world = world().await;
    let client = a_client(&world).await;
    // Another server holds the lock of the client and does not finish.
    let mut uow = world.units_of_work.begin(&world.acme).await.expect("begin");
    let taken = world
        .resource_locks
        .take(
            uow.as_mut(),
            &client,
            LockHolderId::generate(),
            Timestamp::UNIX_EPOCH,
            Timestamp::UNIX_EPOCH + Duration::seconds(30),
        )
        .await
        .expect("take");
    uow.commit().await.expect("commit");
    assert!(taken);
    let refused = world
        .as_administrator(
            Method::PATCH,
            &client,
            Some(serde_json::json!({ "name": "Waited" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.code(), "request.change_in_progress");
    let now = world.as_administrator(Method::GET, &client, None).await;
    assert_eq!(now.body["name"], web_client()["name"]);
}

#[tokio::test]
async fn the_documents_replaced_whole_require_if_match() {
    let world = world().await;
    for path in [
        "/assurance-levels",
        "/request-limits",
        "/client-registration",
    ] {
        let before = world.as_administrator(Method::GET, path, None).await;
        let body = if path == "/client-registration" {
            serde_json::json!({ "enabled": false })
        } else {
            before.body.clone()
        };
        let refused = world
            .as_administrator(Method::PUT, path, Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::PRECONDITION_REQUIRED, "{path}");
        assert_eq!(refused.code(), "request.precondition_required", "{path}");
        let stale = world
            .as_administrator_with(
                Method::PUT,
                path,
                &[("if-match", "\"stale\"")],
                Some(body.clone()),
            )
            .await;
        assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED, "{path}");
        let after = world.as_administrator(Method::GET, path, None).await;
        assert_eq!(tag(&after), tag(&before), "{path} did not change");
        let replaced = world
            .as_administrator_with(
                Method::PUT,
                path,
                &[("if-match", &tag(&before))],
                Some(body),
            )
            .await;
        assert!(replaced.status.is_success(), "{path}: {}", replaced.body);
    }
}

#[tokio::test]
async fn a_creation_repeated_with_one_key_answers_the_first_and_makes_one() {
    let world = world().await;
    let count = |reply: &Reply| reply.body["items"].as_array().map_or(0, Vec::len);
    let before = count(&world.as_administrator(Method::GET, "/users", None).await);
    let ana = serde_json::json!({ "email": "ana@example.com" });
    let key = [("idempotency-key", "6f1c2d4e-9a87-4b1e-8f2a-3c9d0e5b7a10")];

    let first = world
        .as_administrator_with(Method::POST, "/users", &key, Some(ana.clone()))
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    assert!(first.headers.get("idempotent-replayed").is_none());
    let repeat = world
        .as_administrator_with(Method::POST, "/users", &key, Some(ana.clone()))
        .await;
    assert_eq!(repeat.status, StatusCode::CREATED);
    assert_eq!(repeat.body, first.body, "the first answer");
    assert_eq!(
        repeat
            .headers
            .get("idempotent-replayed")
            .map(|v| v.as_bytes()),
        Some(b"true".as_slice())
    );
    assert_eq!(
        count(&world.as_administrator(Method::GET, "/users", None).await),
        before + 1,
        "one user was made"
    );
    assert_eq!(world.idempotency_keys.len(), 1, "one key is kept");

    // The same key for another request is refused, and makes nothing.
    let reused = world
        .as_administrator_with(
            Method::POST,
            "/users",
            &key,
            Some(serde_json::json!({ "email": "bia@example.com" })),
        )
        .await;
    assert_eq!(reused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(reused.code(), "request.idempotency_key_reused");
    for bad in ["", "has space", "é"] {
        let refused = world
            .as_administrator_with(
                Method::POST,
                "/users",
                &[("idempotency-key", bad)],
                Some(ana.clone()),
            )
            .await;
        assert_eq!(refused.code(), "request.idempotency_key_invalid", "{bad:?}");
    }

    // A creation that failed made nothing and keeps nothing: the same key
    // tries again.
    let taken = [("idempotency-key", "second")];
    let failed = world
        .as_administrator_with(Method::POST, "/users", &taken, Some(ana.clone()))
        .await;
    assert_eq!(failed.status, StatusCode::CONFLICT);
    let failed_again = world
        .as_administrator_with(Method::POST, "/users", &taken, Some(ana.clone()))
        .await;
    assert_eq!(failed_again.code(), "identity.identifier_taken");

    // A day later the key is forgotten.
    world.clock.advance(Duration::hours(24));
    let token = world
        .token_for(&world.acme, world.administrator, Duration::hours(1))
        .await;
    let later = world
        .send_with(
            Method::POST,
            "/tenants/acme/api/v1/administration/users",
            &token,
            &key,
            ana,
        )
        .await;
    assert_eq!(later.code(), "identity.identifier_taken", "a new request");
}

#[tokio::test]
async fn a_key_belongs_to_its_caller_and_tenant_and_a_secret_is_shown_again_only_to_them() {
    let world = world().await;
    let application = new_application(&world, "Shop", false).await;
    let path = format!("/applications/{application}/clients");
    let key = [("idempotency-key", "client-1")];
    let first = world
        .as_administrator_with(Method::POST, &path, &key, Some(web_client()))
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    let secret = first.body["client_secret"]
        .as_str()
        .expect("secret shown once");
    let repeat = world
        .as_administrator_with(Method::POST, &path, &key, Some(web_client()))
        .await;
    assert_eq!(
        repeat.body["client_secret"], secret,
        "the first answer, its secret too"
    );
    let clients = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(clients.body["items"].as_array().map(Vec::len), Some(1));

    // Another administrator of Acme with the same key makes their own.
    let (_, other) = world
        .person(
            &world.acme,
            "second@example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send_with(
            Method::POST,
            &format!("/tenants/acme/api/v1/administration{path}"),
            &other,
            &key,
            web_client(),
        )
        .await;
    assert_eq!(theirs.status, StatusCode::CREATED);
    assert!(theirs.headers.get("idempotent-replayed").is_none());
    assert_ne!(theirs.body["client_secret"], secret);

    // Globex's administrator with the same key creates a user of Globex.
    let (_, globex) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let users = [("idempotency-key", "same")];
    let acme_user = world
        .as_administrator_with(
            Method::POST,
            "/users",
            &users,
            Some(serde_json::json!({ "email": "x@example.com" })),
        )
        .await;
    let globex_user = world
        .send_with(
            Method::POST,
            "/tenants/globex/api/v1/administration/users",
            &globex,
            &users,
            serde_json::json!({ "email": "x@example.com" }),
        )
        .await;
    assert_eq!(globex_user.status, StatusCode::CREATED);
    assert!(globex_user.headers.get("idempotent-replayed").is_none());
    assert_ne!(globex_user.body["id"], acme_user.body["id"]);
}

#[tokio::test]
async fn every_operation_is_tried_with_and_without_the_headers() {
    let world = world().await;
    let headers = [
        ("if-match", "\"stale\""),
        ("if-none-match", "\"stale\""),
        ("idempotency-key", "every-operation"),
    ];
    for operation in documented_operations() {
        let label = format!("{} {}", operation.method, operation.template);
        // Without a token, the headers change nothing: refused first.
        let mut request = Request::builder()
            .method(operation.method.clone())
            .uri(operation.path())
            .header(header::HOST, "auth.example");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let reply = world
            .router
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{label}");

        // With the administrator's token, the operation answers with them
        // and without them; on things that do not exist, a stale tag is
        // never what is answered.
        for with in [true, false] {
            let sent: &[(&str, &str)] = if with { &headers } else { &[] };
            let reply = world
                .as_administrator_with(
                    operation.method.clone(),
                    &operation
                        .path()
                        .replace("/tenants/acme/api/v1/administration", ""),
                    sent,
                    Some(serde_json::json!({ "email": "new@example.com", "reason": "test" })),
                )
                .await;
            let label = format!(
                "{label} with headers {with}: {} {}",
                reply.status, reply.body
            );
            assert!(!reply.status.is_server_error(), "{label}");
            assert_ne!(reply.status, StatusCode::FORBIDDEN, "{label}");
            // Publishing checks the tag of the flow itself, which exists
            // even when the version in the path does not.
            let exists = !operation.template.contains('{')
                || operation.template == "/flow/versions/{number}:publish"
                || operation.template.starts_with("/keys/")
                || operation.template.starts_with("/message-templates/");
            if !exists {
                assert_ne!(reply.status, StatusCode::PRECONDITION_FAILED, "{label}");
            }
        }
    }

    // The tenant's settings exist: their reads answer a tag, and a stale
    // one refuses each of their changes. A tenant has no sender until it
    // sets one.
    for (method, change, read, _) in hodor_protocol_http::ADMIN_CONDITIONAL_CHANGES {
        if change.contains('{') || *method != "PUT" || *change == "/message-sender" {
            continue;
        }
        let before = world.as_administrator(Method::GET, read, None).await;
        let refused = world
            .as_administrator_with(
                Method::PUT,
                change,
                &[("if-match", "\"stale\"")],
                Some(before.body.clone()),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::PRECONDITION_FAILED,
            "PUT {change}"
        );
        let unchanged = world
            .as_administrator_with(Method::GET, read, &[("if-none-match", &tag(&before))], None)
            .await;
        assert_eq!(unchanged.status, StatusCode::NOT_MODIFIED, "GET {read}");
    }
    assert_eq!(world.resource_locks.held(), 0, "every lock was given back");
}

// The lists, read with one grammar: filters, a search, an order and a
// cursor of that order. See `docs/api/admin-conventions.md`, "Lists".

fn listed(reply: &Reply, field: &str) -> Vec<String> {
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| match &item[field] {
            serde_json::Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .collect()
}

/// Every page of a list, following its cursors, by one field of its items.
async fn every_page(world: &World, path: &str, field: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut address = path.to_owned();
    loop {
        let reply = world.as_administrator(Method::GET, &address, None).await;
        found.extend(listed(&reply, field));
        let Some(cursor) = reply.body["next_cursor"].as_str() else {
            return found;
        };
        address = format!("{path}&cursor={cursor}");
    }
}

#[test]
fn the_document_gives_each_list_the_parameters_its_shape_takes() {
    use hodor_kernel::list::FieldKind;
    use hodor_protocol_http::ADMIN_LISTS;
    let document: serde_json::Value = serde_json::from_str(ADMIN_OPENAPI).expect("valid JSON");
    assert_eq!(ADMIN_LISTS.len(), 9);
    for (path, shape) in ADMIN_LISTS {
        assert!(
            ADMIN_OPERATIONS
                .iter()
                .any(|(method, operation, _)| *method == "GET" && operation == path),
            "{path} is an operation"
        );
        let parameters = document["paths"][path]["get"]["parameters"]
            .as_array()
            .expect(path);
        let named = |name: &str| parameters.iter().find(|p| p["name"] == name);
        let filters: BTreeSet<String> = parameters
            .iter()
            .filter_map(|p| p["name"].as_str())
            .filter(|name| name.starts_with("filter["))
            .map(str::to_owned)
            .collect();
        let expected: BTreeSet<String> = shape
            .filters()
            .map(|field| format!("filter[{}]", field.name))
            .collect();
        assert_eq!(filters, expected, "{path}");
        for field in shape.filters() {
            let schema = &named(&format!("filter[{}]", field.name)).expect("filter")["schema"];
            match field.kind {
                FieldKind::Choice(words) => assert_eq!(
                    schema["enum"],
                    serde_json::json!(words),
                    "{path} {}",
                    field.name
                ),
                FieldKind::Boolean => assert_eq!(schema["type"], "boolean", "{path}"),
                FieldKind::Text => assert_eq!(schema["type"], "string", "{path}"),
                FieldKind::Time => panic!("{path}: a moment is not a filter"),
            }
        }
        let sorts: BTreeSet<String> = named("sort").expect("sort")["schema"]["enum"]
            .as_array()
            .expect("orders")
            .iter()
            .filter_map(|order| order.as_str().map(str::to_owned))
            .collect();
        let expected: BTreeSet<String> = shape
            .sorts()
            .flat_map(|field| [field.name.to_owned(), format!("-{}", field.name)])
            .collect();
        assert_eq!(sorts, expected, "{path}");
        assert!(named("search").is_some(), "{path}");
        for component in ["ListLimit", "ListCursor"] {
            assert!(
                parameters
                    .iter()
                    .any(|p| p["$ref"] == format!("#/components/parameters/{component}")),
                "{path} {component}"
            );
        }
        let answers = &document["paths"][path]["get"]["responses"];
        assert!(answers["422"].is_object(), "{path}");
        assert!(
            answers["200"]["content"]["application/json"]["schema"]["properties"]["next_cursor"]
                .is_object(),
            "{path}"
        );
    }
}

#[tokio::test]
async fn users_are_filtered_searched_and_sorted_a_page_at_a_time() {
    let world = world().await;
    for (email, name) in [
        ("ana@example.com", "Ana"),
        ("anabela@example.com", "anabela"),
        ("bia@example.com", "Bia"),
        ("caio@example.com", "Caio"),
    ] {
        let created = world
            .as_administrator(
                Method::POST,
                "/users",
                Some(serde_json::json!({ "email": email, "display_name": name })),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    let bia = world
        .as_administrator(Method::GET, "/users?filter[email]=BIA@Example.com", None)
        .await;
    assert_eq!(
        listed(&bia, "display_name"),
        ["Bia"],
        "an address without regard to case"
    );
    let id = bia.body["items"][0]["id"].as_str().expect("id").to_owned();
    let suspended = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:suspend"),
            Some(serde_json::json!({ "reason": "left" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);

    let found = |query: &'static str| {
        let world = &world;
        async move {
            listed(
                &world
                    .as_administrator(Method::GET, &format!("/users?{query}"), None)
                    .await,
                "display_name",
            )
        }
    };
    assert_eq!(found("filter[status]=suspended").await, ["Bia"]);
    assert_eq!(
        found("search=AN&sort=display_name").await,
        ["Ana", "anabela"]
    );
    assert_eq!(
        found("search=anab").await,
        ["anabela"],
        "the start of a name"
    );
    assert_eq!(
        found("search=bela").await,
        Vec::<String>::new(),
        "not its middle"
    );
    assert_eq!(
        found("search=caio%40").await,
        ["Caio"],
        "the start of an address"
    );
    assert_eq!(
        found("search=a&filter[status]=active&filter[kind]=human&sort=-display_name").await,
        ["anabela", "Ana"]
    );
    assert_eq!(
        found("search=%25").await,
        Vec::<String>::new(),
        "% is itself"
    );

    // Both orders, a page at a time, each page after the last.
    let ascending = every_page(&world, "/users?search=&sort=display_name&limit=2", "id").await;
    let descending = every_page(&world, "/users?sort=-display_name&limit=3", "id").await;
    let mut reversed = descending.clone();
    reversed.reverse();
    assert_eq!(ascending, reversed);
    assert_eq!(ascending.len(), BTreeSet::from_iter(ascending.iter()).len());
    let by_time = every_page(&world, "/users?limit=1", "id").await;
    assert_eq!(by_time.len(), ascending.len());

    // A cursor of one order is refused in another.
    let first = world
        .as_administrator(Method::GET, "/users?sort=display_name&limit=1", None)
        .await;
    let cursor = first.body["next_cursor"].as_str().expect("more");
    let other = world
        .as_administrator(
            Method::GET,
            &format!("/users?sort=-display_name&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(other.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(other.code(), "request.cursor_invalid");
    for bad in [
        "filter[nickname]=x",
        "filter[status]=gone",
        "filter[status]=active&filter[status]=suspended",
        "sort=email",
        "limit=201",
    ] {
        let refused = world
            .as_administrator(Method::GET, &format!("/users?{bad}"), None)
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert_eq!(refused.code(), "request.query_invalid", "{bad}");
    }
    let refused = world
        .as_administrator(Method::GET, "/users?sort=email", None)
        .await;
    assert!(
        refused.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("created_at, updated_at, display_name")),
        "{}",
        refused.body
    );
}

#[tokio::test]
async fn every_list_takes_its_filters_its_search_and_its_orders() {
    use hodor_kernel::list::FieldKind;
    use hodor_protocol_http::ADMIN_LISTS;
    let world = world().await;
    let application = new_application(&world, "Shop", false).await;
    for (path, shape) in ADMIN_LISTS {
        let path = path.replace("{application_id}", &application);
        for field in shape.sorts() {
            for order in [field.name.to_owned(), format!("-{}", field.name)] {
                let reply = world
                    .as_administrator(Method::GET, &format!("{path}?sort={order}&limit=1"), None)
                    .await;
                assert_eq!(
                    reply.status,
                    StatusCode::OK,
                    "{path} {order}: {}",
                    reply.body
                );
            }
        }
        for field in shape.filters() {
            let value = match field.kind {
                FieldKind::Choice(words) => words[0].to_owned(),
                FieldKind::Boolean => "true".to_owned(),
                _ => "someone".to_owned(),
            };
            let reply = world
                .as_administrator(
                    Method::GET,
                    &format!("{path}?filter[{}]={value}&search=x", field.name),
                    None,
                )
                .await;
            assert_eq!(
                reply.status,
                StatusCode::OK,
                "{path} {}: {}",
                field.name,
                reply.body
            );
        }
        let refused = world
            .as_administrator(Method::GET, &format!("{path}?filter[nothing]=1"), None)
            .await;
        assert_eq!(refused.code(), "request.query_invalid", "{path}");
        let refused = world
            .as_administrator(Method::GET, &format!("{path}?cursor=not-a-cursor"), None)
            .await;
        assert_eq!(refused.code(), "request.cursor_invalid", "{path}");
    }
}

#[tokio::test]
async fn applications_clients_and_providers_are_read_a_page_at_a_time() {
    let world = world().await;
    for (name, first_party) in [("Shop", false), ("Billing", true), ("shipping", false)] {
        new_application(&world, name, first_party).await;
    }
    let found = |query: String| {
        let world = &world;
        async move {
            listed(
                &world.as_administrator(Method::GET, &query, None).await,
                "name",
            )
        }
    };
    assert_eq!(
        found("/applications?search=sh&sort=name".into()).await,
        ["shipping", "Shop"]
    );
    assert_eq!(
        found("/applications?filter[first_party]=true".into()).await,
        ["Billing"]
    );
    assert_eq!(
        every_page(&world, "/applications?sort=-name&limit=1", "name").await,
        ["Shop", "shipping", "Billing"]
    );

    let application = new_application(&world, "Partners", false).await;
    let path = format!("/applications/{application}/clients");
    for (name, public) in [("Web", false), ("Mobile", true), ("Widget", true)] {
        let mut client = web_client();
        client["name"] = serde_json::json!(name);
        if public {
            client["type"] = serde_json::json!("public");
            client["authentication_method"] = serde_json::json!("none");
        }
        let created = world
            .as_administrator(Method::POST, &path, Some(client))
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    assert_eq!(
        found(format!("{path}?filter[type]=public&sort=name")).await,
        ["Mobile", "Widget"]
    );
    assert_eq!(
        found(format!("{path}?search=w&sort=-name")).await,
        ["Widget", "Web"]
    );
    assert_eq!(
        every_page(&world, &format!("{path}?limit=2"), "name")
            .await
            .len(),
        3
    );
    let elsewhere = world
        .as_administrator(
            Method::GET,
            &format!("/applications/{}/clients", UserId::generate()),
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);

    for (alias, name) in [
        ("google", "Google"),
        ("github-work", "Work"),
        ("okta", "Gate"),
    ] {
        let mut provider = new_provider(alias);
        provider["display_name"] = serde_json::json!(name);
        let created = world
            .as_administrator(Method::POST, "/identity-providers", Some(provider))
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    let providers = |query: &'static str| {
        let world = &world;
        async move {
            listed(
                &world
                    .as_administrator(Method::GET, &format!("/identity-providers?{query}"), None)
                    .await,
                "alias",
            )
        }
    };
    assert_eq!(
        providers("search=g&sort=alias").await,
        ["github-work", "google", "okta"],
        "an alias, or a display name: Gate"
    );
    assert_eq!(providers("search=gat").await, ["okta"], "the display name");
    assert_eq!(
        providers("sort=-display_name&limit=1").await,
        ["github-work"],
        "Work, then Google, then Gate"
    );
    assert_eq!(
        providers("filter[status]=disabled").await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn a_platform_administrator_deletes_a_tenant_from_the_system_tenant_only() {
    let world = world().await;
    let system = world.system.clone();
    let (platform_administrator, token) = world
        .person(
            &system,
            "root@platform.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let (_, auditor) = world
        .person(&system, "auditor@platform.example", &[Role::TenantAuditor])
        .await;
    let bearer = format!("Bearer {token}");
    let delete = |path: &str| format!("/tenants/system/api/v1/administration/tenants/{path}");

    // From Acme, even its administrator finds no such route.
    let reply = world
        .as_administrator(Method::DELETE, "/tenants/globex", None)
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "route.not_found");

    // An auditor of the system tenant may not delete.
    let reply = world
        .send(
            Method::DELETE,
            &delete("globex"),
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);

    for (path, status, code) in [
        ("initech", StatusCode::NOT_FOUND, "tenant.not_found"),
        (
            "system",
            StatusCode::CONFLICT,
            "tenant.system_tenant_protected",
        ),
        (
            "globex?grace_days=0",
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.deletion_grace_too_short",
        ),
        (
            "globex?grace_days=3651",
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.deletion_grace_too_long",
        ),
        (
            "globex?grace_days=soon",
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.query_invalid",
        ),
    ] {
        let reply = world
            .send(Method::DELETE, &delete(path), Some(&bearer), None)
            .await;
        assert_eq!(reply.status, status, "{path}");
        assert_eq!(reply.code(), code, "{path}");
    }

    let reply = world
        .send(
            Method::DELETE,
            &delete("globex?grace_days=2"),
            Some(&bearer),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::ACCEPTED);
    assert_eq!(
        reply.body["tenant_id"],
        world.globex.tenant_id().to_string()
    );
    assert_eq!(reply.body["slug"], "globex");
    assert_eq!(reply.body["status"], "pending_deletion");
    assert_eq!(reply.body["deletion_date"], "1970-01-03T00:00:00Z");
    let globex = world.tenants.get(&world.globex).await.expect("globex");
    assert_eq!(
        globex.snapshot().deletion_requested_by,
        Some(hodor_kernel::Actor::User(platform_administrator))
    );

    let reply = world
        .send(Method::DELETE, &delete("globex"), Some(&bearer), None)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.code(), "tenant.invalid_transition");

    // No report until the purge has finished; the auditor may ask.
    let reply = world
        .send(
            Method::GET,
            &delete("globex/purge-report"),
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "tenant.purge_report_not_found");
}

/// Creates a person of Acme with a session, and their own token of this
/// interface, and answers them with the session's token.
async fn signed_in_person(world: &World, email: &str) -> (UserId, String, SessionToken) {
    let acme = world.acme.clone();
    let (user, token) = world
        .person(&acme, email, &[Role::TenantAdministrator])
        .await;
    let session = world.start_session(user).await;
    (user, token, session)
}

#[tokio::test]
async fn removing_a_person_erases_them_and_ends_their_sessions_and_tokens() {
    let world = world().await;
    let (ana, ana_token, session) = signed_in_person(&world, "ana@example.com").await;

    let removed = world
        .as_administrator(Method::DELETE, &format!("/users/{ana}"), None)
        .await;

    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let read = world
        .as_administrator(Method::GET, &format!("/users/{ana}"), None)
        .await;
    assert_eq!(read.body["status"], "deleted");
    assert_eq!(read.body["identifiers"], serde_json::json!([]));
    assert!(
        world
            .sessions
            .find_by_token(&world.acme, session.expose())
            .await
            .expect("looked up")
            .is_none(),
        "the session ended"
    );
    let with_their_token = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/users",
            Some(&format!("Bearer {ana_token}")),
            None,
        )
        .await;
    assert_eq!(with_their_token.status, StatusCode::UNAUTHORIZED);
    // The address is free again.
    let again = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CREATED);
    // Removing again changes nothing.
    let twice = world
        .as_administrator(Method::DELETE, &format!("/users/{ana}"), None)
        .await;
    assert_eq!(twice.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_service_account_is_not_removed_as_a_person() {
    let world = world().await;
    let workload = world
        .identity
        .create(
            &world.acme,
            CreateUser {
                kind: UserKind::ServiceAccount,
                identifiers: Vec::new(),
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("workload")
        .id();

    let refused = world
        .as_administrator(Method::DELETE, &format!("/users/{workload}"), None)
        .await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "identity.workload_removal_refused");
}

#[tokio::test]
async fn suspending_ends_the_sessions_and_reactivating_lets_the_person_back() {
    let world = world().await;
    let (ana, _, session) = signed_in_person(&world, "ana@example.com").await;

    let suspended = world
        .as_administrator(
            Method::POST,
            &format!("/users/{ana}:suspend"),
            Some(serde_json::json!({ "reason": "on leave" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK);
    assert!(
        world
            .sessions
            .find_by_token(&world.acme, session.expose())
            .await
            .expect("looked up")
            .is_none(),
        "the session ended with the suspension"
    );

    let reactivated = world
        .as_administrator(Method::POST, &format!("/users/{ana}:reactivate"), None)
        .await;
    assert_eq!(reactivated.status, StatusCode::OK);
    assert_eq!(reactivated.body["status"], "active");
    assert_eq!(reactivated.body["status_reason"], serde_json::Value::Null);

    let again = world
        .as_administrator(Method::POST, &format!("/users/{ana}:reactivate"), None)
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "identity.invalid_transition");
    let unknown = world
        .as_administrator(Method::POST, &format!("/users/{ana}:promote"), None)
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_administrator_changes_a_persons_name_locale_and_username() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({
                "email": "ana@example.com", "display_name": "Ana", "locale": "pt-BR"
            })),
        )
        .await;
    let id = created.body["id"].as_str().expect("identifier").to_owned();
    world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "bia@example.com", "username": "bia" })),
        )
        .await;

    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/users/{id}"),
            Some(serde_json::json!({ "display_name": "Ana Souza", "username": "ana.souza" })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body["display_name"], "Ana Souza");
    assert_eq!(changed.body["locale"], "pt-BR");
    let values: Vec<&str> = changed.body["identifiers"]
        .as_array()
        .expect("identifiers")
        .iter()
        .filter_map(|identifier| identifier["value"].as_str())
        .collect();
    assert!(values.contains(&"ana.souza"), "{values:?}");
    assert!(changed.headers.get(header::ETAG).is_some());

    let removed = world
        .as_administrator(
            Method::PATCH,
            &format!("/users/{id}"),
            Some(serde_json::json!({ "locale": null, "username": null })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK);
    assert_eq!(removed.body["locale"], serde_json::Value::Null);
    assert_eq!(
        removed.body["identifiers"].as_array().map(Vec::len),
        Some(1)
    );

    let taken = world
        .as_administrator(
            Method::PATCH,
            &format!("/users/{id}"),
            Some(serde_json::json!({ "username": "Bia" })),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(taken.code(), "identity.identifier_taken");
    let invalid = world
        .as_administrator(
            Method::PATCH,
            &format!("/users/{id}"),
            Some(serde_json::json!({ "status": "active" })),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_administrator_sends_a_link_to_a_new_address_which_changes_nothing_until_followed() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let id = created.body["id"].as_str().expect("identifier").to_owned();
    world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "bia@example.com" })),
        )
        .await;

    let sent = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:change-email"),
            Some(serde_json::json!({ "email": "ana.souza@example.com" })),
        )
        .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED);
    assert_eq!(sent.body["email"], "ana.souza@example.com");
    assert_eq!(sent.body["expires_at"], "1970-01-02T00:00:00Z");
    let unchanged = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(unchanged.body["identifiers"][0]["value"], "ana@example.com");

    let message = world
        .messages
        .of_tenant(world.acme.tenant_id())
        .pop()
        .expect("a message");
    assert_eq!(message.snapshot().recipient, "ana.souza@example.com");
    let token = message.snapshot().variables["link"]
        .split_once("#token=")
        .expect("a token")
        .1
        .to_owned();
    world
        .accounts
        .confirm_email_change(&world.acme, &token, Caller::system())
        .await
        .expect("followed");
    let changed = world
        .as_administrator(Method::GET, &format!("/users/{id}"), None)
        .await;
    assert_eq!(
        changed.body["identifiers"][0]["value"],
        "ana.souza@example.com"
    );
    assert_eq!(changed.body["identifiers"][0]["verified"], true);

    let taken = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:change-email"),
            Some(serde_json::json!({ "email": "bia@example.com" })),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(taken.code(), "identity.identifier_taken");
    let malformed = world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:change-email"),
            Some(serde_json::json!({ "email": "not an address" })),
        )
        .await;
    assert_eq!(malformed.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(malformed.code(), "identity.email_invalid");
}

#[tokio::test]
async fn a_temporary_password_ends_the_sessions_and_must_be_replaced() {
    let world = world().await;
    let (ana, _, session) = signed_in_person(&world, "ana@example.com").await;

    let given = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{ana}/password"),
            Some(serde_json::json!({ "password": "plum orbit tundra seventy" })),
        )
        .await;

    assert_eq!(given.status, StatusCode::NO_CONTENT);
    assert!(
        world
            .sessions
            .find_by_token(&world.acme, session.expose())
            .await
            .expect("looked up")
            .is_none()
    );
    let check = world
        .credentials
        .verify_password(
            &world.acme,
            Some(ana),
            &hodor_kernel::Secret::from("plum orbit tundra seventy".to_owned()),
        )
        .await
        .expect("verified");
    assert_eq!(
        check,
        hodor_credential::api::PasswordCheck::Verified { must_change: true }
    );
    let message = world
        .messages
        .of_tenant(world.acme.tenant_id())
        .pop()
        .expect("a message");
    assert_eq!(
        message.snapshot().template,
        hodor_notification::api::Template::PasswordChanged
    );

    let short = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{ana}/password"),
            Some(serde_json::json!({ "password": "short" })),
        )
        .await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(short.code(), "credential.password_too_short");
}

#[tokio::test]
async fn another_tenants_administrator_cannot_manage_acmes_people() {
    let world = world().await;
    let (ana, _, session) = signed_in_person(&world, "ana@example.com").await;
    let globex = world.globex.clone();
    let (_, globex_token) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let as_globex = |method: Method, path: String, body: Option<serde_json::Value>| {
        let token = format!("Bearer {globex_token}");
        let world = &world;
        async move {
            world
                .send(
                    method,
                    &format!("/tenants/globex/api/v1/administration{path}"),
                    Some(&token),
                    body,
                )
                .await
        }
    };

    for (method, path, body) in [
        (Method::DELETE, format!("/users/{ana}"), None),
        (
            Method::PATCH,
            format!("/users/{ana}"),
            Some(serde_json::json!({ "display_name": "Mallory" })),
        ),
        (Method::POST, format!("/users/{ana}:reactivate"), None),
        (
            Method::POST,
            format!("/users/{ana}:change-email"),
            Some(serde_json::json!({ "email": "mallory@example.com" })),
        ),
        (
            Method::PUT,
            format!("/users/{ana}/password"),
            Some(serde_json::json!({ "password": "mallory knows this one" })),
        ),
    ] {
        let reply = as_globex(method.clone(), path.clone(), body).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert!(
        world
            .sessions
            .find_by_token(&world.acme, session.expose())
            .await
            .expect("looked up")
            .is_some(),
        "nothing of Acme's changed"
    );
    assert!(world.messages.of_tenant(world.acme.tenant_id()).is_empty());
}

#[tokio::test]
async fn the_four_policies_for_people_are_read_and_replaced() {
    let world = world().await;

    let password = world
        .as_administrator(Method::GET, "/password-policy", None)
        .await;
    assert_eq!(password.status, StatusCode::OK);
    assert_eq!(
        password.body,
        serde_json::json!({ "min_length": 12, "max_length": 128, "history_depth": 5 })
    );
    let replaced = world
        .replace(
            "/password-policy",
            Some(serde_json::json!({ "min_length": 15, "max_length": 128, "history_depth": 10 })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK);
    assert_eq!(replaced.body["min_length"], 15);
    let too_short = world
        .replace(
            "/password-policy",
            Some(serde_json::json!({ "min_length": 4, "max_length": 128, "history_depth": 10 })),
        )
        .await;
    assert_eq!(too_short.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(too_short.code(), "tenant.settings_invalid");

    let limit = serde_json::json!({"maximum":2,"when_reached":"refuse_new"});
    let updated = world.replace("/session-limit", Some(limit.clone())).await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.body);
    assert_eq!(updated.body, limit);
    let outside = world
        .replace(
            "/session-limit",
            Some(serde_json::json!({"maximum":101,"when_reached":"end_oldest"})),
        )
        .await;
    assert_eq!(outside.status, StatusCode::UNPROCESSABLE_ENTITY);
    let session = world
        .replace(
            "/session-policy",
            Some(serde_json::json!({
                "idle_timeout_seconds": 900, "absolute_timeout_seconds": 28800
            })),
        )
        .await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["idle_timeout_seconds"], 900);

    let second_factor = world
        .as_administrator(Method::GET, "/second-factor-policy", None)
        .await;
    assert_eq!(
        second_factor.body,
        serde_json::json!({ "second_factor": "not_required" })
    );
    let required = world
        .replace(
            "/second-factor-policy",
            Some(serde_json::json!({ "second_factor": "required" })),
        )
        .await;
    assert_eq!(required.body["second_factor"], "required");

    let registration = world
        .replace(
            "/registration-policy",
            Some(serde_json::json!({ "registration": "open" })),
        )
        .await;
    assert_eq!(registration.body["registration"], "open");
    let unknown = world
        .replace(
            "/registration-policy",
            Some(serde_json::json!({ "registration": "sometimes" })),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unknown.code(), "request.body_invalid");

    let settings = world.tenants.get(&world.acme).await.expect("tenant");
    let settings = &settings.snapshot().settings;
    assert_eq!(settings.password.min_length, 15);
    assert_eq!(settings.session.absolute_timeout_seconds, 28800);
    // Globex keeps its own.
    let globex = world.tenants.get(&world.globex).await.expect("tenant");
    assert_eq!(globex.snapshot().settings.password.min_length, 12);
}

#[tokio::test]
async fn removing_and_giving_a_password_are_in_the_audit_log_under_the_administrators_name() {
    let world = world().await;
    let (ana, _, _) = signed_in_person(&world, "ana@example.com").await;
    world
        .as_administrator(
            Method::PUT,
            &format!("/users/{ana}/password"),
            Some(serde_json::json!({ "password": "plum orbit tundra seventy" })),
        )
        .await;
    world
        .as_administrator(Method::DELETE, &format!("/users/{ana}"), None)
        .await;
    world.record_audit().await;

    let mut records = Vec::new();
    let mut path = "/audit-records?limit=200".to_owned();
    for _ in 0..20 {
        let page = world.as_administrator(Method::GET, &path, None).await;
        records.extend(page.body["items"].as_array().expect("items").clone());
        match page.body["next_cursor"].as_str() {
            Some(cursor) => path = format!("/audit-records?limit=200&cursor={cursor}"),
            None => break,
        }
    }
    for action in [
        "credential.password_set",
        "authentication.temporary_password_given",
        "identity.user_deactivated",
        "identity.user_deleted",
        "session.revoked",
    ] {
        let record = records
            .iter()
            .find(|record| record["action"] == action)
            .unwrap_or_else(|| panic!("{action} is recorded"));
        assert_eq!(record["actor"]["kind"], "user", "{action}");
        assert_eq!(
            record["actor"]["id"],
            world.administrator.to_string(),
            "{action}"
        );
    }
    let everything = serde_json::Value::Array(records).to_string();
    assert!(!everything.contains("plum orbit tundra seventy"));
}

#[tokio::test]
async fn the_audit_log_is_searched_with_the_grammar_of_lists() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    let id = created.body["id"].as_str().expect("identifier").to_owned();
    world
        .as_administrator(
            Method::POST,
            &format!("/users/{id}:suspend"),
            Some(serde_json::json!({ "reason": "left the company" })),
        )
        .await;
    world.record_audit().await;

    let actions = |reply: &Reply| -> Vec<String> {
        reply.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|record| record["action"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let administrator = format!("user:{}", world.administrator);
    let mine = world
        .as_administrator(
            Method::GET,
            &format!(
                "/audit-records?filter%5Bactor%5D={administrator}&filter%5Baction%5D=identity.*"
            ),
            None,
        )
        .await;
    assert_eq!(mine.status, StatusCode::OK, "{}", mine.body);
    assert_eq!(
        actions(&mine),
        [
            "identity.user_created",
            "identity.identifier_added",
            "identity.user_suspended"
        ]
    );
    assert!(mine.body["items"][0].get("client").is_some());
    assert!(mine.body["items"][0].get("address").is_some());

    let about_ana = world
        .as_administrator(
            Method::GET,
            &format!("/audit-records?filter[target]={id}&sort=-sequence&limit=1"),
            None,
        )
        .await;
    assert_eq!(actions(&about_ana), ["identity.user_suspended"]);
    let cursor = about_ana.body["next_cursor"]
        .as_str()
        .expect("more")
        .to_owned();
    assert!(cursor.starts_with('-'));
    let before = world
        .as_administrator(
            Method::GET,
            &format!("/audit-records?filter[target]={id}&sort=-sequence&limit=10&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(
        actions(&before),
        ["identity.identifier_added", "identity.user_created"]
    );

    for (query, code) in [
        ("filter[colour]=red", "request.query_invalid"),
        ("search=ana", "request.query_invalid"),
        ("filter[actor]=somebody", "request.query_invalid"),
        ("filter[address]=not-an-address", "request.query_invalid"),
        ("filter[since]=yesterday", "request.query_invalid"),
        ("sort=action", "request.query_invalid"),
        ("limit=201", "request.query_invalid"),
        ("filter[action]=a&filter[action]=b", "request.query_invalid"),
        ("cursor=-3", "request.cursor_invalid"),
        ("sort=-sequence&cursor=3", "request.cursor_invalid"),
    ] {
        let refused = world
            .as_administrator(Method::GET, &format!("/audit-records?{query}"), None)
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{query}");
        assert_eq!(refused.code(), code, "{query}");
    }
}

/// The text of an answer, for one that is not JSON.
async fn raw(world: &World, path: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("/tenants/acme/api/v1/administration{path}"))
        .header(header::HOST, "auth.example")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", world.administrator_token),
        )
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
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn the_audit_log_is_exported_as_a_run_and_its_chain_is_read() {
    let world = world().await;
    world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    world.record_audit().await;

    let (status, headers, body) = raw(&world, "/audit-records/export").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson")
    );
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        disposition.starts_with("attachment; filename=\"audit-acme-1-"),
        "{disposition}"
    );
    let lines: Vec<serde_json::Value> = body
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON line"))
        .collect();
    assert_eq!(lines[0]["export"], "hodor.audit.v1");
    assert_eq!(lines[0]["tenant"], "acme");
    let last = lines.last().expect("a last line");
    assert_eq!(last["end"], true);
    assert_eq!(last["records"], lines.len() - 2);

    let (status, _, part) = raw(&world, "/audit-records/export?from=2&to=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(part.lines().count(), 3);
    for query in [
        "from=3&to=2",
        "from=one",
        "filter[actor]=system",
        "from=1&from=2",
    ] {
        let refused = world
            .as_administrator(Method::GET, &format!("/audit-records/export?{query}"), None)
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{query}");
        assert_eq!(refused.code(), "request.query_invalid", "{query}");
    }

    let chain = world
        .as_administrator(Method::GET, "/audit-chain", None)
        .await;
    assert_eq!(chain.status, StatusCode::OK);
    assert_eq!(chain.body["head"]["sequence"], last["last"]["sequence"]);
    assert_eq!(chain.body["head"]["hash"], last["last"]["hash"]);
    assert_eq!(chain.body["anchor"], serde_json::Value::Null);
}

#[tokio::test]
async fn every_export_is_recorded_in_its_own_tenant_with_who_exported_and_never_what() {
    let world = world().await;
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    world
        .as_administrator(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    world.record_audit().await;

    let (status, _, body) = raw(&world, "/audit-records/export?from=1&to=2").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let last: serde_json::Value =
        serde_json::from_str(body.lines().last().expect("a last line")).expect("JSON");
    world.record_audit().await;

    let recorded = world
        .as_administrator(
            Method::GET,
            "/audit-records?filter[action]=audit.exported",
            None,
        )
        .await;
    assert_eq!(recorded.status, StatusCode::OK);
    let items = recorded.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{items:?}");
    let record = &items[0];
    assert_eq!(record["actor"]["kind"], "user");
    assert_eq!(record["actor"]["id"], world.administrator.to_string());
    assert_eq!(
        record["details"],
        serde_json::json!({
            "first_sequence": 1,
            "last_sequence": 2,
            "records": 2,
            "next_sequence": null,
        })
    );
    // The record follows the run: the export never held it, the next does.
    let exported_through = last["last"]["sequence"].as_u64().expect("a sequence");
    assert!(record["sequence"].as_u64().expect("a sequence") > exported_through);
    let (_, _, whole) = raw(&world, "/audit-records/export").await;
    assert!(whole.contains("\"action\":\"audit.exported\""), "{whole}");

    // An export in acme records nothing in globex, and globex's own export
    // is recorded in globex alone.
    let bearer = format!("Bearer {globex_token}");
    let globex = async |path: &str| {
        world
            .send(
                Method::GET,
                &format!("/tenants/globex/api/v1/administration{path}"),
                Some(&bearer),
                None,
            )
            .await
    };
    world.record_audit().await;
    let none = globex("/audit-records?filter[action]=audit.exported").await;
    assert_eq!(none.status, StatusCode::OK);
    assert_eq!(none.body["items"], serde_json::json!([]));
    let theirs = globex("/audit-records/export").await;
    assert_eq!(theirs.status, StatusCode::OK);
    world.record_audit().await;
    let own = globex("/audit-records?filter[action]=audit.exported").await;
    assert_eq!(own.body["items"].as_array().map(Vec::len), Some(1));
    let ours = world
        .as_administrator(
            Method::GET,
            "/audit-records?filter[action]=audit.exported",
            None,
        )
        .await;
    assert_eq!(ours.body["items"].as_array().map(Vec::len), Some(2));
}

#[tokio::test]
async fn the_retention_is_set_by_an_administrator_and_only_read_by_an_auditor() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/retention", None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(
        read.body,
        serde_json::json!({
            "audit_records_days": null,
            "sessions_days": null,
            "account_deletion_grace_days": 14
        })
    );
    assert!(read.headers.get(header::ETAG).is_some());

    let set = world
        .as_administrator(
            Method::PUT,
            "/retention",
            Some(serde_json::json!({ "audit_records_days": 365, "sessions_days": 30 })),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(
        set.body,
        serde_json::json!({
            "audit_records_days": 365,
            "sessions_days": 30,
            "account_deletion_grace_days": 14
        }),
        "the grace left out is kept"
    );
    let grace = world
        .as_administrator(
            Method::PUT,
            "/retention",
            Some(serde_json::json!({
                "audit_records_days": 365,
                "sessions_days": 30,
                "sign_in_history_days": 12,
                "account_deletion_grace_days": 0
            })),
        )
        .await;
    assert_eq!(grace.status, StatusCode::OK, "{}", grace.body);
    assert_eq!(grace.body["account_deletion_grace_days"], 0);
    assert_eq!(grace.body["sign_in_history_days"], 12);
    world.record_audit().await;
    let changed = world
        .as_administrator(
            Method::GET,
            "/audit-records?filter[action]=tenant.settings_changed",
            None,
        )
        .await;
    assert_eq!(changed.body["items"].as_array().map(Vec::len), Some(2));

    for (body, code) in [
        (
            serde_json::json!({
                "audit_records_days": null,
                "sessions_days": null,
                "account_deletion_grace_days": 31
            }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "audit_records_days": null, "sessions_days": null, "sign_in_history_days":0 }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "audit_records_days": 29, "sessions_days": null }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "audit_records_days": null, "sessions_days": 3651 }),
            "tenant.settings_invalid",
        ),
        (
            serde_json::json!({ "audit_records_days": 365 }),
            "request.body_invalid",
        ),
        (
            serde_json::json!({ "audit_records_days": 365, "sessions_days": 1, "more": 1 }),
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/retention", Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), code, "{body}");
    }

    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let authorization = format!("Bearer {auditor}");
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/retention",
            Some(&authorization),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["audit_records_days"], 365);
    let written = world
        .send(
            Method::PUT,
            "/tenants/acme/api/v1/administration/retention",
            Some(&authorization),
            Some(serde_json::json!({ "audit_records_days": null, "sessions_days": null })),
        )
        .await;
    assert_eq!(written.status, StatusCode::FORBIDDEN);
}

// Break-glass accounts and support grants: Issue-170, Decision 0117.

impl World {
    /// The audit records of Acme, as its administrator reads them.
    async fn acme_records(&self) -> Vec<serde_json::Value> {
        self.record_audit().await;
        self.as_administrator(Method::GET, "/audit-records?limit=200", None)
            .await
            .body["items"]
            .as_array()
            .expect("items")
            .clone()
    }

    /// A platform administrator: a person of the system tenant who holds
    /// `support-grants:write` there, with a token of the system tenant.
    async fn platform_administrator(&self, email: &str) -> (UserId, String) {
        let system = self.system.clone();
        self.person(&system, email, &[Role::TenantAdministrator])
            .await
    }

    /// A request to the system tenant's interface.
    async fn at_system(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<serde_json::Value>,
    ) -> Reply {
        self.send(
            method,
            &format!("/tenants/system/api/v1/administration{path}"),
            Some(&format!("Bearer {token}")),
            body,
        )
        .await
    }

    /// Asks Acme for a grant of `scope` from the system tenant.
    async fn ask_acme(&self, token: &str, scope: &[&str]) -> String {
        let asked = self
            .at_system(
                Method::POST,
                "/tenants/acme/support-grants",
                token,
                Some(serde_json::json!({
                    "reason": "Ticket 4512: ana cannot sign in",
                    "scope": scope,
                    "minutes": 60,
                })),
            )
            .await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
        asked.body["id"].as_str().expect("id").to_owned()
    }

    /// Asks and approves.
    async fn active_grant(&self, token: &str, scope: &[&str]) -> String {
        let grant = self.ask_acme(token, scope).await;
        let approved = self
            .as_administrator(
                Method::POST,
                &format!("/support-grants/{grant}:approve"),
                None,
            )
            .await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        assert_eq!(approved.body["state"], "active");
        grant
    }

    /// A read through a grant, at `tenant`'s own interface.
    async fn through(&self, tenant: &str, path: &str, token: &str, grant: &str) -> Reply {
        self.send_with(
            Method::GET,
            &format!("/tenants/{tenant}/api/v1/administration{path}"),
            token,
            &[("hodor-support-grant", grant)],
            serde_json::Value::Null,
        )
        .await
    }
}

#[tokio::test]
async fn a_break_glass_account_is_marked_used_reported_marked_again_and_unmarked() {
    let world = world().await;
    let (emergency, _) = world
        .person(
            &world.acme,
            "emergency@example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let path = format!("/users/{emergency}/break-glass");
    let unmarked = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(unmarked.status, StatusCode::NOT_FOUND);
    assert_eq!(unmarked.code(), "identity.break_glass_account_not_found");

    let marked = world
        .as_administrator(
            Method::PUT,
            &path,
            Some(serde_json::json!({ "reason": "  Sealed in the safe  " })),
        )
        .await;
    assert_eq!(marked.status, StatusCode::OK, "{}", marked.body);
    assert_eq!(marked.body["reason"], "Sealed in the safe");
    assert_eq!(marked.body["name"], "emergency@example.com");
    assert_eq!(marked.body["uses"], 0);
    assert_eq!(marked.body["first_used_at"], serde_json::Value::Null);
    assert_eq!(
        marked.body["marked_by"],
        serde_json::json!({ "kind": "user", "id": world.administrator })
    );
    let read = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(read.body, marked.body);
    assert!(read.headers.contains_key(header::ETAG), "a tagged read");

    let findings = || async {
        world
            .as_administrator(Method::GET, "/posture/findings", None)
            .await
            .body["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|finding| finding["check"] == "break_glass_account_used")
            .cloned()
            .collect::<Vec<_>>()
    };
    assert!(findings().await.is_empty(), "no finding before a use");

    world.clock.advance(Duration::minutes(30));
    world
        .break_glass
        .record_use(
            &world.acme,
            emergency,
            hodor_identity::api::BreakGlassUse::SignIn,
            Some("a-session".to_owned()),
            Caller::system(),
        )
        .await
        .expect("used");
    let found = findings().await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["severity"], "high");
    assert_eq!(found[0]["object"]["id"], emergency.to_string());
    assert_eq!(found[0]["object"]["name"], "emergency@example.com");
    assert_eq!(found[0]["detail"]["uses"], 1);
    assert_eq!(
        found[0]["set_by"],
        serde_json::json!({ "kind": "user", "id": world.administrator })
    );
    assert_eq!(found[0]["since"], "1970-01-01T00:30:00Z");
    let listed = world
        .as_administrator(Method::GET, "/break-glass-accounts", None)
        .await;
    assert_eq!(listed.body["items"][0]["uses"], 1);
    assert_eq!(
        listed.body["items"][0]["last_used_at"],
        "1970-01-01T00:30:00Z"
    );

    // Marked again after the use: the count starts again, the finding ends.
    let again = world
        .as_administrator(
            Method::PUT,
            &path,
            Some(serde_json::json!({ "reason": "Changed and sealed again" })),
        )
        .await;
    assert_eq!(again.body["uses"], 0);
    assert!(findings().await.is_empty());

    let removed = world.as_administrator(Method::DELETE, &path, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let listed = world
        .as_administrator(Method::GET, "/break-glass-accounts", None)
        .await;
    assert_eq!(listed.body["items"], serde_json::json!([]));

    let actions: Vec<String> = world
        .acme_records()
        .await
        .iter()
        .filter_map(|record| record["action"].as_str())
        .filter(|action| action.starts_with("identity.break_glass"))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "identity.break_glass_account_marked")
            .count(),
        2
    );
    assert!(actions.contains(&"identity.break_glass_account_used".to_owned()));
    assert!(actions.contains(&"identity.break_glass_account_unmarked".to_owned()));
}

#[tokio::test]
async fn a_break_glass_mark_breaks_no_rule_and_stays_in_its_tenant() {
    let world = world().await;
    let (emergency, _) = world
        .person(&world.acme, "emergency@example.com", &[])
        .await;
    let path = format!("/users/{emergency}/break-glass");
    for (body, status, code) in [
        (
            serde_json::json!({ "reason": "" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "identity.break_glass_reason_invalid",
        ),
        (
            serde_json::json!({ "reason": "a".repeat(501) }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "identity.break_glass_reason_invalid",
        ),
        (
            serde_json::json!({ "reason": "ok", "uses": 0 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ] {
        let refused = world.as_administrator(Method::PUT, &path, Some(body)).await;
        assert_eq!((refused.status, refused.code()), (status, code));
    }
    let robot = world
        .as_administrator(
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Robot", "owners": [emergency.to_string()] })),
        )
        .await;
    let robot = robot.body["id"].as_str().expect("id").to_owned();
    let refused = world
        .as_administrator(
            Method::PUT,
            &format!("/users/{robot}/break-glass"),
            Some(serde_json::json!({ "reason": "no" })),
        )
        .await;
    assert_eq!(refused.code(), "identity.break_glass_account_not_a_person");

    world
        .as_administrator(
            Method::PUT,
            &path,
            Some(serde_json::json!({ "reason": "Sealed" })),
        )
        .await;
    // Globex's administrator neither sees nor changes Acme's mark.
    let globex = world.globex.clone();
    let (_, globex_token) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let at_globex = |method: Method, path: &str, body: Option<serde_json::Value>| {
        let token = globex_token.clone();
        let path = format!("/tenants/globex/api/v1/administration{path}");
        let world = &world;
        async move {
            world
                .send(method, &path, Some(&format!("Bearer {token}")), body)
                .await
        }
    };
    let listed = at_globex(Method::GET, "/break-glass-accounts", None).await;
    assert_eq!(listed.body["items"], serde_json::json!([]));
    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(serde_json::json!({ "reason": "taken" }))),
        (Method::DELETE, None),
    ] {
        let refused = at_globex(method.clone(), &path, body).await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(refused.code(), "identity.user_not_found", "{method}");
    }
    // And Acme's token is unknown at Globex.
    let refused = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/break-glass-accounts",
            Some(&format!("Bearer {}", world.administrator_token)),
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let still = world.as_administrator(Method::GET, &path, None).await;
    assert_eq!(still.body["reason"], "Sealed");
}

#[tokio::test]
async fn a_platform_administrator_asks_from_the_system_tenant_and_the_tenant_answers() {
    let world = world().await;
    let (support, token) = world.platform_administrator("support@hodor.example").await;
    let grant = world.ask_acme(&token, &["users:read", "audit:read"]).await;

    let seen = world
        .as_administrator(Method::GET, &format!("/support-grants/{grant}"), None)
        .await;
    assert_eq!(seen.status, StatusCode::OK);
    assert_eq!(seen.body["state"], "requested");
    assert_eq!(
        seen.body["requested_by"],
        serde_json::json!({ "id": support, "name": "support@hodor.example" })
    );
    assert_eq!(
        seen.body["scope"],
        serde_json::json!(["audit:read", "users:read"])
    );
    assert_eq!(seen.body["expires_at"], "1970-01-02T00:00:00Z");
    assert!(seen.headers.contains_key(header::ETAG));
    let from_platform = world
        .at_system(
            Method::GET,
            &format!("/tenants/acme/support-grants/{grant}"),
            &token,
            None,
        )
        .await;
    assert_eq!(from_platform.body, seen.body);
    let listed = world
        .at_system(Method::GET, "/tenants/acme/support-grants", &token, None)
        .await;
    assert_eq!(listed.body["items"][0]["id"], grant.as_str());
    // Globex was asked nothing, and does not see Acme's grant.
    let globex = world
        .at_system(Method::GET, "/tenants/globex/support-grants", &token, None)
        .await;
    assert_eq!(globex.body["items"], serde_json::json!([]));
    let globex = world.globex.clone();
    let (_, globex_token) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    for (method, path) in [
        (Method::GET, format!("/support-grants/{grant}")),
        (Method::POST, format!("/support-grants/{grant}:approve")),
        (Method::POST, format!("/support-grants/{grant}:end")),
    ] {
        let refused = world
            .send(
                method,
                &format!("/tenants/globex/api/v1/administration{path}"),
                Some(&format!("Bearer {globex_token}")),
                None,
            )
            .await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(refused.code(), "tenant.support_grant_not_found", "{path}");
    }

    let denied = world
        .as_administrator(Method::POST, &format!("/support-grants/{grant}:deny"), None)
        .await;
    assert_eq!(denied.body["state"], "denied");
    assert_eq!(denied.body["expires_at"], serde_json::Value::Null);
    assert_eq!(
        denied.body["answered_by"],
        serde_json::json!({ "kind": "user", "id": world.administrator })
    );
    let again = world
        .as_administrator(
            Method::POST,
            &format!("/support-grants/{grant}:approve"),
            None,
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "tenant.support_grant_invalid_transition");

    let records = world.acme_records().await;
    let asked = records
        .iter()
        .find(|record| record["action"] == "tenant.support_grant_requested")
        .expect("the asking is in Acme's log");
    assert_eq!(
        asked["actor"],
        serde_json::json!({ "kind": "user", "id": support })
    );
    assert_eq!(
        asked["details"]["requested_by"]["name"],
        "support@hodor.example"
    );
    assert!(
        records
            .iter()
            .any(|record| record["action"] == "tenant.support_grant_denied")
    );
}

#[tokio::test]
async fn asking_is_served_only_in_the_system_tenant_and_only_for_reads() {
    let world = world().await;
    let (_, token) = world.platform_administrator("support@hodor.example").await;
    let ask = |scope: serde_json::Value, slug: &'static str, minutes: u32| {
        let token = token.clone();
        let world = &world;
        async move {
            world
                .at_system(
                    Method::POST,
                    &format!("/tenants/{slug}/support-grants"),
                    &token,
                    Some(serde_json::json!({
                        "reason": "Ticket", "scope": scope, "minutes": minutes
                    })),
                )
                .await
        }
    };
    for (scope, slug, minutes, status, code) in [
        (
            serde_json::json!(["users:write"]),
            "acme",
            60,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_scope_invalid",
        ),
        (
            serde_json::json!(["tenants:read"]),
            "acme",
            60,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_scope_invalid",
        ),
        (
            serde_json::json!(["support-grants:read"]),
            "acme",
            60,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_scope_invalid",
        ),
        (
            serde_json::json!(["users:delete"]),
            "acme",
            60,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_scope_invalid",
        ),
        (
            serde_json::json!([]),
            "acme",
            60,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_scope_invalid",
        ),
        (
            serde_json::json!(["users:read"]),
            "acme",
            14,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_minutes_invalid",
        ),
        (
            serde_json::json!(["users:read"]),
            "acme",
            481,
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.support_grant_minutes_invalid",
        ),
        (
            serde_json::json!(["users:read"]),
            "system",
            60,
            StatusCode::CONFLICT,
            "tenant.system_tenant_protected",
        ),
        (
            serde_json::json!(["users:read"]),
            "initech",
            60,
            StatusCode::NOT_FOUND,
            "tenant.not_found",
        ),
    ] {
        let refused = ask(scope.clone(), slug, minutes).await;
        assert_eq!(
            (refused.status, refused.code()),
            (status, code),
            "{scope} {slug} {minutes}"
        );
    }
    world
        .tenants
        .suspend(&world.globex, "unpaid", Caller::system())
        .await
        .expect("suspended");
    let refused = ask(serde_json::json!(["users:read"]), "globex", 60).await;
    assert_eq!(refused.code(), "tenant.not_active");

    // From a tenant other than the system tenant, the routes do not exist.
    let refused = world
        .as_administrator(
            Method::POST,
            "/tenants/globex/support-grants",
            Some(serde_json::json!({ "reason": "x", "scope": ["users:read"], "minutes": 60 })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert_eq!(refused.code(), "route.not_found");
    // An auditor of the system tenant reads grants and asks for none.
    let system = world.system.clone();
    let (_, auditor) = world
        .person(&system, "auditor@hodor.example", &[Role::TenantAuditor])
        .await;
    let refused = world
        .at_system(
            Method::POST,
            "/tenants/acme/support-grants",
            &auditor,
            Some(serde_json::json!({ "reason": "x", "scope": ["users:read"], "minutes": 60 })),
        )
        .await;
    assert_eq!(refused.code(), "admin.forbidden");
    let read = world
        .at_system(Method::GET, "/tenants/acme/support-grants", &auditor, None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
}

#[tokio::test]
async fn a_read_through_an_approved_grant_answers_as_the_tenant_and_is_recorded_first() {
    let world = world().await;
    let (support, token) = world.platform_administrator("support@hodor.example").await;
    let grant = world.active_grant(&token, &["users:read"]).await;

    let read = world.through("acme", "/users", &token, &grant).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let own = world.as_administrator(Method::GET, "/users", None).await;
    assert_eq!(
        read.body, own.body,
        "the answer the tenant's administrator gets"
    );
    let one = world
        .through(
            "acme",
            &format!("/users/{}", world.administrator),
            &token,
            &grant,
        )
        .await;
    assert_eq!(one.status, StatusCode::OK);
    assert!(
        one.headers.contains_key(header::ETAG),
        "a tagged read stays tagged"
    );

    let used: Vec<serde_json::Value> = world
        .acme_records()
        .await
        .into_iter()
        .filter(|record| record["action"] == "tenant.support_grant_used")
        .collect();
    assert_eq!(used.len(), 2);
    let paths: BTreeSet<&str> = used
        .iter()
        .filter_map(|record| record["details"]["path"].as_str())
        .collect();
    assert_eq!(
        paths,
        BTreeSet::from(["/users", format!("/users/{}", world.administrator).as_str()])
    );
    for record in &used {
        assert_eq!(
            record["actor"],
            serde_json::json!({ "kind": "user", "id": support })
        );
        assert_eq!(record["details"]["grant_id"], grant.as_str());
    }
    assert!(
        used.iter()
            .any(|record| record["details"]["operation"] == "GET /users/{user_id}")
    );
    // The system tenant's own log records none of it.
    world.record_audit().await;
    let platform_log = world
        .at_system(Method::GET, "/audit-records?limit=200", &token, None)
        .await;
    assert!(
        !platform_log.body.to_string().contains("support_grant_used"),
        "{}",
        platform_log.body
    );
}

#[tokio::test]
async fn a_grant_reads_nothing_it_does_not_allow_and_changes_nothing() {
    let world = world().await;
    let (_, token) = world.platform_administrator("support@hodor.example").await;
    let grant = world
        .active_grant(&token, &["users:read", "audit:read"])
        .await;
    let recorded_before = world.units_of_work.committed_event_types().len();

    // Outside the scope, a recent sign-in, or a change: forbidden.
    let sessions = format!("/users/{}/sessions", world.administrator);
    for path in [
        "/keys/sig",
        "/support-grants",
        "/audit-records/export",
        sessions.as_str(),
    ] {
        let refused = world.through("acme", path, &token, &grant).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.code(), "admin.forbidden", "{path}");
    }
    for (method, path, body) in [
        (
            Method::POST,
            "/users",
            serde_json::json!({ "email": "mallory@example.com" }),
        ),
        (
            Method::POST,
            "/role-assignments",
            serde_json::json!({ "user_id": UserId::generate(), "role": "tenant_administrator" }),
        ),
        (Method::PUT, "/retention", serde_json::json!({})),
        (
            Method::DELETE,
            "/users/0193f1c2-0000-7000-8000-000000000000",
            serde_json::Value::Null,
        ),
    ] {
        let refused = world
            .send_with(
                method.clone(),
                &format!("/tenants/acme/api/v1/administration{path}"),
                &token,
                &[("hodor-support-grant", &grant)],
                body,
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(refused.code(), "admin.forbidden", "{method} {path}");
    }
    let users = world.as_administrator(Method::GET, "/users", None).await;
    assert!(
        !users.body.to_string().contains("mallory"),
        "nothing was made"
    );
    assert_eq!(
        world.units_of_work.committed_event_types().len(),
        recorded_before,
        "a refused request records nothing and changes nothing"
    );
}

#[tokio::test]
async fn a_grant_is_good_only_for_its_person_in_its_tenant_while_in_force() {
    let world = world().await;
    let (support, token) = world.platform_administrator("support@hodor.example").await;
    let (_, colleague) = world
        .platform_administrator("colleague@hodor.example")
        .await;
    let grant = world.active_grant(&token, &["users:read"]).await;
    let not_in_force = |reply: &Reply, label: &str| {
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{label}");
        assert_eq!(reply.code(), "admin.support_grant_not_in_force", "{label}");
    };

    // Another platform administrator, another tenant, the system tenant,
    // a grant that does not exist, a malformed one.
    not_in_force(
        &world.through("acme", "/users", &colleague, &grant).await,
        "colleague",
    );
    not_in_force(
        &world.through("globex", "/users", &token, &grant).await,
        "globex",
    );
    not_in_force(
        &world.through("system", "/users", &token, &grant).await,
        "system",
    );
    let unknown = UserId::generate().to_string();
    not_in_force(
        &world.through("acme", "/users", &token, &unknown).await,
        "unknown",
    );
    not_in_force(
        &world.through("acme", "/users", &token, "nope").await,
        "malformed",
    );

    // A grant only asked, then one ended by the tenant, then one withdrawn
    // by the platform, then one expired.
    let asked = world.ask_acme(&token, &["users:read"]).await;
    not_in_force(
        &world.through("acme", "/users", &token, &asked).await,
        "asked",
    );
    world
        .as_administrator(Method::POST, &format!("/support-grants/{grant}:end"), None)
        .await;
    not_in_force(
        &world.through("acme", "/users", &token, &grant).await,
        "ended",
    );
    let withdrawn = world.active_grant(&token, &["users:read"]).await;
    let ended = world
        .at_system(
            Method::POST,
            &format!("/tenants/acme/support-grants/{withdrawn}:withdraw"),
            &token,
            None,
        )
        .await;
    assert_eq!(ended.body["state"], "ended");
    assert_eq!(ended.body["ended_by"]["kind"], "user");
    not_in_force(
        &world.through("acme", "/users", &token, &withdrawn).await,
        "withdrawn",
    );
    let expiring = world.active_grant(&token, &["users:read"]).await;
    assert_eq!(
        world
            .through("acme", "/users", &token, &expiring)
            .await
            .status,
        StatusCode::OK
    );
    world.clock.advance(Duration::minutes(60));
    // A new token: the first one has expired by now too.
    let system = world.system.clone();
    let token = world.token_for(&system, support, Duration::hours(1)).await;
    not_in_force(
        &world.through("acme", "/users", &token, &expiring).await,
        "expired",
    );
    let administrator = world.administrator;
    let acme = world.acme.clone();
    let acme_token = world
        .token_for(&acme, administrator, Duration::hours(1))
        .await;
    let expired = world
        .send(
            Method::GET,
            &format!("/tenants/acme/api/v1/administration/support-grants/{expiring}"),
            Some(&format!("Bearer {acme_token}")),
            None,
        )
        .await;
    assert_eq!(expired.body["state"], "expired");

    // None of these refusals was recorded in any tenant's log.
    let used = world
        .units_of_work
        .committed_event_types()
        .iter()
        .filter(|event| *event == "tenant.support_grant_used")
        .count();
    assert_eq!(used, 1, "only the one read that was answered");
}

#[tokio::test]
async fn reading_through_a_grant_needs_a_platform_administrators_token() {
    let world = world().await;
    let (_, token) = world.platform_administrator("support@hodor.example").await;
    let grant = world.active_grant(&token, &["users:read"]).await;

    // Acme's own administrator's token is unknown in the system tenant.
    let refused = world
        .through("acme", "/users", &world.administrator_token, &grant)
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.code(), "admin.not_authenticated");
    for bad in ["hodor_ak_not-a-key", "nonsense"] {
        let refused = world.through("acme", "/users", bad, &grant).await;
        assert_eq!(refused.code(), "admin.not_authenticated", "{bad}");
    }
    let missing = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/users",
            None,
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    // A person of the system tenant without `support-grants:write`.
    let system = world.system.clone();
    let (_, auditor) = world
        .person(&system, "auditor@hodor.example", &[Role::TenantAuditor])
        .await;
    let refused = world.through("acme", "/users", &auditor, &grant).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "admin.forbidden");
    // The token is suspended with its person.
    let support = world
        .identity
        .find_by_login(&system, "support@hodor.example")
        .await
        .expect("find")
        .expect("support")
        .id();
    world
        .identity
        .suspend(&system, support, "left", Caller::system())
        .await
        .expect("suspended");
    let refused = world.through("acme", "/users", &token, &grant).await;
    assert_eq!(refused.code(), "admin.not_authenticated");
}

#[tokio::test]
async fn a_read_whose_record_cannot_be_written_is_not_answered() {
    let world = world().await;
    let (_, token) = world.platform_administrator("support@hodor.example").await;
    let grant = world.active_grant(&token, &["users:read"]).await;
    // The grant is found in force, then its read cannot be recorded.
    world.support_grants.fail_after(1);
    let refused = world.through("acme", "/users", &token, &grant).await;
    world.support_grants.recover();
    assert_eq!(
        refused.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        refused.body
    );
    assert_eq!(refused.code(), "admin.support_read_not_recorded");
    assert!(refused.body["items"].is_null(), "nothing was read");
}

// The security posture completed: Issue-171, Decision 0116.

impl World {
    /// A request to Acme's interface as its administrator, with a token
    /// issued now: these tests let months pass.
    async fn as_admin_now(
        &self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Reply {
        let acme = self.acme.clone();
        let token = self
            .token_for(&acme, self.administrator, Duration::hours(1))
            .await;
        self.send(
            method,
            &format!("/tenants/acme/api/v1/administration{path}"),
            Some(&format!("Bearer {token}")),
            body,
        )
        .await
    }

    /// Acme's posture, as its administrator reads it.
    async fn posture(&self) -> serde_json::Value {
        self.record_audit().await;
        let reply = self.as_admin_now(Method::GET, "/posture", None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    /// Acme's findings, as `(check, object identifier)`.
    async fn findings_named(&self) -> Vec<(String, String)> {
        self.record_audit().await;
        let reply = self
            .as_admin_now(Method::GET, "/posture/findings", None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|finding| {
                (
                    finding["check"].as_str().expect("check").to_owned(),
                    finding["object"]["id"].as_str().expect("id").to_owned(),
                )
            })
            .collect()
    }

    /// Takes Acme's two findings of a new tenant away: a key for its
    /// administrator, and two break-glass accounts without a role.
    async fn keep_acme_clean(&self) -> Vec<UserId> {
        self.give_key(self.administrator).await;
        let acme = self.acme.clone();
        let mut accounts = Vec::new();
        for email in ["sealed-1@example.com", "sealed-2@example.com"] {
            let (person, _) = self.person(&acme, email, &[]).await;
            let marked = self
                .as_admin_now(
                    Method::PUT,
                    &format!("/users/{person}/break-glass"),
                    Some(serde_json::json!({ "reason": "Sealed in the safe" })),
                )
                .await;
            assert_eq!(marked.status, StatusCode::OK, "{}", marked.body);
            accounts.push(person);
        }
        accounts
    }

    /// Records an event in a tenant's audit log as if it happened now.
    async fn audit_event(
        &self,
        tenant: &TenantContext,
        action: &str,
        actor: hodor_kernel::Actor,
        details: serde_json::Value,
    ) {
        self.record_audit().await;
        let event = hodor_kernel::EventEnvelope {
            metadata: hodor_kernel::EventMetadata {
                event_id: hodor_kernel::EventId::generate(),
                tenant_id: tenant.tenant_id(),
                occurred_at: hodor_kernel::Clock::now(self.clock.as_ref()),
                actor,
                correlation_id: hodor_kernel::CorrelationId::generate(),
                address: None,
            },
            event_type: action.to_owned(),
            payload: details,
        };
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.audit
            .handle(uow.as_mut(), &event)
            .await
            .expect("recorded");
        uow.commit().await.expect("commit");
    }
}

fn named(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(check, id)| ((*check).to_owned(), (*id).to_owned()))
        .collect()
}

#[tokio::test]
async fn a_new_tenant_scores_60_and_its_trend_keeps_the_last_score_of_each_day() {
    let world = world().await;
    let posture = world.posture().await;
    assert_eq!(posture["score"], 60, "{posture}");
    assert_eq!(posture["computed_at"], "1970-01-01T00:00:00Z");
    assert_eq!(
        posture["findings"],
        serde_json::json!({ "high": 2, "medium": 0, "low": 0, "accepted": 0 })
    );
    let checks = posture["checks"].as_array().expect("checks");
    assert_eq!(checks.len(), 17, "every check, failing or not");
    assert_eq!(
        checks[0],
        serde_json::json!({
            "check": "administrator_without_phishing_resistant_factor",
            "severity": "high",
            "findings": 1,
            "accepted": 0,
        })
    );
    assert_eq!(checks[2]["check"], "fewer_than_two_break_glass_accounts");
    assert_eq!(checks[4]["check"], "audit_stream_failing");
    assert_eq!(checks[12]["check"], "domain_verification_failing");
    assert_eq!(checks[12]["severity"], "medium");
    assert_eq!(checks[13]["check"], "flow_method_turned_off");
    assert_eq!(checks[13]["severity"], "medium");
    assert_eq!(checks[16]["check"], "session_lifetime_above_baseline");
    assert_eq!(checks[16]["severity"], "low");
    assert_eq!(
        posture["trend"],
        serde_json::json!([{ "day": "1970-01-01", "score": 60 }])
    );
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await;
    let tenant = &findings.body["items"][1];
    assert_eq!(tenant["check"], "fewer_than_two_break_glass_accounts");
    assert_eq!(
        tenant["object"],
        serde_json::json!({ "type": "tenant", "id": world.acme.tenant_id().to_string(), "name": "acme" })
    );
    assert_eq!(tenant["detail"], serde_json::json!({ "accounts": 0 }));
    assert_eq!(tenant["since"], serde_json::Value::Null);
    assert_eq!(tenant["accepted"], serde_json::Value::Null);

    // Later the same day the tenant fixes both: the day keeps its last
    // score. Two days later, the trend has both days.
    world.clock.advance(Duration::hours(1));
    world.keep_acme_clean().await;
    assert_eq!(world.posture().await["score"], 100);
    world.clock.advance(Duration::days(2));
    let later = world.posture().await;
    assert_eq!(
        later["trend"],
        serde_json::json!([
            { "day": "1970-01-01", "score": 100 },
            { "day": "1970-01-03", "score": 100 },
        ])
    );

    // An auditor reads it; a person without `audit:read` does not.
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/posture",
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let (_, nobody) = world.person(&acme, "ana@example.com", &[]).await;
    let refused = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/posture",
            Some(&format!("Bearer {nobody}")),
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // Globex's trend is its own.
    let globex = world.globex.clone();
    let (_, theirs) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture",
            Some(&format!("Bearer {theirs}")),
            None,
        )
        .await;
    assert_eq!(read.body["score"], 60);
    assert_eq!(
        read.body["trend"],
        serde_json::json!([{ "day": "1970-01-03", "score": 60 }])
    );
}

#[tokio::test]
async fn each_check_of_the_tenants_objects_finds_the_case_it_names_and_nothing_else() {
    let world = world().await;
    world.keep_acme_clean().await;
    assert_eq!(world.findings_named().await, named(&[]));
    let tenant = world.acme.tenant_id().to_string();
    let application = new_application(&world, "Billing", false).await;
    let clients = format!("/applications/{application}/clients");
    let mut expected: Vec<(&str, String)> = Vec::new();
    let check = |expected: &Vec<(&str, String)>| {
        let mut sorted: Vec<(String, String)> = expected
            .iter()
            .map(|(check, id)| ((*check).to_owned(), id.clone()))
            .collect();
        sorted.sort();
        sorted
    };
    let found = || async {
        let mut found = world.findings_named().await;
        found.sort();
        found
    };

    // A resource server bound to an engine, then bound to fail open.
    let server = world
        .as_admin_now(
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application,
                "audience": "https://api.billing.example.com",
                "name": "Billing interface",
                "scopes": [],
            })),
        )
        .await;
    assert_eq!(server.status, StatusCode::CREATED, "{}", server.body);
    let server = server.body["id"].as_str().expect("id").to_owned();
    let binding = format!("/resource-servers/{server}/binding");
    let bound = world
        .as_admin_now(
            Method::PUT,
            &binding,
            Some(serde_json::json!({ "engine": "native" })),
        )
        .await;
    assert_eq!(bound.status, StatusCode::OK, "{}", bound.body);
    assert_eq!(found().await, check(&expected));
    let open = world
        .as_admin_now(
            Method::PUT,
            &binding,
            Some(serde_json::json!({ "engine": "native", "fail_open_actions": ["read"] })),
        )
        .await;
    assert_eq!(open.status, StatusCode::OK, "{}", open.body);
    expected.push(("binding_fails_open", server.clone()));
    assert_eq!(found().await, check(&expected));

    // Clients: one as it should be, one confidential without PKCE, one
    // whose refresh tokens live 91 days, one whose secret ends in 14
    // days and one in 15.
    let new_client = |changes: serde_json::Value| {
        let world = &world;
        let clients = clients.clone();
        async move {
            let mut body = web_client();
            for (key, value) in changes.as_object().expect("changes") {
                body[key] = value.clone();
            }
            let created = world.as_admin_now(Method::POST, &clients, Some(body)).await;
            assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
            created.body["id"].as_str().expect("id").to_owned()
        }
    };
    new_client(serde_json::json!({})).await;
    let without_pkce = new_client(serde_json::json!({ "require_pkce": false })).await;
    let long_lived = new_client(serde_json::json!({
        "token_policy": { "refresh_token_seconds": 91 * 86_400 }
    }))
    .await;
    let expiring = new_client(serde_json::json!({ "secret_lifetime_days": 14 })).await;
    new_client(serde_json::json!({ "secret_lifetime_days": 15 })).await;
    // A client of client credentials needs no PKCE.
    new_client(serde_json::json!({
        "grant_types": ["client_credentials"],
        "redirect_uris": [],
        "allowed_scopes": [],
        "require_pkce": false,
    }))
    .await;
    expected.push(("client_weakened_setting", without_pkce.clone()));
    expected.push(("client_weakened_setting", long_lived.clone()));
    expected.push(("client_secret_expiring", expiring.clone()));
    assert_eq!(found().await, check(&expected));
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await
        .body;
    let of = |check: &str, id: &str| {
        findings["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|finding| finding["check"] == check && finding["object"]["id"] == id)
            .cloned()
            .expect("found")
    };
    assert_eq!(
        of("client_weakened_setting", &without_pkce)["detail"],
        serde_json::json!({ "settings": ["require_pkce_off"] })
    );
    assert_eq!(
        of("client_weakened_setting", &long_lived)["detail"],
        serde_json::json!({ "settings": ["refresh_token_lifetime"] })
    );
    let secret = of("client_secret_expiring", &expiring);
    assert_eq!(secret["severity"], "low");
    assert_eq!(secret["object"]["application_id"], application);
    assert_eq!(secret["detail"]["expires_at"], "1970-01-15T00:00:00Z");
    assert_eq!(secret["since"], "1970-01-01T00:00:00Z");
    let fails_open = of("binding_fails_open", &server);
    assert_eq!(fails_open["severity"], "high");
    assert_eq!(
        fails_open["object"]["name"],
        "https://api.billing.example.com"
    );
    assert_eq!(
        fails_open["detail"],
        serde_json::json!({ "actions": ["read"] })
    );
    // High first, then medium, then low.
    let severities: Vec<&str> = findings["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|finding| finding["severity"].as_str().expect("severity"))
        .collect();
    assert_eq!(severities, ["high", "medium", "medium", "low"]);

    // Registration: on with its default policy, then letting confidential
    // clients go without PKCE.
    let on = world
        .replace(
            "/client-registration",
            Some(serde_json::json!({ "enabled": true, "application_id": application })),
        )
        .await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.body);
    assert_eq!(found().await, check(&expected));
    let loose = world
        .replace(
            "/client-registration",
            Some(serde_json::json!({
                "enabled": true,
                "application_id": application,
                "policy": { "confidential_clients_without_pkce": true },
            })),
        )
        .await;
    assert_eq!(loose.status, StatusCode::OK, "{}", loose.body);
    expected.push(("registration_without_pkce", tenant.clone()));
    assert_eq!(found().await, check(&expected));

    // Identity providers: one as usual, one that trusts its addresses.
    let usual = world
        .as_admin_now(
            Method::POST,
            "/identity-providers",
            Some(new_provider("usual")),
        )
        .await;
    assert_eq!(usual.status, StatusCode::CREATED, "{}", usual.body);
    let mut trusting = new_provider("trusting");
    trusting["trusts_email"] = serde_json::json!(true);
    let trusting = world
        .as_admin_now(Method::POST, "/identity-providers", Some(trusting))
        .await;
    assert_eq!(trusting.status, StatusCode::CREATED, "{}", trusting.body);
    expected.push((
        "identity_provider_trusts_email",
        trusting.body["id"].as_str().expect("id").to_owned(),
    ));
    assert_eq!(found().await, check(&expected));

    // The tenant's policies: stricter ones are no finding, looser ones are.
    let stricter = world
        .replace(
            "/password-policy",
            Some(serde_json::json!({ "min_length": 15, "max_length": 128, "history_depth": 5 })),
        )
        .await;
    assert_eq!(stricter.status, StatusCode::OK, "{}", stricter.body);
    let shorter_sessions = world
        .replace(
            "/session-policy",
            Some(serde_json::json!({ "idle_timeout_seconds": 600, "absolute_timeout_seconds": 3600 })),
        )
        .await;
    assert_eq!(
        shorter_sessions.status,
        StatusCode::OK,
        "{}",
        shorter_sessions.body
    );
    assert_eq!(found().await, check(&expected));
    world
        .replace(
            "/password-policy",
            Some(serde_json::json!({ "min_length": 10, "max_length": 128, "history_depth": 5 })),
        )
        .await;
    let breached = world
        .replace(
            "/breached-passwords",
            Some(serde_json::json!({ "reject": false, "when_unreachable": "allow" })),
        )
        .await;
    assert_eq!(breached.status, StatusCode::OK, "{}", breached.body);
    world
        .replace(
            "/session-policy",
            Some(serde_json::json!({ "idle_timeout_seconds": 600, "absolute_timeout_seconds": 86_400 })),
        )
        .await;
    expected.push(("password_policy_below_baseline", tenant.clone()));
    expected.push(("session_lifetime_above_baseline", tenant.clone()));
    assert_eq!(found().await, check(&expected));
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await
        .body;
    let settings_of = |check: &str| {
        findings["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|finding| finding["check"] == check)
            .map(|finding| finding["detail"]["settings"].clone())
            .expect("found")
    };
    assert_eq!(
        settings_of("password_policy_below_baseline"),
        serde_json::json!(["min_length", "reject_breached"])
    );
    assert_eq!(
        settings_of("session_lifetime_above_baseline"),
        serde_json::json!(["absolute_timeout"])
    );

    // Score: 100 less 20 for the binding, 10 for each of the four medium
    // checks that fail, and 5 for each of the two low ones.
    let posture = world.posture().await;
    assert_eq!(posture["score"], 30, "{posture}");
    assert_eq!(
        posture["findings"],
        serde_json::json!({ "high": 1, "medium": 5, "low": 2, "accepted": 0 })
    );

    // Globex finds none of it.
    let globex = world.globex.clone();
    let (_, theirs) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture/findings",
            Some(&format!("Bearer {theirs}")),
            None,
        )
        .await;
    let checks: BTreeSet<&str> = read.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|finding| finding["check"].as_str().expect("check"))
        .collect();
    assert_eq!(
        checks,
        BTreeSet::from([
            "administrator_without_phishing_resistant_factor",
            "fewer_than_two_break_glass_accounts",
        ])
    );
}

#[tokio::test]
async fn keys_past_their_dates_and_roles_left_unused_are_found_in_time() {
    let world = world().await;
    let sealed = world.keep_acme_clean().await;
    let acme = world.acme.clone();
    let first = world
        .as_admin_now(Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let first = first.body["id"].as_str().expect("id").to_owned();
    // An auditor who never acts, one who opens the console, and a
    // break-glass account who holds a role and never uses it.
    let (reader, _) = world
        .person(&acme, "reader@example.com", &[Role::TenantAuditor])
        .await;
    let (opener, _) = world
        .person(&acme, "opener@example.com", &[Role::TenantAuditor])
        .await;
    world
        .authorization
        .assign(&acme, sealed[0], Role::TenantAuditor, Caller::system())
        .await
        .expect("role");
    for person in [reader, opener, sealed[0]] {
        world.give_key(person).await;
    }
    assert_eq!(world.findings_named().await, named(&[]));

    // Thirty days on, nobody has gone unused for more than 30 days yet.
    world.clock.advance(Duration::days(30));
    assert_eq!(world.findings_named().await, named(&[]));
    world
        .audit_event(
            &acme,
            "session.administrator_session_started",
            hodor_kernel::Actor::User(opener),
            serde_json::json!({}),
        )
        .await;
    // A sign-in is no use of a role.
    world
        .audit_event(
            &acme,
            "authentication.succeeded",
            hodor_kernel::Actor::User(reader),
            serde_json::json!({}),
        )
        .await;

    // A day later, the administrator, who acted on the first day, and the
    // reader are reported; the one who opened the console is not.
    world.clock.advance(Duration::days(1));
    let administrator = world.administrator.to_string();
    let mut found = world.findings_named().await;
    found.sort();
    let mut expected = named(&[
        ("administrator_role_unused", &administrator),
        ("administrator_role_unused", &reader.to_string()),
    ]);
    expected.sort();
    assert_eq!(found, expected);
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await
        .body;
    let mine = findings["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|finding| finding["object"]["id"] == administrator.as_str())
        .cloned()
        .expect("the administrator");
    assert_eq!(mine["severity"], "medium");
    assert_eq!(
        mine["detail"],
        serde_json::json!({
            "roles": ["tenant_administrator"],
            "last_used_at": "1970-01-01T00:00:00Z",
        })
    );
    assert_eq!(mine["since"], "1970-01-31T00:00:00Z");
    let theirs = findings["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|finding| finding["object"]["id"] == reader.to_string().as_str())
        .cloned()
        .expect("the reader");
    assert_eq!(theirs["detail"]["last_used_at"], serde_json::Value::Null);

    // A change by the administrator is a use.
    let created = world
        .as_admin_now(
            Method::POST,
            "/users",
            Some(serde_json::json!({ "email": "new@example.com" })),
        )
        .await;
    assert!(created.status.is_success(), "{}", created.body);
    assert_eq!(
        world.findings_named().await,
        named(&[("administrator_role_unused", &reader.to_string())])
    );

    // The signing key made on the first day is due on day 90: a day after,
    // the posture says rotation is not running.
    world.clock.advance(Duration::days(59));
    let present: Vec<String> = world
        .findings_named()
        .await
        .into_iter()
        .filter(|(check, _)| check.contains("signing_key"))
        .map(|(_, id)| id)
        .collect();
    assert!(present.is_empty(), "{present:?}");
    world
        .clock
        .advance(Duration::days(1) + Duration::seconds(1));
    let keys = |found: Vec<(String, String)>| -> Vec<(String, String)> {
        found
            .into_iter()
            .filter(|(check, _)| check.contains("signing_key"))
            .collect()
    };
    assert_eq!(
        keys(world.findings_named().await),
        named(&[("signing_key_past_rotation", &first)])
    );
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await
        .body;
    let key = findings["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|finding| finding["check"] == "signing_key_past_rotation")
        .cloned()
        .expect("the key");
    assert_eq!(key["object"]["type"], "key");
    assert_eq!(key["object"]["name"], "ES256");
    assert_eq!(key["detail"]["rotation_due_at"], "1970-04-01T00:00:00Z");
    assert_eq!(key["since"], "1970-04-02T00:00:00Z");

    // Rotated: the replaced version stays published for its day of
    // overlap, and a day after that it is reported.
    let rotated = world
        .as_admin_now(Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert!(keys(world.findings_named().await).is_empty());
    world
        .clock
        .advance(Duration::days(2) + Duration::seconds(1));
    assert_eq!(
        keys(world.findings_named().await),
        named(&[("retired_signing_key_still_published", &first)])
    );
}

#[tokio::test]
async fn an_accepted_finding_leaves_the_score_and_returns_when_its_acceptance_ends() {
    let world = world().await;
    let acme = world.acme.tenant_id().to_string();
    let accept = |body: serde_json::Value| {
        let world = &world;
        async move {
            world
                .as_admin_now(Method::POST, "/posture/acceptances", Some(body))
                .await
        }
    };
    let accepted = accept(serde_json::json!({
        "check": "fewer_than_two_break_glass_accounts",
        "object_id": acme,
        "reason": "  The second account is sealed on Monday  ",
        "days": 2,
    }))
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.body);
    let id = accepted.body["id"].as_str().expect("id").to_owned();
    assert_eq!(
        accepted.body,
        serde_json::json!({
            "id": id,
            "check": "fewer_than_two_break_glass_accounts",
            "object_id": acme,
            "reason": "The second account is sealed on Monday",
            "accepted_by": { "kind": "user", "id": world.administrator.to_string() },
            "accepted_at": "1970-01-01T00:00:00Z",
            "expires_at": "1970-01-03T00:00:00Z",
            "in_force": true,
        })
    );

    // It stays listed, with its acceptance, and leaves the score.
    let posture = world.posture().await;
    assert_eq!(posture["score"], 80);
    assert_eq!(
        posture["findings"],
        serde_json::json!({ "high": 1, "medium": 0, "low": 0, "accepted": 1 })
    );
    assert_eq!(posture["checks"][2]["accepted"], 1);
    assert_eq!(posture["checks"][2]["findings"], 0);
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await;
    let tenant = &of_check(&findings.body, "fewer_than_two_break_glass_accounts")[0];
    assert_eq!(tenant["accepted"]["id"], id.as_str());
    assert_eq!(
        tenant["accepted"]["reason"],
        "The second account is sealed on Monday"
    );
    assert_eq!(tenant["accepted"]["expires_at"], "1970-01-03T00:00:00Z");

    // When it ends, the finding counts again; the acceptance is listed as
    // ended.
    world.clock.advance(Duration::days(2));
    let posture = world.posture().await;
    assert_eq!(posture["score"], 60);
    assert_eq!(posture["findings"]["accepted"], 0);
    let findings = world
        .as_admin_now(Method::GET, "/posture/findings", None)
        .await;
    assert_eq!(
        of_check(&findings.body, "fewer_than_two_break_glass_accounts")[0]["accepted"],
        serde_json::Value::Null
    );
    let listed = world
        .as_admin_now(Method::GET, "/posture/acceptances", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"][0]["id"], id.as_str());
    assert_eq!(listed.body["items"][0]["in_force"], false);

    // Accepted again, it replaces the ended one; withdrawn, it counts at
    // once.
    let again = accept(serde_json::json!({
        "check": "fewer_than_two_break_glass_accounts",
        "object_id": acme,
        "reason": "Another week",
        "days": 7,
    }))
    .await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
    let again_id = again.body["id"].as_str().expect("id").to_owned();
    assert_ne!(again_id, id);
    let listed = world
        .as_admin_now(Method::GET, "/posture/acceptances", None)
        .await;
    assert_eq!(listed.body["items"].as_array().expect("items").len(), 1);
    assert_eq!(world.posture().await["score"], 80);
    let withdrawn = world
        .as_admin_now(
            Method::DELETE,
            &format!("/posture/acceptances/{again_id}"),
            None,
        )
        .await;
    assert_eq!(
        withdrawn.status,
        StatusCode::NO_CONTENT,
        "{}",
        withdrawn.body
    );
    assert_eq!(world.posture().await["score"], 60);
    let gone = world
        .as_admin_now(
            Method::DELETE,
            &format!("/posture/acceptances/{again_id}"),
            None,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "tenant.posture_acceptance_not_found");

    // Giving and withdrawing are in the audit log, under the person.
    world.record_audit().await;
    let records = world
        .as_admin_now(Method::GET, "/audit-records?limit=200", None)
        .await
        .body["items"]
        .as_array()
        .expect("items")
        .clone();
    let posture_records: Vec<&serde_json::Value> = records
        .iter()
        .filter(|record| {
            record["action"]
                .as_str()
                .is_some_and(|action| action.starts_with("tenant.posture_"))
                && record["action"] != "tenant.posture_worsened"
        })
        .collect();
    assert_eq!(posture_records.len(), 3, "{posture_records:?}");
    // When an acceptance ends or is withdrawn, the check fails again:
    // the posture got worse, as the system saw when it next kept a score.
    let worsened: Vec<&serde_json::Value> = records
        .iter()
        .filter(|record| record["action"] == "tenant.posture_worsened")
        .collect();
    assert!(!worsened.is_empty());
    assert!(worsened.iter().all(|record| record["actor"]
        == serde_json::json!({ "kind": "system" })
        && record["details"]["newly_failing"]
            == serde_json::json!(["fewer_than_two_break_glass_accounts"])));
    assert!(posture_records.iter().all(|record| {
        record["actor"]
            == serde_json::json!({ "kind": "user", "id": world.administrator.to_string() })
    }));
    assert!(posture_records.iter().any(|record| {
        record["action"] == "tenant.posture_finding_accepted"
            && record["details"]["reason"] == "Another week"
    }));
}

#[tokio::test]
async fn an_acceptance_names_a_finding_of_the_posture_and_breaks_no_rule() {
    let world = world().await;
    let acme = world.acme.tenant_id().to_string();
    let accept = |body: serde_json::Value| {
        let world = &world;
        async move {
            world
                .as_admin_now(Method::POST, "/posture/acceptances", Some(body))
                .await
        }
    };
    for (body, status, code) in [
        (
            serde_json::json!({ "check": "binding_fails_open", "object_id": acme, "reason": "why", "days": 7 }),
            StatusCode::NOT_FOUND,
            "tenant.posture_finding_not_found",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": "elsewhere", "reason": "why", "days": 7 }),
            StatusCode::NOT_FOUND,
            "tenant.posture_finding_not_found",
        ),
        (
            serde_json::json!({ "check": "audit_delivery_failing", "object_id": acme, "reason": "why", "days": 7 }),
            StatusCode::NOT_FOUND,
            "tenant.posture_finding_not_found",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": acme, "reason": "   ", "days": 7 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.posture_acceptance_invalid",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": acme, "reason": "x".repeat(501), "days": 7 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.posture_acceptance_invalid",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": acme, "reason": "why", "days": 0 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.posture_acceptance_invalid",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": acme, "reason": "why", "days": 91 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.posture_acceptance_invalid",
        ),
        (
            serde_json::json!({ "check": "fewer_than_two_break_glass_accounts", "object_id": acme, "reason": "why", "days": 7, "forever": true }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
        ),
    ] {
        let refused = accept(body.clone()).await;
        assert_eq!(refused.status, status, "{body}: {}", refused.body);
        assert_eq!(refused.code(), code, "{body}");
    }
    let unknown = world
        .as_admin_now(
            Method::DELETE,
            "/posture/acceptances/not-an-identifier",
            None,
        )
        .await;
    assert_eq!(unknown.code(), "tenant.posture_acceptance_not_found");

    // An auditor reads the acceptances and gives none.
    let tenant = world.acme.clone();
    let (_, auditor) = world
        .person(&tenant, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let refused = world
        .send(
            Method::POST,
            "/tenants/acme/api/v1/administration/posture/acceptances",
            Some(&format!("Bearer {auditor}")),
            Some(serde_json::json!({
                "check": "fewer_than_two_break_glass_accounts",
                "object_id": acme,
                "reason": "why",
                "days": 7,
            })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/posture/acceptances",
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["items"], serde_json::json!([]));

    // Globex accepts nothing of Acme's, and withdraws nothing of Acme's.
    let accepted = accept(serde_json::json!({
        "check": "fewer_than_two_break_glass_accounts",
        "object_id": acme,
        "reason": "why",
        "days": 7,
    }))
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED);
    let globex = world.globex.clone();
    let (_, theirs) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let as_globex = |method: Method, path: &str, body: Option<serde_json::Value>| {
        let world = &world;
        let theirs = theirs.clone();
        let path = format!("/tenants/globex/api/v1/administration{path}");
        async move {
            world
                .send(method, &path, Some(&format!("Bearer {theirs}")), body)
                .await
        }
    };
    let foreign = as_globex(
        Method::POST,
        "/posture/acceptances",
        Some(serde_json::json!({
            "check": "fewer_than_two_break_glass_accounts",
            "object_id": acme,
            "reason": "why",
            "days": 7,
        })),
    )
    .await;
    assert_eq!(foreign.code(), "tenant.posture_finding_not_found");
    let foreign = as_globex(
        Method::DELETE,
        &format!(
            "/posture/acceptances/{}",
            accepted.body["id"].as_str().expect("id")
        ),
        None,
    )
    .await;
    assert_eq!(foreign.code(), "tenant.posture_acceptance_not_found");
    let listed = as_globex(Method::GET, "/posture/acceptances", None).await;
    assert_eq!(listed.body["items"], serde_json::json!([]));
    assert_eq!(
        as_globex(Method::GET, "/posture", None).await.body["findings"]["accepted"],
        0
    );
    assert_eq!(world.posture().await["findings"]["accepted"], 1);
}

#[tokio::test]
async fn the_live_signals_count_the_last_24_hours_and_the_changes_are_administrative() {
    use hodor_authorization::api::DecisionLogStore as _;
    use hodor_kernel::Actor;

    let world = world().await;
    let acme = world.acme.clone();
    let globex = world.globex.clone();
    // Two days of events: those of the first day are past the window.
    world
        .audit_event(
            &acme,
            "authentication.failed",
            Actor::Anonymous,
            serde_json::json!({}),
        )
        .await;
    world
        .clock
        .advance(Duration::days(1) + Duration::minutes(30));
    for (action, details) in [
        ("authentication.failed", serde_json::json!({})),
        ("authentication.failed", serde_json::json!({})),
        ("authentication.locked_out", serde_json::json!({})),
        (
            "oauth.refresh_token_family_revoked",
            serde_json::json!({ "reason": "refresh_token_reused" }),
        ),
        (
            "oauth.refresh_token_family_revoked",
            serde_json::json!({ "reason": "revoked_by_client" }),
        ),
    ] {
        world
            .audit_event(&acme, action, Actor::Anonymous, details.clone())
            .await;
        world
            .audit_event(&globex, action, Actor::Anonymous, details)
            .await;
    }
    world.clock.advance(Duration::hours(3));
    world
        .audit_event(
            &acme,
            "authentication.succeeded",
            Actor::User(world.administrator),
            serde_json::json!({}),
        )
        .await;
    world
        .audit_event(
            &acme,
            "session.raised",
            Actor::User(world.administrator),
            serde_json::json!({}),
        )
        .await;
    let mut denied = hodor_authorization::testing::sample_decision_record(
        0,
        hodor_authorization::api::Effect::Deny,
        "ana",
    );
    denied.decided_at = hodor_kernel::Clock::now(world.clock.as_ref());
    let mut allowed = denied.clone();
    allowed.decision_id = hodor_authorization::api::DecisionId::generate();
    allowed.effect = hodor_authorization::api::Effect::Allow;
    let mut uow = world.units_of_work.begin(&acme).await.expect("begin");
    world
        .decisions
        .append(uow.as_mut(), &[denied, allowed])
        .await
        .expect("recorded");
    uow.commit().await.expect("commit");

    let signals = world
        .as_admin_now(Method::GET, "/posture/signals", None)
        .await;
    assert_eq!(signals.status, StatusCode::OK, "{}", signals.body);
    assert_eq!(signals.body["from"], "1970-01-01T03:00:00Z");
    assert_eq!(signals.body["until"], "1970-01-02T03:30:00Z");
    let of = |name: &str| {
        signals.body["signals"]
            .as_array()
            .expect("signals")
            .iter()
            .find(|signal| signal["signal"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}"))
    };
    let names: Vec<&str> = signals.body["signals"]
        .as_array()
        .expect("signals")
        .iter()
        .map(|signal| signal["signal"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        [
            "sign_ins_succeeded",
            "sign_ins_failed",
            "lockouts",
            "step_ups",
            "refresh_token_reuse",
            "authorization_denials",
        ]
    );
    let failed = of("sign_ins_failed");
    assert_eq!(failed["total"], 2, "the first day's failure is past");
    let hours = failed["hours"].as_array().expect("hours");
    assert_eq!(hours.len(), 25);
    assert_eq!(hours[21], 2, "at 00:30 of the second day");
    for (name, total, hour) in [
        ("sign_ins_succeeded", 1, 24),
        ("lockouts", 1, 21),
        ("step_ups", 1, 24),
        ("refresh_token_reuse", 1, 21),
        ("authorization_denials", 1, 24),
    ] {
        let signal = of(name);
        assert_eq!(signal["total"], total, "{name}");
        assert_eq!(signal["hours"][hour], total, "{name}");
    }

    // The changes: the administrator's, not the sign-ins, nor the system's.
    let (person, _) = world.person(&acme, "ana@example.com", &[]).await;
    let suspended = world
        .as_admin_now(
            Method::POST,
            &format!("/users/{person}:suspend"),
            Some(serde_json::json!({ "reason": "left" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK, "{}", suspended.body);
    world.record_audit().await;
    let changes = world
        .as_admin_now(Method::GET, "/posture/changes", None)
        .await;
    assert_eq!(changes.status, StatusCode::OK, "{}", changes.body);
    let actions: Vec<&str> = changes.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|record| record["action"].as_str().expect("action"))
        .collect();
    assert_eq!(actions, ["identity.user_suspended"], "{}", changes.body);
    assert!(changes.body["items"][0]["sequence"].is_number());

    // Globex counts its own.
    let (_, theirs) = world
        .person(
            &globex,
            "admin@globex.example.com",
            &[Role::TenantAdministrator],
        )
        .await;
    let read = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture/signals",
            Some(&format!("Bearer {theirs}")),
            None,
        )
        .await;
    let totals: Vec<u64> = read.body["signals"]
        .as_array()
        .expect("signals")
        .iter()
        .map(|signal| signal["total"].as_u64().expect("total"))
        .collect();
    assert_eq!(totals, [0, 2, 1, 0, 1, 0]);
    let read = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/posture/changes",
            Some(&format!("Bearer {theirs}")),
            None,
        )
        .await;
    assert_eq!(read.body["items"], serde_json::json!([]));
}

// A person's data, exported on their request: Issue-177, Decision 0122.

impl World {
    /// Records an event of `tenant` with an address, as a request would.
    async fn audit_event_from(
        &self,
        tenant: &TenantContext,
        action: &str,
        actor: hodor_kernel::Actor,
        address: &str,
        details: serde_json::Value,
    ) {
        self.record_audit().await;
        let event = hodor_kernel::EventEnvelope {
            metadata: hodor_kernel::EventMetadata {
                event_id: hodor_kernel::EventId::generate(),
                tenant_id: tenant.tenant_id(),
                occurred_at: hodor_kernel::Clock::now(self.clock.as_ref()),
                actor,
                correlation_id: hodor_kernel::CorrelationId::generate(),
                address: Some(address.parse().expect("an address")),
            },
            event_type: action.to_owned(),
            payload: details,
        };
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.audit
            .handle(uow.as_mut(), &event)
            .await
            .expect("recorded");
        uow.commit().await.expect("commit");
    }
}

#[tokio::test]
async fn an_administrator_exports_a_persons_data_and_nothing_of_anyone_else() {
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let (bia, _) = world.person(&acme, "bia@example.com", &[]).await;
    world.give_application(ana).await;
    world.give_key(ana).await;
    world.start_session(ana).await;
    world.start_session(bia).await;
    let suspended = world
        .as_administrator(
            Method::POST,
            &format!("/users/{ana}:suspend"),
            Some(serde_json::json!({ "reason": "a check of the account" })),
        )
        .await;
    assert_eq!(suspended.status, StatusCode::OK);
    use hodor_kernel::Actor;
    world
        .audit_event_from(
            &acme,
            "identity.profile_changed",
            Actor::User(ana),
            "198.51.100.1",
            serde_json::json!({ "user_id": ana.to_string() }),
        )
        .await;
    world
        .audit_event_from(
            &acme,
            "identity.profile_changed",
            Actor::User(world.administrator),
            "198.51.100.2",
            serde_json::json!({ "user_id": ana.to_string() }),
        )
        .await;
    world
        .audit_event_from(
            &acme,
            "test.both_named",
            Actor::System,
            "198.51.100.3",
            serde_json::json!({ "user_id": ana.to_string(), "other": [{ "who": bia.to_string() }] }),
        )
        .await;
    world
        .audit_event_from(
            &acme,
            "identity.profile_changed",
            Actor::User(bia),
            "198.51.100.4",
            serde_json::json!({ "user_id": bia.to_string() }),
        )
        .await;
    world.record_audit().await;

    let export = world
        .as_administrator(Method::GET, &format!("/users/{ana}/export"), None)
        .await;

    assert_eq!(export.status, StatusCode::OK, "{}", export.body);
    assert_eq!(
        export.headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=\"hodor-acme-{ana}.json\"").as_str()
    );
    assert_eq!(export.headers[header::CACHE_CONTROL], "no-store");
    let body = &export.body;
    assert_eq!(body["export"], "hodor.personal_data.v1");
    assert_eq!(body["tenant"], "acme");
    assert_eq!(body["person"]["id"], ana.to_string());
    assert_eq!(body["person"]["status"], "suspended");
    assert_eq!(body["person"]["identifiers"][0]["value"], "ana@example.com");
    assert_eq!(body["factors"]["authenticator_application"], true);
    assert_eq!(body["factors"]["keys"].as_array().map(Vec::len), Some(1));
    let sessions = body["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 1, "ana's only: {sessions:?}");
    assert_eq!(sessions[0]["address"], "203.0.113.9");
    assert_eq!(
        sessions[0]["end_reason"], "user_suspended",
        "the suspension ended it, and the export keeps it"
    );

    let records = body["audit_records"]["records"]
        .as_array()
        .expect("records");
    let by_address = |address: &str| {
        records
            .iter()
            .filter(|record| record["address"] == address)
            .count()
    };
    assert_eq!(by_address("198.51.100.1"), 1, "her own request's address");
    assert_eq!(by_address("198.51.100.2"), 0, "never an administrator's");
    assert_eq!(by_address("198.51.100.3"), 0, "never Hodor's");
    assert!(
        records
            .iter()
            .any(|record| record["action"] == "identity.user_suspended"
                && record["actor"] == "another_user"),
        "{records:?}"
    );
    let both = records
        .iter()
        .find(|record| record["action"] == "test.both_named")
        .expect("the record naming both");
    assert_eq!(both["details"], serde_json::Value::Null);
    assert_eq!(both["names_another_user"], true);
    assert_eq!(body["audit_records"]["more"], false);

    // Nothing of anyone else, and no secret, anywhere in the file.
    let text = export.body.to_string();
    for other in [
        bia.to_string(),
        world.administrator.to_string(),
        "bia@example.com".to_owned(),
        "198.51.100.4".to_owned(),
        world.administrator_token.clone(),
    ] {
        assert!(!text.contains(&other), "the export holds {other}");
    }
    // `password` is a method of the session; nothing of the password is.
    for secret in ["secret", "token_hash", "subject", "code_hash", "hash"] {
        assert!(!text.contains(secret), "the export names {secret}");
    }

    // Recorded, with the administrator as the actor.
    world.record_audit().await;
    let recorded = world
        .as_administrator(
            Method::GET,
            "/audit-records?filter[action]=identity.personal_data_exported",
            None,
        )
        .await;
    let items = recorded.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["actor"]["id"], world.administrator.to_string());
}

#[tokio::test]
async fn only_an_administrator_of_the_persons_tenant_exports_their_data() {
    let world = world().await;
    let acme = world.acme.clone();
    let globex = world.globex.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let (stranger, globex_administrator) = world
        .person(
            &globex,
            "admin@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let path = format!("/tenants/acme/api/v1/administration/users/{ana}/export");

    let refused = world
        .send(Method::GET, &path, Some(&format!("Bearer {auditor}")), None)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let elsewhere = world
        .send(
            Method::GET,
            &path,
            Some(&format!("Bearer {globex_administrator}")),
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED);

    // Acme's administrator names a person of Globex: there is none in
    // Acme, and Globex's interface does not take Acme's token.
    let missing = world
        .as_administrator(Method::GET, &format!("/users/{stranger}/export"), None)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "identity.user_not_found");
    let across = world
        .send(
            Method::GET,
            &format!("/tenants/globex/api/v1/administration/users/{stranger}/export"),
            Some(&format!("Bearer {}", world.administrator_token)),
            None,
        )
        .await;
    assert_eq!(across.status, StatusCode::UNAUTHORIZED);
    world.record_audit().await;
    let recorded = world
        .as_administrator(
            Method::GET,
            "/audit-records?filter[action]=identity.personal_data_exported",
            None,
        )
        .await;
    assert_eq!(
        recorded.body["items"].as_array().map(Vec::len),
        Some(0),
        "a refused export records nothing"
    );
}

#[tokio::test]
async fn the_read_of_a_user_says_when_a_deletion_they_asked_for_is_due() {
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let read = world
        .as_administrator(Method::GET, &format!("/users/{ana}"), None)
        .await;
    assert_eq!(read.body["deletion_due_at"], serde_json::Value::Null);

    world
        .identity
        .request_deletion(&acme, ana, Duration::days(14), Caller::system())
        .await
        .expect("asked");
    let read = world
        .as_administrator(Method::GET, &format!("/users/{ana}"), None)
        .await;
    assert!(read.body["deletion_due_at"].is_string(), "{}", read.body);
}

#[tokio::test]
async fn an_administrator_names_the_security_contacts_and_turns_alerts_off_in_their_tenant_only() {
    let world = world().await;
    let read = world.as_administrator(Method::GET, "/alerts", None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.body["security_contacts"], serde_json::json!([]));
    assert_eq!(read.body["updated_at"], serde_json::Value::Null);
    let alerts = read.body["alerts"].as_array().expect("alerts");
    assert_eq!(alerts.len(), 5);
    assert_eq!(
        alerts[3],
        serde_json::json!({
            "alert": "break_glass_account_used",
            "severity": "high",
            "event_type": "identity.break_glass_account_used",
            "on": true,
        })
    );
    let tag = read
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("a tag")
        .to_owned();

    let replaced = world
        .as_administrator_with(
            Method::PUT,
            "/alerts",
            &[("if-match", &tag)],
            Some(serde_json::json!({
                "security_contacts": ["security@acme.example"],
                "turned_off": ["policy_published"],
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(
        replaced.body["security_contacts"],
        serde_json::json!(["security@acme.example"])
    );
    assert_eq!(replaced.body["alerts"][2]["on"], false);
    assert_eq!(replaced.body["updated_at"], "1970-01-01T00:00:00Z");
    let stale = world
        .as_administrator_with(
            Method::PUT,
            "/alerts",
            &[("if-match", &tag)],
            Some(serde_json::json!({ "security_contacts": [], "turned_off": [] })),
        )
        .await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.body
    );

    for (body, code) in [
        (
            serde_json::json!({ "security_contacts": ["not an address"], "turned_off": [] }),
            "webhooks.security_contacts_invalid",
        ),
        (
            serde_json::json!({ "security_contacts": [], "turned_off": ["everything"] }),
            "webhooks.alert_unknown",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/alerts", Some(body))
            .await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, code)
        );
    }

    // Globex's administrator sees Globex's choices, untouched.
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/alerts",
            Some(&format!("Bearer {globex_token}")),
            None,
        )
        .await;
    assert_eq!(theirs.status, StatusCode::OK);
    assert_eq!(theirs.body["security_contacts"], serde_json::json!([]));
    assert!(
        theirs.body["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .all(|alert| alert["on"] == true)
    );
}

#[tokio::test]
async fn an_administrator_makes_retries_rotates_and_removes_audit_streams_kept_by_their_tenant() {
    let world = world().await;
    let made = world
        .as_administrator(
            Method::POST,
            "/audit-streams",
            Some(serde_json::json!({
                "format": "syslog",
                "address": "siem.acme.example:6514",
                "description": "Our security event management system",
            })),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.body["secret"], serde_json::Value::Null);
    assert_eq!(
        made.headers
            .get(header::CACHE_CONTROL)
            .map(|value| value.as_bytes()),
        Some(b"no-store".as_slice())
    );
    let syslog = made.body["audit_stream"]["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    assert_eq!(made.body["audit_stream"]["status"], "delivering");
    assert_eq!(
        made.body["audit_stream"]["certificate_authority"],
        serde_json::Value::Null
    );
    assert_eq!(made.body["audit_stream"]["secrets"], serde_json::json!([]));

    let json_lines = world
        .as_administrator(
            Method::POST,
            "/audit-streams",
            Some(serde_json::json!({
                "format": "json_lines",
                "address": "https://siem.acme.example/hodor",
            })),
        )
        .await;
    assert_eq!(
        json_lines.status,
        StatusCode::CREATED,
        "{}",
        json_lines.body
    );
    let secret = json_lines.body["secret"]
        .as_str()
        .expect("shown once")
        .to_owned();
    assert!(secret.starts_with("whsec_"));
    let json_lines = json_lines.body["audit_stream"]["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();

    let listed = world
        .as_administrator(Method::GET, "/audit-streams", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        listed.body["items"][0]["id"],
        syslog.as_str(),
        "oldest first"
    );
    assert!(!listed.body.to_string().contains(&secret));

    let read = world
        .as_administrator(Method::GET, &format!("/audit-streams/{syslog}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let tag = read
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("a tag")
        .to_owned();
    world.clock.advance(Duration::minutes(5));
    let retried = world
        .as_administrator_with(
            Method::POST,
            &format!("/audit-streams/{syslog}:retry"),
            &[("if-match", &tag)],
            None,
        )
        .await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.body);
    assert_eq!(retried.body["next_attempt_at"], "1970-01-01T00:05:00Z");
    let stale = world
        .as_administrator_with(
            Method::DELETE,
            &format!("/audit-streams/{syslog}"),
            &[("if-match", &tag)],
            None,
        )
        .await;
    assert_eq!(
        stale.status,
        StatusCode::PRECONDITION_FAILED,
        "{}",
        stale.body
    );

    let rotated = world
        .as_administrator(
            Method::POST,
            &format!("/audit-streams/{json_lines}:rotate-secret"),
            Some(serde_json::json!({ "overlap_hours": 1 })),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert_ne!(rotated.body["secret"].as_str(), Some(secret.as_str()));
    assert_eq!(
        rotated.body["audit_stream"]["secrets"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    let without = world
        .as_administrator(
            Method::POST,
            &format!("/audit-streams/{syslog}:rotate-secret"),
            None,
        )
        .await;
    assert_eq!(
        (without.status, without.code()),
        (StatusCode::CONFLICT, "webhooks.audit_stream_without_secret")
    );
    let unknown = world
        .as_administrator(
            Method::POST,
            &format!("/audit-streams/{syslog}:pause"),
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    for (body, code) in [
        (
            serde_json::json!({ "format": "cef", "address": "siem.acme.example:6514" }),
            "webhooks.audit_stream_format_unknown",
        ),
        (
            serde_json::json!({ "format": "syslog", "address": "localhost:6514" }),
            "webhooks.audit_stream_address_forbidden",
        ),
        (
            serde_json::json!({ "format": "json_lines", "address": "http://siem.acme.example/" }),
            "webhooks.audit_stream_address_invalid",
        ),
        (
            serde_json::json!({
                "format": "json_lines",
                "address": "https://siem.acme.example/",
                "certificate_authority": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            }),
            "webhooks.audit_stream_certificate_authority_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, "/audit-streams", Some(body))
            .await;
        assert_eq!(
            (refused.status, refused.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, code),
            "{}",
            refused.body
        );
    }

    // Globex's administrator finds none of Acme's streams.
    let (_, globex_token) = world
        .person(
            &world.globex,
            "root@globex.example",
            &[Role::TenantAdministrator],
        )
        .await;
    let globex = format!("Bearer {globex_token}");
    let theirs = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/audit-streams",
            Some(&globex),
            None,
        )
        .await;
    assert_eq!(theirs.body["items"], serde_json::json!([]));
    for (method, path) in [
        (
            Method::GET,
            format!("/tenants/globex/api/v1/administration/audit-streams/{syslog}"),
        ),
        (
            Method::DELETE,
            format!("/tenants/globex/api/v1/administration/audit-streams/{syslog}"),
        ),
        (
            Method::POST,
            format!("/tenants/globex/api/v1/administration/audit-streams/{syslog}:retry"),
        ),
        (
            Method::POST,
            format!(
                "/tenants/globex/api/v1/administration/audit-streams/{json_lines}:rotate-secret"
            ),
        ),
    ] {
        let reply = world.send(method, &path, Some(&globex), None).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::NOT_FOUND, "webhooks.audit_stream_not_found"),
            "{path}"
        );
    }

    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/audit-streams/{json_lines}"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(world.streams.streams_of(world.acme.tenant_id()).len(), 1);
    world.record_audit().await;
    let records = world
        .as_administrator(Method::GET, "/audit-records", None)
        .await;
    let actions = records.body.to_string();
    for action in [
        "webhooks.audit_stream_created",
        "webhooks.audit_stream_retry_requested",
        "webhooks.audit_stream_secret_rotated",
        "webhooks.audit_stream_removed",
    ] {
        assert!(actions.contains(action), "{action}");
    }
    assert!(!actions.contains("whsec_"));
}

#[tokio::test]
async fn without_keys_only_streams_of_syslog_are_made() {
    let world = world_with_keys(false).await;
    let refused = world
        .as_administrator(
            Method::POST,
            "/audit-streams",
            Some(serde_json::json!({ "format": "json_lines", "address": "https://siem.acme.example/" })),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code()),
        (StatusCode::SERVICE_UNAVAILABLE, "webhooks.not_configured")
    );
    let made = world
        .as_administrator(
            Method::POST,
            "/audit-streams",
            Some(serde_json::json!({ "format": "syslog", "address": "siem.acme.example:6514" })),
        )
        .await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
}

#[tokio::test]
async fn a_failing_audit_stream_is_a_finding_of_the_posture_until_it_delivers() {
    let world = world().await;
    let made = world
        .as_administrator(
            Method::POST,
            "/audit-streams",
            Some(serde_json::json!({ "format": "syslog", "address": "siem.acme.example:6514" })),
        )
        .await;
    let stream = made.body["audit_stream"]["id"]
        .as_str()
        .expect("an identifier")
        .to_owned();
    world.streams.append(
        world.acme.tenant_id(),
        Timestamp::UNIX_EPOCH,
        "session.started",
    );
    world
        .syslog
        .fail("siem.acme.example:6514", Some("http.unreachable"));
    let sender = hodor_webhooks::api::AuditStreamSender::new(
        hodor_webhooks::api::StreamSenderPorts {
            units_of_work: Arc::new(world.units_of_work.clone()),
            streams: Arc::new(world.streams.clone()),
            due: Arc::new(world.streams.clone()),
            records: Arc::new(world.streams.clone()),
            secrets: Arc::new(FakeSecretBox),
            http: Arc::new(world.endpoints.clone()),
            syslog: Arc::new(world.syslog.clone()),
            hmac: Arc::new(hodor_webhooks::testing::FakeHmac),
            clock: world.clock.clone(),
        },
        hodor_webhooks::api::StreamSettings::default(),
    );
    let attempt = || async {
        for lease in sender.lease_due(8).await.expect("lease") {
            sender.send(lease).await.expect("send");
        }
    };
    let findings = || async {
        let reply = world
            .as_admin_now(Method::GET, "/posture/findings", None)
            .await;
        of_check(&reply.body, "audit_stream_failing")
    };
    for attempt_number in 1..=7 {
        attempt().await;
        world
            .clock
            .advance(hodor_webhooks::api::RetryPolicy::DEFAULT.wait_after(attempt_number));
    }
    assert_eq!(findings().await, serde_json::json!([]), "still trying");
    attempt().await;
    let found = findings().await;
    assert_eq!(found.as_array().map(Vec::len), Some(1), "{found}");
    assert_eq!(found[0]["severity"], "high");
    assert_eq!(
        found[0]["object"],
        serde_json::json!({ "type": "audit_stream", "id": stream, "name": "syslog" })
    );
    assert_eq!(found[0]["detail"]["attempts"], 8);
    assert_eq!(found[0]["detail"]["place"], 0);

    world.syslog.fail("siem.acme.example:6514", None);
    let retried = world
        .as_admin_now(
            Method::POST,
            &format!("/audit-streams/{stream}:retry"),
            None,
        )
        .await;
    assert_eq!(retried.status, StatusCode::OK);
    attempt().await;
    assert_eq!(findings().await, serde_json::json!([]), "delivering again");
}

/// Claims `name` in Acme and answers its body.
async fn claim_domain(world: &World, name: &str) -> serde_json::Value {
    let claimed = world
        .as_administrator(
            Method::POST,
            "/domains",
            Some(serde_json::json!({ "name": name })),
        )
        .await;
    assert_eq!(claimed.status, StatusCode::CREATED, "{}", claimed.body);
    claimed.body
}

/// Publishes the record of a claimed domain's body, alone at its name.
fn publish(world: &World, domain: &serde_json::Value) {
    world.dns.answer(
        domain["record"]["name"].as_str().expect("name"),
        hodor_tenant::api::TxtAnswer::Records(vec![
            domain["record"]["value"]
                .as_str()
                .expect("value")
                .to_owned(),
        ]),
    );
}

#[tokio::test]
async fn an_administrator_claims_verifies_and_releases_a_domain() {
    let world = world().await;
    let claimed = claim_domain(&world, "Example.COM.").await;
    let id = claimed["id"].as_str().expect("id").to_owned();
    assert_eq!(claimed["name"], "example.com");
    assert_eq!(claimed["status"], "unverified");
    assert_eq!(claimed["record"]["type"], "TXT");
    assert_eq!(claimed["record"]["name"], "_hodor-challenge.example.com");
    let value = claimed["record"]["value"].as_str().expect("value");
    assert!(value.starts_with("hodor-domain-verification="));
    assert_eq!(value.len(), "hodor-domain-verification=".len() + 43);
    assert_eq!(claimed["claimed_by"]["kind"], "user");
    for absent in [
        "verified_at",
        "last_check",
        "failing_since",
        "lookup_failing_since",
        "lost_at",
        "next_check_at",
    ] {
        assert_eq!(claimed[absent], serde_json::Value::Null, "{absent}");
    }

    // Not published yet: the check says so, and the domain stays.
    let read = world
        .as_administrator(Method::GET, &format!("/domains/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    let tag = read
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("a tag")
        .to_owned();
    let missing = world
        .as_administrator_with(
            Method::POST,
            &format!("/domains/{id}:verify"),
            &[("if-match", &tag)],
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::OK, "{}", missing.body);
    assert_eq!(missing.body["status"], "unverified");
    assert_eq!(missing.body["last_check"]["outcome"], "record_missing");
    // The tag read before the check no longer matches.
    let stale = world
        .as_administrator_with(
            Method::POST,
            &format!("/domains/{id}:verify"),
            &[("if-match", &tag)],
            None,
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    publish(&world, &claimed);
    let verified = world
        .as_administrator(Method::POST, &format!("/domains/{id}:verify"), None)
        .await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.body);
    assert_eq!(verified.body["status"], "verified");
    assert_eq!(verified.body["last_check"]["outcome"], "found");
    assert_eq!(verified.body["verified_at"], "1970-01-01T00:00:00Z");
    assert_eq!(verified.body["next_check_at"], "1970-01-02T00:00:00Z");
    assert_eq!(verified.body["record"], claimed["record"]);

    let listed = world.as_administrator(Method::GET, "/domains", None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["items"], serde_json::json!([verified.body]));

    let released = world
        .as_administrator(Method::DELETE, &format!("/domains/{id}"), None)
        .await;
    assert_eq!(released.status, StatusCode::NO_CONTENT, "{}", released.body);
    let gone = world
        .as_administrator(Method::GET, &format!("/domains/{id}"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "tenant.domain_not_found");

    let types: Vec<String> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type.starts_with("tenant.domain"))
        .map(|event| {
            assert!(!event.payload.to_string().contains(value));
            event.event_type
        })
        .collect();
    assert_eq!(
        types,
        [
            "tenant.domain_claimed",
            "tenant.domain_verified",
            "tenant.domain_released"
        ]
    );
}

#[tokio::test]
async fn a_domain_claim_that_breaks_a_rule_is_refused_with_its_code() {
    let world = world().await;
    let claimed = claim_domain(&world, "example.com").await;
    for (body, status, code) in [
        (
            serde_json::json!({ "name": "ana@example.com" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.domain_name_invalid",
        ),
        (
            serde_json::json!({ "name": "printer.local" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant.domain_name_invalid",
        ),
        (
            serde_json::json!({ "name": "EXAMPLE.com" }),
            StatusCode::CONFLICT,
            "tenant.domain_already_claimed",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, "/domains", Some(body.clone()))
            .await;
        assert_eq!(refused.status, status, "{body}");
        assert_eq!(refused.code(), code, "{body}");
    }
    let unknown_field = world
        .as_administrator(
            Method::POST,
            "/domains",
            Some(serde_json::json!({ "name": "b.example.com", "token": "mine" })),
        )
        .await;
    assert_eq!(unknown_field.status, StatusCode::UNPROCESSABLE_ENTITY);

    let id = claimed["id"].as_str().expect("id");
    for (method, path) in [
        (
            Method::GET,
            "/domains/0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f".to_owned(),
        ),
        (Method::GET, "/domains/not-an-identifier".to_owned()),
        (
            Method::POST,
            "/domains/0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f:verify".to_owned(),
        ),
        (
            Method::DELETE,
            "/domains/0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f".to_owned(),
        ),
    ] {
        let reply = world.as_administrator(method.clone(), &path, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(reply.code(), "tenant.domain_not_found", "{method} {path}");
    }
    let no_action = world
        .as_administrator(Method::POST, &format!("/domains/{id}:check"), None)
        .await;
    assert_eq!(no_action.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_name_another_tenant_holds_is_refused_without_naming_it() {
    let world = world().await;
    let globex = world.globex.clone();
    let (_, token) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let globex_claim = world
        .send(
            Method::POST,
            "/tenants/globex/api/v1/administration/domains",
            Some(&format!("Bearer {token}")),
            Some(serde_json::json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(
        globex_claim.status,
        StatusCode::CREATED,
        "{}",
        globex_claim.body
    );
    publish(&world, &globex_claim.body);
    let globex_id = globex_claim.body["id"].as_str().expect("id");
    let proved = world
        .send(
            Method::POST,
            &format!("/tenants/globex/api/v1/administration/domains/{globex_id}:verify"),
            Some(&format!("Bearer {token}")),
            None,
        )
        .await;
    assert_eq!(proved.body["status"], "verified", "{}", proved.body);

    let taken = world
        .as_administrator(
            Method::POST,
            "/domains",
            Some(serde_json::json!({ "name": "example.com" })),
        )
        .await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(taken.code(), "tenant.domain_taken");
    assert!(!taken.body.to_string().contains("globex"));

    // Acme cannot read, verify or release Globex's domain by its
    // identifier, nor list it.
    for (method, path) in [
        (Method::GET, format!("/domains/{globex_id}")),
        (Method::POST, format!("/domains/{globex_id}:verify")),
        (Method::DELETE, format!("/domains/{globex_id}")),
    ] {
        let reply = world.as_administrator(method.clone(), &path, None).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let listed = world.as_administrator(Method::GET, "/domains", None).await;
    assert_eq!(listed.body["items"], serde_json::json!([]));
}

#[tokio::test]
async fn an_auditor_reads_domains_and_changes_none() {
    let world = world().await;
    let claimed = claim_domain(&world, "example.com").await;
    let id = claimed["id"].as_str().expect("id");
    let acme = world.acme.clone();
    let (_, token) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let bearer = format!("Bearer {token}");
    let base = "/tenants/acme/api/v1/administration";
    for path in ["/domains".to_owned(), format!("/domains/{id}")] {
        let reply = world
            .send(Method::GET, &format!("{base}{path}"), Some(&bearer), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
    }
    for (method, path, body) in [
        (
            Method::POST,
            "/domains".to_owned(),
            Some(serde_json::json!({ "name": "other.example.com" })),
        ),
        (Method::POST, format!("/domains/{id}:verify"), None),
        (Method::DELETE, format!("/domains/{id}"), None),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("{base}{path}"),
                Some(&bearer),
                body,
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn the_posture_finds_a_failing_domain_one_whose_lookups_fail_and_a_lost_one() {
    let world = world().await;
    let failing = claim_domain(&world, "failing.example.com").await;
    let lost = claim_domain(&world, "lost.example.com").await;
    let unanswered = claim_domain(&world, "unanswered.example.com").await;
    claim_domain(&world, "unproved.example.com").await;
    let acme = world.acme.tenant_id();
    let id_of = |body: &serde_json::Value| {
        hodor_tenant::api::TenantDomainId::from_uuid(
            body["id"].as_str().expect("id").parse().expect("uuid"),
        )
    };
    let start = Timestamp::UNIX_EPOCH;
    use hodor_tenant::api::CheckOutcome;
    world.domains.change(acme, id_of(&failing), |domain| {
        domain.record_check(CheckOutcome::Found, start);
        domain.record_check(CheckOutcome::RecordMismatch, start + Duration::days(1));
    });
    world.domains.change(acme, id_of(&lost), |domain| {
        domain.record_check(CheckOutcome::Found, start);
        domain.record_check(CheckOutcome::RecordMissing, start + Duration::days(1));
        domain.record_check(CheckOutcome::RecordMissing, start + Duration::days(4));
    });
    world.domains.change(acme, id_of(&unanswered), |domain| {
        domain.record_check(CheckOutcome::Found, start);
        domain.record_check(CheckOutcome::LookupFailed, start + Duration::days(1));
        domain.record_check(CheckOutcome::LookupFailed, start + Duration::days(5));
    });
    let reply = world
        .as_administrator(Method::GET, "/posture/findings", None)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let found = of_check(&reply.body, "domain_verification_failing");
    let found = found.as_array().expect("findings");
    assert_eq!(found.len(), 3, "{found:?}");
    let failing_finding = found
        .iter()
        .find(|finding| finding["object"]["name"] == "failing.example.com")
        .expect("the failing domain");
    assert_eq!(failing_finding["severity"], "medium");
    assert_eq!(failing_finding["object"]["type"], "domain");
    assert_eq!(failing_finding["object"]["id"], failing["id"]);
    assert_eq!(failing_finding["detail"]["status"], "failing");
    assert_eq!(failing_finding["detail"]["outcome"], "record_mismatch");
    assert_eq!(
        failing_finding["detail"]["lost_at"],
        serde_json::Value::Null
    );
    assert_eq!(failing_finding["since"], "1970-01-02T00:00:00Z");
    let lost_finding = found
        .iter()
        .find(|finding| finding["object"]["name"] == "lost.example.com")
        .expect("the lost domain");
    assert_eq!(lost_finding["detail"]["status"], "unverified");
    assert_eq!(lost_finding["detail"]["lost_at"], "1970-01-05T00:00:00Z");
    // Its lookups fail: still verified, and the finding says why.
    let unanswered_finding = found
        .iter()
        .find(|finding| finding["object"]["name"] == "unanswered.example.com")
        .expect("the domain whose lookups fail");
    assert_eq!(unanswered_finding["detail"]["status"], "verified");
    assert_eq!(unanswered_finding["detail"]["outcome"], "lookup_failed");
    assert_eq!(unanswered_finding["since"], "1970-01-02T00:00:00Z");
    let read = world
        .as_administrator(
            Method::GET,
            &format!("/domains/{}", unanswered["id"].as_str().expect("id")),
            None,
        )
        .await;
    assert_eq!(read.body["status"], "verified");
    assert_eq!(read.body["lookup_failing_since"], "1970-01-02T00:00:00Z");
}

#[tokio::test]
async fn an_administrator_adds_apple_whose_key_is_never_written_out() {
    use hodor_adapters_crypto::testing::SigningKey;
    let world = world().await;
    let key = SigningKey::p256();
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "apple",
                "kind": "apple",
                "display_name": "Apple",
                "client_id": "com.example.signin",
                "client_secret": key.p8(),
                "apple": { "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["issuer"], "https://appleid.apple.com");
    assert_eq!(created.body["scopes"], serde_json::json!(["name", "email"]));
    assert_eq!(
        created.body["apple"],
        serde_json::json!({ "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" })
    );
    assert_eq!(created.body["microsoft"], serde_json::Value::Null);
    assert_eq!(
        created.body["callback_address"],
        "https://auth.example/tenants/acme/interaction/sign-in/providers/apple/form-post",
        "Apple posts its answer to the form post address"
    );
    let written = created.body.to_string();
    let body: String = key
        .p8()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(!written.contains(&body) && !written.contains("PRIVATE KEY"));
    let id = created.body["id"].as_str().expect("id").to_owned();

    // The team changes; the key identifier only with the key.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "apple": { "team_id": "Z9Y8X7W6V5" } })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(changed.body["apple"]["team_id"], "Z9Y8X7W6V5");
    assert_eq!(changed.body["apple"]["key_id"], "KEY1234567");
    let refused = world
        .as_administrator(
            Method::PATCH,
            &format!("/identity-providers/{id}"),
            Some(serde_json::json!({ "apple": { "key_id": "NEWKEY7890" } })),
        )
        .await;
    assert_eq!(refused.code(), "request.body_invalid", "{:?}", refused.body);

    let secret = format!("/identity-providers/{id}/client-secret");
    let without_identifier = world
        .as_administrator(
            Method::PUT,
            &secret,
            Some(serde_json::json!({ "client_secret": SigningKey::p256().p8() })),
        )
        .await;
    assert_eq!(without_identifier.code(), "federation.apple_invalid");
    let not_a_key = world
        .as_administrator(
            Method::PUT,
            &secret,
            Some(serde_json::json!({ "client_secret": "not a key", "key_id": "NEWKEY7890" })),
        )
        .await;
    assert_eq!(not_a_key.code(), "federation.client_secret_invalid");
    let replaced = world
        .as_administrator(
            Method::PUT,
            &secret,
            Some(serde_json::json!({ "client_secret": SigningKey::p256().p8(), "key_id": "NEWKEY7890" })),
        )
        .await;
    assert_eq!(
        replaced.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        replaced.body
    );
    let read = world
        .as_administrator(Method::GET, &format!("/identity-providers/{id}"), None)
        .await;
    assert_eq!(read.body["apple"]["key_id"], "NEWKEY7890");

    // A key identifier is Apple's only.
    let other = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    let other_id = other.body["id"].as_str().expect("id");
    let refused = world
        .as_administrator(
            Method::PUT,
            &format!("/identity-providers/{other_id}/client-secret"),
            Some(serde_json::json!({ "client_secret": "another", "key_id": "NEWKEY7890" })),
        )
        .await;
    assert_eq!(refused.code(), "federation.apple_invalid");
    // And Apple's settings are Apple's only.
    let mut misplaced = new_provider("misplaced");
    misplaced["apple"] = serde_json::json!({ "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" });
    let refused = world
        .as_administrator(Method::POST, "/identity-providers", Some(misplaced))
        .await;
    assert_eq!(refused.code(), "federation.apple_invalid");
}

#[tokio::test]
async fn an_administrator_adds_microsoft_with_the_organizations_it_lets_in() {
    let world = world().await;
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "microsoft",
                "kind": "microsoft",
                "display_name": "Microsoft",
                "client_id": "6731de76-14a6-49ae-97bc-6eba6914391e",
                "client_secret": "the-secret-at-microsoft",
                "microsoft": { "allowed_tenants": [
                    "72f988bf-86f1-41af-91ab-2d7cd011db47",
                    "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4",
                ] },
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(
        created.body["issuer"],
        "https://login.microsoftonline.com/organizations/v2.0"
    );
    assert_eq!(
        created.body["microsoft"],
        serde_json::json!({
            "allowed_tenants": [
                "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4",
                "72f988bf-86f1-41af-91ab-2d7cd011db47",
            ],
            "any_tenant": false,
        })
    );
    assert_eq!(
        created.body["callback_address"],
        "https://auth.example/tenants/acme/account/providers/microsoft/callback"
    );
    let path = format!(
        "/identity-providers/{}",
        created.body["id"].as_str().expect("id")
    );
    // Replaced whole.
    let changed = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "microsoft": { "any_tenant": true } })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(
        changed.body["microsoft"],
        serde_json::json!({ "allowed_tenants": [], "any_tenant": true })
    );
    for refused in [
        serde_json::json!({ "microsoft": {} }),
        serde_json::json!({ "microsoft": { "allowed_tenants": ["contoso.onmicrosoft.com"] } }),
        serde_json::json!({ "microsoft": { "allowed_tenants": ["72f988bf-86f1-41af-91ab-2d7cd011db47"], "any_tenant": true } }),
        serde_json::json!({ "trusts_email": true }),
        serde_json::json!({ "issuer": "https://login.microsoftonline.com/consumers/v2.0" }),
    ] {
        let reply = world
            .as_administrator(Method::PATCH, &path, Some(refused.clone()))
            .await;
        assert_eq!(reply.code(), "federation.microsoft_invalid", "{refused}");
    }
}

// Routing rules. See `docs/api/admin-api.md`, "Routing rules".

async fn add_provider(world: &World, alias: &str) {
    let created = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider(alias)),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
}

async fn add_rule(world: &World, body: serde_json::Value) -> serde_json::Value {
    let added = world
        .as_administrator(Method::POST, "/routing-rules", Some(body))
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    added.body
}

#[tokio::test]
async fn an_administrator_adds_reads_replaces_and_removes_a_routing_rule() {
    let world = world().await;
    add_provider(&world, "corporate").await;
    add_provider(&world, "partners").await;
    let added = add_rule(
        &world,
        serde_json::json!({
            "name": "Example's people",
            "domains": ["Example.COM."],
            "networks": ["203.0.113.0/24", "2001:db8::1"],
            "providers": ["partners", "corporate"],
        }),
    )
    .await;
    let id = added["id"].as_str().expect("id").to_owned();
    assert_eq!(added["priority"], 100);
    assert_eq!(added["application_id"], serde_json::Value::Null);
    assert_eq!(added["domains"], serde_json::json!(["example.com"]));
    assert_eq!(
        added["networks"],
        serde_json::json!(["203.0.113.0/24", "2001:db8::1/128"])
    );
    assert_eq!(
        added["providers"],
        serde_json::json!(["partners", "corporate"])
    );
    assert_eq!(added["own_ways"], false);
    assert_eq!(added["created_at"], "1970-01-01T00:00:00Z");
    assert_eq!(added["updated_at"], added["created_at"]);

    let read = world
        .as_administrator(Method::GET, &format!("/routing-rules/{id}"), None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body, added);
    let tag = read
        .headers
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("a tag")
        .to_owned();

    // A replacement replaces the whole rule, what is left out included.
    let application = "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f";
    let replaced = world
        .as_administrator_with(
            Method::PUT,
            &format!("/routing-rules/{id}"),
            &[("if-match", &tag)],
            Some(serde_json::json!({
                "name": "The payroll's people",
                "priority": 5,
                "application_id": application,
                "own_ways": true,
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["priority"], 5);
    assert_eq!(replaced.body["application_id"], application);
    assert_eq!(replaced.body["domains"], serde_json::json!([]));
    assert_eq!(replaced.body["providers"], serde_json::json!([]));
    assert_eq!(replaced.body["own_ways"], true);
    // The tag read before the replacement no longer matches.
    let stale = world
        .as_administrator_with(
            Method::DELETE,
            &format!("/routing-rules/{id}"),
            &[("if-match", &tag)],
            None,
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let second = add_rule(
        &world,
        serde_json::json!({ "name": "Everyone else", "priority": 900, "own_ways": true }),
    )
    .await;
    let listed = world
        .as_administrator(Method::GET, "/routing-rules", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(
        listed.body["items"],
        serde_json::json!([replaced.body, second])
    );

    let removed = world
        .as_administrator(Method::DELETE, &format!("/routing-rules/{id}"), None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let gone = world
        .as_administrator(Method::GET, &format!("/routing-rules/{id}"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.code(), "federation.routing_rule_not_found");

    let types: Vec<String> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type.starts_with("federation.routing_rule"))
        .map(|event| {
            assert!(!event.payload.to_string().contains("example.com"));
            event.event_type
        })
        .collect();
    assert_eq!(
        types,
        [
            "federation.routing_rule_created",
            "federation.routing_rule_changed",
            "federation.routing_rule_created",
            "federation.routing_rule_removed"
        ]
    );
}

#[tokio::test]
async fn a_routing_rule_that_breaks_a_rule_is_refused_with_its_code() {
    let world = world().await;
    add_provider(&world, "corporate").await;
    for (body, part) in [
        (serde_json::json!({ "name": "" }), "name"),
        (
            serde_json::json!({ "name": "x".repeat(65), "own_ways": true }),
            "name",
        ),
        (
            serde_json::json!({ "name": "Nothing offered" }),
            "providers",
        ),
        (
            serde_json::json!({ "name": "Low", "priority": 0, "own_ways": true }),
            "priority",
        ),
        (
            serde_json::json!({ "name": "High", "priority": 1001, "own_ways": true }),
            "priority",
        ),
        (
            serde_json::json!({ "name": "Bad domain", "domains": ["printer.local"], "own_ways": true }),
            "domains",
        ),
        (
            serde_json::json!({ "name": "Bad network", "networks": ["10.0.0.1/8"], "own_ways": true }),
            "networks",
        ),
        (
            serde_json::json!({ "name": "Twice", "providers": ["corporate", "corporate"] }),
            "providers",
        ),
        (
            serde_json::json!({ "name": "Unknown", "providers": ["corporate", "elsewhere"] }),
            "`elsewhere`",
        ),
    ] {
        let refused = world
            .as_administrator(Method::POST, "/routing-rules", Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), "federation.routing_rule_invalid", "{body}");
        let detail = refused.body["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(part), "{body}: {detail}");
    }
    for body in [
        serde_json::json!({ "own_ways": true }),
        serde_json::json!({ "name": "Extra", "own_ways": true, "version": 3 }),
        serde_json::json!({ "name": "Bad application", "application_id": "not-one", "own_ways": true }),
    ] {
        let refused = world
            .as_administrator(Method::POST, "/routing-rules", Some(body.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), "request.body_invalid", "{body}");
    }

    for number in 0..50 {
        add_rule(
            &world,
            serde_json::json!({ "name": format!("Rule {number}"), "own_ways": true }),
        )
        .await;
    }
    let too_many = world
        .as_administrator(
            Method::POST,
            "/routing-rules",
            Some(serde_json::json!({ "name": "The fifty-first", "own_ways": true })),
        )
        .await;
    assert_eq!(too_many.status, StatusCode::CONFLICT);
    assert_eq!(too_many.code(), "federation.too_many_routing_rules");

    let unknown = "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f";
    for (method, path, body) in [
        (Method::GET, format!("/routing-rules/{unknown}"), None),
        (
            Method::GET,
            "/routing-rules/not-an-identifier".to_owned(),
            None,
        ),
        (
            Method::PUT,
            format!("/routing-rules/{unknown}"),
            Some(serde_json::json!({ "name": "Gone", "own_ways": true })),
        ),
        (Method::DELETE, format!("/routing-rules/{unknown}"), None),
    ] {
        let reply = world.as_administrator(method.clone(), &path, body).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(
            reply.code(),
            "federation.routing_rule_not_found",
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn an_auditor_reads_routing_rules_and_changes_none() {
    let world = world().await;
    let added = add_rule(
        &world,
        serde_json::json!({ "name": "Everyone", "own_ways": true }),
    )
    .await;
    let id = added["id"].as_str().expect("id");
    let acme = world.acme.clone();
    let (_, token) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let bearer = format!("Bearer {token}");
    let base = "/tenants/acme/api/v1/administration";
    for path in ["/routing-rules".to_owned(), format!("/routing-rules/{id}")] {
        let reply = world
            .send(Method::GET, &format!("{base}{path}"), Some(&bearer), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
    }
    for (method, path, body) in [
        (
            Method::POST,
            "/routing-rules".to_owned(),
            Some(serde_json::json!({ "name": "Mine", "own_ways": true })),
        ),
        (
            Method::PUT,
            format!("/routing-rules/{id}"),
            Some(serde_json::json!({ "name": "Mine", "own_ways": true })),
        ),
        (Method::DELETE, format!("/routing-rules/{id}"), None),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("{base}{path}"),
                Some(&bearer),
                body,
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
    let unchanged = world
        .as_administrator(Method::GET, "/routing-rules", None)
        .await;
    assert_eq!(unchanged.body["items"], serde_json::json!([added]));
}

#[tokio::test]
async fn an_administrator_adds_facebook_and_linkedin_and_neither_vouches_beyond_its_word() {
    let world = world().await;
    let facebook = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "facebook",
                "kind": "facebook",
                "display_name": "Facebook",
                "client_id": "1234567890123456",
                "client_secret": "the-app-secret",
                "custom_attributes": { "birthday": "birthday" },
            })),
        )
        .await;
    assert_eq!(facebook.status, StatusCode::CREATED, "{:?}", facebook.body);
    assert_eq!(facebook.body["kind"], "facebook");
    assert_eq!(facebook.body["issuer"], "https://www.facebook.com");
    assert_eq!(
        facebook.body["scopes"],
        serde_json::json!(["public_profile", "email"])
    );
    assert_eq!(facebook.body["creates_users"], false);
    assert_eq!(facebook.body["trusts_email"], false);
    assert_eq!(
        facebook.body["callback_address"],
        "https://auth.example/tenants/acme/account/providers/facebook/callback"
    );
    let path = format!(
        "/identity-providers/{}",
        facebook.body["id"].as_str().expect("id")
    );
    for refused in [
        serde_json::json!({ "creates_users": true }),
        serde_json::json!({ "trusts_email": true }),
        serde_json::json!({ "custom_attributes": { "birthday": "user.birthday" } }),
        serde_json::json!({ "automatic_linking_domains": ["example.com"] }),
    ] {
        let reply = world
            .as_administrator(Method::PATCH, &path, Some(refused.clone()))
            .await;
        assert_eq!(reply.code(), "federation.facebook_invalid", "{refused}");
    }
    let creating = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "facebook-2", "kind": "facebook", "display_name": "Facebook",
                "client_id": "1234567890123456", "client_secret": "the-app-secret",
                "creates_users": true,
            })),
        )
        .await;
    assert_eq!(creating.code(), "federation.facebook_invalid");

    let linkedin = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(serde_json::json!({
                "alias": "linkedin",
                "kind": "linkedin",
                "display_name": "LinkedIn",
                "client_id": "86abcdefghij12",
                "client_secret": "the-primary-client-secret",
            })),
        )
        .await;
    assert_eq!(linkedin.status, StatusCode::CREATED, "{:?}", linkedin.body);
    assert_eq!(linkedin.body["issuer"], "https://www.linkedin.com/oauth");
    assert_eq!(
        linkedin.body["scopes"],
        serde_json::json!(["openid", "email", "profile"])
    );
    assert_eq!(linkedin.body["creates_users"], true);
    let path = format!(
        "/identity-providers/{}",
        linkedin.body["id"].as_str().expect("id")
    );
    let trusting = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "trusts_email": true })),
        )
        .await;
    assert_eq!(trusting.code(), "federation.linkedin_invalid");
    let linking = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "automatic_linking_domains": ["example.com"] })),
        )
        .await;
    assert_eq!(linking.code(), "federation.linkedin_invalid");
    // LinkedIn issues an ID token only when asked for `openid`.
    let without_openid = world
        .as_administrator(
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "scopes": ["profile", "email"] })),
        )
        .await;
    assert_eq!(without_openid.code(), "federation.scopes_invalid");

    let listed = world
        .as_administrator(
            Method::GET,
            "/identity-providers?filter[kind]=facebook",
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert_eq!(listed.body["items"].as_array().map(Vec::len), Some(1));
}

/// A request whose body is a file of a type, with headers, as Acme's
/// administrator or another bearer.
async fn send_file(
    world: &World,
    method: Method,
    path: &str,
    token: &str,
    content_type: &str,
    file: Vec<u8>,
) -> Reply {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "auth.example")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, file.len())
        .body(Body::from(file))
        .expect("request");
    let response = world
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    }
}

/// What a browser gets at an address, with no token: its status, headers
/// and bytes.
async fn fetch(world: &World, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .uri(path)
        .header(header::HOST, "auth.example")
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
    (parts.status, parts.headers, bytes.to_vec())
}

fn a_brand() -> serde_json::Value {
    serde_json::json!({
        "name": "Acme Corporation",
        "default_language": "pt-BR",
        "sign_in_message": { "en": "Use your Acme account.", "pt-BR": "Use a sua conta da Acme." },
        "theme": {
            "light": { "accent": "#0B5CAD", "text_on_accent": "#ffffff", "accent_text": "#0b5cad" },
            "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
        }
    })
}

#[tokio::test]
async fn a_brand_is_read_and_replaced_whole_and_a_theme_below_level_aa_is_refused() {
    let world = world().await;
    let first = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(
        first.body,
        serde_json::json!({
            "name": "ACME",
            "default_language": "en",
            "sign_in_message": {},
            "theme": null,
            "logo": null
        })
    );

    let replaced = world.replace("/branding", Some(a_brand())).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["name"], "Acme Corporation");
    assert_eq!(replaced.body["default_language"], "pt-BR");
    assert_eq!(replaced.body["theme"]["light"]["accent"], "#0b5cad");
    assert_eq!(
        replaced.body["sign_in_message"]["en"],
        "Use your Acme account."
    );

    // A tag read before the change no longer matches.
    let stale = world
        .as_administrator_with(
            Method::PUT,
            "/branding",
            &[(
                "if-match",
                first
                    .headers
                    .get(header::ETAG)
                    .and_then(|value| value.to_str().ok())
                    .expect("a tag"),
            )],
            Some(a_brand()),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    let mut pale = a_brand();
    pale["name"] = "Another name".into();
    pale["theme"]["light"]["accent_text"] = "#7fb2c0".into();
    let refused = world
        .as_administrator(Method::PUT, "/branding", Some(pale))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "tenant.theme_contrast_too_low");
    assert_eq!(
        refused.body["detail"],
        "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast \
         of 2.32 to 1, below 4.5 to 1"
    );
    let unchanged = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(unchanged.body, replaced.body);

    let types: Vec<String> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .map(|event| event.event_type)
        .filter(|name| name == "tenant.branding_changed")
        .collect();
    assert_eq!(types.len(), 1);
}

#[tokio::test]
async fn a_theme_never_carries_a_style_or_a_script_and_each_broken_rule_has_its_code() {
    let world = world().await;
    let with = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut brand = a_brand();
        change(&mut brand);
        brand
    };
    let injections = [
        "#0b5cad; } body { background: url(https://tracker.example/pixel) } x {",
        "#0b5cad</style><script>alert(1)</script>",
        "red",
        "#0b5cad80",
        "#fff",
        "var(--color-text)",
        "rgb(0 0 0)",
        "#0b5cad\\9",
        "expression(alert(1))",
        "#0b5cad !important",
    ];
    for injection in injections {
        let refused = world
            .as_administrator(
                Method::PUT,
                "/branding",
                Some(with(&|brand| {
                    brand["theme"]["light"]["accent"] = injection.into()
                })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{injection}"
        );
        assert_eq!(refused.code(), "tenant.theme_invalid", "{injection}");
    }
    for (change, code) in [
        (
            with(&|brand| brand["theme"]["light"]["font_family"] = "Comic Sans".into()),
            "tenant.theme_invalid",
        ),
        (
            with(&|brand| brand["theme"]["css"] = "* { display: none }".into()),
            "tenant.theme_invalid",
        ),
        (
            with(&|brand| {
                brand["theme"]["dark"]
                    .as_object_mut()
                    .expect("dark")
                    .remove("accent");
            }),
            "tenant.theme_invalid",
        ),
        (
            with(&|brand| brand["default_language"] = "fr".into()),
            "tenant.branding_invalid",
        ),
        (
            with(&|brand| brand["sign_in_message"]["fr"] = "Bonjour".into()),
            "tenant.branding_invalid",
        ),
        (
            with(&|brand| brand["sign_in_message"]["en"] = "two\nlines".into()),
            "tenant.branding_invalid",
        ),
        (
            with(&|brand| brand["sign_in_message"]["en"] = "x".repeat(301).into()),
            "tenant.branding_invalid",
        ),
        (
            with(&|brand| brand["name"] = "".into()),
            "tenant.display_name_invalid",
        ),
        (
            with(&|brand| {
                brand.as_object_mut().expect("brand").remove("theme");
            }),
            "request.body_invalid",
        ),
        (
            with(&|brand| brand["stylesheet"] = "https://evil.example/a.css".into()),
            "request.body_invalid",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/branding", Some(change.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{change}");
        assert_eq!(refused.code(), code, "{change}");
    }
    let read = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(
        read.body["theme"],
        serde_json::Value::Null,
        "nothing was kept"
    );

    // The sheet Hodor serves holds the five properties and nothing else.
    world.replace("/branding", Some(a_brand())).await;
    let described = world
        .send(Method::GET, "/tenants/acme/interaction/tenant", None, None)
        .await;
    let theme = described.body["theme"]
        .as_str()
        .expect("a theme")
        .to_owned();
    assert!(theme.starts_with("/tenants/acme/branding/theme/") && theme.ends_with(".css"));
    let (status, headers, sheet) = fetch(&world, &theme).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let sheet = String::from_utf8(sheet).expect("text");
    let declarations: Vec<&str> = sheet
        .lines()
        .filter(|line| line.trim_start().starts_with("--"))
        .map(|line| line.trim().split(':').next().expect("a property"))
        .collect();
    assert_eq!(
        declarations,
        [
            "--color-accent",
            "--focus-outline-color",
            "--color-on-accent",
            "--color-text-accent",
            "--color-icon-accent"
        ]
    );
    assert_eq!(sheet.matches('{').count(), 1, "one rule");
    for absent in ["url(", "@import", "<", "expression", "!important"] {
        assert!(!sheet.contains(absent), "{absent}");
    }
    // Another tenant has no such sheet.
    let (status, _, _) = fetch(&world, &theme.replace("/tenants/acme/", "/tenants/globex/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_logo_is_written_again_and_served_only_as_an_image_of_its_tenant() {
    let world = world().await;
    let token = world.administrator_token.clone();
    let set = send_file(
        &world,
        Method::PUT,
        "/tenants/acme/api/v1/administration/branding/logo",
        &token,
        "image/png",
        hodor_tenant::testing::png_file_with_text("<script>alert(document.domain)</script>"),
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let sha256 = set.body["sha256"].as_str().expect("a name").to_owned();
    assert_eq!(sha256.len(), 64);
    assert_eq!(
        (set.body["width"].as_u64(), set.body["height"].as_u64()),
        (Some(2), Some(2))
    );
    let address = format!("/tenants/acme/branding/logos/{sha256}.png");
    assert_eq!(set.body["address"], address.as_str());
    let read = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(read.body["logo"], set.body);

    let (status, headers, png) = fetch(&world, &address).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "image/png");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; sandbox"
    );
    assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(!String::from_utf8_lossy(&png).contains("script"));

    // Another tenant, a name of another form, or another file: not found.
    for path in [
        format!("/tenants/globex/branding/logos/{sha256}.png"),
        format!("/tenants/acme/branding/logos/{sha256}.svg"),
        format!("/tenants/acme/branding/logos/{}.png", "0".repeat(64)),
        "/tenants/acme/branding/logos/..%2F..%2Fsecrets.png".to_owned(),
    ] {
        let (status, _, _) = fetch(&world, &path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    for (file, code) in [
        (
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
            "tenant.logo_invalid",
        ),
        (vec![0xff, 0xd8, 0xff, 0xe0, 0, 0], "tenant.logo_invalid"),
        (
            hodor_tenant::testing::png_file(1025, 1, 0),
            "tenant.logo_invalid",
        ),
    ] {
        let refused = send_file(
            &world,
            Method::PUT,
            "/tenants/acme/api/v1/administration/branding/logo",
            &token,
            "image/png",
            file,
        )
        .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), code);
    }

    // A logo of more than the 64 kibibytes of other requests is taken, up
    // to 256 kibibytes.
    let large = hodor_tenant::testing::png_file_of_noise(200);
    assert!(large.len() > 64 * 1024 && large.len() <= 256 * 1024);
    let taken = send_file(
        &world,
        Method::PUT,
        "/tenants/acme/api/v1/administration/branding/logo",
        &token,
        "image/png",
        large,
    )
    .await;
    assert_eq!(taken.status, StatusCode::OK, "{}", taken.body);
    let larger = hodor_tenant::testing::png_file_of_noise(300);
    assert!(larger.len() > 256 * 1024);
    let too_large = send_file(
        &world,
        Method::PUT,
        "/tenants/acme/api/v1/administration/branding/logo",
        &token,
        "image/png",
        larger,
    )
    .await;
    assert_eq!(too_large.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(too_large.code(), "request.body_too_large");
    // The exception is the logo's alone.
    let elsewhere = send_file(
        &world,
        Method::PUT,
        "/tenants/acme/api/v1/administration/branding",
        &token,
        "application/json",
        vec![b' '; 100 * 1024],
    )
    .await;
    assert_eq!(elsewhere.status, StatusCode::PAYLOAD_TOO_LARGE);

    // The first logo is no longer served once replaced.
    let (status, _, _) = fetch(&world, &address).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let removed = world
        .as_administrator(Method::DELETE, "/branding/logo", None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let again = world
        .as_administrator(Method::DELETE, "/branding/logo", None)
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "tenant.logo_not_found");
    let types: Vec<String> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .map(|event| event.event_type)
        .filter(|name| name.starts_with("tenant.logo"))
        .collect();
    assert_eq!(
        types,
        [
            "tenant.logo_changed",
            "tenant.logo_changed",
            "tenant.logo_removed"
        ]
    );
}

#[tokio::test]
async fn an_auditor_reads_the_brand_and_changes_none_of_it() {
    let world = world().await;
    let organization = world
        .as_administrator(
            Method::POST,
            "/organizations",
            Some(serde_json::json!({ "name": "Initech" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("an organization")
        .to_owned();
    let acme = world.acme.clone();
    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let base = "/tenants/acme/api/v1/administration";
    let read = world
        .send(
            Method::GET,
            &format!("{base}/branding"),
            Some(&format!("Bearer {auditor}")),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);

    let replaced = world
        .send(
            Method::PUT,
            &format!("{base}/branding"),
            Some(&format!("Bearer {auditor}")),
            Some(a_brand()),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::FORBIDDEN);
    for path in [
        format!("{base}/branding/logo"),
        format!("{base}/organizations/{organization}/logo"),
    ] {
        let set = send_file(
            &world,
            Method::PUT,
            &path,
            &auditor,
            "image/png",
            hodor_tenant::testing::png_file(4, 2, 7),
        )
        .await;
        assert_eq!(set.status, StatusCode::FORBIDDEN, "{path}");
        let removed = world
            .send(
                Method::DELETE,
                &path,
                Some(&format!("Bearer {auditor}")),
                None,
            )
            .await;
        assert_eq!(removed.status, StatusCode::FORBIDDEN, "{path}");
    }
    let unchanged = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(unchanged.body, read.body);
}

#[tokio::test]
async fn an_organization_has_a_logo_of_its_own_shown_in_its_read() {
    let world = world().await;
    let token = world.administrator_token.clone();
    let organization = world
        .as_administrator(
            Method::POST,
            "/organizations",
            Some(serde_json::json!({ "name": "Initech" })),
        )
        .await
        .body["id"]
        .as_str()
        .expect("an organization")
        .to_owned();
    let read = world
        .as_administrator(Method::GET, &format!("/organizations/{organization}"), None)
        .await;
    assert_eq!(read.body["logo"], serde_json::Value::Null);
    assert_eq!(read.body["name"], "Initech");

    let set = send_file(
        &world,
        Method::PUT,
        &format!("/tenants/acme/api/v1/administration/organizations/{organization}/logo"),
        &token,
        "image/png",
        hodor_tenant::testing::png_file(4, 2, 7),
    )
    .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    let read = world
        .as_administrator(Method::GET, &format!("/organizations/{organization}"), None)
        .await;
    assert_eq!(read.body["logo"], set.body);
    // The tenant's own brand has no logo.
    let brand = world.as_administrator(Method::GET, "/branding", None).await;
    assert_eq!(brand.body["logo"], serde_json::Value::Null);
    let (status, _, _) = fetch(&world, set.body["address"].as_str().expect("address")).await;
    assert_eq!(status, StatusCode::OK);

    let unknown = send_file(
        &world,
        Method::PUT,
        &format!(
            "/tenants/acme/api/v1/administration/organizations/{}/logo",
            UserId::generate()
        ),
        &token,
        "image/png",
        hodor_tenant::testing::png_file(4, 2, 7),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "identity.organization_not_found");

    let removed = world
        .as_administrator(
            Method::DELETE,
            &format!("/organizations/{organization}/logo"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let read = world
        .as_administrator(Method::GET, &format!("/organizations/{organization}"), None)
        .await;
    assert_eq!(read.body["logo"], serde_json::Value::Null);
}

#[tokio::test]
async fn the_description_tells_the_pages_the_brand_and_whether_registration_is_closed() {
    let world = world().await;
    let described = world
        .send(Method::GET, "/tenants/acme/interaction/tenant", None, None)
        .await;
    assert_eq!(described.status, StatusCode::OK, "{}", described.body);
    assert_eq!(described.headers[header::CACHE_CONTROL], "no-cache");
    assert_eq!(
        described.body,
        serde_json::json!({
            "name": "ACME",
            "registration": "closed",
            "default_language": "en",
            "sign_in_message": {},
            "logo": null,
            "theme": null
        })
    );

    world.replace("/branding", Some(a_brand())).await;
    let set = send_file(
        &world,
        Method::PUT,
        "/tenants/acme/api/v1/administration/branding/logo",
        &world.administrator_token,
        "image/png",
        hodor_tenant::testing::png_file(3, 3, 1),
    )
    .await;
    let opened = world
        .replace(
            "/registration-policy",
            Some(serde_json::json!({ "registration": "open" })),
        )
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
    let described = world
        .send(Method::GET, "/tenants/acme/interaction/tenant", None, None)
        .await;
    assert_eq!(described.body["name"], "Acme Corporation");
    assert_eq!(described.body["registration"], "open");
    assert_eq!(described.body["default_language"], "pt-BR");
    assert_eq!(
        described.body["sign_in_message"]["pt-BR"],
        "Use a sua conta da Acme."
    );
    assert_eq!(described.body["logo"], set.body["address"]);
    let mut keys: Vec<&String> = described
        .body
        .as_object()
        .expect("an object")
        .keys()
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "default_language",
            "logo",
            "name",
            "registration",
            "sign_in_message",
            "theme"
        ],
        "nothing else of the tenant"
    );

    // Globex's description is its own.
    let other = world
        .send(
            Method::GET,
            "/tenants/globex/interaction/tenant",
            None,
            None,
        )
        .await;
    assert_eq!(other.body["name"], "GLOBEX");
    assert_eq!(other.body["logo"], serde_json::Value::Null);
}

/// The hosts this installation offers in the tests: its tenants point
/// their names at `tenants.hodor.test`, and its own address is reserved.
fn host_offer() -> hodor_tenant::api::HostOffer {
    hodor_tenant::api::HostOffer::new(
        Some(hodor_tenant::api::DomainName::parse("tenants.hodor.test").expect("a name")),
        443,
        vec!["hodor.test".to_owned()],
    )
}

/// Claims, publishes and verifies `name` in Acme, and answers its body.
async fn verified_domain(world: &World, name: &str) -> serde_json::Value {
    let claimed = claim_domain(world, name).await;
    publish(world, &claimed);
    let id = claimed["id"].as_str().expect("id");
    let verified = world
        .as_administrator(Method::POST, &format!("/domains/{id}:verify"), None)
        .await;
    assert_eq!(verified.body["status"], "verified", "{}", verified.body);
    verified.body
}

#[tokio::test]
async fn an_administrator_makes_replaces_and_removes_the_tenants_host() {
    let world = world().await;
    let none = world.as_administrator(Method::GET, "/host", None).await;
    assert_eq!(none.status, StatusCode::OK, "{}", none.body);
    assert_eq!(
        none.body,
        serde_json::json!({ "host": null, "target": "tenants.hodor.test" })
    );

    let login = verified_domain(&world, "login.acme.test").await;
    let made = world
        .as_administrator(
            Method::PUT,
            "/host",
            Some(serde_json::json!({ "domain_id": login["id"] })),
        )
        .await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let host = &made.body["host"];
    assert_eq!(host["name"], "login.acme.test");
    assert_eq!(host["domain_id"], login["id"]);
    assert_eq!(host["issuer"], "https://login.acme.test");
    assert_eq!(
        host["discovery"],
        "https://login.acme.test/.well-known/openid-configuration"
    );
    assert_eq!(host["made_by"]["kind"], "user");
    assert_eq!(made.body["target"], "tenants.hodor.test");
    let read = world.as_administrator(Method::GET, "/host", None).await;
    assert_eq!(read.body, made.body);
    assert!(read.headers.get(header::ETAG).is_some());

    // A provider is given an address at the host beside the other.
    let provider = world
        .as_administrator(
            Method::POST,
            "/identity-providers",
            Some(new_provider("example")),
        )
        .await;
    assert_eq!(provider.status, StatusCode::CREATED, "{}", provider.body);
    assert_eq!(
        provider.body["host_callback_address"],
        "https://login.acme.test/account/providers/example/callback"
    );
    assert_eq!(
        provider.body["callback_address"],
        "https://auth.example/tenants/acme/account/providers/example/callback"
    );

    // Replaced by another verified domain: the event names the one before.
    let id = verified_domain(&world, "id.acme.test").await;
    let replaced = world
        .as_administrator(
            Method::PUT,
            "/host",
            Some(serde_json::json!({ "domain_id": id["id"] })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["host"]["name"], "id.acme.test");

    let removed = world.as_administrator(Method::DELETE, "/host", None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    let again = world.as_administrator(Method::DELETE, "/host", None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "tenant.host_not_found");

    // Releasing the domain of a host removes the host.
    world
        .as_administrator(
            Method::PUT,
            "/host",
            Some(serde_json::json!({ "domain_id": login["id"] })),
        )
        .await;
    let login_id = login["id"].as_str().expect("id");
    let released = world
        .as_administrator(Method::DELETE, &format!("/domains/{login_id}"), None)
        .await;
    assert_eq!(released.status, StatusCode::NO_CONTENT, "{}", released.body);
    let none = world.as_administrator(Method::GET, "/host", None).await;
    assert_eq!(none.body["host"], serde_json::Value::Null);

    let events: Vec<(String, serde_json::Value)> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type.starts_with("tenant.host"))
        .map(|event| (event.event_type, event.payload))
        .collect();
    let types: Vec<&str> = events.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        types,
        [
            "tenant.host_set",
            "tenant.host_set",
            "tenant.host_removed",
            "tenant.host_set",
            "tenant.host_removed",
        ]
    );
    assert_eq!(events[1].1["replaced"], "login.acme.test");
    assert_eq!(events[1].1["issuer"], "https://id.acme.test");
    let reasons: Vec<&serde_json::Value> = events
        .iter()
        .filter(|(kind, _)| kind == "tenant.host_removed")
        .map(|(_, payload)| &payload["reason"])
        .collect();
    assert_eq!(reasons, ["removed", "domain_released"]);
}

#[tokio::test]
async fn a_host_that_breaks_a_rule_is_refused_with_its_code() {
    let world = world().await;
    let unverified = claim_domain(&world, "pending.acme.test").await;
    let reserved = verified_domain(&world, "hodor.test").await;
    let target = verified_domain(&world, "tenants.hodor.test").await;
    for (body, status, code) in [
        (
            serde_json::json!({ "domain_id": unverified["id"] }),
            StatusCode::CONFLICT,
            "tenant.host_domain_not_verified",
        ),
        (
            serde_json::json!({ "domain_id": reserved["id"] }),
            StatusCode::CONFLICT,
            "tenant.host_reserved",
        ),
        (
            serde_json::json!({ "domain_id": target["id"] }),
            StatusCode::CONFLICT,
            "tenant.host_reserved",
        ),
        (
            serde_json::json!({ "domain_id": "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f" }),
            StatusCode::NOT_FOUND,
            "tenant.domain_not_found",
        ),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/host", Some(body.clone()))
            .await;
        assert_eq!(refused.status, status, "{body}: {}", refused.body);
        assert_eq!(refused.code(), code, "{body}");
    }
    let unknown_field = world
        .as_administrator(
            Method::PUT,
            "/host",
            Some(serde_json::json!({ "domain_id": unverified["id"], "name": "x.test" })),
        )
        .await;
    assert_eq!(unknown_field.status, StatusCode::UNPROCESSABLE_ENTITY);
    let none = world.as_administrator(Method::GET, "/host", None).await;
    assert_eq!(none.body["host"], serde_json::Value::Null);
}

#[tokio::test]
async fn an_administrator_sets_the_text_message_policy_one_rule_at_a_time() {
    let world = world().await;
    let defaults = world
        .as_administrator(Method::GET, "/text-messages", None)
        .await;
    assert_eq!(defaults.status, StatusCode::OK, "{:?}", defaults.body);
    assert_eq!(
        defaults.body,
        serde_json::json!({
            "phone_numbers": false,
            "sign_in": false,
            "second_factor": false,
            "countries": []
        })
    );
    let policy = serde_json::json!({
        "phone_numbers": true,
        "sign_in": false,
        "second_factor": true,
        "countries": ["55", "351"]
    });
    let set = world
        .as_administrator(Method::PUT, "/text-messages", Some(policy.clone()))
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    assert_eq!(set.body, policy);
    assert_eq!(
        world
            .as_administrator(Method::GET, "/text-messages", None)
            .await
            .body,
        policy
    );
    for bad in [
        serde_json::json!({ "phone_numbers": false, "sign_in": true, "second_factor": false, "countries": [] }),
        serde_json::json!({ "phone_numbers": true, "sign_in": false, "second_factor": false, "countries": [] }),
        serde_json::json!({ "phone_numbers": true, "sign_in": false, "second_factor": false, "countries": ["55", "55"] }),
        serde_json::json!({ "phone_numbers": true, "sign_in": false, "second_factor": false, "countries": ["999"] }),
    ] {
        let refused = world
            .as_administrator(Method::PUT, "/text-messages", Some(bad))
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused.code(), "tenant.settings_invalid");
    }
    let unknown = world
        .as_administrator(
            Method::PUT,
            "/text-messages",
            Some(serde_json::json!({ "phone_numbers": false, "sign_in": false, "second_factor": false, "countries": [], "gateway": "twilio" })),
        )
        .await;
    assert_eq!(unknown.code(), "request.body_invalid");
}

#[tokio::test]
async fn an_administrator_sees_and_removes_a_persons_hotp_token_and_phone_number() {
    use hodor_kernel::UnitOfWorkFactory as _;
    let world = world().await;
    let acme = world.acme.clone();
    let (ana, _) = world.person(&acme, "ana@example.com", &[]).await;
    let enrollment = world
        .hotp
        .begin_enrollment(&acme, ana, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = hodor_credential::testing::base32_secret(enrollment.secret());
    let code = hodor_credential::api::hotp_code(
        &hodor_credential::testing::FakeHmacSha1,
        &secret,
        0,
        hodor_credential::api::HotpDigits::Six,
    );
    world
        .hotp
        .confirm_enrollment(
            &acme,
            ana,
            &hodor_kernel::Secret::from(code),
            Caller::system(),
        )
        .await
        .expect("confirm");
    let mut settings = world
        .tenants
        .get(&acme)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    let policy = &mut settings.authentication.text_messages;
    policy.phone_numbers = true;
    policy.second_factor = true;
    policy.countries = vec!["55".to_owned()];
    world
        .tenants
        .change_settings(&acme, settings, Caller::system())
        .await
        .expect("settings");
    let mut uow = world.units_of_work.begin(&acme).await.expect("begin");
    world
        .identity
        .give_verified_phone_in(uow.as_mut(), ana, "+5511912345678", Caller::system())
        .await
        .expect("phone");
    uow.commit().await.expect("commit");

    let listed = world
        .as_administrator(Method::GET, &format!("/users/{ana}/factors"), None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body["hotp"], serde_json::json!({ "in_use": true }));
    assert_eq!(
        listed.body["phone_number"],
        serde_json::json!({ "hint": "••78", "second_factor": true })
    );
    assert!(
        listed.body.get("phone_numbers").is_none(),
        "for the person only"
    );
    let user = world
        .as_administrator(Method::GET, &format!("/users/{ana}"), None)
        .await;
    let phone = user.body["identifiers"]
        .as_array()
        .expect("identifiers")
        .iter()
        .find(|identifier| identifier["kind"] == "phone")
        .expect("the number is an identifier");
    assert_eq!(phone["value"], "+5511912345678");
    assert_eq!(phone["verified"], true);
    assert_eq!(phone["primary"], true);

    for (path, missing) in [
        ("factors/hotp", "credential.hotp_not_found"),
        ("phone-number", "identity.phone_number_not_found"),
    ] {
        let removed = world
            .as_administrator(Method::DELETE, &format!("/users/{ana}/{path}"), None)
            .await;
        assert_eq!(
            removed.status,
            StatusCode::NO_CONTENT,
            "{path}: {:?}",
            removed.body
        );
        let again = world
            .as_administrator(Method::DELETE, &format!("/users/{ana}/{path}"), None)
            .await;
        assert_eq!(again.status, StatusCode::NOT_FOUND);
        assert_eq!(again.code(), missing);
    }
    let removed = world
        .units_of_work
        .committed_events()
        .into_iter()
        .rfind(|event| event.event_type == "identity.identifier_removed")
        .expect("recorded");
    assert_eq!(removed.payload["reason"], "removed");
    assert_eq!(removed.payload["identifier_kind"], "phone");
}

// The tenant's sign-in flow. See `docs/api/admin-api.md`, "The sign-in
// flow", and Decision 0135.

impl World {
    /// Gives a person a password, so that the built-in flow of these tests
    /// signs them in.
    async fn give_password(&self, tenant: &TenantContext, user: UserId) {
        let password = hodor_kernel::Secret::from("correct horse battery staple".to_owned());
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
    }
}

#[tokio::test]
async fn a_version_of_the_flow_is_drafted_checked_simulated_published_and_rolled_back() {
    let world = world().await;
    let acme = world.acme.clone();
    world.give_password(&acme, world.administrator).await;
    world.flow_administrators.name(world.administrator);

    // Nothing published: the built-in flow is in force.
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    assert_eq!(flow.status, StatusCode::OK, "{}", flow.body);
    assert_eq!(flow.body["in_force"], "built-in");
    assert!(flow.body["report_only"].is_null());
    assert!(flow.body["latest_publication"].is_null());
    let built_in = world
        .as_administrator(Method::GET, "/flow/built-in", None)
        .await;
    assert_eq!(built_in.status, StatusCode::OK);
    assert_eq!(built_in.body["steps"][0]["authenticator"], "identifier");
    let catalog = world
        .as_administrator(Method::GET, "/flow/authenticators", None)
        .await;
    assert_eq!(catalog.status, StatusCode::OK);
    let password = catalog.body["authenticators"]
        .as_array()
        .expect("authenticators")
        .iter()
        .find(|known| known["kind"] == "password")
        .expect("password")
        .clone();
    assert_eq!(password["proves"], "knowledge");
    assert_eq!(password["offered"], true);
    assert!(
        catalog.body["facts"]
            .as_array()
            .expect("facts")
            .contains(&serde_json::json!("step_up"))
    );

    // A draft from the built-in flow, kept as number 1.
    let drafted = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "from": "built-in" })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED, "{}", drafted.body);
    assert_eq!(drafted.body["number"], 1);
    assert_eq!(drafted.body["state"], "draft");
    assert_eq!(drafted.body["drafted_from"], "built-in");
    assert_eq!(drafted.body["drafted_by"], world.administrator.to_string());

    // A draft is replaced whole, only with its tag.
    let mut document = drafted.body["document"].clone();
    document["description"] = serde_json::json!("The password for everyone");
    let untagged = world
        .as_administrator(
            Method::PUT,
            "/flow/versions/1",
            Some(serde_json::json!({ "document": document })),
        )
        .await;
    assert_eq!(untagged.status, StatusCode::PRECONDITION_REQUIRED);
    let read = world
        .as_administrator(Method::GET, "/flow/versions/1", None)
        .await;
    let changed = world
        .as_administrator_with(
            Method::PUT,
            "/flow/versions/1",
            &[("if-match", &tag(&read))],
            Some(serde_json::json!({ "document": document })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    assert_eq!(
        changed.body["document"]["description"],
        "The password for everyone"
    );
    let digest = changed.body["digest"].as_str().expect("digest").to_owned();

    let report = world
        .as_administrator(Method::GET, "/flow/versions/1/report", None)
        .await;
    assert_eq!(report.status, StatusCode::OK, "{}", report.body);
    assert_eq!(report.body["valid"], true, "{}", report.body);
    assert_eq!(report.body["digest"], digest.as_str());

    // A person described by their means, and the administrator by name.
    let simulated = world
        .as_administrator(
            Method::POST,
            "/flow/versions/1/simulations",
            Some(serde_json::json!({ "cases": [
                { "person": { "means": ["password"], "groups": [] },
                  "context": { "address": "203.0.113.20" } },
                { "person": { "user_id": world.administrator } },
            ] })),
        )
        .await;
    assert_eq!(simulated.status, StatusCode::OK, "{}", simulated.body);
    for case in 0..2 {
        let result = &simulated.body["results"][case];
        assert_eq!(result["case"], case);
        assert_eq!(result["version"]["outcome"], "completes", "{result}");
        assert_eq!(
            result["version"]["methods"],
            serde_json::json!(["password"])
        );
        assert_eq!(result["differs"], false);
    }
    let none = world
        .as_administrator(
            Method::POST,
            "/flow/versions/1/simulations",
            Some(serde_json::json!({ "cases": [] })),
        )
        .await;
    assert_eq!(none.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(none.code(), "authentication.flow_simulation_invalid");

    // Publishing requires the flow's tag and the digest read.
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let untagged = world
        .as_administrator(
            Method::POST,
            "/flow/versions/1:publish",
            Some(serde_json::json!({ "digest": digest })),
        )
        .await;
    assert_eq!(untagged.status, StatusCode::PRECONDITION_REQUIRED);
    let stale = world
        .as_administrator_with(
            Method::POST,
            "/flow/versions/1:publish",
            &[("if-match", "\"stale\"")],
            Some(serde_json::json!({ "digest": digest })),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let other_digest = world
        .as_administrator_with(
            Method::POST,
            "/flow/versions/1:publish",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "digest": "00" })),
        )
        .await;
    assert_eq!(other_digest.status, StatusCode::CONFLICT);
    assert_eq!(other_digest.code(), "authentication.flow_version_changed");
    let published = world
        .as_administrator_with(
            Method::POST,
            "/flow/versions/1:publish",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "digest": digest })),
        )
        .await;
    assert_eq!(published.status, StatusCode::OK, "{}", published.body);
    assert_eq!(published.body["in_force"], 1);
    assert_eq!(published.body["latest_publication"]["version"], 1);
    assert_eq!(
        published.body["latest_publication"]["previous_version"],
        "built-in"
    );
    assert_eq!(
        published.body["latest_publication"]["published_by"],
        world.administrator.to_string()
    );
    // The tag read before publishing no longer holds.
    let stale = world
        .as_administrator_with(
            Method::POST,
            "/flow:rollback",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({})),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);

    // A final version never changes.
    let read = world
        .as_administrator(Method::GET, "/flow/versions/1", None)
        .await;
    assert_eq!(read.body["state"], "final");
    assert_eq!(read.body["in_force"], true);
    let refused = world
        .as_administrator_with(
            Method::PUT,
            "/flow/versions/1",
            &[("if-match", &tag(&read))],
            Some(serde_json::json!({ "document": document })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.code(), "authentication.flow_version_final");

    let versions = world
        .as_administrator(Method::GET, "/flow/versions", None)
        .await;
    assert_eq!(versions.status, StatusCode::OK);
    assert_eq!(versions.body["items"][0]["number"], 1);
    assert!(versions.body["items"][0].get("document").is_none());

    // Rolling back puts the built-in flow back in force.
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let rolled_back = world
        .as_administrator_with(
            Method::POST,
            "/flow:rollback",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({})),
        )
        .await;
    assert_eq!(rolled_back.status, StatusCode::OK, "{}", rolled_back.body);
    assert_eq!(rolled_back.body["in_force"], "built-in");
    assert_eq!(rolled_back.body["latest_publication"]["rollback"], true);
    let publications = world
        .as_administrator(Method::GET, "/flow/publications", None)
        .await;
    assert_eq!(publications.status, StatusCode::OK);
    let items = publications.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["sequence"], 2, "newest first");
}

#[tokio::test]
async fn a_version_under_which_no_administrator_could_sign_in_is_not_published() {
    let world = world().await;
    // The administrator has no password: under a flow of a password alone
    // they could not sign in.
    world.flow_administrators.name(world.administrator);
    let drafted = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "from": "built-in" })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED, "{}", drafted.body);
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let refused = world
        .as_administrator_with(
            Method::POST,
            "/flow/versions/1:publish",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "digest": drafted.body["digest"] })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.flow_would_lock_out");
    assert_eq!(
        refused.body["people"],
        serde_json::json!([world.administrator])
    );
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    assert_eq!(flow.body["in_force"], "built-in");
}

#[tokio::test]
async fn a_document_that_breaks_its_shape_or_is_too_large_is_refused() {
    let world = world().await;
    let unknown = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "document": {
                "minimum_assurance": "single_factor",
                "steps": [ { "authenticator": "identifier", "requirement": "required" } ],
                "colour": "blue",
            } })),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unknown.code(), "request.body_invalid");
    let neither = world
        .as_administrator(Method::POST, "/flow/versions", Some(serde_json::json!({})))
        .await;
    assert_eq!(neither.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(neither.code(), "request.body_invalid");

    let large = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "document": {
                "description": "x".repeat(33 * 1024),
                "minimum_assurance": "single_factor",
                "steps": [ { "authenticator": "identifier", "requirement": "required" } ],
            } })),
        )
        .await;
    assert_eq!(
        large.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        large.body
    );
    assert_eq!(large.code(), "request.body_too_large");

    // A draft with errors is kept; it is neither published nor put in
    // report-only.
    let drafted = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "document": {
                "minimum_assurance": "single_factor",
                "steps": [ { "authenticator": "password", "requirement": "required" } ],
            } })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED, "{}", drafted.body);
    let report = world
        .as_administrator(Method::GET, "/flow/versions/1/report", None)
        .await;
    assert_eq!(report.body["valid"], false, "{}", report.body);
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let refused = world
        .as_administrator_with(
            Method::PUT,
            "/flow/report-only",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "version": 1 })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.flow_invalid");
    assert!(
        !refused.body["errors"]
            .as_array()
            .expect("errors")
            .is_empty()
    );

    let missing = world
        .as_administrator(Method::GET, "/flow/versions/9", None)
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.code(), "authentication.flow_version_not_found");
}

#[tokio::test]
async fn a_version_runs_in_report_only_and_its_records_are_read() {
    let world = world().await;
    let drafted = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "from": "built-in" })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED);
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let too_long = world
        .as_administrator_with(
            Method::PUT,
            "/flow/report-only",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "version": 1, "days": 31 })),
        )
        .await;
    assert_eq!(too_long.status, StatusCode::UNPROCESSABLE_ENTITY);
    let started = world
        .as_administrator_with(
            Method::PUT,
            "/flow/report-only",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "version": 1 })),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.body);
    assert_eq!(started.body["report_only"]["version"], 1);
    assert_eq!(
        started.body["report_only"]["until"], "1970-01-08T00:00:00Z",
        "seven days when none are given"
    );

    let results = world
        .as_administrator(
            Method::GET,
            "/flow/report-only/results?filter[comparison]=asks_more",
            None,
        )
        .await;
    assert_eq!(results.status, StatusCode::OK, "{}", results.body);
    assert_eq!(results.body["version"], 1);
    assert_eq!(results.body["in_force"], "built-in");
    assert_eq!(results.body["summary"]["same"], 0);
    assert!(results.body["items"].as_array().expect("items").is_empty());
    let unknown = world
        .as_administrator(
            Method::GET,
            "/flow/report-only/results?filter[comparison]=louder",
            None,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);

    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    let again = world
        .as_administrator_with(
            Method::PUT,
            "/flow/report-only",
            &[("if-match", &tag(&flow))],
            Some(serde_json::json!({ "version": 1 })),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.code(), "authentication.flow_report_only_running");
    let stopped = world
        .as_administrator_with(
            Method::DELETE,
            "/flow/report-only",
            &[("if-match", &tag(&flow))],
            None,
        )
        .await;
    assert_eq!(stopped.status, StatusCode::NO_CONTENT);
    let flow = world.as_administrator(Method::GET, "/flow", None).await;
    assert!(flow.body["report_only"].is_null());
    // The version became final when it was put in report-only.
    let read = world
        .as_administrator(Method::GET, "/flow/versions/1", None)
        .await;
    assert_eq!(read.body["state"], "final");
}

#[tokio::test]
async fn the_auditor_reads_the_flow_and_another_tenant_sees_none_of_it() {
    let world = world().await;
    let acme = world.acme.clone();
    let globex = world.globex.clone();
    let drafted = world
        .as_administrator(
            Method::POST,
            "/flow/versions",
            Some(serde_json::json!({ "from": "built-in" })),
        )
        .await;
    assert_eq!(drafted.status, StatusCode::CREATED);

    let (_, auditor) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let bearer = format!("Bearer {auditor}");
    let read = world
        .send(
            Method::GET,
            "/tenants/acme/api/v1/administration/flow/versions/1",
            Some(&bearer),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let drafting = world
        .send(
            Method::POST,
            "/tenants/acme/api/v1/administration/flow/versions",
            Some(&bearer),
            Some(serde_json::json!({ "from": "built-in" })),
        )
        .await;
    assert_eq!(drafting.status, StatusCode::FORBIDDEN);

    // Globex's administrator: Acme's version does not exist there.
    let (_, other) = world
        .person(&globex, "root@globex.example", &[Role::TenantAdministrator])
        .await;
    let bearer = format!("Bearer {other}");
    let elsewhere = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/flow/versions/1",
            Some(&bearer),
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);
    let flow = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/flow",
            Some(&bearer),
            None,
        )
        .await;
    assert_eq!(flow.body["in_force"], "built-in");
    let versions = world
        .send(
            Method::GET,
            "/tenants/globex/api/v1/administration/flow/versions",
            Some(&bearer),
            None,
        )
        .await;
    assert!(versions.body["items"].as_array().expect("items").is_empty());
}

/// The types of the events of a tenant's messages committed so far.
fn message_events(world: &World) -> Vec<String> {
    world
        .units_of_work
        .committed_events()
        .into_iter()
        .map(|event| event.event_type)
        .filter(|name| {
            name.starts_with("notification.template") || name.starts_with("notification.sender")
        })
        .collect()
}

#[tokio::test]
async fn an_administrator_reads_previews_saves_and_removes_a_version_of_a_template() {
    let world = world().await;
    let listed = world
        .as_administrator(Method::GET, "/message-templates", None)
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let items = listed.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 16);
    assert_eq!(
        items[0],
        serde_json::json!({
            "template": "email_verification",
            "variables": ["link", "tenant_name", "expires_at"],
            "required": ["link"],
            "languages": [],
            "built_in_languages": ["en", "pt-BR"]
        })
    );

    // Hodor's own, to start from, with a tag.
    let path = "/message-templates/email_verification/pt-BR";
    let own = world.as_administrator(Method::GET, path, None).await;
    assert_eq!(own.status, StatusCode::OK);
    assert_eq!(own.body["source"], "built_in");
    assert_eq!(own.body["changed_at"], serde_json::Value::Null);
    assert!(
        own.body["body"]
            .as_str()
            .expect("body")
            .contains("({{link}})")
    );
    assert!(own.headers.get(header::ETAG).is_some());

    // A preview writes what would be sent, and keeps nothing at this
    // interface.
    let written = serde_json::json!({
        "subject": "Confirme seu endereço em {{tenant_name}}",
        "body": "Olá,\n\n[Confirmar o endereço]({{link}})\n\nAté {{expires_at}}.\n"
    });
    let preview = world
        .as_administrator(
            Method::POST,
            "/message-templates/email_verification/pt-BR:preview",
            Some(written.clone()),
        )
        .await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.body);
    assert_eq!(preview.body["subject"], "Confirme seu endereço em Example");
    assert!(
        preview.body["text"].as_str().expect("text").contains(
            "https://auth.example/tenants/acme/account/complete-registration#token=preview"
        )
    );
    let html = preview.body["html"].as_str().expect("html");
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    assert!(html.contains("lang=\"pt-BR\""), "{html}");
    assert!(preview.body.get("html_address").is_none());
    assert_eq!(world.tenant_messages.previews_kept(), 0);
    assert!(
        message_events(&world).is_empty(),
        "a preview records nothing"
    );

    // Saved against the tag of what was read.
    let tag = own.headers[header::ETAG].to_str().expect("tag").to_owned();
    let saved = world
        .as_administrator_with(Method::PUT, path, &[("if-match", &tag)], Some(written))
        .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(saved.body["source"], "tenant");
    assert_eq!(saved.body["language"], "pt-BR");
    assert!(saved.body["changed_at"].is_string());
    let stale = world
        .as_administrator_with(
            Method::PUT,
            path,
            &[("if-match", &tag)],
            Some(serde_json::json!({ "subject": "Outro", "body": "[Ir]({{link}})" })),
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let listed = world
        .as_administrator(Method::GET, "/message-templates", None)
        .await;
    assert_eq!(
        listed.body["items"][0]["languages"],
        serde_json::json!(["pt-BR"])
    );
    // A tag written in lowercase reads the same version.
    let lower = world
        .as_administrator(
            Method::GET,
            "/message-templates/email_verification/pt-br",
            None,
        )
        .await;
    assert_eq!(lower.body["source"], "tenant");

    let removed = world.as_administrator(Method::DELETE, path, None).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let back = world.as_administrator(Method::GET, path, None).await;
    assert_eq!(back.body["source"], "built_in");
    let again = world.as_administrator(Method::DELETE, path, None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "notification.template_not_found");

    assert_eq!(
        message_events(&world),
        [
            "notification.template_changed",
            "notification.template_removed"
        ]
    );
}

#[tokio::test]
async fn a_version_that_breaks_a_rule_is_refused_with_its_code() {
    let world = world().await;
    let put = |path: &'static str, subject: &'static str, body: &'static str| {
        let world = &world;
        async move {
            world
                .as_administrator(
                    Method::PUT,
                    path,
                    Some(serde_json::json!({ "subject": subject, "body": body })),
                )
                .await
        }
    };
    let good = "[Confirm]({{link}})";
    let verification = "/message-templates/email_verification/en";
    for (path, subject, body, status, code) in [
        (
            "/message-templates/no_such_template/en",
            "Hello",
            good,
            StatusCode::NOT_FOUND,
            "notification.unknown_template",
        ),
        // A text message keeps Hodor's own words.
        (
            "/message-templates/sign_in_code_text/en",
            "Hello",
            "{{code}}",
            StatusCode::NOT_FOUND,
            "notification.unknown_template",
        ),
        (
            "/message-templates/email_verification/en_GB",
            "Hello",
            good,
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.language_invalid",
        ),
        (
            verification,
            "Hello",
            "<b>Confirm</b> {{link}}",
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_invalid",
        ),
        (
            verification,
            "Hello",
            "Visit https://example.com\n\n[Confirm]({{link}})",
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_invalid",
        ),
        (
            verification,
            "Hello {{user_name}}",
            good,
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_variable_unknown",
        ),
        (
            verification,
            "Your link {{link}}",
            good,
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_variable_required",
        ),
        (
            verification,
            "Hello",
            "No link here.",
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_variable_required",
        ),
        (
            verification,
            "Hello",
            "",
            StatusCode::UNPROCESSABLE_ENTITY,
            "notification.template_invalid",
        ),
    ] {
        let reply = put(path, subject, body).await;
        assert_eq!(reply.status, status, "{body}: {}", reply.body);
        assert_eq!(reply.code(), code, "{body}");
    }
    // The detail names the line.
    let reply = put(
        verification,
        "Hello",
        "Fine.\n\n<b>x</b>\n\n[Confirm]({{link}})",
    )
    .await;
    assert!(
        reply.body["detail"]
            .as_str()
            .expect("detail")
            .contains("line 3"),
        "{}",
        reply.body
    );
    // A body of the wrong shape.
    let reply = world
        .as_administrator(
            Method::PUT,
            verification,
            Some(serde_json::json!({ "subject": "Hello" })),
        )
        .await;
    assert_eq!(reply.code(), "request.body_invalid");
    // No version in a language nobody writes, and no such action.
    let reply = world
        .as_administrator(
            Method::GET,
            "/message-templates/email_verification/fr",
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "notification.template_not_found");
    let reply = world
        .as_administrator(
            Method::POST,
            "/message-templates/email_verification/en:publish",
            Some(serde_json::json!({ "subject": "Hello", "body": good })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    // Ten languages at most.
    for language in ["en", "es", "fr", "de", "it", "nl", "pl", "sv", "da", "fi"] {
        let reply = world
            .as_administrator(
                Method::PUT,
                &format!("/message-templates/password_recovery/{language}"),
                Some(serde_json::json!({ "subject": "Hello", "body": good })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{language}: {}", reply.body);
    }
    let reply = world
        .as_administrator(
            Method::PUT,
            "/message-templates/email_verification/nb",
            Some(serde_json::json!({ "subject": "Hello", "body": good })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.code(), "notification.too_many_languages");
    assert_eq!(message_events(&world).len(), 10);
}

#[tokio::test]
async fn an_administrator_sets_a_sender_on_a_domain_the_tenant_holds() {
    let world = world().await;
    let read = world
        .as_administrator(Method::GET, "/message-sender", None)
        .await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
    assert_eq!(read.code(), "notification.sender_not_found");

    let sender = serde_json::json!({ "display_name": "Acme", "address": "no-reply@Acme.Example" });
    let refused = world
        .as_administrator(Method::PUT, "/message-sender", Some(sender.clone()))
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "notification.sender_domain_not_verified");
    // A domain another tenant holds is one nobody holds.
    world
        .sender_domains
        .hold(world.globex.tenant_id(), "acme.example");
    let refused = world
        .as_administrator(Method::PUT, "/message-sender", Some(sender.clone()))
        .await;
    assert_eq!(refused.code(), "notification.sender_domain_not_verified");
    let invalid = world
        .as_administrator(
            Method::PUT,
            "/message-sender",
            Some(serde_json::json!({ "display_name": "Acme", "address": "Acme <a@acme.example>" })),
        )
        .await;
    assert_eq!(invalid.code(), "notification.sender_invalid");

    world
        .sender_domains
        .hold(world.acme.tenant_id(), "acme.example");
    let set = world
        .as_administrator(Method::PUT, "/message-sender", Some(sender))
        .await;
    assert_eq!(set.status, StatusCode::OK, "{}", set.body);
    assert_eq!(set.body["address"], "no-reply@acme.example");
    assert_eq!(set.body["domain"], "acme.example");
    assert_eq!(set.body["in_use"], true);
    assert_eq!(set.body["not_in_use_because"], serde_json::Value::Null);

    // Released: kept, and not in use.
    world
        .sender_domains
        .release(world.acme.tenant_id(), "acme.example");
    let read = world
        .as_administrator(Method::GET, "/message-sender", None)
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["in_use"], false);
    assert_eq!(read.body["not_in_use_because"], "domain_not_verified");
    assert!(read.headers.get(header::ETAG).is_some());

    let removed = world
        .as_administrator(Method::DELETE, "/message-sender", None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let again = world
        .as_administrator(Method::DELETE, "/message-sender", None)
        .await;
    assert_eq!(again.code(), "notification.sender_not_found");
    assert_eq!(
        message_events(&world),
        ["notification.sender_changed", "notification.sender_removed"]
    );
}

#[tokio::test]
async fn an_auditor_reads_the_messages_and_changes_and_previews_none() {
    let world = world().await;
    let acme = world.acme.clone();
    let (_, token) = world
        .person(&acme, "auditor@example.com", &[Role::TenantAuditor])
        .await;
    let bearer = format!("Bearer {token}");
    let base = "/tenants/acme/api/v1/administration";
    for path in [
        "/message-templates",
        "/message-templates/email_verification/en",
    ] {
        let reply = world
            .send(Method::GET, &format!("{base}{path}"), Some(&bearer), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
    }
    let reply = world
        .send(
            Method::GET,
            &format!("{base}/message-sender"),
            Some(&bearer),
            None,
        )
        .await;
    assert_eq!(reply.code(), "notification.sender_not_found");
    let version = serde_json::json!({ "subject": "Hello", "body": "[Go]({{link}})" });
    for (method, path, body) in [
        (
            Method::PUT,
            "/message-templates/email_verification/en",
            Some(version.clone()),
        ),
        (
            Method::DELETE,
            "/message-templates/email_verification/en",
            None,
        ),
        (
            Method::POST,
            "/message-templates/email_verification/en:preview",
            Some(version.clone()),
        ),
        (
            Method::PUT,
            "/message-sender",
            Some(serde_json::json!({ "display_name": "Acme", "address": "a@acme.example" })),
        ),
        (Method::DELETE, "/message-sender", None),
    ] {
        let reply = world
            .send(
                method.clone(),
                &format!("{base}{path}"),
                Some(&bearer),
                body,
            )
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
    }
}
