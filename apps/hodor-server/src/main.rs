//! HTTP composition root: protocols, APIs and the console BFF.
//!
//! This is the only place that knows concrete adapter types. It reads the
//! configuration, builds the adapters, hands them to the HTTP layer as
//! trait objects and runs the listeners until asked to stop.

use assertion_subjects::ServerAssertionSubjects;
use clap::{Parser, ValueEnum};
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, AwsLcEncryption, AwsLcHmacSha1, AwsLcHmacSha256,
    AwsLcVerifier, BreachedPasswordFile, BreachedPasswordRange, DEFAULT_RANGE_ADDRESS,
    HashingLimits, LocalKeyProvider, OsRandom, SecretKeys, Sha256Digest, X509CertificateCheck,
    X509Certificates,
};
use hodor_adapters_dns::{DnsResolver, Transport, parse_resolvers};
use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy, ServiceHttpClient, TlsSyslogSender};
use hodor_adapters_kms::KeyProviderSettings;
use hodor_adapters_ldap::LdapDirectoryClient;
use hodor_adapters_postgres::PgAuthorizationDetailsTypeStore;
use hodor_adapters_postgres::{
    Database, KeyReportSigner, PgAccessListStore, PgAccessTokenRecordStore, PgAccessTokenStore,
    PgAdministratorSessionStore, PgAlertSettingsStore, PgApiKeyStore, PgApplicationStore,
    PgAssertionIssuerStore, PgAttemptStore, PgAttributeSchemaRepository, PgAuditLog,
    PgAuditStreamStore, PgAuthorityStore, PgAuthorizationCodeStore, PgAuthorizationRequestStore,
    PgBackchannelRequestStore, PgBreakGlassAccountStore, PgBundleStore, PgClaimMapperStore,
    PgClientAssertionStore, PgClientCertificateAuthorityStore, PgClientRegistrationStore,
    PgClientStore, PgConsentStore, PgDecisionLogStore, PgDeliveryStore, PgDeprovisioningPolicy,
    PgDeviceAuthorizationStore, PgDpopProofStore, PgEmailSignInStore, PgEndpointStore,
    PgEngineBindingStore, PgFrontChannelLogoutStore, PgGrantStore, PgGroupPolicy,
    PgGroupRepository, PgHotpStore, PgIdempotencyStore, PgInitialAccessTokenStore,
    PgInstanceStatusStore, PgInstanceStore, PgIntermediateStore, PgInvitationRepository,
    PgJwtBearerAssertionStore, PgKeyStore, PgLinkStore, PgLogoStore, PgMappedMembershipStore,
    PgMessageQueue, PgNativeRoleStore, PgOrganizationRepository, PgPairwiseSecretStore,
    PgPasswordStore, PgPendingAuthorizationStore, PgPendingLinkStore, PgPersonalDataEraser,
    PgPolicyVersionStore, PgPostureStore, PgProviderStore, PgProvisionedGroupRepository,
    PgProvisionedUserRepository, PgPublicationStore, PgRecoveryCodeStore, PgRefreshTokenStore,
    PgRequestLimiter, PgResourceLocks, PgResourceServerStore, PgRoleAssignmentStore,
    PgRoutingRuleStore, PgSealingStateStore, PgSessionClients, PgSessionStore, PgSimulationStore,
    PgSoftwareStatementIssuerStore, PgStreamRecords, PgSupportGrantStore, PgTenantDirectory,
    PgTenantPurgeStore, PgTenantRepository, PgTextMessageCodeStore, PgTotpStore,
    PgTransactionStore, PgTrustDomainStore, PgUploadedDecisionStore, PgUserRepository,
    PgVerificationTokenStore, PgVerifiedDomains, PgWebAuthnStore, PgWorkloadRepository,
};
use hodor_adapters_postgres::{PgDomainHolders, PgDomainStore, PgHostDirectory, PgHostStore};
use hodor_adapters_postgres::{PgFlowAdministrators, PgFlowApplications, PgFlowStore};
use hodor_adapters_postgres::{
    PgMessageBrand, PgMessageSenders, PgMessageTemplates, PgSenderDomains,
};
use hodor_audit::api::AuditService;
use hodor_authentication::api::{
    AccountService, AttemptGuard, AuthFlow, AuthenticationService, Condition, EmailAuthenticator,
    EmailSignInPorts, EnrollmentAuthenticator, FactorService, FlowEngine, FlowPorts, FlowService,
    HotpAuthenticator, IdentifierAuthenticator, InvitationContexts, InvitationService,
    LockoutRules, PasskeyAuthenticator, PasswordAuthenticator, PhoneNumberService,
    RecoveryCodeAuthenticator, Requirement, SignInRouting, TextMessageAuthenticator,
    TextMessagePorts, TotpAuthenticator, WebAuthnAuthenticator,
};
use hodor_authorization::api::{
    AccessListService, AuthorizationService, DecisionLog, EngineRegistry, EvaluationService,
    NativeEngine, RoleService,
};
use hodor_authorization_native::CelConditionLanguage;
use hodor_authorization_opa::api::{
    BundleService, Instances, OpenPolicyAgentEngine, PolicyService, StoredRevisions,
};
use hodor_credential::api::{
    AccessTokenService, ApiKeyService, BreachedPasswords, CredentialService, HotpService,
    RecoveryCodeService, RelyingParty, TotpService, WebAuthnService,
};
use hodor_federation::api::{
    EXTERNAL_STEP, ExternalIdentityAuthenticator, ExternalSignIn, FacebookClient,
    FederationService, GitHubClient, HeldKeys, LockoutPolicy, OpenIdClient, RoutingPorts,
    RoutingService, SamlClient,
};
use hodor_identity::api::{
    AttributeService, BreakGlassService, GroupService, IdentityService, OrganizationService,
    WorkloadService,
};
use hodor_kernel::{DomainError, HttpClient, Secret, SecretBox, SystemClock, TenantContext};
use hodor_keys::api::{
    AuthorityPorts, AuthorityService, AuthoritySetting, ImportedKeys, KeyProviders, KeyService,
    RotationPolicy, TenantSecretBox, TrustDomainPorts, TrustDomainService,
};
use hodor_notification::api::{MessagePorts, MessageService, Notifier};
use hodor_oauth::api::{
    AccessTokenRegister, ApplicationPorts, ApplicationService, AssertionIssuerPorts,
    AssertionIssuerService, AuthorizationCodePorts, AuthorizationCodeService,
    AuthorizationDetailsTypeNames, BackchannelAnswerPorts, BackchannelAnswers, BackchannelPorts,
    ClaimMapperPorts, ClaimMapperService, ClaimMapping, ClientCertificateAuthorityPorts,
    ClientCertificateAuthorityService, ClientKeySets, ClientRegistrationPorts,
    ClientRegistrationService, ConsentPorts, ConsentService, DeviceAnswerPorts, DeviceAnswers,
    DpopNoncePolicy, DpopNonces, DpopProofPorts, DpopProofs, EndpointAliases,
    FrontChannelLogoutPorts, FrontChannelLogoutService, JwtBearerPorts, LogoutPorts, LogoutService,
    PairwisePorts, PairwiseSubjects, ResourceAccessPorts, ResourceAccessService,
    SoftwareStatementPorts, TokenPorts, TokenService, UserInfoPorts, UserInfoService,
    WorkloadIdentity, WorkloadTokens,
};
use hodor_observability::{LogFormat, Telemetry};
use hodor_protocol_http::{
    AdminState, ApiKeyAccess, AuthorizationApiState, AuthorizationState, BackchannelRequestsState,
    BrandingState, ConsentState, ConsoleState, DeviceState, DiscoveryState, ForwardedHeader,
    FrontChannel, Health, HostedTenant, IdentityHeader, InteractionState, InvitationState, Limits,
    LogoutState, Pages, PersonalData, ReadinessCheck, RegistrationState, RequestLimiting,
    ResolvedTenant, ScimState, TenantResolver, TenantStatus as HttpTenantStatus, TokenState,
    TrustedProxies, UserInfoState, admin_routes, authority_bundle_routes, authorization_api_routes,
    authorization_routes, backchannel_request_routes, branding_routes, consent_routes,
    console_routes, device_routes, discovery_routes, interaction_routes, invitation_routes,
    key_set_routes, logout_routes, ops_router, parse_gateways, parse_ranges, policy_agent_routes,
    public_router_limited, record_posture, registration_routes, scim_routes, serve,
    tenant_description_routes, tenant_host_routes, token_routes, userinfo_routes,
    with_cross_origin,
};
use hodor_provisioning::api::{ProvisioningPorts, ProvisioningService};
use hodor_session::api::{AdministratorSessionService, SessionService};
use hodor_tenant::api::{
    BrandingService, DomainPorts, DomainService, HostOffer, HostPorts, HostService,
    InterfaceGuardPorts, InterfaceGuards, PostureService, PurgePorts, RequestLimitCeilings,
    RequestLimits, SupportGrantService, TenantDirectory as _, TenantPurgeService, TenantService,
    TenantStatus,
};
use hodor_webhooks::api::{AlertService, AuditStreamPorts, AuditStreamService, WebhookService};
use standing::{ServerMemberships, ServerStanding};
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

mod assertion_subjects;
mod backchannel_notices;
mod deprovisioning;
mod flow_records;
mod held_keys;
mod standing;
mod subjects;

#[derive(Clone, Copy, ValueEnum)]
enum LogFormatArg {
    Json,
    Pretty,
}

/// Hodor identity server.
#[derive(Parser)]
#[command(name = "hodor-server", version, about)]
struct Config {
    /// Address of the public listener.
    #[arg(long, env = "HODOR_LISTEN_ADDR", default_value = "0.0.0.0:8080")]
    listen_addr: SocketAddr,

    /// Address of the operations listener (health endpoints). Keep it off
    /// the internet.
    #[arg(long, env = "HODOR_OPS_ADDR", default_value = "127.0.0.1:9090")]
    ops_addr: SocketAddr,

    /// Database URL of the application role (a member of `hodor_app`).
    #[arg(long, env = "HODOR_DATABASE_URL", hide_env_values = true)]
    database_url: String,

    /// Size of the database connection pool.
    #[arg(long, env = "HODOR_DATABASE_MAX_CONNECTIONS", default_value_t = 10)]
    database_max_connections: u32,

    /// Log rendering.
    #[arg(long, env = "HODOR_LOG_FORMAT", value_enum, default_value = "json")]
    log_format: LogFormatArg,

    /// Log filter, such as `info` or `info,hodor_oauth=debug`.
    #[arg(long, env = "HODOR_LOG_FILTER", default_value = "info")]
    log_filter: String,

    /// Full URL of the OTLP/HTTP traces endpoint. Unset disables export.
    #[arg(long, env = "HODOR_OTLP_TRACES_ENDPOINT")]
    otlp_traces_endpoint: Option<String>,

    /// Full URL of the OTLP/HTTP metrics endpoint. For VictoriaMetrics:
    /// `http://<host>:8428/opentelemetry/v1/metrics`. Unset disables export.
    #[arg(long, env = "HODOR_OTLP_METRICS_ENDPOINT")]
    otlp_metrics_endpoint: Option<String>,

    /// Seconds to keep serving after a stop signal while readiness fails,
    /// so the load balancer can take the instance out of rotation.
    #[arg(long, env = "HODOR_SHUTDOWN_DRAIN_SECONDS", default_value_t = 5)]
    shutdown_drain_seconds: u64,

    /// The address people reach this installation at, without a path.
    /// Links in messages start with it.
    #[arg(
        long,
        env = "HODOR_PUBLIC_URL",
        default_value = "http://localhost:8080"
    )]
    public_url: String,

    /// Expose the tenant's OAuth-protected MCP endpoint.
    #[arg(long, env = "HODOR_MCP_ENABLED", default_value_t = false)]
    mcp_enabled: bool,
    /// JSON bindings of public MCP clients to HTTPS metadata documents.
    #[arg(long, env = "HODOR_MCP_CLIENT_DOCUMENTS")]
    mcp_client_documents: Option<String>,

    /// The second public address, where the web server in front asks for
    /// client certificates: `https://`, a host and a port, no path.
    /// Discovery names the endpoints of mutual TLS there. Empty: none.
    #[arg(long, env = "HODOR_MTLS_PUBLIC_URL", default_value = "")]
    mtls_public_url: String,

    /// Directory holding the built hosted pages (`index.html` and
    /// `assets`). Unset: no pages are served.
    #[arg(long, env = "HODOR_PAGES_DIRECTORY")]
    pages_directory: Option<PathBuf>,

    /// Directory holding the built admin console (`index.html` and
    /// `assets`). Unset: no console page is served.
    #[arg(long, env = "HODOR_CONSOLE_DIRECTORY")]
    console_directory: Option<PathBuf>,

    /// The keys that keep secrets encrypted at rest: `identifier:key`
    /// pairs separated by commas, the first one sealing. Unset: no
    /// identity provider can be used.
    #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true)]
    secret_keys: Option<String>,

    /// The certificate authority of the tenants: `off` (the default),
    /// `on`, or `development`, which also accepts the local key provider.
    /// `on` and `development` need `HODOR_SECRET_KEYS`.
    #[arg(long, env = "HODOR_CERTIFICATE_AUTHORITY")]
    certificate_authority: Option<String>,

    /// How long a refresh token one generation old is answered again with
    /// the same next token, in seconds: 0 to 60. 0 turns retries off.
    #[arg(long, env = "HODOR_REFRESH_RETRY_SECONDS", default_value_t = 10)]
    refresh_retry_seconds: i64,

    /// Ceilings of limits on requests that replace the defaults, as
    /// `endpoint.bound=count` pairs separated by commas, such as
    /// `token.address=1200`. A tenant's own bounds apply below them.
    #[arg(
        long,
        env = "HODOR_REQUEST_LIMITS",
        default_value = "",
        value_parser = RequestLimitCeilings::parse
    )]
    request_limits: RequestLimitCeilings,

    /// How long a signing key replaced by hand stays published, in hours.
    /// The worker's rotation reads the same setting.
    #[arg(long, env = "HODOR_KEY_OVERLAP_HOURS", default_value_t = 24)]
    key_overlap_hours: i64,

    /// Hosts with their ports that outbound requests may reach without
    /// the address check and over plain HTTP, separated by commas. For a
    /// development stack on one machine; never set it anywhere real.
    #[arg(long, env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS", value_delimiter = ',')]
    outbound_development_hosts: Vec<String>,

    /// The shared Open Policy Agent instance, an origin such as
    /// `http://localhost:8181`, for policy written by the operator.
    #[arg(long, env = "HODOR_OPEN_POLICY_AGENT_ADDRESS")]
    open_policy_agent_address: Option<String>,

    /// Open Policy Agent instances dedicated to one tenant each, as
    /// `tenant-identifier=origin` pairs separated by commas.
    #[arg(
        long,
        env = "HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES",
        default_value = ""
    )]
    open_policy_agent_tenant_addresses: String,

    /// The bearer token presented to every Open Policy Agent instance.
    #[arg(long, env = "HODOR_OPEN_POLICY_AGENT_TOKEN", hide_env_values = true)]
    open_policy_agent_token: Option<String>,

    /// How long after a tenant publishes a revision an instance may still
    /// answer with an older one, in seconds. After that its decisions are
    /// indeterminate.
    #[arg(
        long,
        env = "HODOR_OPEN_POLICY_AGENT_REVISION_LAG_SECONDS",
        default_value_t = 300
    )]
    open_policy_agent_revision_lag_seconds: u32,

    /// Address ranges of the load balancers and web servers whose
    /// forwarded header is read, such as `10.0.0.0/8,fd00::/8`. Empty: the
    /// client address is always the connection's.
    #[arg(long, env = "HODOR_TRUSTED_PROXIES", default_value = "")]
    trusted_proxies: String,

    /// The header trusted proxies write the client address into:
    /// `x-forwarded-for` or `forwarded`; or `none`, to read no forwarded
    /// address.
    #[arg(
        long,
        env = "HODOR_FORWARDED_HEADER",
        default_value = "x-forwarded-for"
    )]
    forwarded_header: String,

    /// The header trusted proxies write the caller's identity into:
    /// `client-cert`, `x-forwarded-client-cert` or `l5d-client-id`. Empty:
    /// no identity is read.
    #[arg(long, env = "HODOR_CLIENT_IDENTITY_HEADER", default_value = "")]
    client_identity_header: String,

    /// The identities of the ingress gateways of a service mesh, SPIFFE
    /// identifiers or Linkerd identities separated by commas. Set: the
    /// forwarded address is read only from a request whose caller is one of
    /// them. Empty: it is read from every trusted proxy.
    #[arg(long, env = "HODOR_GATEWAY_IDENTITIES", default_value = "")]
    gateway_identities: String,

    /// The LDAP directories identity providers may name, as `host:port`
    /// separated by commas. Empty: no directory can be used.
    #[arg(long, env = "HODOR_DIRECTORY_HOSTS", value_delimiter = ',')]
    directory_hosts: Vec<String>,

    /// Memory one password hash uses, in kibibytes.
    #[arg(long, env = "HODOR_PASSWORD_HASH_MEMORY_KIBIBYTES", default_value_t = 19 * 1024)]
    password_hash_memory_kibibytes: u32,

    /// Passes over that memory.
    #[arg(long, env = "HODOR_PASSWORD_HASH_PASSES", default_value_t = 2)]
    password_hash_passes: u32,

    /// Lanes computed in parallel within one hash.
    #[arg(long, env = "HODOR_PASSWORD_HASH_LANES", default_value_t = 1)]
    password_hash_lanes: u32,

    /// Password hashes computed at the same time. Defaults to one per
    /// processor core.
    #[arg(long, env = "HODOR_PASSWORD_HASH_CONCURRENCY")]
    password_hash_concurrency: Option<usize>,

    /// Requests allowed to wait for a hash. Defaults to four times the
    /// concurrency.
    #[arg(long, env = "HODOR_PASSWORD_HASH_QUEUE")]
    password_hash_queue: Option<usize>,

    /// Where a new password is looked up in a list of breached passwords:
    /// an HTTPS address the first five characters of its SHA-1 are added
    /// to (Decision 0107).
    #[arg(long, env = "HODOR_BREACHED_PASSWORDS_RANGE_URL", default_value = DEFAULT_RANGE_ADDRESS)]
    breached_passwords_range_url: String,

    /// A list file of breached passwords, sorted, read instead of the range
    /// service. The server does not start if it cannot be read.
    #[arg(long, env = "HODOR_BREACHED_PASSWORDS_FILE")]
    breached_passwords_file: Option<PathBuf>,

    /// Optional local city or country database for sign-in history.
    #[arg(long, env = "HODOR_GEOLOCATION_DATABASE")]
    geolocation_database: Option<PathBuf>,

    /// The DNS servers that look up the records of verified domains, as IP
    /// addresses with an optional port separated by commas. Empty: the
    /// servers of the host's own configuration.
    #[arg(long, env = "HODOR_DNS_RESOLVERS", default_value = "")]
    dns_resolvers: String,

    /// The name the web server in front answers tenants' own hosts at,
    /// which a tenant points its host at with a DNS `CNAME` record. Empty:
    /// no host can be made, and no request is resolved by its host.
    #[arg(long, env = "HODOR_TENANT_HOST_TARGET", default_value = "")]
    tenant_host_target: String,

    /// The port the web server in front answers tenants' hosts at, written
    /// in a host's issuer and its WebAuthn origin when it is not 443.
    #[arg(long, env = "HODOR_TENANT_HOST_PORT", default_value_t = 443)]
    tenant_host_port: u16,

    /// `on` lets a tenant name a sender on its verified domain; `off`, the
    /// default, refuses it. Set the worker's the same.
    #[arg(
        long,
        env = "HODOR_MAIL_TENANT_SENDERS",
        default_value = "off",
        value_parser = ["on", "off"]
    )]
    mail_tenant_senders: String,
}

/// Resolves tenants through the directory, by their slug or their own
/// host, answering by status as specified in
/// `docs/architecture/contexts/tenant.md`, "Lifecycle" and "How a request
/// finds its tenant".
struct DirectoryResolver {
    directory: PgTenantDirectory,
    hosts: HostService,
}

/// How a request may be answered for a tenant of the directory.
fn resolved(entry: &hodor_tenant::api::DirectoryEntry) -> Option<ResolvedTenant> {
    let status = match entry.status {
        TenantStatus::Active => HttpTenantStatus::Active,
        TenantStatus::Suspended | TenantStatus::PendingDeletion => HttpTenantStatus::Suspended,
        // Not there yet, or not there any more: indistinguishable from
        // a tenant that never existed.
        TenantStatus::Provisioning | TenantStatus::Deleted => return None,
    };
    Some(ResolvedTenant {
        // The request's path or host named this tenant and the directory
        // confirmed it: this is where its context is established.
        context: TenantContext::assume(entry.tenant_id),
        status,
    })
}

#[async_trait::async_trait]
impl TenantResolver for DirectoryResolver {
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError> {
        Ok(self
            .directory
            .find_by_slug(slug)
            .await?
            .as_ref()
            .and_then(resolved))
    }

    async fn resolve_host(&self, host: &str) -> Result<Option<HostedTenant>, DomainError> {
        let offer = self.hosts.offer();
        // The installation's own names are never looked up.
        let Ok(name) = hodor_tenant::api::DomainName::parse(host) else {
            return Ok(None);
        };
        if !offer.is_offered() || offer.is_reserved(&name) {
            return Ok(None);
        }
        let Some(entry) = self.hosts.tenant_of(name.as_str()).await? else {
            return Ok(None);
        };
        // A tenant not there yet, or not there any more, has no host: the
        // name is answered as the installation's address.
        Ok(resolved(&entry).map(|tenant| HostedTenant {
            slug: entry.slug.as_str().to_owned(),
            origin: offer.origin_of(name.as_str()),
            tenant,
        }))
    }
}

struct DatabaseCheck(Database);

#[async_trait::async_trait]
impl ReadinessCheck for DatabaseCheck {
    fn name(&self) -> &'static str {
        "database"
    }

    async fn check(&self) -> Result<(), String> {
        self.0.ping().await.map_err(|error| error.to_string())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::parse();

    // Telemetry starts before the async runtime: its exporters use a
    // blocking HTTP client on their own threads.
    let mut telemetry_config =
        hodor_observability::Config::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    telemetry_config.log_format = match config.log_format {
        LogFormatArg::Json => LogFormat::Json,
        LogFormatArg::Pretty => LogFormat::Pretty,
    };
    telemetry_config.log_filter.clone_from(&config.log_filter);
    telemetry_config
        .traces_endpoint
        .clone_from(&config.otlp_traces_endpoint);
    telemetry_config
        .metrics_endpoint
        .clone_from(&config.otlp_metrics_endpoint);
    let telemetry = Telemetry::init(&telemetry_config)?;

    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config));

    if let Err(error) = &result {
        tracing::error!(%error, "server stopped with an error");
    }
    telemetry.shutdown();
    result
}

async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    // Checked first, so that a wrong range stops the server before anything
    // else is started.
    if !config.mcp_enabled && config.mcp_client_documents.is_some() {
        return Err("HODOR_MCP_CLIENT_DOCUMENTS requires HODOR_MCP_ENABLED".into());
    }
    if config.mcp_enabled && config.secret_keys.is_none() {
        return Err("HODOR_MCP_ENABLED requires HODOR_SECRET_KEYS".into());
    }
    let proxies = trusted_proxies(&config)?;
    let mtls_public_url = mtls_public_url(&config)?;
    let host_offer = host_offer(&config)?;
    if let Some(target) = host_offer.target() {
        tracing::info!(
            target = target.as_str(),
            port = host_offer.port(),
            "tenants may be answered on hosts of their own"
        );
    }
    if let Some(address) = &mtls_public_url {
        tracing::info!(
            address = address.as_str(),
            "the endpoints for mutual TLS are named at a second address"
        );
    }
    let database = Database::connect(
        &Secret::from(config.database_url.clone()),
        config.database_max_connections,
    )
    .await?;
    let health = Health::new(vec![Arc::new(DatabaseCheck(database.clone()))]);
    let hosts = host_service(&database, host_offer);
    // Checked now, so that a wrong address stops the server at startup.
    // The Authorization API evaluates through these engines.
    let engines = authorization_engines(&config, &database)?;

    let keys = keys(&config, &database)?;
    // Checked now, so that a setting that cannot be used stops the server
    // at startup.
    let authority = authority(&config, &database)?;
    let (mut interaction, invitations) = interaction(&config, &database, keys.as_ref())?;
    let accounts = interaction.accounts.clone();
    let flows = interaction.authentication.flows().cloned();
    let mut authorization = authorization(&config, &database, interaction.authentication.clone())?;
    // A sign-in started while the browser holds an application's request
    // is made for that application, and its route read for it.
    interaction.authorizations = Some(authorization.authorization.clone());
    // One set of clients' keys at their addresses for the server, shared by
    // the authorization and the token endpoints.
    let client_keys = client_key_sets(&config)?;
    authorization.authorization = authorization
        .authorization
        .with_client_key_sets(client_keys.clone());
    // An `id_token_hint` is checked against the tenants' keys. The hint of a
    // pairwise client, and a `sub` it asks for through `claims`, are compared
    // with the person signed in by their pairwise identifier, through the
    // pairwise secrets. Without keys there is no ID token, and a hint is
    // refused.
    // An encrypted request object is decrypted with the tenant's encryption
    // keys.
    if let Some(keys) = &keys {
        authorization.authorization = authorization
            .authorization
            .with_id_token_hints(keys.clone())
            .with_encryption(keys.clone(), Arc::new(AwsLcEncryption));
    }
    if let Some(setting) = &config.secret_keys {
        authorization.authorization =
            authorization
                .authorization
                .with_pairwise_subjects(pairwise_subjects(
                    &database,
                    secret_box(setting, &database)?,
                ));
    }
    // SCIM ends a deprovisioned person's sessions and grants with these.
    let revoker = access_revoker(&database);
    let mut front_channel = None;
    // The token endpoint signs, besides its own, the ID tokens that come
    // through the browser; without the tenants' keys there is neither.
    let tokens = match (&keys, &config.secret_keys) {
        (Some(keys), Some(setting)) => Some(token(
            &config,
            &database,
            keys.clone(),
            authorization.authorization.clone(),
            secret_box(setting, &database)?,
            client_keys.clone(),
        )?),
        _ => None,
    };
    authorization.id_tokens = tokens.as_ref().map(|state| state.tokens.clone());
    // Clients register themselves only in a tenant that turns registration
    // on; elsewhere the address answers as one that does not exist.
    let mut oauth2 = authorization_routes(authorization.clone()).merge(registration_routes(
        registration(&config, &database, client_keys.clone())?,
    ));
    if let (Some(keys), Some(setting), Some(tokens)) = (&keys, &config.secret_keys, tokens) {
        oauth2 = oauth2.merge(token_routes(tokens));
        oauth2 = oauth2.merge(userinfo_routes(userinfo(
            &config,
            &database,
            keys.clone(),
            client_keys,
        )));
        // Clients are told through the browser only where ID tokens are
        // issued: no client knows a session otherwise.
        let told = FrontChannel {
            saml: hodor_protocol_http::SamlLogout {
                external: interaction.external.clone(),
                applications: client_directory(&database),
                keys: keys.clone(),
                secrets: secret_box(setting, &database)?,
                random: Arc::new(OsRandom),
                clock: Arc::new(SystemClock),
            },
            service: front_channel_logout(
                &database,
                pairwise_subjects(&database, secret_box(setting, &database)?),
            ),
            public_url: config.public_url.clone(),
        };
        interaction.front_channel = Some(told.clone());
        front_channel = Some(told.clone());
        oauth2 = oauth2.merge(logout_routes(logout(
            &config,
            &database,
            keys.clone(),
            authorization.sessions.clone(),
            pairwise_subjects(&database, secret_box(setting, &database)?),
            told,
        )));
    }
    // A program running in a browser calls the token endpoint, revocation
    // and UserInfo from an origin the tenant's clients list (Decision 0106).
    oauth2 = with_cross_origin(oauth2, client_directory(&database));
    tokio::spawn(record_postures(administration(
        &config,
        &database,
        &engines,
        invitations.clone(),
        accounts.clone(),
        flows.clone(),
    )?));
    let mut tenant_routes = axum::Router::new()
        .nest(
            "/interaction",
            interaction_routes(interaction)
                .merge(consent_routes(ConsentState {
                    consents: authorization.consents.clone(),
                    sessions: authorization.sessions.clone(),
                    digest: Arc::new(Sha256Digest),
                    public_url: config.public_url.clone(),
                    organizations: organization_service(&database),
                    branding: branding(&database),
                }))
                .merge(tenant_description_routes(BrandingState {
                    branding: branding(&database),
                }))
                .merge(invitation_routes(InvitationState {
                    invitations: invitations.clone(),
                    sessions: authorization.sessions.clone(),
                    digest: Arc::new(Sha256Digest),
                }))
                .merge(backchannel_request_routes(BackchannelRequestsState {
                    answers: backchannel_answers(&database),
                    sessions: authorization.sessions.clone(),
                    authentication: authorization.authentication.clone(),
                    tenants: authorization.tenants.clone(),
                    digest: Arc::new(Sha256Digest),
                }))
                .merge(device_routes(DeviceState {
                    answers: device_answers(&database),
                    sessions: authorization.sessions.clone(),
                    authentication: authorization.authentication.clone(),
                    tenants: authorization.tenants.clone(),
                    digest: Arc::new(Sha256Digest),
                })),
        )
        .nest("/oauth2", oauth2)
        .merge(branding_routes(BrandingState {
            branding: branding(&database),
        }))
        .nest(
            "/api/v1/administration",
            admin_routes(administration(
                &config,
                &database,
                &engines,
                invitations.clone(),
                accounts.clone(),
                flows.clone(),
            )?),
        )
        .nest(
            "/console/api",
            console_routes(ConsoleState {
                administration: administration(
                    &config,
                    &database,
                    &engines,
                    invitations.clone(),
                    accounts.clone(),
                    flows.clone(),
                )?,
                digest: Arc::new(Sha256Digest),
                clock: Arc::new(SystemClock),
                administrators: AdministratorSessionService::new(
                    Arc::new(database.clone()),
                    Arc::new(PgAdministratorSessionStore),
                    Arc::new(SystemClock),
                ),
                authentication: authorization.authentication.clone(),
            }),
        );
    match keys {
        Some(keys) => {
            if let Some(setting) = &config.secret_keys {
                tenant_routes = tenant_routes.merge(hodor_protocol_http::saml_idp_routes(
                    hodor_protocol_http::SamlIdp {
                        front_channel: front_channel.clone(),
                        claims: claim_mapping(&database, Arc::new(SystemClock)),
                        public_url: config.public_url.clone(),
                        applications: client_directory(&database),
                        keys: keys.clone(),
                        sessions: authorization.sessions.clone(),
                        identity: IdentityService::new(
                            Arc::new(database.clone()),
                            Arc::new(PgUserRepository),
                            Arc::new(SystemClock),
                        ),
                        subjects: pairwise_subjects(&database, secret_box(setting, &database)?),
                        random: Arc::new(OsRandom),
                        clock: Arc::new(SystemClock),
                    },
                ));
            }
            let api = authorization_api(&config, &database, keys.clone(), engines);
            if config.mcp_enabled {
                tenant_routes = tenant_routes.merge(hodor_protocol_http::mcp_routes(api.clone()));
            }
            tenant_routes = tenant_routes
                .nest("/api/v1/authorization", authorization_api_routes(api))
                .nest(
                    "/scim/v2",
                    scim_routes(scim(&config, &database, keys.clone(), revoker)),
                )
                .merge(key_set_routes(keys))
                .merge(discovery_routes(DiscoveryState {
                    public_url: config.public_url.clone(),
                    tenants: tenant_service(&database),
                    identity_header: proxies.identity_header(),
                    mtls_public_url: mtls_public_url.clone(),
                    client_registration: Some(client_registration(&database)),
                    authorization_details_types: Some(AuthorizationDetailsTypeNames::new(
                        Arc::new(database.clone()),
                        authorization_details_types(),
                    )),
                }));
            if let Some(bindings) = &config.mcp_client_documents {
                let http = GuardedHttpClient::new(OutboundPolicy {
                    timeout: Duration::from_secs(4),
                    connect_timeout: Duration::from_secs(2),
                    max_response_bytes: 16 * 1024,
                    development_hosts: Vec::new(),
                })?;
                let documents = hodor_protocol_http::ClientDocuments::new(
                    bindings,
                    client_directory(&database),
                    Arc::new(http),
                )?;
                tenant_routes = tenant_routes.layer(axum::Extension(documents));
            }
        }
        None => tracing::warn!(
            "HODOR_SECRET_KEYS is not set: no key set is published, keys cannot be managed and \
             no token is issued"
        ),
    }
    // Open Policy Agent instances pull their bundles and report here,
    // each by its own credential.
    let mut site_routes = axum::Router::new().merge(policy_agent_routes(BundleService::new(
        Arc::new(PgInstanceStore::new(database.clone())),
        Arc::new(PgBundleStore),
        Arc::new(PgInstanceStatusStore),
        Arc::new(PgUploadedDecisionStore),
        Arc::new(database.clone()),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )));
    match authority {
        Some(authority) => {
            tracing::info!(
                for_development = authority.for_development(),
                "the certificate authority of the tenants is on"
            );
            tenant_routes = tenant_routes.merge(authority_bundle_routes(authority));
        }
        None => tracing::info!("HODOR_CERTIFICATE_AUTHORITY is off: no tenant has an authority"),
    }
    match &config.pages_directory {
        Some(directory) => {
            let mut pages = Pages::load(directory)?;
            if let Some(front_channel) = &front_channel {
                pages = pages.with_front_channel(front_channel.clone());
            }
            tenant_routes = tenant_routes.merge(pages.page_routes());
            site_routes = site_routes.merge(pages.asset_routes());
            tracing::info!(directory = %directory.display(), "serving the hosted pages");
        }
        None => tracing::warn!("HODOR_PAGES_DIRECTORY is not set: no pages are served"),
    }
    match &config.console_directory {
        Some(directory) => {
            let console = Pages::load_console(directory)?;
            tenant_routes = tenant_routes.merge(console.page_routes());
            site_routes = site_routes.merge(console.asset_routes());
            tracing::info!(directory = %directory.display(), "serving the admin console");
        }
        None => tracing::warn!("HODOR_CONSOLE_DIRECTORY is not set: no console is served"),
    }
    // Every request of a limited endpoint is counted in the database, so
    // that every server of the installation counts together.
    let limiting = RequestLimiting {
        limits: RequestLimits::new(
            Arc::new(database.clone()),
            Arc::new(PgTenantRepository),
            Arc::new(PgRequestLimiter),
            config.request_limits.clone(),
            Arc::new(SystemClock),
        ),
        digest: Arc::new(Sha256Digest),
    };
    let public = public_router_limited(
        Arc::new(DirectoryResolver {
            directory: PgTenantDirectory::new(database.clone()),
            hosts: hosts.clone(),
        }),
        tenant_routes,
        site_routes,
        Limits::default(),
        proxies,
        limiting,
    );
    let ops = ops_router(health.clone()).merge(tenant_host_routes(hosts));

    let public_listener = TcpListener::bind(config.listen_addr).await?;
    let ops_listener = TcpListener::bind(config.ops_addr).await?;
    tracing::info!(
        listen = %public_listener.local_addr()?,
        ops = %ops_listener.local_addr()?,
        "hodor-server started"
    );

    // One signal stops both listeners, after the drain delay.
    let (stop, stopped) = watch::channel(false);
    let drain = Duration::from_secs(config.shutdown_drain_seconds);
    tokio::spawn(async move {
        stop_signal().await;
        tracing::info!(
            drain_seconds = drain.as_secs(),
            "stop signal received, draining"
        );
        health.begin_draining();
        tokio::time::sleep(drain).await;
        let _ = stop.send(true);
    });

    let public_server = serve(public_listener, public, wait_for(stopped.clone()));
    let ops_server = serve(ops_listener, ops, wait_for(stopped));
    let (public_result, ops_result) = tokio::join!(public_server, ops_server);
    public_result?;
    ops_result?;
    tracing::info!("hodor-server stopped");
    Ok(())
}

/// Builds everything the interaction interface needs. This is the composition root: the
/// one place that knows which adapter stands behind each port.
/// The interaction use cases, and the invitations, which share their
/// password hasher.
fn interaction(
    config: &Config,
    database: &Database,
    tenant_keys: Option<&KeyService>,
) -> Result<(InteractionState, InvitationService), DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);

    let defaults = HashingLimits::for_this_machine();
    let concurrent = config
        .password_hash_concurrency
        .unwrap_or(defaults.concurrent);
    let hasher = Arc::new(Argon2idHasher::new(
        Argon2Parameters {
            memory_kibibytes: config.password_hash_memory_kibibytes,
            passes: config.password_hash_passes,
            lanes: config.password_hash_lanes,
        },
        HashingLimits {
            concurrent,
            queued: config.password_hash_queue.unwrap_or(concurrent * 4),
        },
        random.clone(),
    )?);

    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .with_groups(Arc::new(PgGroupRepository))
        .with_organizations(Arc::new(PgOrganizationRepository));
    let credentials =
        CredentialService::new(units(), Arc::new(PgPasswordStore), hasher, clock.clone())
            .with_breached_passwords(breached_passwords(config)?);
    let mut sessions = hodor_protocol_http::browser_sessions(SessionService::new(
        units(),
        Arc::new(PgSessionStore),
        digest.clone(),
        random.clone(),
        clock.clone(),
    ));
    if let Some(path) = &config.geolocation_database {
        let database = Arc::new(hodor_adapters_geolocation::Database::open(path).map_err(
            |error| {
                DomainError::invalid(
                    "configuration.geolocation_database_invalid",
                    "cannot open geolocation database",
                )
                .with_detail(error.to_string())
            },
        )?);
        sessions = sessions.with_geolocation(database.clone());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                let active = database.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || active.reload()).await,
                    Ok(Ok(_))
                ) {
                    tracing::warn!(
                        "geolocation database reload failed, keeping the last valid snapshot"
                    );
                }
            }
        });
    }
    let guard = AttemptGuard::new(
        units(),
        Arc::new(PgAttemptStore),
        digest.clone(),
        clock.clone(),
    );
    let webauthn = WebAuthnService::new(
        units(),
        Arc::new(PgWebAuthnStore),
        RelyingParty::from_public_address(&config.public_url)?,
        digest.clone(),
        Arc::new(AwsLcVerifier),
        random.clone(),
        clock.clone(),
    )
    .with_tenant_host_port(config.tenant_host_port);
    // Every way in that reads an address is held to the tenant's routing
    // rules: the identifier step, the password, a passkey, a code or a
    // link by email, registration and recovery.
    let routing = routing_service(database);
    let held: Arc<dyn SignInRouting> = Arc::new(routing.clone());
    // A phone number is a login identifier only where the tenant turned
    // phone numbers on.
    let mut engine = FlowEngine::new()
        .with_risk(Arc::new(sessions.clone()))
        .with(Arc::new(
            IdentifierAuthenticator::new(identity.clone(), digest.clone())
                .with_phone_policy(tenants.clone()),
        ))
        .with(Arc::new(
            PasswordAuthenticator::new(
                credentials.clone(),
                identity.clone(),
                tenants.clone(),
                guard.clone(),
            )
            .with_routing(held.clone()),
        ))
        .with(Arc::new(WebAuthnAuthenticator::new(webauthn.clone())))
        .with(Arc::new(RecoveryCodeAuthenticator::new(
            RecoveryCodeService::new(
                units(),
                Arc::new(PgRecoveryCodeStore),
                digest.clone(),
                random.clone(),
                clock.clone(),
            ),
            tenants.clone(),
            guard.clone(),
        )))
        .with(Arc::new(
            PasskeyAuthenticator::new(
                webauthn.clone(),
                identity.clone(),
                tenants.clone(),
                guard.clone(),
            )
            .with_routing(held.clone()),
        ));
    // A code or a link by email: two more alternatives, each offered only
    // where the tenant turned it on. The server queues the message; the
    // worker delivers it.
    let by_email = EmailSignInPorts {
        units_of_work: units(),
        sent: Arc::new(PgEmailSignInStore),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard: guard.clone(),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
        public_url: config.public_url.clone(),
    };
    engine = engine
        .with(Arc::new(
            EmailAuthenticator::code(by_email.clone()).with_routing(held.clone()),
        ))
        .with(Arc::new(
            EmailAuthenticator::link(by_email)
                .with_routing(held.clone())
                .with_tenant_host_port(config.tenant_host_port),
        ));
    // A person who registered a security key is asked for it after the
    // first factor, unless the sign-in is multi-factor already. A passkey
    // is an alternative of the flow, which is multi-factor by itself.
    // Signing in through an identity provider is another alternative, and
    // a code of an authenticator application one more step, both offered
    // only by an installation that can keep secrets. A recovery code
    // stands in for either second factor. The security key is also asked
    // for when an application asked a step-up for more than multi-factor:
    // it is the step that makes a sign-in phishing-resistant.
    let second_factor = Requirement::Conditional(Condition::MultiFactorNotReached);
    let stronger = Requirement::Conditional(Condition::StrongerAssuranceNeeded);
    let mut flow = AuthFlow::built_in()
        .with_step(
            WebAuthnAuthenticator::KIND,
            WebAuthnAuthenticator::KIND,
            stronger,
        )
        .with_substitute(WebAuthnAuthenticator::KIND, RecoveryCodeAuthenticator::KIND)
        .with_alternative(PasskeyAuthenticator::KIND, PasskeyAuthenticator::KIND)
        .with_alternative(EmailAuthenticator::CODE_KIND, EmailAuthenticator::CODE_KIND)
        .with_alternative(EmailAuthenticator::LINK_KIND, EmailAuthenticator::LINK_KIND);
    if let Some(totp) = totp_service(config, database, random.clone())? {
        engine = engine.with(Arc::new(TotpAuthenticator::new(
            totp,
            tenants.clone(),
            guard.clone(),
        )));
        flow = flow
            .with_step(
                TotpAuthenticator::KIND,
                TotpAuthenticator::KIND,
                second_factor.clone(),
            )
            .with_substitute(TotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND);
    }
    // An HOTP token, which counts presses, comes after the application, and
    // likewise needs an installation that can keep secrets.
    if let Some(hotp) = hotp_service(config, database, random.clone())? {
        engine = engine.with(Arc::new(HotpAuthenticator::new(
            hotp,
            tenants.clone(),
            guard.clone(),
        )));
        flow = flow
            .with_step(
                HotpAuthenticator::KIND,
                HotpAuthenticator::KIND,
                second_factor.clone(),
            )
            .with_substitute(HotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND);
    }
    // A code by text message: a second factor after every stronger one,
    // and an alternative to the identifier and the password, each only
    // where the tenant turned it on. The server queues the text; the
    // worker hands it to the gateway.
    let texts = Arc::new(TextMessagePorts {
        units_of_work: units(),
        codes: Arc::new(PgTextMessageCodeStore),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard: guard.clone(),
        limits: RequestLimits::new(
            units(),
            Arc::new(PgTenantRepository),
            Arc::new(PgRequestLimiter),
            config.request_limits.clone(),
            clock.clone(),
        ),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
        host: host_of(&config.public_url),
    });
    engine = engine
        .with(Arc::new(TextMessageAuthenticator::step(texts.clone())))
        .with(Arc::new(
            TextMessageAuthenticator::sign_in(texts.clone()).with_routing(held.clone()),
        ));
    flow = flow
        .with_step(
            TextMessageAuthenticator::STEP_KIND,
            TextMessageAuthenticator::STEP_KIND,
            second_factor,
        )
        .with_substitute(
            TextMessageAuthenticator::STEP_KIND,
            RecoveryCodeAuthenticator::KIND,
        )
        .with_alternative(
            TextMessageAuthenticator::SIGN_IN_KIND,
            TextMessageAuthenticator::SIGN_IN_KIND,
        );
    // A person whose tenant requires a second factor and who has none sets
    // one up at the last step, after the first factor, through the use
    // cases of their own pages. Never in a step-up, never for a person who
    // has a factor: they are asked for it by the steps before.
    let factors = factor_service(config, database, &identity, &tenants, webauthn)?
        .with_attempt_guard(guard.clone(), digest.clone());
    let phone_numbers = PhoneNumberService::new(texts, factors.clone());
    engine = engine.with(Arc::new(EnrollmentAuthenticator::new(
        factors.clone(),
        identity.clone(),
    )));
    flow = flow.with_step(
        EnrollmentAuthenticator::KIND,
        EnrollmentAuthenticator::KIND,
        Requirement::Conditional(Condition::AssuranceNotReached),
    );
    let external = external_sign_in(config, database, &identity, &tenants, &guard, tenant_keys)?;
    if let Some(external) = &external {
        engine = engine.with(Arc::new(ExternalIdentityAuthenticator::new(
            external.clone(),
        )));
        flow = flow.with_alternative(EXTERNAL_STEP, EXTERNAL_STEP);
    }
    // The server only queues messages; the worker delivers them.
    let invitations = InvitationService::new(
        units(),
        InvitationContexts {
            organizations: OrganizationService::new(
                units(),
                Arc::new(PgOrganizationRepository),
                Arc::new(PgInvitationRepository),
                Arc::new(PgUserRepository),
                clock.clone(),
            ),
            identity: identity.clone(),
            credentials: credentials.clone(),
            tenants: tenants.clone(),
            notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        },
        digest.clone(),
        random.clone(),
        &config.public_url,
    )
    // An invitation links to the tenant's host when it has one.
    .with_tenant_hosts(host_service(database, host_offer(config)?));
    let accounts = AccountService::new(
        units(),
        Arc::new(PgVerificationTokenStore),
        identity.clone(),
        credentials,
        sessions.clone(),
        tenants.clone(),
        Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard,
        digest.clone(),
        random.clone(),
        clock.clone(),
        &config.public_url,
    )
    .with_routing(held.clone())
    // A link names the address the person asked at, or, when an
    // administrator asked, the tenant's host when it has one.
    .with_tenant_hosts(
        host_service(database, host_offer(config)?),
        config.tenant_host_port,
    );
    let attributes = custom_attributes(database, &identity);
    // The tenant's own flow, when it published one, in place of the
    // built-in one; and report-only beside it (Decision 0135).
    let flows = FlowService::new(
        FlowPorts {
            units_of_work: units(),
            flows: Arc::new(PgFlowStore),
            reports: Arc::new(PgFlowStore),
            administrators: Arc::new(PgFlowAdministrators::new(database.clone())),
            applications: Some(Arc::new(PgFlowApplications::new(database.clone()))),
            identity: identity.clone(),
            groups: Some(GroupService::new(
                units(),
                Arc::new(PgGroupRepository),
                Arc::new(PgUserRepository),
                Arc::new(PgGroupPolicy),
                clock.clone(),
            )),
            tenants: tenants.clone(),
            digest: digest.clone(),
            clock: clock.clone(),
        },
        engine.clone(),
        flow.clone(),
    )
    .with_routing(held.clone())
    .with_budget(Arc::new(flow_records::ServerRecordBudget));
    let authentication = AuthenticationService::new(
        units(),
        Arc::new(PgTransactionStore),
        engine,
        flow,
        identity,
        sessions.clone(),
        tenants,
        digest.clone(),
        random,
        clock.clone(),
    )?
    // Every sign-in and step-up of a break-glass account is recorded, or
    // fails.
    .with_break_glass(break_glass(database))
    .with_routing(held)
    .with_flows(flows);
    // A link that waited for a sign-in is made when it completes.
    let authentication = match &external {
        Some(external) => authentication.with_completion(Arc::new(external.clone())),
        None => authentication,
    };
    Ok((
        InteractionState {
            authentication,
            accounts,
            sessions,
            factors,
            external,
            digest,
            clock,
            front_channel: None,
            attributes: Some(attributes),
            consents: Some(consents(database)),
            personal_data: personal_data(config, database)?,
            routing: Some(routing),
            // Set once the authorization endpoint is built.
            authorizations: None,
            phone_numbers: Some(phone_numbers),
        },
        invitations,
    ))
}

/// The routing rules of the tenants, on PostgreSQL: the rules, the
/// providers they name, and the tenant's own verified domains.
fn routing_service(database: &Database) -> RoutingService {
    RoutingService::new(RoutingPorts {
        units_of_work: Arc::new(database.clone()),
        rules: Arc::new(PgRoutingRuleStore),
        providers: Arc::new(PgProviderStore),
        verified: Arc::new(PgVerifiedDomains),
        clock: Arc::new(SystemClock),
    })
}

/// What the export of a person's data reads, each part from its own
/// context: `docs/architecture/contexts/identity.md`, "The export".
fn personal_data(config: &Config, database: &Database) -> Result<PersonalData, DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .with_groups(Arc::new(PgGroupRepository))
        .with_organizations(Arc::new(PgOrganizationRepository));
    let tenants = tenant_service(database);
    let webauthn = WebAuthnService::new(
        units(),
        Arc::new(PgWebAuthnStore),
        RelyingParty::from_public_address(&config.public_url)?,
        Arc::new(Sha256Digest),
        Arc::new(AwsLcVerifier),
        Arc::new(OsRandom),
        clock.clone(),
    )
    .with_tenant_host_port(config.tenant_host_port);
    let federation = match &config.secret_keys {
        Some(setting) => Some(with_mapped_groups(
            FederationService::new(
                units(),
                Arc::new(PgProviderStore),
                Arc::new(PgLinkStore),
                secret_box(setting, database)?,
                clock.clone(),
            ),
            database,
        )),
        None => None,
    };
    Ok(PersonalData {
        groups: GroupService::new(
            units(),
            Arc::new(PgGroupRepository),
            Arc::new(PgUserRepository),
            Arc::new(PgGroupPolicy),
            clock.clone(),
        ),
        organizations: OrganizationService::new(
            units(),
            Arc::new(PgOrganizationRepository),
            Arc::new(PgInvitationRepository),
            Arc::new(PgUserRepository),
            clock.clone(),
        ),
        factors: factor_service(config, database, &identity, &tenants, webauthn)?,
        sessions: SessionService::new(
            units(),
            Arc::new(PgSessionStore),
            Arc::new(Sha256Digest),
            Arc::new(OsRandom),
            clock.clone(),
        ),
        consents: Some(consents(database)),
        federation,
        audit: AuditService::new(
            units(),
            Arc::new(PgAuditLog),
            Arc::new(Sha256Digest),
            clock.clone(),
        ),
        identity,
        clock,
    })
}

/// The tenant use cases, for the settings other routes read.
fn tenant_service(database: &Database) -> TenantService {
    TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    )
}

/// Deleting tenants and reading their reports, as the system tenant's
/// administration interface does: the server purges nothing and signs
/// nothing; the worker does both.
/// The tenant's break-glass accounts, and the record of their uses.
fn break_glass(database: &Database) -> BreakGlassService {
    BreakGlassService::new(
        Arc::new(database.clone()),
        Arc::new(PgBreakGlassAccountStore),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
}

/// The support grants, asked from the system tenant and kept by the
/// tenant they reach.
fn support_grants(database: &Database) -> SupportGrantService {
    SupportGrantService::new(
        Arc::new(database.clone()),
        Arc::new(PgSupportGrantStore),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    )
}

/// The domains tenants claim and prove, looked up through the resolvers
/// the operator names (Decision 0123).
fn domains(config: &Config, database: &Database) -> Result<DomainService, DomainError> {
    let refused = |error: String| {
        DomainError::invalid("configuration.dns_resolvers_invalid", "HODOR_DNS_RESOLVERS")
            .with_detail(error)
    };
    let servers = parse_resolvers(&config.dns_resolvers).map_err(|e| refused(e.to_string()))?;
    let resolver =
        DnsResolver::new(&servers, Transport::UdpThenTcp).map_err(|e| refused(e.to_string()))?;
    Ok(DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.clone())),
        hosts: Arc::new(hodor_adapters_postgres::PgHostStore),
        resolver: Arc::new(resolver),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    }))
}

/// The tenant's brand and the logos of the tenant and of its
/// organizations (Decision 0129).
fn branding(database: &Database) -> BrandingService {
    BrandingService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgLogoStore),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    )
}

/// A tenant's versions of the message templates, their previews and its
/// sender (Decision 0132).
fn messages(config: &Config, database: &Database) -> MessageService {
    MessageService::new(
        MessagePorts {
            units_of_work: Arc::new(database.clone()),
            templates: Arc::new(PgMessageTemplates),
            senders: Arc::new(PgMessageSenders),
            brand: Arc::new(PgMessageBrand),
            domains: Arc::new(PgSenderDomains),
            clock: Arc::new(SystemClock),
        },
        config.mail_tenant_senders == "on",
    )
}

/// The tenant's organizations, as a page shows the one a sign-in is for.
fn organization_service(database: &Database) -> OrganizationService {
    OrganizationService::new(
        Arc::new(database.clone()),
        Arc::new(PgOrganizationRepository),
        Arc::new(PgInvitationRepository),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
}

/// The acceptances of the security posture's findings and the score of
/// each day, kept by the tenant.
fn posture(database: &Database) -> PostureService {
    PostureService::new(
        Arc::new(database.clone()),
        Arc::new(PgPostureStore),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    )
}

/// How often the server computes the posture of the active tenants not
/// computed in the last hour (Decision 0116, "The trend", and Decision
/// 0121).
const POSTURE_PASS: Duration = Duration::from_secs(3600);

/// Once an hour, computes and keeps the posture of every active tenant not
/// computed in the last hour, so that a day nobody looked at still has its
/// score and a posture that gets worse raises its alert within the hour. A
/// failure is logged and the next pass tries again.
async fn record_postures(state: AdminState) {
    let mut passes = tokio::time::interval(POSTURE_PASS);
    passes.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        passes.tick().await;
        let tenants = match state.posture.tenants_due().await {
            Ok(tenants) => tenants,
            Err(error) => {
                tracing::warn!(%error, "the tenants whose posture is due could not be listed");
                continue;
            }
        };
        for tenant in tenants {
            if let Err(error) = record_posture(&state, &tenant).await {
                tracing::warn!(
                    tenant = %tenant.tenant_id(),
                    %error,
                    "the posture of a tenant could not be kept"
                );
            }
        }
    }
}

fn tenant_purge(database: &Database) -> TenantPurgeService {
    TenantPurgeService::new(PurgePorts {
        units_of_work: Arc::new(database.clone()),
        tenants: Arc::new(PgTenantRepository),
        directory: Arc::new(PgTenantDirectory::new(database.clone())),
        store: Arc::new(PgTenantPurgeStore::records_only()),
        signer: Arc::new(KeyReportSigner::checking_only(database.clone())),
        verifier: Arc::new(AwsLcVerifier),
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    })
}

/// The settings of client registration and initial access tokens.
fn client_registration(database: &Database) -> ClientRegistrationService {
    ClientRegistrationService::new(ClientRegistrationPorts {
        units_of_work: Arc::new(database.clone()),
        registrations: Arc::new(PgClientRegistrationStore),
        tokens: Arc::new(PgInitialAccessTokenStore),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
}

/// How software statements are read: the issuers in the database, their
/// signatures checked by the kernel's verifier, the addresses of their key
/// sets checked by the guarded outbound client with this installation's
/// development exception, and fetched through `key_sets` when given.
fn software_statements(
    config: &Config,
    key_sets: Option<ClientKeySets>,
) -> Result<SoftwareStatementPorts, DomainError> {
    Ok(SoftwareStatementPorts {
        issuers: Arc::new(PgSoftwareStatementIssuerStore),
        verifier: Arc::new(AwsLcVerifier),
        key_sets,
        destinations: Some(Arc::new(GuardedHttpClient::new(OutboundPolicy {
            development_hosts: development_hosts(config),
            ..OutboundPolicy::default()
        })?)),
    })
}

/// Builds the registration endpoint: clients registered as an
/// administrator's are, their back-channel logout and sector identifier
/// addresses checked and fetched by the guarded outbound client with this
/// installation's development exception, and the keys at the addresses of
/// the issuers of software statements kept in `client_keys`, the server's.
fn registration(
    config: &Config,
    database: &Database,
    client_keys: ClientKeySets,
) -> Result<RegistrationState, DomainError> {
    let guarded = || {
        GuardedHttpClient::new(OutboundPolicy {
            development_hosts: development_hosts(config),
            ..OutboundPolicy::default()
        })
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(database.clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
    .with_destinations(Arc::new(guarded()?))
    .with_sector_documents(Arc::new(guarded()?));
    Ok(RegistrationState {
        applications,
        registration: client_registration(database)
            .with_software_statements(software_statements(config, Some(client_keys))?),
        public_url: config.public_url.clone(),
        digest: Arc::new(Sha256Digest),
    })
}

/// Builds the use cases of consent.
fn consents(database: &Database) -> ConsentService {
    ConsentService::new(ConsentPorts {
        units_of_work: Arc::new(database.clone()),
        consents: Arc::new(PgConsentStore),
        requests: Arc::new(PgAuthorizationRequestStore),
        grants: Arc::new(PgGrantStore),
        clients: Arc::new(PgClientStore),
        applications: Arc::new(PgApplicationStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
    .with_authorization_details_types(authorization_details_types())
}

/// Builds everything the authorization endpoint needs. Request objects at
/// a client's address are checked and fetched by the guarded outbound
/// client, with the development exception of this installation, and no
/// more than 16 kibibytes are read of one.
fn authorization(
    config: &Config,
    database: &Database,
    authentication: AuthenticationService,
) -> Result<AuthorizationState, DomainError> {
    let units = Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);
    let guarded = || {
        GuardedHttpClient::new(OutboundPolicy {
            development_hosts: development_hosts(config),
            max_response_bytes: hodor_oauth::api::MAX_REQUEST_OBJECT_BYTES + 1,
            ..OutboundPolicy::default()
        })
    };
    Ok(AuthorizationState {
        authorization: AuthorizationCodeService::new(AuthorizationCodePorts {
            units_of_work: units.clone(),
            applications: Arc::new(PgApplicationStore),
            clients: Arc::new(PgClientStore),
            resource_servers: Arc::new(PgResourceServerStore),
            requests: Arc::new(PgAuthorizationRequestStore),
            grants: Arc::new(PgGrantStore),
            memberships: Arc::new(ServerMemberships::over(database, clock.clone())),
            codes: Arc::new(PgAuthorizationCodeStore),
            verifier: Arc::new(AwsLcVerifier),
            digest: digest.clone(),
            random: random.clone(),
            clock: clock.clone(),
        })
        .with_request_object_addresses(Arc::new(guarded()?), Arc::new(guarded()?))
        .with_authorization_details_types(authorization_details_types()),
        consents: consents(database),
        sessions: SessionService::new(units, Arc::new(PgSessionStore), digest, random, clock),
        authentication,
        tenants: tenant_service(database),
        public_url: config.public_url.clone(),
        id_tokens: None,
    })
}

/// What the installation offers tenants for their own hosts, from
/// `HODOR_TENANT_HOST_TARGET` and `HODOR_TENANT_HOST_PORT`, with the
/// installation's own names reserved.
///
/// # Errors
///
/// Returns `configuration.tenant_host_target_invalid` for a target that is
/// not a domain name or is the host of `HODOR_PUBLIC_URL` or of
/// `HODOR_MTLS_PUBLIC_URL`, and `configuration.tenant_host_port_invalid`
/// for the port 0.
fn host_offer(config: &Config) -> Result<HostOffer, DomainError> {
    HostOffer::configured(
        &config.tenant_host_target,
        config.tenant_host_port,
        &[&config.public_url, &config.mtls_public_url],
    )
}

/// A tenant's own host, made on one of its verified domains (Decision
/// 0131).
fn host_service(database: &Database, offer: HostOffer) -> HostService {
    HostService::new(HostPorts {
        units_of_work: Arc::new(database.clone()),
        store: Arc::new(PgHostStore),
        domains: Arc::new(PgDomainStore),
        hosts: Arc::new(PgHostDirectory::new(database.clone())),
        directory: Arc::new(PgTenantDirectory::new(database.clone())),
        clock: Arc::new(SystemClock),
        offer,
    })
}

/// The second public address of `HODOR_MTLS_PUBLIC_URL`, if it is set:
/// `https://`, a host and a port, no path, and not `HODOR_PUBLIC_URL`.
///
/// # Errors
///
/// Returns `configuration.mtls_public_url_invalid` for any other value.
fn mtls_public_url(config: &Config) -> Result<Option<String>, DomainError> {
    let given = config.mtls_public_url.trim().trim_end_matches('/');
    if given.is_empty() {
        return Ok(None);
    }
    let authority = given.strip_prefix("https://").unwrap_or_default();
    let fits = !authority.is_empty()
        && authority.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && given != config.public_url.trim_end_matches('/');
    if fits {
        Ok(Some(given.to_owned()))
    } else {
        Err(DomainError::invalid(
            "configuration.mtls_public_url_invalid",
            "HODOR_MTLS_PUBLIC_URL is `https://`, a host and a port, without a path, and not \
             the address of HODOR_PUBLIC_URL",
        ))
    }
}

/// Builds everything the token endpoint needs. Tokens are signed with the
/// tenants' keys, so there is no token endpoint without them; the secrets
/// of refresh token families are sealed with the same keys.
fn token(
    config: &Config,
    database: &Database,
    keys: KeyService,
    codes: AuthorizationCodeService,
    secrets: Arc<dyn SecretBox>,
    client_keys: ClientKeySets,
) -> Result<TokenState, DomainError> {
    let units = Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);
    let standing = standing(database);
    let hinted = standing.clone();
    let notices = backchannel_notices::ServerBackchannelNotices {
        identity: standing.identity.clone(),
        tenants: tenant_service(database),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        public_url: config.public_url.clone(),
        hosts: host_service(database, host_offer(config)?),
    };
    let pairwise = pairwise_subjects(database, secrets.clone());
    let tokens = TokenService::new(TokenPorts {
        units_of_work: units,
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        grants: Arc::new(PgGrantStore),
        assertions: Arc::new(PgClientAssertionStore),
        refresh_tokens: Arc::new(PgRefreshTokenStore),
        access_tokens: Arc::new(PgAccessTokenRecordStore),
        standing: Arc::new(standing),
        memberships: Arc::new(ServerMemberships::over(database, clock.clone())),
        mapping: claim_mapping(database, clock.clone()),
        secrets,
        codes,
        keys,
        verifier: Arc::new(AwsLcVerifier),
        digest,
        random,
        clock,
    })
    // DPoP proofs at the token and pushed request endpoints bind what the
    // request is given to the proof's key.
    .with_dpop_proofs(dpop_proofs(config, database))
    // Details are checked at the token endpoint, and an access token carries
    // only those of its audiences.
    .with_authorization_details_types(authorization_details_types())
    .with_retry_window(time::Duration::seconds(config.refresh_retry_seconds))?
    .with_pairwise_subjects(pairwise)
    // JWT-SVIDs, and the certificates and identities trusted proxies
    // forward, are checked against the tenants' trust domains.
    .with_trust_domains(trust_domains(config, database)?)
    .with_certificate_check(Arc::new(X509CertificateCheck))
    // The certificates of clients that are not workloads are checked
    // against their tenant's own authorities.
    .with_client_certificate_authorities(Arc::new(PgClientCertificateAuthorityStore))
    // Client assertions are checked against the keys at a client's
    // address too, and ID tokens encrypted to a key there.
    .with_client_key_sets(client_keys)
    .with_encryption(Arc::new(AwsLcEncryption))
    // A client may ask for a person's sign-in through the backchannel,
    // where the tenant offers it; a `login_hint_token` is read from the
    // issuers the tenant trusts for software statements, and the person is
    // sent a message when the tenant asks.
    .with_backchannel_authentication(BackchannelPorts {
        requests: Arc::new(PgBackchannelRequestStore),
        persons: Arc::new(hinted),
        issuers: Some(Arc::new(PgSoftwareStatementIssuerStore)),
        notices: Some(Arc::new(notices)),
    })
    // A device without a keyboard may ask for a person's sign-in, which
    // the person gives on the device page.
    .with_device_authorization(Arc::new(PgDeviceAuthorizationStore))
    // A client may trade an assertion of an issuer the tenant trusts for
    // an access token; the keys at the issuer's address are kept with the
    // clients' keys.
    .with_jwt_bearer(JwtBearerPorts {
        issuers: Arc::new(PgAssertionIssuerStore),
        assertions: Arc::new(PgJwtBearerAssertionStore),
        subjects: Arc::new(assertion_subjects(database)),
    });
    let tokens = match mtls_public_url(config)? {
        Some(address) => {
            tokens.with_endpoint_aliases(EndpointAliases::new(&config.public_url, &address))
        }
        None => tokens,
    };
    Ok(TokenState {
        tokens,
        tenants: tenant_service(database),
        public_url: config.public_url.clone(),
    })
}

/// The keys of clients at their addresses, fetched by the guarded outbound
/// client with this installation's development exception, no more than
/// 64 kibibytes of a set read, and kept in this server's memory
/// (Decision 0079).
fn client_key_sets(config: &Config) -> Result<ClientKeySets, DomainError> {
    let http = GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts(config),
        max_response_bytes: hodor_oauth::api::MAX_KEY_SET_BYTES,
        ..OutboundPolicy::default()
    })?;
    Ok(ClientKeySets::new(Arc::new(http), Arc::new(SystemClock)))
}

/// Names people to pairwise clients, with the tenants' pairwise secrets
/// sealed by `secrets`.
fn pairwise_subjects(database: &Database, secrets: Arc<dyn SecretBox>) -> PairwiseSubjects {
    PairwiseSubjects::new(PairwisePorts {
        units_of_work: Arc::new(database.clone()),
        secrets: Arc::new(PgPairwiseSecretStore),
        secret_box: secrets,
        mac: Arc::new(AwsLcHmacSha256),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
}

/// Checks DPoP proofs and remembers those that pass in PostgreSQL, so that
/// each is used once. A tenant that asks for nonces has them derived from
/// its pairwise secret, kept with `HODOR_SECRET_KEYS`; the setting was read
/// at startup, so it reads here. Without it, such a tenant's proofs are
/// answered with an error, never accepted without a nonce. A proof may name
/// an endpoint at `HODOR_MTLS_PUBLIC_URL` too, when it is set.
fn dpop_proofs(config: &Config, database: &Database) -> DpopProofs {
    let secrets = config
        .secret_keys
        .as_ref()
        .and_then(|setting| secret_box(setting, database).ok())
        .map(|secrets| pairwise_subjects(database, secrets));
    let proofs = DpopProofs::new(DpopProofPorts {
        units_of_work: Arc::new(database.clone()),
        proofs: Arc::new(PgDpopProofStore),
        verifier: Arc::new(AwsLcVerifier),
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    })
    .with_nonces(DpopNonces {
        policy: Arc::new(TenantDpopNonces(tenant_service(database))),
        secrets,
    });
    // The second public address was checked at startup.
    match mtls_public_url(config).ok().flatten() {
        Some(address) => {
            proofs.with_endpoint_aliases(EndpointAliases::new(&config.public_url, &address))
        }
        None => proofs,
    }
}

/// Whether a tenant asks for DPoP nonces, read from its settings in the
/// tenant context.
struct TenantDpopNonces(TenantService);

#[async_trait::async_trait]
impl DpopNoncePolicy for TenantDpopNonces {
    async fn nonces_required(&self, tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(self
            .0
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .dpop
            .nonces_required)
    }
}

/// Builds everything UserInfo needs. It checks access tokens against the
/// tenants' keys, so there is no UserInfo without them.
fn userinfo(
    config: &Config,
    database: &Database,
    keys: KeyService,
    client_keys: ClientKeySets,
) -> UserInfoState {
    let clock = Arc::new(SystemClock);
    UserInfoState {
        userinfo: UserInfoService::new(UserInfoPorts {
            units_of_work: Arc::new(database.clone()),
            clients: Arc::new(PgClientStore),
            keys,
            verifier: Arc::new(AwsLcVerifier),
            identity: IdentityService::new(
                Arc::new(database.clone()),
                Arc::new(PgUserRepository),
                clock.clone(),
            )
            .with_groups(Arc::new(PgGroupRepository))
            .with_organizations(Arc::new(PgOrganizationRepository)),
            register: AccessTokenRegister::new(
                Arc::new(database.clone()),
                Arc::new(PgAccessTokenRecordStore),
                Arc::new(PgGrantStore),
                Arc::new(PgRefreshTokenStore),
                Arc::new(standing(database)),
            ),
            memberships: Arc::new(ServerMemberships::over(database, clock.clone())),
            mapping: claim_mapping(database, clock.clone()),
            digest: Arc::new(Sha256Digest),
            clock,
        })
        // A token presented as DPoP comes with a proof of its key.
        .with_dpop_proofs(dpop_proofs(config, database))
        // A client that asks for it has its answers encrypted to a key of
        // its own, kept or at its address.
        .with_encryption(Arc::new(AwsLcEncryption), Some(client_keys)),
        public_url: config.public_url.clone(),
    }
}

/// What the claim mappers of clients add to tokens and to UserInfo, read
/// from the identity context.
fn claim_mapping(database: &Database, clock: Arc<SystemClock>) -> ClaimMapping {
    ClaimMapping::new(
        Arc::new(database.clone()),
        Arc::new(PgClaimMapperStore),
        Arc::new(ServerMemberships::over(database, clock.clone())),
        Arc::new(standing::ServerClaimSources::over(database, clock)),
    )
}

/// The types of authorization details of the tenants' resource servers,
/// which the administration registers and the flows that read
/// `authorization_details` check requests against.
fn authorization_details_types() -> Arc<dyn hodor_oauth::api::AuthorizationDetailsTypeStore> {
    Arc::new(PgAuthorizationDetailsTypeStore)
}

/// Reads registrations for MCP client documents and checks allowed origins for
/// the cross-origin headers of the token endpoint, revocation and
/// UserInfo. It reads clients and applications, never a secret.
fn client_directory(database: &Database) -> ApplicationService {
    ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(database.clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
}

/// Builds everything the Authorization API needs. It checks access tokens
/// against the tenants' keys, so there is no Authorization API without
/// them.
fn authorization_api(
    config: &Config,
    database: &Database,
    keys: KeyService,
    engines: EngineRegistry,
) -> AuthorizationApiState {
    let clock = Arc::new(SystemClock);
    let units = || -> Arc<dyn hodor_kernel::UnitOfWorkFactory> { Arc::new(database.clone()) };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: clock.clone(),
    });
    AuthorizationApiState {
        access: resource_access(config, database, keys, applications.clone()),
        keys: ApiKeyAccess {
            keys: api_keys(database),
            identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone()),
            applications: applications.clone(),
        },
        evaluation: EvaluationService::new(
            units(),
            Arc::new(PgRoleAssignmentStore),
            Arc::new(PgEngineBindingStore),
            Arc::new(subjects::ServerSubjects {
                units_of_work: units(),
                identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                    .with_groups(Arc::new(PgGroupRepository))
                    .with_organizations(Arc::new(PgOrganizationRepository)),
                applications,
                groups: GroupService::new(
                    units(),
                    Arc::new(PgGroupRepository),
                    Arc::new(PgUserRepository),
                    Arc::new(PgGroupPolicy),
                    clock.clone(),
                ),
                organizations: OrganizationService::new(
                    units(),
                    Arc::new(PgOrganizationRepository),
                    Arc::new(PgInvitationRepository),
                    Arc::new(PgUserRepository),
                    clock.clone(),
                ),
            }),
            engines,
            clock,
        )
        .with_decision_log(decision_log(database)),
        public_url: config.public_url.clone(),
    }
}

/// Checks the access tokens presented to Hodor's own resource servers, the
/// Authorization API and the SCIM server, against the tenants' keys and
/// the register of access tokens.
fn resource_access(
    config: &Config,
    database: &Database,
    keys: KeyService,
    applications: ApplicationService,
) -> ResourceAccessService {
    let units = || -> Arc<dyn hodor_kernel::UnitOfWorkFactory> { Arc::new(database.clone()) };
    ResourceAccessService::new(ResourceAccessPorts {
        keys,
        verifier: Arc::new(AwsLcVerifier),
        register: AccessTokenRegister::new(
            units(),
            Arc::new(PgAccessTokenRecordStore),
            Arc::new(PgGrantStore),
            Arc::new(PgRefreshTokenStore),
            Arc::new(standing(database)),
        ),
        applications,
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    })
    // A token presented as DPoP comes with a proof of its key.
    .with_dpop_proofs(dpop_proofs(config, database))
}

/// Builds everything the SCIM server needs. Like the Authorization API, it
/// checks access tokens against the tenants' keys.
/// The use cases of the tenants' custom attributes, whose values are kept
/// through `identity`.
fn custom_attributes(database: &Database, identity: &IdentityService) -> AttributeService {
    AttributeService::new(
        Arc::new(database.clone()),
        Arc::new(PgAttributeSchemaRepository),
        Arc::new(PgUserRepository),
        identity.clone(),
        Arc::new(SystemClock),
    )
}

fn scim(
    config: &Config,
    database: &Database,
    keys: KeyService,
    revoker: deprovisioning::ServerAccessRevoker,
) -> ScimState {
    let clock = Arc::new(SystemClock);
    let units = || -> Arc<dyn hodor_kernel::UnitOfWorkFactory> { Arc::new(database.clone()) };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: clock.clone(),
    });
    ScimState {
        access: resource_access(config, database, keys, applications),
        provisioning: ProvisioningService::new(ProvisioningPorts {
            units_of_work: units(),
            // A deletion by SCIM erases the person from every context.
            identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                .with_groups(Arc::new(PgGroupRepository))
                .with_organizations(Arc::new(PgOrganizationRepository))
                .with_eraser(Arc::new(PgPersonalDataEraser)),
            groups: GroupService::new(
                units(),
                Arc::new(PgGroupRepository),
                Arc::new(PgUserRepository),
                Arc::new(PgGroupPolicy),
                clock.clone(),
            ),
            users: Arc::new(PgProvisionedUserRepository),
            provisioned_groups: Arc::new(PgProvisionedGroupRepository),
            deprovisioning: Arc::new(PgDeprovisioningPolicy),
            access: Arc::new(revoker),
            clock: clock.clone(),
        })
        .with_attributes(custom_attributes(
            database,
            &IdentityService::new(units(), Arc::new(PgUserRepository), clock)
                .with_groups(Arc::new(PgGroupRepository))
                .with_organizations(Arc::new(PgOrganizationRepository)),
        )),
        public_url: config.public_url.clone(),
    }
}

/// The record of decisions, written by the Authorization API and read by
/// the administration interface.
fn decision_log(database: &Database) -> DecisionLog {
    DecisionLog::new(
        Arc::new(database.clone()),
        Arc::new(PgDecisionLogStore),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )
}

/// Builds everything the end-session endpoint needs. A hint is checked
/// against the tenant's keys, so there is no end-session endpoint without
/// them, as there is no ID token.
fn logout(
    config: &Config,
    database: &Database,
    keys: KeyService,
    sessions: SessionService,
    pairwise: PairwiseSubjects,
    front_channel: FrontChannel,
) -> LogoutState {
    LogoutState {
        front_channel: Some(front_channel),
        logout: LogoutService::new(LogoutPorts {
            units_of_work: Arc::new(database.clone()),
            applications: Arc::new(PgApplicationStore),
            clients: Arc::new(PgClientStore),
            keys,
            verifier: Arc::new(AwsLcVerifier),
        })
        .with_pairwise_subjects(pairwise)
        .with_encrypted_hints(Arc::new(AwsLcEncryption)),
        sessions,
        public_url: config.public_url.clone(),
    }
}

/// Builds the use cases of front-channel logout: the frames that tell, through
/// the person's browser, the clients of a session that ended there.
fn front_channel_logout(
    database: &Database,
    pairwise: PairwiseSubjects,
) -> FrontChannelLogoutService {
    FrontChannelLogoutService::new(FrontChannelLogoutPorts {
        units_of_work: Arc::new(database.clone()),
        sessions: Arc::new(PgSessionClients),
        clients: Arc::new(PgClientStore),
        applications: Arc::new(PgApplicationStore),
        store: Arc::new(PgFrontChannelLogoutStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
    .with_pairwise_subjects(pairwise)
}

/// The hosts that may be reached at a private address and over plain
/// HTTP: empty anywhere real.
/// The list of breached passwords new passwords are looked up in: the list
/// file when one is named, the range service otherwise, through the guarded
/// outbound client (Decision 0107).
fn breached_passwords(config: &Config) -> Result<Arc<dyn BreachedPasswords>, DomainError> {
    if let Some(path) = config
        .breached_passwords_file
        .as_ref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        tracing::info!("new passwords are looked up in a list file of breached passwords");
        return Ok(Arc::new(BreachedPasswordFile::open(path)?));
    }
    let http = GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts(config),
        max_response_bytes: 256 * 1024,
        ..OutboundPolicy::default()
    })?;
    Ok(Arc::new(BreachedPasswordRange::new(
        Arc::new(http),
        config.breached_passwords_range_url.clone(),
    )))
}

fn development_hosts(config: &Config) -> Vec<String> {
    config
        .outbound_development_hosts
        .iter()
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .collect()
}

/// The engines that answer for resource servers, beside the native engine
/// the authorization context keeps for Hodor's administration: the native
/// engine over the tenant's own roles, and Open Policy Agent. Open Policy
/// Agent is always registered, so that a binding to it fails closed when no
/// instance is configured instead of being refused.
fn authorization_engines(
    config: &Config,
    database: &Database,
) -> Result<EngineRegistry, DomainError> {
    let instances = Instances::parse(
        config.open_policy_agent_address.as_deref(),
        &config.open_policy_agent_tenant_addresses,
    )?;
    let addresses = instances.addresses();
    let http = ServiceHttpClient::new(
        &addresses,
        OutboundPolicy {
            max_response_bytes: 64 * 1024,
            ..OutboundPolicy::default()
        },
    )?;
    if addresses.is_empty() {
        tracing::info!("no Open Policy Agent instance is configured");
    } else {
        tracing::info!(
            instances = addresses.len(),
            "Open Policy Agent instances configured"
        );
    }
    let mut engine = OpenPolicyAgentEngine::new(
        Arc::new(http),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
        instances,
    );
    if let Some(token) = &config.open_policy_agent_token {
        engine = engine.with_token(Secret::from(token.clone()));
    }
    let engine = engine.with_revisions(
        Arc::new(StoredRevisions::new(
            Arc::new(database.clone()),
            Arc::new(PgBundleStore),
            Arc::new(SystemClock),
        )),
        time::Duration::seconds(i64::from(config.open_policy_agent_revision_lag_seconds)),
    );
    let mut registry = EngineRegistry::new();
    let native = Arc::new(
        NativeEngine::new(
            Arc::new(database.clone()),
            Arc::new(PgRoleAssignmentStore),
            Arc::new(PgNativeRoleStore),
            Arc::new(SystemClock),
        )
        .with_condition_language(Arc::new(CelConditionLanguage::new()))
        .with_access_lists(Arc::new(PgAccessListStore)),
    );
    registry.register_with_simulator(native.clone(), native)?;
    registry.register(Arc::new(engine))?;
    Ok(registry)
}

/// The proxies whose forwarded header is read. A range that cannot be read,
/// or one that holds every address, stops the server from starting; so do
/// ingress gateways that could never be recognized.
fn trusted_proxies(config: &Config) -> Result<TrustedProxies, Box<dyn Error>> {
    let ranges = parse_ranges(&config.trusted_proxies)
        .map_err(|invalid| format!("HODOR_TRUSTED_PROXIES: {invalid}"))?;
    let header: ForwardedHeader = config
        .forwarded_header
        .parse()
        .map_err(|invalid| format!("HODOR_FORWARDED_HEADER: {invalid}"))?;
    let identity = match config.client_identity_header.trim() {
        "" => None,
        named => Some(
            named
                .parse::<IdentityHeader>()
                .map_err(|invalid| format!("HODOR_CLIENT_IDENTITY_HEADER: {invalid}"))?,
        ),
    };
    let named: Vec<String> = ranges.iter().map(ToString::to_string).collect();
    if ranges.is_empty() {
        tracing::info!("no proxy is trusted: the client address is the connection's");
    } else if header == ForwardedHeader::None {
        tracing::info!(
            ranges = %named.join(","),
            "no forwarded address is read: the client address is the connection's"
        );
    } else {
        tracing::info!(
            ranges = %named.join(","),
            header = %config.forwarded_header.to_ascii_lowercase(),
            "the client address is read from the forwarded header of trusted proxies"
        );
    }
    match identity {
        None => tracing::info!("no header of the caller's identity is read"),
        Some(identity) if ranges.is_empty() => tracing::warn!(
            header = identity.as_str(),
            "HODOR_CLIENT_IDENTITY_HEADER is named, but no proxy is trusted: it is never read"
        ),
        Some(identity) => tracing::info!(
            ranges = %named.join(","),
            header = identity.as_str(),
            "the caller's identity is read from the header of trusted proxies"
        ),
    }
    let gateways = parse_gateways(&config.gateway_identities)
        .map_err(|invalid| format!("HODOR_GATEWAY_IDENTITIES: {invalid}"))?;
    if !gateways.is_empty() {
        let never = if ranges.is_empty() {
            Some("no proxy is trusted, in HODOR_TRUSTED_PROXIES")
        } else if identity.is_none() {
            Some("no header of the caller's identity is named, in HODOR_CLIENT_IDENTITY_HEADER")
        } else if header == ForwardedHeader::None {
            Some("HODOR_FORWARDED_HEADER is none, so no forwarded address is ever read")
        } else {
            None
        };
        if let Some(never) = never {
            return Err(format!(
                "HODOR_GATEWAY_IDENTITIES names ingress gateways that could never be recognized: \
                 {never}"
            )
            .into());
        }
        let named: Vec<&str> = gateways.iter().map(WorkloadIdentity::as_str).collect();
        tracing::info!(
            gateways = %named.join(","),
            "the forwarded address is read only from a request whose caller is one of these \
             ingress gateways"
        );
    }
    Ok(TrustedProxies::new(ranges, header)
        .with_identity_header(identity)
        .with_gateways(gateways, Arc::new(X509CertificateCheck)))
}

/// The directories that may be connected to: empty unless set.
fn directory_hosts(config: &Config) -> Vec<String> {
    config
        .directory_hosts
        .iter()
        .map(|host| host.trim().to_ascii_lowercase())
        .filter(|host| !host.is_empty())
        .collect()
}

/// The tenant's lockout rules, read from the tenant context, for the
/// federation context's directories.
struct TenantLockout(TenantService);

#[async_trait::async_trait]
impl LockoutPolicy for TenantLockout {
    async fn rules(&self, tenant: &TenantContext) -> Result<LockoutRules, DomainError> {
        let settings = self
            .0
            .get(tenant)
            .await?
            .snapshot()
            .settings
            .lockout
            .clone();
        let seconds = |value: u32| time::Duration::seconds(i64::from(value));
        Ok(LockoutRules {
            max_failures: u32::from(settings.max_failures),
            window: seconds(settings.window_seconds),
            first_lockout: seconds(settings.first_lockout_seconds),
            longest_lockout: seconds(settings.longest_lockout_seconds),
        })
    }
}

/// Builds what signing in through an identity provider needs, if this
/// installation has keys to keep secrets with.
/// Authenticator applications, whose secrets are kept sealed: none
/// without `HODOR_SECRET_KEYS`.
fn totp_service(
    config: &Config,
    database: &Database,
    random: Arc<OsRandom>,
) -> Result<Option<TotpService>, DomainError> {
    let Some(setting) = &config.secret_keys else {
        return Ok(None);
    };
    Ok(Some(TotpService::new(
        Arc::new(database.clone()),
        Arc::new(PgTotpStore),
        secret_box(setting, database)?,
        Arc::new(AwsLcHmacSha1),
        random,
        Arc::new(SystemClock),
    )))
}

/// HOTP tokens, which need an installation that can keep secrets.
fn hotp_service(
    config: &Config,
    database: &Database,
    random: Arc<OsRandom>,
) -> Result<Option<HotpService>, DomainError> {
    let Some(setting) = &config.secret_keys else {
        return Ok(None);
    };
    Ok(Some(HotpService::new(
        Arc::new(database.clone()),
        Arc::new(PgHotpStore),
        secret_box(setting, database)?,
        Arc::new(AwsLcHmacSha1),
        random,
        Arc::new(SystemClock),
    )))
}

/// The host of the public address, without its port: the last line of a
/// code by text message binds the code to it.
fn host_of(public_url: &str) -> String {
    let rest = public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or(rest);
    authority
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
        .to_owned()
}

struct TenantSamlKeys(KeyService);

#[async_trait::async_trait]
impl hodor_federation::api::SamlDecryption for TenantSamlKeys {
    async fn public_key(
        &self,
        tenant: &hodor_kernel::TenantContext,
    ) -> Result<hodor_kernel::PublicKey, DomainError> {
        self.0
            .ensure_active(
                tenant,
                hodor_keys::api::KeyAlgorithm::RsaOaep256,
                hodor_kernel::Caller::system(),
            )
            .await?
            .public_key()
            .cloned()
            .ok_or_else(|| {
                DomainError::internal("keys.unusable", "the public encryption key is unavailable")
            })
    }

    async fn open(
        &self,
        tenant: &hodor_kernel::TenantContext,
        element: hodor_federation::api::SamlEncryptedElement,
    ) -> Option<Vec<u8>> {
        self.0
            .decrypt_xml_element(tenant, &AwsLcEncryption, element.wrapped_key, &element.data)
            .await
            .ok()
            .map(|plain| plain.expose().clone())
    }
}

fn external_sign_in(
    config: &Config,
    database: &Database,
    identity: &IdentityService,
    tenants: &TenantService,
    guard: &AttemptGuard,
    tenant_keys: Option<&KeyService>,
) -> Result<Option<ExternalSignIn>, DomainError> {
    let Some(setting) = &config.secret_keys else {
        tracing::warn!("HODOR_SECRET_KEYS is not set: no identity provider can be used");
        return Ok(None);
    };
    let secrets = secret_box(setting, database)?;
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let development_hosts = development_hosts(config);
    let http = Arc::new(GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts.clone(),
        ..OutboundPolicy::default()
    })?);
    let federation = with_mapped_groups(
        FederationService::new(
            units(),
            Arc::new(PgProviderStore),
            Arc::new(PgLinkStore),
            secrets.clone(),
            clock.clone(),
        ),
        database,
    )
    .allowing_development_hosts(&development_hosts)
    .allowing_directory_hosts(&directory_hosts(config))
    .with_held_keys(held_keys(setting)?);
    let openid = OpenIdClient::new(
        http.clone(),
        Arc::new(AwsLcVerifier),
        digest.clone(),
        Arc::new(OsRandom),
        clock.clone(),
    )
    .allowing_development_hosts(&development_hosts);
    let github = GitHubClient::new(http.clone(), Arc::new(OsRandom));
    let facebook = FacebookClient::new(http.clone(), Arc::new(OsRandom), Arc::new(AwsLcHmacSha256));
    let mut saml = SamlClient::new(Arc::new(OsRandom));
    if let Some(keys) = tenant_keys {
        saml = saml.with_decryption(Arc::new(TenantSamlKeys(keys.clone())));
    }
    let sign_in = ExternalSignIn::new(
        federation,
        openid,
        github,
        facebook,
        saml,
        identity.clone(),
        Arc::new(PgPendingAuthorizationStore),
        units(),
        secrets,
        digest,
        clock,
        &config.public_url,
    )
    .with_saml_sessions(Arc::new(PgPendingAuthorizationStore))
    .with_directories(
        Arc::new(LdapDirectoryClient::new(&directory_hosts(config))),
        guard.clone(),
        Arc::new(TenantLockout(tenants.clone())),
    )
    .with_attributes(custom_attributes(database, identity))
    // An identity whose address an account has waits for the person to
    // prove that account, or is linked under the provider's policy.
    .with_linking(Arc::new(PgPendingLinkStore), Arc::new(PgVerifiedDomains))
    // The SAML metadata names an assertion consumer at the tenant's host.
    .with_host_origins(Arc::new(HostOriginsOf(host_service(
        database,
        host_offer(config)?,
    ))));
    Ok(Some(sign_in))
}

/// The federation context's port of the origin of a tenant's host,
/// answered by the tenant context.
struct HostOriginsOf(HostService);

#[async_trait::async_trait]
impl hodor_federation::api::HostOrigins for HostOriginsOf {
    async fn origin_of(&self, tenant: &TenantContext) -> Result<Option<String>, DomainError> {
        Ok(self.0.get(tenant).await?.issuer)
    }
}

/// The rotation policy as far as the server uses it: the overlap of a
/// rotation by hand.
fn key_rotation(config: &Config) -> Result<RotationPolicy, DomainError> {
    let default = RotationPolicy::DEFAULT;
    RotationPolicy::new(
        default.period(),
        default.publication(),
        time::Duration::hours(config.key_overlap_hours),
    )
}

/// The keys context, when there are root keys to wrap the tenants' keys
/// with.
fn keys(config: &Config, database: &Database) -> Result<Option<KeyService>, DomainError> {
    let Some(setting) = &config.secret_keys else {
        return Ok(None);
    };
    let root = Arc::new(SecretKeys::parse(&Secret::from(setting.clone()))?);
    Ok(Some(KeyService::new(
        Arc::new(database.clone()),
        Arc::new(PgKeyStore),
        Arc::new(key_providers(root)?),
        Arc::new(SystemClock),
    )))
}

/// Apple's private keys, held by the keys context's imported keys over
/// the installation's key providers: imported where `HODOR_KEY_PROVIDER`
/// says, as a new signing key would be made.
fn held_keys(setting: &str) -> Result<Arc<dyn HeldKeys>, DomainError> {
    let root = Arc::new(SecretKeys::parse(&Secret::from(setting.to_owned()))?);
    Ok(Arc::new(held_keys::ServerHeldKeys(ImportedKeys::new(
        Arc::new(key_providers(root)?),
    ))))
}

/// The certificate authority of the tenants, when
/// `HODOR_CERTIFICATE_AUTHORITY` turns it on: its key is made by the
/// provider that makes the keys of authorities, OpenBao whenever it is
/// configured (`docs/architecture/contexts/keys.md`, "The certificate
/// authority of a tenant").
fn authority(
    config: &Config,
    database: &Database,
) -> Result<Option<AuthorityService>, DomainError> {
    let setting = AuthoritySetting::parse(config.certificate_authority.as_deref())?;
    if setting == AuthoritySetting::Off {
        return Ok(None);
    }
    let Some(secret_keys) = &config.secret_keys else {
        return Err(DomainError::invalid(
            "keys.authority_setting_invalid",
            "HODOR_CERTIFICATE_AUTHORITY needs HODOR_SECRET_KEYS: the authority lives in the keys \
             context",
        ));
    };
    let root = Arc::new(SecretKeys::parse(&Secret::from(secret_keys.clone()))?);
    let providers = key_providers(root)?;
    Ok(Some(AuthorityService::new(
        AuthorityPorts {
            units_of_work: Arc::new(database.clone()),
            store: Arc::new(PgAuthorityStore),
            trust_domains: Arc::new(PgTrustDomainStore),
            intermediates: Arc::new(PgIntermediateStore),
            maker: providers.authorities(),
            signer: Arc::new(providers),
            certificates: Arc::new(X509Certificates),
            digest: Arc::new(Sha256Digest),
            clock: Arc::new(SystemClock),
        },
        setting == AuthoritySetting::Development,
    )))
}

/// The key provider of the keys context: the local one, wrapping keys
/// under `root`, and OpenBao when `HODOR_OPENBAO_ADDRESS` is set, reached
/// through a client that calls its address alone. New signing keys are
/// made where `HODOR_KEY_PROVIDER` says, and every version is used by the
/// provider that made it (`docs/operations/keys-in-openbao.md`).
fn key_providers(root: Arc<SecretKeys>) -> Result<KeyProviders, DomainError> {
    let settings = KeyProviderSettings::from_lookup(|name| std::env::var(name).ok())?;
    let providers = settings.providers(Arc::new(LocalKeyProvider::new(root)), |openbao| {
        let origins = [openbao.address.clone()];
        let policy = OutboundPolicy {
            timeout: openbao.time_limit,
            connect_timeout: openbao.time_limit.min(std::time::Duration::from_secs(5)),
            ..OutboundPolicy::default()
        };
        let client = match &openbao.certificate_authorities {
            Some(path) => {
                let authorities = std::fs::read(path).map_err(|error| {
                    DomainError::invalid(
                        "keys.provider_settings_invalid",
                        "the settings of the key provider are not valid",
                    )
                    .with_detail(format!(
                        "HODOR_OPENBAO_CA_FILE cannot be read: {}",
                        error.kind()
                    ))
                })?;
                ServiceHttpClient::trusting_only(&origins, policy, &authorities)?
            }
            None => ServiceHttpClient::new(&origins, policy)?,
        };
        Ok(Arc::new(client) as Arc<dyn HttpClient>)
    })?;
    Ok(providers)
}

/// Where secrets at rest are sealed: under the tenant's data keys, with
/// the root keys of `HODOR_SECRET_KEYS` wrapping those keys and still
/// opening secrets of the first format until the tenant refuses them
/// (`docs/security/secrets-at-rest.md`).
fn secret_box(setting: &str, database: &Database) -> Result<Arc<dyn SecretBox>, DomainError> {
    let root = Arc::new(SecretKeys::parse(&Secret::from(setting.to_owned()))?);
    Ok(Arc::new(TenantSecretBox::new(
        Arc::new(database.clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root.clone())),
        Arc::new(PgSealingStateStore),
        Some(root),
        Arc::new(SystemClock),
    )))
}

/// People's own factors, with authenticator applications and HOTP tokens
/// when the installation can keep secrets. A second factor a person adds is
/// told to them by email. The person's pages, the administration interface
/// and the export of personal data all see the same factors.
fn factor_service(
    config: &Config,
    database: &Database,
    identity: &IdentityService,
    tenants: &TenantService,
    webauthn: WebAuthnService,
) -> Result<FactorService, DomainError> {
    let factors = FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn,
        RecoveryCodeService::new(
            Arc::new(database.clone()),
            Arc::new(PgRecoveryCodeStore),
            Arc::new(Sha256Digest),
            Arc::new(OsRandom),
            Arc::new(SystemClock),
        ),
    )
    .with_notices(
        Notifier::new(Arc::new(PgMessageQueue), Arc::new(SystemClock)),
        Arc::new(database.clone()),
        Arc::new(SystemClock),
    );
    let factors = match totp_service(config, database, Arc::new(OsRandom))? {
        Some(totp) => factors.with_totp(totp),
        None => factors,
    };
    Ok(match hotp_service(config, database, Arc::new(OsRandom))? {
        Some(hotp) => factors.with_hotp(hotp),
        None => factors,
    })
}

/// What the OAuth context asks of a person or a workload, over the session
/// and identity contexts.
/// The person's answers to backchannel authentication requests, given on
/// the account page and by the tenant's authentication device service.
fn backchannel_answers(database: &Database) -> BackchannelAnswers {
    BackchannelAnswers::new(BackchannelAnswerPorts {
        units_of_work: Arc::new(database.clone()),
        requests: Arc::new(PgBackchannelRequestStore),
        clients: Arc::new(PgClientStore),
        applications: Arc::new(PgApplicationStore),
        resource_servers: Arc::new(PgResourceServerStore),
        clock: Arc::new(SystemClock),
    })
    .with_authorization_details_types(authorization_details_types())
}

/// The person's look-up of a device's user code and their answer to it, on
/// the device page.
fn device_answers(database: &Database) -> DeviceAnswers {
    DeviceAnswers::new(DeviceAnswerPorts {
        units_of_work: Arc::new(database.clone()),
        requests: Arc::new(PgDeviceAuthorizationStore),
        clients: Arc::new(PgClientStore),
        applications: Arc::new(PgApplicationStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    })
    .with_authorization_details_types(authorization_details_types())
}

fn standing(database: &Database) -> ServerStanding {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    ServerStanding {
        sessions: SessionService::new(
            units(),
            Arc::new(PgSessionStore),
            Arc::new(Sha256Digest),
            Arc::new(OsRandom),
            clock.clone(),
        ),
        identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock)
            .with_groups(Arc::new(PgGroupRepository))
            .with_organizations(Arc::new(PgOrganizationRepository)),
    }
}

/// The groups a provider's mappings give and take away, and the record of
/// which it gave. See `docs/architecture/contexts/federation.md`, "Groups
/// from a provider".
fn with_mapped_groups(federation: FederationService, database: &Database) -> FederationService {
    let units = Arc::new(database.clone());
    federation.with_mapped_groups(
        Arc::new(PgMappedMembershipStore),
        GroupService::new(
            units,
            Arc::new(PgGroupRepository),
            Arc::new(PgUserRepository),
            Arc::new(PgGroupPolicy),
            Arc::new(SystemClock),
        ),
    )
}

/// Ends a deprovisioned person's access, and a disabled or deleted
/// workload's, in the asking context's unit of work.
fn access_revoker(database: &Database) -> deprovisioning::ServerAccessRevoker {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    deprovisioning::ServerAccessRevoker {
        sessions: SessionService::new(
            units(),
            Arc::new(PgSessionStore),
            Arc::new(Sha256Digest),
            Arc::new(OsRandom),
            clock.clone(),
        ),
        grants: AuthorizationCodeService::new(AuthorizationCodePorts {
            units_of_work: units(),
            applications: Arc::new(PgApplicationStore),
            clients: Arc::new(PgClientStore),
            resource_servers: Arc::new(PgResourceServerStore),
            requests: Arc::new(PgAuthorizationRequestStore),
            grants: Arc::new(PgGrantStore),
            codes: Arc::new(PgAuthorizationCodeStore),
            memberships: Arc::new(ServerMemberships::over(database, clock.clone())),
            verifier: Arc::new(AwsLcVerifier),
            digest: Arc::new(Sha256Digest),
            random: Arc::new(OsRandom),
            clock: clock.clone(),
        }),
        tokens: WorkloadTokens::new(Arc::new(PgAccessTokenRecordStore), clock),
        keys: api_keys(database),
    }
}

/// The API keys of service accounts and agents.
fn api_keys(database: &Database) -> ApiKeyService {
    ApiKeyService::new(
        Arc::new(database.clone()),
        Arc::new(PgApiKeyStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )
    .retired()
}

/// Who an assertion of the JWT bearer grant names, over the identity and
/// federation contexts.
fn assertion_subjects(database: &Database) -> ServerAssertionSubjects {
    let units = || Arc::new(database.clone());
    ServerAssertionSubjects {
        units_of_work: units(),
        identity: IdentityService::new(units(), Arc::new(PgUserRepository), Arc::new(SystemClock)),
        providers: Arc::new(PgProviderStore),
        links: Arc::new(PgLinkStore),
    }
}

/// Builds everything the administration interface needs.
fn administration(
    config: &Config,
    database: &Database,
    engines: &EngineRegistry,
    invitations: InvitationService,
    accounts: AccountService,
    flows: Option<FlowService>,
) -> Result<AdminState, DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);
    // Without keys to keep secrets with there are no identity providers
    // to manage; the routes say so.
    let federation = match &config.secret_keys {
        Some(setting) => Some(
            with_mapped_groups(
                FederationService::new(
                    units(),
                    Arc::new(PgProviderStore),
                    Arc::new(PgLinkStore),
                    secret_box(setting, database)?,
                    clock.clone(),
                ),
                database,
            )
            .allowing_development_hosts(&development_hosts(config))
            .allowing_directory_hosts(&directory_hosts(config))
            .with_held_keys(held_keys(setting)?),
        ),
        None => None,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
    })
    // Back-channel logout addresses are checked as webhook endpoints are,
    // and sector identifier addresses checked and fetched, with this
    // installation's development exception.
    .with_destinations(Arc::new(GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts(config),
        ..OutboundPolicy::default()
    })?))
    .with_sector_documents(Arc::new(GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts(config),
        ..OutboundPolicy::default()
    })?))
    // A client is not held to a security profile while the tenant allows
    // open registration.
    .with_registration_settings(Arc::new(PgClientRegistrationStore))
    // Types of authorization details are registered on resource servers,
    // and a client is given only the tenant's.
    .with_authorization_details_types(authorization_details_types());
    let applications_for_subjects = applications.clone();
    let authority = authority(config, database)?;
    let keys = keys(config, database)?;
    Ok(AdminState {
        workload_access: keys
            .as_ref()
            .map(|keys| resource_access(config, database, keys.clone(), applications.clone())),
        authority,
        claim_mappers: ClaimMapperService::new(ClaimMapperPorts {
            units_of_work: units(),
            clients: Arc::new(PgClientStore),
            mappers: Arc::new(PgClaimMapperStore),
            clock: clock.clone(),
        }),
        client_registration: client_registration(database)
            .with_software_statements(software_statements(config, None)?),
        client_certificate_authorities: ClientCertificateAuthorityService::new(
            ClientCertificateAuthorityPorts {
                units_of_work: units(),
                authorities: Arc::new(PgClientCertificateAuthorityStore),
                certificates: Arc::new(X509CertificateCheck),
                clock: clock.clone(),
            },
        ),
        // The key set address of an issuer of assertions is checked as a
        // client's is, with this installation's development exception.
        assertion_issuers: AssertionIssuerService::new(AssertionIssuerPorts {
            units_of_work: units(),
            issuers: Arc::new(PgAssertionIssuerStore),
            clients: Arc::new(PgClientStore),
            subjects: Arc::new(assertion_subjects(database)),
            destinations: Some(Arc::new(GuardedHttpClient::new(OutboundPolicy {
                development_hosts: development_hosts(config),
                ..OutboundPolicy::default()
            })?)),
            clock: clock.clone(),
        }),
        tokens: AccessTokenService::new(
            units(),
            Arc::new(PgAccessTokenStore),
            digest.clone(),
            random.clone(),
            clock.clone(),
        ),
        authorization: AuthorizationService::new(
            units(),
            Arc::new(PgRoleAssignmentStore),
            clock.clone(),
        ),
        // Suspending and removing a person end their sessions and grants;
        // removing erases them from every context.
        identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
            .with_groups(Arc::new(PgGroupRepository))
            .with_organizations(Arc::new(PgOrganizationRepository))
            .with_person_access(Arc::new(access_revoker(database)))
            .with_eraser(Arc::new(PgPersonalDataEraser)),
        accounts,
        attributes: custom_attributes(
            database,
            &IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                .with_groups(Arc::new(PgGroupRepository))
                .with_organizations(Arc::new(PgOrganizationRepository)),
        ),
        workloads: WorkloadService::new(
            units(),
            IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                .with_groups(Arc::new(PgGroupRepository))
                .with_organizations(Arc::new(PgOrganizationRepository))
                .with_eraser(Arc::new(PgPersonalDataEraser)),
            Arc::new(PgWorkloadRepository),
            Arc::new(access_revoker(database)),
            clock.clone(),
        ),
        api_keys: api_keys(database),
        backchannel_answers: backchannel_answers(database),
        request_limit_ceilings: config.request_limits.clone(),
        guards: interface_guards(config, database)?,
        tenant_purge: tenant_purge(database),
        break_glass: break_glass(database),
        support_grants: support_grants(database),
        domains: domains(config, database)?,
        hosts: host_service(database, host_offer(config)?),
        branding: branding(database),
        messages: messages(config, database),
        routing: routing_service(database),
        posture: posture(database),
        personal_data: personal_data(config, database)?,
        flows,
        sessions: SessionService::new(
            units(),
            Arc::new(PgSessionStore),
            digest.clone(),
            random,
            clock.clone(),
        ),
        // The server reads the audit log; the worker writes it.
        audit: AuditService::new(units(), Arc::new(PgAuditLog), digest, clock.clone()),
        federation,
        keys,
        key_rotation: key_rotation(config)?,
        trust_domains: trust_domains(config, database)?,
        applications,
        tenants: tenant_service(database),
        factors: {
            let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                .with_groups(Arc::new(PgGroupRepository))
                .with_organizations(Arc::new(PgOrganizationRepository));
            let tenants = TenantService::new(
                units(),
                Arc::new(PgTenantRepository),
                Arc::new(PgTenantDirectory::new(database.clone())),
                clock.clone(),
            );
            let webauthn = WebAuthnService::new(
                units(),
                Arc::new(PgWebAuthnStore),
                RelyingParty::from_public_address(&config.public_url)?,
                Arc::new(Sha256Digest),
                Arc::new(AwsLcVerifier),
                Arc::new(OsRandom),
                Arc::new(SystemClock),
            );
            factor_service(config, database, &identity, &tenants, webauthn)?
        },
        consents: consents(database),
        decisions: decision_log(database),
        roles: RoleService::new(units(), Arc::new(PgNativeRoleStore), clock.clone())
            .with_condition_language(Arc::new(CelConditionLanguage::new())),
        access_lists: AccessListService::new(
            units(),
            Arc::new(PgAccessListStore),
            Arc::new(PgNativeRoleStore),
            clock.clone(),
        ),
        evaluation: EvaluationService::new(
            units(),
            Arc::new(PgRoleAssignmentStore),
            Arc::new(PgEngineBindingStore),
            Arc::new(subjects::ServerSubjects {
                units_of_work: units(),
                identity: IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
                    .with_groups(Arc::new(PgGroupRepository))
                    .with_organizations(Arc::new(PgOrganizationRepository)),
                applications: applications_for_subjects,
                groups: GroupService::new(
                    units(),
                    Arc::new(PgGroupRepository),
                    Arc::new(PgUserRepository),
                    Arc::new(PgGroupPolicy),
                    clock.clone(),
                ),
                organizations: OrganizationService::new(
                    units(),
                    Arc::new(PgOrganizationRepository),
                    Arc::new(PgInvitationRepository),
                    Arc::new(PgUserRepository),
                    clock.clone(),
                ),
            }),
            engines.clone(),
            clock.clone(),
        ),
        policies: Some(PolicyService::new(
            Arc::new(PgPolicyVersionStore),
            Arc::new(PgPublicationStore),
            Arc::new(PgSimulationStore),
            BundleService::new(
                Arc::new(PgInstanceStore::new(database.clone())),
                Arc::new(PgBundleStore),
                Arc::new(PgInstanceStatusStore),
                Arc::new(PgUploadedDecisionStore),
                Arc::new(database.clone()),
                Arc::new(Sha256Digest),
                Arc::new(OsRandom),
                Arc::new(SystemClock),
            ),
            Arc::new(database.clone()),
            Arc::new(Sha256Digest),
            Arc::new(SystemClock),
        )),
        public_url: config.public_url.clone(),
        groups: GroupService::new(
            units(),
            Arc::new(PgGroupRepository),
            Arc::new(PgUserRepository),
            Arc::new(PgGroupPolicy),
            clock.clone(),
        ),
        organizations: OrganizationService::new(
            units(),
            Arc::new(PgOrganizationRepository),
            Arc::new(PgInvitationRepository),
            Arc::new(PgUserRepository),
            clock.clone(),
        ),
        invitations,
        webhooks: webhooks(config, database)?,
        alerts: AlertService::new(
            Arc::new(database.clone()),
            Arc::new(PgAlertSettingsStore),
            Arc::new(SystemClock),
        ),
        audit_streams: audit_streams(config, database)?,
    })
}

/// The trust domains an administrator manages. Bundle endpoints are checked
/// and fetched by the guarded outbound client, with the development
/// exception of this installation; nothing of a bundle is secret, so no
/// keys are needed. The withdrawn keys of the intermediates the tenants'
/// authorities signed are read with them.
fn trust_domains(config: &Config, database: &Database) -> Result<TrustDomainService, DomainError> {
    let guarded = || {
        GuardedHttpClient::new(OutboundPolicy {
            development_hosts: development_hosts(config),
            max_response_bytes: hodor_keys::api::MAX_BUNDLE_BYTES + 1,
            ..OutboundPolicy::default()
        })
    };
    Ok(TrustDomainService::new(TrustDomainPorts {
        units_of_work: Arc::new(database.clone()),
        store: Arc::new(PgTrustDomainStore),
        destinations: Arc::new(guarded()?),
        http: Arc::new(guarded()?),
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    })
    // Every check of a certificate path reads the withdrawn keys of the
    // tenant's intermediates, whether or not the authority is on now.
    .with_intermediates(Arc::new(PgIntermediateStore)))
}

/// The webhooks an administrator manages, when there are keys to seal
/// their secrets with. Addresses are checked by the guarded outbound
/// client, with the development exception of this installation.
fn webhooks(config: &Config, database: &Database) -> Result<Option<WebhookService>, DomainError> {
    let Some(setting) = &config.secret_keys else {
        return Ok(None);
    };
    let destinations = GuardedHttpClient::new(OutboundPolicy {
        development_hosts: development_hosts(config),
        ..OutboundPolicy::default()
    })?;
    Ok(Some(WebhookService::new(
        Arc::new(database.clone()),
        Arc::new(PgEndpointStore),
        Arc::new(PgDeliveryStore),
        secret_box(setting, database)?,
        Arc::new(destinations),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )))
}

/// The tenants' audit streams. Addresses are checked by the guarded
/// outbound client and the syslog sender, with the development exception
/// of this installation; without keys to seal secrets with, only streams
/// of syslog can be made.
fn audit_streams(config: &Config, database: &Database) -> Result<AuditStreamService, DomainError> {
    let policy = OutboundPolicy {
        development_hosts: development_hosts(config),
        ..OutboundPolicy::default()
    };
    let secrets = match &config.secret_keys {
        Some(setting) => Some(secret_box(setting, database)?),
        None => None,
    };
    Ok(AuditStreamService::new(AuditStreamPorts {
        units_of_work: Arc::new(database.clone()),
        streams: Arc::new(PgAuditStreamStore),
        records: Arc::new(PgStreamRecords),
        secrets,
        destinations: Arc::new(GuardedHttpClient::new(policy.clone())?),
        syslog: Arc::new(TlsSyslogSender::new(policy)),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    }))
}

/// The guards of the administration interface: its idempotency keys,
/// whose answers are kept sealed when the installation has keys to seal
/// with, and the locks of its resources.
fn interface_guards(config: &Config, database: &Database) -> Result<InterfaceGuards, DomainError> {
    let secrets = match &config.secret_keys {
        Some(setting) => Some(secret_box(setting, database)?),
        None => None,
    };
    Ok(InterfaceGuards::new(InterfaceGuardPorts {
        units_of_work: Arc::new(database.clone()),
        keys: Arc::new(PgIdempotencyStore),
        locks: Arc::new(PgResourceLocks),
        secrets,
        digest: Arc::new(Sha256Digest),
        clock: Arc::new(SystemClock),
    }))
}

async fn wait_for(mut stopped: watch::Receiver<bool>) {
    // An error means the sender is gone, which also means: stop.
    let _ = stopped.wait_for(|stop| *stop).await;
}

/// Resolves on SIGTERM (orchestrators) or Ctrl-C (terminals).
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = terminate.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(error) => {
                tracing::warn!(%error, "cannot listen for SIGTERM, only Ctrl-C will stop the server");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::host_of;

    #[test]
    fn the_host_of_a_code_by_text_message_has_no_scheme_port_or_path() {
        assert_eq!(host_of("https://login.example.com"), "login.example.com");
        assert_eq!(host_of("https://login.example.com/"), "login.example.com");
        assert_eq!(host_of("http://localhost:8080"), "localhost");
        assert_eq!(host_of("https://[::1]:8443/path"), "[::1]");
    }
}
