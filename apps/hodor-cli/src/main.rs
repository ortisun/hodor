//! Operations tool: migrations, tenant management, the first
//! administrator, identity providers, applications, authenticator
//! applications, recovery codes and checking the audit log.

mod applications;
mod assertion_issuers;
mod attributes;
mod authority;
mod branding;
mod client_certificate_authorities;
mod decisions;
mod details_types;
mod domains;
mod flows;
mod held_keys;
mod hosts;
mod lists;
mod memberships;
mod mesh;
mod messages;
mod policies;
mod registration;
mod roles;
mod routing;
mod trust_domains;
mod users;
mod webhooks;
mod workloads;

use clap::{Parser, Subcommand, ValueEnum};
use hodor_adapters_crypto::{
    AwsLcHmacSha1, AwsLcVerifier, BundleSigningKey, LocalKeyProvider, OsRandom, SecretKeys,
    Sha256Digest,
};
use hodor_adapters_http::{OutboundPolicy, ServiceHttpClient};
use hodor_adapters_kms::KeyProviderSettings;
use hodor_adapters_postgres::{
    Database, KeyReportSigner, PgAccessTokenStore, PgAuditLog, PgBundleStore, PgGroupPolicy,
    PgGroupRepository, PgHotpStore, PgInstanceStatusStore, PgInstanceStore, PgKeyStore,
    PgLinkStore, PgMappedMembershipStore, PgOrganizationRepository, PgPool, PgProviderStore,
    PgRecoveryCodeStore, PgRoleAssignmentStore, PgSealingStateStore, PgSupportGrantStore,
    PgTenantDirectory, PgTenantPurgeStore, PgTenantRepository, PgTotpStore,
    PgUploadedDecisionStore, PgUserRepository, reseal_tenant,
};
use hodor_audit::api::{
    AuditService, KeptHash, Verification, export_unreadable, kept_hashes_unreadable, verify_export,
};
use hodor_authorization::api::{AuthorizationService, Namespace, Role};
use hodor_authorization_opa::api::{BundleFile, BundleService, bundle_name, decision_path};
use hodor_credential::api::{
    AccessTokenService, HotpDigits, HotpService, RecoveryCodeService, RecoveryCodes, TotpService,
    hotp_not_found, read_token_secret,
};
use hodor_federation::api::{
    AppleSettings, ChangeProvider, CreateProvider, DirectorySettings, DisablePolicy,
    FederationService, GroupMapping, IdentityProvider, MicrosoftSettings, Precedences,
    ProviderKind, ProviderSettings, ProviderStatus, SamlSettings, callback_address,
    form_post_address, precedences_from, saml_metadata_address,
};
use hodor_identity::api::{
    BreakGlassUse, CreateUser, GroupName, GroupService, IdentifierKind, IdentityService,
    NormalizedIdentifier, Profile, UserKind,
};
use hodor_kernel::{
    Actor, Clock as _, CorrelationId, DomainError, GroupId, HttpClient, PageRequest, Secret,
    SecretBox, SystemClock, TenantContext,
};
use hodor_keys::api::{
    ImportedKeys, KeyAlgorithm, KeyProvider, KeyProviders, KeyService, KeyState, KeyUse,
    KeyVersion, KeyVersionId, RotationPolicy, TenantSecretBox,
};
use hodor_tenant::api::DomainService;
use hodor_tenant::api::{
    AssuranceLevel, AssuranceLevels, AssuranceRequirement, Bound, BreachedUnreachable, Caller,
    CreateTenant, Deprovisioning, DirectoryEntry, LimitedEndpoint, PurgePorts, RegistrationPolicy,
    RequestLimit, RequestLimitPolicy, RetentionPolicy, SecondFactorPolicy, SupportGrant,
    SupportGrantId, SupportGrantService, SupportGrantState, TenantDirectory as _,
    TenantPurgeService, TenantService,
};
use std::error::Error;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// Operate a Hodor installation.
#[derive(Parser)]
#[command(name = "hodor-cli", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum GeolocationCommand {
    /// Validate an operator-supplied local database, optionally looking up one address.
    Check {
        #[arg(long, env = "HODOR_GEOLOCATION_DATABASE")]
        file: std::path::PathBuf,
        #[arg(long)]
        address: Option<std::net::IpAddr>,
    },
}

#[allow(
    clippy::large_enum_variant,
    reason = "parsed once when the tool starts; its size does not matter"
)]
#[derive(Subcommand)]
enum Command {
    /// Check a local geolocation database without contacting Hodor.
    Geolocation {
        #[command(subcommand)]
        command: GeolocationCommand,
    },
    /// Apply pending database migrations.
    ///
    /// Connects as the role that owns the schema. The server and worker use
    /// a different, less privileged role and never run migrations.
    Migrate {
        /// Connection URL of the schema owner.
        #[arg(long, env = "HODOR_DATABASE_OWNER_URL", hide_env_values = true)]
        database_url: String,
    },

    /// Manage tenants.
    ///
    /// Connects as a member of `hodor_app`; no cross-tenant role is needed.
    Tenant {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: TenantCommand,
    },

    /// Manage administrators.
    Admin {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: AdminCommand,
    },

    /// Check the audit log.
    Audit {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: AuditCommand,
    },

    /// Manage a tenant's identity providers.
    Provider {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that keep secrets encrypted at rest, as the server
        /// has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        /// Hosts with their ports whose issuer may be plain HTTP,
        /// separated by commas, as the server has them. For a development
        /// stack; never set it anywhere real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        /// The LDAP directories providers may name, as `host:port`
        /// separated by commas, as the server has them.
        #[arg(
            long,
            env = "HODOR_DIRECTORY_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        directory_hosts: Vec<String>,
        /// The address people reach this installation at, without a path.
        #[arg(
            long,
            env = "HODOR_PUBLIC_URL",
            default_value = "http://localhost:8080",
            global = true
        )]
        public_url: String,
        #[command(subcommand)]
        command: ProviderCommand,
    },

    /// Read and set the record of decisions an application's questions
    /// leave.
    Authorization {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: decisions::AuthorizationCommand,
    },

    /// Manage a tenant's groups and their members.
    Group {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: memberships::GroupCommand,
    },

    /// Manage a person's standard claims and custom attributes.
    User {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: users::UserCommand,
    },

    /// Manage a tenant's custom attributes, the schema of what it keeps of
    /// its people.
    Attribute {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: attributes::AttributeCommand,
    },

    /// Manage a tenant's organizations, their units and members, and invite
    /// people to them.
    Organization {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The address people reach this installation at, without a path:
        /// links in invitations start with it.
        #[arg(
            long,
            env = "HODOR_PUBLIC_URL",
            default_value = "http://localhost:8080",
            global = true
        )]
        public_url: String,
        #[command(subcommand)]
        command: memberships::OrganizationCommand,
    },

    /// Manage a tenant's service accounts: programs that act on their own.
    ServiceAccount {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: workloads::WorkloadCommand,
    },

    /// Manage a tenant's agents: artificial intelligence agents.
    Agent {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: workloads::WorkloadCommand,
    },

    /// Manage a tenant's applications.
    Application {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: applications::ApplicationCommand,
    },

    /// Manage the clients of a tenant's applications.
    Client {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// Hosts with their ports that a back-channel logout address may
        /// name over plain HTTP, separated by commas, as the server has
        /// them. For a development stack; never set it anywhere real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        #[command(subcommand)]
        command: applications::ClientCommand,
    },

    /// Turn client registration on or off in a tenant, make, list and
    /// revoke its initial access tokens, and name the issuers of software
    /// statements it trusts.
    ClientRegistration {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// Hosts with their ports that an issuer's key set address may
        /// name over plain HTTP, separated by commas, as the server has
        /// them. For a development stack; never set it anywhere real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        #[command(subcommand)]
        command: registration::RegistrationCommand,
    },

    /// Name, list and remove the issuers of assertions a tenant trusts for
    /// the JWT bearer grant.
    AssertionIssuer {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The address people reach this installation at, without a path:
        /// the tenant's own issuer is formed from it.
        #[arg(
            long,
            env = "HODOR_PUBLIC_URL",
            default_value = "http://localhost:8080",
            global = true
        )]
        public_url: String,
        /// Hosts with their ports that an issuer's key set address may
        /// name over plain HTTP, separated by commas, as the server has
        /// them. For a development stack; never set it anywhere real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        #[command(subcommand)]
        command: assertion_issuers::AssertionIssuerCommand,
    },

    /// Manage the authorities whose certificates may authenticate a
    /// tenant's clients of `tls_client_auth` with a subject value.
    ClientCertificateAuthority {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: client_certificate_authorities::AuthorityCommand,
    },

    /// Manage a tenant's resource servers.
    ResourceServer {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: applications::ResourceServerCommand,
    },

    /// Write the policies of a service mesh from Hodor's roles, for the
    /// operator to apply.
    Mesh {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: mesh::MeshCommand,
    },

    /// Manage a tenant's webhook endpoints and their deliveries.
    Webhook {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that keep secrets encrypted at rest, as the server
        /// has them. Registering an endpoint and rotating its secret need
        /// them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        /// Hosts with their ports that an endpoint may name at a private
        /// address and over plain HTTP, separated by commas, as the server
        /// has them. For a development stack; never set it anywhere real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        #[command(subcommand)]
        command: webhooks::WebhookCommand,
    },

    /// Manage a tenant's sign-in flow: its versions, simulations,
    /// report-only, publishing and rolling back.
    Flow {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys the server seals secrets with: with them, authenticator
        /// applications and identity providers are in the flow, as the
        /// server has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        /// The address the server answers at, as the server has it.
        #[arg(long, env = "HODOR_PUBLIC_URL", global = true)]
        public_url: Option<String>,
        #[command(subcommand)]
        command: flows::FlowCommand,
    },

    /// Manage a tenant's routing rules, which send each person to the
    /// right way in.
    Routing {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: routing::RoutingCommand,
    },

    /// Manage the SPIFFE trust domains a tenant trusts, and their bundles.
    TrustDomain {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// Hosts with their ports that a bundle endpoint may name at a
        /// private address and over plain HTTP, separated by commas, as the
        /// server has them. For a development stack; never set it anywhere
        /// real.
        #[arg(
            long,
            env = "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            value_delimiter = ',',
            global = true
        )]
        development_hosts: Vec<String>,
        #[command(subcommand)]
        command: trust_domains::TrustDomainCommand,
    },

    /// Import a hardware HOTP token for a person, or remove one. A token's
    /// secret is read from a file, never from an argument.
    Hotp {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that keep secrets encrypted at rest, as the server
        /// has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        #[command(subcommand)]
        command: HotpCommand,
    },

    /// Manage people's authenticator applications, until people can do it
    /// themselves from the account pages.
    Totp {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that keep secrets encrypted at rest, as the server
        /// has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        #[command(subcommand)]
        command: TotpCommand,
    },

    /// Look at a tenant's keys, rotate its signing key and revoke versions.
    ///
    /// Keys rotate by themselves in the worker; these commands are for an
    /// operator who will not wait.
    Keys {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that wrap the tenants' keys, as the server has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        /// How long a signing key replaced by hand stays published, in
        /// hours, as the server and the worker have it.
        #[arg(
            long,
            env = "HODOR_KEY_OVERLAP_HOURS",
            default_value_t = 24,
            global = true
        )]
        key_overlap_hours: i64,
        #[command(subcommand)]
        command: KeysCommand,
    },

    /// Sign, list and withdraw the intermediates a tenant's certificate
    /// authority signs for its meshes.
    Authority {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        /// The keys that wrap the tenants' keys, as the server has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true, global = true)]
        secret_keys: Option<String>,
        /// The certificate authority of the tenants, as the server has it:
        /// `on` or `development`.
        #[arg(long, env = "HODOR_CERTIFICATE_AUTHORITY", global = true)]
        certificate_authority: Option<String>,
        #[command(subcommand)]
        command: authority::AuthorityCommand,
    },

    /// Manage people's recovery codes, until people can do it themselves
    /// from the account pages.
    RecoveryCodes {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: RecoveryCodeCommand,
    },

    /// Work with the keys that keep secrets encrypted at rest.
    Secrets {
        #[command(subcommand)]
        command: SecretsCommand,
    },

    /// Register Open Policy Agent instances, publish their bundles and
    /// read what they report.
    PolicyAgent {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: PolicyAgentCommand,
    },

    /// Draft, check, test, simulate, publish and roll back a tenant's
    /// policy for Open Policy Agent.
    Policy {
        /// Connection URL of the application role.
        #[arg(
            long,
            env = "HODOR_DATABASE_URL",
            hide_env_values = true,
            global = true
        )]
        database_url: Option<String>,
        #[command(subcommand)]
        command: policies::PolicyCommand,
    },

    /// Check a health endpoint and exit non-zero unless it answers 200.
    ///
    /// For container health checks: the runtime image has no shell or HTTP
    /// client of its own.
    Probe {
        /// Address of the operations listener.
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: SocketAddr,
        /// Path to request.
        #[arg(long, default_value = "/readyz")]
        path: String,
    },
}

#[derive(Subcommand)]
enum PolicyAgentCommand {
    /// Make a key that signs bundles, and print it and its public key.
    ///
    /// The private key goes into the file `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE`
    /// names; the public key into each instance's configuration.
    SigningKey,
    /// Print the name of a tenant's bundle, or with a namespace the Rego
    /// package of a resource server's `decision` rule.
    BundleName {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// A resource server's audience.
        #[arg(long)]
        namespace: Option<String>,
    },
    /// Manage the registered instances.
    Instance {
        #[command(subcommand)]
        command: InstanceCommand,
    },
    /// Show which revision each instance reports for a tenant's bundle.
    Status {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
    },
}

#[derive(Subcommand)]
enum InstanceCommand {
    /// Register an instance and print its credential, once.
    Add {
        /// 1 to 63 lower-case letters, digits and `-`.
        #[arg(long)]
        name: String,
        /// The tenant whose instance it is; without it, a shared instance
        /// that runs only bundles written by the operator.
        #[arg(long)]
        tenant: Option<String>,
    },
    /// List the instances.
    List,
    /// Disable an instance: its credential is refused from now on.
    Disable {
        /// The instance's name.
        #[arg(long)]
        name: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum WrittenByArg {
    Operator,
    Tenant,
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Make a user an administrator of a tenant, creating the user if
    /// needed, and print an access token for the administration interface.
    ///
    /// The token is printed once. Running the command again issues a new
    /// one and leaves earlier ones as they are.
    Bootstrap {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The administrator's email address.
        #[arg(long)]
        email: String,
        /// How long the token lives, in minutes: 1 to 43200 (30 days).
        #[arg(long, default_value_t = 60)]
        token_minutes: u32,
    },
    /// Give a built-in role to a user who exists: a person, a service
    /// account or an agent. The administration interface gives none.
    Grant(RoleArgs),
    /// Take a built-in role away from a user.
    Revoke(RoleArgs),
}

#[derive(clap::Args)]
struct RoleArgs {
    /// The tenant's slug.
    #[arg(long)]
    tenant: String,
    /// The user's identifier.
    #[arg(long)]
    user: hodor_kernel::UserId,
    /// `tenant_administrator`, `tenant_auditor`, `certificate_signer` or
    /// `authentication_device_service`.
    #[arg(long)]
    role: String,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProviderKindArg {
    OpenidConnect,
    Github,
    Ldap,
    Saml,
    Apple,
    Microsoft,
    Facebook,
    Linkedin,
}

#[allow(
    clippy::large_enum_variant,
    reason = "parsed once when the tool starts; its size does not matter"
)]
#[derive(Subcommand)]
enum ProviderCommand {
    /// Add an identity provider to a tenant, enabled.
    ///
    /// The client secret is read from the environment variable
    /// `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument, so that it
    /// shows neither in the list of processes nor in a shell's history. A
    /// SAML provider has no secret.
    Add {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The provider's name in addresses, such as `google`. It never
        /// changes.
        #[arg(long)]
        alias: String,
        /// What a person reads on the sign-in page.
        #[arg(long)]
        name: String,
        /// How Hodor talks to the provider.
        #[arg(long, value_enum, default_value = "openid-connect")]
        kind: ProviderKindArg,
        /// The address that identifies the provider. May be left out for
        /// GitHub, Apple, Microsoft, Facebook and LinkedIn. For a SAML
        /// provider, its entity identifier.
        #[arg(long)]
        issuer: Option<String>,
        /// Who Hodor is to the provider. None for a SAML provider.
        #[arg(long)]
        client_id: Option<String>,
        /// What to ask the provider for. May be given several times;
        /// `openid email profile` unless given.
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Do not create a person nobody knows yet on first sign-in. A
        /// Facebook provider creates nobody in any case.
        #[arg(long)]
        no_create_users: bool,
        /// For a directory: where people are searched for.
        #[arg(long)]
        base: Option<String>,
        /// For a directory: how a person is found, with `{identifier}`
        /// where what they type goes, such as `(uid={identifier})`.
        #[arg(long)]
        filter: Option<String>,
        /// For a directory: the attribute that never changes for a person.
        #[arg(long, default_value = "entryUUID")]
        subject_attribute: String,
        /// For a directory or a SAML provider: the attribute holding the
        /// address. `mail` for a directory, `email` for a SAML provider,
        /// unless given.
        #[arg(long)]
        email_attribute: Option<String>,
        /// For a directory or a SAML provider: the attribute holding the
        /// name. `cn` for a directory, `name` for a SAML provider, unless
        /// given.
        #[arg(long)]
        name_attribute: Option<String>,
        /// For a SAML provider: where the person is sent with the request.
        #[arg(long)]
        sign_on_address: Option<String>,
        /// For a SAML provider: its signing certificate, in PEM. It is not
        /// secret. PEM starts with dashes, which are not a flag here.
        #[arg(long, allow_hyphen_values = true)]
        certificate: Option<String>,
        /// Take every address this provider gives as vouched for, even
        /// when the provider does not say so. Only for a provider whose
        /// addresses the organization itself hands out.
        #[arg(long)]
        trust_email: bool,
        /// A domain whose people's existing accounts this provider links by
        /// itself, such as `example.com`: one the tenant verified, whose
        /// addresses this provider is authoritative for. May be given once
        /// per domain, at most 20 times.
        #[arg(long = "automatic-linking-domain")]
        automatic_linking_domains: Vec<String>,
        /// For a directory or a SAML provider: the attribute that gives a
        /// standard claim of a person it creates, as `claim=attribute`,
        /// such as `given_name=givenName` or `address.locality=l`. May be
        /// given once per claim.
        #[arg(long = "claim-attribute")]
        claim_attributes: Vec<String>,
        /// The claim or attribute of the provider that gives one of the
        /// tenant's custom attributes to a person it creates, as
        /// `name=claim`, such as `department=departmentNumber`. May be
        /// given once per custom attribute.
        #[arg(long = "custom-attribute")]
        custom_attributes: Vec<String>,
        /// For Apple: the identifier of the team at Apple, 10 letters and
        /// digits. The private key is read from
        /// `HODOR_PROVIDER_CLIENT_SECRET`.
        #[arg(long)]
        team_id: Option<String>,
        /// For Apple: the identifier Apple gave the private key.
        #[arg(long)]
        key_id: Option<String>,
        /// For Microsoft: a Microsoft tenant whose people may sign in, a
        /// UUID. May be given up to 100 times.
        #[arg(long = "allowed-tenant")]
        allowed_tenants: Vec<String>,
        /// For Microsoft: let people of any organization sign in, in place
        /// of `--allowed-tenant`.
        #[arg(long)]
        any_tenant: bool,
        /// What happens to the people of the provider when it is disabled:
        /// `keep`, `end_sessions` or `unlink`.
        #[arg(long)]
        on_disable: Option<String>,
        /// Who wins a field of a person at the sign-ins after the first, as
        /// `field=provider`, `field=person` or `field=once`, such as
        /// `given_name=provider` or `custom_attributes.department=person`.
        /// May be given once per field.
        #[arg(long = "precedence")]
        precedence: Vec<String>,
        /// A claim's value that gives a group, as three arguments: the
        /// claim or attribute, the value compared exactly, and the group by
        /// its identifier or its name. May be given once per mapping.
        #[arg(
            long = "group-mapping",
            num_args = 3,
            value_names = ["CLAIM", "VALUE", "GROUP"],
            allow_hyphen_values = true
        )]
        group_mappings: Vec<String>,
    },
    /// Change the automatic linking domains, the disable policy, the
    /// precedence or the group mappings of a provider: each option given
    /// replaces its list or its value whole, and nothing else changes.
    Change {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The provider's alias.
        #[arg(long)]
        alias: String,
        /// The domains whose people's existing accounts this provider links
        /// by itself, replacing those it had. May be given once per domain.
        #[arg(long = "automatic-linking-domain")]
        automatic_linking_domains: Vec<String>,
        /// Link no account by its domain any more.
        #[arg(long, conflicts_with = "automatic_linking_domains")]
        no_automatic_linking_domains: bool,
        /// Keep no field of a person up to date any more.
        #[arg(long, conflicts_with = "precedence")]
        no_precedence: bool,
        /// Give no group any more.
        #[arg(long, conflicts_with = "group_mappings")]
        no_group_mappings: bool,
        /// What happens to the people of the provider when it is disabled:
        /// `keep`, `end_sessions` or `unlink`.
        #[arg(long)]
        on_disable: Option<String>,
        /// Who wins a field of a person at the sign-ins after the first, as
        /// `field=provider`, `field=person` or `field=once`, such as
        /// `given_name=provider` or `custom_attributes.department=person`.
        /// May be given once per field.
        #[arg(long = "precedence")]
        precedence: Vec<String>,
        /// A claim's value that gives a group, as three arguments: the
        /// claim or attribute, the value compared exactly, and the group by
        /// its identifier or its name. May be given once per mapping.
        #[arg(
            long = "group-mapping",
            num_args = 3,
            value_names = ["CLAIM", "VALUE", "GROUP"],
            allow_hyphen_values = true
        )]
        group_mappings: Vec<String>,
    },
    /// List a tenant's providers that the options read.
    List {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        #[command(flatten)]
        list: lists::ListOptions,
    },
    /// Stop a provider from signing people in.
    Disable {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The provider's alias.
        #[arg(long)]
        alias: String,
        /// What happens to its people this time: `keep`, `end_sessions`
        /// or `unlink`. The provider's own disable policy unless given.
        #[arg(long)]
        policy: Option<String>,
    },
    /// Let a provider sign people in again.
    Enable {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The provider's alias.
        #[arg(long)]
        alias: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KeySetArg {
    /// The signing keys.
    Sig,
    /// The encryption keys.
    Enc,
    /// The data keys.
    Data,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyAlgorithmArg {
    /// ECDSA on P-256, the default.
    Es256,
    /// RSA with PKCS#1 version 1.5 padding, for interoperability.
    Rs256,
    /// RSA with PSS padding, for interoperability.
    Ps256,
    /// An encryption key: RSA-OAEP with SHA-256, 3072 bits.
    #[value(name = "rsa-oaep-256")]
    RsaOaep256,
    /// An encryption key: ECDH-ES on P-256.
    #[value(name = "ecdh-es")]
    EcdhEs,
}

#[derive(Subcommand)]
enum KeysCommand {
    /// List a tenant's key versions, newest first.
    List {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// Which key set.
        #[arg(long, value_enum, default_value = "sig")]
        key_set: KeySetArg,
    },
    /// Activate a new signing or encryption key at once. A replaced signing
    /// key stays published for the overlap; a replaced encryption key
    /// leaves the published key set and still decrypts for the overlap.
    Rotate {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The algorithm to rotate.
        #[arg(long, value_enum, default_value = "es256")]
        algorithm: KeyAlgorithmArg,
    },
    /// Revoke a key version. A signing key leaves the published key set at
    /// once: rotate first if it is the active one.
    Revoke {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The version's identifier, as `keys list` shows it.
        #[arg(long)]
        version: String,
        /// Why, for the audit log: 1 to 200 characters.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Subcommand)]
enum SecretsCommand {
    /// Print a new key for `HODOR_SECRET_KEYS`: 32 random bytes in Base64.
    ///
    /// The key is printed once and stored nowhere. Give it an identifier
    /// and put the pair first in the setting.
    GenerateKey,

    /// Seal again every secret that is not sealed as new secrets are, in
    /// every tenant or in one, and make each tenant with nothing left in
    /// the first format refuse it.
    ///
    /// Each secret is its own transaction: the command can be stopped and
    /// run again as often as wanted. See `docs/security/secrets-at-rest.md`.
    Reseal {
        /// Connection URL of the application role.
        #[arg(long, env = "HODOR_DATABASE_URL", hide_env_values = true)]
        database_url: Option<String>,
        /// The keys that keep secrets encrypted at rest, as the server
        /// has them.
        #[arg(long, env = "HODOR_SECRET_KEYS", hide_env_values = true)]
        secret_keys: Option<String>,
        /// Only this tenant, by its slug.
        #[arg(long)]
        tenant: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Check a tenant's chain of audit records from its anchor, or an
    /// export without the database, and exit non-zero if a record was
    /// changed, removed or inserted.
    Verify {
        /// The tenant's slug, to check its chain in the database.
        #[arg(long, required_unless_present = "file", conflicts_with = "file")]
        tenant: Option<String>,
        /// An export, to check without the database.
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// The file of the hashes kept outside the database, to compare
        /// the chain or the export with.
        #[arg(long)]
        anchors: Option<std::path::PathBuf>,
    },
    /// Write a run of a tenant's chain, without gaps, as NDJSON to
    /// standard output: at most 100,000 records.
    Export {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The first sequence; the first record kept when left out.
        #[arg(long)]
        from: Option<u64>,
        /// The last sequence; the last record when left out.
        #[arg(long)]
        to: Option<u64>,
    },
}

#[derive(Subcommand)]
enum TotpCommand {
    /// Begin enrolling an authenticator application for a person: print
    /// its secret and the `otpauth://` address for a QR code, once.
    ///
    /// Nothing is in use until a code is confirmed with `totp confirm`
    /// within ten minutes.
    Enroll {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
    },
    /// Put the enrolled application in use with a code it shows.
    Confirm {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
        /// The six digits the application shows.
        #[arg(long)]
        code: String,
    },
    /// Remove a person's authenticator application.
    Remove {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
    },
}

#[derive(Subcommand)]
enum HotpCommand {
    /// Put a hardware token in use for a person, in place of the one in
    /// use before, with the secret its maker gave.
    Import {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's identifier or login identifier.
        #[arg(long)]
        user: String,
        /// A file holding the token's secret, in Base32 or in hexadecimal.
        #[arg(long)]
        secret_file: std::path::PathBuf,
        /// How many digits the token shows: 6 or 8.
        #[arg(long, default_value_t = 6)]
        digits: u8,
        /// The token's counter now: how many times it was pressed.
        #[arg(long, default_value_t = 0)]
        counter: u64,
    },
    /// Remove a person's HOTP token.
    Remove {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's identifier or login identifier.
        #[arg(long)]
        user: String,
    },
}

#[derive(Subcommand)]
enum RecoveryCodeCommand {
    /// Make a new set of ten recovery codes for a person, in place of any
    /// earlier set, and print it once.
    Generate {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
    },
    /// Say how many unused recovery codes a person has.
    Count {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
    },
    /// Remove a person's recovery codes.
    Remove {
        /// The tenant's slug.
        #[arg(long)]
        tenant: String,
        /// The person's login identifier.
        #[arg(long)]
        login: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum SecondFactorArg {
    /// Every sign-in must prove a second factor.
    Required,
    /// A second factor is asked only of the people who have one.
    NotRequired,
}

#[derive(Clone, Copy, ValueEnum)]
enum RegistrationArg {
    /// Anyone may register.
    Open,
    /// Only administrators and invitations create people.
    Closed,
}

/// `open` or `closed`, as the command-line tool writes the policy.
const fn open_closed(value: RegistrationPolicy) -> &'static str {
    match value {
        RegistrationPolicy::Open => "open",
        RegistrationPolicy::Closed => "closed",
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum UnreachableArg {
    /// The password is accepted as if it were not in the list.
    Allow,
    /// The password is refused.
    Refuse,
}

impl UnreachableArg {
    const fn policy(self) -> BreachedUnreachable {
        match self {
            Self::Allow => BreachedUnreachable::Allow,
            Self::Refuse => BreachedUnreachable::Refuse,
        }
    }
}

/// `allow` or `refuse`, as the command-line tool writes the choice.
const fn allow_refuse(value: BreachedUnreachable) -> &'static str {
    match value {
        BreachedUnreachable::Allow => "allow",
        BreachedUnreachable::Refuse => "refuse",
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOffArg {
    /// Offered.
    On,
    /// Not offered.
    Off,
}

impl OnOffArg {
    const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// `on` or `off`, as the command-line tool writes a setting.
const fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

/// An assurance requirement, as the command-line tool writes it.
#[derive(Clone, Copy, ValueEnum)]
enum AssuranceArg {
    /// One factor.
    SingleFactor,
    /// Two kinds of factor.
    MultiFactor,
    /// Two kinds of factor, one of them a key bound to the tenant's
    /// address.
    PhishingResistant,
}

impl AssuranceArg {
    const fn requirement(self) -> AssuranceRequirement {
        match self {
            Self::SingleFactor => AssuranceRequirement::SingleFactor,
            Self::MultiFactor => AssuranceRequirement::MultiFactor,
            Self::PhishingResistant => AssuranceRequirement::PhishingResistant,
        }
    }
}

/// An assurance requirement, or none.
#[derive(Clone, Copy, ValueEnum)]
enum BoundArg {
    /// No requirement: nothing is allowed.
    None,
    /// One factor.
    SingleFactor,
    /// Two kinds of factor.
    MultiFactor,
    /// Two kinds of factor, one of them a key bound to the tenant's
    /// address.
    PhishingResistant,
}

impl BoundArg {
    const fn requirement(self) -> Option<AssuranceRequirement> {
        match self {
            Self::None => None,
            Self::SingleFactor => Some(AssuranceRequirement::SingleFactor),
            Self::MultiFactor => Some(AssuranceRequirement::MultiFactor),
            Self::PhishingResistant => Some(AssuranceRequirement::PhishingResistant),
        }
    }
}

/// A requirement as the command-line tool writes it: `multi-factor`.
fn requirement_name(requirement: AssuranceRequirement) -> String {
    requirement.as_str().replace('_', "-")
}

#[derive(Clone, Copy, ValueEnum)]
enum DeprovisioningArg {
    /// Deactivate the person: they can be restored.
    Deactivate,
    /// Deactivate the person and mark them Deleted: they are erased.
    Delete,
}

#[derive(Subcommand)]
enum TenantCommand {
    /// Create and activate a tenant.
    Create {
        /// The name used in addresses: `/tenants/<slug>`.
        #[arg(long)]
        slug: String,
        /// A human-readable name.
        #[arg(long)]
        name: String,
        /// Let anyone register in the tenant.
        #[arg(long)]
        open_registration: bool,
    },
    /// Create the system tenant, unless it already exists.
    CreateSystem,
    /// List every tenant.
    List,
    /// Suspend a tenant.
    Suspend {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Why the tenant is suspended.
        #[arg(long)]
        reason: String,
    },
    /// Reactivate a suspended tenant.
    Reactivate {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
    },
    /// Schedule a tenant's deletion. It stops serving requests at once, and
    /// the worker purges it once the grace period is over.
    Delete {
        /// The tenant's slug. The system tenant is never deleted.
        #[arg(long)]
        slug: String,
        /// Days before the purge, from 1 to 3650.
        #[arg(long, default_value_t = 30)]
        grace_days: i64,
    },
    /// Cancel a scheduled deletion before its date; the tenant becomes
    /// suspended.
    CancelDeletion {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
    },
    /// List the support grants asked of a tenant, newest first.
    SupportGrants {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
    },
    /// End a support grant of a tenant at once, waiting or in force, as
    /// Hodor itself.
    EndSupportGrant {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The grant's identifier.
        #[arg(long)]
        grant: String,
    },
    /// List a tenant's verified domains, ordered by name.
    Domains {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
    },
    /// Claim a domain for a tenant, and print the DNS record that proves
    /// it.
    ClaimDomain {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The domain, such as `example.com`.
        #[arg(long)]
        domain: String,
    },
    /// Look a domain's record up now and record the check; exit with a
    /// non-zero status unless the record was found.
    VerifyDomain {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The domain.
        #[arg(long)]
        domain: String,
        /// The DNS servers to ask, as IP addresses with an optional port
        /// separated by commas. Empty: the host's own.
        #[arg(long, env = "HODOR_DNS_RESOLVERS", default_value = "")]
        dns_resolvers: String,
    },
    /// Release a tenant's domain, as Hodor itself.
    ReleaseDomain {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The domain.
        #[arg(long)]
        domain: String,
    },
    /// Make a tenant's own host on one of its verified domains, replacing
    /// the host it had, remove it, or, with neither, print it.
    Host {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The verified domain to make the host.
        #[arg(long, conflicts_with = "remove")]
        domain: Option<String>,
        /// Remove the host.
        #[arg(long)]
        remove: bool,
        /// The name tenants point their host at; empty when the
        /// installation offers no hosts.
        #[arg(long, env = "HODOR_TENANT_HOST_TARGET", default_value = "")]
        target: String,
        /// The port the web server in front answers hosts at.
        #[arg(long, env = "HODOR_TENANT_HOST_PORT", default_value_t = 443)]
        port: u16,
        /// The installation's address, whose host no tenant may take.
        #[arg(long, env = "HODOR_PUBLIC_URL", default_value = "")]
        public_url: String,
        /// The installation's address for mutual TLS, whose host no
        /// tenant may take either.
        #[arg(long, env = "HODOR_MTLS_PUBLIC_URL", default_value = "")]
        mtls_public_url: String,
    },
    /// List every host of the installation whose domain is held, ordered
    /// by name, for the web server in front.
    Hosts,
    /// Change a tenant's brand: its name, the language its pages fall back
    /// to, its messages on the sign-in page and its theme, keeping what is
    /// not given. Without an option, print it.
    Branding {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The tenant's name, 1 to 100 characters, shown on its pages.
        #[arg(long)]
        name: Option<String>,
        /// The language of the pages for a person whose browser asks for
        /// none of theirs: `en` or `pt-BR`.
        #[arg(long)]
        default_language: Option<String>,
        /// A message under the sign-in heading, as `<language>=<text>`, at
        /// most 300 characters; once per language. The messages given
        /// replace every other.
        #[arg(long = "sign-in-message")]
        sign_in_messages: Vec<String>,
        /// Remove every message of the sign-in page.
        #[arg(long, conflicts_with = "sign_in_messages")]
        no_sign_in_message: bool,
        /// A JSON file holding the theme, as `PUT /branding` takes it:
        /// `{ "light": { "accent", "text_on_accent", "accent_text" },
        /// "dark": { ... } }`, each color `#rrggbb`. Refused, naming the
        /// pair, when a pair of colors is below level AA.
        #[arg(long)]
        theme: Option<String>,
        /// Go back to Hodor's colors.
        #[arg(long, conflicts_with = "theme")]
        no_theme: bool,
    },
    /// Set a tenant's logo, or one of its organizations', from a PNG file
    /// of at most 256 kibibytes and 1024 pixels on each side, which Hodor
    /// decodes and writes again; or remove it.
    Logo {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The organization whose logo it is; the tenant's own without it.
        #[arg(long)]
        organization: Option<String>,
        /// The PNG file.
        #[arg(long, required_unless_present = "remove", conflicts_with = "remove")]
        png: Option<std::path::PathBuf>,
        /// Remove the logo instead.
        #[arg(long)]
        remove: bool,
    },
    /// Print a tenant's version of a message template, Hodor's own when it
    /// has none; save one from a file of the template language, or write
    /// its preview in a folder; or remove it (Decision 0132).
    MessageTemplate {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The template's name, such as `email_verification`.
        #[arg(long)]
        template: String,
        /// The language's tag, such as `en` or `pt-BR`.
        #[arg(long)]
        language: String,
        /// The subject, 1 to 200 characters, with placeholders such as
        /// `{{tenant_name}}`.
        #[arg(long, requires = "body", conflicts_with = "remove")]
        subject: Option<String>,
        /// The file holding the body, 1 to 10,000 characters of the
        /// template language.
        #[arg(long, requires = "subject", conflicts_with = "remove")]
        body: Option<std::path::PathBuf>,
        /// Save nothing: write `subject.txt`, `message.html` and
        /// `message.txt` of what would be sent in this folder.
        #[arg(long, requires = "body")]
        preview: Option<std::path::PathBuf>,
        /// Remove the tenant's version: the template is sent as Hodor
        /// writes it.
        #[arg(long)]
        remove: bool,
        /// The address people reach this installation at, for the links
        /// of a preview.
        #[arg(
            long,
            env = "HODOR_PUBLIC_URL",
            default_value = "http://localhost:8080"
        )]
        public_url: String,
    },
    /// Print a tenant's sender, set it on a domain the tenant holds
    /// verified, or remove it (Decision 0132).
    MessageSender {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The name shown before the address, 1 to 100 characters.
        #[arg(long, requires = "address", conflicts_with = "remove")]
        display_name: Option<String>,
        /// The address, such as `no-reply@acme.example`.
        #[arg(long, requires = "display_name", conflicts_with = "remove")]
        address: Option<String>,
        /// Remove the sender: messages come from the installation's
        /// address.
        #[arg(long)]
        remove: bool,
        /// `on` lets a tenant name a sender; `off`, the default, refuses
        /// it.
        #[arg(
            long,
            env = "HODOR_MAIL_TENANT_SENDERS",
            default_value = "off",
            value_parser = ["on", "off"]
        )]
        mail_tenant_senders: String,
    },
    /// Print the report of a deleted tenant's purge and check its
    /// signature.
    PurgeReport {
        /// The deleted tenant's slug.
        #[arg(long)]
        slug: String,
    },
    /// Say whether every sign-in to the tenant must prove a second factor.
    ///
    /// Turned on, a person without a second factor can no longer sign in:
    /// enroll people first with `totp enroll`.
    SecondFactor {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Whether a second factor is required.
        #[arg(long, value_enum)]
        policy: SecondFactorArg,
    },
    /// Set the fewest and the most characters a password may have, and how
    /// many earlier passwords cannot be chosen again. What is not given
    /// stays as it was.
    PasswordPolicy {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The fewest characters, from 8 to 128.
        #[arg(long)]
        min_length: Option<u16>,
        /// The most characters, from the fewest to 1024.
        #[arg(long)]
        max_length: Option<u16>,
        /// How many earlier passwords cannot be chosen again, from 0 to 24.
        #[arg(long)]
        history_depth: Option<u8>,
    },
    /// Read or set the concurrent session limit for each person.
    SessionLimit {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// A number from 1 to 100, or none to remove the limit.
        #[arg(long)]
        maximum: Option<String>,
        /// End enough existing sessions or refuse the new sign-in.
        #[arg(long,value_parser=["end-oldest","refuse-new"])]
        when_reached: Option<String>,
    },
    /// Set how long a session lasts without activity and how long it lasts
    /// at most. What is not given stays as it was.
    SessionPolicy {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Seconds without activity after which a session ends.
        #[arg(long)]
        idle_seconds: Option<u32>,
        /// Seconds after which a session ends whatever its activity.
        #[arg(long)]
        absolute_seconds: Option<u32>,
    },
    /// Set how long an administrator session of the console lasts without
    /// activity, and whether administrators must sign in with a security
    /// key or a passkey. What is not given stays as it was.
    AdministratorSessions {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Minutes without a request of the console after which an
        /// administrator session ends, from 5 to 15.
        #[arg(long)]
        idle_minutes: Option<u32>,
        /// Whether administrators must sign in with a security key or a
        /// passkey.
        #[arg(long, value_enum)]
        phishing_resistant: Option<OnOffArg>,
    },
    /// Say whether anyone may register in the tenant; without `--policy`,
    /// print what is in force.
    Registration {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Open or closed.
        #[arg(long, value_enum)]
        policy: Option<RegistrationArg>,
    },
    /// Set how deep groups of the tenant may be nested: the longest chain of
    /// groups inside a group, counting itself, from 1 to 10.
    GroupDepth {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The deepest a group may be.
        #[arg(long)]
        depth: u8,
    },
    /// Say whether a new password found in a list of breached passwords is
    /// refused, and whether a new password is refused or allowed when the
    /// list cannot be read. What is not given stays as it was.
    BreachedPasswords {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Refusing passwords found in the list.
        #[arg(long, value_enum)]
        reject: Option<OnOffArg>,
        /// What happens to a new password when the list cannot be read.
        #[arg(long, value_enum)]
        when_unreachable: Option<UnreachableArg>,
    },
    /// Say whether people of the tenant may sign in with a code, or with a
    /// link, sent to their address. What is not given stays as it was.
    EmailSignIn {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Signing in with a code by email.
        #[arg(long, value_enum)]
        code: Option<OnOffArg>,
        /// Signing in with a link by email.
        #[arg(long, value_enum)]
        link: Option<OnOffArg>,
    },
    /// Say whether people of the tenant may add a phone number, sign in
    /// with a code texted to it and use it as a second factor, and which
    /// country calling codes a number may have. What is not given stays as
    /// it was.
    TextMessages {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Adding a phone number, and being found by it.
        #[arg(long, value_enum)]
        phone_numbers: Option<OnOffArg>,
        /// Signing in with a code by text message.
        #[arg(long, value_enum)]
        sign_in: Option<OnOffArg>,
        /// A code by text message as a second factor.
        #[arg(long, value_enum)]
        second_factor: Option<OnOffArg>,
        /// A country calling code a number may have, such as `55`; given
        /// again for each, in place of those listed.
        #[arg(long = "country", conflicts_with = "no_countries")]
        countries: Vec<String>,
        /// Lists no country.
        #[arg(long)]
        no_countries: bool,
    },
    /// Set how long a request a client pushes waits for its browser, and
    /// whether every client must push its requests. What is not given
    /// stays as it was.
    PushedRequests {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// The life of a pushed request, in seconds: 10 to 600.
        #[arg(long)]
        seconds: Option<u16>,
        /// Whether every client must push its requests.
        #[arg(long, value_enum)]
        required: Option<OnOffArg>,
    },
    /// Set whether the tenant offers client-initiated backchannel
    /// authentication, how long a request lives, how long a client waits
    /// between two polls, what an approval must reach, whether the person
    /// is sent a message by email and what an authentication device
    /// service may vouch for; what is not given stays as it was.
    BackchannelAuthentication {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Whether the tenant offers it.
        #[arg(long, value_enum)]
        enabled: Option<OnOffArg>,
        /// The life of a request, in seconds: 10 to 600.
        #[arg(long)]
        seconds: Option<u16>,
        /// How long a client waits between two polls, in seconds: 5 to 60.
        #[arg(long)]
        interval: Option<u16>,
        /// The least an approval must reach, whatever the request asks.
        #[arg(long, value_enum)]
        approval_assurance: Option<AssuranceArg>,
        /// Whether the person a request names is sent a message by email.
        #[arg(long, value_enum)]
        email: Option<OnOffArg>,
        /// The most an authentication device service may vouch for;
        /// `none` lets no service approve.
        #[arg(long, value_enum)]
        device_service_assurance: Option<BoundArg>,
    },
    /// Set whether every DPoP proof sent to the tenant must carry a nonce
    /// Hodor gave.
    Dpop {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Whether proofs must carry a nonce.
        #[arg(long, value_enum)]
        nonces: OnOffArg,
    },
    /// Replace the tenant's own bounds on requests, which apply below the
    /// installation's ceilings; with no `--limit` and no `--clear`, print
    /// them.
    RequestLimits {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// One bound, as `endpoint.bound=count` in requests a minute, such
        /// as `token.address=100`. Repeat it for each bound.
        #[arg(long = "limit", value_parser = request_limit, conflicts_with = "clear")]
        limits: Vec<RequestLimit>,
        /// Remove every bound the tenant set.
        #[arg(long)]
        clear: bool,
    },
    /// Set whether the tenant offers session management to its clients'
    /// pages: `session_state` and the `check_session_iframe`.
    SessionManagement {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Whether session management is on.
        #[arg(long, value_enum)]
        enabled: OnOffArg,
    },
    /// Set what deprovisioning a person through SCIM does: `DELETE` of a
    /// user or `active: false`. Either way their sessions and grants end.
    ScimDeprovisioning {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Deactivate or delete.
        #[arg(long, value_enum)]
        policy: DeprovisioningArg,
    },
    /// Replace the assurance levels applications ask for in `acr_values`
    /// and tokens name in `acr`; without `--level`, print them.
    AssuranceLevels {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// A level, as `<name>=<requirement>`, the requirement being
        /// `single_factor`, `multi_factor` or `phishing_resistant`. Given
        /// once per level; the levels given replace all the others.
        #[arg(long = "level")]
        levels: Vec<String>,
    },
    /// Set how long the tenant keeps its audit records and ended sessions,
    /// and how long an account waits for the deletion its person asked
    /// for; without an option, print the policy in force.
    Retention {
        /// The tenant's slug.
        #[arg(long)]
        slug: String,
        /// Days audit records are kept, 30 to 3650, or `forever`.
        #[arg(long)]
        audit_records: Option<String>,
        /// Days ended sessions are kept, 0 to 3650, or `installation`.
        #[arg(long)]
        sessions: Option<String>,
        /// How long to keep sign-in history, in days (1 to 3650), or installation.
        #[arg(long)]
        sign_in_history: Option<String>,
        /// Days an account waits for the deletion its person asked for,
        /// 0 to 30.
        #[arg(long)]
        account_deletion_grace: Option<u32>,
    },
}

/// The command-line tool acts as the system: no authenticated
/// administrator exists yet at this stage.
fn caller() -> Caller {
    Caller {
        actor: Actor::System,
        correlation_id: CorrelationId::generate(),
    }
}

/// One bound on requests, as `endpoint.bound=count`.
fn request_limit(text: &str) -> Result<RequestLimit, String> {
    let malformed = || format!("`{text}` is not `endpoint.bound=count`");
    let (name, count) = text.split_once('=').ok_or_else(malformed)?;
    let (endpoint, bound) = name.split_once('.').ok_or_else(malformed)?;
    Ok(RequestLimit {
        endpoint: LimitedEndpoint::from_name(endpoint)
            .ok_or_else(|| format!("`{endpoint}` is not a limited endpoint"))?,
        bound: Bound::from_name(bound)
            .ok_or_else(|| format!("`{bound}` is not a bound: tenant, client or address"))?,
        per_minute: count
            .parse()
            .map_err(|_| format!("`{count}` is not a number of requests a minute"))?,
    })
}

async fn existing(service: &TenantService, slug: &str) -> Result<DirectoryEntry, DomainError> {
    service.find_by_slug(slug).await?.ok_or_else(|| {
        DomainError::not_found(
            "tenant.not_found",
            format!("no tenant has the slug `{slug}`"),
        )
    })
}

/// `<id> <state> <address of who asked or -> <scope> expires <time or ->`.
fn support_grant_line(grant: &SupportGrant, now: hodor_kernel::Timestamp) -> String {
    let state = grant.state_at(now);
    let snapshot = grant.snapshot();
    let requester = if snapshot.requester.is_empty() {
        "-"
    } else {
        snapshot.requester.as_str()
    };
    let expires = match state {
        SupportGrantState::Denied | SupportGrantState::Ended => "-".to_owned(),
        _ => written(snapshot.expires_at),
    };
    format!(
        "{} {} {requester} {} expires {expires}",
        grant.id(),
        state.as_str(),
        snapshot.scope.join(",")
    )
}

/// What a tenant makes its own: its brand, its host and its messages.
struct OwnServices<'a> {
    brand: &'a hodor_tenant::api::BrandingService,
    hosts: &'a hodor_tenant::api::HostService,
    messages: &'a hodor_notification::api::MessageService,
}

async fn run_tenant(
    service: &TenantService,
    purge: &TenantPurgeService,
    grants: &SupportGrantService,
    domains: &DomainService,
    own: OwnServices<'_>,
    command: TenantCommand,
) -> Result<String, DomainError> {
    let OwnServices {
        brand,
        hosts,
        messages,
    } = own;
    match command {
        TenantCommand::Host {
            slug,
            domain,
            remove,
            ..
        } => {
            let entry = existing(service, &slug).await?;
            let asked = match (&domain, remove) {
                (Some(name), _) => hosts::Asked::Make(name),
                (None, true) => hosts::Asked::Remove,
                (None, false) => hosts::Asked::Read,
            };
            hosts::host(
                hosts,
                domains,
                &TenantContext::assume(entry.tenant_id),
                entry.slug.as_str(),
                asked,
                caller(),
            )
            .await
        }
        TenantCommand::MessageTemplate {
            slug,
            template,
            language,
            subject,
            body,
            preview,
            remove,
            public_url,
        } => {
            let entry = existing(service, &slug).await?;
            let change = match (subject, body) {
                _ if remove => messages::TemplateChange::Remove,
                (Some(subject), Some(body)) => messages::TemplateChange::Write {
                    subject,
                    body,
                    preview,
                    public_url,
                },
                _ => messages::TemplateChange::Read,
            };
            messages::template(
                messages,
                &TenantContext::assume(entry.tenant_id),
                entry.slug.as_str(),
                &template,
                &language,
                change,
                caller(),
            )
            .await
        }
        TenantCommand::MessageSender {
            slug,
            display_name,
            address,
            remove,
            mail_tenant_senders: _,
        } => {
            let entry = existing(service, &slug).await?;
            let change = match (display_name, address) {
                _ if remove => messages::SenderChange::Remove,
                (Some(display_name), Some(address)) => messages::SenderChange::Set {
                    display_name,
                    address,
                },
                _ => messages::SenderChange::Read,
            };
            messages::sender(
                messages,
                &TenantContext::assume(entry.tenant_id),
                entry.slug.as_str(),
                change,
                caller(),
            )
            .await
        }
        TenantCommand::Hosts => Ok(hosts::lines(&hosts.list().await?)),
        TenantCommand::Branding {
            slug,
            name,
            default_language,
            sign_in_messages,
            no_sign_in_message,
            theme,
            no_theme,
        } => {
            let entry = existing(service, &slug).await?;
            branding::branding(
                brand,
                &TenantContext::assume(entry.tenant_id),
                entry.slug.as_str(),
                branding::BrandingChange {
                    name,
                    default_language,
                    sign_in_messages,
                    no_sign_in_message,
                    theme,
                    no_theme,
                },
                caller(),
            )
            .await
        }
        TenantCommand::Logo {
            slug,
            organization,
            png,
            remove: _,
        } => {
            let entry = existing(service, &slug).await?;
            let organization = organization
                .map(|given| {
                    given.parse::<hodor_kernel::OrganizationId>().map_err(|_| {
                        DomainError::not_found(
                            "identity.organization_not_found",
                            format!("`{given}` is not an organization's identifier"),
                        )
                    })
                })
                .transpose()?;
            branding::logo(
                brand,
                &TenantContext::assume(entry.tenant_id),
                entry.slug.as_str(),
                organization,
                png.as_deref(),
                caller(),
            )
            .await
        }
        TenantCommand::Domains { slug } => {
            let entry = existing(service, &slug).await?;
            let listed = domains
                .list(&TenantContext::assume(entry.tenant_id))
                .await?;
            Ok(listed
                .iter()
                .map(domains::line)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        TenantCommand::ClaimDomain { slug, domain } => {
            let entry = existing(service, &slug).await?;
            let claimed = domains
                .claim(&TenantContext::assume(entry.tenant_id), &domain, caller())
                .await?;
            Ok(domains::claimed(&claimed))
        }
        TenantCommand::VerifyDomain { slug, domain, .. } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let found = domains.find(&tenant, &domain).await?;
            let checked = domains.verify(&tenant, found.id(), caller()).await?;
            domains::checked(&checked)
        }
        TenantCommand::ReleaseDomain { slug, domain } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let found = domains.find(&tenant, &domain).await?;
            domains.release(&tenant, found.id(), caller()).await?;
            Ok(format!("{} released", found.name()))
        }
        TenantCommand::SupportGrants { slug } => {
            let entry = existing(service, &slug).await?;
            let now = SystemClock.now();
            let listed = grants.list(&TenantContext::assume(entry.tenant_id)).await?;
            Ok(listed
                .iter()
                .map(|grant| support_grant_line(grant, now))
                .collect::<Vec<_>>()
                .join("\n"))
        }
        TenantCommand::EndSupportGrant { slug, grant } => {
            let entry = existing(service, &slug).await?;
            let id = grant.parse::<SupportGrantId>().map_err(|_| {
                DomainError::not_found(
                    "tenant.support_grant_not_found",
                    "the support grant does not exist",
                )
            })?;
            let ended = grants
                .end(&TenantContext::assume(entry.tenant_id), id, caller())
                .await?;
            Ok(format!("{} ended", ended.id()))
        }
        TenantCommand::Delete { slug, grace_days } => {
            let entry = existing(service, &slug).await?;
            let tenant = service
                .schedule_deletion(
                    &TenantContext::assume(entry.tenant_id),
                    Some(time::Duration::days(grace_days)),
                    caller(),
                )
                .await?;
            let date = tenant
                .snapshot()
                .deletion_scheduled_for
                .and_then(|date| {
                    date.format(&time::format_description::well_known::Rfc3339)
                        .ok()
                })
                .unwrap_or_default();
            Ok(format!(
                "{} {} {date}",
                entry.slug,
                tenant.status().as_str()
            ))
        }
        TenantCommand::CancelDeletion { slug } => {
            let entry = existing(service, &slug).await?;
            let tenant = service
                .cancel_deletion(&TenantContext::assume(entry.tenant_id), caller())
                .await?;
            Ok(format!("{} {}", entry.slug, tenant.status().as_str()))
        }
        TenantCommand::PurgeReport { slug } => {
            let checked = purge.report(&slug).await?;
            let report = serde_json::to_string(&checked.report).map_err(|_| {
                DomainError::internal(
                    "tenant.purge_report_unreadable",
                    "the report could not be written",
                )
            })?;
            if !checked.verified {
                return Err(DomainError::conflict(
                    "tenant.purge_report_not_verified",
                    format!(
                        "the signature of the report does not hold with key {}: {report}",
                        checked.key_id
                    ),
                ));
            }
            Ok(format!(
                "{report}\nsignature verified with key {}",
                checked.key_id
            ))
        }
        TenantCommand::Create {
            slug,
            name,
            open_registration,
        } => {
            let tenant = service
                .create(
                    CreateTenant {
                        slug,
                        display_name: name,
                        open_registration,
                        system: false,
                    },
                    caller(),
                )
                .await?;
            Ok(format!(
                "created {} {}",
                tenant.snapshot().slug,
                tenant.id()
            ))
        }
        TenantCommand::CreateSystem => {
            if let Some(entry) = service.find_by_slug("system").await? {
                return Ok(format!("exists {} {}", entry.slug, entry.tenant_id));
            }
            let tenant = service
                .create(
                    CreateTenant {
                        slug: String::new(),
                        display_name: "System".to_owned(),
                        open_registration: false,
                        system: true,
                    },
                    caller(),
                )
                .await?;
            Ok(format!(
                "created {} {}",
                tenant.snapshot().slug,
                tenant.id()
            ))
        }
        TenantCommand::List => {
            let lines: Vec<String> = service
                .list()
                .await?
                .into_iter()
                .map(|entry| {
                    format!(
                        "{} {} {}",
                        entry.slug,
                        entry.tenant_id,
                        entry.status.as_str()
                    )
                })
                .collect();
            Ok(lines.join("\n"))
        }
        TenantCommand::Suspend { slug, reason } => {
            let entry = existing(service, &slug).await?;
            let tenant = service
                .suspend(&TenantContext::assume(entry.tenant_id), &reason, caller())
                .await?;
            Ok(format!("{} {}", entry.slug, tenant.status().as_str()))
        }
        TenantCommand::Reactivate { slug } => {
            let entry = existing(service, &slug).await?;
            let tenant = service
                .reactivate(&TenantContext::assume(entry.tenant_id), caller())
                .await?;
            Ok(format!("{} {}", entry.slug, tenant.status().as_str()))
        }
        TenantCommand::SecondFactor { slug, policy } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let (policy, said) = match policy {
                SecondFactorArg::Required => (SecondFactorPolicy::Required, "required"),
                SecondFactorArg::NotRequired => (SecondFactorPolicy::NotRequired, "not-required"),
            };
            settings.authentication.second_factor = policy;
            service.change_settings(&tenant, settings, caller()).await?;
            Ok(format!("{} second-factor {said}", entry.slug))
        }
        TenantCommand::PasswordPolicy {
            slug,
            min_length,
            max_length,
            history_depth,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let policy = &mut settings.password;
            if let Some(length) = min_length {
                policy.min_length = length;
            }
            if let Some(length) = max_length {
                policy.max_length = length;
            }
            if let Some(depth) = history_depth {
                policy.history_depth = depth;
            }
            let now = if min_length.is_some() || max_length.is_some() || history_depth.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = &now.snapshot().settings.password;
            Ok(format!(
                "{} password-policy min-length {} max-length {} history-depth {}",
                entry.slug, policy.min_length, policy.max_length, policy.history_depth
            ))
        }
        TenantCommand::SessionLimit {
            slug,
            maximum,
            when_reached,
        } => {
            use hodor_tenant::api::WhenReached;
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let change = maximum.is_some() || when_reached.is_some();
            if let Some(value) = maximum {
                settings.session_limit.maximum = if value == "none" {
                    None
                } else {
                    Some(value.parse::<u8>().map_err(|_| {
                        DomainError::invalid(
                            "tenant.settings_invalid",
                            "maximum must be none or 1 to 100",
                        )
                    })?)
                };
            }
            if let Some(action) = when_reached {
                settings.session_limit.when_reached = if action == "end-oldest" {
                    WhenReached::EndOldest
                } else {
                    WhenReached::RefuseNew
                };
            }
            let policy = if change {
                service
                    .change_settings(&tenant, settings, caller())
                    .await?
                    .snapshot()
                    .settings
                    .session_limit
            } else {
                settings.session_limit
            };
            let count = policy
                .maximum
                .map_or_else(|| "none".to_owned(), |n| n.to_string());
            let action = match policy.when_reached {
                WhenReached::EndOldest => "end-oldest",
                WhenReached::RefuseNew => "refuse-new",
            };
            Ok(format!(
                "{} session-limit maximum {count} when-reached {action}",
                entry.slug
            ))
        }
        TenantCommand::SessionPolicy {
            slug,
            idle_seconds,
            absolute_seconds,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if let Some(seconds) = idle_seconds {
                settings.session.idle_timeout_seconds = seconds;
            }
            if let Some(seconds) = absolute_seconds {
                settings.session.absolute_timeout_seconds = seconds;
            }
            let now = if idle_seconds.is_some() || absolute_seconds.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = &now.snapshot().settings.session;
            Ok(format!(
                "{} session-policy idle-seconds {} absolute-seconds {}",
                entry.slug, policy.idle_timeout_seconds, policy.absolute_timeout_seconds
            ))
        }
        TenantCommand::AdministratorSessions {
            slug,
            idle_minutes,
            phishing_resistant,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if let Some(minutes) = idle_minutes {
                settings.administrator_sessions.idle_timeout_seconds = minutes.saturating_mul(60);
            }
            if let Some(rule) = phishing_resistant {
                settings.administrator_sessions.phishing_resistant_required = rule.is_on();
            }
            let now = if idle_minutes.is_some() || phishing_resistant.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = &now.snapshot().settings.administrator_sessions;
            Ok(format!(
                "{} administrator-sessions idle-minutes {} phishing-resistant {}",
                entry.slug,
                policy.idle_timeout_seconds / 60,
                on_off(policy.phishing_resistant_required)
            ))
        }
        TenantCommand::Registration { slug, policy } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let now = match policy {
                Some(policy) => {
                    let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
                    settings.registration = match policy {
                        RegistrationArg::Open => RegistrationPolicy::Open,
                        RegistrationArg::Closed => RegistrationPolicy::Closed,
                    };
                    service.change_settings(&tenant, settings, caller()).await?
                }
                None => service.get(&tenant).await?,
            };
            Ok(format!(
                "{} registration {}",
                entry.slug,
                open_closed(now.snapshot().settings.registration)
            ))
        }
        TenantCommand::GroupDepth { slug, depth } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            settings.groups.max_depth = depth;
            service.change_settings(&tenant, settings, caller()).await?;
            Ok(format!("{} group-depth {depth}", entry.slug))
        }
        TenantCommand::BreachedPasswords {
            slug,
            reject,
            when_unreachable,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if let Some(reject) = reject {
                settings.password.reject_breached = reject.is_on();
            }
            if let Some(choice) = when_unreachable {
                settings.password.breached_unreachable = choice.policy();
            }
            let now = if reject.is_some() || when_unreachable.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = &now.snapshot().settings.password;
            Ok(format!(
                "{} breached-passwords reject {} when-unreachable {}",
                entry.slug,
                on_off(policy.reject_breached),
                allow_refuse(policy.breached_unreachable)
            ))
        }
        TenantCommand::EmailSignIn { slug, code, link } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let policy = &mut settings.authentication.email_sign_in;
            if let Some(code) = code {
                policy.code = code.is_on();
            }
            if let Some(link) = link {
                policy.link = link.is_on();
            }
            let now = if code.is_some() || link.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = now.snapshot().settings.authentication.email_sign_in;
            Ok(format!(
                "{} email-sign-in code {} link {}",
                entry.slug,
                on_off(policy.code),
                on_off(policy.link)
            ))
        }
        TenantCommand::TextMessages {
            slug,
            phone_numbers,
            sign_in,
            second_factor,
            countries,
            no_countries,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let changed = phone_numbers.is_some()
                || sign_in.is_some()
                || second_factor.is_some()
                || !countries.is_empty()
                || no_countries;
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let policy = &mut settings.authentication.text_messages;
            if let Some(value) = phone_numbers {
                policy.phone_numbers = value.is_on();
            }
            if let Some(value) = sign_in {
                policy.sign_in = value.is_on();
            }
            if let Some(value) = second_factor {
                policy.second_factor = value.is_on();
            }
            if no_countries {
                policy.countries.clear();
            } else if !countries.is_empty() {
                policy.countries = countries;
            }
            let now = if changed {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = &now.snapshot().settings.authentication.text_messages;
            let listed = if policy.countries.is_empty() {
                "none".to_owned()
            } else {
                policy.countries.join(",")
            };
            Ok(format!(
                "{} text-messages phone-numbers {} sign-in {} second-factor {} countries {}",
                entry.slug,
                on_off(policy.phone_numbers),
                on_off(policy.sign_in),
                on_off(policy.second_factor),
                listed
            ))
        }
        TenantCommand::PushedRequests {
            slug,
            seconds,
            required,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let policy = &mut settings.pushed_requests;
            if let Some(seconds) = seconds {
                policy.lifetime_seconds = seconds;
            }
            if let Some(required) = required {
                policy.required = required.is_on();
            }
            let now = if seconds.is_some() || required.is_some() {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = now.snapshot().settings.pushed_requests;
            Ok(format!(
                "{} pushed-requests seconds {} required {}",
                entry.slug,
                policy.lifetime_seconds,
                on_off(policy.required)
            ))
        }
        TenantCommand::BackchannelAuthentication {
            slug,
            enabled,
            seconds,
            interval,
            approval_assurance,
            email,
            device_service_assurance,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            let policy = &mut settings.backchannel_authentication;
            if let Some(enabled) = enabled {
                policy.enabled = enabled.is_on();
            }
            if let Some(seconds) = seconds {
                policy.lifetime_seconds = seconds;
            }
            if let Some(interval) = interval {
                policy.interval_seconds = interval;
            }
            if let Some(approval_assurance) = approval_assurance {
                policy.approval_assurance = approval_assurance.requirement();
            }
            if let Some(email) = email {
                policy.email = email.is_on();
            }
            if let Some(bound) = device_service_assurance {
                policy.device_service_assurance = bound.requirement();
            }
            let changed = enabled.is_some()
                || seconds.is_some()
                || interval.is_some()
                || approval_assurance.is_some()
                || email.is_some()
                || device_service_assurance.is_some();
            let now = if changed {
                service.change_settings(&tenant, settings, caller()).await?
            } else {
                service.get(&tenant).await?
            };
            let policy = now.snapshot().settings.backchannel_authentication;
            Ok(format!(
                "{} backchannel-authentication enabled {} seconds {} interval {} \
                 approval-assurance {} email {} device-service-assurance {}",
                entry.slug,
                on_off(policy.enabled),
                policy.lifetime_seconds,
                policy.interval_seconds,
                requirement_name(policy.approval_assurance),
                on_off(policy.email),
                policy
                    .device_service_assurance
                    .map_or_else(|| "none".to_owned(), requirement_name)
            ))
        }
        TenantCommand::Dpop { slug, nonces } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            settings.dpop.nonces_required = nonces.is_on();
            let changed = service.change_settings(&tenant, settings, caller()).await?;
            Ok(format!(
                "{} dpop nonces {}",
                entry.slug,
                on_off(changed.snapshot().settings.dpop.nonces_required)
            ))
        }
        TenantCommand::RequestLimits {
            slug,
            limits,
            clear,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if clear || !limits.is_empty() {
                settings.request_limits = RequestLimitPolicy::new(limits);
                settings = service
                    .change_settings(&tenant, settings, caller())
                    .await?
                    .snapshot()
                    .settings
                    .clone();
            }
            let lines: Vec<String> = settings
                .request_limits
                .limits()
                .iter()
                .map(|limit| {
                    format!(
                        "{} request-limits {}.{}={}",
                        entry.slug, limit.endpoint, limit.bound, limit.per_minute
                    )
                })
                .collect();
            if lines.is_empty() {
                Ok(format!("{} request-limits none", entry.slug))
            } else {
                Ok(lines.join("\n"))
            }
        }
        TenantCommand::SessionManagement { slug, enabled } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            settings.session_management.enabled = enabled.is_on();
            let changed = service.change_settings(&tenant, settings, caller()).await?;
            Ok(format!(
                "{} session-management enabled {}",
                entry.slug,
                on_off(changed.snapshot().settings.session_management.enabled)
            ))
        }
        TenantCommand::ScimDeprovisioning { slug, policy } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            settings.provisioning.deprovisioning = match policy {
                DeprovisioningArg::Deactivate => Deprovisioning::Deactivate,
                DeprovisioningArg::Delete => Deprovisioning::Delete,
            };
            let changed = service.change_settings(&tenant, settings, caller()).await?;
            Ok(format!(
                "{} scim-deprovisioning {}",
                entry.slug,
                changed
                    .snapshot()
                    .settings
                    .provisioning
                    .deprovisioning
                    .as_str()
            ))
        }
        TenantCommand::AssuranceLevels { slug, levels } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if !levels.is_empty() {
                let parsed = levels
                    .iter()
                    .map(|given| {
                        given
                            .split_once('=')
                            .and_then(|(acr, requirement)| {
                                Some(AssuranceLevel {
                                    acr: acr.to_owned(),
                                    requirement: AssuranceRequirement::from_name(requirement)?,
                                })
                            })
                            .ok_or_else(|| {
                                DomainError::invalid(
                                    "tenant.settings_invalid",
                                    "a level is written <name>=<requirement>, the requirement \
                                     being single_factor, multi_factor or phishing_resistant",
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                settings.authentication.assurance_levels = AssuranceLevels::new(parsed)?;
                settings = service
                    .change_settings(&tenant, settings, caller())
                    .await?
                    .snapshot()
                    .settings
                    .clone();
            }
            let lines: Vec<String> = settings
                .authentication
                .assurance_levels
                .levels()
                .iter()
                .map(|level| {
                    format!(
                        "{} {} {}",
                        entry.slug,
                        level.acr,
                        level.requirement.as_str()
                    )
                })
                .collect();
            Ok(lines.join("\n"))
        }
        TenantCommand::Retention {
            slug,
            audit_records,
            sessions,
            sign_in_history,
            account_deletion_grace,
        } => {
            let entry = existing(service, &slug).await?;
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut settings = service.get(&tenant).await?.snapshot().settings.clone();
            if audit_records.is_some()
                || sign_in_history.is_some()
                || sessions.is_some()
                || account_deletion_grace.is_some()
            {
                let RetentionPolicy {
                    audit_records_days,
                    sessions_days,
                    sign_in_history_days,
                    account_deletion_grace_days,
                } = settings.retention;
                settings.retention = RetentionPolicy {
                    audit_records_days: match audit_records {
                        Some(given) => days_or(&given, "forever")?,
                        None => audit_records_days,
                    },
                    sign_in_history_days: match sign_in_history {
                        Some(given) => days_or(&given, "installation")?,
                        None => sign_in_history_days,
                    },
                    sessions_days: match sessions {
                        Some(given) => days_or(&given, "installation")?,
                        None => sessions_days,
                    },
                    account_deletion_grace_days: account_deletion_grace
                        .unwrap_or(account_deletion_grace_days),
                };
                settings = service
                    .change_settings(&tenant, settings, caller())
                    .await?
                    .snapshot()
                    .settings
                    .clone();
            }
            let retention = settings.retention;
            Ok(format!(
                "{} retention audit-records {} sessions {} account-deletion-grace {} sign-in-history {}",
                entry.slug,
                retention
                    .audit_records_days
                    .map_or_else(|| "forever".to_owned(), |days| days.to_string()),
                retention
                    .sessions_days
                    .map_or_else(|| "installation".to_owned(), |days| days.to_string()),
                retention.account_deletion_grace_days,
                retention
                    .sign_in_history_days
                    .map_or_else(|| "installation".to_owned(), |days| days.to_string()),
            ))
        }
    }
}

/// A number of days, or the word that means none.
fn days_or(given: &str, none: &str) -> Result<Option<u32>, DomainError> {
    if given == none {
        return Ok(None);
    }
    given.parse().map(Some).map_err(|_| {
        DomainError::invalid(
            "tenant.settings_invalid",
            format!("a retention is a whole number of days or `{none}`"),
        )
    })
}

/// Runs a command about authenticator applications against a person of a
/// tenant, both named by the operator.
async fn run_totp(
    database: &Database,
    secret_keys: Option<String>,
    command: TotpCommand,
) -> Result<String, DomainError> {
    let setting = secret_keys.ok_or_else(|| {
        DomainError::invalid(
            "secret.keys_missing",
            "HODOR_SECRET_KEYS or --secret-keys is required: the secrets of authenticator applications are kept encrypted",
        )
    })?;
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let totp = TotpService::new(
        units(),
        Arc::new(PgTotpStore),
        secret_box(database, setting)?,
        Arc::new(AwsLcHmacSha1),
        Arc::new(OsRandom),
        clock.clone(),
    );
    let (slug, login) = match &command {
        TotpCommand::Enroll { tenant, login }
        | TotpCommand::Confirm { tenant, login, .. }
        | TotpCommand::Remove { tenant, login } => (tenant.clone(), login.clone()),
    };
    let (tenant, user) = person(database, &tenants, &slug, &login).await?;

    match command {
        TotpCommand::Enroll { .. } => {
            let issuer = tenants.get(&tenant).await?.snapshot().display_name.clone();
            let enrollment = totp
                .begin_enrollment(&tenant, user, &issuer, &login)
                .await?;
            Ok(format!(
                "secret {}\naddress {}",
                enrollment.secret(),
                enrollment.address()
            ))
        }
        TotpCommand::Confirm { code, .. } => {
            totp.confirm_enrollment(&tenant, user, &Secret::from(code), caller())
                .await?;
            // A first second factor comes with recovery codes, shown once;
            // a person who still has unused codes keeps them.
            let codes = recovery_code_service(database)
                .generate_if_none(&tenant, user, caller())
                .await?;
            Ok(match codes {
                Some(codes) => format!("confirmed\n{}", code_lines(&codes)),
                None => "confirmed".to_owned(),
            })
        }
        TotpCommand::Remove { .. } => Ok(if totp.remove(&tenant, user, caller()).await? {
            "removed".to_owned()
        } else {
            "nothing to remove".to_owned()
        }),
    }
}

/// Runs a command about HOTP tokens against a person of a tenant, both
/// named by the operator.
async fn run_hotp(
    database: &Database,
    secret_keys: Option<String>,
    command: HotpCommand,
) -> Result<String, DomainError> {
    let setting = secret_keys.ok_or_else(|| {
        DomainError::invalid(
            "secret.keys_missing",
            "HODOR_SECRET_KEYS or --secret-keys is required: the secrets of HOTP tokens are kept encrypted",
        )
    })?;
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let hotp = HotpService::new(
        units(),
        Arc::new(PgHotpStore),
        secret_box(database, setting)?,
        Arc::new(AwsLcHmacSha1),
        Arc::new(OsRandom),
        clock,
    );
    let (slug, named) = match &command {
        HotpCommand::Import { tenant, user, .. } | HotpCommand::Remove { tenant, user } => {
            (tenant.clone(), user.clone())
        }
    };
    let (tenant, user) = person_by_identifier(database, &tenants, &slug, &named).await?;

    match command {
        HotpCommand::Import {
            secret_file,
            digits,
            counter,
            ..
        } => {
            let digits = HotpDigits::from_count(digits)?;
            let text = std::fs::read_to_string(&secret_file).map_err(|_| {
                DomainError::invalid(
                    "credential.hotp_secret_invalid",
                    "the file of the secret cannot be read as text",
                )
            })?;
            let secret = Secret::from(read_token_secret(&text)?);
            hotp.import(&tenant, user, &secret, digits, counter, caller())
                .await?;
            let mut output = format!(
                "hotp {user} in-use digits {} counter {counter}",
                digits.count()
            );
            // A first second factor comes with recovery codes, shown once;
            // a person who still has unused codes keeps them.
            if let Some(codes) = recovery_code_service(database)
                .generate_if_none(&tenant, user, caller())
                .await?
            {
                output.push('\n');
                output.push_str(&code_lines(&codes));
            }
            Ok(output)
        }
        HotpCommand::Remove { .. } => {
            if hotp.remove(&tenant, user, caller()).await? {
                Ok(format!("hotp {user} removed"))
            } else {
                Err(hotp_not_found())
            }
        }
    }
}

/// The tenant a slug names and the person of that tenant an identifier,
/// or else a login identifier, names.
async fn person_by_identifier(
    database: &Database,
    tenants: &TenantService,
    slug: &str,
    named: &str,
) -> Result<(TenantContext, hodor_kernel::UserId), DomainError> {
    let Ok(id) = named.parse::<hodor_kernel::UserId>() else {
        return person(database, tenants, slug, named).await;
    };
    let entry = existing(tenants, slug).await?;
    let tenant = TenantContext::assume(entry.tenant_id);
    let identity = IdentityService::new(
        Arc::new(database.clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    );
    let user = identity.get(&tenant, id).await?.id();
    Ok((tenant, user))
}

/// The tenant a slug names and the person of that tenant a login
/// identifier names.
async fn person(
    database: &Database,
    tenants: &TenantService,
    slug: &str,
    login: &str,
) -> Result<(TenantContext, hodor_kernel::UserId), DomainError> {
    let entry = existing(tenants, slug).await?;
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let tenant = TenantContext::assume(entry.tenant_id);
    let identity = IdentityService::new(
        Arc::new(database.clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    )
    .with_groups(Arc::new(PgGroupRepository))
    .with_organizations(Arc::new(PgOrganizationRepository));
    let user = identity
        .find_by_login(&tenant, login)
        .await?
        .ok_or_else(|| {
            DomainError::not_found(
                "identity.user_not_found",
                "no person of this tenant has this login identifier",
            )
        })?
        .id();
    Ok((tenant, user))
}

fn recovery_code_service(database: &Database) -> RecoveryCodeService {
    RecoveryCodeService::new(
        Arc::new(database.clone()),
        Arc::new(PgRecoveryCodeStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )
}

/// The codes of a set, one per line after a line that says what they are.
fn code_lines(codes: &RecoveryCodes) -> String {
    let mut lines = format!("recovery codes, shown once: {}", codes.len());
    for code in codes.codes() {
        lines.push('\n');
        lines.push_str(code);
    }
    lines
}

/// Runs a command about recovery codes against a person of a tenant, both
/// named by the operator.
async fn run_recovery_codes(
    database: &Database,
    command: RecoveryCodeCommand,
) -> Result<String, DomainError> {
    let tenants = TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    );
    let (slug, login) = match &command {
        RecoveryCodeCommand::Generate { tenant, login }
        | RecoveryCodeCommand::Count { tenant, login }
        | RecoveryCodeCommand::Remove { tenant, login } => (tenant.clone(), login.clone()),
    };
    let (tenant, user) = person(database, &tenants, &slug, &login).await?;
    let codes = recovery_code_service(database);
    match command {
        RecoveryCodeCommand::Generate { .. } => {
            Ok(code_lines(&codes.generate(&tenant, user, caller()).await?))
        }
        RecoveryCodeCommand::Count { .. } => {
            Ok(format!("unused {}", codes.unused(&tenant, user).await?))
        }
        RecoveryCodeCommand::Remove { .. } => Ok(if codes.remove(&tenant, user, caller()).await? {
            "removed".to_owned()
        } else {
            "nothing to remove".to_owned()
        }),
    }
}

/// Makes a user an administrator of a tenant and issues an access token
/// for them. See `docs/api/admin-api.md`, "The first administrator".
/// One line about a provider: its alias, status, issuer and the address
/// to register at the provider.
fn provider_line(provider: &IdentityProvider, public_url: &str, slug: &str) -> String {
    let state = provider.snapshot();
    let back = match state.kind {
        // Nobody leaves for a directory.
        ProviderKind::Ldap => "-".to_owned(),
        // A SAML identity provider is given Hodor's metadata.
        ProviderKind::Saml => saml_metadata_address(public_url, slug, state.alias.as_str()),
        // Apple posts its answer to an address of its own.
        ProviderKind::Apple => form_post_address(public_url, slug, state.alias.as_str()),
        ProviderKind::OpenIdConnect
        | ProviderKind::GitHub
        | ProviderKind::Microsoft
        | ProviderKind::Facebook
        | ProviderKind::LinkedIn => callback_address(public_url, slug, state.alias.as_str()),
    };
    format!(
        "{} {} {} {back}",
        state.alias.as_str(),
        state.status.as_str(),
        state.settings.issuer,
    )
}

/// The lines of a provider's lifecycle under its line in `provider list`:
/// its disable policy, its precedence, how many group mappings it has,
/// and the run of a policy being applied.
fn lifecycle_lines(provider: &IdentityProvider) -> String {
    let state = provider.snapshot();
    let precedence = if state.settings.precedence.is_empty() {
        "-".to_owned()
    } else {
        state
            .settings
            .precedence
            .iter()
            .map(|(field, precedence)| format!("{field}={}", precedence.as_str()))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut lines = format!(
        "  on-disable {}\n  precedence {precedence}\n  group-mappings {}",
        state.settings.on_disable.as_str(),
        state.settings.group_mappings.len()
    );
    if let Some(run) = &state.policy_run {
        lines.push_str(&format!(
            "\n  policy-run {} {} since {}",
            run.policy.as_str(),
            run.people,
            written(run.started_at)
        ));
    }
    lines
}

/// The precedence written as `field=precedence`, once per field.
fn precedence_of(given: Vec<String>) -> Result<Precedences, DomainError> {
    let mut written = std::collections::BTreeMap::new();
    for pair in given {
        let Some((field, precedence)) = pair.split_once('=') else {
            return Err(DomainError::invalid(
                "federation.precedence_invalid",
                "a precedence is written field=provider, field=person or field=once",
            )
            .with_detail(pair));
        };
        written.insert(field.trim().to_owned(), precedence.trim().to_owned());
    }
    precedences_from(&written)
}

/// The group mappings given as claim, value and group, three arguments
/// each, the group by its identifier or its name.
async fn group_mappings_of(
    groups: &GroupService,
    tenant: &TenantContext,
    given: Vec<String>,
) -> Result<Vec<GroupMapping>, DomainError> {
    let mut mappings = Vec::new();
    for (place, chunk) in given.chunks(3).enumerate() {
        let [claim, value, group] = chunk else {
            return Err(DomainError::invalid(
                "federation.group_mappings_invalid",
                "a group mapping is given as a claim, a value and a group",
            ));
        };
        let group_id = match group.parse::<GroupId>() {
            Ok(id) => id,
            Err(_) => group_named(groups, tenant, group).await?.ok_or_else(|| {
                DomainError::invalid(
                    "federation.group_mappings_invalid",
                    format!(
                        "group mapping {}: the tenant has no group {group}",
                        place + 1
                    ),
                )
                .with_detail((place + 1).to_string())
            })?,
        };
        mappings.push(GroupMapping {
            claim: claim.clone(),
            value: value.clone(),
            group_id,
        });
    }
    Ok(mappings)
}

/// The tenant's group with this name, compared as group names are.
async fn group_named(
    groups: &GroupService,
    tenant: &TenantContext,
    name: &str,
) -> Result<Option<GroupId>, DomainError> {
    let Ok(wanted) = GroupName::parse(name) else {
        return Ok(None);
    };
    let mut page = PageRequest::new(Some(100), None);
    loop {
        let found = groups.list(tenant, &page).await?;
        if let Some(group) = found
            .items
            .iter()
            .find(|group| group.name().normalized() == wanted.normalized())
        {
            return Ok(Some(group.id()));
        }
        match found.next_cursor {
            Some(cursor) => page = PageRequest::new(Some(100), Some(cursor)),
            None => return Ok(None),
        }
    }
}

/// Runs a provider command against a tenant named by its slug.
async fn run_provider(
    database: &Database,
    secret_keys: Option<String>,
    development_hosts: &[String],
    directory_hosts: &[String],
    public_url: &str,
    command: ProviderCommand,
) -> Result<String, DomainError> {
    let setting = secret_keys.ok_or_else(|| {
        DomainError::invalid(
            "secret.keys_missing",
            "HODOR_SECRET_KEYS or --secret-keys is required: provider secrets are kept encrypted",
        )
    })?;
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let groups = GroupService::new(
        units(),
        Arc::new(PgGroupRepository),
        Arc::new(PgUserRepository),
        Arc::new(PgGroupPolicy),
        clock.clone(),
    );
    let federation = FederationService::new(
        units(),
        Arc::new(PgProviderStore),
        Arc::new(PgLinkStore),
        secret_box(database, setting.clone())?,
        clock,
    )
    .with_mapped_groups(Arc::new(PgMappedMembershipStore), groups.clone())
    .allowing_development_hosts(development_hosts)
    .allowing_directory_hosts(directory_hosts)
    .with_held_keys(Arc::new(held_keys::CliHeldKeys(ImportedKeys::new(
        key_provider(Arc::new(SecretKeys::parse(&Secret::from(setting))?))?,
    ))));
    let slug = match &command {
        ProviderCommand::Add { tenant, .. }
        | ProviderCommand::Change { tenant, .. }
        | ProviderCommand::List { tenant, .. }
        | ProviderCommand::Disable { tenant, .. }
        | ProviderCommand::Enable { tenant, .. } => tenant.clone(),
    };
    let entry = existing(&tenants, &slug).await?;
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let tenant = TenantContext::assume(entry.tenant_id);

    match command {
        ProviderCommand::Add {
            alias,
            name,
            kind,
            issuer,
            client_id,
            scopes,
            no_create_users,
            trust_email,
            automatic_linking_domains,
            base,
            filter,
            subject_attribute,
            email_attribute,
            name_attribute,
            sign_on_address,
            certificate,
            claim_attributes,
            custom_attributes,
            team_id,
            key_id,
            allowed_tenants,
            any_tenant,
            on_disable,
            precedence,
            group_mappings,
            ..
        } => {
            let on_disable = on_disable
                .as_deref()
                .map(DisablePolicy::parse)
                .transpose()?
                .unwrap_or_default();
            let precedence = precedence_of(precedence)?;
            let group_mappings = group_mappings_of(&groups, &tenant, group_mappings).await?;
            let mut custom = hodor_federation::api::CustomAttributes::new();
            for pair in custom_attributes {
                let Some((name, claim)) = pair.split_once('=') else {
                    return Err(DomainError::invalid(
                        "federation.custom_attributes_invalid",
                        "a custom attribute is written name=claim",
                    ));
                };
                custom.insert(name.trim().to_owned(), claim.trim().to_owned());
            }
            let mut claims = hodor_federation::api::ClaimAttributes::new();
            for pair in claim_attributes {
                let Some((claim, attribute)) = pair.split_once('=') else {
                    return Err(DomainError::invalid(
                        "federation.claim_attribute_invalid",
                        "a claim attribute is written claim=attribute",
                    ));
                };
                claims.insert(claim.trim().to_owned(), attribute.trim().to_owned());
            }
            let kind = match kind {
                ProviderKindArg::OpenidConnect => ProviderKind::OpenIdConnect,
                ProviderKindArg::Github => ProviderKind::GitHub,
                ProviderKindArg::Ldap => ProviderKind::Ldap,
                ProviderKindArg::Saml => ProviderKind::Saml,
                ProviderKindArg::Apple => ProviderKind::Apple,
                ProviderKindArg::Microsoft => ProviderKind::Microsoft,
                ProviderKindArg::Facebook => ProviderKind::Facebook,
                ProviderKindArg::Linkedin => ProviderKind::LinkedIn,
            };
            // Apple's and Microsoft's settings, given for their kinds; any
            // other kind that is given them is refused by the federation
            // context.
            let apple = match (team_id, key_id) {
                (None, None) => None,
                (team_id, key_id) => Some(AppleSettings {
                    team_id: team_id.unwrap_or_default(),
                    key_id: key_id.unwrap_or_default(),
                }),
            };
            let microsoft =
                (!allowed_tenants.is_empty() || any_tenant).then_some(MicrosoftSettings {
                    allowed_tenants,
                    any_tenant,
                });
            // A directory's settings, given for a directory; any other
            // kind that is given them is refused by the federation context.
            let directory = match (base, filter) {
                (None, None) => None,
                (base, filter) => Some(DirectorySettings {
                    base: base.unwrap_or_default(),
                    filter: filter.unwrap_or_default(),
                    subject_attribute,
                    email_attribute: email_attribute.clone().unwrap_or_else(|| "mail".to_owned()),
                    name_attribute: name_attribute.clone().unwrap_or_else(|| "cn".to_owned()),
                    claim_attributes: claims.clone(),
                }),
            };
            // The same for a SAML identity provider's settings.
            let saml = match (sign_on_address, certificate) {
                (None, None) => None,
                (address, certificate) => {
                    let mut settings = SamlSettings::new(
                        &address.unwrap_or_default(),
                        &certificate.unwrap_or_default(),
                    );
                    if let Some(email) = email_attribute {
                        settings.email_attribute = email;
                    }
                    if let Some(name) = name_attribute {
                        settings.name_attribute = name;
                    }
                    settings.claim_attributes = claims.clone();
                    Some(settings)
                }
            };
            if !claims.is_empty() && directory.is_none() && saml.is_none() {
                return Err(DomainError::invalid(
                    "federation.claim_attribute_invalid",
                    "claim attributes are for a directory or a SAML provider",
                ));
            }
            // A SAML identity provider is not proved anything with a secret.
            let client_secret = if kind == ProviderKind::Saml {
                String::new()
            } else {
                std::env::var("HODOR_PROVIDER_CLIENT_SECRET").map_err(|_| {
                    DomainError::invalid(
                        "federation.client_secret_invalid",
                        "the client secret is read from HODOR_PROVIDER_CLIENT_SECRET, which is not set",
                    )
                })?
            };
            let provider = federation
                .create_provider(
                    &tenant,
                    CreateProvider {
                        alias,
                        kind,
                        settings: ProviderSettings {
                            saml,
                            display_name: name,
                            issuer: issuer
                                .or_else(|| {
                                    ProviderSettings::default_issuer_for(kind).map(str::to_owned)
                                })
                                .unwrap_or_default(),
                            client_id: client_id.unwrap_or_default(),
                            scopes: if scopes.is_empty() {
                                ProviderSettings::default_scopes_for(kind)
                            } else {
                                scopes
                            },
                            creates_users: !no_create_users
                                && ProviderSettings::creates_users_by_default(kind),
                            trusts_email: trust_email,
                            automatic_linking_domains,
                            directory,
                            apple,
                            microsoft,
                            custom_attributes: custom,
                            precedence,
                            group_mappings,
                            on_disable,
                        },
                        client_secret: Secret::from(client_secret),
                    },
                    caller(),
                )
                .await?;
            let created = format!("created {}", provider_line(&provider, public_url, &slug));
            let alias = provider.alias().as_str();
            Ok(match kind {
                ProviderKind::Ldap => created,
                ProviderKind::Saml => format!(
                    "{created}\ngive this metadata to the identity provider: {}",
                    saml_metadata_address(public_url, &slug, alias)
                ),
                ProviderKind::Apple => format!(
                    "{created}\nregister this address at the provider: {}",
                    form_post_address(public_url, &slug, alias)
                ),
                ProviderKind::OpenIdConnect
                | ProviderKind::GitHub
                | ProviderKind::Microsoft
                | ProviderKind::Facebook
                | ProviderKind::LinkedIn => format!(
                    "{created}\nregister this address at the provider: {}",
                    callback_address(public_url, &slug, alias)
                ),
            })
        }
        ProviderCommand::List { list, .. } => Ok(lists::every(
            list.query(&hodor_federation::api::PROVIDERS)?,
            |query| {
                let (federation, tenant) = (&federation, &tenant);
                async move { federation.find_providers(tenant, &query).await }
            },
        )
        .await?
        .iter()
        .map(|provider| {
            format!(
                "{}\n{}",
                provider_line(provider, public_url, &slug),
                lifecycle_lines(provider)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")),
        ProviderCommand::Change {
            alias,
            automatic_linking_domains,
            no_automatic_linking_domains,
            on_disable,
            precedence,
            no_precedence,
            group_mappings,
            no_group_mappings,
            ..
        } => {
            let provider = federation.provider_by_alias(&tenant, &alias).await?;
            let mut settings = provider.snapshot().settings.clone();
            if no_automatic_linking_domains || !automatic_linking_domains.is_empty() {
                settings.automatic_linking_domains = automatic_linking_domains;
            }
            if let Some(policy) = on_disable {
                settings.on_disable = DisablePolicy::parse(&policy)?;
            }
            if no_precedence || !precedence.is_empty() {
                settings.precedence = precedence_of(precedence)?;
            }
            if no_group_mappings || !group_mappings.is_empty() {
                settings.group_mappings =
                    group_mappings_of(&groups, &tenant, group_mappings).await?;
            }
            let provider = federation
                .change_provider(
                    &tenant,
                    ChangeProvider {
                        id: provider.id(),
                        settings,
                    },
                    caller(),
                )
                .await?;
            Ok(format!(
                "{}\n{}",
                provider_line(&provider, public_url, &slug),
                lifecycle_lines(&provider)
            ))
        }
        ProviderCommand::Disable { alias, policy, .. } => {
            let policy = policy.as_deref().map(DisablePolicy::parse).transpose()?;
            let provider = federation.provider_by_alias(&tenant, &alias).await?;
            let provider = federation
                .disable_provider(&tenant, provider.id(), policy, caller())
                .await?;
            Ok(format!(
                "{}\n{}",
                provider_line(&provider, public_url, &slug),
                lifecycle_lines(&provider)
            ))
        }
        ProviderCommand::Enable { alias, .. } => {
            let provider = federation.provider_by_alias(&tenant, &alias).await?;
            let provider = federation
                .set_provider_status(&tenant, provider.id(), ProviderStatus::Enabled, caller())
                .await?;
            Ok(provider_line(&provider, public_url, &slug))
        }
    }
}

/// A moment as RFC 3339, to the second.
fn written(moment: time::OffsetDateTime) -> String {
    moment
        .replace_nanosecond(0)
        .unwrap_or(moment)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// One line of `keys list`: the version, its algorithm, its state and
/// the times that matter for that state.
fn key_line(version: &KeyVersion) -> String {
    let state = version.snapshot();
    let at = |moment: Option<time::OffsetDateTime>| moment.map(written).unwrap_or_default();
    let mut line = format!(
        "{} {} {} created {}",
        state.id,
        state.algorithm.as_str(),
        state.state.as_str(),
        written(state.created_at)
    );
    match state.state {
        KeyState::Active => line.push_str(&format!(" activated {}", at(state.activated_at))),
        KeyState::Retiring => line.push_str(&format!(" retire-after {}", at(state.retire_after))),
        KeyState::Retired => line.push_str(&format!(" retired {}", at(state.retired_at))),
        KeyState::Revoked => line.push_str(&format!(
            " revoked {} {}",
            at(state.revoked_at),
            state.revocation_reason.as_deref().unwrap_or_default()
        )),
        KeyState::Pending => {}
    }
    line
}

/// Runs a keys command against a tenant named by its slug.
/// The files of a bundle: every file under `directory`, at its path
/// relative to it.
pub(crate) fn bundle_files(directory: &std::path::Path) -> Result<Vec<BundleFile>, DomainError> {
    let unreadable = |error: std::io::Error| {
        DomainError::invalid(
            "authorization.bundle_directory_unreadable",
            "the directory of the bundle could not be read",
        )
        .with_detail(error.to_string())
    };
    let mut files = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).map_err(unreadable)? {
            let entry = entry.map_err(unreadable)?;
            let kind = entry.file_type().map_err(unreadable)?;
            let path = entry.path();
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(directory)
                    .map_err(|_| unreadable(std::io::Error::other("outside the directory")))?
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                files.push(BundleFile {
                    path: relative,
                    contents: std::fs::read(&path).map_err(unreadable)?,
                });
            } else {
                return Err(unreadable(std::io::Error::other(
                    "a bundle's directory holds only files and directories",
                )));
            }
        }
    }
    Ok(files)
}

pub(crate) fn bundle_service(database: &Database) -> BundleService {
    BundleService::new(
        Arc::new(PgInstanceStore::new(database.clone())),
        Arc::new(PgBundleStore),
        Arc::new(PgInstanceStatusStore),
        Arc::new(PgUploadedDecisionStore),
        Arc::new(database.clone()),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        Arc::new(SystemClock),
    )
}

fn when(time: Option<hodor_kernel::Timestamp>) -> String {
    time.and_then(|time| {
        time.format(&time::format_description::well_known::Rfc3339)
            .ok()
    })
    .unwrap_or_else(|| "-".to_owned())
}

async fn run_policy_agent(
    database_url: Option<String>,
    command: PolicyAgentCommand,
) -> Result<String, DomainError> {
    if matches!(command, PolicyAgentCommand::SigningKey) {
        let (private, public) = BundleSigningKey::generate()?;
        return Ok(format!("{private}{public}").trim_end().to_owned());
    }
    let url = database_url.ok_or_else(|| {
        DomainError::invalid(
            "database.url_missing",
            "HODOR_DATABASE_URL or --database-url is required",
        )
    })?;
    let database = Database::connect(&Secret::from(url), 2)
        .await
        .map_err(|error| {
            DomainError::internal("database.error", "the database could not be reached")
                .with_detail(error.to_string())
        })?;
    let tenants = TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    );
    let bundles = bundle_service(&database);
    match command {
        PolicyAgentCommand::SigningKey => Ok(String::new()),
        PolicyAgentCommand::BundleName { tenant, namespace } => {
            let entry = existing(&tenants, &tenant).await?;
            match namespace {
                None => Ok(bundle_name(entry.tenant_id)),
                Some(namespace) => {
                    let namespace = Namespace::parse(&namespace)?;
                    let path = decision_path(
                        &TenantContext::assume(entry.tenant_id),
                        &namespace,
                        &Sha256Digest,
                    );
                    Ok(path
                        .trim_start_matches("/v1/data/")
                        .trim_end_matches("/decision")
                        .replace('/', "."))
                }
            }
        }
        PolicyAgentCommand::Instance {
            command: InstanceCommand::Add { name, tenant },
        } => {
            let tenant = match tenant {
                Some(slug) => Some(existing(&tenants, &slug).await?.tenant_id),
                None => None,
            };
            let (instance, credential) = bundles.register(&name, tenant).await?;
            Ok(format!(
                "{}\t{}\n{}",
                instance.id(),
                instance.name().as_str(),
                credential.expose()
            ))
        }
        PolicyAgentCommand::Instance {
            command: InstanceCommand::List,
        } => Ok(bundles
            .instances()
            .await?
            .iter()
            .map(|instance| {
                format!(
                    "{}\t{}\t{}\t{}",
                    instance.name().as_str(),
                    instance
                        .tenant()
                        .map_or_else(|| "shared".to_owned(), |tenant| tenant.to_string()),
                    when(Some(instance.registered_at())),
                    instance.disabled_at().map_or_else(
                        || "enabled".to_owned(),
                        |at| format!("disabled {}", when(Some(at)))
                    )
                )
            })
            .collect::<Vec<_>>()
            .join("\n")),
        PolicyAgentCommand::Instance {
            command: InstanceCommand::Disable { name },
        } => {
            if bundles.disable(&name).await? {
                Ok(String::new())
            } else {
                Err(DomainError::not_found(
                    "authorization.policy_agent_instance_not_found",
                    "no enabled instance has this name",
                ))
            }
        }
        PolicyAgentCommand::Status { tenant } => {
            let entry = existing(&tenants, &tenant).await?;
            let instances = bundles.instances().await?;
            Ok(bundles
                .statuses(&TenantContext::assume(entry.tenant_id))
                .await?
                .iter()
                .map(|status| {
                    let name = instances
                        .iter()
                        .find(|instance| instance.id() == status.instance)
                        .map_or_else(
                            || status.instance.to_string(),
                            |i| i.name().as_str().to_owned(),
                        );
                    format!(
                        "{name}\t{}\t{}\t{}",
                        status.active_revision.as_deref().unwrap_or("-"),
                        when(Some(status.reported_at)),
                        status.error.as_deref().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }
}

async fn run_keys(
    database: &Database,
    secret_keys: Option<String>,
    key_overlap_hours: i64,
    command: KeysCommand,
) -> Result<String, DomainError> {
    let setting = secret_keys.ok_or_else(|| {
        DomainError::invalid(
            "secret.keys_missing",
            "HODOR_SECRET_KEYS or --secret-keys is required: keys are kept wrapped under them",
        )
    })?;
    let default = RotationPolicy::DEFAULT;
    let policy = RotationPolicy::new(
        default.period(),
        default.publication(),
        time::Duration::hours(key_overlap_hours),
    )?;
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let keys = KeyService::new(
        units(),
        Arc::new(PgKeyStore),
        key_provider(Arc::new(SecretKeys::parse(&Secret::from(setting))?))?,
        clock,
    );
    let slug = match &command {
        KeysCommand::List { tenant, .. }
        | KeysCommand::Rotate { tenant, .. }
        | KeysCommand::Revoke { tenant, .. } => tenant.clone(),
    };
    let entry = existing(&tenants, &slug).await?;
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let tenant = TenantContext::assume(entry.tenant_id);

    match command {
        KeysCommand::List { key_set, .. } => {
            let key_use = match key_set {
                KeySetArg::Sig => KeyUse::Signing,
                KeySetArg::Enc => KeyUse::Encryption,
                KeySetArg::Data => KeyUse::Data,
            };
            let set = keys.key_set(&tenant, key_use).await?;
            Ok(set
                .versions()
                .iter()
                .map(key_line)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        KeysCommand::Rotate { algorithm, .. } => {
            let algorithm = match algorithm {
                KeyAlgorithmArg::Es256 => KeyAlgorithm::Es256,
                KeyAlgorithmArg::Rs256 => KeyAlgorithm::Rs256,
                KeyAlgorithmArg::Ps256 => KeyAlgorithm::Ps256,
                KeyAlgorithmArg::RsaOaep256 => KeyAlgorithm::RsaOaep256,
                KeyAlgorithmArg::EcdhEs => KeyAlgorithm::EcdhEs,
            };
            let version = keys
                .rotate_now(&tenant, algorithm, &policy, caller())
                .await?;
            Ok(key_line(&version))
        }
        KeysCommand::Revoke {
            version, reason, ..
        } => {
            let id: KeyVersionId = version.parse().map_err(|_| {
                DomainError::not_found("keys.version_not_found", "the key version does not exist")
            })?;
            let version = keys.revoke(&tenant, id, &reason, caller()).await?;
            Ok(key_line(&version))
        }
    }
}

/// Where secrets at rest are sealed, as the server seals them: under the
/// tenant's data keys, the root keys still opening the first format until
/// the tenant refuses it.
fn secret_box(database: &Database, setting: String) -> Result<Arc<dyn SecretBox>, DomainError> {
    Ok(Arc::new(tenant_secret_box(database, setting)?))
}

fn tenant_secret_box(database: &Database, setting: String) -> Result<TenantSecretBox, DomainError> {
    let root = Arc::new(SecretKeys::parse(&Secret::from(setting))?);
    Ok(TenantSecretBox::new(
        Arc::new(database.clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root.clone())),
        Arc::new(PgSealingStateStore),
        Some(root),
        Arc::new(SystemClock),
    ))
}

/// Seals again what needs it, tenant by tenant, and returns one line per
/// tenant and whether every tenant now refuses the first format.
async fn run_reseal(
    database: &Database,
    secret_keys: Option<String>,
    only: Option<&str>,
) -> Result<(String, bool), DomainError> {
    let setting = secret_keys.ok_or_else(|| {
        DomainError::invalid(
            "secret.keys_missing",
            "HODOR_SECRET_KEYS or --secret-keys is required: secrets are opened and sealed again with them",
        )
    })?;
    let secrets = tenant_secret_box(database, setting)?;
    let directory = PgTenantDirectory::new(database.clone());
    let entries = match only {
        Some(slug) => {
            let tenants = TenantService::new(
                Arc::new(database.clone()),
                Arc::new(PgTenantRepository),
                Arc::new(directory),
                Arc::new(SystemClock),
            );
            vec![existing(&tenants, slug).await?]
        }
        None => directory.list().await?,
    };
    let mut lines = Vec::with_capacity(entries.len());
    let mut complete = true;
    for entry in entries {
        // The command-line tool is one of the places allowed to establish
        // a tenant context: the operator runs it for the installation.
        let tenant = TenantContext::assume(entry.tenant_id);
        let report = reseal_tenant(database, &secrets, &tenant).await?;
        let refused = if report.complete() {
            secrets.refuse_first_format(&tenant).await?;
            "the first format is refused"
        } else {
            complete = false;
            "the first format is still accepted"
        };
        lines.push(format!(
            "{}: {} sealed again, {} already current, {} did not open; {refused}",
            entry.slug, report.resealed, report.current, report.unreadable
        ));
    }
    Ok((lines.join("\n"), complete))
}

/// Gives or takes away a built-in role of a user who exists in the tenant.
async fn built_in_role(
    database: &Database,
    args: &RoleArgs,
    give: bool,
) -> Result<String, DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let tenant = TenantContext::assume(existing(&tenants, &args.tenant).await?.tenant_id);
    let role = Role::from_name(&args.role)?;
    let user = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .get(&tenant, args.user)
        .await?;
    if user.status() == hodor_identity::api::UserStatus::Deleted {
        return Err(DomainError::not_found(
            "identity.user_not_found",
            "the user does not exist",
        ));
    }
    let service = AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock);
    if give {
        service.assign(&tenant, user.id(), role, caller()).await?;
        Ok(format!("granted {} {}", role.as_str(), user.id()))
    } else {
        service.revoke(&tenant, user.id(), role, caller()).await?;
        Ok(format!("revoked {} {}", role.as_str(), user.id()))
    }
}

async fn bootstrap_administrator(
    database: &Database,
    slug: &str,
    email: &str,
    token_minutes: u32,
) -> Result<String, DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let entry = tenants.find_by_slug(slug).await?.ok_or_else(|| {
        DomainError::not_found("tenant.not_found", "there is no tenant with this slug")
    })?;
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let tenant = TenantContext::assume(entry.tenant_id);

    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .with_groups(Arc::new(PgGroupRepository))
        .with_organizations(Arc::new(PgOrganizationRepository));
    let address = NormalizedIdentifier::parse(IdentifierKind::Email, email)?;
    let user = match identity
        .find_by_login(&tenant, address.normalized())
        .await?
    {
        Some(user) => user,
        None => {
            let command = CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                profile: Profile::default(),
                confirmed: true,
            };
            identity.create(&tenant, command, caller()).await?
        }
    };
    if !user.may_sign_in() {
        return Err(DomainError::conflict(
            "identity.user_may_not_sign_in",
            "this user may not sign in, so a token for them would not work",
        ));
    }

    let role = Role::TenantAdministrator;
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(&tenant, user.id(), role, caller())
        .await?;
    // A token for a break-glass account is a use of it, recorded before
    // the token exists: if it cannot be, no token is issued.
    users::break_glass(database)
        .record_use(
            &tenant,
            user.id(),
            BreakGlassUse::AccessToken,
            None,
            caller(),
        )
        .await?;
    let (token, secret) = AccessTokenService::new(
        units(),
        Arc::new(PgAccessTokenStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    )
    .issue(
        &tenant,
        user.id(),
        "bootstrap administrator",
        time::Duration::minutes(i64::from(token_minutes)),
        caller(),
    )
    .await?;

    // Written to the second: nobody plans around less.
    let expires_at = token.snapshot().expires_at;
    let expires = expires_at
        .replace_nanosecond(0)
        .unwrap_or(expires_at)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    Ok(format!(
        "user {} {}\nrole {}\ntoken {}\nexpires {expires}",
        user.id(),
        address.display(),
        role.as_str(),
        secret.expose()
    ))
}

/// Reads the file of the hashes kept outside, when one is named.
fn kept_hashes(anchors: Option<&std::path::Path>) -> Result<Option<Vec<KeptHash>>, DomainError> {
    anchors
        .map(|path| {
            let contents = std::fs::read_to_string(path)
                .map_err(|error| kept_hashes_unreadable(&unreadable_file(&error)))?;
            KeptHash::read_all(&contents)
        })
        .transpose()
}

/// What a verification says: the count, the run when asked, and how many
/// hashes kept outside agreed when some were compared; or where the chain
/// is broken.
fn verdict(
    verification: &Verification,
    what: &str,
    run: bool,
    compared: bool,
) -> Result<String, String> {
    match verification.broken {
        None => {
            let mut said = format!("intact: {} records", verification.records());
            if run && verification.records() > 0 {
                said.push_str(&format!(
                    ", {} to {}",
                    verification.start + 1,
                    verification.last
                ));
            }
            if compared {
                said.push_str(&format!(
                    "; {} hashes kept outside agree",
                    verification.kept_agreed
                ));
            }
            Ok(said)
        }
        Some((sequence, problem)) => Err(format!(
            "{what} is broken at record {sequence}: {}; {} records before it are in order",
            problem.description(),
            verification.records()
        )),
    }
}

/// Checks a tenant's chain of audit records, from its anchor, and against
/// the hashes kept outside when they are given. The outer error is a
/// failure to check; the inner one is a chain that is broken.
async fn verify_audit(
    database: &Database,
    slug: &str,
    anchors: Option<&std::path::Path>,
) -> Result<Result<String, String>, DomainError> {
    let tenants = tenant_service(database);
    let entry = tenants.find_by_slug(slug).await?.ok_or_else(|| {
        DomainError::not_found("tenant.not_found", "there is no tenant with this slug")
    })?;
    let kept = kept_hashes(anchors)?;
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    let verification = audit_service(database)
        .verify_against(
            &TenantContext::assume(entry.tenant_id),
            kept.as_deref()
                .map(|kept| KeptHash::of_tenant(kept, entry.tenant_id))
                .unwrap_or_default(),
        )
        .await?;
    Ok(verdict(
        &verification,
        &format!("the audit chain of {slug}"),
        verification.start > 0,
        kept.is_some(),
    ))
}

/// Why a file could not be read, in the words of `audit.export_unreadable`
/// and `audit.kept_hashes_unreadable`.
fn unreadable_file(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::NotFound => "the file was not found".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission to read the file was denied".to_owned(),
        std::io::ErrorKind::InvalidData => "the file is not UTF-8 text".to_owned(),
        kind => format!("the file could not be read: {kind}"),
    }
}

/// Checks an export without the database.
fn verify_audit_file(
    file: &std::path::Path,
    anchors: Option<&std::path::Path>,
) -> Result<Result<String, String>, DomainError> {
    let contents = std::fs::read_to_string(file)
        .map_err(|error| export_unreadable(&unreadable_file(&error)))?;
    let kept = kept_hashes(anchors)?;
    let checked = verify_export(
        &contents,
        kept.as_deref().unwrap_or_default(),
        &Sha256Digest,
    )?;
    Ok(verdict(
        &checked.verification,
        &format!("the audit export of {}", checked.slug),
        true,
        kept.is_some(),
    ))
}

/// Writes a run of a tenant's chain as NDJSON.
async fn export_audit(
    database: &Database,
    slug: &str,
    from: Option<u64>,
    to: Option<u64>,
) -> Result<String, DomainError> {
    let entry = tenant_service(database)
        .find_by_slug(slug)
        .await?
        .ok_or_else(|| {
            DomainError::not_found("tenant.not_found", "there is no tenant with this slug")
        })?;
    let export = audit_service(database)
        .export(
            &TenantContext::assume(entry.tenant_id),
            slug,
            from,
            to,
            caller(),
        )
        .await?;
    Ok(export.to_ndjson())
}

fn tenant_service(database: &Database) -> TenantService {
    TenantService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        Arc::new(SystemClock),
    )
}

fn audit_service(database: &Database) -> AuditService {
    AuditService::new(
        Arc::new(database.clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    )
}

/// Performs a minimal HTTP/1.1 GET and reports whether the status is 200.
fn probe(addr: SocketAddr, path: &str) -> Result<bool, std::io::Error> {
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut status_line = [0_u8; 12];
    stream.read_exact(&mut status_line)?;
    Ok(&status_line == b"HTTP/1.1 200")
}

/// Connects as the application role, which the commands need.
async fn connect(database_url: Option<String>) -> Result<Database, Box<dyn Error>> {
    let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
    Ok(Database::connect(&Secret::from(url), 2).await?)
}

/// Writes what a command printed, or turns its refusal into the error the
/// tool exits with.
fn print(result: Result<String, DomainError>) -> Result<(), Box<dyn Error>> {
    let output = result.map_err(|error| format!("{}: {}", error.code(), error.message()))?;
    if !output.is_empty() {
        writeln!(std::io::stdout(), "{output}")?;
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    match Cli::parse().command {
        Command::Geolocation {
            command: GeolocationCommand::Check { file, address },
        } => {
            use hodor_session::api::Geolocation as _;
            let db = hodor_adapters_geolocation::Database::open(&file)?;
            let output = match address {
                None => "database valid".to_owned(),
                Some(ip) => db.locate(ip).map_or_else(
                    || "unknown".to_owned(),
                    |place| {
                        format!("{} {}", place.country, place.region.unwrap_or_default())
                            .trim()
                            .to_owned()
                    },
                ),
            };
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::Migrate { database_url } => {
            let pool = PgPool::connect(&database_url).await?;
            hodor_adapters_postgres::migrate(&pool).await?;
            writeln!(std::io::stdout(), "migrations applied")?;
        }
        Command::Tenant {
            database_url,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let service = TenantService::new(
                Arc::new(database.clone()),
                Arc::new(PgTenantRepository),
                Arc::new(PgTenantDirectory::new(database.clone())),
                Arc::new(SystemClock),
            );
            let grants = SupportGrantService::new(
                Arc::new(database.clone()),
                Arc::new(PgSupportGrantStore),
                Arc::new(PgTenantDirectory::new(database.clone())),
                Arc::new(SystemClock),
            );
            // Reads reports and checks them; the worker alone purges and
            // signs.
            let purge = TenantPurgeService::new(PurgePorts {
                units_of_work: Arc::new(database.clone()),
                tenants: Arc::new(PgTenantRepository),
                directory: Arc::new(PgTenantDirectory::new(database.clone())),
                store: Arc::new(PgTenantPurgeStore::records_only()),
                signer: Arc::new(KeyReportSigner::checking_only(database.clone())),
                verifier: Arc::new(AwsLcVerifier),
                digest: Arc::new(Sha256Digest),
                clock: Arc::new(SystemClock),
            });
            let resolvers = match &command {
                TenantCommand::VerifyDomain { dns_resolvers, .. } => Some(dns_resolvers.as_str()),
                _ => None,
            };
            let domains = domains::service(&database, resolvers)?;
            let brand = branding::service(&database);
            let offer = match &command {
                TenantCommand::Host {
                    target,
                    port,
                    public_url,
                    mtls_public_url,
                    ..
                } => hodor_tenant::api::HostOffer::configured(
                    target,
                    *port,
                    &[public_url, mtls_public_url],
                )
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?,
                _ => hodor_tenant::api::HostOffer::none(),
            };
            let hosts = hosts::service(&database, offer);
            let senders_allowed = matches!(
                &command,
                TenantCommand::MessageSender { mail_tenant_senders, .. } if mail_tenant_senders == "on"
            );
            let messages = messages::service(&database, senders_allowed);
            let own = OwnServices {
                brand: &brand,
                hosts: &hosts,
                messages: &messages,
            };
            match run_tenant(&service, &purge, &grants, &domains, own, command).await {
                Ok(output) if output.is_empty() => {}
                Ok(output) => writeln!(std::io::stdout(), "{output}")?,
                Err(error) if error.code() == domains::NOT_VERIFIED => {
                    writeln!(std::io::stdout(), "{}", error.message())?;
                    return Err("the domain's record was not found".into());
                }
                Err(error) => {
                    return Err(format!("{}: {}", error.code(), error.message()).into());
                }
            }
        }
        Command::Admin {
            database_url,
            command:
                AdminCommand::Bootstrap {
                    tenant,
                    email,
                    token_minutes,
                },
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = bootstrap_administrator(&database, &tenant, &email, token_minutes)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::Admin {
            database_url,
            command: AdminCommand::Grant(args),
        } => {
            let database = connect(database_url).await?;
            print(built_in_role(&database, &args, true).await)?;
        }
        Command::Admin {
            database_url,
            command: AdminCommand::Revoke(args),
        } => {
            let database = connect(database_url).await?;
            print(built_in_role(&database, &args, false).await)?;
        }
        Command::Audit {
            database_url,
            command:
                AuditCommand::Verify {
                    tenant,
                    file,
                    anchors,
                },
        } => {
            let failed = |error: DomainError| format!("{}: {}", error.code(), error.message());
            let output = match (tenant, file) {
                (_, Some(file)) => {
                    verify_audit_file(&file, anchors.as_deref()).map_err(failed)??
                }
                (Some(tenant), None) => {
                    let database = connect(database_url).await?;
                    verify_audit(&database, &tenant, anchors.as_deref())
                        .await
                        .map_err(failed)??
                }
                (None, None) => return Err("--tenant or --file is required".into()),
            };
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::Audit {
            database_url,
            command: AuditCommand::Export { tenant, from, to },
        } => {
            let database = connect(database_url).await?;
            let output = export_audit(&database, &tenant, from, to)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            std::io::stdout().write_all(output.as_bytes())?;
        }
        Command::Provider {
            database_url,
            secret_keys,
            development_hosts,
            directory_hosts,
            public_url,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = run_provider(
                &database,
                secret_keys,
                &development_hosts,
                &directory_hosts,
                &public_url,
                command,
            )
            .await
            .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            if !output.is_empty() {
                writeln!(std::io::stdout(), "{output}")?;
            }
        }
        Command::Authorization {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(decisions::run_authorization(&database, command).await)?;
        }
        Command::Group {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(memberships::run_group(&database, command).await)?;
        }
        Command::User {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(users::run(&database, command).await)?;
        }
        Command::Attribute {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(attributes::run(&database, command).await)?;
        }
        Command::ServiceAccount {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(workloads::run(&database, UserKind::ServiceAccount, command).await)?;
        }
        Command::Agent {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(workloads::run(&database, UserKind::Agent, command).await)?;
        }
        Command::Organization {
            database_url,
            public_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(memberships::run_organization(&database, &public_url, command).await)?;
        }
        Command::Application {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(applications::run_application(&database, command).await)?;
        }
        Command::Client {
            database_url,
            development_hosts,
            command,
        } => {
            let database = connect(database_url).await?;
            print(applications::run_client(&database, command, &development_hosts).await)?;
        }
        Command::ClientRegistration {
            database_url,
            development_hosts,
            command,
        } => {
            let database = connect(database_url).await?;
            print(registration::run(&database, command, &development_hosts).await)?;
        }
        Command::AssertionIssuer {
            database_url,
            public_url,
            development_hosts,
            command,
        } => {
            let database = connect(database_url).await?;
            print(
                assertion_issuers::run(&database, command, &public_url, &development_hosts).await,
            )?;
        }
        Command::ClientCertificateAuthority {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(client_certificate_authorities::run(&database, command).await)?;
        }
        Command::ResourceServer {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            let failed = |error: DomainError| format!("{}: {}", error.code(), error.message());
            let output = applications::run_resource_server(&database, command)
                .await
                .map_err(failed)??;
            print(Ok(output))?;
        }
        Command::Mesh {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(mesh::run(&database, command).await)?;
        }
        Command::Webhook {
            database_url,
            secret_keys,
            development_hosts,
            command,
        } => {
            let database = connect(database_url).await?;
            print(
                webhooks::run(
                    &database,
                    webhooks::Installation {
                        secret_keys,
                        development_hosts: &development_hosts,
                    },
                    command,
                )
                .await,
            )?;
        }
        Command::Flow {
            database_url,
            secret_keys,
            public_url,
            command,
        } => {
            let public_url = public_url.ok_or("HODOR_PUBLIC_URL or --public-url is required")?;
            let database = connect(database_url).await?;
            let installation = flows::Installation {
                secret_keys,
                public_url: &public_url,
            };
            print(flows::run(&database, &installation, command).await)?;
        }
        Command::Routing {
            database_url,
            command,
        } => {
            let database = connect(database_url).await?;
            print(routing::run(&database, command).await)?;
        }
        Command::TrustDomain {
            database_url,
            development_hosts,
            command,
        } => {
            let database = connect(database_url).await?;
            print(trust_domains::run(&database, &development_hosts, command).await)?;
        }
        Command::Hotp {
            database_url,
            secret_keys,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = run_hotp(&database, secret_keys, command)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::Totp {
            database_url,
            secret_keys,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = run_totp(&database, secret_keys, command)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::Keys {
            database_url,
            secret_keys,
            key_overlap_hours,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = run_keys(&database, secret_keys, key_overlap_hours, command)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            if !output.is_empty() {
                writeln!(std::io::stdout(), "{output}")?;
            }
        }
        Command::Authority {
            database_url,
            secret_keys,
            certificate_authority,
            command,
        } => {
            let database = connect(database_url).await?;
            let printed = authority::run(
                &database,
                authority::Installation {
                    secret_keys,
                    setting: certificate_authority,
                },
                command,
            )
            .await
            .map_err(|error| match error.detail() {
                Some(detail) if !detail.is_empty() => {
                    format!("{}: {}\n{detail}", error.code(), error.message())
                }
                _ => format!("{}: {}", error.code(), error.message()),
            })?;
            if let Some(note) = printed.note {
                writeln!(std::io::stderr(), "{note}")?;
            }
            if !printed.output.is_empty() {
                writeln!(std::io::stdout(), "{}", printed.output)?;
            }
        }
        Command::RecoveryCodes {
            database_url,
            command,
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let output = run_recovery_codes(&database, command)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            writeln!(std::io::stdout(), "{output}")?;
        }
        Command::PolicyAgent {
            database_url,
            command,
        } => {
            let output = run_policy_agent(database_url, command)
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            if !output.is_empty() {
                writeln!(std::io::stdout(), "{output}")?;
            }
        }
        Command::Policy {
            database_url,
            command,
        } => {
            let output = policies::run_policy(database_url, command)
                .await
                .map_err(|error| match error.detail() {
                    Some(detail) if !detail.is_empty() => {
                        format!("{}: {}\n{detail}", error.code(), error.message())
                    }
                    _ => format!("{}: {}", error.code(), error.message()),
                })?;
            if !output.is_empty() {
                writeln!(std::io::stdout(), "{output}")?;
            }
        }
        Command::Secrets {
            command: SecretsCommand::GenerateKey,
        } => {
            let key = SecretKeys::generate(&OsRandom);
            writeln!(std::io::stdout(), "{}", key.expose())?;
        }
        Command::Secrets {
            command:
                SecretsCommand::Reseal {
                    database_url,
                    secret_keys,
                    tenant,
                },
        } => {
            let url = database_url.ok_or("HODOR_DATABASE_URL or --database-url is required")?;
            let database = Database::connect(&Secret::from(url), 2).await?;
            let (output, complete) = run_reseal(&database, secret_keys, tenant.as_deref())
                .await
                .map_err(|error| format!("{}: {}", error.code(), error.message()))?;
            writeln!(std::io::stdout(), "{output}")?;
            if !complete {
                return Err("some secrets did not open and were left as they were".into());
            }
        }
        Command::Probe { addr, path } => {
            if !probe(addr, &path)? {
                return Err(format!("{addr}{path} did not answer 200").into());
            }
        }
    }
    Ok(())
}

/// The key provider of the keys context: the local one, wrapping keys
/// under `root`, and OpenBao when `HODOR_OPENBAO_ADDRESS` is set, reached
/// through a client that calls its address alone. New signing keys are
/// made where `HODOR_KEY_PROVIDER` says, and every version is used by the
/// provider that made it (`docs/operations/keys-in-openbao.md`).
fn key_provider(root: Arc<SecretKeys>) -> Result<Arc<dyn KeyProvider>, DomainError> {
    Ok(Arc::new(key_providers(root)?))
}

/// Every key provider, as [`key_provider`] has them, with the one that
/// makes the keys of certificate authorities.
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
