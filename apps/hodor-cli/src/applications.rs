//! The commands for applications, clients and resource servers.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The command-line
//! tool". The values are given as the administration interface takes
//! them and checked by the OAuth context, so that a value refused there
//! is refused here with the same code.

use crate::lists::{ListOptions, every};
use crate::{caller, existing};
use clap::Subcommand;
use hodor_adapters_crypto::{OsRandom, Sha256Digest};
use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
use hodor_adapters_postgres::{
    Database, PgApplicationStore, PgAuthorizationDetailsTypeStore, PgClaimMapperStore,
    PgClientRegistrationStore, PgClientStore, PgResourceServerStore, PgTenantDirectory,
    PgTenantRepository,
};
use hodor_identity::api::UserKind;
use hodor_kernel::{DomainError, ErrorKind, SystemClock, TenantContext, UserId};
use hodor_oauth::api::{
    APPLICATIONS, Application, ApplicationId, ApplicationPorts, ApplicationService,
    ApplicationSettings, AuthenticationMethod, BackchannelDeliveryMode,
    BackchannelSigningAlgorithm, BrowserAccessTokens, CLIENTS, CertificateSubject, ClaimMapper,
    ClaimMapperId, ClaimMapperPorts, ClaimMapperService, ClaimMapperSettings, ClaimSource,
    ClaimTarget, Client, ClientId, ClientSettings, ClientType, CreateClient, CreateResourceServer,
    EncryptionChoice, ExchangeRule, GrantType, IdTokenAlgorithm, LinkerdIdentity,
    RequestObjectAlgorithm, ResourceServerSettings, ResponseType, RotateSecret, ScopeDefinition,
    SecurityProfile, SpiffeId, Status, SubjectType,
};
use hodor_tenant::api::TenantService;
use std::fmt::Write as _;
use std::sync::Arc;
use time::Duration;
use time::format_description::well_known::Rfc3339;

#[derive(Subcommand)]
pub(crate) enum ApplicationCommand {
    /// Register an application, enabled.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// Its name, shown to people.
        #[arg(long)]
        name: String,
        /// Whether it belongs to whoever runs the tenant. A person is not
        /// asked for consent for a first-party application.
        #[arg(long)]
        first_party: bool,
    },
    /// List the tenant's applications that the options read.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        #[command(flatten)]
        list: ListOptions,
    },
    /// Stop an application's clients from getting tokens.
    Disable {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The application's identifier.
        #[arg(long)]
        id: String,
    },
    /// Let an application's clients get tokens again.
    Enable {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The application's identifier.
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
#[allow(
    clippy::large_enum_variant,
    reason = "a command is read once from the command line; its size does not matter"
)]
pub(crate) enum ClientCommand {
    /// Create a client of an application, enabled. A client with a secret
    /// method gets its first secret, printed once.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The application's identifier.
        #[arg(long)]
        application: String,
        /// Its name, for administrators.
        #[arg(long)]
        name: String,
        /// `confidential` or `public`. Never changes.
        #[arg(long = "type")]
        client_type: String,
        /// A grant it may use; given once per grant: `authorization_code`,
        /// `refresh_token`, `client_credentials`,
        /// `urn:ietf:params:oauth:grant-type:token-exchange`,
        /// `urn:openid:params:grant-type:ciba` or
        /// `urn:ietf:params:oauth:grant-type:device_code`.
        #[arg(long = "grant", required = true)]
        grants: Vec<String>,
        /// A response type the authorization endpoint may answer it with:
        /// `code`, `id_token`, `code id_token` or `none`, and with
        /// `--browser-access-tokens` `token`, `id_token token`,
        /// `code token` or `code id_token token`; given once per type.
        /// `code` alone unless given, for a client with
        /// `authorization_code`.
        #[arg(long = "response-type")]
        response_types: Vec<String>,
        /// A redirect address, compared by exact equality; given once per
        /// address.
        #[arg(long = "redirect-uri")]
        redirect_uris: Vec<String>,
        /// Where logout may send a person back to, compared by exact
        /// equality; given once per address.
        #[arg(long = "post-logout-redirect-uri")]
        post_logout_redirect_uris: Vec<String>,
        /// A scope it may ask for; given once per scope.
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// A type of authorization details of the tenant it may ask for;
        /// given once per type.
        #[arg(long = "authorization-details-type")]
        authorization_details_types: Vec<String>,
        /// How it proves who it is; `client_secret_basic` for a
        /// confidential client and `none` for a public one unless given.
        #[arg(long)]
        method: Option<String>,
        /// How many days its first secret lives.
        #[arg(long, default_value_t = 365)]
        secret_days: u32,
        /// Let a confidential client redeem a code without PKCE. Every
        /// client uses PKCE unless this is given; a public client always
        /// does.
        #[arg(long)]
        without_pkce: bool,
        /// How its ID tokens are signed: `ES256` unless given, or `RS256`,
        /// `PS256` or `EdDSA`.
        #[arg(long)]
        id_token_algorithm: Option<String>,
        /// How its UserInfo answers are signed: `ES256`, `RS256`, `PS256`
        /// or `EdDSA`. Answered in JSON, unsigned, unless given.
        #[arg(long)]
        userinfo_signed_response_alg: Option<String>,
        /// How the authorization endpoint's signed answers to it, in the
        /// modes of JWT Secured Authorization Response Mode, are signed:
        /// `ES256` unless given, or `RS256`, `PS256` or `EdDSA`.
        #[arg(long)]
        authorization_signed_response_alg: Option<String>,
        /// How its introspection answers are signed when it asks for them
        /// signed: `ES256` unless given, or `RS256`, `PS256` or `EdDSA`.
        #[arg(long)]
        introspection_signed_response_alg: Option<String>,
        /// How it signs its request objects: `ES256`, `RS256` or `PS256`,
        /// which accepts only that one, or `none`, which accepts only
        /// unsigned objects. Any of the three unless given.
        #[arg(long)]
        request_object_signing_alg: Option<String>,
        /// Has every request of it pushed to the pushed authorization
        /// request endpoint first, and refuses any other.
        #[arg(long)]
        require_pushed_authorization_requests: bool,
        /// An address where it keeps request objects; a `request_uri` is
        /// fetched only when it starts with one. Given once per address,
        /// and checked as the server checks it: the name must lead to
        /// public addresses only.
        #[arg(long = "request-uri")]
        request_uris: Vec<String>,
        /// Where its logout tokens are sent when a session it signed a
        /// person in with ends. Checked as the server checks it: the name
        /// must lead to public addresses only.
        #[arg(long)]
        backchannel_logout_uri: Option<String>,
        /// Record that it needs `sid` in its logout tokens; only with a
        /// back-channel logout address.
        #[arg(long)]
        backchannel_logout_session_required: bool,
        /// The address Hodor's signed-out page loads in a hidden frame
        /// when a session the client signed a person in with ends in the
        /// person's browser; on the scheme, host and port of one of its
        /// redirect addresses. Hodor never calls it.
        #[arg(long)]
        frontchannel_logout_uri: Option<String>,
        /// Record that it needs `iss` and `sid` in the address of its
        /// frame; only with a front-channel logout address.
        #[arg(long)]
        frontchannel_logout_session_required: bool,
        /// An origin a program running in a browser calls the token
        /// endpoint, the revocation endpoint and UserInfo from: a scheme, a
        /// host and a port, such as `https://app.example.com`, with no
        /// path. Given once per origin, at most 10.
        #[arg(long = "allowed-origin")]
        allowed_origins: Vec<String>,
        /// How it knows a person: `public` unless given, or `pairwise`, by
        /// an identifier of its sector alone.
        #[arg(long)]
        subject_type: Option<String>,
        /// For a pairwise client: the address whose host is its sector,
        /// which must answer a JSON array of every redirect address.
        /// Fetched now, as the server fetches it.
        #[arg(long)]
        sector_identifier_uri: Option<String>,
        /// For a confidential client: the address where it publishes its
        /// keys itself, in place of keys added one by one. Checked as the
        /// server checks it, and not fetched now.
        #[arg(long)]
        jwks_uri: Option<String>,
        /// Has its ID tokens encrypted to a key at its `--jwks-uri` with
        /// `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW` or
        /// `ECDH-ES+A256KW`.
        #[arg(long)]
        id_token_encrypted_response_alg: Option<String>,
        /// The content encryption of its ID tokens: `A128CBC-HS256` unless
        /// given, `A256CBC-HS512`, `A128GCM` or `A256GCM`.
        #[arg(long)]
        id_token_encrypted_response_enc: Option<String>,
        /// Has its UserInfo answers encrypted, as
        /// `--id-token-encrypted-response-alg` does its ID tokens.
        #[arg(long)]
        userinfo_encrypted_response_alg: Option<String>,
        /// The content encryption of its UserInfo answers.
        #[arg(long)]
        userinfo_encrypted_response_enc: Option<String>,
        /// Has the authorization endpoint's signed answers (JARM) encrypted,
        /// as `--id-token-encrypted-response-alg` does its ID tokens.
        #[arg(long)]
        authorization_encrypted_response_alg: Option<String>,
        /// The content encryption of its signed authorization answers.
        #[arg(long)]
        authorization_encrypted_response_enc: Option<String>,
        /// Has its signed introspection answers (RFC 9701) encrypted, as
        /// `--id-token-encrypted-response-alg` does its ID tokens.
        #[arg(long)]
        introspection_encrypted_response_alg: Option<String>,
        /// The content encryption of its signed introspection answers.
        #[arg(long)]
        introspection_encrypted_response_enc: Option<String>,
        /// How it encrypts its request objects to the tenant: `RSA-OAEP-256`
        /// or `ECDH-ES`; its objects are then refused unless so encrypted.
        #[arg(long)]
        request_object_encryption_alg: Option<String>,
        /// The content encryption of its request objects.
        #[arg(long)]
        request_object_encryption_enc: Option<String>,
        /// The service account or agent it acts as; only with the
        /// `client_credentials` grant alone.
        #[arg(long)]
        principal: Option<UserId>,
        /// An exchange rule of an agent's client, written
        /// `<subject audience>=><audience>`; given once for each.
        #[arg(long = "exchange-rule")]
        exchange_rules: Vec<String>,
        /// The one SPIFFE identifier of a service account's client, such as
        /// `spiffe://cluster.local/ns/payroll/sa/export`: required with the
        /// methods `spiffe_jwt` and `spiffe_x509`, allowed with
        /// `tls_client_auth`.
        #[arg(long)]
        spiffe_id: Option<String>,
        /// The one Linkerd identity of a service account's client:
        /// required with the method `linkerd_identity`, allowed with
        /// `tls_client_auth`.
        #[arg(long)]
        linkerd_identity: Option<String>,
        /// The distinguished name the certificate of a client using
        /// `tls_client_auth` that is not a workload's must have, as RFC 4514
        /// writes it; one of the five `--tls-client-auth-…` at most.
        #[arg(long)]
        tls_client_auth_subject_dn: Option<String>,
        /// A DNS name its certificate must hold.
        #[arg(long)]
        tls_client_auth_san_dns: Option<String>,
        /// A URI its certificate must hold.
        #[arg(long)]
        tls_client_auth_san_uri: Option<String>,
        /// An IP address its certificate must hold.
        #[arg(long)]
        tls_client_auth_san_ip: Option<String>,
        /// An email address its certificate must hold.
        #[arg(long)]
        tls_client_auth_san_email: Option<String>,
        /// Bind every access token of the client to the certificate its
        /// request comes with, and a public client's refresh tokens too:
        /// `tls_client_certificate_bound_access_tokens` of RFC 8705.
        #[arg(long)]
        bound_tokens: bool,
        /// Require a DPoP proof with every token request of the client, so
        /// that its access tokens are always bound to the proof's key:
        /// `dpop_bound_access_tokens` of RFC 9449.
        #[arg(long)]
        dpop_bound_tokens: bool,
        /// For a client with the grant `urn:openid:params:grant-type:ciba`:
        /// the algorithm every one of its backchannel authentication
        /// requests is signed with, `ES256`, `RS256` or `PS256`.
        #[arg(long)]
        backchannel_signing_alg: Option<String>,
        /// For a client with the grant `urn:openid:params:grant-type:ciba`:
        /// how it gets its tokens, `poll` unless given, `ping` or `push`.
        #[arg(long)]
        backchannel_delivery_mode: Option<String>,
        /// Where a client of the `ping` or `push` mode is notified: an
        /// HTTPS address, checked by the same guarded client as a
        /// back-channel logout address.
        #[arg(long)]
        backchannel_notification_endpoint: Option<String>,
        /// Hold it to a security profile, whose rules it must keep when it
        /// is saved and at every request: `fapi2_security`, the FAPI 2.0
        /// Security Profile, `fapi2_message_signing`, FAPI 2.0 Message
        /// Signing, `fapi1_advanced`, FAPI 1.0 Advanced, or `fapi_ciba`,
        /// FAPI-CIBA. Refused while the tenant's registration is on and
        /// allows `open`.
        #[arg(long)]
        security_profile: Option<String>,
        /// Mark it for access tokens through the browser, which the
        /// response types that return one need; recorded as set by Hodor
        /// and shown on the tenant's security posture.
        #[arg(long)]
        browser_access_tokens: bool,
        /// A scope the access token through the browser may carry beyond
        /// those of OpenID Connect; given once per scope, only with
        /// `--browser-access-tokens`.
        #[arg(
            long = "browser-access-token-scope",
            requires = "browser_access_tokens"
        )]
        browser_access_token_scopes: Vec<String>,
    },
    /// List an application's clients that the options read.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The application's identifier.
        #[arg(long)]
        application: String,
        #[command(flatten)]
        list: ListOptions,
    },
    /// Give a client a new secret, printed once.
    RotateSecret {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        id: String,
        /// How many days the new secret lives.
        #[arg(long, default_value_t = 365)]
        lifetime_days: u32,
        /// How many more days the newest previous secret works; 0 ends it
        /// at once.
        #[arg(long, default_value_t = 7)]
        keep_previous_days: u32,
    },
    /// Stop a client from getting tokens.
    Disable {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        id: String,
    },
    /// Let a client get tokens again.
    Enable {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        id: String,
    },
    /// Manage the claim mappers of a client.
    #[command(subcommand)]
    Mapper(MapperCommand),
}

#[derive(Subcommand)]
pub(crate) enum MapperCommand {
    /// Add a claim mapper to a client.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        client: String,
        /// The name of the claim.
        #[arg(long)]
        claim: String,
        /// A token it writes into: `id_token`, `access_token` or
        /// `userinfo`; given once per target.
        #[arg(long = "target", required = true)]
        targets: Vec<String>,
        /// Where the value comes from: `attribute`, `groups`,
        /// `group_member`, `organization`, `constant` or
        /// `custom_attribute`.
        #[arg(long)]
        source: String,
        /// The attribute of an `attribute`, `organization` or
        /// `custom_attribute` source.
        #[arg(long)]
        attribute: Option<String>,
        /// The group of a `group_member` source.
        #[arg(long)]
        group: Option<String>,
        /// The value of a `constant` source, written as JSON.
        #[arg(long)]
        value: Option<String>,
        /// The scope a token must hold for the claim to be added.
        #[arg(long)]
        scope: Option<String>,
    },
    /// List a client's claim mappers, by claim name.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        client: String,
    },
    /// Delete a claim mapper.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The `client_id`.
        #[arg(long)]
        client: String,
        /// The mapper's identifier.
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ResourceServerCommand {
    /// Register the resource server of an application.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The application's identifier.
        #[arg(long)]
        application: String,
        /// The audience of its tokens. Never changes.
        #[arg(long)]
        audience: String,
        /// Its name, for administrators and the consent page.
        #[arg(long)]
        name: String,
        /// A scope it defines, as `name=description`; given once per scope.
        #[arg(long = "scope")]
        scopes: Vec<String>,
    },
    /// List the tenant's resource servers.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// List the types of authorization details of a resource server.
    DetailsTypes {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The resource server's identifier.
        #[arg(long)]
        resource_server: String,
    },
    /// Register a type of authorization details on a resource server.
    AddDetailsType {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The resource server's identifier.
        #[arg(long)]
        resource_server: String,
        /// What a detail's `type` holds. Never changes.
        #[arg(long = "type")]
        type_name: String,
        #[command(flatten)]
        settings: crate::details_types::TypeOptions,
    },
    /// Replace the schema and the display of a type of authorization
    /// details.
    ChangeDetailsType {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The type's identifier.
        #[arg(long)]
        id: String,
        #[command(flatten)]
        settings: crate::details_types::TypeOptions,
    },
    /// Remove a type of authorization details, and remove it from every
    /// client's allowed types.
    RemoveDetailsType {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The type's identifier.
        #[arg(long)]
        id: String,
    },
    /// Check a sample detail against a type of authorization details, as
    /// a request would. Changes nothing; exits with 1 on a failure.
    CheckDetailsType {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The type's identifier.
        #[arg(long)]
        id: String,
        /// A file of JSON holding one detail.
        #[arg(long)]
        detail: String,
    },
}

/// More days than any lifetime the OAuth context accepts, so that a large
/// number is refused by its rule instead of overflowing.
const MOST_DAYS: u32 = 100_000;

fn days(given: u32) -> Duration {
    Duration::days(i64::from(given.min(MOST_DAYS)))
}

fn written(moment: time::OffsetDateTime) -> String {
    moment.format(&Rfc3339).unwrap_or_default()
}

pub(crate) fn application_id(value: &str) -> Result<ApplicationId, DomainError> {
    value.parse().map_err(|_| {
        DomainError::not_found(
            "oauth.application_not_found",
            "there is no such application",
        )
    })
}

fn client_id(value: &str) -> Result<ClientId, DomainError> {
    value
        .parse()
        .map_err(|_| DomainError::not_found("oauth.client_not_found", "there is no such client"))
}

/// The tenant a command names, and the use cases to run it with.
pub(crate) async fn open(
    database: &Database,
    slug: &str,
) -> Result<(TenantContext, ApplicationService), DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let entry = existing(&tenants, slug).await?;
    let service = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock,
    })
    // A client is not held to a security profile while the tenant allows
    // open registration.
    .with_registration_settings(Arc::new(PgClientRegistrationStore))
    .with_authorization_details_types(Arc::new(PgAuthorizationDetailsTypeStore));
    // The command-line tool is one of the places allowed to establish a
    // tenant context: the operator names the tenant.
    Ok((TenantContext::assume(entry.tenant_id), service))
}

fn application_line(application: &Application) -> String {
    let state = application.snapshot();
    format!(
        "{} {} {} {}",
        state.id,
        state.status.as_str(),
        if state.settings.first_party {
            "first-party"
        } else {
            "third-party"
        },
        state.settings.name,
    )
}

fn client_line(client: &Client) -> String {
    let state = client.snapshot();
    format!(
        "{} {} {} {} {}",
        state.id,
        state.status.as_str(),
        state.client_type.as_str(),
        state.settings.authentication_method.as_str(),
        state.settings.name,
    )
}

/// Runs an application command.
pub(crate) async fn run_application(
    database: &Database,
    command: ApplicationCommand,
) -> Result<String, DomainError> {
    match command {
        ApplicationCommand::Add {
            tenant,
            name,
            first_party,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            let application = service
                .create_application(&tenant, ApplicationSettings { name, first_party }, caller())
                .await?;
            Ok(format!(
                "application {} {}",
                application.id(),
                application.name()
            ))
        }
        ApplicationCommand::List { tenant, list } => {
            let (tenant, service) = open(database, &tenant).await?;
            let applications = every(list.query(&APPLICATIONS)?, |query| {
                let (service, tenant) = (&service, &tenant);
                async move { service.find_applications(tenant, &query).await }
            })
            .await?;
            Ok(applications
                .iter()
                .map(application_line)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        ApplicationCommand::Disable { tenant, id } => {
            set_application(database, &tenant, &id, Status::Disabled).await
        }
        ApplicationCommand::Enable { tenant, id } => {
            set_application(database, &tenant, &id, Status::Enabled).await
        }
    }
}

async fn set_application(
    database: &Database,
    slug: &str,
    id: &str,
    status: Status,
) -> Result<String, DomainError> {
    let (tenant, service) = open(database, slug).await?;
    let application = service
        .set_application_status(&tenant, application_id(id)?, status, caller())
        .await?;
    Ok(format!(
        "application {} {}",
        application.id(),
        application.snapshot().status.as_str()
    ))
}

/// An exchange rule written `<subject audience>=><audience>`.
fn exchange_rule(written: &str) -> Result<ExchangeRule, DomainError> {
    let (subject_audience, audience) = written.split_once("=>").ok_or_else(|| {
        DomainError::invalid(
            "oauth.client_exchange_rules_invalid",
            "an exchange rule is written `<subject audience>=><audience>`",
        )
    })?;
    Ok(ExchangeRule {
        subject_audience: subject_audience.trim().to_owned(),
        audience: audience.trim().to_owned(),
    })
}

fn client_type(value: &str) -> Result<ClientType, DomainError> {
    match value {
        "confidential" => Ok(ClientType::Confidential),
        "public" => Ok(ClientType::Public),
        _ => Err(DomainError::invalid(
            "oauth.client_type_invalid",
            "a client is `confidential` or `public`",
        )),
    }
}

/// Runs a client command.
pub(crate) async fn run_client(
    database: &Database,
    command: ClientCommand,
    development_hosts: &[String],
) -> Result<String, DomainError> {
    match command {
        ClientCommand::Add {
            tenant,
            application,
            name,
            client_type: kind,
            grants,
            response_types,
            redirect_uris,
            post_logout_redirect_uris,
            scopes,
            authorization_details_types,
            method,
            secret_days,
            without_pkce,
            id_token_algorithm,
            userinfo_signed_response_alg,
            authorization_signed_response_alg,
            introspection_signed_response_alg,
            request_object_signing_alg,
            require_pushed_authorization_requests,
            request_uris,
            backchannel_logout_uri,
            backchannel_logout_session_required,
            frontchannel_logout_uri,
            frontchannel_logout_session_required,
            allowed_origins,
            subject_type,
            sector_identifier_uri,
            jwks_uri,
            id_token_encrypted_response_alg,
            id_token_encrypted_response_enc,
            userinfo_encrypted_response_alg,
            userinfo_encrypted_response_enc,
            authorization_encrypted_response_alg,
            authorization_encrypted_response_enc,
            introspection_encrypted_response_alg,
            introspection_encrypted_response_enc,
            request_object_encryption_alg,
            request_object_encryption_enc,
            principal,
            exchange_rules,
            spiffe_id,
            linkerd_identity,
            tls_client_auth_subject_dn,
            tls_client_auth_san_dns,
            tls_client_auth_san_uri,
            tls_client_auth_san_ip,
            tls_client_auth_san_email,
            bound_tokens,
            dpop_bound_tokens,
            backchannel_signing_alg,
            backchannel_delivery_mode,
            backchannel_notification_endpoint,
            security_profile,
            browser_access_tokens,
            browser_access_token_scopes,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            // The addresses are checked, and a sector identifier address
            // fetched, by the guarded outbound client, with the
            // development exception the server has.
            let guarded = || {
                GuardedHttpClient::new(OutboundPolicy {
                    development_hosts: development_hosts
                        .iter()
                        .map(|host| host.trim().to_owned())
                        .filter(|host| !host.is_empty())
                        .collect(),
                    ..OutboundPolicy::default()
                })
            };
            let service = service
                .with_destinations(Arc::new(guarded()?))
                .with_sector_documents(Arc::new(guarded()?));
            let kind = client_type(&kind)?;
            let grants = grants
                .iter()
                .map(|grant| GrantType::parse(grant))
                .collect::<Result<Vec<_>, _>>()?;
            let mut settings = ClientSettings::new(&name, kind, grants, redirect_uris);
            if !response_types.is_empty() {
                settings.response_types = response_types
                    .iter()
                    .map(|kind| ResponseType::parse(kind))
                    .collect::<Result<_, _>>()?;
            }
            if let Some(method) = method {
                settings.authentication_method = AuthenticationMethod::parse(&method)?;
            }
            settings.post_logout_redirect_uris = post_logout_redirect_uris;
            settings.allowed_scopes = scopes;
            settings.authorization_details_types = authorization_details_types;
            settings.require_pkce = !without_pkce;
            settings.require_pushed_requests = require_pushed_authorization_requests;
            settings.request_uris = request_uris;
            if let Some(algorithm) = id_token_algorithm {
                settings.id_token_algorithm = IdTokenAlgorithm::parse(&algorithm)?;
            }
            if let Some(algorithm) = userinfo_signed_response_alg {
                settings.userinfo_algorithm =
                    Some(IdTokenAlgorithm::parse_for_userinfo(&algorithm)?);
            }
            if let Some(algorithm) = authorization_signed_response_alg {
                settings.authorization_algorithm =
                    IdTokenAlgorithm::parse_for_authorization(&algorithm)?;
            }
            if let Some(algorithm) = introspection_signed_response_alg {
                settings.introspection_algorithm =
                    IdTokenAlgorithm::parse_for_introspection(&algorithm)?;
            }
            if let Some(algorithm) = request_object_signing_alg {
                settings.request_object_algorithm =
                    Some(RequestObjectAlgorithm::parse(&algorithm)?);
            }
            settings.exchange_rules = exchange_rules
                .iter()
                .map(|rule| exchange_rule(rule))
                .collect::<Result<_, _>>()?;
            settings.backchannel_logout_uri = backchannel_logout_uri;
            settings.backchannel_logout_session_required = backchannel_logout_session_required;
            settings.frontchannel_logout_uri = frontchannel_logout_uri;
            settings.frontchannel_logout_session_required = frontchannel_logout_session_required;
            settings.allowed_origins = allowed_origins;
            if let Some(subject_type) = subject_type {
                settings.subject_type = SubjectType::parse(&subject_type)?;
            }
            settings.sector_identifier_uri = sector_identifier_uri;
            settings.jwks_uri = jwks_uri;
            settings.id_token_encryption = EncryptionChoice::parse(
                "id_token_encrypted_response",
                id_token_encrypted_response_alg.as_deref(),
                id_token_encrypted_response_enc.as_deref(),
            )?;
            settings.userinfo_encryption = EncryptionChoice::parse(
                "userinfo_encrypted_response",
                userinfo_encrypted_response_alg.as_deref(),
                userinfo_encrypted_response_enc.as_deref(),
            )?;
            settings.authorization_encryption = EncryptionChoice::parse(
                "authorization_encrypted_response",
                authorization_encrypted_response_alg.as_deref(),
                authorization_encrypted_response_enc.as_deref(),
            )?;
            settings.introspection_encryption = EncryptionChoice::parse(
                "introspection_encrypted_response",
                introspection_encrypted_response_alg.as_deref(),
                introspection_encrypted_response_enc.as_deref(),
            )?;
            settings.request_object_encryption = EncryptionChoice::parse(
                "request_object_encryption",
                request_object_encryption_alg.as_deref(),
                request_object_encryption_enc.as_deref(),
            )?;
            settings.spiffe_id = spiffe_id.as_deref().map(SpiffeId::parse).transpose()?;
            settings.linkerd_identity = linkerd_identity
                .as_deref()
                .map(LinkerdIdentity::parse)
                .transpose()?;
            settings.certificate_subject = CertificateSubject::from_members([
                tls_client_auth_subject_dn.as_deref(),
                tls_client_auth_san_dns.as_deref(),
                tls_client_auth_san_uri.as_deref(),
                tls_client_auth_san_ip.as_deref(),
                tls_client_auth_san_email.as_deref(),
            ])?;
            settings.certificate_bound_access_tokens = bound_tokens;
            settings.dpop_bound_access_tokens = dpop_bound_tokens;
            settings.backchannel_signing_algorithm = backchannel_signing_alg
                .as_deref()
                .map(BackchannelSigningAlgorithm::parse)
                .transpose()?;
            if let Some(mode) = backchannel_delivery_mode.as_deref() {
                settings.backchannel_delivery_mode = Some(BackchannelDeliveryMode::parse(mode)?);
            }
            settings.backchannel_notification_endpoint = backchannel_notification_endpoint;
            settings.security_profile = security_profile
                .as_deref()
                .map(SecurityProfile::parse)
                .transpose()?;
            settings.browser_access_tokens = browser_access_tokens
                .then(|| BrowserAccessTokens::asked(browser_access_token_scopes));
            if let Some(principal) = principal {
                // Only an agent acts on a person's behalf, and only a
                // service account proves who it is with its identity.
                let kind = if settings.grant_types.contains(&GrantType::TokenExchange) {
                    Some(UserKind::Agent)
                } else if settings.authentication_method.uses_workload_identity() {
                    Some(UserKind::ServiceAccount)
                } else {
                    None
                };
                settings.principal =
                    Some(crate::workloads::principal_of(database, &tenant, principal, kind).await?);
            }
            let (client, secret) = service
                .create_client(
                    &tenant,
                    CreateClient {
                        application_id: application_id(&application)?,
                        client_type: kind,
                        settings,
                        secret_lifetime: Some(days(secret_days)),
                    },
                    caller(),
                )
                .await?;
            let mut output = format!("client {}", client.id());
            if let Some(secret) = secret {
                let expires = client
                    .snapshot()
                    .secrets
                    .iter()
                    .map(|kept| kept.expires_at)
                    .max();
                let _ = write!(output, "\nsecret {}", secret.expose());
                if let Some(expires) = expires {
                    let _ = write!(output, "\nexpires {}", written(expires));
                }
            }
            Ok(output)
        }
        ClientCommand::List {
            tenant,
            application,
            list,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            let application = application_id(&application)?;
            let clients = every(list.query(&CLIENTS)?, |query| {
                let (service, tenant) = (&service, &tenant);
                async move { service.find_clients(tenant, application, &query).await }
            })
            .await?;
            Ok(clients
                .iter()
                .map(client_line)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        ClientCommand::RotateSecret {
            tenant,
            id,
            lifetime_days,
            keep_previous_days,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            let id = client_id(&id)?;
            let secret = service
                .rotate_client_secret(
                    &tenant,
                    id,
                    RotateSecret {
                        lifetime: days(lifetime_days),
                        keep_previous_for: days(keep_previous_days),
                    },
                    caller(),
                )
                .await?;
            let client = service.client(&tenant, id).await?;
            let newest = client
                .snapshot()
                .secrets
                .iter()
                .max_by_key(|kept| kept.created_at)
                .map(|kept| written(kept.expires_at))
                .unwrap_or_default();
            Ok(format!("secret {}\nexpires {newest}", secret.expose()))
        }
        ClientCommand::Disable { tenant, id } => {
            set_client(database, &tenant, &id, Status::Disabled).await
        }
        ClientCommand::Enable { tenant, id } => {
            set_client(database, &tenant, &id, Status::Enabled).await
        }
        ClientCommand::Mapper(command) => run_mapper(database, command).await,
    }
}

fn mapper_service(database: &Database) -> ClaimMapperService {
    ClaimMapperService::new(ClaimMapperPorts {
        units_of_work: Arc::new(database.clone()),
        clients: Arc::new(PgClientStore),
        mappers: Arc::new(PgClaimMapperStore),
        clock: Arc::new(SystemClock),
    })
}

fn source_invalid() -> DomainError {
    DomainError::invalid(
        "oauth.claim_mapper_source_invalid",
        "a constant is written as JSON",
    )
}

/// The source the options of `mapper add` give, written as the
/// administration interface takes it.
fn source_of(
    kind: &str,
    attribute: Option<String>,
    group: Option<String>,
    value: Option<String>,
) -> Result<ClaimSource, DomainError> {
    let mut written = serde_json::Map::new();
    written.insert("kind".to_owned(), serde_json::json!(kind));
    if let Some(attribute) = attribute {
        written.insert("attribute".to_owned(), serde_json::json!(attribute));
    }
    if let Some(group) = group {
        written.insert("group_id".to_owned(), serde_json::json!(group));
    }
    if let Some(value) = value {
        let value: serde_json::Value =
            serde_json::from_str(&value).map_err(|_| source_invalid())?;
        written.insert("value".to_owned(), value);
    }
    ClaimSource::from_json(&serde_json::Value::Object(written))
}

fn source_line(source: &ClaimSource) -> String {
    let written = source.to_json();
    match source {
        ClaimSource::Attribute(_)
        | ClaimSource::Organization(_)
        | ClaimSource::CustomAttribute(_) => format!(
            "{}:{}",
            source.kind(),
            written["attribute"].as_str().unwrap_or_default()
        ),
        ClaimSource::GroupMember(group) => format!("{}:{group}", source.kind()),
        ClaimSource::Groups | ClaimSource::Constant(_) => source.kind().to_owned(),
    }
}

fn mapper_line(mapper: &ClaimMapper) -> String {
    let settings = mapper.settings();
    let targets: Vec<&str> = settings
        .targets
        .iter()
        .map(|target| target.as_str())
        .collect();
    format!(
        "{} {} {} {} {}",
        mapper.id(),
        settings.claim,
        targets.join(","),
        source_line(&settings.source),
        settings.scope.as_deref().unwrap_or("-"),
    )
}

/// Runs a claim mapper command.
async fn run_mapper(database: &Database, command: MapperCommand) -> Result<String, DomainError> {
    match command {
        MapperCommand::Add {
            tenant,
            client,
            claim,
            targets,
            source,
            attribute,
            group,
            value,
            scope,
        } => {
            let (tenant, _) = open(database, &tenant).await?;
            let targets = targets
                .iter()
                .map(|target| ClaimTarget::parse(target))
                .collect::<Result<Vec<_>, _>>()?;
            let source = source_of(&source, attribute, group, value)?;
            // The group must be one of the tenant's, as the administration
            // interface asks.
            if let ClaimSource::GroupMember(group) = &source {
                match crate::memberships::groups(database)
                    .get(&tenant, *group)
                    .await
                {
                    Ok(_) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        return Err(DomainError::invalid(
                            "oauth.claim_mapper_group_unknown",
                            "a mapper names a group of the tenant",
                        ));
                    }
                    Err(error) => return Err(error),
                }
            }
            let mapper = mapper_service(database)
                .create(
                    &tenant,
                    client_id(&client)?,
                    ClaimMapperSettings {
                        claim,
                        targets,
                        scope,
                        source,
                    },
                    caller(),
                )
                .await?;
            Ok(format!("mapper {}", mapper.id()))
        }
        MapperCommand::List { tenant, client } => {
            let (tenant, _) = open(database, &tenant).await?;
            Ok(mapper_service(database)
                .mappers(&tenant, client_id(&client)?)
                .await?
                .iter()
                .map(mapper_line)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        MapperCommand::Remove { tenant, client, id } => {
            let (tenant, _) = open(database, &tenant).await?;
            let id: ClaimMapperId = id.parse().map_err(|_| {
                DomainError::not_found(
                    "oauth.claim_mapper_not_found",
                    "the client has no such claim mapper",
                )
            })?;
            mapper_service(database)
                .delete(&tenant, client_id(&client)?, id, caller())
                .await?;
            Ok(format!("removed {id}"))
        }
    }
}

async fn set_client(
    database: &Database,
    slug: &str,
    id: &str,
    status: Status,
) -> Result<String, DomainError> {
    let (tenant, service) = open(database, slug).await?;
    let client = service
        .set_client_status(&tenant, client_id(id)?, status, caller())
        .await?;
    Ok(format!(
        "client {} {}",
        client.id(),
        client.snapshot().status.as_str()
    ))
}

/// Runs a resource server command. The inner `Err` is a sample detail
/// a type refused, which the tool exits with as a failure.
pub(crate) async fn run_resource_server(
    database: &Database,
    command: ResourceServerCommand,
) -> Result<Result<String, String>, DomainError> {
    if let ResourceServerCommand::CheckDetailsType { tenant, id, detail } = &command {
        let (tenant, service) = open(database, tenant).await?;
        return crate::details_types::check(&service, &tenant, id, detail).await;
    }
    run_server_command(database, command).await.map(Ok)
}

async fn run_server_command(
    database: &Database,
    command: ResourceServerCommand,
) -> Result<String, DomainError> {
    match command {
        ResourceServerCommand::DetailsTypes {
            tenant,
            resource_server,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            crate::details_types::list(&service, &tenant, &resource_server).await
        }
        ResourceServerCommand::AddDetailsType {
            tenant,
            resource_server,
            type_name,
            settings,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            crate::details_types::add(&service, &tenant, &resource_server, type_name, &settings)
                .await
        }
        ResourceServerCommand::ChangeDetailsType {
            tenant,
            id,
            settings,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            crate::details_types::change(&service, &tenant, &id, &settings).await
        }
        ResourceServerCommand::RemoveDetailsType { tenant, id } => {
            let (tenant, service) = open(database, &tenant).await?;
            crate::details_types::remove(&service, &tenant, &id).await
        }
        // Answered above, by `run_resource_server`.
        ResourceServerCommand::CheckDetailsType { .. } => Ok(String::new()),
        ResourceServerCommand::Add {
            tenant,
            application,
            audience,
            name,
            scopes,
        } => {
            let (tenant, service) = open(database, &tenant).await?;
            let scopes = scopes
                .iter()
                .map(|given| {
                    let (name, description) = given.split_once('=').unwrap_or((given, ""));
                    ScopeDefinition {
                        name: name.to_owned(),
                        description: description.to_owned(),
                    }
                })
                .collect();
            let server = service
                .create_resource_server(
                    &tenant,
                    CreateResourceServer {
                        application_id: application_id(&application)?,
                        audience,
                        settings: ResourceServerSettings { name, scopes },
                    },
                    caller(),
                )
                .await?;
            Ok(format!(
                "resource-server {} {}",
                server.id(),
                server.audience().as_str()
            ))
        }
        ResourceServerCommand::List { tenant } => {
            let (tenant, service) = open(database, &tenant).await?;
            Ok(service
                .resource_servers(&tenant)
                .await?
                .iter()
                .map(|server| {
                    let state = server.snapshot();
                    let scopes: Vec<&str> = state
                        .settings
                        .scopes
                        .iter()
                        .map(|scope| scope.name.as_str())
                        .collect();
                    format!(
                        "{} {} {} [{}]",
                        state.id,
                        state.audience.as_str(),
                        state.settings.name,
                        scopes.join(" ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }
}
