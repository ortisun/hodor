//! Applications, clients and resource servers, as the administration and
//! console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Applications, clients and
//! resource servers". The rules are the OAuth context's; these handlers
//! translate them. A client's secret is written out in exactly two
//! answers, the one that creates the client and the one that makes a new
//! secret, and no type here that holds one is `Debug`.

use super::{
    PageBody, Shared, authorize, body, failed, list_query, parameter, problem, respond, written,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json};
use hodor_identity::api::{UserKind, UserStatus};
use hodor_kernel::{DomainError, ErrorKind, TenantContext, UserId};
use hodor_oauth::api::{
    Application, ApplicationId, ApplicationSettings, ApplicationType, AuthenticationMethod,
    BackchannelDeliveryMode, BackchannelSigningAlgorithm, BrowserAccessTokens, CertificateSubject,
    Client, ClientId, ClientSecret, ClientSecretId, ClientSettings, ClientType, CreateClient,
    CreateResourceServer, EncryptionChoice, ExchangeRule, GrantType, IdTokenAlgorithm,
    LinkerdIdentity, RequestObjectAlgorithm, ResourceServer, ResourceServerId,
    ResourceServerSettings, ResponseType, RotateSecret, ScopeDefinition, SecurityProfile, SpiffeId,
    Status, SubjectKind, SubjectType, TokenPolicy, response_types_kept,
};
use serde::{Deserialize, Serialize};
use time::Duration;

/// More days than any lifetime the OAuth context accepts, so that a large
/// number given is refused by its rule instead of overflowing.
const MOST_DAYS: u32 = 100_000;

/// How long a new secret lives unless the request says.
const DEFAULT_LIFETIME_DAYS: u32 = 365;

/// How much longer the newest previous secret works unless the request
/// says.
const DEFAULT_KEEP_PREVIOUS_DAYS: u32 = 7;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/applications/{application}/saml-clients",
            get(list_saml_clients).post(register_saml_client),
        )
        .route(
            "/applications/{application}/saml-clients/{client}",
            delete(remove_saml_client).patch(rotate_saml_keys),
        )
        .route(
            "/applications",
            get(list_applications).post(create_application),
        )
        // `:disable` and `:enable` arrive here as well, as part of the last
        // segment.
        .route(
            "/applications/{application}",
            get(get_application)
                .patch(change_application)
                .post(application_action),
        )
        .route(
            "/applications/{application}/clients",
            get(list_clients).post(create_client),
        )
        .route(
            "/clients/{client}",
            get(get_client).patch(change_client).post(client_action),
        )
        .route("/clients/{client}/secrets", post(rotate_secret))
        .route("/clients/{client}/secrets/{secret}", delete(revoke_secret))
        .route("/clients/{client}/keys", post(add_key))
        .route("/clients/{client}/keys/{key}", delete(remove_key))
        .route(
            "/resource-servers",
            get(list_resource_servers).post(create_resource_server),
        )
        .route(
            "/resource-servers/{resource_server}",
            get(get_resource_server).patch(change_resource_server),
        )
}

fn application_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.application_not_found",
        "there is no such application",
    ))
}

fn client_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.client_not_found",
        "there is no such client",
    ))
}

fn secret_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.client_secret_not_found",
        "the client has no such secret",
    ))
}

fn resource_server_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.resource_server_not_found",
        "there is no such resource server",
    ))
}

/// A body that may be left out: an empty one is the same as `{}`.
fn optional_body<T: serde::de::DeserializeOwned + Default>(
    bytes: &Bytes,
) -> Result<T, Box<Response>> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        Ok(T::default())
    } else {
        body(bytes)
    }
}

fn days(given: Option<u32>, otherwise: u32) -> Duration {
    Duration::days(i64::from(given.unwrap_or(otherwise).min(MOST_DAYS)))
}

/// A list as both kinds of list in this interface answer it.
#[derive(Debug, Serialize)]
struct Items<T> {
    items: Vec<T>,
}

// Applications.

#[derive(Debug, Serialize)]
struct ApplicationBody {
    id: String,
    name: String,
    first_party: bool,
    status: &'static str,
    created_at: String,
    updated_at: String,
}

impl From<&Application> for ApplicationBody {
    fn from(application: &Application) -> Self {
        let state = application.snapshot();
        Self {
            id: state.id.to_string(),
            name: state.settings.name.clone(),
            first_party: state.settings.first_party,
            status: state.status.as_str(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewApplicationBody {
    name: String,
    /// Required: whether people are asked for consent follows from it.
    first_party: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationChangesBody {
    name: Option<String>,
    first_party: Option<bool>,
}

async fn list_applications(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/applications").await?;
            let query = list_query(&hodor_oauth::api::APPLICATIONS, query.as_deref())?;
            let found = state
                .applications
                .find_applications(&tenant, &query)
                .await
                .map_err(failed)?;
            let page = hodor_kernel::Page {
                items: found.items.iter().map(ApplicationBody::from).collect(),
                next_cursor: found.next_cursor,
            };
            Ok(Json(PageBody::from(page)).into_response())
        }
        .await,
    )
}

async fn create_application(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/applications").await?;
            let new: NewApplicationBody = body(&bytes)?;
            let application = state
                .applications
                .create_application(
                    &tenant,
                    ApplicationSettings {
                        name: new.name,
                        first_party: new.first_party,
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok((
                StatusCode::CREATED,
                Json(ApplicationBody::from(&application)),
            )
                .into_response())
        }
        .await,
    )
}

async fn get_application(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let operation = "/applications/{application_id}";
            authorize(&state, &tenant, &headers, "GET", operation).await?;
            let id: ApplicationId =
                parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let application = state
                .applications
                .application(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(ApplicationBody::from(&application)).into_response())
        }
        .await,
    )
}

async fn change_application(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/applications/{application_id}";
            let caller = authorize(&state, &tenant, &headers, "PATCH", operation).await?;
            let id: ApplicationId =
                parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let changes: ApplicationChangesBody = body(&bytes)?;
            // What is left out stays as it is.
            let current = state
                .applications
                .application(&tenant, id)
                .await
                .map_err(failed)?;
            let now = current.snapshot().settings.clone();
            let settings = ApplicationSettings {
                name: changes.name.unwrap_or(now.name),
                first_party: changes.first_party.unwrap_or(now.first_party),
            };
            let application = state
                .applications
                .change_application(&tenant, id, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ApplicationBody::from(&application)).into_response())
        }
        .await,
    )
}

/// The status an action in the last segment of a path asks for, the
/// identifier before it, and the operation it is in the table under.
fn action<'a>(
    segment: &'a str,
    disable: &'static str,
    enable: &'static str,
) -> Option<(&'a str, Status, &'static str)> {
    if let Some(id) = segment.strip_suffix(":disable") {
        Some((id, Status::Disabled, disable))
    } else {
        segment
            .strip_suffix(":enable")
            .map(|id| (id, Status::Enabled, enable))
    }
}

/// Checked like the actions that exist before it is answered, so that a
/// caller without a token learns nothing about paths.
async fn no_such_action(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    operation: &'static str,
) -> Box<Response> {
    if let Err(refused) = authorize(state, tenant, headers, "POST", operation).await {
        return refused;
    }
    problem(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "there is no such action",
    )
}

/// `POST /applications/{application_id}:disable` and `:enable`.
async fn application_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let disable = "/applications/{application_id}:disable";
            let segment: String =
                parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let Some((id, status, operation)) =
                action(&segment, disable, "/applications/{application_id}:enable")
            else {
                return Err(no_such_action(&state, &tenant, &headers, disable).await);
            };
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: ApplicationId = id.parse().map_err(|_| application_not_found())?;
            let application = state
                .applications
                .set_application_status(&tenant, id, status, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ApplicationBody::from(&application)).into_response())
        }
        .await,
    )
}

// Clients.

#[derive(Debug, Serialize)]
struct TokenPolicyBody {
    access_token_seconds: i64,
    id_token_seconds: i64,
    refresh_token_seconds: i64,
    refresh_idle_seconds: i64,
    consent_seconds: i64,
}

/// A token policy as given: what is left out is what it was, or the
/// default for a new client.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenPolicyInput {
    access_token_seconds: Option<u32>,
    id_token_seconds: Option<u32>,
    refresh_token_seconds: Option<u32>,
    refresh_idle_seconds: Option<u32>,
    consent_seconds: Option<u32>,
}

impl TokenPolicyInput {
    fn over(self, on: TokenPolicy) -> TokenPolicy {
        let seconds = |given: Option<u32>, was: Duration| {
            given.map_or(was, |seconds| Duration::seconds(i64::from(seconds)))
        };
        TokenPolicy {
            access_token: seconds(self.access_token_seconds, on.access_token),
            id_token: seconds(self.id_token_seconds, on.id_token),
            refresh_token: seconds(self.refresh_token_seconds, on.refresh_token),
            refresh_idle: seconds(self.refresh_idle_seconds, on.refresh_idle),
            consent: seconds(self.consent_seconds, on.consent),
        }
    }
}

#[derive(Debug, Serialize)]
struct SecretBody {
    id: String,
    created_at: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct KeyBody {
    kid: String,
    jwk: serde_json::Value,
    added_at: String,
}

#[derive(Debug, Serialize)]
struct ClientBody {
    id: String,
    application_id: String,
    name: String,
    #[serde(rename = "type")]
    client_type: &'static str,
    authentication_method: &'static str,
    grant_types: Vec<&'static str>,
    response_types: Vec<&'static str>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    allowed_scopes: Vec<String>,
    authorization_details_types: Vec<String>,
    require_pkce: bool,
    id_token_signed_response_alg: &'static str,
    /// How its UserInfo answers are signed, or `null` for answers in JSON.
    userinfo_signed_response_alg: Option<&'static str>,
    /// How the authorization endpoint's signed answers to it are signed.
    authorization_signed_response_alg: &'static str,
    /// How its introspection answers are signed when it asks for them
    /// signed.
    introspection_signed_response_alg: &'static str,
    /// How it signs its request objects, or `null` when none is chosen.
    request_object_signing_alg: Option<&'static str>,
    /// How its ID tokens are encrypted to it, or `null`.
    id_token_encrypted_response_alg: Option<&'static str>,
    id_token_encrypted_response_enc: Option<&'static str>,
    /// How its UserInfo answers are encrypted to it, or `null`.
    userinfo_encrypted_response_alg: Option<&'static str>,
    userinfo_encrypted_response_enc: Option<&'static str>,
    /// How it encrypts its request objects to the tenant, or `null`.
    request_object_encryption_alg: Option<&'static str>,
    request_object_encryption_enc: Option<&'static str>,
    /// How the authorization endpoint's signed answers are encrypted to
    /// it, or `null`.
    authorization_encrypted_response_alg: Option<&'static str>,
    authorization_encrypted_response_enc: Option<&'static str>,
    /// How its signed introspection answers are encrypted to it, or `null`.
    introspection_encrypted_response_alg: Option<&'static str>,
    introspection_encrypted_response_enc: Option<&'static str>,
    /// Whether every request of it must be pushed first.
    require_pushed_authorization_requests: bool,
    /// Where it keeps request objects Hodor may fetch.
    request_uris: Vec<String>,
    /// Where its logout tokens are sent, or `null`.
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    /// The address the signed-out page loads in a frame, or `null`.
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: bool,
    /// The origins a browser calls the token endpoint, revocation and
    /// UserInfo from, each as a browser writes it.
    allowed_origins: Vec<String>,
    /// `public` or `pairwise`.
    subject_type: &'static str,
    /// The sector identifier address of a pairwise client, or `null`.
    sector_identifier_uri: Option<String>,
    /// Where a confidential client publishes its keys, or `null`. What
    /// the address answers is never shown.
    jwks_uri: Option<String>,
    /// The `max_age` of a request that names none, or `null`.
    default_max_age: Option<u32>,
    /// The `acr_values` of a request that names none, in order.
    default_acr_values: Vec<String>,
    require_auth_time: bool,
    /// The service account or agent it acts as, or `null`.
    principal: Option<String>,
    exchange_rules: Vec<ExchangeRuleBody>,
    /// The SPIFFE identifier of a client using `spiffe_jwt` or
    /// `spiffe_x509`, or of one using `tls_client_auth`, or `null`.
    spiffe_id: Option<String>,
    /// The Linkerd identity of a client using `linkerd_identity`, or of
    /// one using `tls_client_auth`, or `null`.
    linkerd_identity: Option<String>,
    /// The subject value of a client using `tls_client_auth` that is not a
    /// workload's, in the one member of RFC 8705 it names; the others are
    /// `null`.
    tls_client_auth_subject_dn: Option<String>,
    tls_client_auth_san_dns: Option<String>,
    tls_client_auth_san_uri: Option<String>,
    tls_client_auth_san_ip: Option<String>,
    tls_client_auth_san_email: Option<String>,
    /// Whether its access tokens are bound to its certificate (RFC 8705).
    tls_client_certificate_bound_access_tokens: bool,
    /// Whether every token request must come with a DPoP proof, binding
    /// its tokens to the proof's key (RFC 9449).
    dpop_bound_access_tokens: bool,
    /// How a client with the backchannel authentication grant gets its
    /// tokens, `poll`, `ping` or `push`, or `null` without the grant.
    backchannel_token_delivery_mode: Option<&'static str>,
    /// Where a client of the `ping` or `push` mode is notified, or `null`.
    backchannel_client_notification_endpoint: Option<String>,
    /// The algorithm every backchannel authentication request of the
    /// client is signed with, or `null` when none is chosen.
    backchannel_authentication_request_signing_alg: Option<&'static str>,
    /// The security profile it is held to, `fapi2_security`,
    /// `fapi2_message_signing`, `fapi1_advanced` or `fapi_ciba`, or `null`.
    security_profile: Option<&'static str>,
    /// `web` or `native`, as a registration named it, or `null`.
    application_type: Option<&'static str>,
    /// The addresses a person is shown, as a registration named them.
    client_uri: Option<String>,
    logo_uri: Option<String>,
    policy_uri: Option<String>,
    tos_uri: Option<String>,
    /// Its login initiation address, as a registration named it.
    initiate_login_uri: Option<String>,
    /// Whether it registered itself at the registration endpoint.
    registered: bool,
    /// The mark for access tokens through the browser, with its scopes,
    /// who set it and when, or `null`.
    browser_access_tokens: Option<serde_json::Value>,
    token_policy: TokenPolicyBody,
    /// What identifies each secret and when it expires: never the secret
    /// or its hash.
    secrets: Vec<SecretBody>,
    keys: Vec<KeyBody>,
    status: &'static str,
    created_at: String,
    updated_at: String,
}

impl From<&Client> for ClientBody {
    fn from(client: &Client) -> Self {
        let state = client.snapshot();
        let settings = &state.settings;
        let policy = settings.token_policy;
        Self {
            id: state.id.to_string(),
            application_id: state.application_id.to_string(),
            name: settings.name.clone(),
            client_type: state.client_type.as_str(),
            authentication_method: settings.authentication_method.as_str(),
            grant_types: settings.grant_types.iter().map(|g| g.as_str()).collect(),
            response_types: settings
                .response_types
                .iter()
                .map(|kind| kind.as_str())
                .collect(),
            redirect_uris: settings.redirect_uris.clone(),
            post_logout_redirect_uris: settings.post_logout_redirect_uris.clone(),
            allowed_scopes: settings.allowed_scopes.clone(),
            authorization_details_types: settings.authorization_details_types.clone(),
            require_pkce: settings.require_pkce,
            id_token_signed_response_alg: settings.id_token_algorithm.as_str(),
            userinfo_signed_response_alg: settings.userinfo_algorithm.map(IdTokenAlgorithm::as_str),
            authorization_signed_response_alg: settings.authorization_algorithm.as_str(),
            introspection_signed_response_alg: settings.introspection_algorithm.as_str(),
            request_object_signing_alg: settings
                .request_object_algorithm
                .map(RequestObjectAlgorithm::as_str),
            id_token_encrypted_response_alg: algorithm_of(settings.id_token_encryption),
            id_token_encrypted_response_enc: content_of(settings.id_token_encryption),
            userinfo_encrypted_response_alg: algorithm_of(settings.userinfo_encryption),
            userinfo_encrypted_response_enc: content_of(settings.userinfo_encryption),
            request_object_encryption_alg: algorithm_of(settings.request_object_encryption),
            request_object_encryption_enc: content_of(settings.request_object_encryption),
            authorization_encrypted_response_alg: algorithm_of(settings.authorization_encryption),
            authorization_encrypted_response_enc: content_of(settings.authorization_encryption),
            introspection_encrypted_response_alg: algorithm_of(settings.introspection_encryption),
            introspection_encrypted_response_enc: content_of(settings.introspection_encryption),
            require_pushed_authorization_requests: settings.require_pushed_requests,
            request_uris: settings.request_uris.clone(),
            backchannel_logout_uri: settings.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: settings.backchannel_logout_session_required,
            frontchannel_logout_uri: settings.frontchannel_logout_uri.clone(),
            frontchannel_logout_session_required: settings.frontchannel_logout_session_required,
            allowed_origins: settings.allowed_origins.clone(),
            subject_type: settings.subject_type.as_str(),
            sector_identifier_uri: settings.sector_identifier_uri.clone(),
            jwks_uri: settings.jwks_uri.clone(),
            default_max_age: settings.default_max_age,
            default_acr_values: settings.default_acr_values.clone(),
            require_auth_time: settings.require_auth_time,
            principal: settings.principal.map(|principal| principal.to_string()),
            exchange_rules: settings
                .exchange_rules
                .iter()
                .map(|rule| ExchangeRuleBody {
                    subject_audience: rule.subject_audience.clone(),
                    audience: rule.audience.clone(),
                })
                .collect(),
            spiffe_id: settings
                .spiffe_id
                .as_ref()
                .map(|spiffe_id| spiffe_id.as_str().to_owned()),
            linkerd_identity: settings
                .linkerd_identity
                .as_ref()
                .map(|identity| identity.as_str().to_owned()),
            tls_client_auth_subject_dn: subject_member(settings, SubjectKind::SubjectDn),
            tls_client_auth_san_dns: subject_member(settings, SubjectKind::SanDns),
            tls_client_auth_san_uri: subject_member(settings, SubjectKind::SanUri),
            tls_client_auth_san_ip: subject_member(settings, SubjectKind::SanIp),
            tls_client_auth_san_email: subject_member(settings, SubjectKind::SanEmail),
            tls_client_certificate_bound_access_tokens: settings.certificate_bound_access_tokens,
            dpop_bound_access_tokens: settings.dpop_bound_access_tokens,
            backchannel_token_delivery_mode: settings
                .backchannel_delivery_mode
                .map(BackchannelDeliveryMode::as_str),
            backchannel_client_notification_endpoint: settings
                .backchannel_notification_endpoint
                .clone(),
            backchannel_authentication_request_signing_alg: settings
                .backchannel_signing_algorithm
                .map(BackchannelSigningAlgorithm::as_str),
            security_profile: settings.security_profile.map(SecurityProfile::as_str),
            application_type: settings.application_type.map(ApplicationType::as_str),
            client_uri: settings.client_uri.clone(),
            logo_uri: settings.logo_uri.clone(),
            policy_uri: settings.policy_uri.clone(),
            tos_uri: settings.tos_uri.clone(),
            initiate_login_uri: settings.initiate_login_uri.clone(),
            registered: client.is_registered(),
            browser_access_tokens: settings
                .browser_access_tokens
                .as_ref()
                .map(BrowserAccessTokens::to_json),
            token_policy: TokenPolicyBody {
                access_token_seconds: policy.access_token.whole_seconds(),
                id_token_seconds: policy.id_token.whole_seconds(),
                refresh_token_seconds: policy.refresh_token.whole_seconds(),
                refresh_idle_seconds: policy.refresh_idle.whole_seconds(),
                consent_seconds: policy.consent.whole_seconds(),
            },
            secrets: state
                .secrets
                .iter()
                .map(|secret| SecretBody {
                    id: secret.id.to_string(),
                    created_at: written(secret.created_at),
                    expires_at: written(secret.expires_at),
                })
                .collect(),
            keys: state
                .keys
                .iter()
                .map(|key| KeyBody {
                    kid: key.key_id.clone(),
                    // Stored as the JSON it was checked as.
                    jwk: serde_json::from_str(&key.jwk).unwrap_or(serde_json::Value::Null),
                    added_at: written(key.added_at),
                })
                .collect(),
            status: state.status.as_str(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

/// A new client, with its first secret when it has one. No `Debug`: this
/// holds the secret on its way out.
#[derive(Serialize)]
struct CreatedClientBody {
    #[serde(flatten)]
    client: ClientBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewClientBody {
    name: String,
    #[serde(rename = "type")]
    client_type: String,
    authentication_method: Option<String>,
    grant_types: Vec<String>,
    response_types: Option<Vec<String>>,
    redirect_uris: Option<Vec<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    allowed_scopes: Option<Vec<String>>,
    authorization_details_types: Option<Vec<String>>,
    require_pkce: Option<bool>,
    id_token_signed_response_alg: Option<String>,
    userinfo_signed_response_alg: Option<String>,
    authorization_signed_response_alg: Option<String>,
    introspection_signed_response_alg: Option<String>,
    request_object_signing_alg: Option<String>,
    id_token_encrypted_response_alg: Option<String>,
    id_token_encrypted_response_enc: Option<String>,
    userinfo_encrypted_response_alg: Option<String>,
    userinfo_encrypted_response_enc: Option<String>,
    request_object_encryption_alg: Option<String>,
    request_object_encryption_enc: Option<String>,
    authorization_encrypted_response_alg: Option<String>,
    authorization_encrypted_response_enc: Option<String>,
    introspection_encrypted_response_alg: Option<String>,
    introspection_encrypted_response_enc: Option<String>,
    require_pushed_authorization_requests: Option<bool>,
    request_uris: Option<Vec<String>>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<bool>,
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: Option<bool>,
    allowed_origins: Option<Vec<String>>,
    subject_type: Option<String>,
    sector_identifier_uri: Option<String>,
    jwks_uri: Option<String>,
    default_max_age: Option<u32>,
    default_acr_values: Option<Vec<String>>,
    require_auth_time: Option<bool>,
    token_policy: Option<TokenPolicyInput>,
    secret_lifetime_days: Option<u32>,
    principal: Option<String>,
    exchange_rules: Option<Vec<ExchangeRuleBody>>,
    spiffe_id: Option<String>,
    linkerd_identity: Option<String>,
    tls_client_auth_subject_dn: Option<String>,
    tls_client_auth_san_dns: Option<String>,
    tls_client_auth_san_uri: Option<String>,
    tls_client_auth_san_ip: Option<String>,
    tls_client_auth_san_email: Option<String>,
    tls_client_certificate_bound_access_tokens: Option<bool>,
    dpop_bound_access_tokens: Option<bool>,
    backchannel_token_delivery_mode: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    backchannel_authentication_request_signing_alg: Option<String>,
    security_profile: Option<String>,
    browser_access_tokens: Option<MarkBody>,
}

/// The mark for access tokens through the browser, as an administrator
/// gives it: who set it and when are the server's to write.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkBody {
    #[serde(default)]
    scopes: Vec<String>,
}

impl From<MarkBody> for BrowserAccessTokens {
    fn from(mark: MarkBody) -> Self {
        Self::asked(mark.scopes)
    }
}

/// One exchange rule, as the interface writes it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRuleBody {
    subject_audience: String,
    audience: String,
}

fn exchange_rules(given: Vec<ExchangeRuleBody>) -> Vec<ExchangeRule> {
    given
        .into_iter()
        .map(|rule| ExchangeRule {
            subject_audience: rule.subject_audience,
            audience: rule.audience,
        })
        .collect()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientChangesBody {
    name: Option<String>,
    authentication_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    redirect_uris: Option<Vec<String>>,
    post_logout_redirect_uris: Option<Vec<String>>,
    allowed_scopes: Option<Vec<String>>,
    authorization_details_types: Option<Vec<String>>,
    require_pkce: Option<bool>,
    id_token_signed_response_alg: Option<String>,
    /// Left out: unchanged; `null`: answers in JSON; a name: replaced.
    #[serde(default, deserialize_with = "present")]
    userinfo_signed_response_alg: Option<Option<String>>,
    authorization_signed_response_alg: Option<String>,
    introspection_signed_response_alg: Option<String>,
    /// Left out: unchanged; `null`: none chosen; a name: replaced.
    #[serde(default, deserialize_with = "present")]
    request_object_signing_alg: Option<Option<String>>,
    /// Left out: unchanged; `null`: removed, with its `_enc`; a name:
    /// replaced.
    #[serde(default, deserialize_with = "present")]
    id_token_encrypted_response_alg: Option<Option<String>>,
    /// Left out: unchanged, or the default when its `_alg` is given anew;
    /// `null`: the default; a name: replaced.
    #[serde(default, deserialize_with = "present")]
    id_token_encrypted_response_enc: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    userinfo_encrypted_response_alg: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    userinfo_encrypted_response_enc: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    request_object_encryption_alg: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    request_object_encryption_enc: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    authorization_encrypted_response_alg: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    authorization_encrypted_response_enc: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    introspection_encrypted_response_alg: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    introspection_encrypted_response_enc: Option<Option<String>>,
    require_pushed_authorization_requests: Option<bool>,
    request_uris: Option<Vec<String>>,
    /// Left out: unchanged; `null`: removed; an address: replaced.
    #[serde(default, deserialize_with = "present")]
    backchannel_logout_uri: Option<Option<String>>,
    backchannel_logout_session_required: Option<bool>,
    /// Left out: unchanged; `null`: removed; an address: replaced.
    #[serde(default, deserialize_with = "present")]
    frontchannel_logout_uri: Option<Option<String>>,
    frontchannel_logout_session_required: Option<bool>,
    /// Replaces the list.
    allowed_origins: Option<Vec<String>>,
    subject_type: Option<String>,
    /// Left out: unchanged; `null`: removed; an address: replaced.
    #[serde(default, deserialize_with = "present")]
    sector_identifier_uri: Option<Option<String>>,
    /// Left out: unchanged, unless the change gives the client another
    /// method than `private_key_jwt`, `self_signed_tls_client_auth` or
    /// `tls_client_auth` and it asks for no encrypted answers;
    /// `null`: removed; an address: replaced.
    #[serde(default, deserialize_with = "present")]
    jwks_uri: Option<Option<String>>,
    /// Left out: unchanged; `null`: removed; a number: replaced.
    #[serde(default, deserialize_with = "present")]
    default_max_age: Option<Option<u32>>,
    default_acr_values: Option<Vec<String>>,
    require_auth_time: Option<bool>,
    token_policy: Option<TokenPolicyInput>,
    /// Left out: unchanged; `null`: removed; an identifier: replaced.
    #[serde(default, deserialize_with = "present")]
    principal: Option<Option<String>>,
    exchange_rules: Option<Vec<ExchangeRuleBody>>,
    /// Left out: unchanged, unless the change gives the client the other
    /// identity or a method that takes none; `null`: removed; an
    /// identifier: replaced.
    #[serde(default, deserialize_with = "present")]
    spiffe_id: Option<Option<String>>,
    /// Left out: unchanged, unless the change gives the client the other
    /// identity or a method that takes none; `null`: removed; an
    /// identity: replaced.
    #[serde(default, deserialize_with = "present")]
    linkerd_identity: Option<Option<String>>,
    /// The five members of RFC 8705 that name a subject value. Left out:
    /// unchanged, unless the change gives another member, an identity, or
    /// a method other than `tls_client_auth`; `null`: removed; a value:
    /// replaced.
    #[serde(default, deserialize_with = "present")]
    tls_client_auth_subject_dn: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    tls_client_auth_san_dns: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    tls_client_auth_san_uri: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    tls_client_auth_san_ip: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    tls_client_auth_san_email: Option<Option<String>>,
    tls_client_certificate_bound_access_tokens: Option<bool>,
    dpop_bound_access_tokens: Option<bool>,
    /// Left out: unchanged, unless the change takes the backchannel
    /// authentication grant away; `null`: removed; a mode: replaced.
    #[serde(default, deserialize_with = "present")]
    backchannel_token_delivery_mode: Option<Option<String>>,
    /// Left out: unchanged while the mode is `ping` or `push`, removed
    /// otherwise; `null`: removed; an address: replaced.
    #[serde(default, deserialize_with = "present")]
    backchannel_client_notification_endpoint: Option<Option<String>>,
    /// Left out: unchanged, unless the change takes the backchannel
    /// authentication grant away; `null`: removed; a name: replaced.
    #[serde(default, deserialize_with = "present")]
    backchannel_authentication_request_signing_alg: Option<Option<String>>,
    /// Left out: unchanged; `null`: held to none; a name: replaced.
    #[serde(default, deserialize_with = "present")]
    security_profile: Option<Option<String>>,
    /// Left out: unchanged, unless the change takes `authorization_code`
    /// away; `null`: removed; a mark: replaced, keeping who set it when
    /// its scopes are the same.
    #[serde(default, deserialize_with = "present")]
    browser_access_tokens: Option<Option<MarkBody>>,
}

/// The value of one subject member of a client, if it names that one.
fn subject_member(settings: &ClientSettings, kind: SubjectKind) -> Option<String> {
    settings
        .certificate_subject
        .as_ref()
        .filter(|subject| subject.kind() == kind)
        .map(|subject| subject.value().to_owned())
}

/// The subject value a change leaves a client with: the member it gives,
/// or the one the client had unless the change removes it, gives the
/// client a workload's identity, or moves it away from `tls_client_auth`.
fn changed_subject(
    changes: &ClientChangesBody,
    now: &ClientSettings,
    method: AuthenticationMethod,
    identities: (bool, bool),
) -> Result<Option<CertificateSubject>, Box<Response>> {
    let members = [
        &changes.tls_client_auth_subject_dn,
        &changes.tls_client_auth_san_dns,
        &changes.tls_client_auth_san_uri,
        &changes.tls_client_auth_san_ip,
        &changes.tls_client_auth_san_email,
    ];
    let given = members.map(|member| member.as_ref().and_then(Option::as_deref));
    if let Some(subject) = CertificateSubject::from_members(given).map_err(failed)? {
        return Ok(Some(subject));
    }
    let removed = now.certificate_subject.as_ref().is_some_and(|subject| {
        SubjectKind::ALL
            .iter()
            .zip(members)
            .any(|(kind, member)| *kind == subject.kind() && matches!(member, Some(None)))
    });
    let (spiffe, linkerd) = identities;
    if removed || method != AuthenticationMethod::TlsClientAuth || spiffe || linkerd {
        Ok(None)
    } else {
        Ok(now.certificate_subject.clone())
    }
}

/// The identities a change leaves a client bound to. A field left out keeps
/// what the client had, unless the change gives the other identity, since
/// a client has one, or a method that does not take it, as a client that
/// moves away from a method loses its secrets or its keys.
fn changed_identities(
    changes: &ClientChangesBody,
    now: &ClientSettings,
    method: AuthenticationMethod,
) -> Result<(Option<SpiffeId>, Option<LinkerdIdentity>), Box<Response>> {
    let takes_spiffe_id = method.uses_spiffe_id() || method == AuthenticationMethod::TlsClientAuth;
    let takes_linkerd_identity = matches!(
        method,
        AuthenticationMethod::LinkerdIdentity | AuthenticationMethod::TlsClientAuth
    );
    let spiffe_id = match &changes.spiffe_id {
        Some(Some(given)) => Some(SpiffeId::parse(given).map_err(failed)?),
        Some(None) => None,
        None if !takes_spiffe_id || matches!(changes.linkerd_identity, Some(Some(_))) => None,
        None => now.spiffe_id.clone(),
    };
    let linkerd_identity = match &changes.linkerd_identity {
        Some(Some(given)) => Some(LinkerdIdentity::parse(given).map_err(failed)?),
        Some(None) => None,
        None if !takes_linkerd_identity || matches!(changes.spiffe_id, Some(Some(_))) => None,
        None => now.linkerd_identity.clone(),
    };
    Ok((spiffe_id, linkerd_identity))
}

/// A field that may be given as `null`, told apart from one left out.
/// The name of the key management algorithm of `choice`, if any.
fn algorithm_of(choice: Option<EncryptionChoice>) -> Option<&'static str> {
    choice.map(|choice| choice.key_management.as_str())
}

/// The name of the content encryption of `choice`, if any.
fn content_of(choice: Option<EncryptionChoice>) -> Option<&'static str> {
    choice.map(|choice| choice.content.as_str())
}

/// The encryption of a pair of members after a change: an `_alg` left out
/// keeps the one the client has, and `null` removes it with its `_enc`; an
/// `_enc` left out keeps the client's while it has an algorithm.
fn changed_encryption(
    prefix: &str,
    now: Option<EncryptionChoice>,
    algorithm: Option<Option<String>>,
    content: Option<Option<String>>,
) -> Result<Option<EncryptionChoice>, Box<Response>> {
    let algorithm = match algorithm {
        None => algorithm_of(now).map(str::to_owned),
        Some(given) => given,
    };
    let content = match content {
        Some(given) => given,
        None if algorithm.is_some() => content_of(now).map(str::to_owned),
        None => None,
    };
    EncryptionChoice::parse(prefix, algorithm.as_deref(), content.as_deref()).map_err(failed)
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// The workload `given` names, if it is a service account or an agent of
/// the tenant that is not deleted: the OAuth context does not know what a
/// principal is, so the interface asks the identity context.
async fn principal_of(
    state: &Shared,
    tenant: &TenantContext,
    given: &str,
    grants: &[GrantType],
) -> Result<UserId, Box<Response>> {
    let exchanges = grants.contains(&GrantType::TokenExchange);
    let refused = || {
        failed(DomainError::invalid(
            "oauth.client_principal_invalid",
            "a client acts as a service account or agent of this tenant. Only an agent can exchange tokens",
        ))
    };
    let id: UserId = given.parse().map_err(|_| refused())?;
    match state.identity.get(tenant, id).await {
        Ok(user)
            if user.kind().is_workload()
                && user.status() != UserStatus::Deleted
                && (!exchanges || user.kind() == UserKind::Agent) =>
        {
            Ok(id)
        }
        Ok(_) => Err(refused()),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(refused()),
        Err(error) => Err(failed(error)),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSecretRequest {
    lifetime_days: Option<u32>,
    keep_previous_days: Option<u32>,
}

/// A new secret. No `Debug`: this holds the secret on its way out.
#[derive(Serialize)]
struct NewSecretBody {
    id: String,
    client_secret: String,
    created_at: String,
    expires_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKeyBody {
    jwk: serde_json::Value,
}

fn client_type(value: &str) -> Result<ClientType, Box<Response>> {
    match value {
        "confidential" => Ok(ClientType::Confidential),
        "public" => Ok(ClientType::Public),
        _ => Err(failed(DomainError::invalid(
            "oauth.client_type_invalid",
            "a client is `confidential` or `public`",
        ))),
    }
}

fn response_types(values: &[String]) -> Result<Vec<ResponseType>, Box<Response>> {
    values
        .iter()
        .map(|value| ResponseType::parse(value).map_err(failed))
        .collect()
}

fn grant_types(values: &[String]) -> Result<Vec<GrantType>, Box<Response>> {
    values
        .iter()
        .map(|value| GrantType::parse(value).map_err(failed))
        .collect()
}

const SAML_CLIENTS: &str = "/applications/{application_id}/saml-clients";
const SAML_CLIENT: &str = "/applications/{application_id}/saml-clients/{client_id}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterSaml {
    single_logout_service: Option<String>,
    encryption_certificate: Option<String>,
    #[serde(default)]
    signing_certificates: Vec<String>,
    #[serde(default)]
    email_name_id: bool,
    #[serde(default)]
    attributes: serde_json::Map<String, serde_json::Value>,
    metadata_xml: Option<String>,
    entity_id: Option<String>,
    assertion_consumer_service: Option<String>,
}

#[derive(Serialize)]
struct SamlRegistration {
    single_logout_service: Option<String>,
    encryption_certificate: Option<String>,
    signing_certificates: Vec<String>,
    email_name_id: bool,
    attributes: serde_json::Value,
    id: String,
    application_id: String,
    entity_id: String,
    assertion_consumer_service: String,
}

impl From<hodor_oauth::api::SamlClient> for SamlRegistration {
    fn from(client: hodor_oauth::api::SamlClient) -> Self {
        Self {
            id: client.id.to_string(),
            application_id: client.application_id.to_string(),
            entity_id: client.entity_id,
            signing_certificates: client.signing_certificates,
            single_logout_service: client.single_logout_service,
            encryption_certificate: client.encryption_certificate,
            email_name_id: client.release.email_name_id,
            attributes: client.release.mappings(),
            assertion_consumer_service: client.assertion_consumer_service,
        }
    }
}

async fn list_saml_clients(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", SAML_CLIENTS).await?;
            let app = parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let clients = state
                .applications
                .saml_clients(&tenant, app)
                .await
                .map_err(failed)?;
            Ok(Json(Items {
                items: clients.into_iter().map(SamlRegistration::from).collect(),
            })
            .into_response())
        }
        .await,
    )
}

async fn register_saml_client(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", SAML_CLIENTS).await?;
            let app = parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let input: RegisterSaml = body(&bytes)?;
            let invalid = || {
                failed(DomainError::invalid(
                    "oauth.saml_metadata_invalid",
                    "give one service provider metadata document or an entity and a consumer address",
                ))
            };
            let (entity, consumer) = match (
                input.metadata_xml,
                input.entity_id,
                input.assertion_consumer_service,
            ) {
                (Some(xml), None, None) => {
                    let sp = hodor_federation::api::read_service_provider_with_pins(
                        &xml,
                        !input.signing_certificates.is_empty(),
                    ).ok_or_else(invalid)?;
                    (sp.entity_id().to_owned(), sp.assertion_consumer_address().to_owned())
                }
                (None, Some(entity), Some(consumer)) => (entity, consumer),
                _ => return Err(invalid()),
            };
            if consumer.parse::<axum::http::Uri>().is_err()
                || input.single_logout_service.as_ref()
                    .is_some_and(|s| s.parse::<axum::http::Uri>().is_err())
            {
                return Err(invalid());
            }
            if let Some(cert) = &input.encryption_certificate
                && hodor_federation::api::SamlEncryptionKey::from_certificate(cert).is_none()
            {
                return Err(failed(DomainError::invalid(
                    "oauth.saml_encryption_invalid",
                    "an RSA encryption certificate is required",
                )));
            }
            hodor_federation::api::signing_keys(&input.signing_certificates).map_err(failed)?;
            let release = hodor_oauth::api::SamlRelease::parse(
                input.email_name_id,
                &input.attributes.into(),
            ).map_err(failed)?;
            let registration = hodor_oauth::api::RegisterSamlClient {
                entity: &entity,
                consumer: &consumer,
                release,
                signing_certificates: input.signing_certificates,
                single_logout_service: input.single_logout_service,
                encryption_certificate: input.encryption_certificate,
            };
            let client = state.applications
                .register_saml_client(&tenant, app, registration, caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(SamlRegistration::from(client))).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateSamlKeys {
    previous_signing_certificates: Vec<String>,
    signing_certificates: Vec<String>,
}

async fn rotate_saml_keys(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PATCH", SAML_CLIENT).await?;
            let app = parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let client = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let input: RotateSamlKeys = body(&bytes)?;
            hodor_federation::api::signing_keys(&input.signing_certificates).map_err(failed)?;
            state
                .applications
                .rotate_saml_keys(
                    &tenant,
                    app,
                    client,
                    &input.previous_signing_certificates,
                    &input.signing_certificates,
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn remove_saml_client(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", SAML_CLIENT).await?;
            let app = parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let client = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            state
                .applications
                .remove_saml_client(&tenant, app, client, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn list_clients(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            let operation = "/applications/{application_id}/clients";
            authorize(&state, &tenant, &headers, "GET", operation).await?;
            let id: ApplicationId =
                parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let query = list_query(&hodor_oauth::api::CLIENTS, query.as_deref())?;
            let found = state
                .applications
                .find_clients(&tenant, id, &query)
                .await
                .map_err(failed)?;
            let page = hodor_kernel::Page {
                items: found.items.iter().map(ClientBody::from).collect(),
                next_cursor: found.next_cursor,
            };
            Ok(Json(PageBody::from(page)).into_response())
        }
        .await,
    )
}

async fn create_client(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/applications/{application_id}/clients";
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let application_id: ApplicationId =
                parameter(&parameters, "application").ok_or_else(application_not_found)?;
            let new: NewClientBody = body(&bytes)?;
            let kind = client_type(&new.client_type)?;
            let mut settings = ClientSettings::new(
                &new.name,
                kind,
                grant_types(&new.grant_types)?,
                new.redirect_uris.unwrap_or_default(),
            );
            if let Some(method) = new.authentication_method {
                settings.authentication_method =
                    AuthenticationMethod::parse(&method).map_err(failed)?;
            } else if new.principal.is_some() {
                settings.authentication_method = AuthenticationMethod::SpiffeJwt;
            }
            if let Some(given) = &new.response_types {
                settings.response_types = response_types(given)?;
            }
            settings.post_logout_redirect_uris = new.post_logout_redirect_uris.unwrap_or_default();
            settings.allowed_scopes = new.allowed_scopes.unwrap_or_default();
            settings.authorization_details_types =
                new.authorization_details_types.unwrap_or_default();
            if let Some(require_pkce) = new.require_pkce {
                settings.require_pkce = require_pkce;
            }
            if let Some(algorithm) = new.id_token_signed_response_alg {
                settings.id_token_algorithm =
                    IdTokenAlgorithm::parse(&algorithm).map_err(failed)?;
            }
            if let Some(algorithm) = new.userinfo_signed_response_alg {
                settings.userinfo_algorithm =
                    Some(IdTokenAlgorithm::parse_for_userinfo(&algorithm).map_err(failed)?);
            }
            if let Some(algorithm) = new.authorization_signed_response_alg {
                settings.authorization_algorithm =
                    IdTokenAlgorithm::parse_for_authorization(&algorithm).map_err(failed)?;
            }
            if let Some(algorithm) = new.introspection_signed_response_alg {
                settings.introspection_algorithm =
                    IdTokenAlgorithm::parse_for_introspection(&algorithm).map_err(failed)?;
            }
            if let Some(algorithm) = new.request_object_signing_alg {
                settings.request_object_algorithm =
                    Some(RequestObjectAlgorithm::parse(&algorithm).map_err(failed)?);
            }
            settings.id_token_encryption = EncryptionChoice::parse(
                "id_token_encrypted_response",
                new.id_token_encrypted_response_alg.as_deref(),
                new.id_token_encrypted_response_enc.as_deref(),
            )
            .map_err(failed)?;
            settings.userinfo_encryption = EncryptionChoice::parse(
                "userinfo_encrypted_response",
                new.userinfo_encrypted_response_alg.as_deref(),
                new.userinfo_encrypted_response_enc.as_deref(),
            )
            .map_err(failed)?;
            settings.request_object_encryption = EncryptionChoice::parse(
                "request_object_encryption",
                new.request_object_encryption_alg.as_deref(),
                new.request_object_encryption_enc.as_deref(),
            )
            .map_err(failed)?;
            settings.authorization_encryption = EncryptionChoice::parse(
                "authorization_encrypted_response",
                new.authorization_encrypted_response_alg.as_deref(),
                new.authorization_encrypted_response_enc.as_deref(),
            )
            .map_err(failed)?;
            settings.introspection_encryption = EncryptionChoice::parse(
                "introspection_encrypted_response",
                new.introspection_encrypted_response_alg.as_deref(),
                new.introspection_encrypted_response_enc.as_deref(),
            )
            .map_err(failed)?;
            settings.require_pushed_requests =
                new.require_pushed_authorization_requests.unwrap_or(false);
            settings.request_uris = new.request_uris.unwrap_or_default();
            settings.backchannel_logout_uri = new.backchannel_logout_uri;
            settings.backchannel_logout_session_required =
                new.backchannel_logout_session_required.unwrap_or(false);
            settings.frontchannel_logout_uri = new.frontchannel_logout_uri;
            settings.frontchannel_logout_session_required =
                new.frontchannel_logout_session_required.unwrap_or(false);
            settings.allowed_origins = new.allowed_origins.unwrap_or_default();
            if let Some(subject_type) = new.subject_type {
                settings.subject_type = SubjectType::parse(&subject_type).map_err(failed)?;
            }
            settings.sector_identifier_uri = new.sector_identifier_uri;
            settings.jwks_uri = new.jwks_uri;
            settings.default_max_age = new.default_max_age;
            settings.default_acr_values = new.default_acr_values.unwrap_or_default();
            settings.require_auth_time = new.require_auth_time.unwrap_or(false);
            if let Some(policy) = new.token_policy {
                settings.token_policy = policy.over(settings.token_policy);
            }
            if let Some(rules) = new.exchange_rules {
                settings.exchange_rules = exchange_rules(rules);
            }
            if let Some(spiffe_id) = &new.spiffe_id {
                settings.spiffe_id = Some(SpiffeId::parse(spiffe_id).map_err(failed)?);
            }
            if let Some(linkerd_identity) = &new.linkerd_identity {
                settings.linkerd_identity =
                    Some(LinkerdIdentity::parse(linkerd_identity).map_err(failed)?);
            }
            settings.certificate_subject = CertificateSubject::from_members([
                new.tls_client_auth_subject_dn.as_deref(),
                new.tls_client_auth_san_dns.as_deref(),
                new.tls_client_auth_san_uri.as_deref(),
                new.tls_client_auth_san_ip.as_deref(),
                new.tls_client_auth_san_email.as_deref(),
            ])
            .map_err(failed)?;
            settings.certificate_bound_access_tokens = new
                .tls_client_certificate_bound_access_tokens
                .unwrap_or_default();
            settings.dpop_bound_access_tokens = new.dpop_bound_access_tokens.unwrap_or_default();
            if let Some(mode) = new.backchannel_token_delivery_mode {
                settings.backchannel_delivery_mode =
                    Some(BackchannelDeliveryMode::parse(&mode).map_err(failed)?);
            }
            settings.backchannel_notification_endpoint =
                new.backchannel_client_notification_endpoint;
            if let Some(algorithm) = new.backchannel_authentication_request_signing_alg {
                settings.backchannel_signing_algorithm =
                    Some(BackchannelSigningAlgorithm::parse(&algorithm).map_err(failed)?);
            }
            if let Some(profile) = &new.security_profile {
                settings.security_profile = Some(SecurityProfile::parse(profile).map_err(failed)?);
            }
            settings.browser_access_tokens = new.browser_access_tokens.map(Into::into);
            if let Some(principal) = &new.principal {
                settings.principal =
                    Some(principal_of(&state, &tenant, principal, &settings.grant_types).await?);
            }
            settings.check_workload_binding().map_err(failed)?;
            let (client, secret) = state
                .applications
                .create_client(
                    &tenant,
                    CreateClient {
                        application_id,
                        client_type: kind,
                        settings,
                        secret_lifetime: new
                            .secret_lifetime_days
                            .map(|given| days(Some(given), DEFAULT_LIFETIME_DAYS)),
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            let created = CreatedClientBody {
                client: ClientBody::from(&client),
                client_secret: secret.map(|secret| secret.expose().to_owned()),
            };
            Ok((StatusCode::CREATED, Json(created)).into_response())
        }
        .await,
    )
}

async fn get_client(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/clients/{client_id}").await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let client = state
                .applications
                .client(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(ClientBody::from(&client)).into_response())
        }
        .await,
    )
}

async fn change_client(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "PATCH", "/clients/{client_id}").await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let changes: ClientChangesBody = body(&bytes)?;
            // What is left out stays as it is; the whole is checked again.
            let current = state
                .applications
                .client(&tenant, id)
                .await
                .map_err(failed)?;
            let now = current.snapshot().settings.clone();
            let method = match &changes.authentication_method {
                Some(method) => AuthenticationMethod::parse(method).map_err(failed)?,
                None => now.authentication_method,
            };
            let (mut spiffe_id, mut linkerd_identity) = changed_identities(&changes, &now, method)?;
            // A subject value given replaces an identity the change does not
            // give, as one identity replaces the other.
            let subject_given = [
                &changes.tls_client_auth_subject_dn,
                &changes.tls_client_auth_san_dns,
                &changes.tls_client_auth_san_uri,
                &changes.tls_client_auth_san_ip,
                &changes.tls_client_auth_san_email,
            ]
            .iter()
            .any(|member| matches!(member, Some(Some(_))));
            if subject_given {
                if changes.spiffe_id.is_none() {
                    spiffe_id = None;
                }
                if changes.linkerd_identity.is_none() {
                    linkerd_identity = None;
                }
            }
            let certificate_subject = changed_subject(
                &changes,
                &now,
                method,
                (spiffe_id.is_some(), linkerd_identity.is_some()),
            )?;
            let grants = match changes.grant_types {
                Some(given) => grant_types(&given)?,
                None => now.grant_types.clone(),
            };
            // A client that loses `authorization_code` loses its mark with
            // its response types, unless the change names it.
            let browser_access_tokens = match changes.browser_access_tokens {
                Some(given) => given.map(Into::into),
                None if !grants.contains(&GrantType::AuthorizationCode) => None,
                None => now.browser_access_tokens.clone(),
            };
            // A client that loses the backchannel authentication grant
            // loses its mode and algorithm, unless the change names them;
            // one that gains it with no mode is given `poll` when checked.
            let backchannel = grants.contains(&GrantType::Ciba);
            let backchannel_delivery_mode = match changes.backchannel_token_delivery_mode {
                Some(Some(mode)) => Some(BackchannelDeliveryMode::parse(&mode).map_err(failed)?),
                Some(None) => None,
                None if backchannel => now.backchannel_delivery_mode,
                None => None,
            };
            // The endpoint goes with a mode that is notified.
            let backchannel_notification_endpoint =
                match changes.backchannel_client_notification_endpoint {
                    Some(given) => given,
                    None if backchannel_delivery_mode
                        .is_some_and(BackchannelDeliveryMode::notifies) =>
                    {
                        now.backchannel_notification_endpoint.clone()
                    }
                    None => None,
                };
            let backchannel_signing_algorithm =
                match changes.backchannel_authentication_request_signing_alg {
                    Some(Some(algorithm)) => {
                        Some(BackchannelSigningAlgorithm::parse(&algorithm).map_err(failed)?)
                    }
                    Some(None) => None,
                    None if backchannel => now.backchannel_signing_algorithm,
                    None => None,
                };
            let id_token_encryption = changed_encryption(
                "id_token_encrypted_response",
                now.id_token_encryption,
                changes.id_token_encrypted_response_alg,
                changes.id_token_encrypted_response_enc,
            )?;
            let userinfo_encryption = changed_encryption(
                "userinfo_encrypted_response",
                now.userinfo_encryption,
                changes.userinfo_encrypted_response_alg,
                changes.userinfo_encrypted_response_enc,
            )?;
            let request_object_encryption = changed_encryption(
                "request_object_encryption",
                now.request_object_encryption,
                changes.request_object_encryption_alg,
                changes.request_object_encryption_enc,
            )?;
            let authorization_encryption = changed_encryption(
                "authorization_encrypted_response",
                now.authorization_encryption,
                changes.authorization_encrypted_response_alg,
                changes.authorization_encrypted_response_enc,
            )?;
            let introspection_encryption = changed_encryption(
                "introspection_encrypted_response",
                now.introspection_encryption,
                changes.introspection_encrypted_response_alg,
                changes.introspection_encrypted_response_enc,
            )?;
            let encrypted_answers = id_token_encryption.is_some()
                || userinfo_encryption.is_some()
                || authorization_encryption.is_some()
                || introspection_encryption.is_some();
            let settings = ClientSettings {
                name: changes.name.unwrap_or(now.name),
                authentication_method: method,
                // Without the mark, the types that return an access token
                // go, unless the change names the types.
                response_types: match &changes.response_types {
                    Some(given) => response_types(given)?,
                    None => response_types_kept(
                        &now.response_types,
                        &grants,
                        browser_access_tokens.is_some(),
                    ),
                },
                browser_access_tokens,
                grant_types: grants.clone(),
                redirect_uris: changes.redirect_uris.unwrap_or(now.redirect_uris),
                post_logout_redirect_uris: changes
                    .post_logout_redirect_uris
                    .unwrap_or(now.post_logout_redirect_uris),
                allowed_scopes: changes.allowed_scopes.unwrap_or(now.allowed_scopes),
                authorization_details_types: changes
                    .authorization_details_types
                    .unwrap_or(now.authorization_details_types),
                require_pkce: changes.require_pkce.unwrap_or(now.require_pkce),
                id_token_algorithm: match changes.id_token_signed_response_alg {
                    Some(algorithm) => IdTokenAlgorithm::parse(&algorithm).map_err(failed)?,
                    None => now.id_token_algorithm,
                },
                userinfo_algorithm: match changes.userinfo_signed_response_alg {
                    None => now.userinfo_algorithm,
                    Some(None) => None,
                    Some(Some(algorithm)) => {
                        Some(IdTokenAlgorithm::parse_for_userinfo(&algorithm).map_err(failed)?)
                    }
                },
                authorization_algorithm: match changes.authorization_signed_response_alg {
                    Some(algorithm) => {
                        IdTokenAlgorithm::parse_for_authorization(&algorithm).map_err(failed)?
                    }
                    None => now.authorization_algorithm,
                },
                introspection_algorithm: match changes.introspection_signed_response_alg {
                    Some(algorithm) => {
                        IdTokenAlgorithm::parse_for_introspection(&algorithm).map_err(failed)?
                    }
                    None => now.introspection_algorithm,
                },
                request_object_algorithm: match changes.request_object_signing_alg {
                    None => now.request_object_algorithm,
                    Some(None) => None,
                    Some(Some(algorithm)) => {
                        Some(RequestObjectAlgorithm::parse(&algorithm).map_err(failed)?)
                    }
                },
                id_token_encryption,
                userinfo_encryption,
                authorization_encryption,
                introspection_encryption,
                request_object_encryption,
                require_pushed_requests: changes
                    .require_pushed_authorization_requests
                    .unwrap_or(now.require_pushed_requests),
                request_uris: changes.request_uris.unwrap_or(now.request_uris),
                backchannel_logout_uri: changes
                    .backchannel_logout_uri
                    .unwrap_or(now.backchannel_logout_uri),
                backchannel_logout_session_required: changes
                    .backchannel_logout_session_required
                    .unwrap_or(now.backchannel_logout_session_required),
                frontchannel_logout_uri: changes
                    .frontchannel_logout_uri
                    .unwrap_or(now.frontchannel_logout_uri),
                frontchannel_logout_session_required: changes
                    .frontchannel_logout_session_required
                    .unwrap_or(now.frontchannel_logout_session_required),
                allowed_origins: changes.allowed_origins.unwrap_or(now.allowed_origins),
                subject_type: match changes.subject_type {
                    Some(given) => SubjectType::parse(&given).map_err(failed)?,
                    None => now.subject_type,
                },
                sector_identifier_uri: changes
                    .sector_identifier_uri
                    .unwrap_or(now.sector_identifier_uri),
                // A client that moves to a method that keeps no signing
                // keys loses its address, as it loses its keys, unless it
                // asks for encrypted answers, which its keys there are for.
                jwks_uri: match changes.jwks_uri {
                    Some(given) => given,
                    None if method.keeps_signing_keys() || encrypted_answers => now.jwks_uri,
                    None => None,
                },
                default_max_age: changes.default_max_age.unwrap_or(now.default_max_age),
                default_acr_values: changes.default_acr_values.unwrap_or(now.default_acr_values),
                require_auth_time: changes.require_auth_time.unwrap_or(now.require_auth_time),
                token_policy: changes
                    .token_policy
                    .map_or(now.token_policy, |given| given.over(now.token_policy)),
                principal: match &changes.principal {
                    // Kept, but checked again when the grants now exchange
                    // or the method now uses a SPIFFE identifier.
                    None => match now.principal {
                        Some(kept)
                            if grants.contains(&GrantType::TokenExchange)
                                || method.uses_workload_identity() =>
                        {
                            Some(principal_of(&state, &tenant, &kept.to_string(), &grants).await?)
                        }
                        kept => kept,
                    },
                    Some(None) => None,
                    Some(Some(given)) => Some(principal_of(&state, &tenant, given, &grants).await?),
                },
                exchange_rules: changes
                    .exchange_rules
                    .map_or(now.exchange_rules, exchange_rules),
                spiffe_id,
                linkerd_identity,
                certificate_subject,
                certificate_bound_access_tokens: changes
                    .tls_client_certificate_bound_access_tokens
                    .unwrap_or(now.certificate_bound_access_tokens),
                dpop_bound_access_tokens: changes
                    .dpop_bound_access_tokens
                    .unwrap_or(now.dpop_bound_access_tokens),
                backchannel_delivery_mode,
                backchannel_notification_endpoint,
                backchannel_signing_algorithm,
                security_profile: match changes.security_profile {
                    None => now.security_profile,
                    Some(None) => None,
                    Some(Some(profile)) => Some(SecurityProfile::parse(&profile).map_err(failed)?),
                },
                // Set by a registration only: a change made here keeps them.
                application_type: now.application_type,
                client_uri: now.client_uri,
                logo_uri: now.logo_uri,
                policy_uri: now.policy_uri,
                tos_uri: now.tos_uri,
                initiate_login_uri: now.initiate_login_uri,
            };
            settings.check_workload_binding().map_err(failed)?;
            let client = state
                .applications
                .change_client(&tenant, id, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ClientBody::from(&client)).into_response())
        }
        .await,
    )
}

/// `POST /clients/{client_id}:disable` and `:enable`.
async fn client_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let disable = "/clients/{client_id}:disable";
            let segment: String = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let Some((id, status, operation)) =
                action(&segment, disable, "/clients/{client_id}:enable")
            else {
                return Err(no_such_action(&state, &tenant, &headers, disable).await);
            };
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: ClientId = id.parse().map_err(|_| client_not_found())?;
            let client = state
                .applications
                .set_client_status(&tenant, id, status, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ClientBody::from(&client)).into_response())
        }
        .await,
    )
}

async fn rotate_secret(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/clients/{client_id}/secrets";
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let asked: NewSecretRequest = optional_body(&bytes)?;
            let value = state
                .applications
                .rotate_client_secret(
                    &tenant,
                    id,
                    RotateSecret {
                        lifetime: days(asked.lifetime_days, DEFAULT_LIFETIME_DAYS),
                        keep_previous_for: days(
                            asked.keep_previous_days,
                            DEFAULT_KEEP_PREVIOUS_DAYS,
                        ),
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            // The new secret is the one made last.
            let client = state
                .applications
                .client(&tenant, id)
                .await
                .map_err(failed)?;
            let newest: Option<&ClientSecret> = client
                .snapshot()
                .secrets
                .iter()
                .max_by_key(|secret| secret.created_at);
            let newest = newest.ok_or_else(secret_not_found)?;
            let made = NewSecretBody {
                id: newest.id.to_string(),
                client_secret: value.expose().to_owned(),
                created_at: written(newest.created_at),
                expires_at: written(newest.expires_at),
            };
            Ok((StatusCode::CREATED, Json(made)).into_response())
        }
        .await,
    )
}

async fn revoke_secret(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let operation = "/clients/{client_id}/secrets/{secret_id}";
            let caller = authorize(&state, &tenant, &headers, "DELETE", operation).await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let secret: ClientSecretId =
                parameter(&parameters, "secret").ok_or_else(secret_not_found)?;
            state
                .applications
                .revoke_client_secret(&tenant, id, secret, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn add_key(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/clients/{client_id}/keys";
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            let new: NewKeyBody = body(&bytes)?;
            let client = state
                .applications
                .add_client_key(&tenant, id, &new.jwk.to_string(), caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(ClientBody::from(&client))).into_response())
        }
        .await,
    )
}

async fn remove_key(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let operation = "/clients/{client_id}/keys/{key_id}";
            let caller = authorize(&state, &tenant, &headers, "DELETE", operation).await?;
            let id: ClientId = parameter(&parameters, "client").ok_or_else(client_not_found)?;
            // Decoded from the path: a `kid` may hold characters a path
            // writes with percent-encoding.
            let key: String = parameter(&parameters, "key").unwrap_or_default();
            state
                .applications
                .remove_client_key(&tenant, id, &key, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

// Resource servers.

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeBody {
    name: String,
    #[serde(default)]
    description: String,
}

impl From<ScopeBody> for ScopeDefinition {
    fn from(scope: ScopeBody) -> Self {
        Self {
            name: scope.name,
            description: scope.description,
        }
    }
}

#[derive(Debug, Serialize)]
struct ResourceServerBody {
    id: String,
    application_id: String,
    audience: String,
    name: String,
    scopes: Vec<ScopeBody>,
    created_at: String,
    updated_at: String,
}

impl From<&ResourceServer> for ResourceServerBody {
    fn from(server: &ResourceServer) -> Self {
        let state = server.snapshot();
        Self {
            id: state.id.to_string(),
            application_id: state.application_id.to_string(),
            audience: state.audience.as_str().to_owned(),
            name: state.settings.name.clone(),
            scopes: state
                .settings
                .scopes
                .iter()
                .map(|scope| ScopeBody {
                    name: scope.name.clone(),
                    description: scope.description.clone(),
                })
                .collect(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewResourceServerBody {
    application_id: String,
    audience: String,
    name: String,
    #[serde(default)]
    scopes: Vec<ScopeBody>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceServerChangesBody {
    name: Option<String>,
    scopes: Option<Vec<ScopeBody>>,
}

async fn list_resource_servers(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/resource-servers").await?;
            let servers = state
                .applications
                .resource_servers(&tenant)
                .await
                .map_err(failed)?;
            let items = servers.iter().map(ResourceServerBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn create_resource_server(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/resource-servers").await?;
            let new: NewResourceServerBody = body(&bytes)?;
            let application_id: ApplicationId = new
                .application_id
                .parse()
                .map_err(|_| application_not_found())?;
            let server = state
                .applications
                .create_resource_server(
                    &tenant,
                    CreateResourceServer {
                        application_id,
                        audience: new.audience,
                        settings: ResourceServerSettings {
                            name: new.name,
                            scopes: new.scopes.into_iter().map(Into::into).collect(),
                        },
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(ResourceServerBody::from(&server))).into_response())
        }
        .await,
    )
}

async fn get_resource_server(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let operation = "/resource-servers/{resource_server_id}";
            authorize(&state, &tenant, &headers, "GET", operation).await?;
            let id: ResourceServerId =
                parameter(&parameters, "resource_server").ok_or_else(resource_server_not_found)?;
            let server = state
                .applications
                .resource_server(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(ResourceServerBody::from(&server)).into_response())
        }
        .await,
    )
}

async fn change_resource_server(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/resource-servers/{resource_server_id}";
            let caller = authorize(&state, &tenant, &headers, "PATCH", operation).await?;
            let id: ResourceServerId =
                parameter(&parameters, "resource_server").ok_or_else(resource_server_not_found)?;
            let changes: ResourceServerChangesBody = body(&bytes)?;
            let current = state
                .applications
                .resource_server(&tenant, id)
                .await
                .map_err(failed)?;
            let now = current.snapshot().settings.clone();
            let settings = ResourceServerSettings {
                name: changes.name.unwrap_or(now.name),
                scopes: changes.scopes.map_or(now.scopes, |given| {
                    given.into_iter().map(Into::into).collect()
                }),
            };
            let server = state
                .applications
                .change_resource_server(&tenant, id, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ResourceServerBody::from(&server)).into_response())
        }
        .await,
    )
}
