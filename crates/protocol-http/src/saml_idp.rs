//! SAML Web Browser SSO for registered applications with an active session.
use crate::{
    RequestAddress,
    form_post::{escaped, form_post_page},
    interaction::{SESSION_COOKIE, cookie},
};
use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, RawQuery, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hodor_federation::api::{
    SamlBrowserRequest, SamlLoginResponse, SamlNameIdFormat, SamlRsaKey,
    identity_provider_metadata, saml_request_id, signing_keys,
};
use hodor_identity::api::IdentityService;
use hodor_kernel::{Actor, Caller, Clock, CorrelationId, PublicKey, RandomSource, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, KeyVersion};
use hodor_oauth::api::{
    ApplicationService, PairwiseSubjects, SamlAdmission, SamlClient, SamlSignOn,
};
use hodor_session::api::SessionService;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Services required to issue SAML assertions.
#[derive(Clone)]
pub struct SamlIdp {
    pub front_channel: Option<crate::FrontChannel>,
    /// Public origin of the installation.
    pub public_url: String,
    /// Tenant application registry and request replay protection.
    pub applications: ApplicationService,
    /// Reads the selected attribute sources.
    pub claims: hodor_oauth::api::ClaimMapping,
    /// Tenant signing keys.
    pub keys: KeyService,
    /// Browser sessions.
    pub sessions: SessionService,
    /// Check that the person can still sign in.
    pub identity: IdentityService,
    /// Application-specific opaque identifiers.
    pub subjects: PairwiseSubjects,
    /// XML identifiers.
    pub random: Arc<dyn RandomSource>,
    /// Issue and expiry times.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SamlIdp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlIdp").finish_non_exhaustive()
    }
}

/// Mount on the tenant router, outside the same-origin interaction API.
pub fn saml_idp_routes(state: SamlIdp) -> Router {
    Router::new()
        .route("/saml/idp/metadata", get(metadata))
        .route(
            "/saml/sp/{alias}/slo",
            get(crate::saml_logout::logout).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route(
            "/saml/idp/slo",
            get(crate::saml_logout::logout).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route(
            "/saml/idp/launch",
            get(launch).head(|| async { StatusCode::METHOD_NOT_ALLOWED }),
        )
        .route("/saml/idp/consent", axum::routing::post(decide))
        .route(
            "/saml/idp/sso",
            get(redirect)
                .head(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .post(posted),
        )
        .layer(DefaultBodyLimit::max(96 * 1024))
        .with_state(state)
}

fn rsa(version: &KeyVersion) -> Option<SamlRsaKey<'_>> {
    if version.algorithm() != KeyAlgorithm::Rs256 {
        return None;
    }
    match version.public_key()? {
        PublicKey::Rsa { modulus, exponent } => Some(SamlRsaKey { modulus, exponent }),
        _ => None,
    }
}

async fn metadata(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
) -> Result<Response, StatusCode> {
    let issuer = address.issuer(&state.public_url);
    state
        .keys
        .ensure_active(&tenant, KeyAlgorithm::Rs256, Caller::system())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let versions = state
        .keys
        .published_keys(&tenant)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let keys: Vec<_> = versions.iter().filter_map(rsa).collect();
    if keys.is_empty() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let xml = identity_provider_metadata(
        &format!("{issuer}/saml/idp/metadata"),
        &format!("{issuer}/saml/idp/sso"),
        &keys,
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/samlmetadata+xml"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        xml,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Launch {
    entity_id: String,
}

/// The browser carries the original inputs across the question. Only their
/// session-bound digest is stored. Reparse and recheck them on return.
#[derive(Serialize, Deserialize)]
enum Start {
    Launch { entity: String, id: String },
    Service { raw: String, redirect: bool },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    ticket: String,
    choice: String,
}

async fn launch(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    headers: HeaderMap,
    axum::extract::Query(input): axum::extract::Query<Launch>,
) -> Result<Response, StatusCode> {
    if input.entity_id.len() > 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let start = Start::Launch {
        entity: input.entity_id,
        id: format!("launch:{}", state.fresh()),
    };
    state.answer(tenant, &address, &headers, start, None).await
}

async fn decide(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    axum::Form(input): axum::Form<Decision>,
) -> Result<Response, StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if query.is_some()
        || headers
            .get(header::ORIGIN)
            .is_some_and(|origin| origin != address.origin(&state.public_url).as_str())
    {
        return Err(bad);
    }
    let approved = match input.choice.as_str() {
        "allow" => true,
        "deny" => false,
        _ => return Err(bad),
    };
    let bytes = URL_SAFE_NO_PAD.decode(&input.ticket).map_err(|_| bad)?;
    let (_, start): (String, Start) = serde_json::from_slice(&bytes).map_err(|_| bad)?;
    state
        .answer(
            tenant,
            &address,
            &headers,
            start,
            Some((input.ticket, approved)),
        )
        .await
}

fn question(
    application: &str,
    client: &SamlClient,
    format: SamlNameIdFormat,
    ticket: &str,
) -> Response {
    let identifier = match format {
        SamlNameIdFormat::Persistent => "An identifier unique to this application",
        SamlNameIdFormat::Transient => "A one-time identifier",
        SamlNameIdFormat::Email => "Your verified email address",
    };
    let mut items = format!("<li>{identifier}</li>");
    if let Some(mappings) = client.release.mappings().as_object() {
        for (name, source) in mappings {
            let kind = source["kind"].as_str().unwrap_or_default();
            let description = source["attribute"].as_str().unwrap_or(kind);
            items.push_str(&format!(
                "<li>{} ({})</li>",
                escaped(name),
                escaped(description)
            ));
        }
    }
    let body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Confirm sign-in</title></head><body><main>
<h1>Sign in to <bdi>{}</bdi>?</h1>
<p>This will share the following information with <bdi>{}</bdi> for this sign-in.</p>
<ul>{items}</ul>
<form method="post" action="consent">
<input type="hidden" name="ticket" value="{ticket}">
<button type="submit" name="choice" value="deny">Cancel</button>
<button type="submit" name="choice" value="allow">Allow once</button>
</form></main></body></html>"#,
        escaped(application),
        escaped(&client.assertion_consumer_service)
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "same-origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        ],
        body,
    )
        .into_response()
}

async fn redirect(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, StatusCode> {
    let start = fields(query.as_deref().unwrap_or_default().as_bytes(), true)
        .ok_or(StatusCode::BAD_REQUEST)?;
    state.answer(tenant, &address, &headers, start, None).await
}

async fn posted(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    bytes: Bytes,
) -> Result<Response, StatusCode> {
    if query.is_some()
        || !headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| {
                s.split(';').next().is_some_and(|mime| {
                    mime.trim()
                        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                })
            })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .answer(
            tenant,
            &address,
            &headers,
            fields(&bytes, false).ok_or(StatusCode::BAD_REQUEST)?,
            None,
        )
        .await
}

fn fields(input: &[u8], redirect: bool) -> Option<Start> {
    if input.len() > 96 * 1024 {
        return None;
    }
    Some(Start::Service {
        raw: std::str::from_utf8(input).ok()?.to_owned(),
        redirect,
    })
}

impl SamlIdp {
    fn fresh(&self) -> String {
        let mut bytes = [0; 20];
        self.random.fill(&mut bytes);
        saml_request_id(bytes)
    }

    async fn answer(
        &self,
        tenant: TenantContext,
        address: &RequestAddress,
        headers: &HeaderMap,
        start: Start,
        decision: Option<(String, bool)>,
    ) -> Result<Response, StatusCode> {
        let bad = StatusCode::BAD_REQUEST;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let issuer = address.issuer(&self.public_url);
        let token = cookie(headers, SESSION_COOKIE).ok_or(StatusCode::UNAUTHORIZED)?;
        let session = self
            .sessions
            .find_by_token(&tenant, token)
            .await
            .map_err(|_| unavailable)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let user = session.user_id();
        let person = self
            .identity
            .get(&tenant, user)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        if !person.may_sign_in() || session.snapshot().host.as_deref() != tenant.host() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (ticket, answer) = match decision {
            Some((ticket, answer)) => (ticket, Some(answer)),
            None => (
                URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&(self.fresh(), &start)).map_err(|_| unavailable)?),
                None,
            ),
        };
        let (request, entity, id, binding) = match start {
            Start::Launch { entity, id } => (None, entity, id, None),
            Start::Service { raw, redirect } => {
                let binding = SamlBrowserRequest::parse(&raw, redirect).ok_or(bad)?;
                let request = binding
                    .login(&format!("{issuer}/saml/idp/sso"), self.clock.now())
                    .ok_or(bad)?;
                let (entity, id) = (request.issuer.clone(), request.id.clone());
                (Some(request), entity, id, Some(binding))
            }
        };
        let relay = binding.as_ref().and_then(SamlBrowserRequest::relay);
        let authenticate = |pins: &[String]| {
            binding
                .as_ref()
                .is_some_and(|b| signing_keys(pins).is_ok_and(|keys| b.authenticates(&keys)))
        };
        let format = request
            .as_ref()
            .map_or(SamlNameIdFormat::Persistent, |r| r.format);
        let email = person
            .primary_identifier(hodor_identity::api::IdentifierKind::Email)
            .filter(|e| e.is_verified());
        if format == SamlNameIdFormat::Email && email.is_none() {
            return Err(bad);
        }
        let caller = Caller {
            actor: Actor::User(user),
            correlation_id: CorrelationId::generate(),
        };
        let admission = self
            .applications
            .accept_saml_request(
                &tenant,
                SamlSignOn {
                    authenticate: &authenticate,
                    issuer: &entity,
                    consumer: request.as_ref().map(|r| r.consumer.as_str()),
                    id: &id,
                    passive: request.as_ref().is_some_and(|r| r.passive),
                    email: format == SamlNameIdFormat::Email,
                    session: session.id(),
                    ticket: &ticket,
                    answer,
                },
                caller,
            )
            .await
            .map_err(|e| match e.kind() {
                hodor_kernel::ErrorKind::Invalid => bad,
                _ => unavailable,
            })?;
        let client = match admission {
            SamlAdmission::Approved(client) => client,
            SamlAdmission::Denied => {
                return Ok((
                    StatusCode::FORBIDDEN,
                    [(header::CACHE_CONTROL, "no-store")],
                    "Sign-in cancelled.",
                )
                    .into_response());
            }
            SamlAdmission::Ask {
                application,
                client,
            } => return Ok(question(&application, &client, format, &ticket)),
        };
        let subject = match format {
            SamlNameIdFormat::Transient => self.fresh(),
            SamlNameIdFormat::Persistent => self
                .subjects
                .saml_subject(&tenant, client.application_id, user)
                .await
                .map_err(|_| unavailable)?,
            SamlNameIdFormat::Email => email.ok_or(bad)?.value.display().to_owned(),
        };
        let attributes = self
            .claims
            .saml_attributes(&tenant, user, &client.release)
            .await
            .map_err(|_| unavailable)?;
        let version = self
            .keys
            .ensure_active(&tenant, KeyAlgorithm::Rs256, Caller::system())
            .await
            .map_err(|_| unavailable)?;
        let keys = self.keys.clone();
        let (response_id, assertion_id) = (self.fresh(), self.fresh());
        let participation = if client.single_logout_service.is_some() {
            let front = self.front_channel.as_ref().ok_or(unavailable)?;
            let sealed = front
                .saml
                .binding(
                    &tenant,
                    session.id(),
                    client.id,
                    &subject,
                    format.uri(),
                    &assertion_id,
                )
                .await?;
            Some((
                tenant.clone(),
                session.id(),
                session.snapshot().absolute_expires_at,
                sealed,
            ))
        } else {
            None
        };
        let encryption = client
            .encryption_certificate
            .as_deref()
            .map(|cert| {
                hodor_federation::api::SamlEncryptionKey::from_certificate(cert).ok_or(unavailable)
            })
            .transpose()?;
        let recipient = client.assertion_consumer_service;
        let target = recipient.clone();
        // xml-sec's signer is synchronous. Keep its work off the async
        // executor and delegate both signatures to the tenant key provider.
        let clock = self.clock.clone();
        let signed = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Handle::current();
            SamlLoginResponse {
                issuer: &format!("{issuer}/saml/idp/metadata"),
                audience: &client.entity_id,
                recipient: &target,
                request: request.as_ref(),
                attributes: &attributes,
                subject: &subject,
                response_id: &response_id,
                assertion_id: &assertion_id,
                authenticated: session.snapshot().signed_in_at,
                now: clock.now(),
                expires: session.expires_at(),
            }
            .signed_for(
                rsa(&version)?,
                |data| {
                    let signature = runtime
                        .block_on(keys.sign(&tenant, KeyAlgorithm::Rs256, data))
                        .ok()?;
                    (signature.key_version_id == version.id()).then_some(signature.bytes)
                },
                encryption.as_ref(),
            )
        })
        .await
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
        if let Some((tenant, session, expires, sealed)) = participation {
            self.applications
                .remember_saml_session(&tenant, client.id, session, sealed, expires)
                .await
                .map_err(|_| unavailable)?;
        }
        let mut parameters = vec![("SAMLResponse", signed.as_str())];
        if let Some(value) = relay {
            parameters.push(("RelayState", value));
        }
        Ok(form_post_page(&recipient, &parameters))
    }
}
