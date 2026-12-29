//! SAML Web Browser SSO for first-party applications with an active session.
use crate::{
    RequestAddress,
    form_post::form_post_page,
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
use hodor_federation::api::{
    SamlLoginResponse, SamlNameIdFormat, SamlRsaKey, identity_provider_metadata, login_request,
    saml_request_id,
};
use hodor_identity::api::IdentityService;
use hodor_kernel::{Actor, Caller, Clock, CorrelationId, PublicKey, RandomSource, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, KeyVersion};
use hodor_oauth::api::{ApplicationService, PairwiseSubjects};
use hodor_session::api::SessionService;
use std::sync::Arc;

/// Services required to issue SAML assertions.
#[derive(Clone)]
pub struct SamlIdp {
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

async fn redirect(
    State(state): State<SamlIdp>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response, StatusCode> {
    state
        .answer(
            tenant,
            &address,
            &headers,
            query.as_deref().unwrap_or_default().as_bytes(),
            true,
        )
        .await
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
        .answer(tenant, &address, &headers, &bytes, false)
        .await
}

fn fields(input: &[u8]) -> Option<(String, Option<String>)> {
    if input.len() > 96 * 1024 {
        return None;
    }
    let (mut request, mut relay) = (None, None);
    for (name, value) in form_urlencoded::parse(input) {
        match name.as_ref() {
            "SAMLRequest" if request.is_none() => request = Some(value.into_owned()),
            "RelayState"
                if relay.is_none() && value.len() <= 80 && !value.chars().any(char::is_control) =>
            {
                relay = Some(value.into_owned())
            }
            _ => return None,
        }
    }
    Some((request?, relay))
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
        input: &[u8],
        redirect: bool,
    ) -> Result<Response, StatusCode> {
        let bad = StatusCode::BAD_REQUEST;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let issuer = address.issuer(&self.public_url);
        let (value, relay) = fields(input).ok_or(bad)?;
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
        let now = self.clock.now();
        let request =
            login_request(&value, redirect, &format!("{issuer}/saml/idp/sso"), now).ok_or(bad)?;
        let caller = Caller {
            actor: Actor::User(user),
            correlation_id: CorrelationId::generate(),
        };
        let client = self
            .applications
            .accept_saml_request(
                &tenant,
                &request.issuer,
                &request.consumer,
                &request.id,
                caller,
            )
            .await
            .map_err(|e| match e.kind() {
                hodor_kernel::ErrorKind::Invalid => bad,
                _ => unavailable,
            })?;
        let subject = match request.format {
            SamlNameIdFormat::Transient => self.fresh(),
            SamlNameIdFormat::Persistent => self
                .subjects
                .saml_subject(&tenant, client.application_id, user)
                .await
                .map_err(|_| unavailable)?,
            SamlNameIdFormat::Email => person
                .primary_identifier(hodor_identity::api::IdentifierKind::Email)
                .filter(|email| client.release.email_name_id && email.is_verified())
                .ok_or(bad)?
                .value
                .display()
                .to_owned(),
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
                request: Some(&request),
                attributes: &attributes,
                subject: &subject,
                response_id: &response_id,
                assertion_id: &assertion_id,
                authenticated: session.snapshot().signed_in_at,
                now: clock.now(),
                expires: session.expires_at(),
            }
            .signed(rsa(&version)?, |data| {
                let signature = runtime
                    .block_on(keys.sign(&tenant, KeyAlgorithm::Rs256, data))
                    .ok()?;
                (signature.key_version_id == version.id()).then_some(signature.bytes)
            })
        })
        .await
        .map_err(|_| unavailable)?
        .ok_or(unavailable)?;
        let mut parameters = vec![("SAMLResponse", signed.as_str())];
        if let Some(value) = relay.as_deref() {
            parameters.push(("RelayState", value));
        }
        Ok(form_post_page(&recipient, &parameters))
    }
}
