//! The authorization endpoint of OAuth 2.x: where a client sends a
//! person's browser to ask for an authorization code, an ID token, or
//! both, answered in the query, in the fragment or with the page of
//! `form_post`, each plain or signed as JWT Secured Authorization Response
//! Mode writes it.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Authorization
//! endpoint". These handlers translate between HTTP and the OAuth and
//! session contexts; the rules are the OAuth context's.

use crate::address::RequestAddress;
use crate::check_session::{
    BROWSER_STATE_COOKIE, browser_state_cookie, check_session, check_session_origin,
};
use crate::form_post::form_post_page;
use crate::interaction::{
    SESSION_COOKIE, SIGN_IN_COOKIE_SECONDS, cookie, set_cookie, sign_in_cookie,
};
use crate::problem::Problem;
use crate::request::ClientAddress;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use hodor_authentication::api::{AuthenticationService, StepUp, StepUpRequest};
use hodor_kernel::{Actor, Caller, CorrelationId, TenantContext, Timestamp};
use hodor_oauth::api::{
    AuthorizationCodeService, AuthorizationError, AuthorizationParameters, AuthorizationRefusal,
    AuthorizationRequest, BrowserState, BrowserStateCookie, ClientId, ConsentAnswer,
    ConsentService, PENDING_LIFETIME, PendingAuthorizationId, Proof, ResponseMode,
    SIGNED_ANSWER_PARAMETER, SessionDecision, SignedInPerson, TokenService,
};
use hodor_session::api::{Assurance, ClientInfo, Session, SessionService};
use hodor_tenant::api::{AssuranceLevels, AssuranceRequirement, RegistrationPolicy, TenantService};

/// The cookie that holds a pending authorization request's identifier and
/// the secret that binds it to the browser.
pub(crate) const AUTHORIZATION_COOKIE: &str = "__Secure-hodor_authorization";

/// What the authorization endpoint needs.
#[derive(Clone)]
pub struct AuthorizationState {
    /// The use cases of the endpoint.
    pub authorization: AuthorizationCodeService,
    /// The use cases of consent, to decide whether the person is asked.
    pub consents: ConsentService,
    /// The session use cases, to find who the browser is signed in as.
    pub sessions: SessionService,
    /// Says what a session's methods amount to, and starts step-ups.
    pub authentication: AuthenticationService,
    /// The tenant's assurance levels.
    pub tenants: TenantService,
    /// The address people reach this installation at, without a path. The
    /// issuer of a tenant is this address followed by `/tenants/{slug}`.
    pub public_url: String,
    /// Signs the ID tokens that come through the browser, and the signed
    /// answers of JWT Secured Authorization Response Mode. Without it, as
    /// without tenants' keys, a request for a type that returns one is
    /// answered `server_error`, and a signed answer is never sent.
    pub id_tokens: Option<TokenService>,
}

impl std::fmt::Debug for AuthorizationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationState").finish_non_exhaustive()
    }
}

/// The routes of the authorization endpoint, with the
/// `check_session_iframe` of session management, to be mounted under a
/// tenant at `/oauth2`.
pub fn authorization_routes(state: AuthorizationState) -> Router {
    Router::new()
        .route(
            "/authorize",
            get(authorize_by_query).post(authorize_by_form),
        )
        .route("/authorize/resume", get(resume))
        .route("/check-session", get(check_session))
        .route("/check-session/origin", get(check_session_origin))
        .with_state(state)
}

/// The address the pages go to after a completed sign-in, when this
/// browser holds a pending authorization request of the tenant.
pub(crate) fn waiting(headers: &HeaderMap, here: &RequestAddress) -> Option<String> {
    cookie(headers, AUTHORIZATION_COOKIE)
        .filter(|value| !value.is_empty())
        .map(|_| format!("{here}/oauth2/authorize/resume"))
}

/// Hodor's own page, for a request that cannot be answered at its
/// redirect address. It names the reason by its code and holds no script.
pub(crate) fn error_page(code: &'static str) -> Response {
    let body = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>This request cannot be answered</title>\n</head>\n<body>\n\
         <h1>This request cannot be answered</h1>\n\
         <p>The application that sent you here made a request that Hodor cannot answer. \
         Go back to the application and try again; if this happens again, tell whoever \
         runs it.</p>\n<p>Reason: <code>{code}</code></p>\n</body>\n</html>\n"
    );
    let mut response = (StatusCode::BAD_REQUEST, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// Sends the browser to `uri` with `parameters` added to its query.
pub(crate) fn redirect_to(uri: &str, parameters: &[(&str, &str)]) -> Response {
    answer_at(uri, ResponseMode::Query, parameters)
}

/// Gives the client `parameters` at `uri` as the response mode `mode`
/// carries them: added to its query or as its fragment, written as a form
/// is, by a redirect, or posted by the page of `form_post`. A registered
/// address has no fragment of its own. A signed mode carries what it is
/// given as its plain mode does: see [`respond`].
pub(crate) fn answer_at(uri: &str, mode: ResponseMode, parameters: &[(&str, &str)]) -> Response {
    let separator = match mode.carrier() {
        ResponseMode::FormPost => return form_post_page(uri, parameters),
        ResponseMode::Query if uri.contains('?') => '&',
        ResponseMode::Fragment => '#',
        _ => '?',
    };
    let mut query = form_urlencoded::Serializer::new(String::new());
    for (name, value) in parameters {
        query.append_pair(name, value);
    }
    let location = format!("{uri}{separator}{}", query.finish());
    match HeaderValue::from_str(&location) {
        Ok(location) => {
            let mut response = StatusCode::FOUND.into_response();
            response.headers_mut().insert(header::LOCATION, location);
            response
        }
        // A registered address is printable ASCII; this cannot happen.
        Err(_) => error_page("oauth.authorization_redirect_uri_unregistered"),
    }
}

/// Gives `client_id` the answer `parameters` at `uri` in the response mode
/// `mode`: as they are in a plain mode; in a mode of JWT Secured
/// Authorization Response Mode, as one JSON Web Token signed by the tenant
/// for the client, in `response` alone. When the answer cannot be signed,
/// nothing is sent to the client: Hodor's own page says so, and the logs
/// say why. See `docs/architecture/contexts/oauth.md`, "Signed answers".
async fn respond(
    state: &AuthorizationState,
    tenant: &TenantContext,
    here: &RequestAddress,
    client_id: ClientId,
    uri: &str,
    mode: ResponseMode,
    parameters: &[(&str, &str)],
) -> Response {
    if !mode.is_signed() {
        return answer_at(uri, mode, parameters);
    }
    let Some(signer) = &state.id_tokens else {
        tracing::error!("no signed answer was sent: nothing signs here");
        return error_page(UNSIGNED_ANSWER);
    };
    match signer
        .signed_authorization_response(
            tenant,
            &here.issuer(&state.public_url),
            client_id,
            parameters,
        )
        .await
    {
        Ok(Ok(signed)) => answer_at(uri, mode, &[(SIGNED_ANSWER_PARAMETER, &signed)]),
        Ok(Err(reason)) => {
            tracing::error!(reason, "no signed answer was sent");
            error_page(UNSIGNED_ANSWER)
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The reason on Hodor's own page when a signed answer could not be made.
const UNSIGNED_ANSWER: &str = "oauth.authorization_response_unsigned";

/// Sends `error` back to its client, in its mode, signed when the mode is
/// one of JWT Secured Authorization Response Mode.
async fn redirect_error(
    state: &AuthorizationState,
    tenant: &TenantContext,
    here: &RequestAddress,
    error: &AuthorizationError,
) -> Response {
    let issuer = here.issuer(&state.public_url);
    let mut parameters = vec![
        ("error", error.error),
        ("error_description", error.description.as_ref()),
    ];
    if let Some(state) = &error.state {
        parameters.push(("state", state));
    }
    parameters.push(("iss", &issuer));
    respond(
        state,
        tenant,
        here,
        error.client_id,
        &error.redirect_uri,
        error.mode,
        &parameters,
    )
    .await
}

/// Sends `access_denied` back to the client of `request`.
async fn deny(
    state: &AuthorizationState,
    tenant: &TenantContext,
    answered: (&RequestAddress, &Answering),
    request: &AuthorizationRequest,
    description: &'static str,
) -> Response {
    refuse(
        state,
        tenant,
        answered,
        request,
        &error_for(request, "access_denied", description),
    )
    .await
}

/// What every answer of one request at the redirect address carries
/// besides its own parameters: the issuer, and, in a tenant that turns
/// session management on, the browser state its `session_state` is made
/// from. Also what the answer writes to the cookie of the browser state.
/// See `docs/architecture/contexts/oauth.md`, "Session management".
struct Answering {
    issuer: String,
    /// Whether the tenant turns session management on.
    managed: bool,
    /// The browser state of the answers, none without a session.
    browser_state: Option<BrowserState>,
    /// The cookie of the browser state to write, if any.
    cookie: Option<String>,
}

impl Answering {
    /// For a browser whose session of the tenant, valid now, is `session`.
    fn new(
        state: &AuthorizationState,
        here: &RequestAddress,
        headers: &HeaderMap,
        managed: bool,
        session: Option<&Session>,
    ) -> Self {
        let issuer = here.issuer(&state.public_url);
        if !managed {
            return Self {
                issuer,
                managed,
                browser_state: None,
                cookie: None,
            };
        }
        let answer = state
            .authorization
            .browser_state(session.is_some(), cookie(headers, BROWSER_STATE_COOKIE));
        let cookie = match &answer.cookie {
            BrowserStateCookie::Keep | BrowserStateCookie::Nothing => None,
            BrowserStateCookie::Set(made) => {
                // Up to the session's absolute end: the cookie never
                // outlives the session it was made for.
                let life = session.map_or(0, |session| {
                    (session.snapshot().absolute_expires_at - state.authorization.now())
                        .whole_seconds()
                        .max(0)
                });
                Some(browser_state_cookie(here, made.as_str(), life))
            }
            BrowserStateCookie::Forget => Some(browser_state_cookie(here, "", 0)),
        };
        Self {
            issuer,
            managed,
            browser_state: answer.state,
            cookie,
        }
    }

    /// The `session_state` of an answer to `request`, if it carries one.
    fn session_state(
        &self,
        state: &AuthorizationState,
        request: &AuthorizationRequest,
    ) -> Option<String> {
        if !self.managed {
            return None;
        }
        state
            .authorization
            .session_state(request, self.browser_state.as_ref())
    }

    /// Writes the cookie of the browser state to `response`, when the
    /// answer changes it.
    fn write_cookie(&self, response: &mut Response) {
        if let Some(value) = &self.cookie {
            set_cookie(response, value);
        }
    }
}

/// Refuses `request`, read in full, at its redirect address, in its mode:
/// the error, `state`, `iss` and, when the tenant turns session management
/// on, `session_state`.
async fn refuse(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    request: &AuthorizationRequest,
    error: &AuthorizationError,
) -> Response {
    let mut parameters = vec![
        ("error", error.error),
        ("error_description", error.description.as_ref()),
    ];
    if let Some(value) = &error.state {
        parameters.push(("state", value));
    }
    parameters.push(("iss", &answering.issuer));
    let session_state = answering.session_state(state, request);
    if let Some(value) = &session_state {
        parameters.push(("session_state", value));
    }
    respond(
        state,
        tenant,
        here,
        error.client_id,
        &error.redirect_uri,
        error.mode,
        &parameters,
    )
    .await
}

fn error_for(
    request: &AuthorizationRequest,
    error: &'static str,
    description: impl Into<std::borrow::Cow<'static, str>>,
) -> AuthorizationError {
    AuthorizationError {
        client_id: request.client_id,
        redirect_uri: request.redirect_uri.clone(),
        error,
        description: description.into(),
        state: request.state.clone(),
        mode: request.response_mode,
    }
}

/// Who the browser is signed in as, by its session cookie.
async fn signed_in(
    state: &AuthorizationState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<Option<Session>, Box<Response>> {
    let Some(token) = cookie(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    state
        .sessions
        .find_by_token(tenant, token)
        .await
        .map_err(|error| Box::new(Problem::from(error).into_response()))
}

/// The requirement of a tenant's level, as the session context names it.
pub(crate) const fn assurance_for(requirement: AssuranceRequirement) -> Assurance {
    match requirement {
        AssuranceRequirement::SingleFactor => Assurance::SingleFactor,
        AssuranceRequirement::MultiFactor => Assurance::MultiFactor,
        AssuranceRequirement::PhishingResistant => Assurance::PhishingResistant,
    }
}

/// An assurance, as a tenant's levels name it.
pub(crate) const fn requirement_for(assurance: Assurance) -> AssuranceRequirement {
    match assurance {
        Assurance::SingleFactor => AssuranceRequirement::SingleFactor,
        Assurance::MultiFactor => AssuranceRequirement::MultiFactor,
        Assurance::PhishingResistant => AssuranceRequirement::PhishingResistant,
    }
}

/// What a session is worth to a request: the person with the methods that
/// count, the assurance the request asks for, and whether the methods
/// reach it.
struct Standing {
    person: SignedInPerson,
    asked: Option<Assurance>,
    enough: bool,
}

async fn standing(
    state: &AuthorizationState,
    tenant: &TenantContext,
    request: &AuthorizationRequest,
    session: &Session,
    now: Timestamp,
    received_at: Option<Timestamp>,
) -> Result<Standing, Box<Response>> {
    let levels: AssuranceLevels = state
        .tenants
        .get(tenant)
        .await
        .map_err(|error| Box::new(Problem::from(error).into_response()))?
        .snapshot()
        .settings
        .authentication
        .assurance_levels
        .clone();
    let proofs: Vec<Proof> = session
        .proofs()
        .into_iter()
        .map(|(method, proven_at)| Proof {
            method: method.to_owned(),
            proven_at,
        })
        .collect();
    let counting = request.counting(&proofs, now, received_at);
    let methods: Vec<String> = counting.iter().map(|proof| proof.method.clone()).collect();
    let signed_in_at = counting
        .iter()
        .map(|proof| proof.proven_at)
        .max()
        .unwrap_or(session.snapshot().signed_in_at);
    let reached = state.authentication.assurance_of(&methods);
    let asked = request
        .acr_values
        .as_deref()
        .and_then(|values| levels.asked(values))
        .map(assurance_for);
    let enough = asked.is_none_or(|asked| reached >= Some(asked));
    let acr = reached
        .and_then(|reached| levels.reached(requirement_for(reached)))
        .map(str::to_owned);
    Ok(Standing {
        person: SignedInPerson {
            user_id: session.user_id(),
            session_id: session.id(),
            signed_in_at,
            methods,
            acr,
        },
        asked,
        enough,
    })
}

async fn issue(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    request: &AuthorizationRequest,
    person: &SignedInPerson,
) -> Response {
    let caller = Caller {
        actor: Actor::User(person.user_id),
        correlation_id: CorrelationId::generate(),
    };
    // What the `claims` parameter may give claims of.
    let consented = match state
        .consents
        .consented_scopes(tenant, request, person)
        .await
    {
        Ok(consented) => consented,
        Err(error) => return Problem::from(error).into_response(),
    };
    let issuer = &answering.issuer;
    let kind = request.response_type;
    // A token through the browser needs the tenant's keys: without them,
    // nothing is made for a request that asks for one.
    let signer = match (
        kind.returns_id_token() || kind.returns_access_token(),
        &state.id_tokens,
    ) {
        (true, None) => {
            let error = error_for(request, "server_error", "tokens cannot be signed here");
            return refuse(state, tenant, (here, answering), request, &error).await;
        }
        (_, signer) => signer,
    };
    // A request kept while the person signed in is answered only if the
    // client is still marked as it was: nothing is made otherwise.
    match state.authorization.still_answerable(tenant, request).await {
        Ok(None) => {}
        Ok(Some(error)) => return refuse(state, tenant, (here, answering), request, &error).await,
        Err(error) => return Problem::from(error).into_response(),
    }
    let answer = match state
        .authorization
        .answer(tenant, request, person, &consented, caller)
        .await
    {
        Ok(answer) => answer,
        Err(error) => return Problem::from(error).into_response(),
    };
    let code = answer.code.as_ref().map(|code| code.expose().to_owned());
    let access_token = match (signer, &answer.grant) {
        (Some(signer), Some(grant)) if kind.returns_access_token() => match signer
            .browser_access_token(
                tenant,
                issuer,
                request,
                grant,
                person,
                caller.correlation_id,
            )
            .await
        {
            Ok(Ok(token)) => Some(token),
            Ok(Err(refusal)) => {
                tracing::error!(reason = refusal.reason, "no access token was signed");
                let error = error_for(request, refusal.error, refusal.description);
                return refuse(state, tenant, (here, answering), request, &error).await;
            }
            Err(error) => return Problem::from(error).into_response(),
        },
        _ => None,
    };
    let id_token = match (signer, &answer.grant) {
        (Some(signer), Some(grant)) if kind.returns_id_token() => match signer
            .browser_id_token(
                tenant,
                issuer,
                request,
                grant,
                person,
                code.as_deref(),
                access_token
                    .as_ref()
                    .map(|token| token.access_token.expose().as_str()),
            )
            .await
        {
            Ok(Ok(token)) => Some(token),
            Ok(Err(refusal)) => {
                tracing::error!(reason = refusal.reason, "no ID token was signed");
                let error = error_for(request, "server_error", "the ID token was not signed");
                return refuse(state, tenant, (here, answering), request, &error).await;
            }
            Err(error) => return Problem::from(error).into_response(),
        },
        _ => None,
    };
    let mut parameters = Vec::new();
    if let Some(code) = &code {
        parameters.push(("code", code.as_str()));
    }
    // The scope is always written: it may differ from what was asked.
    let expires_in = access_token
        .as_ref()
        .map(|token| token.expires_in.to_string());
    if let (Some(token), Some(expires_in)) = (&access_token, &expires_in) {
        parameters.push(("access_token", token.access_token.expose().as_str()));
        parameters.push(("token_type", "Bearer"));
        parameters.push(("expires_in", expires_in));
        parameters.push(("scope", &token.scope));
    }
    if let Some(token) = &id_token {
        parameters.push(("id_token", token.expose().as_str()));
    }
    if let Some(value) = &request.state {
        parameters.push(("state", value));
    }
    parameters.push(("iss", issuer));
    let session_state = answering.session_state(state, request);
    if let Some(value) = &session_state {
        parameters.push(("session_state", value));
    }
    respond(
        state,
        tenant,
        here,
        request.client_id,
        &request.redirect_uri,
        request.response_mode,
        &parameters,
    )
    .await
}

/// Issues a code for a person whose session is enough, or, when they must
/// be asked first, keeps the request and sends the browser to the consent
/// page. A person who is not a member of the organization the request
/// names is sent back with `access_denied`. Returns the answer and whether
/// it set the cookie of a request it keeps.
async fn proceed(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    request: AuthorizationRequest,
    person: &SignedInPerson,
) -> (Response, bool) {
    // The organization first: nobody is asked to agree to what they could
    // not be given.
    match state
        .authorization
        .admits(tenant, &request, person.user_id)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            let error = error_for(
                &request,
                "access_denied",
                "the person is not a member of the organization",
            );
            return (
                refuse(state, tenant, (here, answering), &request, &error).await,
                false,
            );
        }
        Err(error) => return (Problem::from(error).into_response(), false),
    }
    let ask = match state.consents.must_ask(tenant, &request, person).await {
        Ok(ask) => ask,
        Err(error) => return (Problem::from(error).into_response(), false),
    };
    if !ask {
        return (
            issue(state, tenant, (here, answering), &request, person).await,
            false,
        );
    }
    if request.prompts("none") {
        let error = error_for(
            &request,
            "consent_required",
            "the person must be asked for consent",
        );
        return (
            refuse(state, tenant, (here, answering), &request, &error).await,
            false,
        );
    }
    let location = consent_address(here, &request);
    match state.consents.hold(tenant, request, person).await {
        Ok((id, secret)) => {
            let mut response = redirect_to_path(&location);
            set_cookie(
                &mut response,
                &authorization_cookie(
                    here,
                    &format!("{id}.{}", secret.expose()),
                    PENDING_LIFETIME.whole_seconds(),
                ),
            );
            (response, true)
        }
        Err(error) => (Problem::from(error).into_response(), false),
    }
}

/// The consent page, given the request's `ui_locales`.
fn consent_address(here: &RequestAddress, request: &AuthorizationRequest) -> String {
    match &request.ui_locales {
        Some(locales) => {
            let mut query = form_urlencoded::Serializer::new(String::new());
            query.append_pair("ui_locales", locales);
            format!("{here}/account/consent?{}", query.finish())
        }
        None => format!("{here}/account/consent"),
    }
}

fn authorization_cookie(here: &RequestAddress, value: &str, max_age: i64) -> String {
    format!(
        "{}={value}; Path={}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict",
        here.cookie_name(AUTHORIZATION_COOKIE),
        here.cookie_path("")
    )
}

fn client_of(headers: &HeaderMap, address: Option<std::net::IpAddr>) -> ClientInfo {
    ClientInfo {
        address: address.map(|a| a.to_string()),
        description: headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    }
}

/// Keeps the request while the person signs in or steps up, and sends the
/// browser to the sign-in page with the authorization cookie, and the
/// sign-in cookie of a step-up when one was started.
async fn hold(
    state: &AuthorizationState,
    tenant: &TenantContext,
    here: &RequestAddress,
    request: AuthorizationRequest,
    step_up: Option<String>,
) -> Response {
    let location = if request.asks_to_register() {
        register_address(here, &request)
    } else {
        sign_in_address(here, &request)
    };
    match state.authorization.hold(tenant, request).await {
        Ok((id, secret)) => {
            let mut response = redirect_to_path(&location);
            set_cookie(
                &mut response,
                &authorization_cookie(
                    here,
                    &format!("{id}.{}", secret.expose()),
                    PENDING_LIFETIME.whole_seconds(),
                ),
            );
            if let Some(handle) = step_up {
                set_cookie(
                    &mut response,
                    &sign_in_cookie(here, &handle, SIGN_IN_COOKIE_SECONDS),
                );
            }
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// Starts a step-up of `session`, carrying `carried`, to what the request
/// asks for; answers `unmet_authentication_requirements` when the person
/// cannot reach it.
#[allow(clippy::too_many_arguments)]
async fn step_up(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    client: ClientInfo,
    request: AuthorizationRequest,
    session: &Session,
    standing: Standing,
    carried: Vec<String>,
) -> Response {
    let asked = StepUpRequest {
        session_id: session.id(),
        user_id: session.user_id(),
        carried,
        demanded: standing.asked,
    };
    match state
        .authentication
        .start_step_up(tenant, client, asked)
        .await
    {
        Ok(StepUp::Started(started)) => {
            let handle = format!("{}.{}", started.transaction_id, started.secret.expose());
            hold(state, tenant, here, request, Some(handle)).await
        }
        Ok(StepUp::Unreachable) => {
            let mut response = refuse(
                state,
                tenant,
                (here, answering),
                &request,
                &error_for(
                    &request,
                    "unmet_authentication_requirements",
                    "the person cannot reach the assurance asked for",
                ),
            )
            .await;
            forget_authorization(&mut response, here);
            response
        }
        // The session reaches what the step-up would demand: nothing to ask.
        Ok(StepUp::NotNeeded) => {
            let (mut response, kept) =
                proceed(state, tenant, (here, answering), request, &standing.person).await;
            if !kept {
                forget_authorization(&mut response, here);
            }
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The checks of a request that read the tenant, made once the others
/// passed: `prompt=create` against its registration policy, then
/// `id_token_hint` against its published keys.
async fn check_against_tenant(
    state: &AuthorizationState,
    tenant: &TenantContext,
    here: &RequestAddress,
    request: AuthorizationRequest,
) -> Result<AuthorizationRequest, Box<Response>> {
    if request.asks_to_register() {
        let open = match state.tenants.get(tenant).await {
            Ok(found) => found.snapshot().settings.registration == RegistrationPolicy::Open,
            Err(error) => return Err(Box::new(Problem::from(error).into_response())),
        };
        if let Some(error) = request.registration_refusal(open) {
            return Err(Box::new(redirect_error(state, tenant, here, &error).await));
        }
    }
    match state
        .authorization
        .check_hint(tenant, &here.issuer(&state.public_url), request)
        .await
    {
        Ok(Ok(request)) => Ok(request),
        Ok(Err((refusal, reason))) => {
            tracing::info!(reason, "an id_token_hint was refused");
            Err(Box::new(match refusal {
                AuthorizationRefusal::NotRedirectable(code) => error_page(code),
                AuthorizationRefusal::Redirect(error) => {
                    redirect_error(state, tenant, here, &error).await
                }
            }))
        }
        Err(error) => Err(Box::new(Problem::from(error).into_response())),
    }
}

/// Whether the browser's session may answer `request`: it is the person
/// its `id_token_hint` names, when it has one.
async fn hinted_person(
    state: &AuthorizationState,
    tenant: &TenantContext,
    request: &AuthorizationRequest,
    session: &Session,
) -> Result<bool, Box<Response>> {
    state
        .authorization
        .hint_names(tenant, request, session.user_id())
        .await
        .map_err(|error| Box::new(Problem::from(error).into_response()))
}

async fn authorize(
    state: &AuthorizationState,
    tenant: &TenantContext,
    here: &RequestAddress,
    headers: &HeaderMap,
    client: ClientInfo,
    parameters: &AuthorizationParameters,
) -> Response {
    let (policy, managed) = match state.tenants.get(tenant).await {
        Ok(found) => {
            let settings = &found.snapshot().settings;
            (
                crate::token::pushed_policy(settings),
                settings.session_management.enabled,
            )
        }
        Err(error) => return Problem::from(error).into_response(),
    };
    let session = match signed_in(state, tenant, headers).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let answering = Answering::new(state, here, headers, managed, session.as_ref());
    let mut response = authorize_with(
        state,
        tenant,
        (here, &answering),
        client,
        parameters,
        &policy,
        session,
    )
    .await;
    answering.write_cookie(&mut response);
    response
}

/// Answers a request for a browser whose session of the tenant, valid now,
/// is `session`.
async fn authorize_with(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    client: ClientInfo,
    parameters: &AuthorizationParameters,
    policy: &hodor_oauth::api::PushedRequestPolicy,
    session: Option<Session>,
) -> Response {
    let request = match state
        .authorization
        .check(tenant, &answering.issuer, parameters, policy)
        .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(AuthorizationRefusal::NotRedirectable(code))) => return error_page(code),
        Ok(Err(AuthorizationRefusal::Redirect(error))) => {
            return redirect_error(state, tenant, here, &error).await;
        }
        Err(error) => return Problem::from(error).into_response(),
    };
    let request = match check_against_tenant(state, tenant, here, request).await {
        Ok(request) => request,
        Err(response) => return *response,
    };
    // A session of another person than the hint names answers nothing: as
    // without a session, the person signs in.
    let session = match session {
        Some(session) => match hinted_person(state, tenant, &request, &session).await {
            Ok(true) => Some(session),
            Ok(false) if request.prompts("none") => {
                return refuse(
                    state,
                    tenant,
                    (here, answering),
                    &request,
                    &error_for(
                        &request,
                        "login_required",
                        "the person signed in is not the one id_token_hint names",
                    ),
                )
                .await;
            }
            Ok(false) => None,
            Err(response) => return *response,
        },
        None => None,
    };
    // A session of another person than the `sub` the request asked for
    // through `claims` is not used either: the person signs in again.
    let session = match session {
        Some(session) => match state
            .authorization
            .names_another(tenant, &request, session.user_id())
            .await
        {
            Ok(false) => Some(session),
            Ok(true) => None,
            Err(error) => return Problem::from(error).into_response(),
        },
        None => None,
    };
    let now = state.authorization.now();
    let standing = match &session {
        Some(session) => match standing(state, tenant, &request, session, now, None).await {
            Ok(standing) => Some(standing),
            Err(response) => return *response,
        },
        None => None,
    };
    let decision = request.decide(
        session.is_some(),
        standing
            .as_ref()
            .map_or(&[][..], |standing| standing.person.methods.as_slice()),
        standing.as_ref().is_some_and(|standing| standing.enough),
    );
    match (decision, session, standing) {
        (SessionDecision::Issue, Some(_), Some(standing)) => {
            proceed(state, tenant, (here, answering), request, &standing.person)
                .await
                .0
        }
        (SessionDecision::StepUp { carried }, Some(session), Some(standing)) => {
            step_up(
                state,
                tenant,
                (here, answering),
                client,
                request,
                &session,
                standing,
                carried,
            )
            .await
        }
        (SessionDecision::SignIn, _, _) => hold(state, tenant, here, request, None).await,
        (
            SessionDecision::LoginRequired
            | SessionDecision::Issue
            | SessionDecision::StepUp { .. },
            _,
            _,
        ) => {
            refuse(
                state,
                tenant,
                (here, answering),
                &request,
                &error_for(&request, "login_required", "the person is not signed in"),
            )
            .await
        }
    }
}

/// The sign-in page, told that an application's request waits for it and
/// given the request's `login_hint` and `ui_locales`.
fn sign_in_address(here: &RequestAddress, request: &AuthorizationRequest) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("continue", "authorization");
    if let Some(hint) = &request.login_hint {
        query.append_pair("login_hint", hint);
    }
    if let Some(hint) = &request.domain_hint {
        query.append_pair("domain_hint", hint);
    }
    if let Some(locales) = &request.ui_locales {
        query.append_pair("ui_locales", locales);
    }
    format!("{here}/account/sign-in?{}", query.finish())
}

/// The registration page, for `prompt=create`, told that an application's
/// request waits for the person and given the request's `ui_locales`.
fn register_address(here: &RequestAddress, request: &AuthorizationRequest) -> String {
    let mut query = form_urlencoded::Serializer::new(String::new());
    query.append_pair("continue", "authorization");
    if let Some(locales) = &request.ui_locales {
        query.append_pair("ui_locales", locales);
    }
    format!("{here}/account/register?{}", query.finish())
}

fn redirect_to_path(path: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(location) = HeaderValue::from_str(path) {
        response.headers_mut().insert(header::LOCATION, location);
    }
    response
}

async fn authorize_by_query(
    documents: Option<Extension<crate::ClientDocuments>>,
    State(state): State<AuthorizationState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    address: Option<Extension<ClientAddress>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(pairs) = crate::client_documents::resolve(
        documents,
        &tenant,
        &here.issuer(&state.public_url),
        query.unwrap_or_default().as_bytes(),
        false,
    )
    .await
    else {
        return error_page("oauth.authorization_client_unknown");
    };
    let parameters = AuthorizationParameters::from_pairs(pairs);
    let client = client_of(&headers, address.and_then(|Extension(ClientAddress(a))| a));
    authorize(&state, &tenant, &here, &headers, client, &parameters).await
}

async fn authorize_by_form(
    documents: Option<Extension<crate::ClientDocuments>>,
    State(state): State<AuthorizationState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    address: Option<Extension<ClientAddress>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return error_page("oauth.authorization_form_expected");
    }
    let Some(pairs) = crate::client_documents::resolve(
        documents,
        &tenant,
        &here.issuer(&state.public_url),
        &body,
        false,
    )
    .await
    else {
        return error_page("oauth.authorization_client_unknown");
    };
    let parameters = AuthorizationParameters::from_pairs(pairs);
    let client = client_of(&headers, address.and_then(|Extension(ClientAddress(a))| a));
    authorize(&state, &tenant, &here, &headers, client, &parameters).await
}

fn forget_authorization(response: &mut Response, here: &RequestAddress) {
    set_cookie(response, &authorization_cookie(here, "", 0));
}

async fn resume(
    State(state): State<AuthorizationState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    address: Option<Extension<ClientAddress>>,
    headers: HeaderMap,
) -> Response {
    let managed = match crate::check_session::session_management_on(&state, &tenant).await {
        Ok(managed) => managed,
        Err(response) => return *response,
    };
    let session = match signed_in(&state, &tenant, &headers).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let answering = Answering::new(&state, &here, &headers, managed, session.as_ref());
    let client = client_of(&headers, address.and_then(|Extension(ClientAddress(a))| a));
    let mut response = resume_with(
        &state,
        &tenant,
        (&here, &answering),
        &headers,
        client,
        session,
    )
    .await;
    answering.write_cookie(&mut response);
    response
}

/// Answers the request this browser keeps, for a browser whose session of
/// the tenant, valid now, is `session`.
async fn resume_with(
    state: &AuthorizationState,
    tenant: &TenantContext,
    (here, answering): (&RequestAddress, &Answering),
    headers: &HeaderMap,
    client: ClientInfo,
    session: Option<Session>,
) -> Response {
    let handle = cookie(headers, AUTHORIZATION_COOKIE)
        .and_then(|value| value.split_once('.'))
        .and_then(|(id, secret)| Some((id.parse::<PendingAuthorizationId>().ok()?, secret)));
    let resumed = match handle {
        Some((id, secret)) => match state.authorization.resume(tenant, id, secret).await {
            Ok(resumed) => resumed,
            Err(error) => return Problem::from(error).into_response(),
        },
        None => None,
    };
    let Some(resumed) = resumed else {
        let mut response = error_page("oauth.authorization_request_not_found");
        forget_authorization(&mut response, here);
        return response;
    };
    let now = state.authorization.now();
    let request = resumed.request;
    let (mut response, kept) = match (resumed.consent, session) {
        // A request that waited for consent is answered by the answer, for
        // the session it was asked in.
        (Some(wait), Some(session)) if wait.session_id == session.id() => match wait.answer {
            Some(ConsentAnswer::Agreed) => {
                match standing(state, tenant, &request, &session, now, None).await {
                    Ok(standing) => (
                        issue(state, tenant, (here, answering), &request, &standing.person).await,
                        false,
                    ),
                    Err(response) => (*response, false),
                }
            }
            Some(ConsentAnswer::Refused) => (
                deny(
                    state,
                    tenant,
                    (here, answering),
                    &request,
                    "the person refused",
                )
                .await,
                false,
            ),
            None => (
                deny(
                    state,
                    tenant,
                    (here, answering),
                    &request,
                    "the person did not answer",
                )
                .await,
                false,
            ),
        },
        (Some(_), _) => (
            deny(
                state,
                tenant,
                (here, answering),
                &request,
                "the person is not signed in as they were asked",
            )
            .await,
            false,
        ),
        (None, Some(session))
            if request.signed_in_as_asked(session.snapshot().signed_in_at, resumed.received_at) =>
        {
            match hinted_person(state, tenant, &request, &session).await {
                Ok(true) => {}
                // Signed in, but as someone else than the hint names.
                Ok(false) => {
                    let mut response = refuse(
                        state,
                        tenant,
                        (here, answering),
                        &request,
                        &error_for(
                            &request,
                            "login_required",
                            "the person signed in is not the one id_token_hint names",
                        ),
                    )
                    .await;
                    forget_authorization(&mut response, here);
                    return response;
                }
                Err(response) => return *response,
            }
            match state
                .authorization
                .names_another(tenant, &request, session.user_id())
                .await
            {
                Ok(false) => {}
                // Signed in, but as someone else than the `sub` the request
                // asked for through `claims`.
                Ok(true) => {
                    let mut response = deny(
                        state,
                        tenant,
                        (here, answering),
                        &request,
                        "the person signed in is not the one the request names",
                    )
                    .await;
                    forget_authorization(&mut response, here);
                    return response;
                }
                Err(error) => return Problem::from(error).into_response(),
            }
            match standing(
                state,
                tenant,
                &request,
                &session,
                now,
                Some(resumed.received_at),
            )
            .await
            {
                Err(response) => (*response, false),
                Ok(standing) if !standing.person.methods.is_empty() && standing.enough => {
                    proceed(
                        state,
                        tenant,
                        (here, answering),
                        request.clone(),
                        &standing.person,
                    )
                    .await
                }
                // A new sign-in that did not reach what was asked: the
                // session is stepped up, and the request kept again. A
                // step-up demands the level, so its completion is enough.
                Ok(standing) => {
                    let carried = standing.person.methods.clone();
                    return step_up(
                        state,
                        tenant,
                        (here, answering),
                        client,
                        request.clone(),
                        &session,
                        standing,
                        carried,
                    )
                    .await;
                }
            }
        }
        (None, _) => (
            deny(
                state,
                tenant,
                (here, answering),
                &request,
                "the person did not sign in",
            )
            .await,
            false,
        ),
    };
    if !kept {
        forget_authorization(&mut response, here);
    }
    response
}
