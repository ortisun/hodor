//! The interaction interface: how a browser signs in, and how a person
//! registers or recovers a password.
//!
//! Specified in `docs/api/interaction-api.md`. These handlers translate
//! between HTTP and the authentication context; they decide nothing about
//! a sign-in themselves.

use crate::address::RequestAddress;
use crate::check_session::forget_browser_state;
use crate::problem::Problem;
use crate::request::ClientAddress;
use crate::signed_out::{FrontChannel, keep_application_frame, keep_frames, signed_out_frames};
use axum::body::Bytes;
use axum::extract::{RawPathParams, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use hodor_authentication::api::{
    AccountRequest, AccountService, AuthenticationService, EmailAuthenticator,
    EnrollmentAuthenticator, EnrollmentKind, ExternalInput, FactorService, HotpAuthenticator,
    PasskeyAuthenticator, PhoneNumberService, ProvenSignIn, SignIn, StepInput,
    TextMessageAuthenticator, TransactionId, WebAuthnAuthenticator,
};
use hodor_credential::api::{RegistrationResponse, WebAuthnRegistrationId};
use hodor_federation::api::{Alias, EXTERNAL_STEP, ExternalSignIn};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Digest, DomainError, Secret, TenantContext, UserId,
};
use hodor_oauth::api::{ClientId, ConsentService, SignedInApplication};
use hodor_session::api::{ClientInfo, Session, SessionId, SessionService, SessionToken};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

mod account;
mod attributes;
mod data;
pub(crate) mod factors;
mod links;
mod phone_number;
mod profile;
mod route;

const SIGN_IN_COOKIE: &str = "__Secure-hodor_signin";
pub(crate) const SESSION_COOKIE: &str = "__Secure-hodor_session";
pub(crate) const CSRF_HEADER: HeaderName = HeaderName::from_static("x-csrf-token");
/// A sign-in lasts ten minutes; so does its cookie.
pub(crate) const SIGN_IN_COOKIE_SECONDS: i64 = 600;

/// What the interaction handlers need.
#[derive(Clone)]
pub struct InteractionState {
    /// The sign-in use cases.
    pub authentication: AuthenticationService,
    /// Registration and password recovery.
    pub accounts: AccountService,
    /// The session use cases.
    pub sessions: SessionService,
    /// The factors a signed-in person registers.
    pub factors: FactorService,
    /// Signing in through an identity provider. `None` when this
    /// installation is not set up for it: no provider is offered then.
    pub external: Option<ExternalSignIn>,
    /// For deriving the CSRF token from a sign-in's secret.
    pub digest: Arc<dyn Digest>,
    /// For telling the browser how long the session cookie may live.
    pub clock: Arc<dyn Clock>,
    /// Front-channel logout: the frames made when a session ends in this
    /// browser. `None` when this installation issues no ID token: no
    /// client knows a session then.
    pub front_channel: Option<FrontChannel>,
    /// The tenant's custom attributes, which a person reads and changes on
    /// the account page. `None` when this installation keeps none.
    pub attributes: Option<hodor_identity::api::AttributeService>,
    /// The applications signed in with a person's sessions, and signing one
    /// out of a session. `None` when this installation has no consent use
    /// cases: no session lists an application then.
    pub consents: Option<ConsentService>,
    /// The export of the person's data, which every installation makes.
    pub personal_data: crate::personal_data::PersonalData,
    /// The tenant's routing rules, which choose the providers a sign-in is
    /// offered and whether Hodor's own ways are allowed. `None` when this
    /// installation keeps none: every enabled provider is offered then,
    /// with Hodor's own ways.
    pub routing: Option<hodor_federation::api::RoutingService>,
    /// The pending authorization requests, read without taking one for the
    /// application a sign-in is made for. `None` when this installation
    /// answers no authorization request: no sign-in has an application
    /// then.
    pub authorizations: Option<hodor_oauth::api::AuthorizationCodeService>,
    /// Adding and removing one's phone number. `None` when this
    /// installation sends no text: no tenant offers phone numbers then.
    pub phone_numbers: Option<PhoneNumberService>,
}

impl std::fmt::Debug for InteractionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractionState").finish_non_exhaustive()
    }
}

/// The routes of the interaction interface, to be mounted under a tenant
/// at `/interaction`.
pub fn interaction_routes(state: InteractionState) -> Router {
    let digest = state.digest.clone();
    Router::new()
        .route(
            "/sign-in",
            post(start_sign_in)
                .get(describe_sign_in)
                .delete(cancel_sign_in),
        )
        .route("/sign-in/steps/identifier", post(submit_identifier))
        .route("/sign-in/steps/password", post(submit_password))
        .route("/sign-in/steps/totp", post(submit_totp))
        .route("/sign-in/steps/hotp", post(submit_hotp))
        .route(
            "/sign-in/steps/text_message/send",
            post(ask_for_text_at_the_step),
        )
        .route("/sign-in/steps/text_message", post(submit_text_message))
        .route(
            "/sign-in/steps/text_message_code/send",
            post(ask_for_text_to_sign_in),
        )
        .route(
            "/sign-in/steps/text_message_code",
            post(submit_text_message_code),
        )
        .route("/sign-in/steps/recovery_code", post(submit_recovery_code))
        .route("/sign-in/steps/webauthn/options", post(webauthn_options))
        .route("/sign-in/steps/webauthn", post(submit_webauthn))
        .route("/sign-in/steps/passkey/options", post(passkey_options))
        .route("/sign-in/steps/passkey", post(submit_passkey))
        .route("/sign-in/alternatives", get(offered_alternatives))
        .route("/sign-in/steps/email_code/send", post(ask_for_code))
        .route("/sign-in/steps/email_code", post(submit_email_code))
        .route("/sign-in/steps/email_link/send", post(ask_for_link))
        .route("/sign-in/steps/email_link", post(submit_email_link))
        .route("/sign-in/steps/enrollment/kinds", get(enrollment_kinds))
        .route("/sign-in/steps/enrollment/options", post(begin_enrollment))
        .route("/sign-in/steps/enrollment", post(finish_enrollment))
        .route(
            "/sign-in/steps/new_password",
            post(account::submit_new_password),
        )
        .route(
            "/sign-in/route",
            get(route::route_before_an_address).post(route::route_of_what_was_given),
        )
        .route("/sign-in/providers", get(offered_providers))
        .route("/sign-in/providers/{alias}", post(choose_provider))
        .route(
            "/sign-in/providers/{alias}/callback",
            post(finish_with_provider),
        )
        .route(
            "/sign-in/providers/{alias}/password",
            post(sign_in_with_directory),
        )
        .route("/session", get(current_session).delete(sign_out))
        .route("/signed-out", get(frames_of_sign_out))
        .route("/devices", get(list_devices))
        .route("/devices/current/trust", axum::routing::put(trust_device))
        .route("/devices/{device_id}", delete(forget_device))
        .route("/sign-ins", get(list_sign_ins))
        .route("/sessions", get(list_sessions).delete(end_other_sessions))
        .route("/sessions/{session_id}", delete(end_session))
        .route(
            "/sessions/{session_id}/applications/{client_id}",
            delete(sign_application_out),
        )
        .route("/links", get(links::list_links))
        .route("/data", get(data::download))
        .route("/deletion", get(data::grace).post(data::request))
        // A provider's alias to link one, or a link's identifier to unlink
        // it: one place in the path, one name.
        .route(
            "/links/{link}",
            post(links::begin_link).delete(links::unlink),
        )
        .route("/links/{link}/callback", post(links::finish_link))
        .route("/webauthn/registrations", post(begin_webauthn_registration))
        .route("/factors", get(factors::list_factors))
        .route(
            "/profile",
            get(profile::read_profile).put(profile::replace_profile),
        )
        .route(
            "/attributes",
            get(attributes::read_attributes).put(attributes::replace_attributes),
        )
        .route(
            "/factors/authenticator-application",
            post(factors::begin_authenticator_application)
                .delete(factors::remove_authenticator_application),
        )
        .route(
            "/factors/authenticator-application/confirmation",
            post(factors::confirm_authenticator_application),
        )
        .route(
            "/factors/hotp",
            post(factors::begin_hotp).delete(factors::remove_hotp),
        )
        .route("/factors/hotp/confirmation", post(factors::confirm_hotp))
        .route(
            "/factors/hotp/resynchronization",
            post(factors::resynchronize_hotp),
        )
        .route(
            "/phone-number",
            post(phone_number::ask).delete(phone_number::remove),
        )
        .route("/phone-number/confirmation", post(phone_number::confirm))
        .route(
            "/factors/keys/{key_id}",
            axum::routing::patch(factors::rename_key).delete(factors::remove_key),
        )
        .route(
            "/factors/recovery-codes",
            post(factors::generate_recovery_codes),
        )
        .route(
            "/webauthn/registrations/{registration_id}",
            post(finish_webauthn_registration),
        )
        .route("/registration", post(request_registration))
        .route("/registration/complete", post(complete_registration))
        .route("/recovery", post(request_recovery))
        .route("/recovery/complete", post(reset_password))
        .route("/password", axum::routing::put(account::change_password))
        .route("/email", post(account::request_email_change))
        .route("/email/confirm", post(account::confirm_email_change))
        .layer(middleware::from_fn_with_state(
            digest,
            remember_browser_session,
        ))
        .layer(middleware::from_fn(refuse_other_origins))
        // Another site posts to the assertion consumer: it is outside the
        // origin check, and can only keep the answer to a response for a
        // sign-in that this origin's page finishes.
        .route(
            "/sign-in/providers/{alias}/saml",
            post(receive_saml_response),
        )
        .route(
            "/sign-in/providers/{alias}/saml/metadata",
            get(saml_metadata),
        )
        // Apple's page posts its answer the same way, from Apple's site.
        .route(
            "/sign-in/providers/{alias}/form-post",
            post(receive_form_post),
        )
        .with_state(state)
}

/// The one shape of every response about a sign-in.
#[derive(Debug, Serialize)]
struct SignInBody {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    /// The options of a choice step, in the flow's order: each is
    /// submitted under its own kind. Absent for any other step.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempts_left: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
    /// Where the pages go after a completed sign-in, when an
    /// authorization request of this browser waits for it.
    #[serde(rename = "continue", skip_serializing_if = "Option::is_none")]
    continue_to: Option<String>,
    /// The recovery codes made with a second factor the enrollment step
    /// just put in use, shown once.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes: Option<Vec<String>>,
    /// The provider whose identity waits to be linked once the person
    /// proves their account in this sign-in: on a rejection through a
    /// provider only.
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<LinkBody>,
}

/// A provider whose identity waits for the person to prove their account.
#[derive(Debug, Serialize)]
struct LinkBody {
    provider: String,
    display_name: String,
}

/// Recovery codes to show once, or nothing when none were made.
fn shown(codes: &[Secret<String>]) -> Option<Vec<String>> {
    (!codes.is_empty()).then(|| codes.iter().map(|code| code.expose().clone()).collect())
}

/// A provider as the sign-in page shows it.
#[derive(Debug, Serialize)]
struct OfferedBody {
    alias: String,
    display_name: String,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
struct ProvidersBody {
    providers: Vec<OfferedBody>,
}

/// Where to send the browser.
#[derive(Debug, Serialize)]
struct RedirectBody {
    redirect: String,
}

/// No `Debug`: this holds a password until it is wrapped.
#[derive(Deserialize)]
struct DirectoryBody {
    identifier: String,
    password: String,
}

/// No `Debug`: this holds what a provider sent back until it is used.
#[derive(Deserialize)]
struct CallbackBody {
    /// What an OpenID Connect provider or GitHub sent back. A SAML
    /// provider sends no code: its response was kept when it was posted.
    #[serde(default)]
    code: Option<String>,
    state: String,
    /// What the assertion consumer gave the browser that posted a SAML
    /// response.
    #[serde(default)]
    receipt: Option<String>,
}

/// What a SAML identity provider posts. No `Debug`: the response says who
/// a person is until it is checked.
#[derive(Deserialize)]
struct SamlPost {
    #[serde(rename = "SAMLResponse")]
    response: String,
    #[serde(rename = "RelayState", default)]
    relay_state: String,
}

/// What Apple posts to the form post address: `code` and `state`, and
/// `user` at the person's first authorization; or `error` and `state`.
#[derive(Deserialize)]
struct FormPost {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    user: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct IdentifierBody {
    identifier: String,
}

/// No `Debug`: this holds a password until it is wrapped.
#[derive(Deserialize)]
struct PasswordBody {
    password: String,
}

/// No `Debug`: this holds a code of an authenticator application until it
/// is wrapped.
#[derive(Deserialize)]
struct TotpBody {
    code: String,
}

/// The code of an HOTP token, and the next one when the person
/// resynchronizes it. No `Debug`: these are codes until they are wrapped.
#[derive(Deserialize)]
struct HotpBody {
    code: String,
    #[serde(default)]
    next_code: Option<String>,
}

/// No `Debug`: this holds a recovery code until it is wrapped.
#[derive(Deserialize)]
struct RecoveryCodeBody {
    code: String,
}

/// What a person gives when asking to register or to recover a password.
#[derive(Deserialize)]
struct AskBody {
    email: String,
    locale: Option<String>,
}

/// No `Debug`: this holds a token and a password until they are used.
#[derive(Deserialize)]
struct CompleteRegistrationBody {
    token: String,
    password: String,
    display_name: Option<String>,
}

/// No `Debug`: this holds a token and a password until they are used.
#[derive(Deserialize)]
struct ResetPasswordBody {
    token: String,
    password: String,
}

/// The one answer to asking, whoever the address belongs to.
#[derive(Debug, Serialize)]
struct AcceptedBody {
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct SessionBody {
    user_id: String,
    session_id: String,
    signed_in_at: String,
    assurance: &'static str,
    methods: Vec<String>,
    expires_at: String,
    csrf_token: String,
}

/// One of a person's sessions, as they see it in their own list.
#[derive(Debug, Serialize)]
struct ListedSession {
    session_id: String,
    current: bool,
    started_at: String,
    last_activity_at: String,
    expires_at: String,
    address: Option<String>,
    description: Option<String>,
    /// The tenant's host the session was made at, `None` for the
    /// installation's address.
    host: Option<String>,
    location: Option<hodor_session::api::Place>,
    applications: Vec<ListedApplication>,
}

/// An application signed in with a session.
#[derive(Debug, Serialize)]
struct ListedApplication {
    client_id: String,
    application: String,
}

#[derive(Debug, Serialize)]
struct SessionsBody {
    sessions: Vec<ListedSession>,
}

#[derive(Debug, Serialize)]
struct EndedBody {
    ended: usize,
}

/// The sign-in a browser is in the middle of, as its cookie names it.
struct Handle {
    id: TransactionId,
    secret: Secret<String>,
}

fn problem(status: StatusCode, code: &'static str, detail: &'static str) -> Response {
    Problem::new(status, code, detail).into_response()
}

fn no_sign_in() -> Response {
    // The same answer as the authentication context gives for a sign-in
    // that does not exist, so that a missing cookie, a malformed one and a
    // wrong secret cannot be told apart.
    Problem::from(DomainError::not_found(
        "authentication.transaction_not_found",
        "this sign-in does not exist; start again",
    ))
    .into_response()
}

const DEVICE_COOKIE: &str = "__Secure-hodor_device";

tokio::task_local! {
    static BROWSER_DEVICE: Option<hodor_session::api::TokenHash>;
    static BROWSER_SESSION: Option<hodor_session::api::TokenHash>;
}

/// Bind the session service to the request that completes authentication.
/// No cookie value is kept in the transaction, logs or domain events.
pub fn browser_sessions(service: SessionService) -> SessionService {
    service
        .with_device_cookie(|| BROWSER_DEVICE.try_with(Clone::clone).ok().flatten())
        .with_previous_session(|| BROWSER_SESSION.try_with(Clone::clone).ok().flatten())
}

async fn remember_browser_session(
    State(digest): State<Arc<dyn Digest>>,
    request: Request,
    next: Next,
) -> Response {
    let hash = cookie(request.headers(), SESSION_COOKIE)
        .and_then(|value| hodor_session::api::TokenHash::of_presented(value, digest.as_ref()));
    let device = cookie(request.headers(), DEVICE_COOKIE)
        .and_then(|value| hodor_session::api::TokenHash::of_presented(value, digest.as_ref()));
    BROWSER_DEVICE
        .scope(device, BROWSER_SESSION.scope(hash, next.run(request)))
        .await
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value)
}

fn handle(headers: &HeaderMap) -> Option<Handle> {
    let (id, secret) = cookie(headers, SIGN_IN_COOKIE)?.split_once('.')?;
    Some(Handle {
        id: id.parse().ok()?,
        secret: Secret::from(secret.to_owned()),
    })
}

pub(crate) fn csrf_token(digest: &dyn Digest, secret: &str) -> String {
    let mut input = b"csrf:".to_vec();
    input.extend_from_slice(secret.as_bytes());
    digest
        .sha256(&input)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Compares without stopping at the first difference, so that the time
/// taken does not reveal how much of a guess was right.
pub(crate) fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0_u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

fn csrf_is_valid(headers: &HeaderMap, digest: &dyn Digest, handle: &Handle) -> bool {
    headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|presented| same(presented, &csrf_token(digest, handle.secret.expose())))
}

pub(crate) fn set_cookie(response: &mut Response, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

pub(crate) fn sign_in_cookie(here: &RequestAddress, value: &str, max_age: i64) -> String {
    format!(
        "{}={value}; Path={}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict",
        here.cookie_name(SIGN_IN_COOKIE),
        here.cookie_path("/interaction")
    )
}

fn session_cookie(here: &RequestAddress, token: &SessionToken, max_age: i64) -> String {
    format!(
        "{}={}; Path={}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax",
        here.cookie_name(SESSION_COOKIE),
        token.expose(),
        here.cookie_path("")
    )
}

/// Turns the outcome of a sign-in operation into its response, including
/// the cookies that go with it.
fn respond(
    state: &InteractionState,
    here: &RequestAddress,
    headers: &HeaderMap,
    secret: &str,
    status: StatusCode,
    outcome: SignIn,
) -> Response {
    answer(state, here, headers, secret, (status, outcome), None)
}

/// As [`respond`], with the provider whose identity waits on a rejection.
fn answer(
    state: &InteractionState,
    here: &RequestAddress,
    headers: &HeaderMap,
    secret: &str,
    (status, outcome): (StatusCode, SignIn),
    link: Option<LinkBody>,
) -> Response {
    let token = || Some(csrf_token(state.digest.as_ref(), secret));
    match outcome {
        SignIn::Pending {
            step,
            options,
            recovery_codes,
            ..
        } => (
            status,
            Json(SignInBody {
                status: "pending",
                step: Some(step),
                options,
                attempts_left: None,
                csrf_token: token(),
                continue_to: None,
                recovery_codes: shown(&recovery_codes),
                link,
            }),
        )
            .into_response(),
        SignIn::Rejected {
            step,
            options,
            attempts_left,
            ..
        } => (
            status,
            Json(SignInBody {
                status: "rejected",
                step: Some(step),
                options,
                attempts_left: Some(attempts_left),
                csrf_token: token(),
                continue_to: None,
                recovery_codes: None,
                link,
            }),
        )
            .into_response(),
        SignIn::Failed => {
            let mut response = (
                status,
                Json(SignInBody {
                    status: "failed",
                    step: None,
                    options: Vec::new(),
                    attempts_left: None,
                    csrf_token: None,
                    continue_to: None,
                    recovery_codes: None,
                    link: None,
                }),
            )
                .into_response();
            set_cookie(&mut response, &sign_in_cookie(here, "", 0));
            response
        }
        SignIn::Completed {
            session,
            token,
            recovery_codes,
        } => {
            let lifetime = (session.snapshot().absolute_expires_at - state.clock.now())
                .whole_seconds()
                .max(0);
            let mut response = (
                status,
                Json(SignInBody {
                    status: "completed",
                    step: None,
                    options: Vec::new(),
                    attempts_left: None,
                    csrf_token: None,
                    continue_to: crate::authorize::waiting(headers, here),
                    recovery_codes: shown(&recovery_codes),
                    link: None,
                }),
            )
                .into_response();
            set_cookie(&mut response, &sign_in_cookie(here, "", 0));
            set_cookie(&mut response, &session_cookie(here, &token, lifetime));
            if let Some(secret) = token.device_cookie() {
                set_cookie(
                    &mut response,
                    &format!(
                        "{}={secret}; Path={}; Max-Age=7776000; HttpOnly; Secure; SameSite=Lax",
                        here.cookie_name(DEVICE_COOKIE),
                        here.cookie_path("")
                    ),
                );
            }
            // A new session, or a step-up of this one: the next answer of the
            // authorization endpoint makes a new browser state.
            forget_browser_state(&mut response, headers, here);
            response
        }
    }
}

/// Refuses requests that change something and name another origin.
///
/// Browsers send `Origin` on such requests. When it is present it must be
/// this server's own; when it is absent the request did not come from a
/// page of another site, and the other protections apply.
pub(crate) async fn refuse_other_origins(request: Request, next: Next) -> Response {
    let changes_something = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if changes_something && let Some(origin) = request.headers().get(header::ORIGIN) {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok());
        let origin_host = origin
            .to_str()
            .ok()
            .and_then(|origin| origin.split_once("://"))
            .map(|(_, host)| host);
        if host.is_none() || origin_host != host {
            return problem(
                StatusCode::FORBIDDEN,
                "request.cross_origin",
                "this request comes from another site",
            );
        }
    }
    next.run(request).await
}

async fn start_sign_in(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
) -> Response {
    let client = ClientInfo {
        address: address.map(|a| a.to_string()),
        description: headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    };
    // A sign-in started while the browser holds an application's request
    // is made for that application, whose routing rules it is tried for.
    let application = match route::pending_application(&state, &tenant, &headers).await {
        Ok(application) => application,
        Err(error) => return Problem::from(error).into_response(),
    };
    let started = match state
        .authentication
        .start_for(&tenant, client, application)
        .await
    {
        Ok(started) => started,
        Err(error) => return Problem::from(error).into_response(),
    };
    let secret = started.secret.expose();
    let mut response = (
        StatusCode::CREATED,
        Json(SignInBody {
            status: "pending",
            step: Some(started.step),
            options: started.options,
            attempts_left: None,
            csrf_token: Some(csrf_token(state.digest.as_ref(), secret)),
            continue_to: None,
            recovery_codes: None,
            link: None,
        }),
    )
        .into_response();
    let value = format!("{}.{secret}", started.transaction_id);
    set_cookie(
        &mut response,
        &sign_in_cookie(&here, &value, SIGN_IN_COOKIE_SECONDS),
    );
    response
}

async fn describe_sign_in(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
) -> Response {
    let Some(handle) = handle(&headers) else {
        return no_sign_in();
    };
    let outcome = match state
        .authentication
        .describe(&tenant, handle.id, handle.secret.expose())
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return Problem::from(error).into_response(),
    };
    // A page opened afresh, such as the sign-in page a provider's
    // callback page sent the person to, still says which link waits.
    let link = match (&outcome, &state.external) {
        (SignIn::Pending { .. } | SignIn::Rejected { .. }, Some(external)) => {
            match link_waiting(external, &tenant, handle.id).await {
                Ok(link) => link,
                Err(error) => return Problem::from(error).into_response(),
            }
        }
        _ => None,
    };
    answer(
        &state,
        &here,
        &headers,
        handle.secret.expose(),
        (StatusCode::OK, outcome),
        link,
    )
}

/// The provider whose identity waits, in the sign-in `transaction`, for
/// the person to prove their account.
async fn link_waiting(
    external: &ExternalSignIn,
    tenant: &TenantContext,
    transaction: TransactionId,
) -> Result<Option<LinkBody>, DomainError> {
    Ok(external
        .link_waiting(tenant, transaction)
        .await?
        .map(|provider| LinkBody {
            provider: provider.alias,
            display_name: provider.display_name,
        }))
}

async fn submit(
    state: &InteractionState,
    tenant: &TenantContext,
    here: &RequestAddress,
    headers: &HeaderMap,
    input: StepInput,
) -> Response {
    let Some(handle) = handle(headers) else {
        return no_sign_in();
    };
    if !csrf_is_valid(headers, state.digest.as_ref(), &handle) {
        return problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        );
    }
    let through_a_provider =
        matches!(&input, StepInput::External(asked) if asked.step == EXTERNAL_STEP);
    let outcome = match state
        .authentication
        .submit(tenant, handle.id, handle.secret.expose(), input)
        .await
    {
        Ok(outcome) => outcome,
        Err(error) => return Problem::from(error).into_response(),
    };
    if let (SignIn::Completed { session, .. }, Some(external)) = (&outcome, &state.external)
        && session
            .snapshot()
            .methods
            .iter()
            .any(|method| method == EXTERNAL_STEP)
        && let Err(error) = external
            .activate_saml(
                tenant,
                handle.id,
                session.user_id(),
                session.id().as_uuid(),
                session.snapshot().absolute_expires_at,
            )
            .await
    {
        return Problem::from(error).into_response();
    }
    // A provider's identity refused because an account has its address
    // waits for the person to prove that account: the page says which.
    let link = match (&outcome, &state.external) {
        (SignIn::Rejected { .. }, Some(external)) if through_a_provider => {
            match link_waiting(external, tenant, handle.id).await {
                Ok(link) => link,
                Err(error) => return Problem::from(error).into_response(),
            }
        }
        _ => None,
    };
    answer(
        state,
        here,
        headers,
        handle.secret.expose(),
        (StatusCode::OK, outcome),
        link,
    )
}

async fn submit_identifier(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<IdentifierBody>,
) -> Response {
    submit(
        &state,
        &tenant,
        &here,
        &headers,
        StepInput::Identifier(body.identifier),
    )
    .await
}

async fn submit_password(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Response {
    let input = StepInput::Password(Secret::from(body.password));
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_totp(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<TotpBody>,
) -> Response {
    let input = StepInput::Totp(Secret::from(body.code));
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_hotp(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<HotpBody>,
) -> Response {
    let mut fields = vec![("code".to_owned(), Secret::from(body.code))];
    if let Some(next_code) = body.next_code {
        fields.push(("next_code".to_owned(), Secret::from(next_code)));
    }
    let input = StepInput::External(ExternalInput {
        step: HotpAuthenticator::KIND.to_owned(),
        fields,
    });
    submit(&state, &tenant, &here, &headers, input).await
}

/// A recovery code, in place of the second factor the sign-in waits for.
async fn submit_recovery_code(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<RecoveryCodeBody>,
) -> Response {
    let input = StepInput::RecoveryCode(Secret::from(body.code));
    submit(&state, &tenant, &here, &headers, input).await
}

#[derive(Debug, Deserialize)]
struct WebAuthnAnswerBody {
    credential_id: String,
    client_data: String,
    authenticator_data: String,
    signature: String,
    #[serde(default)]
    user_handle: Option<String>,
}

#[derive(Debug, Serialize)]
struct PublicKeyBody<T: Serialize> {
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_id: Option<WebAuthnRegistrationId>,
    public_key: T,
}

#[derive(Debug, Deserialize)]
struct FinishWebAuthnBody {
    client_data: String,
    attestation_object: String,
    #[serde(default)]
    transports: Vec<String>,
    #[serde(default)]
    discoverable: Option<bool>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Serialize)]
struct WebAuthnCredentialBody {
    id: String,
    name: String,
    created_at: String,
    /// A new set, shown once, when this is the person's first second
    /// factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes: Option<Vec<String>>,
}

/// The challenge of the WebAuthn step of the current sign-in.
async fn webauthn_options(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    step_options(&state, &tenant, &headers, WebAuthnAuthenticator::KIND).await
}

/// The challenge of signing in with a passkey, the alternative that takes
/// the place of the identifier and the password.
async fn passkey_options(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    step_options(&state, &tenant, &headers, PasskeyAuthenticator::KIND).await
}

/// The challenge of `step`, for the sign-in of the browser that asks.
async fn step_options(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
    step: &str,
) -> Response {
    let asked = ExternalInput {
        step: step.to_owned(),
        fields: Vec::new(),
    };
    match challenge(state, tenant, headers, asked).await {
        Ok(options) => Json(PublicKeyBody {
            registration_id: None,
            public_key: options,
        })
        .into_response(),
        Err(response) => *response,
    }
}

/// Asks the sign-in of the browser that asks for a challenge, with the
/// cookie and the CSRF token checked first.
async fn challenge(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
    asked: ExternalInput,
) -> Result<serde_json::Value, Box<Response>> {
    let Some(handle) = handle(headers) else {
        return Err(Box::new(no_sign_in()));
    };
    if !csrf_is_valid(headers, state.digest.as_ref(), &handle) {
        return Err(Box::new(problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        )));
    }
    state
        .authentication
        .challenge(tenant, handle.id, handle.secret.expose(), asked)
        .await
        .map_err(|error| Box::new(Problem::from(error).into_response()))
}

/// The alternatives the tenant offers, for the sign-in page.
#[derive(Debug, Serialize)]
struct AlternativesBody {
    alternatives: Vec<String>,
}

async fn offered_alternatives(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
) -> Response {
    match state.authentication.alternatives(&tenant).await {
        Ok(alternatives) => Json(AlternativesBody { alternatives }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// What a person gives when asking for a code or a link. No `Debug`: the
/// address is personal.
#[derive(Deserialize)]
struct EmailAskBody {
    email: String,
    #[serde(default)]
    locale: Option<String>,
}

/// No `Debug`: this holds a code until it is wrapped.
#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

/// No `Debug`: this holds the token of a link until it is wrapped.
#[derive(Deserialize)]
struct EmailLinkBody {
    token: String,
}

/// Asks for a code or a link to be sent: the same answer whoever the
/// address belongs to.
async fn ask_by_email(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
    step: &str,
    body: EmailAskBody,
) -> Response {
    let mut fields = vec![("email".to_owned(), Secret::from(body.email))];
    if let Some(locale) = body.locale {
        fields.push(("locale".to_owned(), Secret::from(locale)));
    }
    let asked = ExternalInput {
        step: step.to_owned(),
        fields,
    };
    match challenge(state, tenant, headers, asked).await {
        Ok(_) => accepted(Ok(())),
        Err(response) => *response,
    }
}

async fn ask_for_code(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    Json(body): Json<EmailAskBody>,
) -> Response {
    ask_by_email(
        &state,
        &tenant,
        &headers,
        EmailAuthenticator::CODE_KIND,
        body,
    )
    .await
}

async fn ask_for_link(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    Json(body): Json<EmailAskBody>,
) -> Response {
    ask_by_email(
        &state,
        &tenant,
        &headers,
        EmailAuthenticator::LINK_KIND,
        body,
    )
    .await
}

fn one_field(step: &str, name: &str, value: String) -> StepInput {
    StepInput::External(ExternalInput {
        step: step.to_owned(),
        fields: vec![(name.to_owned(), Secret::from(value))],
    })
}

async fn submit_email_code(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<CodeBody>,
) -> Response {
    let input = one_field(EmailAuthenticator::CODE_KIND, "code", body.code);
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_email_link(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<EmailLinkBody>,
) -> Response {
    let input = one_field(EmailAuthenticator::LINK_KIND, "token", body.token);
    submit(&state, &tenant, &here, &headers, input).await
}

/// What a person gives when asking for a code by text message to sign in.
/// No `Debug`: the number is personal.
#[derive(Deserialize)]
struct TextAskBody {
    phone_number: String,
    #[serde(default)]
    locale: Option<String>,
}

/// The answer to asking for a text at the `text_message` step: the end of
/// the number it went to.
#[derive(Debug, Serialize)]
struct TextSentBody {
    status: &'static str,
    number_hint: String,
}

/// Asks for a code by text message in place of the identifier and the
/// password: the same answer whoever the number belongs to.
async fn ask_for_text_to_sign_in(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    Json(body): Json<TextAskBody>,
) -> Response {
    let mut fields = vec![("phone_number".to_owned(), Secret::from(body.phone_number))];
    if let Some(locale) = body.locale {
        fields.push(("locale".to_owned(), Secret::from(locale)));
    }
    let asked = ExternalInput {
        step: TextMessageAuthenticator::SIGN_IN_KIND.to_owned(),
        fields,
    };
    match challenge(&state, &tenant, &headers, asked).await {
        Ok(_) => accepted(Ok(())),
        Err(response) => *response,
    }
}

/// Texts a code to the person's number at the `text_message` step.
async fn ask_for_text_at_the_step(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let asked = ExternalInput {
        step: TextMessageAuthenticator::STEP_KIND.to_owned(),
        fields: Vec::new(),
    };
    match challenge(&state, &tenant, &headers, asked).await {
        Ok(options) => (
            StatusCode::ACCEPTED,
            Json(TextSentBody {
                status: "accepted",
                number_hint: options["number_hint"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            }),
        )
            .into_response(),
        Err(response) => *response,
    }
}

async fn submit_text_message(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<CodeBody>,
) -> Response {
    let input = one_field(TextMessageAuthenticator::STEP_KIND, "code", body.code);
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_text_message_code(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<CodeBody>,
) -> Response {
    let input = one_field(TextMessageAuthenticator::SIGN_IN_KIND, "code", body.code);
    submit(&state, &tenant, &here, &headers, input).await
}

/// What can be set up at the enrollment step in this installation.
#[derive(Debug, Serialize)]
struct EnrollmentKindsBody {
    kinds: Vec<&'static str>,
}

async fn enrollment_kinds(State(state): State<InteractionState>) -> Response {
    Json(EnrollmentKindsBody {
        kinds: state
            .factors
            .enrollable()
            .into_iter()
            .map(EnrollmentKind::as_str)
            .collect(),
    })
    .into_response()
}

/// What a person chose to set up at the enrollment step.
#[derive(Debug, Deserialize)]
struct BeginEnrollmentBody {
    kind: String,
}

/// Begins setting up a second factor at the enrollment step of the
/// browser's sign-in: the secret of an application, once, or the options
/// for a key.
async fn begin_enrollment(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    Json(body): Json<BeginEnrollmentBody>,
) -> Response {
    let Some(kind) = EnrollmentKind::parse(&body.kind) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.invalid_body",
            "kind must be authenticator_application, security_key or passkey",
        );
    };
    let asked = ExternalInput {
        step: EnrollmentAuthenticator::KIND.to_owned(),
        fields: vec![("kind".to_owned(), Secret::from(kind.as_str().to_owned()))],
    };
    match challenge(&state, &tenant, &headers, asked).await {
        Ok(options) => Json(options).into_response(),
        Err(response) => *response,
    }
}

/// What finishes the enrollment: the code an application shows, or what
/// an authenticator answered to the registration. No `Debug`: this holds
/// a code until it is wrapped.
#[derive(Deserialize)]
struct FinishEnrollmentBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    client_data: Option<String>,
    #[serde(default)]
    attestation_object: Option<String>,
    #[serde(default)]
    transports: Vec<String>,
    #[serde(default)]
    discoverable: Option<bool>,
    #[serde(default)]
    name: Option<String>,
}

async fn finish_enrollment(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<FinishEnrollmentBody>,
) -> Response {
    let mut fields = Vec::new();
    let mut give = |name: &str, value: Option<String>| {
        if let Some(value) = value {
            fields.push((name.to_owned(), Secret::from(value)));
        }
    };
    give("code", body.code);
    give("client_data", body.client_data);
    give("attestation_object", body.attestation_object);
    give(
        "transports",
        (!body.transports.is_empty()).then(|| body.transports.join(",")),
    );
    give(
        "discoverable",
        body.discoverable.map(|found| found.to_string()),
    );
    give("name", body.name);
    let input = StepInput::External(ExternalInput {
        step: EnrollmentAuthenticator::KIND.to_owned(),
        fields,
    });
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_webauthn(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<WebAuthnAnswerBody>,
) -> Response {
    let input = answer_input(WebAuthnAuthenticator::KIND, body);
    submit(&state, &tenant, &here, &headers, input).await
}

async fn submit_passkey(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    Json(body): Json<WebAuthnAnswerBody>,
) -> Response {
    let input = answer_input(PasskeyAuthenticator::KIND, body);
    submit(&state, &tenant, &here, &headers, input).await
}

/// What an authenticator answered, as the input of `step`.
fn answer_input(step: &str, body: WebAuthnAnswerBody) -> StepInput {
    let mut fields = vec![
        ("credential_id", body.credential_id),
        ("client_data", body.client_data),
        ("authenticator_data", body.authenticator_data),
        ("signature", body.signature),
    ];
    if let Some(handle) = body.user_handle {
        fields.push(("user_handle", handle));
    }
    StepInput::External(ExternalInput {
        step: step.to_owned(),
        fields: fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), Secret::from(value)))
            .collect(),
    })
}

/// What a registration is asked for as. No body is a security key.
#[derive(Debug, Default, Deserialize)]
struct BeginWebAuthnBody {
    #[serde(default)]
    passkey: bool,
}

async fn begin_webauthn_registration(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let person = match factors::recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let asked: BeginWebAuthnBody = if body.is_empty() {
        BeginWebAuthnBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(asked) => asked,
            Err(_) => {
                return problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "request.invalid_body",
                    "the body must be empty or { \"passkey\": true | false }",
                );
            }
        }
    };
    let user = person.session.user_id();
    let begun = if asked.passkey {
        state
            .factors
            .begin_passkey_registration(&tenant, user)
            .await
    } else {
        state
            .factors
            .begin_webauthn_registration(&tenant, user)
            .await
    };
    match begun {
        Ok(begun) => (
            StatusCode::CREATED,
            Json(PublicKeyBody {
                registration_id: Some(begun.id),
                public_key: begun.options,
            }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn finish_webauthn_registration(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
    headers: HeaderMap,
    Json(body): Json<FinishWebAuthnBody>,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    // Something that is not an identifier names no registration.
    let Some(id) = parameters
        .iter()
        .find(|(name, _)| *name == "registration_id")
        .and_then(|(_, value)| value.parse::<WebAuthnRegistrationId>().ok())
    else {
        return Problem::from(DomainError::not_found(
            "credential.webauthn_registration_not_found",
            "this registration does not exist or has expired; start again",
        ))
        .into_response();
    };
    let Some(response) = RegistrationResponse::from_base64url(
        &body.client_data,
        &body.attestation_object,
        body.transports,
        body.discoverable,
        body.name,
    ) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.invalid_body",
            "client_data and attestation_object must be base64url without padding",
        );
    };
    let finished = state
        .factors
        .finish_webauthn_registration(
            &tenant,
            person.session.user_id(),
            id,
            response,
            person.caller(),
        )
        .await;
    match finished {
        Ok(registered) => (
            StatusCode::CREATED,
            Json(WebAuthnCredentialBody {
                id: registered.credential.id().to_string(),
                name: registered.credential.snapshot().name.clone(),
                created_at: written(registered.credential.snapshot().created_at),
                recovery_codes: factors::codes_of(registered.recovery_codes.as_ref()),
            }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

fn provider_not_found() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "federation.provider_not_found",
        "there is no such identity provider",
    )
}

/// The alias in the path, if it is there.
fn alias_of(parameters: &RawPathParams) -> Option<String> {
    parameters
        .iter()
        .find(|(name, _)| *name == "alias")
        .map(|(_, value)| value.to_owned())
}

async fn offered_providers(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
) -> Response {
    let Some(external) = &state.external else {
        return Json(ProvidersBody {
            providers: Vec::new(),
        })
        .into_response();
    };
    match external.offered(&tenant).await {
        Ok(offered) => Json(ProvidersBody {
            providers: offered
                .into_iter()
                .map(|provider| OfferedBody {
                    alias: provider.alias,
                    display_name: provider.display_name,
                    kind: provider.kind.as_str(),
                })
                .collect(),
        })
        .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn choose_provider(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let Some(handle) = handle(&headers) else {
        return no_sign_in();
    };
    if !csrf_is_valid(&headers, state.digest.as_ref(), &handle) {
        return problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        );
    }
    let (Some(external), Some(alias)) = (&state.external, alias_of(&parameters)) else {
        return provider_not_found();
    };
    // A pending authorization is made only for a sign-in that is this browser's and is
    // still in progress.
    match state
        .authentication
        .describe(&tenant, handle.id, handle.secret.expose())
        .await
    {
        Ok(SignIn::Pending { .. } | SignIn::Rejected { .. }) => {}
        Ok(_) => {
            return Problem::from(DomainError::conflict(
                "authentication.transaction_not_active",
                "this sign-in is no longer in progress; start again",
            ))
            .into_response();
        }
        Err(error) => return Problem::from(error).into_response(),
    }
    match external
        .begin(&tenant, here.sign_in_address(), handle.id, &alias)
        .await
    {
        Ok(redirect) => Json(RedirectBody { redirect }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn finish_with_provider(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
    Json(body): Json<CallbackBody>,
) -> Response {
    let (Some(_), Some(alias)) = (&state.external, alias_of(&parameters)) else {
        return provider_not_found();
    };
    let mut fields = vec![
        ("provider".to_owned(), Secret::from(alias)),
        ("state".to_owned(), Secret::from(body.state)),
    ];
    if let Some(code) = body.code {
        fields.push(("code".to_owned(), Secret::from(code)));
    }
    if let Some(receipt) = body.receipt {
        fields.push(("receipt".to_owned(), Secret::from(receipt)));
    }
    let input = StepInput::External(ExternalInput {
        step: EXTERNAL_STEP.to_owned(),
        fields,
    });
    submit(&state, &tenant, &here, &headers, input).await
}

/// A relay state that may be written into an address: a plain token, as
/// Hodor makes them, of at most 80 characters.
fn is_plain_token(relay_state: &str) -> bool {
    (1..=80).contains(&relay_state.len())
        && relay_state
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Where a SAML identity provider posts its response. The response is checked
/// against the request of the pending authorization its relay state names,
/// only its answer is kept there, and the browser is sent to the page that
/// finishes. What the browser is told is the same whatever was found.
async fn receive_saml_response(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    posted: Result<axum::Form<SamlPost>, axum::extract::rejection::FormRejection>,
) -> Response {
    // The alias goes into the address the browser is sent to: only one
    // that is an alias at all.
    let (Some(external), Some(alias)) = (
        &state.external,
        alias_of(&parameters).filter(|alias| Alias::parse(alias).is_ok()),
    ) else {
        return provider_not_found();
    };
    let mut location = format!("{here}/account/providers/{alias}/callback?binding=saml");
    if let Ok(axum::Form(post)) = posted
        && is_plain_token(&post.relay_state)
    {
        // The receipt goes to this browser only, in the address it is sent
        // to: finishing needs it, so the browser that finishes is the one
        // that carried the response.
        let receipt = match external
            .keep_saml_response(
                &tenant,
                here.sign_in_address(),
                &alias,
                &post.relay_state,
                &post.response,
            )
            .await
        {
            Ok(receipt) => receipt,
            Err(error) => return Problem::from(error).into_response(),
        };
        location.push_str("&state=");
        location.push_str(&post.relay_state);
        location.push_str("&receipt=");
        location.push_str(&receipt);
    }
    match HeaderValue::from_str(&location) {
        Ok(location) => (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
        Err(_) => provider_not_found(),
    }
}

/// An error Apple posted that may be written into an address: a plain
/// word of at most 64 characters.
fn is_plain_word(error: &str) -> bool {
    (1..=64).contains(&error.len())
        && error
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Where Apple posts its answer: as for a SAML response, the answer is
/// checked as it arrives, against the pending authorization its state
/// names, only its answer is kept there, and the browser is sent to the
/// page that finishes. What the browser is told is the same whatever was
/// found.
async fn receive_form_post(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    posted: Result<axum::Form<FormPost>, axum::extract::rejection::FormRejection>,
) -> Response {
    let (Some(external), Some(alias)) = (
        &state.external,
        alias_of(&parameters).filter(|alias| Alias::parse(alias).is_ok()),
    ) else {
        return provider_not_found();
    };
    let mut location = format!("{here}/account/providers/{alias}/callback?binding=form_post");
    if let Ok(axum::Form(post)) = posted {
        let plain_state = is_plain_token(&post.state);
        match post.error {
            // The person cancelled, or Apple could not go on: nothing is
            // claimed, and the page says so.
            Some(error) => {
                if is_plain_word(&error) {
                    location.push_str("&error=");
                    location.push_str(&error);
                }
                if plain_state {
                    location.push_str("&state=");
                    location.push_str(&post.state);
                }
            }
            None if plain_state => {
                let receipt = match external
                    .keep_form_post(
                        &tenant,
                        here.sign_in_address(),
                        &alias,
                        &post.state,
                        &post.code,
                        post.user.as_deref(),
                    )
                    .await
                {
                    Ok(receipt) => receipt,
                    Err(error) => return Problem::from(error).into_response(),
                };
                location.push_str("&state=");
                location.push_str(&post.state);
                location.push_str("&receipt=");
                location.push_str(&receipt);
            }
            None => {}
        }
    }
    match HeaderValue::from_str(&location) {
        Ok(location) => (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response(),
        Err(_) => provider_not_found(),
    }
}

/// Hodor's metadata for one SAML provider of the tenant.
async fn saml_metadata(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
) -> Response {
    let (Some(external), Some(alias)) = (&state.external, alias_of(&parameters)) else {
        return provider_not_found();
    };
    match external.saml_metadata(&tenant, here.slug(), &alias).await {
        Ok(metadata) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/samlmetadata+xml"),
            )],
            metadata,
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn sign_in_with_directory(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
    Json(body): Json<DirectoryBody>,
) -> Response {
    let (Some(_), Some(alias)) = (&state.external, alias_of(&parameters)) else {
        return provider_not_found();
    };
    let input = StepInput::External(ExternalInput {
        step: EXTERNAL_STEP.to_owned(),
        fields: vec![
            ("provider".to_owned(), Secret::from(alias)),
            ("identifier".to_owned(), Secret::from(body.identifier)),
            ("password".to_owned(), Secret::from(body.password)),
        ],
    });
    submit(&state, &tenant, &here, &headers, input).await
}

async fn cancel_sign_in(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
) -> Response {
    let Some(handle) = handle(&headers) else {
        return no_sign_in();
    };
    if !csrf_is_valid(&headers, state.digest.as_ref(), &handle) {
        return problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        );
    }
    match state
        .authentication
        .cancel(&tenant, handle.id, handle.secret.expose())
        .await
    {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            set_cookie(&mut response, &sign_in_cookie(&here, "", 0));
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

fn written(moment: time::OffsetDateTime) -> String {
    moment.format(&Rfc3339).unwrap_or_default()
}

fn session_body(session: &Session, csrf_token: String) -> SessionBody {
    let state = session.snapshot();
    SessionBody {
        user_id: state.user_id.to_string(),
        session_id: state.id.to_string(),
        signed_in_at: written(state.signed_in_at),
        assurance: state.assurance.as_str(),
        methods: state.methods.clone(),
        expires_at: written(session.expires_at()),
        csrf_token,
    }
}

/// One answer whatever the reason: no cookie, an unknown token, an expired
/// or a revoked session.
fn not_authenticated() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "session.not_authenticated",
        "there is no valid session",
    )
}

/// The person a request comes from, by their session cookie.
struct SignedIn {
    session: Session,
    /// The CSRF token that belongs to the session, derived from its token.
    csrf_token: String,
}

impl SignedIn {
    fn caller(&self) -> Caller {
        Caller {
            actor: Actor::User(self.session.user_id()),
            correlation_id: CorrelationId::generate(),
        }
    }
}

async fn signed_in(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<SignedIn, Box<Response>> {
    let token = cookie(headers, SESSION_COOKIE).ok_or_else(|| Box::new(not_authenticated()))?;
    match state.sessions.find_by_token(tenant, token).await {
        Ok(Some(session)) => Ok(SignedIn {
            session,
            csrf_token: csrf_token(state.digest.as_ref(), token),
        }),
        Ok(None) => Err(Box::new(not_authenticated())),
        Err(error) => Err(Box::new(Problem::from(error).into_response())),
    }
}

/// The signed-in person, for a request that changes something: it must
/// also carry the session's CSRF token.
async fn signed_in_to_change(
    state: &InteractionState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<SignedIn, Box<Response>> {
    let person = signed_in(state, tenant, headers).await?;
    let presented = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    if presented.is_some_and(|presented| same(presented, &person.csrf_token)) {
        Ok(person)
    } else {
        Err(Box::new(problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        )))
    }
}

/// Tells the browser to forget the session cookie, and its browser state
/// when it has one, so that the applications that watch the session see it
/// change.
fn forget_session(response: &mut Response, headers: &HeaderMap, here: &RequestAddress) {
    set_cookie(
        response,
        &format!(
            "{}=; Path={}; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
            here.cookie_name(SESSION_COOKIE),
            here.cookie_path("")
        ),
    );
    forget_browser_state(response, headers, here);
}

async fn current_session(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    match signed_in(&state, &tenant, &headers).await {
        Ok(person) => (
            StatusCode::OK,
            Json(session_body(&person.session, person.csrf_token)),
        )
            .into_response(),
        Err(response) => *response,
    }
}

async fn sign_out(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let ended = state
        .sessions
        .revoke(&tenant, person.session.id(), "sign_out", person.caller())
        .await;
    match ended {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            forget_session(&mut response, &headers, &here);
            keep_frames(
                state.front_channel.as_ref(),
                &tenant,
                &here,
                person.session.id(),
                &mut response,
            )
            .await;
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The frames the signed-out page loads. Needs no session: the person has
/// signed out by then.
async fn frames_of_sign_out(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    signed_out_frames(state.front_channel.as_ref(), &tenant, &headers).await
}

async fn list_devices(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let current = person.session.snapshot().device_id;
    match state
        .sessions
        .devices(&tenant, person.session.user_id())
        .await
    {
        Ok(devices) => {
            let items: Vec<_> = devices
                .iter()
                .map(|device| {
                    let here =
                        current == Some(device.id) && state.sessions.on_device(&tenant, device);
                    crate::personal_data::device_body(device, here)
                })
                .collect();
            Json(serde_json::json!({"items":items})).into_response()
        }
        Err(error) => Problem::from(error).into_response(),
    }
}
async fn trust_device(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    match state
        .sessions
        .trust_browser(&tenant, &person.session, person.caller())
        .await
    {
        Ok(until) => Json(serde_json::json!({"trusted_until":written(until)})).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
async fn forget_device(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Some(id) = parameters
        .iter()
        .find(|(name, _)| *name == "device_id")
        .and_then(|(_, id)| id.parse().ok())
    else {
        return Problem::from(DomainError::not_found(
            "session.device_not_found",
            "unknown device",
        ))
        .into_response();
    };
    match state
        .sessions
        .forget_device(&tenant, person.session.user_id(), id, person.caller())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn list_sign_ins(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    match state
        .sessions
        .sign_ins(&tenant, person.session.user_id(), false)
        .await
    {
        Ok(entries) => {
            let items: Vec<_> = entries
                .into_iter()
                .map(crate::personal_data::SignInBody::from)
                .collect();
            Json(serde_json::json!({"items":items})).into_response()
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn list_sessions(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let listed = state
        .sessions
        .list_for_user(&tenant, person.session.user_id())
        .await;
    match listed {
        Ok(sessions) => {
            let ids: Vec<SessionId> = sessions.iter().map(Session::id).collect();
            let mut applications = match &state.consents {
                Some(consents) => match consents
                    .applications_of_sessions(&tenant, person.session.user_id(), &ids)
                    .await
                {
                    Ok(applications) => applications,
                    Err(error) => return Problem::from(error).into_response(),
                },
                None => std::collections::BTreeMap::new(),
            };
            let sessions = sessions
                .iter()
                .map(|session| {
                    let stored = session.snapshot();
                    let of_session: Vec<SignedInApplication> =
                        applications.remove(&stored.id).unwrap_or_default();
                    ListedSession {
                        session_id: stored.id.to_string(),
                        current: stored.id == person.session.id(),
                        started_at: written(stored.started_at),
                        last_activity_at: written(stored.last_activity_at),
                        expires_at: written(session.expires_at()),
                        address: stored.client.address.clone(),
                        description: stored.client.description.clone(),
                        host: stored.host.clone(),
                        location: stored.location.clone(),
                        applications: of_session
                            .into_iter()
                            .map(|signed_in| ListedApplication {
                                client_id: signed_in.client_id.to_string(),
                                application: signed_in.application,
                            })
                            .collect(),
                    }
                })
                .collect();
            (StatusCode::OK, Json(SessionsBody { sessions })).into_response()
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn end_session(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let not_found = || {
        Problem::from(DomainError::not_found(
            "session.not_found",
            "the session does not exist",
        ))
        .into_response()
    };
    // Something that is not an identifier names no session.
    let Some(id) = parameters
        .iter()
        .find(|(name, _)| *name == "session_id")
        .and_then(|(_, value)| value.parse::<SessionId>().ok())
    else {
        return not_found();
    };
    let ended = state
        .sessions
        .revoke_for_user(
            &tenant,
            person.session.user_id(),
            id,
            "ended_by_user",
            person.caller(),
        )
        .await;
    match ended {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            if id == person.session.id() {
                // The same as signing out: this browser's session ended
                // here, so its clients are told through it.
                forget_session(&mut response, &headers, &here);
                keep_frames(
                    state.front_channel.as_ref(),
                    &tenant,
                    &here,
                    id,
                    &mut response,
                )
                .await;
            }
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The value of a parameter of the path, by its name.
fn parameter<'a>(parameters: &'a RawPathParams, name: &str) -> Option<&'a str> {
    parameters
        .iter()
        .find(|(given, _)| *given == name)
        .map(|(_, value)| value)
}

/// Signs one application out of one of the person's sessions. See
/// `docs/api/interaction-api.md`, "Signing an application out".
async fn sign_application_out(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    parameters: RawPathParams,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let user = person.session.user_id();
    // The session must be the person's own and active; any other is
    // answered as one that does not exist.
    let session = match parameter(&parameters, "session_id")
        .and_then(|value| value.parse::<SessionId>().ok())
    {
        Some(id) => match state.sessions.list_for_user(&tenant, user).await {
            Ok(sessions) => sessions
                .iter()
                .any(|session| session.id() == id)
                .then_some(id),
            Err(error) => return Problem::from(error).into_response(),
        },
        None => None,
    };
    let Some(session) = session else {
        return Problem::from(DomainError::not_found(
            "session.not_found",
            "the session does not exist",
        ))
        .into_response();
    };
    let not_signed_in = || {
        Problem::from(DomainError::not_found(
            "oauth.application_not_signed_in",
            "this application is not signed in with this session",
        ))
        .into_response()
    };
    let (Some(consents), Some(client)) = (
        &state.consents,
        parameter(&parameters, "client_id").and_then(|value| value.parse::<ClientId>().ok()),
    ) else {
        return not_signed_in();
    };
    match consents
        .sign_out_application(&tenant, user, session, client, person.caller())
        .await
    {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            if session == person.session.id() {
                keep_application_frame(
                    state.front_channel.as_ref(),
                    &tenant,
                    &here,
                    session,
                    client,
                    &mut response,
                )
                .await;
            }
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn end_other_sessions(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let ended = state
        .sessions
        .revoke_all_for_user(
            &tenant,
            person.session.user_id(),
            Some(person.session.id()),
            "ended_by_user",
            person.caller(),
        )
        .await;
    match ended {
        Ok(ended) => (StatusCode::OK, Json(EndedBody { ended })).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// Someone who is not signed in.
fn anonymous() -> Caller {
    Caller {
        actor: Actor::Anonymous,
        correlation_id: CorrelationId::generate(),
    }
}

/// "If there is something to send, it was sent": the same whether the
/// address has an account, has none or is not an address at all.
fn accepted(result: Result<(), DomainError>) -> Response {
    match result {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(AcceptedBody { status: "accepted" }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

async fn request_registration(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    Json(body): Json<AskBody>,
) -> Response {
    let address = address.map(|a| a.to_string());
    let request = AccountRequest {
        email: &body.email,
        locale: body.locale.as_deref(),
        address: address.as_deref(),
    };
    accepted(
        state
            .accounts
            .request_registration(&tenant, request, anonymous())
            .await,
    )
}

/// Where a request comes from, as a sign-in records it for its session.
fn client_of(address: Option<std::net::IpAddr>, headers: &HeaderMap) -> ClientInfo {
    ClientInfo {
        address: address.map(|a| a.to_string()),
        description: headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    }
}

/// Signs in the person who just set a password at the end of a
/// registration or a recovery, through what the sign-in still asks, and
/// answers as every sign-in answers. See `docs/api/interaction-api.md`,
/// "Signed in at the end".
async fn signed_in_at_the_end(
    state: &InteractionState,
    tenant: &TenantContext,
    here: &RequestAddress,
    headers: &HeaderMap,
    client: ClientInfo,
    user: Result<UserId, DomainError>,
) -> Response {
    let user = match user {
        Ok(user) => user,
        Err(error) => return Problem::from(error).into_response(),
    };
    let started = state
        .authentication
        .start_proven(tenant, client, user, vec!["password".to_owned()])
        .await;
    match started {
        Ok(ProvenSignIn::Completed { session, token }) => respond(
            state,
            here,
            headers,
            "",
            StatusCode::OK,
            SignIn::Completed {
                session,
                token,
                recovery_codes: Vec::new(),
            },
        ),
        Ok(ProvenSignIn::Started(started)) => {
            let secret = started.secret.expose().clone();
            let mut response = respond(
                state,
                here,
                headers,
                &secret,
                StatusCode::OK,
                SignIn::Pending {
                    transaction_id: started.transaction_id,
                    step: started.step,
                    options: started.options,
                    recovery_codes: Vec::new(),
                },
            );
            let value = format!("{}.{secret}", started.transaction_id);
            set_cookie(
                &mut response,
                &sign_in_cookie(here, &value, SIGN_IN_COOKIE_SECONDS),
            );
            response
        }
        // The password is set all the same: the person signs in as before.
        Ok(ProvenSignIn::Unreachable) => (
            StatusCode::OK,
            Json(SignInBody {
                status: "failed",
                step: None,
                options: Vec::new(),
                attempts_left: None,
                csrf_token: None,
                continue_to: None,
                recovery_codes: None,
                link: None,
            }),
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(
                code = error.code(),
                "no sign-in could be started after a password was set"
            );
            Problem::from(error).into_response()
        }
    }
}

async fn complete_registration(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
    Json(body): Json<CompleteRegistrationBody>,
) -> Response {
    let user = state
        .accounts
        .complete_registration(
            &tenant,
            &body.token,
            &Secret::from(body.password),
            body.display_name,
            anonymous(),
        )
        .await;
    let client = client_of(address, &headers);
    signed_in_at_the_end(&state, &tenant, &here, &headers, client, user).await
}

async fn request_recovery(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    Json(body): Json<AskBody>,
) -> Response {
    let address = address.map(|a| a.to_string());
    let request = AccountRequest {
        email: &body.email,
        locale: body.locale.as_deref(),
        address: address.as_deref(),
    };
    accepted(
        state
            .accounts
            .request_recovery(&tenant, request, anonymous())
            .await,
    )
}

async fn reset_password(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
    Json(body): Json<ResetPasswordBody>,
) -> Response {
    let user = state
        .accounts
        .reset_password(
            &tenant,
            &body.token,
            &Secret::from(body.password),
            anonymous(),
        )
        .await;
    let client = client_of(address, &headers);
    signed_in_at_the_end(&state, &tenant, &here, &headers, client, user).await
}
