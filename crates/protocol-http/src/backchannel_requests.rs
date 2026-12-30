//! The backchannel authentication routes of the interaction interface: the
//! requests waiting for the person signed in, and their answer, which
//! steps the session up when it does not reach the level of the approval.
//!
//! Specified in `docs/api/interaction-api.md`, "Backchannel authentication
//! requests", and Decision 0100. These handlers translate between HTTP and
//! the OAuth, session and authentication contexts; the rules are the OAuth
//! context's.

use crate::address::RequestAddress;
use crate::authorize::{assurance_for, requirement_for};
use crate::interaction::{
    CSRF_HEADER, SESSION_COOKIE, SIGN_IN_COOKIE_SECONDS, cookie, csrf_token, refuse_other_origins,
    same, set_cookie, sign_in_cookie,
};
use crate::problem::Problem;
use crate::request::ClientAddress;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use hodor_authentication::api::{AuthenticationService, StepUp, StepUpRequest};
use hodor_kernel::{Actor, Caller, CorrelationId, Digest, DomainError, TenantContext};
use hodor_oauth::api::{
    AnswerChannel, Approver, AskedScope, BackchannelAnswers, BackchannelRequestId, SignedInPerson,
    WaitingRequest, backchannel_request_not_waiting, demanded_assurance,
};
use hodor_session::api::{Assurance, ClientInfo, Session, SessionService};
use hodor_tenant::api::{BackchannelAuthenticationPolicy, TenantService, TenantSettings};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

/// What the backchannel authentication routes need.
#[derive(Clone)]
pub struct BackchannelRequestsState {
    /// The person's answers.
    pub answers: BackchannelAnswers,
    /// The session use cases, to find who the browser is signed in as.
    pub sessions: SessionService,
    /// What a session's methods amount to, and its step-up.
    pub authentication: AuthenticationService,
    /// The tenant, for its levels and its policy.
    pub tenants: TenantService,
    /// For the CSRF token derived from the session token.
    pub digest: Arc<dyn Digest>,
}

impl std::fmt::Debug for BackchannelRequestsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackchannelRequestsState")
            .finish_non_exhaustive()
    }
}

/// The backchannel authentication routes, to be mounted under a tenant at
/// `/interaction` beside the other routes of the interaction interface.
pub fn backchannel_request_routes(state: BackchannelRequestsState) -> Router {
    Router::new()
        .route("/backchannel-requests", get(list))
        .route("/backchannel-requests/{request_id}", post(answer))
        .layer(middleware::from_fn(refuse_other_origins))
        .with_state(state)
}

/// What an approval must reach, from the request's own `acr_values`: the
/// stronger of the tenant's level they name and the tenant's approval
/// assurance. The levels are read when the person answers.
pub(crate) fn approval_demand(
    settings: &TenantSettings,
) -> impl Fn(Option<&str>) -> Assurance + Sync + use<> {
    let levels = settings.authentication.assurance_levels.clone();
    let tenant = assurance_for(settings.backchannel_authentication.approval_assurance);
    move |acr_values: Option<&str>| {
        let requested = acr_values
            .and_then(|values| levels.asked(values))
            .map(assurance_for);
        demanded_assurance(requested, tenant)
    }
}

/// The most an authentication device service may vouch for, if anything.
pub(crate) fn device_service_bound(policy: &BackchannelAuthenticationPolicy) -> Option<Assurance> {
    policy.device_service_assurance.map(assurance_for)
}

/// The name of the tenant's level an assurance reaches, the `acr` of the
/// tokens.
pub(crate) fn acr_of(settings: &TenantSettings, reached: Option<Assurance>) -> Option<String> {
    reached
        .and_then(|reached| {
            settings
                .authentication
                .assurance_levels
                .reached(requirement_for(reached))
        })
        .map(str::to_owned)
}

fn not_authenticated() -> Response {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "session.not_authenticated",
        "there is no valid session",
    )
    .into_response()
}

async fn signed_in(
    state: &BackchannelRequestsState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<(Session, String), Box<Response>> {
    let token = cookie(headers, SESSION_COOKIE).ok_or_else(|| Box::new(not_authenticated()))?;
    match state.sessions.find_by_token(tenant, token).await {
        Ok(Some(session)) => Ok((session, csrf_token(state.digest.as_ref(), token))),
        Ok(None) => Err(Box::new(not_authenticated())),
        Err(error) => Err(Box::new(Problem::from(error).into_response())),
    }
}

#[derive(Debug, Serialize)]
struct ScopeBody {
    scope: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_server: Option<String>,
}

fn scope_body(scope: AskedScope) -> ScopeBody {
    match scope {
        AskedScope::OpenId { scope } => ScopeBody {
            scope,
            kind: "openid",
            description: None,
            resource_server: None,
        },
        AskedScope::Resource {
            scope,
            description,
            resource_server,
        } => ScopeBody {
            scope,
            kind: "resource",
            description: Some(description),
            resource_server: Some(resource_server),
        },
    }
}

#[derive(Debug, Serialize)]
struct RequestBody {
    id: String,
    application: String,
    scopes: Vec<ScopeBody>,
    offline_access: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    binding_message: Option<String>,
    expires_at: String,
    /// The request's authorization details, as the page shows them; left
    /// out when it has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_details: Vec<hodor_oauth::api::ShownDetail>,
}

impl From<WaitingRequest> for RequestBody {
    fn from(waiting: WaitingRequest) -> Self {
        let snapshot = waiting.request.snapshot();
        Self {
            id: snapshot.id.to_string(),
            application: waiting.application,
            scopes: waiting.scopes.into_iter().map(scope_body).collect(),
            offline_access: waiting.offline_access,
            binding_message: snapshot.binding_message.clone(),
            expires_at: snapshot.expires_at.format(&Rfc3339).unwrap_or_default(),
            authorization_details: waiting.authorization_details,
        }
    }
}

#[derive(Debug, Serialize)]
struct ListBody {
    requests: Vec<RequestBody>,
}

async fn list(
    State(state): State<BackchannelRequestsState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let (session, _) = match signed_in(&state, &tenant, &headers).await {
        Ok(signed_in) => signed_in,
        Err(response) => return *response,
    };
    match state.answers.listed(&tenant, session.user_id()).await {
        Ok(waiting) => Json(ListBody {
            requests: waiting.into_iter().map(RequestBody::from).collect(),
        })
        .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerBody {
    decision: Decision,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Serialize)]
struct StatusBody {
    status: &'static str,
    #[serde(rename = "continue", skip_serializing_if = "Option::is_none")]
    next: Option<String>,
}

fn not_waiting() -> Response {
    Problem::from(backchannel_request_not_waiting()).into_response()
}

fn unreachable() -> Response {
    Problem::from(DomainError::new(
        hodor_kernel::ErrorKind::Forbidden,
        "oauth.backchannel_assurance_unreachable",
        "the person cannot reach the assurance this approval demands with the factors they have",
    ))
    .into_response()
}

/// The sign-in of the session as it approves: every method, the time of
/// the latest, and the tenant's level they reach.
pub(crate) fn sign_in_of(
    session: &Session,
    reached: Option<Assurance>,
    settings: &TenantSettings,
) -> SignedInPerson {
    let proofs = session.proofs();
    let methods: Vec<String> = proofs
        .iter()
        .map(|(method, _)| (*method).to_owned())
        .collect();
    let signed_in_at = proofs
        .iter()
        .map(|(_, proven_at)| *proven_at)
        .max()
        .unwrap_or(session.snapshot().signed_in_at);
    SignedInPerson {
        user_id: session.user_id(),
        session_id: session.id(),
        signed_in_at,
        methods,
        acr: acr_of(settings, reached),
    }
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

async fn answer(
    State(state): State<BackchannelRequestsState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    address: Option<Extension<ClientAddress>>,
    headers: HeaderMap,
    parameters: RawPathParams,
    body: Bytes,
) -> Response {
    let (session, csrf) = match signed_in(&state, &tenant, &headers).await {
        Ok(signed_in) => signed_in,
        Err(response) => return *response,
    };
    let presented = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok());
    if !presented.is_some_and(|presented| same(presented, &csrf)) {
        return Problem::new(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        )
        .into_response();
    }
    let Ok(AnswerBody { decision }) = serde_json::from_slice(&body) else {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.body_invalid",
            "the body must be { \"decision\": \"allow\" } or { \"decision\": \"deny\" }",
        )
        .into_response();
    };
    // An identifier that is not one names no request: answered as one
    // that is not waiting.
    let Some(id) = parameters
        .iter()
        .find(|(name, _)| *name == "request_id")
        .and_then(|(_, value)| value.parse::<BackchannelRequestId>().ok())
    else {
        return not_waiting();
    };
    let user = session.user_id();
    let caller = Caller {
        actor: Actor::User(user),
        correlation_id: CorrelationId::generate(),
    };
    if matches!(decision, Decision::Deny) {
        return match state
            .answers
            .deny(&tenant, id, user, AnswerChannel::AccountPage, caller)
            .await
        {
            Ok(_) => Json(StatusBody {
                status: "denied",
                next: None,
            })
            .into_response(),
            Err(error) => Problem::from(error).into_response(),
        };
    }

    let settings = match state.tenants.get(&tenant).await {
        Ok(found) => found.snapshot().settings.clone(),
        Err(error) => return Problem::from(error).into_response(),
    };
    let demand = approval_demand(&settings);
    // The level of this approval, read from the request as it waits: a
    // request that does not wait for this person is not answered.
    let waiting = match state.answers.waiting_one(&tenant, user, id).await {
        Ok(Some(waiting)) => waiting,
        Ok(None) => return not_waiting(),
        Err(error) => return Problem::from(error).into_response(),
    };
    let demanded = demand(waiting.request.snapshot().acr_values.as_deref());
    let methods: Vec<String> = session
        .proofs()
        .iter()
        .map(|(method, _)| (*method).to_owned())
        .collect();
    let reached = state.authentication.assurance_of(&methods);
    if reached.is_none_or(|reached| reached < demanded) {
        let asked = StepUpRequest {
            session_id: session.id(),
            user_id: user,
            carried: methods,
            demanded: Some(demanded),
        };
        let client = client_of(&headers, address.and_then(|Extension(ClientAddress(a))| a));
        return match state
            .authentication
            .start_step_up(&tenant, client, asked)
            .await
        {
            Ok(StepUp::Started(started)) => {
                let handle = format!("{}.{}", started.transaction_id, started.secret.expose());
                let mut response = Json(StatusBody {
                    status: "step_up",
                    next: Some(format!("{here}/account/sign-in?continue=account")),
                })
                .into_response();
                set_cookie(
                    &mut response,
                    &sign_in_cookie(&here, &handle, SIGN_IN_COOKIE_SECONDS),
                );
                response
            }
            Ok(StepUp::Unreachable) => unreachable(),
            // The methods reach it after all: approved below, and checked
            // again by the domain.
            Ok(StepUp::NotNeeded) => {
                approve(&state, &tenant, id, &session, &settings, caller).await
            }
            Err(error) => Problem::from(error).into_response(),
        };
    }
    approve(&state, &tenant, id, &session, &settings, caller).await
}

async fn approve(
    state: &BackchannelRequestsState,
    tenant: &TenantContext,
    id: BackchannelRequestId,
    session: &Session,
    settings: &TenantSettings,
    caller: Caller,
) -> Response {
    let methods: Vec<String> = session
        .proofs()
        .iter()
        .map(|(method, _)| (*method).to_owned())
        .collect();
    let reached = state.authentication.assurance_of(&methods);
    let person = sign_in_of(session, reached, settings);
    let demand = approval_demand(settings);
    match state
        .answers
        .approve(
            tenant,
            id,
            Approver {
                person: &person,
                reached,
                through: AnswerChannel::AccountPage,
            },
            &demand,
            caller,
        )
        .await
    {
        Ok(_) => Json(StatusBody {
            status: "approved",
            next: None,
        })
        .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
