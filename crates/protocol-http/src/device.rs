//! The device routes of the interaction interface: what a user code is
//! for, and the answer of the person signed in to it.
//!
//! Specified in `docs/api/interaction-api.md`, "A device's code", and
//! Decision 0128. These handlers translate between HTTP and the OAuth,
//! session and authentication contexts; the rules are the OAuth context's.

use crate::backchannel_requests::sign_in_of;
use crate::interaction::{
    CSRF_HEADER, SESSION_COOKIE, cookie, csrf_token, refuse_other_origins, same,
};
use crate::problem::Problem;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use hodor_authentication::api::AuthenticationService;
use hodor_kernel::{CorrelationId, Digest, TenantContext};
use hodor_oauth::api::{AskedScope, DeviceAnswers, DeviceDecision, WaitingDevice};
use hodor_session::api::{Session, SessionService};
use hodor_tenant::api::TenantService;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

/// What the device routes need.
#[derive(Clone)]
pub struct DeviceState {
    /// The look-up of a user code and the person's answer to it.
    pub answers: DeviceAnswers,
    /// The session use cases, to find who the browser is signed in as.
    pub sessions: SessionService,
    /// What a session's methods amount to.
    pub authentication: AuthenticationService,
    /// The tenant, for its levels.
    pub tenants: TenantService,
    /// For the CSRF token derived from the session token.
    pub digest: Arc<dyn Digest>,
}

impl std::fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceState").finish_non_exhaustive()
    }
}

/// The device routes, to be mounted under a tenant at `/interaction`
/// beside the other routes of the interaction interface.
pub fn device_routes(state: DeviceState) -> Router {
    Router::new()
        .route("/device", post(look_up))
        .route("/device/answer", post(answer))
        .layer(middleware::from_fn(refuse_other_origins))
        .with_state(state)
}

fn not_authenticated() -> Response {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "session.not_authenticated",
        "there is no valid session",
    )
    .into_response()
}

fn body_invalid(expected: &str) -> Response {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "request.body_invalid",
        expected,
    )
    .into_response()
}

async fn signed_in(
    state: &DeviceState,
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
struct WaitingBody {
    user_code: String,
    application: String,
    scopes: Vec<ScopeBody>,
    offline_access: bool,
    expires_at: String,
    /// The request's authorization details, as the page shows them; left
    /// out when it has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_details: Vec<hodor_oauth::api::ShownDetail>,
}

impl From<WaitingDevice> for WaitingBody {
    fn from(waiting: WaitingDevice) -> Self {
        Self {
            user_code: waiting.user_code,
            application: waiting.application,
            scopes: waiting.scopes.into_iter().map(scope_body).collect(),
            offline_access: waiting.offline_access,
            expires_at: waiting.expires_at.format(&Rfc3339).unwrap_or_default(),
            authorization_details: waiting.authorization_details,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LookUpBody {
    user_code: String,
}

async fn look_up(
    State(state): State<DeviceState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(response) = signed_in(&state, &tenant, &headers).await {
        return *response;
    }
    let Ok(LookUpBody { user_code }) = serde_json::from_slice(&body) else {
        return body_invalid("the body must be { \"user_code\": \"…\" }");
    };
    match state.answers.look_up(&tenant, &user_code).await {
        Ok(waiting) => Json(WaitingBody::from(waiting)).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerBody {
    user_code: String,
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
}

async fn answer(
    State(state): State<DeviceState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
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
    let Ok(AnswerBody {
        user_code,
        decision,
    }) = serde_json::from_slice(&body)
    else {
        return body_invalid(
            "the body must be { \"user_code\": \"…\", \"decision\": \"allow\" } or \"deny\"",
        );
    };
    let settings = match state.tenants.get(&tenant).await {
        Ok(found) => found.snapshot().settings.clone(),
        Err(error) => return Problem::from(error).into_response(),
    };
    // The approval is the sign-in of this session: its methods, the time
    // of the latest, and the tenant's strongest level they reach.
    let methods: Vec<String> = session
        .proofs()
        .iter()
        .map(|(method, _)| (*method).to_owned())
        .collect();
    let reached = state.authentication.assurance_of(&methods);
    let person = sign_in_of(&session, reached, &settings);
    let (decision, status) = match decision {
        Decision::Allow => (DeviceDecision::Allow, "approved"),
        Decision::Deny => (DeviceDecision::Deny, "denied"),
    };
    match state
        .answers
        .answer(
            &tenant,
            &user_code,
            &person,
            decision,
            CorrelationId::generate(),
        )
        .await
    {
        Ok(_) => Json(StatusBody { status }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
