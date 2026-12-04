//! Support grants: the tenant's side, which sees, approves, denies and
//! ends the grants asked of it; the platform's side, served only in the
//! system tenant, which asks for them; and the reads a platform
//! administrator makes through one, at the tenant's own interface.
//!
//! Specified in `docs/api/admin-api.md`, "Support grants". The rules are
//! the tenant context's (`docs/architecture/contexts/tenant.md`, "Support
//! grants"); these handlers translate them, and Decision 0117 gives the
//! reasons.

use super::break_glass::name_of;
use super::tenants::only_in_system;
use super::{
    ADMIN_OPERATIONS, Shared, authorize, bearer, body, failed, forbidden, looks_like_api_key,
    needs_recent_authentication, not_authenticated, parameter, problem, respond, written,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::{HeaderMap, HeaderName};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_authorization::api::Permission;
use hodor_kernel::{Actor, Caller, CorrelationId, DomainError, ErrorKind, TenantContext, UserId};
use hodor_tenant::api::{
    SupportGrant, SupportGrantId, SupportGrantState, SupportRead, SupportRequest,
    support_grant_not_found, support_grant_scope_invalid,
};
use serde::{Deserialize, Serialize};

/// The header that names the grant a platform administrator reads through.
pub(super) const SUPPORT_GRANT: HeaderName = HeaderName::from_static("hodor-support-grant");

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/support-grants", get(list))
        // `:approve`, `:deny` and `:end` arrive here as well: the action is
        // part of the last segment.
        .route("/support-grants/{grant}", get(read).post(answer))
        .route("/tenants/{slug}/support-grants", get(asked).post(ask))
        // `:withdraw` arrives here as well.
        .route(
            "/tenants/{slug}/support-grants/{grant}",
            get(asked_one).post(withdraw),
        )
}

/// Who asked, as the interface writes them.
#[derive(Debug, Serialize)]
struct RequesterBody {
    id: UserId,
    name: Option<String>,
}

/// A grant, as the interface writes it.
#[derive(Debug, Serialize)]
struct GrantBody {
    id: SupportGrantId,
    state: &'static str,
    requested_by: RequesterBody,
    reason: String,
    scope: Vec<String>,
    minutes: u32,
    requested_at: String,
    answered_by: Option<Actor>,
    answered_at: Option<String>,
    expires_at: Option<String>,
    ended_by: Option<Actor>,
    ended_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct Items {
    items: Vec<GrantBody>,
}

/// What a platform administrator asks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskInput {
    reason: String,
    scope: Vec<String>,
    minutes: u32,
}

fn described(state: &Shared, grant: &SupportGrant) -> GrantBody {
    let at = state.support_grants.state_of(grant);
    let grant_state = grant.snapshot();
    let expires_at = match at {
        SupportGrantState::Denied | SupportGrantState::Ended => None,
        _ => Some(written(grant_state.expires_at)),
    };
    GrantBody {
        id: grant_state.id,
        state: at.as_str(),
        requested_by: RequesterBody {
            id: grant_state.requested_by,
            name: (!grant_state.requester.is_empty()).then(|| grant_state.requester.clone()),
        },
        reason: grant_state.reason.clone(),
        scope: grant_state.scope.clone(),
        minutes: grant_state.minutes,
        requested_at: written(grant_state.requested_at),
        answered_by: grant_state.answered_by,
        answered_at: grant_state.answered_at.map(written),
        expires_at,
        ended_by: grant_state.ended_by,
        ended_at: grant_state.ended_at.map(written),
    }
}

fn items(state: &Shared, grants: &[SupportGrant]) -> Response {
    Json(Items {
        items: grants.iter().map(|grant| described(state, grant)).collect(),
    })
    .into_response()
}

fn grant_of(parameters: &RawPathParams) -> Result<SupportGrantId, Box<Response>> {
    parameter(parameters, "grant").ok_or_else(|| failed(support_grant_not_found()))
}

fn slug(parameters: &RawPathParams) -> String {
    parameter(parameters, "slug").unwrap_or_default()
}

fn no_such_action() -> Box<Response> {
    problem(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "there is no such action on a support grant",
    )
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/support-grants").await?;
            let grants = state.support_grants.list(&tenant).await.map_err(failed)?;
            Ok(items(&state, &grants))
        }
        .await,
    )
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/support-grants/{grant_id}",
            )
            .await?;
            let grant = state
                .support_grants
                .get(&tenant, grant_of(&parameters)?)
                .await
                .map_err(failed)?;
            Ok(Json(described(&state, &grant)).into_response())
        }
        .await,
    )
}

/// `POST /support-grants/{grant_id}:approve`, `:deny` and `:end`.
async fn answer(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let segment: String = parameter(&parameters, "grant").unwrap_or_default();
            let found = [":approve", ":deny", ":end"]
                .into_iter()
                .find_map(|action| segment.strip_suffix(action).map(|id| (action, id)));
            let Some((action, id)) = found else {
                // Checked like an action before it is answered, so that a
                // caller without a token learns nothing about paths.
                authorize(
                    &state,
                    &tenant,
                    &headers,
                    "POST",
                    "/support-grants/{grant_id}:end",
                )
                .await?;
                return Err(no_such_action());
            };
            let operation = match action {
                ":approve" => "/support-grants/{grant_id}:approve",
                ":deny" => "/support-grants/{grant_id}:deny",
                _ => "/support-grants/{grant_id}:end",
            };
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: SupportGrantId = id.parse().map_err(|_| failed(support_grant_not_found()))?;
            let grants = &state.support_grants;
            let grant = match action {
                ":approve" => grants.approve(&tenant, id, caller).await,
                ":deny" => grants.deny(&tenant, id, caller).await,
                _ => grants.end(&tenant, id, caller).await,
            }
            .map_err(failed)?;
            Ok(Json(described(&state, &grant)).into_response())
        }
        .await,
    )
}

async fn ask(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "POST",
                "/tenants/{slug}/support-grants",
            )
            .await?;
            only_in_system(&state, &tenant).await?;
            let input: AskInput = body(&bytes)?;
            // Only what the tenant auditor reads, but the two that mean
            // nothing in another tenant: the domain checks the rest.
            let grantable = input.scope.iter().all(|name| {
                Permission::from_name(name.trim()).is_some_and(Permission::is_grantable_to_support)
            });
            if !grantable {
                return Err(failed(support_grant_scope_invalid()));
            }
            let Actor::User(person) = caller.actor else {
                return Err(forbidden());
            };
            let requester = match state.identity.get(&tenant, person).await {
                Ok(user) => name_of(&user).unwrap_or_default(),
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                Err(error) => return Err(failed(error)),
            };
            let grant = state
                .support_grants
                .ask(
                    &tenant,
                    &slug(&parameters),
                    SupportRequest {
                        requested_by: person,
                        requester,
                        reason: input.reason,
                        scope: input.scope,
                        minutes: input.minutes,
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(described(&state, &grant))).into_response())
        }
        .await,
    )
}

async fn asked(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/tenants/{slug}/support-grants",
            )
            .await?;
            only_in_system(&state, &tenant).await?;
            let grants = state
                .support_grants
                .asked(&tenant, &slug(&parameters))
                .await
                .map_err(failed)?;
            Ok(items(&state, &grants))
        }
        .await,
    )
}

async fn asked_one(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/tenants/{slug}/support-grants/{grant_id}",
            )
            .await?;
            only_in_system(&state, &tenant).await?;
            let grant = state
                .support_grants
                .asked_one(&tenant, &slug(&parameters), grant_of(&parameters)?)
                .await
                .map_err(failed)?;
            Ok(Json(described(&state, &grant)).into_response())
        }
        .await,
    )
}

/// `POST /tenants/{slug}/support-grants/{grant_id}:withdraw`.
async fn withdraw(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "POST",
                "/tenants/{slug}/support-grants/{grant_id}:withdraw",
            )
            .await?;
            only_in_system(&state, &tenant).await?;
            let segment: String = parameter(&parameters, "grant").unwrap_or_default();
            let id: SupportGrantId = segment
                .strip_suffix(":withdraw")
                .ok_or_else(no_such_action)?
                .parse()
                .map_err(|_| failed(support_grant_not_found()))?;
            let grant = state
                .support_grants
                .withdraw(&tenant, &slug(&parameters), id, caller)
                .await
                .map_err(failed)?;
            Ok(Json(described(&state, &grant)).into_response())
        }
        .await,
    )
}

/// Every refusal of a grant, whatever the reason, for a good token.
fn not_in_force() -> Box<Response> {
    problem(
        StatusCode::FORBIDDEN,
        "admin.support_grant_not_in_force",
        "the support grant is not in force for this person here",
    )
}

/// A refusal of the tenant context, as the interface answers it.
fn refused(error: DomainError) -> Box<Response> {
    match error.code() {
        "tenant.support_grant_not_in_force" => not_in_force(),
        "tenant.support_grant_outside_scope" => forbidden(),
        _ => failed(error),
    }
}

/// Checks a request that names a support grant, at the administration
/// interface, and records the read in the tenant's audit log before it is
/// answered. `template` is the operation as [`ADMIN_OPERATIONS`] writes
/// it, and `path` the path read. See `docs/api/admin-api.md`, "Reading
/// through a support grant".
pub(super) async fn through_grant(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    method: &'static str,
    template: &'static str,
    path: &str,
) -> Result<Caller, Box<Response>> {
    // 1. The token is good in the system tenant, found in the directory.
    let system = match state.support_grants.system().await {
        Ok(system) => system,
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(not_authenticated()),
        Err(error) => return Err(failed(error)),
    };
    let token = bearer(headers).ok_or_else(not_authenticated)?;
    if looks_like_api_key(token) {
        return Err(not_authenticated());
    }
    let token = state
        .tokens
        .authenticate(&system, token)
        .await
        .map_err(failed)?
        .ok_or_else(not_authenticated)?;
    let person = token.user_id();
    match state.identity.get(&system, person).await {
        Ok(user) if user.may_sign_in() => {}
        Ok(_) => return Err(not_authenticated()),
        Err(error) if error.kind() == ErrorKind::NotFound => return Err(not_authenticated()),
        Err(error) => return Err(failed(error)),
    }
    // 2. The person may use grants.
    let decision = state
        .authorization
        .check(&system, person, Permission::SupportGrantsWrite)
        .await
        .map_err(failed)?;
    if !decision.is_allowed() {
        return Err(forbidden());
    }
    // 3. The grant is in force here, for this person: looked up under the
    // tenant of the path, so another tenant's grant is unknown.
    let id: SupportGrantId = headers
        .get(&SUPPORT_GRANT)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
        .ok_or_else(not_in_force)?;
    state
        .support_grants
        .in_force(tenant, id, person)
        .await
        .map_err(refused)?;
    // 4. The operation is a read the grant allows.
    let permission = ADMIN_OPERATIONS
        .iter()
        .find(|(m, p, _)| *m == method && *p == template)
        .map(|(_, _, permission)| *permission)
        .ok_or_else(forbidden)?;
    if method != "GET"
        || needs_recent_authentication(method, template)
        || !permission.is_grantable_to_support()
    {
        return Err(forbidden());
    }
    // 5. Recorded before it is answered; a read that cannot be recorded is
    // not answered.
    let caller = Caller {
        actor: Actor::User(person),
        correlation_id: CorrelationId::generate(),
    };
    let operation = format!("{method} {template}");
    let read = SupportRead {
        person,
        permission: permission.as_str(),
        operation: &operation,
        path,
    };
    state
        .support_grants
        .admit(tenant, id, read, caller)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::Forbidden => refused(error),
            _ => {
                tracing::warn!(code = error.code(), "a read through a support grant was not recorded");
                problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "admin.support_read_not_recorded",
                    "the read could not be recorded in the tenant's audit log, so it is not answered",
                )
            }
        })?;
    Ok(caller)
}
