//! The tenant's break-glass accounts, as the administration and console
//! interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Break-glass accounts". The rules
//! are the identity context's (`docs/architecture/contexts/identity.md`,
//! "Break-glass accounts"); these handlers translate them.

use super::{Shared, authorize, body, failed, parameter, respond, user_not_found, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_identity::api::{BreakGlassAccount, IdentifierKind, User};
use hodor_kernel::{Actor, DomainError, ErrorKind, TenantContext, UserId};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/users/{user}/break-glass",
            get(read).put(mark).delete(unmark),
        )
        .route("/break-glass-accounts", get(list))
}

/// A mark, as the interface writes it.
#[derive(Debug, Serialize)]
pub(super) struct MarkBody {
    user_id: UserId,
    name: Option<String>,
    reason: String,
    marked_at: String,
    marked_by: Actor,
    uses: u32,
    first_used_at: Option<String>,
    last_used_at: Option<String>,
}

/// What a mark takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkInput {
    reason: String,
}

#[derive(Debug, Serialize)]
struct Items {
    items: Vec<MarkBody>,
}

/// The person's primary address, or their username.
pub(super) fn name_of(user: &User) -> Option<String> {
    user.primary_identifier(IdentifierKind::Email)
        .or_else(|| user.primary_identifier(IdentifierKind::Username))
        .map(|identifier| identifier.value.display().to_owned())
}

/// The mark with the person's name, read now.
async fn described(
    state: &Shared,
    tenant: &TenantContext,
    account: &BreakGlassAccount,
) -> Result<MarkBody, DomainError> {
    let mark = account.snapshot();
    let name = match state.identity.get(tenant, mark.user_id).await {
        Ok(user) => name_of(&user),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    Ok(MarkBody {
        user_id: mark.user_id,
        name,
        reason: mark.reason.clone(),
        marked_at: written(mark.marked_at),
        marked_by: mark.marked_by,
        uses: mark.uses,
        first_used_at: mark.first_used_at.map(written),
        last_used_at: mark.last_used_at.map(written),
    })
}

fn person(parameters: &RawPathParams) -> Result<UserId, Box<Response>> {
    parameter(parameters, "user").ok_or_else(user_not_found)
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
                "/users/{user_id}/break-glass",
            )
            .await?;
            let account = state
                .break_glass
                .get(&tenant, person(&parameters)?)
                .await
                .map_err(failed)?;
            let body = described(&state, &tenant, &account).await.map_err(failed)?;
            Ok(Json(body).into_response())
        }
        .await,
    )
}

async fn mark(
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
                "PUT",
                "/users/{user_id}/break-glass",
            )
            .await?;
            let input: MarkInput = body(&bytes)?;
            let account = state
                .break_glass
                .mark(&tenant, person(&parameters)?, &input.reason, caller)
                .await
                .map_err(failed)?;
            let body = described(&state, &tenant, &account).await.map_err(failed)?;
            Ok(Json(body).into_response())
        }
        .await,
    )
}

async fn unmark(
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
                "DELETE",
                "/users/{user_id}/break-glass",
            )
            .await?;
            state
                .break_glass
                .unmark(&tenant, person(&parameters)?, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/break-glass-accounts").await?;
            let accounts = state.break_glass.list(&tenant).await.map_err(failed)?;
            let mut items = Vec::with_capacity(accounts.len());
            for account in &accounts {
                items.push(described(&state, &tenant, account).await.map_err(failed)?);
            }
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}
