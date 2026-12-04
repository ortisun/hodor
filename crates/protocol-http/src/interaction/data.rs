//! The person's data: downloading everything Hodor keeps about them, and
//! asking for their account's deletion.
//!
//! Specified in `docs/api/interaction-api.md`, "The person's data". The
//! rules are the identity context's (Decision 0122).

use super::factors::recently_signed_in;
use super::{InteractionState, forget_session, problem, signed_in};
use crate::personal_data::attachment;
use crate::problem::Problem;
use crate::signed_out::keep_frames;
use crate::tenant::TenantSlug;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_kernel::{DomainError, TenantContext};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeletionBody {
    confirmation: String,
}

#[derive(Debug, Serialize)]
struct GraceBody {
    grace_days: u32,
}

#[derive(Debug, Serialize)]
struct DueBody {
    due_at: String,
}

fn unavailable() -> Response {
    Problem::from(DomainError::internal(
        "identity.export_unavailable",
        "this installation does not export a person's data",
    ))
    .into_response()
}

/// `GET /interaction/data`: the person's export, after a recent sign-in.
pub(super) async fn download(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Some(personal_data) = &state.personal_data else {
        return unavailable();
    };
    match personal_data
        .export(&tenant, &slug, person.session.user_id(), person.caller())
        .await
    {
        Ok(bytes) => attachment(bytes, &format!("hodor-{slug}-data.json")),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `GET /interaction/deletion`: how long the tenant waits.
pub(super) async fn grace(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = signed_in(&state, &tenant, &headers).await {
        return *response;
    }
    match state.accounts.deletion_grace(&tenant).await {
        Ok(grace_days) => Json(GraceBody { grace_days }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /interaction/deletion`: the person asks for their account's
/// deletion. Every session ends, this one too.
pub(super) async fn request(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Ok(body) = serde_json::from_slice::<DeletionBody>(&body) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.invalid_body",
            "the body is { \"confirmation\": \"delete\" }",
        );
    };
    match state
        .accounts
        .request_deletion(
            &tenant,
            person.session.user_id(),
            &body.confirmation,
            person.caller(),
        )
        .await
    {
        Ok(due_at) => {
            let mut response = (
                StatusCode::ACCEPTED,
                Json(DueBody {
                    due_at: due_at.format(&Rfc3339).unwrap_or_default(),
                }),
            )
                .into_response();
            forget_session(&mut response, &headers, &slug);
            keep_frames(
                state.front_channel.as_ref(),
                &tenant,
                &slug,
                person.session.id(),
                &mut response,
            )
            .await;
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}
