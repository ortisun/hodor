//! A tenant's audit streams to a security event management system, as
//! the administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Audit streams", and Decision
//! 0121.

use super::{Shared, authorize, body, failed, parameter, problem, respond, written};
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hodor_kernel::{DomainError, Secret, TenantContext};
use hodor_webhooks::api::{AuditStreamDetails, AuditStreamId, CreateAuditStream};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/audit-streams", get(list_streams).post(create_stream))
        // `POST /audit-streams/{audit_stream_id}:retry` and
        // `:rotate-secret` arrive here as well: the action is part of the
        // last segment.
        .route(
            "/audit-streams/{stream}",
            get(get_stream).delete(remove_stream).post(stream_action),
        )
}

#[derive(Serialize)]
struct SecretBody {
    created_at: String,
    expires_at: Option<String>,
}

#[derive(Serialize)]
struct StreamBody {
    id: AuditStreamId,
    format: &'static str,
    address: String,
    description: Option<String>,
    certificate_authority: Option<String>,
    status: &'static str,
    place: u64,
    attempts: u32,
    next_attempt_at: String,
    last_error: Option<String>,
    failing_since: Option<String>,
    last_delivered_at: Option<String>,
    secrets: Vec<SecretBody>,
    created_at: String,
    updated_at: String,
}

impl From<&AuditStreamDetails> for StreamBody {
    fn from(details: &AuditStreamDetails) -> Self {
        let state = details.stream.snapshot();
        Self {
            id: state.id,
            format: state.format.as_str(),
            address: state.address.clone(),
            description: state.description.clone(),
            certificate_authority: state.certificate_authority.clone(),
            status: state.status.as_str(),
            place: state.place,
            attempts: state.attempts,
            next_attempt_at: written(state.next_attempt_at),
            last_error: state.last_error.clone(),
            failing_since: state.failing_since.map(written),
            last_delivered_at: state.last_delivered_at.map(written),
            secrets: details
                .secrets
                .iter()
                .map(|secret| SecretBody {
                    created_at: written(secret.created_at),
                    expires_at: secret.expires_at.map(written),
                })
                .collect(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Serialize)]
struct Items {
    items: Vec<StreamBody>,
}

/// The one shape in which a stream's secret is ever shown.
#[derive(Serialize)]
struct WithSecretBody {
    audit_stream: StreamBody,
    secret: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    format: String,
    address: String,
    description: Option<String>,
    certificate_authority: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateBody {
    overlap_hours: Option<u32>,
}

fn stream_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "webhooks.audit_stream_not_found",
        "there is no such audit stream",
    ))
}

fn stream_of(parameters: &RawPathParams) -> Result<AuditStreamId, Box<Response>> {
    parameter(parameters, "stream").ok_or_else(stream_not_found)
}

/// An answer that may show a secret, once. Nothing on the way keeps it.
fn showing_secret(
    status: StatusCode,
    details: &AuditStreamDetails,
    secret: Option<&Secret<String>>,
) -> Response {
    let mut response = (
        status,
        Json(WithSecretBody {
            audit_stream: StreamBody::from(details),
            secret: secret.map(|secret| secret.expose().clone()),
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn list_streams(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/audit-streams").await?;
            let streams = state.audit_streams.list(&tenant).await.map_err(failed)?;
            Ok(Json(Items {
                items: streams.iter().map(StreamBody::from).collect(),
            })
            .into_response())
        }
        .await,
    )
}

async fn create_stream(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/audit-streams").await?;
            let asked: CreateBody = body(&bytes)?;
            let (details, secret) = state
                .audit_streams
                .create(
                    &tenant,
                    CreateAuditStream {
                        format: asked.format,
                        address: asked.address,
                        description: asked.description,
                        certificate_authority: asked.certificate_authority,
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(showing_secret(
                StatusCode::CREATED,
                &details,
                secret.as_ref(),
            ))
        }
        .await,
    )
}

async fn get_stream(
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
                "/audit-streams/{audit_stream_id}",
            )
            .await?;
            let details = state
                .audit_streams
                .get(&tenant, stream_of(&parameters)?)
                .await
                .map_err(failed)?;
            Ok(Json(StreamBody::from(&details)).into_response())
        }
        .await,
    )
}

async fn remove_stream(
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
                "/audit-streams/{audit_stream_id}",
            )
            .await?;
            state
                .audit_streams
                .remove(&tenant, stream_of(&parameters)?, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// `POST /audit-streams/{audit_stream_id}:retry` and `:rotate-secret`.
/// The action is part of the last segment of the path.
async fn stream_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let segment: String = parameter(&parameters, "stream").ok_or_else(stream_not_found)?;
            // Each action is authorized as itself, since rotating needs a
            // recent sign-in through the console and retrying does not; a
            // segment that names neither is authorized as a retry first,
            // so that a caller without a token learns nothing about paths.
            let rotating = segment.ends_with(":rotate-secret");
            let path = if rotating {
                "/audit-streams/{audit_stream_id}:rotate-secret"
            } else {
                "/audit-streams/{audit_stream_id}:retry"
            };
            let caller = authorize(&state, &tenant, &headers, "POST", path).await?;
            let Some(id) = segment
                .strip_suffix(":rotate-secret")
                .or_else(|| segment.strip_suffix(":retry"))
            else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on an audit stream",
                ));
            };
            let id: AuditStreamId = id.parse().map_err(|_| stream_not_found())?;
            if rotating {
                let asked: RotateBody = if bytes.is_empty() {
                    RotateBody::default()
                } else {
                    body(&bytes)?
                };
                let (details, secret) = state
                    .audit_streams
                    .rotate_secret(&tenant, id, asked.overlap_hours, caller)
                    .await
                    .map_err(failed)?;
                return Ok(showing_secret(StatusCode::OK, &details, Some(&secret)));
            }
            let details = state
                .audit_streams
                .retry(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(Json(StreamBody::from(&details)).into_response())
        }
        .await,
    )
}
