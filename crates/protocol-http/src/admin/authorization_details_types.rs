//! The types of authorization details of a resource server, as the
//! administration interface manages them, and the check of a sample
//! detail against one.
//!
//! Specified in `docs/api/admin-api.md`, "Authorization details types".
//! The rules are the OAuth context's; these handlers translate them.

use super::{Shared, authorize, body, failed, parameter, problem, respond, written};
use crate::problem::Problem;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::{DomainError, TenantContext};
use hodor_oauth::api::{
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    LanguageDisplay, RegisterAuthorizationDetailsType, ResourceServerId, Summaries, TypeDisplay,
    authorization_details_type_not_found,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LIST: &str = "/resource-servers/{resource_server_id}/authorization-details-types";
const ONE: &str = "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}";
const CHECK: &str =
    "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check";

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/resource-servers/{resource_server}/authorization-details-types",
            get(list_types).post(register_type),
        )
        // `:check` arrives here as part of the last segment.
        .route(
            "/resource-servers/{resource_server}/authorization-details-types/{details_type}",
            get(get_type)
                .put(change_type)
                .delete(remove_type)
                .post(check_type),
        )
}

/// The refusals of a type whose detail says where and why, a JSON pointer
/// and a keyword or a reason, and never a value the administrator gave.
const SAID_WHERE: [&str; 4] = [
    "oauth.authorization_details_type_invalid",
    "oauth.authorization_details_schema_invalid",
    "oauth.authorization_details_schema_unsupported",
    "oauth.authorization_details_display_invalid",
];

/// A refusal of a registration or a change: the refusals of
/// [`SAID_WHERE`] answer their detail after their message, as
/// `docs/api/admin-api.md` says; every other error as usual.
fn refused(error: DomainError) -> Box<Response> {
    match error.detail() {
        Some(reason) if SAID_WHERE.contains(&error.code()) => Box::new(
            Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                error.code(),
                format!("{}: {reason}", error.message()),
            )
            .into_response(),
        ),
        _ => failed(error),
    }
}

fn resource_server_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "oauth.resource_server_not_found",
        "there is no such resource server",
    ))
}

fn not_found() -> Box<Response> {
    failed(authorization_details_type_not_found())
}

fn resource_server_of(parameters: &RawPathParams) -> Result<ResourceServerId, Box<Response>> {
    parameter(parameters, "resource_server").ok_or_else(resource_server_not_found)
}

fn type_of(parameters: &RawPathParams) -> Result<AuthorizationDetailsTypeId, Box<Response>> {
    parameter(parameters, "details_type").ok_or_else(not_found)
}

/// The name and summary of one language, as given and answered.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LanguageBody {
    name: String,
    summary: String,
}

fn display_of(given: BTreeMap<String, LanguageBody>) -> TypeDisplay {
    TypeDisplay::new(
        given
            .into_iter()
            .map(|(language, words)| {
                (
                    language,
                    LanguageDisplay {
                        name: words.name,
                        summary: words.summary,
                    },
                )
            })
            .collect(),
    )
}

#[derive(Debug, Serialize)]
struct TypeBody {
    id: String,
    resource_server_id: String,
    #[serde(rename = "type")]
    type_name: String,
    display: BTreeMap<String, LanguageBody>,
    schema: serde_json::Value,
    created_at: String,
    updated_at: String,
}

impl From<&AuthorizationDetailsType> for TypeBody {
    fn from(kind: &AuthorizationDetailsType) -> Self {
        let state = kind.snapshot();
        Self {
            id: state.id.to_string(),
            resource_server_id: state.resource_server_id.to_string(),
            type_name: state.type_name.clone(),
            display: state
                .settings
                .display
                .languages()
                .iter()
                .map(|(language, words)| {
                    (
                        language.clone(),
                        LanguageBody {
                            name: words.name.clone(),
                            summary: words.summary.clone(),
                        },
                    )
                })
                .collect(),
            schema: state.settings.schema.clone(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Debug, Serialize)]
struct Items {
    items: Vec<TypeBody>,
}

/// What `POST` takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTypeBody {
    #[serde(rename = "type")]
    type_name: String,
    display: BTreeMap<String, LanguageBody>,
    schema: serde_json::Value,
}

/// What `PUT` takes: both, replaced whole.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsBody {
    display: BTreeMap<String, LanguageBody>,
    schema: serde_json::Value,
}

impl From<SettingsBody> for AuthorizationDetailsTypeSettings {
    fn from(given: SettingsBody) -> Self {
        Self {
            display: display_of(given.display),
            schema: given.schema,
        }
    }
}

/// What `:check` takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SampleBody {
    detail: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct FailureBody {
    pointer: String,
    reason: &'static str,
}

/// What `:check` answers: the summaries, or the first failure.
#[derive(Debug, Serialize)]
struct CheckedBody {
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    summaries: Option<Summaries>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<FailureBody>,
}

async fn list_types(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", LIST).await?;
            let server = resource_server_of(&parameters)?;
            let kinds = state
                .applications
                .authorization_details_types(&tenant, server)
                .await
                .map_err(failed)?;
            let items = kinds.iter().map(TypeBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn register_type(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", LIST).await?;
            let server = resource_server_of(&parameters)?;
            let given: NewTypeBody = body(&bytes)?;
            let kind = state
                .applications
                .register_authorization_details_type(
                    &tenant,
                    RegisterAuthorizationDetailsType {
                        resource_server_id: server,
                        type_name: given.type_name,
                        settings: AuthorizationDetailsTypeSettings {
                            display: display_of(given.display),
                            schema: given.schema,
                        },
                    },
                    caller,
                )
                .await
                .map_err(refused)?;
            Ok((StatusCode::CREATED, Json(TypeBody::from(&kind))).into_response())
        }
        .await,
    )
}

async fn get_type(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", ONE).await?;
            let server = resource_server_of(&parameters)?;
            let id = type_of(&parameters)?;
            let kind = state
                .applications
                .authorization_details_type(&tenant, server, id)
                .await
                .map_err(failed)?;
            Ok(Json(TypeBody::from(&kind)).into_response())
        }
        .await,
    )
}

async fn change_type(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", ONE).await?;
            let server = resource_server_of(&parameters)?;
            let id = type_of(&parameters)?;
            let given: SettingsBody = body(&bytes)?;
            let kind = state
                .applications
                .change_authorization_details_type(&tenant, server, id, given.into(), caller)
                .await
                .map_err(refused)?;
            Ok(Json(TypeBody::from(&kind)).into_response())
        }
        .await,
    )
}

async fn remove_type(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", ONE).await?;
            let server = resource_server_of(&parameters)?;
            let id = type_of(&parameters)?;
            state
                .applications
                .remove_authorization_details_type(&tenant, server, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// `POST …/{type_id}:check`, the one action of a type.
async fn check_type(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let segment: String = parameter(&parameters, "details_type").ok_or_else(not_found)?;
            let Some(id) = segment.strip_suffix(":check") else {
                // Checked like the action that exists before it is
                // answered, so that a caller without a token learns
                // nothing about paths.
                authorize(&state, &tenant, &headers, "POST", CHECK).await?;
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action",
                ));
            };
            authorize(&state, &tenant, &headers, "POST", CHECK).await?;
            let server = resource_server_of(&parameters)?;
            let id: AuthorizationDetailsTypeId = id.parse().map_err(|_| not_found())?;
            let given: SampleBody = body(&bytes)?;
            let checked = state
                .applications
                .check_authorization_details_sample(&tenant, server, id, &given.detail)
                .await
                .map_err(failed)?;
            let answer = match checked {
                Ok(summaries) => CheckedBody {
                    valid: true,
                    summaries: Some(summaries),
                    error: None,
                },
                Err(failure) => CheckedBody {
                    valid: false,
                    summaries: None,
                    error: Some(FailureBody {
                        pointer: failure.pointer,
                        reason: failure.reason,
                    }),
                },
            };
            Ok(Json(answer).into_response())
        }
        .await,
    )
}
