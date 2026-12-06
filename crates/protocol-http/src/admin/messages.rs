//! A tenant's versions of the message templates, their previews, and its
//! sender, as the administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Messages", and Decision 0132.
//! The rules are the notification context's; these handlers translate
//! them.

use super::{Shared, authorize, authorize_as, body, failed, parameter, problem, respond, written};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::TenantContext;
use hodor_notification::api::{
    LinkBase, PreviewId, PreviewRequest, SenderRead, Template, VersionRead,
};
use serde::{Deserialize, Serialize};

use crate::address::RequestAddress;

const TEMPLATES: &str = "/message-templates";
const VERSION: &str = "/message-templates/{template}/{language}";
const PREVIEW: &str = "/message-templates/{template}/{language}:preview";
const SENDER: &str = "/message-sender";

/// The policy of the console's preview of a message: no script, nothing
/// loaded, the inline style Hodor's layout writes, framed only by the
/// console, and sandboxed even when opened alone.
pub const PREVIEW_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox";

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(TEMPLATES, get(list))
        // `POST …/{language}:preview` arrives here as well: the action is
        // part of the last segment.
        .route(
            "/message-templates/{template}/{language}",
            get(read).put(save).delete(remove).post(preview),
        )
        .route(
            SENDER,
            get(read_sender).put(set_sender).delete(remove_sender),
        )
}

#[derive(Serialize)]
struct TemplateBody {
    template: &'static str,
    variables: &'static [&'static str],
    required: Vec<&'static str>,
    languages: Vec<String>,
    built_in_languages: Vec<String>,
}

#[derive(Serialize)]
struct TemplatesBody {
    items: Vec<TemplateBody>,
}

#[derive(Serialize)]
struct VersionBody {
    template: &'static str,
    language: String,
    source: &'static str,
    subject: String,
    body: String,
    changed_at: Option<String>,
}

impl From<VersionRead> for VersionBody {
    fn from(read: VersionRead) -> Self {
        Self {
            template: read.template.key(),
            language: read.language.to_string(),
            source: read.source.as_str(),
            subject: read.subject,
            body: read.body,
            changed_at: read.changed_at.map(written),
        }
    }
}

/// A `PUT` of a version, or its preview.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    subject: String,
    body: String,
}

#[derive(Serialize)]
struct PreviewBody {
    subject: String,
    text: String,
    html: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    html_address: Option<String>,
}

#[derive(Serialize)]
struct SenderBody {
    display_name: String,
    address: String,
    domain: String,
    in_use: bool,
    not_in_use_because: Option<&'static str>,
    changed_at: String,
}

impl From<SenderRead> for SenderBody {
    fn from(read: SenderRead) -> Self {
        Self {
            in_use: read.in_use(),
            not_in_use_because: read.not_in_use.map(|reason| reason.as_str()),
            domain: read.sender.domain().to_owned(),
            display_name: read.sender.display_name,
            address: read.sender.address,
            changed_at: written(read.sender.changed_at),
        }
    }
}

/// A `PUT /message-sender`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SenderChangeBody {
    display_name: String,
    address: String,
}

/// The template and the language of the path, as written.
fn version_of(parameters: &RawPathParams) -> (String, String) {
    (
        parameter(parameters, "template").unwrap_or_default(),
        parameter(parameters, "language").unwrap_or_default(),
    )
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", TEMPLATES).await?;
            let summaries = state.messages.list(&tenant).await.map_err(failed)?;
            let items = summaries
                .into_iter()
                .map(|summary| TemplateBody {
                    template: summary.template.key(),
                    variables: summary.template.variables(),
                    required: summary.template.required().into_iter().collect(),
                    languages: summary.languages.iter().map(ToString::to_string).collect(),
                    built_in_languages: Template::built_in_languages()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                })
                .collect();
            Ok(Json(TemplatesBody { items }).into_response())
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
            authorize(&state, &tenant, &headers, "GET", VERSION).await?;
            let (template, language) = version_of(&parameters);
            let read = state
                .messages
                .read(&tenant, &template, &language)
                .await
                .map_err(failed)?;
            Ok(Json(VersionBody::from(read)).into_response())
        }
        .await,
    )
}

async fn save(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", VERSION).await?;
            let (template, language) = version_of(&parameters);
            let asked: ChangeBody = body(&bytes)?;
            let saved = state
                .messages
                .save(
                    &tenant,
                    &template,
                    &language,
                    &asked.subject,
                    &asked.body,
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(Json(VersionBody::from(saved)).into_response())
        }
        .await,
    )
}

async fn remove(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", VERSION).await?;
            let (template, language) = version_of(&parameters);
            state
                .messages
                .remove(&tenant, &template, &language, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn preview(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", PREVIEW).await?;
            let (template, segment) = version_of(&parameters);
            // An action that does not exist is refused once the request is
            // known to come from someone who may preview.
            let Some(language) = segment.strip_suffix(":preview") else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a message template",
                ));
            };
            let asked: ChangeBody = body(&bytes)?;
            // The sample links start where the administrator is, as a
            // message's do where the person was (Decision 0131).
            let base = LinkBase::at(here.issuer(&state.public_url));
            // Only the console shows the HTML from an answer of its own, to
            // the person who asked.
            let in_the_console = state.by_session.is_some();
            let written = state
                .messages
                .preview(
                    &tenant,
                    PreviewRequest {
                        template: &template,
                        language,
                        subject: &asked.subject,
                        body: &asked.body,
                        base: &base,
                        keep_for: in_the_console.then_some(caller.actor),
                    },
                )
                .await
                .map_err(failed)?;
            Ok(Json(PreviewBody {
                html_address: written
                    .kept
                    .map(|id| format!("{}/console/api/message-previews/{id}", here.base())),
                subject: written.subject,
                text: written.text,
                html: written.html,
            })
            .into_response())
        }
        .await,
    )
}

/// `GET /console/api/message-previews/{preview_id}`: the HTML of a preview,
/// to the person who asked for it, in a frame of the console. It needs
/// `messages:write`, as the preview did, and is a read: the browser sends
/// a frame's request without the console's token against cross-site
/// requests.
pub(super) async fn read_preview(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize_as(&state, &tenant, &headers, false, "POST", PREVIEW).await?;
            let not_found = || {
                failed(hodor_kernel::DomainError::not_found(
                    "notification.preview_not_found",
                    "the preview does not exist, expired, or was asked for by someone else",
                ))
            };
            let id: PreviewId = parameter(&parameters, "preview").ok_or_else(not_found)?;
            let html = state
                .messages
                .read_preview(&tenant, id, caller.actor)
                .await
                .map_err(failed)?;
            Ok(framed_preview(html))
        }
        .await,
    )
}

/// The HTML of a preview with the headers that keep it inert.
fn framed_preview(html: String) -> Response {
    let mut response = Response::new(Body::from(html));
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (
            header::CONTENT_SECURITY_POLICY,
            PREVIEW_CONTENT_SECURITY_POLICY,
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (header::X_FRAME_OPTIONS, "SAMEORIGIN"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn read_sender(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", SENDER).await?;
            let read = state.messages.sender(&tenant).await.map_err(failed)?;
            Ok(Json(SenderBody::from(read)).into_response())
        }
        .await,
    )
}

async fn set_sender(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", SENDER).await?;
            let asked: SenderChangeBody = body(&bytes)?;
            let read = state
                .messages
                .set_sender(&tenant, &asked.display_name, &asked.address, caller)
                .await
                .map_err(failed)?;
            Ok(Json(SenderBody::from(read)).into_response())
        }
        .await,
    )
}

async fn remove_sender(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", SENDER).await?;
            state
                .messages
                .remove_sender(&tenant, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
