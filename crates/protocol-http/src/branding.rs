//! What the hosted pages learn and load of a tenant's brand: its public
//! description, its logos and its theme's style sheet, served by Hodor
//! from the tenant's own addresses.
//!
//! Specified in `docs/api/interaction-api.md`, "The tenant's description",
//! and `docs/architecture/contexts/tenant.md`, "Logos" and "The theme";
//! the reasons are Decision 0129.

use crate::address::RequestAddress;
use crate::problem::Problem;
use axum::extract::{RawPathParams, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hodor_kernel::{DomainError, ErrorKind, TenantContext};
use hodor_tenant::api::{BrandingService, Language, RegistrationPolicy};
use serde::Serialize;
use std::collections::BTreeMap;

/// The policy a logo is served with: it is an image, never a document
/// that runs anything, even when opened on its own.
pub const LOGO_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; sandbox";

/// How long a logo or a theme's sheet is kept by a browser: a year, since
/// a new one has a new address.
pub const BRANDING_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// What the routes of the brand need.
#[derive(Clone)]
pub struct BrandingState {
    /// The tenant's brand.
    pub branding: BrandingService,
}

impl std::fmt::Debug for BrandingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrandingState").finish_non_exhaustive()
    }
}

/// Where Hodor serves a logo of a tenant: a path of this host.
#[must_use]
pub fn logo_address(here: &RequestAddress, sha256: &str) -> String {
    format!("{here}/branding/logos/{sha256}.png")
}

/// Where Hodor serves the style sheet of a tenant's theme.
#[must_use]
pub fn theme_address(here: &RequestAddress, tag: &str) -> String {
    format!("{here}/branding/theme/{tag}.css")
}

/// The tenant's description, to be mounted under a tenant at
/// `/interaction` beside the other routes of the interaction interface.
pub fn tenant_description_routes(state: BrandingState) -> Router {
    Router::new()
        .route("/tenant", get(describe))
        .with_state(state)
}

/// The logos and the theme's style sheet, to be mounted under a tenant.
pub fn branding_routes(state: BrandingState) -> Router {
    Router::new()
        .route("/branding/logos/{file}", get(logo))
        .route("/branding/theme/{file}", get(theme))
        .with_state(state)
}

#[derive(Serialize)]
struct DescriptionBody {
    name: String,
    registration: &'static str,
    default_language: Language,
    sign_in_message: BTreeMap<Language, String>,
    logo: Option<String>,
    theme: Option<String>,
}

async fn describe(
    State(state): State<BrandingState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
) -> Response {
    match state.branding.describe(&tenant).await {
        Ok(description) => {
            let body = DescriptionBody {
                name: description.name,
                registration: match description.registration {
                    RegistrationPolicy::Open => "open",
                    RegistrationPolicy::Closed => "closed",
                },
                default_language: description.branding.default_language,
                sign_in_message: description.branding.sign_in_message,
                logo: description.logo.map(|sha256| logo_address(&here, &sha256)),
                theme: description.theme_tag.map(|tag| theme_address(&here, &tag)),
            };
            let mut response = Json(body).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            response
        }
        Err(error) => Problem::from(error).into_response(),
    }
}

/// The answer for a logo or a sheet that is not this tenant's: the same
/// whether another tenant has it or not.
fn not_found() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "the requested resource does not exist",
    )
    .into_response()
}

fn served(error: DomainError) -> Response {
    if error.kind() == ErrorKind::NotFound {
        not_found()
    } else {
        Problem::from(error).into_response()
    }
}

/// The headers of a logo or a sheet: its type, read as it says, from this
/// origin only, kept a year.
fn asset(content_type: &'static str, body: impl IntoResponse) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(BRANDING_CACHE_CONTROL),
    );
    response
}

/// The last part of the path: the file asked for.
fn file_of(parameters: &RawPathParams) -> String {
    parameters
        .iter()
        .find(|(name, _)| *name == "file")
        .map(|(_, value)| value.to_owned())
        .unwrap_or_default()
}

async fn logo(
    State(state): State<BrandingState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
) -> Response {
    let file = file_of(&parameters);
    let Some(sha256) = file.strip_suffix(".png") else {
        return not_found();
    };
    match state.branding.logo_png(&tenant, sha256).await {
        Ok(png) => {
            let mut response = asset("image/png", png);
            response.headers_mut().insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(LOGO_CONTENT_SECURITY_POLICY),
            );
            response
        }
        Err(error) => served(error),
    }
}

async fn theme(
    State(state): State<BrandingState>,
    Extension(tenant): Extension<TenantContext>,
    parameters: RawPathParams,
) -> Response {
    let file = file_of(&parameters);
    let Some(tag) = file.strip_suffix(".css") else {
        return not_found();
    };
    match state.branding.theme_sheet(&tenant, tag).await {
        Ok(sheet) => asset("text/css; charset=utf-8", sheet),
        Err(error) => served(error),
    }
}
