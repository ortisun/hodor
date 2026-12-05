//! A tenant's brand and the logos of the tenant and of its organizations,
//! as the administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "The brand", and Decision 0129.
//! The rules are the tenant context's; these handlers translate them.

use super::{Shared, authorize, failed, parameter, problem, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json};
use hodor_kernel::{DomainError, OrganizationId, TenantContext};
use hodor_tenant::api::{Branding, BrandingRead, Language, LogoOwner, LogoSummary, Theme};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::branding::logo_address;
use crate::tenant::TenantSlug;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/branding", get(read).put(replace))
        .route("/branding/logo", put(set_logo).delete(remove_logo))
        .route(
            "/organizations/{organization}/logo",
            put(set_organization_logo).delete(remove_organization_logo),
        )
}

/// A logo as the interfaces show it.
#[derive(Debug, Serialize)]
pub(super) struct LogoBody {
    sha256: String,
    width: u32,
    height: u32,
    address: String,
    changed_at: String,
}

impl LogoBody {
    /// The logo of a tenant of this slug.
    pub(super) fn of(slug: &str, logo: LogoSummary) -> Self {
        Self {
            address: logo_address(slug, &logo.sha256),
            sha256: logo.sha256,
            width: logo.width,
            height: logo.height,
            changed_at: written(logo.changed_at),
        }
    }
}

#[derive(Serialize)]
struct BrandingBody {
    name: String,
    default_language: Language,
    sign_in_message: BTreeMap<Language, String>,
    theme: Option<Theme>,
    logo: Option<LogoBody>,
}

impl BrandingBody {
    fn of(slug: &str, read: BrandingRead) -> Self {
        Self {
            name: read.name,
            default_language: read.branding.default_language,
            sign_in_message: read.branding.sign_in_message,
            theme: read.branding.theme,
            logo: read.logo.map(|logo| LogoBody::of(slug, logo)),
        }
    }
}

/// A `PUT /branding`, every member required, read loosely so that each
/// broken rule is answered with its own code.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    name: String,
    default_language: String,
    sign_in_message: BTreeMap<String, String>,
    #[serde(deserialize_with = "present")]
    theme: Option<serde_json::Value>,
}

/// Reads a member that must be there, even as `null`.
fn present<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    Option::<serde_json::Value>::deserialize(reader)
}

impl ChangeBody {
    fn branding(self) -> Result<(String, Branding), DomainError> {
        let default_language = Language::parse(&self.default_language)?;
        let sign_in_message = self
            .sign_in_message
            .into_iter()
            .map(|(language, message)| Ok((Language::parse(&language)?, message)))
            .collect::<Result<BTreeMap<_, _>, DomainError>>()?;
        let theme = self
            .theme
            .map(|theme| {
                serde_json::from_value::<Theme>(theme).map_err(|error| {
                    DomainError::invalid(
                        "tenant.theme_invalid",
                        format!(
                            "a theme is three colors written #rrggbb, accent, text_on_accent and \
                             accent_text, for light and for dark: {error}"
                        ),
                    )
                })
            })
            .transpose()?;
        Ok((
            self.name,
            Branding {
                default_language,
                sign_in_message,
                theme,
            },
        ))
    }
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/branding").await?;
            let read = state.branding.read(&tenant).await.map_err(failed)?;
            Ok(Json(BrandingBody::of(&slug, read)).into_response())
        }
        .await,
    )
}

async fn replace(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/branding").await?;
            let asked: ChangeBody = super::body(&bytes)?;
            let (name, branding) = asked.branding().map_err(failed)?;
            let read = state
                .branding
                .replace(&tenant, &name, branding, caller)
                .await
                .map_err(failed)?;
            Ok(Json(BrandingBody::of(&slug, read)).into_response())
        }
        .await,
    )
}

async fn set_logo(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/branding/logo").await?;
            let logo = state
                .branding
                .set_logo(&tenant, LogoOwner::Tenant, &bytes, caller)
                .await
                .map_err(failed)?;
            Ok(Json(LogoBody::of(&slug, logo)).into_response())
        }
        .await,
    )
}

async fn remove_logo(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", "/branding/logo").await?;
            state
                .branding
                .remove_logo(&tenant, LogoOwner::Tenant, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

fn organization_of(parameters: &RawPathParams) -> Result<OrganizationId, Box<Response>> {
    parameter(parameters, "organization").ok_or_else(|| {
        problem(
            StatusCode::NOT_FOUND,
            "identity.organization_not_found",
            "the organization does not exist",
        )
    })
}

async fn set_organization_logo(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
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
                "/organizations/{organization_id}/logo",
            )
            .await?;
            let organization = organization_of(&parameters)?;
            // The organization must be the tenant's; the store's foreign key
            // says the same if it is removed in the meantime.
            state
                .organizations
                .get(&tenant, organization)
                .await
                .map_err(failed)?;
            let logo = state
                .branding
                .set_logo(
                    &tenant,
                    LogoOwner::Organization(organization),
                    &bytes,
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(Json(LogoBody::of(&slug, logo)).into_response())
        }
        .await,
    )
}

async fn remove_organization_logo(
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
                "/organizations/{organization_id}/logo",
            )
            .await?;
            let organization = organization_of(&parameters)?;
            state
                .organizations
                .get(&tenant, organization)
                .await
                .map_err(failed)?;
            state
                .branding
                .remove_logo(&tenant, LogoOwner::Organization(organization), caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
