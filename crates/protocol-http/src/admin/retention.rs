//! How long the tenant keeps its audit records, its ended sessions and an
//! account whose person asked for its deletion, as the administration and
//! console interfaces manage it.
//!
//! Specified in `docs/api/admin-api.md`, "Retention". The rules are the
//! tenant context's (`docs/architecture/contexts/tenant.md`, "Retention
//! policy"); these handlers translate them.

use super::{Shared, authorize, body, failed, respond};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::TenantContext;
use hodor_tenant::api::RetentionPolicy;
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/retention", get(read).put(replace))
}

/// The policy as the interface writes and takes it. The first two fields
/// are required in a `PUT`; `null` keeps records forever and sessions as
/// the installation does. The grace is optional, kept when left out.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(deserialize_with = "present")]
    audit_records_days: Option<u32>,
    #[serde(deserialize_with = "present")]
    sessions_days: Option<u32>,
    #[serde(
        default,
        deserialize_with = "history",
        skip_serializing_if = "Option::is_none"
    )]
    sign_in_history_days: Option<Option<u32>>,
    #[serde(default)]
    account_deletion_grace_days: Option<u32>,
}

// Omission preserves the current value. Explicit null restores the installation default.
fn history<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<Option<Option<u32>>, D::Error> {
    Option::<u32>::deserialize(reader).map(Some)
}

/// Reads a field that must be there, even as `null`.
fn present<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<Option<u32>, D::Error> {
    Option::<u32>::deserialize(reader)
}

impl From<RetentionPolicy> for Document {
    fn from(policy: RetentionPolicy) -> Self {
        Self {
            audit_records_days: policy.audit_records_days,
            sessions_days: policy.sessions_days,
            sign_in_history_days: policy.sign_in_history_days.map(Some),
            account_deletion_grace_days: Some(policy.account_deletion_grace_days),
        }
    }
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/retention").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(Document::from(found.snapshot().settings.retention)).into_response())
        }
        .await,
    )
}

async fn replace(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/retention").await?;
            let asked: Document = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.retention = RetentionPolicy {
                audit_records_days: asked.audit_records_days,
                sessions_days: asked.sessions_days,
                sign_in_history_days: asked
                    .sign_in_history_days
                    .unwrap_or(settings.retention.sign_in_history_days),
                account_deletion_grace_days: asked
                    .account_deletion_grace_days
                    .unwrap_or(settings.retention.account_deletion_grace_days),
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(Document::from(changed.snapshot().settings.retention)).into_response())
        }
        .await,
    )
}
