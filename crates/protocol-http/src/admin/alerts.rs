//! A tenant's choices of alerts, as the administration and console
//! interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Alerts", and Decision 0121.

use super::{Shared, authorize, body, failed, respond, written};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hodor_kernel::TenantContext;
use hodor_webhooks::api::{Alert, AlertSettings};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/alerts", get(read_alerts).put(replace_alerts))
}

#[derive(Serialize)]
struct AlertBody {
    alert: &'static str,
    severity: &'static str,
    event_type: &'static str,
    on: bool,
}

#[derive(Serialize)]
struct SettingsBody {
    security_contacts: Vec<String>,
    alerts: Vec<AlertBody>,
    updated_at: Option<String>,
}

impl From<&AlertSettings> for SettingsBody {
    fn from(settings: &AlertSettings) -> Self {
        Self {
            security_contacts: settings.security_contacts.clone(),
            alerts: Alert::ALL
                .into_iter()
                .map(|alert| AlertBody {
                    alert: alert.name(),
                    severity: alert.severity().as_str(),
                    event_type: alert.event_type(),
                    on: settings.is_on(alert),
                })
                .collect(),
            updated_at: settings.updated_at.map(written),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceBody {
    security_contacts: Vec<String>,
    turned_off: Vec<String>,
}

async fn read_alerts(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/alerts").await?;
            let settings = state.alerts.settings(&tenant).await.map_err(failed)?;
            Ok(Json(SettingsBody::from(&settings)).into_response())
        }
        .await,
    )
}

async fn replace_alerts(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/alerts").await?;
            let asked: ReplaceBody = body(&bytes)?;
            let settings = state
                .alerts
                .replace(&tenant, &asked.security_contacts, &asked.turned_off, caller)
                .await
                .map_err(failed)?;
            Ok(Json(SettingsBody::from(&settings)).into_response())
        }
        .await,
    )
}
