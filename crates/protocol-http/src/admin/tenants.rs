//! Deleting other tenants and reading what their purge removed, served
//! only in the system tenant.
//!
//! Specified in `docs/api/admin-api.md`, "Tenants". The rules are the
//! tenant context's (`docs/architecture/contexts/tenant.md`, "Deletion and
//! the purge"); these handlers translate them.

use super::{Shared, authorize, failed, parameter, problem, respond, written};
use axum::Router;
use axum::extract::{RawPathParams, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json};
use hodor_kernel::{TenantContext, TenantId};
use hodor_tenant::api::PurgeReport;
use serde::Serialize;
use time::Duration;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/tenants/{slug}", delete(schedule_deletion))
        .route("/tenants/{slug}/purge-report", get(purge_report))
}

/// The answer to a deletion: the tenant, now waiting for its purge.
#[derive(Debug, Serialize)]
struct DeletionBody {
    tenant_id: TenantId,
    slug: String,
    status: &'static str,
    deletion_date: String,
}

/// The answer to a report: what the purge removed, and the same signed.
#[derive(Debug, Serialize)]
struct ReportBody {
    tenant_id: TenantId,
    slug: String,
    report: PurgeReport,
    signed_report: String,
}

/// Outside the system tenant these routes do not exist. The check comes
/// after the caller's, so that every operation of the interface refuses a
/// caller in the same way first.
pub(super) async fn only_in_system(
    state: &Shared,
    tenant: &TenantContext,
) -> Result<(), Box<Response>> {
    if state.tenant_purge.is_system(tenant).await.map_err(failed)? {
        Ok(())
    } else {
        Err(problem(
            StatusCode::NOT_FOUND,
            "route.not_found",
            "the requested resource does not exist",
        ))
    }
}

/// `grace_days`, a whole number of days from 1 to 3650; the domain says
/// which bound a number breaks.
fn grace(query: Option<&str>) -> Result<Option<Duration>, Box<Response>> {
    let mut grace = None;
    for (name, value) in query
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
    {
        if name == "grace_days" {
            let days: i64 = value.parse().map_err(|_| {
                problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "request.query_invalid",
                    "grace_days must be a whole number of days from 1 to 3650",
                )
            })?;
            grace = Some(Duration::days(days));
        }
    }
    Ok(grace)
}

fn slug(parameters: &RawPathParams) -> String {
    parameter(parameters, "slug").unwrap_or_default()
}

async fn schedule_deletion(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", "/tenants/{slug}").await?;
            only_in_system(&state, &tenant).await?;
            let grace = grace(query.as_deref())?;
            let scheduled = state
                .tenant_purge
                .schedule_deletion(&tenant, &slug(&parameters), grace, caller)
                .await
                .map_err(failed)?;
            let snapshot = scheduled.snapshot();
            Ok((
                StatusCode::ACCEPTED,
                Json(DeletionBody {
                    tenant_id: scheduled.id(),
                    slug: snapshot.slug.as_str().to_owned(),
                    status: scheduled.status().as_str(),
                    deletion_date: snapshot
                        .deletion_scheduled_for
                        .map(written)
                        .unwrap_or_default(),
                }),
            )
                .into_response())
        }
        .await,
    )
}

async fn purge_report(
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
                "/tenants/{slug}/purge-report",
            )
            .await?;
            only_in_system(&state, &tenant).await?;
            let checked = state
                .tenant_purge
                .report(&slug(&parameters))
                .await
                .map_err(failed)?;
            Ok(Json(ReportBody {
                tenant_id: checked.report.tenant_id,
                slug: checked.report.slug.clone(),
                report: checked.report,
                signed_report: checked.signed_report,
            })
            .into_response())
        }
        .await,
    )
}
