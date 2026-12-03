//! The tenant's own bounds on requests, as the administration and console
//! interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Request limits". The rules are
//! the tenant context's (`docs/architecture/contexts/tenant.md`, "Request
//! limit policy"); these handlers translate them.

use super::{Shared, authorize, body, failed, respond};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::TenantContext;
use hodor_tenant::api::{
    Bound, LimitedEndpoint, RequestLimit, RequestLimitCeilings, RequestLimitPolicy,
};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/request-limits", get(read).put(replace))
}

/// One bound in force, with the installation's ceiling.
#[derive(Debug, Serialize)]
struct InForce {
    endpoint: LimitedEndpoint,
    bound: Bound,
    per_minute: u32,
    ceiling: u32,
}

/// The answer: the tenant's own bounds and every bound in force.
#[derive(Debug, Serialize)]
struct Answer {
    limits: Vec<RequestLimit>,
    in_force: Vec<InForce>,
}

/// What `PUT` takes: the tenant's own bounds. `in_force`, sent back as
/// `GET` answered it, is not read.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    limits: Vec<RequestLimit>,
    #[serde(default, rename = "in_force")]
    _in_force: Option<serde::de::IgnoredAny>,
}

fn answer(policy: &RequestLimitPolicy, ceilings: &RequestLimitCeilings) -> Response {
    let in_force = LimitedEndpoint::ALL
        .into_iter()
        .flat_map(|endpoint| Bound::ALL.into_iter().map(move |bound| (endpoint, bound)))
        .filter_map(|(endpoint, bound)| {
            Some(InForce {
                endpoint,
                bound,
                per_minute: policy.in_force(ceilings, endpoint, bound)?,
                ceiling: ceilings.of(endpoint, bound)?,
            })
        })
        .collect();
    Json(Answer {
        limits: policy.limits().to_vec(),
        in_force,
    })
    .into_response()
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/request-limits").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(answer(
                &found.snapshot().settings.request_limits,
                &state.request_limit_ceilings,
            ))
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
            let caller = authorize(&state, &tenant, &headers, "PUT", "/request-limits").await?;
            let asked: Asked = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.request_limits = RequestLimitPolicy::new(asked.limits);
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(answer(
                &changed.snapshot().settings.request_limits,
                &state.request_limit_ceilings,
            ))
        }
        .await,
    )
}
