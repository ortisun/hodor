//! The domains a tenant claims and proves with a DNS TXT record, as the
//! administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Domains", and Decision 0123.

use super::{Shared, authorize, body, failed, parameter, problem, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::{Actor, TenantContext};
use hodor_tenant::api::{TenantDomain, TenantDomainId, domain_not_found};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/domains", get(list).post(claim))
        .route("/domains/{domain}", get(read).post(verify).delete(release))
}

#[derive(Serialize)]
struct RecordBody {
    r#type: &'static str,
    name: String,
    value: String,
}

#[derive(Serialize)]
struct CheckBody {
    at: String,
    outcome: &'static str,
}

#[derive(Serialize)]
struct DomainBody {
    id: TenantDomainId,
    name: String,
    status: &'static str,
    record: RecordBody,
    claimed_by: Actor,
    claimed_at: String,
    verified_at: Option<String>,
    last_check: Option<CheckBody>,
    failing_since: Option<String>,
    lookup_failing_since: Option<String>,
    lost_at: Option<String>,
    next_check_at: Option<String>,
}

impl From<&TenantDomain> for DomainBody {
    fn from(domain: &TenantDomain) -> Self {
        let state = domain.snapshot();
        Self {
            id: state.id,
            name: state.name.to_string(),
            status: state.status.as_str(),
            record: RecordBody {
                r#type: "TXT",
                name: domain.record_name(),
                value: domain.record_value(),
            },
            claimed_by: state.claimed_by,
            claimed_at: written(state.claimed_at),
            verified_at: state.verified_at.map(written),
            last_check: state
                .checked_at
                .zip(state.check_outcome)
                .map(|(at, outcome)| CheckBody {
                    at: written(at),
                    outcome: outcome.as_str(),
                }),
            failing_since: state.failing_since.map(written),
            lookup_failing_since: state.lookup_failing_since.map(written),
            lost_at: state.lost_at.map(written),
            next_check_at: state.next_check_at.map(written),
        }
    }
}

#[derive(Serialize)]
struct Items {
    items: Vec<DomainBody>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBody {
    name: String,
}

fn domain_of(parameters: &RawPathParams) -> Result<TenantDomainId, Box<Response>> {
    parameter(parameters, "domain").ok_or_else(|| failed(domain_not_found()))
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/domains").await?;
            let domains = state.domains.list(&tenant).await.map_err(failed)?;
            let items = domains.iter().map(DomainBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn claim(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/domains").await?;
            let asked: NewBody = body(&bytes)?;
            let claimed = state
                .domains
                .claim(&tenant, &asked.name, caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(DomainBody::from(&claimed))).into_response())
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
            authorize(&state, &tenant, &headers, "GET", "/domains/{domain_id}").await?;
            let domain = state
                .domains
                .get(&tenant, domain_of(&parameters)?)
                .await
                .map_err(failed)?;
            Ok(Json(DomainBody::from(&domain)).into_response())
        }
        .await,
    )
}

/// `POST /domains/{domain_id}:verify`.
async fn verify(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            // Checked like the action before anything is answered, so that
            // a caller without a token learns nothing about paths.
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "POST",
                "/domains/{domain_id}:verify",
            )
            .await?;
            let segment: String = parameter(&parameters, "domain").unwrap_or_default();
            let Some(id) = segment.strip_suffix(":verify") else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a domain",
                ));
            };
            let id: TenantDomainId = id.parse().map_err(|_| failed(domain_not_found()))?;
            let domain = state
                .domains
                .verify(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(Json(DomainBody::from(&domain)).into_response())
        }
        .await,
    )
}

async fn release(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "DELETE", "/domains/{domain_id}").await?;
            state
                .domains
                .release(&tenant, domain_of(&parameters)?, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
