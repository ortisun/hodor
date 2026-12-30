//! The tenant's own host, one of its verified domains, as the
//! administration and console interfaces manage it.
//!
//! Specified in `docs/api/admin-api.md`, "The host", and Decision 0131.

use super::{Shared, authorize, body, failed, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::{Actor, TenantContext};
use hodor_tenant::api::{HostRead, TenantDomainId, TenantHostId};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/host", get(read).put(set).delete(remove))
}

#[derive(Serialize)]
struct HostBody {
    id: TenantHostId,
    name: String,
    domain_id: TenantDomainId,
    issuer: String,
    discovery: String,
    made_by: Actor,
    made_at: String,
}

#[derive(Serialize)]
struct ReadBody {
    host: Option<HostBody>,
    target: Option<String>,
}

impl From<HostRead> for ReadBody {
    fn from(read: HostRead) -> Self {
        let host = read.host.zip(read.issuer).map(|(host, issuer)| {
            let state = host.snapshot();
            HostBody {
                id: state.id,
                name: state.name.to_string(),
                domain_id: state.domain_id,
                discovery: format!("{issuer}/.well-known/openid-configuration"),
                issuer,
                made_by: state.made_by,
                made_at: written(state.made_at),
            }
        });
        Self {
            host,
            target: read.target,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBody {
    domain_id: TenantDomainId,
}

async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/host").await?;
            let read = state.hosts.get(&tenant).await.map_err(failed)?;
            Ok(Json(ReadBody::from(read)).into_response())
        }
        .await,
    )
}

async fn set(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/host").await?;
            let asked: NewBody = body(&bytes)?;
            let read = state
                .hosts
                .set(&tenant, asked.domain_id, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ReadBody::from(read)).into_response())
        }
        .await,
    )
}

async fn remove(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", "/host").await?;
            state.hosts.remove(&tenant, caller).await.map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
