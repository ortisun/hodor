//! The audit log, as the administration and console interfaces read it:
//! searched, exported and its chain read.
//!
//! Specified in `docs/api/admin-api.md`, "The audit log". The rules are
//! the audit context's (`docs/architecture/contexts/audit.md`); these
//! handlers translate them.

use super::{Shared, authorize, failed, hexadecimal, problem, written};
use axum::Router;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_audit::api::{AuditQuery, AuditRecord, ChainHead};
use hodor_kernel::{Actor, Page, TenantContext};
use serde::Serialize;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/audit-records", get(search))
        .route("/audit-records/export", get(export))
        .route("/audit-chain", get(chain))
}

/// A record as the interface writes it, hashes in hexadecimal.
#[derive(Debug, Serialize)]
pub(super) struct AuditRecordBody {
    sequence: u64,
    action: String,
    occurred_at: String,
    recorded_at: String,
    actor: Actor,
    correlation_id: String,
    client: Option<String>,
    address: Option<String>,
    details: serde_json::Value,
    previous_hash: String,
    hash: String,
}

impl From<AuditRecord> for AuditRecordBody {
    fn from(record: AuditRecord) -> Self {
        Self {
            sequence: record.sequence,
            client: record.client(),
            address: record.address.map(|address| address.to_string()),
            action: record.action,
            occurred_at: written(record.occurred_at),
            recorded_at: written(record.recorded_at),
            actor: record.actor,
            correlation_id: record.correlation_id.to_string(),
            details: record.details,
            previous_hash: hexadecimal(&record.previous_hash),
            hash: hexadecimal(&record.hash),
        }
    }
}

#[derive(Debug, Serialize)]
struct PageBody {
    items: Vec<AuditRecordBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

impl From<Page<AuditRecord>> for PageBody {
    fn from(page: Page<AuditRecord>) -> Self {
        Self {
            items: page.items.into_iter().map(AuditRecordBody::from).collect(),
            next_cursor: page.next_cursor.map(|cursor| cursor.as_str().to_owned()),
        }
    }
}

/// The pairs of a query, decoded.
fn pairs(query: Option<&str>) -> Vec<(String, String)> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

async fn search(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    super::respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/audit-records").await?;
            let pairs = pairs(query.as_deref());
            let query = AuditQuery::read(
                pairs
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str())),
            )
            .map_err(failed)?;
            let page = state.audit.search(&tenant, &query).await.map_err(failed)?;
            Ok(Json(PageBody::from(page)).into_response())
        }
        .await,
    )
}

/// The `from` and `to` of an export, the only parameters it takes.
fn run_asked(query: Option<&str>) -> Result<(Option<u64>, Option<u64>), Box<Response>> {
    let invalid = || {
        problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.query_invalid",
            "an export takes only from and to, each a whole number",
        )
    };
    let (mut from, mut to) = (None, None);
    for (name, value) in pairs(query) {
        let number: u64 = value.parse().map_err(|_| invalid())?;
        let slot = match name.as_str() {
            "from" => &mut from,
            "to" => &mut to,
            _ => return Err(invalid()),
        };
        if slot.replace(number).is_some() {
            return Err(invalid());
        }
    }
    Ok((from, to))
}

async fn export(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    super::respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "GET", "/audit-records/export").await?;
            let (from, to) = run_asked(query.as_deref())?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let slug = found.snapshot().slug.as_str().to_owned();
            let export = state
                .audit
                .export(&tenant, &slug, from, to, caller)
                .await
                .map_err(failed)?;
            let first = export.start.after.sequence + 1;
            let name = format!(
                "attachment; filename=\"audit-{slug}-{first}-{}.ndjson\"",
                export.last.sequence
            );
            let mut response = export.to_ndjson().into_response();
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-ndjson"),
            );
            if let Ok(value) = HeaderValue::from_str(&name) {
                headers.insert(header::CONTENT_DISPOSITION, value);
            }
            Ok(response)
        }
        .await,
    )
}

#[derive(Debug, Serialize)]
struct HeadBody {
    sequence: u64,
    hash: String,
}

impl From<ChainHead> for HeadBody {
    fn from(head: ChainHead) -> Self {
        Self {
            sequence: head.sequence,
            hash: hexadecimal(&head.hash),
        }
    }
}

#[derive(Debug, Serialize)]
struct AnchorBody {
    sequence: u64,
    hash: String,
    removed: u64,
    cut_at: String,
}

#[derive(Debug, Serialize)]
struct ChainBody {
    head: HeadBody,
    anchor: Option<AnchorBody>,
}

async fn chain(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    super::respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/audit-chain").await?;
            let (head, anchor) = state.audit.chain(&tenant).await.map_err(failed)?;
            Ok(Json(ChainBody {
                head: head.into(),
                anchor: anchor.map(|anchor| AnchorBody {
                    sequence: anchor.through.sequence,
                    hash: hexadecimal(&anchor.through.hash),
                    removed: anchor.removed,
                    cut_at: written(anchor.cut_at),
                }),
            })
            .into_response())
        }
        .await,
    )
}
