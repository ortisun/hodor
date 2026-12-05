//! The routing rules of a tenant, as the administration and console
//! interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Routing rules", and Decision
//! 0125.

use super::{Shared, authorize, body, failed, parameter, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_federation::api::{
    NamedRoutingRule, RoutingRuleId, RoutingRuleInput, routing_rule_not_found,
};
use hodor_kernel::TenantContext;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/routing-rules", get(list).post(create))
        .route(
            "/routing-rules/{rule}",
            get(read).put(replace).delete(remove),
        )
}

#[derive(Serialize)]
struct RuleBody {
    id: RoutingRuleId,
    name: String,
    priority: u16,
    application_id: Option<Uuid>,
    domains: Vec<String>,
    networks: Vec<String>,
    providers: Vec<String>,
    own_ways: bool,
    created_at: String,
    updated_at: String,
}

impl From<&NamedRoutingRule> for RuleBody {
    fn from(named: &NamedRoutingRule) -> Self {
        let state = named.rule.snapshot();
        Self {
            id: state.id,
            name: state.parts.name.clone(),
            priority: state.parts.priority,
            application_id: state.parts.application_id,
            domains: state
                .parts
                .domains
                .iter()
                .map(|domain| domain.as_str().to_owned())
                .collect(),
            networks: state
                .parts
                .networks
                .iter()
                .map(ToString::to_string)
                .collect(),
            providers: named.providers.clone(),
            own_ways: state.parts.own_ways,
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Serialize)]
struct Items {
    items: Vec<RuleBody>,
}

/// What `POST` and `PUT` take; what is left out is `100`, `null`, `[]`
/// and `false`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GivenBody {
    name: String,
    #[serde(default)]
    priority: Option<i64>,
    #[serde(default)]
    application_id: Option<Uuid>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    networks: Vec<String>,
    #[serde(default)]
    providers: Vec<String>,
    #[serde(default)]
    own_ways: bool,
}

impl From<GivenBody> for RoutingRuleInput {
    fn from(given: GivenBody) -> Self {
        Self {
            name: given.name,
            priority: given.priority,
            application_id: given.application_id,
            domains: given.domains,
            networks: given.networks,
            providers: given.providers,
            own_ways: given.own_ways,
        }
    }
}

fn rule_of(parameters: &RawPathParams) -> Result<RoutingRuleId, Box<Response>> {
    parameter(parameters, "rule").ok_or_else(|| failed(routing_rule_not_found()))
}

async fn list(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/routing-rules").await?;
            let rules = state.routing.list(&tenant).await.map_err(failed)?;
            let items = rules.iter().map(RuleBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn create(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/routing-rules").await?;
            let given: GivenBody = body(&bytes)?;
            let created = state
                .routing
                .create(&tenant, &given.into(), caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(RuleBody::from(&created))).into_response())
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
            authorize(&state, &tenant, &headers, "GET", "/routing-rules/{rule_id}").await?;
            let rule = state
                .routing
                .get(&tenant, rule_of(&parameters)?)
                .await
                .map_err(failed)?;
            Ok(Json(RuleBody::from(&rule)).into_response())
        }
        .await,
    )
}

async fn replace(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "PUT", "/routing-rules/{rule_id}").await?;
            let id = rule_of(&parameters)?;
            let given: GivenBody = body(&bytes)?;
            let replaced = state
                .routing
                .replace(&tenant, id, &given.into(), caller)
                .await
                .map_err(failed)?;
            Ok(Json(RuleBody::from(&replaced)).into_response())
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
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "DELETE",
                "/routing-rules/{rule_id}",
            )
            .await?;
            state
                .routing
                .remove(&tenant, rule_of(&parameters)?, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
