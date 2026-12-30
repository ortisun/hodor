//! The issuers of assertions a tenant trusts for the JWT bearer grant, as
//! the administration interface manages them.
//!
//! Specified in `docs/api/admin-api.md`, "Issuers of assertions". The
//! rules are the OAuth context's; these handlers translate them.

use super::{Shared, authorize, body, failed, parameter, respond, written};
use crate::tenant::TenantSlug;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_kernel::TenantContext;
use hodor_oauth::api::{
    AssertionIssuer, AssertionIssuerId, AssertionIssuerSettings, BindingForm, IssuerKeys,
    SubjectRule, SubjectRuleForm, assertion_issuer_not_found,
};
use serde::{Deserialize, Serialize};

const LIST: &str = "/assertion-issuers";
const ONE: &str = "/assertion-issuers/{issuer_id}";

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(LIST, get(list_issuers).post(add_issuer))
        .route(
            "/assertion-issuers/{issuer}",
            get(get_issuer).put(replace_issuer).delete(remove_issuer),
        )
}

fn not_found() -> Box<Response> {
    failed(assertion_issuer_not_found())
}

/// The tenant's own issuer that `issuer` would be: its host's when it is
/// that, the installation's otherwise. Neither is ever named as an issuer
/// of assertions.
async fn tenant_issuer(
    state: &Shared,
    tenant: &TenantContext,
    slug: &str,
    issuer: &str,
) -> Result<String, Box<Response>> {
    let host = state.hosts.get(tenant).await.map_err(failed)?.issuer;
    Ok(host
        .filter(|own| own == issuer)
        .unwrap_or_else(|| format!("{}/tenants/{slug}", state.public_url.trim_end_matches('/'))))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingBody {
    subject: String,
    workload_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleBody {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bindings: Option<Vec<BindingBody>>,
}

impl From<&SubjectRule> for RuleBody {
    fn from(rule: &SubjectRule) -> Self {
        Self {
            kind: rule.as_str().to_owned(),
            identity_provider_id: rule.identity_provider().map(|id| id.to_string()),
            bindings: matches!(rule, SubjectRule::WorkloadBindings(_)).then(|| {
                rule.bindings()
                    .iter()
                    .map(|binding| BindingBody {
                        subject: binding.subject.clone(),
                        workload_id: binding.workload_id.to_string(),
                    })
                    .collect()
            }),
        }
    }
}

#[derive(Debug, Serialize)]
struct IssuerBody {
    id: String,
    issuer: String,
    name: String,
    keys: Vec<serde_json::Value>,
    jwks_uri: Option<String>,
    algorithms: Vec<&'static str>,
    client_ids: Vec<String>,
    scopes: Vec<String>,
    max_lifetime_seconds: i64,
    subject_rule: RuleBody,
    created_at: String,
    updated_at: String,
}

impl From<&AssertionIssuer> for IssuerBody {
    fn from(issuer: &AssertionIssuer) -> Self {
        let state = issuer.snapshot();
        let keys = match &state.keys {
            IssuerKeys::Kept(keys) => keys
                .iter()
                .filter_map(|key| serde_json::from_str(&key.jwk).ok())
                .collect(),
            IssuerKeys::Address(_) => Vec::new(),
        };
        Self {
            id: state.id.to_string(),
            issuer: state.issuer.clone(),
            name: state.name.clone(),
            keys,
            jwks_uri: issuer.jwks_uri().map(str::to_owned),
            algorithms: state
                .algorithms
                .iter()
                .map(|algorithm| algorithm.as_str())
                .collect(),
            client_ids: state.client_ids.iter().map(ToString::to_string).collect(),
            scopes: state.scopes.clone(),
            max_lifetime_seconds: state.max_lifetime_seconds,
            subject_rule: RuleBody::from(&state.subject_rule),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Debug, Serialize)]
struct Items {
    items: Vec<IssuerBody>,
}

/// What `PUT` takes: everything but the issuer.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsBody {
    name: String,
    #[serde(default)]
    keys: Vec<serde_json::Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    algorithms: Option<Vec<String>>,
    client_ids: Vec<String>,
    scopes: Vec<String>,
    #[serde(default)]
    max_lifetime_seconds: Option<i64>,
    subject_rule: RuleBody,
}

/// What `POST` takes: the issuer and its settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewIssuerBody {
    issuer: String,
    name: String,
    #[serde(default)]
    keys: Vec<serde_json::Value>,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    algorithms: Option<Vec<String>>,
    client_ids: Vec<String>,
    scopes: Vec<String>,
    #[serde(default)]
    max_lifetime_seconds: Option<i64>,
    subject_rule: RuleBody,
}

impl From<SettingsBody> for AssertionIssuerSettings {
    fn from(given: SettingsBody) -> Self {
        Self {
            name: given.name,
            keys: given.keys.iter().map(ToString::to_string).collect(),
            jwks_uri: given.jwks_uri,
            algorithms: given.algorithms,
            client_ids: given.client_ids,
            scopes: given.scopes,
            max_lifetime_seconds: given.max_lifetime_seconds,
            subject_rule: SubjectRuleForm {
                kind: given.subject_rule.kind,
                identity_provider_id: given.subject_rule.identity_provider_id,
                bindings: given.subject_rule.bindings.map(|bindings| {
                    bindings
                        .into_iter()
                        .map(|binding| BindingForm {
                            subject: binding.subject,
                            workload_id: binding.workload_id,
                        })
                        .collect()
                }),
            },
        }
    }
}

impl NewIssuerBody {
    fn split(self) -> (String, AssertionIssuerSettings) {
        (
            self.issuer,
            SettingsBody {
                name: self.name,
                keys: self.keys,
                jwks_uri: self.jwks_uri,
                algorithms: self.algorithms,
                client_ids: self.client_ids,
                scopes: self.scopes,
                max_lifetime_seconds: self.max_lifetime_seconds,
                subject_rule: self.subject_rule,
            }
            .into(),
        )
    }
}

async fn list_issuers(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", LIST).await?;
            let issuers = state
                .assertion_issuers
                .issuers(&tenant)
                .await
                .map_err(failed)?;
            let items = issuers.iter().map(IssuerBody::from).collect();
            Ok(Json(Items { items }).into_response())
        }
        .await,
    )
}

async fn add_issuer(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", LIST).await?;
            let given: NewIssuerBody = body(&bytes)?;
            let (issuer, settings) = given.split();
            let own = tenant_issuer(&state, &tenant, &slug, &issuer).await?;
            let added = state
                .assertion_issuers
                .add(&tenant, &own, &issuer, &settings, caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(IssuerBody::from(&added))).into_response())
        }
        .await,
    )
}

async fn get_issuer(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", ONE).await?;
            let id: AssertionIssuerId = parameter(&parameters, "issuer").ok_or_else(not_found)?;
            let issuer = state
                .assertion_issuers
                .issuer(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(IssuerBody::from(&issuer)).into_response())
        }
        .await,
    )
}

async fn replace_issuer(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", ONE).await?;
            let id: AssertionIssuerId = parameter(&parameters, "issuer").ok_or_else(not_found)?;
            let given: SettingsBody = body(&bytes)?;
            let issuer = state
                .assertion_issuers
                .replace(&tenant, id, &given.into(), caller)
                .await
                .map_err(failed)?;
            Ok(Json(IssuerBody::from(&issuer)).into_response())
        }
        .await,
    )
}

async fn remove_issuer(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", ONE).await?;
            let id: AssertionIssuerId = parameter(&parameters, "issuer").ok_or_else(not_found)?;
            state
                .assertion_issuers
                .remove(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
