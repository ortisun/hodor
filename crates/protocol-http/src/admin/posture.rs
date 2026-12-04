//! The findings of a tenant's security posture, computed when they are
//! read.
//!
//! Specified in `docs/api/admin-api.md`, "The security posture". Three
//! checks so far: a client marked for access tokens through the browser
//! (Decision 0083), an administrator without a security key or a passkey
//! (Decision 0115), and a break-glass account used since it was marked
//! (Decision 0117).

use super::break_glass::name_of;
use super::{Shared, authorize, failed, respond, written};
use axum::Router;
use axum::extract::State;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json};
use hodor_authorization::api::RoleHolder;
use hodor_identity::api::{BreakGlassAccount, IdentifierKind};
use hodor_kernel::{DomainError, ErrorKind, TenantContext};
use hodor_oauth::api::Client;
use serde::Serialize;
use serde_json::{Value, json};

/// The check of a marked client.
const MARKED_CLIENT_CHECK: &str = "client_marked_for_browser_access_tokens";

/// The check of an administrator without a security key or a passkey.
const ADMINISTRATOR_CHECK: &str = "administrator_without_phishing_resistant_factor";

/// The check of a break-glass account used since it was marked.
const BREAK_GLASS_CHECK: &str = "break_glass_account_used";

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/posture/findings", get(list_findings))
}

#[derive(Debug, Serialize)]
struct FindingBody {
    check: &'static str,
    severity: &'static str,
    summary: &'static str,
    object: Value,
    detail: Value,
    set_by: Value,
    since: String,
}

#[derive(Debug, Serialize)]
struct Findings {
    items: Vec<FindingBody>,
}

/// The finding of a client marked for access tokens through the browser,
/// if it is.
fn marked_client(client: &Client) -> Option<FindingBody> {
    let mark = client.browser_access_tokens()?;
    Some(FindingBody {
        check: MARKED_CLIENT_CHECK,
        severity: "medium",
        summary: "The client may receive access tokens through the browser, where they can \
                  leak through its history, its logs and the other scripts of its page",
        object: json!({
            "type": "client",
            "id": client.id().to_string(),
            "application_id": client.application_id().to_string(),
            "name": client.snapshot().settings.name,
        }),
        detail: json!({ "scopes": mark.scopes }),
        set_by: json!(mark.marked_by),
        since: written(mark.marked_at),
    })
}

/// The finding of a person who holds a role, may sign in and has no
/// security key or passkey, if that is who `holder` is.
async fn administrator_without_a_key(
    state: &Shared,
    tenant: &TenantContext,
    holder: &RoleHolder,
) -> Result<Option<FindingBody>, DomainError> {
    let user = match state.identity.get(tenant, holder.user_id).await {
        Ok(user) => user,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !user.may_sign_in() {
        return Ok(None);
    }
    if !state
        .factors
        .factors(tenant, user.id())
        .await?
        .keys
        .is_empty()
    {
        return Ok(None);
    }
    let name = user
        .primary_identifier(IdentifierKind::Email)
        .or_else(|| user.primary_identifier(IdentifierKind::Username))
        .map(|identifier| identifier.value.display().to_owned());
    Ok(Some(FindingBody {
        check: ADMINISTRATOR_CHECK,
        severity: "high",
        summary: "The administrator signs in without a security key or a passkey, so a \
                  phishing page that relays their password and code can administer the tenant",
        object: json!({
            "type": "user",
            "id": user.id().to_string(),
            "name": name,
        }),
        detail: json!({
            "roles": holder.roles.iter().map(|role| role.as_str()).collect::<Vec<_>>(),
        }),
        set_by: Value::Null,
        since: written(holder.since),
    }))
}

/// The findings of the break-glass accounts used since they were marked,
/// the one used first first.
async fn break_glass_used(
    state: &Shared,
    tenant: &TenantContext,
) -> Result<Vec<FindingBody>, DomainError> {
    let mut used: Vec<BreakGlassAccount> = state
        .break_glass
        .list(tenant)
        .await?
        .into_iter()
        .filter(BreakGlassAccount::was_used)
        .collect();
    used.sort_by_key(|account| (account.snapshot().first_used_at, account.user_id()));
    let mut findings = Vec::with_capacity(used.len());
    for account in &used {
        let mark = account.snapshot();
        let name = match state.identity.get(tenant, mark.user_id).await {
            Ok(user) => name_of(&user),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        findings.push(FindingBody {
            check: BREAK_GLASS_CHECK,
            severity: "high",
            summary: "A break-glass account was used since it was marked: change its credentials, \
                      seal them again and mark it again once the use is explained",
            object: json!({
                "type": "user",
                "id": mark.user_id.to_string(),
                "name": name,
            }),
            detail: json!({
                "uses": mark.uses,
                "last_used_at": mark.last_used_at.map(written),
            }),
            set_by: json!(mark.marked_by),
            since: mark.first_used_at.map(written).unwrap_or_default(),
        });
    }
    Ok(findings)
}

async fn list_findings(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture/findings").await?;
            let clients = state
                .applications
                .marked_clients(&tenant)
                .await
                .map_err(failed)?;
            let mut items: Vec<FindingBody> = clients.iter().filter_map(marked_client).collect();
            let holders = state.authorization.holders(&tenant).await.map_err(failed)?;
            for holder in &holders {
                if let Some(finding) = administrator_without_a_key(&state, &tenant, holder)
                    .await
                    .map_err(failed)?
                {
                    items.push(finding);
                }
            }
            items.extend(break_glass_used(&state, &tenant).await.map_err(failed)?);
            Ok(Json(Findings { items }).into_response())
        }
        .await,
    )
}
