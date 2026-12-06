//! The tenant's security posture: its findings, computed when they are
//! read, their score and its trend, the acceptances of findings as known
//! risks, the live signals of the last 24 hours and the latest
//! administrative changes.
//!
//! Specified in `docs/api/admin-api.md`, "The security posture", and
//! Decision 0116. The checks read what the contexts hold through their
//! services; the score's arithmetic, the acceptances and the score of each
//! day are the tenant context's.

use super::audit::AuditRecordBody;
use super::break_glass::name_of;
use super::{AdminState, Shared, authorize, body, failed, parameter, respond, written};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json};
use hodor_audit::api::{ActionFilter, AuditQuery, Signal, hour_of};
use hodor_authorization::api::RoleHolder;
use hodor_identity::api::User;
use hodor_kernel::{Actor, DomainError, ErrorKind, TenantContext, Timestamp, UserId};
use hodor_keys::api::{KeyState, KeyUse};
use hodor_oauth::api::{Client, ClientType, GrantType};
use hodor_tenant::api::{
    AcceptFinding, CheckOutcome, PostureAcceptance, PostureAcceptanceId, PostureCheck, PostureDay,
    PostureSummary, TenantSettings,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use time::Duration;

/// How long a role may go unused before the posture reports it.
const UNUSED_FOR: Duration = Duration::days(30);

/// How long a key version may stay past its date before the posture
/// reports that rotation is not running.
const KEY_GRACE: Duration = Duration::days(1);

/// The longest refresh token family a client may keep without the
/// posture reporting it: three times the default of 30 days.
const LONGEST_REFRESH_TOKEN: Duration = Duration::days(90);

/// How soon before its last secret expires a client is reported.
const SECRET_NOTICE: Duration = Duration::days(14);

/// How many administrative changes the posture shows.
const RECENT_CHANGES: u32 = 20;

/// How many whole hours of signals the posture counts before the current
/// one.
const SIGNAL_HOURS: i64 = 24;

/// The action an administrator session starts with.
const ADMINISTRATOR_SESSION_STARTED: &str = "session.administrator_session_started";

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/posture", get(read_posture))
        .route("/posture/findings", get(list_findings))
        .route("/posture/signals", get(read_signals))
        .route("/posture/changes", get(list_changes))
        .route(
            "/posture/acceptances",
            get(list_acceptances).post(accept_finding),
        )
        .route(
            "/posture/acceptances/{acceptance}",
            delete(withdraw_acceptance),
        )
}

/// A finding before its acceptance is known.
#[derive(Debug)]
struct Found {
    check: PostureCheck,
    summary: &'static str,
    object_id: String,
    object: Value,
    detail: Value,
    set_by: Value,
    since: Option<Timestamp>,
}

impl Found {
    fn new(check: PostureCheck, summary: &'static str, object: Value, detail: Value) -> Self {
        let object_id = object["id"].as_str().unwrap_or_default().to_owned();
        Self {
            check,
            summary,
            object_id,
            object,
            detail,
            set_by: Value::Null,
            since: None,
        }
    }

    fn set_by(mut self, actor: Actor) -> Self {
        self.set_by = json!(actor);
        self
    }

    const fn since(mut self, since: Option<Timestamp>) -> Self {
        self.since = since;
        self
    }
}

/// An acceptance in force, as a finding carries it.
#[derive(Debug, Serialize)]
struct AcceptedBody {
    id: PostureAcceptanceId,
    reason: String,
    accepted_by: Actor,
    accepted_at: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct FindingBody {
    check: &'static str,
    severity: &'static str,
    summary: &'static str,
    object: Value,
    detail: Value,
    set_by: Value,
    since: Option<String>,
    accepted: Option<AcceptedBody>,
}

#[derive(Debug, Serialize)]
struct Findings {
    items: Vec<FindingBody>,
}

/// The posture as computed at one moment.
struct Computed {
    at: Timestamp,
    findings: Vec<FindingBody>,
    summary: PostureSummary,
}

/// An acceptance, as the interface writes it.
#[derive(Debug, Serialize)]
struct AcceptanceBody {
    id: PostureAcceptanceId,
    check: &'static str,
    object_id: String,
    reason: String,
    accepted_by: Actor,
    accepted_at: String,
    expires_at: String,
    in_force: bool,
}

impl AcceptanceBody {
    fn of(acceptance: &PostureAcceptance, now: Timestamp) -> Self {
        let state = acceptance.snapshot();
        Self {
            id: state.id,
            check: state.check.name(),
            object_id: state.object_id.clone(),
            reason: state.reason.clone(),
            accepted_by: state.accepted_by,
            accepted_at: written(state.accepted_at),
            expires_at: written(state.expires_at),
            in_force: acceptance.in_force_at(now),
        }
    }
}

#[derive(Debug, Serialize)]
struct Acceptances {
    items: Vec<AcceptanceBody>,
}

/// What an acceptance takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptInput {
    check: String,
    object_id: String,
    reason: String,
    days: u32,
}

fn client_object(client: &Client) -> Value {
    json!({
        "type": "client",
        "id": client.id().to_string(),
        "application_id": client.application_id().to_string(),
        "name": client.snapshot().settings.name,
    })
}

fn user_object(user_id: UserId, name: Option<String>) -> Value {
    json!({ "type": "user", "id": user_id.to_string(), "name": name })
}

/// The person, or `None` when they are gone.
async fn person(
    state: &AdminState,
    tenant: &TenantContext,
    user_id: UserId,
) -> Result<Option<User>, DomainError> {
    match state.identity.get(tenant, user_id).await {
        Ok(user) => Ok(Some(user)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// When a person last used their role: the latest administrator session
/// they started, or the latest administrative change they made.
async fn last_use(
    state: &AdminState,
    tenant: &TenantContext,
    user_id: UserId,
) -> Result<Option<Timestamp>, DomainError> {
    let latest = |query: AuditQuery| async move {
        state
            .audit
            .search(tenant, &query)
            .await
            .map(|page| page.items.first().map(|record| record.occurred_at))
    };
    let session = latest(AuditQuery {
        actor: Some(Actor::User(user_id)),
        action: Some(ActionFilter::Exact(
            ADMINISTRATOR_SESSION_STARTED.to_owned(),
        )),
        newest_first: true,
        limit: 1,
        ..AuditQuery::default()
    })
    .await?;
    let change = latest(AuditQuery {
        actor: Some(Actor::User(user_id)),
        administrative: true,
        newest_first: true,
        limit: 1,
        ..AuditQuery::default()
    })
    .await?;
    Ok(session.max(change))
}

/// The findings about the people who hold a role: those without a
/// security key or a passkey, and those who have not used their role.
async fn administrators(
    state: &AdminState,
    tenant: &TenantContext,
    break_glass: &BTreeSet<UserId>,
    now: Timestamp,
) -> Result<Vec<Found>, DomainError> {
    let holders: Vec<RoleHolder> = state.authorization.holders(tenant).await?;
    let mut found = Vec::new();
    for holder in &holders {
        let Some(user) = person(state, tenant, holder.user_id).await? else {
            continue;
        };
        if !user.may_sign_in() {
            continue;
        }
        let roles: Vec<&str> = holder.roles.iter().map(|role| role.as_str()).collect();
        let object = user_object(user.id(), name_of(&user));
        if state
            .factors
            .factors(tenant, user.id())
            .await?
            .keys
            .is_empty()
        {
            found.push(
                Found::new(
                    PostureCheck::AdministratorWithoutPhishingResistantFactor,
                    "The administrator signs in without a security key or a passkey, so a \
                     phishing page that relays their password and code can administer the tenant",
                    object.clone(),
                    json!({ "roles": roles }),
                )
                .since(Some(holder.since)),
            );
        }
        if break_glass.contains(&user.id()) || now - holder.since <= UNUSED_FOR {
            continue;
        }
        let used = last_use(state, tenant, user.id()).await?;
        if used.is_some_and(|used| now - used <= UNUSED_FOR) {
            continue;
        }
        let started = used.map_or(holder.since, |used| used.max(holder.since));
        found.push(
            Found::new(
                PostureCheck::AdministratorRoleUnused,
                "The person holds a role they have not used in 30 days: a role nobody uses is \
                 one more way into the tenant that nobody watches",
                object,
                json!({ "roles": roles, "last_used_at": used.map(written) }),
            )
            .since(Some(started + UNUSED_FOR)),
        );
    }
    Ok(found)
}

/// The findings about the break-glass accounts: those used since they
/// were marked, and the tenant when it marks fewer than two.
async fn break_glass(
    state: &AdminState,
    tenant: &TenantContext,
    slug: &str,
) -> Result<(Vec<Found>, BTreeSet<UserId>), DomainError> {
    let accounts = state.break_glass.list(tenant).await?;
    let mut found = Vec::new();
    for account in accounts.iter().filter(|account| account.was_used()) {
        let mark = account.snapshot();
        let name = person(state, tenant, mark.user_id)
            .await?
            .as_ref()
            .and_then(name_of);
        found.push(
            Found::new(
                PostureCheck::BreakGlassAccountUsed,
                "A break-glass account was used since it was marked: change its credentials, \
                 seal them again and mark it again once the use is explained",
                user_object(mark.user_id, name),
                json!({
                    "uses": mark.uses,
                    "last_used_at": mark.last_used_at.map(written),
                }),
            )
            .set_by(mark.marked_by)
            .since(mark.first_used_at),
        );
    }
    if accounts.len() < 2 {
        found.push(Found::new(
            PostureCheck::FewerThanTwoBreakGlassAccounts,
            "The tenant marks fewer than two break-glass accounts, so losing the identity \
             provider or the administrators' factors can lock everyone out",
            tenant_object(tenant, slug),
            json!({ "accounts": accounts.len() }),
        ));
    }
    let marked = accounts.iter().map(|account| account.user_id()).collect();
    Ok((found, marked))
}

fn tenant_object(tenant: &TenantContext, slug: &str) -> Value {
    json!({ "type": "tenant", "id": tenant.tenant_id().to_string(), "name": slug })
}

/// The findings of the resource servers whose binding fails open.
async fn bindings(state: &AdminState, tenant: &TenantContext) -> Result<Vec<Found>, DomainError> {
    let open: Vec<_> = state
        .evaluation
        .bindings(tenant)
        .await?
        .into_iter()
        .filter(|binding| !binding.settings().fail_open_actions.is_empty())
        .collect();
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let servers = state.applications.resource_servers(tenant).await?;
    Ok(open
        .iter()
        .map(|binding| {
            let namespace = binding.settings().namespace.as_str();
            let id = servers
                .iter()
                .find(|server| server.audience().as_str() == namespace)
                .map_or_else(|| namespace.to_owned(), |server| server.id().to_string());
            let actions: Vec<&str> = binding
                .settings()
                .fail_open_actions
                .iter()
                .map(|action| action.as_str())
                .collect();
            Found::new(
                PostureCheck::BindingFailsOpen,
                "When the engine fails, the resource server's binding allows some actions \
                 instead of refusing them, so an outage of the engine opens them to everyone",
                json!({ "type": "resource_server", "id": id, "name": namespace }),
                json!({ "actions": actions }),
            )
            .since(Some(binding.updated_at()))
        })
        .collect())
}

/// The audit streams whose receiver refused as many attempts in a row as
/// it may (Decision 0121).
async fn audit_streams(
    state: &AdminState,
    tenant: &TenantContext,
) -> Result<Vec<Found>, DomainError> {
    Ok(state
        .audit_streams
        .failing(tenant)
        .await?
        .iter()
        .map(|stream| {
            let stream = stream.snapshot();
            let name = stream
                .description
                .clone()
                .unwrap_or_else(|| stream.format.as_str().to_owned());
            Found::new(
                PostureCheck::AuditStreamFailing,
                "The receiver of an audit stream refuses it, so the security event management \
                 system no longer sees what happens; nothing is lost, and everything held is \
                 sent once it takes the stream again",
                json!({ "type": "audit_stream", "id": stream.id.to_string(), "name": name }),
                json!({
                    "format": stream.format.as_str(),
                    "attempts": stream.attempts,
                    "place": stream.place,
                    "last_error": stream.last_error,
                }),
            )
            .since(stream.failing_since)
        })
        .collect())
}

/// Every client of the tenant, its applications' oldest first.
async fn all_clients(
    state: &AdminState,
    tenant: &TenantContext,
) -> Result<Vec<Client>, DomainError> {
    let mut clients = Vec::new();
    for application in state.applications.applications(tenant).await? {
        match state.applications.clients(tenant, application.id()).await {
            Ok(theirs) => clients.extend(theirs),
            // Removed meanwhile.
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(clients)
}

/// The findings of the clients: marked for access tokens through the
/// browser, with a weakened setting, and with a last secret about to
/// expire.
fn clients(clients: &[Client], now: Timestamp) -> Vec<Found> {
    let mut found = Vec::new();
    for client in clients {
        let state = client.snapshot();
        if let Some(mark) = client.browser_access_tokens() {
            found.push(
                Found::new(
                    PostureCheck::ClientMarkedForBrowserAccessTokens,
                    "The client may receive access tokens through the browser, where they can \
                     leak through its history, its logs and the other scripts of its page",
                    client_object(client),
                    json!({ "scopes": mark.scopes }),
                )
                .set_by(mark.marked_by)
                .since(Some(mark.marked_at)),
            );
        }
        let grants = &state.settings.grant_types;
        let mut weakened = Vec::new();
        if state.client_type == ClientType::Confidential
            && grants.contains(&GrantType::AuthorizationCode)
            && !state.settings.require_pkce
        {
            weakened.push("require_pkce_off");
        }
        if grants.contains(&GrantType::RefreshToken)
            && state.settings.token_policy.refresh_token > LONGEST_REFRESH_TOKEN
        {
            weakened.push("refresh_token_lifetime");
        }
        if !weakened.is_empty() {
            found.push(Found::new(
                PostureCheck::ClientWeakenedSetting,
                "The client is set looser than it needs to be: a stolen code can be redeemed \
                 without its verifier, or a stolen refresh token works for months",
                client_object(client),
                json!({ "settings": weakened }),
            ));
        }
        let last = state
            .secrets
            .iter()
            .filter(|secret| secret.expires_at > now)
            .max_by_key(|secret| secret.expires_at);
        if let Some(secret) = last.filter(|secret| secret.expires_at - now <= SECRET_NOTICE) {
            found.push(
                Found::new(
                    PostureCheck::ClientSecretExpiring,
                    "The client's last secret expires within 14 days: the application stops \
                     signing in unless it is given a new one",
                    client_object(client),
                    json!({
                        "secret_id": secret.id.to_string(),
                        "expires_at": written(secret.expires_at),
                    }),
                )
                .since(Some(secret.expires_at - SECRET_NOTICE)),
            );
        }
    }
    found
}

/// The findings of the signing key set: a version past its rotation, and
/// a replaced one still published past its overlap.
async fn keys(
    state: &AdminState,
    tenant: &TenantContext,
    now: Timestamp,
) -> Result<Vec<Found>, DomainError> {
    let Some(keys) = &state.keys else {
        return Ok(Vec::new());
    };
    let set = keys.key_set(tenant, KeyUse::Signing).await?;
    let mut found = Vec::new();
    for version in set.versions() {
        let key = version.snapshot();
        let object = json!({
            "type": "key",
            "id": version.id().to_string(),
            "name": version.algorithm().as_str(),
        });
        match version.state() {
            KeyState::Active => {
                let Some(activated_at) = key.activated_at else {
                    continue;
                };
                let due = activated_at + state.key_rotation.period();
                if now - due > KEY_GRACE {
                    found.push(
                        Found::new(
                            PostureCheck::SigningKeyPastRotation,
                            "The signing key is more than a day past its rotation date: \
                             rotation is not running, and the key signs longer than planned",
                            object,
                            json!({
                                "key_set": "sig",
                                "activated_at": written(activated_at),
                                "rotation_due_at": written(due),
                            }),
                        )
                        .since(Some(due + KEY_GRACE)),
                    );
                }
            }
            KeyState::Retiring => {
                let Some(retire_after) = key.retire_after else {
                    continue;
                };
                if now - retire_after > KEY_GRACE {
                    found.push(
                        Found::new(
                            PostureCheck::RetiredSigningKeyStillPublished,
                            "A replaced signing key is still published more than a day after \
                             its overlap: rotation is not running, and tokens it signed are \
                             still accepted",
                            object,
                            json!({
                                "key_set": "sig",
                                "retire_after": written(retire_after),
                            }),
                        )
                        .since(Some(retire_after + KEY_GRACE)),
                    );
                }
            }
            _ => {}
        }
    }
    Ok(found)
}

/// The findings of the identity providers that take every address they
/// give as vouched for.
async fn providers(state: &AdminState, tenant: &TenantContext) -> Result<Vec<Found>, DomainError> {
    let Some(federation) = &state.federation else {
        return Ok(Vec::new());
    };
    Ok(federation
        .providers(tenant)
        .await?
        .iter()
        .filter(|provider| provider.snapshot().settings.trusts_email)
        .map(|provider| {
            Found::new(
                PostureCheck::IdentityProviderTrustsEmail,
                "The identity provider's addresses are taken as verified, so whoever controls \
                 an account there can claim any address it lets them set",
                json!({
                    "type": "identity_provider",
                    "id": provider.id().to_string(),
                    "name": provider.alias().as_str(),
                }),
                json!({ "creates_users": provider.snapshot().settings.creates_users }),
            )
        })
        .collect())
}

/// The findings of the domains whose checks fail, and of those that lost
/// their verification and were neither verified again nor released.
async fn domains(state: &AdminState, tenant: &TenantContext) -> Result<Vec<Found>, DomainError> {
    Ok(state
        .domains
        .list(tenant)
        .await?
        .iter()
        .filter(|domain| domain.needs_attention())
        .map(|domain| {
            let snapshot = domain.snapshot();
            // A failed lookup is the resolver's: the domain keeps its state.
            let reason =
                if snapshot.failing_since.is_none() && snapshot.lookup_failing_since.is_some() {
                    "The lookup of the domain's verification record failed: the domain keeps its \
                 verification, and is tried every hour until the resolver answers"
                } else {
                    "The domain's verification record is no longer found: once its grace ends, \
                 routing on it stops and another tenant can prove it"
                };
            Found::new(
                PostureCheck::DomainVerificationFailing,
                reason,
                json!({
                    "type": "domain",
                    "id": domain.id().to_string(),
                    "name": domain.name().as_str(),
                }),
                json!({
                    "status": domain.status().as_str(),
                    "outcome": snapshot.check_outcome.map(CheckOutcome::as_str),
                    "lost_at": snapshot.lost_at.map(written),
                }),
            )
            .since(snapshot.failing_since.or(snapshot.lookup_failing_since))
        })
        .collect())
}

/// The finding of the version of the sign-in flow in force, when it names
/// a method the tenant turned off: its sign-ins pass such a step over and
/// never offer such an alternative.
async fn flow(state: &AdminState, tenant: &TenantContext) -> Result<Vec<Found>, DomainError> {
    let Some(flows) = &state.flows else {
        return Ok(Vec::new());
    };
    Ok(flows
        .turned_off_in_force(tenant)
        .await?
        .map(|(number, methods)| {
            Found::new(
                PostureCheck::FlowMethodTurnedOff,
                "The sign-in flow in force names a method the tenant turned off: its steps are \
                 passed over and its alternatives are not offered, so people who rely on it \
                 sign in otherwise or not at all",
                json!({
                    "type": "flow_version",
                    "id": number.to_string(),
                    "name": format!("version {number}"),
                }),
                json!({ "methods": methods }),
            )
        })
        .into_iter()
        .collect())
}

/// The findings of the tenant's settings: the policies of passwords and
/// sessions below a new tenant's, and registration without PKCE.
async fn settings(
    state: &AdminState,
    tenant: &TenantContext,
    slug: &str,
    settings: &TenantSettings,
) -> Result<Vec<Found>, DomainError> {
    let baseline = TenantSettings::default();
    let mut found = Vec::new();
    let registration = state.client_registration.settings(tenant).await?.settings;
    if registration.enabled && registration.policy.confidential_clients_without_pkce {
        found.push(Found::new(
            PostureCheck::RegistrationWithoutPkce,
            "Clients that register themselves may be confidential and go without PKCE, so a \
             stolen code can be redeemed without its verifier",
            tenant_object(tenant, slug),
            json!({}),
        ));
    }
    let mut password = Vec::new();
    if settings.password.min_length < baseline.password.min_length {
        password.push("min_length");
    }
    if baseline.password.reject_breached && !settings.password.reject_breached {
        password.push("reject_breached");
    }
    if !password.is_empty() {
        found.push(Found::new(
            PostureCheck::PasswordPolicyBelowBaseline,
            "The tenant accepts passwords that are short or found in breach lists, which \
             guessing and credential stuffing break first",
            tenant_object(tenant, slug),
            json!({ "settings": password }),
        ));
    }
    let mut session = Vec::new();
    if settings.session.idle_timeout_seconds > baseline.session.idle_timeout_seconds {
        session.push("idle_timeout");
    }
    if settings.session.absolute_timeout_seconds > baseline.session.absolute_timeout_seconds {
        session.push("absolute_timeout");
    }
    if !session.is_empty() {
        found.push(Found::new(
            PostureCheck::SessionLifetimeAboveBaseline,
            "Sessions stay open longer than a new tenant's, so a forgotten or stolen session \
             works longer",
            tenant_object(tenant, slug),
            json!({ "settings": session }),
        ));
    }
    Ok(found)
}

/// Every finding of the tenant now, by severity, then in the order of the
/// checks, then the oldest first.
async fn gather(
    state: &AdminState,
    tenant: &TenantContext,
    now: Timestamp,
) -> Result<Vec<Found>, DomainError> {
    let record = state.tenants.get(tenant).await?;
    let snapshot = record.snapshot();
    let slug = snapshot.slug.as_str();
    let (mut found, marked) = break_glass(state, tenant, slug).await?;
    found.extend(administrators(state, tenant, &marked, now).await?);
    found.extend(bindings(state, tenant).await?);
    found.extend(audit_streams(state, tenant).await?);
    found.extend(clients(&all_clients(state, tenant).await?, now));
    found.extend(keys(state, tenant, now).await?);
    found.extend(providers(state, tenant).await?);
    found.extend(domains(state, tenant).await?);
    found.extend(flow(state, tenant).await?);
    found.extend(settings(state, tenant, slug, &snapshot.settings).await?);
    found.sort_by_key(|finding| {
        let order = PostureCheck::ALL
            .iter()
            .position(|check| *check == finding.check);
        (finding.check.severity(), order, finding.since)
    });
    Ok(found)
}

/// The posture of the tenant now, each finding with its acceptance in
/// force.
async fn compute(state: &AdminState, tenant: &TenantContext) -> Result<Computed, DomainError> {
    let at = state.posture.now();
    let found = gather(state, tenant, at).await?;
    let acceptances: Vec<PostureAcceptance> = state
        .posture
        .acceptances(tenant)
        .await?
        .into_iter()
        .filter(|acceptance| acceptance.in_force_at(at))
        .collect();
    let mut counted = Vec::with_capacity(found.len());
    let mut findings = Vec::with_capacity(found.len());
    for finding in found {
        let accepted = acceptances
            .iter()
            .find(|acceptance| acceptance.names(finding.check, &finding.object_id))
            .map(|acceptance| {
                let state = acceptance.snapshot();
                AcceptedBody {
                    id: state.id,
                    reason: state.reason.clone(),
                    accepted_by: state.accepted_by,
                    accepted_at: written(state.accepted_at),
                    expires_at: written(state.expires_at),
                }
            });
        counted.push((finding.check, accepted.is_some()));
        findings.push(FindingBody {
            check: finding.check.name(),
            severity: finding.check.severity().as_str(),
            summary: finding.summary,
            object: finding.object,
            detail: finding.detail,
            set_by: finding.set_by,
            since: finding.since.map(written),
            accepted,
        });
    }
    let summary = PostureSummary::of(counted);
    Ok(Computed {
        at,
        findings,
        summary,
    })
}

/// Computes the tenant's posture and keeps it as the score of the day:
/// what the server does once an hour for each active tenant that has none
/// for the day yet. See Decision 0116, "The trend".
///
/// # Errors
///
/// Returns an error if a context's storage fails.
pub async fn record_posture(
    state: &AdminState,
    tenant: &TenantContext,
) -> Result<PostureDay, DomainError> {
    let computed = compute(state, tenant).await?;
    state
        .posture
        .keep_day(tenant, &computed.summary, computed.at)
        .await
}

#[derive(Debug, Serialize)]
struct Counts {
    high: u32,
    medium: u32,
    low: u32,
    accepted: u32,
}

#[derive(Debug, Serialize)]
struct CheckBody {
    check: &'static str,
    severity: &'static str,
    findings: u32,
    accepted: u32,
}

#[derive(Debug, Serialize)]
struct TrendDay {
    day: String,
    score: u8,
}

#[derive(Debug, Serialize)]
struct PostureBody {
    score: u8,
    computed_at: String,
    findings: Counts,
    checks: Vec<CheckBody>,
    trend: Vec<TrendDay>,
}

async fn read_posture(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture").await?;
            let computed = compute(&state, &tenant).await.map_err(failed)?;
            let today = state
                .posture
                .keep_day(&tenant, &computed.summary, computed.at)
                .await
                .map_err(failed)?;
            let mut trend: Vec<TrendDay> = state
                .posture
                .trend(&tenant, today.day)
                .await
                .map_err(failed)?
                .into_iter()
                .map(|day| TrendDay {
                    day: day.day.to_string(),
                    score: day.score,
                })
                .collect();
            trend.push(TrendDay {
                day: today.day.to_string(),
                score: today.score,
            });
            let summary = &computed.summary;
            Ok(Json(PostureBody {
                score: summary.score,
                computed_at: written(computed.at),
                findings: Counts {
                    high: summary.high,
                    medium: summary.medium,
                    low: summary.low,
                    accepted: summary.accepted,
                },
                checks: summary
                    .checks
                    .iter()
                    .map(|count| CheckBody {
                        check: count.check.name(),
                        severity: count.check.severity().as_str(),
                        findings: count.findings,
                        accepted: count.accepted,
                    })
                    .collect(),
                trend,
            })
            .into_response())
        }
        .await,
    )
}

async fn list_findings(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture/findings").await?;
            let computed = compute(&state, &tenant).await.map_err(failed)?;
            Ok(Json(Findings {
                items: computed.findings,
            })
            .into_response())
        }
        .await,
    )
}

#[derive(Debug, Serialize)]
struct SignalBody {
    signal: &'static str,
    total: u64,
    hours: Vec<u64>,
}

#[derive(Debug, Serialize)]
struct SignalsBody {
    from: String,
    until: String,
    signals: Vec<SignalBody>,
}

/// The name of the signal the record of decisions counts.
const AUTHORIZATION_DENIALS: &str = "authorization_denials";

fn tally(
    name: &'static str,
    from: Timestamp,
    counts: impl Iterator<Item = (Timestamp, u64)>,
) -> SignalBody {
    let slots = usize::try_from(SIGNAL_HOURS + 1).unwrap_or(25);
    let mut hours = vec![0_u64; slots];
    for (hour, count) in counts {
        let index = usize::try_from((hour - from).whole_hours()).unwrap_or(usize::MAX);
        if let Some(slot) = hours.get_mut(index) {
            *slot += count;
        }
    }
    SignalBody {
        signal: name,
        total: hours.iter().sum(),
        hours,
    }
}

async fn read_signals(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture/signals").await?;
            let until = state.posture.now();
            let from = hour_of(until) - Duration::hours(SIGNAL_HOURS);
            // The current hour is counted whole: what happened in it so far,
            // the moment of the request included.
            let end = hour_of(until) + Duration::hours(1);
            let counted = state
                .audit
                .count_signals(&tenant, from, end)
                .await
                .map_err(failed)?;
            let mut signals: Vec<SignalBody> = Signal::ALL
                .into_iter()
                .map(|signal| {
                    tally(
                        signal.name(),
                        from,
                        counted
                            .iter()
                            .filter(|count| count.signal == signal)
                            .map(|count| (count.hour, count.count)),
                    )
                })
                .collect();
            let denials = state
                .decisions
                .count_denials(&tenant, from, end)
                .await
                .map_err(failed)?;
            signals.push(tally(AUTHORIZATION_DENIALS, from, denials.into_iter()));
            Ok(Json(SignalsBody {
                from: written(from),
                until: written(until),
                signals,
            })
            .into_response())
        }
        .await,
    )
}

#[derive(Debug, Serialize)]
struct Changes {
    items: Vec<AuditRecordBody>,
}

async fn list_changes(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture/changes").await?;
            let page = state
                .audit
                .search(
                    &tenant,
                    &AuditQuery {
                        administrative: true,
                        newest_first: true,
                        limit: RECENT_CHANGES,
                        ..AuditQuery::default()
                    },
                )
                .await
                .map_err(failed)?;
            Ok(Json(Changes {
                items: page.items.into_iter().map(AuditRecordBody::from).collect(),
            })
            .into_response())
        }
        .await,
    )
}

async fn list_acceptances(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/posture/acceptances").await?;
            let now = state.posture.now();
            let items = state
                .posture
                .acceptances(&tenant)
                .await
                .map_err(failed)?
                .iter()
                .map(|acceptance| AcceptanceBody::of(acceptance, now))
                .collect();
            Ok(Json(Acceptances { items }).into_response())
        }
        .await,
    )
}

fn finding_not_found() -> DomainError {
    DomainError::not_found(
        "tenant.posture_finding_not_found",
        "the posture has no such finding now",
    )
}

async fn accept_finding(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "POST", "/posture/acceptances").await?;
            let input: AcceptInput = body(&bytes)?;
            let now = state.posture.now();
            let check =
                PostureCheck::from_name(&input.check).ok_or_else(|| failed(finding_not_found()))?;
            let found = gather(&state, &tenant, now).await.map_err(failed)?;
            if !found
                .iter()
                .any(|finding| finding.check == check && finding.object_id == input.object_id)
            {
                return Err(failed(finding_not_found()));
            }
            let acceptance = state
                .posture
                .accept(
                    &tenant,
                    AcceptFinding {
                        check: input.check,
                        object_id: input.object_id,
                        reason: input.reason,
                        days: input.days,
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            let body = AcceptanceBody::of(&acceptance, state.posture.now());
            Ok((StatusCode::CREATED, Json(body)).into_response())
        }
        .await,
    )
}

async fn withdraw_acceptance(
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
                "/posture/acceptances/{acceptance_id}",
            )
            .await?;
            let id: PostureAcceptanceId = parameter(&parameters, "acceptance")
                .ok_or_else(|| failed(hodor_tenant::api::posture_acceptance_not_found()))?;
            state
                .posture
                .withdraw(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
