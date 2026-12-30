//! A person's life, name, address and password, and the tenant's policies
//! for people, as the administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "A user's life", "Changing a
//! person", "Changing a person's email address", "Giving a temporary
//! password" and "The tenant's policies for people" (Decision 0111). The
//! rules are the identity, authentication and tenant contexts'; these
//! handlers translate them.

use super::{
    Shared, UserBody, authorize, body, failed, parameter, problem, respond, user_not_found, written,
};
use crate::personal_data::attachment;
use crate::tenant::TenantSlug;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json};
use hodor_identity::api::PersonChanges;
use hodor_kernel::{Caller, Secret, TenantContext, UserId};
use hodor_tenant::api::{RegistrationPolicy, SecondFactorPolicy, TenantSettings};
use serde::{Deserialize, Serialize};

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/users/{user}/password", put(give_temporary_password))
        .route(
            "/password-policy",
            get(read_password_policy).put(set_password_policy),
        )
        .route(
            "/session-limit",
            get(read_session_limit).put(set_session_limit),
        )
        .route(
            "/session-policy",
            get(read_session_policy).put(set_session_policy),
        )
        .route(
            "/second-factor-policy",
            get(read_second_factor_policy).put(set_second_factor_policy),
        )
        .route(
            "/registration-policy",
            get(read_registration_policy).put(set_registration_policy),
        )
        .route(
            "/administrator-sessions",
            get(read_administrator_sessions).put(set_administrator_sessions),
        )
}

/// What `PATCH /users/{user_id}` takes: each member left out stays as it
/// is, and `null` removes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Changes {
    #[serde(default, deserialize_with = "present")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    locale: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    username: Option<Option<String>>,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// `PATCH /users/{user_id}`: changes a person's display name, locale and
/// username.
pub(super) async fn change_user(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PATCH", "/users/{user_id}").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let changes: Changes = body(&bytes)?;
            let user = state
                .identity
                .change_person(
                    &tenant,
                    id,
                    PersonChanges {
                        display_name: changes.display_name,
                        locale: changes.locale,
                        username: changes.username,
                    },
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(Json(UserBody::from(&user)).into_response())
        }
        .await,
    )
}

/// `DELETE /users/{user_id}`: removes a person for good, with every
/// session and grant of theirs.
pub(super) async fn remove_user(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "DELETE", "/users/{user_id}").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            state
                .identity
                .remove_person(&tenant, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// `GET /users/{user_id}/export`: everything Hodor keeps about a person,
/// on their request. See `docs/api/admin-api.md`, "Exporting a person's
/// data".
pub(super) async fn export_user(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "GET", "/users/{user_id}/export").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let bytes = state
                .personal_data
                .export(&tenant, &slug, id, caller)
                .await
                .map_err(failed)?;
            Ok(attachment(bytes, &format!("hodor-{slug}-{id}.json")))
        }
        .await,
    )
}

/// `POST /users/{user_id}:reactivate`, once [`super::user_action`] has
/// read the action.
pub(super) async fn reactivate(
    state: &Shared,
    tenant: &TenantContext,
    id: UserId,
    caller: Caller,
) -> Result<Response, Box<Response>> {
    let user = state
        .identity
        .reactivate_person(tenant, id, caller)
        .await
        .map_err(failed)?;
    Ok(Json(UserBody::from(&user)).into_response())
}

/// What `POST /users/{user_id}:change-email` takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailChange {
    email: String,
}

/// What it answers: where the link went and until when it works.
#[derive(Debug, Serialize)]
struct EmailChangeSent {
    email: String,
    expires_at: String,
}

/// `POST /users/{user_id}:change-email`, once [`super::user_action`] has
/// read the action: sends a link to the new address.
pub(super) async fn change_email(
    state: &Shared,
    tenant: &TenantContext,
    id: UserId,
    bytes: &Bytes,
    caller: Caller,
) -> Result<Response, Box<Response>> {
    let asked: EmailChange = body(bytes)?;
    let expires_at = state
        .accounts
        .request_email_change(tenant, id, &asked.email, caller)
        .await
        .map_err(failed)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(EmailChangeSent {
            email: asked.email.trim().to_owned(),
            expires_at: written(expires_at),
        }),
    )
        .into_response())
}

/// What `PUT /users/{user_id}/password` takes. The password is never
/// answered, logged or recorded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemporaryPassword {
    password: String,
}

impl std::fmt::Debug for TemporaryPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TemporaryPassword").finish_non_exhaustive()
    }
}

/// `PUT /users/{user_id}/password`: gives a person a temporary password.
async fn give_temporary_password(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "PUT",
                "/users/{user_id}/password",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let asked: TemporaryPassword = body(&bytes)?;
            let password = Secret::from(asked.password);
            state
                .accounts
                .give_temporary_password(&tenant, id, &password, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// The tenant's password policy, as the interface writes it: the lengths
/// and the history. Breached passwords have their own document.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordPolicyBody {
    min_length: u16,
    max_length: u16,
    history_depth: u8,
}

impl From<&TenantSettings> for PasswordPolicyBody {
    fn from(settings: &TenantSettings) -> Self {
        Self {
            min_length: settings.password.min_length,
            max_length: settings.password.max_length,
            history_depth: settings.password.history_depth,
        }
    }
}

/// How long the tenant's sessions last, in seconds.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPolicyBody {
    idle_timeout_seconds: u32,
    absolute_timeout_seconds: u32,
}

impl From<&TenantSettings> for SessionPolicyBody {
    fn from(settings: &TenantSettings) -> Self {
        Self {
            idle_timeout_seconds: settings.session.idle_timeout_seconds,
            absolute_timeout_seconds: settings.session.absolute_timeout_seconds,
        }
    }
}

/// Whether every sign-in must prove a second factor.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecondFactorPolicyBody {
    second_factor: SecondFactorPolicy,
}

impl From<&TenantSettings> for SecondFactorPolicyBody {
    fn from(settings: &TenantSettings) -> Self {
        Self {
            second_factor: settings.authentication.second_factor,
        }
    }
}

/// Whether anyone may register.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationPolicyBody {
    registration: RegistrationPolicy,
}

impl From<&TenantSettings> for RegistrationPolicyBody {
    fn from(settings: &TenantSettings) -> Self {
        Self {
            registration: settings.registration,
        }
    }
}

/// How long administrators' sessions of the console last without
/// activity, in minutes, and whether administrators must sign in with a
/// security key or a passkey (Decision 0115).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdministratorSessionsBody {
    idle_minutes: u32,
    phishing_resistant_required: bool,
}

impl From<&TenantSettings> for AdministratorSessionsBody {
    fn from(settings: &TenantSettings) -> Self {
        Self {
            idle_minutes: settings.administrator_sessions.idle_timeout_seconds / 60,
            phishing_resistant_required: settings
                .administrator_sessions
                .phishing_resistant_required,
        }
    }
}

/// Answers one of the tenant's policies, as `T` writes it.
async fn read_policy<T>(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    path: &'static str,
) -> Result<Response, Box<Response>>
where
    T: Serialize + for<'a> From<&'a TenantSettings>,
{
    authorize(state, tenant, headers, "GET", path).await?;
    let found = state.tenants.get(tenant).await.map_err(failed)?;
    Ok(Json(T::from(&found.snapshot().settings)).into_response())
}

/// Replaces one of the tenant's policies with what `apply` makes of the
/// body, and answers it as it is now.
async fn set_policy<T>(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    path: &'static str,
    bytes: &Bytes,
    apply: impl FnOnce(T, &mut TenantSettings),
) -> Result<Response, Box<Response>>
where
    T: Serialize + serde::de::DeserializeOwned + for<'a> From<&'a TenantSettings>,
{
    let caller = authorize(state, tenant, headers, "PUT", path).await?;
    let asked: T = body(bytes)?;
    let found = state.tenants.get(tenant).await.map_err(failed)?;
    let mut settings = found.snapshot().settings.clone();
    apply(asked, &mut settings);
    let changed = state
        .tenants
        .change_settings(tenant, settings, caller)
        .await
        .map_err(failed)?;
    Ok(Json(T::from(&changed.snapshot().settings)).into_response())
}

async fn read_password_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(read_policy::<PasswordPolicyBody>(&state, &tenant, &headers, "/password-policy").await)
}

async fn set_password_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/password-policy",
            &bytes,
            |asked: PasswordPolicyBody, settings| {
                settings.password.min_length = asked.min_length;
                settings.password.max_length = asked.max_length;
                settings.password.history_depth = asked.history_depth;
            },
        )
        .await,
    )
}

async fn read_session_limit(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        read_policy::<hodor_tenant::api::SessionLimitPolicy>(
            &state,
            &tenant,
            &headers,
            "/session-limit",
        )
        .await,
    )
}

async fn set_session_limit(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/session-limit",
            &bytes,
            |asked: hodor_tenant::api::SessionLimitPolicy, settings| settings.session_limit = asked,
        )
        .await,
    )
}

async fn read_session_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(read_policy::<SessionPolicyBody>(&state, &tenant, &headers, "/session-policy").await)
}

async fn set_session_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/session-policy",
            &bytes,
            |asked: SessionPolicyBody, settings| {
                settings.session.idle_timeout_seconds = asked.idle_timeout_seconds;
                settings.session.absolute_timeout_seconds = asked.absolute_timeout_seconds;
            },
        )
        .await,
    )
}

async fn read_second_factor_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        read_policy::<SecondFactorPolicyBody>(&state, &tenant, &headers, "/second-factor-policy")
            .await,
    )
}

async fn set_second_factor_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/second-factor-policy",
            &bytes,
            |asked: SecondFactorPolicyBody, settings| {
                settings.authentication.second_factor = asked.second_factor;
            },
        )
        .await,
    )
}

async fn read_registration_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        read_policy::<RegistrationPolicyBody>(&state, &tenant, &headers, "/registration-policy")
            .await,
    )
}

async fn set_registration_policy(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/registration-policy",
            &bytes,
            |asked: RegistrationPolicyBody, settings| {
                settings.registration = asked.registration;
            },
        )
        .await,
    )
}

/// The action of `POST /users/{user_id}:<action>` that has no operation.
pub(super) fn no_such_action() -> Box<Response> {
    problem(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "there is no such action on a user",
    )
}

async fn read_administrator_sessions(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        read_policy::<AdministratorSessionsBody>(
            &state,
            &tenant,
            &headers,
            "/administrator-sessions",
        )
        .await,
    )
}

async fn set_administrator_sessions(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        set_policy(
            &state,
            &tenant,
            &headers,
            "/administrator-sessions",
            &bytes,
            |asked: AdministratorSessionsBody, settings| {
                settings.administrator_sessions.idle_timeout_seconds =
                    asked.idle_minutes.saturating_mul(60);
                settings.administrator_sessions.phishing_resistant_required =
                    asked.phishing_resistant_required;
            },
        )
        .await,
    )
}
