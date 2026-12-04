//! A person's own address and password, changed from the account page,
//! and the new password a sign-in waits for in place of a temporary one.
//!
//! Specified in `docs/api/interaction-api.md`, "A person's address and
//! password" and "Choosing a new password". The rules are the
//! authentication context's (Decision 0111).

use super::factors::recently_signed_in;
use super::{
    InteractionState, csrf_is_valid, handle, no_sign_in, problem, respond, signed_in_to_change,
};
use crate::problem::Problem;
use crate::request::ClientAddress;
use crate::tenant::TenantSlug;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_authentication::api::{AccountRequest, OwnPasswordChange};
use hodor_kernel::{Actor, Caller, CorrelationId, Secret, TenantContext};
use serde::{Deserialize, Serialize};

/// What `PUT /interaction/password` takes. No `Debug`: it holds passwords.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChangeBody {
    current_password: String,
    new_password: String,
}

/// What `POST /interaction/email` takes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailChangeBody {
    email: String,
    #[serde(default)]
    locale: Option<String>,
}

/// What `POST /interaction/email/confirm` takes. No `Debug`: it holds the
/// token of a link.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmBody {
    token: String,
}

/// What `POST /interaction/sign-in/steps/new_password` takes. No `Debug`:
/// it holds a password.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPasswordBody {
    password: String,
}

#[derive(Debug, Serialize)]
struct AcceptedBody {
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct ConfirmedBody {
    email: String,
}

fn invalid_body(shape: &'static str) -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "request.invalid_body",
        shape,
    )
}

/// `PUT /interaction/password`: the person changes their own password.
pub(super) async fn change_password(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Ok(body) = serde_json::from_slice::<PasswordChangeBody>(&body) else {
        return invalid_body("the body is { \"current_password\": …, \"new_password\": … }");
    };
    let address = address.map(|address| address.to_string());
    let (current, new) = (
        Secret::from(body.current_password),
        Secret::from(body.new_password),
    );
    let change = OwnPasswordChange {
        user: person.session.user_id(),
        session: person.session.id(),
        current: &current,
        new: &new,
        address: address.as_deref(),
    };
    match state
        .accounts
        .change_own_password(&tenant, change, person.caller())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /interaction/email`: the person asks to change their address.
pub(super) async fn request_email_change(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Ok(body) = serde_json::from_slice::<EmailChangeBody>(&body) else {
        return invalid_body("the body is { \"email\": …, \"locale\": … }");
    };
    let address = address.map(|address| address.to_string());
    let request = AccountRequest {
        email: &body.email,
        locale: body.locale.as_deref(),
        address: address.as_deref(),
    };
    match state
        .accounts
        .request_own_email_change(&tenant, person.session.user_id(), request, person.caller())
        .await
    {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(AcceptedBody { status: "accepted" }),
        )
            .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /interaction/email/confirm`: whoever holds the link makes the new
/// address the person's, signed in or not.
pub(super) async fn confirm_email_change(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    body: Bytes,
) -> Response {
    let Ok(body) = serde_json::from_slice::<ConfirmBody>(&body) else {
        return invalid_body("the body is { \"token\": … }");
    };
    let caller = Caller {
        actor: Actor::Anonymous,
        correlation_id: CorrelationId::generate(),
    };
    match state
        .accounts
        .confirm_email_change(&tenant, &body.token, caller)
        .await
    {
        Ok(email) => Json(ConfirmedBody { email }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `POST /interaction/sign-in/steps/new_password`: the person chooses a new
/// password in place of a temporary one, and the sign-in completes.
pub(super) async fn submit_new_password(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(handle) = handle(&headers) else {
        return no_sign_in();
    };
    if !csrf_is_valid(&headers, state.digest.as_ref(), &handle) {
        return problem(
            StatusCode::FORBIDDEN,
            "request.csrf_token_invalid",
            "the request is missing its CSRF token, or the token is wrong",
        );
    }
    let Ok(body) = serde_json::from_slice::<NewPasswordBody>(&body) else {
        return invalid_body("the body is { \"password\": … }");
    };
    let secret = handle.secret.expose();
    let user = match state
        .authentication
        .awaiting_new_password(&tenant, handle.id, secret)
        .await
    {
        Ok(user) => user,
        Err(error) => return Problem::from(error).into_response(),
    };
    let caller = Caller {
        actor: Actor::User(user),
        correlation_id: CorrelationId::generate(),
    };
    let password = Secret::from(body.password);
    if let Err(error) = state
        .accounts
        .replace_temporary_password(&tenant, user, &password, caller)
        .await
    {
        return Problem::from(error).into_response();
    }
    match state
        .authentication
        .complete_with_new_password(&tenant, handle.id, secret)
        .await
    {
        Ok(outcome) => respond(&state, &slug, &headers, secret, StatusCode::OK, outcome),
        Err(error) => Problem::from(error).into_response(),
    }
}
