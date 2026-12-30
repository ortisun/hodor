//! A signed-in person's own phone number: asking for a code texted to a
//! number, typing it back to make the number theirs, and removing it.
//!
//! Specified in `docs/api/interaction-api.md`, "One's phone number".
//! Asking and removing need a recent sign-in; confirming finishes what
//! asking began and needs the session and its CSRF token. Each is checked
//! here before anything else is read; the rules themselves are the
//! authentication context's.

use super::factors::{codes_of, recently_signed_in};
use super::{InteractionState, accepted, signed_in_to_change};
use crate::problem::Problem;
use crate::request::ClientAddress;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_authentication::api::{PhoneNumberService, Remover, method_not_offered};
use hodor_kernel::TenantContext;
use serde::{Deserialize, Serialize};

/// The number to verify. No `Debug`: the number is personal.
#[derive(Deserialize)]
pub(super) struct AskBody {
    phone_number: String,
    #[serde(default)]
    locale: Option<String>,
}

/// No `Debug`: this holds a code.
#[derive(Deserialize)]
pub(super) struct ConfirmBody {
    code: String,
}

/// The number made the person's. No `Debug`: it holds the number and,
/// once, recovery codes.
#[derive(Serialize)]
struct ConfirmedBody {
    phone_number: String,
    second_factor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_codes: Option<Vec<String>>,
}

/// The use cases of phone numbers, or the refusal an installation that
/// sends no text gives.
fn service(state: &InteractionState) -> Result<&PhoneNumberService, Box<Response>> {
    state
        .phone_numbers
        .as_ref()
        .ok_or_else(|| Box::new(Problem::from(method_not_offered()).into_response()))
}

pub(super) async fn ask(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(ClientAddress(address)): Extension<ClientAddress>,
    headers: HeaderMap,
    Json(body): Json<AskBody>,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let service = match service(&state) {
        Ok(service) => service,
        Err(response) => return *response,
    };
    let address = address.map(|address| address.to_string());
    accepted(
        service
            .ask(
                &tenant,
                person.session.user_id(),
                &body.phone_number,
                body.locale.as_deref(),
                address.as_deref(),
            )
            .await,
    )
}

pub(super) async fn confirm(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    Json(body): Json<ConfirmBody>,
) -> Response {
    // Confirming finishes what was begun with a recent sign-in.
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let service = match service(&state) {
        Ok(service) => service,
        Err(response) => return *response,
    };
    match service
        .confirm(
            &tenant,
            person.session.user_id(),
            &body.code,
            person.caller(),
        )
        .await
    {
        Ok(confirmed) => Json(ConfirmedBody {
            phone_number: confirmed.phone_number,
            second_factor: confirmed.second_factor,
            recovery_codes: codes_of(confirmed.recovery_codes.as_ref()),
        })
        .into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

pub(super) async fn remove(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match recently_signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let service = match service(&state) {
        Ok(service) => service,
        Err(response) => return *response,
    };
    match service
        .remove(
            &tenant,
            person.session.user_id(),
            Remover::Person,
            person.caller(),
        )
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
