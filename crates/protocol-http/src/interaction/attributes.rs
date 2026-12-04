//! A signed-in person's own custom attributes: every attribute of the
//! tenant's schema with the person's value, and a change of those the
//! person may edit, from the account page.
//!
//! Specified in `docs/api/interaction-api.md`, "The person's attributes".
//! The rules are the identity context's: an attribute only administrators
//! edit is refused whatever the page sends.

use super::{InteractionState, problem, signed_in, signed_in_to_change};
use crate::problem::Problem;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_identity::api::{AttributeChange, AttributeSchema, AttributeType, Editor, User};
use hodor_kernel::TenantContext;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// One attribute as the account page shows it. The SCIM attribute that
/// sets it is not shown.
#[derive(Serialize)]
struct AttributeView {
    name: String,
    display_name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_length: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowed_values: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum: Option<i64>,
    required: bool,
    editable: bool,
    value: Value,
}

#[derive(Serialize)]
struct AttributesView {
    attributes: Vec<AttributeView>,
}

fn view(schema: &AttributeSchema, user: &User) -> AttributesView {
    let values = &user.snapshot().attributes;
    AttributesView {
        attributes: schema
            .definitions()
            .iter()
            .map(|definition| {
                let settings = definition.settings();
                let (max_length, allowed_values, minimum, maximum) = match &settings.kind {
                    AttributeType::Text {
                        max_length,
                        allowed_values,
                    } => (
                        Some(*max_length),
                        (!allowed_values.is_empty()).then(|| allowed_values.clone()),
                        None,
                        None,
                    ),
                    AttributeType::Integer { minimum, maximum } => (None, None, *minimum, *maximum),
                    AttributeType::Boolean | AttributeType::Date => (None, None, None, None),
                };
                AttributeView {
                    name: definition.name().to_owned(),
                    display_name: definition.display_name().to_owned(),
                    kind: settings.kind.name(),
                    max_length,
                    allowed_values,
                    minimum,
                    maximum,
                    required: settings.required,
                    editable: settings.editable_by == Editor::Person,
                    value: values
                        .get(definition.name())
                        .cloned()
                        .unwrap_or(Value::Null),
                }
            })
            .collect(),
    }
}

/// What the page sends: the values of the attributes the person edits.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    attributes: BTreeMap<String, Value>,
}

fn not_set_up() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "this installation keeps no custom attributes",
    )
}

/// `GET /interaction/attributes`.
pub(super) async fn read_attributes(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    let person = match signed_in(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Some(attributes) = &state.attributes else {
        return not_set_up();
    };
    let read = async {
        let user = state
            .accounts
            .own_profile(&tenant, person.session.user_id())
            .await?;
        let schema = attributes.schema(&tenant).await?;
        Ok::<_, hodor_kernel::DomainError>(view(&schema, &user))
    };
    match read.await {
        Ok(view) => Json(view).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

/// `PUT /interaction/attributes`.
pub(super) async fn replace_attributes(
    State(state): State<InteractionState>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let person = match signed_in_to_change(&state, &tenant, &headers).await {
        Ok(person) => person,
        Err(response) => return *response,
    };
    let Some(attributes) = &state.attributes else {
        return not_set_up();
    };
    // Read once the person is known, so that everyone else is refused in
    // one way whatever they send.
    let Ok(body) = serde_json::from_slice::<ChangeBody>(&body) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.invalid_body",
            "the body is { \"attributes\": { … } }",
        );
    };
    let change = async {
        let user = attributes
            .change(
                &tenant,
                person.session.user_id(),
                AttributeChange::Person(body.attributes),
                person.caller(),
            )
            .await?;
        let schema = attributes.schema(&tenant).await?;
        Ok::<_, hodor_kernel::DomainError>(view(&schema, &user))
    };
    match change.await {
        Ok(view) => Json(view).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}
