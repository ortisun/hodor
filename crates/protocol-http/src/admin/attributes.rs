//! A tenant's custom attributes, and a person's values of them, as the
//! administration and console interfaces manage them.
//!
//! Specified in `docs/api/admin-api.md`, "Custom attributes" and "A user's
//! custom attributes". The rules are the identity context's.

use super::{
    PageBody, Shared, UserBody, authorize, body, failed, list_query, parameter, respond,
    user_not_found, written,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json};
use hodor_identity::api::{
    AttributeChange, AttributeDefinition, AttributeSettings, AttributeType, Defined, Editor,
    LONGEST_TEXT_ATTRIBUTE,
};
use hodor_kernel::{DomainError, TenantContext, UserId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/users/{user}/attributes", put(replace_user_attributes))
        .route("/custom-attributes", get(list_attributes))
        .route(
            "/custom-attributes/{name}",
            get(get_attribute)
                .put(define_attribute)
                .delete(remove_attribute),
        )
}

/// A custom attribute as the interface writes it: every field, `null`
/// where its type has none.
#[derive(Serialize)]
struct AttributeBody {
    name: String,
    display_name: String,
    #[serde(rename = "type")]
    kind: &'static str,
    max_length: Option<u16>,
    allowed_values: Option<Vec<String>>,
    minimum: Option<i64>,
    maximum: Option<i64>,
    required: bool,
    editable_by: &'static str,
    scim_attribute: Option<String>,
    created_at: String,
    updated_at: String,
}

impl From<&AttributeDefinition> for AttributeBody {
    fn from(definition: &AttributeDefinition) -> Self {
        let state = definition.snapshot();
        let settings = &state.settings;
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
        Self {
            name: state.name.clone(),
            display_name: definition.display_name().to_owned(),
            kind: settings.kind.name(),
            max_length,
            allowed_values,
            minimum,
            maximum,
            required: settings.required,
            editable_by: settings.editable_by.as_str(),
            scim_attribute: settings.scim_attribute.clone(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

/// The body of `PUT /custom-attributes/{name}`: the whole definition but
/// its name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefinitionBody {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    max_length: Option<u64>,
    #[serde(default)]
    allowed_values: Option<Vec<String>>,
    #[serde(default)]
    minimum: Option<i64>,
    #[serde(default)]
    maximum: Option<i64>,
    #[serde(default)]
    required: Option<bool>,
    #[serde(default)]
    editable_by: Option<String>,
    #[serde(default)]
    scim_attribute: Option<String>,
}

fn definition_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("identity.attribute_definition_invalid", message)
}

impl DefinitionBody {
    /// The settings the body gives, every bound the type does not take
    /// refused. The identity context checks the rest.
    fn settings(self) -> Result<AttributeSettings, DomainError> {
        let text_only = self.max_length.is_some() || self.allowed_values.is_some();
        let integer_only = self.minimum.is_some() || self.maximum.is_some();
        let kind = match self.kind.as_str() {
            "text" if !integer_only => AttributeType::Text {
                max_length: match self.max_length {
                    None => LONGEST_TEXT_ATTRIBUTE,
                    Some(length) => u16::try_from(length)
                        .map_err(|_| definition_invalid("max_length is 1 to 200"))?,
                },
                allowed_values: self.allowed_values.unwrap_or_default(),
            },
            "integer" if !text_only => AttributeType::Integer {
                minimum: self.minimum,
                maximum: self.maximum,
            },
            "boolean" | "date" if !text_only && !integer_only => {
                if self.kind == "boolean" {
                    AttributeType::Boolean
                } else {
                    AttributeType::Date
                }
            }
            "text" | "integer" | "boolean" | "date" => {
                return Err(definition_invalid(
                    "max_length and allowed_values are for text, minimum and maximum for an \
                     integer",
                ));
            }
            _ => {
                return Err(definition_invalid("type is text, integer, boolean or date"));
            }
        };
        Ok(AttributeSettings {
            display_name: self.display_name,
            kind,
            required: self.required.unwrap_or(false),
            editable_by: match self.editable_by {
                None => Editor::Administrators,
                Some(editor) => Editor::parse(&editor)?,
            },
            scim_attribute: self.scim_attribute,
        })
    }
}

fn attribute_name(parameters: &RawPathParams) -> String {
    parameter(parameters, "name").unwrap_or_default()
}

/// `PUT /users/{user_id}/attributes`.
async fn replace_user_attributes(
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
                "/users/{user_id}/attributes",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let values: BTreeMap<String, Value> = body(&bytes)?;
            let user = state
                .attributes
                .change(&tenant, id, AttributeChange::Administrator(values), caller)
                .await
                .map_err(failed)?;
            Ok(Json(UserBody::from(&user)).into_response())
        }
        .await,
    )
}

/// `GET /custom-attributes`.
async fn list_attributes(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/custom-attributes").await?;
            let query = list_query(&hodor_identity::api::CUSTOM_ATTRIBUTES, query.as_deref())?;
            let found = state
                .attributes
                .find(&tenant, &query)
                .await
                .map_err(failed)?;
            let page = hodor_kernel::Page {
                items: found.items.iter().map(AttributeBody::from).collect(),
                next_cursor: found.next_cursor,
            };
            Ok(Json(PageBody::from(page)).into_response())
        }
        .await,
    )
}

/// `GET /custom-attributes/{name}`.
async fn get_attribute(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/custom-attributes/{name}",
            )
            .await?;
            let definition = state
                .attributes
                .get(&tenant, &attribute_name(&parameters))
                .await
                .map_err(failed)?;
            Ok(Json(AttributeBody::from(&definition)).into_response())
        }
        .await,
    )
}

/// `PUT /custom-attributes/{name}`: `201` when it is new, `200` when it
/// replaced one.
async fn define_attribute(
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
                "/custom-attributes/{name}",
            )
            .await?;
            let given: DefinitionBody = body(&bytes)?;
            let settings = given.settings().map_err(failed)?;
            let (definition, defined) = state
                .attributes
                .define(&tenant, &attribute_name(&parameters), settings, caller)
                .await
                .map_err(failed)?;
            let status = match defined {
                Defined::Created => StatusCode::CREATED,
                Defined::Replaced => StatusCode::OK,
            };
            Ok((status, Json(AttributeBody::from(&definition))).into_response())
        }
        .await,
    )
}

/// `DELETE /custom-attributes/{name}`.
async fn remove_attribute(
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
                "/custom-attributes/{name}",
            )
            .await?;
            state
                .attributes
                .remove(&tenant, &attribute_name(&parameters), caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}
