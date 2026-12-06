//! The commands for the types of authorization details of a resource
//! server.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The command-line
//! tool". The schema and the display are checked by the OAuth context, so
//! that one refused there is refused here with the same code.

use crate::caller;
use clap::Args;
use hodor_kernel::{DomainError, TenantContext};
use hodor_oauth::api::{
    ApplicationService, AuthorizationDetailsType, AuthorizationDetailsTypeId,
    AuthorizationDetailsTypeSettings, LanguageDisplay, RegisterAuthorizationDetailsType,
    ResourceServerId, SummaryPart, TypeDisplay, authorization_details_type_not_found,
};
use serde_json::Value;
use std::collections::BTreeMap;

/// The schema and the display of a type, as given when adding or
/// changing one.
#[derive(Args)]
pub(crate) struct TypeOptions {
    /// A file of JSON holding its schema.
    #[arg(long)]
    schema: String,
    /// Its name in one language, as `tag=text`; given once per language,
    /// `en` required.
    #[arg(long = "name", required = true)]
    names: Vec<String>,
    /// Its summary in one language, as `tag=text`, with placeholders such
    /// as `{/creditorName}`; given once per language, `en` required.
    #[arg(long = "summary", required = true)]
    summaries: Vec<String>,
}

fn display_invalid(why: String) -> DomainError {
    DomainError::invalid(
        "oauth.authorization_details_display_invalid",
        "every language of a type has a name and a summary, given as tag=text",
    )
    .with_detail(why)
}

/// Each `tag=text` of `given`, by its tag.
fn by_language(given: &[String], what: &str) -> Result<BTreeMap<String, String>, DomainError> {
    let mut texts = BTreeMap::new();
    for value in given {
        let Some((language, text)) = value.split_once('=') else {
            return Err(display_invalid(format!("a {what} is not tag=text")));
        };
        if texts.insert(language.to_owned(), text.to_owned()).is_some() {
            return Err(display_invalid(format!(
                "a {what} is given twice for one language"
            )));
        }
    }
    Ok(texts)
}

/// The settings the options give, the schema read from its file.
fn settings_of(options: &TypeOptions) -> Result<AuthorizationDetailsTypeSettings, DomainError> {
    let mut summaries = by_language(&options.summaries, "summary")?;
    let mut languages = BTreeMap::new();
    for (language, name) in by_language(&options.names, "name")? {
        let Some(summary) = summaries.remove(&language) else {
            return Err(display_invalid(format!(
                "a language has a name and no summary: {}",
                language.chars().take(35).collect::<String>()
            )));
        };
        languages.insert(language, LanguageDisplay { name, summary });
    }
    if let Some(language) = summaries.keys().next() {
        return Err(display_invalid(format!(
            "a language has a summary and no name: {}",
            language.chars().take(35).collect::<String>()
        )));
    }
    let schema = read_json(&options.schema).map_err(|why| {
        DomainError::invalid(
            "oauth.authorization_details_schema_invalid",
            "the schema's file is not a file of JSON",
        )
        .with_detail(why)
    })?;
    Ok(AuthorizationDetailsTypeSettings {
        display: TypeDisplay::new(languages),
        schema,
    })
}

fn read_json(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{path}: {error}"))?;
    serde_json::from_str(&text).map_err(|error| format!("{path}: {error}"))
}

fn resource_server_id(value: &str) -> Result<ResourceServerId, DomainError> {
    value.parse().map_err(|_| {
        DomainError::not_found(
            "oauth.resource_server_not_found",
            "there is no such resource server",
        )
    })
}

fn type_id(value: &str) -> Result<AuthorizationDetailsTypeId, DomainError> {
    value
        .parse()
        .map_err(|_| authorization_details_type_not_found())
}

fn line(kind: &AuthorizationDetailsType) -> String {
    let name = kind
        .display()
        .languages()
        .get("en")
        .map(|words| words.name.as_str())
        .unwrap_or_default();
    format!("{} {} {name}", kind.id(), kind.type_name())
}

/// One line per type of the resource server: identifier, type, its name
/// in English.
pub(crate) async fn list(
    service: &ApplicationService,
    tenant: &TenantContext,
    resource_server: &str,
) -> Result<String, DomainError> {
    Ok(service
        .authorization_details_types(tenant, resource_server_id(resource_server)?)
        .await?
        .iter()
        .map(line)
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Registers a type and prints its identifier.
pub(crate) async fn add(
    service: &ApplicationService,
    tenant: &TenantContext,
    resource_server: &str,
    type_name: String,
    options: &TypeOptions,
) -> Result<String, DomainError> {
    let kind = service
        .register_authorization_details_type(
            tenant,
            RegisterAuthorizationDetailsType {
                resource_server_id: resource_server_id(resource_server)?,
                type_name,
                settings: settings_of(options)?,
            },
            caller(),
        )
        .await?;
    Ok(format!("authorization-details-type {}", kind.id()))
}

/// The type `id` names, whichever its resource server.
async fn found(
    service: &ApplicationService,
    tenant: &TenantContext,
    id: &str,
) -> Result<AuthorizationDetailsType, DomainError> {
    service
        .authorization_details_type_by_id(tenant, type_id(id)?)
        .await
}

/// Replaces the schema and the display of a type.
pub(crate) async fn change(
    service: &ApplicationService,
    tenant: &TenantContext,
    id: &str,
    options: &TypeOptions,
) -> Result<String, DomainError> {
    let settings = settings_of(options)?;
    let kind = found(service, tenant, id).await?;
    let kind = service
        .change_authorization_details_type(
            tenant,
            kind.resource_server_id(),
            kind.id(),
            settings,
            caller(),
        )
        .await?;
    Ok(format!("authorization-details-type {} changed", kind.id()))
}

/// Removes a type, and removes it from every client's allowed types.
pub(crate) async fn remove(
    service: &ApplicationService,
    tenant: &TenantContext,
    id: &str,
) -> Result<String, DomainError> {
    let kind = found(service, tenant, id).await?;
    service
        .remove_authorization_details_type(tenant, kind.resource_server_id(), kind.id(), caller())
        .await?;
    Ok(format!("authorization-details-type {} removed", kind.id()))
}

/// A value of a summary as text: a string quoted, an array's values
/// joined with commas.
fn shown(value: &Value) -> String {
    match value {
        Value::Array(values) => values.iter().map(shown).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// Checks the detail in the file `detail` against a type. The outer
/// `Err` is a refusal of the command; the inner one, the detail's first
/// failure, by its JSON pointer.
pub(crate) async fn check(
    service: &ApplicationService,
    tenant: &TenantContext,
    id: &str,
    detail: &str,
) -> Result<Result<String, String>, DomainError> {
    let kind = found(service, tenant, id).await?;
    let sample = match read_json(detail) {
        Ok(sample) => sample,
        Err(why) => return Ok(Err(format!("the detail's file is not JSON: {why}"))),
    };
    let checked = service
        .check_authorization_details_sample(tenant, kind.resource_server_id(), kind.id(), &sample)
        .await?;
    Ok(match checked {
        Ok(summaries) => {
            let mut lines = vec!["valid".to_owned()];
            for (language, parts) in &summaries {
                let summary: String = parts
                    .iter()
                    .map(|part| match part {
                        SummaryPart::Text { text } => text.clone(),
                        SummaryPart::Value { value } => shown(value),
                        SummaryPart::Missing { .. } => "not given".to_owned(),
                    })
                    .collect();
                lines.push(format!("{language}: {summary}"));
            }
            Ok(lines.join("\n"))
        }
        Err(failure) => {
            let pointer = if failure.pointer.is_empty() {
                "the detail"
            } else {
                failure.pointer.as_str()
            };
            Err(format!("{pointer}: {}", failure.reason))
        }
    })
}
