//! The commands for a tenant's custom attributes: its schema, and a
//! person's values.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "Command-line
//! tool". The rules are the identity context's, so a definition or a value
//! the administration interface refuses is refused here with the same code.

use crate::caller;
use crate::lists::{ListOptions, every};
use clap::{Subcommand, ValueEnum};
use hodor_adapters_postgres::{Database, PgAttributeSchemaRepository, PgUserRepository};
use hodor_identity::api::{
    AttributeChange, AttributeDefinition, AttributeService, AttributeSettings, AttributeType,
    CUSTOM_ATTRIBUTES, Editor, IdentityService, LONGEST_TEXT_ATTRIBUTE, User,
};
use hodor_kernel::{DomainError, SystemClock};
use std::sync::Arc;

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum TypeArg {
    Text,
    Integer,
    Boolean,
    Date,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum EditorArg {
    Person,
    Administrators,
}

#[derive(Subcommand)]
pub(crate) enum AttributeCommand {
    /// Add an attribute to the tenant's schema, or replace it.
    Define(Box<DefineArgs>),
    /// List the tenant's attributes that the options read.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        #[command(flatten)]
        list: ListOptions,
    },
    /// Remove an attribute, with every person's value of it.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The attribute's name.
        #[arg(long)]
        name: String,
    },
}

#[derive(clap::Args)]
pub(crate) struct DefineArgs {
    /// Slug of the tenant.
    #[arg(long)]
    tenant: String,
    /// The attribute's name, which never changes.
    #[arg(long)]
    name: String,
    /// The attribute's type, which never changes.
    #[arg(long = "type", value_enum)]
    kind: TypeArg,
    /// What the account page shows; the name unless given.
    #[arg(long)]
    display_name: Option<String>,
    /// For a text: the most characters it holds, 200 unless given.
    #[arg(long)]
    max_length: Option<u16>,
    /// For a text: a value it may take. Repeat it for several.
    #[arg(long = "allowed-value")]
    allowed_values: Vec<String>,
    /// For an integer: the least it may be.
    #[arg(long, allow_hyphen_values = true)]
    minimum: Option<i64>,
    /// For an integer: the most it may be.
    #[arg(long, allow_hyphen_values = true)]
    maximum: Option<i64>,
    /// Every change must leave it with a value.
    #[arg(long)]
    required: bool,
    /// Who may change it; `administrators` unless given.
    #[arg(long, value_enum)]
    editable_by: Option<EditorArg>,
    /// The attribute of SCIM's enterprise extension that sets it.
    #[arg(long)]
    scim_attribute: Option<String>,
}

fn definition_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("identity.attribute_definition_invalid", message)
}

impl DefineArgs {
    /// The settings given, every bound the type does not take refused, as
    /// the administration interface refuses it.
    fn settings(self) -> Result<AttributeSettings, DomainError> {
        let text_only = self.max_length.is_some() || !self.allowed_values.is_empty();
        let integer_only = self.minimum.is_some() || self.maximum.is_some();
        let kind = match self.kind {
            TypeArg::Text if !integer_only => AttributeType::Text {
                max_length: self.max_length.unwrap_or(LONGEST_TEXT_ATTRIBUTE),
                allowed_values: self.allowed_values,
            },
            TypeArg::Integer if !text_only => AttributeType::Integer {
                minimum: self.minimum,
                maximum: self.maximum,
            },
            TypeArg::Boolean if !text_only && !integer_only => AttributeType::Boolean,
            TypeArg::Date if !text_only && !integer_only => AttributeType::Date,
            _ => {
                return Err(definition_invalid(
                    "max_length and allowed_values are for text, minimum and maximum for an \
                     integer",
                ));
            }
        };
        Ok(AttributeSettings {
            display_name: self.display_name,
            kind,
            required: self.required,
            editable_by: match self.editable_by {
                Some(EditorArg::Person) => Editor::Person,
                None | Some(EditorArg::Administrators) => Editor::Administrators,
            },
            scim_attribute: self.scim_attribute,
        })
    }
}

/// The use cases, on the database.
pub(crate) fn service(database: &Database, identity: &IdentityService) -> AttributeService {
    AttributeService::new(
        Arc::new(database.clone()),
        Arc::new(PgAttributeSchemaRepository),
        Arc::new(PgUserRepository),
        identity.clone(),
        Arc::new(SystemClock),
    )
}

/// `<name> <type> <required or optional> <editable by> <display name>`.
fn listed(definition: &AttributeDefinition) -> String {
    let settings = definition.settings();
    format!(
        "{} {} {} {} {}",
        definition.name(),
        settings.kind.name(),
        if settings.required {
            "required"
        } else {
            "optional"
        },
        settings.editable_by.as_str(),
        definition.display_name()
    )
}

/// One line `<name> <value>` per value the person has, a text as it is.
pub(crate) fn printed(user: &User) -> String {
    user.snapshot()
        .attributes
        .iter()
        .map(|(name, value)| match value {
            serde_json::Value::String(text) => format!("{name} {}", text.replace('\n', "\\n")),
            other => format!("{name} {other}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The changes `--set <name>=<value>` and `--unset <name>` ask for, in the
/// order given.
pub(crate) fn operator_change(
    set: &[String],
    unset: &[String],
) -> Result<AttributeChange, DomainError> {
    let mut changes = Vec::with_capacity(set.len() + unset.len());
    for pair in set {
        // The message never repeats what was given: it may be a value.
        let (name, value) = pair.split_once('=').ok_or_else(|| {
            DomainError::invalid(
                "identity.attribute_invalid",
                "a --set is not written <name>=<value>",
            )
        })?;
        changes.push((name.to_owned(), Some(value.to_owned())));
    }
    changes.extend(unset.iter().map(|name| (name.clone(), None)));
    Ok(AttributeChange::Operator(changes))
}

pub(crate) async fn run(
    database: &Database,
    command: AttributeCommand,
) -> Result<String, DomainError> {
    let identity = crate::users::identity(database);
    let service = service(database, &identity);
    match command {
        AttributeCommand::Define(arguments) => {
            let tenant = crate::users::tenant_of(database, &arguments.tenant).await?;
            let name = arguments.name.clone();
            let (definition, _) = service
                .define(&tenant, &name, arguments.settings()?, caller())
                .await?;
            Ok(format!(
                "defined {} {}",
                definition.name(),
                definition.settings().kind.name()
            ))
        }
        AttributeCommand::List { tenant, list } => {
            let tenant = crate::users::tenant_of(database, &tenant).await?;
            let definitions = every(list.query(&CUSTOM_ATTRIBUTES)?, |query| {
                let (service, tenant) = (&service, &tenant);
                async move { service.find(tenant, &query).await }
            })
            .await?;
            Ok(definitions
                .iter()
                .map(listed)
                .collect::<Vec<_>>()
                .join("\n"))
        }
        AttributeCommand::Remove { tenant, name } => {
            let tenant = crate::users::tenant_of(database, &tenant).await?;
            let removed = service.remove(&tenant, &name, caller()).await?;
            Ok(format!("removed {name} {removed}"))
        }
    }
}
