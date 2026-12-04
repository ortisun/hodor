//! PostgreSQL storage for a tenant's schema of custom attributes.
//!
//! See `docs/architecture/contexts/identity.md`, "`identity.attribute_definition`".

use crate::uow::{connection, database_error};
use hodor_identity::api::{
    AttributeDefinition, AttributeDefinitionSnapshot, AttributeSchemaRepository, AttributeSettings,
    AttributeType, Editor,
};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

const PRIMARY_KEY: &str = "attribute_definition_pkey";
const SCIM_ATTRIBUTE_UNIQUE: &str = "attribute_definition_scim_attribute_unique";

/// [`AttributeSchemaRepository`] on `identity.attribute_definition`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAttributeSchemaRepository;

/// The columns of a definition, in the order an insert binds them: a
/// literal, so that every statement stays one.
macro_rules! columns {
    () => {
        "name, display_name, type, max_length, allowed_values, minimum, maximum, required, \
         editable_by, scim_attribute, created_at, updated_at, version"
    };
}

const ALL: &str = concat!(
    "SELECT ",
    columns!(),
    " FROM identity.attribute_definition WHERE tenant_id = $1 ORDER BY created_at, name"
);

const ALL_FOR_VALUES: &str = concat!(
    "SELECT ",
    columns!(),
    " FROM identity.attribute_definition WHERE tenant_id = $1 ORDER BY created_at, name \
     FOR SHARE"
);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "identity.stored_data_invalid",
        "the tenant's custom attributes could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn modified() -> DomainError {
    DomainError::conflict(
        "identity.attribute_modified_concurrently",
        "the attribute was changed by someone else; read it again",
    )
}

fn write_error(error: &sqlx::Error) -> DomainError {
    match error {
        sqlx::Error::Database(database) if database.constraint() == Some(PRIMARY_KEY) => modified(),
        // The domain checks it under the tenant's lock; this is the
        // database's own guard.
        sqlx::Error::Database(database) if database.constraint() == Some(SCIM_ATTRIBUTE_UNIQUE) => {
            DomainError::conflict(
                "identity.attribute_scim_attribute_taken",
                "another attribute of the tenant is set by that attribute of SCIM",
            )
        }
        other => database_error(other),
    }
}

fn definition_of(row: &PgRow) -> Result<AttributeDefinition, DomainError> {
    let read = |error: sqlx::Error| database_error(&error);
    let kind: String = row.try_get("type").map_err(read)?;
    let kind = match kind.as_str() {
        "text" => {
            let max_length: Option<i32> = row.try_get("max_length").map_err(read)?;
            let allowed_values: Option<Vec<String>> =
                row.try_get("allowed_values").map_err(read)?;
            AttributeType::Text {
                max_length: max_length
                    .and_then(|length| u16::try_from(length).ok())
                    .ok_or_else(|| corrupted("max_length"))?,
                allowed_values: allowed_values.unwrap_or_default(),
            }
        }
        "integer" => AttributeType::Integer {
            minimum: row.try_get("minimum").map_err(read)?,
            maximum: row.try_get("maximum").map_err(read)?,
        },
        "boolean" => AttributeType::Boolean,
        "date" => AttributeType::Date,
        _ => return Err(corrupted("type")),
    };
    let editable_by: String = row.try_get("editable_by").map_err(read)?;
    let version: i32 = row.try_get("version").map_err(read)?;
    Ok(AttributeDefinition::from_snapshot(
        AttributeDefinitionSnapshot {
            name: row.try_get("name").map_err(read)?,
            settings: AttributeSettings {
                display_name: Some(row.try_get("display_name").map_err(read)?),
                kind,
                required: row.try_get("required").map_err(read)?,
                editable_by: Editor::parse(&editable_by).map_err(|_| corrupted("editable_by"))?,
                scim_attribute: row.try_get("scim_attribute").map_err(read)?,
            },
            created_at: row.try_get("created_at").map_err(read)?,
            updated_at: row.try_get("updated_at").map_err(read)?,
            version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
        },
    ))
}

async fn all(
    connection: &mut PgConnection,
    tenant: sqlx::types::Uuid,
    statement: &'static str,
) -> Result<Vec<AttributeDefinition>, DomainError> {
    let rows = sqlx::query(statement)
        .bind(tenant)
        .fetch_all(connection)
        .await
        .map_err(|e| database_error(&e))?;
    rows.iter().map(definition_of).collect()
}

/// The columns a definition's settings bind, `$3` to `$11`.
struct Bound<'a> {
    display_name: &'a str,
    kind: &'static str,
    max_length: Option<i32>,
    allowed_values: Option<&'a [String]>,
    minimum: Option<i64>,
    maximum: Option<i64>,
    required: bool,
    editable_by: &'static str,
    scim_attribute: Option<&'a str>,
}

fn bound(definition: &AttributeDefinition) -> Bound<'_> {
    let settings = definition.settings();
    let (max_length, allowed_values, minimum, maximum) = match &settings.kind {
        AttributeType::Text {
            max_length,
            allowed_values,
        } => (
            Some(i32::from(*max_length)),
            (!allowed_values.is_empty()).then_some(allowed_values.as_slice()),
            None,
            None,
        ),
        AttributeType::Integer { minimum, maximum } => (None, None, *minimum, *maximum),
        AttributeType::Boolean | AttributeType::Date => (None, None, None, None),
    };
    Bound {
        display_name: definition.display_name(),
        kind: settings.kind.name(),
        max_length,
        allowed_values,
        minimum,
        maximum,
        required: settings.required,
        editable_by: settings.editable_by.as_str(),
        scim_attribute: settings.scim_attribute.as_deref(),
    }
}

fn stored_version(definition: &AttributeDefinition) -> Result<i32, DomainError> {
    i32::try_from(definition.snapshot().version).map_err(|_| corrupted("version out of range"))
}

fn timestamps(definition: &AttributeDefinition) -> (Timestamp, Timestamp) {
    let state = definition.snapshot();
    (state.created_at, state.updated_at)
}

#[async_trait::async_trait]
impl AttributeSchemaRepository for PgAttributeSchemaRepository {
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('identity.attribute_schema:' || $1::text, 0))",
        )
        .bind(tenant)
        .execute(&mut *connection)
        .await
        .map_err(|error| database_error(&error))?;
        // A change of values holds the definitions it checks with FOR
        // SHARE: this waits for those under way, and makes the next wait.
        sqlx::query("SELECT 1 FROM identity.attribute_definition WHERE tenant_id = $1 FOR UPDATE")
            .bind(tenant)
            .execute(&mut *connection)
            .await
            .map_err(|error| database_error(&error))?;
        Ok(())
    }

    async fn all(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AttributeDefinition>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        all(connection(uow)?, tenant, ALL).await
    }

    async fn all_for_values(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AttributeDefinition>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        all(connection(uow)?, tenant, ALL_FOR_VALUES).await
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        definition: &AttributeDefinition,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let columns = bound(definition);
        let (created_at, updated_at) = timestamps(definition);
        sqlx::query(concat!(
            "INSERT INTO identity.attribute_definition (",
            columns!(),
            ", tenant_id) VALUES ($2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $1)"
        ))
        .bind(tenant)
        .bind(definition.name())
        .bind(columns.display_name)
        .bind(columns.kind)
        .bind(columns.max_length)
        .bind(columns.allowed_values)
        .bind(columns.minimum)
        .bind(columns.maximum)
        .bind(columns.required)
        .bind(columns.editable_by)
        .bind(columns.scim_attribute)
        .bind(created_at)
        .bind(updated_at)
        .bind(stored_version(definition)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| write_error(&e))?;
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        definition: &AttributeDefinition,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let columns = bound(definition);
        let (_, updated_at) = timestamps(definition);
        let updated = sqlx::query(
            "UPDATE identity.attribute_definition
             SET display_name = $3, max_length = $5, allowed_values = $6, minimum = $7,
                 maximum = $8, required = $9, editable_by = $10, scim_attribute = $11,
                 updated_at = $12, version = version + 1
             WHERE tenant_id = $1 AND name = $2 AND type = $4 AND version = $13",
        )
        .bind(tenant)
        .bind(definition.name())
        .bind(columns.display_name)
        .bind(columns.kind)
        .bind(columns.max_length)
        .bind(columns.allowed_values)
        .bind(columns.minimum)
        .bind(columns.maximum)
        .bind(columns.required)
        .bind(columns.editable_by)
        .bind(columns.scim_attribute)
        .bind(updated_at)
        .bind(stored_version(definition)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| write_error(&e))?
        .rows_affected();
        if updated == 0 {
            return Err(modified());
        }
        Ok(())
    }

    async fn remove(&self, uow: &mut dyn UnitOfWork, name: &str) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let removed = sqlx::query(
            "DELETE FROM identity.attribute_definition WHERE tenant_id = $1 AND name = $2",
        )
        .bind(tenant)
        .bind(name)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        Ok(removed > 0)
    }
}
