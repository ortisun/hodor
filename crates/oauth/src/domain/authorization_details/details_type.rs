//! A type of authorization details: registered on one resource server,
//! with a schema of Hodor's profile and the words of the consent page.

use super::display::TypeDisplay;
use super::schema::{DetailsSchema, SchemaFailure};
use crate::domain::event::OauthEvent;
use crate::domain::resource_server::ResourceServerId;
use hodor_kernel::{Digest, DomainError, Timestamp};
use serde_json::Value;
use std::fmt::Write as _;
use std::sync::OnceLock;

hodor_kernel::define_id!(
    /// Identifies a type of authorization details.
    AuthorizationDetailsTypeId
);

/// The most types of a resource server.
pub const MAX_TYPES_PER_RESOURCE_SERVER: usize = 20;
/// The most types of a tenant.
pub const MAX_TYPES_PER_TENANT: usize = 200;
/// The most types a client may ask for.
pub const MAX_CLIENT_DETAILS_TYPES: usize = 20;
/// The longest type, in characters.
const MAX_TYPE_LENGTH: usize = 255;

/// Whether `value` may be a type: 1 to 255 printable ASCII characters
/// without spaces (RFC 9396, section 2.1).
#[must_use]
pub fn is_type_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TYPE_LENGTH
        && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Checks the types a client may ask for: at most 20, each written as a
/// type and named once. Whether the tenant has them is for the use case
/// to say.
///
/// # Errors
///
/// Returns `oauth.client_authorization_details_types_invalid` otherwise.
pub fn check_client_types(types: &[String]) -> Result<(), DomainError> {
    let invalid = |why: &'static str| {
        DomainError::invalid(
            "oauth.client_authorization_details_types_invalid",
            "a client may ask for at most 20 types of authorization details, each a type of the \
             tenant, named once",
        )
        .with_detail(why)
    };
    if types.len() > MAX_CLIENT_DETAILS_TYPES {
        return Err(invalid("more than 20 types"));
    }
    for (index, name) in types.iter().enumerate() {
        if !is_type_name(name) {
            return Err(invalid("a type is not written as a type"));
        }
        if types[..index].contains(name) {
            return Err(invalid("a type is named twice"));
        }
    }
    Ok(())
}

/// What an administrator decides about a type, and may change: its words
/// and its schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetailsTypeSettings {
    /// The name and summary of each language.
    pub display: TypeDisplay,
    /// The schema, as given.
    pub schema: Value,
}

/// Everything stored about a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetailsTypeSnapshot {
    /// Its identifier.
    pub id: AuthorizationDetailsTypeId,
    /// The resource server it belongs to. Never changes.
    pub resource_server_id: ResourceServerId,
    /// What a detail's `type` holds. Unique in the tenant; never changes.
    pub type_name: String,
    /// Its words and schema.
    pub settings: AuthorizationDetailsTypeSettings,
    /// When it was registered.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Timestamp,
    /// Incremented on every stored change, for optimistic locking.
    pub version: u32,
}

/// A type of authorization details of a tenant. Its schema is compiled
/// the first time a detail is checked against it.
#[derive(Debug, Clone)]
pub struct AuthorizationDetailsType {
    state: AuthorizationDetailsTypeSnapshot,
    compiled: OnceLock<Option<DetailsSchema>>,
}

impl PartialEq for AuthorizationDetailsType {
    fn eq(&self, other: &Self) -> bool {
        self.state == other.state
    }
}

impl Eq for AuthorizationDetailsType {}

fn type_invalid() -> DomainError {
    DomainError::invalid(
        "oauth.authorization_details_type_invalid",
        "a type is 1 to 255 printable ASCII characters without spaces",
    )
}

/// Checks settings: the schema compiles, and the display holds to it.
fn checked(
    settings: AuthorizationDetailsTypeSettings,
) -> Result<(AuthorizationDetailsTypeSettings, DetailsSchema), DomainError> {
    let schema = DetailsSchema::compile(&settings.schema)?;
    let display = settings.display.checked(&schema)?;
    Ok((
        AuthorizationDetailsTypeSettings {
            display,
            schema: settings.schema,
        },
        schema,
    ))
}

impl AuthorizationDetailsType {
    /// A new type of `resource_server`.
    ///
    /// # Errors
    ///
    /// Returns `oauth.authorization_details_type_invalid` for a type that
    /// breaks its rule, and the errors of the schema and the display.
    pub fn create(
        resource_server_id: ResourceServerId,
        type_name: &str,
        settings: AuthorizationDetailsTypeSettings,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if !is_type_name(type_name) {
            return Err(type_invalid());
        }
        let (settings, schema) = checked(settings)?;
        Ok(Self {
            state: AuthorizationDetailsTypeSnapshot {
                id: AuthorizationDetailsTypeId::generate(),
                resource_server_id,
                type_name: type_name.to_owned(),
                settings,
                created_at: now,
                updated_at: now,
                version: 0,
            },
            compiled: OnceLock::from(Some(schema)),
        })
    }

    /// Rebuilds a type from storage.
    #[must_use]
    pub const fn from_snapshot(state: AuthorizationDetailsTypeSnapshot) -> Self {
        Self {
            state,
            compiled: OnceLock::new(),
        }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &AuthorizationDetailsTypeSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> AuthorizationDetailsTypeId {
        self.state.id
    }

    /// The resource server it belongs to.
    #[must_use]
    pub const fn resource_server_id(&self) -> ResourceServerId {
        self.state.resource_server_id
    }

    /// What a detail's `type` holds.
    #[must_use]
    pub fn type_name(&self) -> &str {
        &self.state.type_name
    }

    /// Its words.
    #[must_use]
    pub const fn display(&self) -> &TypeDisplay {
        &self.state.settings.display
    }

    /// Checks a detail against its schema.
    ///
    /// # Errors
    ///
    /// Returns the first failure; a schema stored that no longer compiles,
    /// which a checked type never holds, refuses every detail.
    pub fn check(&self, detail: &Value) -> Result<(), SchemaFailure> {
        let compiled = self
            .compiled
            .get_or_init(|| DetailsSchema::compile(&self.state.settings.schema).ok());
        match compiled {
            Some(schema) => schema.check(detail),
            None => Err(SchemaFailure {
                pointer: String::new(),
                reason: "is of a type whose schema can no longer be read",
            }),
        }
    }

    /// Replaces its words and schema. Returns the event if anything
    /// changed.
    ///
    /// # Errors
    ///
    /// Returns the errors of the schema and the display; nothing changes
    /// then.
    pub fn change(
        &mut self,
        settings: AuthorizationDetailsTypeSettings,
        now: Timestamp,
        digest: &dyn Digest,
    ) -> Result<Option<OauthEvent>, DomainError> {
        let (settings, schema) = checked(settings)?;
        if settings == self.state.settings {
            return Ok(None);
        }
        self.state.settings = settings;
        self.state.updated_at = now;
        self.compiled = OnceLock::from(Some(schema));
        Ok(Some(OauthEvent::AuthorizationDetailsTypeChanged {
            resource_server_id: self.state.resource_server_id,
            authorization_details_type_id: self.state.id,
            type_name: self.state.type_name.clone(),
            schema_sha256: self.schema_digest(digest),
        }))
    }

    /// The SHA-256 of its schema as Hodor writes it compactly, in
    /// lowercase hexadecimal.
    #[must_use]
    pub fn schema_digest(&self, digest: &dyn Digest) -> String {
        let written = self.state.settings.schema.to_string();
        digest
            .sha256(written.as_bytes())
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            })
    }

    /// The event that says it was registered.
    #[must_use]
    pub fn created_event(&self, digest: &dyn Digest) -> OauthEvent {
        OauthEvent::AuthorizationDetailsTypeCreated {
            resource_server_id: self.state.resource_server_id,
            authorization_details_type_id: self.state.id,
            type_name: self.state.type_name.clone(),
            schema_sha256: self.schema_digest(digest),
        }
    }

    /// The event that says it was removed.
    #[must_use]
    pub fn removed_event(&self) -> OauthEvent {
        OauthEvent::AuthorizationDetailsTypeRemoved {
            resource_server_id: self.state.resource_server_id,
            authorization_details_type_id: self.state.id,
            type_name: self.state.type_name.clone(),
        }
    }
}
