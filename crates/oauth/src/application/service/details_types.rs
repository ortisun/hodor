//! The use cases of the types of authorization details of a resource
//! server, and the check of the types a client may ask for.
//!
//! See `docs/architecture/contexts/oauth.md`, "Rich authorization
//! requests", and Decision 0136.

use super::{ApplicationService, resource_server_not_found};
use crate::application::ports::AuthorizationDetailsTypeStore;
use crate::domain::authorization_details::{
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    DetailsFailure, MAX_TYPES_PER_RESOURCE_SERVER, MAX_TYPES_PER_TENANT, Summaries, check_sample,
};
use crate::domain::client::ClientSettings;
use crate::domain::resource_server::ResourceServerId;
use hodor_kernel::{Caller, DomainError, TenantContext, UnitOfWork};
use serde_json::Value;
use std::sync::Arc;

/// What is needed to register a type of authorization details.
#[derive(Debug, Clone)]
pub struct RegisterAuthorizationDetailsType {
    /// The resource server it is for. Never changes.
    pub resource_server_id: ResourceServerId,
    /// What a detail's `type` holds. Never changes.
    pub type_name: String,
    /// Its words and its schema.
    pub settings: AuthorizationDetailsTypeSettings,
}

/// The tenant has no such type of authorization details, or not on the
/// resource server named.
#[must_use]
pub fn authorization_details_type_not_found() -> DomainError {
    DomainError::not_found(
        "oauth.authorization_details_type_not_found",
        "there is no such type of authorization details",
    )
}

/// The tenant already has a type of authorization details with this type.
#[must_use]
pub fn authorization_details_type_taken() -> DomainError {
    DomainError::conflict(
        "oauth.authorization_details_type_taken",
        "this tenant already has a type of authorization details with this type",
    )
}

fn too_many_types() -> DomainError {
    DomainError::conflict(
        "oauth.too_many_authorization_details_types",
        "a resource server has at most 20 types of authorization details, and a tenant at most \
         200",
    )
}

fn modified() -> DomainError {
    DomainError::conflict(
        "oauth.authorization_details_type_modified_concurrently",
        "it was changed by someone else; read it again",
    )
}

fn client_types_invalid(why: impl Into<String>) -> DomainError {
    DomainError::invalid(
        "oauth.client_authorization_details_types_invalid",
        "a client may ask for at most 20 types of authorization details, each a type of the \
         tenant, named once",
    )
    .with_detail(why)
}

impl ApplicationService {
    /// Keeps the types of authorization details in `types`: the use cases
    /// of types work through it, and the types a client may ask for are
    /// checked against it. Without it, no type can be registered and no
    /// client can be given one.
    #[must_use]
    pub fn with_authorization_details_types(
        mut self,
        types: Arc<dyn AuthorizationDetailsTypeStore>,
    ) -> Self {
        self.authorization_details_types = Some(types);
        self
    }

    fn types_store(&self) -> Result<&Arc<dyn AuthorizationDetailsTypeStore>, DomainError> {
        self.authorization_details_types.as_ref().ok_or_else(|| {
            DomainError::internal(
                "oauth.authorization_details_types_unavailable",
                "this installation keeps no types of authorization details",
            )
        })
    }

    /// Refuses `settings` whose `authorization_details_types` name a type
    /// the tenant does not have. The rest of their rule, at most 20, each
    /// named once, is the domain's.
    pub(super) async fn check_client_details_types(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &ClientSettings,
    ) -> Result<(), DomainError> {
        if settings.authorization_details_types.is_empty() {
            return Ok(());
        }
        let Some(store) = &self.authorization_details_types else {
            return Err(client_types_invalid(
                "this installation keeps no types of authorization details",
            ));
        };
        let known = store.list(uow).await?;
        if let Some(unknown) = settings
            .authorization_details_types
            .iter()
            .find(|name| !known.iter().any(|kind| kind.type_name() == name.as_str()))
        {
            let shown: String = unknown.chars().take(100).collect();
            return Err(client_types_invalid(format!(
                "{shown} is not a type of the tenant"
            )));
        }
        Ok(())
    }

    /// The type `id` of the resource server `resource_server`, read in
    /// `uow`: the resource server must be the tenant's, and the type one
    /// of it.
    async fn type_of(
        &self,
        uow: &mut dyn UnitOfWork,
        resource_server: ResourceServerId,
        id: AuthorizationDetailsTypeId,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        let store = self.types_store()?;
        if self
            .resource_servers
            .get(uow, resource_server)
            .await?
            .is_none()
        {
            return Err(resource_server_not_found());
        }
        store
            .get(uow, id)
            .await?
            .filter(|kind| kind.resource_server_id() == resource_server)
            .ok_or_else(authorization_details_type_not_found)
    }

    /// Registers a type of authorization details on a resource server of
    /// the tenant.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found`; the `Invalid` errors of
    /// the type, its schema and its display;
    /// `oauth.authorization_details_type_taken`; and
    /// `oauth.too_many_authorization_details_types` when the resource
    /// server has 20 or the tenant 200.
    pub async fn register_authorization_details_type(
        &self,
        tenant: &TenantContext,
        command: RegisterAuthorizationDetailsType,
        caller: Caller,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        let store = self.types_store()?;
        let kind = AuthorizationDetailsType::create(
            command.resource_server_id,
            &command.type_name,
            command.settings,
            self.clock.now(),
        )?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        if self
            .resource_servers
            .get(uow.as_mut(), command.resource_server_id)
            .await?
            .is_none()
        {
            return Err(resource_server_not_found());
        }
        let existing = store.list(uow.as_mut()).await?;
        if existing
            .iter()
            .any(|other| other.type_name() == kind.type_name())
        {
            return Err(authorization_details_type_taken());
        }
        let of_server = existing
            .iter()
            .filter(|other| other.resource_server_id() == command.resource_server_id)
            .count();
        if of_server >= MAX_TYPES_PER_RESOURCE_SERVER || existing.len() >= MAX_TYPES_PER_TENANT {
            return Err(too_many_types());
        }
        store.insert(uow.as_mut(), &kind).await?;
        self.record(
            uow.as_mut(),
            caller,
            &[kind.created_event(self.digest.as_ref())],
        )?;
        uow.commit().await?;
        Ok(kind)
    }

    /// Replaces the display and the schema of a type of a resource server.
    /// Settings equal to the current ones change nothing.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found`,
    /// `oauth.authorization_details_type_not_found`, the `Invalid` errors
    /// of the schema and the display, and
    /// `oauth.authorization_details_type_modified_concurrently`.
    pub async fn change_authorization_details_type(
        &self,
        tenant: &TenantContext,
        resource_server: ResourceServerId,
        id: AuthorizationDetailsTypeId,
        settings: AuthorizationDetailsTypeSettings,
        caller: Caller,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        let store = self.types_store()?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut kind = self.type_of(uow.as_mut(), resource_server, id).await?;
        if let Some(event) = kind.change(settings, self.clock.now(), self.digest.as_ref())? {
            store.update(uow.as_mut(), &kind).await?;
            self.record(uow.as_mut(), caller, &[event])?;
            uow.commit().await?;
        }
        Ok(kind)
    }

    /// Removes a type of a resource server, and removes it from the types
    /// every client of the tenant may ask for, at once.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found`,
    /// `oauth.authorization_details_type_not_found`, and
    /// `oauth.authorization_details_type_modified_concurrently` when it
    /// changed between its read and its removal.
    pub async fn remove_authorization_details_type(
        &self,
        tenant: &TenantContext,
        resource_server: ResourceServerId,
        id: AuthorizationDetailsTypeId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let store = self.types_store()?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        let kind = self.type_of(uow.as_mut(), resource_server, id).await?;
        if !store.delete(uow.as_mut(), &kind).await? {
            return Err(modified());
        }
        self.record(uow.as_mut(), caller, &[kind.removed_event()])?;
        uow.commit().await
    }

    /// The type `id` of a resource server of the tenant.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found` and
    /// `oauth.authorization_details_type_not_found`, a type of another
    /// resource server included.
    pub async fn authorization_details_type(
        &self,
        tenant: &TenantContext,
        resource_server: ResourceServerId,
        id: AuthorizationDetailsTypeId,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.type_of(uow.as_mut(), resource_server, id).await
    }

    /// The type `id` of the tenant, whichever its resource server is: for
    /// the command-line tool, which names a type by its identifier alone.
    ///
    /// # Errors
    ///
    /// Returns `oauth.authorization_details_type_not_found`.
    pub async fn authorization_details_type_by_id(
        &self,
        tenant: &TenantContext,
        id: AuthorizationDetailsTypeId,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        let store = self.types_store()?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        store
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(authorization_details_type_not_found)
    }

    /// The types of a resource server of the tenant, ordered by type.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found`.
    pub async fn authorization_details_types(
        &self,
        tenant: &TenantContext,
        resource_server: ResourceServerId,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        let store = self.types_store()?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        if self
            .resource_servers
            .get(uow.as_mut(), resource_server)
            .await?
            .is_none()
        {
            return Err(resource_server_not_found());
        }
        store.list_for(uow.as_mut(), resource_server).await
    }

    /// Checks one detail against a type of a resource server, as a request
    /// would but for whether a client may ask for the type, and answers
    /// the summary in each language of the type, or the first failure.
    /// Changes nothing.
    ///
    /// # Errors
    ///
    /// Returns `oauth.resource_server_not_found` and
    /// `oauth.authorization_details_type_not_found`; a detail the type
    /// refuses is the inner `Err`.
    pub async fn check_authorization_details_sample(
        &self,
        tenant: &TenantContext,
        resource_server: ResourceServerId,
        id: AuthorizationDetailsTypeId,
        detail: &Value,
    ) -> Result<Result<Summaries, DetailsFailure>, DomainError> {
        let kind = self
            .authorization_details_type(tenant, resource_server, id)
            .await?;
        Ok(check_sample(detail, &kind))
    }
}
