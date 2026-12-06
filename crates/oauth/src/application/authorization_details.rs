//! What the use cases read of the tenant's types of authorization details:
//! the words the pages show a person, and the names discovery gives.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Rich
//! authorization requests".

use crate::application::ports::AuthorizationDetailsTypeStore;
use crate::domain::authorization_details::{
    AuthorizationDetails, AuthorizationDetailsType, ShownDetail,
};
use crate::domain::resource_server::ResourceServer;
use hodor_kernel::{DomainError, TenantContext, UnitOfWork, UnitOfWorkFactory};
use std::fmt;
use std::sync::Arc;

/// The tenant's types of authorization details, when the service was
/// given them; without them the tenant has none.
#[derive(Clone, Default)]
pub(crate) struct DetailsTypes(Option<Arc<dyn AuthorizationDetailsTypeStore>>);

impl fmt::Debug for DetailsTypes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetailsTypes").finish_non_exhaustive()
    }
}

impl DetailsTypes {
    /// The types `store` keeps.
    pub(crate) fn of(store: Arc<dyn AuthorizationDetailsTypeStore>) -> Self {
        Self(Some(store))
    }

    /// Every type of the tenant, ordered by type.
    pub(crate) async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        match &self.0 {
            Some(store) => store.list(uow).await,
            None => Ok(Vec::new()),
        }
    }

    /// `details` as the pages show them, with the names of `servers`.
    /// Nothing is read for none.
    pub(crate) async fn shown(
        &self,
        uow: &mut dyn UnitOfWork,
        servers: &[ResourceServer],
        details: &AuthorizationDetails,
    ) -> Result<Vec<ShownDetail>, DomainError> {
        if details.is_empty() {
            return Ok(Vec::new());
        }
        Ok(details.shown(&self.list(uow).await?, servers))
    }
}

/// The names of a tenant's types of authorization details, which discovery
/// gives as `authorization_details_types_supported`.
#[derive(Clone)]
pub struct AuthorizationDetailsTypeNames {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    types: Arc<dyn AuthorizationDetailsTypeStore>,
}

impl fmt::Debug for AuthorizationDetailsTypeNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationDetailsTypeNames")
            .finish_non_exhaustive()
    }
}

impl AuthorizationDetailsTypeNames {
    /// The names of the types `types` keeps.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        types: Arc<dyn AuthorizationDetailsTypeStore>,
    ) -> Self {
        Self {
            units_of_work,
            types,
        }
    }

    /// Every type of `tenant`, ordered by type; none when it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn names(&self, tenant: &TenantContext) -> Result<Vec<String>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let types = self.types.list(uow.as_mut()).await?;
        Ok(types
            .iter()
            .map(|kind| kind.type_name().to_owned())
            .collect())
    }
}
