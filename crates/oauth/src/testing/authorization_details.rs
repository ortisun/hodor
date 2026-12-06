//! Types of authorization details kept in memory.

use super::{InMemoryClients, InMemoryResourceServers, lock, modified};
use crate::api::{
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSnapshot,
    AuthorizationDetailsTypeStore, Client, ClientSnapshot, ResourceServerId,
};
use hodor_kernel::{DomainError, TenantId, UnitOfWork};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Types of authorization details kept in memory. They know the resource
/// servers they belong to and the clients that may ask for them, as the
/// database knows its references.
#[derive(Debug, Clone)]
pub struct InMemoryAuthorizationDetailsTypes {
    resource_servers: InMemoryResourceServers,
    clients: InMemoryClients,
    rows: Arc<Mutex<BTreeMap<(TenantId, AuthorizationDetailsTypeId), AuthorizationDetailsType>>>,
}

impl InMemoryAuthorizationDetailsTypes {
    /// Types of the resource servers in `resource_servers`, which removing
    /// a type takes from the clients in `clients`.
    #[must_use]
    pub fn new(resource_servers: &InMemoryResourceServers, clients: &InMemoryClients) -> Self {
        Self {
            resource_servers: resource_servers.clone(),
            clients: clients.clone(),
            rows: Arc::default(),
        }
    }

    fn of_tenant(&self, tenant: TenantId) -> Vec<AuthorizationDetailsType> {
        let mut found: Vec<AuthorizationDetailsType> = lock(&self.rows)
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, kind)| kind.clone())
            .collect();
        found.sort_by(|a, b| a.type_name().cmp(b.type_name()));
        found
    }
}

#[async_trait::async_trait]
impl AuthorizationDetailsTypeStore for InMemoryAuthorizationDetailsTypes {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !lock(&self.resource_servers.rows).contains_key(&(tenant, kind.resource_server_id())) {
            return Err(DomainError::not_found(
                "oauth.resource_server_not_found",
                "there is no such resource server",
            ));
        }
        let mut rows = lock(&self.rows);
        if rows
            .iter()
            .any(|((owner, _), other)| *owner == tenant && other.type_name() == kind.type_name())
        {
            return Err(DomainError::conflict(
                "oauth.authorization_details_type_taken",
                "this tenant already has a type of authorization details with this type",
            ));
        }
        rows.insert((tenant, kind.id()), kind.clone());
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), kind.id());
        let mut rows = lock(&self.rows);
        let version = kind.snapshot().version;
        match rows.get(&key) {
            Some(stored) if stored.snapshot().version == version => {
                rows.insert(
                    key,
                    AuthorizationDetailsType::from_snapshot(AuthorizationDetailsTypeSnapshot {
                        version: version + 1,
                        ..kind.snapshot().clone()
                    }),
                );
                Ok(())
            }
            _ => Err(modified(
                "oauth.authorization_details_type_modified_concurrently",
            )),
        }
    }

    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let key = (tenant, kind.id());
        {
            let mut rows = lock(&self.rows);
            match rows.get(&key) {
                Some(stored) if stored.snapshot().version == kind.snapshot().version => {
                    rows.remove(&key);
                }
                _ => return Ok(false),
            }
        }
        let mut clients = lock(&self.clients.rows);
        for ((owner, _), client) in clients.iter_mut() {
            if *owner != tenant {
                continue;
            }
            let state = client.snapshot();
            if state
                .settings
                .authorization_details_types
                .iter()
                .any(|name| name == kind.type_name())
            {
                let mut changed: ClientSnapshot = state.clone();
                changed
                    .settings
                    .authorization_details_types
                    .retain(|name| name != kind.type_name());
                changed.version += 1;
                *client = Client::from_snapshot(changed);
            }
        }
        Ok(true)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuthorizationDetailsTypeId,
    ) -> Result<Option<AuthorizationDetailsType>, DomainError> {
        Ok(lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn list_for(
        &self,
        uow: &mut dyn UnitOfWork,
        resource_server: ResourceServerId,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        Ok(self
            .of_tenant(uow.tenant().tenant_id())
            .into_iter()
            .filter(|kind| kind.resource_server_id() == resource_server)
            .collect())
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        Ok(self.of_tenant(uow.tenant().tenant_id()))
    }
}

/// Details a contract writes and reads back, member for member.
pub(crate) fn a_payment() -> crate::api::AuthorizationDetails {
    crate::api::AuthorizationDetails::from_checked(vec![serde_json::json!({
        "type": "payment_initiation",
        "instructedAmount": {"currency": "EUR", "amount": "123.50"},
        "creditorName": "Merchant A",
        "remittance": ["invoice 1", "invoice 2"],
    })])
}
