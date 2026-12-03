//! A tenant's authorities for client certificates, kept in memory.

use super::lock;
use crate::api::{
    ClientCertificateAuthority, ClientCertificateAuthorityId, ClientCertificateAuthorityStore,
};
use hodor_kernel::{DomainError, TenantId, UnitOfWork};
use std::sync::{Arc, Mutex};

/// Authorities for client certificates kept in memory, oldest first.
#[derive(Debug, Clone, Default)]
pub struct InMemoryClientCertificateAuthorities {
    rows: Arc<Mutex<Vec<(TenantId, ClientCertificateAuthority)>>>,
}

#[async_trait::async_trait]
impl ClientCertificateAuthorityStore for InMemoryClientCertificateAuthorities {
    async fn lock(&self, _uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        Ok(())
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        authority: &ClientCertificateAuthority,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        if rows.iter().any(|(owner, kept)| {
            *owner == tenant && kept.certificate.fingerprint == authority.certificate.fingerprint
        }) {
            return Err(DomainError::conflict(
                "oauth.client_certificate_authority_taken",
                "the tenant has this authority already",
            ));
        }
        rows.push((tenant, authority.clone()));
        Ok(())
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<ClientCertificateAuthority>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .filter(|(owner, _)| *owner == tenant)
            .map(|(_, authority)| authority.clone())
            .collect())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientCertificateAuthorityId,
    ) -> Result<Option<ClientCertificateAuthority>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|(owner, authority)| *owner == tenant && authority.id == id)
            .map(|(_, authority)| authority.clone()))
    }

    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientCertificateAuthorityId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        let before = rows.len();
        rows.retain(|(owner, authority)| !(*owner == tenant && authority.id == id));
        Ok(rows.len() < before)
    }
}
