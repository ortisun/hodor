//! The use cases of a tenant's authorities for client certificates: an
//! administrator adds, reads and removes them.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Authorities for
//! client certificates", and Decision 0087.

use crate::application::ports::{CertificateCheck, ClientCertificateAuthorityStore};
use crate::domain::client_certificate::{
    ClientCertificateAuthority, ClientCertificateAuthorityId, MAX_CLIENT_CERTIFICATE_AUTHORITIES,
    certificate_der,
};
use crate::domain::event::OauthEvent;
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWork,
    UnitOfWorkFactory,
};
use std::fmt;
use std::sync::Arc;

fn authority_not_found() -> DomainError {
    DomainError::not_found(
        "oauth.client_certificate_authority_not_found",
        "the tenant has no such authority for client certificates",
    )
}

/// The ports [`ClientCertificateAuthorityService`] works through.
#[derive(Clone)]
pub struct ClientCertificateAuthorityPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores the authorities.
    pub authorities: Arc<dyn ClientCertificateAuthorityStore>,
    /// Reads the certificates.
    pub certificates: Arc<dyn CertificateCheck>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for ClientCertificateAuthorityPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertificateAuthorityPorts")
            .finish_non_exhaustive()
    }
}

/// The use cases of a tenant's authorities for client certificates.
#[derive(Clone)]
pub struct ClientCertificateAuthorityService {
    ports: ClientCertificateAuthorityPorts,
}

impl fmt::Debug for ClientCertificateAuthorityService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCertificateAuthorityService")
            .finish_non_exhaustive()
    }
}

impl ClientCertificateAuthorityService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: ClientCertificateAuthorityPorts) -> Self {
        Self { ports }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &OauthEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }

    /// Adds an authority, of `certificate` in PEM or as its DER encoding in
    /// base64.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_authority_invalid`,
    /// `oauth.client_certificate_authority_taken` for a certificate the
    /// tenant has, or `oauth.client_certificate_authority_too_many` for a
    /// twenty-first.
    pub async fn add(
        &self,
        tenant: &TenantContext,
        name: &str,
        certificate: &str,
        caller: Caller,
    ) -> Result<ClientCertificateAuthority, DomainError> {
        let der = certificate_der(certificate)?;
        let read = self.ports.certificates.authority(&der)?;
        let (authority, event) =
            ClientCertificateAuthority::new(name, read, self.ports.clock.now())?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.authorities.lock(uow.as_mut()).await?;
        let existing = self.ports.authorities.list(uow.as_mut()).await?;
        if existing
            .iter()
            .any(|kept| kept.certificate.fingerprint == authority.certificate.fingerprint)
        {
            return Err(taken());
        }
        if existing.len() >= MAX_CLIENT_CERTIFICATE_AUTHORITIES {
            return Err(DomainError::conflict(
                "oauth.client_certificate_authority_too_many",
                "a tenant has at most 20 authorities for client certificates",
            ));
        }
        self.ports
            .authorities
            .insert(uow.as_mut(), &authority)
            .await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(authority)
    }

    /// The tenant's authorities, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<ClientCertificateAuthority>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.authorities.list(uow.as_mut()).await
    }

    /// One authority of the tenant.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_authority_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        id: ClientCertificateAuthorityId,
    ) -> Result<ClientCertificateAuthority, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .authorities
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(authority_not_found)
    }

    /// Removes an authority: from the next request, no certificate it
    /// issued authenticates a client.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_authority_not_found`.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        id: ClientCertificateAuthorityId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let authority = self
            .ports
            .authorities
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(authority_not_found)?;
        if !self.ports.authorities.delete(uow.as_mut(), id).await? {
            return Err(authority_not_found());
        }
        self.record(uow.as_mut(), caller, &authority.removed_event())?;
        uow.commit().await
    }
}

/// The refusal of a certificate the tenant has already.
#[must_use]
pub(crate) fn taken() -> DomainError {
    DomainError::conflict(
        "oauth.client_certificate_authority_taken",
        "the tenant has this authority already",
    )
}
