//! Software statements at the registration endpoint: the issuers a tenant
//! trusts, as its administrators name them, and how a statement of one is
//! checked.
//!
//! See `docs/architecture/contexts/oauth.md`, "Software statements", and
//! Decision 0085.

use super::ClientRegistrationService;
use crate::application::client_keys::ClientKeySets;
use crate::application::service::{jwks_address_forbidden, refused_jwks_address};
use crate::domain::client_metadata::software_statement_unapproved;
use crate::domain::software_statement::{
    IssuerKeys, MAX_SOFTWARE_STATEMENT_ISSUERS, NewSoftwareStatementIssuer,
    SoftwareStatementIssuer, SoftwareStatementIssuerId, check_software_statement, issuer_not_found,
    issuer_taken, statement_issuer, too_many_issuers,
};
use hodor_kernel::{
    Caller, DestinationCheck, DomainError, SignatureVerifier, TenantContext, UnitOfWork,
};
use serde_json::{Map, Value};
use std::fmt;
use std::sync::Arc;

/// Stores the issuers of software statements a tenant trusts.
#[async_trait::async_trait]
pub trait SoftwareStatementIssuerStore: Send + Sync {
    /// Stores a new issuer.
    ///
    /// # Errors
    ///
    /// Returns `oauth.software_statement_issuer_taken` if the tenant names
    /// an issuer with the same `iss` already.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &SoftwareStatementIssuer,
    ) -> Result<(), DomainError>;

    /// An issuer of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError>;

    /// The issuer of the tenant whose statements hold this `iss`, compared
    /// exactly.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError>;

    /// Every issuer of the tenant, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<SoftwareStatementIssuer>, DomainError>;

    /// Removes an issuer of the tenant. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<bool, DomainError>;
}

/// What software statements are read with.
#[derive(Clone)]
pub struct SoftwareStatementPorts {
    /// Stores the issuers the tenants trust.
    pub issuers: Arc<dyn SoftwareStatementIssuerStore>,
    /// Checks a statement's signature.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// The keys at the issuers' addresses, kept as clients' are. Without
    /// it, an issuer at an address has no keys, and its statements are
    /// refused.
    pub key_sets: Option<ClientKeySets>,
    /// Checks an issuer's key set address for a public destination when it
    /// is named. Without it, no issuer can be named with an address.
    pub destinations: Option<Arc<dyn DestinationCheck>>,
}

impl fmt::Debug for SoftwareStatementPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareStatementPorts")
            .finish_non_exhaustive()
    }
}

fn not_wired() -> DomainError {
    DomainError::internal(
        "oauth.software_statements_not_wired",
        "this server reads no software statements",
    )
}

impl ClientRegistrationService {
    fn statement_ports(&self) -> Result<&SoftwareStatementPorts, DomainError> {
        self.statements.as_ref().ok_or_else(not_wired)
    }

    /// Names an issuer of software statements the tenant trusts.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error for an issuer, a name, keys or an
    /// address that break their rule, among them
    /// `oauth.client_jwks_uri_forbidden` for an address that leads
    /// somewhere Hodor may not call; `oauth.software_statement_issuer_taken`
    /// for an issuer the tenant already names; and
    /// `oauth.too_many_software_statement_issuers` for a twenty-first.
    pub async fn add_issuer(
        &self,
        tenant: &TenantContext,
        new: NewSoftwareStatementIssuer,
        caller: Caller,
    ) -> Result<SoftwareStatementIssuer, DomainError> {
        let ports = self.statement_ports()?;
        let (issuer, event) = SoftwareStatementIssuer::create(new, self.ports.clock.now())?;
        if let Some(address) = issuer.jwks_uri() {
            let destinations = ports
                .destinations
                .as_ref()
                .ok_or_else(jwks_address_forbidden)?;
            destinations
                .check(address)
                .await
                .map_err(refused_jwks_address)?;
        }
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        if ports
            .issuers
            .find(uow.as_mut(), issuer.issuer())
            .await?
            .is_some()
        {
            return Err(issuer_taken());
        }
        if ports.issuers.list(uow.as_mut()).await?.len() >= MAX_SOFTWARE_STATEMENT_ISSUERS {
            return Err(too_many_issuers());
        }
        ports.issuers.insert(uow.as_mut(), &issuer).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(issuer)
    }

    /// Removes an issuer: its statements are refused from then on.
    ///
    /// # Errors
    ///
    /// Returns `oauth.software_statement_issuer_not_found` if the tenant
    /// names no such issuer.
    pub async fn remove_issuer(
        &self,
        tenant: &TenantContext,
        id: SoftwareStatementIssuerId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let ports = self.statement_ports()?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let issuer = ports
            .issuers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(issuer_not_found)?;
        if !ports.issuers.remove(uow.as_mut(), id).await? {
            return Err(issuer_not_found());
        }
        self.record(uow.as_mut(), caller, &issuer.removed())?;
        uow.commit().await?;
        Ok(())
    }

    /// An issuer the tenant trusts.
    ///
    /// # Errors
    ///
    /// Returns `oauth.software_statement_issuer_not_found` if the tenant
    /// names no such issuer.
    pub async fn issuer(
        &self,
        tenant: &TenantContext,
        id: SoftwareStatementIssuerId,
    ) -> Result<SoftwareStatementIssuer, DomainError> {
        let ports = self.statement_ports()?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        ports
            .issuers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(issuer_not_found)
    }

    /// Every issuer the tenant trusts, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn issuers(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<SoftwareStatementIssuer>, DomainError> {
        let ports = self.statement_ports()?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        ports.issuers.list(uow.as_mut()).await
    }

    /// The issuer a statement names, among those the tenant trusts, read
    /// in the unit of work that admits the registration.
    ///
    /// # Errors
    ///
    /// `oauth.software_statement_invalid` for a statement whose `iss`
    /// cannot be read, and `oauth.software_statement_unapproved` for one
    /// whose issuer the tenant does not name.
    pub async fn issuer_of(
        &self,
        uow: &mut dyn UnitOfWork,
        statement: &str,
    ) -> Result<SoftwareStatementIssuer, DomainError> {
        let named = statement_issuer(statement)?;
        let Some(ports) = &self.statements else {
            return Err(software_statement_unapproved());
        };
        ports
            .issuers
            .find(uow, &named)
            .await?
            .ok_or_else(software_statement_unapproved)
    }

    /// Whether the tenant still names the issuer of a statement already
    /// checked.
    pub(super) async fn still_trusted(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<(), DomainError> {
        let Some(ports) = &self.statements else {
            return Err(software_statement_unapproved());
        };
        ports
            .issuers
            .get(uow, id)
            .await?
            .map(|_| ())
            .ok_or_else(software_statement_unapproved)
    }

    /// Checks a statement of `issuer`, which the tenant trusts, with its
    /// keys: those Hodor keeps, or those at its address, fetched first if
    /// none young enough are kept. Called outside any unit of work, since
    /// it may wait on the issuer's address. Answers the statement's claims.
    ///
    /// # Errors
    ///
    /// `oauth.software_statement_invalid`, whose detail says which rule
    /// the statement broke.
    pub async fn check_statement(
        &self,
        tenant: &TenantContext,
        issuer: &SoftwareStatementIssuer,
        statement: &str,
    ) -> Result<Map<String, Value>, DomainError> {
        let ports = self.statement_ports()?;
        let keys = match (&issuer.snapshot().keys, &ports.key_sets) {
            (IssuerKeys::Kept(keys), _) => keys.clone(),
            (IssuerKeys::Address(address), Some(sets)) => {
                sets.of_issuer(tenant.tenant_id(), issuer.id(), address, statement)
                    .await
            }
            (IssuerKeys::Address(_), None) => Vec::new(),
        };
        check_software_statement(
            statement,
            &keys,
            self.ports.clock.now(),
            ports.verifier.as_ref(),
        )
    }
}
