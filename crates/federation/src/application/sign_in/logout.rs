//! Keep an upstream SAML session only after its verified sign-in succeeds.
//! The transaction may still have other authentication factors to complete.
use super::{
    ExternalSignIn, IdentityProvider, KeptAnswer, PendingAuthorization, ProviderId, TransactionId,
};
use crate::domain::provider::SamlSettings;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hodor_kernel::{
    DomainError, SealedSecret, Secret, TenantContext, Timestamp, UnitOfWork, UserId,
};
use hodor_saml::{Assertion, ServiceProvider};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

const PENDING: &str = "federation.saml_pending_logout";
/// Purpose of the sealed upstream identifiers for a verified SAML sign-in.
pub const SAML_SESSION_PURPOSE: &str = "federation.saml_session";
const CLAIM: &str = "saml.logout";

/// Opaque association kept by the storage adapter.
#[derive(Debug)]
pub struct SamlAssociation {
    pub provider: ProviderId,
    pub transaction: TransactionId,
    pub user: UserId,
    pub binding: SealedSecret,
    pub expires: Timestamp,
}

/// All operations take place within a single tenant.
#[async_trait::async_trait]
pub trait SamlSessionStore: Send + Sync {
    /// # Errors
    /// Returns an error on storage failure.
    async fn stage(
        &self,
        uow: &mut dyn UnitOfWork,
        row: &SamlAssociation,
        now: Timestamp,
    ) -> Result<(), DomainError>;
    /// # Errors
    /// Returns an error on storage failure.
    async fn activate(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        user: UserId,
        session: Uuid,
        now: Timestamp,
        expires: Timestamp,
    ) -> Result<(), DomainError>;
    /// # Errors
    /// Returns an error on storage failure.
    async fn current(
        &self,
        uow: &mut dyn UnitOfWork,
        session: Uuid,
        now: Timestamp,
    ) -> Result<Option<SamlAssociation>, DomainError>;
    /// # Errors
    /// Returns an error on storage failure.
    async fn consume(
        &self,
        uow: &mut dyn UnitOfWork,
        session: Uuid,
        transaction: TransactionId,
        version: u32,
    ) -> Result<bool, DomainError>;
}

/// The identifiers from the verified assertion, never from a browser parameter.
#[derive(Serialize, Deserialize)]
pub struct Upstream {
    pub entity: String,
    pub issuer: String,
    pub address: String,
    pub alias: String,
    pub index: String,
    pub format: String,
    pub subject: String,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream").finish_non_exhaustive()
    }
}

impl Upstream {
    pub(crate) fn from_assertion(
        provider: &IdentityProvider,
        settings: &SamlSettings,
        sp: &ServiceProvider,
        assertion: &Assertion,
    ) -> Option<Self> {
        let index = assertion.session_index()?;
        let format = assertion.name_id_format()?;
        if [index, format]
            .iter()
            .any(|s| s.is_empty() || s.len() > 1024 || s.chars().any(char::is_control))
        {
            return None;
        }
        Some(Self {
            entity: sp.entity_id().to_owned(),
            issuer: provider.snapshot().settings.issuer.clone(),
            address: settings.single_logout_address.clone()?,
            alias: provider.alias().as_str().to_owned(),
            index: index.to_owned(),
            format: format.to_owned(),
            subject: assertion.name_id().to_owned(),
        })
    }
}

fn invalid() -> DomainError {
    DomainError::internal(
        "federation.saml_session_invalid",
        "an upstream session could not be read",
    )
}

/// The active provider and the registration that must still be current.
#[derive(Debug)]
pub struct UpstreamSession {
    pub peer: Upstream,
    pub settings: SamlSettings,
    transaction: TransactionId,
    version: u32,
    session: Uuid,
}

impl ExternalSignIn {
    /// Track the upstream session when single logout is enabled.
    #[must_use]
    pub fn with_saml_sessions(mut self, store: Arc<dyn SamlSessionStore>) -> Self {
        self.saml_sessions = Some(store);
        self
    }

    // Keep the verified session index sealed even during the short window
    // between the browser POST and the callback carrying its receipt.
    pub(super) async fn pending_logout(
        &self,
        tenant: &TenantContext,
        pending: &PendingAuthorization,
        peer: Option<Upstream>,
    ) -> Result<Option<(String, String)>, DomainError> {
        let Some(peer) = peer else { return Ok(None) };
        let bytes = serde_json::to_vec(&(
            pending.transaction_id.to_string(),
            pending.provider_id.to_string(),
            peer,
        ))
        .map_err(|_| invalid())?;
        let sealed = self
            .secrets
            .seal(tenant, PENDING, &Secret::from(bytes))
            .await?;
        Ok(Some((
            CLAIM.to_owned(),
            URL_SAFE_NO_PAD.encode(sealed.as_bytes()),
        )))
    }

    pub(super) async fn stage_saml(
        &self,
        tenant: &TenantContext,
        pending: &PendingAuthorization,
        user: UserId,
    ) -> Result<(), DomainError> {
        let (Some(store), Some(KeptAnswer::Verified { claims, .. })) =
            (&self.saml_sessions, &pending.kept_answer)
        else {
            return Ok(());
        };
        let Some(data) = claims.get(CLAIM) else {
            return Ok(());
        };
        let stored = URL_SAFE_NO_PAD.decode(data).map_err(|_| invalid())?;
        let plain = self
            .secrets
            .open(tenant, PENDING, &SealedSecret::from_stored(stored))
            .await?;
        let (transaction, provider, peer): (String, String, Upstream) =
            serde_json::from_slice(plain.expose()).map_err(|_| invalid())?;
        if transaction != pending.transaction_id.to_string()
            || provider != pending.provider_id.to_string()
        {
            return Err(invalid());
        }
        let bytes = serde_json::to_vec(&(transaction, provider, user.to_string(), peer))
            .map_err(|_| invalid())?;
        let binding = self
            .secrets
            .seal(tenant, SAML_SESSION_PURPOSE, &Secret::from(bytes))
            .await?;
        let row = SamlAssociation {
            provider: pending.provider_id,
            transaction: pending.transaction_id,
            user,
            binding,
            expires: pending.expires_at,
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        store.stage(uow.as_mut(), &row, self.clock.now()).await?;
        uow.commit().await
    }

    /// Attach a verified upstream identity to a fully authenticated session.
    ///
    /// # Errors
    /// Returns an error on storage failure.
    pub async fn activate_saml(
        &self,
        tenant: &TenantContext,
        transaction: TransactionId,
        user: UserId,
        session: Uuid,
        expires: Timestamp,
    ) -> Result<(), DomainError> {
        let Some(store) = &self.saml_sessions else {
            return Ok(());
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        store
            .activate(
                uow.as_mut(),
                transaction,
                user,
                session,
                self.clock.now(),
                expires,
            )
            .await?;
        uow.commit().await
    }

    /// Read the current provider and its signing pins only for the active association.
    ///
    /// # Errors
    /// Returns an error if storage or the sealed identity cannot be read.
    pub async fn upstream(
        &self,
        tenant: &TenantContext,
        session: Uuid,
    ) -> Result<Option<UpstreamSession>, DomainError> {
        let Some(store) = &self.saml_sessions else {
            return Ok(None);
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(row) = store
            .current(uow.as_mut(), session, self.clock.now())
            .await?
        else {
            return Ok(None);
        };
        drop(uow);
        let provider = self.federation.provider(tenant, row.provider).await?;
        let state = provider.snapshot();
        let Some(settings) = &state.settings.saml else {
            return Ok(None);
        };
        let data = self
            .secrets
            .open(tenant, SAML_SESSION_PURPOSE, &row.binding)
            .await?;
        let (transaction, provider_id, user, peer): (String, String, String, Upstream) =
            serde_json::from_slice(data.expose()).map_err(|_| invalid())?;
        if !provider.is_enabled()
            || transaction != row.transaction.to_string()
            || provider_id != row.provider.to_string()
            || user != row.user.to_string()
            || peer.issuer != state.settings.issuer
            || peer.alias != provider.alias().as_str()
            || settings.single_logout_address.as_deref() != Some(peer.address.as_str())
        {
            return Ok(None);
        }
        Ok(Some(UpstreamSession {
            peer,
            settings: settings.clone(),
            transaction: row.transaction,
            version: state.version,
            session,
        }))
    }

    /// Consume an upstream initiation once under the same provider version.
    ///
    /// # Errors
    /// Returns an error on storage failure.
    pub async fn consume_upstream(
        &self,
        tenant: &TenantContext,
        upstream: &UpstreamSession,
    ) -> Result<bool, DomainError> {
        let Some(store) = &self.saml_sessions else {
            return Ok(false);
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        let consumed = store
            .consume(
                uow.as_mut(),
                upstream.session,
                upstream.transaction,
                upstream.version,
            )
            .await?;
        uow.commit().await?;
        Ok(consumed)
    }
}
