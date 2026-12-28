//! The guards of the administration interface: claiming an idempotency
//! key and keeping its answer, and locking a resource while it changes.
//!
//! See `docs/architecture/contexts/tenant.md`, "Guards of the
//! administration interface", and Decision 0109.

use crate::domain::guards::{
    Fingerprint, IDEMPOTENCY_ANSWER_PURPOSE, IDEMPOTENCY_CLAIM_LIFETIME, IDEMPOTENCY_KEY_LIFETIME,
    IdempotencyKey, RESOURCE_LOCK_LIFETIME, tag_of,
};
use hodor_kernel::{
    Clock, Digest, DomainError, SealedSecret, Secret, SecretBox, TenantContext, Timestamp,
    UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

hodor_kernel::define_id!(
    /// Identifies one claim of an idempotency key, so that only the
    /// request that claimed it keeps its answer or gives it back.
    ClaimId
);

hodor_kernel::define_id!(
    /// Identifies the request holding a lock of a resource.
    LockHolderId
);

/// A claim to make: a caller's key, for a request, at a moment.
#[derive(Debug, Clone)]
pub struct NewClaim<'a> {
    /// The claim's own identifier.
    pub id: ClaimId,
    /// Who sends the request.
    pub caller: UserId,
    /// The key.
    pub key: &'a IdempotencyKey,
    /// What the request asks.
    pub fingerprint: Fingerprint,
    /// Now: a key whose day passed, or whose claim passed without an
    /// answer, before this moment may be claimed again.
    pub now: Timestamp,
    /// Until when the claim holds the key.
    pub claimed_until: Timestamp,
    /// Until when the key is kept.
    pub expires_at: Timestamp,
}

/// A key as it is stored, when a claim did not take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKey {
    /// What its first request asked.
    pub fingerprint: Fingerprint,
    /// The status of its answer, once answered.
    pub status: Option<u16>,
    /// Its answer, sealed, once answered, if it could be sealed.
    pub sealed_answer: Option<SealedSecret>,
}

/// What a store answers to a claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredClaim {
    /// The key was free, and is now this claim's.
    Claimed,
    /// The key is held by an earlier request, answered or not.
    Held(StoredKey),
}

/// The idempotency keys of the administration interface, one per tenant,
/// caller and key.
#[async_trait::async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Claims a key, in the tenant of the unit of work: makes it, or takes
    /// it over when its day passed or its claim passed without an answer.
    /// Otherwise answers it as it is.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: &NewClaim<'_>,
    ) -> Result<StoredClaim, DomainError>;

    /// Keeps the answer of a claim, if the key is still that claim's.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: ClaimId,
        status: u16,
        sealed_answer: Option<&SealedSecret>,
        at: Timestamp,
    ) -> Result<(), DomainError>;

    /// Gives a claimed key back, if it is still that claim's.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn release(&self, uow: &mut dyn UnitOfWork, claim: ClaimId) -> Result<(), DomainError>;
}

/// The locks of the resources the administration interface is changing.
#[async_trait::async_trait]
pub trait ResourceLocks: Send + Sync {
    /// Takes the lock of `resource` for `holder` until `until`, in the
    /// tenant of the unit of work, if nobody holds it or its holder's time
    /// passed before `now`. Answers whether it was taken.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool, DomainError>;

    /// Gives the lock of `resource` back, if `holder` still holds it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn give_back(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
    ) -> Result<(), DomainError>;
}

/// A successful answer, as it is kept and answered again.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptAnswer {
    /// Its status, from 200 to 299.
    pub status: u16,
    /// Its `Location`, if it had one.
    pub location: Option<String>,
    /// Its body, which may show a secret once.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for KeptAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeptAnswer")
            .field("status", &self.status)
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl KeptAnswer {
    /// The bytes that are sealed: the length of the location in four
    /// bytes, the location, and the body.
    fn to_bytes(&self) -> Vec<u8> {
        let location = self.location.as_deref().unwrap_or_default().as_bytes();
        let length = u32::try_from(location.len()).unwrap_or(u32::MAX);
        let mut bytes = Vec::with_capacity(4 + location.len() + self.body.len());
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(location);
        bytes.extend_from_slice(&self.body);
        bytes
    }

    fn from_bytes(status: u16, bytes: &[u8]) -> Option<Self> {
        let (length, rest) = bytes.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let location = rest.get(..length)?;
        let body = rest.get(length..)?;
        Some(Self {
            status,
            location: (!location.is_empty())
                .then(|| String::from_utf8(location.to_vec()).ok())
                .flatten(),
            body: body.to_vec(),
        })
    }
}

/// What came of claiming a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The key is this request's: run it, then keep its answer or give
    /// the key back.
    Claimed(ClaimId),
    /// The same request was answered: answer it again.
    Answered(KeptAnswer),
    /// The same request is still being answered.
    InProgress,
    /// The same request was answered, and its answer could not be kept.
    AnswerNotKept,
    /// The key was used for another request.
    Reused,
}

/// A lock taken, to give back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    resource: String,
    holder: LockHolderId,
}

/// The ports of [`InterfaceGuards`].
#[derive(Clone)]
pub struct InterfaceGuardPorts {
    /// Units of work, one per step.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The idempotency keys.
    pub keys: Arc<dyn IdempotencyStore>,
    /// The locks of resources.
    pub locks: Arc<dyn ResourceLocks>,
    /// Seals kept answers. `None` when the installation has no keys to
    /// seal with: keys are claimed, and no answer is kept.
    pub secrets: Option<Arc<dyn SecretBox>>,
    /// Fingerprints and tags.
    pub digest: Arc<dyn Digest>,
    /// Now.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for InterfaceGuardPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceGuardPorts")
            .field("sealing", &self.secrets.is_some())
            .finish_non_exhaustive()
    }
}

/// The use case that guards the requests of the administration interface.
#[derive(Clone)]
pub struct InterfaceGuards {
    ports: InterfaceGuardPorts,
}

impl std::fmt::Debug for InterfaceGuards {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterfaceGuards").finish_non_exhaustive()
    }
}

impl InterfaceGuards {
    /// The use case on its ports.
    #[must_use]
    pub const fn new(ports: InterfaceGuardPorts) -> Self {
        Self { ports }
    }

    /// The tag of a version of a resource whose read answered `body`.
    #[must_use]
    pub fn tag(&self, body: &[u8]) -> String {
        tag_of(self.ports.digest.as_ref(), body)
    }

    /// The fingerprint of a request.
    #[must_use]
    pub fn fingerprint(&self, method: &str, path: &str, body: &[u8]) -> Fingerprint {
        Fingerprint::of(self.ports.digest.as_ref(), method, path, body)
    }

    /// Claims `key` for `caller`'s request, or says what the key holds.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or `secret.unreadable` if a
    /// kept answer does not open.
    pub async fn claim(
        &self,
        tenant: &TenantContext,
        caller: UserId,
        key: &IdempotencyKey,
        fingerprint: Fingerprint,
    ) -> Result<Claim, DomainError> {
        let now = self.ports.clock.now();
        let id = ClaimId::generate();
        let claim = NewClaim {
            id,
            caller,
            key,
            fingerprint,
            now,
            claimed_until: now + IDEMPOTENCY_CLAIM_LIFETIME,
            expires_at: now + IDEMPOTENCY_KEY_LIFETIME,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let stored = self.ports.keys.claim(uow.as_mut(), &claim).await?;
        uow.commit().await?;
        let held = match stored {
            StoredClaim::Claimed => return Ok(Claim::Claimed(id)),
            StoredClaim::Held(held) => held,
        };
        if held.fingerprint != fingerprint {
            return Ok(Claim::Reused);
        }
        let Some(status) = held.status else {
            return Ok(Claim::InProgress);
        };
        let (Some(sealed), Some(secrets)) = (held.sealed_answer, &self.ports.secrets) else {
            return Ok(Claim::AnswerNotKept);
        };
        let opened = secrets
            .open(tenant, IDEMPOTENCY_ANSWER_PURPOSE, &sealed)
            .await?;
        KeptAnswer::from_bytes(status, opened.expose())
            .map(Claim::Answered)
            .ok_or_else(|| {
                DomainError::internal(
                    "tenant.stored_data_invalid",
                    "a kept answer could not be read",
                )
            })
    }

    /// Keeps the successful answer of a claim, sealed when the
    /// installation can seal it.
    ///
    /// # Errors
    ///
    /// Returns an error if sealing or storage fails.
    pub async fn keep(
        &self,
        tenant: &TenantContext,
        claim: ClaimId,
        answer: &KeptAnswer,
    ) -> Result<(), DomainError> {
        let sealed = match &self.ports.secrets {
            Some(secrets) => Some(
                secrets
                    .seal(
                        tenant,
                        IDEMPOTENCY_ANSWER_PURPOSE,
                        &Secret::new(answer.to_bytes()),
                    )
                    .await?,
            ),
            None => None,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .keys
            .answer(
                uow.as_mut(),
                claim,
                answer.status,
                sealed.as_ref(),
                self.ports.clock.now(),
            )
            .await?;
        uow.commit().await
    }

    /// Gives a claimed key back, after a request that made nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn give_back(
        &self,
        tenant: &TenantContext,
        claim: ClaimId,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.keys.release(uow.as_mut(), claim).await?;
        uow.commit().await
    }

    /// Takes the lock of `resource`, once, if nobody holds it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn lock(
        &self,
        tenant: &TenantContext,
        resource: &str,
    ) -> Result<Option<Lock>, DomainError> {
        let now = self.ports.clock.now();
        let holder = LockHolderId::generate();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let taken = self
            .ports
            .locks
            .take(
                uow.as_mut(),
                resource,
                holder,
                now,
                now + RESOURCE_LOCK_LIFETIME,
            )
            .await?;
        uow.commit().await?;
        Ok(taken.then(|| Lock {
            resource: resource.to_owned(),
            holder,
        }))
    }

    /// Gives a lock back.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn unlock(&self, tenant: &TenantContext, lock: Lock) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .locks
            .give_back(uow.as_mut(), &lock.resource, lock.holder)
            .await?;
        uow.commit().await
    }
}

#[cfg(test)]
mod tests {
    use super::KeptAnswer;

    #[test]
    fn a_kept_answer_reads_back_as_it_was() {
        for answer in [
            KeptAnswer {
                status: 201,
                location: Some("/tenants/acme/api/v1/administration/users/1".to_owned()),
                body: b"{\"id\":\"1\"}".to_vec(),
            },
            KeptAnswer {
                status: 200,
                location: None,
                body: Vec::new(),
            },
        ] {
            assert_eq!(
                KeptAnswer::from_bytes(answer.status, &answer.to_bytes()),
                Some(answer)
            );
        }
        assert_eq!(KeptAnswer::from_bytes(200, &[0, 0]), None);
        assert_eq!(KeptAnswer::from_bytes(200, &[0, 0, 0, 9, b'a']), None);
    }
}
