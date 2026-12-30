//! WebAuthn credentials: the port and the use cases.

use crate::domain::webauthn::{
    AssertionCheck, AssertionKind, AssertionResponse, Challenge, CreationOptions,
    PendingRegistration, RegistrationResponse, RelyingParty, RequestOptions, WebAuthnCredential,
    WebAuthnCredentialId, WebAuthnEvent, WebAuthnRegistrationId, check_assertion,
    check_registration, creation_options, credential_name, passkey_request_options,
    request_options,
};
use hodor_kernel::{
    Caller, Clock, Digest, DomainError, EventEnvelope, EventMetadata, RandomSource,
    SignatureVerifier, TenantContext, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

/// Stores WebAuthn credentials and pending registrations. Every method
/// works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait WebAuthnStore: Send + Sync {
    /// Stores a pending registration.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert_registration(
        &self,
        uow: &mut dyn UnitOfWork,
        registration: &PendingRegistration,
    ) -> Result<(), DomainError>;

    /// Removes a pending registration and returns it, if it was there. Of
    /// any number of callers at once, one gets it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take_registration(
        &self,
        uow: &mut dyn UnitOfWork,
        id: WebAuthnRegistrationId,
    ) -> Result<Option<PendingRegistration>, DomainError>;

    /// Stores a new credential.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` with code `credential.webauthn_credential_exists`
    /// if the tenant already has a credential with its identifier.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        credential: &WebAuthnCredential,
    ) -> Result<(), DomainError>;

    /// A user's credentials, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<WebAuthnCredential>, DomainError>;

    /// The tenant's credential with the identifier the authenticator made,
    /// whoever it belongs to.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_by_credential_id(
        &self,
        uow: &mut dyn UnitOfWork,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, DomainError>;

    /// Stores the counter, backup state and last use of a credential, only
    /// if its stored counter is still `previous_count`. Returns whether it
    /// was stored.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn record_use(
        &self,
        uow: &mut dyn UnitOfWork,
        credential: &WebAuthnCredential,
        previous_count: u32,
    ) -> Result<bool, DomainError>;

    /// Gives one of a user's credentials a new name. Answers whether the
    /// user has a credential with this identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn rename(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        id: WebAuthnCredentialId,
        name: &str,
    ) -> Result<bool, DomainError>;

    /// Removes one of a user's credentials. Answers whether the user had a
    /// credential with this identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        id: WebAuthnCredentialId,
    ) -> Result<bool, DomainError>;
}

/// A registration that was just asked for.
#[derive(Debug, Clone)]
pub struct BegunRegistration {
    /// Refers to it when it is finished.
    pub id: WebAuthnRegistrationId,
    /// What the browser passes to the authenticator.
    pub options: CreationOptions,
}

/// A challenge for a user's credentials.
#[derive(Debug, Clone)]
pub struct AssertionChallenge {
    /// What the answer must sign; to be kept by the caller until the
    /// answer arrives, and used once.
    pub challenge: Challenge,
    /// What the browser passes to the authenticator.
    pub options: RequestOptions,
}

fn registration_not_found() -> DomainError {
    DomainError::not_found(
        "credential.webauthn_registration_not_found",
        "this registration does not exist or has expired; start again",
    )
}

/// How a registration names the person and the tenant to the
/// authenticator.
#[derive(Debug, Clone, Copy)]
pub struct PersonNames<'a> {
    /// What the person signs in with.
    pub name: &'a str,
    /// The name the person goes by, as the authenticator shows it.
    pub display_name: &'a str,
    /// The tenant's display name: the relying party's name on its host.
    pub tenant_name: &'a str,
}

/// The use cases of WebAuthn credentials.
#[derive(Clone)]
pub struct WebAuthnService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: Arc<dyn WebAuthnStore>,
    relying_party: RelyingParty,
    /// The port tenants' hosts are answered at, `HODOR_TENANT_HOST_PORT`.
    tenant_host_port: u16,
    digest: Arc<dyn Digest>,
    verifier: Arc<dyn SignatureVerifier>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
}

/// One answer for a credential that is not the user's or does not exist.
fn credential_not_found() -> DomainError {
    DomainError::not_found(
        "credential.webauthn_credential_not_found",
        "there is no such security key or passkey",
    )
}

impl std::fmt::Debug for WebAuthnService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebAuthnService")
            .field("relying_party", &self.relying_party)
            .finish_non_exhaustive()
    }
}

impl WebAuthnService {
    /// Wires the use cases to their ports, for the relying party named by
    /// the installation's public address.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        store: Arc<dyn WebAuthnStore>,
        relying_party: RelyingParty,
        digest: Arc<dyn Digest>,
        verifier: Arc<dyn SignatureVerifier>,
        random: Arc<dyn RandomSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            store,
            relying_party,
            tenant_host_port: 443,
            digest,
            verifier,
            random,
            clock,
        }
    }

    /// The same use cases, with tenants' hosts answered at `port` rather
    /// than 443: the origin of a host's relying party names it.
    #[must_use]
    pub const fn with_tenant_host_port(mut self, port: u16) -> Self {
        self.tenant_host_port = port;
        self
    }

    /// The relying party of the address `tenant` was reached at: the
    /// installation's, or the tenant's own host, shown to people as
    /// `tenant_name`.
    fn relying_party_of(&self, tenant: &TenantContext, tenant_name: &str) -> RelyingParty {
        match tenant.host() {
            Some(host) => RelyingParty::tenant_host(host, self.tenant_host_port, tenant_name),
            None => self.relying_party.clone(),
        }
    }

    /// The relying party of the address `tenant` was reached at, to check
    /// an answer with: its name is not part of any check.
    fn checking_party(&self, tenant: &TenantContext) -> RelyingParty {
        self.relying_party_of(tenant, RelyingParty::NAME)
    }

    /// A user's credentials made for the relying party of the address
    /// `tenant` was reached at, the only ones that can answer there.
    async fn usable_here(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<Vec<WebAuthnCredential>, DomainError> {
        Ok(self
            .list(tenant, user_id)
            .await?
            .into_iter()
            .filter(|credential| credential.is_made_for(tenant.host()))
            .collect())
    }

    /// Begins a registration of a security key for a user, who is named to
    /// the authenticator by `name` and `display_name`. On a tenant's host
    /// the relying party is shown as `tenant_name`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn begin_registration(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        names: &PersonNames<'_>,
    ) -> Result<BegunRegistration, DomainError> {
        self.begin(tenant, user_id, false, names).await
    }

    /// Begins a registration of a passkey for a user: a discoverable
    /// credential, unlocked by the person.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn begin_passkey_registration(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        names: &PersonNames<'_>,
    ) -> Result<BegunRegistration, DomainError> {
        self.begin(tenant, user_id, true, names).await
    }

    async fn begin(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        passkey: bool,
        names: &PersonNames<'_>,
    ) -> Result<BegunRegistration, DomainError> {
        let pending = PendingRegistration::begin(
            user_id,
            passkey,
            tenant.host(),
            self.random.as_ref(),
            self.clock.now(),
        );
        let mut uow = self.units_of_work.begin(tenant).await?;
        // Only the credentials of this relying party could be made again
        // here; the others' identifiers are no business of its browser.
        let existing: Vec<WebAuthnCredential> = self
            .store
            .list_for_user(uow.as_mut(), user_id)
            .await?
            .into_iter()
            .filter(|credential| credential.is_made_for(tenant.host()))
            .collect();
        self.store
            .insert_registration(uow.as_mut(), &pending)
            .await?;
        uow.commit().await?;
        Ok(BegunRegistration {
            id: pending.snapshot().id,
            options: creation_options(
                &self.relying_party_of(tenant, names.tenant_name),
                &pending,
                names.name,
                names.display_name,
                &existing,
            ),
        })
    }

    /// Finishes a registration with what the authenticator answered. The
    /// registration is used up first, whatever follows.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the registration is unknown, another user's,
    /// used or expired; `Invalid` with code
    /// `credential.webauthn_registration_refused` if the answer fails a
    /// check; `Conflict` if the tenant already has the credential.
    pub async fn finish_registration(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        id: WebAuthnRegistrationId,
        response: RegistrationResponse,
        caller: Caller,
    ) -> Result<WebAuthnCredential, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let pending = self.store.take_registration(uow.as_mut(), id).await?;
        uow.commit().await?;
        let pending = pending
            .filter(|pending| pending.is_good_for(user_id, tenant.host(), now))
            .ok_or_else(registration_not_found)?;
        let credential = check_registration(
            &self.checking_party(tenant),
            &pending,
            response,
            self.digest.as_ref(),
            now,
        )
        .map_err(|refusal| refusal.registration_error())?;

        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.insert(uow.as_mut(), &credential).await?;
        self.record(uow.as_mut(), caller, &credential.registered_event())?;
        uow.commit().await?;
        Ok(credential)
    }

    /// Whether a user has at least one credential.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn has_credentials(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        Ok(!self.list(tenant, user_id).await?.is_empty())
    }

    /// A user's credentials, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<Vec<WebAuthnCredential>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.list_for_user(uow.as_mut(), user_id).await
    }

    /// Gives one of a user's credentials a new name, by the rules of a name
    /// given at registration.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `credential.webauthn_name_invalid` for a
    /// name that breaks the rules, `NotFound` with
    /// `credential.webauthn_credential_not_found` when the user has no
    /// such credential, and an error if storage fails.
    pub async fn rename(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        id: WebAuthnCredentialId,
        name: &str,
        caller: Caller,
    ) -> Result<WebAuthnCredential, DomainError> {
        let name = credential_name(name).ok_or_else(|| {
            DomainError::invalid(
                "credential.webauthn_name_invalid",
                "a name has 1 to 64 characters and no control characters",
            )
        })?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self.store.rename(uow.as_mut(), user_id, id, &name).await? {
            return Err(credential_not_found());
        }
        self.record(
            uow.as_mut(),
            caller,
            &WebAuthnEvent::Renamed {
                user_id,
                credential_id: id,
            },
        )?;
        let renamed = self
            .store
            .list_for_user(uow.as_mut(), user_id)
            .await?
            .into_iter()
            .find(|credential| credential.id() == id)
            .ok_or_else(credential_not_found)?;
        uow.commit().await?;
        Ok(renamed)
    }

    /// Removes one of a user's credentials.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `credential.webauthn_credential_not_found`
    /// when the user has no such credential, and an error if storage
    /// fails.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        id: WebAuthnCredentialId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self.store.remove(uow.as_mut(), user_id, id).await? {
            return Err(credential_not_found());
        }
        self.record(
            uow.as_mut(),
            caller,
            &WebAuthnEvent::Removed {
                user_id,
                credential_id: id,
            },
        )?;
        uow.commit().await
    }

    /// Makes a challenge that a user's credentials of the relying party
    /// of the address `tenant` was reached at may answer.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn challenge(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<AssertionChallenge, DomainError> {
        let credentials = self.usable_here(tenant, user_id).await?;
        let challenge = Challenge::generate(self.random.as_ref());
        Ok(AssertionChallenge {
            options: request_options(&self.checking_party(tenant), &challenge, &credentials),
            challenge,
        })
    }

    /// Makes a challenge that any passkey of the relying party of the
    /// address `tenant` was reached at may answer. Nothing is read: no one
    /// is identified yet.
    #[must_use]
    pub fn passkey_challenge(&self, tenant: &TenantContext) -> AssertionChallenge {
        let challenge = Challenge::generate(self.random.as_ref());
        AssertionChallenge {
            options: passkey_request_options(&self.checking_party(tenant), &challenge),
            challenge,
        }
    }

    /// Checks an answer to `challenge` for a user. `true` only if every
    /// check passes; the new counter is then stored.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. A wrong answer is `false`.
    pub async fn verify(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        challenge: &Challenge,
        response: &AssertionResponse,
    ) -> Result<bool, DomainError> {
        let credentials = self.usable_here(tenant, user_id).await?;
        let Some(credential) = credentials
            .into_iter()
            .find(|credential| credential.snapshot().credential_id == response.credential_id)
        else {
            return Ok(false);
        };
        self.check_and_record(
            tenant,
            credential,
            challenge,
            response,
            AssertionKind::SecondFactor,
        )
        .await
    }

    /// Checks a passkey's answer to `challenge`, and answers the user the
    /// credential belongs to when every check passes; the new counter is
    /// then stored. The credential is looked for in `tenant` only.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. A wrong answer is `None`.
    pub async fn verify_passkey(
        &self,
        tenant: &TenantContext,
        challenge: &Challenge,
        response: &AssertionResponse,
    ) -> Result<Option<UserId>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let found = self
            .store
            .find_by_credential_id(uow.as_mut(), &response.credential_id)
            .await?;
        drop(uow);
        // A credential of the other relying party is unknown here.
        let Some(credential) = found.filter(|credential| credential.is_made_for(tenant.host()))
        else {
            return Ok(None);
        };
        let user_id = credential.user_id();
        let verified = self
            .check_and_record(
                tenant,
                credential,
                challenge,
                response,
                AssertionKind::Passkey,
            )
            .await?;
        Ok(verified.then_some(user_id))
    }

    async fn check_and_record(
        &self,
        tenant: &TenantContext,
        mut credential: WebAuthnCredential,
        challenge: &Challenge,
        response: &AssertionResponse,
        kind: AssertionKind,
    ) -> Result<bool, DomainError> {
        let user_id = credential.user_id();
        let previous = credential.snapshot().sign_count;
        let check = check_assertion(
            &self.checking_party(tenant),
            challenge,
            &credential,
            response,
            kind,
            self.digest.as_ref(),
            self.verifier.as_ref(),
        );
        match check {
            AssertionCheck::Refused(_) => Ok(false),
            AssertionCheck::CounterNotIncreased => {
                let mut uow = self.units_of_work.begin(tenant).await?;
                let event = WebAuthnEvent::CounterNotIncreased {
                    user_id,
                    credential_id: credential.id(),
                };
                self.record(uow.as_mut(), Caller::system(), &event)?;
                uow.commit().await?;
                Ok(false)
            }
            AssertionCheck::Verified {
                sign_count,
                backed_up,
            } => {
                credential.record_use(sign_count, backed_up, self.clock.now());
                let mut uow = self.units_of_work.begin(tenant).await?;
                // Two answers at once with the same counter: one is stored,
                // the other is a copy.
                let stored = self
                    .store
                    .record_use(uow.as_mut(), &credential, previous)
                    .await?;
                uow.commit().await?;
                Ok(stored)
            }
        }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &WebAuthnEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}
