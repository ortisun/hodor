//! An identity whose address an account of the tenant has: linked by the
//! provider itself under its automatic linking domains, or kept as a
//! pending link until the person proves the account in the same sign-in.
//! See `docs/architecture/contexts/federation.md`, "Linking at a
//! sign-in", "Automatic linking", and Decision 0127.

use super::{ExternalSignIn, OfferedProvider, Refusal};
use crate::application::openid::VerifiedIdentity;
use crate::application::service::{LINKED_AT_SIGN_IN, PROOF_TRUSTED_DOMAIN};
use crate::domain::event::FederationEvent;
use crate::domain::pending_link::{PENDING_LINK_LIFETIME, PendingLink, proof_of_account};
use crate::domain::provider::IdentityProvider;
use crate::domain::routing::domain_of_address;
use hodor_authentication::api::{SignInCompletion, TransactionId};
use hodor_identity::api::{IdentifierKind, NormalizedIdentifier, User};
use hodor_kernel::{
    Actor, Caller, CorrelationId, DomainError, EventEnvelope, EventMetadata, TenantContext,
    UnitOfWork, UserId,
};

/// What a collision came to.
pub(super) enum Collision {
    /// The provider linked the identity by itself: the person is signed in
    /// as the account.
    Linked(UserId),
    /// The person is to prove the account; a pending link was kept when
    /// this sign-in can keep one.
    Refused,
}

/// Whether `user` holds `email` as a login identifier that is verified.
fn address_is_verified(user: &User, email: &str) -> bool {
    let Some(given) = NormalizedIdentifier::from_login(email) else {
        return false;
    };
    user.identifiers().iter().any(|held| {
        held.value.kind() == IdentifierKind::Email
            && held.value.normalized() == given.normalized()
            && held.is_verified()
    })
}

impl ExternalSignIn {
    /// The account of the tenant whose login identifier `email` is, if any,
    /// in the caller's unit of work.
    pub(super) async fn account_with(
        &self,
        uow: &mut dyn UnitOfWork,
        email: &str,
    ) -> Result<Option<User>, DomainError> {
        self.identity.find_by_login_in(uow, email).await
    }

    /// Settles a collision: the identity of `provider`, not linked, whose
    /// vouched address `email` is a login identifier of `user`. Links it
    /// when every condition of automatic linking holds; otherwise keeps a
    /// pending link for `transaction`, if given, and refuses.
    pub(super) async fn collide(
        &self,
        tenant: &TenantContext,
        mut uow: Box<dyn UnitOfWork>,
        provider: &IdentityProvider,
        identity: VerifiedIdentity,
        (email, user): (&str, &User),
        transaction: Option<TransactionId>,
    ) -> Result<Collision, DomainError> {
        if self
            .links_automatically(uow.as_mut(), provider, email, user)
            .await?
        {
            let caller = Caller {
                actor: Actor::User(user.id()),
                correlation_id: CorrelationId::generate(),
            };
            match self
                .federation
                .link_through(
                    uow.as_mut(),
                    provider.id(),
                    identity.subject.clone(),
                    user.id(),
                    (LINKED_AT_SIGN_IN, PROOF_TRUSTED_DOMAIN),
                    caller,
                )
                .await
            {
                Ok(()) => {}
                // The same person finished two sign-ins at once; the other
                // one made the link.
                Err(error) if error.code() == "federation.identity_already_linked" => {
                    return Ok(Collision::Refused);
                }
                Err(error) => return Err(error),
            }
            // The provider's answer is at hand: the person is brought up to
            // date as at a later sign-in.
            self.keep_up_to_date(uow.as_mut(), provider, user.id(), &identity)
                .await?;
            uow.commit().await?;
            return Ok(Collision::Linked(user.id()));
        }
        drop(uow);
        if let (Some(store), Some(transaction_id)) = (&self.pending_links, transaction) {
            let pending = PendingLink {
                transaction_id,
                provider_id: provider.id(),
                subject: identity.subject,
                user_id: user.id(),
                expires_at: self.clock.now() + PENDING_LINK_LIFETIME,
            };
            let mut uow = self.units_of_work.begin(tenant).await?;
            store.put(uow.as_mut(), &pending).await?;
            uow.commit().await?;
        }
        Ok(Collision::Refused)
    }

    /// Whether the provider links the identity into `user` by itself: the
    /// six conditions of "Automatic linking". The provider vouching for the
    /// address is the caller's to have checked.
    async fn links_automatically(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
        email: &str,
        user: &User,
    ) -> Result<bool, DomainError> {
        let Some(verified) = &self.verified_domains else {
            return Ok(false);
        };
        // Apple's private relay has no domain here: it is never an
        // organization's.
        let Some(domain) = domain_of_address(email) else {
            return Ok(false);
        };
        if !provider
            .snapshot()
            .settings
            .links_automatically_for(&domain)
        {
            return Ok(false);
        }
        if !address_is_verified(user, email) || !user.may_sign_in() {
            return Ok(false);
        }
        if !verified.holds(uow, &domain).await? {
            return Ok(false);
        }
        self.federation
            .links_all_trusted_for(uow, user.id(), &domain)
            .await
    }

    /// The provider whose identity waits, for the sign-in `transaction`, to
    /// be linked once the person proves their account; `None` when nothing
    /// waits, or it expired.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn link_waiting(
        &self,
        tenant: &TenantContext,
        transaction: TransactionId,
    ) -> Result<Option<OfferedProvider>, DomainError> {
        let Some(store) = &self.pending_links else {
            return Ok(None);
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(pending) = store.find(uow.as_mut(), transaction).await? else {
            return Ok(None);
        };
        drop(uow);
        if self.clock.now() >= pending.expires_at {
            return Ok(None);
        }
        let provider = self
            .federation
            .provider(tenant, pending.provider_id)
            .await?;
        Ok(Some(OfferedProvider {
            alias: provider.alias().as_str().to_owned(),
            display_name: provider.snapshot().settings.display_name.clone(),
            kind: provider.snapshot().kind,
        }))
    }

    /// Makes the link that waited for the sign-in `transaction`, which
    /// completed as `user` with `methods`: taken once, and made only for
    /// its own account, unexpired, proved by the account's own way in.
    /// Anything else is recorded in `federation.link_refused`.
    async fn finish_pending_link(
        &self,
        tenant: &TenantContext,
        transaction: TransactionId,
        user: UserId,
        methods: &[String],
    ) -> Result<(), DomainError> {
        let Some(store) = &self.pending_links else {
            return Ok(());
        };
        let caller = Caller {
            actor: Actor::User(user),
            correlation_id: CorrelationId::generate(),
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        // Taken before anything is checked: whatever comes of it, it is
        // used once.
        let Some(pending) = store.take(uow.as_mut(), transaction).await? else {
            return Ok(());
        };
        let refused = |reason| Refusal::new(Some(pending.provider_id), reason);
        let outcome = if self.clock.now() >= pending.expires_at {
            Err(refused("expired"))
        } else if pending.user_id != user {
            Err(refused("another_person"))
        } else if let Some(proof) = proof_of_account(methods) {
            match self
                .federation
                .link_through(
                    uow.as_mut(),
                    pending.provider_id,
                    pending.subject.clone(),
                    user,
                    (LINKED_AT_SIGN_IN, proof),
                    caller,
                )
                .await
            {
                Ok(()) => Ok(()),
                Err(error) if error.code() == "federation.identity_already_linked" => {
                    Err(refused("already_linked"))
                }
                Err(error) => return Err(error),
            }
        } else {
            Err(refused("not_proved"))
        };
        if let Err(refusal) = outcome {
            let metadata = EventMetadata::new(
                tenant.tenant_id(),
                caller.actor,
                caller.correlation_id,
                self.clock.as_ref(),
            );
            let event = FederationEvent::LinkRefused {
                provider_id: refusal.provider_id,
                user_id: user,
                reason: refusal.reason,
                detail: refusal.detail,
            };
            uow.record_event(EventEnvelope::new(metadata, &event)?);
        }
        uow.commit().await
    }
}

#[async_trait::async_trait]
impl SignInCompletion for ExternalSignIn {
    async fn completed(
        &self,
        tenant: &TenantContext,
        transaction: TransactionId,
        user: UserId,
        methods: &[String],
    ) -> Result<(), DomainError> {
        self.finish_pending_link(tenant, transaction, user, methods)
            .await
    }
}
