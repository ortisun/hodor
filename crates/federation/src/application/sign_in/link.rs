//! Linking an identity of a provider from the account page: begun by a
//! person signed in, finished by the provider's answer in the same session.
//! See `docs/architecture/contexts/federation.md`, "Linking from the
//! account page", and Decision 0119.

use super::{ExternalSignIn, LINK_MARK, OfferedProvider, Refusal};
use crate::application::address::SignInAddress;
use crate::application::service::{PROOF_RECENT_SIGN_IN, THROUGH_ACCOUNT_PAGE};
use crate::domain::event::FederationEvent;
use crate::domain::link::{ExternalIdentity, LinkId, LinkingSession};
use crate::domain::provider::ProviderKind;
use hodor_authentication::api::{ExternalInput, TransactionId};
use hodor_kernel::{
    Caller, DomainError, EventEnvelope, EventMetadata, Secret, TenantContext, UserId,
};

/// What the provider sent back to the callback page, for a link.
#[derive(Debug)]
pub struct LinkAnswer {
    /// The state, which starts with `link-`.
    pub state: String,
    /// The code, from a provider of OpenID Connect or GitHub.
    pub code: Option<Secret<String>>,
    /// The receipt, for a SAML provider.
    pub receipt: Option<Secret<String>>,
}

/// One of a person's links, with its provider named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedLink {
    /// The link.
    pub link: ExternalIdentity,
    /// Its provider's alias.
    pub alias: String,
    /// What a person reads of its provider.
    pub display_name: String,
}

/// The pending authorization of a link is kept under its session, in the
/// place of a sign-in's transaction.
fn key_of(session: LinkingSession) -> TransactionId {
    TransactionId::from_uuid(session.as_uuid())
}

fn link_refused() -> DomainError {
    DomainError::invalid(
        "federation.link_refused",
        "the identity could not be linked; try again",
    )
}

fn already_linked() -> DomainError {
    DomainError::conflict(
        "federation.identity_already_linked",
        "this external identity already belongs to a user",
    )
}

impl ExternalSignIn {
    /// The person's links, oldest first, each with its provider named. A
    /// link of a provider disabled since is listed too.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn links_of(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<ListedLink>, DomainError> {
        let providers = self.federation.providers(tenant).await?;
        Ok(self
            .federation
            .links_of(tenant, user)
            .await?
            .into_iter()
            .filter_map(|link| {
                let provider = providers.iter().find(|p| p.id() == link.provider_id)?;
                Some(ListedLink {
                    alias: provider.alias().as_str().to_owned(),
                    display_name: provider.snapshot().settings.display_name.clone(),
                    link,
                })
            })
            .collect())
    }

    /// Removes one of the person's own links, unless it is their last way
    /// in; see [`crate::api::FederationService::unlink_own`].
    ///
    /// # Errors
    ///
    /// Returns `federation.link_not_found` and `federation.last_way_in`.
    pub async fn unlink_own(
        &self,
        tenant: &TenantContext,
        user: UserId,
        link: LinkId,
        signs_in_otherwise: bool,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.federation
            .unlink_own(tenant, user, link, signs_in_otherwise, caller)
            .await
    }

    /// The providers a person may link: the tenant's enabled ones that a
    /// person leaves for, OpenID Connect, GitHub and SAML, by alias.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn linkable(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<OfferedProvider>, DomainError> {
        Ok(self
            .offered(tenant)
            .await?
            .into_iter()
            .filter(|provider| provider.kind != ProviderKind::Ldap)
            .collect())
    }

    /// Begins linking an identity of the provider `alias` to `user`, the
    /// person of `session`, who signed in recently: keeps a pending
    /// authorization for the session, replacing one it had, and answers
    /// the address at the provider. The state starts with `link-`.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no
    /// enabled provider with this alias that a person leaves for, and
    /// `federation.provider_unavailable` if the provider cannot be used.
    pub async fn begin_link(
        &self,
        tenant: &TenantContext,
        at: SignInAddress<'_>,
        session: LinkingSession,
        user: UserId,
        alias: &str,
    ) -> Result<String, DomainError> {
        self.begin_pending(tenant, at, key_of(session), alias, Some(user))
            .await
    }

    /// Finishes linking with what the provider sent back, in `session`,
    /// whose person is `user`. The pending authorization is taken before
    /// anything is checked; the answer is checked as a sign-in's is; the
    /// identity is found by its provider and subject only, and linked to
    /// the person when it belongs to nobody.
    ///
    /// # Errors
    ///
    /// Returns `federation.identity_already_linked` when the identity
    /// belongs to anyone, this person included, and
    /// `federation.link_refused` for every other refusal, alike; the
    /// reason is recorded in `federation.link_refused`.
    pub async fn finish_link(
        &self,
        tenant: &TenantContext,
        session: LinkingSession,
        user: UserId,
        alias: &str,
        answer: LinkAnswer,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let refused = |refusal: Refusal| (refusal, link_refused());
        let outcome = async {
            let Some(pending) = self.take_pending(tenant, key_of(session)).await? else {
                return Ok(Err(refused(Refusal::new(None, "no_pending_authorization"))));
            };
            if pending.link_user_id != Some(user) {
                return Ok(Err(refused(Refusal::new(
                    Some(pending.provider_id),
                    "another_person",
                ))));
            }
            if !answer.state.starts_with(LINK_MARK) {
                return Ok(Err(refused(Refusal::new(
                    Some(pending.provider_id),
                    "state_mismatch",
                ))));
            }
            let mut fields = vec![
                ("provider".to_owned(), Secret::new(alias.to_owned())),
                ("state".to_owned(), Secret::new(answer.state.clone())),
            ];
            if let Some(code) = &answer.code {
                fields.push(("code".to_owned(), code.clone()));
            }
            if let Some(receipt) = &answer.receipt {
                fields.push(("receipt".to_owned(), receipt.clone()));
            }
            let input = ExternalInput {
                step: super::EXTERNAL_STEP.to_owned(),
                fields,
            };
            let (provider, identity) = match self.verify(tenant, &pending, &input).await? {
                Ok(verified) => verified,
                Err(refusal) => return Ok(Err(refused(refusal))),
            };
            let mut uow = self.units_of_work.begin(tenant).await?;
            // By the provider and the subject, and by nothing else.
            if self
                .federation
                .find_user(uow.as_mut(), provider.id(), &identity.subject)
                .await?
                .is_some()
            {
                return Ok(Err((
                    Refusal::new(Some(provider.id()), "already_linked"),
                    already_linked(),
                )));
            }
            match self
                .federation
                .link_through(
                    uow.as_mut(),
                    provider.id(),
                    identity.subject,
                    user,
                    (THROUGH_ACCOUNT_PAGE, PROOF_RECENT_SIGN_IN),
                    caller,
                )
                .await
            {
                Ok(()) => {}
                Err(error) if error.code() == "federation.identity_already_linked" => {
                    return Ok(Err((
                        Refusal::new(Some(provider.id()), "already_linked"),
                        already_linked(),
                    )));
                }
                Err(error) => return Err(error),
            }
            uow.commit().await?;
            Ok::<_, DomainError>(Ok(()))
        }
        .await?;
        match outcome {
            Ok(()) => Ok(()),
            Err((refusal, error)) => {
                self.record_link_refusal(tenant, user, refusal, caller)
                    .await?;
                Err(error)
            }
        }
    }

    /// Records why a link was refused, for whoever reads the audit log.
    async fn record_link_refusal(
        &self,
        tenant: &TenantContext,
        user: UserId,
        refusal: Refusal,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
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
        uow.commit().await
    }
}
