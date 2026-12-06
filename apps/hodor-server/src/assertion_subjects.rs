//! Who the assertion of the JWT bearer grant names, answered by the
//! identity and federation contexts: the OAuth context depends on neither.
//!
//! See `docs/architecture/contexts/oauth.md`, "Who an assertion names".

use hodor_federation::api::{LinkStore, ProviderId, ProviderStore, Subject};
use hodor_identity::api::{IdentityService, User, UserKind, UserStatus};
use hodor_kernel::{DomainError, ErrorKind, TenantContext, UnitOfWorkFactory, UserId};
use hodor_oauth::api::{AssertionSubject, AssertionSubjects, FoundSubject, LinkedProviderId};
use std::sync::Arc;

/// [`AssertionSubjects`] over the identity and federation contexts.
#[derive(Clone)]
pub(crate) struct ServerAssertionSubjects {
    /// The transaction a provider and a link are read in.
    pub(crate) units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The people and the workloads.
    pub(crate) identity: IdentityService,
    /// The identity providers.
    pub(crate) providers: Arc<dyn ProviderStore>,
    /// The links of people to their providers.
    pub(crate) links: Arc<dyn LinkStore>,
}

impl std::fmt::Debug for ServerAssertionSubjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerAssertionSubjects")
            .finish_non_exhaustive()
    }
}

impl ServerAssertionSubjects {
    /// The user, unless there is none or they were deleted.
    async fn user(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<User>, DomainError> {
        match self.identity.get(tenant, user).await {
            Ok(found) if found.status() == UserStatus::Deleted => Ok(None),
            Ok(found) => Ok(Some(found)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[async_trait::async_trait]
impl AssertionSubjects for ServerAssertionSubjects {
    async fn person(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        Ok(self
            .user(tenant, user)
            .await?
            .filter(|found| found.kind() == UserKind::Human)
            .map(|found| FoundSubject {
                subject: AssertionSubject::Person(found.id()),
                may_act: found.may_sign_in(),
            }))
    }

    async fn linked_person(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
        subject: &str,
    ) -> Result<Option<FoundSubject>, DomainError> {
        // A subject a provider could never give names nobody.
        let Ok(subject) = Subject::parse(subject) else {
            return Ok(None);
        };
        let provider = ProviderId::from_uuid(provider.as_uuid());
        let mut uow = self.units_of_work.begin(tenant).await?;
        let enabled = self
            .providers
            .get(uow.as_mut(), provider)
            .await?
            .is_some_and(|found| found.is_enabled());
        if !enabled {
            return Ok(None);
        }
        let link = self.links.find(uow.as_mut(), provider, &subject).await?;
        drop(uow);
        match link {
            // Compared exactly: the store finds the subject as it was given.
            Some(link) if link.subject.expose() == subject.expose() => {
                self.person(tenant, link.user_id).await
            }
            _ => Ok(None),
        }
    }

    async fn workload(
        &self,
        tenant: &TenantContext,
        workload: UserId,
    ) -> Result<Option<FoundSubject>, DomainError> {
        Ok(self
            .user(tenant, workload)
            .await?
            .filter(|found| found.kind().is_workload())
            .map(|found| FoundSubject {
                subject: AssertionSubject::Workload {
                    id: found.id(),
                    kind: found.kind().as_str(),
                },
                may_act: found.is_workload_that_may_act(),
            }))
    }

    async fn identity_provider(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        Ok(self
            .providers
            .get(uow.as_mut(), ProviderId::from_uuid(provider.as_uuid()))
            .await?
            .is_some())
    }
}
