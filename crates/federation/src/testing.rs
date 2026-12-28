//! In-memory stores and the contract every implementation passes.

use crate::api::{
    Alias, AppleSettings, DisablePolicy, ExternalIdentity, GroupMapping, HeldKey, HeldKeyId,
    IdentityProvider, KeptAnswer, LinkId, LinkStore, MappedMembership, MappedMembershipStore,
    MicrosoftSettings, PendingAuthorization, PendingAuthorizationStore, PendingLink,
    PendingLinkStore, Precedence, ProviderId, ProviderKind, ProviderSettings, ProviderSnapshot,
    ProviderStatus, ProviderStore, Subject,
};
use hodor_authentication::api::TransactionId;
use hodor_kernel::{
    DomainError, GroupId, SealedSecret, TenantContext, TenantId, Timestamp, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

mod routing;

pub use routing::{
    DomainHolding, InMemoryRoutingRules, InMemoryVerifiedDomains, RoutingStorePorts,
    run_routing_contract, run_verified_domains_contract,
};

type ProviderRows = BTreeMap<(TenantId, ProviderId), ProviderSnapshot>;
type LinkRows = BTreeMap<(TenantId, ProviderId, Subject), ExternalIdentity>;
type PendingRows = BTreeMap<(TenantId, TransactionId), PendingAuthorization>;
type PendingLinkRows = BTreeMap<(TenantId, TransactionId), PendingLink>;
type MembershipRows = BTreeMap<(TenantId, ProviderId, UserId, GroupId), Timestamp>;

/// Providers and links kept in memory. One value serves as both stores,
/// since a link must name a provider that exists.
#[derive(Debug, Clone, Default)]
pub struct InMemoryFederation {
    providers: Arc<Mutex<ProviderRows>>,
    links: Arc<Mutex<LinkRows>>,
    pending: Arc<Mutex<PendingRows>>,
    pending_links: Arc<Mutex<PendingLinkRows>>,
    memberships: Arc<Mutex<MembershipRows>>,
}

impl InMemoryFederation {
    fn memberships(&self) -> std::sync::MutexGuard<'_, MembershipRows> {
        self.memberships.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every group any provider gave anyone, of every tenant, for a test to
    /// look at what is kept.
    #[must_use]
    pub fn stored_memberships(&self) -> Vec<MappedMembership> {
        self.memberships()
            .iter()
            .map(
                |((_, provider_id, user_id, group_id), given_at)| MappedMembership {
                    provider_id: *provider_id,
                    user_id: *user_id,
                    group_id: *group_id,
                    given_at: *given_at,
                },
            )
            .collect()
    }

    fn pending_links(&self) -> std::sync::MutexGuard<'_, PendingLinkRows> {
        self.pending_links.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every pending link stored, of every tenant, for a test to look at
    /// what is kept.
    #[must_use]
    pub fn stored_pending_links(&self) -> Vec<PendingLink> {
        self.pending_links().values().cloned().collect()
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, PendingRows> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn providers(&self) -> std::sync::MutexGuard<'_, ProviderRows> {
        self.providers.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn links(&self) -> std::sync::MutexGuard<'_, LinkRows> {
        self.links.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every pending authorization stored, of every tenant, for a test to
    /// look at what is kept.
    #[must_use]
    pub fn pending_authorizations(&self) -> Vec<PendingAuthorization> {
        self.pending().values().cloned().collect()
    }
}

fn modified_concurrently() -> DomainError {
    DomainError::conflict(
        "federation.provider_modified_concurrently",
        "the identity provider was changed by someone else; read it again",
    )
}

#[async_trait::async_trait]
impl ProviderStore for InMemoryFederation {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.providers();
        if rows
            .iter()
            .any(|((owner, _), row)| *owner == tenant && row.alias == *provider.alias())
        {
            return Err(DomainError::conflict(
                "federation.alias_taken",
                "this tenant already has an identity provider with this alias",
            ));
        }
        rows.insert((tenant, provider.id()), provider.snapshot().clone());
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.providers();
        let stored = rows
            .get_mut(&(tenant, provider.id()))
            .filter(|stored| stored.version == provider.snapshot().version)
            .ok_or_else(modified_concurrently)?;
        *stored = ProviderSnapshot {
            version: stored.version + 1,
            ..provider.snapshot().clone()
        };
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        Ok(self
            .providers()
            .get(&(uow.tenant().tenant_id(), id))
            .cloned()
            .map(IdentityProvider::from_snapshot))
    }

    async fn find_by_alias(
        &self,
        uow: &mut dyn UnitOfWork,
        alias: &Alias,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .providers()
            .iter()
            .find(|((owner, _), row)| *owner == tenant && row.alias == *alias)
            .map(|(_, row)| IdentityProvider::from_snapshot(row.clone())))
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<IdentityProvider> = self
            .providers()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, row)| IdentityProvider::from_snapshot(row.clone()))
            .collect();
        found.sort_by(|a, b| a.alias().cmp(b.alias()));
        Ok(found)
    }

    async fn take_for_run(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        ProviderStore::get(self, uow, id).await
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &hodor_kernel::list::ListQuery,
    ) -> Result<hodor_kernel::Page<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let providers: Vec<IdentityProvider> = self
            .providers()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, row)| IdentityProvider::from_snapshot(row.clone()))
            .collect();
        Ok(query.select(
            providers,
            crate::api::provider_value,
            crate::api::provider_matches,
            crate::api::provider_named,
            |provider| provider.id().to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl LinkStore for InMemoryFederation {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        link: &ExternalIdentity,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !self.providers().contains_key(&(tenant, link.provider_id)) {
            return Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ));
        }
        let key = (tenant, link.provider_id, link.subject.clone());
        let mut rows = self.links();
        if rows.contains_key(&key) {
            return Ok(false);
        }
        if rows
            .iter()
            .any(|((owner, _, _), kept)| *owner == tenant && kept.id == link.id)
        {
            return Err(DomainError::conflict(
                "federation.link_taken",
                "a link with this identifier exists",
            ));
        }
        rows.insert(key, link.clone());
        Ok(true)
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<ExternalIdentity>, DomainError> {
        Ok(self
            .links()
            .get(&(uow.tenant().tenant_id(), provider_id, subject.clone()))
            .cloned())
    }

    async fn mark_used(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        Ok(self
            .links()
            .get_mut(&(uow.tenant().tenant_id(), provider_id, subject.clone()))
            .map(|link| link.last_used_at = now)
            .is_some())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: LinkId,
    ) -> Result<Option<ExternalIdentity>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .links()
            .iter()
            .find(|((owner, _, _), link)| *owner == tenant && link.id == id)
            .map(|(_, link)| link.clone()))
    }

    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<ExternalIdentity> = self
            .links()
            .iter()
            .filter(|((owner, _, _), link)| *owner == tenant && link.user_id == user_id)
            .map(|(_, link)| link.clone())
            .collect();
        found.sort_by(|a, b| {
            (a.linked_at, a.provider_id, &a.subject).cmp(&(b.linked_at, b.provider_id, &b.subject))
        });
        Ok(found)
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<UserId>, DomainError> {
        Ok(self
            .links()
            .remove(&(uow.tenant().tenant_id(), provider_id, subject.clone()))
            .map(|link| link.user_id))
    }

    async fn people_of(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<UserId>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let people: std::collections::BTreeSet<UserId> = self
            .links()
            .iter()
            .filter(|((owner, provider, _), link)| {
                *owner == tenant
                    && *provider == provider_id
                    && after.is_none_or(|after| link.user_id > after)
            })
            .map(|(_, link)| link.user_id)
            .collect();
        Ok(people.into_iter().take(limit as usize).collect())
    }

    async fn remove_of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
    ) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.links();
        let before = rows.len();
        rows.retain(|(owner, provider, _), link| {
            !(*owner == tenant && *provider == provider_id && link.user_id == user_id)
        });
        Ok(u32::try_from(before - rows.len()).unwrap_or(u32::MAX))
    }
}

#[async_trait::async_trait]
impl MappedMembershipStore for InMemoryFederation {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        membership: &MappedMembership,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !self
            .providers()
            .contains_key(&(tenant, membership.provider_id))
        {
            return Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ));
        }
        self.memberships()
            .entry((
                tenant,
                membership.provider_id,
                membership.user_id,
                membership.group_id,
            ))
            .or_insert(membership.given_at);
        Ok(())
    }

    async fn of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<MappedMembership>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .memberships()
            .iter()
            .filter(|((owner, _, user, _), _)| *owner == tenant && *user == user_id)
            .map(
                |((_, provider_id, user_id, group_id), given_at)| MappedMembership {
                    provider_id: *provider_id,
                    user_id: *user_id,
                    group_id: *group_id,
                    given_at: *given_at,
                },
            )
            .collect())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
        group_id: GroupId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .memberships()
            .remove(&(tenant, provider_id, user_id, group_id))
            .is_some())
    }

    async fn unbacked(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: u32,
    ) -> Result<Vec<MappedMembership>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let providers = self.providers().clone();
        let backed = |provider_id: ProviderId, group_id: GroupId| {
            providers
                .get(&(tenant, provider_id))
                .is_some_and(|provider| {
                    provider
                        .settings
                        .group_mappings
                        .iter()
                        .any(|mapping| mapping.group_id == group_id)
                })
        };
        Ok(self
            .memberships()
            .iter()
            .filter(|((owner, provider_id, _, group_id), _)| {
                *owner == tenant && !backed(*provider_id, *group_id)
            })
            .take(limit as usize)
            .map(
                |((_, provider_id, user_id, group_id), given_at)| MappedMembership {
                    provider_id: *provider_id,
                    user_id: *user_id,
                    group_id: *group_id,
                    given_at: *given_at,
                },
            )
            .collect())
    }
}

#[async_trait::async_trait]
impl PendingAuthorizationStore for InMemoryFederation {
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        pending: &PendingAuthorization,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !self
            .providers()
            .contains_key(&(tenant, pending.provider_id))
        {
            return Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ));
        }
        self.pending()
            .insert((tenant, pending.transaction_id), pending.clone());
        Ok(())
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingAuthorization>, DomainError> {
        Ok(self
            .pending()
            .remove(&(uow.tenant().tenant_id(), transaction_id)))
    }

    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        now: Timestamp,
    ) -> Result<Option<PendingAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut pending = self.pending();
        let found = pending.iter_mut().find(|((owner, _), pending)| {
            unclaimed(*owner, pending, tenant, provider_id, state_hash, now)
        });
        Ok(found.map(|(_, pending)| {
            pending.receipt_hash = Some(receipt_hash);
            pending.clone()
        }))
    }

    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        answer: &KeptAnswer,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut pending = self.pending();
        let found = pending.iter_mut().find(|((owner, _), pending)| {
            *owner == tenant
                && pending.provider_id == provider_id
                && pending.state_hash == state_hash
                && pending.receipt_hash == Some(receipt_hash)
                && pending.kept_answer.is_none()
        });
        Ok(found.is_some_and(|(_, pending)| {
            pending.kept_answer = Some(answer.clone());
            true
        }))
    }

    async fn remove_expired(
        &self,
        uow: &mut dyn UnitOfWork,
        now: Timestamp,
        limit: u32,
    ) -> Result<u64, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut pending = self.pending();
        let expired: Vec<_> = pending
            .iter()
            .filter(|((owner, _), pending)| *owner == tenant && pending.expires_at <= now)
            .map(|(key, _)| *key)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
        for key in &expired {
            pending.remove(key);
        }
        Ok(expired.len() as u64)
    }
}

#[async_trait::async_trait]
impl PendingLinkStore for InMemoryFederation {
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        pending: &PendingLink,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        if !self
            .providers()
            .contains_key(&(tenant, pending.provider_id))
        {
            return Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ));
        }
        self.pending_links()
            .insert((tenant, pending.transaction_id), pending.clone());
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError> {
        Ok(self
            .pending_links()
            .get(&(uow.tenant().tenant_id(), transaction_id))
            .cloned())
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError> {
        Ok(self
            .pending_links()
            .remove(&(uow.tenant().tenant_id(), transaction_id)))
    }
}

/// Whether a pending authorization is the one of this tenant, provider and
/// state, has not expired and was not claimed by a response yet.
fn unclaimed(
    owner: TenantId,
    pending: &PendingAuthorization,
    tenant: TenantId,
    provider_id: ProviderId,
    state_hash: [u8; 32],
    now: Timestamp,
) -> bool {
    owner == tenant
        && pending.provider_id == provider_id
        && pending.state_hash == state_hash
        && pending.expires_at > now
        && pending.receipt_hash.is_none()
}

/// The ports under test.
#[derive(Clone)]
pub struct Ports<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The provider store under test.
    pub providers: &'a dyn ProviderStore,
    /// The link store under test.
    pub links: &'a dyn LinkStore,
    /// The pending authorization store under test.
    pub pending: &'a dyn PendingAuthorizationStore,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

fn provider(alias: &str, issuer: &str) -> IdentityProvider {
    IdentityProvider::create(
        Alias::parse(alias).expect("alias"),
        ProviderKind::OpenIdConnect,
        ProviderSettings {
            display_name: format!("Provider {alias}"),
            issuer: issuer.to_owned(),
            client_id: "hodor".to_owned(),
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        SealedSecret::from_stored(vec![0, 159, 146, 150, 255]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("provider")
}

fn link(
    provider: &IdentityProvider,
    subject: &str,
    user: UserId,
    at: Timestamp,
) -> ExternalIdentity {
    ExternalIdentity {
        id: LinkId::generate(),
        provider_id: provider.id(),
        subject: Subject::parse(subject).expect("subject"),
        user_id: user,
        linked_at: at,
        last_used_at: at,
    }
}

/// An Apple provider whose key the key provider holds.
fn apple_provider(alias: &str, key_id: &str) -> IdentityProvider {
    let mut provider = IdentityProvider::create(
        Alias::parse(alias).expect("alias"),
        ProviderKind::Apple,
        ProviderSettings {
            display_name: "Apple".to_owned(),
            issuer: "https://appleid.apple.com".to_owned(),
            client_id: "com.example.signin".to_owned(),
            scopes: vec!["name".to_owned(), "email".to_owned()],
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: Some(AppleSettings {
                team_id: "A1B2C3D4E5".to_owned(),
                key_id: key_id.to_owned(),
            }),
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        SealedSecret::from_stored(vec![1, 2, 3]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("an Apple provider");
    provider
        .hold_key(held_key(), key_id, Timestamp::UNIX_EPOCH)
        .expect("a key");
    provider
}

/// A key as a key provider answers it.
fn held_key() -> HeldKey {
    HeldKey {
        id: HeldKeyId::generate(),
        provider: "local".to_owned(),
        material: vec![0, 1, 2, 255],
        public_key: hodor_kernel::PublicKey::P256 {
            x: vec![1; 32],
            y: vec![2; 32],
        },
    }
}

/// A provider of Microsoft accounts of several organizations.
fn microsoft_provider(alias: &str, allowed: &[&str], any_tenant: bool) -> IdentityProvider {
    IdentityProvider::create(
        Alias::parse(alias).expect("alias"),
        ProviderKind::Microsoft,
        ProviderSettings {
            display_name: "Microsoft".to_owned(),
            issuer: "https://login.microsoftonline.com/organizations/v2.0".to_owned(),
            client_id: "6731de76-14a6-49ae-97bc-6eba6914391e".to_owned(),
            scopes: ProviderSettings::default_scopes(),
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: None,
            microsoft: Some(MicrosoftSettings {
                allowed_tenants: allowed.iter().map(|&tenant| tenant.to_owned()).collect(),
                any_tenant,
            }),
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        SealedSecret::from_stored(vec![4, 5, 6]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("a Microsoft provider")
}

/// A provider of a kind with no settings of its own, such as Facebook or
/// LinkedIn, with what that kind is given by default.
fn plain_provider(alias: &str, kind: ProviderKind, issuer: &str) -> IdentityProvider {
    IdentityProvider::create(
        Alias::parse(alias).expect("alias"),
        kind,
        ProviderSettings {
            display_name: alias.to_owned(),
            issuer: issuer.to_owned(),
            client_id: "1234567890123456".to_owned(),
            scopes: ProviderSettings::default_scopes_for(kind),
            creates_users: ProviderSettings::creates_users_by_default(kind),
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        SealedSecret::from_stored(vec![7, 8, 9]),
        &[],
        Timestamp::UNIX_EPOCH,
    )
    .expect("a provider")
}

macro_rules! within {
    ($ports:expr, $tenant:expr, |$uow:ident| $body:expr) => {{
        let mut unit = $ports.units_of_work.begin($tenant).await.expect("begin");
        let $uow: &mut dyn UnitOfWork = unit.as_mut();
        let result = $body;
        unit.commit().await.expect("commit");
        result
    }};
}

/// Runs every rule the two stores must obey. Each run uses tenants of
/// its own, so runs can share one database.
///
/// # Panics
///
/// Panics if an implementation breaks a rule.
#[allow(clippy::too_many_lines, reason = "one story, told in order")]
pub async fn run_contract(ports: Ports<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let later = Timestamp::UNIX_EPOCH + std::time::Duration::from_secs(60);

    // A tenant has no providers to begin with.
    assert!(
        within!(ports, &tenant, |uow| ports
            .providers
            .list(uow)
            .await
            .expect("list"))
        .is_empty()
    );

    // A provider comes back exactly as it was stored, by identifier and by alias.
    let google = provider("google", "https://accounts.google.example");
    let entra = provider("entra", "https://login.entra.example/tenant/v2.0");
    within!(ports, &tenant, |uow| {
        ports.providers.insert(uow, &google).await.expect("insert");
        ports.providers.insert(uow, &entra).await.expect("insert");
    });
    let read = within!(ports, &tenant, |uow| ports
        .providers
        .get(uow, google.id())
        .await
        .expect("get"))
    .expect("stored");
    assert_eq!(read, google);
    let by_alias = within!(ports, &tenant, |uow| ports
        .providers
        .find_by_alias(uow, google.alias())
        .await
        .expect("find"))
    .expect("stored");
    assert_eq!(by_alias, google);
    let listed = within!(ports, &tenant, |uow| ports
        .providers
        .list(uow)
        .await
        .expect("list"));
    assert_eq!(
        listed
            .iter()
            .map(|p| p.alias().as_str())
            .collect::<Vec<_>>(),
        ["entra", "google"],
        "ordered by alias"
    );

    // An alias is unique in a tenant.
    let impostor = provider("google", "https://evil.example");
    let mut unit = ports.units_of_work.begin(&tenant).await.expect("begin");
    let error = ports
        .providers
        .insert(unit.as_mut(), &impostor)
        .await
        .expect_err("alias taken");
    assert_eq!(error.code(), "federation.alias_taken");
    drop(unit);

    // Another tenant sees none of it, and may use the same alias.
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .providers
            .list(uow)
            .await
            .expect("list"))
        .is_empty()
    );
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .providers
            .get(uow, google.id())
            .await
            .expect("get"))
        .is_none()
    );
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .providers
            .find_by_alias(uow, google.alias())
            .await
            .expect("find"))
        .is_none()
    );
    let their_google = provider("google", "https://accounts.google.example");
    within!(ports, &elsewhere, |uow| ports
        .providers
        .insert(uow, &their_google)
        .await
        .expect("the same alias in another tenant"));

    // A change is stored, and the stored version moves on.
    let mut changed = read.clone();
    assert!(changed.set_status(ProviderStatus::Disabled, later));
    changed.change_secret(SealedSecret::from_stored(vec![9, 9, 9]), later);
    within!(ports, &tenant, |uow| ports
        .providers
        .update(uow, &changed)
        .await
        .expect("update"));
    let after = within!(ports, &tenant, |uow| ports
        .providers
        .get(uow, google.id())
        .await
        .expect("get"))
    .expect("stored");
    assert_eq!(after.snapshot().status, ProviderStatus::Disabled);
    assert_eq!(after.snapshot().client_secret.as_bytes(), [9, 9, 9]);
    assert_eq!(after.snapshot().updated_at, later);
    assert_eq!(after.snapshot().version, 1);

    // Apple's settings and the key the key provider holds, and Microsoft's
    // tenants, come back as they were stored; another tenant sees none of
    // them.
    let apple = apple_provider("apple", "KEY1234567");
    let microsoft = microsoft_provider(
        "microsoft",
        &[
            "72f988bf-86f1-41af-91ab-2d7cd011db47",
            "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4",
        ],
        false,
    );
    let anyone = microsoft_provider("anyone", &[], true);
    let facebook = plain_provider(
        "facebook",
        ProviderKind::Facebook,
        "https://www.facebook.com",
    );
    let linkedin = plain_provider(
        "linkedin",
        ProviderKind::LinkedIn,
        "https://www.linkedin.com/oauth",
    );
    within!(ports, &tenant, |uow| {
        for provider in [&apple, &microsoft, &anyone, &facebook, &linkedin] {
            ports.providers.insert(uow, provider).await.expect("insert");
        }
    });
    for provider in [&apple, &microsoft, &anyone, &facebook, &linkedin] {
        let stored = within!(ports, &tenant, |uow| ports
            .providers
            .get(uow, provider.id())
            .await
            .expect("get"))
        .expect("stored");
        assert_eq!(&stored, provider);
        assert!(
            within!(ports, &elsewhere, |uow| ports
                .providers
                .get(uow, provider.id())
                .await
                .expect("get"))
            .is_none()
        );
    }
    // A new key, with its identifier, replaces the old one.
    let mut rekeyed = apple.clone();
    let new_key = held_key();
    rekeyed
        .hold_key(new_key.clone(), "NEWKEY7890", later)
        .expect("a new key");
    within!(ports, &tenant, |uow| ports
        .providers
        .update(uow, &rekeyed)
        .await
        .expect("update"));
    let rekeyed = within!(ports, &tenant, |uow| ports
        .providers
        .get(uow, apple.id())
        .await
        .expect("get"))
    .expect("stored");
    assert_eq!(rekeyed.snapshot().held_key.as_ref(), Some(&new_key));
    assert_eq!(
        rekeyed
            .snapshot()
            .settings
            .apple
            .as_ref()
            .map(|apple| apple.key_id.as_str()),
        Some("NEWKEY7890")
    );

    // A change based on what was read before that one is refused.
    let mut stale = read;
    assert!(stale.set_status(ProviderStatus::Disabled, later));
    let mut unit = ports.units_of_work.begin(&tenant).await.expect("begin");
    let error = ports
        .providers
        .update(unit.as_mut(), &stale)
        .await
        .expect_err("stale");
    assert_eq!(error.code(), "federation.provider_modified_concurrently");
    drop(unit);
    // And one tenant cannot change another's provider.
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let error = ports
        .providers
        .update(unit.as_mut(), &after)
        .await
        .expect_err("another tenant's provider");
    assert_eq!(error.code(), "federation.provider_modified_concurrently");
    drop(unit);

    // Links: an external identity belongs to at most one user.
    let (ana, bia) = (UserId::generate(), UserId::generate());
    let first = link(&google, "subject-1", ana, Timestamp::UNIX_EPOCH);
    assert!(within!(ports, &tenant, |uow| ports
        .links
        .insert(uow, &first)
        .await
        .expect("insert")));
    for user in [ana, bia] {
        let again = link(&google, "subject-1", user, later);
        assert!(
            !within!(ports, &tenant, |uow| ports
                .links
                .insert(uow, &again)
                .await
                .expect("insert")),
            "already linked"
        );
    }
    let found = within!(ports, &tenant, |uow| ports
        .links
        .find(uow, google.id(), &first.subject)
        .await
        .expect("find"))
    .expect("linked");
    assert_eq!(found, first);

    // A subject is compared exactly, and belongs to one provider.
    for (provider, subject) in [
        (&google, "SUBJECT-1"),
        (&google, "subject-1 "),
        (&entra, "subject-1"),
    ] {
        let subject = Subject::parse(subject).expect("subject");
        assert!(
            within!(ports, &tenant, |uow| ports
                .links
                .find(uow, provider.id(), &subject)
                .await
                .expect("find"))
            .is_none()
        );
    }

    // A user may have several external identities; they are listed oldest first.
    let second = link(&entra, "subject-1", ana, later);
    let third = link(&google, "subject-2", bia, later);
    within!(ports, &tenant, |uow| {
        assert!(ports.links.insert(uow, &second).await.expect("insert"));
        assert!(ports.links.insert(uow, &third).await.expect("insert"));
    });
    let of_ana = within!(ports, &tenant, |uow| ports
        .links
        .list_for_user(uow, ana)
        .await
        .expect("list"));
    assert_eq!(of_ana, [first.clone(), second.clone()]);

    // A link is read by its identifier, in its own tenant only.
    assert_eq!(
        within!(ports, &tenant, |uow| ports
            .links
            .get(uow, second.id)
            .await
            .expect("get")),
        Some(second.clone())
    );
    assert!(
        within!(ports, &tenant, |uow| ports
            .links
            .get(uow, LinkId::generate())
            .await
            .expect("get"))
        .is_none()
    );
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .links
            .get(uow, second.id)
            .await
            .expect("get"))
        .is_none(),
        "another tenant reads no link by its identifier"
    );

    // A link names a provider of the same tenant.
    let mut unit = ports.units_of_work.begin(&tenant).await.expect("begin");
    let foreign = link(&their_google, "subject-9", ana, later);
    let error = ports
        .links
        .insert(unit.as_mut(), &foreign)
        .await
        .expect_err("a provider of another tenant");
    assert_eq!(error.code(), "federation.provider_not_found");
    drop(unit);

    // Another tenant sees no link, cannot mark one used and cannot remove one.
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .links
            .find(uow, google.id(), &first.subject)
            .await
            .expect("find"))
        .is_none()
    );
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .links
            .list_for_user(uow, ana)
            .await
            .expect("list"))
        .is_empty()
    );
    assert!(!within!(ports, &elsewhere, |uow| ports
        .links
        .mark_used(uow, google.id(), &first.subject, later)
        .await
        .expect("mark")));
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .links
            .remove(uow, google.id(), &first.subject)
            .await
            .expect("remove"))
        .is_none()
    );

    // Marking a link used moves only that link's time.
    assert!(within!(ports, &tenant, |uow| ports
        .links
        .mark_used(uow, google.id(), &first.subject, later)
        .await
        .expect("mark")));
    let found = within!(ports, &tenant, |uow| ports
        .links
        .find(uow, google.id(), &first.subject)
        .await
        .expect("find"))
    .expect("linked");
    assert_eq!(found.last_used_at, later);
    assert_eq!(found.linked_at, Timestamp::UNIX_EPOCH);
    let unknown = Subject::parse("nobody").expect("subject");
    assert!(!within!(ports, &tenant, |uow| ports
        .links
        .mark_used(uow, google.id(), &unknown, later)
        .await
        .expect("mark")));

    // Removing a link says whose it was, once.
    let removed = within!(ports, &tenant, |uow| ports
        .links
        .remove(uow, google.id(), &first.subject)
        .await
        .expect("remove"));
    assert_eq!(removed, Some(ana));
    let removed = within!(ports, &tenant, |uow| ports
        .links
        .remove(uow, google.id(), &first.subject)
        .await
        .expect("remove"));
    assert_eq!(removed, None);
    let of_ana = within!(ports, &tenant, |uow| ports
        .links
        .list_for_user(uow, ana)
        .await
        .expect("list"));
    assert_eq!(of_ana, [second]);
    // The identity is free again, for anyone.
    let relinked = link(&google, "subject-1", bia, later);
    assert!(within!(ports, &tenant, |uow| ports
        .links
        .insert(uow, &relinked)
        .await
        .expect("insert")));

    // Pending authorizations: one for a sign-in, taken once.
    let sign_in = TransactionId::generate();
    let pending = |provider: &IdentityProvider, nonce: &str| PendingAuthorization {
        transaction_id: sign_in,
        link_user_id: None,
        provider_id: provider.id(),
        state_hash: [7; 32],
        nonce: nonce.to_owned(),
        code_verifier: SealedSecret::from_stored(vec![0, 255, 128]),
        redirect_uri: "https://hodor.example.com/tenants/acme/account/providers/google/callback"
            .to_owned(),
        host: None,
        expires_at: later,
        kept_answer: None,
        receipt_hash: None,
    };
    assert!(
        within!(ports, &tenant, |uow| ports
            .pending
            .take(uow, sign_in)
            .await
            .expect("take"))
        .is_none()
    );
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &pending(&google, "first"))
        .await
        .expect("put"));
    // Choosing a provider again replaces the pending authorization.
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &pending(&entra, "second"))
        .await
        .expect("put"));
    // Another tenant cannot take it, and cannot make one for a provider
    // it does not have.
    assert!(
        within!(ports, &elsewhere, |uow| ports
            .pending
            .take(uow, sign_in)
            .await
            .expect("take"))
        .is_none()
    );
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let error = ports
        .pending
        .put(unit.as_mut(), &pending(&google, "foreign"))
        .await
        .expect_err("a provider of another tenant");
    assert_eq!(error.code(), "federation.provider_not_found");
    drop(unit);
    let taken = within!(ports, &tenant, |uow| ports
        .pending
        .take(uow, sign_in)
        .await
        .expect("take"))
    .expect("the pending");
    assert_eq!(taken, pending(&entra, "second"));

    // A link's names its person, and is kept whole; begun again it
    // replaces the one before, and becomes a sign-in's again only when
    // stored as one.
    let session_key = TransactionId::generate();
    let a_link = PendingAuthorization {
        transaction_id: session_key,
        link_user_id: Some(ana),
        ..pending(&google, "link")
    };
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &a_link)
        .await
        .expect("put"));
    let replaced = PendingAuthorization {
        link_user_id: Some(bia),
        ..a_link.clone()
    };
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &replaced)
        .await
        .expect("put"));
    assert_eq!(
        within!(ports, &tenant, |uow| ports
            .pending
            .take(uow, session_key)
            .await
            .expect("take")),
        Some(replaced)
    );

    // A SAML response claims the pending authorization of its provider and
    // state, in its tenant, before it expires, once; only the response that
    // claimed it answers it, once.
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &pending(&google, "request"))
        .await
        .expect("put"));
    let before = later - time::Duration::seconds(1);
    let owner = &tenant;
    let refused = |reason| KeptAnswer::Refused { reason };
    let claim = |provider: ProviderId, state: [u8; 32], receipt: [u8; 32], at: Timestamp| {
        let ports = ports.clone();
        async move {
            let mut unit = ports.units_of_work.begin(owner).await.expect("begin");
            let claimed = ports
                .pending
                .claim(unit.as_mut(), provider, state, receipt, at)
                .await
                .expect("claim");
            unit.commit().await.expect("commit");
            claimed.map(|pending| pending.nonce)
        }
    };
    let google_id = google.id();
    let answer = |receipt: [u8; 32], answer: KeptAnswer| {
        let ports = ports.clone();
        async move {
            let mut unit = ports.units_of_work.begin(owner).await.expect("begin");
            let kept = ports
                .pending
                .answer(unit.as_mut(), google_id, [7; 32], receipt, &answer)
                .await
                .expect("answer");
            unit.commit().await.expect("commit");
            kept
        }
    };
    assert_eq!(claim(entra.id(), [7; 32], [9; 32], before).await, None);
    assert_eq!(claim(google.id(), [8; 32], [9; 32], before).await, None);
    assert_eq!(claim(google.id(), [7; 32], [9; 32], later).await, None);
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    assert!(
        ports
            .pending
            .claim(unit.as_mut(), google.id(), [7; 32], [9; 32], before)
            .await
            .expect("claim")
            .is_none(),
        "another tenant claims nothing"
    );
    drop(unit);
    assert!(
        !answer([9; 32], refused("signature")).await,
        "nothing claimed, nothing answered"
    );
    assert_eq!(
        claim(google.id(), [7; 32], [9; 32], before)
            .await
            .as_deref(),
        Some("request")
    );
    assert_eq!(
        claim(google.id(), [7; 32], [5; 32], before).await,
        None,
        "claimed once"
    );
    assert!(
        !answer([5; 32], refused("signature")).await,
        "only the response that claimed it answers it"
    );
    let verified = KeptAnswer::Verified {
        subject: Subject::parse("saml-subject").expect("subject"),
        email: Some("ana@example.com".to_owned()),
        email_verified: true,
        name: None,
        claims: [("given_name", "Ana"), ("address.locality", "São Paulo")]
            .into_iter()
            .map(|(claim, value)| (claim.to_owned(), value.to_owned()))
            .collect(),
        // The values of the attributes group mappings name, and one that
        // could not be read, kept as they were.
        groups: [
            (
                "memberOf".to_owned(),
                crate::api::GroupClaim::Values(vec![
                    "cn=finance,dc=example".to_owned(),
                    "Sales | EMEA".to_owned(),
                ]),
            ),
            ("roles".to_owned(), crate::api::GroupClaim::Unknown),
            (
                "empty".to_owned(),
                crate::api::GroupClaim::Values(Vec::new()),
            ),
        ]
        .into(),
    };
    assert!(answer([9; 32], verified.clone()).await);
    assert!(
        !answer([9; 32], refused("signature")).await,
        "answered once"
    );
    let taken = within!(ports, &tenant, |uow| ports
        .pending
        .take(uow, sign_in)
        .await
        .expect("take"))
    .expect("the pending");
    assert_eq!(taken.kept_answer, Some(verified));
    assert_eq!(taken.receipt_hash, Some([9; 32]));

    // A refusal comes back with its reason.
    within!(ports, &tenant, |uow| ports
        .pending
        .put(uow, &pending(&google, "request"))
        .await
        .expect("put"));
    assert!(claim(google.id(), [7; 32], [9; 32], before).await.is_some());
    assert!(answer([9; 32], refused("another_kind")).await);
    let taken = within!(ports, &tenant, |uow| ports
        .pending
        .take(uow, sign_in)
        .await
        .expect("take"))
    .expect("the pending");
    assert_eq!(taken.kept_answer, Some(refused("another_kind")));

    // Expired pending authorizations are removed, a batch at a time, in
    // their tenant only; one that has not expired stays.
    let expired_at = later;
    let pending_of = |transaction_id, expires_at| PendingAuthorization {
        transaction_id,
        expires_at,
        ..pending(&google, "cleanup")
    };
    let first = TransactionId::generate();
    let second = TransactionId::generate();
    let current = TransactionId::generate();
    let mut unit = ports.units_of_work.begin(&tenant).await.expect("begin");
    for (transaction, expires_at) in [
        (first, expired_at),
        (second, expired_at),
        (current, expired_at + time::Duration::minutes(10)),
    ] {
        ports
            .pending
            .put(unit.as_mut(), &pending_of(transaction, expires_at))
            .await
            .expect("put");
    }
    unit.commit().await.expect("commit");
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let removed_elsewhere = ports
        .pending
        .remove_expired(unit.as_mut(), expired_at, 10)
        .await
        .expect("remove");
    drop(unit);
    assert_eq!(removed_elsewhere, 0, "another tenant removes none of them");
    let mut unit = ports.units_of_work.begin(&tenant).await.expect("begin");
    let removed = ports
        .pending
        .remove_expired(unit.as_mut(), expired_at, 1)
        .await
        .expect("remove");
    let removed_next = ports
        .pending
        .remove_expired(unit.as_mut(), expired_at, 10)
        .await
        .expect("remove");
    unit.commit().await.expect("commit");
    assert_eq!((removed, removed_next), (1, 1), "a batch at a time");
    for (transaction, left) in [(first, false), (second, false), (current, true)] {
        let found = within!(ports, &tenant, |uow| ports
            .pending
            .take(uow, transaction)
            .await
            .expect("take"));
        assert_eq!(found.is_some(), left);
    }
    assert!(
        within!(ports, &tenant, |uow| ports
            .pending
            .take(uow, sign_in)
            .await
            .expect("take"))
        .is_none()
    );
}

/// Runs every rule a store of pending links must obey, with `providers`
/// to make the providers they name. Each run uses tenants of its own, so
/// runs can share one database.
///
/// # Panics
///
/// Panics if an implementation breaks a rule.
pub async fn run_pending_link_contract(
    units_of_work: &dyn UnitOfWorkFactory,
    providers: &dyn ProviderStore,
    links: &dyn PendingLinkStore,
) {
    struct Within<'a> {
        units_of_work: &'a dyn UnitOfWorkFactory,
    }
    let ports = Within { units_of_work };
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let later = Timestamp::UNIX_EPOCH + std::time::Duration::from_secs(600);
    let google = provider("google", "https://accounts.google.example");
    let entra = provider("entra", "https://login.entra.example/tenant/v2.0");
    within!(ports, &tenant, |uow| {
        providers.insert(uow, &google).await.expect("insert");
        providers.insert(uow, &entra).await.expect("insert");
    });
    let sign_in = TransactionId::generate();
    let ana = UserId::generate();
    let pending = |provider: &IdentityProvider, subject: &str| PendingLink {
        transaction_id: sign_in,
        provider_id: provider.id(),
        subject: Subject::parse(subject).expect("subject"),
        user_id: ana,
        expires_at: later,
    };

    // None to begin with.
    assert!(
        within!(ports, &tenant, |uow| links
            .find(uow, sign_in)
            .await
            .expect("find"))
        .is_none()
    );
    // Kept again for the same sign-in, the second replaces the first, and
    // comes back exactly as it was stored.
    within!(ports, &tenant, |uow| links
        .put(uow, &pending(&google, "first"))
        .await
        .expect("put"));
    within!(ports, &tenant, |uow| links
        .put(uow, &pending(&entra, "Second | Subject"))
        .await
        .expect("put"));
    assert_eq!(
        within!(ports, &tenant, |uow| links
            .find(uow, sign_in)
            .await
            .expect("find")),
        Some(pending(&entra, "Second | Subject")),
        "finding leaves it in place"
    );

    // Another tenant neither finds nor takes it, and cannot keep one for a
    // provider it does not have.
    assert!(
        within!(ports, &elsewhere, |uow| links
            .find(uow, sign_in)
            .await
            .expect("find"))
        .is_none()
    );
    assert!(
        within!(ports, &elsewhere, |uow| links
            .take(uow, sign_in)
            .await
            .expect("take"))
        .is_none()
    );
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let error = links
        .put(unit.as_mut(), &pending(&google, "foreign"))
        .await
        .expect_err("a provider of another tenant");
    assert_eq!(error.code(), "federation.provider_not_found");
    drop(unit);

    // Taken once.
    assert_eq!(
        within!(ports, &tenant, |uow| links
            .take(uow, sign_in)
            .await
            .expect("take")),
        Some(pending(&entra, "Second | Subject"))
    );
    assert!(
        within!(ports, &tenant, |uow| links
            .take(uow, sign_in)
            .await
            .expect("take"))
        .is_none()
    );
}

/// Runs every rule of a provider's lifecycle the stores must obey: its
/// precedence, group mappings, disable policy and run kept and read back;
/// the people linked to a provider, a batch at a time; their links removed
/// together; and the groups a provider gave, found, removed and found when
/// no mapping backs them, each within its tenant. Each run uses tenants of
/// its own, so runs can share one database.
///
/// # Panics
///
/// Panics if an implementation breaks a rule.
#[allow(clippy::too_many_lines, reason = "one story, told in order")]
pub async fn run_lifecycle_contract(
    units_of_work: &dyn UnitOfWorkFactory,
    providers: &dyn ProviderStore,
    links: &dyn LinkStore,
    memberships: &dyn MappedMembershipStore,
) {
    struct Within<'a> {
        units_of_work: &'a dyn UnitOfWorkFactory,
    }
    let ports = Within { units_of_work };
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let later = Timestamp::UNIX_EPOCH + std::time::Duration::from_secs(600);
    let finance = GroupId::generate();
    let sales = GroupId::generate();

    // The settings of a lifecycle are kept and read back, with a run.
    let mut corporate = provider("corporate", "https://login.corporate.example");
    within!(ports, &tenant, |uow| providers
        .insert(uow, &corporate)
        .await
        .expect("insert"));
    let mut settings = corporate.snapshot().settings.clone();
    settings.custom_attributes = [("department".to_owned(), "dept".to_owned())].into();
    settings.precedence = [
        ("given_name".to_owned(), Precedence::Provider),
        (
            "custom_attributes.department".to_owned(),
            Precedence::Person,
        ),
    ]
    .into();
    settings.group_mappings = vec![
        GroupMapping {
            claim: "groups".to_owned(),
            value: "Finance | Staff".to_owned(),
            group_id: finance,
        },
        GroupMapping {
            claim: "groups".to_owned(),
            value: "sales".to_owned(),
            group_id: sales,
        },
    ];
    settings.on_disable = DisablePolicy::Unlink;
    corporate.change(settings, &[], later).expect("change");
    assert!(corporate.disable(DisablePolicy::EndSessions, later));
    let ana = UserId::generate();
    corporate.advance_run(ana, 7);
    within!(ports, &tenant, |uow| providers
        .update(uow, &corporate)
        .await
        .expect("update"));
    let read = within!(ports, &tenant, |uow| providers
        .get(uow, corporate.id())
        .await
        .expect("get"))
    .expect("the provider");
    assert_eq!(read.snapshot().settings, corporate.snapshot().settings);
    assert_eq!(read.snapshot().policy_run, corporate.snapshot().policy_run);
    assert_eq!(read.snapshot().status, ProviderStatus::Disabled);
    // Taken for a run in its tenant, and in no other.
    assert_eq!(
        within!(ports, &tenant, |uow| providers
            .take_for_run(uow, corporate.id())
            .await
            .expect("take"))
        .map(|provider| provider.id()),
        Some(corporate.id())
    );
    assert!(
        within!(ports, &elsewhere, |uow| providers
            .take_for_run(uow, corporate.id())
            .await
            .expect("take"))
        .is_none()
    );
    // The run removed, read back as none.
    let mut corporate = read;
    corporate.finish_run();
    within!(ports, &tenant, |uow| providers
        .update(uow, &corporate)
        .await
        .expect("update"));
    let corporate = within!(ports, &tenant, |uow| providers
        .get(uow, corporate.id())
        .await
        .expect("get"))
    .expect("the provider");
    assert_eq!(corporate.snapshot().policy_run, None);

    // The people linked to it, each once, by identifier, a batch at a time.
    let mut people: Vec<UserId> = (0..5).map(|_| UserId::generate()).collect();
    people.sort();
    within!(ports, &tenant, |uow| {
        for (place, person) in people.iter().enumerate() {
            links
                .insert(
                    uow,
                    &link(&corporate, &format!("subject-{place}"), *person, later),
                )
                .await
                .expect("link");
        }
        // A second identity of the first person, at the same provider.
        links
            .insert(uow, &link(&corporate, "another", people[0], later))
            .await
            .expect("link");
    });
    let first = within!(ports, &tenant, |uow| links
        .people_of(uow, corporate.id(), None, 3)
        .await
        .expect("people"));
    assert_eq!(first, people[..3]);
    let rest = within!(ports, &tenant, |uow| links
        .people_of(uow, corporate.id(), Some(people[2]), 3)
        .await
        .expect("people"));
    assert_eq!(rest, people[3..]);
    assert!(
        within!(ports, &elsewhere, |uow| links
            .people_of(uow, corporate.id(), None, 100)
            .await
            .expect("people"))
        .is_empty()
    );
    // Every link of a person to it removed together, and none of another
    // tenant.
    assert_eq!(
        within!(ports, &elsewhere, |uow| links
            .remove_of_person(uow, corporate.id(), people[0])
            .await
            .expect("remove")),
        0
    );
    assert_eq!(
        within!(ports, &tenant, |uow| links
            .remove_of_person(uow, corporate.id(), people[0])
            .await
            .expect("remove")),
        2
    );
    assert_eq!(
        within!(ports, &tenant, |uow| links
            .people_of(uow, corporate.id(), None, 100)
            .await
            .expect("people")),
        people[1..]
    );

    // The groups a provider gave: recorded once, found by person.
    let other = provider("other", "https://login.other.example");
    within!(ports, &tenant, |uow| providers
        .insert(uow, &other)
        .await
        .expect("insert"));
    let given = |provider: &IdentityProvider, group: GroupId| MappedMembership {
        provider_id: provider.id(),
        user_id: ana,
        group_id: group,
        given_at: later,
    };
    within!(ports, &tenant, |uow| {
        for membership in [
            given(&corporate, finance),
            given(&corporate, finance),
            given(&corporate, sales),
            given(&other, finance),
        ] {
            memberships.insert(uow, &membership).await.expect("insert");
        }
    });
    let mut expected = vec![
        given(&corporate, finance),
        given(&corporate, sales),
        given(&other, finance),
    ];
    expected.sort();
    let mut found = within!(ports, &tenant, |uow| memberships
        .of_person(uow, ana)
        .await
        .expect("of person"));
    found.sort();
    assert_eq!(found, expected);
    // Another tenant sees none of them, removes none, and cannot record one
    // for a provider it does not have.
    assert!(
        within!(ports, &elsewhere, |uow| memberships
            .of_person(uow, ana)
            .await
            .expect("of person"))
        .is_empty()
    );
    assert!(!within!(ports, &elsewhere, |uow| memberships
        .remove(uow, corporate.id(), ana, finance)
        .await
        .expect("remove")));
    let mut unit = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let error = memberships
        .insert(unit.as_mut(), &given(&corporate, finance))
        .await
        .expect_err("a provider of another tenant");
    assert_eq!(error.code(), "federation.provider_not_found");
    drop(unit);

    // The records no mapping backs: those of `other`, which maps nothing,
    // and, once a mapping goes, those of its group.
    assert_eq!(
        within!(ports, &tenant, |uow| memberships
            .unbacked(uow, 100)
            .await
            .expect("unbacked")),
        vec![given(&other, finance)]
    );
    let mut corporate = corporate;
    let mut settings = corporate.snapshot().settings.clone();
    settings
        .group_mappings
        .retain(|mapping| mapping.group_id != sales);
    corporate.change(settings, &[], later).expect("change");
    within!(ports, &tenant, |uow| providers
        .update(uow, &corporate)
        .await
        .expect("update"));
    let mut unbacked = within!(ports, &tenant, |uow| memberships
        .unbacked(uow, 100)
        .await
        .expect("unbacked"));
    unbacked.sort();
    let mut expected = vec![given(&corporate, sales), given(&other, finance)];
    expected.sort();
    assert_eq!(unbacked, expected);
    assert_eq!(
        within!(ports, &tenant, |uow| memberships
            .unbacked(uow, 1)
            .await
            .expect("unbacked"))
        .len(),
        1
    );
    assert!(
        within!(ports, &elsewhere, |uow| memberships
            .unbacked(uow, 100)
            .await
            .expect("unbacked"))
        .is_empty()
    );
    // Removed once.
    assert!(within!(ports, &tenant, |uow| memberships
        .remove(uow, corporate.id(), ana, sales)
        .await
        .expect("remove")));
    assert!(!within!(ports, &tenant, |uow| memberships
        .remove(uow, corporate.id(), ana, sales)
        .await
        .expect("remove")));
}
