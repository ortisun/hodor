//! The use cases of the federation context.

use crate::application::ports::{
    HeldKeys, LinkStore, MappedMembershipStore, PersonSessions, ProviderStore,
};
use crate::domain::event::FederationEvent;
use crate::domain::lifecycle::{DisablePolicy, group_not_in_tenant};
use crate::domain::link::{ExternalIdentity, LinkId, Subject};
use hodor_identity::api::GroupService;

use crate::domain::provider::{
    Alias, IdentityProvider, MAX_PROVIDERS, ProviderId, ProviderKind, ProviderSettings,
    ProviderStatus, directory_host,
};
use hodor_kernel::{
    Caller, Clock, DomainError, ErrorKind, EventEnvelope, EventMetadata, Secret, SecretBox,
    TenantContext, UnitOfWork, UnitOfWorkFactory, UserId, to_the_microsecond,
};
use std::sync::Arc;

/// The purpose client secrets are sealed for.
/// The purpose a provider's client secret is sealed for.
pub const CLIENT_SECRET: &str = "federation.client_secret";

/// Where a link made at a sign-in is recorded as made.
pub const LINKED_AT_SIGN_IN: &str = "sign_in";
/// Where a link the person made or removed on the account page is recorded
/// as made or removed.
pub const THROUGH_ACCOUNT_PAGE: &str = "account_page";

/// How the account of a link was proved: the sign-in created the person,
/// so there was no account to prove.
pub const PROOF_NEW_PERSON: &str = "new_person";
/// How the account of a link was proved: by a sign-in of the last five
/// minutes, on the account page.
pub const PROOF_RECENT_SIGN_IN: &str = "recent_sign_in";
/// How the account of a link was proved: by its password, at the sign-in
/// that collided.
pub const PROOF_PASSWORD: &str = "password";
/// How the account of a link was proved: by one of its passkeys.
pub const PROOF_PASSKEY: &str = "passkey";
/// How the account of a link was proved: by a provider already linked to
/// it.
pub const PROOF_ANOTHER_PROVIDER: &str = "another_provider";
/// How the account of a link was proved: not by the person, but by the
/// provider's automatic linking domains, verified by the tenant.
pub const PROOF_TRUSTED_DOMAIN: &str = "trusted_domain";
/// Where a link removed by the `unlink` policy of a disabled provider is
/// recorded as removed, and the reason of the sessions its policies end.
pub const PROVIDER_DISABLED: &str = "provider_disabled";
/// How the removal of a link by a policy was decided: by an administrator.
pub const PROOF_ADMINISTRATOR: &str = "administrator";
/// Where mapped groups were given or taken away: a sign-in.
pub const GROUPS_AT_SIGN_IN: &str = "sign_in";
/// Where mapped groups were taken away: a link removed.
pub const GROUPS_AT_UNLINK: &str = "unlink";
/// Where mapped groups were taken away: a mapping removed or changed.
pub const GROUPS_AT_MAPPING_CHANGED: &str = "mapping_changed";
const MAX_SECRET_BYTES: usize = 4096;

mod lifecycle;
pub use lifecycle::PolicyProgress;

/// What is needed to add a provider.
#[derive(Debug)]
pub struct CreateProvider {
    /// Its name in addresses.
    pub alias: String,
    /// How Hodor talks to it.
    pub kind: ProviderKind,
    /// What an administrator decided about it.
    pub settings: ProviderSettings,
    /// What Hodor proves who it is with.
    pub client_secret: Secret<String>,
}

/// New settings for a provider.
#[derive(Debug)]
pub struct ChangeProvider {
    /// The provider.
    pub id: ProviderId,
    /// Its settings from now on.
    pub settings: ProviderSettings,
}

/// The use cases of the federation context.
#[derive(Clone)]
pub struct FederationService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    providers: Arc<dyn ProviderStore>,
    links: Arc<dyn LinkStore>,
    secrets: Arc<dyn SecretBox>,
    clock: Arc<dyn Clock>,
    /// Hosts with ports whose issuer may be plain HTTP. Empty anywhere
    /// real.
    development_hosts: Arc<[String]>,
    /// The directories this installation may connect to, as `host:port`.
    /// Empty unless set: then no directory can be used.
    directory_hosts: Arc<[String]>,
    /// The keys the key provider holds for providers, such as Apple's;
    /// `None` when not wired, and then no Apple provider can be added.
    held_keys: Option<Arc<dyn HeldKeys>>,
    /// The groups a provider gave, and the use cases of groups; `None`
    /// when not wired, and then no provider gives a group.
    mapped: Option<MappedGroupPorts>,
    /// What ends a person's sessions and grants, for disable policies;
    /// `None` when not wired, and then no policy is applied.
    sessions: Option<Arc<dyn PersonSessions>>,
}

/// What giving and taking away mapped groups needs.
#[derive(Clone)]
struct MappedGroupPorts {
    memberships: Arc<dyn MappedMembershipStore>,
    groups: GroupService,
}

impl std::fmt::Debug for FederationService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FederationService").finish_non_exhaustive()
    }
}

fn no_secret_for_saml() -> DomainError {
    DomainError::invalid(
        "federation.client_secret_invalid",
        "a SAML identity provider has no client secret",
    )
}

fn provider_not_found() -> DomainError {
    DomainError::not_found(
        "federation.provider_not_found",
        "there is no such identity provider",
    )
}

impl FederationService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        providers: Arc<dyn ProviderStore>,
        links: Arc<dyn LinkStore>,
        secrets: Arc<dyn SecretBox>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            providers,
            links,
            secrets,
            clock,
            development_hosts: Arc::from(Vec::new()),
            directory_hosts: Arc::from(Vec::new()),
            held_keys: None,
            mapped: None,
            sessions: None,
        }
    }

    /// The same use cases, giving and taking away the groups providers'
    /// mappings name: `memberships` keeps which provider gave which,
    /// `groups` changes the members.
    #[must_use]
    pub fn with_mapped_groups(
        mut self,
        memberships: Arc<dyn MappedMembershipStore>,
        groups: GroupService,
    ) -> Self {
        self.mapped = Some(MappedGroupPorts {
            memberships,
            groups,
        });
        self
    }

    /// The same use cases, able to apply a disable policy: `sessions` ends
    /// a person's sessions and grants.
    #[must_use]
    pub fn with_person_sessions(mut self, sessions: Arc<dyn PersonSessions>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// The same use cases, handing Apple's keys to the key provider
    /// through `held_keys`.
    #[must_use]
    pub fn with_held_keys(mut self, held_keys: Arc<dyn HeldKeys>) -> Self {
        self.held_keys = Some(held_keys);
        self
    }

    /// The keys the key provider holds for providers, if wired.
    pub(crate) fn held_keys(&self) -> Result<&dyn HeldKeys, DomainError> {
        self.held_keys.as_deref().ok_or_else(|| {
            DomainError::internal(
                "federation.held_keys_not_configured",
                "this installation cannot hand a provider's key to the key provider",
            )
        })
    }

    /// Hands Apple's private key to the key provider. A document that is
    /// not a private key on P-256 is an unusable secret.
    async fn hold(
        &self,
        tenant: &TenantContext,
        private_key: &Secret<String>,
    ) -> Result<crate::domain::provider::HeldKey, DomainError> {
        let bytes = private_key.expose().len();
        if bytes == 0 || bytes > MAX_SECRET_BYTES {
            return Err(DomainError::invalid(
                "federation.client_secret_invalid",
                "a client secret is 1 to 4096 bytes",
            ));
        }
        self.held_keys()?
            .hold(tenant, private_key)
            .await
            .map_err(|error| {
                if error.code() == "keys.import_invalid"
                    || error.code() == "federation.client_secret_invalid"
                {
                    DomainError::invalid(
                        "federation.client_secret_invalid",
                        "Apple's key is the `.p8` file: a private key on P-256 in PEM",
                    )
                } else {
                    error
                }
            })
    }

    /// The same use cases, accepting directories at these hosts, each
    /// written as `host:port`.
    #[must_use]
    pub fn allowing_directory_hosts(mut self, hosts: &[String]) -> Self {
        self.directory_hosts = Arc::from(hosts.to_vec());
        self
    }

    /// Refuses a directory whose host and port are not on the
    /// installation's list.
    fn check_directory(&self, kind: ProviderKind, issuer: &str) -> Result<(), DomainError> {
        if kind != ProviderKind::Ldap {
            return Ok(());
        }
        let allowed = directory_host(issuer).is_some_and(|host| {
            self.directory_hosts
                .iter()
                .any(|listed| listed.eq_ignore_ascii_case(&host))
        });
        if allowed {
            Ok(())
        } else {
            Err(DomainError::new(
                ErrorKind::Forbidden,
                "federation.directory_not_allowed",
                "this installation may not connect to that directory",
            ))
        }
    }

    /// The same use cases, accepting a plain HTTP issuer at these hosts,
    /// each written as `host:port`. For a development stack on one
    /// machine.
    #[must_use]
    pub fn allowing_development_hosts(mut self, hosts: &[String]) -> Self {
        self.development_hosts = Arc::from(hosts.to_vec());
        self
    }

    async fn seal(
        &self,
        tenant: &TenantContext,
        secret: &Secret<String>,
    ) -> Result<hodor_kernel::SealedSecret, DomainError> {
        let bytes = secret.expose().as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_SECRET_BYTES {
            return Err(DomainError::invalid(
                "federation.client_secret_invalid",
                "a client secret is 1 to 4096 bytes",
            ));
        }
        self.secrets
            .seal(tenant, CLIENT_SECRET, &Secret::new(bytes.to_vec()))
            .await
    }

    /// Adds an identity provider to the tenant, enabled.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error if a value breaks its rule, and
    /// `Conflict` if the alias is taken or the tenant has too many
    /// providers.
    pub async fn create_provider(
        &self,
        tenant: &TenantContext,
        command: CreateProvider,
        caller: Caller,
    ) -> Result<IdentityProvider, DomainError> {
        let alias = Alias::parse(&command.alias)?;
        let settings = command
            .settings
            .checked_for(command.kind, &self.development_hosts)?;
        self.check_directory(command.kind, &settings.issuer)?;
        let mut held = None;
        let sealed = if command.kind == ProviderKind::Saml {
            // A SAML identity provider is not proved anything with a
            // secret; an empty one is sealed in its place.
            if !command.client_secret.expose().is_empty() {
                return Err(no_secret_for_saml());
            }
            self.secrets
                .seal(tenant, CLIENT_SECRET, &Secret::new(Vec::new()))
                .await?
        } else if command.kind == ProviderKind::Apple {
            // Apple's key goes to the key provider before anything is
            // stored, and the document is kept nowhere; an empty secret
            // is sealed in its place.
            held = Some(self.hold(tenant, &command.client_secret).await?);
            self.secrets
                .seal(tenant, CLIENT_SECRET, &Secret::new(Vec::new()))
                .await?
        } else {
            self.seal(tenant, &command.client_secret).await?
        };
        let now = to_the_microsecond(self.clock.now());
        let mut provider = IdentityProvider::create(
            alias,
            command.kind,
            settings,
            sealed,
            &self.development_hosts,
            now,
        )?;
        if let Some(key) = held {
            let key_id = provider
                .snapshot()
                .settings
                .apple
                .as_ref()
                .map(|apple| apple.key_id.clone())
                .unwrap_or_default();
            provider.hold_key(key, &key_id, now)?;
        }

        let mut uow = self.units_of_work.begin(tenant).await?;
        self.check_mapped_groups(uow.as_mut(), provider.snapshot())
            .await?;
        if self.providers.list(uow.as_mut()).await?.len() >= MAX_PROVIDERS {
            return Err(DomainError::conflict(
                "federation.too_many_providers",
                "this tenant already has as many identity providers as it may",
            ));
        }
        self.providers.insert(uow.as_mut(), &provider).await?;
        let event = FederationEvent::ProviderCreated {
            provider_id: provider.id(),
            alias: provider.alias().as_str().to_owned(),
            kind: provider.snapshot().kind.as_str(),
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(provider)
    }

    /// Loads a provider, lets `change` act on it, and stores it with the
    /// event `change` answers with, if any.
    async fn change_with(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        caller: Caller,
        change: impl FnOnce(&mut IdentityProvider) -> Result<Option<FederationEvent>, DomainError>
        + Send,
    ) -> Result<IdentityProvider, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut provider = self
            .providers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(provider_not_found)?;
        if let Some(event) = change(&mut provider)? {
            self.providers.update(uow.as_mut(), &provider).await?;
            self.record(uow.as_mut(), caller, &event)?;
            uow.commit().await?;
        }
        Ok(provider)
    }

    /// Changes a provider's settings. Settings equal to the current ones
    /// change nothing and announce nothing.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, an `Invalid` error if a setting breaks its
    /// rule, or `Conflict` if someone else changed the provider first.
    pub async fn change_provider(
        &self,
        tenant: &TenantContext,
        command: ChangeProvider,
        caller: Caller,
    ) -> Result<IdentityProvider, DomainError> {
        let now = to_the_microsecond(self.clock.now());
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut provider = self
            .providers
            .get(uow.as_mut(), command.id)
            .await?
            .ok_or_else(provider_not_found)?;
        self.check_directory(provider.snapshot().kind, &command.settings.issuer)?;
        let mappings_before = provider.snapshot().settings.group_mappings.clone();
        let settings = provider.change(command.settings, &self.development_hosts, now)?;
        if settings.is_empty() {
            return Ok(provider);
        }
        if provider.snapshot().settings.group_mappings != mappings_before {
            self.check_mapped_groups(uow.as_mut(), provider.snapshot())
                .await?;
        }
        self.providers.update(uow.as_mut(), &provider).await?;
        let event = FederationEvent::ProviderChanged {
            provider_id: provider.id(),
            alias: provider.alias().as_str().to_owned(),
            settings,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(provider)
    }

    /// Refuses group mappings that name a group the tenant does not have,
    /// by the place of the first such mapping.
    async fn check_mapped_groups(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &crate::domain::provider::ProviderSnapshot,
    ) -> Result<(), DomainError> {
        let mappings = &provider.settings.group_mappings;
        if mappings.is_empty() {
            return Ok(());
        }
        let Some(mapped) = &self.mapped else {
            return Err(DomainError::internal(
                "federation.groups_not_configured",
                "this installation cannot give groups through a provider",
            ));
        };
        for (place, mapping) in mappings.iter().enumerate() {
            match mapped.groups.get_in(uow, mapping.group_id).await {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(group_not_in_tenant(place));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Replaces a provider's client secret.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, `Invalid` for an unusable secret, or
    /// `Conflict` if someone else changed the provider first.
    pub async fn change_provider_secret(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        client_secret: &Secret<String>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.change_provider_secret_with_key(tenant, id, client_secret, None, caller)
            .await
    }

    /// Replaces a provider's client secret; for Apple, its key and the
    /// key's identifier at Apple, `key_id`, together. The key is handed to
    /// the key provider before anything is stored.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, `Invalid` for an unusable secret,
    /// `federation.apple_invalid` for a key identifier given to another
    /// kind or missing for Apple, or `Conflict` if someone else changed
    /// the provider first.
    pub async fn change_provider_secret_with_key(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        client_secret: &Secret<String>,
        key_id: Option<&str>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let kind = self.provider(tenant, id).await?.snapshot().kind;
        let apple_invalid =
            |message: &'static str| DomainError::invalid("federation.apple_invalid", message);
        let now = to_the_microsecond(self.clock.now());
        let (sealed, held) = match (kind, key_id) {
            (ProviderKind::Apple, Some(key_id)) => {
                let key = self.hold(tenant, client_secret).await?;
                (None, Some((key, key_id.to_owned())))
            }
            (ProviderKind::Apple, None) => {
                return Err(apple_invalid(
                    "Apple's key is replaced together with its identifier, `key_id`",
                ));
            }
            (_, Some(_)) => {
                return Err(apple_invalid(
                    "only Sign in with Apple has a key identifier",
                ));
            }
            (ProviderKind::Saml, None) => return Err(no_secret_for_saml()),
            (_, None) => (Some(self.seal(tenant, client_secret).await?), None),
        };
        self.change_with(tenant, id, caller, |provider| {
            // The kind never changes; read again in case of a race.
            if provider.snapshot().kind != kind {
                return Err(DomainError::conflict(
                    "federation.provider_modified_concurrently",
                    "the identity provider was changed meanwhile",
                ));
            }
            if let Some((key, key_id)) = held {
                provider.hold_key(key, &key_id, now)?;
            }
            if let Some(sealed) = sealed {
                provider.change_secret(sealed, now);
            }
            Ok(Some(FederationEvent::ProviderSecretChanged {
                provider_id: provider.id(),
                alias: provider.alias().as_str().to_owned(),
            }))
        })
        .await
        .map(|_| ())
    }

    /// Enables or disables a provider; disabling applies its own disable
    /// policy. Setting the status it already has changes nothing and
    /// announces nothing.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, or `Conflict` if someone else changed the
    /// provider first.
    pub async fn set_provider_status(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        status: ProviderStatus,
        caller: Caller,
    ) -> Result<IdentityProvider, DomainError> {
        match status {
            ProviderStatus::Enabled => self.enable_provider(tenant, id, caller).await,
            ProviderStatus::Disabled => self.disable_provider(tenant, id, None, caller).await,
        }
    }

    /// Disables a provider with `policy`, the policy of this time, or its
    /// own disable policy when none is given. Nobody signs in through it
    /// from the commit on; under `end_sessions` and `unlink` a run of the
    /// policy is kept on it for the worker. Disabling a disabled provider
    /// again starts a run of another policy, and with `keep`, or the policy
    /// of the run in progress, changes nothing. See
    /// `docs/architecture/contexts/federation.md`, "Disabling a provider".
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, or `Conflict` if someone else changed the
    /// provider first.
    pub async fn disable_provider(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        policy: Option<DisablePolicy>,
        caller: Caller,
    ) -> Result<IdentityProvider, DomainError> {
        let now = to_the_microsecond(self.clock.now());
        self.change_with(tenant, id, caller, |provider| {
            let policy = policy.unwrap_or(provider.snapshot().settings.on_disable);
            Ok(provider
                .disable(policy, now)
                .then(|| FederationEvent::ProviderDisabled {
                    provider_id: provider.id(),
                    alias: provider.alias().as_str().to_owned(),
                    policy: policy.as_str(),
                }))
        })
        .await
    }

    /// Enables a provider, and stops a run of a policy in progress: what
    /// it ended stays ended, and `federation.provider_policy_applied`
    /// records how far it went.
    ///
    /// # Errors
    ///
    /// Returns `NotFound`, or `Conflict` if someone else changed the
    /// provider first.
    pub async fn enable_provider(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
        caller: Caller,
    ) -> Result<IdentityProvider, DomainError> {
        let now = to_the_microsecond(self.clock.now());
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut provider = self
            .providers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(provider_not_found)?;
        let Some(stopped) = provider.enable(now) else {
            return Ok(provider);
        };
        self.providers.update(uow.as_mut(), &provider).await?;
        let (provider_id, alias) = (provider.id(), provider.alias().as_str().to_owned());
        if let Some(run) = stopped {
            self.record(
                uow.as_mut(),
                caller,
                &FederationEvent::ProviderPolicyApplied {
                    provider_id,
                    alias: alias.clone(),
                    policy: run.policy.as_str(),
                    people: run.people,
                    complete: false,
                },
            )?;
        }
        self.record(
            uow.as_mut(),
            caller,
            &FederationEvent::ProviderEnabled { provider_id, alias },
        )?;
        uow.commit().await?;
        Ok(provider)
    }

    /// The provider with this identifier.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has none.
    pub async fn provider(
        &self,
        tenant: &TenantContext,
        id: ProviderId,
    ) -> Result<IdentityProvider, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.providers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(provider_not_found)
    }

    /// The provider with this alias. An alias that could not be one is
    /// answered like one nobody has.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has none.
    pub async fn provider_by_alias(
        &self,
        tenant: &TenantContext,
        alias: &str,
    ) -> Result<IdentityProvider, DomainError> {
        let alias = Alias::parse(alias).map_err(|_| provider_not_found())?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.providers
            .find_by_alias(uow.as_mut(), &alias)
            .await?
            .ok_or_else(provider_not_found)
    }

    /// The tenant's providers, ordered by alias.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn providers(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<IdentityProvider>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.providers.list(uow.as_mut()).await
    }

    /// The page of the tenant's providers a list's query asks for: its
    /// filters, its search and its order
    /// ([`PROVIDERS`](crate::api::PROVIDERS)). Never their secrets.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn find_providers(
        &self,
        tenant: &TenantContext,
        query: &hodor_kernel::list::ListQuery,
    ) -> Result<hodor_kernel::Page<IdentityProvider>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.providers.find(uow.as_mut(), query).await
    }

    /// The client secret of a provider, to present to the provider. For
    /// the code that talks to the provider and for nothing else: it is
    /// never returned by an interface.
    ///
    /// # Errors
    ///
    /// Returns `secret.unreadable` if it cannot be opened.
    pub async fn client_secret(
        &self,
        tenant: &TenantContext,
        provider: &IdentityProvider,
    ) -> Result<Secret<String>, DomainError> {
        let opened = self
            .secrets
            .open(tenant, CLIENT_SECRET, &provider.snapshot().client_secret)
            .await?;
        String::from_utf8(opened.expose().clone())
            .map(Secret::new)
            .map_err(|_| hodor_kernel::sealing::unreadable("the client secret is not text"))
    }

    /// Whose a provider's subject is, if anyone's. Found by the provider
    /// and the subject, and by nothing else.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn find_user(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<UserId>, DomainError> {
        Ok(self
            .links
            .find(uow, provider_id, subject)
            .await?
            .map(|link| link.user_id))
    }

    /// Records that an external identity belongs to a user the sign-in
    /// just created, in the caller's unit of work, so that it is stored
    /// together with the user.
    ///
    /// # Errors
    ///
    /// Returns `federation.identity_already_linked` if it already belongs
    /// to anyone, and `NotFound` if the tenant has no such provider.
    pub async fn link(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: Subject,
        user_id: UserId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.link_through(
            uow,
            provider_id,
            subject,
            user_id,
            (LINKED_AT_SIGN_IN, PROOF_NEW_PERSON),
            caller,
        )
        .await
    }

    /// As [`Self::link`], recording where the link was made and how its
    /// account was proved: `how` is [`LINKED_AT_SIGN_IN`] or
    /// [`THROUGH_ACCOUNT_PAGE`], and one of the proofs, such as
    /// [`PROOF_PASSWORD`].
    ///
    /// # Errors
    ///
    /// Returns `federation.identity_already_linked` if it already belongs
    /// to anyone, and `NotFound` if the tenant has no such provider.
    pub async fn link_through(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: Subject,
        user_id: UserId,
        how: (&'static str, &'static str),
        caller: Caller,
    ) -> Result<(), DomainError> {
        let (through, proof) = how;
        let now = self.clock.now();
        let link = ExternalIdentity {
            id: LinkId::generate(),
            provider_id,
            subject,
            user_id,
            linked_at: now,
            last_used_at: now,
        };
        if !self.links.insert(uow, &link).await? {
            return Err(DomainError::conflict(
                "federation.identity_already_linked",
                "this external identity already belongs to a user",
            ));
        }
        self.record(
            uow,
            caller,
            &FederationEvent::IdentityLinked {
                provider_id,
                user_id,
                through,
                proof,
            },
        )
    }

    /// Records that a link just signed its user in.
    ///
    /// # Errors
    ///
    /// Returns `federation.link_not_found` if there is no such link.
    pub async fn mark_used(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<(), DomainError> {
        if self
            .links
            .mark_used(uow, provider_id, subject, self.clock.now())
            .await?
        {
            Ok(())
        } else {
            Err(link_not_found())
        }
    }

    /// The external identities of a user, oldest link first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn links_of(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.links.list_for_user(uow.as_mut(), user_id).await
    }

    /// Whether every link `user` has is to a provider that links the
    /// accounts of `domain` by itself: an account a provider not trusted for
    /// the domain created, or was linked to, is never joined automatically.
    /// In the caller's unit of work.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn links_all_trusted_for(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        domain: &str,
    ) -> Result<bool, DomainError> {
        for link in self.links.list_for_user(uow, user_id).await? {
            let trusted = self
                .providers
                .get(uow, link.provider_id)
                .await?
                .is_some_and(|provider| {
                    provider.snapshot().settings.links_automatically_for(domain)
                });
            if !trusted {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Removes one of the person's own links, by its identifier, as the
    /// account page asks. `signs_in_otherwise` says whether the person has
    /// a password or a passkey. See `docs/architecture/contexts/
    /// federation.md`, "Linking from the account page".
    ///
    /// # Errors
    ///
    /// Returns `federation.link_not_found` for a link that is not theirs,
    /// or none, alike, and `federation.last_way_in` when neither a
    /// password, a passkey nor another link would be left.
    pub async fn unlink_own(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        link_id: LinkId,
        signs_in_otherwise: bool,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let link = self
            .links
            .get(uow.as_mut(), link_id)
            .await?
            .filter(|link| link.user_id == user_id)
            .ok_or_else(link_not_found)?;
        let others = self
            .links
            .list_for_user(uow.as_mut(), user_id)
            .await?
            .into_iter()
            .filter(|other| other.id != link_id)
            .count();
        if !signs_in_otherwise && others == 0 {
            return Err(DomainError::conflict(
                "federation.last_way_in",
                "this is the last way you have to sign in; set a password or link another identity first",
            ));
        }
        self.links
            .remove(uow.as_mut(), link.provider_id, &link.subject)
            .await?
            .ok_or_else(link_not_found)?;
        self.record(
            uow.as_mut(),
            caller,
            &FederationEvent::IdentityUnlinked {
                provider_id: link.provider_id,
                user_id,
                through: THROUGH_ACCOUNT_PAGE,
                proof: PROOF_RECENT_SIGN_IN,
            },
        )?;
        // The groups the provider gave go with its last link to the person.
        let still_linked = self
            .links
            .list_for_user(uow.as_mut(), user_id)
            .await?
            .iter()
            .any(|other| other.provider_id == link.provider_id);
        if !still_linked {
            self.take_away_given(
                uow.as_mut(),
                link.provider_id,
                user_id,
                GROUPS_AT_UNLINK,
                caller,
            )
            .await?;
        }
        uow.commit().await
    }

    pub(crate) fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &FederationEvent,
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

fn link_not_found() -> DomainError {
    DomainError::not_found("federation.link_not_found", "there is no such link")
}
