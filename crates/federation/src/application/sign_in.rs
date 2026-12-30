//! Signing in through a provider: the way there and back, and who the
//! person turns out to be.
//!
//! See `docs/architecture/contexts/federation.md`, "Signing in through a
//! provider". The rule that matters most is in `resolve`: an external
//! identity is never let into an existing account because of an email
//! address.

pub(crate) mod logout;
use crate::application::address::{
    SignInAddress, callback_address_under, form_post_address_under, installation_root,
    saml_assertion_consumer_address_under,
};
use crate::application::apple::{self, PostedName};
use crate::application::facebook::FacebookClient;
use crate::application::github::GitHubClient;
use crate::application::openid::{OpenIdClient, VerifiedIdentity};
use crate::application::ports::{
    DirectoryAnswer, DirectoryClient, DirectoryQuery, HostOrigins, LockoutPolicy,
    PendingAuthorizationStore, PendingLinkStore, VerifiedDomains,
};
use crate::application::saml::{self, SamlClient};
use crate::application::service::FederationService;
use crate::domain::event::FederationEvent;
use crate::domain::lifecycle::{
    CUSTOM_ATTRIBUTE_FIELD, GroupClaim, GroupClaims, Precedence, Said, attribute_precedence,
    mapped_claims, synchronized_profile,
};
use crate::domain::link::Subject;
use crate::domain::pending_authorization::{KeptAnswer, PendingAuthorization};
use crate::domain::provider::{
    IDENTIFIER_PLACE, IdentityProvider, LONGEST_CLAIM_VALUE, ProviderId, ProviderKind, claims_from,
    custom_values_from,
};
use hodor_authentication::api::{
    AttemptGuard, AuthTransaction, Authenticator, AuthenticatorTraits, ExternalInput, Factor,
    StepInput, StepOutcome, TransactionId,
};
use hodor_identity::api::{
    AttributeService, ClaimField, CreateUser, IdentifierKind, IdentityService, Profile,
    StandardClaims, UserKind,
};
use hodor_kernel::{
    Caller, Clock, Digest, DomainError, ErrorKind, EventEnvelope, EventMetadata, Secret, SecretBox,
    TenantContext, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;
use time::Duration;

/// The key of the alternative, in flows and in what is submitted to it.
pub const EXTERNAL_STEP: &str = "external";
/// The purpose PKCE verifiers are sealed for.
/// The purpose the PKCE verifier of a pending authorization is sealed for.
pub const CODE_VERIFIER: &str = "federation.code_verifier";
/// A pending authorization lasts as long as a sign-in.
const PENDING_LIFETIME: Duration = Duration::minutes(10);
/// What the state of a link begun from the account page starts with, so
/// that the provider's one callback page tells it from a sign-in's.
pub const LINK_MARK: &str = "link-";

mod collision;
mod link;
pub use link::{LinkAnswer, ListedLink};

/// A provider as the sign-in page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferedProvider {
    /// Its name in addresses.
    pub alias: String,
    /// What a person reads.
    pub display_name: String,
    /// How a person signs in through it: by leaving for it, or, for a
    /// directory, by typing an identifier and a password here.
    pub kind: ProviderKind,
}

/// Why a sign-in through a provider was refused: recorded, never shown.
struct Refusal {
    provider_id: Option<ProviderId>,
    reason: &'static str,
    detail: Option<String>,
}

impl Refusal {
    const fn new(provider_id: Option<ProviderId>, reason: &'static str) -> Self {
        Self {
            provider_id,
            reason,
            detail: None,
        }
    }
}

/// The page a provider sends people back to: the address to register at
/// the provider. `public_url` is the address people reach this
/// installation at, without a path.
#[must_use]
pub fn callback_address(public_url: &str, tenant_slug: &str, alias: &str) -> String {
    callback_address_under(&installation_root(public_url, tenant_slug), alias)
}

/// The use cases of signing in through a provider.
#[derive(Clone)]
pub struct ExternalSignIn {
    saml_sessions: Option<Arc<dyn logout::SamlSessionStore>>,
    federation: FederationService,
    openid: OpenIdClient,
    github: GitHubClient,
    facebook: FacebookClient,
    saml: SamlClient,
    identity: IdentityService,
    pending: Arc<dyn PendingAuthorizationStore>,
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    secrets: Arc<dyn SecretBox>,
    digest: Arc<dyn Digest>,
    clock: Arc<dyn Clock>,
    public_url: String,
    /// What signing in through a directory needs; `None` when this
    /// installation uses no directory.
    directories: Option<Directories>,
    /// The tenant's custom attributes, given to a person a provider
    /// creates; `None` when they are not wired, and nothing is given.
    attributes: Option<AttributeService>,
    /// Where a link waiting at a sign-in is kept; `None` when it is not
    /// wired, and nothing waits: a collision is refused alone.
    pending_links: Option<Arc<dyn PendingLinkStore>>,
    /// Whether the tenant holds a domain verified, for automatic linking;
    /// `None` when it is not wired, and no provider links by itself.
    verified_domains: Option<Arc<dyn VerifiedDomains>>,
    /// The origin of the tenant's own host, so that the SAML metadata names
    /// an assertion consumer there too; `None` when it is not wired, and
    /// the metadata names the installation's address alone.
    host_origins: Option<Arc<dyn HostOrigins>>,
}

/// The prefix of a custom attribute's name among the claims a SAML
/// response gave, as they are kept until the sign-in finishes.
const CUSTOM_ATTRIBUTE_CLAIM: &str = "custom_attributes.";

/// What signing in through a directory needs.
#[derive(Clone)]
struct Directories {
    client: Arc<dyn DirectoryClient>,
    guard: AttemptGuard,
    policy: Arc<dyn LockoutPolicy>,
}

impl std::fmt::Debug for ExternalSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalSignIn").finish_non_exhaustive()
    }
}

impl ExternalSignIn {
    /// Wires the use cases to what they need. `public_url` is the address
    /// people reach this installation at, without a path.
    #[allow(clippy::too_many_arguments, reason = "one argument per port")]
    #[must_use]
    pub fn new(
        federation: FederationService,
        openid: OpenIdClient,
        github: GitHubClient,
        facebook: FacebookClient,
        saml: SamlClient,
        identity: IdentityService,
        pending: Arc<dyn PendingAuthorizationStore>,
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        secrets: Arc<dyn SecretBox>,
        digest: Arc<dyn Digest>,
        clock: Arc<dyn Clock>,
        public_url: &str,
    ) -> Self {
        Self {
            federation,
            openid,
            github,
            facebook,
            saml,
            identity,
            pending,
            units_of_work,
            secrets,
            digest,
            clock,
            public_url: public_url.trim_end_matches('/').to_owned(),
            directories: None,
            attributes: None,
            pending_links: None,
            verified_domains: None,
            host_origins: None,
            saml_sessions: None,
        }
    }

    /// The same use cases, naming in the SAML metadata an assertion
    /// consumer at the tenant's own host, which `host_origins` answers.
    #[must_use]
    pub fn with_host_origins(mut self, host_origins: Arc<dyn HostOrigins>) -> Self {
        self.host_origins = Some(host_origins);
        self
    }

    /// The same use cases, linking at a sign-in: a collision keeps a
    /// pending link in `pending_links`, made when the person proves the
    /// account, and a provider links by itself for its automatic linking
    /// domains that `verified_domains` says the tenant holds. See
    /// `docs/architecture/contexts/federation.md`, "Linking at a sign-in".
    #[must_use]
    pub fn with_linking(
        mut self,
        pending_links: Arc<dyn PendingLinkStore>,
        verified_domains: Arc<dyn VerifiedDomains>,
    ) -> Self {
        self.pending_links = Some(pending_links);
        self.verified_domains = Some(verified_domains);
        self
    }

    /// The same use cases, giving a person a provider creates the custom
    /// attributes the provider's settings name.
    #[must_use]
    pub fn with_attributes(mut self, attributes: AttributeService) -> Self {
        self.attributes = Some(attributes);
        self
    }

    /// The same use cases, able to sign people in through directories:
    /// with the client that asks them, and what counts attempts.
    #[must_use]
    pub fn with_directories(
        mut self,
        client: Arc<dyn DirectoryClient>,
        guard: AttemptGuard,
        policy: Arc<dyn LockoutPolicy>,
    ) -> Self {
        self.directories = Some(Directories {
            client,
            guard,
            policy,
        });
        self
    }

    /// The providers the tenant offers on its sign-in page: the enabled
    /// ones, by alias.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn offered(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<OfferedProvider>, DomainError> {
        Ok(self
            .federation
            .providers(tenant)
            .await?
            .into_iter()
            .filter(IdentityProvider::is_enabled)
            .map(|provider| OfferedProvider {
                alias: provider.alias().as_str().to_owned(),
                display_name: provider.snapshot().settings.display_name.clone(),
                kind: provider.snapshot().kind,
            })
            .collect())
    }

    /// Whether `user` has an external identity at a provider the tenant
    /// has enabled: what signing in through a provider takes, as a
    /// simulation of the tenant's flow reads it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn has_enabled_link(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<bool, DomainError> {
        let links = self.federation.links_of(tenant, user).await?;
        if links.is_empty() {
            return Ok(false);
        }
        let enabled: Vec<_> = self
            .federation
            .providers(tenant)
            .await?
            .into_iter()
            .filter(IdentityProvider::is_enabled)
            .map(|provider| provider.id())
            .collect();
        Ok(links.iter().any(|link| enabled.contains(&link.provider_id)))
    }

    /// The page a provider sends people back to: the address to register
    /// at the provider.
    #[must_use]
    pub fn callback_address(&self, tenant_slug: &str, alias: &str) -> String {
        callback_address(&self.public_url, tenant_slug, alias)
    }

    /// An enabled provider of the tenant, by alias. A disabled one is
    /// answered like one that does not exist.
    async fn enabled(
        &self,
        tenant: &TenantContext,
        alias: &str,
    ) -> Result<IdentityProvider, DomainError> {
        let provider = self.federation.provider_by_alias(tenant, alias).await?;
        if provider.is_enabled() {
            Ok(provider)
        } else {
            Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ))
        }
    }

    /// Starts the pending authorization of a sign-in to a provider and answers with the
    /// address at the provider to send the person to. A pending authorization the sign-in
    /// already had is replaced.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no
    /// enabled provider with this alias, and
    /// `federation.provider_unavailable` if the provider cannot be used.
    pub async fn begin(
        &self,
        tenant: &TenantContext,
        at: SignInAddress<'_>,
        transaction_id: TransactionId,
        alias: &str,
    ) -> Result<String, DomainError> {
        self.begin_pending(tenant, at, transaction_id, alias, None)
            .await
    }

    /// Starts a pending authorization under `key`: a sign-in's, or, with
    /// `link_user`, a link's, whose state starts with [`LINK_MARK`]. The
    /// provider is given the addresses of `at`, the address the person is
    /// at, which the pending authorization records.
    async fn begin_pending(
        &self,
        tenant: &TenantContext,
        at: SignInAddress<'_>,
        key: TransactionId,
        alias: &str,
        link_user: Option<UserId>,
    ) -> Result<String, DomainError> {
        let provider = self.enabled(tenant, alias).await?;
        let mark = if link_user.is_some() { LINK_MARK } else { "" };
        let root = at.root(&self.public_url);
        let mut redirect_uri = callback_address_under(&root, provider.alias().as_str());
        let request = match provider.snapshot().kind {
            ProviderKind::OpenIdConnect | ProviderKind::Microsoft | ProviderKind::LinkedIn => {
                self.openid
                    .begin_marked(&provider, &redirect_uri, mark)
                    .await?
            }
            ProviderKind::Apple => {
                // Apple posts its answer to the form post address, which
                // is where it is sent back to and what the code is
                // exchanged with.
                redirect_uri = form_post_address_under(&root, provider.alias().as_str());
                self.openid
                    .begin_marked(&provider, &redirect_uri, mark)
                    .await?
            }
            ProviderKind::GitHub => self.github.begin_marked(&provider, &redirect_uri, mark),
            ProviderKind::Facebook => self.facebook.begin_marked(&provider, &redirect_uri, mark),
            ProviderKind::Saml => {
                let settings = saml::settings_of(&provider).ok_or_else(|| {
                    DomainError::internal(
                        "federation.stored_data_invalid",
                        "a SAML provider has no SAML settings",
                    )
                })?;
                // What a SAML provider answers at, and checks the response
                // against, is the assertion consumer address.
                redirect_uri =
                    saml_assertion_consumer_address_under(&root, provider.alias().as_str());
                let service_provider = saml::service_provider_at(
                    &self.public_url,
                    at.slug,
                    provider.alias().as_str(),
                    &redirect_uri,
                );
                self.saml
                    .begin(settings, &service_provider, self.clock.now(), mark)
            }
            // Nobody leaves for a directory.
            ProviderKind::Ldap => {
                return Err(DomainError::not_found(
                    "federation.provider_not_found",
                    "there is no such identity provider",
                ));
            }
        };

        let verifier = Secret::new(request.code_verifier.expose().clone().into_bytes());
        let pending = PendingAuthorization {
            transaction_id: key,
            link_user_id: link_user,
            provider_id: provider.id(),
            state_hash: self.digest.sha256(request.state.as_bytes()),
            nonce: request.nonce,
            code_verifier: self.secrets.seal(tenant, CODE_VERIFIER, &verifier).await?,
            redirect_uri,
            host: at.host_name().map(str::to_owned),
            expires_at: self.clock.now() + PENDING_LIFETIME,
            kept_answer: None,
            receipt_hash: None,
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.pending.put(uow.as_mut(), &pending).await?;
        uow.commit().await?;
        Ok(request.url)
    }

    /// Hodor's metadata for a SAML provider of the tenant, to give the
    /// identity provider: one entity, the installation's, with an assertion
    /// consumer at the installation's address and one at the tenant's host
    /// when it has one.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no
    /// enabled SAML provider with this alias.
    pub async fn saml_metadata(
        &self,
        tenant: &TenantContext,
        tenant_slug: &str,
        alias: &str,
    ) -> Result<String, DomainError> {
        let provider = self.enabled(tenant, alias).await?;
        if provider.snapshot().kind != ProviderKind::Saml {
            return Err(DomainError::not_found(
                "federation.provider_not_found",
                "there is no such identity provider",
            ));
        }
        let alias = provider.alias().as_str();
        let mut roots = vec![installation_root(&self.public_url, tenant_slug)];
        if let Some(host_origins) = &self.host_origins
            && let Some(origin) = host_origins.origin_of(tenant).await?
        {
            roots.push(origin);
        }
        let consumers: Vec<_> = roots
            .iter()
            .map(|root| saml_assertion_consumer_address_under(root, alias))
            .collect();
        let logout: Vec<_> = if provider
            .snapshot()
            .settings
            .saml
            .as_ref()
            .is_some_and(|settings| settings.single_logout_address.is_some())
        {
            roots
                .iter()
                .map(|root| format!("{root}/saml/sp/{alias}/slo"))
                .collect()
        } else {
            Vec::new()
        };
        let public = match &self.saml.decryption {
            Some(keys) => Some(keys.public_key(tenant).await?),
            None => None,
        };
        let encryption = match &public {
            Some(hodor_kernel::PublicKey::Rsa { modulus, exponent }) => {
                Some(hodor_saml::RsaKey { modulus, exponent })
            }
            _ => None,
        };
        Ok(hodor_saml::metadata_with_encryption(
            &saml::saml_metadata_address(&self.public_url, tenant_slug, alias),
            &consumers.iter().map(String::as_str).collect::<Vec<_>>(),
            &logout.iter().map(String::as_str).collect::<Vec<_>>(),
            encryption,
        ))
    }

    /// Checks the response a SAML identity provider posted, as it arrives,
    /// against the request of the pending authorization whose state hashes
    /// to `relay_state`, and keeps only its answer there; the response itself
    /// is never stored. Answers with a new receipt for the browser that
    /// posted it: only that browser can finish with the answer. A receipt is
    /// made whether or not there was a pending authorization: the caller
    /// answers the same way.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn keep_saml_response(
        &self,
        tenant: &TenantContext,
        at: SignInAddress<'_>,
        alias: &str,
        relay_state: &str,
        response: &str,
    ) -> Result<String, DomainError> {
        let receipt = self.saml.receipt();
        let provider = match self.enabled(tenant, alias).await {
            Ok(provider) if provider.snapshot().kind == ProviderKind::Saml => provider,
            Ok(_) => return Ok(receipt),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(receipt),
            Err(error) => return Err(error),
        };
        // Only what could be a response is kept: base64, in lines.
        let base64 = response.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'\r' | b'\n')
        });
        if response.is_empty()
            || response.len() > hodor_saml::MAX_POSTED_BYTES
            || !base64
            || relay_state.is_empty()
        {
            return Ok(receipt);
        }
        let state_hash = self.digest.sha256(relay_state.as_bytes());
        let receipt_hash = self.digest.sha256(receipt.as_bytes());
        // Claimed first, in one step: of several responses posted at once for
        // one sign-in, only the one that claims it is checked.
        let mut uow = self.units_of_work.begin(tenant).await?;
        let pending = self
            .pending
            .claim(
                uow.as_mut(),
                provider.id(),
                state_hash,
                receipt_hash,
                self.clock.now(),
            )
            .await?;
        uow.commit().await?;
        // Nothing is checked for a relay state no sign-in is waiting with,
        // nor for one that left from the other address.
        let Some(pending) = pending.filter(|pending| pending.host.as_deref() == at.host_name())
        else {
            return Ok(receipt);
        };

        // Checked now, against the request of that sign-in; only the answer
        // is kept, never the response.
        let service_provider = saml::service_provider_at(
            &self.public_url,
            at.slug,
            provider.alias().as_str(),
            &pending.redirect_uri,
        );
        let answer = match self
            .saml
            .finish(
                tenant,
                &provider,
                &service_provider,
                response,
                &pending.nonce,
                self.clock.now(),
            )
            .await
        {
            Ok((identity, logout)) => {
                let claim = self.pending_logout(tenant, &pending, logout).await?;
                KeptAnswer::Verified {
                    subject: identity.subject,
                    email: identity.email,
                    // SAML has no way of saying whether an address is
                    // vouched for; that is the provider's setting.
                    email_verified: false,
                    name: identity.name,
                    claims: ClaimField::ALL
                        .into_iter()
                        .filter_map(|field| {
                            identity
                                .claims
                                .get(field)
                                .map(|value| (field.as_str().to_owned(), value.to_owned()))
                        })
                        .chain(identity.custom.iter().filter_map(|(name, value)| {
                            value.as_str().map(|text| {
                                (format!("{CUSTOM_ATTRIBUTE_CLAIM}{name}"), text.to_owned())
                            })
                        }))
                        .chain(claim)
                        .collect(),
                    groups: identity.groups,
                }
            }
            Err(reason) => KeptAnswer::Refused { reason },
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.pending
            .answer(
                uow.as_mut(),
                provider.id(),
                state_hash,
                receipt_hash,
                &answer,
            )
            .await?;
        uow.commit().await?;
        Ok(receipt)
    }

    /// Checks the answer Apple posted, as it arrives: claims the pending
    /// authorization of this Apple provider whose state hashes to `state`,
    /// exchanges `code` with a client secret the key provider signs, checks
    /// the ID token against that pending authorization's nonce, and keeps
    /// only the answer there, with the name posted in `user`. Answers with
    /// a new receipt for the browser that posted it, whether or not there
    /// was a pending authorization: the caller answers the same way.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn keep_form_post(
        &self,
        tenant: &TenantContext,
        at: SignInAddress<'_>,
        alias: &str,
        state: &str,
        code: &str,
        user: Option<&str>,
    ) -> Result<String, DomainError> {
        let receipt = self.saml.receipt();
        let provider = match self.enabled(tenant, alias).await {
            Ok(provider) if provider.snapshot().kind == ProviderKind::Apple => provider,
            Ok(_) => return Ok(receipt),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(receipt),
            Err(error) => return Err(error),
        };
        if state.is_empty() || code.is_empty() || code.len() > 2048 {
            return Ok(receipt);
        }
        let state_hash = self.digest.sha256(state.as_bytes());
        let receipt_hash = self.digest.sha256(receipt.as_bytes());
        // Claimed first, in one step: of several answers posted at once for
        // one sign-in, only the one that claims it is exchanged.
        let mut uow = self.units_of_work.begin(tenant).await?;
        let pending = self
            .pending
            .claim(
                uow.as_mut(),
                provider.id(),
                state_hash,
                receipt_hash,
                self.clock.now(),
            )
            .await?;
        uow.commit().await?;
        // Nothing is asked of Apple for a state no sign-in is waiting
        // with, nor for one that left from the other address.
        let Some(pending) = pending.filter(|pending| pending.host.as_deref() == at.host_name())
        else {
            return Ok(receipt);
        };

        let answered = match apple::client_secret(
            self.federation.held_keys()?,
            tenant,
            &provider,
            self.clock.now(),
        )
        .await
        {
            Ok(client_secret) => {
                self.openid
                    .finish(
                        &provider,
                        &client_secret,
                        &pending.redirect_uri,
                        code,
                        &Secret::new(String::new()),
                        &pending.nonce,
                    )
                    .await
            }
            Err(error) => Err(error),
        };
        let answer = match answered {
            Ok(identity) => {
                let name = PostedName::read(user);
                KeptAnswer::Verified {
                    subject: identity.subject,
                    email: identity.email,
                    email_verified: identity.email_verified,
                    name: name.display_name(),
                    claims: name.claims(),
                    // Apple vouches for no group.
                    groups: GroupClaims::new(),
                }
            }
            // Only the reason is kept: the refusal is recorded when the
            // sign-in finishes, as a SAML response's is.
            Err(error) => KeptAnswer::Refused {
                reason: if error.code() == "federation.identity_not_verified" {
                    "answer_refused"
                } else {
                    "provider_unavailable"
                },
            },
        };
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.pending
            .answer(
                uow.as_mut(),
                provider.id(),
                state_hash,
                receipt_hash,
                &answer,
            )
            .await?;
        uow.commit().await?;
        Ok(receipt)
    }

    /// Takes the pending authorization of a sign-in, so that it cannot be finished twice.
    async fn take_pending(
        &self,
        tenant: &TenantContext,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingAuthorization>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let pending = self.pending.take(uow.as_mut(), transaction_id).await?;
        uow.commit().await?;
        Ok(pending)
    }

    /// Finishes the pending authorization of a sign-in with what the provider sent back.
    /// Answers the user who signed in, or why nobody did.
    async fn finish(
        &self,
        tenant: &TenantContext,
        transaction_id: TransactionId,
        input: &ExternalInput,
    ) -> Result<Result<UserId, Refusal>, DomainError> {
        // The pending authorization is gone before anything is checked.
        let Some(pending) = self.take_pending(tenant, transaction_id).await? else {
            return Ok(Err(Refusal::new(None, "no_pending_authorization")));
        };
        // A link's is never finished as a sign-in.
        if pending.link_user_id.is_some() {
            return Ok(Err(Refusal::new(Some(pending.provider_id), "a_link")));
        }
        match self.verify(tenant, &pending, input).await? {
            Ok((provider, identity)) => {
                let result = self
                    .resolve(tenant, &provider, identity, Some(transaction_id))
                    .await?;
                if let Ok(user) = &result
                    && provider.snapshot().kind == ProviderKind::Saml
                {
                    self.stage_saml(tenant, &pending, *user).await?;
                }
                Ok(result)
            }
            Err(refusal) => Ok(Err(refusal)),
        }
    }

    /// Checks what the provider sent back against a pending authorization
    /// taken already: unexpired, the state, the provider, and the
    /// provider's own checks. Answers the provider and who the person is
    /// there, or why not.
    async fn verify(
        &self,
        tenant: &TenantContext,
        pending: &PendingAuthorization,
        input: &ExternalInput,
    ) -> Result<Result<(IdentityProvider, VerifiedIdentity), Refusal>, DomainError> {
        let refuse = |reason| Ok(Err(Refusal::new(Some(pending.provider_id), reason)));
        if self.clock.now() >= pending.expires_at {
            return refuse("authorization_expired");
        }
        let (Some(alias), Some(state)) = (input.field("provider"), input.field("state")) else {
            return refuse("answer_incomplete");
        };
        if self.digest.sha256(state.expose().as_bytes()) != pending.state_hash {
            return refuse("state_mismatch");
        }
        let provider = match self.enabled(tenant, alias.expose()).await {
            Ok(provider) if provider.id() == pending.provider_id => provider,
            Ok(_) => return refuse("another_provider"),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return refuse("provider_not_offered");
            }
            Err(error) => return Err(error),
        };

        if matches!(
            provider.snapshot().kind,
            ProviderKind::Saml | ProviderKind::Apple
        ) {
            return Ok(Self::finish_with_kept_answer(
                self.digest.as_ref(),
                &provider,
                pending,
                input,
            )
            .map(|identity| (provider.clone(), identity)));
        }
        let Some(code) = input.field("code") else {
            return refuse("answer_incomplete");
        };
        let opened = self
            .secrets
            .open(tenant, CODE_VERIFIER, &pending.code_verifier)
            .await?;
        let code_verifier = String::from_utf8(opened.expose().clone())
            .map(Secret::new)
            .map_err(|_| hodor_kernel::sealing::unreadable("the code verifier is not text"))?;
        let client_secret = self.federation.client_secret(tenant, &provider).await?;
        let answered = match provider.snapshot().kind {
            ProviderKind::OpenIdConnect | ProviderKind::Microsoft | ProviderKind::LinkedIn => {
                self.openid
                    .finish(
                        &provider,
                        &client_secret,
                        &pending.redirect_uri,
                        code.expose(),
                        &code_verifier,
                        &pending.nonce,
                    )
                    .await
            }
            // A directory has no pending authorization to finish, and a
            // SAML provider and Apple were finished above.
            ProviderKind::Ldap | ProviderKind::Saml | ProviderKind::Apple => {
                return refuse("another_kind");
            }
            ProviderKind::GitHub => {
                self.github
                    .finish(
                        &provider,
                        &client_secret,
                        &pending.redirect_uri,
                        code.expose(),
                    )
                    .await
            }
            ProviderKind::Facebook => {
                self.facebook
                    .finish(
                        &provider,
                        &client_secret,
                        &pending.redirect_uri,
                        code.expose(),
                    )
                    .await
            }
        };
        let identity = match answered {
            Ok(identity) => identity,
            Err(error) if error.code() == "federation.identity_not_verified" => {
                return Ok(Err(Refusal {
                    provider_id: Some(provider.id()),
                    reason: "answer_refused",
                    detail: error.detail().map(str::to_owned),
                }));
            }
            Err(error) => return Err(error),
        };
        Ok(Ok((provider, identity)))
    }

    /// Finishes the pending authorization of a sign-in whose answer was
    /// posted by a form, a SAML response or Apple's, with the answer kept
    /// for it, checked against this sign-in's request when it arrived, for
    /// the browser that carried it.
    fn finish_with_kept_answer(
        digest: &dyn Digest,
        provider: &IdentityProvider,
        pending: &PendingAuthorization,
        input: &ExternalInput,
    ) -> Result<VerifiedIdentity, Refusal> {
        let refuse = |reason| Err(Refusal::new(Some(provider.id()), reason));
        let (Some(answer), Some(kept_receipt)) =
            (pending.kept_answer.as_ref(), pending.receipt_hash)
        else {
            return refuse("no_response");
        };
        // The browser that finishes must be the one that carried the
        // response here: whoever started the sign-in knows its state, and
        // could have handed the address at the identity provider to
        // somebody else.
        let carried = input
            .field("receipt")
            .is_some_and(|receipt| digest.sha256(receipt.expose().as_bytes()) == kept_receipt);
        if !carried {
            return refuse("receipt_mismatch");
        }
        match answer {
            KeptAnswer::Refused { reason } => refuse(reason),
            KeptAnswer::Verified {
                subject,
                email,
                email_verified,
                name,
                claims,
                groups,
            } => {
                let mut kept = StandardClaims::default();
                let mut custom = std::collections::BTreeMap::new();
                for (claim, value) in claims {
                    if let Some(name) = claim.strip_prefix(CUSTOM_ATTRIBUTE_CLAIM) {
                        custom.insert(name.to_owned(), serde_json::Value::String(value.clone()));
                    } else if let Some(field) = ClaimField::parse(claim) {
                        kept.set(field, Some(value.clone()));
                    }
                }
                Ok(VerifiedIdentity {
                    subject: subject.clone(),
                    email: email.clone(),
                    email_verified: *email_verified,
                    name: name.clone(),
                    locale: None,
                    claims: kept,
                    custom,
                    groups: groups.clone(),
                })
            }
        }
    }

    /// Signs a person in through a directory, with what they typed.
    /// Answers the user who signed in, or why nobody did.
    async fn finish_with_directory(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &ExternalInput,
    ) -> Result<Result<UserId, Refusal>, DomainError> {
        let (Some(alias), Some(identifier), Some(password)) = (
            input.field("provider"),
            input.field("identifier"),
            input.field("password"),
        ) else {
            return Ok(Err(Refusal::new(None, "answer_incomplete")));
        };
        let provider = match self.enabled(tenant, alias.expose()).await {
            Ok(provider) => provider,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Err(Refusal::new(None, "provider_not_offered")));
            }
            Err(error) => return Err(error),
        };
        let refuse = |reason| Ok(Err(Refusal::new(Some(provider.id()), reason)));
        let state = provider.snapshot();
        let (Some(directories), Some(directory), ProviderKind::Ldap) =
            (&self.directories, &state.settings.directory, state.kind)
        else {
            return refuse("another_kind");
        };

        // What the person typed, as the directory will be asked for it.
        let typed = identifier.expose().trim();
        if typed.is_empty() || typed.chars().count() > 255 || typed.chars().any(char::is_control) {
            return refuse("identifier_not_usable");
        }

        // The attempt is counted before the directory is asked. While a
        // lockout is in force this returns "too many attempts" and
        // nothing is asked.
        let key = self
            .digest
            .sha256(format!("directory:{}:{}", provider.id(), typed.to_lowercase()).as_bytes());
        let rules = directories.policy.rules(tenant).await?;
        let address = transaction.snapshot().client.address.as_deref();
        directories
            .guard
            .admit(tenant, &rules, key, address, Caller::system())
            .await?;

        // A directory takes a name with an empty password for an
        // anonymous bind and says it succeeded.
        if password.expose().is_empty() {
            return refuse("empty_password");
        }

        let query = DirectoryQuery {
            address: state.settings.issuer.clone(),
            bind_name: state.settings.client_id.clone(),
            bind_password: self.federation.client_secret(tenant, &provider).await?,
            base: directory.base.clone(),
            filter: directory
                .filter
                .replace(IDENTIFIER_PLACE, &escaped_for_filter(typed)),
            attributes: [
                &directory.subject_attribute,
                &directory.email_attribute,
                &directory.name_attribute,
            ]
            .into_iter()
            .chain(directory.claim_attributes.values())
            .chain(state.settings.custom_attributes.values())
            .chain(
                state
                    .settings
                    .group_mappings
                    .iter()
                    .map(|mapping| &mapping.claim),
            )
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect(),
        };
        let entry = match directories.client.verify(&query, password).await? {
            DirectoryAnswer::Verified(entry) => entry,
            DirectoryAnswer::Refused(reason) => return refuse(reason),
        };

        // A value that is not text is written in hexadecimal.
        let Some(subject) = entry
            .first(&directory.subject_attribute)
            .filter(|value| !value.is_empty())
            .map(|value| match std::str::from_utf8(value) {
                Ok(text) if !text.chars().any(char::is_control) => text.to_owned(),
                _ => value.iter().map(|byte| format!("{byte:02x}")).collect(),
            })
            .and_then(|value| Subject::parse(&value).ok())
        else {
            return refuse("no_subject");
        };
        let text = |attribute: &str, longest: usize| {
            entry
                .first(attribute)
                .and_then(|value| std::str::from_utf8(value).ok())
                .map(str::trim)
                .filter(|value| !value.is_empty() && value.chars().count() <= longest)
                .map(str::to_owned)
        };
        let identity = VerifiedIdentity {
            subject,
            email: text(&directory.email_attribute, 254),
            // A directory does not say. Whether its addresses can be
            // relied on is the provider's setting.
            email_verified: false,
            name: text(&directory.name_attribute, 200),
            locale: None,
            claims: claims_from(&directory.claim_attributes, |attribute| {
                text(attribute, LONGEST_CLAIM_VALUE)
            }),
            custom: custom_values_from(
                &provider.snapshot().settings.custom_attributes,
                |attribute| text(attribute, LONGEST_CLAIM_VALUE).map(serde_json::Value::String),
            ),
            // Every value of each attribute the mappings name, as the
            // directory answers it; a value that is not text matches
            // nothing.
            groups: mapped_claims(&state.settings.group_mappings)
                .into_iter()
                .map(|attribute| {
                    let values = entry
                        .values(&attribute)
                        .into_iter()
                        .filter_map(|value| std::str::from_utf8(value).ok())
                        .map(str::to_owned)
                        .collect();
                    (attribute, GroupClaim::of_values(values))
                })
                .collect(),
        };

        let resolved = self
            .resolve(tenant, &provider, identity, Some(transaction.id()))
            .await?;
        if resolved.is_ok() {
            directories.guard.succeeded(tenant, key).await?;
        }
        Ok(resolved)
    }

    /// Who an external identity is in this tenant: the user it is linked
    /// to, a user created for it, or the user whose address it vouches for
    /// when the provider links it by itself. Never an existing user on its
    /// address alone: at such a collision the person proves the account in
    /// the sign-in `transaction`, and the link waits for it.
    async fn resolve(
        &self,
        tenant: &TenantContext,
        provider: &IdentityProvider,
        identity: VerifiedIdentity,
        transaction: Option<TransactionId>,
    ) -> Result<Result<UserId, Refusal>, DomainError> {
        let refuse = |reason| Ok(Err(Refusal::new(Some(provider.id()), reason)));
        let mut uow = self.units_of_work.begin(tenant).await?;

        // By the provider and the subject, and by nothing else.
        let linked = self
            .federation
            .find_user(uow.as_mut(), provider.id(), &identity.subject)
            .await?;
        if let Some(user_id) = linked {
            let may_sign_in = match self.identity.get(tenant, user_id).await {
                Ok(user) => user.may_sign_in(),
                Err(error) if error.kind() == ErrorKind::NotFound => false,
                Err(error) => return Err(error),
            };
            if !may_sign_in {
                return refuse("user_may_not_sign_in");
            }
            self.federation
                .mark_used(uow.as_mut(), provider.id(), &identity.subject)
                .await?;
            self.keep_up_to_date(uow.as_mut(), provider, user_id, &identity)
                .await?;
            uow.commit().await?;
            return Ok(Ok(user_id));
        }

        // An address counts as vouched for when the provider says so, or
        // when an administrator said that this provider's addresses are.
        let vouched = identity.email_verified || provider.snapshot().settings.trusts_email;
        let vouched_email = identity.email.clone().filter(|_| vouched);
        // A collision: the address is an account's. The identity joins it
        // only by the provider's automatic linking, or once the person
        // proves it; never on the address alone.
        if let Some(email) = &vouched_email
            && let Some(user) = self.account_with(uow.as_mut(), email).await?
        {
            return match self
                .collide(tenant, uow, provider, identity, (email, &user), transaction)
                .await?
            {
                collision::Collision::Linked(user_id) => Ok(Ok(user_id)),
                collision::Collision::Refused => refuse("email_belongs_to_a_user"),
            };
        }
        if !provider.snapshot().settings.creates_users {
            return refuse("not_linked");
        }
        // A user needs a login identifier, and an address nobody vouches
        // for is not one.
        let Some(email) = vouched_email else {
            return refuse("no_vouched_email");
        };
        let command = CreateUser {
            kind: UserKind::Human,
            identifiers: vec![(IdentifierKind::Email, email)],
            profile: Profile {
                display_name: identity.name,
                locale: identity.locale,
            },
            confirmed: true,
        };
        // What the provider said of the person that breaks a rule of a
        // claim is left out: the person cannot correct it before they are
        // in.
        let claims = identity.claims.lenient(self.clock.now());
        let caller = Caller::system();
        let user = match self
            .identity
            .create_with_claims_in(uow.as_mut(), command, claims, true, caller)
            .await
        {
            Ok(user) => user,
            // The address belongs to a user that exists. This is where an
            // account would be taken over if the two were joined: they
            // are not, and the existing account is left as it was.
            Err(error) if error.code() == "identity.identifier_taken" => {
                return refuse("email_belongs_to_a_user");
            }
            // What the provider said about the person breaks a rule of
            // this tenant's users.
            Err(error) if error.kind() == ErrorKind::Invalid => {
                return refuse("profile_not_usable");
            }
            Err(error) => return Err(error),
        };
        // Leniently, as the standard claims: what breaks the tenant's
        // schema is left out, and the person is created all the same.
        let user = match &self.attributes {
            Some(attributes) if !identity.custom.is_empty() => {
                attributes
                    .give_from_provider_in(uow.as_mut(), user.id(), &identity.custom, caller)
                    .await?
            }
            _ => user,
        };
        match self
            .federation
            .link(
                uow.as_mut(),
                provider.id(),
                identity.subject,
                user.id(),
                caller,
            )
            .await
        {
            Ok(()) => {}
            // The same person finished two first sign-ins at once; the
            // other one made the link. Nothing of this one is stored.
            Err(error) if error.code() == "federation.identity_already_linked" => {
                return refuse("linked_meanwhile");
            }
            Err(error) => return Err(error),
        }
        // A person the sign-in creates is given the mapped groups its
        // claims name, in the same unit of work.
        self.federation
            .synchronize_groups(uow.as_mut(), provider, user.id(), &identity.groups)
            .await?;
        uow.commit().await?;
        Ok(Ok(user.id()))
    }

    /// Brings a person a provider signs in up to date, in the unit of work
    /// of the sign-in, before the session is answered: each field its
    /// precedence names, through the identity context's use cases,
    /// leniently, and its mapped groups. See
    /// `docs/architecture/contexts/federation.md`, "Keeping a person up to
    /// date". Records `federation.profile_synchronized` when a field
    /// changed or a value was left out.
    pub(super) async fn keep_up_to_date(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        provider: &IdentityProvider,
        user_id: UserId,
        identity: &VerifiedIdentity,
    ) -> Result<(), DomainError> {
        let precedence = &provider.snapshot().settings.precedence;
        let caller = Caller::system();
        let (mut changed, mut left_out) = (0, 0);
        if precedence.iter().any(|(field, wins)| {
            *wins != Precedence::Once && !field.starts_with(CUSTOM_ATTRIBUTE_FIELD)
        }) {
            let now = self.clock.now();
            let said = Said {
                name: identity.name.as_deref(),
                locale: identity.locale.as_deref(),
                claims: &identity.claims,
            };
            let mut counted = (0, 0);
            self.identity
                .change_in(uow, user_id, caller, |user| {
                    let state = user.snapshot();
                    let synchronized =
                        synchronized_profile(precedence, &state.profile, &state.claims, said, now);
                    counted = (synchronized.changed, synchronized.left_out);
                    let profile_changed = synchronized.profile != state.profile;
                    let mut event = user.change_claims(synchronized.claims, now)?;
                    if profile_changed {
                        let changed = user.change_profile(synchronized.profile, now)?;
                        event.get_or_insert(changed);
                    }
                    Ok(event.into_iter().collect())
                })
                .await?;
            changed += counted.0;
            left_out += counted.1;
        }
        let (provider_wins, person_wins) = attribute_precedence(precedence);
        if let Some(attributes) = &self.attributes
            && !(provider_wins.is_empty() && person_wins.is_empty())
        {
            let synchronized = attributes
                .synchronize_from_provider_in(
                    uow,
                    user_id,
                    &identity.custom,
                    (&provider_wins, &person_wins),
                    caller,
                )
                .await?;
            changed += synchronized.changed;
            left_out += synchronized.left_out;
        }
        // Recorded when a field changed, with the values left out beside.
        if changed > 0 {
            self.federation.record(
                uow,
                caller,
                &FederationEvent::ProfileSynchronized {
                    provider_id: provider.id(),
                    user_id,
                    changed,
                    left_out,
                },
            )?;
        }
        self.federation
            .synchronize_groups(uow, provider, user_id, &identity.groups)
            .await
    }

    /// Records why a sign-in was refused, for whoever reads the audit log.
    async fn record_refusal(
        &self,
        tenant: &TenantContext,
        refusal: Refusal,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let caller = Caller::system();
        let metadata = EventMetadata::new(
            tenant.tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        let event = FederationEvent::SignInRefused {
            provider_id: refusal.provider_id,
            reason: refusal.reason,
            detail: refusal.detail,
        };
        uow.record_event(EventEnvelope::new(metadata, &event)?);
        uow.commit().await
    }
}

/// The authenticator of the `external` alternative: it establishes who is
/// signing in and proves it, on the word of a provider.
#[derive(Debug, Clone)]
pub struct ExternalIdentityAuthenticator {
    sign_in: ExternalSignIn,
}

impl ExternalIdentityAuthenticator {
    /// Wraps the use cases as an authenticator.
    #[must_use]
    pub const fn new(sign_in: ExternalSignIn) -> Self {
        Self { sign_in }
    }
}

#[async_trait::async_trait]
impl Authenticator for ExternalIdentityAuthenticator {
    fn kind(&self) -> &'static str {
        EXTERNAL_STEP
    }

    fn traits(&self) -> AuthenticatorTraits {
        AuthenticatorTraits {
            identifies: true,
            // One factor. Which kind is not known: Hodor does not know
            // how the provider convinced itself.
            factor: Some(Factor::Knowledge),
            second_factor: None,
            method: Some(EXTERNAL_STEP),
        }
    }

    /// Offered while the tenant has a provider enabled.
    async fn offered(&self, tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(!self.sign_in.offered(tenant).await?.is_empty())
    }

    /// An answer of a provider is checked here even when the tenant has no
    /// provider enabled any more, and rejected with the reason recorded.
    fn rejects_when_not_offered(&self) -> bool {
        true
    }

    /// Anyone not yet known may try a provider; a person of the tenant has
    /// the means once linked to a provider the tenant has enabled.
    async fn has_means(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
    ) -> Result<bool, DomainError> {
        match transaction.candidate() {
            Some(user) => self.sign_in.has_enabled_link(tenant, user).await,
            None => Ok(true),
        }
    }

    async fn perform(
        &self,
        tenant: &TenantContext,
        transaction: &AuthTransaction,
        input: &StepInput,
    ) -> Result<StepOutcome, DomainError> {
        let StepInput::External(input) = input else {
            return Ok(StepOutcome::Rejected);
        };
        // A password among what was submitted means a directory: nobody
        // left, so there is no pending authorization to finish.
        let finished = if input.field("password").is_some() {
            self.sign_in
                .finish_with_directory(tenant, transaction, input)
                .await?
        } else {
            self.sign_in.finish(tenant, transaction.id(), input).await?
        };
        match finished {
            Ok(user) => Ok(StepOutcome::Authenticated { user }),
            Err(refusal) => {
                self.sign_in.record_refusal(tenant, refusal).await?;
                Ok(StepOutcome::Rejected)
            }
        }
    }
}

/// What a person typed, made safe to put into a directory's filter: the
/// characters that mean something in a filter become characters to look
/// for (RFC 4515, section 3).
fn escaped_for_filter(typed: &str) -> String {
    let mut escaped = String::with_capacity(typed.len());
    for character in typed.chars() {
        match character {
            '\\' => escaped.push_str("\\5c"),
            '*' => escaped.push_str("\\2a"),
            '(' => escaped.push_str("\\28"),
            ')' => escaped.push_str("\\29"),
            '\0' => escaped.push_str("\\00"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::escaped_for_filter;

    #[test]
    fn what_means_something_in_a_filter_becomes_a_character_to_look_for() {
        assert_eq!(escaped_for_filter("ana"), "ana");
        assert_eq!(
            escaped_for_filter("ana.silva@example.com"),
            "ana.silva@example.com"
        );
        assert_eq!(escaped_for_filter("*"), "\\2a");
        assert_eq!(
            escaped_for_filter("ana)(uid=*"),
            "ana\\29\\28uid=\\2a",
            "a filter cannot be closed and another opened"
        );
        assert_eq!(escaped_for_filter("a\\b"), "a\\5cb");
        assert_eq!(escaped_for_filter("a\0b"), "a\\00b");
        assert_eq!(
            escaped_for_filter("joão"),
            "joão",
            "other letters are themselves"
        );
    }
}
