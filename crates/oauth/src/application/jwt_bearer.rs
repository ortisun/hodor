//! The use cases of the JWT bearer grant: the issuers of assertions an
//! administrator names, changes and removes, and the token endpoint's
//! answer to `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The JWT bearer
//! grant", and Decision 0133.

use crate::application::pairwise::subject_for;
use crate::application::ports::ClientStore;
use crate::application::service::{jwks_address_forbidden, refused_jwks_address};
use crate::application::token::{IssuedTokens, Issuer, TokenService};
use crate::domain::binding::Binding;
use crate::domain::client::{Client, ClientType, GrantType};
use crate::domain::event::OauthEvent;
use crate::domain::introspection::AccessTokenRecord;
use crate::domain::jwt_bearer::{
    AssertionIssuer, AssertionIssuerId, AssertionIssuerSettings, AssertionRefusal, BearerAudience,
    CheckedBearerAssertion, LinkedProviderId, MAX_ASSERTION_ISSUERS, SubjectRule,
    assertion_issuer_not_found, assertion_issuer_taken, check_bearer_assertion,
    issuer_client_invalid, issuer_subject_invalid, read_bearer_assertion,
    too_many_assertion_issuers,
};
use crate::domain::resource_server::OPENID_SCOPES;
use crate::domain::software_statement::IssuerKeys;
use crate::domain::token::{TokenError, TokenSubject};
use hodor_kernel::{
    Actor, Caller, ClientActorId, Clock, CorrelationId, DestinationCheck, DomainError,
    EventEnvelope, EventMetadata, Secret, TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory,
    UserId,
};
use serde_json::Map;
use std::fmt;
use std::sync::Arc;

/// Stores the issuers of assertions a tenant trusts, with the clients
/// each lists and the bindings of its subject rule.
#[async_trait::async_trait]
pub trait AssertionIssuerStore: Send + Sync {
    /// Takes the lock under which the tenant's issuers are counted and
    /// named, until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError>;

    /// Stores a new issuer.
    ///
    /// # Errors
    ///
    /// Returns `oauth.assertion_issuer_taken` if the tenant names an issuer
    /// with the same `iss` already.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError>;

    /// Replaces everything stored of an issuer, read with
    /// [`Self::get_for_update`] in the same unit of work.
    ///
    /// # Errors
    ///
    /// Returns `oauth.assertion_issuer_not_found` if the tenant no longer
    /// names it.
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError>;

    /// An issuer of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError>;

    /// An issuer of the tenant, its row locked until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError>;

    /// The issuer of the tenant whose assertions hold this `iss`, compared
    /// exactly.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
    ) -> Result<Option<AssertionIssuer>, DomainError>;

    /// Every issuer of the tenant, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AssertionIssuer>, DomainError>;

    /// Removes an issuer of the tenant, with its clients, its bindings and
    /// the records of the access tokens issued for its assertions. Answers
    /// whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<bool, DomainError>;
}

/// Remembers the assertions of the JWT bearer grant that were presented,
/// so that each is used once.
#[async_trait::async_trait]
pub trait JwtBearerAssertionStore: Send + Sync {
    /// Remembers the assertion `assertion_id` of `issuer`, its `iss`, until
    /// `expires_at`. Returns whether this call was the first to remember
    /// it, so that of two requests with the same assertion at the same
    /// moment exactly one goes on.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remember(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
        assertion_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, DomainError>;
}

/// Whom an assertion is about, once its issuer's rule found them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionSubject {
    /// A person of the tenant.
    Person(UserId),
    /// A service account or an agent of the tenant.
    Workload {
        /// Its identifier.
        id: UserId,
        /// `service_account` or `agent`.
        kind: &'static str,
    },
}

impl AssertionSubject {
    /// Its identifier.
    #[must_use]
    pub const fn id(self) -> UserId {
        match self {
            Self::Person(id) | Self::Workload { id, .. } => id,
        }
    }

    /// `person`, `service_account` or `agent`.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Person(_) => "person",
            Self::Workload { kind, .. } => kind,
        }
    }
}

/// A person or a workload found, and whether they may act: a person who
/// may sign in, a workload that is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundSubject {
    /// Who.
    pub subject: AssertionSubject,
    /// Whether they may act now.
    pub may_act: bool,
}

/// What the OAuth context needs to know of the people, workloads and
/// identity providers a subject rule names, answered over the identity and
/// federation contexts, on which it does not depend.
#[async_trait::async_trait]
pub trait AssertionSubjects: Send + Sync {
    /// The person of the tenant with this identifier. None for nobody, a
    /// person removed, and a service account or an agent.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn person(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Option<FoundSubject>, DomainError>;

    /// The person whose link of `provider` holds `subject`, compared
    /// exactly, while the provider is the tenant's and enabled. None
    /// otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn linked_person(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
        subject: &str,
    ) -> Result<Option<FoundSubject>, DomainError>;

    /// The service account or the agent of the tenant with this
    /// identifier. None for nobody, a workload deleted, and a person.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn workload(
        &self,
        tenant: &TenantContext,
        workload: UserId,
    ) -> Result<Option<FoundSubject>, DomainError>;

    /// Whether `provider` is an identity provider of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn identity_provider(
        &self,
        tenant: &TenantContext,
        provider: LinkedProviderId,
    ) -> Result<bool, DomainError>;
}

/// What the token service answers the JWT bearer grant with, given to it
/// with [`TokenService::with_jwt_bearer`].
#[derive(Clone)]
pub struct JwtBearerPorts {
    /// The issuers the tenants trust.
    pub issuers: Arc<dyn AssertionIssuerStore>,
    /// The assertions presented.
    pub assertions: Arc<dyn JwtBearerAssertionStore>,
    /// The people and workloads assertions name.
    pub subjects: Arc<dyn AssertionSubjects>,
}

impl fmt::Debug for JwtBearerPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtBearerPorts").finish_non_exhaustive()
    }
}

/// What a request of the grant presents, besides the client.
pub(crate) struct Presented<'a> {
    pub(crate) assertion: &'a str,
    pub(crate) scope: Option<&'a str>,
    pub(crate) resource: Option<&'a str>,
    pub(crate) bound: Binding,
}

impl TokenService {
    /// Answers the JWT bearer grant with `ports`. Without them, the grant
    /// is answered `unsupported_grant_type`.
    #[must_use]
    pub fn with_jwt_bearer(mut self, ports: JwtBearerPorts) -> Self {
        self.jwt_bearer = Some(ports);
        self
    }

    /// Trades an assertion presented by `client`, which proved who it is,
    /// for an access token, checked as `docs/architecture/contexts/oauth.md`
    /// says in "Checking an assertion". Every refusal of the assertion is
    /// `invalid_grant`, its reason for the logs.
    pub(crate) async fn jwt_bearer(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        presented: Presented<'_>,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let Some(ports) = &self.jwt_bearer else {
            return Ok(Err(TokenError::unsupported_grant_type(
                "this server answers no JWT bearer grant",
            )));
        };
        // Saved under the rules, such a client never has the grant; this is
        // a last guard.
        if !client
            .snapshot()
            .settings
            .grant_types
            .contains(&GrantType::JwtBearer)
            || client.client_type() != ClientType::Confidential
            || client.principal().is_some()
        {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not present assertions",
            )));
        }
        // 2. Its shape.
        let read = match read_bearer_assertion(presented.assertion) {
            Ok(read) => read,
            Err(reason) => return Ok(Err(TokenError::invalid_grant(reason))),
        };
        // 3. Its issuer, which lists the client.
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let trusted = ports.issuers.find(uow.as_mut(), &read.issuer).await?;
        drop(uow);
        let Some(trusted) = trusted else {
            return Ok(Err(TokenError::invalid_grant(
                "the tenant names no issuer of assertions with this `iss`",
            )));
        };
        if !trusted.lists(client.id()) {
            return Ok(Err(TokenError::invalid_grant(
                "the issuer does not list the client",
            )));
        }
        // 4 to 8. Its header, key, signature, audience, times and claims.
        // Nothing is held in the database while a key set address is
        // fetched.
        let keys = match (&trusted.snapshot().keys, &self.client_keys) {
            (IssuerKeys::Kept(keys), _) => keys.clone(),
            (IssuerKeys::Address(address), Some(sets)) => {
                sets.of_assertion_issuer(
                    tenant.tenant_id(),
                    trusted.id(),
                    address,
                    presented.assertion,
                )
                .await
            }
            (IssuerKeys::Address(_), None) => Vec::new(),
        };
        let mutual_tls = self
            .endpoint_aliases
            .as_ref()
            .and_then(|aliases| aliases.alias_of(issuer.token_endpoint));
        let checked = match check_bearer_assertion(
            &read,
            &trusted,
            &keys,
            BearerAudience {
                issuer: issuer.issuer,
                token_endpoint: issuer.token_endpoint,
                mutual_tls_token_endpoint: mutual_tls.as_deref(),
            },
            client.id(),
            self.ports.clock.now(),
            self.ports.verifier.as_ref(),
        ) {
            Ok(checked) => checked,
            Err(reason) => return Ok(Err(TokenError::invalid_grant(reason))),
        };
        let caller = Caller {
            actor: Actor::Client(ClientActorId::from_uuid(client.id().as_uuid())),
            correlation_id,
        };
        let refusal = Refusal {
            client,
            issuer: &trusted,
            assertion: &checked,
            caller,
        };
        // 9. Used once: remembered before the subject is mapped, so that an
        // assertion refused afterwards is spent too.
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let first = ports
            .assertions
            .remember(
                uow.as_mut(),
                trusted.issuer(),
                &checked.assertion_id,
                checked.remembered_until(),
            )
            .await?;
        if !first {
            return self
                .refuse(tenant, uow, &refusal, AssertionRefusal::Replayed, None)
                .await;
        }
        uow.commit().await?;
        // 10. Its subject, by the issuer's rule.
        let subject = match mapped(ports, tenant, &trusted, &checked.subject).await? {
            None => {
                let uow = self.ports.units_of_work.begin(tenant).await?;
                return self
                    .refuse(
                        tenant,
                        uow,
                        &refusal,
                        AssertionRefusal::SubjectUnknown,
                        None,
                    )
                    .await;
            }
            Some(found) if !found.may_act => {
                let uow = self.ports.units_of_work.begin(tenant).await?;
                return self
                    .refuse(
                        tenant,
                        uow,
                        &refusal,
                        AssertionRefusal::SubjectInactive,
                        Some(found.subject),
                    )
                    .await;
            }
            Some(found) => found.subject,
        };
        // The scopes and the resource.
        let (scopes, audiences) = match self
            .bearer_scopes(
                tenant,
                client,
                &trusted,
                checked.scope.as_deref(),
                presented.scope,
                presented.resource,
            )
            .await?
        {
            Ok(granted) => granted,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The token: the person as the client knows them, or the workload.
        let (named, principal_kind) = match subject {
            AssertionSubject::Person(person) => (
                subject_for(self.pairwise.as_ref(), tenant, client, person).await?,
                None,
            ),
            AssertionSubject::Workload { id, kind } => (id.to_string(), Some(kind.to_owned())),
        };
        let token_subject = TokenSubject {
            subject: named,
            scopes,
            audiences,
            signed_in_at: None,
            acr: None,
            methods: Vec::new(),
            organization: None,
            groups: None,
            principal_kind,
            act: None,
            amr: None,
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
        };
        // Nobody signed in at Hodor: no mapper applies.
        let signed = match self
            .sign(
                tenant,
                issuer,
                client,
                &token_subject,
                presented.bound,
                &Map::new(),
            )
            .await?
        {
            Ok(signed) => signed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .access_tokens
            .record(
                uow.as_mut(),
                &AccessTokenRecord::issued(
                    signed.token_id.clone(),
                    client.id(),
                    None,
                    None,
                    signed.expires_at,
                )
                .for_principal(Some(subject.id()))
                .for_assertion_of(trusted.id()),
            )
            .await?;
        let event = OauthEvent::JwtBearerTokenIssued {
            client_id: client.id(),
            issuer_id: trusted.id(),
            issuer: trusted.issuer().to_owned(),
            assertion_jti: checked.assertion_id.clone(),
            subject_id: subject.id(),
            subject_kind: subject.kind(),
            scopes: token_subject.scopes.clone(),
            audiences: token_subject.audiences.clone(),
            token_id: signed.token_id.clone(),
            expires_at: signed.expires_at,
        };
        self.record(uow.as_mut(), tenant, caller, &event)?;
        uow.commit().await?;
        Ok(Ok(IssuedTokens {
            access_token: Secret::from(signed.token),
            token_type: presented.bound.token_type(),
            expires_in: signed.lifetime.whole_seconds(),
            scope: token_subject.scopes.join(" "),
            refresh_token: None,
            id_token: None,
            issued_token_type: None,
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
        }))
    }

    /// Records the refusal of an assertion whose signature verified, in
    /// `uow`, and answers it.
    async fn refuse(
        &self,
        tenant: &TenantContext,
        mut uow: Box<dyn UnitOfWork>,
        refusal: &Refusal<'_>,
        why: AssertionRefusal,
        found: Option<AssertionSubject>,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let event = OauthEvent::JwtBearerAssertionRefused {
            client_id: refusal.client.id(),
            issuer_id: refusal.issuer.id(),
            issuer: refusal.issuer.issuer().to_owned(),
            assertion_jti: refusal.assertion.assertion_id.clone(),
            reason: why.as_str(),
            subject_id: found.map(AssertionSubject::id),
            subject_kind: found.map(AssertionSubject::kind),
        };
        self.record(uow.as_mut(), tenant, refusal.caller, &event)?;
        uow.commit().await?;
        Ok(Err(TokenError::invalid_grant(why.reason())))
    }

    /// The scopes a token of `trusted`'s assertion may carry, and its
    /// audiences: what the client is allowed, the issuer gives, a resource
    /// server of the request defines and the assertion's own `scope`
    /// allows, all at once.
    async fn bearer_scopes(
        &self,
        tenant: &TenantContext,
        client: &Client,
        trusted: &AssertionIssuer,
        asserted: Option<&str>,
        asked: Option<&str>,
        resource: Option<&str>,
    ) -> Result<Result<(Vec<String>, Vec<String>), TokenError>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);
        let targets: Vec<_> = match resource {
            Some(resource) => match servers
                .iter()
                .find(|server| server.snapshot().audience.as_str() == resource)
            {
                Some(server) => vec![server],
                None => {
                    return Ok(Err(TokenError::invalid_target(
                        "the resource is not a resource server of this tenant",
                    )));
                }
            },
            None => servers.iter().collect(),
        };
        let asserted: Option<Vec<&str>> =
            asserted.map(|scope| scope.split(' ').filter(|one| !one.is_empty()).collect());
        let settings = &client.snapshot().settings;
        let allows = |scope: &str| {
            !OPENID_SCOPES.contains(&scope)
                && settings.allowed_scopes.iter().any(|one| one == scope)
                && trusted.snapshot().scopes.iter().any(|one| one == scope)
                && asserted
                    .as_ref()
                    .is_none_or(|asserted| asserted.contains(&scope))
        };
        let mut scopes: Vec<String> = Vec::new();
        match asked {
            Some(asked) => {
                for one in asked.split(' ').filter(|one| !one.is_empty()) {
                    if !allows(one) {
                        return Ok(Err(TokenError::invalid_scope(
                            "a scope is not allowed to the client, given by the issuer and \
                             allowed by the assertion",
                        )));
                    }
                    if !targets.iter().any(|server| server.defines(one)) {
                        return Ok(Err(TokenError::invalid_scope(
                            "a scope is defined by no resource server of the request",
                        )));
                    }
                    if !scopes.iter().any(|known| known == one) {
                        scopes.push(one.to_owned());
                    }
                }
            }
            None => {
                scopes = trusted
                    .snapshot()
                    .scopes
                    .iter()
                    .filter(|scope| allows(scope))
                    .filter(|scope| targets.iter().any(|server| server.defines(scope)))
                    .cloned()
                    .collect();
            }
        }
        if scopes.is_empty() {
            return Ok(Err(TokenError::invalid_scope(
                "no scope is left for the token",
            )));
        }
        let audiences = targets
            .iter()
            .filter(|server| scopes.iter().any(|scope| server.defines(scope)))
            .map(|server| server.snapshot().audience.as_str().to_owned())
            .collect();
        Ok(Ok((scopes, audiences)))
    }
}

/// What the refusal of an assertion whose signature verified names.
struct Refusal<'a> {
    client: &'a Client,
    issuer: &'a AssertionIssuer,
    assertion: &'a CheckedBearerAssertion,
    caller: Caller,
}

/// The person or the workload `subject` names by `issuer`'s rule.
async fn mapped(
    ports: &JwtBearerPorts,
    tenant: &TenantContext,
    issuer: &AssertionIssuer,
    subject: &str,
) -> Result<Option<FoundSubject>, DomainError> {
    match &issuer.snapshot().subject_rule {
        // A user identifier exactly as Hodor writes it, and nothing else.
        SubjectRule::UserId => match subject.parse::<UserId>() {
            Ok(user) if user.to_string() == subject => ports.subjects.person(tenant, user).await,
            _ => Ok(None),
        },
        SubjectRule::LinkedIdentity(provider) => {
            ports
                .subjects
                .linked_person(tenant, *provider, subject)
                .await
        }
        SubjectRule::WorkloadBindings(bindings) => {
            match bindings.iter().find(|binding| binding.subject == subject) {
                Some(binding) => ports.subjects.workload(tenant, binding.workload_id).await,
                None => Ok(None),
            }
        }
    }
}

/// The ports [`AssertionIssuerService`] works through.
#[derive(Clone)]
pub struct AssertionIssuerPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores the issuers.
    pub issuers: Arc<dyn AssertionIssuerStore>,
    /// The tenant's clients, which an issuer lists.
    pub clients: Arc<dyn ClientStore>,
    /// The identity providers and the workloads a subject rule names.
    pub subjects: Arc<dyn AssertionSubjects>,
    /// Checks a key set address for a public destination. Without it, no
    /// issuer can be named with an address.
    pub destinations: Option<Arc<dyn DestinationCheck>>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for AssertionIssuerPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionIssuerPorts")
            .finish_non_exhaustive()
    }
}

/// The use cases of the issuers of assertions a tenant trusts.
#[derive(Clone)]
pub struct AssertionIssuerService {
    ports: AssertionIssuerPorts,
}

impl fmt::Debug for AssertionIssuerService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssertionIssuerService")
            .finish_non_exhaustive()
    }
}

impl AssertionIssuerService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: AssertionIssuerPorts) -> Self {
        Self { ports }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &OauthEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }

    /// Checks that a key set address leads somewhere Hodor may call.
    async fn check_address(&self, address: &str) -> Result<(), DomainError> {
        let destinations = self
            .ports
            .destinations
            .as_ref()
            .ok_or_else(jwks_address_forbidden)?;
        destinations
            .check(address)
            .await
            .map_err(refused_jwks_address)
    }

    /// Checks that the subject rule's provider and workloads are the
    /// tenant's.
    async fn check_rule(
        &self,
        tenant: &TenantContext,
        rule: &SubjectRule,
    ) -> Result<(), DomainError> {
        match rule {
            SubjectRule::UserId => Ok(()),
            SubjectRule::LinkedIdentity(provider) => {
                if self
                    .ports
                    .subjects
                    .identity_provider(tenant, *provider)
                    .await?
                {
                    Ok(())
                } else {
                    Err(issuer_subject_invalid(
                        "the identity provider is not one of the tenant's",
                    ))
                }
            }
            SubjectRule::WorkloadBindings(bindings) => {
                for binding in bindings {
                    if self
                        .ports
                        .subjects
                        .workload(tenant, binding.workload_id)
                        .await?
                        .is_none()
                    {
                        return Err(issuer_subject_invalid(
                            "a binding names no service account or agent of the tenant",
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    /// Checks that every client the issuer lists is a confidential client
    /// of the tenant without a principal.
    async fn check_clients(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError> {
        for id in &issuer.snapshot().client_ids {
            let Some(client) = self.ports.clients.get(uow, *id).await? else {
                return Err(issuer_client_invalid("a client is not one of the tenant's"));
            };
            if client.client_type() != ClientType::Confidential {
                return Err(issuer_client_invalid("a client is public"));
            }
            if client.principal().is_some() {
                return Err(issuer_client_invalid("a client has a principal"));
            }
        }
        Ok(())
    }

    /// Names an issuer of assertions the tenant trusts. `tenant_issuer` is
    /// the tenant's own issuer, which is never named.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error for settings that break their rule,
    /// `oauth.client_jwks_uri_forbidden` for an address that leads
    /// somewhere Hodor may not call, `oauth.assertion_issuer_taken` for an
    /// issuer the tenant already names, and `oauth.too_many_assertion_issuers`
    /// for a twenty-first.
    pub async fn add(
        &self,
        tenant: &TenantContext,
        tenant_issuer: &str,
        issuer: &str,
        settings: &AssertionIssuerSettings,
        caller: Caller,
    ) -> Result<AssertionIssuer, DomainError> {
        let (issuer, event) =
            AssertionIssuer::create(issuer, settings, tenant_issuer, self.ports.clock.now())?;
        if let Some(address) = issuer.jwks_uri() {
            self.check_address(address).await?;
        }
        self.check_rule(tenant, &issuer.snapshot().subject_rule)
            .await?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.check_clients(uow.as_mut(), &issuer).await?;
        self.ports.issuers.lock(uow.as_mut()).await?;
        if self
            .ports
            .issuers
            .find(uow.as_mut(), issuer.issuer())
            .await?
            .is_some()
        {
            return Err(assertion_issuer_taken());
        }
        if self.ports.issuers.list(uow.as_mut()).await?.len() >= MAX_ASSERTION_ISSUERS {
            return Err(too_many_assertion_issuers());
        }
        self.ports.issuers.insert(uow.as_mut(), &issuer).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(issuer)
    }

    /// Replaces everything of an issuer but its issuer. A change applies
    /// from the next request; a token already issued stays in force.
    ///
    /// # Errors
    ///
    /// Returns `oauth.assertion_issuer_not_found` if the tenant names no
    /// such issuer, and the errors of [`Self::add`] for the settings.
    pub async fn replace(
        &self,
        tenant: &TenantContext,
        id: AssertionIssuerId,
        settings: &AssertionIssuerSettings,
        caller: Caller,
    ) -> Result<AssertionIssuer, DomainError> {
        let current = self.issuer(tenant, id).await?;
        let (changed, _) = current.replaced(settings, self.ports.clock.now())?;
        // Only a new address is checked for its destination.
        if let Some(address) = changed.jwks_uri()
            && current.jwks_uri() != Some(address)
        {
            self.check_address(address).await?;
        }
        self.check_rule(tenant, &changed.snapshot().subject_rule)
            .await?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let locked = self
            .ports
            .issuers
            .get_for_update(uow.as_mut(), id)
            .await?
            .ok_or_else(assertion_issuer_not_found)?;
        let (changed, event) = locked.replaced(settings, self.ports.clock.now())?;
        self.check_clients(uow.as_mut(), &changed).await?;
        self.ports.issuers.replace(uow.as_mut(), &changed).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(changed)
    }

    /// Removes an issuer: its assertions are refused from the next
    /// request, and the tokens issued for them stop being in force at once.
    ///
    /// # Errors
    ///
    /// Returns `oauth.assertion_issuer_not_found` if the tenant names no
    /// such issuer.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        id: AssertionIssuerId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let issuer = self
            .ports
            .issuers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(assertion_issuer_not_found)?;
        if !self.ports.issuers.remove(uow.as_mut(), id).await? {
            return Err(assertion_issuer_not_found());
        }
        self.record(uow.as_mut(), caller, &issuer.removed())?;
        uow.commit().await?;
        Ok(())
    }

    /// An issuer of assertions the tenant trusts.
    ///
    /// # Errors
    ///
    /// Returns `oauth.assertion_issuer_not_found` if the tenant names no
    /// such issuer.
    pub async fn issuer(
        &self,
        tenant: &TenantContext,
        id: AssertionIssuerId,
    ) -> Result<AssertionIssuer, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .issuers
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(assertion_issuer_not_found)
    }

    /// Every issuer of assertions the tenant trusts, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn issuers(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<AssertionIssuer>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.issuers.list(uow.as_mut()).await
    }
}
