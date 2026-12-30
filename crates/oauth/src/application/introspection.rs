//! The use cases of the revocation and introspection endpoints, and the
//! register of access tokens they and UserInfo ask.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Revocation,
//! introspection and metadata".

use crate::application::client_keys::encrypted_to_client;
use crate::application::pairwise::subject_for;
use crate::application::ports::{
    AccessTokenRecordStore, GrantStore, PersonStanding, RefreshTokenStore,
};
use crate::application::token::{Issuer, TokenService};
use crate::application::userinfo::published_keys;
use crate::domain::authorization::{Grant, GrantStatus};
use crate::domain::authorization_details::AuthorizationDetails;
use crate::domain::client::{Client, ClientType};
use crate::domain::event::OauthEvent;
use crate::domain::exchange::MAX_ACTORS;
use crate::domain::introspection::{
    AccessTokenRecord, ActiveRefreshToken, REVOKED_BY_CLIENT, TokenQuery, active_access_token,
    active_refresh_token, inactive, signed_introspection_claims, signed_introspection_header,
};
use crate::domain::openid::read_access_token;
use crate::domain::refresh::{FamilyStatus, RefreshTokenHash};
use crate::domain::token::{TokenError, compact, signing_input};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, DomainError, EventEnvelope, EventMetadata, TenantContext,
    UnitOfWork, UnitOfWorkFactory, UserId,
};
use serde_json::Value;
use std::fmt;
use std::sync::Arc;

/// What introspection answers a client that proved who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntrospectionAnswer {
    /// The answer as JSON, RFC 7662's.
    Json(Value),
    /// The same answer inside a compact JSON Web Signature signed by the
    /// tenant with the caller's introspection algorithm, for a caller that
    /// asked for one, answered as `application/token-introspection+jwt`
    /// (RFC 9701); nested in a compact JSON Web Encryption to the caller's
    /// key when it chose `introspection_encrypted_response_alg`.
    Signed(String),
}

/// Whether access tokens are still in force: the register, and the grants,
/// refresh token families and workloads its records name.
#[derive(Clone)]
pub struct AccessTokenRegister {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    access_tokens: Arc<dyn AccessTokenRecordStore>,
    grants: Arc<dyn GrantStore>,
    refresh_tokens: Arc<dyn RefreshTokenStore>,
    standing: Arc<dyn PersonStanding>,
}

impl fmt::Debug for AccessTokenRegister {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenRegister")
            .finish_non_exhaustive()
    }
}

impl AccessTokenRegister {
    /// The register on its stores.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        access_tokens: Arc<dyn AccessTokenRecordStore>,
        grants: Arc<dyn GrantStore>,
        refresh_tokens: Arc<dyn RefreshTokenStore>,
        standing: Arc<dyn PersonStanding>,
    ) -> Self {
        Self {
            units_of_work,
            access_tokens,
            grants,
            refresh_tokens,
            standing,
        }
    }

    /// Whether the access token `token_id`, which says it was issued to
    /// `client_id`, is still in force: recorded, not revoked, its grant
    /// and family still active, and the workload it was issued for, if
    /// any, still one that may act.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn in_force(
        &self,
        tenant: &TenantContext,
        token_id: &str,
        client_id: &str,
    ) -> Result<bool, DomainError> {
        let Some(record) = self.record_in_force(tenant, token_id).await? else {
            return Ok(false);
        };
        if record.client_id.to_string() != client_id {
            return Ok(false);
        }
        // A token made by exchange is in force only while the token it
        // came from is, and that one while its own is, a bounded chain.
        let mut parent = record.parent_token_id;
        for _ in 0..=MAX_ACTORS {
            let Some(id) = parent else {
                return Ok(true);
            };
            let Some(record) = self.record_in_force(tenant, &id).await? else {
                return Ok(false);
            };
            parent = record.parent_token_id;
        }
        Ok(false)
    }

    /// The record of `token_id` if it stands by itself: recorded, not
    /// revoked, its grant and family active, and its principal one that
    /// may act.
    async fn record_in_force(
        &self,
        tenant: &TenantContext,
        token_id: &str,
    ) -> Result<Option<AccessTokenRecord>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(record) = self.access_tokens.find(uow.as_mut(), token_id).await? else {
            return Ok(None);
        };
        if record.revoked_at.is_some() {
            return Ok(None);
        }
        if let Some(grant) = record.grant_id {
            let grant = self.grants.get(uow.as_mut(), grant).await?;
            if !grant.is_some_and(|grant| grant.status == GrantStatus::Active) {
                return Ok(None);
            }
        }
        if let Some(family) = record.family_id {
            let family = self.refresh_tokens.get(uow.as_mut(), family).await?;
            if !family.is_some_and(|family| family.status == FamilyStatus::Active) {
                return Ok(None);
            }
        }
        drop(uow);
        if let Some(principal) = record.principal_id {
            let workload = self
                .standing
                .workload_that_may_act(tenant, principal)
                .await?
                .is_some();
            // The principal of a token of the JWT bearer grant may be a
            // person too, who must still be able to sign in. Removing its
            // issuer removes its record.
            let person = !workload
                && record.assertion_issuer_id.is_some()
                && self.standing.may_sign_in(tenant, principal).await?;
            if !workload && !person {
                return Ok(None);
            }
        }
        Ok(Some(record))
    }

    /// The person the access token `token_id` was issued for, if it is in
    /// force for `client_id` and its record names a grant: the grant's
    /// person. A token is about a person through its record, never through
    /// its `sub`, which for a pairwise client is no user identifier. None
    /// for a token not in force, and for one without a grant, such as a
    /// token of client credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn person_in_force(
        &self,
        tenant: &TenantContext,
        token_id: &str,
        client_id: &str,
    ) -> Result<Option<UserId>, DomainError> {
        Ok(self
            .grant_in_force(tenant, token_id, client_id)
            .await?
            .map(|grant| grant.user_id))
    }

    /// The grant the access token `token_id` was issued under, if the
    /// token is in force for `client_id` and its record names one; as
    /// [`Self::person_in_force`] says, the grant's person is the token's.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn grant_in_force(
        &self,
        tenant: &TenantContext,
        token_id: &str,
        client_id: &str,
    ) -> Result<Option<Grant>, DomainError> {
        if !self.in_force(tenant, token_id, client_id).await? {
            return Ok(None);
        }
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(record) = self.access_tokens.find(uow.as_mut(), token_id).await? else {
            return Ok(None);
        };
        let Some(grant) = record.grant_id else {
            return Ok(None);
        };
        self.grants.get(uow.as_mut(), grant).await
    }

    /// The record of `token_id`, whatever its state, for an exchange that
    /// copies its grant and family.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub(crate) async fn record(
        &self,
        tenant: &TenantContext,
        token_id: &str,
    ) -> Result<Option<AccessTokenRecord>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.access_tokens.find(uow.as_mut(), token_id).await
    }
}

/// Revokes the access tokens issued for a service account or an agent, when
/// it is disabled or deleted.
#[derive(Clone)]
pub struct WorkloadTokens {
    access_tokens: Arc<dyn AccessTokenRecordStore>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for WorkloadTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkloadTokens").finish_non_exhaustive()
    }
}

impl WorkloadTokens {
    /// The use case on the register's store.
    #[must_use]
    pub fn new(access_tokens: Arc<dyn AccessTokenRecordStore>, clock: Arc<dyn Clock>) -> Self {
        Self {
            access_tokens,
            clock,
        }
    }

    /// Revokes every access token issued for `principal` that is not
    /// revoked yet, with `reason`, in the caller's unit of work, and
    /// records `oauth.access_token_revoked` for each. Answers how many.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    pub async fn revoke_in(
        &self,
        uow: &mut dyn UnitOfWork,
        principal: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<usize, DomainError> {
        let now = self.clock.now();
        let revoked = self
            .access_tokens
            .revoke_for_principal(uow, principal, now, reason)
            .await?;
        let tenant = uow.tenant().tenant_id();
        for (client_id, token_id) in &revoked {
            let metadata = EventMetadata::new(
                tenant,
                caller.actor,
                caller.correlation_id,
                self.clock.as_ref(),
            );
            let event = OauthEvent::AccessTokenRevoked {
                client_id: *client_id,
                token_id: token_id.clone(),
                reason,
            };
            uow.record_event(EventEnvelope::new(metadata, &event)?);
        }
        Ok(revoked.len())
    }
}

impl TokenService {
    /// The register on the service's own stores.
    #[must_use]
    pub fn register(&self) -> AccessTokenRegister {
        AccessTokenRegister::new(
            self.ports.units_of_work.clone(),
            self.ports.access_tokens.clone(),
            self.ports.grants.clone(),
            self.ports.refresh_tokens.clone(),
            self.ports.standing.clone(),
        )
    }

    /// Revoking the tokens of workloads, on the service's own store.
    #[must_use]
    pub fn workload_tokens(&self) -> WorkloadTokens {
        WorkloadTokens::new(self.ports.access_tokens.clone(), self.ports.clock.clone())
    }

    /// Answers a request to the revocation endpoint at `endpoint`. Whatever
    /// the token is, a client that proved who it is is answered the same:
    /// only its own tokens are revoked.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is the
    /// refusal, to be answered as it says.
    pub async fn revoke(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        query: TokenQuery,
        correlation_id: CorrelationId,
    ) -> Result<Result<(), TokenError>, DomainError> {
        let client = match self
            .authenticate(tenant, issuer, endpoint, &query.client)
            .await?
        {
            Ok(client) => client,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let presented = query.token.expose();
        let digest = self.ports.digest.as_ref();
        if let Some(hash) = RefreshTokenHash::of_presented(presented, digest) {
            self.revoke_refresh_token(tenant, &client, &hash, correlation_id)
                .await?;
        } else {
            self.revoke_access_token(tenant, issuer, &client, presented, correlation_id)
                .await?;
        }
        Ok(Ok(()))
    }

    async fn revoke_refresh_token(
        &self,
        tenant: &TenantContext,
        client: &Client,
        hash: &RefreshTokenHash,
        correlation_id: CorrelationId,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some((mut family, _)) = self.ports.refresh_tokens.find(uow.as_mut(), hash).await?
        else {
            return Ok(());
        };
        if family.client_id != client.id() {
            // Another client's token: nothing is done, and nothing is told.
            return Ok(());
        }
        let caller = Caller {
            actor: Actor::User(family.user_id),
            correlation_id,
        };
        let now = self.ports.clock.now();
        if let Some(event) = family.revoke(REVOKED_BY_CLIENT, now) {
            self.ports
                .refresh_tokens
                .revoke(uow.as_mut(), &family)
                .await?;
            self.record(uow.as_mut(), tenant, caller, &event)?;
        }
        if let Some(mut grant) = self.ports.grants.get(uow.as_mut(), family.grant_id).await?
            && let Some(event) = grant.revoke(REVOKED_BY_CLIENT, now)
        {
            self.ports.grants.update(uow.as_mut(), &grant).await?;
            self.record(uow.as_mut(), tenant, caller, &event)?;
        }
        uow.commit().await
    }

    async fn revoke_access_token(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        presented: &str,
        correlation_id: CorrelationId,
    ) -> Result<(), DomainError> {
        let keys = published_keys(&self.ports.keys, tenant).await?;
        let now = self.ports.clock.now();
        let Ok(token) = read_access_token(
            presented,
            issuer.issuer,
            &keys,
            now,
            self.ports.verifier.as_ref(),
        ) else {
            return Ok(());
        };
        if token.client_id != client.id().to_string() {
            // Another client's token: nothing is done, and nothing is told.
            return Ok(());
        }
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let revoked = self
            .ports
            .access_tokens
            .revoke(
                uow.as_mut(),
                client.id(),
                &token.token_id,
                now,
                REVOKED_BY_CLIENT,
            )
            .await?;
        if revoked {
            let caller = Caller {
                actor: Actor::Anonymous,
                correlation_id,
            };
            let event = OauthEvent::AccessTokenRevoked {
                client_id: client.id(),
                token_id: token.token_id,
                reason: REVOKED_BY_CLIENT,
            };
            self.record(uow.as_mut(), tenant, caller, &event)?;
        }
        uow.commit().await
    }

    /// Answers a request to the introspection endpoint at `endpoint`, as
    /// JSON. A token that is not active, or that the client may not learn
    /// about, is answered `{"active": false}` and nothing more.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is the
    /// refusal, to be answered as it says.
    pub async fn introspect(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        query: TokenQuery,
    ) -> Result<Result<Value, TokenError>, DomainError> {
        Ok(self
            .introspection(tenant, issuer, endpoint, query)
            .await?
            .map(|(_, answer)| answer))
    }

    /// Answers a request to the introspection endpoint at `endpoint`, as
    /// JSON, or, when `signed`, as a JSON Web Token signed by the tenant
    /// with the caller's introspection algorithm, holding the JSON answer
    /// whole under `token_introspection` (RFC 9701). What the caller may
    /// learn about is decided before the answer is signed, so a token it may
    /// not learn about is `{"active": false}` either way. Refusals are the
    /// same either way. A caller that chose `introspection_encrypted_response_alg`
    /// gets the signed answer encrypted to a key of its own, `cty` `JWT`
    /// (RFC 9701, section 5).
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage, of the key provider asked
    /// to sign, or `oauth.introspection_not_encrypted` when no key of the
    /// caller fits the encryption it chose: never answered with the JSON
    /// answer, or the signed one, in place of what was asked. The inner one
    /// is the refusal, to be answered as it says.
    pub async fn introspect_answer(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        query: TokenQuery,
        signed: bool,
    ) -> Result<Result<IntrospectionAnswer, TokenError>, DomainError> {
        let (client, answer) = match self.introspection(tenant, issuer, endpoint, query).await? {
            Ok(found) => found,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !signed {
            return Ok(Ok(IntrospectionAnswer::Json(answer)));
        }
        let algorithm = client.snapshot().settings.introspection_algorithm;
        let claims = signed_introspection_claims(
            answer,
            issuer.issuer,
            &client.id().to_string(),
            self.ports.clock.now(),
        );
        let signed = self
            .signed(tenant, algorithm.key_algorithm(), |key_id| {
                let header = signed_introspection_header(algorithm.as_str(), &key_id.to_string());
                signing_input(&header, &claims).into_bytes()
            })
            .await?;
        // Never the JSON answer in place of the signed one.
        let Some((message, signature)) = signed else {
            return Err(DomainError::internal(
                "oauth.introspection_not_signed",
                "the tenant has no key to sign the introspection answer with",
            ));
        };
        let token = compact(&message, &signature.bytes);
        let Some(choice) = client.snapshot().settings.introspection_encryption else {
            return Ok(Ok(IntrospectionAnswer::Signed(token)));
        };
        // Nor the signed answer in place of the encrypted one.
        encrypted_to_client(
            self.encryption.as_deref(),
            self.client_keys.as_ref(),
            tenant,
            &client,
            choice,
            token.as_bytes(),
            Some("JWT"),
        )
        .await
        .map(|encrypted| Ok(IntrospectionAnswer::Signed(encrypted)))
        .ok_or_else(|| {
            DomainError::internal(
                "oauth.introspection_not_encrypted",
                "no key of the client fits the encryption of its introspection answers",
            )
        })
    }

    /// The client that proved who it is, and the JSON answer about the
    /// token it asks about.
    async fn introspection(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        query: TokenQuery,
    ) -> Result<Result<(Client, Value), TokenError>, DomainError> {
        let client = match self
            .authenticate(tenant, issuer, endpoint, &query.client)
            .await?
        {
            Ok(client) => client,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if client.client_type() == ClientType::Public {
            return Ok(Err(TokenError::invalid_client(
                "a public client may not introspect",
            )));
        }
        let presented = query.token.expose();
        let digest = self.ports.digest.as_ref();
        let answer = if let Some(hash) = RefreshTokenHash::of_presented(presented, digest) {
            self.introspect_refresh_token(tenant, issuer, &client, &hash)
                .await?
        } else {
            self.introspect_access_token(tenant, issuer, &client, presented)
                .await?
        };
        Ok(Ok((client, answer.unwrap_or_else(inactive))))
    }

    async fn introspect_refresh_token(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        hash: &RefreshTokenHash,
    ) -> Result<Option<Value>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some((family, record)) = self.ports.refresh_tokens.find(uow.as_mut(), hash).await?
        else {
            return Ok(None);
        };
        let grant = self.ports.grants.get(uow.as_mut(), family.grant_id).await?;
        drop(uow);
        let now = self.ports.clock.now();
        let idle_ends = family.last_used_at + family.idle;
        let Some(grant) = grant.filter(|grant| grant.status == GrantStatus::Active) else {
            return Ok(None);
        };
        let stands = family.client_id == client.id()
            && record.generation == family.generation
            && family.status == FamilyStatus::Active
            && now < family.expires_at
            && now < idle_ends;
        if !stands
            || !self
                .ports
                .standing
                .may_sign_in(tenant, family.user_id)
                .await?
            || (!family.offline
                && !self
                    .ports
                    .standing
                    .session_is_active(tenant, family.user_id, family.session_id)
                    .await?)
        {
            return Ok(None);
        }
        Ok(Some(active_refresh_token(
            issuer.issuer,
            &ActiveRefreshToken {
                scopes: &family.scopes,
                client_id: family.client_id,
                subject: subject_for(self.pairwise.as_ref(), tenant, client, family.user_id)
                    .await?,
                expires_at: family.expires_at.min(idle_ends),
                issued_at: record.issued_at,
                authorization_details: &grant.authorization_details,
            },
        )))
    }

    async fn introspect_access_token(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        presented: &str,
    ) -> Result<Option<Value>, DomainError> {
        let keys = published_keys(&self.ports.keys, tenant).await?;
        let Ok(mut token) = read_access_token(
            presented,
            issuer.issuer,
            &keys,
            self.ports.clock.now(),
            self.ports.verifier.as_ref(),
        ) else {
            return Ok(None);
        };
        let issued_to_the_caller = token.client_id == client.id().to_string();
        if !issued_to_the_caller
            && !self
                .serves_the_audience(tenant, client, &token.audiences)
                .await?
        {
            return Ok(None);
        }
        // The client the token was issued to learns of every detail; a
        // resource server only of those of its own types.
        if !issued_to_the_caller && !token.authorization_details.is_empty() {
            token.authorization_details = self
                .details_of_the_caller(tenant, client, &token.authorization_details)
                .await?;
        }
        if !self
            .register()
            .in_force(tenant, &token.token_id, &token.client_id)
            .await?
        {
            return Ok(None);
        }
        Ok(Some(active_access_token(issuer.issuer, &token)))
    }

    /// The details of `details` whose type belongs to a resource server of
    /// the application of `client`.
    async fn details_of_the_caller(
        &self,
        tenant: &TenantContext,
        client: &Client,
        details: &AuthorizationDetails,
    ) -> Result<AuthorizationDetails, DomainError> {
        let Some(store) = &self.details_types else {
            return Ok(AuthorizationDetails::none());
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let types = store.list(uow.as_mut()).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);
        Ok(details.of_types(|name| {
            types.iter().any(|kind| {
                kind.type_name() == name
                    && servers.iter().any(|server| {
                        server.id() == kind.resource_server_id()
                            && server.snapshot().application_id == client.application_id()
                    })
            })
        }))
    }

    /// Whether `client` belongs to the application whose resource server
    /// is one of `audiences`.
    async fn serves_the_audience(
        &self,
        tenant: &TenantContext,
        client: &Client,
        audiences: &[String],
    ) -> Result<bool, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        Ok(servers.iter().any(|server| {
            let snapshot = server.snapshot();
            snapshot.application_id == client.application_id()
                && audiences
                    .iter()
                    .any(|audience| audience == snapshot.audience.as_str())
        }))
    }
}
