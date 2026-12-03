//! The use cases of client-initiated backchannel authentication: the
//! backchannel authentication endpoint, polling the token endpoint with
//! the grant `urn:openid:params:grant-type:ciba`, and the person's answer.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Client-initiated
//! backchannel authentication", and Decisions 0095 and 0100.

use crate::application::client_keys::keys_of;
use crate::application::consent::{AskedScope, asked_scopes, shown_name};
use crate::application::ports::{ApplicationStore, ClientStore, ResourceServerStore};
use crate::application::registration::SoftwareStatementIssuerStore;
use crate::application::token::{IssuedTokens, Issuer, TokenService};
use crate::application::userinfo::published_keys;
use crate::domain::authorization::{SignedInPerson, requested_scopes, requested_targets};
use crate::domain::backchannel_authentication::{
    AnswerChannel, Approval, AuthRequestHash, AuthRequestId, BackchannelForm, BackchannelRequest,
    BackchannelRequestId, Hint, NewBackchannelRequest, PollAnswer, SIGNED_REQUEST_MARK_PREFIX,
    SignedRequestCheck, check_signed_request, hint_token_issuer, hint_token_subject, not_waiting,
    read_backchannel_request, request_lifetime, too_many_waiting, unknown_request, vouched_sign_in,
};
use crate::domain::binding::Binding;
use crate::domain::client::{BackchannelDeliveryMode, Client, ClientId, GrantType};
use crate::domain::event::OauthEvent;
use crate::domain::logout::check_id_token_hint;
use crate::domain::openid::asks_for_openid;
use crate::domain::pairwise::SubjectType;
use crate::domain::refresh::OFFLINE_ACCESS;
use crate::domain::software_statement::{IssuerKeys, signed_claims};
use crate::domain::token::TokenError;
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, DomainError, EventEnvelope, EventMetadata, TenantContext,
    Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_session::api::Assurance;
use std::fmt;
use std::sync::Arc;
use time::Duration;

/// Stores backchannel authentication requests.
#[async_trait::async_trait]
pub trait BackchannelRequestStore: Send + Sync {
    /// Stores a new request.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError>;

    /// The request of the tenant whose `auth_req_id` has this hash, its
    /// row locked until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &AuthRequestHash,
    ) -> Result<Option<BackchannelRequest>, DomainError>;

    /// The request of the tenant with this identifier, its row locked
    /// until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelRequestId,
    ) -> Result<Option<BackchannelRequest>, DomainError>;

    /// Stores what changed of a request: its state, its interval and last
    /// poll, its answer and its redemption.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError>;

    /// The pending requests of `user` that have not expired at `now`,
    /// newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn waiting_for(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        now: Timestamp,
    ) -> Result<Vec<BackchannelRequest>, DomainError>;

    /// How many requests wait for `user` at `now`, pending and not
    /// expired: those of `client`, and those of every client.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count_waiting(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        client: ClientId,
        now: Timestamp,
    ) -> Result<WaitingCount, DomainError>;
}

/// How many requests wait for a person.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WaitingCount {
    /// Those of one client.
    pub of_client: usize,
    /// Those of every client.
    pub in_all: usize,
}

/// What the person a request names is told of it by email: never the
/// hint, the binding message or `auth_req_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelNotice {
    /// The request.
    pub request_id: BackchannelRequestId,
    /// The person.
    pub user_id: UserId,
    /// The name the person knows the client by.
    pub application: String,
    /// When the request expires, and the message with it.
    pub expires_at: Timestamp,
}

/// Sends the person a request names a message of it, in the unit of work
/// that stores the request. Implemented by the server over the identity,
/// tenant and notification contexts.
#[async_trait::async_trait]
pub trait BackchannelNotices: Send + Sync {
    /// Enqueues the message, if the person has a verified primary email
    /// address; nothing otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn request_arrived(
        &self,
        uow: &mut dyn UnitOfWork,
        notice: &BackchannelNotice,
    ) -> Result<(), DomainError>;
}

/// Finds the person a hint names, answered by the identity context.
#[async_trait::async_trait]
pub trait HintedPersons: Send + Sync {
    /// The person of the tenant a login identifier names, as the sign-in
    /// form reads it, if it is a person who may sign in. `None` for an
    /// identifier of nobody, a person who may not sign in and a workload,
    /// alike.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn person_named(
        &self,
        tenant: &TenantContext,
        identifier: &str,
    ) -> Result<Option<UserId>, DomainError>;
}

/// What backchannel authentication works through, beside the token
/// service's own ports.
#[derive(Clone)]
pub struct BackchannelPorts {
    /// Stores the requests.
    pub requests: Arc<dyn BackchannelRequestStore>,
    /// Finds the person a `login_hint` names.
    pub persons: Arc<dyn HintedPersons>,
    /// The issuers the tenant trusts, whose `login_hint_token` is read.
    /// Without it, every `login_hint_token` is refused.
    pub issuers: Option<Arc<dyn SoftwareStatementIssuerStore>>,
    /// Sends the person a message of a request, when the tenant asks.
    /// Without it, no message is sent.
    pub notices: Option<Arc<dyn BackchannelNotices>>,
}

impl fmt::Debug for BackchannelPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelPorts").finish_non_exhaustive()
    }
}

/// What the tenant's backchannel authentication policy says of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackchannelBounds {
    /// The life of a request, and the most a client may ask for.
    pub lifetime: Duration,
    /// How long a client waits between two polls.
    pub interval: Duration,
    /// Whether the person is sent a message by email.
    pub email: bool,
}

/// What the backchannel authentication endpoint answers.
#[derive(Debug)]
pub struct BackchannelAnswer {
    /// The `auth_req_id`, given once.
    pub auth_req_id: AuthRequestId,
    /// How many seconds the request lives.
    pub expires_in: i64,
    /// How many seconds the client waits between two polls.
    pub interval: i64,
}

/// The answer to a hint that names nobody who may sign in: one for all.
const fn unknown_user() -> TokenError {
    TokenError::refused(
        "unknown_user_id",
        "the hint names nobody who can be asked to sign in",
    )
}

fn not_wired() -> TokenError {
    TokenError::server_error("this server offers no backchannel authentication")
}

fn has_poll_grant(client: &Client) -> bool {
    let settings = &client.snapshot().settings;
    settings.grant_types.contains(&GrantType::Ciba)
        && settings.backchannel_delivery_mode == Some(BackchannelDeliveryMode::Poll)
}

impl TokenService {
    /// Offers backchannel authentication through `ports`. Without it, the
    /// endpoint answers `server_error` and the grant `unsupported_grant_type`.
    #[must_use]
    pub fn with_backchannel_authentication(mut self, ports: BackchannelPorts) -> Self {
        self.backchannel = Some(ports);
        self
    }

    /// Answers a request to the backchannel authentication endpoint at
    /// `endpoint`, whose address an assertion may name as its audience,
    /// within the tenant's `bounds`.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is the
    /// refusal, to be answered as JSON.
    pub async fn backchannel_authenticate(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        form: BackchannelForm,
        bounds: BackchannelBounds,
        correlation_id: CorrelationId,
    ) -> Result<Result<BackchannelAnswer, TokenError>, DomainError> {
        let Some(ports) = &self.backchannel else {
            return Ok(Err(not_wired()));
        };
        let client = match self
            .authenticate(tenant, issuer, endpoint, &form.client)
            .await?
        {
            Ok(client) => client,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !has_poll_grant(&client) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use backchannel authentication",
            )));
        }
        let now = self.ports.clock.now();

        // A signed request is the request: its parameters, not the form's.
        let parameters = match form.parameters.once("request") {
            Some(object) => {
                let keys = keys_of(self.client_keys.as_ref(), tenant, &client, Some(object)).await;
                let checked = match check_signed_request(
                    object,
                    &client,
                    SignedRequestCheck {
                        issuer: issuer.issuer,
                        now,
                        keys: &keys,
                        verifier: self.ports.verifier.as_ref(),
                    },
                ) {
                    Ok(checked) => checked,
                    Err(reason) => return Ok(Err(TokenError::invalid_request(reason))),
                };
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                let first = self
                    .ports
                    .assertions
                    .remember(
                        uow.as_mut(),
                        client.id(),
                        &format!("{SIGNED_REQUEST_MARK_PREFIX}{}", checked.id),
                        checked.expires_at,
                    )
                    .await?;
                if !first {
                    return Ok(Err(TokenError::invalid_request(
                        "the signed request was sent before",
                    )));
                }
                uow.commit().await?;
                checked.parameters
            }
            None if client
                .snapshot()
                .settings
                .backchannel_signing_algorithm
                .is_some() =>
            {
                return Ok(Err(TokenError::invalid_request(
                    "this client's backchannel authentication requests must be signed",
                )));
            }
            None => form.parameters,
        };

        let read = match read_backchannel_request(&parameters, &client) {
            Ok(read) => read,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let scopes = match requested_scopes(&parameters, &client) {
            Ok(scopes) => scopes,
            Err((error, why)) => return Ok(Err(TokenError::refused(error, why))),
        };
        if !asks_for_openid(&scopes) {
            return Ok(Err(TokenError::invalid_scope(
                "a backchannel authentication request asks for openid",
            )));
        }
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);
        let audiences = match requested_targets(&parameters, &servers, &scopes) {
            Ok(targets) => targets
                .iter()
                .map(|server| server.snapshot().audience.as_str().to_owned())
                .collect(),
            Err((error, why)) => return Ok(Err(TokenError::refused(error, why))),
        };

        // Only now is the hint read, and the person it names looked for.
        let user = match self
            .hinted_person(tenant, issuer, &client, ports, &read.hint)
            .await?
        {
            Ok(Some(user)) => user,
            Ok(None) => return Ok(Err(unknown_user())),
            Err(refusal) => return Ok(Err(refusal)),
        };

        let (request, auth_req_id) = BackchannelRequest::receive(
            NewBackchannelRequest {
                client_id: client.id(),
                user_id: user,
                scopes,
                audiences,
                acr_values: read.acr_values,
                binding_message: read.binding_message,
                lifetime: request_lifetime(read.requested_expiry, bounds.lifetime),
                interval: bounds.interval,
            },
            now,
            self.ports.random.as_ref(),
            self.ports.digest.as_ref(),
        );
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let waiting = ports
            .requests
            .count_waiting(uow.as_mut(), user, client.id(), now)
            .await?;
        if let Some(refusal) = too_many_waiting(waiting.of_client, waiting.in_all) {
            return Ok(Err(refusal));
        }
        ports.requests.insert(uow.as_mut(), &request).await?;
        if bounds.email
            && let Some(notices) = &ports.notices
        {
            let application = self
                .ports
                .applications
                .get(uow.as_mut(), client.application_id())
                .await?
                .map_or_else(
                    || client.snapshot().settings.name.clone(),
                    |application| shown_name(&client, application.name()),
                );
            let snapshot = request.snapshot();
            notices
                .request_arrived(
                    uow.as_mut(),
                    &BackchannelNotice {
                        request_id: snapshot.id,
                        user_id: snapshot.user_id,
                        application,
                        expires_at: snapshot.expires_at,
                    },
                )
                .await?;
        }
        self.record(
            uow.as_mut(),
            tenant,
            Caller {
                actor: Actor::Anonymous,
                correlation_id,
            },
            &request.requested_event(),
        )?;
        uow.commit().await?;
        Ok(Ok(BackchannelAnswer {
            auth_req_id,
            expires_in: request.expires_in(now),
            interval: request.snapshot().interval.whole_seconds(),
        }))
    }

    /// The person a hint names, if one of the tenant who may sign in; the
    /// refusal of a hint that cannot be read.
    async fn hinted_person(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        ports: &BackchannelPorts,
        hint: &Hint,
    ) -> Result<Result<Option<UserId>, TokenError>, DomainError> {
        match hint {
            Hint::Login(identifier) => {
                Ok(Ok(ports.persons.person_named(tenant, identifier).await?))
            }
            Hint::IdToken(token) => {
                let keys = published_keys(&self.ports.keys, tenant).await?;
                let checked = match check_id_token_hint(
                    token,
                    issuer.issuer,
                    &keys,
                    self.ports.verifier.as_ref(),
                ) {
                    Ok(checked) => checked,
                    Err(reason) => return Ok(Err(TokenError::invalid_request(reason))),
                };
                if checked.client_id != client.id() {
                    return Ok(Err(TokenError::invalid_request(
                        "the id_token_hint was issued to another client",
                    )));
                }
                // A pairwise client's `sub` names nobody Hodor can find.
                if client.subject_type() == SubjectType::Pairwise {
                    return Ok(Ok(None));
                }
                let Ok(user) = checked.subject.parse::<UserId>() else {
                    return Ok(Ok(None));
                };
                let may = self.ports.standing.may_sign_in(tenant, user).await?;
                Ok(Ok(may.then_some(user)))
            }
            Hint::Token(token) => {
                let invalid = |reason| Ok(Err(TokenError::invalid_request(reason)));
                let Some(issuers) = &ports.issuers else {
                    return invalid("this server reads no login_hint_token");
                };
                let Some(named) = hint_token_issuer(token) else {
                    return invalid("the login_hint_token cannot be read");
                };
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                let trusted = issuers.find(uow.as_mut(), &named).await?;
                drop(uow);
                let Some(trusted) = trusted else {
                    return invalid("the login_hint_token is not from an issuer the tenant trusts");
                };
                let keys = match (&trusted.snapshot().keys, &self.client_keys) {
                    (IssuerKeys::Kept(keys), _) => keys.clone(),
                    (IssuerKeys::Address(address), Some(sets)) => {
                        sets.of_issuer(tenant.tenant_id(), trusted.id(), address, token)
                            .await
                    }
                    (IssuerKeys::Address(_), None) => Vec::new(),
                };
                let Ok(claims) = signed_claims(token, &keys, self.ports.verifier.as_ref()) else {
                    return invalid("the login_hint_token's signature does not verify");
                };
                let email = match hint_token_subject(&claims, issuer.issuer, self.ports.clock.now())
                {
                    Ok(email) => email,
                    Err(refusal) => return Ok(Err(refusal.error())),
                };
                Ok(Ok(ports.persons.person_named(tenant, &email).await?))
            }
        }
    }

    /// Answers a poll of the token endpoint for the request `auth_req_id`
    /// by `client`: the request's row is locked until the poll is answered,
    /// and its tokens are given once.
    pub(crate) async fn poll_backchannel(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        auth_req_id: &str,
        bound: Binding,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let Some(ports) = &self.backchannel else {
            return Ok(Err(TokenError::unsupported_grant_type(
                "this server offers no backchannel authentication",
            )));
        };
        if !has_poll_grant(client) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use backchannel authentication",
            )));
        }
        let Some(hash) = AuthRequestHash::of_presented(auth_req_id, self.ports.digest.as_ref())
        else {
            return Ok(Err(unknown_request()));
        };
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some(mut request) = ports.requests.find_for_update(uow.as_mut(), &hash).await? else {
            return Ok(Err(unknown_request()));
        };
        let answer = request.poll(client.id(), now);
        match answer {
            // Nothing of the request changes: it is left as it was.
            PollAnswer::OtherClient | PollAnswer::Redeemed | PollAnswer::Expired => {
                Ok(Err(answer.refusal().unwrap_or_else(unknown_request)))
            }
            PollAnswer::SlowDown | PollAnswer::Pending | PollAnswer::Denied => {
                ports.requests.update(uow.as_mut(), &request).await?;
                uow.commit().await?;
                Ok(Err(answer.refusal().unwrap_or_else(unknown_request)))
            }
            PollAnswer::Approved => {
                let user = request.snapshot().user_id;
                if !self.ports.standing.may_sign_in(tenant, user).await? {
                    ports.requests.update(uow.as_mut(), &request).await?;
                    uow.commit().await?;
                    return Ok(Err(TokenError::refused(
                        "access_denied",
                        "the person may no longer sign in",
                    )));
                }
                let grant = request.redeem(now)?;
                self.ports.grants.insert(uow.as_mut(), &grant).await?;
                ports.requests.update(uow.as_mut(), &request).await?;
                uow.commit().await?;
                let code = request.as_code(grant.id)?;
                self.issue_for_code(tenant, issuer, client, &code, &grant, bound, correlation_id)
                    .await
            }
        }
    }
}

/// What the person's answer works through.
#[derive(Clone)]
pub struct BackchannelAnswerPorts {
    /// Begins units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores the requests.
    pub requests: Arc<dyn BackchannelRequestStore>,
    /// Stores clients, for the names of their applications.
    pub clients: Arc<dyn ClientStore>,
    /// Stores applications, for their names.
    pub applications: Arc<dyn ApplicationStore>,
    /// Stores resource servers, for the descriptions of their scopes.
    pub resource_servers: Arc<dyn ResourceServerStore>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

/// A request waiting for its person, as the account page and the
/// administration interface show it.
#[derive(Debug, Clone)]
pub struct WaitingRequest {
    /// The request.
    pub request: BackchannelRequest,
    /// The name the person knows the client by.
    pub application: String,
    /// The scopes, worded as the consent page words them, without
    /// `offline_access`.
    pub scopes: Vec<AskedScope>,
    /// Whether it asks for access while the person is not there.
    pub offline_access: bool,
}

/// What an authentication device service vouches for when it approves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vouched {
    /// The person the request names.
    pub user: UserId,
    /// The assurance the service says the person reached.
    pub claimed: Assurance,
    /// The most the tenant lets a service vouch for; `None` lets none.
    pub bound: Option<Assurance>,
    /// The tenant's level `claimed` reaches, the `acr` of the tokens.
    pub acr: Option<String>,
}

/// Who approves, with which sign-in, reaching which assurance.
#[derive(Debug, Clone, Copy)]
pub struct Approver<'a> {
    /// The person, with the sign-in their tokens will carry.
    pub person: &'a SignedInPerson,
    /// The assurance the sign-in reached; `None` when it reached none.
    pub reached: Option<Assurance>,
    /// Where the answer comes from.
    pub through: AnswerChannel,
}

impl fmt::Debug for BackchannelAnswerPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelAnswerPorts")
            .finish_non_exhaustive()
    }
}

/// The person's answer to a backchannel authentication request: approve,
/// deny, and the list of what waits for them. The account page calls it
/// for the person signed in, and the administration interface for the
/// tenant's authentication device service (Decision 0100).
#[derive(Debug, Clone)]
pub struct BackchannelAnswers {
    ports: BackchannelAnswerPorts,
}

impl BackchannelAnswers {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: BackchannelAnswerPorts) -> Self {
        Self { ports }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        caller: Caller,
        event: &OauthEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            tenant.tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }

    async fn answer(
        &self,
        tenant: &TenantContext,
        id: BackchannelRequestId,
        caller: Caller,
        answer: impl FnOnce(&mut BackchannelRequest, Timestamp) -> Result<OauthEvent, DomainError>,
    ) -> Result<BackchannelRequest, DomainError> {
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut request = self
            .ports
            .requests
            .get_for_update(uow.as_mut(), id)
            .await?
            .ok_or_else(not_waiting)?;
        let event = answer(&mut request, now)?;
        self.ports.requests.update(uow.as_mut(), &request).await?;
        self.record(uow.as_mut(), tenant, caller, &event)?;
        uow.commit().await?;
        Ok(request)
    }

    /// The approver approves the request `id`. `demand` gives the
    /// assurance the approval must reach from the request's own
    /// `acr_values`: the stronger of what they ask and the tenant's
    /// approval assurance.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_request_not_waiting` for a request that is not
    /// pending, has expired, is of another tenant or names someone else;
    /// `oauth.backchannel_assurance_unmet` when the sign-in does not reach
    /// what is demanded; nothing changes.
    pub async fn approve(
        &self,
        tenant: &TenantContext,
        id: BackchannelRequestId,
        approver: Approver<'_>,
        demand: &(dyn Fn(Option<&str>) -> Assurance + Sync),
        caller: Caller,
    ) -> Result<BackchannelRequest, DomainError> {
        self.answer(tenant, id, caller, |request, now| {
            let demanded = demand(request.snapshot().acr_values.as_deref());
            request.approve(
                Approval {
                    person: approver.person,
                    reached: approver.reached,
                    demanded,
                    through: approver.through,
                },
                now,
            )
        })
        .await
    }

    /// The tenant's authentication device service approves the request
    /// `id` for `vouched.user`, vouching that the person reached
    /// `vouched.claimed`, within the tenant's `vouched.bound`. The approving
    /// sign-in is the domain's [`vouched_sign_in`], at the time of the
    /// approval.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_assurance_not_allowed` when the claim is beyond
    /// the bound; otherwise as for [`Self::approve`].
    pub async fn approve_vouched(
        &self,
        tenant: &TenantContext,
        id: BackchannelRequestId,
        vouched: Vouched,
        demand: &(dyn Fn(Option<&str>) -> Assurance + Sync),
        caller: Caller,
    ) -> Result<BackchannelRequest, DomainError> {
        let person = vouched_sign_in(
            vouched.user,
            vouched.claimed,
            vouched.bound,
            vouched.acr,
            self.ports.clock.now(),
        )?;
        self.approve(
            tenant,
            id,
            Approver {
                person: &person,
                reached: Some(vouched.claimed),
                through: AnswerChannel::DeviceService,
            },
            demand,
            caller,
        )
        .await
    }

    /// `user` denies the request `id`, through `through`.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_request_not_waiting`, as for [`Self::approve`].
    pub async fn deny(
        &self,
        tenant: &TenantContext,
        id: BackchannelRequestId,
        user: UserId,
        through: AnswerChannel,
        caller: Caller,
    ) -> Result<BackchannelRequest, DomainError> {
        self.answer(tenant, id, caller, |request, now| {
            request.deny(user, through, now)
        })
        .await
    }

    /// The request `id` while it waits for `user`, as a list shows it.
    /// `None` when it is not waiting for them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn waiting_one(
        &self,
        tenant: &TenantContext,
        user: UserId,
        id: BackchannelRequestId,
    ) -> Result<Option<WaitingRequest>, DomainError> {
        Ok(self
            .listed(tenant, user)
            .await?
            .into_iter()
            .find(|waiting| waiting.request.snapshot().id == id))
    }

    /// The requests waiting for `user`, newest first, with the names of
    /// their applications and the words of their scopes.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn listed(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<WaitingRequest>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let requests = self
            .ports
            .requests
            .waiting_for(uow.as_mut(), user, self.ports.clock.now())
            .await?;
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        let mut listed = Vec::with_capacity(requests.len());
        for request in requests {
            let snapshot = request.snapshot();
            // A request goes with its client: one that is not found is not
            // listed.
            let Some(client) = self
                .ports
                .clients
                .get(uow.as_mut(), snapshot.client_id)
                .await?
            else {
                continue;
            };
            let application = self
                .ports
                .applications
                .get(uow.as_mut(), client.application_id())
                .await?
                .map_or_else(
                    || client.snapshot().settings.name.clone(),
                    |application| shown_name(&client, application.name()),
                );
            let scopes = asked_scopes(&snapshot.scopes, &snapshot.audiences, &servers);
            let offline_access = snapshot.scopes.iter().any(|scope| scope == OFFLINE_ACCESS);
            listed.push(WaitingRequest {
                request,
                application,
                scopes,
                offline_access,
            });
        }
        Ok(listed)
    }

    /// The pending requests of `user` that have not expired, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn waiting_for(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<BackchannelRequest>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .requests
            .waiting_for(uow.as_mut(), user, self.ports.clock.now())
            .await
    }
}
