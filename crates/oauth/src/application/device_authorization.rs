//! The use cases of the device authorization grant: the device
//! authorization endpoint, polling the token endpoint with the grant
//! `urn:ietf:params:oauth:grant-type:device_code`, and the person's answer
//! on the device page.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The device
//! authorization grant", and Decision 0128.

use crate::application::authorization_details::DetailsTypes;
use crate::application::consent::{AskedScope, asked_scopes, shown_name};
use crate::application::ports::{ApplicationStore, ClientStore, ResourceServerStore};
use crate::application::token::{IssuedTokens, Issuer, TokenService};
use crate::domain::authorization::{SignedInPerson, requested_scopes, requested_targets};
use crate::domain::authorization_details::ShownDetail;
use crate::domain::binding::Binding;
use crate::domain::client::{Client, GrantType};
use crate::domain::device_authorization::{
    DeviceAuthorization, DeviceAuthorizationForm, DeviceCode, DeviceCodeHash, DevicePoll,
    MOST_USER_CODE_DRAWS, NewDeviceAuthorization, UserCode, UserCodeHash, unknown_device_code,
    user_code_unknown,
};
use crate::domain::event::OauthEvent;
use crate::domain::refresh::OFFLINE_ACCESS;
use crate::domain::token::TokenError;
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Digest, DomainError, EventEnvelope, EventMetadata,
    TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::fmt;
use std::sync::Arc;

/// Stores device authorization requests.
#[async_trait::async_trait]
pub trait DeviceAuthorizationStore: Send + Sync {
    /// Stores a new request.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_taken` when the tenant holds its user code
    /// already; the unit of work cannot be used afterwards. Otherwise an
    /// error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError>;

    /// The request of the tenant whose device code has this hash, its row
    /// locked until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &DeviceCodeHash,
    ) -> Result<Option<DeviceAuthorization>, DomainError>;

    /// The request of the tenant whose user code has this hash, while it
    /// waits at `now`, pending and not expired, its row locked until the
    /// unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn waiting_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &UserCodeHash,
        now: Timestamp,
    ) -> Result<Option<DeviceAuthorization>, DomainError>;

    /// Stores what changed of a request: its state, its interval and last
    /// poll, its answer and its redemption.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError>;
}

/// What the device authorization endpoint answers (RFC 8628, section
/// 3.2).
#[derive(Debug)]
pub struct DeviceAuthorizationAnswer {
    /// The device code, given once.
    pub device_code: DeviceCode,
    /// The user code, as the device shows it: `WDJB-MJHT`.
    pub user_code: String,
    /// The device page of the tenant.
    pub verification_uri: String,
    /// The device page with the user code filled in.
    pub verification_uri_complete: String,
    /// How many seconds the codes live.
    pub expires_in: i64,
    /// How many seconds the device waits between two polls.
    pub interval: i64,
}

/// The device page of the tenant whose issuer is `issuer`: the
/// `verification_uri`.
#[must_use]
pub fn device_page(issuer: &str) -> String {
    format!("{}/account/device", issuer.trim_end_matches('/'))
}

fn not_wired() -> TokenError {
    TokenError::server_error("this server offers no device authorization")
}

fn may_use_the_grant(client: &Client) -> bool {
    client
        .snapshot()
        .settings
        .grant_types
        .contains(&GrantType::DeviceCode)
}

impl TokenService {
    /// Offers the device authorization grant through `requests`. Without
    /// it, the endpoint answers `server_error` and the grant
    /// `unsupported_grant_type`.
    #[must_use]
    pub fn with_device_authorization(
        mut self,
        requests: Arc<dyn DeviceAuthorizationStore>,
    ) -> Self {
        self.device = Some(requests);
        self
    }

    /// Answers a request to the device authorization endpoint at
    /// `endpoint`, whose address an assertion may name as its audience.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is the
    /// refusal, to be answered as JSON.
    pub async fn device_authorize(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        form: DeviceAuthorizationForm,
        correlation_id: CorrelationId,
    ) -> Result<Result<DeviceAuthorizationAnswer, TokenError>, DomainError> {
        let Some(requests) = &self.device else {
            return Ok(Err(not_wired()));
        };
        let client = match self
            .authenticate(tenant, issuer, endpoint, &form.client)
            .await?
        {
            Ok(client) => client,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !may_use_the_grant(&client) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use the device authorization grant",
            )));
        }
        let parameters = form.parameters;
        let scopes = match requested_scopes(&parameters, &client) {
            Ok(scopes) => scopes,
            Err((error, why)) => return Ok(Err(TokenError::refused(error, why))),
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);
        let mut targets = match requested_targets(&parameters, &servers, &scopes) {
            Ok(targets) => targets,
            Err((error, why)) => return Ok(Err(TokenError::refused(error, why))),
        };
        let authorization_details = match self
            .requested_details(tenant, &parameters, &client, &servers, &mut targets)
            .await?
        {
            Ok(details) => details,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let audiences: Vec<String> = targets
            .iter()
            .map(|server| server.snapshot().audience.as_str().to_owned())
            .collect();

        let now = self.ports.clock.now();
        // A user code the tenant holds already is drawn again; each try in
        // a unit of work of its own, since a refused insert ends it.
        for _ in 0..MOST_USER_CODE_DRAWS {
            let user_code = UserCode::draw(self.ports.random.as_ref());
            let (request, device_code) = DeviceAuthorization::receive(
                NewDeviceAuthorization {
                    client_id: client.id(),
                    scopes: scopes.clone(),
                    audiences: audiences.clone(),
                    authorization_details: authorization_details.clone(),
                },
                &user_code,
                now,
                self.ports.random.as_ref(),
                self.ports.digest.as_ref(),
            );
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            match requests.insert(uow.as_mut(), &request).await {
                Ok(()) => {}
                Err(error) if error.code() == "oauth.user_code_taken" => continue,
                Err(error) => return Err(error),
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
            let page = device_page(issuer.issuer);
            let shown = user_code.shown();
            return Ok(Ok(DeviceAuthorizationAnswer {
                device_code,
                verification_uri_complete: format!("{page}?user_code={shown}"),
                verification_uri: page,
                user_code: shown,
                expires_in: request.expires_in(now),
                interval: request.snapshot().interval.whole_seconds(),
            }));
        }
        Ok(Err(TokenError::server_error(
            "no free user code was drawn in three tries",
        )))
    }

    /// Answers a poll of the token endpoint for the request of
    /// `device_code` by `client`: the request's row is locked until the
    /// poll is answered, and its tokens are given once.
    pub(crate) async fn poll_device(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        device_code: &str,
        bound: Binding,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let Some(requests) = &self.device else {
            return Ok(Err(TokenError::unsupported_grant_type(
                "this server offers no device authorization",
            )));
        };
        if !may_use_the_grant(client) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use the device authorization grant",
            )));
        }
        let Some(hash) = DeviceCodeHash::of_presented(device_code, self.ports.digest.as_ref())
        else {
            return Ok(Err(unknown_device_code()));
        };
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some(mut request) = requests.find_for_update(uow.as_mut(), &hash).await? else {
            return Ok(Err(unknown_device_code()));
        };
        let answer = request.poll(client.id(), now);
        match answer {
            // Nothing of the request changes: it is left as it was.
            DevicePoll::OtherClient | DevicePoll::Redeemed | DevicePoll::Expired => {
                Ok(Err(answer.refusal().unwrap_or_else(unknown_device_code)))
            }
            DevicePoll::SlowDown | DevicePoll::Pending | DevicePoll::Denied => {
                requests.update(uow.as_mut(), &request).await?;
                uow.commit().await?;
                Ok(Err(answer.refusal().unwrap_or_else(unknown_device_code)))
            }
            DevicePoll::Approved => {
                let Some(user) = request.approver() else {
                    return Ok(Err(unknown_device_code()));
                };
                if !self.ports.standing.may_sign_in(tenant, user).await? {
                    requests.update(uow.as_mut(), &request).await?;
                    uow.commit().await?;
                    return Ok(Err(TokenError::refused(
                        "access_denied",
                        "the person may no longer sign in",
                    )));
                }
                let grant = request.redeem(now)?;
                self.ports.grants.insert(uow.as_mut(), &grant).await?;
                requests.update(uow.as_mut(), &request).await?;
                uow.commit().await?;
                let code = request.as_code(grant.id)?;
                self.issue_for_code(
                    tenant,
                    issuer,
                    client,
                    &code,
                    &grant,
                    (bound, None),
                    correlation_id,
                    None,
                )
                .await
            }
        }
    }
}

/// What the person's answer on the device page works through.
#[derive(Clone)]
pub struct DeviceAnswerPorts {
    /// Begins units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores the requests.
    pub requests: Arc<dyn DeviceAuthorizationStore>,
    /// Stores clients, for the names of their applications.
    pub clients: Arc<dyn ClientStore>,
    /// Stores applications, for their names.
    pub applications: Arc<dyn ApplicationStore>,
    /// Stores resource servers, for the descriptions of their scopes.
    pub resource_servers: Arc<dyn ResourceServerStore>,
    /// Hashes the user code typed.
    pub digest: Arc<dyn Digest>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for DeviceAnswerPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAnswerPorts").finish_non_exhaustive()
    }
}

/// What a user code is for, as the device page shows it.
#[derive(Debug, Clone)]
pub struct WaitingDevice {
    /// The code as the device shows it.
    pub user_code: String,
    /// The name the person knows the client by.
    pub application: String,
    /// The scopes, worded as the consent page words them, without
    /// `offline_access`.
    pub scopes: Vec<AskedScope>,
    /// Whether it asks for access while the person is not there.
    pub offline_access: bool,
    /// When the request expires.
    pub expires_at: Timestamp,
    /// The request's authorization details, as the page shows them.
    pub authorization_details: Vec<ShownDetail>,
}

/// The person's answer on the device page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDecision {
    /// Allow the device: the request is approved with the person's
    /// sign-in.
    Allow,
    /// Deny it.
    Deny,
}

/// The person's look-up of a user code and their answer to it, on the
/// device page.
#[derive(Debug, Clone)]
pub struct DeviceAnswers {
    ports: DeviceAnswerPorts,
    details_types: DetailsTypes,
}

impl DeviceAnswers {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(ports: DeviceAnswerPorts) -> Self {
        Self {
            ports,
            details_types: DetailsTypes::default(),
        }
    }

    /// Shows the authorization details of a request with the words of the
    /// tenant's types in `types`. Without them, a request's details are
    /// not shown.
    #[must_use]
    pub fn with_authorization_details_types(
        mut self,
        types: Arc<dyn crate::application::ports::AuthorizationDetailsTypeStore>,
    ) -> Self {
        self.details_types = DetailsTypes::of(types);
        self
    }

    fn hash_of(&self, typed: &str) -> Result<(UserCode, UserCodeHash), DomainError> {
        let code = UserCode::read(typed).ok_or_else(user_code_unknown)?;
        let hash = code.hash(self.ports.digest.as_ref());
        Ok((code, hash))
    }

    /// What the code typed is for: the application, its scopes and when
    /// it expires. Changes nothing.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown` for a code that is not eight letters of
    /// the alphabet, unknown, expired, answered, redeemed or of another
    /// tenant, alike; otherwise an error if storage fails.
    pub async fn look_up(
        &self,
        tenant: &TenantContext,
        typed: &str,
    ) -> Result<WaitingDevice, DomainError> {
        let (code, hash) = self.hash_of(typed)?;
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let request = self
            .ports
            .requests
            .waiting_for_update(uow.as_mut(), &hash, now)
            .await?
            .ok_or_else(user_code_unknown)?;
        let snapshot = request.snapshot();
        // A request goes with its client: one that is not found names
        // nothing.
        let client = self
            .ports
            .clients
            .get(uow.as_mut(), snapshot.client_id)
            .await?
            .ok_or_else(user_code_unknown)?;
        let application = self
            .ports
            .applications
            .get(uow.as_mut(), client.application_id())
            .await?
            .map_or_else(
                || client.snapshot().settings.name.clone(),
                |application| shown_name(&client, application.name()),
            );
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        let authorization_details = self
            .details_types
            .shown(uow.as_mut(), &servers, &snapshot.authorization_details)
            .await?;
        Ok(WaitingDevice {
            user_code: code.shown(),
            application,
            scopes: asked_scopes(&snapshot.scopes, &snapshot.audiences, &servers),
            offline_access: snapshot.scopes.iter().any(|scope| scope == OFFLINE_ACCESS),
            expires_at: snapshot.expires_at,
            authorization_details,
        })
    }

    /// `person`, signed in, answers the request of the code typed: allows
    /// it with their sign-in, or denies it. The code names nothing
    /// afterwards.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown`, as for [`Self::look_up`]; nothing
    /// changes.
    pub async fn answer(
        &self,
        tenant: &TenantContext,
        typed: &str,
        person: &SignedInPerson,
        decision: DeviceDecision,
        correlation_id: CorrelationId,
    ) -> Result<DeviceAuthorization, DomainError> {
        let (_, hash) = self.hash_of(typed)?;
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut request = self
            .ports
            .requests
            .waiting_for_update(uow.as_mut(), &hash, now)
            .await?
            .ok_or_else(user_code_unknown)?;
        let event = match decision {
            DeviceDecision::Allow => request.approve(person, now)?,
            DeviceDecision::Deny => request.deny(person.user_id, now)?,
        };
        self.ports.requests.update(uow.as_mut(), &request).await?;
        self.record(
            uow.as_mut(),
            tenant,
            Caller {
                actor: Actor::User(person.user_id),
                correlation_id,
            },
            &event,
        )?;
        uow.commit().await?;
        Ok(request)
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
}
