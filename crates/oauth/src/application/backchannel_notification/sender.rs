//! Sending notifications of ping and push: what the worker runs.
//!
//! A notification is sent as a logout token is, in three steps, and no
//! transaction is open while a client answers: a short one leases it, the
//! body is written and the request made, another short one records what
//! happened. See `docs/architecture/contexts/oauth.md`, "Ping and push".

use crate::application::backchannel::ports::TenantIssuer;
use crate::application::backchannel::sender::{LogoutDeliverySettings, LogoutOutcome};
use crate::application::backchannel_authentication::{
    BackchannelRequestStore, PushAttempt, PushedTokens,
};
use crate::application::backchannel_notification::ports::{
    BackchannelNotificationStore, DueBackchannelNotifications,
};
use crate::application::ports::{ApplicationStore, ClientStore};
use crate::domain::authorization::GrantId;
use crate::domain::backchannel_authentication::{
    BackchannelRequest, BackchannelRequestId, NotificationSecrets,
};
use crate::domain::backchannel_notification::{
    AUTH_REQ_ID_PURPOSE, BackchannelNotification, BackchannelNotificationId,
    NOTIFICATION_TOKEN_PURPOSE, NotificationStatus, PushedTokenFields, ping_body, push_body,
    push_error_body,
};
use crate::domain::client::{BackchannelDeliveryMode, Client, ClientId, GrantType};
use crate::domain::event::OauthEvent;
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, HttpClient, HttpRequest,
    SealedSecret, Secret, SecretBox, TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::fmt;
use std::sync::Arc;

/// What one attempt did: the outcomes of a logout delivery.
pub type NotificationOutcome = LogoutOutcome;

/// A notification leased to this worker, with what sending it takes.
#[derive(Clone)]
pub struct NotificationLease {
    tenant: TenantContext,
    notification: BackchannelNotificationId,
    request: BackchannelRequestId,
    client: Client,
    url: String,
    mode: BackchannelDeliveryMode,
    secrets: NotificationSecrets,
    attempts: u32,
}

impl fmt::Debug for NotificationLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the address or what is sealed.
        f.debug_struct("NotificationLease")
            .field("notification", &self.notification)
            .field("client", &self.client.id())
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl NotificationLease {
    /// The notification leased.
    #[must_use]
    pub const fn notification(&self) -> BackchannelNotificationId {
        self.notification
    }

    /// The client it goes to.
    #[must_use]
    pub fn client(&self) -> ClientId {
        self.client.id()
    }

    /// Ping or push.
    #[must_use]
    pub const fn mode(&self) -> BackchannelDeliveryMode {
        self.mode
    }
}

/// The ports of [`BackchannelNotificationSender`].
#[derive(Clone)]
pub struct NotificationSenderPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The clients, for their notification endpoints.
    pub clients: Arc<dyn ClientStore>,
    /// The applications, which must be enabled.
    pub applications: Arc<dyn ApplicationStore>,
    /// The requests, for their mode, life and sealed values.
    pub requests: Arc<dyn BackchannelRequestStore>,
    /// The notifications.
    pub notifications: Arc<dyn BackchannelNotificationStore>,
    /// The search for due notifications across tenants.
    pub due: Arc<dyn DueBackchannelNotifications>,
    /// The issuer of each tenant.
    pub issuers: Arc<dyn TenantIssuer>,
    /// Opens the notification token and `auth_req_id`.
    pub secrets: Arc<dyn SecretBox>,
    /// Issues the tokens of a push.
    pub pushed: Arc<dyn PushedTokens>,
    /// The guarded outbound client.
    pub http: Arc<dyn HttpClient>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for NotificationSenderPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationSenderPorts")
            .finish_non_exhaustive()
    }
}

/// Leases notifications that are due, writes each and sends it.
#[derive(Clone)]
pub struct BackchannelNotificationSender {
    ports: NotificationSenderPorts,
    settings: LogoutDeliverySettings,
}

impl fmt::Debug for BackchannelNotificationSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelNotificationSender")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn lease_length(settings: &LogoutDeliverySettings) -> time::Duration {
    let length = settings.time_limit + LogoutDeliverySettings::LEASE_MARGIN;
    time::Duration::try_from(length).unwrap_or(time::Duration::hours(1))
}

/// What an error says about an attempt, without the address or anything
/// sent: the guarded client's messages never repeat the address.
fn reason(error: &DomainError) -> String {
    format!("{}: {}", error.code(), error.message())
}

/// Whether `client` may still be sent the notification of a request made
/// in `mode`, and where: enabled, with the grant, the same mode and a
/// notification endpoint.
fn endpoint_of(client: &Client, mode: BackchannelDeliveryMode) -> Option<String> {
    let settings = &client.snapshot().settings;
    (client.is_enabled()
        && settings.grant_types.contains(&GrantType::Ciba)
        && settings.backchannel_delivery_mode == Some(mode))
    .then(|| settings.backchannel_notification_endpoint.clone())
    .flatten()
}

/// What the body of an attempt was written from.
enum Written {
    /// The request, and the grant of a push's tokens.
    Request(HttpRequest, Option<GrantId>),
    /// Nothing may be sent any more.
    Nothing,
}

impl BackchannelNotificationSender {
    /// Wires the use case to its ports, sending as logout tokens are sent.
    #[must_use]
    pub const fn new(ports: NotificationSenderPorts, settings: LogoutDeliverySettings) -> Self {
        Self { ports, settings }
    }

    /// How notifications are sent.
    #[must_use]
    pub const fn settings(&self) -> &LogoutDeliverySettings {
        &self.settings
    }

    /// Leases up to `limit` notifications that are due, across tenants. A
    /// notification whose client has as many in flight as it may, or that
    /// another worker holds, is left for later; one whose request expired
    /// or whose client can no longer be sent to is set aside.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn lease_due(&self, limit: u32) -> Result<Vec<NotificationLease>, DomainError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = self.ports.clock.now();
        let candidates = self.ports.due.due(now, limit.saturating_mul(4)).await?;
        let mut leases = Vec::new();
        for (tenant_id, notification) in candidates {
            if leases.len() >= limit as usize {
                break;
            }
            // The worker's job loader is one of the places allowed to
            // establish a tenant context: the tenant comes from the stored
            // notification, not from any request.
            let tenant = TenantContext::assume(tenant_id);
            if let Some(lease) = self.lease_one(&tenant, notification, now).await? {
                leases.push(lease);
            }
        }
        Ok(leases)
    }

    async fn lease_one(
        &self,
        tenant: &TenantContext,
        id: BackchannelNotificationId,
        now: Timestamp,
    ) -> Result<Option<NotificationLease>, DomainError> {
        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let Some(seen) = ports.notifications.get(uow.as_mut(), id).await? else {
            return Ok(None);
        };
        // The client first, then the notification, so that two workers
        // count a client's leases one after the other.
        let client_id = seen.snapshot().client_id;
        if !ports
            .notifications
            .hold_client(uow.as_mut(), client_id)
            .await?
        {
            return Ok(None);
        }
        let Some(mut notification) = ports.notifications.take(uow.as_mut(), id).await? else {
            return Ok(None);
        };
        if !notification.is_due(now) {
            return Ok(None);
        }
        let request_id = notification.snapshot().request_id;
        let Some(mut request) = ports
            .requests
            .get_for_update(uow.as_mut(), request_id)
            .await?
        else {
            return Ok(None);
        };
        let mode = request.delivery_mode();
        let refusal = if request.has_expired(now) {
            Some("the request has expired")
        } else {
            None
        };
        let target = match refusal {
            Some(_) => None,
            None => self.target(uow.as_mut(), client_id, mode).await?,
        };
        let secrets = request.notification_secrets().cloned();
        let (Some((client, url)), Some(secrets)) = (target, secrets) else {
            let why = refusal.unwrap_or(
                "the client may no longer be notified: it is disabled, or lost its grant, its \
                 mode or its notification endpoint",
            );
            let event = notification.set_aside(now, why);
            let earlier = self
                .finish(
                    uow.as_mut(),
                    tenant,
                    &notification,
                    &mut request,
                    Some(&event),
                )
                .await?;
            uow.commit().await?;
            self.revoke_undelivered(tenant, earlier).await?;
            return Ok(None);
        };
        let in_flight = ports
            .notifications
            .leased(uow.as_mut(), client_id, now)
            .await?;
        if in_flight >= self.settings.in_flight_per_client {
            return Ok(None);
        }
        notification.lease(now, now + lease_length(&self.settings))?;
        ports
            .notifications
            .update(uow.as_mut(), &notification)
            .await?;
        uow.commit().await?;
        Ok(Some(NotificationLease {
            tenant: tenant.clone(),
            notification: id,
            request: request_id,
            client,
            url,
            mode,
            secrets,
            attempts: notification.snapshot().attempts,
        }))
    }

    /// The client and its notification endpoint, if it may still be sent
    /// a notification of a request made in `mode`.
    async fn target(
        &self,
        uow: &mut dyn UnitOfWork,
        client_id: ClientId,
        mode: BackchannelDeliveryMode,
    ) -> Result<Option<(Client, String)>, DomainError> {
        let Some(client) = self.ports.clients.get(uow, client_id).await? else {
            return Ok(None);
        };
        let Some(url) = endpoint_of(&client, mode) else {
            return Ok(None);
        };
        let enabled = self
            .ports
            .applications
            .get(uow, client.application_id())
            .await?
            .is_some_and(|application| application.is_enabled());
        Ok(enabled.then_some((client, url)))
    }

    /// Stores a notification that ended, with its event, and erases what
    /// its request kept for it. Answers the grant of a push whose tokens
    /// did not reach the client, to be revoked.
    async fn finish(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        notification: &BackchannelNotification,
        request: &mut BackchannelRequest,
        event: Option<&OauthEvent>,
    ) -> Result<Option<GrantId>, DomainError> {
        let ports = &self.ports;
        ports.notifications.update(uow, notification).await?;
        if let Some(event) = event {
            record(uow, tenant, event, ports.clock.as_ref())?;
        }
        if notification.status() == NotificationStatus::Pending {
            return Ok(None);
        }
        request.forget_notification();
        ports.requests.update(uow, request).await?;
        let state = request.snapshot();
        let undelivered = notification.status() == NotificationStatus::SetAside
            && state.delivery_mode == BackchannelDeliveryMode::Push;
        Ok(undelivered.then_some(state.grant_id).flatten())
    }

    async fn revoke_undelivered(
        &self,
        tenant: &TenantContext,
        grant: Option<GrantId>,
    ) -> Result<(), DomainError> {
        match grant {
            Some(grant) => self.ports.pushed.revoke(tenant, grant).await,
            None => Ok(()),
        }
    }

    async fn open(
        &self,
        tenant: &TenantContext,
        purpose: &str,
        sealed: &SealedSecret,
    ) -> Result<Secret<String>, DomainError> {
        let opened = self.ports.secrets.open(tenant, purpose, sealed).await?;
        String::from_utf8(opened.expose().clone())
            .map(Secret::from)
            .map_err(|_| {
                DomainError::internal(
                    "oauth.backchannel_notification_unreadable",
                    "a sealed value of a notification is not text",
                )
            })
    }

    /// Writes the request of an attempt: a ping, or a push of the tokens,
    /// issued now, or of the person's refusal.
    async fn write(&self, lease: &NotificationLease) -> Result<Written, DomainError> {
        let tenant = &lease.tenant;
        let token = self
            .open(tenant, NOTIFICATION_TOKEN_PURPOSE, &lease.secrets.token)
            .await?;
        let auth_req_id = self
            .open(tenant, AUTH_REQ_ID_PURPOSE, &lease.secrets.auth_req_id)
            .await?;
        let auth_req_id = auth_req_id.expose();
        let (body, grant) = match lease.mode {
            BackchannelDeliveryMode::Push => {
                let issuer = self.ports.issuers.issuer(tenant).await?;
                let attempt = self
                    .ports
                    .pushed
                    .issue(tenant, &issuer, &lease.client, lease.request, auth_req_id)
                    .await?;
                match attempt {
                    PushAttempt::Tokens { tokens, grant_id } => {
                        let body = push_body(
                            auth_req_id,
                            PushedTokenFields {
                                access_token: tokens.access_token.expose(),
                                token_type: tokens.token_type,
                                expires_in: tokens.expires_in,
                                refresh_token: tokens
                                    .refresh_token
                                    .as_ref()
                                    .map(|token| token.expose().as_str()),
                                id_token: tokens
                                    .id_token
                                    .as_ref()
                                    .map(|token| token.expose().as_str()),
                            },
                        );
                        (body, Some(grant_id))
                    }
                    PushAttempt::Refused { description } => (
                        push_error_body(auth_req_id, "access_denied", description),
                        None,
                    ),
                    PushAttempt::Nothing => return Ok(Written::Nothing),
                }
            }
            _ => (ping_body(auth_req_id), None),
        };
        let body = serde_json::to_vec(&body).map_err(|_| {
            DomainError::internal(
                "oauth.backchannel_notification_unwritten",
                "a notification could not be written",
            )
        })?;
        let request = HttpRequest::post(lease.url.clone(), "application/json", body)
            .header("authorization", format!("Bearer {}", token.expose()))
            .within(self.settings.time_limit);
        Ok(Written::Request(request, grant))
    }

    /// Writes the notification of the lease, sends it, and records what
    /// happened.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. A client that refuses, does not
    /// answer, or may not be called is not an error here: it is a failed
    /// attempt, and so are tokens that could not be issued.
    pub async fn send(&self, lease: NotificationLease) -> Result<NotificationOutcome, DomainError> {
        let written = self.write(&lease).await;
        let (attempt, grant) = match written {
            Ok(Written::Request(request, grant)) => {
                (Some(self.ports.http.send(request).await), grant)
            }
            Ok(Written::Nothing) => (None, None),
            Err(error) => (Some(Err(error)), None),
        };
        let delivered = matches!(&attempt, Some(Ok(response)) if response.is_success());
        // Tokens that did not reach the client are revoked, whatever is
        // recorded next.
        if !delivered {
            self.revoke_undelivered(&lease.tenant, grant).await?;
        }
        let now = self.ports.clock.now();

        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(&lease.tenant).await?;
        let Some(mut notification) = ports
            .notifications
            .lock(uow.as_mut(), lease.notification)
            .await?
        else {
            return Ok(NotificationOutcome::Skipped);
        };
        if !notification.is_as_leased(lease.attempts) {
            return Ok(NotificationOutcome::Skipped);
        }
        let Some(mut request) = ports
            .requests
            .get_for_update(uow.as_mut(), lease.request)
            .await?
        else {
            return Ok(NotificationOutcome::Skipped);
        };
        let retry = &self.settings.retry;
        let set_aside = match attempt {
            None => Some(notification.set_aside(now, "the request is no longer answered")),
            Some(Ok(response)) if response.is_success() => {
                notification.record_success(now, response.status);
                None
            }
            Some(Ok(response)) => {
                let reason = format!("the client answered {}", response.status);
                notification.record_failure(now, Some(response.status), &reason, retry)
            }
            Some(Err(error)) => notification.record_failure(now, None, &reason(&error), retry),
        };
        let earlier = self
            .finish(
                uow.as_mut(),
                &lease.tenant,
                &notification,
                &mut request,
                set_aside.as_ref(),
            )
            .await?;
        uow.commit().await?;
        // The grant of this attempt is revoked already; one of an attempt
        // whose result was never recorded is revoked here.
        if earlier != grant {
            self.revoke_undelivered(&lease.tenant, earlier).await?;
        }
        Ok(match (set_aside, notification.status()) {
            (Some(_), _) => NotificationOutcome::SetAside,
            (None, NotificationStatus::Delivered) => NotificationOutcome::Delivered,
            (None, _) => NotificationOutcome::Retrying,
        })
    }
}

fn record(
    uow: &mut dyn UnitOfWork,
    tenant: &TenantContext,
    event: &OauthEvent,
    clock: &dyn Clock,
) -> Result<(), DomainError> {
    let caller = Caller::system();
    let metadata = EventMetadata::new(
        tenant.tenant_id(),
        caller.actor,
        caller.correlation_id,
        clock,
    );
    uow.record_event(EventEnvelope::new(metadata, event)?);
    Ok(())
}
