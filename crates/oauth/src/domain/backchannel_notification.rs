//! The ping and push modes of client-initiated backchannel authentication:
//! the client's notification endpoint, the `client_notification_token` of
//! a request, what a notification says, and the notifications that carry
//! it to the client, with what each attempt did to them.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Ping and push",
//! and Decision 0101.

use crate::domain::backchannel::{LogoutRetryPolicy, check_called_address};
use crate::domain::backchannel_authentication::BackchannelRequestId;
use crate::domain::client::{BackchannelDeliveryMode, ClientId};
use crate::domain::event::OauthEvent;
use hodor_kernel::{DomainError, Timestamp};
use serde_json::{Map, Value, json};

hodor_kernel::define_id!(
    /// Identifies a notification of ping or push.
    BackchannelNotificationId
);

/// The longest `client_notification_token` (section 7.1 of the
/// specification).
pub const MAX_NOTIFICATION_TOKEN_LENGTH: usize = 1024;

/// What the `client_notification_token` of a request is sealed for.
pub const NOTIFICATION_TOKEN_PURPOSE: &str = "oauth.backchannel_notification_token";

/// What the `auth_req_id` of a request of a ping or push client is sealed
/// for.
pub const AUTH_REQ_ID_PURPOSE: &str = "oauth.backchannel_auth_req_id";

/// The claim of a pushed ID token that names its request (section 10.3.1).
pub const AUTH_REQ_ID_CLAIM: &str = "urn:openid:params:jwt:claim:auth_req_id";

/// The claim of a pushed ID token that holds the hash of its refresh token
/// (section 10.3.1).
pub const REFRESH_TOKEN_HASH_CLAIM: &str = "urn:openid:params:jwt:claim:rt_hash";

/// Why the grant of a push attempt whose tokens did not reach the client
/// is revoked.
pub const PUSH_NOT_DELIVERED: &str = "push_not_delivered";

/// The longest reason kept for a failed attempt, in characters.
pub const MAX_NOTIFICATION_ERROR_LENGTH: usize = 500;

fn endpoint_invalid(reason: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.client_backchannel_notification_endpoint_invalid",
        "a notification endpoint is an HTTPS address of at most 2000 characters, with a host \
         and without a name and password or a fragment",
    )
    .with_detail(reason)
}

/// Checks the form of a client's notification endpoint, as a back-channel
/// logout address is checked. Whether it may be called is for the guarded
/// client to say.
///
/// # Errors
///
/// Returns `oauth.client_backchannel_notification_endpoint_invalid`.
pub fn check_notification_endpoint(value: &str) -> Result<(), DomainError> {
    check_called_address(value, endpoint_invalid)
}

/// Whether a `client_notification_token` may be kept: 1 to 1024
/// characters in the syntax of a bearer token of RFC 6750, section 2.1,
/// letters, digits and `-._~+/`, then any `=`.
///
/// # Errors
///
/// Answers why it may not, for `invalid_request`.
pub fn check_notification_token(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > MAX_NOTIFICATION_TOKEN_LENGTH {
        return Err("the client_notification_token is empty or longer than 1024 characters");
    }
    let body = value.trim_end_matches('=');
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-._~+/".contains(c);
    if body.is_empty() || !body.chars().all(allowed) {
        return Err("the client_notification_token is not a bearer token");
    }
    Ok(())
}

/// The body of a ping (section 10.2).
#[must_use]
pub fn ping_body(auth_req_id: &str) -> Value {
    json!({ "auth_req_id": auth_req_id })
}

/// The tokens a push carries.
#[derive(Debug, Clone, Copy)]
pub struct PushedTokenFields<'a> {
    /// The access token.
    pub access_token: &'a str,
    /// `Bearer`.
    pub token_type: &'a str,
    /// How many seconds the access token lives.
    pub expires_in: i64,
    /// The refresh token, when one was issued.
    pub refresh_token: Option<&'a str>,
    /// The ID token.
    pub id_token: Option<&'a str>,
}

/// The body of a push of tokens (section 10.3.1).
#[must_use]
pub fn push_body(auth_req_id: &str, tokens: PushedTokenFields<'_>) -> Value {
    let mut body = Map::new();
    body.insert("auth_req_id".to_owned(), json!(auth_req_id));
    body.insert("access_token".to_owned(), json!(tokens.access_token));
    body.insert("token_type".to_owned(), json!(tokens.token_type));
    body.insert("expires_in".to_owned(), json!(tokens.expires_in));
    if let Some(refresh_token) = tokens.refresh_token {
        body.insert("refresh_token".to_owned(), json!(refresh_token));
    }
    if let Some(id_token) = tokens.id_token {
        body.insert("id_token".to_owned(), json!(id_token));
    }
    Value::Object(body)
}

/// The body of a push of an error (section 12).
#[must_use]
pub fn push_error_body(auth_req_id: &str, error: &str, description: &str) -> Value {
    json!({
        "error": error,
        "error_description": description,
        "auth_req_id": auth_req_id,
    })
}

/// Whether an attempt that met `status`, or no answer at all, is tried
/// again: no answer, `500` to `599`, `408` and `429`. Any other refusal,
/// a redirect or `400` to `499`, is the client refusing the notification,
/// which it would refuse again.
#[must_use]
pub fn is_tried_again(status: Option<u16>) -> bool {
    match status {
        None => true,
        Some(status) => (500..=599).contains(&status) || status == 408 || status == 429,
    }
}

/// Where a notification is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotificationStatus {
    /// Waiting for its next attempt, or being sent.
    Pending,
    /// The client took it.
    Delivered,
    /// Every attempt failed, the client refused it, or it could no longer
    /// be sent.
    SetAside,
}

impl NotificationStatus {
    /// Every status.
    pub const ALL: [Self; 3] = [Self::Pending, Self::Delivered, Self::SetAside];

    /// The name it is stored under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::SetAside => "set_aside",
        }
    }

    /// Reads a status by its name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }
}

/// Everything about a notification, for storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelNotificationSnapshot {
    /// Its identifier.
    pub id: BackchannelNotificationId,
    /// The request answered.
    pub request_id: BackchannelRequestId,
    /// The client told.
    pub client_id: ClientId,
    /// Ping or push.
    pub mode: BackchannelDeliveryMode,
    /// Where it is.
    pub status: NotificationStatus,
    /// How many attempts were made.
    pub attempts: u32,
    /// When the next attempt is due.
    pub next_attempt_at: Timestamp,
    /// While a worker sends it, when its lease ends.
    pub leased_until: Option<Timestamp>,
    /// The status of the last answer, if the client answered.
    pub last_response_status: Option<u16>,
    /// Why the last attempt failed.
    pub last_error: Option<String>,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it was delivered or set aside.
    pub finished_at: Option<Timestamp>,
}

/// One notification of ping or push on its way to one client, for one
/// answered request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelNotification {
    state: BackchannelNotificationSnapshot,
}

fn shortened(reason: &str) -> String {
    reason.chars().take(MAX_NOTIFICATION_ERROR_LENGTH).collect()
}

impl BackchannelNotification {
    /// A notification of the request `request_id` to `client_id` in `mode`,
    /// due at once. `None` for the poll mode, which has none.
    #[must_use]
    pub fn make(
        request_id: BackchannelRequestId,
        client_id: ClientId,
        mode: BackchannelDeliveryMode,
        now: Timestamp,
    ) -> Option<Self> {
        mode.notifies().then(|| Self {
            state: BackchannelNotificationSnapshot {
                id: BackchannelNotificationId::generate(),
                request_id,
                client_id,
                mode,
                status: NotificationStatus::Pending,
                attempts: 0,
                next_attempt_at: now,
                leased_until: None,
                last_response_status: None,
                last_error: None,
                created_at: now,
                finished_at: None,
            },
        })
    }

    /// Rebuilds a notification read from storage.
    #[must_use]
    pub const fn from_snapshot(state: BackchannelNotificationSnapshot) -> Self {
        Self { state }
    }

    /// Everything about it.
    #[must_use]
    pub const fn snapshot(&self) -> &BackchannelNotificationSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> BackchannelNotificationId {
        self.state.id
    }

    /// Where it is.
    #[must_use]
    pub const fn status(&self) -> NotificationStatus {
        self.state.status
    }

    /// Whether it may be leased at `now`: pending, due, and not leased by
    /// anyone whose lease still runs.
    #[must_use]
    pub fn is_due(&self, now: Timestamp) -> bool {
        self.state.status == NotificationStatus::Pending
            && self.state.next_attempt_at <= now
            && self.state.leased_until.is_none_or(|until| until <= now)
    }

    /// Whether a worker holds it at `now`: pending, with a lease that runs
    /// past `now`.
    #[must_use]
    pub fn is_leased(&self, now: Timestamp) -> bool {
        self.state.status == NotificationStatus::Pending
            && self.state.leased_until.is_some_and(|until| until > now)
    }

    /// Leases it to the worker about to send it, until `until`.
    ///
    /// # Errors
    ///
    /// Returns `oauth.backchannel_notification_not_due` unless it is due at
    /// `now`.
    pub fn lease(&mut self, now: Timestamp, until: Timestamp) -> Result<(), DomainError> {
        if !self.is_due(now) {
            return Err(DomainError::conflict(
                "oauth.backchannel_notification_not_due",
                "the notification is not due",
            ));
        }
        self.state.leased_until = Some(until);
        Ok(())
    }

    /// Whether it is still the notification a worker leased after
    /// `attempts` attempts: pending, leased, and with no attempt recorded
    /// since.
    #[must_use]
    pub fn is_as_leased(&self, attempts: u32) -> bool {
        self.state.status == NotificationStatus::Pending
            && self.state.leased_until.is_some()
            && self.state.attempts == attempts
    }

    /// The client took it.
    pub fn record_success(&mut self, now: Timestamp, status: u16) {
        self.state.attempts += 1;
        self.state.status = NotificationStatus::Delivered;
        self.state.leased_until = None;
        self.state.last_response_status = Some(status);
        self.state.last_error = None;
        self.state.finished_at = Some(now);
    }

    /// An attempt failed with `status`, or with no answer. One that is
    /// [tried again](is_tried_again) waits longer, unless it was the last;
    /// any other is set aside at once. Answers the event of a notification
    /// set aside.
    pub fn record_failure(
        &mut self,
        now: Timestamp,
        status: Option<u16>,
        reason: &str,
        policy: &LogoutRetryPolicy,
    ) -> Option<OauthEvent> {
        self.state.attempts += 1;
        self.state.leased_until = None;
        self.state.last_response_status = status;
        if !is_tried_again(status) || self.state.attempts >= policy.max_attempts() {
            return Some(self.set_aside(now, reason));
        }
        self.state.last_error = Some(shortened(reason));
        self.state.next_attempt_at = now + policy.wait_after(self.state.attempts);
        None
    }

    /// Sets it aside without an attempt, because its request expired or
    /// its client can no longer be sent to. Answers the event that says so.
    pub fn set_aside(&mut self, now: Timestamp, reason: &str) -> OauthEvent {
        self.state.status = NotificationStatus::SetAside;
        self.state.leased_until = None;
        self.state.last_error = Some(shortened(reason));
        self.state.finished_at = Some(now);
        OauthEvent::BackchannelNotificationSetAside {
            notification_id: self.state.id,
            request_id: self.state.request_id,
            client_id: self.state.client_id,
            attempts: self.state.attempts,
        }
    }
}

#[cfg(test)]
mod tests;
