//! The device authorization grant (RFC 8628): a device without a keyboard
//! asks for a device code and a user code, shows the person the user
//! code, and polls the token endpoint while the person, signed in on
//! another device, types the code and answers. A request, the states it
//! goes through, its two codes and the polls it answers.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The device
//! authorization grant", and Decision 0128.

use crate::domain::authorization::{
    AuthorizationCode, AuthorizationParameters, CodeHash, Grant, GrantId, GrantStatus,
    SignedInPerson, TOKEN_LENGTH, is_base64url, random_token,
};
use crate::domain::authorization_details::AuthorizationDetails;
use crate::domain::backchannel_authentication::{
    ApprovingSignIn, BackchannelForm, LONGEST_INTERVAL, SLOW_DOWN_STEP,
};
use crate::domain::claims_parameter::GrantClaims;
use crate::domain::client::ClientId;
use crate::domain::event::OauthEvent;
use crate::domain::token::{BasicCredentials, PresentedClient, TokenError};
use hodor_kernel::{Digest, DomainError, RandomSource, Secret, Timestamp, UserId};
use std::fmt;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a device authorization request. Never one of its codes.
    DeviceAuthorizationId
);

/// How long a request and its two codes live.
pub const DEVICE_AUTHORIZATION_LIFETIME: Duration = Duration::seconds(600);
/// How long a device waits between two polls, until it is told to slow
/// down.
pub const DEVICE_POLLING_INTERVAL: Duration = Duration::seconds(5);
/// The letters of a user code: twenty consonants, none that looks like a
/// digit or another letter, and no vowel, so that no word is spelled (RFC
/// 8628, section 6.1).
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// How many letters a user code has.
pub const USER_CODE_LENGTH: usize = 8;
/// How many times a user code is drawn when the tenant holds the one
/// drawn already.
pub const MOST_USER_CODE_DRAWS: usize = 3;

/// The refusal of a user code that names no request waiting for an
/// answer: unknown, expired, answered, redeemed or of another tenant, all
/// alike.
#[must_use]
pub fn user_code_unknown() -> DomainError {
    DomainError::not_found(
        "oauth.user_code_unknown",
        "the code does not match any device waiting for an answer",
    )
}

/// The refusal of a request whose user code the tenant holds already.
#[must_use]
pub fn user_code_taken() -> DomainError {
    DomainError::conflict(
        "oauth.user_code_taken",
        "the tenant holds this user code already",
    )
}

/// A user code: eight letters of [`USER_CODE_ALPHABET`], in capitals.
#[derive(Clone, PartialEq, Eq)]
pub struct UserCode(String);

impl fmt::Debug for UserCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCode(…)")
    }
}

impl UserCode {
    /// Draws a code from `random`, each letter alike likely.
    #[must_use]
    pub fn draw(random: &dyn RandomSource) -> Self {
        let mut letters = String::with_capacity(USER_CODE_LENGTH);
        // 240 is the largest multiple of 20 a byte holds: a byte at or
        // above it is drawn again, so that no letter is likelier.
        let mut bytes = [0_u8; 16];
        while letters.len() < USER_CODE_LENGTH {
            random.fill(&mut bytes);
            for byte in bytes {
                if letters.len() == USER_CODE_LENGTH {
                    break;
                }
                if byte < 240 {
                    letters.push(char::from(USER_CODE_ALPHABET[usize::from(byte % 20)]));
                }
            }
        }
        Self(letters)
    }

    /// Reads a code as a person typed it: in any case, with or without
    /// hyphens and spaces. `None` when what is left is not eight letters of
    /// the alphabet: it is no code, and is looked up nowhere.
    #[must_use]
    pub fn read(typed: &str) -> Option<Self> {
        if typed.len() > 64 {
            return None;
        }
        let letters: String = typed
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        (letters.len() == USER_CODE_LENGTH
            && letters.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then_some(Self(letters))
    }

    /// The code as the device shows it: two groups of four, `WDJB-MJHT`.
    #[must_use]
    pub fn shown(&self) -> String {
        let (first, second) = self.0.split_at(USER_CODE_LENGTH / 2);
        format!("{first}-{second}")
    }

    /// Its hash: what is stored.
    #[must_use]
    pub fn hash(&self, digest: &dyn Digest) -> UserCodeHash {
        UserCodeHash(digest.sha256(self.0.as_bytes()))
    }
}

/// The SHA-256 of a user code's eight capitals.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct UserCodeHash([u8; 32]);

impl fmt::Debug for UserCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCodeHash(…)")
    }
}

impl UserCodeHash {
    /// Rebuilds a hash read from storage.
    #[must_use]
    pub const fn from_stored(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The SHA-256 of a device code: what is stored.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceCodeHash([u8; 32]);

impl fmt::Debug for DeviceCodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceCodeHash(…)")
    }
}

impl DeviceCodeHash {
    /// The hash of a device code as presented, or `None` when the value
    /// does not have the shape of one: it cannot be one, and nothing is
    /// computed.
    #[must_use]
    pub fn of_presented(value: &str, digest: &dyn Digest) -> Option<Self> {
        (value.len() == TOKEN_LENGTH && is_base64url(value))
            .then(|| Self(digest.sha256(value.as_bytes())))
    }

    /// Rebuilds a hash read from storage.
    #[must_use]
    pub const fn from_stored(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The device code of a request, given to the device once. Only its hash
/// is kept.
pub struct DeviceCode(Secret<String>);

impl fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceCode(…)")
    }
}

impl DeviceCode {
    /// The code, to answer the device with.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

/// Where a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAuthorizationStatus {
    /// Waiting for a person.
    Pending,
    /// A person approved; the tokens wait for the device.
    Approved,
    /// A person denied.
    Denied,
    /// The tokens were given.
    Redeemed,
}

impl DeviceAuthorizationStatus {
    /// Every status, in the order a request goes through them.
    pub const ALL: [Self; 4] = [Self::Pending, Self::Approved, Self::Denied, Self::Redeemed];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Redeemed => "redeemed",
        }
    }

    /// Reads a stored name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == value)
    }
}

/// Everything stored about a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationSnapshot {
    /// Its identifier.
    pub id: DeviceAuthorizationId,
    /// The SHA-256 of its device code.
    pub device_code_hash: DeviceCodeHash,
    /// The SHA-256 of its user code.
    pub user_code_hash: UserCodeHash,
    /// The client that asked.
    pub client_id: ClientId,
    /// The scopes the tokens will carry.
    pub scopes: Vec<String>,
    /// The audiences the access token will be for.
    pub audiences: Vec<String>,
    /// The authorization details asked for, checked: none when the
    /// request had none.
    pub authorization_details: AuthorizationDetails,
    /// Where it is.
    pub status: DeviceAuthorizationStatus,
    /// How long the device waits between two polls.
    pub interval: Duration,
    /// When the device last polled.
    pub last_polled_at: Option<Timestamp>,
    /// When it was received.
    pub received_at: Timestamp,
    /// When it stops being answerable and pollable.
    pub expires_at: Timestamp,
    /// The person who answered it.
    pub user_id: Option<UserId>,
    /// When they answered.
    pub answered_at: Option<Timestamp>,
    /// The sign-in that approved it.
    pub sign_in: Option<ApprovingSignIn>,
    /// The grant made when the tokens were given.
    pub grant_id: Option<GrantId>,
    /// When the tokens were given.
    pub redeemed_at: Option<Timestamp>,
}

/// What a request is made of when the endpoint accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDeviceAuthorization {
    /// The client that asked.
    pub client_id: ClientId,
    /// The scopes.
    pub scopes: Vec<String>,
    /// The audiences.
    pub audiences: Vec<String>,
    /// The authorization details, checked.
    pub authorization_details: AuthorizationDetails,
}

/// What a poll of the token endpoint finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePoll {
    /// The request is another client's: answered as an unknown one.
    OtherClient,
    /// Its tokens were given already.
    Redeemed,
    /// It has expired.
    Expired,
    /// The device polled before its interval; the interval grew.
    SlowDown,
    /// Nobody has answered.
    Pending,
    /// The person denied.
    Denied,
    /// The person approved: the tokens may be given.
    Approved,
}

impl DevicePoll {
    /// The error the token endpoint answers with, or `None` for an
    /// approved request, whose tokens are given.
    #[must_use]
    pub const fn refusal(self) -> Option<TokenError> {
        match self {
            Self::OtherClient => Some(unknown_device_code()),
            Self::Redeemed => Some(TokenError::invalid_grant(
                "the device code's tokens were given already",
            )),
            Self::Expired => Some(TokenError::refused(
                "expired_token",
                "the device code has expired",
            )),
            Self::SlowDown => Some(TokenError::refused(
                "slow_down",
                "the device polls too fast: wait the interval, now 5 seconds longer",
            )),
            Self::Pending => Some(TokenError::refused(
                "authorization_pending",
                "the person has not answered yet",
            )),
            Self::Denied => Some(TokenError::refused(
                "access_denied",
                "the person denied the request",
            )),
            Self::Approved => None,
        }
    }
}

/// The answer to a poll with a device code that is unknown, of another
/// client or of another tenant: all alike.
#[must_use]
pub const fn unknown_device_code() -> TokenError {
    TokenError::invalid_grant("the device code is not known")
}

/// A device authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorization {
    state: DeviceAuthorizationSnapshot,
}

impl DeviceAuthorization {
    /// A request the endpoint accepted, pending, with `user_code`, and its
    /// device code, given to the device once. It lives
    /// [`DEVICE_AUTHORIZATION_LIFETIME`], and the device waits
    /// [`DEVICE_POLLING_INTERVAL`] between polls.
    #[must_use]
    pub fn receive(
        new: NewDeviceAuthorization,
        user_code: &UserCode,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, DeviceCode) {
        let value = random_token(random);
        let request = Self {
            state: DeviceAuthorizationSnapshot {
                id: DeviceAuthorizationId::generate(),
                device_code_hash: DeviceCodeHash(digest.sha256(value.as_bytes())),
                user_code_hash: user_code.hash(digest),
                client_id: new.client_id,
                scopes: new.scopes,
                audiences: new.audiences,
                authorization_details: new.authorization_details,
                status: DeviceAuthorizationStatus::Pending,
                interval: DEVICE_POLLING_INTERVAL,
                last_polled_at: None,
                received_at: now,
                expires_at: now + DEVICE_AUTHORIZATION_LIFETIME,
                user_id: None,
                answered_at: None,
                sign_in: None,
                grant_id: None,
                redeemed_at: None,
            },
        };
        (request, DeviceCode(Secret::from(value)))
    }

    /// Rebuilds a request read from storage.
    #[must_use]
    pub const fn from_snapshot(state: DeviceAuthorizationSnapshot) -> Self {
        Self { state }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &DeviceAuthorizationSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> DeviceAuthorizationId {
        self.state.id
    }

    /// Where it is.
    #[must_use]
    pub const fn status(&self) -> DeviceAuthorizationStatus {
        self.state.status
    }

    /// Whether it has expired at `now`.
    #[must_use]
    pub fn has_expired(&self, now: Timestamp) -> bool {
        now >= self.state.expires_at
    }

    /// Whether its user code still names it at `now`: pending and not
    /// expired.
    #[must_use]
    pub fn is_waiting(&self, now: Timestamp) -> bool {
        self.state.status == DeviceAuthorizationStatus::Pending && !self.has_expired(now)
    }

    /// How many whole seconds it lives from `now`: its `expires_in`.
    #[must_use]
    pub fn expires_in(&self, now: Timestamp) -> i64 {
        (self.state.expires_at - now).whole_seconds().max(0)
    }

    /// The event of its arrival: never a code.
    #[must_use]
    pub const fn requested_event(&self) -> OauthEvent {
        OauthEvent::DeviceAuthorizationRequested {
            request_id: self.state.id,
            client_id: self.state.client_id,
            expires_at: self.state.expires_at,
        }
    }

    /// `person` approves it, with their sign-in, while it waits. Answers
    /// the event. Its user code names nothing afterwards.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown` for a request that is not waiting.
    /// Nothing changes.
    pub fn approve(
        &mut self,
        person: &SignedInPerson,
        now: Timestamp,
    ) -> Result<OauthEvent, DomainError> {
        if !self.is_waiting(now) {
            return Err(user_code_unknown());
        }
        self.state.status = DeviceAuthorizationStatus::Approved;
        self.state.user_id = Some(person.user_id);
        self.state.answered_at = Some(now);
        self.state.sign_in = Some(ApprovingSignIn {
            session_id: person.session_id,
            signed_in_at: person.signed_in_at,
            methods: person.methods.clone(),
            acr: person.acr.clone(),
        });
        Ok(OauthEvent::DeviceAuthorizationApproved {
            request_id: self.state.id,
            client_id: self.state.client_id,
            user_id: person.user_id,
            authorization_details_types: self.state.authorization_details.types(),
        })
    }

    /// `user` denies it while it waits. Answers the event. Its user code
    /// names nothing afterwards.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown`, as for [`Self::approve`].
    pub fn deny(&mut self, user: UserId, now: Timestamp) -> Result<OauthEvent, DomainError> {
        if !self.is_waiting(now) {
            return Err(user_code_unknown());
        }
        self.state.status = DeviceAuthorizationStatus::Denied;
        self.state.user_id = Some(user);
        self.state.answered_at = Some(now);
        Ok(OauthEvent::DeviceAuthorizationDenied {
            request_id: self.state.id,
            client_id: self.state.client_id,
            user_id: user,
        })
    }

    /// `client` polls for it at `now`. A request of another client is left
    /// as it is; otherwise the poll is recorded, and a poll of a pending
    /// request before the interval makes the interval 5 seconds longer, up
    /// to 60 (section 3.5). An answered request is answered however soon.
    pub fn poll(&mut self, client: ClientId, now: Timestamp) -> DevicePoll {
        if self.state.client_id != client {
            return DevicePoll::OtherClient;
        }
        if self.state.status == DeviceAuthorizationStatus::Redeemed {
            return DevicePoll::Redeemed;
        }
        if self.has_expired(now) {
            return DevicePoll::Expired;
        }
        let too_soon = self.state.status == DeviceAuthorizationStatus::Pending
            && self
                .state
                .last_polled_at
                .is_some_and(|last| now < last + self.state.interval);
        self.state.last_polled_at = Some(now);
        if too_soon {
            self.state.interval = (self.state.interval + SLOW_DOWN_STEP).min(LONGEST_INTERVAL);
            return DevicePoll::SlowDown;
        }
        match self.state.status {
            DeviceAuthorizationStatus::Pending => DevicePoll::Pending,
            DeviceAuthorizationStatus::Denied => DevicePoll::Denied,
            DeviceAuthorizationStatus::Approved => DevicePoll::Approved,
            DeviceAuthorizationStatus::Redeemed => DevicePoll::Redeemed,
        }
    }

    /// The person who approved it, while its tokens wait.
    #[must_use]
    pub fn approver(&self) -> Option<UserId> {
        (self.state.status == DeviceAuthorizationStatus::Approved)
            .then_some(self.state.user_id)
            .flatten()
    }

    /// Gives its tokens: the grant they are given under, made now, and the
    /// request marked as redeemed, so that it is never redeemed again.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown` for a request that is not approved.
    pub fn redeem(&mut self, now: Timestamp) -> Result<Grant, DomainError> {
        let (DeviceAuthorizationStatus::Approved, Some(user), Some(sign_in)) = (
            self.state.status,
            self.state.user_id,
            self.state.sign_in.as_ref(),
        ) else {
            return Err(user_code_unknown());
        };
        let grant = Grant {
            id: GrantId::generate(),
            client_id: self.state.client_id,
            user_id: user,
            session_id: sign_in.session_id,
            scopes: self.state.scopes.clone(),
            audiences: self.state.audiences.clone(),
            organization: None,
            claims: GrantClaims::default(),
            authorization_details: self.state.authorization_details.clone(),
            status: GrantStatus::Active,
            created_at: now,
            revoked_at: None,
            revocation_reason: None,
        };
        self.state.status = DeviceAuthorizationStatus::Redeemed;
        self.state.grant_id = Some(grant.id);
        self.state.redeemed_at = Some(now);
        Ok(grant)
    }

    /// What its tokens are issued from, as a code's are: the person, the
    /// approving sign-in, the scopes and audiences, under `grant`. It has no
    /// redirect address, challenge, key or `nonce`.
    ///
    /// # Errors
    ///
    /// `oauth.user_code_unknown` for a request nobody approved.
    pub fn as_code(&self, grant: GrantId) -> Result<AuthorizationCode, DomainError> {
        let (Some(user), Some(sign_in)) = (self.state.user_id, self.state.sign_in.as_ref()) else {
            return Err(user_code_unknown());
        };
        Ok(AuthorizationCode {
            hash: CodeHash::from_stored(*self.state.device_code_hash.as_bytes()),
            grant_id: grant,
            client_id: self.state.client_id,
            redirect_uri: String::new(),
            scopes: self.state.scopes.clone(),
            audiences: self.state.audiences.clone(),
            code_challenge: None,
            dpop_key: None,
            nonce: None,
            session_id: sign_in.session_id,
            user_id: user,
            signed_in_at: sign_in.signed_in_at,
            methods: sign_in.methods.clone(),
            acr: sign_in.acr.clone(),
            issued_at: self.state.received_at,
            expires_at: self.state.expires_at,
            redeemed_at: Some(self.state.redeemed_at.unwrap_or(self.state.received_at)),
        })
    }
}

/// A request to the device authorization endpoint, read but not yet
/// checked against any client.
#[derive(Debug)]
pub struct DeviceAuthorizationForm {
    /// How the client says who it is.
    pub client: PresentedClient,
    /// The parameters of the request, without those that prove who the
    /// client is.
    pub parameters: AuthorizationParameters,
}

impl DeviceAuthorizationForm {
    /// Reads a request from its form and the credentials of its
    /// `Authorization: Basic` header, as a backchannel authentication
    /// request is read.
    ///
    /// # Errors
    ///
    /// `invalid_request` for a parameter given twice, `resource` excepted,
    /// or a client that proves who it is in more than one way, and
    /// `invalid_client` for one that does not say who it is.
    pub fn parse(
        basic: Option<BasicCredentials>,
        pairs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, TokenError> {
        let BackchannelForm { client, parameters } = BackchannelForm::parse(basic, pairs)?;
        Ok(Self { client, parameters })
    }
}

#[cfg(test)]
mod tests;
