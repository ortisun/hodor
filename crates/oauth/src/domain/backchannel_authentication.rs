//! Client-initiated backchannel authentication: a client with no browser
//! asks for a person's sign-in, the person answers on a device of theirs,
//! and the client polls the token endpoint for the tokens. A request and
//! the states it goes through, the parameters of the endpoint, its signed
//! requests and the `login_hint_token` it may name the person with.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Client-initiated
//! backchannel authentication", and Decision 0095.

use crate::domain::authorization::{
    AuthorizationCode, AuthorizationParameters, CodeHash, Given, Grant, GrantId, GrantStatus,
    SignedInPerson, TOKEN_LENGTH, is_base64url, random_token,
};
use crate::domain::claims_parameter::GrantClaims;
use crate::domain::client::{Client, ClientId};
use crate::domain::event::OauthEvent;
use crate::domain::key::ClientKey;
use crate::domain::request_object::{moment, parameters_of};
use crate::domain::token::{
    BasicCredentials, CLOCK_ALLOWANCE, KeyChoice, PresentedClient, TokenError, client_key_for,
    decode_json, presented_client,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{
    Digest, DomainError, RandomSource, Secret, SignatureAlgorithm, SignatureVerifier, Timestamp,
    UserId,
};
use hodor_session::api::SessionId;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a backchannel authentication request. Never the
    /// `auth_req_id` the client holds.
    BackchannelRequestId
);

/// The most characters of a `binding_message`.
pub const MAX_BINDING_MESSAGE_LENGTH: usize = 64;
/// The most characters of a `login_hint`.
pub const MAX_LOGIN_HINT_LENGTH: usize = 255;
/// The most characters of `acr_values`.
pub const MAX_ACR_VALUES_LENGTH: usize = 255;
/// The most bytes of a signed request or a `login_hint_token`.
pub const MAX_SIGNED_REQUEST_BYTES: usize = 16 * 1024;
/// The most characters of a signed request's `jti`.
pub const MAX_SIGNED_REQUEST_ID_LENGTH: usize = 200;
/// What a signed request's `jti` is remembered under, among the client's
/// assertions, so that it is never taken for an assertion's.
pub const SIGNED_REQUEST_MARK_PREFIX: &str = "backchannel:";
/// How much longer a client waits after each `slow_down`.
pub const SLOW_DOWN_STEP: Duration = Duration::seconds(5);
/// The longest interval between two polls.
pub const LONGEST_INTERVAL: Duration = Duration::seconds(60);
/// The longest a request lives, whatever the tenant says.
pub const LONGEST_REQUEST_LIFETIME: Duration = Duration::seconds(600);

/// The parameters that prove who the client is, not parameters of the
/// request.
const AUTHENTICATION_PARAMETERS: [&str; 3] =
    ["client_secret", "client_assertion", "client_assertion_type"];

/// The SHA-256 of an `auth_req_id`: what is stored.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthRequestHash([u8; 32]);

impl fmt::Debug for AuthRequestHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthRequestHash(…)")
    }
}

impl AuthRequestHash {
    /// The hash of an `auth_req_id` as presented, or `None` when the value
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

/// Where a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackchannelStatus {
    /// Waiting for the person.
    Pending,
    /// The person approved; the tokens wait for the client.
    Approved,
    /// The person denied.
    Denied,
    /// The tokens were given.
    Redeemed,
}

impl BackchannelStatus {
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
        [Self::Pending, Self::Approved, Self::Denied, Self::Redeemed]
            .into_iter()
            .find(|status| status.as_str() == value)
    }
}

/// The sign-in that approved a request: what its tokens say of how the
/// person proved who they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovingSignIn {
    /// The session the person approved in.
    pub session_id: SessionId,
    /// When they last proved something that counts.
    pub signed_in_at: Timestamp,
    /// The methods that count, the `amr` of the tokens.
    pub methods: Vec<String>,
    /// The tenant's level these methods reach, the `acr` of the tokens.
    pub acr: Option<String>,
}

/// Everything stored about a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelRequestSnapshot {
    /// Its identifier, by which the person's answer names it.
    pub id: BackchannelRequestId,
    /// The SHA-256 of its `auth_req_id`.
    pub hash: AuthRequestHash,
    /// The client that asked.
    pub client_id: ClientId,
    /// The person the hint named.
    pub user_id: UserId,
    /// The scopes the tokens will carry.
    pub scopes: Vec<String>,
    /// The audiences the access token will be for.
    pub audiences: Vec<String>,
    /// The levels the approving sign-in must reach, as given.
    pub acr_values: Option<String>,
    /// The message shown to the person with the request.
    pub binding_message: Option<String>,
    /// Where it is.
    pub status: BackchannelStatus,
    /// How long the client waits between two polls.
    pub interval: Duration,
    /// When the client last polled.
    pub last_polled_at: Option<Timestamp>,
    /// When it was received.
    pub received_at: Timestamp,
    /// When it stops being answerable and pollable.
    pub expires_at: Timestamp,
    /// When the person approved or denied it.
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
pub struct NewBackchannelRequest {
    /// The client that asked.
    pub client_id: ClientId,
    /// The person the hint named.
    pub user_id: UserId,
    /// The scopes.
    pub scopes: Vec<String>,
    /// The audiences.
    pub audiences: Vec<String>,
    /// The levels asked for.
    pub acr_values: Option<String>,
    /// The binding message.
    pub binding_message: Option<String>,
    /// How long it lives: the tenant's life, or less when the client asked.
    pub lifetime: Duration,
    /// The tenant's interval between two polls.
    pub interval: Duration,
}

/// The `auth_req_id` of a request, given to the client once. Only its
/// hash is kept.
pub struct AuthRequestId(Secret<String>);

impl fmt::Debug for AuthRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthRequestId(…)")
    }
}

impl AuthRequestId {
    /// The identifier, to answer the client with.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

/// What a poll of the token endpoint finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollAnswer {
    /// The request is another client's: answered as an unknown one.
    OtherClient,
    /// Its tokens were given already.
    Redeemed,
    /// It has expired.
    Expired,
    /// The client polled before its interval; the interval grew.
    SlowDown,
    /// The person has not answered.
    Pending,
    /// The person denied.
    Denied,
    /// The person approved: the tokens may be given.
    Approved,
}

impl PollAnswer {
    /// The error the token endpoint answers with, or `None` for an
    /// approved request, whose tokens are given.
    #[must_use]
    pub const fn refusal(self) -> Option<TokenError> {
        match self {
            Self::OtherClient => Some(unknown_request()),
            Self::Redeemed => Some(TokenError::invalid_grant(
                "the request's tokens were given already",
            )),
            Self::Expired => Some(TokenError::refused(
                "expired_token",
                "the backchannel authentication request has expired",
            )),
            Self::SlowDown => Some(TokenError::refused(
                "slow_down",
                "the client polls too fast: wait the interval, now 5 seconds longer",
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

/// The answer to a poll for a request that is unknown, of another client
/// or of another tenant: all alike.
#[must_use]
pub const fn unknown_request() -> TokenError {
    TokenError::invalid_grant("the backchannel authentication request is not known")
}

/// The refusal of an answer to a request that is not waiting for it.
#[must_use]
pub fn not_waiting() -> DomainError {
    DomainError::conflict(
        "oauth.backchannel_request_not_waiting",
        "the backchannel authentication request is not waiting for this person's answer",
    )
}

/// A backchannel authentication request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackchannelRequest {
    state: BackchannelRequestSnapshot,
}

impl BackchannelRequest {
    /// A request the endpoint accepted, pending, and its `auth_req_id`,
    /// given to the client once. The life is kept within 600 seconds and
    /// the interval within 60.
    #[must_use]
    pub fn receive(
        new: NewBackchannelRequest,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, AuthRequestId) {
        let value = random_token(random);
        let hash = AuthRequestHash(digest.sha256(value.as_bytes()));
        let lifetime = new
            .lifetime
            .clamp(Duration::seconds(1), LONGEST_REQUEST_LIFETIME);
        let interval = new.interval.clamp(SLOW_DOWN_STEP, LONGEST_INTERVAL);
        let request = Self {
            state: BackchannelRequestSnapshot {
                id: BackchannelRequestId::generate(),
                hash,
                client_id: new.client_id,
                user_id: new.user_id,
                scopes: new.scopes,
                audiences: new.audiences,
                acr_values: new.acr_values,
                binding_message: new.binding_message,
                status: BackchannelStatus::Pending,
                interval,
                last_polled_at: None,
                received_at: now,
                expires_at: now + lifetime,
                answered_at: None,
                sign_in: None,
                grant_id: None,
                redeemed_at: None,
            },
        };
        (request, AuthRequestId(Secret::from(value)))
    }

    /// Rebuilds a request read from storage.
    #[must_use]
    pub const fn from_snapshot(state: BackchannelRequestSnapshot) -> Self {
        Self { state }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &BackchannelRequestSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> BackchannelRequestId {
        self.state.id
    }

    /// Where it is.
    #[must_use]
    pub const fn status(&self) -> BackchannelStatus {
        self.state.status
    }

    /// Whether it has expired at `now`.
    #[must_use]
    pub fn has_expired(&self, now: Timestamp) -> bool {
        now >= self.state.expires_at
    }

    /// How many whole seconds it lives from `now`: its `expires_in`.
    #[must_use]
    pub fn expires_in(&self, now: Timestamp) -> i64 {
        (self.state.expires_at - now).whole_seconds().max(0)
    }

    /// The event of its arrival: never the hint, the binding message or
    /// the `auth_req_id`.
    #[must_use]
    pub const fn requested_event(&self) -> OauthEvent {
        OauthEvent::BackchannelAuthenticationRequested {
            request_id: self.state.id,
            client_id: self.state.client_id,
            user_id: self.state.user_id,
            expires_at: self.state.expires_at,
        }
    }

    fn answerable_by(&self, user: UserId, now: Timestamp) -> Result<(), DomainError> {
        if self.state.status != BackchannelStatus::Pending
            || self.state.user_id != user
            || self.has_expired(now)
        {
            return Err(not_waiting());
        }
        Ok(())
    }

    /// The person it names approves it, with the sign-in `person`, while
    /// it is pending and has not expired. Answers the event.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_request_not_waiting` for a request that is not
    /// pending, has expired, or names someone else; nothing changes.
    pub fn approve(
        &mut self,
        person: &SignedInPerson,
        now: Timestamp,
    ) -> Result<OauthEvent, DomainError> {
        self.answerable_by(person.user_id, now)?;
        self.state.status = BackchannelStatus::Approved;
        self.state.answered_at = Some(now);
        self.state.sign_in = Some(ApprovingSignIn {
            session_id: person.session_id,
            signed_in_at: person.signed_in_at,
            methods: person.methods.clone(),
            acr: person.acr.clone(),
        });
        Ok(OauthEvent::BackchannelAuthenticationApproved {
            request_id: self.state.id,
            client_id: self.state.client_id,
            user_id: self.state.user_id,
        })
    }

    /// The person it names denies it, while it is pending and has not
    /// expired. Answers the event.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_request_not_waiting`, as for
    /// [`Self::approve`].
    pub fn deny(&mut self, user: UserId, now: Timestamp) -> Result<OauthEvent, DomainError> {
        self.answerable_by(user, now)?;
        self.state.status = BackchannelStatus::Denied;
        self.state.answered_at = Some(now);
        Ok(OauthEvent::BackchannelAuthenticationDenied {
            request_id: self.state.id,
            client_id: self.state.client_id,
            user_id: self.state.user_id,
        })
    }

    /// `client` polls for it at `now`. A request of another client is left
    /// as it is; otherwise the poll is recorded, and a poll before the
    /// interval makes the interval 5 seconds longer, up to 60.
    pub fn poll(&mut self, client: ClientId, now: Timestamp) -> PollAnswer {
        if self.state.client_id != client {
            return PollAnswer::OtherClient;
        }
        if self.state.status == BackchannelStatus::Redeemed {
            return PollAnswer::Redeemed;
        }
        if self.has_expired(now) {
            return PollAnswer::Expired;
        }
        let too_soon = self
            .state
            .last_polled_at
            .is_some_and(|last| now < last + self.state.interval);
        self.state.last_polled_at = Some(now);
        if too_soon {
            self.state.interval = (self.state.interval + SLOW_DOWN_STEP).min(LONGEST_INTERVAL);
            return PollAnswer::SlowDown;
        }
        match self.state.status {
            BackchannelStatus::Pending => PollAnswer::Pending,
            BackchannelStatus::Denied => PollAnswer::Denied,
            BackchannelStatus::Approved => PollAnswer::Approved,
            BackchannelStatus::Redeemed => PollAnswer::Redeemed,
        }
    }

    /// Gives its tokens: the grant they are given under, made now, and the
    /// request marked as redeemed, so that it is never redeemed again.
    ///
    /// # Errors
    ///
    /// `oauth.backchannel_request_not_waiting` for a request that is not
    /// approved.
    pub fn redeem(&mut self, now: Timestamp) -> Result<Grant, DomainError> {
        let (BackchannelStatus::Approved, Some(sign_in)) =
            (self.state.status, self.state.sign_in.as_ref())
        else {
            return Err(not_waiting());
        };
        let grant = Grant {
            id: GrantId::generate(),
            client_id: self.state.client_id,
            user_id: self.state.user_id,
            session_id: sign_in.session_id,
            scopes: self.state.scopes.clone(),
            audiences: self.state.audiences.clone(),
            organization: None,
            claims: GrantClaims::default(),
            status: GrantStatus::Active,
            created_at: now,
            revoked_at: None,
            revocation_reason: None,
        };
        self.state.status = BackchannelStatus::Redeemed;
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
    /// `oauth.backchannel_request_not_waiting` for a request that was not
    /// approved.
    pub fn as_code(&self, grant: GrantId) -> Result<AuthorizationCode, DomainError> {
        let sign_in = self.state.sign_in.as_ref().ok_or_else(not_waiting)?;
        let redeemed_at = self.state.redeemed_at.unwrap_or(self.state.received_at);
        Ok(AuthorizationCode {
            hash: CodeHash::from_stored(*self.state.hash.as_bytes()),
            grant_id: grant,
            client_id: self.state.client_id,
            redirect_uri: String::new(),
            scopes: self.state.scopes.clone(),
            audiences: self.state.audiences.clone(),
            code_challenge: None,
            dpop_key: None,
            nonce: None,
            session_id: sign_in.session_id,
            user_id: self.state.user_id,
            signed_in_at: sign_in.signed_in_at,
            methods: sign_in.methods.clone(),
            acr: sign_in.acr.clone(),
            issued_at: self.state.received_at,
            expires_at: self.state.expires_at,
            redeemed_at: Some(redeemed_at),
        })
    }
}

/// A request to the backchannel authentication endpoint, read but not
/// yet checked against any client.
#[derive(Debug)]
pub struct BackchannelForm {
    /// How the client says who it is.
    pub client: PresentedClient,
    /// The parameters of the request, without those that prove who the
    /// client is.
    pub parameters: AuthorizationParameters,
}

impl BackchannelForm {
    /// Reads a request from its form and the credentials of its
    /// `Authorization: Basic` header.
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
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let mut seen = BTreeSet::new();
        for (name, _) in &pairs {
            if name != "resource" && !seen.insert(name.as_str()) {
                return Err(TokenError::invalid_request("a parameter is given twice"));
            }
        }
        let text = |name: &str| {
            pairs
                .iter()
                .find(|(given, _)| given == name)
                .map(|(_, value)| value.clone())
        };
        let client = presented_client(basic, &text)?;
        let parameters = AuthorizationParameters::from_pairs(
            pairs
                .into_iter()
                .filter(|(name, _)| !AUTHENTICATION_PARAMETERS.contains(&name.as_str())),
        );
        Ok(Self { client, parameters })
    }
}

/// How the request names the person.
#[derive(Clone, PartialEq, Eq)]
pub enum Hint {
    /// An identifier as the sign-in form reads it.
    Login(String),
    /// An ID token this tenant issued to this client.
    IdToken(String),
    /// A token signed by an issuer the tenant trusts.
    Token(String),
}

impl fmt::Debug for Hint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A hint names a person: it is never written to a log.
        f.write_str(match self {
            Self::Login(_) => "Hint::Login(…)",
            Self::IdToken(_) => "Hint::IdToken(…)",
            Self::Token(_) => "Hint::Token(…)",
        })
    }
}

/// What a request asks, once read; the scopes and resources are checked
/// against the tenant's resource servers apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBackchannelRequest {
    /// The one hint.
    pub hint: Hint,
    /// The levels asked for.
    pub acr_values: Option<String>,
    /// The binding message.
    pub binding_message: Option<String>,
    /// How many seconds the client asked the request to live.
    pub requested_expiry: Option<u32>,
}

fn invalid_request(reason: &'static str) -> TokenError {
    TokenError::invalid_request(reason)
}

/// Reads the parameters of a request of `client`, but its scopes and
/// resources, in the order the specification checks them: `client_id`,
/// `user_code`, `request_uri`; exactly one hint; then `binding_message`,
/// `acr_values` and `requested_expiry`. Nothing of the person is looked up
/// here.
///
/// # Errors
///
/// `invalid_request` for a parameter that breaks its rule, and
/// `invalid_binding_message` for a binding message that cannot be shown.
pub fn read_backchannel_request(
    parameters: &AuthorizationParameters,
    client: &Client,
) -> Result<ReadBackchannelRequest, TokenError> {
    if parameters
        .once("client_id")
        .is_some_and(|named| named != client.id().to_string())
    {
        return Err(invalid_request("client_id names another client"));
    }
    if !matches!(parameters.given("user_code"), Given::Absent) {
        return Err(invalid_request("no user code is offered"));
    }
    if !matches!(parameters.given("request_uri"), Given::Absent) {
        return Err(invalid_request(
            "a backchannel authentication request is never read from an address",
        ));
    }
    let hints = [
        ("login_hint", parameters.once("login_hint")),
        ("id_token_hint", parameters.once("id_token_hint")),
        ("login_hint_token", parameters.once("login_hint_token")),
    ];
    let mut named = hints
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, value)));
    let hint = match (named.next(), named.next()) {
        (Some(("login_hint", value)), None) => {
            if value.chars().count() > MAX_LOGIN_HINT_LENGTH {
                return Err(invalid_request("login_hint is longer than 255 characters"));
            }
            Hint::Login(value.to_owned())
        }
        (Some(("id_token_hint", value)), None) => Hint::IdToken(value.to_owned()),
        (Some((_, value)), None) => Hint::Token(value.to_owned()),
        (None, _) => return Err(invalid_request("the request names no hint of the person")),
        (Some(_), Some(_)) => {
            return Err(invalid_request(
                "the request names the person by more than one hint",
            ));
        }
    };
    let binding_message = match parameters.once("binding_message") {
        None => None,
        Some(message)
            if message.chars().count() <= MAX_BINDING_MESSAGE_LENGTH
                && !message.chars().any(char::is_control) =>
        {
            Some(message.to_owned())
        }
        Some(_) => {
            return Err(TokenError::refused(
                "invalid_binding_message",
                "the binding message is 1 to 64 characters, none a control character",
            ));
        }
    };
    let acr_values = match parameters.once("acr_values") {
        None => None,
        Some(values)
            if values.len() <= MAX_ACR_VALUES_LENGTH
                && values.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
        {
            Some(values.to_owned())
        }
        Some(_) => {
            return Err(invalid_request(
                "acr_values is at most 255 printable characters",
            ));
        }
    };
    let requested_expiry = match parameters.once("requested_expiry") {
        None => None,
        Some(seconds) => match seconds.parse::<u32>() {
            Ok(seconds) if seconds >= 1 => Some(seconds),
            _ => {
                return Err(invalid_request(
                    "requested_expiry is a whole number of seconds from 1",
                ));
            }
        },
    };
    Ok(ReadBackchannelRequest {
        hint,
        acr_values,
        binding_message,
        requested_expiry,
    })
}

/// The life of a request: what the client asked for, within the tenant's
/// life, which is also the life of a request that asks for none.
#[must_use]
pub fn request_lifetime(requested_expiry: Option<u32>, tenant_lifetime: Duration) -> Duration {
    match requested_expiry {
        Some(seconds) => Duration::seconds(i64::from(seconds)).min(tenant_lifetime),
        None => tenant_lifetime,
    }
}

/// What a signed request is checked against.
#[derive(Clone, Copy)]
pub struct SignedRequestCheck<'a> {
    /// The tenant's issuer, which `aud` must hold.
    pub issuer: &'a str,
    /// The time now.
    pub now: Timestamp,
    /// The client's keys.
    pub keys: &'a [ClientKey],
    /// Checks the signature.
    pub verifier: &'a dyn SignatureVerifier,
}

impl fmt::Debug for SignedRequestCheck<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequestCheck")
            .field("issuer", &self.issuer)
            .field("now", &self.now)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// A signed request whose signature and claims passed.
#[derive(Debug, Clone)]
pub struct CheckedSignedRequest {
    /// The parameters its claims give.
    pub parameters: AuthorizationParameters,
    /// Its `jti`, to be remembered.
    pub id: String,
    /// When it expires, until when its `jti` is remembered.
    pub expires_at: Timestamp,
}

const fn key_refusal(choice: KeyChoice) -> &'static str {
    match choice {
        KeyChoice::KidNotText => "the signed request's kid is not text",
        KeyChoice::NoneFits => "no key of the client fits the signed request",
        KeyChoice::Ambiguous => {
            "the signed request does not say which of the client's keys signed it"
        }
    }
}

fn required_moment(claims: &Map<String, Value>, name: &str) -> Result<Timestamp, &'static str> {
    match moment(claims, name) {
        Ok(Some(moment)) => Ok(moment),
        Ok(None) => Err("the signed request lacks exp, iat or nbf"),
        Err(_) => Err("the signed request has a malformed time"),
    }
}

/// Checks a signed request of `client` as section 7.1.1 of the
/// specification writes it: its algorithm, `ES256`, `RS256` or `PS256`, the
/// client's own when it chose one and one its security profile accepts;
/// its signature, by one of the client's keys; `iss` the client, `aud`
/// holding the issuer, `exp`, `iat`, `nbf` and `jti`. Nothing it says is
/// read before its signature passed.
///
/// # Errors
///
/// The reason, answered as `invalid_request`.
pub fn check_signed_request(
    object: &str,
    client: &Client,
    check: SignedRequestCheck<'_>,
) -> Result<CheckedSignedRequest, &'static str> {
    if object.len() > MAX_SIGNED_REQUEST_BYTES {
        return Err("the signed request is larger than 16 kibibytes");
    }
    let parts: Vec<&str> = object.split('.').collect();
    let [header_part, claims_part, signature_part] = parts.as_slice() else {
        return Err("the signed request is not three parts");
    };
    let header = decode_json(header_part).ok_or("the signed request's header is malformed")?;
    let named = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or("the signed request names no algorithm")?;
    let algorithm = match named {
        "ES256" => SignatureAlgorithm::Es256,
        "RS256" => SignatureAlgorithm::Rs256,
        "PS256" => SignatureAlgorithm::Ps256,
        _ => return Err("the signed request is not signed with ES256, RS256 or PS256"),
    };
    if client
        .snapshot()
        .settings
        .backchannel_signing_algorithm
        .is_some_and(|chosen| chosen.signature() != algorithm)
    {
        return Err("the signed request is not signed with the client's algorithm");
    }
    if client
        .security_profile()
        .is_some_and(|profile| !profile.accepts_client_signature(algorithm))
    {
        return Err("the signed request is signed with an algorithm the client's profile refuses");
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature_part)
        .map_err(|_| "the signed request's signature is malformed")?;
    let key = client_key_for(check.keys, &header, algorithm).map_err(key_refusal)?;
    let signed = format!("{header_part}.{claims_part}");
    if !check
        .verifier
        .verify(algorithm, &key, signed.as_bytes(), &signature)
    {
        return Err("the signed request's signature does not verify");
    }
    // Only now is anything the request says read.
    let claims = decode_json(claims_part).ok_or("the signed request's claims are malformed")?;
    let id = client.id().to_string();
    if claims.get("iss").and_then(Value::as_str) != Some(id.as_str()) {
        return Err("the signed request is not from this client");
    }
    let for_us = match claims.get("aud") {
        Some(Value::String(one)) => one == check.issuer,
        Some(Value::Array(many)) => many
            .iter()
            .any(|given| given.as_str() == Some(check.issuer)),
        _ => false,
    };
    if !for_us {
        return Err("the signed request is not for this server");
    }
    let expires_at = required_moment(&claims, "exp")?;
    let issued_at = required_moment(&claims, "iat")?;
    let not_before = required_moment(&claims, "nbf")?;
    if expires_at + CLOCK_ALLOWANCE <= check.now {
        return Err("the signed request has expired");
    }
    if issued_at > check.now + CLOCK_ALLOWANCE || not_before > check.now + CLOCK_ALLOWANCE {
        return Err("the signed request is not valid yet");
    }
    let request_id = match claims.get("jti") {
        Some(Value::String(jti))
            if !jti.is_empty() && jti.chars().count() <= MAX_SIGNED_REQUEST_ID_LENGTH =>
        {
            jti.clone()
        }
        _ => return Err("the signed request's jti is missing, or not 1 to 200 characters"),
    };
    if claims
        .get("client_id")
        .is_some_and(|named| named.as_str() != Some(id.as_str()))
    {
        return Err("the signed request names another client");
    }
    let pairs = parameters_of(&claims, client).map_err(|refusal| refusal.description())?;
    Ok(CheckedSignedRequest {
        parameters: AuthorizationParameters::from_pairs(pairs),
        id: request_id,
        expires_at,
    })
}

/// The `iss` of a `login_hint_token`, read before anything is checked,
/// only to know whose keys to check it with; `None` for a token that
/// cannot be read.
#[must_use]
pub fn hint_token_issuer(token: &str) -> Option<String> {
    if token.len() > MAX_SIGNED_REQUEST_BYTES {
        return None;
    }
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let claims = decode_json(parts.next()?)?;
    claims.get("iss").and_then(Value::as_str).map(str::to_owned)
}

/// Why a `login_hint_token` is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HintTokenRefusal {
    /// Its `exp` has passed: `expired_login_hint_token`.
    Expired,
    /// Anything else: `invalid_request`.
    Invalid(&'static str),
}

impl HintTokenRefusal {
    /// The error the endpoint answers with.
    #[must_use]
    pub const fn error(self) -> TokenError {
        match self {
            Self::Expired => TokenError::refused(
                "expired_login_hint_token",
                "the login_hint_token has expired",
            ),
            Self::Invalid(reason) => TokenError::invalid_request(reason),
        }
    }
}

/// The identifier a `login_hint_token` names the person by, once its
/// claims, already checked for their signature by
/// `software_statement::signed_claims`, are checked: `aud` holding the
/// issuer, `exp` not passed, `nbf` and `iat` not in the future, and
/// `sub_id` in the `email` format of RFC 9493.
///
/// # Errors
///
/// [`HintTokenRefusal::Expired`] for a token whose `exp` has passed,
/// [`HintTokenRefusal::Invalid`] for any other rule broken.
pub fn hint_token_subject(
    claims: &Map<String, Value>,
    issuer: &str,
    now: Timestamp,
) -> Result<String, HintTokenRefusal> {
    let invalid = HintTokenRefusal::Invalid;
    let for_us = match claims.get("aud") {
        Some(Value::String(one)) => one == issuer,
        Some(Value::Array(many)) => many.iter().any(|given| given.as_str() == Some(issuer)),
        _ => false,
    };
    if !for_us {
        return Err(invalid("the login_hint_token is not for this server"));
    }
    let expires_at = match moment(claims, "exp") {
        Ok(Some(expires_at)) => expires_at,
        Ok(None) => return Err(invalid("the login_hint_token has no exp")),
        Err(_) => return Err(invalid("the login_hint_token has a malformed time")),
    };
    if expires_at + CLOCK_ALLOWANCE <= now {
        return Err(HintTokenRefusal::Expired);
    }
    for name in ["nbf", "iat"] {
        match moment(claims, name) {
            Ok(Some(moment)) if moment > now + CLOCK_ALLOWANCE => {
                return Err(invalid("the login_hint_token is not valid yet"));
            }
            Ok(_) => {}
            Err(_) => return Err(invalid("the login_hint_token has a malformed time")),
        }
    }
    let Some(Value::Object(subject)) = claims.get("sub_id") else {
        return Err(invalid("the login_hint_token names nobody in sub_id"));
    };
    match (
        subject.get("format").and_then(Value::as_str),
        subject.get("email").and_then(Value::as_str),
    ) {
        (Some("email"), Some(email))
            if !email.is_empty() && email.len() <= MAX_LOGIN_HINT_LENGTH =>
        {
            Ok(email.to_owned())
        }
        _ => Err(invalid(
            "the login_hint_token names the person in a format other than email",
        )),
    }
}

#[cfg(test)]
mod tests;
