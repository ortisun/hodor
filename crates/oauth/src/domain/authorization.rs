//! The authorization endpoint's rules: what makes a request acceptable,
//! whether the person must sign in, the pending request that waits for
//! them, the grant, and the authorization code with its redemption.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Authorization
//! endpoint".

use crate::domain::application::Application;
use crate::domain::authorization_details::{
    AUTHORIZATION_DETAILS, AuthorizationDetails, AuthorizationDetailsType,
    INVALID_AUTHORIZATION_DETAILS, read_parameter,
};
use crate::domain::claims_parameter::{ClaimsRequest, GrantClaims, read_claims};
use crate::domain::client::{Client, ClientId, GrantType};
use crate::domain::consent::ConsentWait;
use crate::domain::dpop::KeyThumbprint;
use crate::domain::event::OauthEvent;
use crate::domain::logout::IdTokenHint;
use crate::domain::openid::asks_for_openid;
use crate::domain::profile::{RequestShape, SecurityProfile};
use crate::domain::request_object::{
    RequestObjectCheck, RequestObjectRefusal, check_request_object, unchecked_claims,
};
use crate::domain::resource_server::{OPENID_SCOPES, ResourceServer};
use crate::domain::response::{ReadResponseType, ResponseMode, ResponseType, error_mode};
use crate::domain::text::is_scope;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{Digest, DomainError, OrganizationId, RandomSource, Secret, Timestamp, UserId};
use hodor_session::api::SessionId;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a pending authorization request. Kept in a cookie with
    /// the secret that binds the request to its browser.
    PendingAuthorizationId
);

hodor_kernel::define_id!(
    /// Identifies a grant: that a person let a client act for them.
    GrantId
);

/// How long an authorization code lives.
pub const CODE_LIFETIME: Duration = Duration::seconds(60);
/// How long a request waits for its person to sign in: the life of a
/// sign-in.
pub const PENDING_LIFETIME: Duration = Duration::minutes(10);
/// The most `resource` values one request may name.
pub const MAX_RESOURCES: usize = 10;
/// The longest `state` or `nonce` accepted.
pub(crate) const MAX_OPAQUE_LENGTH: usize = 1024;
/// The longest `login_hint`, `domain_hint`, `ui_locales` or `acr_values`
/// accepted.
const MAX_HINT_LENGTH: usize = 255;
/// The largest `max_age` accepted: a year, in seconds.
const MAX_AGE_SECONDS: u32 = 31_536_000;
/// The length of a code challenge made with S256: a SHA-256 digest in
/// base64url without padding.
const CHALLENGE_LENGTH: usize = 43;
/// The length of a code, and of a pending request's secret: 32 bytes in
/// base64url without padding.
pub(crate) const TOKEN_LENGTH: usize = 43;

/// The parameters of an authorization request, as they arrived, in order.
/// A parameter sent without a value is treated as if it were omitted, as
/// RFC 6749 requires.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationParameters {
    pairs: Vec<(String, String)>,
}

/// How a parameter was given.
pub(crate) enum Given<'a> {
    /// Not at all.
    Absent,
    /// Once, with this value.
    Once(&'a str),
    /// More than once.
    Repeated,
}

impl AuthorizationParameters {
    /// The parameters from name and value pairs, such as a decoded query.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            pairs: pairs
                .into_iter()
                .filter(|(_, value)| !value.is_empty())
                .collect(),
        }
    }

    pub(crate) fn given(&self, name: &str) -> Given<'_> {
        let mut found = self.pairs.iter().filter(|(key, _)| key == name);
        match (found.next(), found.next()) {
            (None, _) => Given::Absent,
            (Some((_, value)), None) => Given::Once(value),
            (Some(_), Some(_)) => Given::Repeated,
        }
    }

    pub(crate) fn all(&self, name: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub(crate) fn once(&self, name: &str) -> Option<&str> {
        match self.given(name) {
            Given::Once(value) => Some(value),
            Given::Absent | Given::Repeated => None,
        }
    }

    fn any_repeated(&self) -> bool {
        self.pairs.iter().enumerate().any(|(index, (name, _))| {
            name != "resource"
                && self.pairs[index + 1..]
                    .iter()
                    .any(|(later, _)| later == name)
        })
    }

    /// The client the request names: `client_id` given once, or, when it
    /// is not given, the `client_id` of the request object, read without
    /// checking anything, only to know whose keys check the object.
    fn named_client(&self) -> Option<String> {
        match self.given("client_id") {
            Given::Once(named) => Some(named.to_owned()),
            Given::Repeated => None,
            Given::Absent => match self.given("request") {
                Given::Once(object) => unchecked_claims(object)?
                    .get("client_id")?
                    .as_str()
                    .map(str::to_owned),
                Given::Absent | Given::Repeated => None,
            },
        }
    }

    /// The same parameters with the request object fetched from the
    /// address `request_uri` named given as `request` in its place, to be
    /// checked as one given by value.
    #[must_use]
    pub(crate) fn with_object(&self, object: String) -> Self {
        let mut pairs: Vec<(String, String)> = self
            .pairs
            .iter()
            .filter(|(name, _)| name != "request_uri")
            .cloned()
            .collect();
        pairs.push(("request".to_owned(), object));
        Self { pairs }
    }

    /// The same parameters with `object`, the request object an encrypted
    /// one held, as `request` in its place.
    #[must_use]
    pub(crate) fn with_opened_object(&self, object: String) -> Self {
        let mut pairs: Vec<(String, String)> = self
            .pairs
            .iter()
            .filter(|(name, _)| name != "request")
            .cloned()
            .collect();
        pairs.push(("request".to_owned(), object));
        Self { pairs }
    }

    /// The same parameters, naming `client` as `client_id`, whatever they
    /// named before: the client that proved who it is when it pushed them.
    #[must_use]
    pub(crate) fn naming(mut self, client: ClientId) -> Self {
        self.pairs.retain(|(name, _)| name != "client_id");
        self.pairs
            .push(("client_id".to_owned(), client.to_string()));
        self
    }

    /// The `client_id`, if the request names one client and it is the
    /// identifier of a client at all. Which tenant has it is for the store
    /// to say.
    #[must_use]
    pub fn client_id(&self) -> Option<ClientId> {
        self.named_client()?.parse().ok()
    }

    /// The `id_token_hint`, if it was given once, to be checked with the
    /// tenant's keys; see [`AuthorizationRequest::hinted`].
    #[must_use]
    pub fn id_token_hint(&self) -> Option<&str> {
        self.once("id_token_hint")
    }
}

/// A request that passed every check: what the code will be issued for.
/// Stored as it is while the person signs in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// The client that asked.
    pub client_id: ClientId,
    /// Where the answer goes: one of the client's redirect addresses.
    pub redirect_uri: String,
    /// The scopes asked for, in the order given, without repeats.
    pub scopes: Vec<String>,
    /// The audiences of the resource servers the tokens will be for.
    pub audiences: Vec<String>,
    /// The S256 code challenge, when the client sent one.
    pub code_challenge: Option<String>,
    /// What the client wants back, untouched.
    pub state: Option<String>,
    /// For the ID token of Issue-59.
    pub nonce: Option<String>,
    /// The values of `prompt` that were given.
    pub prompt: Vec<String>,
    /// The most seconds since the person signed in that the client accepts.
    pub max_age: Option<u32>,
    /// Kept for Issue-59.
    pub login_hint: Option<String>,
    /// The domain of the person's organization, which the sign-in page asks
    /// the route of. A request kept before routing existed reads as without
    /// one.
    #[serde(default)]
    pub domain_hint: Option<String>,
    /// Kept for Issue-59.
    pub ui_locales: Option<String>,
    /// The levels asked for, separated by spaces, as given.
    pub acr_values: Option<String>,
    /// Whether the client's application is first party: its person is not
    /// asked for consent unless `prompt` says so. A request kept before
    /// consent existed reads as third party, and asks.
    #[serde(default)]
    pub first_party: bool,
    /// The organization the person signs in for, which the tokens carry as
    /// `org_id`. The person must be a member of it.
    #[serde(default)]
    pub organization: Option<OrganizationId>,
    /// Where the answer goes. A request kept before response modes existed
    /// reads as the query.
    #[serde(default)]
    pub response_mode: ResponseMode,
    /// The `sub` of the request's `id_token_hint`, once checked: the person
    /// as the client knows them. The browser's session answers the request
    /// only when it is this person's.
    #[serde(default)]
    pub id_token_hint: Option<String>,
    /// The `id_token_hint` as the request gave it, inside its request
    /// object when it has one, until it is checked: see
    /// [`AuthorizationRequest::hinted`]. Never stored, so a request kept
    /// while the person signs in holds the hint's `sub` alone.
    #[serde(skip)]
    pub given_hint: Option<String>,
    /// What the `claims` parameter asked for: the person's claims for the
    /// ID token and for UserInfo, and the `sub` expected. Empty without
    /// one.
    #[serde(default, skip_serializing_if = "ClaimsRequest::is_empty")]
    pub claims: ClaimsRequest,
    /// The languages the client prefers for the claims, as given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims_locales: Option<String>,
    /// What the answer holds. A request kept before response types
    /// existed reads as `code`.
    #[serde(default)]
    pub response_type: ResponseType,
    /// The key the code is bound to: by `dpop_jkt`, or by the proof of
    /// the pushed request. The code is redeemed only with a proof of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_key: Option<KeyThumbprint>,
    /// The details the request asks for (RFC 9396), checked against their
    /// types and as Hodor wrote them. None without `authorization_details`.
    #[serde(default, skip_serializing_if = "AuthorizationDetails::is_empty")]
    pub authorization_details: AuthorizationDetails,
}

/// An error that may be sent back to the client at its redirect address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationError {
    /// The client it is sent to, whose redirect address is trusted: the
    /// audience of the error when it is signed.
    pub client_id: ClientId,
    /// The trusted redirect address it is sent to.
    pub redirect_uri: String,
    /// The `error` of RFC 6749.
    pub error: &'static str,
    /// The `error_description`.
    pub description: Cow<'static, str>,
    /// The `state` of the request, when it had one that could be read.
    pub state: Option<String>,
    /// Where the parameters go: the mode the answer would have had.
    pub mode: ResponseMode,
}

/// Why a request is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationRefusal {
    /// The client or its redirect address is not known to be genuine, so
    /// nothing is sent there: Hodor answers with a page of its own. Holds
    /// the code of the reason.
    NotRedirectable(&'static str),
    /// Sent back to the client at its redirect address.
    Redirect(AuthorizationError),
}

/// The scopes a request asks for, each once in the order given: at least
/// one, each a scope and allowed to `client`. Shared by the authorization
/// endpoint and backchannel authentication.
pub(crate) fn requested_scopes(
    parameters: &AuthorizationParameters,
    client: &Client,
) -> Result<Vec<String>, (&'static str, &'static str)> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in parameters.once("scope").unwrap_or_default().split(' ') {
        if !scope.is_empty() && !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    let allowed = &client.snapshot().settings.allowed_scopes;
    // Scopes and details are independent (RFC 9396, section 3.1): a
    // request with details may name no scope.
    let details_given = parameters.once(AUTHORIZATION_DETAILS).is_some();
    if (scopes.is_empty() && !details_given)
        || scopes
            .iter()
            .any(|scope| !is_scope(scope) || !allowed.contains(scope))
    {
        return Err((
            "invalid_scope",
            "a scope is missing, or one is not allowed to this client",
        ));
    }
    Ok(scopes)
}

/// The resource servers a request with `scopes` is for: those its
/// `resource` names, or, without one, those that define one of its scopes.
/// Every scope that is not one of OpenID Connect's must be defined by one
/// of them. Shared by the authorization endpoint and backchannel
/// authentication.
pub(crate) fn requested_targets<'a>(
    parameters: &AuthorizationParameters,
    servers: &'a [ResourceServer],
    scopes: &[String],
) -> Result<Vec<&'a ResourceServer>, (&'static str, &'static str)> {
    let resources = parameters.all("resource");
    if resources.len() > MAX_RESOURCES {
        return Err(("invalid_target", "at most 10 resources may be named"));
    }
    let mut targets: Vec<&'a ResourceServer> = Vec::new();
    for resource in &resources {
        if !is_absolute_without_fragment(resource) {
            return Err((
                "invalid_target",
                "a resource is an absolute address without a fragment",
            ));
        }
        match servers
            .iter()
            .find(|server| server.snapshot().audience.as_str() == *resource)
        {
            Some(server) if !targets.iter().any(|t| t.id() == server.id()) => {
                targets.push(server);
            }
            Some(_) => {}
            None => {
                return Err((
                    "invalid_target",
                    "a resource is not a resource server of this tenant",
                ));
            }
        }
    }
    let own_scopes: Vec<&String> = scopes
        .iter()
        .filter(|scope| !OPENID_SCOPES.contains(&scope.as_str()))
        .collect();
    if resources.is_empty() {
        for server in servers {
            if own_scopes.iter().any(|scope| server.defines(scope)) {
                targets.push(server);
            }
        }
    }
    if own_scopes
        .iter()
        .any(|scope| !targets.iter().any(|server| server.defines(scope)))
    {
        return Err((
            "invalid_scope",
            "a scope is defined by no resource server of the request",
        ));
    }
    Ok(targets)
}

pub(crate) fn is_printable(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub(crate) fn is_base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `value` is an absolute address without a fragment, as RFC 8707
/// requires of a `resource`.
fn is_absolute_without_fragment(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let mut letters = scheme.bytes();
    letters.next().is_some_and(|b| b.is_ascii_alphabetic())
        && letters.all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
        && !rest.is_empty()
        && !value.contains('#')
        && is_printable(value)
        && !value.contains(' ')
}

const PROMPTS: [&str; 5] = ["none", "login", "consent", "select_account", "create"];
/// The values of `display` the pages are made for: one layout fits a whole
/// window, a popup and a touch screen. `wap` is not offered.
pub(crate) const DISPLAYS: [&str; 3] = ["page", "popup", "touch"];

/// The client and application a request names, if they may be answered
/// at all: known in this tenant, enabled, and allowed the code.
pub(crate) fn trusted_client<'c>(
    parameters: &AuthorizationParameters,
    client: Option<&'c Client>,
    application: Option<&'c Application>,
) -> Result<(&'c Client, &'c Application), AuthorizationRefusal> {
    match (parameters.client_id(), client, application) {
        (Some(named), Some(client), Some(application))
            if named == client.id()
                && client.is_enabled()
                && application.is_enabled()
                && client.application_id() == application.id()
                && client
                    .snapshot()
                    .settings
                    .grant_types
                    .contains(&GrantType::AuthorizationCode) =>
        {
            Ok((client, application))
        }
        _ => Err(AuthorizationRefusal::NotRedirectable(
            "oauth.authorization_client_unknown",
        )),
    }
}

/// The mode of an error answered before the request could be read, from
/// the response type and mode named beside the redirect address it goes
/// to: the one named, or the default of the response type; for `code` of
/// a client held to FAPI 1.0 Advanced, which is never answered with `code`
/// in plain `query`, `query.jwt` (Decision 0103).
pub(crate) fn unread_error_mode(
    response_type: Option<&str>,
    response_mode: Option<&str>,
    client: &Client,
) -> ResponseMode {
    let mode = error_mode(response_type, response_mode);
    let jarm_only = client
        .security_profile()
        .is_some_and(|profile| profile == SecurityProfile::Fapi1Advanced);
    if jarm_only && mode == ResponseMode::Query && response_mode.is_none() {
        ResponseMode::QueryJwt
    } else {
        mode
    }
}

/// Where a refused request object is answered: the redirect address
/// outside it when it is one of the client's, otherwise the object's own
/// when it is, each with the `state` given beside it, in the mode named
/// there (`unread_error_mode`); otherwise Hodor's own page.
fn refused_object(
    outside: &AuthorizationParameters,
    object: Option<&str>,
    client: &Client,
    refusal: RequestObjectRefusal,
) -> AuthorizationRefusal {
    let readable = |state: Option<&str>| {
        state
            .filter(|value| value.len() <= MAX_OPAQUE_LENGTH && is_printable(value))
            .map(str::to_owned)
    };
    let from_outside = outside
        .once("redirect_uri")
        .filter(|uri| client.accepts_redirect_uri(uri))
        .map(|uri| {
            (
                uri.to_owned(),
                readable(outside.once("state")),
                unread_error_mode(
                    outside.once("response_type"),
                    outside.once("response_mode"),
                    client,
                ),
            )
        });
    let target = from_outside.or_else(|| {
        let claims = unchecked_claims(object?)?;
        let uri = claims.get("redirect_uri")?.as_str()?;
        let text = |name: &str| claims.get(name).and_then(serde_json::Value::as_str);
        client.accepts_redirect_uri(uri).then(|| {
            (
                uri.to_owned(),
                readable(text("state")),
                unread_error_mode(text("response_type"), text("response_mode"), client),
            )
        })
    });
    match target {
        Some((redirect_uri, state, mode)) => AuthorizationRefusal::Redirect(AuthorizationError {
            client_id: client.id(),
            redirect_uri,
            error: refusal.error(),
            description: refusal.description().into(),
            state,
            mode,
        }),
        None => AuthorizationRefusal::NotRedirectable("oauth.authorization_request_object_invalid"),
    }
}

/// Checks a request in the order the specification gives, the first
/// failure deciding the answer. `client` is the client its `client_id`
/// names in this tenant, `application` that client's application,
/// `servers` the tenant's resource servers and `types` its types of
/// authorization details. A request object in `request`
/// is checked first, with `objects`, and its parameters are then the
/// request. With `pushed_only`, the client or its tenant requires pushed
/// requests, and a request that was not pushed is refused once its
/// redirect address is trusted.
///
/// # Errors
///
/// Returns the refusal: a page of Hodor's own until the redirect address
/// is trusted, an error at that address after.
pub fn check_request(
    parameters: &AuthorizationParameters,
    client: Option<&Client>,
    application: Option<&Application>,
    (servers, types): (&[ResourceServer], &[AuthorizationDetailsType]),
    objects: RequestObjectCheck<'_>,
    pushed_only: bool,
) -> Result<AuthorizationRequest, AuthorizationRefusal> {
    check_arrived(
        parameters,
        client,
        application,
        (servers, types),
        objects,
        Arrival {
            pushed_only,
            pushed: false,
            object: false,
        },
    )
}

/// How a request arrived, as the checks that depend on it read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Arrival {
    /// The client or its tenant requires pushed requests, and this one
    /// was not pushed.
    pub(crate) pushed_only: bool,
    /// It was pushed, at the pushed request endpoint.
    pub(crate) pushed: bool,
    /// Its parameters are those of a checked request object.
    pub(crate) object: bool,
}

/// [`check_request`] for a request that arrived as `arrival` says: at the
/// authorization endpoint, or pushed.
pub(crate) fn check_arrived(
    parameters: &AuthorizationParameters,
    client: Option<&Client>,
    application: Option<&Application>,
    targets: (&[ResourceServer], &[AuthorizationDetailsType]),
    objects: RequestObjectCheck<'_>,
    arrival: Arrival,
) -> Result<AuthorizationRequest, AuthorizationRefusal> {
    let object = match parameters.given("request") {
        Given::Absent => {
            return check_parameters(parameters, client, application, targets, arrival);
        }
        Given::Once(object) => Some(object),
        Given::Repeated => None,
    };
    let (client, application) = trusted_client(parameters, client, application)?;
    let checked = match object {
        Some(object) => check_request_object(object, client, parameters, objects),
        None => Err(RequestObjectRefusal::Contradicted(
            "a parameter is given more than once",
        )),
    };
    match checked {
        Ok(inside) => check_parameters(
            &inside,
            Some(client),
            Some(application),
            targets,
            Arrival {
                object: true,
                ..arrival
            },
        ),
        Err(refusal) => Err(refused_object(parameters, object, client, refusal)),
    }
}

/// Why `client` may not be answered `response_type` for `scopes`, as an
/// `error` and its description: a type the client did not register, or one
/// that returns an access token for a client that is not marked for it, is
/// `unauthorized_client`; a scope the mark does not allow, `invalid_scope`.
fn browser_access_refusal(
    client: &Client,
    response_type: ResponseType,
    scopes: &[String],
) -> Option<(&'static str, &'static str)> {
    if !client
        .snapshot()
        .settings
        .response_types
        .contains(&response_type)
    {
        return Some((
            "unauthorized_client",
            "the client may not use this response type",
        ));
    }
    if !response_type.returns_access_token() {
        return None;
    }
    let Some(mark) = client.browser_access_tokens() else {
        return Some((
            "unauthorized_client",
            "the client is not marked for access tokens through the browser",
        ));
    };
    if scopes.iter().any(|scope| !mark.allows(scope)) {
        return Some((
            "invalid_scope",
            "a scope is not one the client's mark for access tokens through the browser allows",
        ));
    }
    None
}

/// Whether `request`, checked when it arrived and kept while the person
/// signed in or was asked for consent, may still be answered to `client`
/// as it is now: for a type that returns an access token, the client must
/// still have the type and the mark, and the mark still allow every scope.
/// The error, at the request's redirect address and in its mode, if not.
#[must_use]
pub fn still_answerable(
    client: &Client,
    request: &AuthorizationRequest,
) -> Option<AuthorizationError> {
    if !request.response_type.returns_access_token() {
        return None;
    }
    browser_access_refusal(client, request.response_type, &request.scopes).map(
        |(error, description)| AuthorizationError {
            client_id: request.client_id,
            redirect_uri: request.redirect_uri.clone(),
            error,
            description: description.into(),
            state: request.state.clone(),
            mode: request.response_mode,
        },
    )
}

/// The `authorization_details` of `parameters`, if given, checked against
/// the tenant's `types` and those `client` may ask for; the resource server
/// of each detail's type is added to `targets`, the request's resource
/// servers, from `servers`. None without the parameter.
///
/// # Errors
///
/// Returns the first failure, for `invalid_authorization_details`.
pub(crate) fn requested_details<'a>(
    parameters: &AuthorizationParameters,
    client: &Client,
    (servers, types): (&'a [ResourceServer], &[AuthorizationDetailsType]),
    targets: &mut Vec<&'a ResourceServer>,
) -> Result<AuthorizationDetails, crate::domain::authorization_details::DetailsFailure> {
    let Some(given) = parameters.once(AUTHORIZATION_DETAILS) else {
        return Ok(AuthorizationDetails::none());
    };
    let details = read_parameter(given)?;
    details.check(
        &client.snapshot().settings.authorization_details_types,
        types,
    )?;
    for server_id in details.resource_servers(types) {
        if let Some(server) = servers.iter().find(|server| server.id() == server_id)
            && !targets.iter().any(|known| known.id() == server_id)
        {
            targets.push(server);
        }
    }
    Ok(details)
}

/// Checks the parameters of a request, without a request object: those
/// given, or those a checked request object gave, as `arrival` says.
fn check_parameters(
    parameters: &AuthorizationParameters,
    client: Option<&Client>,
    application: Option<&Application>,
    (servers, types): (&[ResourceServer], &[AuthorizationDetailsType]),
    arrival: Arrival,
) -> Result<AuthorizationRequest, AuthorizationRefusal> {
    let (client, application) = trusted_client(parameters, client, application)?;
    let redirect_uri = match parameters.given("redirect_uri") {
        Given::Once(uri) if client.accepts_redirect_uri(uri) => uri.to_owned(),
        Given::Once(_) => {
            return Err(AuthorizationRefusal::NotRedirectable(
                "oauth.authorization_redirect_uri_unregistered",
            ));
        }
        Given::Absent | Given::Repeated => {
            return Err(AuthorizationRefusal::NotRedirectable(
                "oauth.authorization_redirect_uri_missing",
            ));
        }
    };

    // From here on, errors go back to the client, in the mode the answer
    // would have had. Its state goes with them when it can be read.
    let state = parameters
        .once("state")
        .filter(|value| value.len() <= MAX_OPAQUE_LENGTH && is_printable(value))
        .map(str::to_owned);
    let mode = error_mode(
        parameters.once("response_type"),
        parameters.once("response_mode"),
    );
    let refuse = |error: &'static str, description: &'static str| {
        AuthorizationRefusal::Redirect(AuthorizationError {
            client_id: client.id(),
            redirect_uri: redirect_uri.clone(),
            error,
            description: description.into(),
            state: state.clone(),
            mode,
        })
    };
    let invalid = |description: &'static str| refuse("invalid_request", description);

    // A client held to a security profile that no longer keeps it, saved
    // under an older rule or changed in storage, is refused before its
    // request is read.
    if let Some(rule) = client.profile_breach() {
        return Err(refuse("unauthorized_client", rule));
    }
    if arrival.pushed_only {
        return Err(invalid("this client must push its authorization requests"));
    }
    let profile = client.security_profile();
    if !arrival.object && profile.is_some_and(|profile| profile.requires_request_objects()) {
        return Err(invalid(
            "this client's security profile asks for a signed request object",
        ));
    }
    if parameters.any_repeated() {
        return Err(invalid("a parameter is given more than once"));
    }
    // A reference is read before the request is checked, by the
    // authorization endpoint; one here would name a request from inside
    // another, as when it is pushed.
    if parameters.once("request_uri").is_some() {
        return Err(invalid(
            "request_uri cannot be given with the request it would name",
        ));
    }
    let response_type = match parameters.once("response_type").map(ResponseType::read) {
        None => return Err(invalid("response_type is required")),
        Some(ReadResponseType::Offered(kind)) => kind,
        Some(ReadResponseType::Unknown) => {
            return Err(refuse(
                "unsupported_response_type",
                "the response type is not one of OpenID Connect",
            ));
        }
    };
    if let Some((error, description)) = browser_access_refusal(client, response_type, &[]) {
        return Err(refuse(error, description));
    }
    // `jwt` is read as the signed default of the type, and kept so.
    let response_mode = match parameters.once("response_mode") {
        None => response_type.default_mode(),
        Some(given) => match ResponseMode::read(given).map(|asked| response_type.mode_for(asked)) {
            None => {
                return Err(invalid(
                    "the response modes are query, fragment, form_post, query.jwt, \
                     fragment.jwt, form_post.jwt and jwt",
                ));
            }
            Some(asked) if !response_type.allows(asked) => {
                return Err(invalid(
                    "a response type that returns a token is never answered in the query",
                ));
            }
            Some(asked) => asked,
        },
    };

    // Only a code has a verifier to meet: a type without one does not read
    // the challenge.
    let code_challenge = match (
        parameters
            .once("code_challenge")
            .filter(|_| response_type.returns_code()),
        parameters
            .once("code_challenge_method")
            .filter(|_| response_type.returns_code()),
    ) {
        (None, _) if response_type.returns_code() && client.snapshot().settings.require_pkce => {
            return Err(invalid("this client must send a code challenge"));
        }
        (None, None) => None,
        (None, Some(_)) => return Err(invalid("a method was given without a code challenge")),
        (Some(_), method) if method != Some("S256") => {
            return Err(invalid("the code challenge method must be S256"));
        }
        (Some(challenge), _) if challenge.len() != CHALLENGE_LENGTH || !is_base64url(challenge) => {
            return Err(invalid("the code challenge is not an S256 challenge"));
        }
        (Some(challenge), _) => Some(challenge.to_owned()),
    };
    // The key the code will be bound to, read only for a type that returns
    // a code (RFC 9449, section 10).
    let dpop_key = match parameters
        .once("dpop_jkt")
        .filter(|_| response_type.returns_code())
    {
        None => None,
        Some(given) => Some(
            KeyThumbprint::from_jkt(given)
                .ok_or_else(|| invalid("dpop_jkt is not the thumbprint of a key"))?,
        ),
    };

    if parameters
        .once("state")
        .is_some_and(|value| value.len() > MAX_OPAQUE_LENGTH || !is_printable(value))
    {
        return Err(invalid(
            "state is too long or holds characters that are not printable",
        ));
    }
    let nonce = parameters.once("nonce").map(str::to_owned);
    if nonce
        .as_deref()
        .is_some_and(|value| value.len() > MAX_OPAQUE_LENGTH || !is_printable(value))
    {
        return Err(invalid(
            "nonce is too long or holds characters that are not printable",
        ));
    }
    if nonce.is_none() && response_type.returns_id_token() {
        return Err(invalid("nonce is required where an ID token is returned"));
    }

    let prompt: Vec<String> = parameters
        .once("prompt")
        .map(|value| {
            value
                .split(' ')
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if prompt
        .iter()
        .any(|value| !PROMPTS.contains(&value.as_str()))
        || (prompt.iter().any(|value| value == "none") && prompt.len() > 1)
    {
        return Err(invalid(
            "prompt holds an unknown value, or none with another",
        ));
    }
    if parameters
        .once("display")
        .is_some_and(|value| !DISPLAYS.contains(&value))
    {
        return Err(invalid("display is page, popup or touch"));
    }
    // A request that names no `max_age` takes the client's default.
    let max_age = match parameters.once("max_age") {
        None => client.default_max_age(),
        Some(value) => match value.parse::<u32>() {
            Ok(seconds)
                if seconds <= MAX_AGE_SECONDS && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                Some(seconds)
            }
            _ => return Err(invalid("max_age is not a number of seconds")),
        },
    };
    let hint = |name: &str| -> Result<Option<String>, AuthorizationRefusal> {
        match parameters.once(name) {
            Some(value) if value.len() > MAX_HINT_LENGTH || !is_printable(value) => Err(invalid(
                "login_hint, domain_hint, ui_locales, claims_locales and acr_values hold at most 255 characters",
            )),
            value => Ok(value.map(str::to_owned)),
        }
    };
    let login_hint = hint("login_hint")?;
    let domain_hint = hint("domain_hint")?;
    let ui_locales = hint("ui_locales")?;
    let claims_locales = hint("claims_locales")?;
    let mut acr_values = hint("acr_values")?;
    let claims = match parameters.once("claims") {
        None => ClaimsRequest::default(),
        Some(text) => {
            let read = read_claims(text).map_err(invalid)?;
            if read.acr_with_values && acr_values.is_some() {
                return Err(invalid(
                    "acr is asked for with values both in claims and in acr_values",
                ));
            }
            if read.essential_acr.is_some() {
                acr_values = read.essential_acr;
            }
            read.request
        }
    };
    // A request that names no `acr_values`, neither as the parameter nor as
    // an essential `acr` of `claims`, takes the client's defaults.
    let acr_values = acr_values.or_else(|| client.default_acr_values());
    let organization = match parameters.once("organization") {
        None => None,
        Some(value) => match value.parse::<OrganizationId>() {
            Ok(organization) => Some(organization),
            Err(_) => {
                return Err(invalid(
                    "organization is not the identifier of an organization",
                ));
            }
        },
    };

    // Scopes and the resource servers they are for.
    let scopes = requested_scopes(parameters, client).map_err(|(error, why)| refuse(error, why))?;
    if response_type.returns_id_token() && !asks_for_openid(&scopes) {
        return Err(refuse(
            "invalid_scope",
            "a response type that returns an ID token needs the scope openid",
        ));
    }
    if let Some((error, description)) = browser_access_refusal(client, response_type, &scopes) {
        return Err(refuse(error, description));
    }
    let details_given = parameters.once(AUTHORIZATION_DETAILS);
    if details_given.is_some() && response_type.returns_access_token() {
        return Err(invalid(
            "authorization_details is not asked for with a response type that returns an \
             access token",
        ));
    }
    let mut targets = requested_targets(parameters, servers, &scopes)
        .map_err(|(error, why)| refuse(error, why))?;
    let authorization_details =
        match requested_details(parameters, client, (servers, types), &mut targets) {
            Ok(details) => details,
            Err(failure) => {
                return Err(AuthorizationRefusal::Redirect(AuthorizationError {
                    client_id: client.id(),
                    redirect_uri: redirect_uri.clone(),
                    error: INVALID_AUTHORIZATION_DETAILS,
                    description: Cow::Owned(failure.description()),
                    state: state.clone(),
                    mode,
                }));
            }
        };

    // The rules of the client's profile about each request come last.
    if let Some((error, description)) = profile.and_then(|profile| {
        profile.request_breach(&RequestShape {
            pushed: arrival.pushed,
            response_type,
            response_mode,
            code_challenge: code_challenge.is_some(),
            openid: asks_for_openid(&scopes),
            nonce: nonce.is_some(),
            state: state.is_some(),
        })
    }) {
        return Err(refuse(error, description));
    }

    Ok(AuthorizationRequest {
        client_id: client.id(),
        redirect_uri,
        scopes,
        audiences: targets
            .iter()
            .map(|server| server.snapshot().audience.as_str().to_owned())
            .collect(),
        code_challenge,
        dpop_key,
        state,
        nonce,
        prompt,
        max_age,
        login_hint,
        domain_hint,
        ui_locales,
        acr_values,
        // A client that registered itself is never first party, whatever
        // its application says.
        first_party: application.snapshot().settings.first_party && !client.is_registered(),
        organization,
        response_mode,
        id_token_hint: None,
        given_hint: parameters.id_token_hint().map(str::to_owned),
        claims,
        claims_locales,
        response_type,
        authorization_details,
    })
}

/// The text of a description written before the request arrived, for
/// tests that compare it with a literal.
#[cfg(test)]
pub(crate) fn static_text(description: Cow<'static, str>) -> &'static str {
    match description {
        Cow::Borrowed(text) => text,
        Cow::Owned(_) => panic!("a description written for the request: {description}"),
    }
}

/// A person signed in to the tenant, as the session context says, with
/// what the code issued for them will carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInPerson {
    /// Who.
    pub user_id: UserId,
    /// In which session.
    pub session_id: SessionId,
    /// When they last proved something that counts.
    pub signed_in_at: Timestamp,
    /// The methods that count, the `amr` of the tokens.
    pub methods: Vec<String>,
    /// The tenant's level these methods reach, the `acr` of the tokens.
    pub acr: Option<String>,
}

/// One method of a session, with when it was last proven.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The method.
    pub method: String,
    /// When it was last proven.
    pub proven_at: Timestamp,
}

/// What a request needs before a code can be issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionDecision {
    /// The session is enough: issue a code now.
    Issue,
    /// The person must sign in first.
    SignIn,
    /// The session is not enough: step it up, carrying these methods.
    StepUp {
        /// The methods of the session that still count.
        carried: Vec<String>,
    },
    /// The client asked that nobody be asked anything, and the session is
    /// not enough: `login_required`.
    LoginRequired,
}

impl AuthorizationRequest {
    /// Whether `prompt` holds `value`.
    #[must_use]
    pub fn prompts(&self, value: &str) -> bool {
        self.prompt.iter().any(|given| given == value)
    }

    /// Whether the request asks for a sign-in even when there is a session:
    /// `create` too, so that a session from before is not taken for the
    /// account the person makes.
    fn asks_for_a_new_sign_in(&self) -> bool {
        self.prompts("login") || self.prompts("select_account") || self.prompts("create")
    }

    /// Whether the person is sent to register rather than to sign in:
    /// `prompt=create`.
    #[must_use]
    pub fn asks_to_register(&self) -> bool {
        self.prompts("create")
    }

    /// The refusal of `prompt=create` by a tenant whose registration policy
    /// is closed: it does not support the value, which Initiating User
    /// Registration via OpenID Connect answers with `invalid_request`
    /// (section 4.1). `None` when the request may go on.
    #[must_use]
    pub fn registration_refusal(&self, registration_open: bool) -> Option<AuthorizationError> {
        (self.asks_to_register() && !registration_open).then(|| AuthorizationError {
            client_id: self.client_id,
            redirect_uri: self.redirect_uri.clone(),
            error: "invalid_request",
            description: Cow::Borrowed(
                "prompt=create is not supported: this tenant does not accept registrations",
            ),
            state: self.state.clone(),
            mode: self.response_mode,
        })
    }

    /// The request with its `id_token_hint`, as checked against the
    /// tenant's keys: an ID token of this tenant issued to the client of
    /// the request. Its `sub` is kept.
    ///
    /// # Errors
    ///
    /// Returns the refusal, `invalid_request` at the redirect address, and
    /// the reason for the logs, boxed as the refusal is large.
    pub fn hinted(
        mut self,
        checked: Result<IdTokenHint, &'static str>,
    ) -> Result<Self, Box<(AuthorizationRefusal, &'static str)>> {
        let reason = match checked {
            Ok(hint) if hint.client_id == self.client_id => {
                self.id_token_hint = Some(hint.subject);
                return Ok(self);
            }
            Ok(_) => "the hint was issued to another client",
            Err(reason) => reason,
        };
        Err(Box::new((
            AuthorizationRefusal::Redirect(AuthorizationError {
                client_id: self.client_id,
                redirect_uri: self.redirect_uri,
                error: "invalid_request",
                description: Cow::Borrowed(
                    "id_token_hint is not an ID token this tenant issued to this client",
                ),
                state: self.state,
                mode: self.response_mode,
            }),
            reason,
        )))
    }

    /// Whether the person the client knows as `subject` is the one the
    /// request's `id_token_hint` names. Without a hint, anyone is.
    #[must_use]
    pub fn names_person(&self, subject: &str) -> bool {
        self.id_token_hint
            .as_deref()
            .is_none_or(|hinted| hinted == subject)
    }

    /// The proofs of a session that count for this request: all of them,
    /// or with `max_age` those proven within it. A proof made after
    /// `received_at`, when the request was kept while the person signed in,
    /// was made for this request and always counts.
    #[must_use]
    pub fn counting<'a>(
        &self,
        proofs: &'a [Proof],
        now: Timestamp,
        received_at: Option<Timestamp>,
    ) -> Vec<&'a Proof> {
        proofs
            .iter()
            .filter(|proof| {
                received_at.is_some_and(|received| proof.proven_at >= received)
                    || self.max_age.is_none_or(|seconds| {
                        now - proof.proven_at <= Duration::seconds(i64::from(seconds))
                    })
            })
            .collect()
    }

    /// What the request needs, given the browser's session. `counting`
    /// are the methods of the session that count for the request, and
    /// `enough` says whether they reach the level it asked for. See
    /// `docs/architecture/contexts/oauth.md`, "Assurance and step-up".
    #[must_use]
    pub fn decide(&self, signed_in: bool, counting: &[String], enough: bool) -> SessionDecision {
        let none = self.prompts("none");
        if !signed_in || self.asks_for_a_new_sign_in() {
            if none {
                SessionDecision::LoginRequired
            } else {
                SessionDecision::SignIn
            }
        } else if !counting.is_empty() && enough {
            SessionDecision::Issue
        } else if none {
            SessionDecision::LoginRequired
        } else {
            SessionDecision::StepUp {
                carried: counting.to_vec(),
            }
        }
    }

    /// Whether the request asked through `claims` for a `sub` other than
    /// `subject`, the person signed in as the client knows them. Such a
    /// session is not used: the person signs in again.
    #[must_use]
    pub fn names_another(&self, subject: &str) -> bool {
        self.claims
            .subject
            .as_deref()
            .is_some_and(|wanted| wanted != subject)
    }

    /// Whether a person who comes back to a request that arrived at
    /// `received_at` signed in as it asked: a request that asked for a new
    /// sign-in needs a session that signed in after it arrived.
    #[must_use]
    pub fn signed_in_as_asked(&self, signed_in_at: Timestamp, received_at: Timestamp) -> bool {
        !self.asks_for_a_new_sign_in() || signed_in_at >= received_at
    }
}

pub(crate) fn random_token(random: &dyn RandomSource) -> String {
    let mut bytes = [0_u8; 32];
    random.fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The secret that binds a pending request to its browser. Given to the
/// browser once, in a cookie; only its hash is stored.
pub struct BrowserSecret(Secret<String>);

impl BrowserSecret {
    /// The secret, for the cookie.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for BrowserSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserSecret([REDACTED])")
    }
}

/// A checked request waiting for its person to sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuthorization {
    /// Its identifier.
    pub id: PendingAuthorizationId,
    /// The SHA-256 of the browser's secret.
    pub secret_hash: [u8; 32],
    /// The request.
    pub request: AuthorizationRequest,
    /// When it arrived.
    pub received_at: Timestamp,
    /// When it can no longer be resumed.
    pub expires_at: Timestamp,
    /// When it waits for a person's consent rather than for a sign-in.
    pub consent: Option<ConsentWait>,
}

impl PendingAuthorization {
    /// Keeps `request` for its browser, which gets the secret.
    #[must_use]
    pub fn hold(
        request: AuthorizationRequest,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, BrowserSecret) {
        let secret = random_token(random);
        let pending = Self {
            id: PendingAuthorizationId::generate(),
            secret_hash: digest.sha256(secret.as_bytes()),
            request,
            received_at: now,
            expires_at: now + PENDING_LIFETIME,
            consent: None,
        };
        (pending, BrowserSecret(Secret::from(secret)))
    }

    /// Keeps `request` while `person` is asked for consent; the browser
    /// gets the secret.
    #[must_use]
    pub fn hold_for_consent(
        request: AuthorizationRequest,
        person: &SignedInPerson,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, BrowserSecret) {
        let (mut pending, secret) = Self::hold(request, now, random, digest);
        pending.consent = Some(ConsentWait {
            user_id: person.user_id,
            session_id: person.session_id,
            answer: None,
        });
        (pending, secret)
    }

    /// Whether `presented` is the secret of the browser it was kept for.
    #[must_use]
    pub fn belongs_to(&self, presented: &str, digest: &dyn Digest) -> bool {
        let shaped = presented.len() == TOKEN_LENGTH && is_base64url(presented);
        // Computed whatever the shape, so the time taken says nothing.
        let matches = same_bytes(&digest.sha256(presented.as_bytes()), &self.secret_hash);
        shaped && matches
    }

    /// Whether it can still be resumed at `now`.
    #[must_use]
    pub fn is_live_at(&self, now: Timestamp) -> bool {
        now < self.expires_at
    }
}

/// Whether a grant still stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantStatus {
    /// It stands.
    Active,
    /// It was revoked, and everything issued from it with it.
    Revoked,
}

impl GrantStatus {
    /// As stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    /// From what was stored.
    ///
    /// # Errors
    ///
    /// Returns `oauth.stored_data_invalid` for an unknown value.
    pub fn from_stored(value: &str) -> Result<Self, DomainError> {
        match value {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            _ => Err(DomainError::internal(
                "oauth.stored_data_invalid",
                "stored OAuth data could not be read",
            )),
        }
    }
}

/// That a person let a client act for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Its identifier.
    pub id: GrantId,
    /// The client.
    pub client_id: ClientId,
    /// The person.
    pub user_id: UserId,
    /// The session it was made in.
    pub session_id: SessionId,
    /// The scopes.
    pub scopes: Vec<String>,
    /// The audiences.
    pub audiences: Vec<String>,
    /// The organization the person signed in for, if the request named
    /// one.
    pub organization: Option<OrganizationId>,
    /// The claims asked through the `claims` parameter that it gives.
    pub claims: GrantClaims,
    /// The authorization details the person agreed to, in full: none
    /// when the request had none.
    pub authorization_details: AuthorizationDetails,
    /// Whether it stands.
    pub status: GrantStatus,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// Why it was revoked, such as `code_reused`.
    pub revocation_reason: Option<String>,
}

impl Grant {
    /// The grant for `request`, made by `person`.
    #[must_use]
    pub fn make(request: &AuthorizationRequest, person: &SignedInPerson, now: Timestamp) -> Self {
        Self {
            id: GrantId::generate(),
            client_id: request.client_id,
            user_id: person.user_id,
            session_id: person.session_id,
            scopes: request.scopes.clone(),
            audiences: request.audiences.clone(),
            organization: request.organization,
            claims: GrantClaims::default(),
            authorization_details: request.authorization_details.clone(),
            status: GrantStatus::Active,
            created_at: now,
            revoked_at: None,
            revocation_reason: None,
        }
    }

    /// Revokes it. Returns the event, or `None` if it was revoked already.
    pub fn revoke(&mut self, reason: &'static str, now: Timestamp) -> Option<OauthEvent> {
        if self.status == GrantStatus::Revoked {
            return None;
        }
        self.status = GrantStatus::Revoked;
        self.revoked_at = Some(now);
        self.revocation_reason = Some(reason.to_owned());
        Some(OauthEvent::GrantRevoked {
            grant_id: self.id,
            client_id: self.client_id,
            reason,
        })
    }
}

/// The SHA-256 of an authorization code; what is stored.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodeHash([u8; 32]);

impl CodeHash {
    /// The hash of a code as presented, or `None` when the value does not
    /// have the shape of a code: it cannot be one, and nothing is computed.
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

impl fmt::Debug for CodeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeHash(..)")
    }
}

/// An authorization code itself. Sent once, to the redirect address, and
/// stored nowhere.
pub struct CodeValue(Secret<String>);

impl CodeValue {
    /// The code, for the redirect.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for CodeValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeValue([REDACTED])")
    }
}

/// What is stored about an authorization code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCode {
    /// The hash of the code.
    pub hash: CodeHash,
    /// The grant it was issued under.
    pub grant_id: GrantId,
    /// The client it was issued to.
    pub client_id: ClientId,
    /// The redirect address it was sent to.
    pub redirect_uri: String,
    /// The scopes.
    pub scopes: Vec<String>,
    /// The audiences.
    pub audiences: Vec<String>,
    /// The S256 challenge the verifier must meet, if there was one.
    pub code_challenge: Option<String>,
    /// The key a proof must be of for the code to be redeemed, if it is
    /// bound to one.
    pub dpop_key: Option<KeyThumbprint>,
    /// For the ID token.
    pub nonce: Option<String>,
    /// The session the person was signed in with.
    pub session_id: SessionId,
    /// The person.
    pub user_id: UserId,
    /// When they signed in.
    pub signed_in_at: Timestamp,
    /// The methods they signed in with.
    pub methods: Vec<String>,
    /// The tenant's level the methods reached, if any: the `acr` of its
    /// tokens.
    pub acr: Option<String>,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// When it stops being redeemable.
    pub expires_at: Timestamp,
    /// When it was redeemed, if it was.
    pub redeemed_at: Option<Timestamp>,
}

/// What a client presents with a code at the token endpoint.
#[derive(Debug, Clone, Copy)]
pub struct CodePresentation<'a> {
    /// The client that authenticated.
    pub client_id: ClientId,
    /// The `redirect_uri` it sent.
    pub redirect_uri: Option<&'a str>,
    /// The `code_verifier` it sent.
    pub verifier: Option<&'a str>,
    /// The key the request's DPoP proof proved, if it came with one.
    pub key: Option<&'a KeyThumbprint>,
}

/// Why a code cannot be redeemed. The client is told `invalid_grant`
/// whatever the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeRefusal {
    /// It was redeemed before: the grant is revoked.
    AlreadyRedeemed,
    /// Its 60 seconds are over.
    Expired,
    /// Another client presented it.
    OtherClient,
    /// The redirect address differs from the one it was sent to.
    OtherRedirectUri,
    /// It has a challenge and no verifier came.
    VerifierMissing,
    /// The verifier is not 43 to 128 unreserved characters.
    VerifierMalformed,
    /// The verifier does not meet the challenge.
    VerifierWrong,
    /// A verifier came for a code without a challenge.
    VerifierWithoutChallenge,
    /// The code is bound to a key, and the request proved another or none.
    OtherKey,
}

impl CodeRefusal {
    /// The reason, for logs and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlreadyRedeemed => "already_redeemed",
            Self::Expired => "expired",
            Self::OtherClient => "other_client",
            Self::OtherRedirectUri => "other_redirect_uri",
            Self::VerifierMissing => "verifier_missing",
            Self::VerifierMalformed => "verifier_malformed",
            Self::VerifierWrong => "verifier_wrong",
            Self::VerifierWithoutChallenge => "verifier_without_challenge",
            Self::OtherKey => "other_key",
        }
    }
}

fn is_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

impl AuthorizationCode {
    /// A code for `request`, under `grant`, for `person`.
    #[must_use]
    pub fn issue(
        grant: &Grant,
        request: &AuthorizationRequest,
        person: &SignedInPerson,
        now: Timestamp,
        random: &dyn RandomSource,
        digest: &dyn Digest,
    ) -> (Self, CodeValue) {
        let value = random_token(random);
        let code = Self {
            hash: CodeHash(digest.sha256(value.as_bytes())),
            grant_id: grant.id,
            client_id: request.client_id,
            redirect_uri: request.redirect_uri.clone(),
            scopes: request.scopes.clone(),
            audiences: request.audiences.clone(),
            code_challenge: request.code_challenge.clone(),
            dpop_key: request.dpop_key,
            nonce: request.nonce.clone(),
            session_id: person.session_id,
            user_id: person.user_id,
            signed_in_at: person.signed_in_at,
            methods: person.methods.clone(),
            acr: person.acr.clone(),
            issued_at: now,
            expires_at: now + CODE_LIFETIME,
            redeemed_at: None,
        };
        (code, CodeValue(Secret::from(value)))
    }

    /// Checks a redemption against the rules, in order. Marking the code
    /// redeemed is the store's, so that two redemptions cannot both win.
    ///
    /// # Errors
    ///
    /// Returns why the code cannot be redeemed.
    pub fn check_redemption(
        &self,
        presented: CodePresentation<'_>,
        now: Timestamp,
        digest: &dyn Digest,
    ) -> Result<(), CodeRefusal> {
        if self.redeemed_at.is_some() {
            return Err(CodeRefusal::AlreadyRedeemed);
        }
        if now >= self.expires_at {
            return Err(CodeRefusal::Expired);
        }
        if presented.client_id != self.client_id {
            return Err(CodeRefusal::OtherClient);
        }
        if presented.redirect_uri != Some(self.redirect_uri.as_str()) {
            return Err(CodeRefusal::OtherRedirectUri);
        }
        if self
            .dpop_key
            .as_ref()
            .is_some_and(|bound| presented.key != Some(bound))
        {
            return Err(CodeRefusal::OtherKey);
        }
        match (&self.code_challenge, presented.verifier) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(CodeRefusal::VerifierWithoutChallenge),
            (Some(_), None) => Err(CodeRefusal::VerifierMissing),
            (Some(_), Some(verifier)) if !is_verifier(verifier) => {
                Err(CodeRefusal::VerifierMalformed)
            }
            (Some(challenge), Some(verifier)) => {
                let computed = URL_SAFE_NO_PAD.encode(digest.sha256(verifier.as_bytes()));
                if same_bytes(computed.as_bytes(), challenge.as_bytes()) {
                    Ok(())
                } else {
                    Err(CodeRefusal::VerifierWrong)
                }
            }
        }
    }

    /// The event that says it was issued.
    #[must_use]
    pub const fn issued_event(&self) -> OauthEvent {
        OauthEvent::AuthorizationCodeIssued {
            client_id: self.client_id,
            grant_id: self.grant_id,
            user_id: self.user_id,
        }
    }
}

/// The S256 challenge of `verifier`, as a client computes it.
#[must_use]
pub fn s256_challenge(verifier: &str, digest: &dyn Digest) -> String {
    URL_SAFE_NO_PAD.encode(digest.sha256(verifier.as_bytes()))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod parameter_tests;
