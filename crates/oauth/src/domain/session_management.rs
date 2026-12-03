//! Session management through the browser (OpenID Connect Session
//! Management 1.0): the browser state, a value the browser keeps that says
//! which of its sessions it is in, what an authorization answer does with
//! it, `session_state`, and whether an origin is one of a client's.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Session
//! management", and Decisions 0050 and 0088.

use crate::domain::client::Client;
use crate::domain::frontchannel::Site;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{Digest, RandomSource};
use std::fmt;
use std::fmt::Write as _;

/// How many random bytes a browser state holds.
pub const BROWSER_STATE_BYTES: usize = 32;

/// How many random bytes the salt of a `session_state` holds.
pub const SESSION_STATE_SALT_BYTES: usize = 16;

/// The value a browser keeps, in a cookie a script can read, that says
/// which of its sessions at a tenant it is in. It is not the session and
/// grants nothing: 32 random bytes in base64url.
#[derive(Clone, PartialEq, Eq)]
pub struct BrowserState(String);

impl BrowserState {
    /// A new browser state.
    #[must_use]
    pub fn generate(random: &dyn RandomSource) -> Self {
        let mut bytes = [0_u8; BROWSER_STATE_BYTES];
        random.fill(&mut bytes);
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// The browser state a cookie holds, when it holds one: 32 bytes in
    /// base64url, 43 characters, and nothing else.
    #[must_use]
    pub fn read(presented: &str) -> Option<Self> {
        let well_formed = presented.len() == 43
            && presented
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !well_formed {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(presented).ok()?;
        (bytes.len() == BROWSER_STATE_BYTES).then(|| Self(presented.to_owned()))
    }

    /// The value, as the cookie holds it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BrowserState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserState(…)")
    }
}

/// What an answer of the authorization endpoint does with the cookie of
/// the browser state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserStateCookie {
    /// The browser's own stays as it is.
    Keep,
    /// The browser is given this one.
    Set(BrowserState),
    /// The browser is told to forget its own.
    Forget,
    /// Nothing is written: there is none and none is needed.
    Nothing,
}

/// The browser state an authorization answer makes `session_state` from,
/// and what it does with the cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserStateAnswer {
    /// The browser state, or none when the browser has no session.
    pub state: Option<BrowserState>,
    /// What is written to the cookie.
    pub cookie: BrowserStateCookie,
}

/// What an answer of the authorization endpoint does, in a tenant that
/// turns session management on, given whether the browser has a session of
/// the tenant now and what its cookie holds: the browser's own browser
/// state while it has a session and one; a new one when it has a session
/// and none; none when it has no session, and the cookie forgotten if it
/// had one.
#[must_use]
pub fn browser_state_for(
    signed_in: bool,
    presented: Option<&str>,
    random: &dyn RandomSource,
) -> BrowserStateAnswer {
    match (signed_in, presented) {
        (true, presented) => match presented.and_then(BrowserState::read) {
            Some(state) => BrowserStateAnswer {
                state: Some(state),
                cookie: BrowserStateCookie::Keep,
            },
            None => {
                let made = BrowserState::generate(random);
                BrowserStateAnswer {
                    state: Some(made.clone()),
                    cookie: BrowserStateCookie::Set(made),
                }
            }
        },
        (false, Some(_)) => BrowserStateAnswer {
            state: None,
            cookie: BrowserStateCookie::Forget,
        },
        (false, None) => BrowserStateAnswer {
            state: None,
            cookie: BrowserStateCookie::Nothing,
        },
    }
}

/// The origin of a web address, as a browser writes it: the scheme, the
/// host in lowercase, and the port only when it is not the scheme's own.
/// `None` for an address that is not `https://` or `http://`, such as a
/// private-use scheme of a native application.
#[must_use]
pub fn origin_of(address: &str) -> Option<String> {
    Site::of(address).map(|site| site.origin())
}

/// Whether `origin` is exactly the origin of one of `client`'s redirect
/// addresses.
#[must_use]
pub fn is_client_origin(client: &Client, origin: &str) -> bool {
    client
        .snapshot()
        .settings
        .redirect_uris
        .iter()
        .filter_map(|uri| origin_of(uri))
        .any(|registered| registered == origin)
}

/// The `session_state` of an answer at `redirect_uri` to `client_id`, made
/// from `browser`, or the empty text without one, and a new salt of 16
/// random bytes. `None` when the redirect address has no web origin: no
/// page of the client can ask the iframe about it.
#[must_use]
pub fn session_state(
    digest: &dyn Digest,
    random: &dyn RandomSource,
    client_id: &str,
    redirect_uri: &str,
    browser: Option<&BrowserState>,
) -> Option<String> {
    let origin = origin_of(redirect_uri)?;
    let mut salt = [0_u8; SESSION_STATE_SALT_BYTES];
    random.fill(&mut salt);
    Some(session_state_with(
        digest,
        client_id,
        &origin,
        browser.map_or("", BrowserState::as_str),
        &URL_SAFE_NO_PAD.encode(salt),
    ))
}

/// The `session_state` of `client_id` at `origin` for `browser_state` and
/// `salt`: the lowercase hexadecimal SHA-256 of the four joined by single
/// spaces, then `.` and the salt. What the `check_session_iframe` computes
/// too.
#[must_use]
pub fn session_state_with(
    digest: &dyn Digest,
    client_id: &str,
    origin: &str,
    browser_state: &str,
    salt: &str,
) -> String {
    let hashed = digest.sha256(format!("{client_id} {origin} {browser_state} {salt}").as_bytes());
    let mut written = String::with_capacity(64 + 1 + salt.len());
    for byte in hashed {
        // Writing to a `String` cannot fail.
        let _ = write!(written, "{byte:02x}");
    }
    written.push('.');
    written.push_str(salt);
    written
}

#[cfg(test)]
mod tests;
