//! Software statements (RFC 7591, section 2.3): the issuers a tenant
//! trusts to sign them, what a statement must be to be accepted, and how
//! its claims take the place of a registration's members.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Software
//! statements", and Decision 0085.

use crate::domain::event::OauthEvent;
use crate::domain::key::{ClientKey, MAX_KEYS};
use crate::domain::key_set::check_jwks_uri;
use crate::domain::text;
use crate::domain::token::{CLOCK_ALLOWANCE, KeyChoice, client_key_for, decode_json};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{DomainError, SignatureAlgorithm, SignatureVerifier, Timestamp};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

hodor_kernel::define_id!(
    /// Identifies an issuer of software statements a tenant trusts. Safe
    /// to show and to log.
    SoftwareStatementIssuerId
);

/// The most issuers a tenant names.
pub const MAX_SOFTWARE_STATEMENT_ISSUERS: usize = 20;
/// The longest issuer, in characters.
pub const MAX_ISSUER_LENGTH: usize = 2000;
/// The largest statement read: 16 kibibytes.
pub const MAX_SOFTWARE_STATEMENT_BYTES: usize = 16 * 1024;

/// The claims that are the statement's own, not members of a client.
const OWN_CLAIMS: [&str; 6] = ["iss", "aud", "exp", "nbf", "iat", "jti"];

fn issuer_invalid(detail: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.software_statement_issuer_invalid",
        "an issuer of software statements is the `iss` its statements hold, 1 to 2000 \
         characters without control characters, with 1 to 5 public keys or a key set address, \
         never both",
    )
    .with_detail(detail)
}

/// The refusal of an issuer the tenant already names.
#[must_use]
pub(crate) fn issuer_taken() -> DomainError {
    DomainError::conflict(
        "oauth.software_statement_issuer_taken",
        "this tenant already trusts an issuer of software statements with this `iss`",
    )
}

/// The refusal of a twenty-first issuer.
#[must_use]
pub(crate) fn too_many_issuers() -> DomainError {
    DomainError::conflict(
        "oauth.too_many_software_statement_issuers",
        "this tenant already trusts as many issuers of software statements as it may",
    )
}

/// The refusal of an issuer the tenant does not name.
#[must_use]
pub(crate) fn issuer_not_found() -> DomainError {
    DomainError::not_found(
        "oauth.software_statement_issuer_not_found",
        "there is no such issuer of software statements",
    )
}

/// How the keys of an issuer are known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerKeys {
    /// Its public keys, kept by Hodor.
    Kept(Vec<ClientKey>),
    /// The address where it publishes them, its `jwks_uri`.
    Address(String),
}

/// What an issuer is named with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSoftwareStatementIssuer {
    /// The `iss` its statements hold.
    pub issuer: String,
    /// For administrators.
    pub name: String,
    /// Its public keys, each a JSON Web Key written as JSON. Empty when it
    /// has a key set address.
    pub keys: Vec<String>,
    /// Its key set address, in place of keys.
    pub jwks_uri: Option<String>,
}

/// Everything stored about an issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareStatementIssuerSnapshot {
    /// Its identifier.
    pub id: SoftwareStatementIssuerId,
    /// The `iss` its statements hold.
    pub issuer: String,
    /// Its name.
    pub name: String,
    /// Its keys, or where they are.
    pub keys: IssuerKeys,
    /// When it was named.
    pub created_at: Timestamp,
}

/// An issuer of software statements a tenant trusts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareStatementIssuer {
    state: SoftwareStatementIssuerSnapshot,
}

/// Checks the text an issuer is named by.
fn checked_issuer(value: &str) -> Result<String, DomainError> {
    if value.is_empty() {
        return Err(issuer_invalid("the issuer is empty"));
    }
    if value.chars().count() > MAX_ISSUER_LENGTH {
        return Err(issuer_invalid("the issuer is longer than 2000 characters"));
    }
    if value.chars().any(char::is_control) {
        return Err(issuer_invalid("the issuer holds a control character"));
    }
    Ok(value.to_owned())
}

/// Reads the keys an administrator gives, each as a client's key is read.
fn checked_keys(given: &[String], now: Timestamp) -> Result<Vec<ClientKey>, DomainError> {
    if given.len() > MAX_KEYS {
        return Err(issuer_invalid("an issuer has at most 5 keys"));
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(given.len());
    for text in given {
        let key = ClientKey::parse(text, now)?;
        if !seen.insert(key.key_id.clone()) {
            return Err(issuer_invalid("two keys of the issuer have one `kid`"));
        }
        keys.push(key);
    }
    Ok(keys)
}

impl SoftwareStatementIssuer {
    /// Names an issuer, checked by its rules, with the event that says so.
    /// Whether the tenant names it already, or names 20, is for the use
    /// case to say, and whether its key set address may be called.
    ///
    /// # Errors
    ///
    /// `oauth.software_statement_issuer_invalid`, `oauth.client_key_invalid`
    /// for a key, or `oauth.client_jwks_uri_invalid` for the address.
    pub fn create(
        new: NewSoftwareStatementIssuer,
        now: Timestamp,
    ) -> Result<(Self, OauthEvent), DomainError> {
        let issuer = checked_issuer(&new.issuer)?;
        let name = text::name(&new.name, "oauth.software_statement_issuer_invalid")?;
        let keys = match (new.keys.is_empty(), new.jwks_uri) {
            (false, Some(_)) => {
                return Err(issuer_invalid(
                    "an issuer has keys or a key set address, never both",
                ));
            }
            (true, None) => {
                return Err(issuer_invalid("an issuer has keys or a key set address"));
            }
            (true, Some(address)) => {
                check_jwks_uri(&address)?;
                IssuerKeys::Address(address)
            }
            (false, None) => IssuerKeys::Kept(checked_keys(&new.keys, now)?),
        };
        let state = SoftwareStatementIssuerSnapshot {
            id: SoftwareStatementIssuerId::generate(),
            issuer,
            name,
            keys,
            created_at: now,
        };
        let event = OauthEvent::SoftwareStatementIssuerAdded {
            issuer_id: state.id,
            issuer: state.issuer.clone(),
            name: state.name.clone(),
            keys: match &state.keys {
                IssuerKeys::Kept(keys) => keys.len(),
                IssuerKeys::Address(_) => 0,
            },
            jwks_uri: match &state.keys {
                IssuerKeys::Kept(_) => None,
                IssuerKeys::Address(address) => Some(address.clone()),
            },
        };
        Ok((Self { state }, event))
    }

    /// Rebuilds an issuer from storage.
    #[must_use]
    pub const fn from_snapshot(state: SoftwareStatementIssuerSnapshot) -> Self {
        Self { state }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &SoftwareStatementIssuerSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> SoftwareStatementIssuerId {
        self.state.id
    }

    /// The `iss` its statements hold.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.state.issuer
    }

    /// Its key set address, if its keys are there.
    #[must_use]
    pub fn jwks_uri(&self) -> Option<&str> {
        match &self.state.keys {
            IssuerKeys::Address(address) => Some(address),
            IssuerKeys::Kept(_) => None,
        }
    }

    /// The event of its removal.
    #[must_use]
    pub fn removed(&self) -> OauthEvent {
        OauthEvent::SoftwareStatementIssuerRemoved {
            issuer_id: self.id(),
            issuer: self.state.issuer.clone(),
        }
    }
}

/// The refusal of a statement that breaks a rule of a statement.
fn statement_invalid(detail: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.software_statement_invalid",
        "a software statement is a JSON Web Token of an issuer the tenant trusts, signed with \
         `RS256`, `PS256` or `ES256` by one of its keys, and not past its time",
    )
    .with_detail(detail)
}

/// The three parts of a statement, read without checking anything.
struct Parts<'a> {
    header_part: &'a str,
    claims_part: &'a str,
    signature_part: &'a str,
    header: Map<String, Value>,
    claims: Map<String, Value>,
}

fn parts(statement: &str) -> Result<Parts<'_>, DomainError> {
    if statement.len() > MAX_SOFTWARE_STATEMENT_BYTES {
        return Err(statement_invalid(
            "the statement is larger than 16 kibibytes",
        ));
    }
    let mut split = statement.split('.');
    let (Some(header_part), Some(claims_part), Some(signature_part), None) =
        (split.next(), split.next(), split.next(), split.next())
    else {
        return Err(statement_invalid(
            "the statement is not a JSON Web Token in compact form",
        ));
    };
    let header = decode_json(header_part)
        .ok_or_else(|| statement_invalid("the header is not a JSON object"))?;
    let claims = decode_json(claims_part)
        .ok_or_else(|| statement_invalid("the claims are not a JSON object"))?;
    Ok(Parts {
        header_part,
        claims_part,
        signature_part,
        header,
        claims,
    })
}

/// The `iss` of a statement, read before anything is checked, only to
/// know whose keys to check it with.
///
/// # Errors
///
/// `oauth.software_statement_invalid` for a statement that is not a JSON
/// Web Token in compact form of at most 16 kibibytes, or whose `iss` is
/// not text.
pub fn statement_issuer(statement: &str) -> Result<String, DomainError> {
    let parts = parts(statement)?;
    match parts.claims.get("iss") {
        Some(Value::String(issuer)) => Ok(issuer.clone()),
        _ => Err(statement_invalid("the statement's `iss` is not text")),
    }
}

/// A moment of the statement, in seconds since 1970, if it has one.
fn moment(claims: &Map<String, Value>, name: &str) -> Result<Option<Timestamp>, DomainError> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_i64()
            .and_then(|seconds| Timestamp::from_unix_timestamp(seconds).ok())
            .map(Some)
            .ok_or_else(|| {
                statement_invalid("a time of the statement is not a whole number of seconds")
            }),
    }
}

/// Checks a statement, whose issuer is one the tenant names, with `keys`,
/// that issuer's: those Hodor keeps, or those at its address. Answers the
/// statement's claims once every check passed.
///
/// # Errors
///
/// `oauth.software_statement_invalid`, whose detail says which rule the
/// statement broke.
pub fn check_software_statement(
    statement: &str,
    keys: &[ClientKey],
    now: Timestamp,
    verifier: &dyn SignatureVerifier,
) -> Result<Map<String, Value>, DomainError> {
    let claims = signed_claims(statement, keys, verifier)?;
    if moment(&claims, "exp")?.is_some_and(|expires| expires + CLOCK_ALLOWANCE <= now) {
        return Err(statement_invalid("the statement has expired"));
    }
    if moment(&claims, "nbf")?.is_some_and(|from| from > now + CLOCK_ALLOWANCE) {
        return Err(statement_invalid("the statement is not valid yet"));
    }
    if moment(&claims, "iat")?.is_some_and(|issued| issued > now + CLOCK_ALLOWANCE) {
        return Err(statement_invalid("the statement was issued in the future"));
    }
    Ok(claims)
}

/// The claims of a JSON Web Token signed by one of `keys`, the keys of an
/// issuer the tenant trusts, once its shape, its algorithm, `RS256`,
/// `PS256` or `ES256`, and its signature are checked; nothing of its times.
/// Shared by software statements and the `login_hint_token` of
/// backchannel authentication, which are signed by the same issuers.
///
/// # Errors
///
/// `oauth.software_statement_invalid`, whose detail says which rule the
/// token broke.
pub(crate) fn signed_claims(
    statement: &str,
    keys: &[ClientKey],
    verifier: &dyn SignatureVerifier,
) -> Result<Map<String, Value>, DomainError> {
    let parts = parts(statement)?;
    let named = parts
        .header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| statement_invalid("the header names no algorithm"))?;
    if named == "none" {
        return Err(statement_invalid("the statement is not signed"));
    }
    let algorithm = SignatureAlgorithm::from_name(named).ok_or_else(|| {
        statement_invalid("the statement is signed with an algorithm that is not accepted")
    })?;
    let signature = URL_SAFE_NO_PAD
        .decode(parts.signature_part)
        .map_err(|_| statement_invalid("the signature is not base64url"))?;
    let key = client_key_for(keys, &parts.header, algorithm).map_err(|choice| {
        statement_invalid(match choice {
            KeyChoice::KidNotText => "the header's `kid` is not text",
            KeyChoice::NoneFits => "no key of the issuer fits the statement",
            KeyChoice::Ambiguous => "the header does not say which of the issuer's keys signed it",
        })
    })?;
    let signed = format!("{}.{}", parts.header_part, parts.claims_part);
    if !verifier.verify(algorithm, &key, signed.as_bytes(), &signature) {
        return Err(statement_invalid("the signature does not verify"));
    }
    Ok(parts.claims)
}

/// A registration's members with a statement's claims in their place:
/// every claim takes the place of the member of its name, but the
/// statement's own claims and a `software_statement` inside it. A body
/// that is not a JSON object is answered as it is, to be refused as
/// metadata.
#[must_use]
pub fn with_statement(body: &Value, claims: &Map<String, Value>) -> Value {
    let Value::Object(members) = body else {
        return body.clone();
    };
    let mut members = members.clone();
    members.remove("software_statement");
    for (name, value) in claims {
        if OWN_CLAIMS.contains(&name.as_str()) || name == "software_statement" {
            continue;
        }
        members.insert(name.clone(), value.clone());
    }
    Value::Object(members)
}

#[cfg(test)]
mod tests;
