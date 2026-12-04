//! DPoP (RFC 9449): a proof that the sender of a request holds a key, the
//! thumbprint that names the key (RFC 7638), and the rules a proof must
//! meet before anything it says is used.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "DPoP", Decision
//! 0053, Decision 0086 and Decision 0090.

use crate::domain::key::{ClientKey, verifying_key_of};
use crate::domain::token::decode_json;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{Digest, SignatureAlgorithm, SignatureVerifier, Timestamp};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;
use time::Duration;

/// The header a proof comes in.
pub const DPOP_HEADER: &str = "DPoP";
/// The member of `cnf` that names a key by its thumbprint (RFC 9449,
/// section 6.1).
pub const KEY_THUMBPRINT_MEMBER: &str = "jkt";
/// The `typ` of a proof.
const PROOF_TYPE: &str = "dpop+jwt";
/// The longest proof read, in bytes.
pub const MAX_PROOF_BYTES: usize = 4096;
/// How far a proof's `iat` may be from Hodor's clock, either way.
pub const PROOF_WINDOW: Duration = Duration::seconds(60);
/// The longest `jti` of a proof.
pub const MAX_PROOF_ID_LENGTH: usize = 64;
/// The longest `nonce` of a proof read. Hodor's nonces have 43
/// characters; a longer one is no nonce of Hodor's.
pub const MAX_NONCE_LENGTH: usize = 64;
/// How long one nonce is the current one: a nonce is of a five-minute
/// window, and the one before the current is accepted too.
pub const NONCE_WINDOW: Duration = Duration::minutes(5);
/// The header that carries the nonce a refused proof must use.
pub const NONCE_HEADER: &str = "DPoP-Nonce";
/// The algorithms of a proof Hodor checks, as discovery names them.
pub const PROOF_ALGORITHMS: [&str; 3] = ["ES256", "PS256", "RS256"];

/// The SHA-256 of a key's required members, as RFC 7638 writes them: what
/// a bound token's `jkt` names.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyThumbprint([u8; 32]);

impl KeyThumbprint {
    /// A thumbprint as it was stored.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads `jkt`, or a `dpop_jkt` parameter: 32 bytes in base64url
    /// without padding, 43 characters.
    #[must_use]
    pub fn from_jkt(text: &str) -> Option<Self> {
        if text.len() != 43 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }

    /// The thumbprint of a public JSON Web Key: the SHA-256 of its
    /// required members, in the order of their names, as JSON without
    /// spaces. `None` for a kind of key without a thumbprint here.
    #[must_use]
    pub fn of_key(key: &Map<String, Value>, digest: &dyn Digest) -> Option<Self> {
        let kind = key.get("kty").and_then(Value::as_str)?;
        let members: &[&str] = match kind {
            "EC" => &["crv", "kty", "x", "y"],
            "RSA" => &["e", "kty", "n"],
            "OKP" => &["crv", "kty", "x"],
            _ => return None,
        };
        let mut required = BTreeMap::new();
        for member in members {
            required.insert(*member, key.get(*member).and_then(Value::as_str)?);
        }
        let written = serde_json::to_string(&required).ok()?;
        Some(Self(digest.sha256(written.as_bytes())))
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// As `jkt` writes it: base64url without padding.
    #[must_use]
    pub fn as_jkt(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl serde::Serialize for KeyThumbprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_jkt())
    }
}

impl<'de> serde::Deserialize<'de> for KeyThumbprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_jkt(&text).ok_or_else(|| serde::de::Error::custom("not a key thumbprint"))
    }
}

impl fmt::Debug for KeyThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyThumbprint")
            .field(&self.as_jkt())
            .finish()
    }
}

/// What a proof must match: the request it came with.
#[derive(Debug, Clone, Copy)]
pub struct ProofExpectation<'a> {
    /// The request's method, `POST` or `GET`.
    pub method: &'a str,
    /// The address of the endpoint the request reached, built from the
    /// public address, without query or fragment.
    pub address: &'a str,
    /// The same endpoint at the second public address, of the endpoints
    /// for mutual TLS, when the operator gives one: a proof may name either,
    /// since Hodor does not tell the two apart.
    pub alias: Option<&'a str>,
    /// At a resource, the access token presented with the proof, whose
    /// hash `ath` must be. `None` at the token and pushed request
    /// endpoints, where `ath` is not read.
    pub access_token: Option<&'a str>,
    /// The time.
    pub now: Timestamp,
}

/// A proof whose every check passed, but which has not been remembered
/// yet: until it is, it may be a replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedProof {
    /// The thumbprint of the key that signed it.
    pub key: KeyThumbprint,
    /// Its `jti`.
    pub proof_id: String,
    /// Until when it must be remembered: the last moment its `iat` is
    /// accepted.
    pub remember_until: Timestamp,
    /// Its `nonce`, when it carries one of at most [`MAX_NONCE_LENGTH`]
    /// characters. Read only once the signature held; whether it is one in
    /// force is the tenant's to say.
    pub nonce: Option<String>,
}

/// Why a proof is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofRefusal {
    /// It fails a check: `invalid_dpop_proof`. The reason is for Hodor's
    /// log.
    Invalid(&'static str),
    /// It passed every check but carries no nonce in force, in a tenant
    /// that asks for one: `use_dpop_nonce`, with the current nonce.
    UseNonce,
}

impl ProofRefusal {
    /// Why, for Hodor's log.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Invalid(reason) => reason,
            Self::UseNonce => "the proof carries no nonce in force",
        }
    }
}

/// The number of the nonce window `at` falls in: whole windows since the
/// Unix epoch.
#[must_use]
pub fn nonce_window(at: Timestamp) -> i64 {
    at.unix_timestamp().div_euclid(NONCE_WINDOW.whole_seconds())
}

/// The hash a proof's `ath` must be for `access_token`: its SHA-256, in
/// base64url without padding.
#[must_use]
pub fn proof_access_token_hash(access_token: &str, digest: &dyn Digest) -> String {
    URL_SAFE_NO_PAD.encode(digest.sha256(access_token.as_bytes()))
}

/// The address of a proof's `htu` without its query and fragment, written
/// as RFC 9449, section 4.3, compares it: by the syntax-based and
/// scheme-based normalization of RFC 3986, sections 6.2.2 and 6.2.3. The
/// scheme and the host in lower case, the default port of the scheme left
/// out, an empty path as `/`, percent-encoded unreserved characters decoded
/// and every other percent-encoding in upper case. A path's dot segments
/// are not removed: an address of Hodor has none, so an `htu` with one is
/// another address.
fn without_query(address: &str) -> String {
    let end = address.find(['?', '#']).unwrap_or(address.len());
    let address = &address[..end];
    let Some((scheme, rest)) = address.split_once("://") else {
        return address.to_owned();
    };
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let mut authority = authority.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => Some(":443"),
        "http" => Some(":80"),
        _ => None,
    };
    if let Some(port) = default_port
        && authority.ends_with(port)
    {
        authority.truncate(authority.len() - port.len());
    }
    let path = if path.is_empty() { "/" } else { path };
    format!("{scheme}://{authority}{}", percent_normalized(path))
}

/// `text` with its percent-encoded unreserved characters decoded and every
/// other percent-encoding in upper case (RFC 3986, sections 6.2.2.1 and
/// 6.2.2.2).
fn percent_normalized(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut written = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        let encoded = (bytes[at] == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        match encoded {
            Some(byte) if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) => {
                written.push(char::from(byte));
                at += 3;
            }
            Some(byte) => {
                written.push_str(&format!("%{byte:02X}"));
                at += 3;
            }
            None => {
                let next = text[at..].chars().next().unwrap_or_default();
                written.push(next);
                at += next.len_utf8().max(1);
            }
        }
    }
    written
}

/// Checks a proof against the request it came with, in the order the
/// OAuth context's "DPoP" gives. Nothing the proof says is used before
/// its signature has been checked with the key in its header.
///
/// # Errors
///
/// Returns why the proof is refused, for Hodor's log.
pub fn check_proof(
    proof: &str,
    expected: &ProofExpectation<'_>,
    digest: &dyn Digest,
    verifier: &dyn SignatureVerifier,
) -> Result<CheckedProof, &'static str> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err("the proof is too large");
    }
    let parts: Vec<&str> = proof.split('.').collect();
    let [header_part, claims_part, signature_part] = parts.as_slice() else {
        return Err("the proof is not three parts");
    };
    let header = decode_json(header_part).ok_or("the proof's header is malformed")?;
    if header.get("typ").and_then(Value::as_str) != Some(PROOF_TYPE) {
        return Err("the proof's typ is not dpop+jwt");
    }
    let algorithm = header
        .get("alg")
        .and_then(Value::as_str)
        .filter(|name| PROOF_ALGORITHMS.contains(name))
        .and_then(SignatureAlgorithm::from_name)
        .ok_or("the proof names an algorithm Hodor does not check")?;
    let Some(Value::Object(jwk)) = header.get("jwk") else {
        return Err("the proof's header holds no jwk");
    };
    // Read as a client's key is: a key with a private part, of a kind
    // Hodor does not take, or too weak, is refused here.
    let key = ClientKey::published(&Value::Object(jwk.clone()), expected.now)
        .ok_or("the proof's jwk is not a public key Hodor accepts")?;
    let public = verifying_key_of(&key.jwk, algorithm)
        .ok_or("the proof's jwk does not fit its algorithm")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_part)
        .map_err(|_| "the proof's signature is malformed")?;
    let signed = format!("{header_part}.{claims_part}");
    if !verifier.verify(algorithm, &public, signed.as_bytes(), &signature) {
        return Err("the proof's signature does not verify");
    }
    let thumbprint =
        KeyThumbprint::of_key(jwk, digest).ok_or("the proof's jwk has no thumbprint")?;

    // Only now is anything the proof says used.
    let claims = decode_json(claims_part).ok_or("the proof's claims are malformed")?;
    if claims.get("htm").and_then(Value::as_str) != Some(expected.method) {
        return Err("the proof is for another method");
    }
    let address = claims
        .get("htu")
        .and_then(Value::as_str)
        .ok_or("the proof names no address")?;
    let named = without_query(address);
    if named != without_query(expected.address)
        && expected
            .alias
            .is_none_or(|alias| named != without_query(alias))
    {
        return Err("the proof is for another address");
    }
    let issued_at = claims
        .get("iat")
        .and_then(Value::as_i64)
        .and_then(|seconds| Timestamp::from_unix_timestamp(seconds).ok())
        .ok_or("the proof does not say when it was made")?;
    if (issued_at - expected.now).abs() > PROOF_WINDOW {
        return Err("the proof was made too long ago or too far ahead");
    }
    let proof_id = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.chars().count() <= MAX_PROOF_ID_LENGTH)
        .ok_or("the proof's jti is missing or too long")?;
    if let Some(token) = expected.access_token {
        let hash = claims
            .get("ath")
            .and_then(Value::as_str)
            .ok_or("the proof does not name the access token")?;
        if hash != proof_access_token_hash(token, digest) {
            return Err("the proof names another access token");
        }
    }
    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|nonce| !nonce.is_empty() && nonce.len() <= MAX_NONCE_LENGTH)
        .map(str::to_owned);
    Ok(CheckedProof {
        key: thumbprint,
        proof_id: proof_id.to_owned(),
        remember_until: issued_at + PROOF_WINDOW,
        nonce,
    })
}

#[cfg(test)]
mod tests;
