//! Public keys of clients, kept as JSON Web Keys: those that prove who
//! they are with `private_key_jwt` (RFC 7523), and those answers are
//! encrypted to (Decision 0096).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{
    Digest, DomainError, KeyManagement, PublicKey, RecipientKey, SignatureAlgorithm, Timestamp,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The most keys a client may have.
pub const MAX_KEYS: usize = 5;
/// The longest key, written as JSON.
const MAX_KEY_BYTES: usize = 8192;
/// The longest key identifier.
const MAX_KEY_ID_LENGTH: usize = 128;
/// The shortest RSA modulus accepted, in bits.
const SHORTEST_RSA_MODULUS: usize = 2048;
/// Members that only a private or a symmetric key has.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A public key of a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientKey {
    /// The `kid` of the key, unique among the client's keys.
    pub key_id: String,
    /// The key, written as compact JSON with its members in order.
    pub jwk: String,
    /// When it was added.
    pub added_at: Timestamp,
}

fn key_invalid(reason: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.client_key_invalid",
        "a client key is a public JSON Web Key with a `kid`: EC on P-256 or P-384, RSA of at \
         least 2048 bits, or Ed25519; one of `use` `enc` is RSA or EC on P-256",
    )
    .with_detail(reason)
}

fn decoded_length(key: &Map<String, Value>, member: &str) -> Result<Vec<u8>, DomainError> {
    let value = key
        .get(member)
        .and_then(Value::as_str)
        .ok_or_else(|| key_invalid("a required member is missing"))?;
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| key_invalid("a member is not base64url"))
}

fn rsa_modulus_bits(modulus: &[u8]) -> usize {
    let mut significant = modulus.iter().skip_while(|byte| **byte == 0);
    match significant.next() {
        None => 0,
        Some(first) => {
            let rest = significant.count();
            rest * 8 + (8 - first.leading_zeros() as usize)
        }
    }
}

/// The signature algorithms each kind of key may be used with.
fn algorithms_for(kind: &str, curve: Option<&str>) -> &'static [&'static str] {
    match (kind, curve) {
        ("EC", Some("P-256")) => &["ES256"],
        ("EC", Some("P-384")) => &["ES384"],
        ("RSA", _) => &["RS256", "PS256"],
        ("OKP", Some("Ed25519")) => &["EdDSA"],
        _ => &[],
    }
}

/// The encryption algorithms each kind of key may receive with.
fn encryption_algorithms_for(kind: &str, curve: Option<&str>) -> &'static [&'static str] {
    match (kind, curve) {
        ("EC", Some("P-256")) => &["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"],
        ("RSA", _) => &["RSA-OAEP", "RSA-OAEP-256"],
        _ => &[],
    }
}

impl ClientKey {
    /// Reads a key as an administrator gives it.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_key_invalid` for anything that is not a
    /// public key of an accepted kind with a usable `kid`, and in
    /// particular for any key with a private part.
    pub fn parse(text: &str, now: Timestamp) -> Result<Self, DomainError> {
        if text.len() > MAX_KEY_BYTES {
            return Err(key_invalid("the key is too long"));
        }
        let value: Value =
            serde_json::from_str(text).map_err(|_| key_invalid("the key is not JSON"))?;
        let Value::Object(key) = value else {
            return Err(key_invalid("the key is not a JSON object"));
        };
        Self::checked(key, true, now)
    }

    /// Reads a key of the `jwks` a client registers itself with: checked as
    /// an administrator's key is, but a key without a `kid` is kept with its
    /// JSON Web Key thumbprint (RFC 7638) as its `key_id`, and left without
    /// a `kid` as it was given. A client that sends one key needs no `kid`,
    /// and signs with it what names none (Decision 0091).
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_key_invalid`, as [`ClientKey::parse`] does, but
    /// for a missing `kid`.
    pub fn registered(
        text: &str,
        now: Timestamp,
        digest: &dyn Digest,
    ) -> Result<Self, DomainError> {
        if text.len() > MAX_KEY_BYTES {
            return Err(key_invalid("the key is too long"));
        }
        let value: Value =
            serde_json::from_str(text).map_err(|_| key_invalid("the key is not JSON"))?;
        let Value::Object(key) = value else {
            return Err(key_invalid("the key is not a JSON object"));
        };
        let mut read = Self::checked(key, false, now)?;
        if read.key_id.is_empty() {
            read.key_id = thumbprint(&read.jwk, digest)?;
        }
        Ok(read)
    }

    /// Reads a key as it was stored, under the name it was stored by: its
    /// `kid`, or, for a key a client registered without one, its thumbprint
    /// (Decision 0091).
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_key_invalid` for a key that breaks the rules
    /// it was stored under, or whose `kid` is not the name it was stored by.
    pub fn stored(key_id: String, text: &str, added_at: Timestamp) -> Result<Self, DomainError> {
        let value: Value =
            serde_json::from_str(text).map_err(|_| key_invalid("the key is not JSON"))?;
        let Value::Object(key) = value else {
            return Err(key_invalid("the key is not a JSON object"));
        };
        let read = Self::checked(key, false, added_at)?;
        if !read.key_id.is_empty() && read.key_id != key_id {
            return Err(key_invalid("the `kid` is not the name the key was kept by"));
        }
        if key_id.is_empty() {
            return Err(key_invalid("the `kid` is missing or unusable"));
        }
        Ok(Self { key_id, ..read })
    }

    /// Reads a key of a set a client publishes at its address: checked as
    /// an administrator's key is, but a key without a `kid` is kept, with
    /// an empty `key_id`, and signs only what names no `kid`. `None` for a
    /// key Hodor would refuse, a key with a private part above all.
    #[must_use]
    pub(crate) fn published(key: &Value, now: Timestamp) -> Option<Self> {
        let Value::Object(key) = key else {
            return None;
        };
        if serde_json::to_string(key).map_or(true, |text| text.len() > MAX_KEY_BYTES) {
            return None;
        }
        Self::checked(key.clone(), false, now).ok()
    }

    fn checked(
        key: Map<String, Value>,
        kid_required: bool,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        if PRIVATE_MEMBERS
            .iter()
            .any(|member| key.contains_key(*member))
        {
            return Err(key_invalid("the key has a private part"));
        }
        let usable = |kid: &&str| {
            !kid.is_empty()
                && kid.chars().count() <= MAX_KEY_ID_LENGTH
                && kid.bytes().all(|b| b.is_ascii_graphic())
        };
        let key_id = match key.get("kid") {
            None if !kid_required => String::new(),
            given => given
                .and_then(Value::as_str)
                .filter(usable)
                .ok_or_else(|| key_invalid("the `kid` is missing or unusable"))?
                .to_owned(),
        };
        let kind = key
            .get("kty")
            .and_then(Value::as_str)
            .ok_or_else(|| key_invalid("the `kty` is missing"))?;
        let curve = key.get("crv").and_then(Value::as_str);
        match (kind, curve) {
            ("EC", Some(curve @ ("P-256" | "P-384"))) => {
                let length = if curve == "P-256" { 32 } else { 48 };
                for member in ["x", "y"] {
                    if decoded_length(&key, member)?.len() != length {
                        return Err(key_invalid("a coordinate has the wrong length"));
                    }
                }
            }
            ("RSA", _) => {
                if rsa_modulus_bits(&decoded_length(&key, "n")?) < SHORTEST_RSA_MODULUS {
                    return Err(key_invalid("the RSA modulus is shorter than 2048 bits"));
                }
                if decoded_length(&key, "e")?.is_empty() {
                    return Err(key_invalid("the RSA exponent is empty"));
                }
            }
            ("OKP", Some("Ed25519")) => {
                if decoded_length(&key, "x")?.len() != 32 {
                    return Err(key_invalid("an Ed25519 key is 32 bytes"));
                }
            }
            _ => return Err(key_invalid("the kind of key is not accepted")),
        }
        let usage = match key.get("use") {
            None => None,
            Some(Value::String(usage)) if usage == "sig" || usage == "enc" => Some(usage.as_str()),
            Some(_) => {
                return Err(key_invalid(
                    "the key is neither for signatures nor for encryption",
                ));
            }
        };
        if usage == Some("enc") && encryption_algorithms_for(kind, curve).is_empty() {
            return Err(key_invalid("a key for encryption is RSA or EC on P-256"));
        }
        if let Some(algorithm) = key.get("alg") {
            let fits = algorithm.as_str().is_some_and(|name| {
                let signs = algorithms_for(kind, curve).contains(&name);
                let receives = encryption_algorithms_for(kind, curve).contains(&name);
                match usage {
                    Some("sig") => signs,
                    Some(_) => receives,
                    None => signs || receives,
                }
            });
            if !fits {
                return Err(key_invalid("the `alg` does not fit the key"));
            }
        }
        // Written with its members in order, so that the same key is always
        // the same text, however it was given or stored.
        let ordered: BTreeMap<String, Value> = key.into_iter().collect();
        let jwk = serde_json::to_string(&ordered)
            .map_err(|_| key_invalid("the key cannot be written as JSON"))?;
        Ok(Self {
            key_id,
            jwk,
            added_at: now,
        })
    }
}

/// The JSON Web Key thumbprint of `jwk`, a key already checked (RFC 7638):
/// the SHA-256 of its required members, written in order without spaces,
/// in base64url.
fn thumbprint(jwk: &str, digest: &dyn Digest) -> Result<String, DomainError> {
    let key: Map<String, Value> =
        serde_json::from_str(jwk).map_err(|_| key_invalid("the key is not JSON"))?;
    let required: &[&str] = match key.get("kty").and_then(Value::as_str) {
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("RSA") => &["e", "kty", "n"],
        Some("OKP") => &["crv", "kty", "x"],
        _ => return Err(key_invalid("the kind of key is not accepted")),
    };
    let members: BTreeMap<&str, &Value> = required
        .iter()
        .filter_map(|name| key.get(*name).map(|value| (*name, value)))
        .collect();
    let written = serde_json::to_string(&members)
        .map_err(|_| key_invalid("the key cannot be written as JSON"))?;
    Ok(URL_SAFE_NO_PAD.encode(digest.sha256(written.as_bytes())))
}

impl ClientKey {
    /// Whether the key is for encryption alone, its `use` being `enc`: it
    /// checks no signature.
    #[must_use]
    pub fn is_for_encryption_only(&self) -> bool {
        member_of(&self.jwk, "use").as_deref() == Some("enc")
    }

    /// The key, as the kernel's encryption reads it, when an answer may be
    /// encrypted to it with `algorithm`: of the kind the algorithm needs,
    /// of `use` `enc` or none, and of the algorithm as its `alg` when it
    /// has one.
    #[must_use]
    pub fn encryption_key(&self, algorithm: KeyManagement) -> Option<RecipientKey> {
        let key: Map<String, Value> = serde_json::from_str(&self.jwk).ok()?;
        if key
            .get("use")
            .is_some_and(|usage| usage.as_str() != Some("enc"))
        {
            return None;
        }
        if key
            .get("alg")
            .is_some_and(|given| given.as_str() != Some(algorithm.as_str()))
        {
            return None;
        }
        let public = public_key_of(&key)?;
        algorithm.fits(&public).then(|| RecipientKey {
            key_id: key.get("kid").and_then(Value::as_str).map(str::to_owned),
            key: public,
        })
    }

    /// The key, as the kernel's signature checking reads it, when it can
    /// have made a signature of `algorithm`: of the kind the algorithm
    /// needs, and of the key's own `alg` when it has one. Keys on P-384 and
    /// Ed25519 are kept but fit no algorithm Hodor checks yet.
    #[must_use]
    pub fn verifying_key(&self, algorithm: SignatureAlgorithm) -> Option<PublicKey> {
        verifying_key_of(&self.jwk, algorithm)
    }
}

/// The key a JSON Web Key `jwk`, written as JSON, checks signatures of
/// `algorithm` with, if it fits: a P-256 key for `ES256`, an RSA key for
/// `RS256` and `PS256`, and the key's own `alg` when it has one. Used for
/// a client's keys and for the keys of a trust domain's bundle.
#[must_use]
pub(crate) fn verifying_key_of(jwk: &str, algorithm: SignatureAlgorithm) -> Option<PublicKey> {
    let key: Map<String, Value> = serde_json::from_str(jwk).ok()?;
    if key.get("use").and_then(Value::as_str) == Some("enc") {
        return None;
    }
    let named = match algorithm {
        SignatureAlgorithm::Es256 => "ES256",
        SignatureAlgorithm::Rs256 => "RS256",
        SignatureAlgorithm::Ps256 => "PS256",
        // No client key is read for EdDSA yet: the kernel checks it for a
        // tenant's own keys only.
        SignatureAlgorithm::EdDsa => return None,
    };
    if key
        .get("alg")
        .is_some_and(|given| given.as_str() != Some(named))
    {
        return None;
    }
    let public = public_key_of(&key)?;
    algorithm.fits(&public).then_some(public)
}

/// The public key of a JSON Web Key read as a map: a P-256 key or an RSA
/// key, the kinds Hodor checks signatures and encrypts with.
fn public_key_of(key: &Map<String, Value>) -> Option<PublicKey> {
    let member = |name: &str| {
        key.get(name)
            .and_then(Value::as_str)
            .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())
    };
    match (
        key.get("kty").and_then(Value::as_str),
        key.get("crv").and_then(Value::as_str),
    ) {
        (Some("EC"), Some("P-256")) => Some(PublicKey::P256 {
            x: member("x")?,
            y: member("y")?,
        }),
        (Some("RSA"), _) => Some(PublicKey::Rsa {
            modulus: member("n")?,
            exponent: member("e")?,
        }),
        _ => None,
    }
}

/// A member of `jwk`, written as JSON, that is a string.
fn member_of(jwk: &str, name: &str) -> Option<String> {
    let key: Map<String, Value> = serde_json::from_str(jwk).ok()?;
    key.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// The key an answer is encrypted to with `algorithm`, among `keys` in the
/// order kept or published: the first of `use` `enc` that fits, otherwise
/// the first without `use` that does. See
/// `docs/architecture/contexts/oauth.md`, "Encrypted answers".
#[must_use]
pub(crate) fn recipient_among(
    keys: &[ClientKey],
    algorithm: KeyManagement,
) -> Option<RecipientKey> {
    keys.iter()
        .filter(|key| key.is_for_encryption_only())
        .chain(keys.iter().filter(|key| !key.is_for_encryption_only()))
        .find_map(|key| key.encryption_key(algorithm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    /// The modulus of the key of RFC 7638, section 3.1.
    const RFC_7638_MODULUS: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    /// SHA-256 of the one text RFC 7638 hashes, and of nothing else.
    struct Rfc7638;

    impl Digest for Rfc7638 {
        fn sha256(&self, data: &[u8]) -> [u8; 32] {
            assert_eq!(
                std::str::from_utf8(data).expect("text"),
                format!(r#"{{"e":"AQAB","kty":"RSA","n":"{RFC_7638_MODULUS}"}}"#)
            );
            [
                55, 54, 203, 177, 120, 124, 184, 48, 156, 119, 238, 140, 55, 5, 197, 225, 111, 251,
                158, 133, 151, 21, 144, 31, 30, 76, 89, 177, 17, 130, 245, 123,
            ]
        }
        fn sha512(&self, _data: &[u8]) -> [u8; 64] {
            unreachable!("a thumbprint is SHA-256")
        }
    }

    #[test]
    fn a_registered_key_without_a_kid_is_kept_by_its_thumbprint() {
        let given =
            json!({"kty": "RSA", "e": "AQAB", "n": RFC_7638_MODULUS, "alg": "RS256", "use": "sig"});
        let key = ClientKey::registered(&given.to_string(), NOW, &Rfc7638).expect("kept");
        assert_eq!(key.key_id, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
        // Kept as it was given, without a `kid`, so that it signs what
        // names none.
        assert!(!key.jwk.contains("kid"), "{}", key.jwk);
        // A `kid` given is kept, and one that is unusable still refused.
        let mut named = given.clone();
        named["kid"] = json!("mine");
        assert_eq!(
            ClientKey::registered(&named.to_string(), NOW, &Rfc7638)
                .expect("kept")
                .key_id,
            "mine"
        );
        named["kid"] = json!("");
        assert!(ClientKey::registered(&named.to_string(), NOW, &Rfc7638).is_err());
        // An administrator's key still needs one.
        assert!(ClientKey::parse(&given.to_string(), NOW).is_err());
        // Read back as it was stored, by the name it was kept by.
        let back = ClientKey::stored(key.key_id.clone(), &key.jwk, NOW).expect("read back");
        assert_eq!(back, key);
        let named = ClientKey::parse(
            &json!({"kty": "RSA", "e": "AQAB", "n": RFC_7638_MODULUS, "kid": "mine"}).to_string(),
            NOW,
        )
        .expect("named");
        assert!(ClientKey::stored("other".to_owned(), &named.jwk, NOW).is_err());
        assert!(ClientKey::stored(String::new(), &key.jwk, NOW).is_err());
    }

    fn encoded(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn p256() -> Value {
        json!({"kty": "EC", "crv": "P-256", "kid": "one", "x": encoded(&[1; 32]), "y": encoded(&[2; 32])})
    }

    fn rsa(bits: usize) -> Value {
        let mut modulus = vec![0xff_u8; bits / 8];
        modulus.insert(0, 0);
        json!({"kty": "RSA", "kid": "rsa", "n": encoded(&modulus), "e": "AQAB"})
    }

    fn parse(value: &Value) -> Result<ClientKey, DomainError> {
        ClientKey::parse(&value.to_string(), NOW)
    }

    #[test]
    fn the_accepted_kinds_of_public_key_are_kept() {
        let ed25519 = json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": encoded(&[3; 32]), "alg": "EdDSA", "use": "sig"});
        let p384 = json!({"kty": "EC", "crv": "P-384", "kid": "p384", "x": encoded(&[1; 48]), "y": encoded(&[2; 48]), "alg": "ES384"});
        for key in [p256(), rsa(2048), rsa(4096), ed25519, p384] {
            let parsed = parse(&key).expect("accepted");
            assert_eq!(Some(parsed.key_id.as_str()), key["kid"].as_str());
            let stored: Value = serde_json::from_str(&parsed.jwk).expect("json");
            assert_eq!(stored, key);
        }
    }

    #[test]
    fn a_key_with_a_private_part_is_never_kept() {
        for member in PRIVATE_MEMBERS {
            let mut key = p256();
            key[member] = json!(encoded(&[4; 32]));
            let error = parse(&key).expect_err(member);
            assert_eq!(error.code(), "oauth.client_key_invalid");
            assert_eq!(error.detail(), Some("the key has a private part"));
        }
    }

    #[test]
    fn a_key_that_breaks_a_rule_is_refused() {
        let mut cases = Vec::new();
        cases.push(rsa(1024));
        cases.push(rsa(2040));
        let mut no_kid = p256();
        no_kid.as_object_mut().expect("object").remove("kid");
        cases.push(no_kid);
        let mut empty_kid = p256();
        empty_kid["kid"] = json!("");
        cases.push(empty_kid);
        let mut long_kid = p256();
        long_kid["kid"] = json!("k".repeat(129));
        cases.push(long_kid);
        let mut short_coordinate = p256();
        short_coordinate["x"] = json!(encoded(&[1; 31]));
        cases.push(short_coordinate);
        let mut wrong_curve = p256();
        wrong_curve["crv"] = json!("P-521");
        cases.push(wrong_curve);
        let mut other_use = p256();
        other_use["use"] = json!("wrap");
        cases.push(other_use);
        cases.push(
            json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": encoded(&[3; 32]), "use": "enc"}),
        );
        let mut signature_algorithm_for_encryption = p256();
        signature_algorithm_for_encryption["use"] = json!("enc");
        signature_algorithm_for_encryption["alg"] = json!("ES256");
        cases.push(signature_algorithm_for_encryption);
        let mut encryption_algorithm_for_signatures = rsa(2048);
        encryption_algorithm_for_signatures["use"] = json!("sig");
        encryption_algorithm_for_signatures["alg"] = json!("RSA-OAEP");
        cases.push(encryption_algorithm_for_signatures);
        let mut refused_algorithm = rsa(2048);
        refused_algorithm["alg"] = json!("RSA1_5");
        cases.push(refused_algorithm);
        let mut wrong_algorithm = p256();
        wrong_algorithm["alg"] = json!("RS256");
        cases.push(wrong_algorithm);
        let mut none_algorithm = rsa(2048);
        none_algorithm["alg"] = json!("none");
        cases.push(none_algorithm);
        cases.push(json!({"kty": "oct", "kid": "symmetric"}));
        cases.push(json!(["not", "an", "object"]));
        let mut not_base64 = p256();
        not_base64["y"] = json!("***");
        cases.push(not_base64);
        for key in cases {
            let error = parse(&key).expect_err(&key.to_string());
            assert_eq!(error.code(), "oauth.client_key_invalid", "{key}");
        }
        assert!(ClientKey::parse("not json", NOW).is_err());
        assert!(ClientKey::parse(&" ".repeat(MAX_KEY_BYTES + 1), NOW).is_err());
    }

    #[test]
    fn a_key_verifies_only_the_algorithms_it_fits() {
        let p256 = parse(&p256()).expect("accepted");
        assert!(matches!(
            p256.verifying_key(SignatureAlgorithm::Es256),
            Some(PublicKey::P256 { .. })
        ));
        assert!(p256.verifying_key(SignatureAlgorithm::Rs256).is_none());
        let rsa_key = parse(&rsa(2048)).expect("accepted");
        assert!(rsa_key.verifying_key(SignatureAlgorithm::Rs256).is_some());
        assert!(rsa_key.verifying_key(SignatureAlgorithm::Ps256).is_some());
        assert!(rsa_key.verifying_key(SignatureAlgorithm::Es256).is_none());
        let mut only_pss = rsa(2048);
        only_pss["alg"] = json!("PS256");
        let only_pss = parse(&only_pss).expect("accepted");
        assert!(only_pss.verifying_key(SignatureAlgorithm::Rs256).is_none());
        assert!(only_pss.verifying_key(SignatureAlgorithm::Ps256).is_some());
        let ed25519 =
            parse(&json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": encoded(&[3; 32])}))
                .expect("accepted");
        for algorithm in [
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::Rs256,
            SignatureAlgorithm::Ps256,
        ] {
            assert!(ed25519.verifying_key(algorithm).is_none());
        }
    }

    #[test]
    fn a_key_for_encryption_checks_no_signature_and_receives_what_fits_it() {
        let mut point = p256();
        point["use"] = json!("enc");
        let point = parse(&point).expect("accepted");
        assert!(point.is_for_encryption_only());
        assert!(point.verifying_key(SignatureAlgorithm::Es256).is_none());
        assert!(point.encryption_key(KeyManagement::EcdhEs).is_some());
        assert!(point.encryption_key(KeyManagement::EcdhEsA256Kw).is_some());
        assert!(point.encryption_key(KeyManagement::RsaOaep).is_none());
        assert_eq!(
            point
                .encryption_key(KeyManagement::EcdhEs)
                .expect("fits")
                .key_id
                .as_deref(),
            Some("one")
        );

        let mut signing = p256();
        signing["use"] = json!("sig");
        let signing = parse(&signing).expect("accepted");
        assert!(signing.encryption_key(KeyManagement::EcdhEs).is_none());

        let mut only_oaep = rsa(2048);
        only_oaep["alg"] = json!("RSA-OAEP-256");
        let only_oaep = parse(&only_oaep).expect("accepted");
        assert!(
            only_oaep
                .encryption_key(KeyManagement::RsaOaep256)
                .is_some()
        );
        assert!(only_oaep.encryption_key(KeyManagement::RsaOaep).is_none());
        assert!(only_oaep.verifying_key(SignatureAlgorithm::Rs256).is_none());

        // A key that says `enc` comes before one that says nothing.
        let unmarked = parse(&rsa(2048)).expect("accepted");
        let mut marked = rsa(3072);
        marked["kid"] = json!("marked");
        marked["use"] = json!("enc");
        let marked = parse(&marked).expect("accepted");
        let chosen =
            recipient_among(&[unmarked.clone(), marked], KeyManagement::RsaOaep).expect("a key");
        assert_eq!(chosen.key_id.as_deref(), Some("marked"));
        let chosen = recipient_among(&[unmarked, signing], KeyManagement::RsaOaep).expect("a key");
        assert_eq!(chosen.key_id.as_deref(), Some("rsa"));
        assert!(recipient_among(&[only_oaep], KeyManagement::EcdhEs).is_none());
    }

    #[test]
    fn the_modulus_is_measured_without_its_leading_zeros() {
        assert_eq!(rsa_modulus_bits(&[0, 0, 0x80, 0]), 16);
        assert_eq!(rsa_modulus_bits(&[0x01]), 1);
        assert_eq!(rsa_modulus_bits(&[0, 0]), 0);
    }
}
