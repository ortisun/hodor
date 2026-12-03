//! Bound access tokens: to a certificate (RFC 8705), by the thumbprint of
//! the certificate a request came with, and to a key (RFC 9449), by the
//! thumbprint of the key of the request's DPoP proof; the `cnf` claim that
//! binds a token to either or both, and the check of a bound token.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Certificate-bound
//! access tokens" and "DPoP", Decision 0057 and Decision 0086.

use crate::domain::dpop::{KEY_THUMBPRINT_MEMBER, KeyThumbprint};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::Digest;
use serde_json::{Value, json};
use std::fmt;

/// The claim that binds a token to a key or a certificate (RFC 7800).
pub const CONFIRMATION_CLAIM: &str = "cnf";
/// The member of `cnf` that names a certificate by its SHA-256 (RFC 8705,
/// section 3.1).
pub const CERTIFICATE_THUMBPRINT_MEMBER: &str = "x5t#S256";

/// The SHA-256 of a certificate's DER encoding: what a bound token's
/// `x5t#S256` names.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateThumbprint([u8; 32]);

impl CertificateThumbprint {
    /// The thumbprint of a certificate, given in DER.
    #[must_use]
    pub fn of_certificate(der: &[u8], digest: &dyn Digest) -> Self {
        Self(digest.sha256(der))
    }

    /// A thumbprint as it was stored.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Reads Envoy's `Hash`: the SHA-256 of the certificate in
    /// hexadecimal, 64 digits of either case. Anything else reads as
    /// nothing.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return None;
        }
        let value = |digit: u8| char::from(digit).to_digit(16);
        let mut bytes = [0_u8; 32];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            let high = value(*high)?;
            let low = value(*low)?;
            *byte = u8::try_from(high * 16 + low).ok()?;
        }
        Some(Self(bytes))
    }

    /// Reads `x5t#S256`: 32 bytes in base64url without padding.
    #[must_use]
    pub fn from_x5t(text: &str) -> Option<Self> {
        if text.len() != 43 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
        <[u8; 32]>::try_from(bytes).ok().map(Self)
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// As `x5t#S256` writes it: base64url without padding.
    #[must_use]
    pub fn as_x5t(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// The `cnf` claim that binds a token to this certificate.
    #[must_use]
    pub fn confirmation(&self) -> Value {
        json!({ CERTIFICATE_THUMBPRINT_MEMBER: self.as_x5t() })
    }
}

impl fmt::Debug for CertificateThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertificateThumbprint")
            .field(&self.as_x5t())
            .finish()
    }
}

/// What a token is bound to when it is issued: the certificate of its
/// request, the key of its request's proof, both, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Binding {
    /// The certificate, for a client that asks for certificate-bound
    /// tokens.
    pub certificate: Option<CertificateThumbprint>,
    /// The key of the request's DPoP proof.
    pub key: Option<KeyThumbprint>,
}

impl Binding {
    /// Bound to nothing.
    pub const NONE: Self = Self {
        certificate: None,
        key: None,
    };

    /// Bound to the certificate of `certificate`, if any, alone.
    #[must_use]
    pub const fn to_certificate(certificate: Option<CertificateThumbprint>) -> Self {
        Self {
            certificate,
            key: None,
        }
    }

    /// The `cnf` claim that binds a token to it: a member for each part,
    /// or nothing for a token bound to nothing.
    #[must_use]
    pub fn confirmation(&self) -> Option<Value> {
        let mut members = serde_json::Map::new();
        if let Some(certificate) = &self.certificate {
            members.insert(
                CERTIFICATE_THUMBPRINT_MEMBER.to_owned(),
                Value::String(certificate.as_x5t()),
            );
        }
        if let Some(key) = &self.key {
            members.insert(
                KEY_THUMBPRINT_MEMBER.to_owned(),
                Value::String(key.as_jkt()),
            );
        }
        (!members.is_empty()).then_some(Value::Object(members))
    }

    /// The `token_type` an access token bound like this is answered with:
    /// `DPoP` for one bound to a key, `Bearer` otherwise.
    #[must_use]
    pub const fn token_type(&self) -> &'static str {
        if self.key.is_some() { "DPoP" } else { "Bearer" }
    }
}

/// What a request presenting a token showed of what it holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct Presented<'a> {
    /// The thumbprint of the certificate the request came with.
    pub certificate: Option<&'a CertificateThumbprint>,
    /// The thumbprint of the key of the request's DPoP proof, when the
    /// token was presented with the `DPoP` scheme and its proof passed.
    pub key: Option<&'a KeyThumbprint>,
}

/// Whether a token whose `cnf` is `confirmation` may be used by a request
/// that came with the certificate of `presented`, and no proof. A token
/// without `cnf` is bound to nothing and may always be; a bound one only
/// as [`check_binding`] says.
///
/// # Errors
///
/// The reason it may not, for Hodor's log.
pub fn check_confirmation(
    confirmation: Option<&Value>,
    presented: Option<&CertificateThumbprint>,
) -> Result<(), &'static str> {
    check_binding(
        confirmation,
        Presented {
            certificate: presented,
            key: None,
        },
    )
}

/// Whether a token whose `cnf` is `confirmation` may be used by a request
/// that showed `presented`. Every member of `cnf` must be shown: the
/// certificate by the request's own, compared byte for byte, the key by a
/// proof of it. A token bound to a key is never used without a proof, and
/// a proof never stands for a binding the token does not have. A `cnf`
/// Hodor cannot read is never taken as no binding.
///
/// # Errors
///
/// The reason it may not, for Hodor's log.
pub fn check_binding(
    confirmation: Option<&Value>,
    presented: Presented<'_>,
) -> Result<(), &'static str> {
    let Some(confirmation) = confirmation else {
        return match presented.key {
            None => Ok(()),
            Some(_) => Err("the token is bound to no key, and was presented as DPoP"),
        };
    };
    let Some(members) = confirmation.as_object() else {
        return Err("the token is bound in a way that cannot be checked");
    };
    let read = |name: &str| members.get(name).map(|value| value.as_str());
    let certificate = match read(CERTIFICATE_THUMBPRINT_MEMBER) {
        None => None,
        Some(text) => Some(
            text.and_then(CertificateThumbprint::from_x5t)
                .ok_or("the token is bound in a way that cannot be checked")?,
        ),
    };
    let key = match read(KEY_THUMBPRINT_MEMBER) {
        None => None,
        Some(text) => Some(
            text.and_then(KeyThumbprint::from_jkt)
                .ok_or("the token is bound in a way that cannot be checked")?,
        ),
    };
    if certificate.is_none() && key.is_none() {
        return Err("the token is bound in a way that cannot be checked");
    }
    if let Some(bound) = certificate {
        match presented.certificate {
            None => {
                return Err("the token is bound to a certificate and the request came with none");
            }
            Some(shown) if *shown == bound => {}
            Some(_) => return Err("the token is bound to another certificate"),
        }
    }
    match (key, presented.key) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err("the token is bound to no key, and was presented as DPoP"),
        (Some(_), None) => Err("the token is bound to a key, and was presented without a proof"),
        (Some(bound), Some(shown)) if *shown == bound => Ok(()),
        (Some(_), Some(_)) => Err("the token is bound to another key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::random::testing::FakeDigest;

    #[test]
    fn a_thumbprint_is_written_as_base64url_and_read_back() {
        let thumbprint = CertificateThumbprint::of_certificate(b"a certificate", &FakeDigest);
        let written = thumbprint.as_x5t();
        assert_eq!(written.len(), 43);
        assert!(!written.contains('='));
        assert_eq!(CertificateThumbprint::from_x5t(&written), Some(thumbprint));
        assert_eq!(
            thumbprint.confirmation(),
            json!({ "x5t#S256": written.clone() })
        );
        for refused in ["", "AAAA", &format!("{written}="), &written[1..]] {
            assert_eq!(CertificateThumbprint::from_x5t(refused), None, "{refused}");
        }
    }

    #[test]
    fn envoy_s_hash_is_64_hexadecimal_digits() {
        let hex = "00ff10AbcdEF".to_owned() + &"0".repeat(52);
        let read = CertificateThumbprint::from_hex(&hex).expect("a hash");
        assert_eq!(&read.as_bytes()[..6], &[0x00, 0xff, 0x10, 0xab, 0xcd, 0xef]);
        for refused in [
            "",
            "abc",
            "0a1b",
            &"0".repeat(63),
            &"0".repeat(65),
            &("g".to_owned() + &"0".repeat(63)),
            &("+".to_owned() + &"0".repeat(63)),
        ] {
            assert_eq!(CertificateThumbprint::from_hex(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_bound_token_needs_its_own_certificate() {
        let mine = CertificateThumbprint::from_bytes([7; 32]);
        let other = CertificateThumbprint::from_bytes([8; 32]);
        let bound = mine.confirmation();
        assert_eq!(check_confirmation(Some(&bound), Some(&mine)), Ok(()));
        assert!(check_confirmation(Some(&bound), None).is_err());
        assert!(check_confirmation(Some(&bound), Some(&other)).is_err());
        // A token bound to nothing goes with or without a certificate.
        assert_eq!(check_confirmation(None, None), Ok(()));
        assert_eq!(check_confirmation(None, Some(&other)), Ok(()));
        // A binding Hodor cannot read is never taken as no binding.
        for unreadable in [
            json!({}),
            json!({ "jkt": "abc" }),
            json!({ "x5t#S256": 7 }),
            json!({ "x5t#S256": "not a thumbprint" }),
        ] {
            assert!(
                check_confirmation(Some(&unreadable), Some(&mine)).is_err(),
                "{unreadable}"
            );
        }
    }

    #[test]
    fn a_token_bound_to_a_key_needs_a_proof_of_that_key() {
        let key = KeyThumbprint::from_bytes([1; 32]);
        let other = KeyThumbprint::from_bytes([2; 32]);
        let bound = Binding {
            certificate: None,
            key: Some(key),
        }
        .confirmation();
        let shown = |key| Presented {
            certificate: None,
            key,
        };
        assert_eq!(check_binding(bound.as_ref(), shown(Some(&key))), Ok(()));
        assert!(check_binding(bound.as_ref(), shown(None)).is_err());
        assert!(check_binding(bound.as_ref(), shown(Some(&other))).is_err());
        // A proof never stands for a binding the token does not have.
        assert!(check_binding(None, shown(Some(&key))).is_err());
        let certificate = CertificateThumbprint::from_bytes([7; 32]);
        let to_certificate = certificate.confirmation();
        assert!(
            check_binding(
                Some(&to_certificate),
                Presented {
                    certificate: Some(&certificate),
                    key: Some(&key),
                },
            )
            .is_err()
        );
        // The shortcut for places that read no proof refuses a key-bound
        // token, whatever certificate comes.
        assert!(check_confirmation(bound.as_ref(), Some(&certificate)).is_err());
    }

    #[test]
    fn a_token_bound_to_both_needs_both() {
        let key = KeyThumbprint::from_bytes([1; 32]);
        let certificate = CertificateThumbprint::from_bytes([7; 32]);
        let binding = Binding {
            certificate: Some(certificate),
            key: Some(key),
        };
        let both = binding.confirmation().expect("bound");
        assert_eq!(
            both,
            json!({ "x5t#S256": certificate.as_x5t(), "jkt": key.as_jkt() })
        );
        assert_eq!(binding.token_type(), "DPoP");
        assert_eq!(
            Binding::to_certificate(Some(certificate)).token_type(),
            "Bearer"
        );
        assert_eq!(Binding::NONE.confirmation(), None);
        let all = Presented {
            certificate: Some(&certificate),
            key: Some(&key),
        };
        assert_eq!(check_binding(Some(&both), all), Ok(()));
        for partial in [
            Presented {
                certificate: Some(&certificate),
                key: None,
            },
            Presented {
                certificate: None,
                key: Some(&key),
            },
        ] {
            assert!(check_binding(Some(&both), partial).is_err());
        }
        // A member Hodor cannot read refuses the token, even beside one it
        // can.
        let unreadable = json!({ "x5t#S256": certificate.as_x5t(), "jkt": "short" });
        assert!(check_binding(Some(&unreadable), all).is_err());
    }
}
