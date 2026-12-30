//! Browser bindings for incoming requests. Preserve the original percent
//! encoding for Redirect. POST carries its signature inside the XML.
use crate::idp::{read_login, request_document};
use crate::names::{ECDSA_SHA256, RSA_PSS_SHA256, RSA_SHA256, SIGNATURE};
use crate::response::{compile_profile, is, signed_root, verification_key};
use crate::{IdentityProviderKey, LoginRequest};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use time::OffsetDateTime;
use xml_sec::{
    XmlDocument, XmlSecurity,
    provider::{CryptoProvider, RustCryptoProvider},
    xmldsig::{SignatureAlgorithm, SignatureRequirement, VerificationRequest},
};

enum Proof {
    Unsigned,
    Redirect(SignatureAlgorithm, String, Vec<u8>),
    Post,
}

/// A single parsed request. Its issuer selects a registration, never a key
/// supplied by the browser. Authenticate it before acting on any fields.
pub struct BrowserRequest {
    pub(crate) doc: XmlDocument,
    proof: Proof,
    relay: Option<String>,
}

impl std::fmt::Debug for BrowserRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserRequest").finish_non_exhaustive()
    }
}

fn decode(field: &str) -> Option<String> {
    let (_, value) = form_urlencoded::parse(field.as_bytes()).next()?;
    (!value.contains(char::REPLACEMENT_CHARACTER)).then(|| value.into_owned())
}

impl BrowserRequest {
    /// Parse the untouched query string or form body with no duplicate fields.
    #[must_use]
    pub fn parse(raw: &str, redirect: bool) -> Option<Self> {
        if raw.len() > 96 * 1024 || !raw.is_ascii() {
            return None;
        }
        let (mut message, mut state, mut algorithm, mut signature) = (None, None, None, None);
        for field in raw.split('&') {
            let slot = match field.split_once('=')?.0 {
                "SAMLRequest" => &mut message,
                "RelayState" => &mut state,
                "SigAlg" if redirect => &mut algorithm,
                "Signature" if redirect => &mut signature,
                _ => return None,
            };
            if slot.replace(field).is_some() {
                return None;
            }
        }
        let message = message?;
        let relay = match state {
            Some(field) => {
                let value = decode(field)?;
                if value.len() > 80 || value.chars().any(char::is_control) {
                    return None;
                }
                Some(value)
            }
            None => None,
        };
        let doc = request_document(&decode(message)?, redirect)?;
        let embedded = doc.with_view(|v| {
            v.document()
                .descendants()
                .any(|n| is(n, SIGNATURE, "Signature"))
        });
        let proof = match (algorithm, signature, embedded) {
            (None, None, false) => Proof::Unsigned,
            (None, None, true) if !redirect => Proof::Post,
            (Some(method), Some(sig), false) => {
                let algorithm = match decode(method)?.as_str() {
                    RSA_SHA256 => SignatureAlgorithm::RsaSha256,
                    RSA_PSS_SHA256 => SignatureAlgorithm::RsaPssSha256,
                    ECDSA_SHA256 => SignatureAlgorithm::EcdsaSha256,
                    _ => return None,
                };
                let signed = match state {
                    Some(relay) => format!("{message}&{relay}&{method}"),
                    None => format!("{message}&{method}"),
                };
                Proof::Redirect(algorithm, signed, STANDARD.decode(decode(sig)?).ok()?)
            }
            _ => return None,
        };
        Some(Self { doc, proof, relay })
    }

    /// Extract the login fields for registration lookup.
    #[must_use]
    pub fn login(&self, destination: &str, now: OffsetDateTime) -> Option<LoginRequest> {
        read_login(
            &self.doc,
            destination,
            now,
            matches!(self.proof, Proof::Post),
        )
    }

    /// Relay state is opaque, never a return address.
    #[must_use]
    pub fn relay(&self) -> Option<&str> {
        self.relay.as_deref()
    }

    /// Configuring pins requires a signature. A signed message is always
    /// refused if no trusted key is available.
    #[must_use]
    pub fn authenticates(&self, pins: &[IdentityProviderKey]) -> bool {
        if pins.len() > 4 {
            return false;
        }
        match &self.proof {
            Proof::Unsigned => pins.is_empty(),
            Proof::Redirect(algorithm, signed, sig) => pins
                .iter()
                .filter_map(|pin| verification_key(pin, *algorithm))
                .any(|key| {
                    RustCryptoProvider
                        .verify(&key, *algorithm, signed.as_bytes(), sig)
                        .unwrap_or(false)
                }),
            Proof::Post => self.verify_xml(pins).unwrap_or(false),
        }
    }

    fn verify_xml(&self, pins: &[IdentityProviderKey]) -> Option<bool> {
        let (root, algorithm) = self.doc.with_view(signed_root)?;
        let provider = RustCryptoProvider;
        let policies = compile_profile(&provider).ok()?;
        let security = XmlSecurity::new(&policies, &provider).ok()?;
        for key in pins
            .iter()
            .filter_map(|pin| verification_key(pin, algorithm))
        {
            let evidence = security
                .verifier()
                .ok()?
                .key(&key)
                .verify(
                    &self.doc,
                    &VerificationRequest {
                        expected_targets: &[root],
                        signatures: SignatureRequirement::Exactly(1),
                        ..Default::default()
                    },
                )
                .ok()?;
            if evidence.accepted(&self.doc).ok()? {
                return Some(true);
            }
        }
        Some(false)
    }
}
