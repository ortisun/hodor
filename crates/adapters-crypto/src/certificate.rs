//! Checking a forwarded certificate against the authorities of a trust
//! domain's bundle, for the OAuth context's [`CertificateCheck`] port.
//!
//! The path is checked by `check_path`: `rustls-webpki`, the validation
//! `rustls` uses, with the signature algorithms of `aws-lc-rs`, and the URI
//! constraints of the authority it ends at read by Hodor itself (Decision
//! 0062); `x509-parser` reads a certificate's names and an authority's key. See
//! `docs/architecture/contexts/oauth.md`, "An identity forwarded by a
//! proxy", and `docs/decisions/0056-forwarded-client-identity.md`.

use crate::certificates::{check_path, trust_anchor};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_kernel::{DomainError, Timestamp};
use hodor_keys::api::hexadecimal;
use hodor_oauth::api::{
    AuthorityCertificate, CertificateCheck, CertificateDetails, CertificateNames,
    MAX_FORWARDED_CERTIFICATE_BYTES, MAX_FORWARDED_CHAIN, authority_invalid,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::net::IpAddr;
use webpki::aws_lc_rs;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_EC_P256, OID_NIST_EC_P384, OID_NIST_EC_P521, OID_SIG_ED25519, Oid,
};
use x509_parser::prelude::FromDer as _;
use x509_parser::public_key::PublicKey;

/// The signatures a path may be made with, all made by `aws-lc-rs`.
pub(crate) static ALGORITHMS: &[&dyn rustls_pki_types::SignatureVerificationAlgorithm] = &[
    aws_lc_rs::ECDSA_P256_SHA256,
    aws_lc_rs::ECDSA_P256_SHA384,
    aws_lc_rs::ECDSA_P384_SHA256,
    aws_lc_rs::ECDSA_P384_SHA384,
    aws_lc_rs::ECDSA_P521_SHA256,
    aws_lc_rs::ECDSA_P521_SHA384,
    aws_lc_rs::ECDSA_P521_SHA512,
    aws_lc_rs::ED25519,
    aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
    aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
    aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
    aws_lc_rs::RSA_PKCS1_3072_8192_SHA384,
    aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
    aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
];

/// [`CertificateCheck`] with `rustls-webpki` and `x509-parser`.
#[derive(Debug, Clone, Copy, Default)]
pub struct X509CertificateCheck;

/// Reads exactly one certificate, of an acceptable size.
fn read(der: &[u8]) -> Option<X509Certificate<'_>> {
    if der.is_empty() || der.len() > MAX_FORWARDED_CERTIFICATE_BYTES {
        return None;
    }
    match X509Certificate::from_der(der) {
        Ok(([], certificate)) => Some(certificate),
        _ => None,
    }
}

/// The certificate of a bundle's `x509-svid` element, if the element is
/// an authority that holds its own key: the certificate has the basic
/// constraint of an authority, and its public key is the element's.
fn authority_of(element: &str) -> Option<Vec<u8>> {
    let jwk: Value = serde_json::from_str(element).ok()?;
    let [certificate] = jwk.get("x5c")?.as_array()?.as_slice() else {
        return None;
    };
    let der = STANDARD.decode(certificate.as_str()?).ok()?;
    let parsed = read(&der)?;
    let is_authority = parsed
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraints| constraints.value.ca);
    (is_authority && holds_key(&parsed, &jwk)).then_some(der)
}

/// Whether the public key of `certificate` is the key `jwk` names.
fn holds_key(certificate: &X509Certificate<'_>, jwk: &Value) -> bool {
    let field = |name: &str| {
        jwk.get(name)
            .and_then(Value::as_str)
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
    };
    let info = certificate.public_key();
    match (jwk.get("kty").and_then(Value::as_str), info.parsed()) {
        (Some("EC"), Ok(PublicKey::EC(point))) => {
            let curve: Option<Oid<'_>> = info
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.as_oid().ok());
            let expected = match jwk.get("crv").and_then(Value::as_str) {
                Some("P-256") => OID_EC_P256,
                Some("P-384") => OID_NIST_EC_P384,
                Some("P-521") => OID_NIST_EC_P521,
                _ => return false,
            };
            let (Some(x), Some(y)) = (field("x"), field("y")) else {
                return false;
            };
            let mut uncompressed = Vec::with_capacity(1 + x.len() + y.len());
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&x);
            uncompressed.extend_from_slice(&y);
            curve.is_some_and(|curve| curve == expected) && point.data() == uncompressed.as_slice()
        }
        (Some("OKP"), _) if info.algorithm.algorithm == OID_SIG_ED25519 => {
            jwk.get("crv").and_then(Value::as_str) == Some("Ed25519")
                && field("x").is_some_and(|x| x.as_slice() == &*info.subject_public_key.data)
        }
        (Some("RSA"), Ok(PublicKey::RSA(key))) => {
            let (Some(modulus), Some(exponent)) = (field("n"), field("e")) else {
                return false;
            };
            without_leading_zeros(key.modulus) == without_leading_zeros(&modulus)
                && without_leading_zeros(key.exponent) == without_leading_zeros(&exponent)
        }
        _ => false,
    }
}

/// Whether `certificate` is within its validity at `now`.
fn valid_at(certificate: &X509Certificate<'_>, now: Timestamp) -> bool {
    let validity = certificate.validity();
    let now = now.unix_timestamp();
    validity.not_before.timestamp() <= now && now <= validity.not_after.timestamp()
}

fn timestamp_of(time: x509_parser::time::ASN1Time) -> Option<Timestamp> {
    Timestamp::from_unix_timestamp(time.timestamp()).ok()
}

fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first..]
}

impl CertificateCheck for X509CertificateCheck {
    fn names(&self, certificate: &[u8]) -> Option<CertificateNames> {
        let parsed = read(certificate)?;
        let mut names = CertificateNames::default();
        // A certificate with two of these extensions does not read.
        let alternative = parsed.subject_alternative_name().ok()?;
        for name in alternative
            .iter()
            .flat_map(|extension| extension.value.general_names.iter())
        {
            match name {
                GeneralName::URI(uri) => names.uris.push((*uri).to_owned()),
                GeneralName::DNSName(dns) => names.dns_names.push((*dns).to_owned()),
                _ => {}
            }
        }
        Some(names)
    }

    fn chains_to(
        &self,
        certificate: &[u8],
        chain: &[Vec<u8>],
        authorities: &[&str],
        withdrawn: &[String],
        now: Timestamp,
    ) -> bool {
        if chain.len() > MAX_FORWARDED_CHAIN || read(certificate).is_none() {
            return false;
        }
        // An element whose certificate does not read as an anchor trusts
        // nothing, as one that is not an authority.
        let anchors: Vec<Vec<u8>> = authorities
            .iter()
            .filter_map(|element| authority_of(element))
            .filter(|authority| trust_anchor(authority).is_ok())
            .collect();
        if anchors.is_empty() {
            return false;
        }
        let intermediates: Vec<Vec<u8>> = chain
            .iter()
            .filter(|der| der.len() <= MAX_FORWARDED_CERTIFICATE_BYTES)
            .cloned()
            .collect();
        check_path(certificate, &intermediates, &anchors, withdrawn, now).is_ok()
    }

    fn details(&self, certificate: &[u8]) -> Option<CertificateDetails> {
        let parsed = read(certificate)?;
        let mut details = CertificateDetails {
            subject: parsed
                .subject()
                .iter()
                .map(|name| {
                    name.iter()
                        .filter_map(|attribute| {
                            Some((
                                attribute.attr_type().to_id_string(),
                                attribute.as_str().ok()?.to_owned(),
                            ))
                        })
                        .collect()
                })
                .collect(),
            ..CertificateDetails::default()
        };
        let alternative = parsed.subject_alternative_name().ok()?;
        for name in alternative
            .iter()
            .flat_map(|extension| extension.value.general_names.iter())
        {
            match name {
                GeneralName::URI(uri) => details.uris.push((*uri).to_owned()),
                GeneralName::DNSName(dns) => details.dns_names.push((*dns).to_owned()),
                GeneralName::RFC822Name(email) => details.emails.push((*email).to_owned()),
                GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => details
                        .ip_addresses
                        .push(IpAddr::from(<[u8; 4]>::try_from(*bytes).ok()?)),
                    16 => details
                        .ip_addresses
                        .push(IpAddr::from(<[u8; 16]>::try_from(*bytes).ok()?)),
                    _ => {}
                },
                _ => {}
            }
        }
        Some(details)
    }

    fn issued_by(
        &self,
        certificate: &[u8],
        chain: &[Vec<u8>],
        authorities: &[Vec<u8>],
        now: Timestamp,
    ) -> bool {
        if chain.len() > MAX_FORWARDED_CHAIN || read(certificate).is_none() {
            return false;
        }
        let anchors: Vec<Vec<u8>> = authorities
            .iter()
            .filter(|authority| trust_anchor(authority).is_ok())
            .cloned()
            .collect();
        if anchors.is_empty() {
            return false;
        }
        let intermediates: Vec<Vec<u8>> = chain
            .iter()
            .filter(|der| der.len() <= MAX_FORWARDED_CERTIFICATE_BYTES)
            .cloned()
            .collect();
        check_path(certificate, &intermediates, &anchors, &[], now).is_ok()
    }

    fn holds_key(&self, certificate: &[u8], jwk: &str, now: Timestamp) -> bool {
        let Some(parsed) = read(certificate) else {
            return false;
        };
        let Ok(jwk) = serde_json::from_str::<Value>(jwk) else {
            return false;
        };
        valid_at(&parsed, now) && holds_key(&parsed, &jwk)
    }

    fn authority(&self, certificate: &[u8]) -> Result<AuthorityCertificate, DomainError> {
        let parsed = read(certificate)
            .ok_or_else(|| authority_invalid("it does not read as one certificate"))?;
        let is_authority = parsed
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|constraints| constraints.value.ca);
        if !is_authority {
            return Err(authority_invalid(
                "it does not have the basic constraint of an authority",
            ));
        }
        if trust_anchor(certificate).is_err() {
            return Err(authority_invalid("it cannot anchor a path"));
        }
        let validity = parsed.validity();
        let (Some(not_before), Some(not_after)) = (
            timestamp_of(validity.not_before),
            timestamp_of(validity.not_after),
        ) else {
            return Err(authority_invalid("its validity does not read"));
        };
        Ok(AuthorityCertificate {
            der: certificate.to_vec(),
            subject: parsed.subject().to_string(),
            issuer: parsed.issuer().to_string(),
            not_before,
            not_after,
            fingerprint: hexadecimal(&Sha256::digest(certificate)),
        })
    }
}
