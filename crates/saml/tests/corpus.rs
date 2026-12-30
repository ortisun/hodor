//! The SAML attack corpus, `docs/security/saml-attack-corpus.md`: one test
//! per case, named after it, each checking the reason of the refusal.
//!
//! Every case starts from the good response of the control tests at the top.
//! A change is made after signing unless the test says it signs after the
//! change.

#![allow(clippy::expect_used, reason = "tests")]
#![expect(
    clippy::duplicate_mod,
    reason = "each profile instantiates the shared cases with its own signer and verification rules"
)]

use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_saml::testing::{
    ResponseDraft, Signed, TestIdentityProvider, certificate_with_short_rsa_key, encode,
};
use hodor_saml::{
    Assertion, CertificateError, Expected, IdentityProviderKey, Reason, ServiceProvider,
    check_response,
};
use time::{Duration, OffsetDateTime};

const REQUEST: &str = "_request-0001";
const ISSUER: &str = "https://idp.example/saml";
const ASSERTION_ID: &str = "_assertion-9c2e";

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("a valid instant")
}

fn service_provider() -> ServiceProvider {
    ServiceProvider::new(
        "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
        "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml",
    )
}

/// The identity provider Hodor trusts.
fn identity_provider() -> &'static TestIdentityProvider {
    static PROVIDER: OnceLock<TestIdentityProvider> = OnceLock::new();
    PROVIDER.get_or_init(|| TestIdentityProvider::rsa(ISSUER))
}

/// Somebody else, who claims to be the same identity provider.
fn impostor() -> &'static TestIdentityProvider {
    static PROVIDER: OnceLock<TestIdentityProvider> = OnceLock::new();
    PROVIDER.get_or_init(|| TestIdentityProvider::rsa(ISSUER))
}

fn good() -> ResponseDraft {
    ResponseDraft::good(&service_provider(), identity_provider(), REQUEST, now())
}

/// The good response signed on the response instead of the assertion.
fn good_signed_on_the_response() -> ResponseDraft {
    ResponseDraft {
        signed: Signed::Response,
        ..good()
    }
}

fn signed(draft: &ResponseDraft) -> String {
    identity_provider().respond(draft)
}

/// The draft written, changed by `change`, then signed.
fn signed_after(draft: &ResponseDraft, change: impl FnOnce(String) -> String) -> String {
    let provider = identity_provider();
    provider.sign(&change(draft.xml(provider.signature_algorithm())))
}

fn check_with(provider: &TestIdentityProvider, xml: &str) -> Result<Assertion, Reason> {
    let service_provider = service_provider();
    let key = provider.key();
    check_response(
        &encode(xml),
        &Expected {
            service_provider: &service_provider,
            issuer: ISSUER,
            key: &key,
            request_id: REQUEST,
            now: now(),
        },
    )
    .map_err(|refusal| refusal.reason())
}

fn check(xml: &str) -> Result<Assertion, Reason> {
    check_with(identity_provider(), xml)
}

#[track_caller]
fn refused(xml: &str) -> Reason {
    match check(xml) {
        Ok(assertion) => panic!("accepted, for {}", assertion.name_id()),
        Err(reason) => reason,
    }
}

/// Replaces the one occurrence of `from`, and fails if there is not exactly one.
#[track_caller]
fn replace_once(xml: &str, from: &str, to: &str) -> String {
    assert_eq!(
        xml.matches(from).count(),
        1,
        "expected `{from}` once in {xml}"
    );
    xml.replacen(from, to, 1)
}

/// The first element written from `start` to the end of `end`.
#[track_caller]
fn element(xml: &str, start: &str, end: &str) -> String {
    let from = xml.find(start).expect("the element starts");
    let to = from + xml[from..].find(end).expect("the element ends") + end.len();
    xml[from..to].to_owned()
}

fn assertion_of(xml: &str) -> String {
    element(xml, "<saml:Assertion ", "</saml:Assertion>")
}

fn signature_of(xml: &str) -> String {
    element(xml, "<ds:Signature ", "</ds:Signature>")
}

/// An unsigned assertion that names somebody else, with an identifier of its own.
fn forged_assertion() -> String {
    let forged = ResponseDraft {
        assertion_id: "_forged".to_owned(),
        name_id: "eve@example.com".to_owned(),
        signed: Signed::Nothing,
        ..good()
    };
    assertion_of(&signed(&forged))
}

/// Flips one bit of the base64 text between `start` and `end`.
#[track_caller]
fn flip_a_bit(xml: &str, start: &str, end: &str) -> String {
    let from = xml.find(start).expect("the value starts") + start.len();
    let to = from + xml[from..].find(end).expect("the value ends");
    let mut bytes = STANDARD.decode(&xml[from..to]).expect("base64");
    bytes[0] ^= 1;
    format!("{}{}{}", &xml[..from], STANDARD.encode(bytes), &xml[to..])
}

/// Inserts `content` right after the response's own issuer.
fn after_response_issuer(xml: &str, content: &str) -> String {
    let issuer = format!("<saml:Issuer>{ISSUER}</saml:Issuer>");
    let at = xml.find(&issuer).expect("the response's issuer") + issuer.len();
    format!("{}{content}{}", &xml[..at], &xml[at..])
}

// The good response, accepted. Without these the corpus proves nothing.

#[test]
fn good_response_signed_on_the_assertion_is_accepted() {
    let assertion = check(&signed(&good())).expect("accepted");
    assert_eq!(assertion.name_id(), "ana@example.com");
    assert_eq!(
        assertion.name_id_format(),
        Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
    );
    assert_eq!(assertion.session_index(), Some("_session-77"));
    assert_eq!(assertion.first_value("email"), Some("ana@example.com"));
    assert_eq!(assertion.first_value("name"), Some("Ana Lima"));
}

#[test]
fn good_response_signed_on_the_response_is_accepted() {
    let assertion = check(&signed(&good_signed_on_the_response())).expect("accepted");
    assert_eq!(assertion.name_id(), "ana@example.com");
}

#[test]
fn good_response_signed_with_an_elliptic_curve_key_is_accepted() {
    let provider = TestIdentityProvider::ecdsa(ISSUER);
    let draft = ResponseDraft::good(&service_provider(), &provider, REQUEST, now());
    let assertion = check_with(&provider, &provider.respond(&draft)).expect("accepted");
    assert_eq!(assertion.name_id(), "ana@example.com");
}

#[test]
fn good_response_with_a_declaration_and_wrapped_base64_is_accepted() {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>{}"#,
        signed(&good())
    );
    let encoded = encode(&xml);
    let wrapped: Vec<&str> = encoded
        .as_bytes()
        .chunks(76)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    let service_provider = service_provider();
    let key = identity_provider().key();
    let assertion = check_response(
        &wrapped.join("\r\n"),
        &Expected {
            service_provider: &service_provider,
            issuer: ISSUER,
            key: &key,
            request_id: REQUEST,
            now: now(),
        },
    )
    .expect("accepted");
    assert_eq!(assertion.name_id(), "ana@example.com");
}

#[test]
fn good_response_within_the_clock_tolerance_is_accepted() {
    let draft = ResponseDraft {
        not_before: Some(now() + Duration::seconds(50)),
        not_on_or_after: Some(now() - Duration::seconds(50)),
        confirmation_not_on_or_after: now() - Duration::seconds(50),
        ..good()
    };
    assert!(check(&signed(&draft)).is_ok());
}

#[test]
fn hmac_signature() {
    let provider = identity_provider();
    let template = replace_once(
        &good().xml(provider.signature_algorithm()),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
    );
    let template = replace_once(&template, "<ds:KeyInfo/>", "");
    let xml = provider.sign_with_certificate_as_hmac_key(&template);
    assert_eq!(refused(&xml), Reason::Algorithm);
}

#[test]
fn short_rsa_key() {
    assert_eq!(
        IdentityProviderKey::from_certificate(&certificate_with_short_rsa_key()),
        Err(CertificateError::KeyTooShort)
    );
    assert_eq!(CertificateError::KeyTooShort.reason(), "key_too_short");
}

fn signed_good() -> String {
    signed(&good())
}

fn response_signed_good() -> String {
    signed(&good_signed_on_the_response())
}

// Algorithm and transform names appear once per signature. Change one
// signature at a time and keep the fixture's exact-match assertions.
fn replace_in_signature(xml: &str, from: &str, to: &str) -> String {
    let signature = signature_of(xml);
    replace_once(xml, &signature, &replace_once(&signature, from, to))
}

#[path = "corpus/cases.rs"]
mod incoming;

#[path = "corpus/issued.rs"]
mod issued;

#[test]
fn only_configured_keys_work_during_and_after_a_rollover() {
    let old = identity_provider();
    let new = TestIdentityProvider::rsa(ISSUER);
    let ec = TestIdentityProvider::ecdsa(ISSUER);
    let sp = service_provider();
    let expected = Expected {
        service_provider: &sp,
        issuer: ISSUER,
        key: &old.key(),
        request_id: REQUEST,
        now: now(),
    };
    for provider in [old, &new, &ec, impostor()] {
        let posted = encode(&provider.respond(&ResponseDraft::good(&sp, provider, REQUEST, now())));
        let during =
            hodor_saml::check_response_during_rollover(&posted, &expected, &[new.key(), ec.key()]);
        assert_eq!(during.is_ok(), provider.key() != impostor().key());
        let after = check_response(
            &posted,
            &Expected {
                key: &new.key(),
                ..expected
            },
        );
        assert_eq!(after.is_ok(), provider.key() == new.key());
    }
}

mod encryption {
    use super::*;
    use hodor_saml::{EncryptionKey, check_response_with_decryption};

    fn recipient() -> &'static TestIdentityProvider {
        static SP: OnceLock<TestIdentityProvider> = OnceLock::new();
        SP.get_or_init(|| TestIdentityProvider::rsa("urn:sp"))
    }

    fn key() -> EncryptionKey {
        EncryptionKey::from_certificate(recipient().certificate_pem()).expect("RSA")
    }

    async fn open(xml: &str, decryptor: &TestIdentityProvider) -> Result<Assertion, Reason> {
        check_response_with_decryption(
            &encode(xml),
            &Expected {
                service_provider: &service_provider(),
                issuer: ISSUER,
                key: &identity_provider().key(),
                request_id: REQUEST,
                now: now(),
            },
            &[],
            |part| std::future::ready(decryptor.open_element(part)),
        )
        .await
        .map_err(|e| e.reason())
    }

    #[tokio::test]
    async fn signed_then_encrypted() {
        let signed = signed(&good());
        let target = key();
        for xml in [
            target.protect(&signed, "Assertion"),
            target.protect(&signed, "NameID"),
            target.protect(&signed, "Attribute"),
            target.protect(&target.protect(&signed, "Attribute"), "NameID"),
        ] {
            let assertion = open(&xml, recipient()).await.expect("verified plaintext");
            assert_eq!(assertion.name_id(), good().name_id);
            assert_eq!(assertion.first_value("email"), Some("ana@example.com"));
        }
    }

    #[tokio::test]
    async fn signature_covers_the_encrypted_elements() {
        let target = key();
        for xml in [
            signed_after(&good_signed_on_the_response(), |xml| {
                target.protect(&xml, "Assertion")
            }),
            signed_after(&good(), |xml| {
                target.protect(&target.protect(&xml, "NameID"), "Attribute")
            }),
        ] {
            let assertion = open(&xml, recipient())
                .await
                .expect("signature on ciphertext");
            assert_eq!(assertion.name_id(), good().name_id);
            assert_eq!(assertion.first_value("email"), Some("ana@example.com"));
            let changed = flip_a_bit(&xml, "<ds:SignatureValue>", "</ds:SignatureValue>");
            assert_eq!(
                open(&changed, recipient())
                    .await
                    .expect_err("signature required"),
                Reason::Encrypted
            );
        }
    }

    #[tokio::test]
    async fn encryption_does_not_replace_a_valid_signature_or_audience() {
        let target = key();
        for draft in [
            ResponseDraft {
                signed: Signed::Nothing,
                ..good()
            },
            ResponseDraft {
                signed: Signed::Both,
                ..good()
            },
            ResponseDraft {
                audiences: vec!["urn:another".into()],
                ..good()
            },
            ResponseDraft {
                not_on_or_after: Some(now() - Duration::hours(1)),
                ..good()
            },
            ResponseDraft {
                in_response_to: Some("_other".into()),
                ..good()
            },
        ] {
            let xml = target.protect(&signed(&draft), "Assertion");
            assert_eq!(
                open(&xml, recipient()).await.expect_err("refused"),
                Reason::Encrypted
            );
        }
    }

    #[tokio::test]
    async fn too_many_fields_are_refused_before_opening_any_key() {
        let xml = key().protect(&signed(&good()), "Attribute");
        let field = element(
            &xml,
            "<saml:EncryptedAttribute>",
            "</saml:EncryptedAttribute>",
        );
        let oversized = xml.replace(&field, &field.repeat(17));
        let result = check_response_with_decryption(
            &encode(&oversized),
            &Expected {
                service_provider: &service_provider(),
                issuer: ISSUER,
                key: &identity_provider().key(),
                request_id: REQUEST,
                now: now(),
            },
            &[],
            |_| async { panic!("no private-key operation") },
        )
        .await;
        assert_eq!(
            result.expect_err("bounded work").reason(),
            Reason::Encrypted
        );
    }

    #[tokio::test]
    async fn only_the_encrypted_profile_is_accepted() {
        let signed = signed(&good());
        let target = key();
        let xml = target.protect(&signed, "Assertion");
        assert_eq!(
            open(&xml, impostor()).await.expect_err("wrong key"),
            Reason::Encrypted
        );
        for bad in [
            xml.replace("xmlenc11#rsa-oaep", "xmlenc#rsa-1_5"),
            xml.replace("xmlenc11#aes256-gcm", "xmlenc#aes256-cbc"),
            xml.replace("mgf1sha256", "mgf1sha1"),
            xml.replace("xmlenc11#aes256-gcm", "xmlenc11#aes128-gcm"),
            xml.replace(
                "<ds:KeyInfo>",
                "<ds:KeyInfo><ds:RetrievalMethod URI='#other'/>",
            ),
            xml.replace("</x:CipherValue>", "AAAA</x:CipherValue>"),
            xml.replace("EncryptedAssertion", "EncryptedID"),
            xml.replace("x:CipherValue", "x:CipherReference"),
            flip_a_bit(&xml, "<x:CipherValue>", "</x:CipherValue>"),
            flip_a_bit(
                &xml,
                "</ds:KeyInfo><x:CipherData><x:CipherValue>",
                "</x:CipherValue>",
            ),
            target.protect(&target.protect(&signed, "NameID"), "Assertion"),
            xml.replace(
                "</samlp:Response>",
                &format!("{}</samlp:Response>", assertion_of(&signed)),
            ),
            target.protect(
                &signed.replace("ana@example.com", "bob@example.com"),
                "Assertion",
            ),
            target.protect(&impostor().respond(&good()), "Assertion"),
            target.protect(&signed.replace(REQUEST, "_other"), "Assertion"),
        ] {
            assert_eq!(
                open(&bad, recipient()).await.expect_err("refused"),
                Reason::Encrypted
            );
        }
    }
}
