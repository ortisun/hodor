//! Exercise the production signer with the development provider's public test fixture.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hodor_saml::{LoginRequest, LoginResponse, NameIdFormat, RsaKey};
use time::{Duration, OffsetDateTime};
use xml_sec::xmldsig::{RsaSigningKey, SignatureAlgorithm, SigningKey, SigningPublicKeyInfo};

fn signed(initiated: bool) -> String {
    sign_for(initiated, Duration::hours(1)).expect("signed")
}

fn sign_for(initiated: bool, remaining: Duration) -> Option<String> {
    issue(initiated, remaining, None)
}

fn issue(
    initiated: bool,
    remaining: Duration,
    recipient: Option<&hodor_saml::EncryptionKey>,
) -> Option<String> {
    let key = RsaSigningKey::from_pkcs8_pem(include_str!(
        "../../../deploy/dev-saml-provider/signing-key.pem"
    ))
    .expect("fixture");
    let SigningPublicKeyInfo::Rsa {
        modulus, exponent, ..
    } = key.public_key_info().expect("RSA")
    else {
        panic!("expected RSA")
    };
    let now = OffsetDateTime::UNIX_EPOCH;
    let request = LoginRequest {
        id: "_request".into(),
        issuer: "urn:books".into(),
        consumer: "https://books.example/acs".into(),
        format: NameIdFormat::Email,
        passive: false,
    };
    let response = LoginResponse {
        issuer: "urn:idp",
        audience: &request.issuer,
        recipient: &request.consumer,
        request: (!initiated).then_some(&request),
        subject: if initiated {
            "pairwise"
        } else {
            "ana@example.org"
        },
        attributes: &[(String::from("team"), vec!["R&D".into(), "<books>".into()])].into(),
        response_id: "_response",
        assertion_id: "_assertion",
        authenticated: now,
        now,
        expires: now + remaining,
    };
    let encoded = response.signed_for(
        RsaKey {
            modulus: &modulus,
            exponent: &exponent,
        },
        |bytes| key.sign(SignatureAlgorithm::RsaSha256, bytes).ok(),
        recipient,
    )?;
    Some(String::from_utf8(STANDARD.decode(encoded).expect("base64")).expect("xml"))
}

#[test]
fn the_assertion_must_have_a_nonempty_lifetime_at_xml_precision() {
    for initiated in [false, true] {
        let xml = sign_for(initiated, Duration::milliseconds(1750)).expect("one second");
        assert_eq!(
            xml.matches("NotOnOrAfter=\"1970-01-01T00:00:01Z\"").count(),
            2
        );
        assert!(sign_for(initiated, Duration::milliseconds(999)).is_none());
        assert!(sign_for(initiated, Duration::ZERO).is_none());
    }
}

#[test]
fn only_the_issuer_test_profile_accepts_two_signatures() {
    use hodor_saml::{
        Expected, IdentityProviderKey, Reason, ServiceProvider, check_response,
        testing::check_issued_response,
    };
    let sp = ServiceProvider::new("urn:books", "https://books.example/acs");
    let key = IdentityProviderKey::from_certificate(include_str!(
        "../../../deploy/dev-saml-provider/certificate.pem"
    ))
    .expect("fixture certificate");
    let expected = Expected {
        service_provider: &sp,
        issuer: "urn:idp",
        key: &key,
        request_id: "_request",
        now: OffsetDateTime::UNIX_EPOCH,
    };
    let posted = STANDARD.encode(signed(false));
    assert_eq!(
        check_response(&posted, &expected)
            .expect_err("single signature required")
            .reason(),
        Reason::Wrapping
    );
    let assertion = check_issued_response(&posted, &expected).expect("both signatures verified");
    assert_eq!(assertion.name_id(), "ana@example.org");
    assert_eq!(assertion.first_value("team"), Some("R&D"));
}

#[test]
fn only_solicited_responses_correlate_with_a_request() {
    let xml = signed(false);
    assert_eq!(xml.matches("InResponseTo=\"_request\"").count(), 2);
    assert!(xml.contains("emailAddress\">ana@example.org"));
    assert!(xml.contains(">R&amp;D<") && xml.contains(">&lt;books&gt;<"));
    assert_eq!(
        xml.matches("NotOnOrAfter=\"1970-01-01T00:02:00Z\"").count(),
        2
    );
    let launch = signed(true);
    assert!(!launch.contains("InResponseTo"));
    assert!(launch.contains("persistent\">pairwise"));
}

#[test]
#[ignore = "requires the independent xmlsec1 executable"]
fn xmlsec1_verifies_both_envelopes() {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };
    for initiated in [false, true] {
        let xml = signed(initiated);
        for target in ["Response", "Assertion"] {
            let mut child = Command::new("xmlsec1")
                .args([
                    "--verify",
                    // No embedded KeyInfo. Select the sole trusted fixture key by type.
                    "--lax-key-search",
                    "--pubkey-cert-pem",
                    "../../deploy/dev-saml-provider/certificate.pem",
                    "--id-attr:ID",
                    "Response",
                    "--id-attr:ID",
                    "Assertion",
                    "--node-xpath",
                    &format!("//*[local-name()='{target}']/*[local-name()='Signature']"),
                    "/dev/stdin",
                ])
                .stdin(Stdio::piped())
                .spawn()
                .expect("xmlsec1");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(xml.as_bytes())
                .expect("send XML");
            assert!(child.wait().expect("verification").success(), "{target}");
        }
    }
}

fn encrypted() -> String {
    let key = hodor_saml::EncryptionKey::from_certificate(include_str!(
        "../../../deploy/dev-saml-provider/certificate.pem"
    ))
    .expect("RSA certificate");
    issue(false, Duration::hours(1), Some(&key)).expect("encrypted")
}

#[test]
fn encryption_is_fresh_and_never_exposes_assertion_fields() {
    let xml = encrypted();
    assert_ne!(xml, encrypted());
    assert!(xml.contains("<saml:EncryptedAssertion>"));
    for field in [
        "<saml:Assertion ",
        "ana@example.org",
        "R&amp;D",
        "_assertion",
    ] {
        assert!(!xml.contains(field));
    }
    let ec = hodor_saml::testing::TestIdentityProvider::ecdsa("urn:ec");
    assert!(hodor_saml::EncryptionKey::from_certificate(ec.certificate_pem()).is_none());
}

#[test]
#[ignore = "requires the independent xmlsec1 executable"]
fn xmlsec1_opens_the_assertion_and_verifies_both_signatures() {
    use std::{
        io::Write as _,
        process::{Command, Stdio},
    };
    let run = |args: &[&str], xml: &[u8]| {
        let mut child = Command::new("xmlsec1")
            .args(args)
            .arg("/dev/stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("xmlsec1");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(xml)
            .expect("xml");
        let result = child.wait_with_output().expect("result");
        assert!(result.status.success(), "{args:?}");
        result.stdout
    };
    let verify = |target: &str, xml: &[u8]| {
        run(
            &[
                "--verify",
                "--lax-key-search",
                "--pubkey-cert-pem",
                "../../deploy/dev-saml-provider/certificate.pem",
                "--id-attr:ID",
                target,
                "--node-xpath",
                &format!("//*[local-name()='{target}']/*[local-name()='Signature']"),
            ],
            xml,
        );
    };
    let xml = encrypted();
    verify("Response", xml.as_bytes());
    let opened = run(
        &[
            "--decrypt",
            "--lax-key-search",
            "--privkey-pem",
            "../../deploy/dev-saml-provider/signing-key.pem",
        ],
        xml.as_bytes(),
    );
    assert!(
        std::str::from_utf8(&opened)
            .expect("xml")
            .contains("ana@example.org")
    );
    verify("Assertion", &opened);
}
