//! The two signature locations accepted for browser authentication requests.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hodor_saml::{
    BrowserRequest, IdentityProviderKey,
    testing::{TestIdentityProvider, signature_template},
};
use time::OffsetDateTime;
use xml_sec::xmldsig::{RsaSigningKey, SignatureAlgorithm, SigningKey};

fn request(signature: &str) -> String {
    format!(
        r#"<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_login" Version="2.0" IssueInstant="1970-01-01T00:00:00Z" Destination="https://idp/sso" AssertionConsumerServiceURL="https://app/acs"><a:Issuer xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion">urn:app</a:Issuer>{signature}</p:AuthnRequest>"#
    )
}

fn field(name: &str, value: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair(name, value)
        .finish()
}

fn posted(xml: &str) -> BrowserRequest {
    BrowserRequest::parse(&field("SAMLRequest", &STANDARD.encode(xml)), false).expect("posted")
}

#[test]
fn post_uses_only_a_pinned_key_and_the_signed_request_root() {
    let app = TestIdentityProvider::rsa("urn:app");
    let next = TestIdentityProvider::rsa("urn:app");
    let xml = app.sign(&request(&signature_template(
        "_login",
        app.signature_algorithm(),
        true,
    )));
    let signed = posted(&xml);
    assert!(
        signed
            .login("https://idp/sso", OffsetDateTime::UNIX_EPOCH)
            .is_some()
    );
    assert!(signed.authenticates(&[next.key(), app.key()]));
    assert!(!signed.authenticates(&[next.key()]));
    assert!(!signed.authenticates(&[]));
    assert!(!posted(&xml.replace("urn:app", "urn:other")).authenticates(&[app.key()]));
    assert!(!posted(&request("")).authenticates(&[app.key()]));
    assert!(posted(&request("")).authenticates(&[]));
}

#[test]
fn redirect_checks_the_original_encoding_including_relay_state() {
    let key = RsaSigningKey::from_pkcs8_pem(include_str!(
        "../../../deploy/dev-saml-provider/signing-key.pem"
    ))
    .expect("key");
    let pin = IdentityProviderKey::from_certificate(include_str!(
        "../../../deploy/dev-saml-provider/certificate.pem"
    ))
    .expect("cert");
    let compressed = miniz_oxide::deflate::compress_to_vec(request("").as_bytes(), 6);
    let message = field("SAMLRequest", &STANDARD.encode(compressed));
    let algorithm = field(
        "SigAlg",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    );
    let data = format!("{message}&RelayState=a%2fb&{algorithm}");
    let signature = key
        .sign(SignatureAlgorithm::RsaSha256, data.as_bytes())
        .expect("signature");
    let query = format!("{data}&{}", field("Signature", &STANDARD.encode(signature)));
    let signed = BrowserRequest::parse(&query, true).expect("query");
    assert_eq!(signed.relay(), Some("a/b"));
    assert!(signed.authenticates(std::slice::from_ref(&pin)));
    assert!(!signed.authenticates(&[]));
    assert!(
        !BrowserRequest::parse(&query.replace("a%2fb", "a%2Fb"), true)
            .expect("changed")
            .authenticates(&[pin])
    );
    for invalid in [
        data,
        format!("{query}&RelayState=extra"),
        format!("{query}&{message}"),
    ] {
        assert!(BrowserRequest::parse(&invalid, true).is_none());
    }
    assert!(BrowserRequest::parse(&query, false).is_none());
}

#[test]
fn logout_requires_an_authenticated_fresh_request_for_the_exact_destination() {
    use hodor_saml::{LogoutRedirect, LogoutRequest};
    let key = RsaSigningKey::from_pkcs8_pem(include_str!(
        "../../../deploy/dev-saml-provider/signing-key.pem"
    ))
    .expect("key");
    let pins = [IdentityProviderKey::from_certificate(include_str!(
        "../../../deploy/dev-saml-provider/certificate.pem"
    ))
    .expect("cert")];
    let now = OffsetDateTime::UNIX_EPOCH;
    let destination = "https://idp.example/logout";
    let request = LogoutRequest {
        id: "_logout".into(),
        issuer: "urn:books".into(),
        subject: "a&b".into(),
        format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
        index: "_session".into(),
    };
    let message = LogoutRedirect::request(&request, destination, now);
    let signature = key
        .sign(SignatureAlgorithm::RsaSha256, message.signing_input())
        .expect("signature");
    let url = message.signed(&signature);
    let (_, query) = url.split_once('?').expect("query");
    let incoming = BrowserRequest::parse(query, true).expect("browser request");
    let parsed = incoming.logout(destination, now, &pins).expect("verified");
    assert_eq!(parsed.subject, request.subject);
    assert_eq!(parsed.index, request.index);
    assert_eq!(incoming.logout_issuer().as_deref(), Some("urn:books"));
    assert!(incoming.logout(destination, now, &[]).is_none());
    assert!(
        incoming
            .logout("https://idp.example/other", now, &pins)
            .is_none()
    );
    assert!(
        incoming
            .logout(destination, now + time::Duration::minutes(2), &pins)
            .is_none()
    );
    let unsigned =
        BrowserRequest::parse(query.split('&').next().expect("request"), true).expect("parsed");
    assert!(unsigned.logout(destination, now, &pins).is_none());
    assert!(unsigned.logout(destination, now, &[]).is_none());
}
