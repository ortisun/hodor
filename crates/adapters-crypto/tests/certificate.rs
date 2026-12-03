//! Checking forwarded certificates against a bundle's authorities, with
//! certificates made for the test.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "An identity
//! forwarded by a proxy".

use hodor_adapters_crypto::X509CertificateCheck;
use hodor_adapters_crypto::testing::certificates::{
    Leaf, TestAuthority, not_an_authority_element, self_signed,
};
use hodor_oauth::api::{
    CertificateCheck, CertificateDetails, CertificateNames, CertificateSubject, SubjectKind,
};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

const WEB: &str = "spiffe://cluster.local/ns/shop/sa/web";

fn chains(certificate: &[u8], chain: &[Vec<u8>], elements: &[Value]) -> bool {
    let written: Vec<String> = elements.iter().map(Value::to_string).collect();
    let authorities: Vec<&str> = written.iter().map(String::as_str).collect();
    X509CertificateCheck.chains_to(
        certificate,
        chain,
        &authorities,
        &[],
        OffsetDateTime::now_utc(),
    )
}

#[test]
fn the_names_of_a_certificate_are_its_uris_and_dns_names() {
    let authority = TestAuthority::root("mesh");
    let leaf = authority.issue(&Leaf {
        uris: vec![WEB.to_owned(), "https://web.example".to_owned()],
        dns_names: vec!["web.shop.serviceaccount.identity.linkerd.cluster.local".to_owned()],
        ..Leaf::default()
    });
    assert_eq!(
        X509CertificateCheck.names(&leaf),
        Some(CertificateNames {
            uris: vec![WEB.to_owned(), "https://web.example".to_owned()],
            dns_names: vec!["web.shop.serviceaccount.identity.linkerd.cluster.local".to_owned()],
        })
    );
    assert_eq!(
        X509CertificateCheck.names(&authority.der()),
        Some(CertificateNames::default()),
        "a certificate without alternative names has none"
    );
    for unreadable in [Vec::new(), b"not a certificate".to_vec(), {
        let mut trailing = leaf.clone();
        trailing.push(0);
        trailing
    }] {
        assert_eq!(X509CertificateCheck.names(&unreadable), None);
    }
}

#[test]
fn a_certificate_signed_by_an_authority_of_the_bundle_chains_to_it() {
    let authority = TestAuthority::root("mesh");
    let leaf = authority.issue(&Leaf::uri(WEB));
    assert!(chains(&leaf, &[], &[authority.bundle_element()]));
    let other = TestAuthority::root("other");
    assert!(
        chains(
            &leaf,
            &[],
            &[other.bundle_element(), authority.bundle_element()]
        ),
        "any authority of the bundle"
    );
}

#[test]
fn a_path_goes_through_the_forwarded_chain_in_any_order() {
    let root = TestAuthority::root("root");
    let first = root.intermediate("first");
    let second = first.intermediate("second");
    let leaf = second.issue(&Leaf::uri(WEB));
    let element = [root.bundle_element()];
    assert!(chains(&leaf, &[second.der(), first.der()], &element));
    assert!(chains(&leaf, &[first.der(), second.der()], &element));
    assert!(
        !chains(&leaf, &[second.der()], &element),
        "a missing link breaks the path"
    );
    assert!(
        !chains(&leaf, &[], &element),
        "intermediates are never fetched"
    );
    assert!(
        chains(&leaf, &[], &[second.bundle_element()]),
        "an intermediate in the bundle is an authority of its own"
    );
}

#[test]
fn a_certificate_of_another_authority_does_not_chain() {
    let authority = TestAuthority::root("mesh");
    let stranger = TestAuthority::root("mesh");
    let leaf = stranger.issue(&Leaf::uri(WEB));
    assert!(!chains(&leaf, &[], &[authority.bundle_element()]));
    assert!(
        !chains(&leaf, &[stranger.der()], &[authority.bundle_element()]),
        "the stranger's own authority in the chain is no anchor"
    );
    assert!(!chains(&leaf, &[], &[]), "an empty bundle trusts nothing");
}

#[test]
fn an_element_that_is_not_an_authority_holding_its_key_trusts_nothing() {
    let authority = TestAuthority::root("mesh");
    let leaf = authority.issue(&Leaf::uri(WEB));
    let impostor = TestAuthority::root("impostor");
    assert!(
        !chains(&leaf, &[], &[authority.element_with_key_of(&impostor)]),
        "the certificate does not hold the element's key"
    );
    assert!(
        chains(
            &leaf,
            &[],
            &[
                authority.element_with_key_of(&impostor),
                not_an_authority_element("careless"),
                authority.bundle_element(),
            ]
        ),
        "such an element is passed over, and the rest of the bundle still trusts"
    );
    let workload = authority.issue(&Leaf::uri("spiffe://cluster.local/ns/shop/sa/api"));
    let element = serde_json::json!({
        "use": "x509-svid",
        "kty": "EC",
        "crv": "P-256",
        "x": "AAAA",
        "y": "AAAA",
        "x5c": [base64_of(&workload)],
    });
    assert!(
        !chains(&leaf, &[], &[element]),
        "a workload's certificate is no authority"
    );
    for unreadable in ["", "{}", "not json", r#"{"x5c":["!!"]}"#, r#"{"x5c":[]}"#] {
        assert!(
            !X509CertificateCheck.chains_to(
                &leaf,
                &[],
                &[unreadable],
                &[],
                OffsetDateTime::now_utc()
            ),
            "{unreadable}"
        );
    }
}

fn base64_of(der: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(der)
}

#[test]
fn a_certificate_out_of_its_time_does_not_chain() {
    let authority = TestAuthority::root("mesh");
    let expired = authority.issue(&Leaf {
        expired: true,
        ..Leaf::uri(WEB)
    });
    assert!(!chains(&expired, &[], &[authority.bundle_element()]));
    let leaf = authority.issue(&Leaf::uri(WEB));
    let element = authority.bundle_element().to_string();
    assert!(
        !X509CertificateCheck.chains_to(
            &leaf,
            &[],
            &[&element],
            &[],
            OffsetDateTime::now_utc() + Duration::days(365 * 3000),
        ),
        "checked at the time given"
    );
}

#[test]
fn a_workload_certificate_must_be_one_for_a_client() {
    let authority = TestAuthority::root("mesh");
    let element = [authority.bundle_element()];
    let is_authority = authority.issue(&Leaf {
        authority: true,
        ..Leaf::uri(WEB)
    });
    assert!(
        !chains(&is_authority, &[], &element),
        "an authority is not a workload"
    );
    let server_only = authority.issue(&Leaf {
        server_only: true,
        ..Leaf::uri(WEB)
    });
    assert!(
        !chains(&server_only, &[], &element),
        "its extended key usages leave out clientAuth"
    );
}

#[test]
fn too_long_a_chain_or_a_certificate_that_does_not_read_is_refused() {
    let authority = TestAuthority::root("mesh");
    let leaf = authority.issue(&Leaf::uri(WEB));
    let element = [authority.bundle_element()];
    let long: Vec<Vec<u8>> = (0..=hodor_oauth::api::MAX_FORWARDED_CHAIN)
        .map(|_| authority.der())
        .collect();
    assert!(!chains(&leaf, &long, &element));
    assert!(!chains(b"not a certificate", &[], &element));
}

/// What a company's server presents: a certificate with a subject and
/// alternative names of every kind.
fn company_leaf() -> Leaf {
    Leaf {
        subject: vec![
            ("C".to_owned(), "GB".to_owned()),
            ("O".to_owned(), "Example Corp".to_owned()),
            ("CN".to_owned(), "billing".to_owned()),
        ],
        uris: vec!["https://example.com/clients/billing".to_owned()],
        dns_names: vec!["billing.example.com".to_owned()],
        ip_addresses: vec![
            "192.0.2.7".parse().expect("ip"),
            "2001:db8::1".parse().expect("ip"),
        ],
        emails: vec!["billing@example.com".to_owned()],
        ..Leaf::default()
    }
}

#[test]
fn the_details_of_a_certificate_are_its_subject_and_every_alternative_name() {
    let authority = TestAuthority::root("Example Corp");
    let details = X509CertificateCheck
        .details(&authority.issue(&company_leaf()))
        .expect("details");
    assert_eq!(
        details,
        CertificateDetails {
            subject: vec![
                vec![("2.5.4.6".to_owned(), "GB".to_owned())],
                vec![("2.5.4.10".to_owned(), "Example Corp".to_owned())],
                vec![("2.5.4.3".to_owned(), "billing".to_owned())],
            ],
            dns_names: vec!["billing.example.com".to_owned()],
            uris: vec!["https://example.com/clients/billing".to_owned()],
            ip_addresses: vec![
                "192.0.2.7".parse().expect("ip"),
                "2001:db8::1".parse().expect("ip"),
            ],
            emails: vec!["billing@example.com".to_owned()],
        }
    );
    for (kind, value) in [
        (SubjectKind::SubjectDn, "CN=billing, O=Example Corp, C=GB"),
        (SubjectKind::SanDns, "billing.example.com"),
        (SubjectKind::SanUri, "https://example.com/clients/billing"),
        (SubjectKind::SanIp, "2001:0db8::0001"),
        (SubjectKind::SanEmail, "billing@EXAMPLE.com"),
    ] {
        let subject = CertificateSubject::parse(kind, value).expect("a subject");
        assert!(subject.matches(&details), "{value}");
    }
    assert_eq!(X509CertificateCheck.details(b"not a certificate"), None);
}

#[test]
fn a_certificate_is_issued_by_an_authority_given_in_der_and_by_no_other() {
    let company = TestAuthority::root("Example Corp");
    let issuing = company.intermediate("Example Corp issuing");
    let other = TestAuthority::root("Other Corp");
    let leaf = issuing.issue(&company_leaf());
    let now = OffsetDateTime::now_utc();
    assert!(X509CertificateCheck.issued_by(&leaf, &[issuing.der()], &[company.der()], now));
    assert!(X509CertificateCheck.issued_by(&leaf, &[], &[issuing.der()], now));
    assert!(
        !X509CertificateCheck.issued_by(&leaf, &[], &[company.der()], now),
        "no chain"
    );
    assert!(!X509CertificateCheck.issued_by(&leaf, &[issuing.der()], &[other.der()], now));
    assert!(!X509CertificateCheck.issued_by(&leaf, &[issuing.der()], &[], now));
    let expired = issuing.issue(&Leaf {
        expired: true,
        ..company_leaf()
    });
    assert!(!X509CertificateCheck.issued_by(&expired, &[], &[issuing.der()], now));
    let is_authority = issuing.issue(&Leaf {
        authority: true,
        ..company_leaf()
    });
    assert!(!X509CertificateCheck.issued_by(&is_authority, &[], &[issuing.der()], now));
    // A certificate that signs itself is no authority's, whatever chain
    // comes with it.
    let (own, _) = self_signed(&company_leaf(), "billing");
    assert!(!X509CertificateCheck.issued_by(&own, &[issuing.der()], &[company.der()], now));
}

#[test]
fn a_self_signed_certificate_holds_its_own_key_and_no_other() {
    let (certificate, jwk) = self_signed(&company_leaf(), "billing");
    let (_, other) = self_signed(&company_leaf(), "other");
    let now = OffsetDateTime::now_utc();
    assert!(X509CertificateCheck.holds_key(&certificate, &jwk.to_string(), now));
    assert!(!X509CertificateCheck.holds_key(&certificate, &other.to_string(), now));
    assert!(
        !X509CertificateCheck.holds_key(
            &certificate,
            &jwk.to_string(),
            now + Duration::days(365 * 3000)
        ),
        "outside its validity"
    );
    let (expired, expired_key) = self_signed(
        &Leaf {
            expired: true,
            ..company_leaf()
        },
        "billing",
    );
    assert!(!X509CertificateCheck.holds_key(&expired, &expired_key.to_string(), now));
    assert!(!X509CertificateCheck.holds_key(b"not a certificate", &jwk.to_string(), now));
    assert!(!X509CertificateCheck.holds_key(&certificate, "not a key", now));
}

#[test]
fn an_authority_is_read_with_its_names_validity_and_fingerprint() {
    let company = TestAuthority::root("Example Corp");
    let read = X509CertificateCheck
        .authority(&company.der())
        .expect("an authority");
    assert_eq!(read.der, company.der());
    assert_eq!(read.subject, "CN=Example Corp");
    assert_eq!(read.issuer, "CN=Example Corp");
    assert!(read.not_before < read.not_after);
    assert_eq!(read.fingerprint.len(), 64);
    let leaf = company.issue(&company_leaf());
    for refused in [leaf, b"not a certificate".to_vec()] {
        assert_eq!(
            X509CertificateCheck
                .authority(&refused)
                .expect_err("not an authority")
                .code(),
            "oauth.client_certificate_authority_invalid"
        );
    }
}
