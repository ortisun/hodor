use super::*;
use hodor_kernel::DomainEvent as _;

fn attribute(oid: &str, value: &str) -> Attribute {
    (oid.to_owned(), value.to_owned())
}

/// `C=GB`, `O=Example Corp`, `CN=billing`, in the order of a certificate.
fn billing() -> CertificateDetails {
    CertificateDetails {
        subject: vec![
            vec![attribute("2.5.4.6", "GB")],
            vec![attribute("2.5.4.10", "Example Corp")],
            vec![attribute("2.5.4.3", "billing")],
        ],
        dns_names: vec!["billing.example.com".to_owned()],
        uris: vec!["https://example.com/clients/billing".to_owned()],
        ip_addresses: vec![
            "192.0.2.7".parse().expect("ip"),
            "2001:db8::1".parse().expect("ip"),
        ],
        emails: vec!["Billing@Example.COM".to_owned()],
    }
}

fn subject(kind: SubjectKind, value: &str) -> CertificateSubject {
    CertificateSubject::parse(kind, value).expect("a subject value")
}

#[test]
fn a_distinguished_name_matches_by_its_parts_not_its_writing() {
    let certificate = billing();
    for written in [
        "CN=billing,O=Example Corp,C=GB",
        "cn=Billing, o=example corp, c=gb",
        "CN = billing , O=Example  Corp,C=GB",
        "2.5.4.3=billing,O=Example\\20Corp,C=GB",
        "CN=billing,O=Example\\ Corp,C=GB",
    ] {
        assert!(
            subject(SubjectKind::SubjectDn, written).matches(&certificate),
            "{written}"
        );
    }
}

#[test]
fn a_distinguished_name_does_not_match_a_near_miss() {
    let certificate = billing();
    for written in [
        // Another value, another order, a part more, a part less.
        "CN=billing2,O=Example Corp,C=GB",
        "C=GB,O=Example Corp,CN=billing",
        "CN=billing,OU=Payments,O=Example Corp,C=GB",
        "CN=billing,O=Example Corp",
        // The same values under other types, or joined in one part.
        "OU=billing,O=Example Corp,C=GB",
        "CN=billing+O=Example Corp,C=GB",
        // A prefix of the value.
        "CN=bill,O=Example Corp,C=GB",
    ] {
        assert!(
            !subject(SubjectKind::SubjectDn, written).matches(&certificate),
            "{written}"
        );
    }
}

#[test]
fn a_relative_distinguished_name_of_several_attributes_is_a_set() {
    let certificate = CertificateDetails {
        subject: vec![vec![
            attribute("2.5.4.3", "billing"),
            attribute("0.9.2342.19200300.100.1.1", "42"),
        ]],
        ..CertificateDetails::default()
    };
    assert!(subject(SubjectKind::SubjectDn, "UID=42+CN=billing").matches(&certificate));
    assert!(subject(SubjectKind::SubjectDn, "CN=billing+UID=42").matches(&certificate));
    assert!(!subject(SubjectKind::SubjectDn, "CN=billing").matches(&certificate));
}

#[test]
fn a_distinguished_name_that_does_not_read_is_refused() {
    for written in [
        "",
        "billing",
        "CN=",
        "CN=billing,",
        "XX=billing",
        "01.2=billing",
        "CN=#0403616263",
        "CN=a=b",
        "CN=a;b",
        "CN=bad\\escape",
        "CN=\\ff\\fe",
    ] {
        let refused =
            CertificateSubject::parse(SubjectKind::SubjectDn, written).expect_err(written);
        assert_eq!(
            refused.code(),
            "oauth.client_certificate_subject_invalid",
            "{written}"
        );
    }
    let long = format!("CN={}", "a".repeat(MAX_SUBJECT_DN_LENGTH));
    assert!(CertificateSubject::parse(SubjectKind::SubjectDn, &long).is_err());
}

#[test]
fn each_alternative_name_matches_as_its_member_says() {
    let certificate = billing();
    assert!(subject(SubjectKind::SanDns, "BILLING.example.com").matches(&certificate));
    assert!(!subject(SubjectKind::SanDns, "example.com").matches(&certificate));
    assert!(!subject(SubjectKind::SanDns, "*.example.com").matches(&certificate));
    assert!(
        subject(SubjectKind::SanUri, "https://example.com/clients/billing").matches(&certificate)
    );
    assert!(
        !subject(SubjectKind::SanUri, "https://example.com/clients/Billing").matches(&certificate)
    );
    assert!(
        !subject(SubjectKind::SanUri, "https://example.com/clients/bill").matches(&certificate)
    );
    assert!(subject(SubjectKind::SanIp, "2001:0db8:0:0:0:0:0:1").matches(&certificate));
    assert!(subject(SubjectKind::SanIp, "192.0.2.7").matches(&certificate));
    assert!(!subject(SubjectKind::SanIp, "192.0.2.8").matches(&certificate));
    assert!(subject(SubjectKind::SanEmail, "Billing@example.com").matches(&certificate));
    assert!(!subject(SubjectKind::SanEmail, "billing@example.com").matches(&certificate));
    // A name of one kind never matches a member of another.
    assert!(!subject(SubjectKind::SanDns, "billing").matches(&certificate));
}

#[test]
fn a_wildcard_is_a_character_like_any_other() {
    let certificate = CertificateDetails {
        dns_names: vec!["*.example.com".to_owned()],
        ..CertificateDetails::default()
    };
    assert!(subject(SubjectKind::SanDns, "*.example.com").matches(&certificate));
    assert!(!subject(SubjectKind::SanDns, "billing.example.com").matches(&certificate));
}

#[test]
fn an_ip_address_is_kept_as_hodor_writes_it() {
    assert_eq!(
        subject(SubjectKind::SanIp, "2001:0db8:0:0:0:0:0:1").value(),
        "2001:db8::1"
    );
}

#[test]
fn values_that_break_their_rule_are_refused() {
    for (kind, value) in [
        (SubjectKind::SanDns, ""),
        (SubjectKind::SanDns, "billing..example.com"),
        (SubjectKind::SanDns, "billing.*.example.com"),
        (SubjectKind::SanDns, "-billing.example.com"),
        (SubjectKind::SanUri, "example.com/billing"),
        (SubjectKind::SanUri, "https://example.com/a b"),
        (SubjectKind::SanUri, "1https://example.com"),
        (SubjectKind::SanIp, "192.0.2"),
        (SubjectKind::SanIp, "example.com"),
        (SubjectKind::SanEmail, "billing"),
        (SubjectKind::SanEmail, "@example.com"),
        (SubjectKind::SanEmail, "billing@"),
        (SubjectKind::SanEmail, "a@b@example.com"),
    ] {
        let refused = CertificateSubject::parse(kind, value).expect_err(value);
        assert_eq!(
            refused.code(),
            "oauth.client_certificate_subject_invalid",
            "{value}"
        );
    }
}

#[test]
fn a_client_names_one_member_at_most() {
    assert_eq!(
        CertificateSubject::from_members([None; 5]).expect("none"),
        None
    );
    let one =
        CertificateSubject::from_members([None, Some("billing.example.com"), None, None, None])
            .expect("one")
            .expect("a subject");
    assert_eq!(one.kind(), SubjectKind::SanDns);
    let members = CertificateSubject::members(Some(&one));
    assert_eq!(
        members[1],
        ("tls_client_auth_san_dns", Some("billing.example.com"))
    );
    assert_eq!(members[0], ("tls_client_auth_subject_dn", None));
    let two = CertificateSubject::from_members([
        Some("CN=billing"),
        Some("billing.example.com"),
        None,
        None,
        None,
    ])
    .expect_err("two");
    assert_eq!(two.code(), "oauth.client_certificate_subject_invalid");
}

#[test]
fn every_stored_member_reads_back() {
    for kind in SubjectKind::ALL {
        assert_eq!(SubjectKind::parse(kind.as_str()).expect("known"), kind);
    }
    assert!(SubjectKind::parse("tls_client_auth_subject_dn").is_err());
}

#[test]
fn an_authority_is_given_in_pem_or_base64() {
    let der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
    let pem = pem_of(&der);
    assert_eq!(certificate_der(&pem).expect("pem"), der);
    assert_eq!(
        certificate_der(&STANDARD.encode(&der)).expect("base64"),
        der
    );
    let two = format!("{pem}{pem}");
    assert_eq!(
        certificate_der(&two).expect_err("two").code(),
        "oauth.client_certificate_authority_invalid"
    );
    assert!(certificate_der("not a certificate!").is_err());
    let large = STANDARD.encode(vec![0u8; MAX_AUTHORITY_CERTIFICATE_BYTES + 1]);
    assert!(certificate_der(&large).is_err());
}

#[test]
fn an_authority_has_a_name_and_is_within_its_validity() {
    let now = Timestamp::UNIX_EPOCH + time::Duration::days(1000);
    let certificate = AuthorityCertificate {
        der: vec![1],
        subject: "CN=Example CA".to_owned(),
        issuer: "CN=Example CA".to_owned(),
        not_before: now - time::Duration::days(1),
        not_after: now + time::Duration::days(1),
        fingerprint: "ab".repeat(32),
    };
    let (authority, event) = ClientCertificateAuthority::new(" Example ", certificate.clone(), now)
        .expect("an authority");
    assert_eq!(authority.name, "Example");
    assert_eq!(
        event.event_type(),
        "oauth.client_certificate_authority_added"
    );
    assert_eq!(
        authority.removed_event().event_type(),
        "oauth.client_certificate_authority_removed"
    );
    for name in ["", "  ", &"a".repeat(201), "a\nb"] {
        assert!(ClientCertificateAuthority::new(name, certificate.clone(), now).is_err());
    }
    let expired = AuthorityCertificate {
        not_after: now - time::Duration::seconds(1),
        ..certificate.clone()
    };
    assert!(ClientCertificateAuthority::new("Example", expired, now).is_err());
    let early = AuthorityCertificate {
        not_before: now + time::Duration::seconds(1),
        ..certificate
    };
    assert!(ClientCertificateAuthority::new("Example", early, now).is_err());
}
