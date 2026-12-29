//! Run the same checks with a single-signature provider and the Hodor IdP.
//! Use signed_good() for changes after signing. Invalid contents that have
//! to be signed use an explicit draft in the profile under test.
use super::*;

// Signature wrapping and parser differentials.

#[test]
fn wrapping_assertion_sibling() {
    let xml = signed_good();
    let assertion = assertion_of(&xml);
    let xml = replace_once(
        &xml,
        &assertion,
        &format!("{assertion}{}", forged_assertion()),
    );
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn wrapping_assertion_before() {
    let xml = signed_good();
    let assertion = assertion_of(&xml);
    let xml = replace_once(
        &xml,
        &assertion,
        &format!("{}{assertion}", forged_assertion()),
    );
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn wrapping_in_extensions() {
    let xml = signed_good();
    let assertion = assertion_of(&xml);
    let xml = replace_once(&xml, &assertion, &forged_assertion());
    let xml = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{assertion}</samlp:Extensions>"),
    );
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn wrapping_in_object() {
    let xml = response_signed_good();
    let assertion = assertion_of(&xml);
    let xml = replace_once(&xml, &assertion, &forged_assertion());
    let xml = replace_once(
        &xml,
        "</ds:Signature>",
        &format!("<ds:Object>{assertion}</ds:Object></ds:Signature>"),
    );
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn wrapping_response_signature() {
    let xml = response_signed_good();
    let assertion = assertion_of(&xml);
    let xml = replace_once(&xml, &assertion, &forged_assertion());
    let xml = replace_once(
        &xml,
        "</samlp:Response>",
        &format!("<samlp:Extensions>{assertion}</samlp:Extensions></samlp:Response>"),
    );
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn two_signatures() {
    let xml = signed_good();
    let signature = signature_of(&xml);
    let xml = replace_once(&xml, &signature, &format!("{signature}{signature}"));
    assert_eq!(refused(&xml), Reason::Wrapping);
}

#[test]
fn duplicate_id() {
    let xml = signed_good();
    let xml = after_response_issuer(
        &xml,
        &format!(
            r#"<samlp:Extensions><x:Decoy xmlns:x="urn:decoy" ID="{ASSERTION_ID}"/></samlp:Extensions>"#
        ),
    );
    assert_eq!(refused(&xml), Reason::DuplicateIdentifier);
}

#[test]
fn id_attribute_case() {
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        &format!(r#"<saml:Assertion ID="{ASSERTION_ID}""#),
        &format!(r#"<saml:Assertion id="{ASSERTION_ID}""#),
    );
    assert_eq!(refused(&xml), Reason::Reference);
}

#[test]
fn reference_empty_uri() {
    let xml = signed_good();
    let xml = replace_once(&xml, &format!(r##"URI="#{ASSERTION_ID}""##), r#"URI="""#);
    assert_eq!(refused(&xml), Reason::Reference);
}

#[test]
fn reference_xpointer() {
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        &format!(r##"URI="#{ASSERTION_ID}""##),
        &format!(r##"URI="#xpointer(id('{ASSERTION_ID}'))""##),
    );
    assert_eq!(refused(&xml), Reason::Reference);
}

#[test]
fn two_references() {
    let xml = signed_good();
    let reference = element(&xml, "<ds:Reference ", "</ds:Reference>");
    let xml = replace_once(&xml, &reference, &format!("{reference}{reference}"));
    assert_eq!(refused(&xml), Reason::Reference);
}

#[test]
fn namespace_redefinition() {
    let xml = signed_after(&good(), |xml| {
        replace_once(
            &xml,
            "<saml:Subject>",
            r#"<saml:Subject xmlns:saml="urn:not-saml">"#,
        )
    });
    assert_eq!(refused(&xml), Reason::Structure);
}

#[test]
fn comment_in_name_id() {
    let xml = signed_after(&good(), |xml| {
        replace_once(
            &xml,
            ">ana@example.com</saml:NameID>",
            ">ana@example.com<!---->.evil.example</saml:NameID>",
        )
    });
    assert_eq!(refused(&xml), Reason::Comment);
}

#[test]
fn entity_in_name_id() {
    // Not refused: a character reference is the same text to the signature
    // and to what is read, because both read the one parsed tree.
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        ">ana@example.com</saml:NameID>",
        ">ana&#64;example.com</saml:NameID>",
    );
    let assertion = check(&xml).expect("accepted");
    assert_eq!(assertion.name_id(), "ana@example.com");
}

#[test]
fn doctype() {
    let xml = format!("<!DOCTYPE samlp:Response>{}", signed_good());
    assert_eq!(refused(&xml), Reason::DocumentType);
}

#[test]
fn external_entity() {
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        ">ana@example.com</saml:NameID>",
        ">&leak;</saml:NameID>",
    );
    let xml =
        format!(r#"<!DOCTYPE samlp:Response [<!ENTITY leak SYSTEM "file:///etc/passwd">]>{xml}"#);
    assert_eq!(refused(&xml), Reason::DocumentType);
}

#[test]
fn entity_expansion() {
    let mut declarations = String::from(r#"<!ENTITY a0 "laugh">"#);
    for level in 1..10 {
        let previous = format!("&a{};", level - 1).repeat(10);
        declarations.push_str(&format!(r#"<!ENTITY a{level} "{previous}">"#));
    }
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        ">ana@example.com</saml:NameID>",
        ">&a9;</saml:NameID>",
    );
    let xml = format!("<!DOCTYPE samlp:Response [{declarations}]>{xml}");
    assert_eq!(refused(&xml), Reason::DocumentType);
}

#[test]
fn processing_instruction() {
    let xml = signed_good();
    let xml = replace_once(&xml, "<saml:Subject>", "<?evil data?><saml:Subject>");
    assert_eq!(refused(&xml), Reason::ProcessingInstruction);
}

#[test]
fn oversized() {
    let xml = signed_good();
    // Larger than the limit once decoded, and still small enough to post.
    let padding = "a".repeat(257 * 1024);
    let larger = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{padding}</samlp:Extensions>"),
    );
    assert_eq!(refused(&larger), Reason::Size);
    // So large that it is refused before it is decoded.
    let padding = "a".repeat(400 * 1024);
    let much_larger = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{padding}</samlp:Extensions>"),
    );
    assert_eq!(refused(&much_larger), Reason::Size);
}

#[test]
fn deeply_nested() {
    let xml = signed_good();
    let nested = format!(
        "{}{}",
        r#"<x:e xmlns:x="urn:deep">"#.repeat(1000),
        "</x:e>".repeat(1000)
    );
    let xml = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{nested}</samlp:Extensions>"),
    );
    assert_eq!(refused(&xml), Reason::Depth);
}

#[test]
fn namespace_flood() {
    // Parsing work grows with elements times prefixes in scope: within the
    // size limit this cost seconds before the limit on prefixes.
    let xml = signed_good();
    let mut opening = String::new();
    for level in 0..20 {
        opening.push_str(&format!(
            r#"<x:e xmlns:a{level}="urn:a" xmlns:b{level}="urn:b" xmlns:c{level}="urn:c" xmlns:x="urn:x">"#
        ));
    }
    let flood = format!("{opening}{}{}", "<x:a/>".repeat(2000), "</x:e>".repeat(20));
    let xml = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{flood}</samlp:Extensions>"),
    );
    assert_eq!(refused(&xml), Reason::Size);
}

#[test]
fn node_flood() {
    let xml = signed_good();
    let flood = r#"<x:a xmlns:x="urn:x"/>"#.repeat(10_000);
    let xml = after_response_issuer(
        &xml,
        &format!("<samlp:Extensions>{flood}</samlp:Extensions>"),
    );
    assert_eq!(refused(&xml), Reason::Size);
}

#[test]
fn percent_encoded_identifier() {
    // xml-sec decodes percent escapes in a reference: `#%5Fresponse-4f1d`
    // would name the response, while Hodor reads it as naming the assertion.
    let draft = ResponseDraft {
        assertion_id: "%5Fresponse-4f1d".to_owned(),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Reference);
}

#[test]
fn id_in_another_namespace() {
    let xml = signed_good();
    let xml = after_response_issuer(
        &xml,
        &format!(
            r#"<samlp:Extensions><x:Decoy xmlns:x="urn:decoy" x:ID="{ASSERTION_ID}"/></samlp:Extensions>"#
        ),
    );
    assert_eq!(refused(&xml), Reason::DuplicateIdentifier);
}

#[test]
fn not_base64() {
    let service_provider = service_provider();
    let key = identity_provider().key();
    let refusal = check_response(
        "%%% this is not base64 %%%",
        &Expected {
            service_provider: &service_provider,
            issuer: ISSUER,
            key: &key,
            request_id: REQUEST,
            now: now(),
        },
    )
    .expect_err("refused");
    assert_eq!(refusal.reason(), Reason::Malformed);
}

// Signatures that do not hold.

#[test]
fn unsigned() {
    let draft = ResponseDraft {
        signed: Signed::Nothing,
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Unsigned);
}

#[test]
fn signature_removed() {
    let xml = signed_good();
    let xml = replace_once(&xml, &signature_of(&xml), "");
    assert_eq!(refused(&xml), Reason::Unsigned);
}

#[test]
fn signature_value_changed() {
    let xml = flip_a_bit(
        &signed_good(),
        "<ds:SignatureValue>",
        "</ds:SignatureValue>",
    );
    assert_eq!(refused(&xml), Reason::Signature);
}

#[test]
fn digest_changed() {
    let xml = flip_a_bit(&signed_good(), "<ds:DigestValue>", "</ds:DigestValue>");
    assert_eq!(refused(&xml), Reason::Signature);
}

#[test]
fn subject_changed() {
    let xml = replace_once(
        &signed_good(),
        ">ana@example.com</saml:NameID>",
        ">eve@example.com</saml:NameID>",
    );
    assert_eq!(refused(&xml), Reason::Digest);
}

#[test]
fn attribute_added() {
    let xml = replace_once(
        &signed_good(),
        "<saml:Assertion ID=",
        r#"<saml:Assertion Consent="urn:added" ID="#,
    );
    assert_eq!(refused(&xml), Reason::Digest);
}

#[test]
fn other_key() {
    let draft = ResponseDraft {
        key_info: false,
        ..good()
    };
    assert_eq!(refused(&impostor().respond(&draft)), Reason::Signature);
}

#[test]
fn key_in_message() {
    // The impostor's certificate travels in `KeyInfo`; it is never used.
    let xml = impostor().respond(&good());
    assert!(xml.contains("X509Certificate>MII"), "{xml}");
    assert_eq!(refused(&xml), Reason::Signature);
}

#[test]
fn sha1_digest() {
    let xml = replace_in_signature(
        &signed_good(),
        "http://www.w3.org/2001/04/xmlenc#sha256",
        "http://www.w3.org/2000/09/xmldsig#sha1",
    );
    assert_eq!(refused(&xml), Reason::Algorithm);
}

#[test]
fn sha1_signature() {
    let xml = replace_in_signature(
        &signed_good(),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    );
    assert_eq!(refused(&xml), Reason::Algorithm);
}

#[test]
fn algorithm_key_mismatch() {
    let xml = replace_in_signature(
        &signed_good(),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
    );
    assert_eq!(refused(&xml), Reason::Algorithm);
}

#[test]
fn unknown_transform() {
    let xml = replace_in_signature(
        &signed_good(),
        r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"/>"#,
    );
    assert_eq!(refused(&xml), Reason::Transform);
}

#[test]
fn xslt_transform() {
    let xml = replace_in_signature(
        &signed_good(),
        r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
        concat!(
            r#"<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116">"#,
            r#"<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform" version="1.0"/>"#,
            "</ds:Transform>"
        ),
    );
    assert_eq!(refused(&xml), Reason::Transform);
}

// Wrong place, wrong time, wrong request.

#[test]
fn audience_other() {
    let draft = ResponseDraft {
        audiences: vec!["https://another-service.example".to_owned()],
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Audience);
}

#[test]
fn audience_missing() {
    let draft = ResponseDraft {
        audiences: Vec::new(),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Audience);
}

#[test]
fn destination_other() {
    let draft = ResponseDraft {
        destination: Some("https://another-service.example/saml".to_owned()),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Destination);
}

#[test]
fn destination_missing() {
    let draft = ResponseDraft {
        destination: None,
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Destination);
}

#[test]
fn recipient_other() {
    let draft = ResponseDraft {
        recipient: "https://another-service.example/saml".to_owned(),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Recipient);
}

#[test]
fn issuer_other() {
    let draft = ResponseDraft {
        issuer: "https://another-idp.example".to_owned(),
        response_issuer: Some("https://another-idp.example".to_owned()),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Issuer);
}

#[test]
fn in_response_to_unknown() {
    let draft = ResponseDraft {
        in_response_to: Some("_never-asked".to_owned()),
        confirmation_in_response_to: Some("_never-asked".to_owned()),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Request);
}

#[test]
fn unsolicited() {
    let draft = ResponseDraft {
        in_response_to: None,
        confirmation_in_response_to: None,
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Unsolicited);
}

#[test]
fn expired() {
    let draft = ResponseDraft {
        not_on_or_after: Some(now() - Duration::minutes(2)),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Time);
}

#[test]
fn not_yet_valid() {
    let draft = ResponseDraft {
        not_before: Some(now() + Duration::minutes(2)),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Time);
}

#[test]
fn confirmation_expired() {
    let draft = ResponseDraft {
        confirmation_not_on_or_after: now() - Duration::minutes(2),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Time);
}

#[test]
fn status_not_success() {
    let draft = ResponseDraft {
        status: "urn:oasis:names:tc:SAML:2.0:status:Responder".to_owned(),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Status);
}

#[test]
fn bearer_missing() {
    let draft = ResponseDraft {
        confirmation_method: "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches".to_owned(),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Confirmation);
}

#[test]
fn transient_name_id() {
    let draft = ResponseDraft {
        name_id_format: Some("urn:oasis:names:tc:SAML:2.0:nameid-format:transient".to_owned()),
        ..good()
    };
    assert_eq!(refused(&signed(&draft)), Reason::Subject);
}

// Encrypted assertions.

#[test]
fn encrypted_assertion() {
    let xml = signed_good();
    let xml = replace_once(
        &xml,
        &assertion_of(&xml),
        concat!(
            "<saml:EncryptedAssertion>",
            r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>"#,
            "</saml:EncryptedAssertion>"
        ),
    );
    assert_eq!(refused(&xml), Reason::Encrypted);
}
