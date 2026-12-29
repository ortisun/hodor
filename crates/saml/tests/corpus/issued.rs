//! IdP controls for the shared response corpus.
use super::*;
use hodor_saml::testing::check_issued_response as check_response;
use hodor_saml::{LoginRequest, LoginResponse, NameIdFormat};

#[path = "cases.rs"]
mod cases;

fn good() -> ResponseDraft {
    ResponseDraft {
        signed: Signed::Both,
        ..super::good()
    }
}

// Use the same values and keys as the incoming controls so that the
// exact same changes apply. This goes through the production writer.
fn signed_good() -> String {
    let sp = service_provider();
    let request = LoginRequest {
        id: REQUEST.to_owned(),
        issuer: sp.entity_id().to_owned(),
        consumer: sp.assertion_consumer_address().to_owned(),
        format: NameIdFormat::Persistent,
        passive: false,
    };
    let draft = good();
    identity_provider().issue(&LoginResponse {
        issuer: ISSUER,
        audience: &request.issuer,
        recipient: &request.consumer,
        request: Some(&request),
        subject: &draft.name_id,
        attributes: &draft.attributes.into_iter().collect(),
        response_id: &draft.response_id,
        assertion_id: ASSERTION_ID,
        authenticated: now(),
        now: now(),
        expires: now() + Duration::minutes(5),
    })
}

fn response_signed_good() -> String {
    signed_good()
}

fn signed_after(draft: &ResponseDraft, change: impl FnOnce(String) -> String) -> String {
    let provider = identity_provider();
    provider.sign_both(&change(draft.xml(provider.signature_algorithm())))
}

fn check(xml: &str) -> Result<Assertion, Reason> {
    check_response(
        &encode(xml),
        &Expected {
            service_provider: &service_provider(),
            issuer: ISSUER,
            key: &identity_provider().key(),
            request_id: REQUEST,
            now: now(),
        },
    )
    .map_err(|refusal| refusal.reason())
}

#[track_caller]
fn refused(xml: &str) -> Reason {
    check(xml).expect_err("invalid IdP response accepted")
}

#[test]
fn both_the_production_and_draft_controls_are_accepted() {
    for xml in [signed_good(), signed(&good())] {
        let assertion = check(&xml).expect("accepted");
        assert_eq!(assertion.name_id(), "ana@example.com");
        assert_eq!(assertion.first_value("name"), Some("Ana Lima"));
        assert_eq!(assertion.first_value("email"), Some("ana@example.com"));
    }
}

#[test]
fn the_inner_signature_is_required_even_with_a_signed_response() {
    let single = signed(&good_signed_on_the_response());
    assert!(super::check(&single).is_ok());
    assert_eq!(refused(&single), Reason::Unsigned);
}

#[test]
fn an_unchanged_issued_response_is_bound_to_the_intended_sign_on() {
    let posted = encode(&signed_good());
    let sp = service_provider();
    let expected = Expected {
        service_provider: &sp,
        issuer: ISSUER,
        key: &identity_provider().key(),
        request_id: REQUEST,
        now: now(),
    };
    let elsewhere = ServiceProvider::new("urn:elsewhere", sp.assertion_consumer_address());
    let moved = ServiceProvider::new(sp.entity_id(), "https://other.example/acs");
    let check_at = |expectation: Expected<'_>| {
        check_response(&posted, &expectation)
            .expect_err("not the original sign-on")
            .reason()
    };
    assert_eq!(
        check_at(Expected {
            service_provider: &elsewhere,
            ..expected
        }),
        Reason::Audience
    );
    assert_eq!(
        check_at(Expected {
            service_provider: &moved,
            ..expected
        }),
        Reason::Destination
    );
    assert_eq!(
        check_at(Expected {
            issuer: "urn:other-tenant",
            ..expected
        }),
        Reason::Issuer
    );
    assert_eq!(
        check_at(Expected {
            request_id: "_other",
            ..expected
        }),
        Reason::Request
    );
    // The two-minute assertion has expired even with the SP's one-minute clock allowance.
    assert_eq!(
        check_at(Expected {
            now: now() + Duration::minutes(3),
            ..expected
        }),
        Reason::Time
    );
    assert_eq!(
        check_at(Expected {
            now: now() - Duration::seconds(61),
            ..expected
        }),
        Reason::Time
    );
}
