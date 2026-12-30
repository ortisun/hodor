//! Functional round trips over valid messages. The fixed refusal cases live in corpus.rs.
use std::sync::OnceLock;

use hodor_saml::{
    AuthenticationRequest, BrowserRequest, Expected, LoginResponse, ServiceProvider,
    check_response, request_id,
    testing::{ResponseDraft, Signed, TestIdentityProvider, check_issued_response, encode},
};
use proptest::prelude::*;
use time::{Duration, OffsetDateTime};

const SSO: &str = "https://idp.example/sso";

fn provider() -> &'static TestIdentityProvider {
    static PROVIDER: OnceLock<TestIdentityProvider> = OnceLock::new();
    PROVIDER.get_or_init(|| TestIdentityProvider::rsa("urn:example:idp"))
}

fn value() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec!["a", "7", "é", "東", "&", "<", ">", "'", "\""]),
        1..24,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn incoming_subject_session_and_attributes(
        id in any::<[u8;20]>(), subject in value(), groups in prop::collection::vec(value(), 1..5),
        on_response in any::<bool>(),
    ) {
        let sp = ServiceProvider::new("urn:books", "https://books.example/acs");
        let idp = provider();
        let now = OffsetDateTime::UNIX_EPOCH;
        let request = request_id(id);
        let draft = ResponseDraft {
            signed: if on_response { Signed::Response } else { Signed::Assertion },
            name_id: subject,
            attributes: vec![("groups".into(), groups)],
            session_index: Some(format!("session-{request}")),
            ..ResponseDraft::good(&sp, idp, &request, now)
        };
        let expected = Expected {
            service_provider: &sp, issuer: idp.entity_id(), key: &idp.key(), request_id: &request, now,
        };
        let assertion = check_response(&encode(&idp.respond(&draft)), &expected).expect("valid response");
        prop_assert_eq!(assertion.name_id(), draft.name_id);
        prop_assert_eq!(assertion.session_index(), draft.session_index.as_deref());
        prop_assert_eq!(assertion.attributes().len(), 1);
        prop_assert_eq!(assertion.attributes()[0].name(), "groups");
        prop_assert_eq!(assertion.attributes()[0].values(), &draft.attributes[0].1);
    }

    #[test]
    fn redirect_to_doubly_signed_response(
        id in any::<[u8;20]>(), relay in "[a-zA-Z0-9+/=%]{1,64}", app in "[a-z]{1,15}",
        subject in value(), team in value(), seconds in 1_700_000_000i64..1_900_000_000,
    ) {
        let now = OffsetDateTime::from_unix_timestamp(seconds).expect("valid instant");
        let sp = ServiceProvider::new(format!("urn:{app}"), format!("https://{app}.example/acs"));
        let idp = provider();
        let request = request_id(id);
        let url = AuthenticationRequest {
            id: &request, service_provider: &sp, single_sign_on_address: SSO, issue_instant: now,
        }.redirect_address(&relay);
        let browser = BrowserRequest::parse(url.split_once('?').expect("query").1, true).expect("redirect");
        prop_assert_eq!(browser.relay(), Some(relay.as_str()));
        let login = browser.login(SSO, now).expect("valid request");
        prop_assert_eq!(&login.id, &request);
        prop_assert_eq!(&login.issuer, sp.entity_id());
        prop_assert_eq!(&login.consumer, sp.assertion_consumer_address());
        let xml = idp.issue(&LoginResponse {
            issuer: idp.entity_id(), audience: &login.issuer, recipient: &login.consumer,
            request: Some(&login), subject: &subject,
            attributes: &[("team".into(), vec![team.clone()])].into(),
            response_id: "_response", assertion_id: "_assertion",
            authenticated: now, now, expires: now + Duration::minutes(5),
        });
        let expected = Expected {
            service_provider: &sp, issuer: idp.entity_id(), key: &idp.key(), request_id: &request, now,
        };
        let assertion = check_issued_response(&encode(&xml), &expected).expect("both signatures verified");
        prop_assert_eq!(assertion.name_id(), subject);
        prop_assert_eq!(assertion.first_value("team"), Some(team.as_str()));
    }
}
