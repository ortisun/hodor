//! FAPI-CIBA, rule by rule: each rule of the client refuses a client that
//! breaks it when it is saved and finds it out when it is used. The rules
//! of each request are those of a signed backchannel authentication
//! request, tested with it.

use super::*;
use crate::domain::application::ApplicationId;
use crate::domain::client::{BackchannelSigningAlgorithm, Client};
use crate::domain::secret::ClientSecret;
use hodor_kernel::Timestamp;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};

/// A client of a call centre that keeps every rule of FAPI-CIBA, in poll
/// mode, proving who it is with `private_key_jwt`.
fn kept() -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Bank call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba, GrantType::RefreshToken],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.backchannel_signing_algorithm = Some(BackchannelSigningAlgorithm::Ps256);
    settings.certificate_bound_access_tokens = true;
    settings.id_token_algorithm = IdTokenAlgorithm::Ps256;
    settings.allowed_scopes = vec!["openid".to_owned(), "accounts".to_owned()];
    settings.security_profile = Some(SecurityProfile::FapiCiba);
    settings
}

/// The rule a client of `client_type` with `settings` is refused for when
/// it is saved.
fn refused(client_type: ClientType, settings: ClientSettings) -> String {
    let error = settings.checked(client_type).expect_err("refused");
    assert_eq!(error.code(), "oauth.client_security_profile_unkept");
    error.message().to_owned()
}

fn create(settings: ClientSettings) -> Client {
    Client::create(
        ApplicationId::generate(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        Timestamp::UNIX_EPOCH,
        &CountingRandom::default(),
        &FakeDigest,
    )
    .expect("kept")
    .0
}

#[test]
fn a_client_that_keeps_every_rule_is_saved_in_poll_and_in_ping() {
    let client = create(kept());
    assert_eq!(client.security_profile(), Some(SecurityProfile::FapiCiba));
    assert_eq!(client.profile_breach(), None);

    // Ping, with mutual TLS and `ES256`, and the backchannel grant alone.
    let mut ping = kept();
    ping.grant_types = vec![GrantType::Ciba];
    ping.authentication_method = AuthenticationMethod::SelfSignedTlsClientAuth;
    ping.backchannel_delivery_mode = Some(BackchannelDeliveryMode::Ping);
    ping.backchannel_notification_endpoint = Some("https://bank.example.com/ciba".to_owned());
    ping.backchannel_signing_algorithm = Some(BackchannelSigningAlgorithm::Es256);
    ping.id_token_algorithm = IdTokenAlgorithm::Es256;
    ping.checked(ClientType::Confidential)
        .expect("ping keeps the profile");
}

#[test]
fn a_public_client_is_refused() {
    // The grant's own rule refuses it first, when it is saved; the
    // profile's holds as well, for a client read from storage.
    let mut settings = kept();
    settings.authentication_method = AuthenticationMethod::None;
    let error = settings
        .clone()
        .checked(ClientType::Public)
        .expect_err("refused");
    assert_eq!(
        error.code(),
        "oauth.client_backchannel_authentication_invalid"
    );
    let rule = SecurityProfile::FapiCiba
        .breach(ClientType::Public, &settings)
        .expect("refused by the profile");
    assert!(rule.contains("confidential"), "{rule}");
}

#[test]
fn a_secret_is_refused_as_the_way_it_proves_who_it_is() {
    for method in [
        AuthenticationMethod::ClientSecretBasic,
        AuthenticationMethod::ClientSecretPost,
    ] {
        let mut settings = kept();
        settings.authentication_method = method;
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("private_key_jwt"), "{method:?}: {rule}");
    }
}

#[test]
fn push_is_refused() {
    let mut settings = kept();
    settings.certificate_bound_access_tokens = false;
    settings.backchannel_delivery_mode = Some(BackchannelDeliveryMode::Push);
    settings.backchannel_notification_endpoint = Some("https://bank.example.com/ciba".to_owned());
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("push mode"), "{rule}");
}

#[test]
fn the_backchannel_grant_is_required_and_no_grant_but_refresh_beside_it() {
    let mut without = kept();
    without.grant_types = vec![GrantType::ClientCredentials];
    without.backchannel_delivery_mode = None;
    without.backchannel_signing_algorithm = None;
    let rule = refused(ClientType::Confidential, without);
    assert!(rule.contains("urn:openid:params:grant-type:ciba"), "{rule}");

    for other in [
        GrantType::AuthorizationCode,
        GrantType::ClientCredentials,
        GrantType::DeviceCode,
        GrantType::JwtBearer,
    ] {
        let mut settings = kept();
        settings.grant_types.push(other);
        if other == GrantType::AuthorizationCode {
            settings.redirect_uris = vec!["https://bank.example.com/callback".to_owned()];
            settings.response_types = vec![crate::domain::response::ResponseType::Code];
        }
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("only `refresh_token`"), "{other:?}: {rule}");
    }
}

#[test]
fn requests_that_need_not_be_signed_or_may_be_rs256_are_refused() {
    for algorithm in [None, Some(BackchannelSigningAlgorithm::Rs256)] {
        let mut settings = kept();
        settings.backchannel_signing_algorithm = algorithm;
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("`PS256` or `ES256`"), "{algorithm:?}: {rule}");
    }
}

#[test]
fn tokens_not_bound_to_the_certificate_are_refused() {
    let mut settings = kept();
    settings.certificate_bound_access_tokens = false;
    settings.dpop_bound_access_tokens = true;
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("certificate"), "{rule}");
}

/// A change of a client's settings.
type Change = fn(&mut ClientSettings);

#[test]
fn hodor_signs_for_it_with_ps256_or_es256_only() {
    let cases: [(&str, Change); 5] = [
        ("ID tokens with RS256", |settings| {
            settings.id_token_algorithm = IdTokenAlgorithm::Rs256;
        }),
        ("ID tokens with EdDSA", |settings| {
            settings.id_token_algorithm = IdTokenAlgorithm::EdDsa;
        }),
        ("UserInfo with RS256", |settings| {
            settings.userinfo_algorithm = Some(IdTokenAlgorithm::Rs256);
        }),
        ("introspection with EdDSA", |settings| {
            settings.introspection_algorithm = IdTokenAlgorithm::EdDsa;
        }),
        ("signed answers with RS256", |settings| {
            settings.authorization_algorithm = IdTokenAlgorithm::Rs256;
        }),
    ];
    for (case, change) in cases {
        let mut settings = kept();
        change(&mut settings);
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("Hodor signs"), "{case}: {rule}");
    }
}

#[test]
fn a_stored_client_that_no_longer_keeps_its_profile_is_found_out() {
    let client = create(kept());
    let mut stored = client.snapshot().clone();
    stored.settings.backchannel_signing_algorithm = None;
    let changed = Client::from_snapshot(stored);
    assert!(
        changed
            .profile_breach()
            .is_some_and(|rule| rule.contains("signs its backchannel authentication requests"))
    );
}

#[test]
fn the_profile_answers_for_itself() {
    let profile = SecurityProfile::parse("fapi_ciba").expect("built");
    assert_eq!(profile, SecurityProfile::FapiCiba);
    assert_eq!(profile.as_str(), "fapi_ciba");
    assert!(profile.signs_backchannel_requests());
    assert!(!profile.requires_request_objects());
    assert!(!profile.requires_pushed_requests());
    assert!(!profile.issuer_audience_only());
    assert!(!profile.keeps_refresh_tokens());
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Ps256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Es256));
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::Rs256));
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::EdDsa));
    assert!(profile.accepts_answer_signature(IdTokenAlgorithm::Es256));
    assert!(!profile.accepts_answer_signature(IdTokenAlgorithm::EdDsa));
    assert_eq!(
        profile.pushed_lifetime(Duration::minutes(10)),
        Duration::minutes(10)
    );
}
