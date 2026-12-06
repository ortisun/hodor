use super::*;
use crate::domain::application::ApplicationId;
use crate::domain::browser_access::BrowserAccessTokens;
use crate::domain::client::{Client, ExchangeRule};
use crate::domain::pushed::{PushedRequestPolicy, client_pushed_lifetime};
use crate::domain::secret::ClientSecret;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
use hodor_kernel::{Timestamp, UserId};

/// A client that keeps every rule of the FAPI 2.0 Security Profile.
fn kept() -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Open banking",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        vec!["https://bank.example.com/callback".to_owned()],
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.require_pushed_requests = true;
    settings.dpop_bound_access_tokens = true;
    settings.id_token_algorithm = IdTokenAlgorithm::Ps256;
    settings.security_profile = Some(SecurityProfile::Fapi2Security);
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
fn a_client_that_keeps_every_rule_is_saved() {
    let client = create(kept());
    assert_eq!(
        client.security_profile(),
        Some(SecurityProfile::Fapi2Security)
    );
    assert_eq!(client.profile_breach(), None);
    // Bound to its certificate instead of a key, with mutual TLS for a
    // workload, and for client credentials alone.
    let mut credentials = ClientSettings::new(
        "Open banking batch",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    credentials.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    credentials.certificate_bound_access_tokens = true;
    credentials.security_profile = Some(SecurityProfile::Fapi2Security);
    credentials
        .checked(ClientType::Confidential)
        .expect("client credentials keep the profile without pushed requests");
}

#[test]
fn a_client_held_to_no_profile_is_held_to_none_of_its_rules() {
    let mut settings = kept();
    settings.security_profile = None;
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.dpop_bound_access_tokens = false;
    settings.require_pushed_requests = false;
    settings.id_token_algorithm = IdTokenAlgorithm::Rs256;
    settings
        .checked(ClientType::Confidential)
        .expect("no profile");
}

#[test]
fn a_public_client_is_refused() {
    let mut settings = kept();
    settings.authentication_method = AuthenticationMethod::None;
    let rule = refused(ClientType::Public, settings);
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
        assert!(
            rule.contains("`private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`"),
            "{rule}"
        );
    }
}

#[test]
fn token_exchange_is_refused() {
    let mut settings = ClientSettings::new(
        "Open banking agent",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials, GrantType::TokenExchange],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.dpop_bound_access_tokens = true;
    settings.principal = Some(UserId::generate());
    settings.exchange_rules = vec![ExchangeRule {
        subject_audience: "urn:example:assistant".to_owned(),
        audience: "https://bank.example.com".to_owned(),
    }];
    settings.security_profile = Some(SecurityProfile::Fapi2Security);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn the_backchannel_authentication_grant_is_refused() {
    // FAPI-CIBA is a profile of its own (Issue-157); the FAPI 2.0 Security
    // Profile defines no backchannel authentication (Decision 0095).
    let mut settings = kept();
    settings.grant_types.push(GrantType::Ciba);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
    let mut alone = ClientSettings::new(
        "Open banking call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    alone.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    alone.dpop_bound_access_tokens = true;
    alone.security_profile = Some(SecurityProfile::Fapi2Security);
    let rule = refused(ClientType::Confidential, alone);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn a_response_type_other_than_code_is_refused() {
    let mut settings = kept();
    settings.response_types = vec![ResponseType::Code, ResponseType::CodeIdToken];
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`code` only"), "{rule}");
}

#[test]
fn the_mark_for_access_tokens_through_the_browser_is_refused() {
    let mut settings = kept();
    settings.dpop_bound_access_tokens = false;
    settings.browser_access_tokens = Some(BrowserAccessTokens::asked(Vec::new()));
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("never marked"), "{rule}");
}

#[test]
fn a_code_without_pkce_is_refused() {
    let mut settings = kept();
    settings.require_pkce = false;
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("PKCE"), "{rule}");
}

#[test]
fn requests_that_need_not_be_pushed_are_refused() {
    let mut settings = kept();
    settings.require_pushed_requests = false;
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("pushes its requests"), "{rule}");
}

#[test]
fn tokens_bound_to_nothing_are_refused() {
    let mut settings = kept();
    settings.dpop_bound_access_tokens = false;
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("binds its tokens"), "{rule}");
}

#[test]
fn rs256_is_refused_for_what_hodor_signs() {
    let mut id_token = kept();
    id_token.id_token_algorithm = IdTokenAlgorithm::Rs256;
    let rule = refused(ClientType::Confidential, id_token);
    assert!(rule.contains("`PS256`, `ES256` or `EdDSA`"), "{rule}");
    let mut userinfo = kept();
    userinfo.userinfo_algorithm = Some(IdTokenAlgorithm::Rs256);
    refused(ClientType::Confidential, userinfo);
    let mut introspection = kept();
    introspection.introspection_algorithm = IdTokenAlgorithm::Rs256;
    let rule = refused(ClientType::Confidential, introspection);
    assert!(rule.contains("`PS256`, `ES256` or `EdDSA`"), "{rule}");
    for algorithm in [
        IdTokenAlgorithm::Ps256,
        IdTokenAlgorithm::Es256,
        IdTokenAlgorithm::EdDsa,
    ] {
        let mut settings = kept();
        settings.id_token_algorithm = algorithm;
        settings.userinfo_algorithm = Some(algorithm);
        settings.introspection_algorithm = algorithm;
        settings
            .checked(ClientType::Confidential)
            .expect("an algorithm of the profile");
    }
}

#[test]
fn signed_answers_of_the_authorization_endpoint_are_never_rs256() {
    let profile = SecurityProfile::Fapi2Security;
    assert!(!profile.accepts_answer_signature(IdTokenAlgorithm::Rs256));
    let mut settings = kept();
    settings.authorization_algorithm = IdTokenAlgorithm::Rs256;
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`PS256`, `ES256` or `EdDSA`"), "{rule}");
    for algorithm in [
        IdTokenAlgorithm::Ps256,
        IdTokenAlgorithm::Es256,
        IdTokenAlgorithm::EdDsa,
    ] {
        assert!(profile.accepts_answer_signature(algorithm), "{algorithm:?}");
        let mut settings = kept();
        settings.authorization_algorithm = algorithm;
        settings
            .checked(ClientType::Confidential)
            .expect("an algorithm of the profile");
    }
    // A client stored with `RS256` before the rule is refused at every
    // request.
    let mut stored = create(kept()).snapshot().clone();
    stored.settings.authorization_algorithm = IdTokenAlgorithm::Rs256;
    assert!(
        Client::from_snapshot(stored)
            .profile_breach()
            .is_some_and(|rule| rule.contains("`PS256`, `ES256` or `EdDSA`"))
    );
}

#[test]
fn request_objects_signed_with_rs256_or_unsigned_are_refused() {
    for algorithm in [RequestObjectAlgorithm::Rs256, RequestObjectAlgorithm::None] {
        let mut settings = kept();
        settings.request_object_algorithm = Some(algorithm);
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("request objects"), "{rule}");
    }
    for algorithm in [RequestObjectAlgorithm::Ps256, RequestObjectAlgorithm::Es256] {
        let mut settings = kept();
        settings.request_object_algorithm = Some(algorithm);
        settings
            .checked(ClientType::Confidential)
            .expect("an algorithm of the profile");
    }
}

#[test]
fn a_stored_client_that_no_longer_keeps_its_profile_is_found_out() {
    let client = create(kept());
    let mut stored = client.snapshot().clone();
    stored.settings.require_pushed_requests = false;
    let changed = Client::from_snapshot(stored);
    assert!(
        changed
            .profile_breach()
            .is_some_and(|rule| rule.contains("pushes its requests"))
    );
}

#[test]
fn only_the_built_profiles_are_read() {
    for profile in SecurityProfile::ALL {
        assert_eq!(
            SecurityProfile::parse(profile.as_str()).expect("built"),
            profile
        );
    }
    assert_eq!(
        SecurityProfile::parse("fapi2_message_signing").expect("built"),
        SecurityProfile::Fapi2MessageSigning
    );
    for unknown in [
        "fapi1-advanced",
        "FAPI2_SECURITY",
        "fapi2_message_signing ",
        "",
    ] {
        let error = SecurityProfile::parse(unknown).expect_err("not built");
        assert_eq!(error.code(), "oauth.client_security_profile_invalid");
    }
}

#[test]
fn a_client_signature_is_never_rs256() {
    let profile = SecurityProfile::Fapi2Security;
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::Rs256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Ps256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Es256));
}

#[test]
fn a_pushed_request_lives_under_600_seconds() {
    let client = create(kept());
    let mut ordinary = kept();
    ordinary.security_profile = None;
    let ordinary = create(ordinary);
    let policy = |seconds| PushedRequestPolicy {
        lifetime: Duration::seconds(seconds),
        required: false,
    };
    assert_eq!(
        client_pushed_lifetime(&policy(600), &client),
        Duration::seconds(599)
    );
    assert_eq!(
        client_pushed_lifetime(&policy(600), &ordinary),
        Duration::seconds(600)
    );
    assert_eq!(
        client_pushed_lifetime(&policy(60), &client),
        Duration::seconds(60)
    );
    // Whatever the tenant and the client's own setting say, it pushes.
    let mut stored = client.snapshot().clone();
    stored.settings.require_pushed_requests = false;
    assert!(policy(60).requires(Some(&Client::from_snapshot(stored))));
}

#[test]
fn a_client_of_mutual_tls_that_is_not_a_workload_keeps_the_profile_when_saved_and_used() {
    use crate::domain::client_certificate::{CertificateSubject, SubjectKind};
    let subject =
        CertificateSubject::parse(SubjectKind::SanDns, "bank.example.com").expect("a name");
    let mut by_name = kept();
    by_name.authentication_method = AuthenticationMethod::TlsClientAuth;
    by_name.certificate_subject = Some(subject);
    by_name.dpop_bound_access_tokens = false;
    by_name.certificate_bound_access_tokens = true;
    let mut by_key = kept();
    by_key.authentication_method = AuthenticationMethod::SelfSignedTlsClientAuth;
    for settings in [by_name, by_key] {
        let method = settings.authentication_method;
        // Saved...
        let client = create(settings);
        // ...and found keeping the profile when it is used.
        assert_eq!(client.profile_breach(), None, "{method:?}");
        let stored = Client::from_snapshot(client.snapshot().clone());
        assert_eq!(stored.profile_breach(), None, "{method:?}");
    }
}

/// A client that keeps every rule of FAPI 2.0 Message Signing.
fn signing() -> ClientSettings {
    let mut settings = kept();
    settings.security_profile = Some(SecurityProfile::Fapi2MessageSigning);
    settings
}

#[test]
fn message_signing_keeps_every_rule_of_the_security_profile() {
    let client = create(signing());
    assert_eq!(
        client.security_profile(),
        Some(SecurityProfile::Fapi2MessageSigning)
    );
    assert_eq!(client.profile_breach(), None);
    // Each rule of the Security Profile refuses a client of Message
    // Signing too, named as that profile's.
    let mut public = signing();
    public.authentication_method = AuthenticationMethod::None;
    assert!(refused(ClientType::Public, public).contains("confidential"));
    let mut secret = signing();
    secret.authentication_method = AuthenticationMethod::ClientSecretBasic;
    assert!(refused(ClientType::Confidential, secret).contains("`private_key_jwt`"));
    let mut unpushed = signing();
    unpushed.require_pushed_requests = false;
    assert!(refused(ClientType::Confidential, unpushed).contains("pushes its requests"));
    let mut unbound = signing();
    unbound.dpop_bound_access_tokens = false;
    assert!(refused(ClientType::Confidential, unbound).contains("binds its tokens"));
    let mut without_pkce = signing();
    without_pkce.require_pkce = false;
    assert!(refused(ClientType::Confidential, without_pkce).contains("PKCE"));
    let mut hybrid = signing();
    hybrid.response_types = vec![ResponseType::Code, ResponseType::CodeIdToken];
    assert!(refused(ClientType::Confidential, hybrid).contains("`code` only"));
    let mut rs256 = signing();
    rs256.id_token_algorithm = IdTokenAlgorithm::Rs256;
    assert!(refused(ClientType::Confidential, rs256).contains("`PS256`, `ES256` or `EdDSA`"));
    for algorithm in [RequestObjectAlgorithm::Rs256, RequestObjectAlgorithm::None] {
        let mut unsigned = signing();
        unsigned.request_object_algorithm = Some(algorithm);
        assert!(refused(ClientType::Confidential, unsigned).contains("request objects"));
    }
    // Its pushed requests live under 600 seconds, and it must push them.
    let policy = PushedRequestPolicy {
        lifetime: Duration::seconds(600),
        required: false,
    };
    assert_eq!(
        client_pushed_lifetime(&policy, &client),
        Duration::seconds(599)
    );
    assert!(policy.requires(Some(&client)));
}

#[test]
fn message_signing_answers_with_the_algorithms_of_the_security_profile() {
    let profile = SecurityProfile::Fapi2MessageSigning;
    assert!(!profile.accepts_answer_signature(IdTokenAlgorithm::Rs256));
    for algorithm in [
        IdTokenAlgorithm::Ps256,
        IdTokenAlgorithm::Es256,
        IdTokenAlgorithm::EdDsa,
    ] {
        assert!(profile.accepts_answer_signature(algorithm), "{algorithm:?}");
        let mut settings = signing();
        settings.authorization_algorithm = algorithm;
        settings.introspection_algorithm = algorithm;
        settings
            .checked(ClientType::Confidential)
            .expect("an algorithm of the profile");
    }
    let mut settings = signing();
    settings.authorization_algorithm = IdTokenAlgorithm::Rs256;
    assert!(refused(ClientType::Confidential, settings).contains("`PS256`, `ES256` or `EdDSA`"));
    // Its signed introspection answers too (Decision 0094).
    let mut settings = signing();
    settings.introspection_algorithm = IdTokenAlgorithm::Rs256;
    assert!(refused(ClientType::Confidential, settings).contains("`PS256`, `ES256` or `EdDSA`"));
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::Rs256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Ps256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Es256));
}

#[test]
fn message_signing_answers_as_the_security_profile_and_asks_for_request_objects() {
    let signing = SecurityProfile::Fapi2MessageSigning;
    let security = SecurityProfile::Fapi2Security;
    // Each request a signed request object, as FAPI 1.0 Advanced asks, with
    // the same 60-minute bounds.
    assert!(signing.requires_request_objects());
    assert!(!security.requires_request_objects());
    assert!(SecurityProfile::Fapi1Advanced.requires_request_objects());
    assert_eq!(LONGEST_REQUEST_OBJECT_SPAN, Duration::minutes(60));
    // Otherwise the Security Profile's answers.
    assert!(signing.requires_pushed_requests());
    assert!(signing.issuer_audience_only());
    assert!(signing.keeps_refresh_tokens());
    assert_eq!(
        signing.pushed_lifetime(Duration::minutes(10)),
        LONGEST_PROFILE_PUSHED_LIFETIME
    );
}

#[test]
fn the_device_authorization_grant_is_refused() {
    // The FAPI 2.0 profiles list their grants, and the device authorization grant is
    // not one of them (Decision 0128).
    let mut settings = kept();
    settings.grant_types.push(GrantType::DeviceCode);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn the_jwt_bearer_grant_is_refused() {
    // The FAPI 2.0 profiles list their grants, and the JWT bearer grant is not
    // one of them (Decision 0133).
    let mut settings = kept();
    settings.grant_types.push(GrantType::JwtBearer);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}
