//! FAPI 1.0 Advanced, rule by rule: each rule of the client refuses a
//! client that breaks it when it is saved and finds it out when it is
//! used, and each rule of the request refuses a request that breaks it,
//! at the authorization endpoint and when pushed.

use super::*;
use crate::domain::application::{Application, ApplicationSettings};
use crate::domain::authorization::{
    AuthorizationParameters, AuthorizationRefusal, AuthorizationRequest, check_request,
};
use crate::domain::browser_access::BrowserAccessTokens;
use crate::domain::client::{Client, ExchangeRule};
use crate::domain::key::ClientKey;
use crate::domain::pushed::{PushedRequestPolicy, check_pushed_request, client_pushed_lifetime};
use crate::domain::request_object::{ObjectEncryption, RequestObjectCheck};
use crate::domain::secret::ClientSecret;
use crate::testing::{DistinctRandom, FakeVerifier, fake_signature};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{PublicKey, Timestamp, UserId};
use serde_json::{Value, json};

const ISSUER: &str = "https://hodor.example.com/tenants/acme";
const REDIRECT: &str = "https://bank.example.com/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const NONCE: &str = "n-0S6_WzA2Mj";
const STATE: &str = "af0ifjsldkj";

fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

/// A client that keeps every rule of FAPI 1.0 Advanced.
fn kept() -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Open banking",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        vec![REDIRECT.to_owned()],
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.response_types = vec![ResponseType::Code, ResponseType::CodeIdToken];
    settings.require_pkce = false;
    settings.certificate_bound_access_tokens = true;
    settings.id_token_algorithm = IdTokenAlgorithm::Ps256;
    settings.authorization_algorithm = IdTokenAlgorithm::Es256;
    settings.allowed_scopes = vec!["openid".to_owned(), "profile".to_owned()];
    settings.security_profile = Some(SecurityProfile::Fapi1Advanced);
    settings
}

/// The rule a client of `client_type` with `settings` is refused for when
/// it is saved.
fn refused(client_type: ClientType, settings: ClientSettings) -> String {
    let error = settings.checked(client_type).expect_err("refused");
    assert_eq!(error.code(), "oauth.client_security_profile_unkept");
    error.message().to_owned()
}

fn application() -> Application {
    Application::create(
        ApplicationSettings {
            name: "Open banking".to_owned(),
            first_party: true,
        },
        now(),
    )
    .expect("application")
}

/// The client of `settings`, with a P-256 key `bank` whose public key is
/// answered.
fn create(application: &Application, settings: ClientSettings) -> (Client, PublicKey) {
    let (mut client, _) = Client::create(
        application.id(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        now(),
        &DistinctRandom,
        &FakeDigest,
    )
    .expect("kept");
    let x = vec![7; 32];
    let y = vec![8; 32];
    let key = PublicKey::P256 {
        x: x.clone(),
        y: y.clone(),
    };
    if client.snapshot().settings.authentication_method == AuthenticationMethod::TlsClientAuth {
        return (client, key);
    }
    let jwk = json!({
        "kty": "EC", "crv": "P-256", "kid": "bank",
        "x": URL_SAFE_NO_PAD.encode(&x), "y": URL_SAFE_NO_PAD.encode(&y),
    })
    .to_string();
    client
        .add_key(ClientKey::parse(&jwk, now()).expect("key"), now())
        .expect("added");
    (client, key)
}

#[test]
fn a_client_that_keeps_every_rule_is_saved_and_found_keeping_it() {
    let application = application();
    let mut by_name = kept();
    by_name.authentication_method = AuthenticationMethod::TlsClientAuth;
    by_name.certificate_subject = Some(
        crate::domain::client_certificate::CertificateSubject::parse(
            crate::domain::client_certificate::SubjectKind::SanDns,
            "bank.example.com",
        )
        .expect("a name"),
    );
    let mut by_key = kept();
    by_key.authentication_method = AuthenticationMethod::SelfSignedTlsClientAuth;
    let mut hybrid_only = kept();
    hybrid_only.response_types = vec![ResponseType::CodeIdToken];
    let mut both_bindings = kept();
    both_bindings.dpop_bound_access_tokens = true;
    let mut credentials = ClientSettings::new(
        "Open banking batch",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    credentials.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    credentials.certificate_bound_access_tokens = true;
    credentials.security_profile = Some(SecurityProfile::Fapi1Advanced);
    for settings in [
        kept(),
        by_name,
        by_key,
        hybrid_only,
        both_bindings,
        credentials,
    ] {
        let method = settings.authentication_method;
        let (client, _) = create(&application, settings);
        assert_eq!(
            client.security_profile(),
            Some(SecurityProfile::Fapi1Advanced)
        );
        assert_eq!(client.profile_breach(), None, "{method:?}");
        let stored = Client::from_snapshot(client.snapshot().clone());
        assert_eq!(stored.profile_breach(), None, "{method:?}");
    }
}

#[test]
fn a_public_client_is_refused() {
    let mut settings = kept();
    settings.authentication_method = AuthenticationMethod::None;
    settings.require_pkce = true;
    let rule = refused(ClientType::Public, settings);
    assert!(rule.contains("FAPI 1.0 Advanced is confidential"), "{rule}");
}

#[test]
fn a_secret_or_a_method_of_a_workload_is_refused() {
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
    settings.certificate_bound_access_tokens = true;
    settings.principal = Some(UserId::generate());
    settings.exchange_rules = vec![ExchangeRule {
        subject_audience: "urn:example:assistant".to_owned(),
        audience: "https://bank.example.com".to_owned(),
    }];
    settings.security_profile = Some(SecurityProfile::Fapi1Advanced);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn the_backchannel_authentication_grant_is_refused() {
    // FAPI-CIBA is a profile of its own (Issue-157); FAPI 1.0 Advanced
    // defines no backchannel authentication (Decision 0095).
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
    alone.certificate_bound_access_tokens = true;
    alone.security_profile = Some(SecurityProfile::Fapi1Advanced);
    let rule = refused(ClientType::Confidential, alone);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn a_response_type_other_than_code_id_token_and_code_is_refused() {
    for kind in [ResponseType::IdToken, ResponseType::None] {
        let mut settings = kept();
        settings.response_types = vec![ResponseType::CodeIdToken, kind];
        let rule = refused(ClientType::Confidential, settings);
        assert!(
            rule.contains("`code id_token` or `code` only"),
            "{kind:?}: {rule}"
        );
    }
}

#[test]
fn tokens_not_bound_to_the_certificate_are_refused_whatever_the_method() {
    for method in [
        AuthenticationMethod::PrivateKeyJwt,
        AuthenticationMethod::SelfSignedTlsClientAuth,
    ] {
        let mut settings = kept();
        settings.authentication_method = method;
        settings.certificate_bound_access_tokens = false;
        // A key bound by DPoP does not take the certificate's place.
        settings.dpop_bound_access_tokens = true;
        let rule = refused(ClientType::Confidential, settings);
        assert!(
            rule.contains("binds its tokens to its certificate"),
            "{rule}"
        );
    }
}

#[test]
fn hodor_signs_for_it_with_ps256_or_es256_only() {
    for algorithm in [IdTokenAlgorithm::Rs256, IdTokenAlgorithm::EdDsa] {
        let mut id_token = kept();
        id_token.id_token_algorithm = algorithm;
        let mut userinfo = kept();
        userinfo.userinfo_algorithm = Some(algorithm);
        let mut answers = kept();
        answers.authorization_algorithm = algorithm;
        let mut introspection = kept();
        introspection.introspection_algorithm = algorithm;
        for settings in [id_token, userinfo, answers, introspection] {
            let rule = refused(ClientType::Confidential, settings);
            assert!(rule.contains("with `PS256` or `ES256`"), "{rule}");
        }
    }
    let profile = SecurityProfile::Fapi1Advanced;
    assert!(profile.accepts_answer_signature(IdTokenAlgorithm::Ps256));
    assert!(profile.accepts_answer_signature(IdTokenAlgorithm::Es256));
    assert!(!profile.accepts_answer_signature(IdTokenAlgorithm::EdDsa));
}

#[test]
fn request_objects_named_rs256_or_none_are_refused() {
    for algorithm in [RequestObjectAlgorithm::Rs256, RequestObjectAlgorithm::None] {
        let mut settings = kept();
        settings.request_object_algorithm = Some(algorithm);
        let rule = refused(ClientType::Confidential, settings);
        assert!(rule.contains("signs its request objects"), "{rule}");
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
fn the_mark_for_access_tokens_through_the_browser_is_refused() {
    // A client bound to its certificate is never marked, so the mark can
    // only be found on a client changed in storage.
    let (client, _) = create(&application(), kept());
    let mut stored = client.snapshot().clone();
    stored.settings.browser_access_tokens = Some(BrowserAccessTokens::asked(Vec::new()));
    let changed = Client::from_snapshot(stored);
    assert!(
        changed
            .profile_breach()
            .is_some_and(|rule| rule.contains("never marked"))
    );
}

#[test]
fn a_stored_client_that_no_longer_keeps_its_profile_is_found_out() {
    let (client, _) = create(&application(), kept());
    let mut stored = client.snapshot().clone();
    stored.settings.certificate_bound_access_tokens = false;
    let changed = Client::from_snapshot(stored);
    assert!(
        changed
            .profile_breach()
            .is_some_and(|rule| rule.contains("binds its tokens to its certificate"))
    );
}

#[test]
fn the_profile_is_read_by_its_name() {
    assert_eq!(
        SecurityProfile::parse("fapi1_advanced").expect("built"),
        SecurityProfile::Fapi1Advanced
    );
    assert_eq!(SecurityProfile::Fapi1Advanced.as_str(), "fapi1_advanced");
    let error = SecurityProfile::parse("fapi1").expect_err("not a profile");
    assert_eq!(error.code(), "oauth.client_security_profile_invalid");
}

#[test]
fn a_client_signature_is_ps256_or_es256() {
    let profile = SecurityProfile::Fapi1Advanced;
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Ps256));
    assert!(profile.accepts_client_signature(SignatureAlgorithm::Es256));
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::Rs256));
    assert!(!profile.accepts_client_signature(SignatureAlgorithm::EdDsa));
}

#[test]
fn what_the_profile_does_not_ask_for_stays_as_for_every_client() {
    let profile = SecurityProfile::Fapi1Advanced;
    let (client, _) = create(&application(), kept());
    let policy = |seconds, required| PushedRequestPolicy {
        lifetime: Duration::seconds(seconds),
        required,
    };
    // It need not push, unless its tenant or its own setting says so.
    assert!(!profile.requires_pushed_requests());
    assert!(!policy(60, false).requires(Some(&client)));
    assert!(policy(60, true).requires(Some(&client)));
    let mut own = client.snapshot().clone();
    own.settings.require_pushed_requests = true;
    assert!(policy(60, false).requires(Some(&Client::from_snapshot(own))));
    // Its pushed requests live the tenant's life.
    assert_eq!(
        client_pushed_lifetime(&policy(600, false), &client),
        Duration::seconds(600)
    );
    // Its assertions name the issuer or the token endpoint, and its
    // refresh tokens are rotated.
    assert!(!profile.issuer_audience_only());
    assert!(!profile.keeps_refresh_tokens());
    assert!(profile.requires_request_objects());
    // The FAPI 2.0 Security Profile is unchanged.
    let fapi2 = SecurityProfile::Fapi2Security;
    assert!(fapi2.requires_pushed_requests());
    assert!(fapi2.issuer_audience_only());
    assert!(fapi2.keeps_refresh_tokens());
    assert!(!fapi2.requires_request_objects());
}

/// A request read at the authorization endpoint: the request of a client
/// that keeps every rule, with the claims of its request object.
struct Setting {
    application: Application,
    client: Client,
    key: PublicKey,
}

fn setting() -> Setting {
    let application = application();
    let (client, key) = create(&application, kept());
    Setting {
        application,
        client,
        key,
    }
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

impl Setting {
    /// What a client of the profile puts in its object: `code id_token`
    /// for `openid`, with `nonce`, `state`, a code challenge, and `exp`,
    /// `nbf` and `aud` within the bounds.
    fn claims(&self) -> Value {
        let id = self.client.id().to_string();
        json!({
            "iss": id,
            "aud": ISSUER,
            "exp": (now() + Duration::minutes(5)).unix_timestamp(),
            "nbf": (now() - Duration::seconds(5)).unix_timestamp(),
            "client_id": id,
            "response_type": "code id_token",
            "redirect_uri": REDIRECT,
            "scope": "openid profile",
            "state": STATE,
            "nonce": NONCE,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
        })
    }

    /// `claims` signed with the client's key, as `algorithm` names it.
    fn signed_as(&self, algorithm: SignatureAlgorithm, claims: &Value) -> String {
        let name = match algorithm {
            SignatureAlgorithm::Es256 => "ES256",
            SignatureAlgorithm::Rs256 => "RS256",
            SignatureAlgorithm::Ps256 => "PS256",
            SignatureAlgorithm::EdDsa => "EdDSA",
        };
        let input = format!(
            "{}.{}",
            encode(&json!({"alg": name, "kid": "bank"})),
            encode(claims)
        );
        let signature = fake_signature(algorithm, &self.key, input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    fn signed(&self, claims: &Value) -> String {
        self.signed_as(SignatureAlgorithm::Es256, claims)
    }

    fn objects(&self) -> RequestObjectCheck<'_> {
        RequestObjectCheck {
            issuer: ISSUER,
            now: now(),
            keys: &self.client.snapshot().keys,
            verifier: &FakeVerifier,
            encryption: ObjectEncryption::Clear,
        }
    }

    /// The request of `pairs` beside the client's identifier, at the
    /// authorization endpoint.
    fn check(&self, pairs: &[(&str, &str)]) -> Result<AuthorizationRequest, AuthorizationRefusal> {
        let mut all = vec![("client_id".to_owned(), self.client.id().to_string())];
        all.extend(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        check_request(
            &AuthorizationParameters::from_pairs(all),
            Some(&self.client),
            Some(&self.application),
            (&[], &[]),
            self.objects(),
            false,
        )
    }

    /// The request object of `claims`, by value.
    fn by_value(&self, claims: &Value) -> Result<AuthorizationRequest, AuthorizationRefusal> {
        let object = self.signed(claims);
        self.check(&[("request", &object)])
    }

    /// The request object of `claims`, pushed, or the parameters of
    /// `claims` pushed without an object.
    fn pushed(
        &self,
        claims: &Value,
        as_object: bool,
    ) -> Result<AuthorizationRequest, (&'static str, &'static str)> {
        let pairs: Vec<(String, String)> = if as_object {
            vec![("request".to_owned(), self.signed(claims))]
        } else {
            claims
                .as_object()
                .expect("an object")
                .iter()
                .filter(|(name, _)| !["iss", "aud", "exp", "nbf"].contains(&name.as_str()))
                .map(|(name, value)| {
                    (
                        name.clone(),
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_owned),
                    )
                })
                .collect()
        };
        check_pushed_request(
            AuthorizationParameters::from_pairs(pairs),
            &self.client,
            &self.application,
            (&[], &[]),
            self.objects(),
        )
        .map_err(|error| {
            (
                error.error,
                crate::domain::authorization::static_text(error.description.clone()),
            )
        })
    }
}

/// The error at the redirect address, and its description.
fn redirected(
    result: Result<AuthorizationRequest, AuthorizationRefusal>,
) -> (&'static str, String) {
    match result {
        Err(AuthorizationRefusal::Redirect(error)) => {
            assert_eq!(error.redirect_uri, REDIRECT);
            (error.error, error.description.to_string())
        }
        other => panic!("not an error at the redirect address: {other:?}"),
    }
}

#[test]
fn a_request_object_within_the_bounds_is_the_request() {
    let setting = setting();
    let request = setting.by_value(&setting.claims()).expect("accepted");
    assert_eq!(request.response_type, ResponseType::CodeIdToken);
    assert_eq!(request.state.as_deref(), Some(STATE));
    let pushed = setting
        .pushed(&setting.claims(), true)
        .expect("accepted when pushed");
    assert_eq!(pushed.response_type, ResponseType::CodeIdToken);
}

#[test]
fn a_request_without_a_request_object_is_refused_by_value_and_pushed() {
    let setting = setting();
    let claims = setting.claims();
    let pairs: Vec<(&str, &str)> = [
        "response_type",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    ]
    .iter()
    .map(|name| (*name, claims[*name].as_str().expect("text")))
    .collect();
    let (error, description) = redirected(setting.check(&pairs));
    assert_eq!(error, "invalid_request");
    assert!(
        description.contains("signed request object"),
        "{description}"
    );
    let (error, description) = setting.pushed(&claims, false).expect_err("refused");
    assert_eq!(error, "invalid_request");
    assert!(
        description.contains("signed request object"),
        "{description}"
    );
}

#[test]
fn an_unsigned_request_object_is_refused_though_the_client_named_no_algorithm() {
    let setting = setting();
    assert_eq!(
        setting.client.snapshot().settings.request_object_algorithm,
        None
    );
    let object = format!(
        "{}.{}.",
        encode(&json!({"alg": "none"})),
        encode(&setting.claims())
    );
    let (error, description) = redirected(setting.check(&[("request", &object)]));
    assert_eq!(error, "invalid_request_object");
    assert!(
        description.contains("signed request object"),
        "{description}"
    );
}

#[test]
fn a_request_object_signed_with_rs256_is_refused() {
    let setting = setting();
    let object = setting.signed_as(SignatureAlgorithm::Rs256, &setting.claims());
    let (error, description) = redirected(setting.check(&[("request", &object)]));
    assert_eq!(error, "invalid_request_object");
    assert!(
        description.contains("security profile refuses"),
        "{description}"
    );
}

#[test]
fn a_request_object_without_exp_nbf_aud_or_scope_is_refused() {
    let setting = setting();
    // `scope` since Decision 0103: the plan asks for `invalid_request_object`
    // when the object has none.
    for missing in ["exp", "nbf", "aud", "scope"] {
        let mut claims = setting.claims();
        claims.as_object_mut().expect("an object").remove(missing);
        let (error, description) = redirected(setting.by_value(&claims));
        assert_eq!(error, "invalid_request_object", "{missing}");
        assert!(description.contains(missing), "{missing}: {description}");
        let (error, _) = setting.pushed(&claims, true).expect_err("refused");
        assert_eq!(error, "invalid_request_object", "{missing}");
    }
}

#[test]
fn a_request_object_written_for_more_than_60_minutes_is_refused() {
    let setting = setting();
    let at = |moment: Timestamp| json!(moment.unix_timestamp());
    // `exp` 60 minutes after `nbf` is accepted, a second more is not.
    let mut claims = setting.claims();
    claims["nbf"] = at(now() - Duration::minutes(1));
    claims["exp"] = at(now() + Duration::minutes(59));
    setting.by_value(&claims).expect("60 minutes");
    claims["exp"] = at(now() + Duration::minutes(59) + Duration::seconds(1));
    let (error, description) = redirected(setting.by_value(&claims));
    assert_eq!(error, "invalid_request_object");
    assert!(description.contains("after its nbf"), "{description}");
    let (error, _) = setting.pushed(&claims, true).expect_err("refused");
    assert_eq!(error, "invalid_request_object");
}

#[test]
fn a_request_object_whose_nbf_is_more_than_60_minutes_past_is_refused() {
    let setting = setting();
    let at = |moment: Timestamp| json!(moment.unix_timestamp());
    let mut claims = setting.claims();
    claims["nbf"] = at(now() - Duration::minutes(60));
    claims["exp"] = at(now() - Duration::seconds(30));
    // `exp` half a minute ago is still within the allowance for clocks.
    setting.by_value(&claims).expect("60 minutes past");
    claims["nbf"] = at(now() - Duration::minutes(60) - Duration::seconds(1));
    let (error, description) = redirected(setting.by_value(&claims));
    assert_eq!(error, "invalid_request_object");
    assert!(description.contains("in the past"), "{description}");
}

#[test]
fn code_alone_is_refused_and_code_with_jarm_is_accepted() {
    let setting = setting();
    for mode in [None, Some("query"), Some("fragment"), Some("form_post")] {
        let mut claims = setting.claims();
        claims["response_type"] = json!("code");
        if let Some(mode) = mode {
            claims["response_mode"] = json!(mode);
        }
        let (error, description) = redirected(setting.by_value(&claims));
        // Decision 0103: `invalid_request`, as the plan asks at the
        // pushed request endpoint (JAR, section 6.2) and here alike.
        assert_eq!(error, "invalid_request", "{mode:?}");
        assert!(description.contains("mode of JARM"), "{description}");
        let (error, _) = setting.pushed(&claims, true).expect_err("refused");
        assert_eq!(error, "invalid_request", "{mode:?}");
    }
    for mode in ["jwt", "query.jwt", "fragment.jwt", "form_post.jwt"] {
        let mut claims = setting.claims();
        claims["response_type"] = json!("code");
        claims["response_mode"] = json!(mode);
        let request = setting.by_value(&claims).expect(mode);
        assert!(request.response_mode.is_signed(), "{mode}");
    }
    // `code id_token` in a mode of JARM as well.
    let mut claims = setting.claims();
    claims["response_mode"] = json!("fragment.jwt");
    setting.by_value(&claims).expect("code id_token with JARM");
}

#[test]
fn a_pushed_request_without_a_code_challenge_is_refused() {
    let setting = setting();
    let mut claims = setting.claims();
    let object = claims.as_object_mut().expect("an object");
    object.remove("code_challenge");
    object.remove("code_challenge_method");
    let (error, description) = setting.pushed(&claims, true).expect_err("refused");
    assert_eq!(error, "invalid_request");
    assert!(description.contains("code challenge"), "{description}");
    // By value, the client need not send one.
    setting.by_value(&claims).expect("by value without PKCE");
}

#[test]
fn openid_without_nonce_and_no_openid_without_state_are_refused() {
    let setting = setting();
    let mut claims = setting.claims();
    claims["response_type"] = json!("code");
    claims["response_mode"] = json!("jwt");
    claims.as_object_mut().expect("an object").remove("nonce");
    let (error, description) = redirected(setting.by_value(&claims));
    assert_eq!(error, "invalid_request");
    assert!(description.contains("nonce"), "{description}");

    let mut claims = setting.claims();
    claims["response_type"] = json!("code");
    claims["response_mode"] = json!("jwt");
    claims["scope"] = json!("profile");
    setting.by_value(&claims).expect("state without openid");
    claims.as_object_mut().expect("an object").remove("state");
    let (error, description) = redirected(setting.by_value(&claims));
    assert_eq!(error, "invalid_request");
    assert!(description.contains("state"), "{description}");
}

#[test]
fn the_rules_of_the_request_are_read_in_their_order() {
    let shape = RequestShape {
        pushed: true,
        response_type: ResponseType::Code,
        response_mode: ResponseMode::Query,
        code_challenge: false,
        openid: true,
        nonce: false,
        state: false,
    };
    let profile = SecurityProfile::Fapi1Advanced;
    assert_eq!(
        profile.request_breach(&shape).map(|(error, _)| error),
        Some("invalid_request")
    );
    let signed = RequestShape {
        response_mode: ResponseMode::QueryJwt,
        ..shape
    };
    assert!(
        profile
            .request_breach(&signed)
            .is_some_and(|(_, description)| description.contains("code challenge"))
    );
    let challenged = RequestShape {
        code_challenge: true,
        ..signed
    };
    assert!(
        profile
            .request_breach(&challenged)
            .is_some_and(|(_, description)| description.contains("nonce"))
    );
    let kept = RequestShape {
        nonce: true,
        ..challenged
    };
    assert_eq!(profile.request_breach(&kept), None);
    // The FAPI 2.0 Security Profile holds its client to its rules through
    // its settings, and reads nothing of the request here.
    assert_eq!(SecurityProfile::Fapi2Security.request_breach(&shape), None);
}

/// Decision 0103: a reference that cannot be used is answered at the
/// client's redirect address in JARM when the client is held to FAPI 1.0
/// Advanced and asks for `code` outside without a mode, as the profile
/// never answers `code` in plain `query`; `code id_token` keeps its
/// fragment, and a mode named outside is kept.
#[test]
fn a_refused_reference_is_answered_in_jarm_for_code() {
    use crate::domain::pushed::check_reference;
    use crate::domain::response::ResponseMode;
    let setting = setting();
    let refused = |pairs: &[(&str, &str)]| {
        let mut all = vec![
            ("client_id".to_owned(), setting.client.id().to_string()),
            ("redirect_uri".to_owned(), REDIRECT.to_owned()),
            (
                "request_uri".to_owned(),
                "urn:ietf:params:oauth:request_uri:gone".to_owned(),
            ),
        ];
        all.extend(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        );
        match check_reference(
            &AuthorizationParameters::from_pairs(all),
            &setting.client,
            None,
            now(),
        ) {
            Err(AuthorizationRefusal::Redirect(error)) => {
                assert_eq!(error.error, "invalid_request_uri");
                error.mode
            }
            other => panic!("not an error at the redirect address: {other:?}"),
        }
    };
    assert_eq!(
        refused(&[("response_type", "code")]),
        ResponseMode::QueryJwt
    );
    assert_eq!(
        refused(&[("response_type", "code id_token")]),
        ResponseMode::Fragment
    );
    assert_eq!(
        refused(&[
            ("response_type", "code"),
            ("response_mode", "form_post.jwt")
        ]),
        ResponseMode::FormPostJwt
    );
}

#[test]
fn the_device_authorization_grant_is_refused() {
    // The FAPI 1.0 Advanced list their grants, and the device authorization grant is
    // not one of them (Decision 0128).
    let mut settings = kept();
    settings.grant_types.push(GrantType::DeviceCode);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}

#[test]
fn the_jwt_bearer_grant_is_refused() {
    // The FAPI 1.0 Advanced list their grants, and the JWT bearer grant is not
    // one of them (Decision 0133).
    let mut settings = kept();
    settings.grant_types.push(GrantType::JwtBearer);
    let rule = refused(ClientType::Confidential, settings);
    assert!(rule.contains("`client_credentials`"), "{rule}");
}
