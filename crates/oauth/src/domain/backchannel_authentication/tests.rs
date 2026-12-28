//! Backchannel authentication, case by case: the states of a request and
//! each poll, the parameters of the endpoint, signed requests and the
//! `login_hint_token`.

use super::*;
use crate::domain::application::ApplicationId;
use crate::domain::client::{
    AuthenticationMethod, BackchannelSigningAlgorithm, ClientSettings, ClientType, GrantType,
};
use crate::domain::secret::ClientSecret;
use crate::testing::{DistinctRandom, FakeVerifier, fake_signature};
use hodor_kernel::PublicKey;
use hodor_kernel::random::testing::FakeDigest;
use serde_json::json;

const ISSUER: &str = "https://hodor.example.com/tenants/acme";

fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

fn call_centre(algorithm: Option<BackchannelSigningAlgorithm>) -> Client {
    let mut settings = ClientSettings::new(
        "Call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.allowed_scopes = vec!["openid".to_owned(), "email".to_owned()];
    settings.backchannel_signing_algorithm = algorithm;
    let (mut client, _) = Client::create(
        ApplicationId::generate(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        now(),
        &DistinctRandom,
        &FakeDigest,
    )
    .expect("client");
    client
        .add_key(ClientKey::parse(&p256_jwk(), now()).expect("key"), now())
        .expect("added");
    client
}

fn p256() -> PublicKey {
    PublicKey::P256 {
        x: vec![7; 32],
        y: vec![8; 32],
    }
}

fn p256_jwk() -> String {
    json!({
        "kty": "EC", "crv": "P-256", "kid": "ec",
        "x": URL_SAFE_NO_PAD.encode([7_u8; 32]), "y": URL_SAFE_NO_PAD.encode([8_u8; 32]),
    })
    .to_string()
}

fn request(client: ClientId, lifetime: i64) -> (BackchannelRequest, AuthRequestId) {
    BackchannelRequest::receive(
        NewBackchannelRequest {
            client_id: client,
            user_id: UserId::generate(),
            scopes: vec!["openid".to_owned()],
            audiences: Vec::new(),
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
            acr_values: None,
            binding_message: Some("Order 4711".to_owned()),
            lifetime: Duration::seconds(lifetime),
            interval: Duration::seconds(5),
            delivery_mode: BackchannelDeliveryMode::Poll,
        },
        now(),
        &DistinctRandom,
        &FakeDigest,
    )
}

fn person(user: UserId) -> SignedInPerson {
    SignedInPerson {
        user_id: user,
        session_id: SessionId::generate(),
        signed_in_at: now(),
        methods: vec!["pwd".to_owned(), "otp".to_owned()],
        acr: Some("multi_factor".to_owned()),
    }
}

/// An approval on the account page by a sign-in that reached
/// multi-factor, where multi-factor is demanded.
fn on_the_page(person: &SignedInPerson) -> Approval<'_> {
    Approval {
        person,
        reached: Some(Assurance::MultiFactor),
        demanded: Assurance::MultiFactor,
        through: AnswerChannel::AccountPage,
    }
}

const PAGE: AnswerChannel = AnswerChannel::AccountPage;

#[test]
fn a_request_is_pending_and_its_identifier_is_kept_only_as_a_hash() {
    let client = ClientId::generate();
    let (request, id) = request(client, 120);
    assert_eq!(request.status(), BackchannelStatus::Pending);
    assert_eq!(id.expose().len(), 43);
    assert_eq!(
        AuthRequestHash::of_presented(id.expose(), &FakeDigest),
        Some(request.snapshot().hash)
    );
    assert_eq!(request.expires_in(now()), 120);
    assert_eq!(request.snapshot().interval, Duration::seconds(5));
    // A value without the shape is never hashed.
    assert_eq!(AuthRequestHash::of_presented("short", &FakeDigest), None);
    // The event names the request, the client and the person, never the
    // identifier.
    let event = serde_json::to_string(&request.requested_event()).expect("event");
    assert!(!event.contains(id.expose()));
    assert!(!event.contains("Order 4711"));
    // The life is kept to 600 seconds whatever is asked.
    let (long, _) = request_with_life(client, 6_000);
    assert_eq!(long.expires_in(now()), 600);
}

fn request_with_life(client: ClientId, seconds: i64) -> (BackchannelRequest, AuthRequestId) {
    request(client, seconds)
}

#[test]
fn polls_wait_for_the_person_and_slow_down_a_client_that_polls_too_fast() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    assert_eq!(request.poll(client, now()), PollAnswer::Pending);
    // Before the interval: slow down, and the interval grows by 5.
    assert_eq!(
        request.poll(client, now() + Duration::seconds(2)),
        PollAnswer::SlowDown
    );
    assert_eq!(request.snapshot().interval, Duration::seconds(10));
    // The next poll counts from the last one, with the longer interval.
    assert_eq!(
        request.poll(client, now() + Duration::seconds(11)),
        PollAnswer::SlowDown
    );
    assert_eq!(request.snapshot().interval, Duration::seconds(15));
    assert_eq!(
        request.poll(client, now() + Duration::seconds(26)),
        PollAnswer::Pending
    );
    // The interval never passes 60 seconds.
    let mut moment = now() + Duration::seconds(26);
    for _ in 0..20 {
        moment += Duration::seconds(1);
        assert_eq!(request.poll(client, moment), PollAnswer::SlowDown);
    }
    assert_eq!(request.snapshot().interval, LONGEST_INTERVAL);
    assert_eq!(
        PollAnswer::SlowDown.refusal().map(|error| error.error),
        Some("slow_down")
    );
    assert_eq!(
        PollAnswer::Pending.refusal().map(|error| error.error),
        Some("authorization_pending")
    );
}

#[test]
fn an_answered_request_is_never_slow_down() {
    // A ping client asks as soon as it is told, whenever it last asked:
    // `slow_down` says a request is still pending (Decision 0103).
    let client = ClientId::generate();
    let (mut approved, _) = request(client, 120);
    let user = approved.snapshot().user_id;
    assert_eq!(approved.poll(client, now()), PollAnswer::Pending);
    approved
        .approve(on_the_page(&person(user)), now())
        .expect("approved");
    assert_eq!(
        approved.poll(client, now() + Duration::seconds(1)),
        PollAnswer::Approved
    );
    assert_eq!(approved.snapshot().interval, Duration::seconds(5));
    let (mut denied, _) = request(client, 120);
    let user = denied.snapshot().user_id;
    assert_eq!(denied.poll(client, now()), PollAnswer::Pending);
    denied
        .deny(user, AnswerChannel::AccountPage, now())
        .expect("denied");
    assert_eq!(
        denied.poll(client, now() + Duration::seconds(1)),
        PollAnswer::Denied
    );
}

#[test]
fn another_clients_poll_changes_nothing_and_is_answered_as_unknown() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    let before = request.clone();
    assert_eq!(
        request.poll(ClientId::generate(), now()),
        PollAnswer::OtherClient
    );
    assert_eq!(request, before);
    assert_eq!(PollAnswer::OtherClient.refusal(), Some(unknown_request()));
    assert_eq!(unknown_request().error, "invalid_grant");
}

#[test]
fn an_approved_request_gives_its_tokens_once() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    let user = request.snapshot().user_id;
    let event = request
        .approve(on_the_page(&person(user)), now())
        .expect("approved");
    assert!(matches!(
        event,
        OauthEvent::BackchannelAuthenticationApproved { .. }
    ));
    assert_eq!(request.status(), BackchannelStatus::Approved);
    // Answered once: no second answer of either kind.
    assert_eq!(
        request
            .approve(on_the_page(&person(user)), now())
            .expect_err("again")
            .code(),
        "oauth.backchannel_request_not_waiting"
    );
    assert!(request.deny(user, PAGE, now()).is_err());

    let at = now() + Duration::seconds(10);
    assert_eq!(request.poll(client, at), PollAnswer::Approved);
    let grant = request.redeem(at).expect("redeemed");
    assert_eq!(grant.user_id, user);
    assert_eq!(grant.client_id, client);
    assert_eq!(request.status(), BackchannelStatus::Redeemed);
    assert_eq!(request.snapshot().grant_id, Some(grant.id));
    let code = request.as_code(grant.id).expect("as a code");
    assert_eq!(code.nonce, None);
    assert_eq!(code.acr.as_deref(), Some("multi_factor"));
    assert_eq!(code.methods, vec!["pwd".to_owned(), "otp".to_owned()]);
    assert_eq!(code.scopes, vec!["openid".to_owned()]);

    // Never again, even after the interval.
    assert_eq!(
        request.poll(client, at + Duration::seconds(30)),
        PollAnswer::Redeemed
    );
    assert!(request.redeem(at).is_err());
    assert_eq!(
        PollAnswer::Redeemed.refusal().map(|error| error.error),
        Some("invalid_grant")
    );
}

#[test]
fn a_denied_request_is_access_denied_until_it_expires() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    let user = request.snapshot().user_id;
    assert!(matches!(
        request.deny(user, PAGE, now()).expect("denied"),
        OauthEvent::BackchannelAuthenticationDenied { .. }
    ));
    assert_eq!(request.poll(client, now()), PollAnswer::Denied);
    assert_eq!(
        PollAnswer::Denied.refusal().map(|error| error.error),
        Some("access_denied")
    );
    assert!(request.redeem(now()).is_err());
    assert_eq!(
        request.poll(client, now() + Duration::seconds(120)),
        PollAnswer::Expired
    );
}

#[test]
fn only_the_person_named_answers_and_only_before_it_expires() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    let user = request.snapshot().user_id;
    assert!(
        request
            .approve(on_the_page(&person(UserId::generate())), now())
            .is_err()
    );
    assert!(request.deny(UserId::generate(), PAGE, now()).is_err());
    let late = now() + Duration::seconds(120);
    assert!(request.approve(on_the_page(&person(user)), late).is_err());
    assert!(request.deny(user, PAGE, late).is_err());
    assert_eq!(request.status(), BackchannelStatus::Pending);
    assert_eq!(request.poll(client, late), PollAnswer::Expired);
    assert_eq!(
        PollAnswer::Expired.refusal().map(|error| error.error),
        Some("expired_token")
    );
}

#[test]
fn an_approval_below_the_assurance_demanded_changes_nothing() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 120);
    let user = request.snapshot().user_id;
    let signed_in = person(user);
    let before = request.clone();
    for reached in [
        None,
        Some(Assurance::SingleFactor),
        Some(Assurance::MultiFactor),
    ] {
        let approval = Approval {
            person: &signed_in,
            reached,
            demanded: Assurance::PhishingResistant,
            through: PAGE,
        };
        assert_eq!(
            request.approve(approval, now()).expect_err("unmet").code(),
            "oauth.backchannel_assurance_unmet",
            "{reached:?}"
        );
        assert_eq!(request, before);
    }
    // Denying demands nothing.
    let mut denied = request.clone();
    denied.deny(user, PAGE, now()).expect("denied");
    // The assurance demanded, or more, approves.
    let approval = Approval {
        person: &signed_in,
        reached: Some(Assurance::PhishingResistant),
        demanded: Assurance::PhishingResistant,
        through: PAGE,
    };
    request.approve(approval, now()).expect("approved");
}

#[test]
fn the_assurance_demanded_is_the_stronger_of_the_request_and_the_tenant() {
    assert_eq!(
        demanded_assurance(None, Assurance::MultiFactor),
        Assurance::MultiFactor
    );
    assert_eq!(
        demanded_assurance(Some(Assurance::SingleFactor), Assurance::MultiFactor),
        Assurance::MultiFactor
    );
    assert_eq!(
        demanded_assurance(Some(Assurance::PhishingResistant), Assurance::MultiFactor),
        Assurance::PhishingResistant
    );
    assert_eq!(
        demanded_assurance(Some(Assurance::MultiFactor), Assurance::SingleFactor),
        Assurance::MultiFactor
    );
}

#[test]
fn where_an_answer_came_from_is_recorded_and_in_its_event() {
    let client = ClientId::generate();
    let (mut approved, _) = request(client, 120);
    let user = approved.snapshot().user_id;
    let vouched = vouched_sign_in(
        user,
        Assurance::MultiFactor,
        Some(Assurance::MultiFactor),
        Some("urn:acme:mfa".to_owned()),
        now(),
    )
    .expect("vouched");
    let event = approved
        .approve(
            Approval {
                person: &vouched,
                reached: Some(Assurance::MultiFactor),
                demanded: Assurance::MultiFactor,
                through: AnswerChannel::DeviceService,
            },
            now(),
        )
        .expect("approved");
    assert!(matches!(
        event,
        OauthEvent::BackchannelAuthenticationApproved {
            through: "device_service",
            ..
        }
    ));
    assert_eq!(
        approved.snapshot().answered_through,
        Some(AnswerChannel::DeviceService)
    );
    // The service's sign-in: a session no browser holds, no method, the
    // level its claim reaches.
    let code = approved
        .redeem(now())
        .map(|grant| grant.id)
        .and_then(|id| approved.as_code(id));
    let code = code.expect("as a code");
    assert!(code.methods.is_empty());
    assert_eq!(code.acr.as_deref(), Some("urn:acme:mfa"));
    assert_eq!(code.signed_in_at, now());

    let (mut denied, _) = request(client, 120);
    let user = denied.snapshot().user_id;
    assert!(matches!(
        denied.deny(user, PAGE, now()).expect("denied"),
        OauthEvent::BackchannelAuthenticationDenied {
            through: "account_page",
            ..
        }
    ));
    assert_eq!(denied.snapshot().answered_through, Some(PAGE));
    for channel in [AnswerChannel::AccountPage, AnswerChannel::DeviceService] {
        assert_eq!(AnswerChannel::parse(channel.as_str()), Some(channel));
    }
    assert_eq!(AnswerChannel::parse("telephone"), None);
}

#[test]
fn a_service_vouches_only_within_the_tenants_bound() {
    let user = UserId::generate();
    for (claimed, bound) in [
        (Assurance::SingleFactor, None),
        (Assurance::MultiFactor, Some(Assurance::SingleFactor)),
        (Assurance::PhishingResistant, Some(Assurance::MultiFactor)),
    ] {
        assert_eq!(
            vouched_sign_in(user, claimed, bound, None, now())
                .expect_err("not allowed")
                .code(),
            "oauth.backchannel_assurance_not_allowed",
            "{claimed:?} within {bound:?}"
        );
    }
    let first = vouched_sign_in(
        user,
        Assurance::SingleFactor,
        Some(Assurance::MultiFactor),
        None,
        now(),
    )
    .expect("within");
    let second = vouched_sign_in(
        user,
        Assurance::SingleFactor,
        Some(Assurance::MultiFactor),
        None,
        now(),
    )
    .expect("within");
    assert_ne!(
        first.session_id, second.session_id,
        "a new session each time"
    );
    assert_eq!(first.user_id, user);
    assert!(first.methods.is_empty());
}

#[test]
fn a_person_waits_for_at_most_five_requests_of_a_client_and_twenty_in_all() {
    assert_eq!(too_many_waiting(0, 0), None);
    assert_eq!(too_many_waiting(4, 19), None);
    for (of_client, in_all) in [(5, 5), (0, 20), (5, 20)] {
        assert_eq!(
            too_many_waiting(of_client, in_all).map(|error| error.error),
            Some("access_denied"),
            "{of_client} {in_all}"
        );
    }
}

#[test]
fn an_approved_request_that_expired_is_expired() {
    let client = ClientId::generate();
    let (mut request, _) = request(client, 30);
    let user = request.snapshot().user_id;
    request
        .approve(on_the_page(&person(user)), now())
        .expect("approved");
    assert_eq!(
        request.poll(client, now() + Duration::seconds(30)),
        PollAnswer::Expired
    );
}

#[test]
fn every_status_reads_back_from_its_name() {
    for status in [
        BackchannelStatus::Pending,
        BackchannelStatus::Approved,
        BackchannelStatus::Denied,
        BackchannelStatus::Redeemed,
    ] {
        assert_eq!(BackchannelStatus::parse(status.as_str()), Some(status));
    }
    assert_eq!(BackchannelStatus::parse("waiting"), None);
}

fn parameters(pairs: &[(&str, &str)]) -> AuthorizationParameters {
    AuthorizationParameters::from_pairs(
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    )
}

#[test]
fn exactly_one_hint_names_the_person() {
    let client = call_centre(None);
    let read = |pairs: &[(&str, &str)]| read_backchannel_request(&parameters(pairs), &client);
    let read_hint =
        read(&[("scope", "openid"), ("login_hint", "ana@example.com")]).expect("one hint");
    assert_eq!(read_hint.hint, Hint::Login("ana@example.com".to_owned()));
    assert!(matches!(
        read(&[("id_token_hint", "a.b.c")]).expect("one").hint,
        Hint::IdToken(_)
    ));
    assert!(matches!(
        read(&[("login_hint_token", "a.b.c")]).expect("one").hint,
        Hint::Token(_)
    ));
    for pairs in [
        vec![("scope", "openid")],
        vec![
            ("login_hint", "ana@example.com"),
            ("id_token_hint", "a.b.c"),
        ],
        vec![
            ("login_hint", "ana@example.com"),
            ("login_hint_token", "a.b.c"),
        ],
        vec![("id_token_hint", "a.b.c"), ("login_hint_token", "a.b.c")],
    ] {
        assert_eq!(
            read(&pairs).expect_err("refused").error,
            "invalid_request",
            "{pairs:?}"
        );
    }
    // A hint is never written to a log.
    assert!(!format!("{:?}", read_hint.hint).contains("ana"));
}

#[test]
fn the_other_parameters_keep_their_rules() {
    let client = call_centre(None);
    let read = |extra: &[(&str, &str)]| {
        let mut pairs = vec![("login_hint", "ana@example.com")];
        pairs.extend_from_slice(extra);
        read_backchannel_request(&parameters(&pairs), &client)
    };
    let refused = |extra: &[(&str, &str)]| read(extra).expect_err("refused").error;
    assert_eq!(refused(&[("user_code", "1234")]), "invalid_request");
    assert_eq!(
        refused(&[("request_uri", "urn:example")]),
        "invalid_request"
    );
    assert_eq!(refused(&[("client_id", "another")]), "invalid_request");
    assert_eq!(
        refused(&[("binding_message", &"x".repeat(65))]),
        "invalid_binding_message"
    );
    assert_eq!(
        refused(&[("binding_message", "line\nbreak")]),
        "invalid_binding_message"
    );
    for expiry in ["0", "-5", "ten", "1.5"] {
        assert_eq!(
            refused(&[("requested_expiry", expiry)]),
            "invalid_request",
            "{expiry}"
        );
    }
    assert_eq!(refused(&[("acr_values", "tab\there")]), "invalid_request");
    let read = read(&[
        ("binding_message", "Orçamento 4711"),
        ("requested_expiry", "60"),
        ("acr_values", "multi_factor"),
        ("client_id", &client.id().to_string()),
    ])
    .expect("read");
    assert_eq!(read.binding_message.as_deref(), Some("Orçamento 4711"));
    assert_eq!(read.requested_expiry, Some(60));
    assert_eq!(read.acr_values.as_deref(), Some("multi_factor"));
}

#[test]
fn a_request_lives_what_the_client_asks_within_the_tenants_life() {
    let tenant = Duration::seconds(120);
    assert_eq!(request_lifetime(None, tenant), tenant);
    assert_eq!(request_lifetime(Some(30), tenant), Duration::seconds(30));
    assert_eq!(request_lifetime(Some(6_000), tenant), tenant);
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn signed(name: &str, algorithm: SignatureAlgorithm, claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        encode(&json!({"alg": name, "kid": "ec"})),
        encode(claims)
    );
    let signature = fake_signature(algorithm, &p256(), input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn request_claims(client: &Client) -> Value {
    json!({
        "iss": client.id().to_string(),
        "aud": ISSUER,
        "exp": (now() + Duration::minutes(5)).unix_timestamp(),
        "iat": now().unix_timestamp(),
        "nbf": now().unix_timestamp(),
        "jti": "request-1",
        "scope": "openid email",
        "login_hint": "ana@example.com",
        "binding_message": "Order 4711",
        "requested_expiry": 60,
    })
}

fn check(client: &Client, object: &str) -> Result<CheckedSignedRequest, &'static str> {
    let keys = client.snapshot().keys.clone();
    check_signed_request(
        object,
        client,
        SignedRequestCheck {
            issuer: ISSUER,
            now: now(),
            keys: &keys,
            verifier: &FakeVerifier,
        },
    )
}

#[test]
fn a_signed_request_is_the_request() {
    let client = call_centre(Some(BackchannelSigningAlgorithm::Es256));
    let object = signed("ES256", SignatureAlgorithm::Es256, &request_claims(&client));
    let checked = check(&client, &object).expect("accepted");
    assert_eq!(checked.id, "request-1");
    let read = read_backchannel_request(&checked.parameters, &client).expect("read");
    assert_eq!(read.hint, Hint::Login("ana@example.com".to_owned()));
    assert_eq!(read.requested_expiry, Some(60));
    assert_eq!(checked.parameters.once("scope"), Some("openid email"));
}

#[test]
fn a_signed_request_is_refused_for_each_rule_it_breaks() {
    let client = call_centre(Some(BackchannelSigningAlgorithm::Es256));
    let with = |change: &dyn Fn(&mut Value)| {
        let mut claims = request_claims(&client);
        change(&mut claims);
        signed("ES256", SignatureAlgorithm::Es256, &claims)
    };
    let cases: Vec<(&str, String)> = vec![
        (
            "unsigned",
            format!(
                "{}.{}.",
                encode(&json!({"alg": "none"})),
                encode(&request_claims(&client))
            ),
        ),
        (
            "shared secret",
            signed("HS256", SignatureAlgorithm::Es256, &request_claims(&client)),
        ),
        (
            "another algorithm than the client's",
            signed("PS256", SignatureAlgorithm::Ps256, &request_claims(&client)),
        ),
        ("bad signature", {
            let object = with(&|_| {});
            format!("{}AAAA", object)
        }),
        (
            "no iss",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("iss");
            }),
        ),
        (
            "another iss",
            with(&|claims| claims["iss"] = json!("someone")),
        ),
        (
            "no aud",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("aud");
            }),
        ),
        (
            "another aud",
            with(&|claims| claims["aud"] = json!("https://elsewhere.example.com")),
        ),
        (
            "no exp",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("exp");
            }),
        ),
        (
            "no iat",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("iat");
            }),
        ),
        (
            "no nbf",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("nbf");
            }),
        ),
        (
            "expired",
            with(&|claims| claims["exp"] = json!((now() - Duration::minutes(2)).unix_timestamp())),
        ),
        (
            "in the future",
            with(&|claims| claims["nbf"] = json!((now() + Duration::minutes(2)).unix_timestamp())),
        ),
        (
            "no jti",
            with(&|claims| {
                claims.as_object_mut().expect("object").remove("jti");
            }),
        ),
        (
            "long jti",
            with(&|claims| claims["jti"] = json!("j".repeat(201))),
        ),
        (
            "another client_id",
            with(&|claims| claims["client_id"] = json!("someone")),
        ),
        (
            "a request inside",
            with(&|claims| claims["request"] = json!("a.b.c")),
        ),
        (
            "too large",
            with(&|claims| claims["binding_message"] = json!("x".repeat(17_000))),
        ),
    ];
    for (case, object) in cases {
        assert!(check(&client, &object).is_err(), "{case}");
    }
    // A client that chose no algorithm may sign with any of the three.
    let open = call_centre(None);
    let object = signed("ES256", SignatureAlgorithm::Es256, &request_claims(&open));
    check(&open, &object).expect("any of the three");
}

/// A client of a call centre held to FAPI-CIBA, which signs with `ES256`.
fn fapi_ciba_desk() -> Client {
    let client = call_centre(Some(BackchannelSigningAlgorithm::Es256));
    let mut stored = client.snapshot().clone();
    stored.settings.grant_types = vec![GrantType::Ciba, GrantType::RefreshToken];
    stored.settings.certificate_bound_access_tokens = true;
    stored.settings.security_profile = Some(crate::domain::profile::SecurityProfile::FapiCiba);
    let client = Client::from_snapshot(stored);
    assert_eq!(client.profile_breach(), None, "keeps the profile");
    client
}

#[test]
fn a_signed_request_of_fapi_ciba_is_written_for_an_hour_at_most() {
    let desk = fapi_ciba_desk();
    let with = |client: &Client, change: &dyn Fn(&mut Value)| {
        let mut claims = request_claims(client);
        change(&mut claims);
        signed("ES256", SignatureAlgorithm::Es256, &claims)
    };
    let at = |moment: Timestamp| json!(moment.unix_timestamp());

    // Exactly an hour, either way, is kept: the bounds are not widened,
    // nor narrowed, by the allowance for clocks.
    let hour = with(&desk, &|claims| {
        claims["nbf"] = at(now() - Duration::minutes(60));
        claims["iat"] = at(now() - Duration::minutes(60));
        claims["exp"] = at(now());
    });
    check(&desk, &hour).expect("an hour, an hour ago");
    let ahead = with(&desk, &|claims| {
        claims["exp"] = at(now() + Duration::minutes(60));
    });
    check(&desk, &ahead).expect("an hour from now");

    let seventy_ahead = with(&desk, &|claims| {
        claims["exp"] = at(now() + Duration::minutes(70));
    });
    assert_eq!(
        check(&desk, &seventy_ahead)
            .expect_err("too long")
            .to_owned(),
        "the signed request's exp is more than 60 minutes after its nbf, which the client's \
         profile refuses"
    );
    let a_second_more = with(&desk, &|claims| {
        claims["exp"] = at(now() + Duration::minutes(60) + Duration::seconds(1));
    });
    assert!(
        check(&desk, &a_second_more).is_err(),
        "a second past the hour"
    );
    // Written for less than an hour, but begun more than an hour ago: its
    // `exp` is within the allowance for clocks.
    let begun_long_ago = with(&desk, &|claims| {
        claims["nbf"] = at(now() - Duration::minutes(60) - Duration::seconds(30));
        claims["iat"] = at(now() - Duration::minutes(60) - Duration::seconds(30));
        claims["exp"] = at(now() - Duration::seconds(45));
    });
    assert_eq!(
        check(&desk, &begun_long_ago)
            .expect_err("too old")
            .to_owned(),
        "the signed request's nbf is more than 60 minutes in the past, which the client's \
         profile refuses"
    );

    // A client of no profile is held to section 7.1.1 alone.
    let open = call_centre(Some(BackchannelSigningAlgorithm::Es256));
    check(
        &open,
        &with(&open, &|claims| {
            claims["exp"] = at(now() + Duration::minutes(70));
        }),
    )
    .expect("no profile, no bound");
}

#[test]
fn a_signed_request_of_fapi_ciba_is_never_rs256() {
    // As storage might hold it: the profile, and no algorithm of its own.
    let mut stored = fapi_ciba_desk().snapshot().clone();
    stored.settings.backchannel_signing_algorithm = None;
    let desk = Client::from_snapshot(stored);
    let object = signed("RS256", SignatureAlgorithm::Rs256, &request_claims(&desk));
    assert_eq!(
        check(&desk, &object).expect_err("RS256"),
        "the signed request is signed with an algorithm the client's profile refuses"
    );
    let object = signed("ES256", SignatureAlgorithm::Es256, &request_claims(&desk));
    check(&desk, &object).expect("ES256");
}

fn hint_claims() -> Map<String, Value> {
    let Value::Object(claims) = json!({
        "iss": "https://ecosystem.example.org",
        "aud": [ISSUER],
        "exp": (now() + Duration::minutes(5)).unix_timestamp(),
        "iat": now().unix_timestamp(),
        "sub_id": {"format": "email", "email": "ana@example.com"},
    }) else {
        unreachable!("an object");
    };
    claims
}

#[test]
fn a_login_hint_token_names_the_person_by_email() {
    assert_eq!(
        hint_token_subject(&hint_claims(), ISSUER, now()),
        Ok("ana@example.com".to_owned())
    );
    let refused = |change: &dyn Fn(&mut Map<String, Value>)| {
        let mut claims = hint_claims();
        change(&mut claims);
        hint_token_subject(&claims, ISSUER, now()).expect_err("refused")
    };
    assert_eq!(
        refused(&|claims| {
            claims.insert(
                "exp".to_owned(),
                json!((now() - Duration::minutes(2)).unix_timestamp()),
            );
        }),
        HintTokenRefusal::Expired
    );
    assert_eq!(
        HintTokenRefusal::Expired.error().error,
        "expired_login_hint_token"
    );
    for change in [
        &(|claims: &mut Map<String, Value>| {
            claims.remove("exp");
        }) as &dyn Fn(&mut Map<String, Value>),
        &|claims| {
            claims.insert("aud".to_owned(), json!("https://elsewhere.example.com"));
        },
        &|claims| {
            claims.insert(
                "sub_id".to_owned(),
                json!({"format": "phone_number", "phone_number": "+5511999999999"}),
            );
        },
        &|claims| {
            claims.remove("sub_id");
        },
    ] {
        assert!(matches!(refused(change), HintTokenRefusal::Invalid(_)));
    }
    assert_eq!(
        hint_token_issuer(&signed(
            "ES256",
            SignatureAlgorithm::Es256,
            &Value::Object(hint_claims())
        ))
        .as_deref(),
        Some("https://ecosystem.example.org")
    );
}

fn request_in(mode: BackchannelDeliveryMode) -> (BackchannelRequest, UserId) {
    let user = UserId::generate();
    let (request, _) = BackchannelRequest::receive(
        NewBackchannelRequest {
            client_id: ClientId::generate(),
            user_id: user,
            scopes: vec!["openid".to_owned()],
            audiences: Vec::new(),
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
            acr_values: None,
            binding_message: None,
            lifetime: Duration::seconds(120),
            interval: Duration::seconds(5),
            delivery_mode: mode,
        },
        now(),
        &DistinctRandom,
        &FakeDigest,
    );
    (request, user)
}

fn sealed() -> NotificationSecrets {
    NotificationSecrets {
        token: SealedSecret::from_stored(vec![1, 2, 3]),
        auth_req_id: SealedSecret::from_stored(vec![4, 5, 6]),
    }
}

#[test]
fn only_a_request_that_is_notified_keeps_what_its_notification_is_written_with() {
    let (mut poll, _) = request_in(BackchannelDeliveryMode::Poll);
    assert_eq!(
        poll.keep_for_notification(sealed())
            .expect_err("poll")
            .code(),
        "oauth.backchannel_request_not_notified"
    );
    assert_eq!(poll.notification_secrets(), None);
    for mode in [BackchannelDeliveryMode::Ping, BackchannelDeliveryMode::Push] {
        let (mut request, _) = request_in(mode);
        assert_eq!(request.delivery_mode(), mode);
        request.keep_for_notification(sealed()).expect("kept");
        assert_eq!(request.notification_secrets(), Some(&sealed()));
        request.forget_notification();
        assert_eq!(request.notification_secrets(), None);
    }
}

#[test]
fn each_push_attempt_has_a_grant_of_its_own_and_names_the_one_before() {
    let (mut ping, user) = request_in(BackchannelDeliveryMode::Ping);
    ping.approve(on_the_page(&person(user)), now())
        .expect("approved");
    assert_eq!(
        ping.push(now()).expect_err("ping").code(),
        "oauth.backchannel_request_not_notified"
    );

    let (mut push, user) = request_in(BackchannelDeliveryMode::Push);
    assert!(push.push(now()).is_err(), "not answered");
    push.approve(on_the_page(&person(user)), now())
        .expect("approved");
    let (first, earlier) = push.push(now()).expect("first attempt");
    assert_eq!(earlier, None);
    assert_eq!(push.status(), BackchannelStatus::Redeemed);
    assert_eq!(push.snapshot().grant_id, Some(first.id));
    let (second, earlier) = push.push(now()).expect("second attempt");
    assert_eq!(earlier, Some(first.id), "the grant to revoke");
    assert_ne!(second.id, first.id);
    assert_eq!(push.snapshot().grant_id, Some(second.id));

    let (mut denied, user) = request_in(BackchannelDeliveryMode::Push);
    denied
        .deny(user, AnswerChannel::AccountPage, now())
        .expect("denied");
    assert!(denied.push(now()).is_err(), "a denial has no tokens");
}

#[test]
fn a_client_that_is_notified_sends_a_bearer_token_with_each_request() {
    let mut client = call_centre(None);
    let mut settings = client.snapshot().settings.clone();
    settings.backchannel_delivery_mode = Some(BackchannelDeliveryMode::Ping);
    settings.backchannel_notification_endpoint = Some("https://desk.example.com/notify".to_owned());
    client = Client::from_snapshot(crate::domain::client::ClientSnapshot {
        settings,
        ..client.snapshot().clone()
    });
    let read = |pairs: &[(&str, &str)]| read_backchannel_request(&parameters(pairs), &client);
    assert_eq!(
        read(&[("login_hint", "ana@example.com")])
            .expect_err("no token")
            .error,
        "invalid_request"
    );
    assert_eq!(
        read(&[
            ("login_hint", "ana@example.com"),
            ("client_notification_token", "not a token"),
        ])
        .expect_err("not a bearer token")
        .error,
        "invalid_request"
    );
    let kept = read(&[
        ("login_hint", "ana@example.com"),
        ("client_notification_token", "8d67dc78-7faa-4d41"),
    ])
    .expect("read");
    assert_eq!(
        kept.notification_token
            .as_ref()
            .map(|token| token.expose().as_str()),
        Some("8d67dc78-7faa-4d41")
    );
    // A poll client's is never read.
    let poll = call_centre(None);
    let read = read_backchannel_request(
        &parameters(&[
            ("login_hint", "ana@example.com"),
            ("client_notification_token", "8d67dc78"),
        ]),
        &poll,
    )
    .expect("read");
    assert!(read.notification_token.is_none());
}
