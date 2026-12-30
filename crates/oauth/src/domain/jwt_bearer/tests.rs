use super::*;
use crate::testing::{FakeVerifier, fake_signature};
use hodor_kernel::{DomainEvent as _, PublicKey};
use serde_json::json;

const ISSUER: &str = "https://ci.example.com";
const TENANT: &str = "https://id.example.com/tenants/acme";
const TOKEN_ENDPOINT: &str = "https://id.example.com/tenants/acme/oauth2/token";

fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

/// A public P-256 key, as a JSON Web Key with `kid`.
fn jwk(kid: &str, seed: u8) -> String {
    let x = URL_SAFE_NO_PAD.encode([seed; 32]);
    let y = URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]);
    json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y}).to_string()
}

fn key(kid: &str, seed: u8) -> ClientKey {
    ClientKey::parse(&jwk(kid, seed), moment()).expect("a key")
}

fn public(key: &ClientKey) -> PublicKey {
    key.verifying_key(SignatureAlgorithm::Es256)
        .expect("an ES256 key")
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

/// An assertion with `header` and `claims`, signed by `key` with `ES256`.
fn signed(header: &Value, claims: &Value, key: &ClientKey) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let signature = fake_signature(SignatureAlgorithm::Es256, &public(key), input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn client() -> ClientId {
    "0193f1d0-5b7e-7a21-9c3d-4e8f1a2b3c4d"
        .parse()
        .expect("a client")
}

fn settings() -> AssertionIssuerSettings {
    AssertionIssuerSettings {
        name: "Continuous integration".to_owned(),
        keys: vec![jwk("ci-1", 1)],
        jwks_uri: None,
        algorithms: Some(vec!["ES256".to_owned()]),
        client_ids: vec![client().to_string()],
        scopes: vec!["deployments:write".to_owned(), "invoices:read".to_owned()],
        max_lifetime_seconds: None,
        subject_rule: SubjectRuleForm {
            kind: "user_id".to_owned(),
            identity_provider_id: None,
            bindings: None,
        },
    }
}

fn an_issuer() -> AssertionIssuer {
    AssertionIssuer::create(ISSUER, &settings(), TENANT, moment())
        .expect("named")
        .0
}

fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "sub": "0193f2e4-8a1b-7c3d-9e5f-6a7b8c9d0e1f",
        "aud": TENANT,
        "iat": moment().unix_timestamp() - 10,
        "exp": moment().unix_timestamp() + 200,
        "jti": "7c1e9a2b-4f3d-4c8e-9b0a-1d2e3f4a5b6c",
    })
}

fn header() -> Value {
    json!({"alg": "ES256", "kid": "ci-1"})
}

fn audience() -> BearerAudience<'static> {
    BearerAudience {
        issuer: TENANT,
        token_endpoint: TOKEN_ENDPOINT,
        mutual_tls_token_endpoint: Some("https://mtls.id.example.com/tenants/acme/oauth2/token"),
    }
}

fn check(assertion: &str) -> Result<CheckedBearerAssertion, &'static str> {
    let read = read_bearer_assertion(assertion)?;
    check_bearer_assertion(
        &read,
        &an_issuer(),
        &[key("ci-1", 1)],
        audience(),
        client(),
        moment(),
        &FakeVerifier,
    )
}

fn with(changes: &[(&str, Value)]) -> Value {
    let mut claims = claims();
    for (name, value) in changes {
        if value.is_null() {
            claims.as_object_mut().expect("an object").remove(*name);
        } else {
            claims[*name] = value.clone();
        }
    }
    claims
}

fn refused_settings(settings: &AssertionIssuerSettings) -> DomainError {
    AssertionIssuer::create(ISSUER, settings, TENANT, moment()).expect_err("refused")
}

#[test]
fn an_issuer_is_named_with_its_defaults_and_described_without_its_keys() {
    let mut given = settings();
    given.algorithms = None;
    given.scopes = vec!["deployments:write".to_owned()];
    let (issuer, event) = AssertionIssuer::create(ISSUER, &given, TENANT, moment()).expect("named");
    let state = issuer.snapshot();
    assert_eq!(state.issuer, ISSUER);
    assert_eq!(state.algorithms, AssertionAlgorithm::ALL.to_vec());
    assert_eq!(state.max_lifetime_seconds, 300);
    assert_eq!(state.subject_rule, SubjectRule::UserId);
    assert!(issuer.lists(client()));
    assert!(!issuer.lists(ClientId::generate()));
    assert_eq!(issuer.jwks_uri(), None);
    assert_eq!(event.event_type(), "oauth.assertion_issuer_added");
    let described = serde_json::to_value(&event).expect("json");
    assert_eq!(described["issuer"], ISSUER);
    assert_eq!(described["keys"], 1);
    assert_eq!(described["algorithms"], json!(["ES256", "RS256", "PS256"]));
    assert_eq!(described["subject_rule"], "user_id");
    assert!(!described.to_string().contains("\"x\""), "no key material");

    let removed = issuer.removed();
    assert_eq!(removed.event_type(), "oauth.assertion_issuer_removed");
}

#[test]
fn an_issuer_is_replaced_whole_but_its_issuer() {
    let issuer = an_issuer();
    let mut given = settings();
    given.keys = Vec::new();
    given.jwks_uri = Some("https://ci.example.com/.well-known/jwks".to_owned());
    given.max_lifetime_seconds = Some(600);
    given.subject_rule = SubjectRuleForm {
        kind: "workload_bindings".to_owned(),
        identity_provider_id: None,
        bindings: Some(vec![BindingForm {
            subject: "repo:acme/billing:ref:refs/heads/main".to_owned(),
            workload_id: UserId::generate().to_string(),
        }]),
    };
    let later = moment() + Duration::minutes(5);
    let (changed, event) = issuer.replaced(&given, later).expect("changed");
    assert_eq!(changed.id(), issuer.id());
    assert_eq!(changed.issuer(), ISSUER);
    assert_eq!(
        changed.jwks_uri(),
        Some("https://ci.example.com/.well-known/jwks")
    );
    assert_eq!(changed.snapshot().max_lifetime_seconds, 600);
    assert_eq!(changed.snapshot().subject_rule.bindings().len(), 1);
    assert_eq!(changed.snapshot().created_at, moment());
    assert_eq!(changed.snapshot().updated_at, later);
    assert_eq!(event.event_type(), "oauth.assertion_issuer_changed");
    let described = serde_json::to_value(&event).expect("json");
    assert_eq!(described["bindings"], 1);
    assert_eq!(described["keys"], 0);
}

#[test]
fn the_issuer_follows_its_rule_and_is_never_the_tenants_own() {
    for (issuer, detail) in [
        ("", "the issuer is empty"),
        ("two\nlines", "the issuer holds a control character"),
        (TENANT, "the issuer is the tenant's own issuer"),
    ] {
        let error =
            AssertionIssuer::create(issuer, &settings(), TENANT, moment()).expect_err(issuer);
        assert_eq!(error.code(), "oauth.assertion_issuer_invalid");
        assert_eq!(error.detail(), Some(detail));
    }
    let long = "x".repeat(2001);
    assert_eq!(
        AssertionIssuer::create(&long, &settings(), TENANT, moment())
            .expect_err("long")
            .code(),
        "oauth.assertion_issuer_invalid"
    );
    assert!(AssertionIssuer::create(&"x".repeat(2000), &settings(), TENANT, moment()).is_ok());
}

#[test]
fn keys_or_an_address_never_both_and_each_key_fits_an_algorithm() {
    let mut both = settings();
    both.jwks_uri = Some("https://ci.example.com/jwks".to_owned());
    assert_eq!(
        refused_settings(&both).detail(),
        Some("an issuer has keys or a key set address, never both")
    );
    let mut neither = settings();
    neither.keys = Vec::new();
    assert_eq!(
        refused_settings(&neither).detail(),
        Some("an issuer has keys or a key set address")
    );
    let mut plain = settings();
    plain.keys = Vec::new();
    plain.jwks_uri = Some("https://ci.example.com/jwks#keys".to_owned());
    assert_eq!(
        refused_settings(&plain).code(),
        "oauth.client_jwks_uri_invalid"
    );
    let mut six = settings();
    six.keys = (0..6).map(|n| jwk(&format!("k{n}"), n)).collect();
    assert_eq!(
        refused_settings(&six).detail(),
        Some("an issuer has at most 5 keys")
    );
    let mut twice = settings();
    twice.keys = vec![jwk("same", 1), jwk("same", 2)];
    assert_eq!(
        refused_settings(&twice).detail(),
        Some("two keys of the issuer have one `kid`")
    );
    // An elliptic curve key cannot check an RSA signature.
    let mut unfit = settings();
    unfit.algorithms = Some(vec!["RS256".to_owned()]);
    assert_eq!(
        refused_settings(&unfit).detail(),
        Some("a key fits none of the issuer's algorithms")
    );
    let mut private = settings();
    private.keys = vec![
        json!({"kty": "EC", "crv": "P-256", "kid": "p", "x": URL_SAFE_NO_PAD.encode([1; 32]),
               "y": URL_SAFE_NO_PAD.encode([2; 32]), "d": URL_SAFE_NO_PAD.encode([3; 32])})
        .to_string(),
    ];
    assert_eq!(
        refused_settings(&private).code(),
        "oauth.client_key_invalid"
    );
}

#[test]
fn algorithms_are_one_to_three_of_the_three_each_once() {
    for (given, detail) in [
        (vec![], "an issuer has 1 to 3 algorithms"),
        (
            vec!["none"],
            "an algorithm is not `ES256`, `RS256` or `PS256`",
        ),
        (
            vec!["HS256"],
            "an algorithm is not `ES256`, `RS256` or `PS256`",
        ),
        (vec!["ES256", "ES256"], "an algorithm is given twice"),
        (
            vec!["ES256", "RS256", "PS256", "ES256"],
            "an issuer has 1 to 3 algorithms",
        ),
    ] {
        let mut settings = settings();
        settings.algorithms = Some(given.iter().map(|name| (*name).to_owned()).collect());
        let error = refused_settings(&settings);
        assert_eq!(error.code(), "oauth.assertion_issuer_invalid", "{given:?}");
        assert_eq!(error.detail(), Some(detail), "{given:?}");
    }
}

#[test]
fn clients_scopes_lifetime_and_name_follow_their_rules() {
    let mut none = settings();
    none.client_ids = Vec::new();
    assert_eq!(
        refused_settings(&none).code(),
        "oauth.assertion_issuer_client_invalid"
    );
    let mut many = settings();
    many.client_ids = (0..21).map(|_| ClientId::generate().to_string()).collect();
    assert_eq!(
        refused_settings(&many).code(),
        "oauth.assertion_issuer_client_invalid"
    );
    let mut twice = settings();
    twice.client_ids = vec![client().to_string(), client().to_string()];
    assert_eq!(
        refused_settings(&twice).detail(),
        Some("a client is listed twice")
    );
    let mut unreadable = settings();
    unreadable.client_ids = vec!["billing".to_owned()];
    assert_eq!(
        refused_settings(&unreadable).code(),
        "oauth.assertion_issuer_client_invalid"
    );

    for (scopes, detail) in [
        (vec![], "an issuer gives 1 to 50 scopes"),
        (
            vec!["openid"],
            "an issuer gives no scope of OpenID Connect: nobody signs in",
        ),
        (
            vec!["offline_access"],
            "an issuer gives no scope of OpenID Connect: nobody signs in",
        ),
        (vec!["a b"], "a scope is not written as OAuth writes one"),
        (vec!["x", "x"], "a scope is given twice"),
    ] {
        let mut given = settings();
        given.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
        assert_eq!(
            refused_settings(&given).detail(),
            Some(detail),
            "{scopes:?}"
        );
    }
    let mut fifty_one = settings();
    fifty_one.scopes = (0..51).map(|n| format!("s{n}")).collect();
    assert_eq!(
        refused_settings(&fifty_one).detail(),
        Some("an issuer gives 1 to 50 scopes")
    );

    for seconds in [59, 3601, 0, -1] {
        let mut given = settings();
        given.max_lifetime_seconds = Some(seconds);
        assert_eq!(
            refused_settings(&given).detail(),
            Some("the most lifetime is 60 to 3600 seconds"),
            "{seconds}"
        );
    }
    for seconds in [60, 3600] {
        let mut given = settings();
        given.max_lifetime_seconds = Some(seconds);
        assert!(AssertionIssuer::create(ISSUER, &given, TENANT, moment()).is_ok());
    }
    let mut unnamed = settings();
    unnamed.name = "  ".to_owned();
    assert_eq!(
        refused_settings(&unnamed).code(),
        "oauth.assertion_issuer_invalid"
    );
}

#[test]
fn a_subject_rule_is_one_of_three_with_what_it_needs_and_nothing_else() {
    let provider = LinkedProviderId::generate();
    let workload = UserId::generate();
    let rule = |kind: &str, provider: Option<String>, bindings: Option<Vec<BindingForm>>| {
        SubjectRuleForm {
            kind: kind.to_owned(),
            identity_provider_id: provider,
            bindings,
        }
    };
    let binding = |subject: &str| BindingForm {
        subject: subject.to_owned(),
        workload_id: workload.to_string(),
    };
    assert_eq!(
        rule("linked_identity", Some(provider.to_string()), None).checked(),
        Ok(SubjectRule::LinkedIdentity(provider))
    );
    assert_eq!(
        rule("workload_bindings", None, Some(vec![binding("job")])).checked(),
        Ok(SubjectRule::WorkloadBindings(vec![SubjectBinding {
            subject: "job".to_owned(),
            workload_id: workload,
        }]))
    );
    for (refused, detail) in [
        (
            rule("email", None, None),
            "the rule is `user_id`, `linked_identity` or `workload_bindings`",
        ),
        (
            rule("user_id", Some(provider.to_string()), None),
            "the rule `user_id` names no identity provider and no binding",
        ),
        (
            rule("linked_identity", None, None),
            "the rule `linked_identity` names one identity provider by its identifier",
        ),
        (
            rule("linked_identity", Some("google".to_owned()), None),
            "the rule `linked_identity` names one identity provider by its identifier",
        ),
        (
            rule("workload_bindings", None, Some(Vec::new())),
            "the rule `workload_bindings` has 1 to 100 bindings",
        ),
        (
            rule("workload_bindings", None, None),
            "the rule `workload_bindings` has 1 to 100 bindings",
        ),
        (
            rule("workload_bindings", None, Some(vec![binding("")])),
            "a binding's subject is 1 to 255 characters",
        ),
        (
            rule(
                "workload_bindings",
                None,
                Some(vec![binding(&"x".repeat(256))]),
            ),
            "a binding's subject is 1 to 255 characters",
        ),
        (
            rule(
                "workload_bindings",
                None,
                Some(vec![binding("job"), binding("job")]),
            ),
            "a binding's subject is given twice",
        ),
        (
            rule(
                "workload_bindings",
                None,
                Some(vec![BindingForm {
                    subject: "job".to_owned(),
                    workload_id: "robot".to_owned(),
                }]),
            ),
            "a binding names a service account or an agent by its identifier",
        ),
        (
            rule(
                "workload_bindings",
                None,
                Some((0..101).map(|n| binding(&format!("job-{n}"))).collect()),
            ),
            "the rule `workload_bindings` has 1 to 100 bindings",
        ),
    ] {
        let error = refused.checked().expect_err(&refused.kind);
        assert_eq!(error.code(), "oauth.assertion_issuer_subject_invalid");
        assert_eq!(error.detail(), Some(detail));
    }
}

#[test]
fn a_good_assertion_passes_every_step_up_to_its_subject() {
    let checked = check(&signed(&header(), &claims(), &key("ci-1", 1))).expect("passed");
    assert_eq!(checked.assertion_id, "7c1e9a2b-4f3d-4c8e-9b0a-1d2e3f4a5b6c");
    assert_eq!(checked.subject, "0193f2e4-8a1b-7c3d-9e5f-6a7b8c9d0e1f");
    assert_eq!(
        checked.remembered_until(),
        moment() + Duration::seconds(260)
    );
    assert_eq!(checked.scope, None);
    // Its token endpoint, an array of one, the address for mutual TLS, a
    // scope, its own client, a `typ` of its own, and a start already
    // passed are all accepted.
    for changes in [
        vec![("aud", json!(TOKEN_ENDPOINT))],
        vec![("aud", json!([TENANT]))],
        vec![(
            "aud",
            json!("https://mtls.id.example.com/tenants/acme/oauth2/token"),
        )],
        vec![("scope", json!("invoices:read"))],
        vec![("client_id", json!(client().to_string()))],
        vec![("nbf", json!(moment().unix_timestamp() + 30))],
    ] {
        assert!(
            check(&signed(&header(), &with(&changes), &key("ci-1", 1))).is_ok(),
            "{changes:?}"
        );
    }
    let typed = json!({"alg": "ES256", "kid": "ci-1", "typ": "JWT"});
    assert!(check(&signed(&typed, &claims(), &key("ci-1", 1))).is_ok());
}

#[test]
fn the_shape_is_read_before_anything_else() {
    let good = signed(&header(), &claims(), &key("ci-1", 1));
    let big = format!("{good}{}", "A".repeat(MAX_JWT_BEARER_ASSERTION_BYTES));
    for (assertion, reason) in [
        (big.as_str(), "the assertion is larger than 16 kibibytes"),
        ("a.b", "the assertion is not three parts"),
        ("a.b.c.d", "the assertion is not three parts"),
        (
            "bm90IGpzb24.e30.c2ln",
            "the assertion's header is not a JSON object",
        ),
    ] {
        assert_eq!(read_bearer_assertion(assertion).err(), Some(reason));
    }
    let no_issuer = signed(&header(), &with(&[("iss", json!(7))]), &key("ci-1", 1));
    assert_eq!(
        read_bearer_assertion(&no_issuer).err(),
        Some("the assertion's `iss` is not text")
    );
    assert_eq!(read_bearer_assertion(&good).expect("read").issuer, ISSUER);
}

#[test]
fn the_header_is_checked_and_no_key_comes_from_it() {
    let refused = |header: Value| check(&signed(&header, &claims(), &key("ci-1", 1))).err();
    assert_eq!(
        refused(json!({"alg": "RS256", "kid": "ci-1"})),
        Some("the assertion's algorithm is not one of the issuer's")
    );
    assert_eq!(
        refused(json!({"alg": "none"})),
        Some("the assertion's algorithm is not one of the issuer's")
    );
    assert_eq!(
        refused(json!({"alg": "HS256", "kid": "ci-1"})),
        Some("the assertion's algorithm is not one of the issuer's")
    );
    assert_eq!(
        refused(json!({"alg": "ES256", "kid": "ci-1", "crit": ["exp"]})),
        Some("the assertion's header holds `crit`")
    );
    for typ in ["at+jwt", "application/at+jwt", "AT+JWT"] {
        assert_eq!(
            refused(json!({"alg": "ES256", "kid": "ci-1", "typ": typ})),
            Some("the assertion is typed as an access token"),
            "{typ}"
        );
    }
    // A key the assertion carries is never the one checked: signed by an
    // unknown key, with that key in `jwk`, it is refused.
    let stranger = key("ci-1", 9);
    let carried = json!({"alg": "ES256", "kid": "ci-1", "jwk": serde_json::from_str::<Value>(&jwk("ci-1", 9)).expect("json")});
    assert_eq!(
        check(&signed(&carried, &claims(), &stranger)).err(),
        Some("the assertion's signature does not verify")
    );
    assert_eq!(
        refused(json!({"alg": "ES256", "kid": "other"})),
        Some("no key of the issuer, or more than one, fits the assertion")
    );
}

#[test]
fn the_audience_is_one_value_the_tenants() {
    for aud in [
        json!("https://id.example.com/tenants/other"),
        json!([TENANT, "https://elsewhere.example"]),
        json!([]),
        json!(7),
        json!(format!("{TENANT}/")),
    ] {
        assert!(
            check(&signed(
                &header(),
                &with(&[("aud", aud.clone())]),
                &key("ci-1", 1)
            ))
            .is_err(),
            "{aud}"
        );
    }
    let absent = signed(&header(), &with(&[("aud", Value::Null)]), &key("ci-1", 1));
    assert_eq!(
        check(&absent).err(),
        Some("the assertion's `aud` is not one value")
    );
}

#[test]
fn the_times_bound_the_assertion() {
    let now = moment().unix_timestamp();
    for (changes, reason) in [
        (vec![("exp", Value::Null)], "the assertion has no `exp`"),
        (vec![("exp", json!(now - 61))], "the assertion has expired"),
        (vec![("iat", Value::Null)], "the assertion has no `iat`"),
        (
            vec![("iat", json!(now + 61))],
            "the assertion was issued in the future",
        ),
        (
            vec![("iat", json!(now - 10)), ("exp", json!(now + 291))],
            "the assertion lives longer than the issuer's most lifetime",
        ),
        (
            vec![("nbf", json!(now + 61))],
            "the assertion is not valid yet",
        ),
        (
            vec![("exp", json!(now as f64 + 0.5))],
            "a time of the assertion is not a whole number of seconds",
        ),
        (
            vec![("iat", json!("yesterday"))],
            "a time of the assertion is not a whole number of seconds",
        ),
    ] {
        assert_eq!(
            check(&signed(&header(), &with(&changes), &key("ci-1", 1))).err(),
            Some(reason),
            "{changes:?}"
        );
    }
    // Sixty seconds are allowed for clocks.
    assert!(
        check(&signed(
            &header(),
            &with(&[("exp", json!(now - 59)), ("iat", json!(now - 100))]),
            &key("ci-1", 1)
        ))
        .is_ok()
    );
    assert!(
        check(&signed(
            &header(),
            &with(&[("iat", json!(now + 59)), ("exp", json!(now + 100))]),
            &key("ci-1", 1)
        ))
        .is_ok()
    );
}

#[test]
fn the_other_claims_are_checked() {
    for (changes, reason) in [
        (
            vec![("jti", Value::Null)],
            "the assertion has no usable `jti`",
        ),
        (
            vec![("jti", json!(""))],
            "the assertion has no usable `jti`",
        ),
        (
            vec![("jti", json!("x".repeat(256)))],
            "the assertion has no usable `jti`",
        ),
        (vec![("jti", json!(7))], "the assertion has no usable `jti`"),
        (
            vec![("sub", Value::Null)],
            "the assertion has no usable `sub`",
        ),
        (
            vec![("sub", json!("x".repeat(256)))],
            "the assertion has no usable `sub`",
        ),
        (
            vec![("client_id", json!(ClientId::generate().to_string()))],
            "the assertion names another client",
        ),
        (
            vec![("client_id", json!(7))],
            "the assertion names another client",
        ),
        (
            vec![("scope", json!(["invoices:read"]))],
            "the assertion's `scope` is not text",
        ),
    ] {
        assert_eq!(
            check(&signed(&header(), &with(&changes), &key("ci-1", 1))).err(),
            Some(reason),
            "{changes:?}"
        );
    }
}

#[test]
fn a_refusal_names_its_reason() {
    assert_eq!(AssertionRefusal::Replayed.as_str(), "replayed");
    assert_eq!(AssertionRefusal::SubjectUnknown.as_str(), "subject_unknown");
    assert_eq!(
        AssertionRefusal::SubjectInactive.as_str(),
        "subject_inactive"
    );
}
