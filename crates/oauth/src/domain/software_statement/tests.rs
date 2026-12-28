use super::*;
use crate::testing::{FakeVerifier, fake_signature};
use hodor_kernel::{DomainEvent as _, PublicKey};
use serde_json::json;
use time::Duration;

const ISSUER: &str = "https://directory.ecosystem.example";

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

/// A statement with `header` and `claims`, signed by `key` with `ES256`.
fn signed(header: &Value, claims: &Value, key: &ClientKey) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let signature = fake_signature(SignatureAlgorithm::Es256, &public(key), input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn statement(claims: &Value, key: &ClientKey) -> String {
    signed(&json!({"alg": "ES256", "kid": key.key_id}), claims, key)
}

fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "iat": moment().unix_timestamp() - 60,
        "exp": moment().unix_timestamp() + 3600,
        "software_id": "4NRB1-0XZABZI9E6-5SM3R",
        "client_name": "Partner portal",
        "redirect_uris": ["https://portal.partner.example/callback"],
    })
}

fn check(statement: &str, keys: &[ClientKey]) -> Result<Map<String, Value>, DomainError> {
    check_software_statement(statement, keys, moment(), &FakeVerifier)
}

fn detail(error: &DomainError) -> &str {
    error.detail().unwrap_or_default()
}

fn new_issuer(keys: Vec<String>, jwks_uri: Option<&str>) -> NewSoftwareStatementIssuer {
    NewSoftwareStatementIssuer {
        issuer: ISSUER.to_owned(),
        name: "  Ecosystem directory ".to_owned(),
        keys,
        jwks_uri: jwks_uri.map(str::to_owned),
    }
}

#[test]
fn an_issuer_is_named_with_keys_or_an_address() {
    let (issuer, event) =
        SoftwareStatementIssuer::create(new_issuer(vec![jwk("one", 1)], None), moment())
            .expect("valid");
    assert_eq!(issuer.issuer(), ISSUER);
    assert_eq!(issuer.snapshot().name, "Ecosystem directory");
    assert_eq!(
        issuer.snapshot().keys,
        IssuerKeys::Kept(vec![key("one", 1)])
    );
    assert_eq!(issuer.jwks_uri(), None);
    assert_eq!(event.event_type(), "oauth.software_statement_issuer_added");

    let (at_address, _) = SoftwareStatementIssuer::create(
        new_issuer(Vec::new(), Some("https://directory.ecosystem.example/jwks")),
        moment(),
    )
    .expect("valid");
    assert_eq!(
        at_address.jwks_uri(),
        Some("https://directory.ecosystem.example/jwks")
    );
    assert_eq!(
        at_address.removed().event_type(),
        "oauth.software_statement_issuer_removed"
    );
}

#[test]
fn an_issuer_is_written_as_its_statements_write_it() {
    for good in ["OpenBanking Ltd", ISSUER, &"x".repeat(MAX_ISSUER_LENGTH)] {
        let mut new = new_issuer(vec![jwk("one", 1)], None);
        new.issuer = good.to_owned();
        let (issuer, _) = SoftwareStatementIssuer::create(new, moment()).expect(good);
        assert_eq!(issuer.issuer(), good, "kept exactly");
    }
    for bad in ["", "two\nlines", &"x".repeat(MAX_ISSUER_LENGTH + 1)] {
        let mut new = new_issuer(vec![jwk("one", 1)], None);
        new.issuer = bad.to_owned();
        let error = SoftwareStatementIssuer::create(new, moment()).expect_err(bad);
        assert_eq!(error.code(), "oauth.software_statement_issuer_invalid");
    }
    let mut unnamed = new_issuer(vec![jwk("one", 1)], None);
    unnamed.name = " ".to_owned();
    assert_eq!(
        SoftwareStatementIssuer::create(unnamed, moment())
            .expect_err("a name")
            .code(),
        "oauth.software_statement_issuer_invalid"
    );
}

#[test]
fn an_issuer_has_keys_or_an_address_never_both_nor_neither() {
    let cases = [
        (
            new_issuer(vec![jwk("one", 1)], Some("https://directory.example/jwks")),
            "oauth.software_statement_issuer_invalid",
        ),
        (
            new_issuer(Vec::new(), None),
            "oauth.software_statement_issuer_invalid",
        ),
        (
            new_issuer((1..=6).map(|n| jwk(&format!("key-{n}"), n)).collect(), None),
            "oauth.software_statement_issuer_invalid",
        ),
        (
            new_issuer(vec![jwk("same", 1), jwk("same", 2)], None),
            "oauth.software_statement_issuer_invalid",
        ),
        (
            new_issuer(
                vec![r#"{"kty":"oct","k":"c2VjcmV0","kid":"k"}"#.to_owned()],
                None,
            ),
            "oauth.client_key_invalid",
        ),
        (
            new_issuer(Vec::new(), Some("ftp://directory.example/jwks")),
            "oauth.client_jwks_uri_invalid",
        ),
    ];
    for (new, expected) in cases {
        let error = SoftwareStatementIssuer::create(new.clone(), moment()).expect_err("refused");
        assert_eq!(error.code(), expected, "{new:?}");
    }
    let five: Vec<String> = (1..=5).map(|n| jwk(&format!("key-{n}"), n)).collect();
    assert!(SoftwareStatementIssuer::create(new_issuer(five, None), moment()).is_ok());
}

#[test]
fn the_issuer_of_a_statement_is_read_before_anything_is_checked() {
    let signer = key("one", 1);
    assert_eq!(
        statement_issuer(&statement(&claims(), &signer)).expect("an issuer"),
        ISSUER
    );
    let header = encode(&json!({"alg": "ES256"}));
    for (bad, why) in [
        ("not a token".to_owned(), "compact form"),
        (
            format!("{header}.{}.", encode(&json!({}))),
            "`iss` is not text",
        ),
        (
            format!("{header}.{}.", encode(&json!({"iss": 7}))),
            "`iss` is not text",
        ),
        (format!("{header}.{}", encode(&claims())), "compact form"),
        (
            format!("{header}.{}.a.b", encode(&claims())),
            "compact form",
        ),
        (
            format!("{header}.bm90IGpzb24.sig"),
            "claims are not a JSON object",
        ),
        (
            format!("bm90IGpzb24.{}.sig", encode(&claims())),
            "header is not a JSON object",
        ),
        (
            format!("{header}.{}.", encode(&json!({"iss": "x".repeat(17_000)}))),
            "16 kibibytes",
        ),
    ] {
        let error = statement_issuer(&bad).expect_err(why);
        assert_eq!(error.code(), "oauth.software_statement_invalid", "{why}");
        assert!(detail(&error).contains(why), "{why}: {}", detail(&error));
    }
}

#[test]
fn a_statement_signed_by_a_key_of_its_issuer_and_within_its_time_is_accepted() {
    let signer = key("one", 1);
    let accepted = check(
        &statement(&claims(), &signer),
        &[key("other", 9), signer.clone()],
    )
    .expect("accepted");
    assert_eq!(accepted["client_name"], "Partner portal");

    // Without a `kid`, the only key that fits signs it.
    let unnamed = signed(&json!({"alg": "ES256"}), &claims(), &signer);
    assert!(check(&unnamed, std::slice::from_ref(&signer)).is_ok());

    // `exp` is not required.
    let mut lasting = claims();
    lasting.as_object_mut().expect("object").remove("exp");
    assert!(check(&statement(&lasting, &signer), std::slice::from_ref(&signer)).is_ok());

    // Within the minute's allowance.
    let mut just = claims();
    just["exp"] = json!(moment().unix_timestamp() - 30);
    just["nbf"] = json!(moment().unix_timestamp() + 30);
    just["iat"] = json!(moment().unix_timestamp() + 30);
    assert!(check(&statement(&just, &signer), std::slice::from_ref(&signer)).is_ok());
}

#[test]
fn an_unsigned_statement_or_one_of_another_algorithm_is_refused() {
    let signer = key("one", 1);
    let keys = std::slice::from_ref(&signer);
    let unsigned = format!("{}.{}.", encode(&json!({"alg": "none"})), encode(&claims()));
    let hmac = signed(&json!({"alg": "HS256", "kid": "one"}), &claims(), &signer);
    let eddsa = signed(&json!({"alg": "EdDSA", "kid": "one"}), &claims(), &signer);
    let nameless = signed(&json!({"kid": "one"}), &claims(), &signer);
    for (bad, why) in [
        (unsigned, "not signed"),
        (hmac, "algorithm that is not accepted"),
        (eddsa, "algorithm that is not accepted"),
        (nameless, "names no algorithm"),
    ] {
        let error = check(&bad, keys).expect_err(why);
        assert_eq!(error.code(), "oauth.software_statement_invalid");
        assert!(detail(&error).contains(why), "{why}: {}", detail(&error));
    }
}

#[test]
fn a_statement_signed_by_another_key_or_altered_is_refused() {
    let signer = key("one", 1);
    let stranger = key("one", 7);
    let forged = statement(&claims(), &stranger);
    let error = check(&forged, std::slice::from_ref(&signer)).expect_err("another key");
    assert_eq!(detail(&error), "the signature does not verify");

    let good = statement(&claims(), &signer);
    let mut altered_claims = claims();
    altered_claims["client_name"] = json!("Someone else");
    let pieces: Vec<&str> = good.split('.').collect();
    let altered = format!("{}.{}.{}", pieces[0], encode(&altered_claims), pieces[2]);
    let error = check(&altered, std::slice::from_ref(&signer)).expect_err("altered");
    assert_eq!(detail(&error), "the signature does not verify");

    let unknown = signed(
        &json!({"alg": "ES256", "kid": "missing"}),
        &claims(),
        &signer,
    );
    assert_eq!(
        detail(&check(&unknown, std::slice::from_ref(&signer)).expect_err("unknown kid")),
        "no key of the issuer fits the statement"
    );
    let ambiguous = signed(&json!({"alg": "ES256"}), &claims(), &signer);
    assert_eq!(
        detail(&check(&ambiguous, &[signer.clone(), key("two", 2)]).expect_err("two fit")),
        "the header does not say which of the issuer's keys signed it"
    );
    assert_eq!(
        detail(&check(&good, &[]).expect_err("no keys")),
        "no key of the issuer fits the statement"
    );
    let mangled = format!("{}.{}.not*base64", pieces[0], pieces[1]);
    assert_eq!(
        detail(&check(&mangled, std::slice::from_ref(&signer)).expect_err("mangled")),
        "the signature is not base64url"
    );
}

#[test]
fn a_statement_past_its_time_or_before_it_is_refused() {
    let signer = key("one", 1);
    let now = moment().unix_timestamp();
    for (member, value, why) in [
        ("exp", json!(now - 61), "has expired"),
        ("exp", json!(now - 60), "has expired"),
        ("nbf", json!(now + 61), "not valid yet"),
        ("iat", json!(now + 61), "issued in the future"),
        ("exp", json!("tomorrow"), "whole number of seconds"),
        ("iat", json!(1.5), "whole number of seconds"),
    ] {
        let mut late = claims();
        late[member] = value;
        let error =
            check(&statement(&late, &signer), std::slice::from_ref(&signer)).expect_err(why);
        assert_eq!(error.code(), "oauth.software_statement_invalid");
        assert!(detail(&error).contains(why), "{why}: {}", detail(&error));
    }
}

#[test]
fn a_statements_claims_take_the_place_of_the_bodys_members_but_its_own() {
    let body = json!({
        "client_name": "Chosen by the client",
        "redirect_uris": ["https://elsewhere.example/cb"],
        "logo_uri": "https://portal.partner.example/logo.png",
        "software_statement": "eyJ…",
    });
    let mut said = claims();
    said["aud"] = json!("https://login.example.com/tenants/acme");
    said["jti"] = json!("once");
    said["nbf"] = json!(1);
    said["software_statement"] = json!("nested");
    let merged = with_statement(&body, said.as_object().expect("object"));
    assert_eq!(
        merged,
        json!({
            "client_name": "Partner portal",
            "redirect_uris": ["https://portal.partner.example/callback"],
            "logo_uri": "https://portal.partner.example/logo.png",
            "software_id": "4NRB1-0XZABZI9E6-5SM3R",
        })
    );
    // A body that is not an object stays as it is, to be refused.
    assert_eq!(
        with_statement(&json!(["x"]), said.as_object().expect("object")),
        json!(["x"])
    );
}
