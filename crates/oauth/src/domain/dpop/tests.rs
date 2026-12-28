use super::*;
use crate::testing::fake_signature;
use hodor_kernel::random::testing::FakeDigest;
use serde_json::json;

// 2026-12-02 10:00:00, Coordinated Universal Time.
const NOW: Timestamp = Timestamp::UNIX_EPOCH.saturating_add(Duration::seconds(1_796_205_600));
const TOKEN_ENDPOINT: &str = "https://id.example.com/tenants/acme/oauth2/token";

fn encoded(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("JSON"))
}

/// A P-256 public key, written as a JSON Web Key.
fn p256_key(seed: u8) -> Value {
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode([seed; 32]),
        "y": URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]),
    })
}

/// A 2048-bit RSA public key, written as a JSON Web Key.
fn rsa_key() -> Value {
    let mut modulus = vec![0xC5_u8; 256];
    modulus[255] = 0x01;
    json!({
        "kty": "RSA",
        "n": URL_SAFE_NO_PAD.encode(modulus),
        "e": "AQAB",
    })
}

/// A proof with `header` and `claims`, signed as `FakeVerifier` accepts
/// for the key of the header and its algorithm.
fn signed(header: &Value, claims: &Value) -> String {
    let input = format!("{}.{}", encoded(header), encoded(claims));
    let algorithm = header["alg"]
        .as_str()
        .and_then(SignatureAlgorithm::from_name)
        .unwrap_or(SignatureAlgorithm::Es256);
    let key_text = serde_json::to_string(&header["jwk"]).expect("JSON");
    let signature = verifying_key_of(&key_text, algorithm).map_or_else(
        || vec![0; 64],
        |key| fake_signature(algorithm, &key, input.as_bytes()),
    );
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn header(key: &Value) -> Value {
    json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": key })
}

fn claims() -> Value {
    json!({
        "htm": "POST",
        "htu": TOKEN_ENDPOINT,
        "iat": NOW.unix_timestamp(),
        "jti": "4b3c8d1e-proof",
    })
}

fn at_token_endpoint() -> ProofExpectation<'static> {
    ProofExpectation {
        method: "POST",
        address: TOKEN_ENDPOINT,
        alias: None,
        access_token: None,
        now: NOW,
    }
}

fn check(proof: &str, expected: &ProofExpectation<'_>) -> Result<CheckedProof, &'static str> {
    check_proof(proof, expected, &FakeDigest, &crate::testing::FakeVerifier)
}

#[test]
fn a_good_proof_names_its_key_and_how_long_to_remember_it() {
    let key = p256_key(7);
    let proof = signed(&header(&key), &claims());
    let checked = check(&proof, &at_token_endpoint()).expect("a good proof");
    let members = key.as_object().expect("an object");
    assert_eq!(
        checked.key,
        KeyThumbprint::of_key(members, &FakeDigest).expect("a thumbprint")
    );
    assert_eq!(checked.proof_id, "4b3c8d1e-proof");
    assert_eq!(checked.remember_until, NOW + PROOF_WINDOW);
}

#[test]
fn an_rsa_key_signs_with_ps256_and_rs256() {
    for algorithm in ["PS256", "RS256"] {
        let proof = signed(
            &json!({ "typ": "dpop+jwt", "alg": algorithm, "jwk": rsa_key() }),
            &claims(),
        );
        assert!(check(&proof, &at_token_endpoint()).is_ok(), "{algorithm}");
    }
}

#[test]
fn the_thumbprint_is_of_the_required_members_in_order() {
    // RFC 7638, section 3.1: the example key, written as the RFC writes it.
    let key = json!({
        "kty": "RSA",
        "n": "0vx7",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    });
    let members = key.as_object().expect("an object");
    let written = r#"{"e":"AQAB","kty":"RSA","n":"0vx7"}"#;
    assert_eq!(
        KeyThumbprint::of_key(members, &FakeDigest),
        Some(KeyThumbprint::from_bytes(
            FakeDigest.sha256(written.as_bytes())
        ))
    );
    // Members that are not required change nothing.
    let mut more = members.clone();
    more.remove("kid");
    more.insert("use".to_owned(), json!("sig"));
    assert_eq!(
        KeyThumbprint::of_key(&more, &FakeDigest),
        KeyThumbprint::of_key(members, &FakeDigest)
    );
    // A missing required member, or a kind without a thumbprint, gives none.
    more.remove("e");
    assert_eq!(KeyThumbprint::of_key(&more, &FakeDigest), None);
    let symmetric = json!({ "kty": "oct", "k": "c2VjcmV0" });
    assert_eq!(
        KeyThumbprint::of_key(symmetric.as_object().expect("an object"), &FakeDigest),
        None
    );
}

#[test]
fn a_thumbprint_is_written_as_43_characters_and_read_back() {
    let thumbprint = KeyThumbprint::from_bytes([9; 32]);
    let written = thumbprint.as_jkt();
    assert_eq!(written.len(), 43);
    assert_eq!(KeyThumbprint::from_jkt(&written), Some(thumbprint));
    for refused in [
        "",
        "abc",
        &format!("{written}="),
        &written[1..],
        "!".repeat(43).as_str(),
    ] {
        assert_eq!(KeyThumbprint::from_jkt(refused), None, "{refused}");
    }
}

#[test]
fn a_proof_for_another_method_or_address_is_refused() {
    let key = p256_key(7);
    let mut get = claims();
    get["htm"] = json!("GET");
    let mut lower = claims();
    lower["htm"] = json!("post");
    let mut other = claims();
    other["htu"] = json!("https://id.example.com/tenants/other/oauth2/token");
    let mut other_host = claims();
    other_host["htu"] = json!("https://evil.example.com/tenants/acme/oauth2/token");
    let mut missing = claims();
    missing.as_object_mut().expect("an object").remove("htu");
    for refused in [get, lower, other, other_host, missing] {
        let proof = signed(&header(&key), &refused);
        assert!(check(&proof, &at_token_endpoint()).is_err(), "{refused}");
    }
}

#[test]
fn the_query_and_fragment_of_htu_are_not_compared() {
    let key = p256_key(7);
    let mut with_query = claims();
    with_query["htu"] = json!(format!("{TOKEN_ENDPOINT}?a=b#c"));
    let proof = signed(&header(&key), &with_query);
    assert!(check(&proof, &at_token_endpoint()).is_ok());
}

#[test]
fn htu_is_compared_as_rfc_3986_normalizes_it() {
    let key = p256_key(7);
    for (named, accepted) in [
        ("HTTPS://ID.EXAMPLE.COM/tenants/acme/oauth2/token", true),
        ("https://Id.Example.Com:443/tenants/acme/oauth2/token", true),
        ("https://id.example.com/tenants/%61cme/oauth2/token", true),
        (
            "https://id.example.com:8443/tenants/acme/oauth2/token",
            false,
        ),
        ("http://id.example.com/tenants/acme/oauth2/token", false),
        ("https://id.example.com/T/acme/oauth2/token", false),
        ("https://id.example.com/tenants/acme/oauth2/token/", false),
        (
            "https://id.example.com/tenants/acme/oauth2/../oauth2/token",
            false,
        ),
    ] {
        let mut proof_claims = claims();
        proof_claims["htu"] = json!(named);
        let proof = signed(&header(&key), &proof_claims);
        assert_eq!(
            check(&proof, &at_token_endpoint()).is_ok(),
            accepted,
            "{named}"
        );
    }
}

#[test]
fn percent_encodings_are_compared_in_upper_case_and_unreserved_ones_decoded() {
    assert_eq!(
        super::without_query("https://a.example/x%2fy%7e?q#f"),
        "https://a.example/x%2Fy~"
    );
    assert_eq!(
        super::without_query("https://a.example"),
        "https://a.example/"
    );
    assert_eq!(
        super::without_query("https://a.example/%zz%"),
        "https://a.example/%zz%"
    );
    assert_eq!(
        super::without_query("https://a.example/é"),
        "https://a.example/é"
    );
}

#[test]
fn a_proof_made_more_than_a_minute_away_is_refused() {
    let key = p256_key(7);
    for (seconds, accepted) in [
        (-61, false),
        (-60, true),
        (0, true),
        (60, true),
        (61, false),
    ] {
        let mut moved = claims();
        moved["iat"] = json!(NOW.unix_timestamp() + seconds);
        let proof = signed(&header(&key), &moved);
        assert_eq!(
            check(&proof, &at_token_endpoint()).is_ok(),
            accepted,
            "{seconds}"
        );
    }
    let mut text = claims();
    text["iat"] = json!("now");
    assert!(check(&signed(&header(&key), &text), &at_token_endpoint()).is_err());
}

#[test]
fn a_proof_without_a_usable_jti_is_refused() {
    let key = p256_key(7);
    for jti in [json!(""), json!("x".repeat(65)), json!(7), Value::Null] {
        let mut changed = claims();
        changed["jti"] = jti.clone();
        assert!(
            check(&signed(&header(&key), &changed), &at_token_endpoint()).is_err(),
            "{jti}"
        );
    }
    let mut longest = claims();
    longest["jti"] = json!("x".repeat(64));
    assert!(check(&signed(&header(&key), &longest), &at_token_endpoint()).is_ok());
}

#[test]
fn at_a_resource_ath_must_be_the_hash_of_the_token() {
    let key = p256_key(7);
    let at_userinfo = ProofExpectation {
        method: "GET",
        address: "https://id.example.com/tenants/acme/oauth2/userinfo",
        alias: None,
        access_token: Some("the.access.token"),
        now: NOW,
    };
    let mut good = claims();
    good["htm"] = json!("GET");
    good["htu"] = json!(at_userinfo.address);
    good["ath"] = json!(proof_access_token_hash("the.access.token", &FakeDigest));
    assert!(check(&signed(&header(&key), &good), &at_userinfo).is_ok());

    let mut other = good.clone();
    other["ath"] = json!(proof_access_token_hash("another.access.token", &FakeDigest));
    let mut missing = good.clone();
    missing.as_object_mut().expect("an object").remove("ath");
    for refused in [other, missing] {
        assert!(check(&signed(&header(&key), &refused), &at_userinfo).is_err());
    }
}

#[test]
fn none_shared_secrets_and_other_types_are_refused() {
    let key = p256_key(7);
    for alg in ["none", "HS256", "ES384", "EdDSA", "es256"] {
        let proof = signed(
            &json!({ "typ": "dpop+jwt", "alg": alg, "jwk": key }),
            &claims(),
        );
        assert!(check(&proof, &at_token_endpoint()).is_err(), "{alg}");
    }
    for typ in [json!("JWT"), json!("at+jwt"), Value::Null] {
        let proof = signed(
            &json!({ "typ": typ, "alg": "ES256", "jwk": key }),
            &claims(),
        );
        assert!(check(&proof, &at_token_endpoint()).is_err(), "{typ}");
    }
    // An unsigned proof: two parts, or an empty signature.
    let unsigned = format!("{}.{}", encoded(&header(&key)), encoded(&claims()));
    assert!(check(&unsigned, &at_token_endpoint()).is_err());
    assert!(check(&format!("{unsigned}."), &at_token_endpoint()).is_err());
}

#[test]
fn a_proof_with_a_private_key_or_no_key_is_refused() {
    let mut private = p256_key(7);
    private["d"] = json!(URL_SAFE_NO_PAD.encode([3; 32]));
    let symmetric = json!({ "kty": "oct", "k": "c2VjcmV0" });
    let mut short = rsa_key();
    short["n"] = json!(URL_SAFE_NO_PAD.encode([0xC5; 128]));
    let mut other_alg = p256_key(7);
    other_alg["alg"] = json!("ES384");
    for key in [
        private,
        symmetric,
        short,
        other_alg,
        json!("a key"),
        Value::Null,
    ] {
        let proof = signed(&header(&key), &claims());
        assert!(check(&proof, &at_token_endpoint()).is_err(), "{key}");
    }
    let without = signed(&json!({ "typ": "dpop+jwt", "alg": "ES256" }), &claims());
    assert!(check(&without, &at_token_endpoint()).is_err());
    // An RSA key cannot have made an ES256 proof.
    let mismatched = signed(
        &json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": rsa_key() }),
        &claims(),
    );
    assert!(check(&mismatched, &at_token_endpoint()).is_err());
}

#[test]
fn a_proof_signed_by_another_key_than_its_header_names_is_refused() {
    let proof = signed(&header(&p256_key(7)), &claims());
    let (signed_part, signature) = proof.rsplit_once('.').expect("three parts");
    let (_, claims_part) = signed_part.split_once('.').expect("three parts");
    // The header now names another key; the signature is of the first.
    let swapped = format!(
        "{}.{claims_part}.{signature}",
        encoded(&header(&p256_key(8)))
    );
    assert!(check(&swapped, &at_token_endpoint()).is_err());
}

#[test]
fn a_proof_too_large_or_malformed_is_refused() {
    let key = p256_key(7);
    let mut padded = claims();
    padded["padding"] = json!("x".repeat(MAX_PROOF_BYTES));
    assert!(check(&signed(&header(&key), &padded), &at_token_endpoint()).is_err());
    for malformed in ["", "a.b", "a.b.c.d", "!!!.!!!.!!!"] {
        assert!(
            check(malformed, &at_token_endpoint()).is_err(),
            "{malformed}"
        );
    }
}

#[test]
fn a_nonce_is_read_only_when_it_is_text_of_at_most_64_characters() {
    let with = |nonce: Value| {
        let mut claims = claims();
        claims["nonce"] = nonce;
        check(
            &signed(&header(&p256_key(1)), &claims),
            &at_token_endpoint(),
        )
        .expect("checked")
        .nonce
    };
    assert_eq!(with(json!("n-1")), Some("n-1".to_owned()));
    let longest = "n".repeat(MAX_NONCE_LENGTH);
    assert_eq!(with(json!(longest)), Some(longest.clone()));
    assert_eq!(with(json!(format!("{longest}n"))), None);
    assert_eq!(with(json!("")), None);
    assert_eq!(with(json!(7)), None);
    assert_eq!(
        check(
            &signed(&header(&p256_key(1)), &claims()),
            &at_token_endpoint()
        )
        .expect("checked")
        .nonce,
        None
    );
}

#[test]
fn the_nonce_window_is_five_minutes_since_the_epoch() {
    assert_eq!(nonce_window(Timestamp::UNIX_EPOCH), 0);
    let at = |seconds: i64| {
        nonce_window(Timestamp::UNIX_EPOCH.saturating_add(Duration::seconds(seconds)))
    };
    assert_eq!(at(299), 0);
    assert_eq!(at(300), 1);
    assert_eq!(at(-1), -1);
    assert_eq!(nonce_window(NOW), 1_796_205_600 / 300);
}

#[test]
fn htu_may_name_the_endpoint_at_the_second_public_address_and_no_other() {
    let key = p256_key(7);
    let alias = "https://mtls.id.example.com/tenants/acme/oauth2/token";
    let at_both = ProofExpectation {
        alias: Some(alias),
        ..at_token_endpoint()
    };
    for named in [TOKEN_ENDPOINT, alias] {
        let mut good = claims();
        good["htu"] = json!(named);
        assert!(
            check(&signed(&header(&key), &good), &at_both).is_ok(),
            "{named}"
        );
    }
    // Without a second address, the alias is another address.
    let mut at_alias = claims();
    at_alias["htu"] = json!(alias);
    assert_eq!(
        check(&signed(&header(&key), &at_alias), &at_token_endpoint()).err(),
        Some("the proof is for another address")
    );
    // Another endpoint at the second address is still another address.
    let mut elsewhere = claims();
    elsewhere["htu"] = json!("https://mtls.id.example.com/tenants/acme/oauth2/revoke");
    assert_eq!(
        check(&signed(&header(&key), &elsewhere), &at_both).err(),
        Some("the proof is for another address")
    );
}
