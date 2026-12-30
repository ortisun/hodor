use super::*;
use crate::domain::application::ApplicationId;
use crate::domain::client::{ClientId, ClientType};
use crate::domain::key::ClientKey;
use hodor_kernel::Timestamp;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
use time::Duration;

fn policy() -> RegistrationPolicy {
    RegistrationPolicy::default()
}

fn read(body: Value) -> Result<ClientMetadata, DomainError> {
    read_client_metadata(&body, &policy())
}

fn code(result: Result<ClientMetadata, DomainError>) -> String {
    result.expect_err("refused").code().to_owned()
}

fn minimal() -> Value {
    json!({ "redirect_uris": ["https://portal.partner.example/callback"] })
}

fn with(member: &str, value: Value) -> Value {
    let mut body = minimal();
    body[member] = value;
    body
}

fn p256(kid: &str) -> Value {
    json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "y": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
    })
}

#[test]
fn a_member_left_out_takes_the_default_of_its_specification() {
    let read = read(minimal()).expect("read");
    assert_eq!(read.client_type, ClientType::Confidential);
    assert_eq!(read.settings.response_types, vec![ResponseType::Code]);
    let settings = &read.settings;
    assert_eq!(settings.name, DEFAULT_REGISTERED_CLIENT_NAME);
    assert_eq!(
        settings.authentication_method,
        AuthenticationMethod::ClientSecretBasic
    );
    assert_eq!(settings.grant_types, vec![GrantType::AuthorizationCode]);
    assert_eq!(settings.application_type, Some(ApplicationType::Web));
    // OpenID Connect Registration's default, not Hodor's own `ES256`.
    assert_eq!(settings.id_token_algorithm, IdTokenAlgorithm::Rs256);
    assert_eq!(settings.userinfo_algorithm, None);
    // JWT Secured Authorization Response Mode's default, likewise.
    assert_eq!(settings.authorization_algorithm, IdTokenAlgorithm::Rs256);
    // RFC 9701's default, not Hodor's own `ES256`.
    assert_eq!(settings.introspection_algorithm, IdTokenAlgorithm::Rs256);
    assert_eq!(settings.request_object_algorithm, None);
    assert_eq!(settings.subject_type, SubjectType::Public);
    // No `scope`: every scope the policy allows.
    assert_eq!(settings.allowed_scopes, policy().scopes);
    assert!(settings.require_pkce);
    assert!(!settings.require_auth_time);
    assert!(!settings.certificate_bound_access_tokens);
    assert!(read.keys.is_empty());
    settings
        .clone()
        .checked(read.client_type)
        .expect("a client by the rules of every client");
}

#[test]
fn a_confidential_client_goes_without_pkce_only_where_the_policy_lets_it() {
    let lenient = RegistrationPolicy {
        authentication_methods: vec![
            AuthenticationMethod::ClientSecretBasic,
            AuthenticationMethod::None,
        ],
        confidential_clients_without_pkce: true,
        ..RegistrationPolicy::default()
    };
    let confidential = read_client_metadata(&minimal(), &lenient).expect("read");
    assert_eq!(confidential.client_type, ClientType::Confidential);
    assert!(!confidential.settings.require_pkce);
    // A public client always uses PKCE, whatever the policy says.
    let public = read_client_metadata(&with("token_endpoint_auth_method", json!("none")), &lenient)
        .expect("read");
    assert_eq!(public.client_type, ClientType::Public);
    assert!(public.settings.require_pkce);
    // Nothing of the registration itself turns PKCE off.
    let asked = read(with("require_pkce", json!(false))).expect("an unknown member is left out");
    assert!(asked.settings.require_pkce);
}

#[test]
fn a_request_object_address_is_kept_without_the_hash_in_its_fragment() {
    let read = read(with(
        "request_uris",
        json!([
            "https://portal.partner.example/requests/one#sQaZPRQMfB5bRDS2ySpJt1jbpWVfDIGx8C7rZ6_ugpE",
            "https://portal.partner.example/requests/two"
        ]),
    ))
    .expect("read");
    assert_eq!(
        read.settings.request_uris,
        vec![
            "https://portal.partner.example/requests/one".to_owned(),
            "https://portal.partner.example/requests/two".to_owned(),
        ]
    );
}

#[test]
fn every_member_hodor_keeps_becomes_a_setting() {
    let read = read(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "post_logout_redirect_uris": ["https://portal.partner.example/signed-out"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "application_type": "web",
        "client_name": "Partner portal",
        "client_uri": "https://portal.partner.example",
        "logo_uri": "https://portal.partner.example/logo.png",
        "policy_uri": "https://portal.partner.example/privacy",
        "tos_uri": "https://portal.partner.example/terms",
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks": { "keys": [p256("one")] },
        "scope": "openid  email",
        "subject_type": "pairwise",
        "sector_identifier_uri": "https://portal.partner.example/sector.json",
        "id_token_signed_response_alg": "ES256",
        "userinfo_signed_response_alg": "PS256",
        "authorization_signed_response_alg": "EdDSA",
        "introspection_signed_response_alg": "EdDSA",
        "request_object_signing_alg": "RS256",
        "default_max_age": 3600,
        "default_acr_values": ["silver"],
        "require_auth_time": true,
        "backchannel_logout_uri": "https://portal.partner.example/logout",
        "backchannel_logout_session_required": true,
        "frontchannel_logout_uri": "https://portal.partner.example/front?from=hodor",
        "frontchannel_logout_session_required": true,
        "tls_client_certificate_bound_access_tokens": true,
        "request_uris": ["https://portal.partner.example/requests/"],
        "require_pushed_authorization_requests": true
    }))
    .expect("read");
    let settings = &read.settings;
    assert_eq!(
        settings.request_uris,
        vec!["https://portal.partner.example/requests/"]
    );
    assert!(settings.require_pushed_requests);
    assert_eq!(settings.name, "Partner portal");
    assert_eq!(
        settings.post_logout_redirect_uris,
        vec!["https://portal.partner.example/signed-out"]
    );
    assert_eq!(
        settings.grant_types,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken]
    );
    assert_eq!(
        settings.authentication_method,
        AuthenticationMethod::PrivateKeyJwt
    );
    assert_eq!(settings.allowed_scopes, vec!["openid", "email"]);
    assert_eq!(settings.subject_type, SubjectType::Pairwise);
    assert_eq!(settings.id_token_algorithm, IdTokenAlgorithm::Es256);
    assert_eq!(settings.userinfo_algorithm, Some(IdTokenAlgorithm::Ps256));
    assert_eq!(settings.authorization_algorithm, IdTokenAlgorithm::EdDsa);
    assert_eq!(settings.introspection_algorithm, IdTokenAlgorithm::EdDsa);
    assert_eq!(
        settings.request_object_algorithm,
        Some(RequestObjectAlgorithm::Rs256)
    );
    assert_eq!(settings.default_max_age, Some(3600));
    assert_eq!(settings.default_acr_values, vec!["silver"]);
    assert!(settings.require_auth_time);
    assert!(settings.backchannel_logout_session_required);
    assert_eq!(
        settings.frontchannel_logout_uri.as_deref(),
        Some("https://portal.partner.example/front?from=hodor")
    );
    assert!(settings.frontchannel_logout_session_required);
    assert!(settings.certificate_bound_access_tokens);
    assert_eq!(
        settings.display_uris(),
        vec![
            ("client_uri", "https://portal.partner.example"),
            ("logo_uri", "https://portal.partner.example/logo.png"),
            ("policy_uri", "https://portal.partner.example/privacy"),
            ("tos_uri", "https://portal.partner.example/terms"),
        ]
    );
    assert_eq!(read.keys.len(), 1);
    settings
        .clone()
        .checked(read.client_type)
        .expect("a client by the rules of every client");
}

#[test]
fn none_makes_a_public_client() {
    let read = read(with("token_endpoint_auth_method", json!("none"))).expect("read");
    assert_eq!(read.client_type, ClientType::Public);
    assert_eq!(
        read.settings.authentication_method,
        AuthenticationMethod::None
    );
}

#[test]
fn null_is_taken_as_left_out() {
    let read = read(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "client_name": null,
        "logo_uri": null,
        "token_endpoint_auth_method": null
    }))
    .expect("read");
    assert_eq!(read.settings.name, DEFAULT_REGISTERED_CLIENT_NAME);
    assert_eq!(read.settings.logo_uri, None);
}

#[test]
fn members_hodor_does_not_keep_are_ignored() {
    let read = read(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "contacts": ["ops@partner.example"],
        "software_id": "4NRB1-0XZABZI9E6-5SM3R",
        "software_version": "2.1",
        "client_name#ja-Jpan-JP": "クライアント名",
        "spiffe_id": "spiffe://cluster.local/ns/a/sa/b",
        "something_else": { "deep": true }
    }))
    .expect("read");
    assert_eq!(read.settings.name, DEFAULT_REGISTERED_CLIENT_NAME);
    assert_eq!(read.settings.spiffe_id, None);
}

#[test]
fn keys_and_a_key_set_address_are_never_given_together() {
    let both = json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": { "keys": [p256("one")] },
        "jwks_uri": "https://portal.partner.example/jwks"
    });
    assert_eq!(code(read(both)), "oauth.client_metadata_invalid");
}

#[test]
fn a_member_of_the_wrong_kind_is_refused_by_name() {
    for (member, value) in [
        (
            "redirect_uris",
            json!("https://portal.partner.example/callback"),
        ),
        ("grant_types", json!([1])),
        ("client_name", json!(7)),
        (
            "logo_uri",
            json!(["https://portal.partner.example/logo.png"]),
        ),
        ("require_auth_time", json!("yes")),
        ("default_max_age", json!(-1)),
        ("default_max_age", json!(1.5)),
        ("scope", json!(["openid"])),
        ("initiate_login_uri", json!(true)),
    ] {
        let refused = read(with(member, value)).expect_err(member);
        assert_eq!(refused.code(), "oauth.client_metadata_invalid", "{member}");
        assert!(
            refused
                .detail()
                .is_some_and(|detail| detail.contains(member)),
            "{member}: {:?}",
            refused.detail()
        );
    }
    assert_eq!(
        code(read_client_metadata(
            &json!(["not", "an", "object"]),
            &policy()
        )),
        "oauth.client_metadata_invalid"
    );
    assert_eq!(
        code(read_client_metadata(&Value::Null, &policy())),
        "oauth.client_metadata_invalid"
    );
}

#[test]
fn the_keys_of_a_client_of_private_key_jwt_are_refused_when_malformed() {
    let mut body = with("jwks", json!([p256("one")]));
    body["token_endpoint_auth_method"] = json!("private_key_jwt");
    let refused = read(body).expect_err("a list, not a key set");
    assert_eq!(refused.code(), "oauth.client_metadata_invalid");
    assert!(
        refused
            .detail()
            .is_some_and(|detail| detail.contains("jwks"))
    );
}

#[test]
fn the_keys_of_a_client_that_does_not_sign_with_them_are_ignored() {
    // As the conformance suite registers every client, whatever its method.
    for method in ["client_secret_basic", "client_secret_post", "none"] {
        let mut body = with("jwks", json!({ "keys": [p256("one")] }));
        body["token_endpoint_auth_method"] = json!(method);
        let read = read(body).expect(method);
        assert!(read.keys.is_empty(), "{method}");
        // Not looked at, so not refused either.
        let mut odd = with("jwks", json!("not a key set"));
        odd["token_endpoint_auth_method"] = json!(method);
        assert!(
            super::read_client_metadata(&odd, &policy()).is_ok(),
            "{method}"
        );
    }
    let (client, _) = registered(with("jwks", json!({ "keys": [p256("one")] })));
    assert!(client.snapshot().keys.is_empty());
    assert!(
        registration_answer(&client, None, None)
            .get("jwks")
            .is_none()
    );
}

#[test]
fn a_confidential_client_keeps_its_keys_for_encryption_whatever_its_method() {
    let mut encryption = p256("encrypt");
    encryption["use"] = json!("enc");
    let mut body = with(
        "jwks",
        json!({ "keys": [p256("sign"), encryption.clone()] }),
    );
    body["id_token_encrypted_response_alg"] = json!("ECDH-ES");
    body["authorization_encrypted_response_alg"] = json!("ECDH-ES+A256KW");
    body["authorization_encrypted_response_enc"] = json!("A256GCM");
    body["introspection_encrypted_response_alg"] = json!("ECDH-ES");
    let read = read(body.clone()).expect("read");
    assert_eq!(read.keys.len(), 1, "only the key of `use` `enc`");
    let (client, _) = registered(body);
    assert_eq!(client.snapshot().keys[0].key_id, "encrypt");
    let answer = registration_answer(&client, None, None);
    assert_eq!(answer["jwks"]["keys"], json!([encryption]));
    assert_eq!(answer["id_token_encrypted_response_alg"], "ECDH-ES");
    assert_eq!(
        answer["id_token_encrypted_response_enc"], "A128CBC-HS256",
        "the default of OpenID Connect Registration"
    );
    assert!(answer.get("userinfo_encrypted_response_alg").is_none());
    // The JARM answers, as JARM names them.
    assert_eq!(
        answer["authorization_encrypted_response_alg"],
        "ECDH-ES+A256KW"
    );
    assert_eq!(answer["authorization_encrypted_response_enc"], "A256GCM");
    // The introspection answers, as RFC 9701 names them.
    assert_eq!(answer["introspection_encrypted_response_alg"], "ECDH-ES");
    assert_eq!(
        answer["introspection_encrypted_response_enc"],
        "A128CBC-HS256"
    );
}

#[test]
fn an_encryption_hodor_does_not_offer_or_without_a_key_is_refused() {
    let mut encryption = p256("encrypt");
    encryption["use"] = json!("enc");
    for (member, value) in [
        ("id_token_encrypted_response_alg", "RSA1_5"),
        ("userinfo_encrypted_response_alg", "dir"),
        ("authorization_encrypted_response_alg", "RSA1_5"),
        ("authorization_encrypted_response_enc", "A256GCM"),
        ("introspection_encrypted_response_alg", "A128KW"),
        ("introspection_encrypted_response_enc", "A128GCM"),
        ("id_token_encrypted_response_enc", "A128GCM"),
        ("request_object_encryption_alg", "RSA-OAEP"),
        ("request_object_encryption_alg", "ECDH-ES+A128KW"),
    ] {
        let mut body = with("jwks", json!({ "keys": [encryption.clone()] }));
        body[member] = json!(value);
        let code = match read(body.clone()) {
            Err(error) => error.code().to_owned(),
            Ok(read) => read
                .settings
                .checked(read.client_type)
                .expect_err(member)
                .code()
                .to_owned(),
        };
        assert_eq!(code, "oauth.client_encryption_invalid", "{member}: {value}");
    }
    // An RSA algorithm, and only a key on P-256 to encrypt to.
    let mut body = with("jwks", json!({ "keys": [encryption] }));
    body["userinfo_encrypted_response_alg"] = json!("RSA-OAEP-256");
    let (client, _) = registered(body);
    assert_eq!(
        client.check_encryption_keys().expect_err("no key").code(),
        "oauth.client_encryption_key_required"
    );
}

#[test]
fn the_login_initiation_address_is_kept_and_https_only() {
    let kept = read(with(
        "initiate_login_uri",
        json!("https://portal.partner.example/start?from=hodor"),
    ))
    .expect("read");
    assert_eq!(
        kept.settings.initiate_login_uri.as_deref(),
        Some("https://portal.partner.example/start?from=hodor")
    );
    kept.settings
        .clone()
        .checked(kept.client_type)
        .expect("an HTTPS address");
    for address in [
        "http://portal.partner.example/start",
        "https://",
        "https://user:pass@portal.partner.example/start",
        "https://portal.partner.example/start#here",
        "https://portal.partner.example/a start",
        "javascript:alert(1)",
    ] {
        let asked = read(with("initiate_login_uri", json!(address))).expect("read");
        let refused = asked
            .settings
            .checked(asked.client_type)
            .expect_err(address);
        assert_eq!(
            refused.code(),
            "oauth.client_initiate_login_uri_invalid",
            "{address}"
        );
    }
    let (client, _) = registered(with(
        "initiate_login_uri",
        json!("https://portal.partner.example/start"),
    ));
    assert_eq!(
        registration_answer(&client, None, None)["initiate_login_uri"],
        "https://portal.partner.example/start"
    );
}

#[test]
fn a_change_names_the_client_and_may_name_its_secret() {
    let id = ClientId::generate();
    let mut body = minimal();
    assert_eq!(
        read_change(&body, id).expect_err("no client_id").code(),
        "oauth.registration_client_id_mismatch"
    );
    body["client_id"] = json!(ClientId::generate().to_string());
    assert_eq!(
        read_change(&body, id).expect_err("another client").code(),
        "oauth.registration_client_id_mismatch"
    );
    body["client_id"] = json!(id.to_string());
    assert_eq!(read_change(&body, id).expect("its own"), None);
    // What only an answer carries is ignored.
    body["registration_access_token"] = json!("hodor_rat_old");
    body["registration_client_uri"] = json!("https://elsewhere.example/register/x");
    body["client_id_issued_at"] = json!(1);
    body["client_secret_expires_at"] = json!(2);
    body["client_secret"] = json!("hodor_cs_sent");
    assert_eq!(
        read_change(&body, id).expect("read").as_deref(),
        Some("hodor_cs_sent")
    );
    body["client_secret"] = json!(7);
    assert_eq!(
        read_change(&body, id).expect_err("not a text").code(),
        "oauth.client_metadata_invalid"
    );
    assert_eq!(
        read_change(&json!([]), id)
            .expect_err("not an object")
            .code(),
        "oauth.client_metadata_invalid"
    );
}

#[test]
fn the_answer_of_a_managed_registration_carries_its_token_and_address() {
    let (client, _) = registered(minimal());
    let answer = registration_answer(
        &client,
        None,
        Some(Management {
            access_token: "hodor_rat_given",
            client_uri: "https://id.example.com/tenants/acme/oauth2/register/x",
        }),
    );
    assert_eq!(answer["registration_access_token"], "hodor_rat_given");
    assert_eq!(
        answer["registration_client_uri"],
        "https://id.example.com/tenants/acme/oauth2/register/x"
    );
    assert!(answer.get("client_secret").is_none());
}

#[test]
fn response_types_are_kept_by_the_rules_of_every_client() {
    let browser = read(with(
        "response_types",
        json!(["id_token", "code id_token", "code"]),
    ))
    .expect("read");
    let checked = browser
        .settings
        .checked(browser.client_type)
        .expect("a client by the rules of every client");
    assert_eq!(
        checked.response_types,
        vec![
            ResponseType::Code,
            ResponseType::IdToken,
            ResponseType::CodeIdToken
        ]
    );
    // `implicit`, which a client of `id_token` names, is the code grant.
    let implicit = read(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "grant_types": ["implicit"],
        "response_types": ["id_token"]
    }))
    .expect("read");
    assert_eq!(
        implicit.settings.grant_types,
        vec![GrantType::AuthorizationCode]
    );
    // A type that returns an access token needs an administrator's mark,
    // which a registered client never has (Decision 0083).
    for refused in ["id_token token", "code token", "token", "anything"] {
        assert_eq!(
            code(read(with("response_types", json!([refused])))),
            "oauth.client_response_types_invalid",
            "{refused}"
        );
    }
    // None at all, or some without the code grant, break the client's rules.
    for body in [
        with("response_types", json!([])),
        json!({ "grant_types": ["client_credentials"], "response_types": ["code"] }),
    ] {
        let read = read(body).expect("read");
        assert_eq!(
            read.settings
                .checked(read.client_type)
                .expect_err("refused")
                .code(),
            "oauth.client_response_types_invalid"
        );
    }
}

#[test]
fn the_signing_algorithm_of_assertions_is_checked_and_not_kept() {
    let assertion = |algorithm: &str, method: &str| {
        json!({
            "redirect_uris": ["https://portal.partner.example/callback"],
            "token_endpoint_auth_method": method,
            "token_endpoint_auth_signing_alg": algorithm,
            "jwks": { "keys": [p256("one")] }
        })
    };
    read(assertion("PS256", "private_key_jwt")).expect("one Hodor accepts");
    assert_eq!(
        code(read(assertion("HS256", "private_key_jwt"))),
        "oauth.client_metadata_invalid"
    );
    let mut secret = assertion("ES256", "client_secret_basic");
    secret.as_object_mut().expect("object").remove("jwks");
    assert_eq!(code(read(secret)), "oauth.client_metadata_invalid");
}

#[test]
fn a_client_of_private_key_jwt_registers_its_keys_by_value_or_at_its_address() {
    assert_eq!(
        code(read(with(
            "token_endpoint_auth_method",
            json!("private_key_jwt")
        ))),
        "oauth.client_metadata_invalid"
    );
    let at_its_address = read(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": "https://portal.partner.example/jwks"
    }))
    .expect("read");
    assert!(at_its_address.keys.is_empty());
    assert_eq!(
        at_its_address.settings.jwks_uri.as_deref(),
        Some("https://portal.partner.example/jwks")
    );
    at_its_address
        .settings
        .checked(at_its_address.client_type)
        .expect("a client by the rules of every client");
    let (client, _) = registered(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks_uri": "https://portal.partner.example/jwks"
    }));
    let answer = registration_answer(&client, None, None);
    assert_eq!(answer["jwks_uri"], "https://portal.partner.example/jwks");
    assert!(answer.get("jwks").is_none());
}

#[test]
fn names_hodor_does_not_know_are_refused_with_their_own_codes() {
    for (member, value, expected) in [
        (
            "grant_types",
            json!(["password"]),
            "oauth.client_grants_invalid",
        ),
        (
            "application_type",
            json!("desktop"),
            "oauth.client_application_type_invalid",
        ),
        (
            "subject_type",
            json!("anonymous"),
            "oauth.client_subject_type_invalid",
        ),
        (
            "id_token_signed_response_alg",
            json!("none"),
            "oauth.client_id_token_algorithm_invalid",
        ),
        (
            "authorization_signed_response_alg",
            json!("none"),
            "oauth.client_authorization_algorithm_invalid",
        ),
        (
            "authorization_signed_response_alg",
            json!("HS256"),
            "oauth.client_authorization_algorithm_invalid",
        ),
        (
            "introspection_signed_response_alg",
            json!("none"),
            "oauth.client_introspection_algorithm_invalid",
        ),
        (
            "introspection_signed_response_alg",
            json!("HS256"),
            "oauth.client_introspection_algorithm_invalid",
        ),
    ] {
        assert_eq!(code(read(with(member, value))), expected, "{member}");
    }
}

#[test]
fn a_software_statement_is_seen_and_read_as_text() {
    assert_eq!(
        software_statement_of(&with("software_statement", json!("eyJ..."))).expect("text"),
        Some("eyJ...")
    );
    for left_out in [json!(""), Value::Null] {
        assert_eq!(
            software_statement_of(&with("software_statement", left_out)).expect("left out"),
            None
        );
    }
    assert_eq!(software_statement_of(&minimal()).expect("left out"), None);
    assert_eq!(
        software_statement_of(&with("software_statement", json!(["eyJ..."])))
            .expect_err("not text")
            .code(),
        "oauth.client_metadata_invalid"
    );
    assert_eq!(
        software_statement_unapproved().code(),
        "oauth.software_statement_unapproved"
    );
}

#[test]
fn a_web_client_has_https_redirect_addresses_only() {
    for address in [
        "http://127.0.0.1:8080/callback",
        "com.example.app:/callback",
    ] {
        let web = read(json!({
            "redirect_uris": [address],
            "token_endpoint_auth_method": "none"
        }))
        .expect("read");
        assert_eq!(
            web.settings
                .checked(web.client_type)
                .expect_err(address)
                .code(),
            "oauth.client_application_type_invalid"
        );
        let native = read_client_metadata(
            &json!({
                "redirect_uris": [address],
                "token_endpoint_auth_method": "none",
                "application_type": "native"
            }),
            &policy(),
        )
        .expect("read");
        native
            .settings
            .checked(native.client_type)
            .expect("a native client may");
    }
}

#[test]
fn an_address_a_person_is_shown_is_https_with_a_host() {
    for address in [
        "http://portal.partner.example/logo.png",
        "https://",
        "https://user:pass@portal.partner.example/logo.png",
        "https://portal.partner.example/logo.png#top",
        "https://portal.partner.example/a logo.png",
        "javascript:alert(1)",
        "data:image/png;base64,AAAA",
    ] {
        let logo = read(with("logo_uri", json!(address))).expect("read");
        let refused = logo.settings.checked(logo.client_type).expect_err(address);
        assert_eq!(
            refused.code(),
            "oauth.client_display_uri_invalid",
            "{address}"
        );
        assert!(
            refused
                .detail()
                .is_some_and(|detail| detail.starts_with("`logo_uri`")),
            "{address}"
        );
    }
    let long = format!("https://portal.partner.example/{}", "a".repeat(2000));
    let too_long = read(with("tos_uri", json!(long))).expect("read");
    assert_eq!(
        too_long
            .settings
            .checked(too_long.client_type)
            .expect_err("too long")
            .code(),
        "oauth.client_display_uri_invalid"
    );
    let with_port = read(with(
        "policy_uri",
        json!("https://[::1]:8443/privacy?lang=en"),
    ))
    .expect("read");
    with_port
        .settings
        .checked(with_port.client_type)
        .expect("a port, a path and a query are allowed");
}

fn registered(body: Value) -> (Client, Option<ClientSecretValue>) {
    let read = read(body).expect("read");
    let now = Timestamp::UNIX_EPOCH + Duration::days(20_000);
    let (mut client, secret) = Client::create(
        ApplicationId::generate(),
        read.client_type,
        read.settings,
        crate::domain::secret::ClientSecret::DEFAULT_LIFETIME,
        now,
        &CountingRandom::default(),
        &FakeDigest,
    )
    .expect("created");
    for jwk in &read.keys {
        client
            .add_key(ClientKey::parse(jwk, now).expect("key"), now)
            .expect("added");
    }
    (client, secret)
}

#[test]
fn the_answer_gives_back_every_member_kept_and_the_secret_once() {
    let (client, secret) = registered(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "client_name": "Partner portal",
        "logo_uri": "https://portal.partner.example/logo.png",
        "contacts": ["ops@partner.example"]
    }));
    let answer = registration_answer(&client, secret.as_ref(), None);
    let state = client.snapshot();
    assert_eq!(answer["client_id"], state.id.to_string());
    assert_eq!(
        answer["client_id_issued_at"],
        state.created_at.unix_timestamp()
    );
    assert_eq!(
        answer["client_secret"],
        secret.as_ref().expect("a secret").expose()
    );
    assert_eq!(
        answer["client_secret_expires_at"],
        (state.created_at + Duration::days(365)).unix_timestamp()
    );
    assert_eq!(answer["client_name"], "Partner portal");
    assert_eq!(answer["application_type"], "web");
    assert_eq!(answer["grant_types"], json!(["authorization_code"]));
    assert_eq!(answer["response_types"], json!(["code"]));
    assert_eq!(answer["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(answer["scope"], "openid profile email");
    assert_eq!(answer["subject_type"], "public");
    assert_eq!(answer["id_token_signed_response_alg"], "RS256");
    assert_eq!(answer["authorization_signed_response_alg"], "RS256");
    assert_eq!(answer["introspection_signed_response_alg"], "RS256");
    assert_eq!(answer["require_auth_time"], false);
    assert_eq!(
        answer["logo_uri"],
        "https://portal.partner.example/logo.png"
    );
    assert_eq!(answer["require_pushed_authorization_requests"], false);
    // Nothing that was not kept, nothing without a value.
    for left_out in [
        "contacts",
        "jwks",
        "policy_uri",
        "post_logout_redirect_uris",
        "default_acr_values",
        "userinfo_signed_response_alg",
        "backchannel_logout_uri",
        "frontchannel_logout_uri",
        "registration_access_token",
        "request_uris",
    ] {
        assert!(answer.get(left_out).is_none(), "{left_out}");
    }
    // The answer without the secret, as Hodor could give it later.
    let again = registration_answer(&client, None, None);
    assert!(again.get("client_secret").is_none());
    assert!(again.get("client_secret_expires_at").is_none());
}

#[test]
fn the_answer_of_a_client_with_keys_gives_them_back() {
    let (client, secret) = registered(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": { "keys": [p256("one")] }
    }));
    assert!(secret.is_none());
    let answer = registration_answer(&client, None, None);
    assert_eq!(answer["jwks"]["keys"][0]["kid"], "one");
    assert_eq!(answer["token_endpoint_auth_method"], "private_key_jwt");
}

#[test]
fn a_front_channel_logout_address_is_kept_given_back_and_held_to_its_site() {
    let (client, _) = registered(json!({
        "redirect_uris": ["https://portal.partner.example/callback"],
        "frontchannel_logout_uri": "https://portal.partner.example/front",
        "frontchannel_logout_session_required": true
    }));
    let answer = registration_answer(&client, None, None);
    assert_eq!(
        answer["frontchannel_logout_uri"],
        "https://portal.partner.example/front"
    );
    assert_eq!(answer["frontchannel_logout_session_required"], true);

    // Read as any member, then checked by the rules of every client: on the
    // site of a redirect address, with an address when `sid` is required.
    for body in [
        json!({
            "redirect_uris": ["https://portal.partner.example/callback"],
            "frontchannel_logout_uri": "https://elsewhere.example/front"
        }),
        json!({
            "redirect_uris": ["https://portal.partner.example/callback"],
            "frontchannel_logout_session_required": true
        }),
    ] {
        let read = read(body).expect("read");
        assert_eq!(
            read.settings
                .checked(read.client_type)
                .expect_err("refused")
                .code(),
            "oauth.client_frontchannel_logout_uri_invalid"
        );
    }
    assert_eq!(
        code(read(with("frontchannel_logout_uri", json!(42)))),
        "oauth.client_metadata_invalid"
    );
    assert_eq!(
        code(read(with(
            "frontchannel_logout_session_required",
            json!("yes")
        ))),
        "oauth.client_metadata_invalid"
    );
}

#[test]
fn a_client_registers_for_backchannel_authentication_in_poll_mode() {
    let ciba = json!({
        "grant_types": ["urn:openid:params:grant-type:ciba", "refresh_token"],
        "backchannel_authentication_request_signing_alg": "PS256",
        "backchannel_user_code_parameter": false,
    });
    let read = read(ciba.clone()).expect("read");
    assert_eq!(
        read.settings.backchannel_delivery_mode,
        Some(BackchannelDeliveryMode::Poll),
        "poll unless named"
    );
    assert_eq!(
        read.settings.backchannel_signing_algorithm,
        Some(BackchannelSigningAlgorithm::Ps256)
    );
    assert!(read.settings.redirect_uris.is_empty());
    assert!(read.settings.response_types.is_empty());
    let (client, _) = registered(ciba.clone());
    let answer = registration_answer(&client, None, None);
    assert_eq!(answer["backchannel_token_delivery_mode"], "poll");
    assert_eq!(
        answer["backchannel_authentication_request_signing_alg"],
        "PS256"
    );
    assert_eq!(answer["backchannel_user_code_parameter"], false);
    assert!(answer.get("redirect_uris").is_none());
    // Only the three modes, only the three algorithms, and no user code.
    for (member, value) in [
        ("backchannel_token_delivery_mode", json!("pull")),
        ("backchannel_token_delivery_mode", json!("PING")),
        (
            "backchannel_authentication_request_signing_alg",
            json!("none"),
        ),
        (
            "backchannel_authentication_request_signing_alg",
            json!("HS256"),
        ),
        ("backchannel_user_code_parameter", json!(true)),
    ] {
        let mut body = ciba.clone();
        body[member] = value.clone();
        assert_eq!(
            code(super::read_client_metadata(&body, &policy())),
            "oauth.client_backchannel_authentication_invalid",
            "{member} {value}"
        );
    }
    // A client without the grant is answered without them.
    let (plain, _) = registered(minimal());
    let answer = registration_answer(&plain, None, None);
    for member in [
        "backchannel_token_delivery_mode",
        "backchannel_client_notification_endpoint",
        "backchannel_authentication_request_signing_alg",
        "backchannel_user_code_parameter",
    ] {
        assert!(answer.get(member).is_none(), "{member}");
    }
}

#[test]
fn a_client_registers_for_ping_and_push_with_its_notification_endpoint() {
    for mode in ["ping", "push"] {
        let body = json!({
            "grant_types": ["urn:openid:params:grant-type:ciba"],
            "backchannel_token_delivery_mode": mode,
            "backchannel_client_notification_endpoint": "https://desk.example.com/notify",
        });
        let read = read(body.clone()).expect("read");
        assert_eq!(
            read.settings
                .backchannel_delivery_mode
                .map(BackchannelDeliveryMode::as_str),
            Some(mode)
        );
        let (client, _) = registered(body);
        let answer = registration_answer(&client, None, None);
        assert_eq!(answer["backchannel_token_delivery_mode"], mode);
        assert_eq!(
            answer["backchannel_client_notification_endpoint"],
            "https://desk.example.com/notify"
        );
    }
}
