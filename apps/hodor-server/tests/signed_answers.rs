//! The authorization endpoint answers in the modes of JWT Secured
//! Authorization Response Mode, at the real server binary against a real
//! database: every answer and every error at the redirect address is one
//! JSON Web Token, checked here with a library of its own against the
//! tenant's published key set, signed with the algorithm the client chose,
//! and never sent unsigned; for a client that asks for it, encrypted to a
//! key of its own and opened here with `josekit`. Specified in
//! `docs/architecture/contexts/oauth.md`, "Response modes", "Signed
//! answers" and "Encrypted answers", and Decisions 0093 and 0096.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, HashingLimits, LocalKeyProvider, OsRandom, SecretKeys,
    Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgClientStore, PgKeyStore, PgPasswordStore, PgResourceServerStore,
    PgTenantDirectory, PgTenantRepository, PgUserRepository,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod, ClientId,
    ClientSettings, ClientType, CreateClient, EncryptionChoice, GrantType, IdTokenAlgorithm,
    ResponseType, SecurityProfile, s256_challenge,
};
use hodor_tenant::api::{CreateTenant, TenantService};
use josekit::jwe;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{Method, StatusCode};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

const PASSWORD: &str = "correct horse battery staple";
const REDIRECT: &str = "https://payroll.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const NONCE: &str = "n-0S6_WzA2Mj";
const STATE: &str = "af0ifjsldkj & more";
/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const SLUG: &str = "acme";

fn issuer() -> String {
    format!("http://localhost:8080/tenants/{SLUG}")
}

/// The clients of the tenant: public clients of `code`, `id_token`,
/// `code id_token` and `none`, one for each algorithm of their signed
/// answers, a confidential client held to the FAPI 2.0 Security Profile,
/// and a confidential client whose signed answers are encrypted to its
/// key on P-256, `receiving`, whose private key is kept here.
struct Clients {
    es256: ClientId,
    rs256: ClientId,
    ps256: ClientId,
    eddsa: ClientId,
    fapi: ClientId,
    encrypting: ClientId,
    receiving: Vec<u8>,
}

/// A tenant with Ana, who has a password, an active signing key, and the
/// clients of a first-party application.
async fn tenant(database: &TestDatabase) -> Clients {
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(SystemClock);
    let created = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    )
    .create(
        CreateTenant {
            slug: SLUG.to_owned(),
            display_name: "Acme".to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let context = TenantContext::assume(created.id());
    let ana = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .create(
            &context,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "ana@example.com".to_owned())],
                profile: Profile {
                    display_name: Some("Ana Lima".to_owned()),
                    locale: None,
                },
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    let hasher = Argon2idHasher::new(
        Argon2Parameters {
            memory_kibibytes: MEMORY_KIBIBYTES,
            passes: PASSES,
            lanes: 1,
        },
        HashingLimits {
            concurrent: 2,
            queued: 8,
        },
        Arc::new(OsRandom),
    )
    .expect("hasher");
    CredentialService::new(
        units(),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        clock.clone(),
    )
    .set_password(
        &context,
        ana,
        NewPassword {
            password: &Secret::from(PASSWORD.to_owned()),
            rules: PasswordRules {
                min_length: 12,
                max_length: 128,
                history_depth: 5,
                reject_breached: false,
                refuse_when_unreachable: false,
            },
            own_names: &[],
        },
        false,
        Caller::system(),
    )
    .await
    .expect("password");
    let root = Arc::new(SecretKeys::parse(&Secret::from(ROOT_KEY.to_owned())).expect("root"));
    KeyService::new(
        units(),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root)),
        clock.clone(),
    )
    .rotate_now(
        &context,
        KeyAlgorithm::Es256,
        &RotationPolicy::DEFAULT,
        Caller::system(),
    )
    .await
    .expect("a signing key");

    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock,
    });
    let application = applications
        .create_application(
            &context,
            ApplicationSettings {
                name: "Payroll".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application")
        .id();
    let public = |algorithm: IdTokenAlgorithm| {
        let mut settings = ClientSettings::new(
            "Payroll in the browser",
            ClientType::Public,
            vec![GrantType::AuthorizationCode],
            vec![REDIRECT.to_owned()],
        );
        settings.authentication_method = AuthenticationMethod::None;
        settings.response_types = ResponseType::ALL[..4].to_vec();
        settings.allowed_scopes = vec!["openid".to_owned()];
        settings.authorization_algorithm = algorithm;
        (ClientType::Public, settings)
    };
    let mut fapi = ClientSettings::new(
        "Open banking",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    fapi.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    fapi.require_pushed_requests = true;
    fapi.dpop_bound_access_tokens = true;
    fapi.id_token_algorithm = IdTokenAlgorithm::Ps256;
    fapi.authorization_algorithm = IdTokenAlgorithm::Ps256;
    fapi.security_profile = Some(SecurityProfile::Fapi2Security);
    fapi.allowed_scopes = vec!["openid".to_owned()];
    let make = |(client_type, settings): (ClientType, ClientSettings)| {
        let applications = applications.clone();
        let context = context.clone();
        async move {
            applications
                .create_client(
                    &context,
                    CreateClient {
                        application_id: application,
                        client_type,
                        settings,
                        secret_lifetime: None,
                    },
                    Caller::system(),
                )
                .await
                .expect("client")
                .0
                .id()
        }
    };
    // A client of a secret, given its key for encryption, then asking for
    // its answers encrypted with it.
    let mut secret = ClientSettings::new(
        "Payroll on the server",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    secret.allowed_scopes = vec!["openid".to_owned()];
    let encrypting = make((ClientType::Confidential, secret.clone())).await;
    let receiving =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key")
            .as_ref()
            .to_vec();
    let point = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &receiving)
        .expect("pair")
        .public_key()
        .as_ref()
        .to_vec();
    applications
        .add_client_key(
            &context,
            encrypting,
            &serde_json::json!({
                "kty": "EC", "crv": "P-256", "kid": "receiving", "use": "enc",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            })
            .to_string(),
            Caller::system(),
        )
        .await
        .expect("a key for encryption");
    secret.authorization_encryption = EncryptionChoice::parse(
        "authorization_encrypted_response",
        Some("ECDH-ES+A256KW"),
        Some("A256GCM"),
    )
    .expect("read");
    applications
        .change_client(&context, encrypting, secret, Caller::system())
        .await
        .expect("its answers encrypted");
    Clients {
        es256: make(public(IdTokenAlgorithm::Es256)).await,
        rs256: make(public(IdTokenAlgorithm::Rs256)).await,
        ps256: make(public(IdTokenAlgorithm::Ps256)).await,
        eddsa: make(public(IdTokenAlgorithm::EdDsa)).await,
        fapi: make((ClientType::Confidential, fapi)).await,
        encrypting,
        receiving,
    }
}

async fn server(database: &TestDatabase) -> Server {
    start_server_with(database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await
}

/// The path of a request of `client_id` for `response_type`, with `extra`
/// in place of the parameters of the same names.
fn authorize_path(client_id: ClientId, response_type: &str, extra: &[(&str, &str)]) -> String {
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let id = client_id.to_string();
    let mut pairs: Vec<(&str, &str)> = vec![
        ("response_type", response_type),
        ("client_id", id.as_str()),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", STATE),
        ("nonce", NONCE),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    pairs.retain(|(name, _)| !extra.iter().any(|(given, _)| given == name));
    pairs.extend_from_slice(extra);
    format!(
        "/tenants/{SLUG}/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    )
}

fn read(text: &str) -> BTreeMap<String, String> {
    form_urlencoded::parse(text.as_bytes())
        .into_owned()
        .collect()
}

/// Where a redirect sent the browser: the parameters of its query, and of
/// its fragment.
fn sent_back(location: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    assert!(location.starts_with(REDIRECT), "{location}");
    let (before, fragment) = location.split_once('#').unwrap_or((location, ""));
    let query = before.split_once('?').map_or("", |(_, query)| query);
    (read(query), read(fragment))
}

/// The only parameter a signed answer brings, `response`.
fn only_response(parameters: &BTreeMap<String, String>) -> String {
    assert_eq!(
        parameters.keys().map(String::as_str).collect::<Vec<_>>(),
        ["response"],
        "the signed answer alone"
    );
    parameters["response"].clone()
}

/// The fields of a page of `form_post`, with the address it posts them to.
fn posted_fields(body: &str) -> (String, BTreeMap<String, String>) {
    let unescaped = |text: &str| {
        text.replace("&quot;", "\"")
            .replace("&#x27;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&")
    };
    let action = body
        .split_once("<form method=\"post\" action=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(action, _)| unescaped(action))
        .expect("a form that posts");
    let fields = body
        .lines()
        .filter_map(|line| line.strip_prefix("<input type=\"hidden\" name=\""))
        .map(|rest| {
            let (name, rest) = rest.split_once("\" value=\"").expect("a value");
            let value = rest.strip_suffix("\">").expect("the end of the field");
            (unescaped(name), unescaped(value))
        })
        .collect();
    (action, fields)
}

async fn key_set(server: &Server) -> JwkSet {
    reqwest::get(format!("{}/tenants/{SLUG}/oauth2/jwks", server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON")
}

/// The claims of a signed answer, checked with a library of its own
/// against the tenant's published key set: signed with `algorithm` by a
/// published key, for `client_id`, by the tenant's issuer, expiring within
/// five minutes, and with no `typ`.
async fn checked(server: &Server, client_id: ClientId, token: &str, algorithm: Algorithm) -> Value {
    let header = decode_header(token).expect("a header");
    assert_eq!(header.alg, algorithm);
    assert_eq!(header.typ, None, "JARM names no type");
    let key_set = key_set(server).await;
    let jwk = key_set
        .find(&header.kid.expect("kid"))
        .expect("the signing key is published");
    let mut validation = Validation::new(algorithm);
    validation.set_audience(&[client_id.to_string()]);
    validation.set_issuer(&[issuer()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    validation.leeway = 0;
    let claims = decode::<Value>(
        token,
        &DecodingKey::from_jwk(jwk).expect("key"),
        &validation,
    )
    .expect("the signed answer checks")
    .claims;
    assert_eq!(
        claims["aud"],
        client_id.to_string(),
        "the client, as a string"
    );
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("a time");
    let left = claims["exp"].as_i64().expect("exp") - now;
    assert!(
        (240..=300).contains(&left),
        "five minutes, {left} seconds left"
    );
    claims
}

/// The names of the claims, in alphabetical order.
fn names(claims: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = claims
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names
}

async fn redeem(server: &Server, client_id: ClientId, code: &str) -> StatusCode {
    let id = client_id.to_string();
    reqwest::Client::new()
        .post(format!("{}/tenants/{SLUG}/oauth2/token", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("code", code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", VERIFIER),
                    ("client_id", id.as_str()),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn a_code_comes_signed_in_every_mode_and_redeems() {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in(SLUG, "ana@example.com", PASSWORD).await;
    let client = clients.es256;

    // `jwt` for `code` is the signed query; `query.jwt` is the same.
    for mode in ["jwt", "query.jwt"] {
        let (status, location, body) = browser
            .navigate(
                Method::GET,
                &authorize_path(client, "code", &[("response_mode", mode)]),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FOUND, "{mode}: {body}");
        let location = location.expect("a redirect");
        let (query, fragment) = sent_back(&location);
        assert!(fragment.is_empty(), "{mode}");
        let claims = checked(&server, client, &only_response(&query), Algorithm::ES256).await;
        assert_eq!(
            names(&claims),
            ["aud", "code", "exp", "iss", "state"],
            "{mode}"
        );
        assert_eq!(claims["state"], STATE);
        let code = claims["code"].as_str().expect("a code");
        assert_eq!(
            redeem(&server, client, code).await,
            StatusCode::OK,
            "{mode}"
        );
    }

    // In the fragment.
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &authorize_path(client, "code", &[("response_mode", "fragment.jwt")]),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let (query, fragment) = sent_back(&location.expect("a redirect"));
    assert!(query.is_empty());
    let claims = checked(&server, client, &only_response(&fragment), Algorithm::ES256).await;
    assert!(claims["code"].is_string());

    // Posted by the page of `form_post`, the one field `response`.
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(client, "code", &[("response_mode", "form_post.jwt")]),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(location.is_none(), "a page, not a redirect");
    let (action, fields) = posted_fields(&body);
    assert_eq!(action, REDIRECT);
    let claims = checked(&server, client, &only_response(&fields), Algorithm::ES256).await;
    let code = claims["code"].as_str().expect("a code");
    assert_eq!(redeem(&server, client, code).await, StatusCode::OK);
}

#[tokio::test]
async fn an_id_token_comes_signed_in_the_fragment_and_never_in_the_query() {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in(SLUG, "ana@example.com", PASSWORD).await;
    let client = clients.es256;

    // `jwt` for `code id_token` is the signed fragment, holding the code,
    // the ID token that names it, the state and the issuer.
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(client, "code id_token", &[("response_mode", "jwt")]),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let (query, fragment) = sent_back(&location.expect("a redirect"));
    assert!(query.is_empty(), "never the query");
    let claims = checked(&server, client, &only_response(&fragment), Algorithm::ES256).await;
    assert_eq!(
        names(&claims),
        ["aud", "code", "exp", "id_token", "iss", "state"]
    );
    let id_token = claims["id_token"].as_str().expect("an ID token");
    let code = claims["code"].as_str().expect("a code");
    let id_claims = decode::<Value>(
        id_token,
        &DecodingKey::from_jwk(
            key_set(&server)
                .await
                .find(&decode_header(id_token).expect("header").kid.expect("kid"))
                .expect("published"),
        )
        .expect("key"),
        &{
            let mut validation = Validation::new(Algorithm::ES256);
            validation.set_audience(&[client.to_string()]);
            validation.set_issuer(&[issuer()]);
            validation
        },
    )
    .expect("the ID token checks")
    .claims;
    let left_half =
        |value: &str| URL_SAFE_NO_PAD.encode(&digest(&SHA256, value.as_bytes()).as_ref()[..16]);
    assert_eq!(id_claims["c_hash"], left_half(code));
    assert_eq!(id_claims["nonce"], NONCE);

    // `query.jwt` for a type that returns an ID token is refused, and the
    // refusal comes signed in the fragment.
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &authorize_path(client, "id_token", &[("response_mode", "query.jwt")]),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let (query, fragment) = sent_back(&location.expect("a redirect"));
    assert!(query.is_empty(), "nothing in the query");
    let claims = checked(&server, client, &only_response(&fragment), Algorithm::ES256).await;
    assert_eq!(claims["error"], "invalid_request");
    assert_eq!(claims["state"], STATE);
    assert!(claims.get("id_token").is_none());
}

#[tokio::test]
async fn an_error_is_signed_too_and_an_unknown_address_gets_nothing() {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    let client = clients.es256;

    // Nobody is signed in and nobody may be asked.
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &authorize_path(
                client,
                "code",
                &[("response_mode", "jwt"), ("prompt", "none")],
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let (query, _) = sent_back(&location.expect("a redirect"));
    let claims = checked(&server, client, &only_response(&query), Algorithm::ES256).await;
    assert_eq!(
        names(&claims),
        ["aud", "error", "error_description", "exp", "iss", "state"]
    );
    assert_eq!(claims["error"], "login_required");
    assert_eq!(claims["state"], STATE);
    assert_eq!(claims["iss"], issuer());

    // A scope the client may not ask for, refused when the request is
    // checked, posted signed.
    let (status, _, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(
                client,
                "code",
                &[
                    ("response_mode", "form_post.jwt"),
                    ("scope", "openid admin"),
                ],
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, fields) = posted_fields(&body);
    let claims = checked(&server, client, &only_response(&fields), Algorithm::ES256).await;
    assert_eq!(claims["error"], "invalid_scope");

    // A redirect address the client did not register: Hodor's own page,
    // nothing signed and nothing sent.
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(
                client,
                "code",
                &[
                    ("response_mode", "jwt"),
                    ("redirect_uri", "https://attacker.example.org/callback"),
                ],
            ),
            None,
        )
        .await;
    assert_eq!((status, location), (StatusCode::BAD_REQUEST, None));
    assert!(body.contains("oauth.authorization_redirect_uri_unregistered"));
    assert!(!body.contains("<form"), "nothing posted");
}

#[tokio::test]
async fn each_answer_is_signed_with_the_algorithm_its_client_chose() {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in(SLUG, "ana@example.com", PASSWORD).await;
    for (client, algorithm) in [
        (clients.es256, Algorithm::ES256),
        (clients.rs256, Algorithm::RS256),
        (clients.ps256, Algorithm::PS256),
        (clients.eddsa, Algorithm::EdDSA),
    ] {
        let (status, location, body) = browser
            .navigate(
                Method::GET,
                &authorize_path(client, "none", &[("response_mode", "jwt")]),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FOUND, "{algorithm:?}: {body}");
        let (query, _) = sent_back(&location.expect("a redirect"));
        let claims = checked(&server, client, &only_response(&query), algorithm).await;
        assert_eq!(
            names(&claims),
            ["aud", "exp", "iss", "state"],
            "{algorithm:?}: `none` brings the state alone"
        );
    }
}

#[tokio::test]
async fn a_client_of_the_fapi_2_0_security_profile_is_answered_only_with_an_algorithm_of_the_profile()
 {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    browser.sign_in(SLUG, "ana@example.com", PASSWORD).await;

    // Its request was not pushed: refused, and the refusal signed with
    // `PS256`, the algorithm it chose.
    let path = authorize_path(clients.fapi, "code", &[("response_mode", "jwt")]);
    let (status, location, body) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let (query, _) = sent_back(&location.expect("a redirect"));
    let claims = checked(
        &server,
        clients.fapi,
        &only_response(&query),
        Algorithm::PS256,
    )
    .await;
    assert_eq!(claims["error"], "invalid_request");

    // Stored with `RS256`, which the profile does not accept, it is no
    // longer answered at its address at all: nothing signed with `RS256`,
    // and nothing unsigned in its place.
    sqlx::query(
        "UPDATE oauth.client SET authorization_signed_response_alg = 'RS256'
         WHERE id = $1::uuid",
    )
    .bind(clients.fapi.to_string())
    .execute(database.owner())
    .await
    .expect("changed in storage");
    let (status, location, body) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(
        (status, location),
        (StatusCode::BAD_REQUEST, None),
        "{body}"
    );
    assert!(
        body.contains("oauth.authorization_response_unsigned"),
        "{body}"
    );
    // In a plain mode it is still told why it is refused.
    let plain = authorize_path(clients.fapi, "code", &[]);
    let (status, location, _) = browser.navigate(Method::GET, &plain, None).await;
    assert_eq!(status, StatusCode::FOUND);
    let (query, _) = sent_back(&location.expect("a redirect"));
    assert_eq!(query["error"], "unauthorized_client");
}

/// The signed answer inside `token`, an encryption to the client's key
/// `receiving`, opened by `josekit`: its header names the client's choice,
/// the key, and `cty` `JWT`.
fn opened(token: &str, receiving: &[u8]) -> String {
    assert_eq!(token.split('.').count(), 5, "encrypted: {token}");
    let (inside, header) = jwe::deserialize_compact(
        token,
        &jwe::ECDH_ES_A256KW
            .decrypter_from_der(receiving)
            .expect("key"),
    )
    .expect("josekit opens it");
    assert_eq!(header.algorithm(), Some("ECDH-ES+A256KW"));
    assert_eq!(header.content_encryption(), Some("A256GCM"));
    assert_eq!(header.key_id(), Some("receiving"));
    assert_eq!(header.content_type(), Some("JWT"), "a signed token inside");
    String::from_utf8(inside).expect("text")
}

#[tokio::test]
async fn an_answer_is_signed_then_encrypted_to_a_client_that_asks_for_it() {
    let database = TestDatabase::start().await;
    let clients = tenant(&database).await;
    let server = server(&database).await;
    let mut browser = Browser::not_following(&server);
    let client = clients.encrypting;

    // An error is encrypted as an answer is.
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(
                client,
                "code",
                &[("response_mode", "jwt"), ("prompt", "none")],
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let (query, _) = sent_back(&location.expect("a redirect"));
    let signed = opened(&only_response(&query), &clients.receiving);
    let claims = checked(&server, client, &signed, Algorithm::ES256).await;
    assert_eq!(claims["error"], "login_required");
    assert_eq!(claims["state"], STATE);

    // A code, in each mode, encrypted and still the one parameter.
    browser.sign_in(SLUG, "ana@example.com", PASSWORD).await;
    for mode in ["query.jwt", "fragment.jwt", "form_post.jwt"] {
        let (status, location, body) = browser
            .navigate(
                Method::GET,
                &authorize_path(client, "code", &[("response_mode", mode)]),
                None,
            )
            .await;
        let token = if mode == "form_post.jwt" {
            assert_eq!(status, StatusCode::OK, "{body}");
            only_response(&posted_fields(&body).1)
        } else {
            assert_eq!(status, StatusCode::FOUND, "{mode}: {body}");
            let (query, fragment) = sent_back(&location.expect("a redirect"));
            only_response(if mode == "query.jwt" {
                &query
            } else {
                &fragment
            })
        };
        let signed = opened(&token, &clients.receiving);
        let claims = checked(&server, client, &signed, Algorithm::ES256).await;
        assert_eq!(
            names(&claims),
            ["aud", "code", "exp", "iss", "state"],
            "{mode}"
        );
    }

    // Stored with `RSA-OAEP`, which no key of the client fits: Hodor's
    // own page, nothing sent, and never the signed answer alone.
    sqlx::query(
        "UPDATE oauth.client SET authorization_encrypted_response_alg = 'RSA-OAEP'
         WHERE id = $1::uuid",
    )
    .bind(client.to_string())
    .execute(database.owner())
    .await
    .expect("changed in storage");
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &authorize_path(client, "code", &[("response_mode", "form_post.jwt")]),
            None,
        )
        .await;
    assert_eq!(
        (status, location),
        (StatusCode::BAD_REQUEST, None),
        "{body}"
    );
    assert!(
        body.contains("oauth.authorization_response_unsigned"),
        "{body}"
    );
    assert!(!body.contains("<form"), "nothing posted");
}
