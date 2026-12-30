//! FAPI 1.0 Advanced against the real server binary, behind a trusted
//! proxy address, and a real database: a client of `private_key_jwt` held
//! to the profile signs in with a signed request object by value and
//! `code id_token`, whose ID token names the code and `state` by `c_hash`
//! and `s_hash`, and its tokens are bound to its certificate; it pushes a
//! request for `code` with JARM and PKCE; and each rule of the profile
//! refuses a request that breaks it.
//!
//! The tests connect from 127.0.0.1, which plays the proxy: the server
//! trusts it through `HODOR_TRUSTED_PROXIES` and reads the certificate it
//! forwards in `Client-Cert`.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "FAPI 1.0
//! Advanced", and Decision 0099.

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority};
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, HashingLimits, OsRandom, Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgPasswordStore, PgRoleAssignmentStore, PgTenantDirectory,
    PgTenantRepository, PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::{AccessTokenService, CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Digest as _, Secret, SystemClock, TenantContext};
use hodor_oauth::api::s256_challenge;
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{Browser, DpopKey, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const NONCE: &str = "n-0S6_WzA2Mj";
const STATE: &str = "af0ifjsldkj & more";
const BANK: &str = "https://api.bank.example";
/// The public address the server builds its addresses from, by default.
const PUBLIC_URL: &str = "http://localhost:8080";
const REDIRECT: &str = "https://bank.example.com/callback";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// The application Bank, whose resource server is `BANK`.
    bank: String,
}

/// A client held to FAPI 1.0 Advanced, which proves who it is with
/// `private_key_jwt` and `signer`, and holds `certificate`, which the web
/// server in front forwards with its requests.
struct AdvancedClient {
    id: String,
    signer: DpopKey,
    certificate: Vec<u8>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

fn issuer() -> String {
    format!("{PUBLIC_URL}/tenants/acme")
}

fn address(endpoint: &str) -> String {
    format!("{}/oauth2/{endpoint}", issuer())
}

/// The base64url of the left half of the SHA-256 of `value`: `c_hash` and
/// `s_hash` for an ID token signed with `PS256`.
fn half_hash(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(&digest(&SHA256, value.as_bytes()).as_ref()[..16])
}

/// The claims of a JSON Web Token, unchecked.
fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

/// The parameters of an answer at the redirect address, from its query or
/// its fragment.
fn answer_at(location: &str) -> BTreeMap<String, String> {
    assert!(location.starts_with(REDIRECT), "{location}");
    let (_, parameters) = location
        .split_once(['?', '#'])
        .expect("a query or a fragment");
    form_urlencoded::parse(parameters.as_bytes())
        .into_owned()
        .collect()
}

/// The parameters of an answer, read from the signed answer of JARM when
/// it is one.
fn read_answer(location: &str) -> BTreeMap<String, String> {
    let answer = answer_at(location);
    let Some(response) = answer.get("response") else {
        return answer;
    };
    let claims = claims_of(response);
    claims
        .as_object()
        .expect("an object")
        .iter()
        .filter_map(|(name, value)| value.as_str().map(|text| (name.clone(), text.to_owned())))
        .collect()
}

/// A tenant `acme` with an administrator who has a password, a signing
/// key and the application Bank with its resource server, served by a
/// server that trusts 127.0.0.1 to forward client certificates in
/// `Client-Cert`.
async fn world() -> World {
    let database = TestDatabase::start().await;
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(SystemClock);
    let tenant = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    )
    .create(
        CreateTenant {
            slug: "acme".to_owned(),
            display_name: "Acme".to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let tenant = TenantContext::assume(tenant.id());
    let root = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .create(
            &tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "root@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("a person");
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &tenant,
            root.id(),
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("role");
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
        &tenant,
        root.id(),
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
    let (_, secret) = AccessTokenService::new(
        units(),
        Arc::new(PgAccessTokenStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    )
    .issue(
        &tenant,
        root.id(),
        "FAPI 1.0 Advanced",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(
        &database,
        &[
            ("HODOR_SECRET_KEYS", ROOT_KEY),
            ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
            ("HODOR_FORWARDED_HEADER", "none"),
            ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
        ],
    )
    .await;
    let mut world = World {
        server,
        _database: database,
        administrator: secret.expose().to_owned(),
        bank: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Bank", "first_party": true })),
        )
        .await;
    world.bank = application["id"].as_str().expect("id").to_owned();
    world
        .admin(
            Method::POST,
            "/resource-servers",
            Some(json!({
                "application_id": world.bank, "audience": BANK, "name": "Accounts",
                "scopes": [{ "name": "accounts", "description": "Read the accounts" }],
            })),
        )
        .await;
    world
}

impl World {
    async fn admin_answer(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!(
            "{}/tenants/acme/api/v1/administration{path}",
            self.server.base
        );
        let mut request = Client::new()
            .request(method, url)
            .bearer_auth(&self.administrator);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// A request to the administration interface, which must succeed.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, answer) = self.admin_answer(method.clone(), path, body).await;
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    /// The settings of a client of Bank held to FAPI 1.0 Advanced that
    /// keeps every rule, with `private_key_jwt`.
    fn advanced_settings() -> Value {
        json!({
            "name": "Open banking",
            "type": "confidential",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code", "code id_token"],
            "redirect_uris": [REDIRECT],
            "allowed_scopes": ["openid", "accounts"],
            "authentication_method": "private_key_jwt",
            "require_pkce": false,
            "tls_client_certificate_bound_access_tokens": true,
            "id_token_signed_response_alg": "PS256",
            "authorization_signed_response_alg": "ES256",
            "security_profile": "fapi1_advanced",
        })
    }

    /// A client held to FAPI 1.0 Advanced, with a key the administrator
    /// registered and a certificate of a bank's authority.
    async fn advanced_client(&self) -> AdvancedClient {
        let created = self
            .admin(
                Method::POST,
                &format!("/applications/{}/clients", self.bank),
                Some(Self::advanced_settings()),
            )
            .await;
        let id = created["id"].as_str().expect("id").to_owned();
        let signer = DpopKey::generate();
        let mut jwk = signer.jwk().clone();
        jwk["kid"] = json!("bank-1");
        self.admin(
            Method::POST,
            &format!("/clients/{id}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
        let certificate = TestAuthority::root("Example Bank").issue(&Leaf::dns("bank.example.com"));
        AdvancedClient {
            id,
            signer,
            certificate,
        }
    }

    /// A form to an OAuth endpoint of `acme` from `client`, proved by an
    /// assertion for `aud`, with `certificate` in `Client-Cert` when one
    /// is given, as the web server in front forwards it.
    async fn oauth(
        &self,
        endpoint: &str,
        client: &AdvancedClient,
        aud: &str,
        pairs: &[(&str, &str)],
        certificate: Option<&[u8]>,
    ) -> (StatusCode, Value) {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(pairs);
        form.append_pair("client_id", &client.id);
        form.append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        );
        form.append_pair("client_assertion", &client.assertion("ES256", aud));
        let mut request = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(certificate) = certificate {
            request = request.header("client-cert", format!(":{}:", STANDARD.encode(certificate)));
        }
        let response = request.body(form.finish()).send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// The browser of the administrator, signed in.
    async fn signed_in(&self) -> Browser {
        let mut browser = Browser::not_following(&self.server);
        let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        browser
    }

    /// Where the authorization endpoint sends the browser for `pairs`
    /// beside the client's identifier.
    async fn authorize(
        &self,
        browser: &mut Browser,
        client: &AdvancedClient,
        pairs: &[(&str, &str)],
    ) -> String {
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &client.id)
            .extend_pairs(pairs)
            .finish();
        let (status, location, body) = browser
            .navigate(
                Method::GET,
                &format!("/tenants/acme/oauth2/authorize?{query}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FOUND, "{body}");
        location.expect("a redirect")
    }

    /// UserInfo with `token`, and `certificate` when one is given.
    async fn userinfo(&self, token: &str, certificate: Option<&[u8]>) -> StatusCode {
        let mut request = Client::new()
            .get(format!("{}/tenants/acme/oauth2/userinfo", self.server.base))
            .bearer_auth(token);
        if let Some(certificate) = certificate {
            request = request.header("client-cert", format!(":{}:", STANDARD.encode(certificate)));
        }
        request.send().await.expect("response").status()
    }
}

impl AdvancedClient {
    /// A fresh client assertion for `aud`, whose header names `alg`.
    fn assertion(&self, alg: &str, aud: &str) -> String {
        let now = now();
        self.signer.signed(
            &json!({ "alg": alg, "kid": "bank-1" }),
            &json!({
                "iss": self.id, "sub": self.id, "aud": aud,
                "iat": now, "exp": now + 60,
                "jti": DpopKey::generate().thumbprint(),
            }),
        )
    }

    /// What the client puts in its request object: `code id_token` for
    /// `openid` and the resource, with `nonce` and `state`, and `exp`,
    /// `nbf` and `aud` within the bounds.
    fn claims(&self) -> Value {
        let now = now();
        json!({
            "iss": self.id,
            "aud": issuer(),
            "exp": now + 300,
            "nbf": now - 5,
            "client_id": self.id,
            "response_type": "code id_token",
            "redirect_uri": REDIRECT,
            "scope": "openid accounts",
            "resource": BANK,
            "state": STATE,
            "nonce": NONCE,
        })
    }

    /// `claims` as a request object signed with the client's key, its
    /// header naming `alg`.
    fn object_as(&self, alg: &str, claims: &Value) -> String {
        self.signer
            .signed(&json!({ "alg": alg, "kid": "bank-1" }), claims)
    }

    fn object(&self, claims: &Value) -> String {
        self.object_as("ES256", claims)
    }
}

#[tokio::test]
async fn a_client_of_private_key_jwt_signs_in_with_code_id_token_and_its_tokens_are_bound_to_its_certificate()
 {
    let world = world().await;
    let client = world.advanced_client().await;
    let mut browser = world.signed_in().await;

    // Discovery does not ask for pushed requests: the tenant takes them by
    // value too.
    let discovery: Value = Client::new()
        .get(format!(
            "{}/tenants/acme/.well-known/openid-configuration",
            world.server.base
        ))
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    assert_eq!(discovery["require_pushed_authorization_requests"], false);

    // A request object by value, answered in the fragment with a code and
    // an ID token that names it and `state`.
    let object = client.object(&client.claims());
    let location = world
        .authorize(&mut browser, &client, &[("request", &object)])
        .await;
    assert!(location.starts_with(&format!("{REDIRECT}#")), "{location}");
    let answer = answer_at(&location);
    assert_eq!(answer["state"], STATE);
    let code = answer["code"].clone();
    let id_token = claims_of(&answer["id_token"]);
    assert_eq!(id_token["nonce"], NONCE);
    assert_eq!(id_token["c_hash"], half_hash(&code), "{id_token}");
    assert_eq!(id_token["s_hash"], half_hash(STATE), "{id_token}");
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(answer["id_token"].split('.').next().expect("a header"))
            .expect("base64url"),
    )
    .expect("JSON");
    assert_eq!(header["alg"], "PS256");

    // Without its certificate the code is not redeemed, whatever the way
    // the client proves who it is; the assertion may name the token
    // endpoint.
    let redeeming = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
    ];
    let token_endpoint = address("token");
    let (status, answer) = world
        .oauth("token", &client, &token_endpoint, &redeeming, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request", "{answer}");

    // With it, the access token is bound to it.
    let (status, tokens) = world
        .oauth(
            "token",
            &client,
            &token_endpoint,
            &redeeming,
            Some(&client.certificate),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"].as_str().expect("an access token");
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&client.certificate));
    assert_eq!(claims_of(access)["cnf"]["x5t#S256"], thumbprint);
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(
        world.userinfo(access, Some(&client.certificate)).await,
        StatusCode::OK
    );
    assert_eq!(world.userinfo(access, None).await, StatusCode::UNAUTHORIZED);
    let other = TestAuthority::root("Another Bank").issue(&Leaf::dns("bank.example.com"));
    assert_eq!(
        world.userinfo(access, Some(&other)).await,
        StatusCode::UNAUTHORIZED
    );

    // Its refresh token is rotated, as any confidential client's, and the
    // next access token is bound to the certificate too.
    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    let (status, refreshed) = world
        .oauth(
            "token",
            &client,
            &issuer(),
            &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
            Some(&client.certificate),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_ne!(refreshed["refresh_token"], tokens["refresh_token"]);
    assert_eq!(
        claims_of(refreshed["access_token"].as_str().expect("a token"))["cnf"]["x5t#S256"],
        thumbprint
    );
}

/// Decision 0103: a client of `tls_client_auth` with a subject value keeps
/// the key it signs its request objects with, and proves who it is with
/// its certificate alone: the key signs in, and an assertion signed with it
/// proves nothing.
#[tokio::test]
async fn a_client_of_tls_client_auth_signs_its_request_objects_with_a_key_it_keeps() {
    let world = world().await;
    let authority = TestAuthority::root("Example Bank");
    world
        .admin(
            Method::POST,
            "/client-certificate-authorities",
            Some(json!({ "name": "Example Bank", "certificate": authority.pem() })),
        )
        .await;
    let mut settings = World::advanced_settings();
    settings["authentication_method"] = json!("tls_client_auth");
    settings["tls_client_auth_san_dns"] = json!("bank.example.com");
    let created = world
        .admin(
            Method::POST,
            &format!("/applications/{}/clients", world.bank),
            Some(settings),
        )
        .await;
    let id = created["id"].as_str().expect("id").to_owned();
    let signer = DpopKey::generate();
    let mut jwk = signer.jwk().clone();
    jwk["kid"] = json!("bank-1");
    let kept = world
        .admin(
            Method::POST,
            &format!("/clients/{id}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
    assert_eq!(kept["keys"].as_array().expect("keys").len(), 1, "{kept}");
    let client = AdvancedClient {
        id,
        signer,
        certificate: authority.issue(&Leaf::dns("bank.example.com")),
    };
    let mut browser = world.signed_in().await;

    let object = client.object(&client.claims());
    let location = world
        .authorize(&mut browser, &client, &[("request", &object)])
        .await;
    assert!(location.starts_with(&format!("{REDIRECT}#")), "{location}");
    let answer = answer_at(&location);
    assert_eq!(answer["state"], STATE);
    let code = answer["code"].clone();
    let redeeming = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", client.id.as_str()),
    ];
    let token = |certificate: Option<Vec<u8>>, assertion: Option<String>| {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(redeeming);
        if let Some(assertion) = &assertion {
            form.append_pair(
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            );
            form.append_pair("client_assertion", assertion);
        }
        let mut request = Client::new()
            .post(format!("{}/tenants/acme/oauth2/token", world.server.base))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(certificate) = certificate {
            request = request.header("client-cert", format!(":{}:", STANDARD.encode(certificate)));
        }
        request.body(form.finish()).send()
    };

    // The key is not a way to prove who the client is: an assertion signed
    // with it, without the certificate, is refused.
    let response = token(None, Some(client.assertion("ES256", &issuer())))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let answer: Value = response.json().await.expect("JSON");
    assert_eq!(answer["error"], "invalid_client", "{answer}");

    // Its certificate is, and binds the access token.
    let response = token(Some(client.certificate.clone()), None)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Value = response.json().await.expect("JSON");
    let access = tokens["access_token"].as_str().expect("a token");
    assert_eq!(
        claims_of(access)["cnf"]["x5t#S256"],
        URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&client.certificate))
    );

    // UserInfo, the protected resource of the plan, answers the client's
    // interaction identifier, and its own when the client sends none
    // (FAPI 1.0, Part 1, section 6.2.1, clause 11).
    let interaction = |sent: Option<&'static str>| {
        let mut request = Client::new()
            .get(format!(
                "{}/tenants/acme/oauth2/userinfo",
                world.server.base
            ))
            .bearer_auth(access)
            .header(
                "client-cert",
                format!(":{}:", STANDARD.encode(&client.certificate)),
            );
        if let Some(sent) = sent {
            request = request.header("x-fapi-interaction-id", sent);
        }
        request.send()
    };
    let echoed = interaction(Some("c770aef3-6784-41f7-8e0e-ff5f97bddb3a"))
        .await
        .expect("response");
    assert_eq!(echoed.status(), StatusCode::OK);
    assert_eq!(
        echoed.headers()["x-fapi-interaction-id"],
        "c770aef3-6784-41f7-8e0e-ff5f97bddb3a"
    );
    assert!(echoed.headers().contains_key("date"));
    let own = interaction(None).await.expect("response");
    assert_eq!(
        own.headers()["x-fapi-interaction-id"],
        own.headers()["x-request-id"]
    );
}

#[tokio::test]
async fn a_client_pushes_a_request_for_code_and_is_answered_with_jarm() {
    let world = world().await;
    let client = world.advanced_client().await;
    let mut browser = world.signed_in().await;
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let mut claims = client.claims();
    claims["response_type"] = json!("code");
    claims["response_mode"] = json!("jwt");
    claims["code_challenge"] = json!(challenge);
    claims["code_challenge_method"] = json!("S256");
    let object = client.object(&claims);
    let (status, pushed) = world
        .oauth(
            "par",
            &client,
            &issuer(),
            &[("request", &object)],
            Some(&client.certificate),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    // It lives the tenant's life, not the profile's of FAPI 2.0.
    assert_eq!(pushed["expires_in"], 60);

    let reference = pushed["request_uri"].as_str().expect("a reference");
    let location = world
        .authorize(&mut browser, &client, &[("request_uri", reference)])
        .await;
    assert!(
        location.starts_with(&format!("{REDIRECT}?response=")),
        "{location}"
    );
    let answer = read_answer(&location);
    assert_eq!(answer["state"], STATE);
    assert_eq!(answer["aud"], client.id);
    assert_eq!(answer["iss"], issuer());
    let code = answer["code"].clone();

    let (status, tokens) = world
        .oauth(
            "token",
            &client,
            &issuer(),
            &[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
            Some(&client.certificate),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(
        claims_of(tokens["access_token"].as_str().expect("a token"))["cnf"]["x5t#S256"],
        URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&client.certificate))
    );
}

/// A request object refused by value, of a client answered in JARM that
/// names `code` and no mode outside it, as the plan's variant by value
/// with JARM sends it: the error goes back in `query.jwt`, never in plain
/// `query`, whatever the object lacks (Decision 0103).
#[tokio::test]
async fn a_refused_request_object_of_a_client_answered_in_jarm_is_answered_in_jarm() {
    let world = world().await;
    let client = world.advanced_client().await;
    let mut browser = world.signed_in().await;
    let mut claims = client.claims();
    claims["response_type"] = json!("code");
    claims["response_mode"] = json!("jwt");
    let mut without_exp = claims.clone();
    without_exp
        .as_object_mut()
        .expect("an object")
        .remove("exp");
    let objects = [
        ("no exp", client.object(&without_exp)),
        ("RS256", client.object_as("RS256", &claims)),
    ];
    for (case, object) in &objects {
        let location = world
            .authorize(
                &mut browser,
                &client,
                &[
                    ("request", object),
                    ("response_type", "code"),
                    ("redirect_uri", REDIRECT),
                    ("scope", "openid accounts"),
                ],
            )
            .await;
        assert!(
            location.starts_with(&format!("{REDIRECT}?response=")),
            "{case}: {location}"
        );
        let answer = read_answer(&location);
        assert_eq!(
            answer["error"], "invalid_request_object",
            "{case}: {answer:?}"
        );
        assert_eq!(answer["iss"], issuer(), "{case}: {answer:?}");
    }

    // A mode named outside is kept.
    let location = world
        .authorize(
            &mut browser,
            &client,
            &[
                ("request", &objects[0].1),
                ("response_type", "code"),
                ("response_mode", "fragment.jwt"),
                ("redirect_uri", REDIRECT),
            ],
        )
        .await;
    assert!(
        location.starts_with(&format!("{REDIRECT}#response=")),
        "{location}"
    );
}

/// A request refused at the authorization endpoint: what it breaks, its
/// parameters beside the client's identifier, and the `error` and a part
/// of the description it is refused with.
type Refusal<'a> = (&'a str, Vec<(String, String)>, &'a str, &'a str);

#[tokio::test]
async fn each_rule_of_fapi_1_0_advanced_refuses_what_breaks_it() {
    let world = world().await;
    let client = world.advanced_client().await;
    let mut browser = world.signed_in().await;
    let now = now();

    // At the authorization endpoint, each refusal goes to the redirect
    // address, in the mode the answer would have had.
    let mut cases: Vec<Refusal<'_>> = Vec::new();
    let plain: Vec<(String, String)> = client
        .claims()
        .as_object()
        .expect("an object")
        .iter()
        .filter(|(name, _)| !["iss", "aud", "exp", "nbf", "client_id"].contains(&name.as_str()))
        .map(|(name, value)| (name.clone(), value.as_str().expect("text").to_owned()))
        .collect();
    cases.push((
        "no request object",
        plain,
        "invalid_request",
        "signed request object",
    ));
    let by_value = |object: String| vec![("request".to_owned(), object)];
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({"alg": "none"}).to_string()),
        URL_SAFE_NO_PAD.encode(client.claims().to_string())
    );
    cases.push((
        "an unsigned request object",
        by_value(unsigned),
        "invalid_request_object",
        "signed request object",
    ));
    cases.push((
        "a request object that names RS256",
        by_value(client.object_as("RS256", &client.claims())),
        "invalid_request_object",
        "security profile refuses",
    ));
    for missing in ["exp", "nbf", "aud"] {
        let mut claims = client.claims();
        claims.as_object_mut().expect("an object").remove(missing);
        cases.push((
            missing,
            by_value(client.object(&claims)),
            "invalid_request_object",
            missing,
        ));
    }
    let mut long = client.claims();
    long["exp"] = json!(now + 70 * 60 - 5);
    cases.push((
        "exp 70 minutes after nbf",
        by_value(client.object(&long)),
        "invalid_request_object",
        "after its nbf",
    ));
    let mut old = client.claims();
    old["nbf"] = json!(now - 60 * 60 - 30);
    old["exp"] = json!(now - 30);
    cases.push((
        "nbf more than 60 minutes past",
        by_value(client.object(&old)),
        "invalid_request_object",
        "in the past",
    ));
    let mut code_alone = client.claims();
    code_alone["response_type"] = json!("code");
    cases.push((
        "code without JARM",
        by_value(client.object(&code_alone)),
        "invalid_request",
        "mode of JARM",
    ));
    let mut no_nonce = code_alone.clone();
    no_nonce["response_mode"] = json!("jwt");
    no_nonce.as_object_mut().expect("an object").remove("nonce");
    cases.push((
        "openid without nonce",
        by_value(client.object(&no_nonce)),
        "invalid_request",
        "nonce",
    ));
    let mut no_state = code_alone.clone();
    no_state["response_mode"] = json!("jwt");
    no_state["scope"] = json!("accounts");
    no_state.as_object_mut().expect("an object").remove("state");
    cases.push((
        "no openid and no state",
        by_value(client.object(&no_state)),
        "invalid_request",
        "state",
    ));
    for (case, pairs, error, reason) in &cases {
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let location = world.authorize(&mut browser, &client, &pairs).await;
        let answer = read_answer(&location);
        assert_eq!(
            answer.get("error").map(String::as_str),
            Some(*error),
            "{case}: {answer:?}"
        );
        assert!(
            answer
                .get("error_description")
                .is_some_and(|description| description.contains(reason)),
            "{case}: {answer:?}"
        );
    }

    // At the pushed request endpoint, as JSON.
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let pushed_plain: Vec<(&str, &str)> = vec![
        ("response_type", "code id_token"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid accounts"),
        ("state", STATE),
        ("nonce", NONCE),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let (status, answer) = world
        .oauth("par", &client, &issuer(), &pushed_plain, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request", "{answer}");
    let without_challenge = client.object(&client.claims());
    let (status, answer) = world
        .oauth(
            "par",
            &client,
            &issuer(),
            &[("request", &without_challenge)],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request", "{answer}");
    assert!(
        answer["error_description"]
            .as_str()
            .is_some_and(|text| text.contains("code challenge")),
        "{answer}"
    );

    // A client assertion that names RS256 is refused.
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "client_credentials");
    form.append_pair("client_id", &client.id);
    form.append_pair(
        "client_assertion_type",
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    form.append_pair("client_assertion", &client.assertion("RS256", &issuer()));
    let response = Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", world.server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form.finish())
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A client that would break a rule of the profile is not saved.
    let path = format!("/applications/{}/clients", world.bank);
    for (field, value, rule) in [
        (
            "authentication_method",
            json!("client_secret_basic"),
            "`private_key_jwt`",
        ),
        (
            "tls_client_certificate_bound_access_tokens",
            json!(false),
            "binds its tokens to its certificate",
        ),
        (
            "id_token_signed_response_alg",
            json!("RS256"),
            "`PS256` or `ES256`",
        ),
        (
            "response_types",
            json!(["code", "id_token"]),
            "`code id_token` or `code` only",
        ),
    ] {
        let mut body = World::advanced_settings();
        body[field] = value;
        let (status, answer) = world.admin_answer(Method::POST, &path, Some(body)).await;
        assert_eq!(
            status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{field}: {answer}"
        );
        assert_eq!(answer["code"], "oauth.client_security_profile_unkept");
        assert!(
            answer["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(rule)),
            "{field}: {answer}"
        );
    }
}
