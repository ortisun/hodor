//! FAPI 2.0 Message Signing against the real server binary and a real
//! database: a client held to it pushes each request as a signed request
//! object, and every rule refuses a pushed request that breaks it; a good
//! one is brought by its reference and answered with JARM, checked here
//! with a library of its own against the tenant's published key set, and
//! its code is redeemed with the client's assertion and a DPoP proof.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "FAPI 2.0 Message
//! Signing", and Decision 0098.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_oauth::api::s256_challenge;
use hodor_tenant::api::{CreateTenant, TenantService};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{Browser, DpopKey, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PUBLIC_URL: &str = "http://localhost:8080";
const REDIRECT: &str = "https://bank.example.com/callback";
const KID: &str = "bank-1";

/// The claims of a request object.
type Claims = Map<String, Value>;

/// A change to the claims of a request object that breaks a rule.
type Breaking = Box<dyn Fn(&mut Claims)>;

fn issuer() -> String {
    format!("{PUBLIC_URL}/tenants/acme")
}

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("a time")
}

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
}

/// A tenant `acme` with an administrator who has a password and a signing
/// key.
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
        "Message Signing",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let world = World {
        server,
        _database: database,
        administrator: secret.expose().to_owned(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    world
}

/// A client held to FAPI 2.0 Message Signing, which proves who it is and
/// signs its requests with `signer`, the key the administrator registered.
struct SigningClient {
    id: String,
    signer: DpopKey,
}

impl SigningClient {
    /// The form fields of a fresh assertion of the client for the issuer.
    fn proving(&self) -> Vec<(&'static str, String)> {
        let now = now();
        let assertion = self.signer.signed(
            &json!({ "alg": "ES256", "kid": KID }),
            &json!({
                "iss": self.id, "sub": self.id, "aud": issuer(),
                "iat": now, "exp": now + 60,
                "jti": DpopKey::generate().thumbprint(),
            }),
        );
        vec![
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", assertion),
        ]
    }

    /// The claims of a good request object of the client, with `nonce`
    /// and in `response_mode`.
    fn claims(&self, response_mode: &str) -> Map<String, Value> {
        let now = now();
        let challenge = s256_challenge(VERIFIER, &Sha256Digest);
        let claims = json!({
            "iss": self.id,
            "aud": issuer(),
            "exp": now + 300,
            "nbf": now,
            "iat": now,
            "jti": DpopKey::generate().thumbprint(),
            "client_id": self.id,
            "response_type": "code",
            "response_mode": response_mode,
            "redirect_uri": REDIRECT,
            "scope": "openid",
            "state": "signed state",
            "nonce": "n-0S6_WzA2Mj",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        });
        claims.as_object().expect("an object").clone()
    }

    /// `claims` signed with the client's key.
    fn signed(&self, claims: &Map<String, Value>) -> String {
        self.signer.signed(
            &json!({ "alg": "ES256", "kid": KID }),
            &Value::Object(claims.clone()),
        )
    }
}

impl World {
    /// A request to the administration interface, which must succeed.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let url = format!(
            "{}/tenants/acme/api/v1/administration{path}",
            self.server.base
        );
        let mut request = Client::new()
            .request(method.clone(), url)
            .bearer_auth(&self.administrator);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let answer = response.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    /// A client held to `profile`, bound by DPoP, whose signed answers are
    /// signed with `PS256`, with a key of its own.
    async fn client(&self, profile: &str) -> SigningClient {
        let application = self
            .admin(
                Method::POST,
                "/applications",
                Some(json!({ "name": "Bank", "first_party": true })),
            )
            .await;
        let application = application["id"].as_str().expect("id");
        let created = self
            .admin(
                Method::POST,
                &format!("/applications/{application}/clients"),
                Some(json!({
                    "name": "Open banking",
                    "type": "confidential",
                    "grant_types": ["authorization_code"],
                    "redirect_uris": [REDIRECT],
                    "allowed_scopes": ["openid"],
                    "authentication_method": "private_key_jwt",
                    "require_pushed_authorization_requests": true,
                    "dpop_bound_access_tokens": true,
                    "authorization_signed_response_alg": "PS256",
                    "security_profile": profile,
                })),
            )
            .await;
        assert_eq!(created["security_profile"], profile);
        let id = created["id"].as_str().expect("id").to_owned();
        let signer = DpopKey::generate();
        let mut jwk = signer.jwk().clone();
        jwk["kid"] = json!(KID);
        self.admin(
            Method::POST,
            &format!("/clients/{id}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
        SigningClient { id, signer }
    }

    /// A form of `client` to an OAuth endpoint of `acme`, proved with its
    /// assertion, with a fresh proof of `holder` when one is given.
    async fn oauth(
        &self,
        endpoint: &str,
        client: &SigningClient,
        pairs: &[(&str, &str)],
        holder: Option<&DpopKey>,
    ) -> (StatusCode, Value) {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("client_id", &client.id);
        form.extend_pairs(pairs);
        for (name, value) in client.proving() {
            form.append_pair(name, &value);
        }
        let mut request = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(holder) = holder {
            request = request.header(
                "dpop",
                holder.proof("POST", &format!("{}/oauth2/{endpoint}", issuer()), None),
            );
        }
        let response = request.body(form.finish()).send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn every_rule_of_message_signing_refuses_a_pushed_request_that_breaks_it() {
    let world = world().await;
    let client = world.client("fapi2_message_signing").await;
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let refused = |(status, answer): (StatusCode, Value), error: &str, rule: &str| {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule}: {answer}");
        assert_eq!(answer["error"], error, "{rule}: {answer}");
    };

    // The parameters alone, without a request object.
    refused(
        world
            .oauth(
                "par",
                &client,
                &[
                    ("response_type", "code"),
                    ("redirect_uri", REDIRECT),
                    ("scope", "openid"),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", "S256"),
                ],
                None,
            )
            .await,
        "invalid_request",
        "no request object",
    );

    // An unsigned object.
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none" }).to_string()),
        URL_SAFE_NO_PAD.encode(Value::Object(client.claims("query")).to_string()),
    );
    refused(
        world
            .oauth("par", &client, &[("request", &unsigned)], None)
            .await,
        "invalid_request_object",
        "unsigned",
    );

    // Each claim that breaks a rule, the object otherwise good.
    let now = now();
    let hour = 3600;
    let breaking: Vec<(&str, Breaking)> = vec![
        (
            "without aud",
            Box::new(|claims| {
                claims.remove("aud");
            }),
        ),
        (
            "aud another server",
            Box::new(|claims| {
                claims.insert("aud".to_owned(), json!("https://other.example.com"));
            }),
        ),
        (
            "without exp",
            Box::new(|claims| {
                claims.remove("exp");
            }),
        ),
        (
            "without nbf",
            Box::new(|claims| {
                claims.remove("nbf");
            }),
        ),
        (
            "exp seventy minutes after nbf",
            Box::new(move |claims| {
                claims.insert("nbf".to_owned(), json!(now));
                claims.insert("exp".to_owned(), json!(now + 70 * 60));
            }),
        ),
        (
            "exp one second beyond the hour",
            Box::new(move |claims| {
                claims.insert("nbf".to_owned(), json!(now));
                claims.insert("exp".to_owned(), json!(now + hour + 1));
            }),
        ),
        (
            "nbf more than an hour past",
            Box::new(move |claims| {
                claims.insert("nbf".to_owned(), json!(now - hour - 10));
                claims.insert("exp".to_owned(), json!(now - 10));
            }),
        ),
    ];
    for (rule, change) in breaking {
        let mut claims = client.claims("query");
        change(&mut claims);
        refused(
            world
                .oauth(
                    "par",
                    &client,
                    &[("request", &client.signed(&claims))],
                    None,
                )
                .await,
            "invalid_request_object",
            rule,
        );
    }

    // Within the bounds, and with a list holding the issuer, it is taken.
    let mut listed = client.claims("query");
    listed.insert(
        "aud".to_owned(),
        json!([issuer(), "https://other.example.com"]),
    );
    listed.insert("nbf".to_owned(), json!(now));
    listed.insert("exp".to_owned(), json!(now + hour));
    let (status, answer) = world
        .oauth(
            "par",
            &client,
            &[("request", &client.signed(&listed))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");

    // A client of the Security Profile alone still pushes the parameters.
    let security = world.client("fapi2_security").await;
    let (status, answer) = world
        .oauth(
            "par",
            &security,
            &[
                ("response_type", "code"),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
}

#[tokio::test]
async fn a_signed_pushed_request_is_answered_with_jarm_and_its_code_redeemed() {
    let world = world().await;
    let client = world.client("fapi2_message_signing").await;
    let holder = DpopKey::generate();
    let mut browser = Browser::not_following(&world.server);
    let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{answer}");

    // Pushed as a signed object asking for JARM, with a proof of the key
    // its code will be bound to.
    let object = client.signed(&client.claims("jwt"));
    let (status, pushed) = world
        .oauth("par", &client, &[("request", &object)], Some(&holder))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    let reference = pushed["request_uri"].as_str().expect("a reference");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client.id)
        .append_pair("request_uri", reference)
        .finish();
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/acme/oauth2/authorize?{query}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("a redirect");
    assert!(location.starts_with(REDIRECT), "{location}");
    let (_, query) = location.split_once('?').expect("a query");
    let parameters: BTreeMap<String, String> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    assert_eq!(
        parameters.keys().map(String::as_str).collect::<Vec<_>>(),
        ["response"],
        "the signed answer alone"
    );

    // The answer checks against the published key set, signed with the
    // client's `PS256`, for the client, by the issuer.
    let token = &parameters["response"];
    let header = decode_header(token).expect("a header");
    assert_eq!(header.alg, Algorithm::PS256);
    let key_set: JwkSet = reqwest::get(format!("{}/tenants/acme/oauth2/jwks", world.server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    let jwk = key_set
        .find(&header.kid.expect("kid"))
        .expect("the signing key is published");
    let mut validation = Validation::new(Algorithm::PS256);
    validation.set_audience(std::slice::from_ref(&client.id));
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
    assert_eq!(claims["state"], "signed state");
    let code = claims["code"].as_str().expect("a code");

    // Redeemed with the client's assertion and a proof of the same key.
    let (status, tokens) = world
        .oauth(
            "token",
            &client,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
            Some(&holder),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    assert!(tokens["id_token"].is_string(), "{tokens}");

    // Asked for in `Accept`, the introspection answer is signed with the
    // client's introspection algorithm, `ES256` unless chosen, one of the
    // profile's (Decision 0094).
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("client_id", &client.id);
    form.append_pair("token", tokens["access_token"].as_str().expect("a token"));
    for (name, value) in client.proving() {
        form.append_pair(name, &value);
    }
    let answer = Client::new()
        .post(format!(
            "{}/tenants/acme/oauth2/introspect",
            world.server.base
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/token-introspection+jwt")
        .body(form.finish())
        .send()
        .await
        .expect("response");
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(
        answer.headers()["content-type"],
        "application/token-introspection+jwt"
    );
    let signed = answer.text().await.expect("the signed answer");
    let header = decode_header(&signed).expect("a header");
    assert_eq!(header.alg, Algorithm::ES256);
    let key_set: JwkSet = reqwest::get(format!("{}/tenants/acme/oauth2/jwks", world.server.base))
        .await
        .expect("key set")
        .json()
        .await
        .expect("JSON");
    let jwk = key_set
        .find(&header.kid.expect("kid"))
        .expect("the signing key is published");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_audience(std::slice::from_ref(&client.id));
    validation.set_issuer(&[issuer()]);
    validation.set_required_spec_claims(&["iss", "aud"]);
    validation.validate_exp = false;
    let introspected = decode::<Value>(
        &signed,
        &DecodingKey::from_jwk(jwk).expect("key"),
        &validation,
    )
    .expect("the signed introspection answer checks")
    .claims;
    assert_eq!(introspected["token_introspection"]["active"], true);
}
