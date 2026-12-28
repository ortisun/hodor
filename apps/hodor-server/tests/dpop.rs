//! DPoP (RFC 9449) against the real server binary and a real database:
//! proofs that bind the tokens of every grant to a key, refused when they
//! are replayed or do not fit their request; a public client's refresh
//! tokens bound to the key; codes bound by `dpop_jkt` or by a proof at the
//! pushed request endpoint; UserInfo taking a key-bound token only as
//! `DPoP` with a proof of its key, and so do the SCIM server and the
//! Authorization API; a client that requires proofs; discovery; nonces in
//! a tenant that asks for them; and a client held to the FAPI 2.0 Security
//! Profile, whose refresh token, bound to its key, is the same after a
//! refresh.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "DPoP" and
//! "Security profiles", Decision 0086, Decision 0090 and Decision 0092.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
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
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

mod support;
use support::{Browser, DpopKey, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const SHOP: &str = "https://api.shop.example";
const AUTHORIZATION: &str = "urn:hodor:authorization";
const SCIM: &str = "urn:hodor:scim";
/// The public address the server builds its addresses from, by default.
const PUBLIC_URL: &str = "http://localhost:8080";
const REDIRECT: &str = "https://shop.example.com/callback";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// The application Shop, whose resource server is `SHOP`.
    shop: String,
}

/// A tenant `acme` with an administrator who has a password, a signing
/// key, the application Shop and its resource server, and the Authorization
/// API and SCIM opened, served by a server with these settings besides the
/// root key.
async fn world(settings: &[(&str, &str)]) -> World {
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
        "DPoP",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let mut all = vec![("HODOR_SECRET_KEYS", ROOT_KEY)];
    all.extend_from_slice(settings);
    let server = start_server_with(&database, &all).await;
    let mut world = World {
        server,
        _database: database,
        administrator: secret.expose().to_owned(),
        shop: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    world.shop = world.application_with("Shop", SHOP, &["read"]).await;
    world
        .application_with("Authorization API", AUTHORIZATION, &["authz:evaluate"])
        .await;
    world.application_with("Directory", SCIM, &["scim"]).await;
    world
}

/// What a request to an OAuth endpoint carries besides its form.
#[derive(Default)]
struct Sent<'a> {
    /// The proofs of its `DPoP` headers, usually one.
    proofs: Vec<String>,
    /// The client's secret, sent as `Basic`; without one, its identifier
    /// goes in the form.
    secret: Option<&'a str>,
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

    /// An application with a resource server of `audience` defining
    /// `scopes`. Answers the application's identifier.
    async fn application_with(&self, name: &str, audience: &str, scopes: &[&str]) -> String {
        let application = self
            .admin(
                Method::POST,
                "/applications",
                Some(json!({ "name": name, "first_party": true })),
            )
            .await;
        let id = application["id"].as_str().expect("id").to_owned();
        let scopes: Vec<Value> = scopes
            .iter()
            .map(|scope| json!({ "name": scope, "description": "A scope" }))
            .collect();
        self.admin(
            Method::POST,
            "/resource-servers",
            Some(json!({
                "application_id": id, "audience": audience, "name": name, "scopes": scopes
            })),
        )
        .await;
        id
    }

    /// A client of Shop with these settings. Answers its identifier and
    /// its secret, when it has one.
    async fn client(&self, settings: Value) -> (String, Option<String>) {
        let created = self
            .admin(
                Method::POST,
                &format!("/applications/{}/clients", self.shop),
                Some(settings),
            )
            .await;
        (
            created["id"].as_str().expect("id").to_owned(),
            created["client_secret"].as_str().map(str::to_owned),
        )
    }

    /// The address of an OAuth endpoint of `acme`, as a proof names it:
    /// built from the public address, never from the one connected to.
    fn address(&self, endpoint: &str) -> String {
        format!("{PUBLIC_URL}/tenants/acme/oauth2/{endpoint}")
    }

    /// A form to an OAuth endpoint from `client`, with what `sent` says.
    async fn oauth(
        &self,
        endpoint: &str,
        client: &str,
        pairs: &[(&str, &str)],
        sent: Sent<'_>,
    ) -> (StatusCode, Value) {
        let (status, answer, _) = self.oauth_with_nonce(endpoint, client, pairs, sent).await;
        (status, answer)
    }

    /// The same, with the nonce of the answer's `DPoP-Nonce` header.
    async fn oauth_with_nonce(
        &self,
        endpoint: &str,
        client: &str,
        pairs: &[(&str, &str)],
        sent: Sent<'_>,
    ) -> (StatusCode, Value, Option<String>) {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(pairs);
        let mut request = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded");
        match sent.secret {
            Some(secret) => {
                request = request.header(
                    "authorization",
                    format!("Basic {}", STANDARD.encode(format!("{client}:{secret}"))),
                );
            }
            None => {
                form.append_pair("client_id", client);
            }
        }
        for proof in sent.proofs {
            request = request.header("dpop", proof);
        }
        let response = request.body(form.finish()).send().await.expect("response");
        let status = response.status();
        let nonce = nonce_of(response.headers());
        (status, response.json().await.unwrap_or(Value::Null), nonce)
    }

    /// A token request with one fresh proof of `key`, or none.
    async fn token(
        &self,
        client: &str,
        secret: Option<&str>,
        pairs: &[(&str, &str)],
        key: Option<&DpopKey>,
    ) -> (StatusCode, Value) {
        let proofs = key
            .map(|key| vec![key.proof("POST", &self.address("token"), None)])
            .unwrap_or_default();
        self.oauth("token", client, pairs, Sent { proofs, secret })
            .await
    }

    /// A request to a resource server of `acme` with `authorization` as
    /// the header and these proofs. Answers the status and the challenge.
    async fn resource(
        &self,
        path: &str,
        authorization: &str,
        proofs: &[String],
    ) -> (StatusCode, String) {
        let (status, challenge, _) = self
            .resource_with_nonce(Method::GET, path, authorization, proofs)
            .await;
        (status, challenge)
    }

    /// The same with `method`, a JSON body for a `POST`, and the nonce of
    /// the answer's `DPoP-Nonce` header.
    async fn resource_with_nonce(
        &self,
        method: Method,
        path: &str,
        authorization: &str,
        proofs: &[String],
    ) -> (StatusCode, String, Option<String>) {
        let mut request = Client::new()
            .request(
                method.clone(),
                format!("{}/tenants/acme{path}", self.server.base),
            )
            .header("authorization", authorization);
        if method == Method::POST {
            request = request.json(&json!({}));
        }
        for proof in proofs {
            request = request.header("dpop", proof);
        }
        let response = request.send().await.expect("response");
        let challenge = response
            .headers()
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        (response.status(), challenge, nonce_of(response.headers()))
    }

    /// UserInfo with `token` as `DPoP` and a fresh proof of `key` for it.
    async fn userinfo_with(&self, token: &str, key: &DpopKey) -> (StatusCode, String) {
        let proof = key.proof("GET", &self.address("userinfo"), Some(token));
        self.resource("/oauth2/userinfo", &format!("DPoP {token}"), &[proof])
            .await
    }

    async fn discovery(&self) -> Value {
        Client::new()
            .get(format!(
                "{}/tenants/acme/.well-known/openid-configuration",
                self.server.base
            ))
            .send()
            .await
            .expect("response")
            .json()
            .await
            .expect("JSON")
    }

    /// The code the administrator's browser gets for `client` with these
    /// parameters besides the usual ones.
    async fn code(&self, browser: &mut Browser, client: &str, more: &[(&str, &str)]) -> String {
        let challenge = s256_challenge(VERIFIER, &Sha256Digest);
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("scope", "openid read"),
                ("resource", SHOP),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .extend_pairs(more)
            .finish();
        self.authorized(browser, &query).await
    }

    /// The code the browser is sent back with for this authorization
    /// request.
    async fn authorized(&self, browser: &mut Browser, query: &str) -> String {
        let (status, location, body) = browser
            .navigate(
                Method::GET,
                &format!("/tenants/acme/oauth2/authorize?{query}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FOUND, "{body}");
        let location = location.expect("a redirect");
        let (_, query) = location.split_once('?').expect("a query");
        let answer: BTreeMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        answer.get("code").expect("a code").clone()
    }

    /// A public client of the code and refresh grants, and the
    /// administrator's browser, signed in.
    async fn public_client(&self) -> (String, Browser) {
        let (public, _) = self
            .client(json!({
                "name": "Shop app",
                "type": "public",
                "grant_types": ["authorization_code", "refresh_token"],
                "redirect_uris": [REDIRECT],
                "allowed_scopes": ["openid", "read"],
            }))
            .await;
        let mut browser = Browser::not_following(&self.server);
        let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        (public, browser)
    }
}

/// The nonce of a `DPoP-Nonce` header.
fn nonce_of(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get("dpop-nonce")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// The claims of a JSON Web Token, unchecked.
fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

fn redeeming(code: &str) -> [(&str, &str); 4] {
    [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ]
}

/// A token request refused with `error`, answered `400`.
fn refused_with((status, answer): &(StatusCode, Value), error: &str) {
    assert_eq!(*status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], error, "{answer}");
}

/// A resource server's refusal with the DPoP challenge and `error`.
fn challenged((status, challenge): &(StatusCode, String), error: &str) {
    assert_eq!(*status, StatusCode::UNAUTHORIZED, "{challenge}");
    assert!(
        challenge.starts_with("DPoP ")
            && challenge.contains(&format!("error=\"{error}\""))
            && challenge.contains("algs=\"ES256 PS256 RS256\""),
        "{challenge}"
    );
}

#[tokio::test]
async fn a_proof_binds_a_public_client_s_tokens_and_userinfo_checks_the_key() {
    let world = world(&[]).await;
    let (public, mut browser) = world.public_client().await;
    let mine = DpopKey::generate();
    let thief = DpopKey::generate();

    let code = world.code(&mut browser, &public, &[]).await;
    let (status, tokens) = world
        .token(&public, None, &redeeming(&code), Some(&mine))
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let access = tokens["access_token"].as_str().expect("a token").to_owned();
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();
    assert_eq!(
        claims_of(&access)["cnf"],
        json!({ "jkt": mine.thumbprint() })
    );

    // UserInfo: as DPoP with a fresh proof of the key, and nothing else.
    let (status, challenge) = world.userinfo_with(&access, &mine).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let replayed = mine.proof("GET", &world.address("userinfo"), Some(&access));
    let authorization = format!("DPoP {access}");
    let (status, _) = world
        .resource(
            "/oauth2/userinfo",
            &authorization,
            std::slice::from_ref(&replayed),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    challenged(
        &world
            .resource("/oauth2/userinfo", &authorization, &[replayed])
            .await,
        "invalid_dpop_proof",
    );
    challenged(&world.userinfo_with(&access, &thief).await, "invalid_token");
    challenged(
        &world
            .resource("/oauth2/userinfo", &authorization, &[])
            .await,
        "invalid_dpop_proof",
    );
    // A proof for another token, or another address.
    let other_token = mine.proof("GET", &world.address("userinfo"), Some("another.token"));
    challenged(
        &world
            .resource("/oauth2/userinfo", &authorization, &[other_token])
            .await,
        "invalid_dpop_proof",
    );
    let other_address = mine.proof("GET", &world.address("token"), Some(&access));
    challenged(
        &world
            .resource("/oauth2/userinfo", &authorization, &[other_address])
            .await,
        "invalid_dpop_proof",
    );
    // As a bearer token, it is refused even with a proof of its key.
    let proof = mine.proof("GET", &world.address("userinfo"), Some(&access));
    let (status, challenge) = world
        .resource("/oauth2/userinfo", &format!("Bearer {access}"), &[proof])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{challenge}");
    assert!(challenge.contains("invalid_token"), "{challenge}");

    // The refresh token is the key's too: without a proof or with another
    // key it is refused, and the family still works with the key.
    let refreshing = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
    ];
    refused_with(
        &world.token(&public, None, &refreshing, None).await,
        "invalid_grant",
    );
    refused_with(
        &world.token(&public, None, &refreshing, Some(&thief)).await,
        "invalid_grant",
    );
    let (status, renewed) = world.token(&public, None, &refreshing, Some(&mine)).await;
    assert_eq!(status, StatusCode::OK, "{renewed}");
    assert_eq!(renewed["token_type"], "DPoP");
    let renewed_access = renewed["access_token"].as_str().expect("a token");
    assert_eq!(
        claims_of(renewed_access)["cnf"],
        json!({ "jkt": mine.thumbprint() })
    );

    // A token bound to nothing is refused as DPoP: a proof never stands
    // for a binding the token does not have.
    let code = world.code(&mut browser, &public, &[]).await;
    let (status, unbound) = world.token(&public, None, &redeeming(&code), None).await;
    assert_eq!(status, StatusCode::OK, "{unbound}");
    assert_eq!(unbound["token_type"], "Bearer");
    let unbound = unbound["access_token"].as_str().expect("a token");
    assert!(claims_of(unbound).get("cnf").is_none());
    challenged(&world.userinfo_with(unbound, &mine).await, "invalid_token");
    let (status, _) = world
        .resource("/oauth2/userinfo", &format!("Bearer {unbound}"), &[])
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_proof_is_refused_when_it_does_not_fit_its_request_or_comes_again() {
    let world = world(&[]).await;
    let (id, secret) = world
        .client(json!({
            "name": "Shop back end",
            "type": "confidential",
            "grant_types": ["client_credentials"],
            "allowed_scopes": ["scim", "read"],
        }))
        .await;
    let secret = secret.expect("a secret");
    let key = DpopKey::generate();
    let asked = [("grant_type", "client_credentials"), ("scope", "scim")];
    let with = |proofs: Vec<String>| Sent {
        proofs,
        secret: Some(&secret),
    };
    let address = world.address("token");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let header = json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk() });
    let claims = |htm: &str, htu: &str, iat: u64| json!({ "htm": htm, "htu": htu, "iat": iat, "jti": format!("{htm}{htu}{iat}") });
    let mut private = key.jwk().clone();
    private["d"] = json!(URL_SAFE_NO_PAD.encode([7_u8; 32]));
    for proof in [
        key.proof("GET", &address, None),
        key.proof("POST", &world.address("par"), None),
        key.proof(
            "POST",
            "https://elsewhere.example/tenants/acme/oauth2/token",
            None,
        ),
        key.signed(&header, &claims("POST", &address, now - 120)),
        key.signed(&header, &claims("POST", &address, now + 120)),
        key.signed(
            &json!({ "typ": "JWT", "alg": "ES256", "jwk": key.jwk() }),
            &claims("POST", &address, now),
        ),
        key.signed(
            &json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": private }),
            &claims("POST", &address, now),
        ),
        format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"typ":"dpop+jwt","alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(claims("POST", &address, now).to_string()),
        ),
        "not a proof".to_owned(),
    ] {
        refused_with(
            &world.oauth("token", &id, &asked, with(vec![proof])).await,
            "invalid_dpop_proof",
        );
    }
    // Two proofs in one request.
    refused_with(
        &world
            .oauth(
                "token",
                &id,
                &asked,
                with(vec![
                    key.proof("POST", &address, None),
                    key.proof("POST", &address, None),
                ]),
            )
            .await,
        "invalid_dpop_proof",
    );

    // A good proof binds client credentials, once.
    let proof = key.proof("POST", &address, None);
    let (status, tokens) = world
        .oauth("token", &id, &asked, with(vec![proof.clone()]))
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let access = tokens["access_token"].as_str().expect("a token").to_owned();
    assert_eq!(
        claims_of(&access)["cnf"],
        json!({ "jkt": key.thumbprint() })
    );
    refused_with(
        &world.oauth("token", &id, &asked, with(vec![proof])).await,
        "invalid_dpop_proof",
    );

    // The SCIM server takes it as DPoP with a fresh proof of its key made
    // for the address the request reached, and never as a bearer token.
    let users = format!("{PUBLIC_URL}/tenants/acme/scim/v2/Users");
    let as_dpop = format!("DPoP {access}");
    let scim_proof = key.proof("GET", &users, Some(&access));
    let (status, challenge) = world
        .resource(
            "/scim/v2/Users",
            &as_dpop,
            std::slice::from_ref(&scim_proof),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    challenged(
        &world
            .resource("/scim/v2/Users", &as_dpop, &[scim_proof])
            .await,
        "invalid_dpop_proof",
    );
    let groups = key.proof(
        "GET",
        &format!("{PUBLIC_URL}/tenants/acme/scim/v2/Groups"),
        Some(&access),
    );
    challenged(
        &world.resource("/scim/v2/Users", &as_dpop, &[groups]).await,
        "invalid_dpop_proof",
    );
    challenged(
        &world.resource("/scim/v2/Users", &as_dpop, &[]).await,
        "invalid_dpop_proof",
    );
    let thief = DpopKey::generate();
    challenged(
        &world
            .resource(
                "/scim/v2/Users",
                &as_dpop,
                &[thief.proof("GET", &users, Some(&access))],
            )
            .await,
        "invalid_token",
    );
    let (status, challenge) = world
        .resource("/scim/v2/Users", &format!("Bearer {access}"), &[])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{challenge}");
    assert!(challenge.contains("invalid_token"), "{challenge}");

    // Introspection answers the binding, for a resource server to check.
    let (status, answer) = world
        .oauth("introspect", &id, &[("token", &access)], with(Vec::new()))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["cnf"],
        json!({ "jkt": key.thumbprint() }),
        "{answer}"
    );
}

#[tokio::test]
async fn a_client_that_requires_proofs_gets_no_token_without_one() {
    let world = world(&[]).await;
    let (id, secret) = world
        .client(json!({
            "name": "Shop back end",
            "type": "confidential",
            "grant_types": ["client_credentials"],
            "allowed_scopes": ["read"],
            "dpop_bound_access_tokens": true,
        }))
        .await;
    let secret = secret.expect("a secret");
    let asked = [("grant_type", "client_credentials"), ("scope", "read")];
    refused_with(
        &world.token(&id, Some(&secret), &asked, None).await,
        "invalid_request",
    );
    let key = DpopKey::generate();
    let (status, tokens) = world.token(&id, Some(&secret), &asked, Some(&key)).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");

    // The administrator reads and changes the setting, and never marks such
    // a client for access tokens through the browser.
    let read = world
        .admin(Method::GET, &format!("/clients/{id}"), None)
        .await;
    assert_eq!(read["dpop_bound_access_tokens"], true);
    let changed = world
        .admin(
            Method::PATCH,
            &format!("/clients/{id}"),
            Some(json!({ "dpop_bound_access_tokens": false })),
        )
        .await;
    assert_eq!(changed["dpop_bound_access_tokens"], false);
    let (status, tokens) = world.token(&id, Some(&secret), &asked, None).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "Bearer");
    let (status, refused) = world
        .admin_answer(
            Method::POST,
            &format!("/applications/{}/clients", world.shop),
            Some(json!({
                "name": "Shop in the browser",
                "type": "public",
                "grant_types": ["authorization_code"],
                "redirect_uris": [REDIRECT],
                "allowed_scopes": ["openid"],
                "dpop_bound_access_tokens": true,
                "browser_access_tokens": { "scopes": [] },
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(
        refused["code"],
        "oauth.client_browser_access_tokens_invalid"
    );

    // Discovery names the algorithms of a proof.
    assert_eq!(
        world.discovery().await["dpop_signing_alg_values_supported"],
        json!(["ES256", "PS256", "RS256"])
    );
}

#[tokio::test]
async fn a_code_bound_to_a_key_is_redeemed_only_with_a_proof_of_it() {
    let world = world(&[]).await;
    let (public, mut browser) = world.public_client().await;
    let mine = DpopKey::generate();
    let thief = DpopKey::generate();

    // By `dpop_jkt`: refused without a proof and with another key, and the
    // code is still good for its own.
    let code = world
        .code(&mut browser, &public, &[("dpop_jkt", &mine.thumbprint())])
        .await;
    refused_with(
        &world.token(&public, None, &redeeming(&code), None).await,
        "invalid_grant",
    );
    refused_with(
        &world
            .token(&public, None, &redeeming(&code), Some(&thief))
            .await,
        "invalid_grant",
    );
    let (status, tokens) = world
        .token(&public, None, &redeeming(&code), Some(&mine))
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");

    // A `dpop_jkt` that is no thumbprint is refused at the authorization
    // endpoint, back at the client.
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", public.as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", "openid read"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("dpop_jkt", "not-a-thumbprint"),
        ])
        .finish();
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/acme/oauth2/authorize?{query}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request")),
        "{location:?}"
    );

    // By a proof at the pushed request endpoint, which must agree with a
    // `dpop_jkt` given beside it.
    let pushing = |extra: Option<(&'static str, String)>| {
        let mut pairs = vec![
            ("response_type", "code".to_owned()),
            ("redirect_uri", REDIRECT.to_owned()),
            ("scope", "openid read".to_owned()),
            ("resource", SHOP.to_owned()),
            ("code_challenge", challenge.clone()),
            ("code_challenge_method", "S256".to_owned()),
        ];
        pairs.extend(extra);
        pairs
    };
    let push = |pairs: Vec<(&'static str, String)>, key: &DpopKey| {
        let proof = key.proof("POST", &world.address("par"), None);
        let public = public.clone();
        let world = &world;
        async move {
            let pairs: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(name, value)| (*name, value.as_str()))
                .collect();
            world
                .oauth(
                    "par",
                    &public,
                    &pairs,
                    Sent {
                        proofs: vec![proof],
                        secret: None,
                    },
                )
                .await
        }
    };
    refused_with(
        &push(pushing(Some(("dpop_jkt", thief.thumbprint()))), &mine).await,
        "invalid_dpop_proof",
    );
    let (status, pushed) = push(pushing(None), &mine).await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", public.as_str()),
            (
                "request_uri",
                pushed["request_uri"].as_str().expect("a reference"),
            ),
        ])
        .finish();
    let code = world.authorized(&mut browser, &query).await;
    refused_with(
        &world
            .token(&public, None, &redeeming(&code), Some(&thief))
            .await,
        "invalid_grant",
    );
    let (status, tokens) = world
        .token(&public, None, &redeeming(&code), Some(&mine))
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"].as_str().expect("a token");
    assert_eq!(
        claims_of(access)["cnf"],
        json!({ "jkt": mine.thumbprint() })
    );
}

#[tokio::test]
async fn a_tenant_that_asks_for_nonces_gives_one_with_each_refusal_and_takes_proofs_that_carry_it()
{
    let world = world(&[]).await;
    assert_eq!(
        world.admin(Method::GET, "/dpop", None).await,
        json!({ "nonces_required": false })
    );
    let (status, _) = world
        .admin_answer(
            Method::PUT,
            "/dpop",
            Some(json!({ "nonces_required": "yes" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/dpop",
                Some(json!({ "nonces_required": true }))
            )
            .await,
        json!({ "nonces_required": true })
    );

    let (id, secret) = world
        .client(json!({
            "name": "Shop back end",
            "type": "confidential",
            "grant_types": ["client_credentials"],
            "allowed_scopes": ["scim", "authz:evaluate"],
        }))
        .await;
    let secret = secret.expect("a secret");
    let key = DpopKey::generate();
    let token_endpoint = world.address("token");
    let sent = |proof: String| Sent {
        proofs: vec![proof],
        secret: Some(&secret),
    };
    let tokens_for = |scope: &'static str| [("grant_type", "client_credentials"), ("scope", scope)];

    // The token endpoint: a proof without the nonce, or with another, is
    // refused with use_dpop_nonce and the nonce to use.
    let (status, answer, nonce) = world
        .oauth_with_nonce(
            "token",
            &id,
            &tokens_for("scim"),
            sent(key.proof("POST", &token_endpoint, None)),
        )
        .await;
    refused_with(&(status, answer), "use_dpop_nonce");
    let nonce = nonce.expect("the nonce to use");
    assert_eq!(nonce.len(), 43);
    let (status, answer, again) = world
        .oauth_with_nonce(
            "token",
            &id,
            &tokens_for("scim"),
            sent(key.proof_with_nonce("POST", &token_endpoint, None, Some("another"))),
        )
        .await;
    refused_with(&(status, answer), "use_dpop_nonce");
    assert_eq!(again.as_deref(), Some(nonce.as_str()));
    // A proof that fails another check is refused for that check.
    let (status, answer, none) = world
        .oauth_with_nonce(
            "token",
            &id,
            &tokens_for("scim"),
            sent(key.proof_with_nonce("POST", &world.address("par"), None, Some(&nonce))),
        )
        .await;
    refused_with(&(status, answer), "invalid_dpop_proof");
    assert_eq!(none, None);
    // With the nonce, the token is bound to the key, and the answer gives
    // no nonce.
    let (status, tokens, none) = world
        .oauth_with_nonce(
            "token",
            &id,
            &tokens_for("scim"),
            sent(key.proof_with_nonce("POST", &token_endpoint, None, Some(&nonce))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(none, None);
    assert_eq!(tokens["token_type"], "DPoP");
    let access = tokens["access_token"].as_str().expect("a token").to_owned();

    // The SCIM server.
    let users = format!("{PUBLIC_URL}/tenants/acme/scim/v2/Users");
    let as_dpop = format!("DPoP {access}");
    let (status, challenge, given) = world
        .resource_with_nonce(
            Method::GET,
            "/scim/v2/Users",
            &as_dpop,
            &[key.proof("GET", &users, Some(&access))],
        )
        .await;
    challenged(&(status, challenge), "use_dpop_nonce");
    assert_eq!(given.as_deref(), Some(nonce.as_str()));
    let (status, challenge, _) = world
        .resource_with_nonce(
            Method::GET,
            "/scim/v2/Users",
            &as_dpop,
            &[key.proof_with_nonce("GET", &users, Some(&access), Some(&nonce))],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");

    // The Authorization API, which takes the key-bound token as DPoP only.
    let (status, tokens) = world
        .oauth(
            "token",
            &id,
            &tokens_for("authz:evaluate"),
            sent(key.proof_with_nonce("POST", &token_endpoint, None, Some(&nonce))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let asking = tokens["access_token"].as_str().expect("a token").to_owned();
    let evaluate = format!("{PUBLIC_URL}/tenants/acme/api/v1/authorization/evaluate");
    let as_dpop = format!("DPoP {asking}");
    let (status, challenge, given) = world
        .resource_with_nonce(
            Method::POST,
            "/api/v1/authorization/evaluate",
            &as_dpop,
            &[key.proof("POST", &evaluate, Some(&asking))],
        )
        .await;
    challenged(&(status, challenge), "use_dpop_nonce");
    assert_eq!(given.as_deref(), Some(nonce.as_str()));
    let (status, challenge, _) = world
        .resource_with_nonce(
            Method::POST,
            "/api/v1/authorization/evaluate",
            &as_dpop,
            &[key.proof_with_nonce("POST", &evaluate, Some(&asking), Some(&nonce))],
        )
        .await;
    // Past the token: the empty question is the API's to refuse.
    assert_ne!(status, StatusCode::UNAUTHORIZED, "{challenge}");
    assert_ne!(status, StatusCode::FORBIDDEN, "{challenge}");
    let (status, challenge, _) = world
        .resource_with_nonce(
            Method::POST,
            "/api/v1/authorization/evaluate",
            &format!("Bearer {asking}"),
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{challenge}");
    assert!(challenge.contains("invalid_token"), "{challenge}");

    // The pushed request endpoint and UserInfo, for a public client.
    let (public, mut browser) = world.public_client().await;
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let pushed = [
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid read"),
        ("resource", SHOP),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let par = world.address("par");
    let (status, answer, given) = world
        .oauth_with_nonce(
            "par",
            &public,
            &pushed,
            Sent {
                proofs: vec![key.proof("POST", &par, None)],
                secret: None,
            },
        )
        .await;
    refused_with(&(status, answer), "use_dpop_nonce");
    assert_eq!(given.as_deref(), Some(nonce.as_str()));
    let (status, answer) = world
        .oauth(
            "par",
            &public,
            &pushed,
            Sent {
                proofs: vec![key.proof_with_nonce("POST", &par, None, Some(&nonce))],
                secret: None,
            },
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");

    let code = world.code(&mut browser, &public, &[]).await;
    let (status, tokens) = world
        .oauth(
            "token",
            &public,
            &redeeming(&code),
            Sent {
                proofs: vec![key.proof_with_nonce("POST", &token_endpoint, None, Some(&nonce))],
                secret: None,
            },
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let signed_in = tokens["access_token"].as_str().expect("a token").to_owned();
    let userinfo = world.address("userinfo");
    let as_dpop = format!("DPoP {signed_in}");
    let (status, challenge, given) = world
        .resource_with_nonce(
            Method::GET,
            "/oauth2/userinfo",
            &as_dpop,
            &[key.proof("GET", &userinfo, Some(&signed_in))],
        )
        .await;
    challenged(&(status, challenge), "use_dpop_nonce");
    assert_eq!(given.as_deref(), Some(nonce.as_str()));
    let (status, challenge, _) = world
        .resource_with_nonce(
            Method::GET,
            "/oauth2/userinfo",
            &as_dpop,
            &[key.proof_with_nonce("GET", &userinfo, Some(&signed_in), Some(&nonce))],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{challenge}");

    // Turned off, a proof without a nonce is taken again.
    world
        .admin(
            Method::PUT,
            "/dpop",
            Some(json!({ "nonces_required": false })),
        )
        .await;
    let (status, tokens) = world
        .oauth(
            "token",
            &id,
            &tokens_for("scim"),
            sent(key.proof("POST", &token_endpoint, None)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
}

/// A client held to the FAPI 2.0 Security Profile, which proves who it is
/// with `signer`, the key the administrator registered for it.
struct ProfileClient {
    id: String,
    signer: DpopKey,
}

impl ProfileClient {
    /// The form fields of a fresh assertion of the client for `aud`.
    fn proving(&self, aud: &Value) -> Vec<(&'static str, String)> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let assertion = self.signer.signed(
            &json!({ "alg": "ES256", "kid": "bank-1" }),
            &json!({
                "iss": self.id, "sub": self.id, "aud": aud,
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
}

impl World {
    /// A client of Shop held to the FAPI 2.0 Security Profile, bound by
    /// DPoP, with a key of its own.
    async fn profile_client(&self) -> ProfileClient {
        let (id, _) = self
            .client(json!({
                "name": "Open banking",
                "type": "confidential",
                "grant_types": ["authorization_code", "refresh_token"],
                "redirect_uris": [REDIRECT],
                "allowed_scopes": ["openid", "offline_access", "read"],
                "authentication_method": "private_key_jwt",
                "require_pushed_authorization_requests": true,
                "dpop_bound_access_tokens": true,
                "security_profile": "fapi2_security",
            }))
            .await;
        let signer = DpopKey::generate();
        let mut jwk = signer.jwk().clone();
        jwk["kid"] = json!("bank-1");
        self.admin(
            Method::POST,
            &format!("/clients/{id}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
        ProfileClient { id, signer }
    }

    /// A request of `client` to an OAuth endpoint, proved with an assertion
    /// for the issuer and a fresh proof of `holder`, if any.
    async fn profile_request(
        &self,
        endpoint: &str,
        client: &ProfileClient,
        pairs: &[(&str, &str)],
        holder: Option<&DpopKey>,
    ) -> (StatusCode, Value) {
        let issuer = json!(format!("{PUBLIC_URL}/tenants/acme"));
        let proving = client.proving(&issuer);
        let mut all: Vec<(&str, &str)> = pairs.to_vec();
        all.extend(proving.iter().map(|(name, value)| (*name, value.as_str())));
        let proofs = holder
            .map(|key| vec![key.proof("POST", &self.address(endpoint), None)])
            .unwrap_or_default();
        self.oauth(
            endpoint,
            &client.id,
            &all,
            Sent {
                proofs,
                secret: None,
            },
        )
        .await
    }
}

#[tokio::test]
async fn a_client_held_to_the_fapi_2_0_security_profile_keeps_its_refresh_token() {
    let world = world(&[]).await;
    let client = world.profile_client().await;
    let holder = DpopKey::generate();
    let mut browser = Browser::not_following(&world.server);
    let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let request = [
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid offline_access read"),
        ("resource", SHOP),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    // Not pushed: refused at the redirect address.
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client.id)
        .extend_pairs(request)
        .finish();
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/acme/oauth2/authorize?{query}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.starts_with(REDIRECT) && to.contains("error=invalid_request")),
        "{location:?}"
    );

    // An assertion for the token endpoint's address is refused.
    let token_endpoint = json!(world.address("token"));
    let mut wrong: Vec<(&str, String)> = request
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect();
    wrong.push(("client_id", client.id.clone()));
    wrong.extend(client.proving(&token_endpoint));
    let wrong: Vec<(&str, &str)> = wrong.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(&wrong);
    let refused = Client::new()
        .post(format!("{}/tenants/acme/oauth2/par", world.server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form.finish())
        .send()
        .await
        .expect("response");
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    // Pushed with a proof, brought by its reference, redeemed with a proof
    // of the same key.
    let (status, pushed) = world
        .profile_request("par", &client, &request, Some(&holder))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    let reference = pushed["request_uri"].as_str().expect("a reference");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client.id)
        .append_pair("request_uri", reference)
        .finish();
    let code = world.authorized(&mut browser, &query).await;
    let (status, tokens) = world
        .profile_request("token", &client, &redeeming(&code), Some(&holder))
        .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let token = tokens["refresh_token"].as_str().expect("a refresh token");

    // Refreshed twice, the same refresh token comes back.
    let refreshing = [("grant_type", "refresh_token"), ("refresh_token", token)];
    for _ in 0..2 {
        let (status, refreshed) = world
            .profile_request("token", &client, &refreshing, Some(&holder))
            .await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        assert_eq!(refreshed["refresh_token"], token);
        assert_ne!(refreshed["access_token"], tokens["access_token"]);
    }

    // Without a proof: refused. With a proof of another key, as RFC 9449
    // lets a confidential client: the same refresh token, and an access
    // token bound to the new key (Decision 0098).
    refused_with(
        &world
            .profile_request("token", &client, &refreshing, None)
            .await,
        "invalid_request",
    );
    let (status, moved) = world
        .profile_request("token", &client, &refreshing, Some(&DpopKey::generate()))
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["refresh_token"], token);
    assert_eq!(moved["token_type"], "DPoP");
    let (status, refreshed) = world
        .profile_request("token", &client, &refreshing, Some(&holder))
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(refreshed["refresh_token"], token);

    // Another client of the tenant held to the profile, with the same key:
    // the token has leaked, and its family ends.
    let other = world.profile_client().await;
    refused_with(
        &world
            .profile_request("token", &other, &refreshing, Some(&holder))
            .await,
        "invalid_grant",
    );
    refused_with(
        &world
            .profile_request("token", &client, &refreshing, Some(&holder))
            .await,
        "invalid_grant",
    );
}

/// A form to an OAuth endpoint of `acme` from `client`, its identifier in
/// the form, with `certificate` in `Client-Cert` as the web server at the
/// second address forwards it, and `proof` in `DPoP`.
async fn with_certificate(
    world: &World,
    endpoint: &str,
    client: &str,
    pairs: &[(&str, &str)],
    certificate: Option<&[u8]>,
    proof: Option<String>,
) -> (StatusCode, Value) {
    let mut form = form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs);
    form.append_pair("client_id", client);
    let mut request = Client::new()
        .post(format!(
            "{}/tenants/acme/oauth2/{endpoint}",
            world.server.base
        ))
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(certificate) = certificate {
        request = request.header("client-cert", format!(":{}:", STANDARD.encode(certificate)));
    }
    if let Some(proof) = proof {
        request = request.header("dpop", proof);
    }
    let response = request.body(form.finish()).send().await.expect("response");
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_profile_client_of_mutual_tls_is_bound_by_its_certificate_and_a_key_proved_at_either_address()
 {
    use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority, self_signed};
    use hodor_kernel::Digest as _;
    const SECOND: &str = "https://mtls.hodor.example";
    let world = world(&[
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
        ("HODOR_MTLS_PUBLIC_URL", SECOND),
    ])
    .await;
    let company = TestAuthority::root("Example Bank");
    world
        .admin(
            Method::POST,
            "/client-certificate-authorities",
            Some(json!({ "name": "Example Bank", "certificate": company.pem() })),
        )
        .await;
    let (client, _) = world
        .client(json!({
            "name": "Open banking",
            "type": "confidential",
            "grant_types": ["authorization_code", "refresh_token"],
            "redirect_uris": [REDIRECT],
            "allowed_scopes": ["openid", "offline_access", "read"],
            "authentication_method": "tls_client_auth",
            "tls_client_auth_san_dns": "bank.example.com",
            "require_pushed_authorization_requests": true,
            "tls_client_certificate_bound_access_tokens": true,
            "security_profile": "fapi2_security",
        }))
        .await;
    let certificate = company.issue(&Leaf::dns("bank.example.com"));
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&certificate));
    let holder = DpopKey::generate();
    let at_second = |endpoint: &str| format!("{SECOND}/tenants/acme/oauth2/{endpoint}");
    let mut browser = Browser::not_following(&world.server);
    let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let request = [
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid offline_access read"),
        ("resource", SHOP),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];

    // Pushed at the second address, with the certificate and a proof that
    // names it there.
    let (status, pushed) = with_certificate(
        &world,
        "par",
        &client,
        &request,
        Some(&certificate),
        Some(holder.proof("POST", &at_second("par"), None)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client)
        .append_pair(
            "request_uri",
            pushed["request_uri"].as_str().expect("a reference"),
        )
        .finish();
    let code = world.authorized(&mut browser, &query).await;

    // Redeemed with both: the access token is bound to the certificate and
    // to the key.
    let (status, tokens) = with_certificate(
        &world,
        "token",
        &client,
        &redeeming(&code),
        Some(&certificate),
        Some(holder.proof("POST", &at_second("token"), None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let confirmation = &claims_of(tokens["access_token"].as_str().expect("a token"))["cnf"];
    assert_eq!(confirmation["x5t#S256"], thumbprint, "{confirmation}");
    assert_eq!(confirmation["jkt"], holder.thumbprint(), "{confirmation}");

    // Refreshed at either address, the same refresh token comes back,
    // still bound to both.
    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    let refreshing = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    for address in [world.address("token"), at_second("token")] {
        let (status, refreshed) = with_certificate(
            &world,
            "token",
            &client,
            &refreshing,
            Some(&certificate),
            Some(holder.proof("POST", &address, None)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{refreshed}");
        assert_eq!(refreshed["refresh_token"], refresh);
        let confirmation = &claims_of(refreshed["access_token"].as_str().expect("a token"))["cnf"];
        assert_eq!(confirmation["x5t#S256"], thumbprint, "{confirmation}");
        assert_eq!(confirmation["jkt"], holder.thumbprint(), "{confirmation}");
    }

    // A proof for another endpoint at the second address, or for the
    // token endpoint at a third, is refused.
    for address in [
        at_second("revoke"),
        "https://elsewhere.example/tenants/acme/oauth2/token".to_owned(),
    ] {
        let (status, answer) = with_certificate(
            &world,
            "token",
            &client,
            &refreshing,
            Some(&certificate),
            Some(holder.proof("POST", &address, None)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["error"], "invalid_dpop_proof", "{answer}");
    }
    // Without the certificate, the client is not authenticated.
    let (status, answer) = with_certificate(
        &world,
        "token",
        &client,
        &refreshing,
        None,
        Some(holder.proof("POST", &world.address("token"), None)),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(answer["error"], "invalid_client", "{answer}");

    // A client of `self_signed_tls_client_auth` keeps the profile too, and
    // is answered at request time.
    let (own, jwk) = self_signed(&Leaf::dns("batch.bank.example.com"), "batch");
    let (batch, _) = world
        .client(json!({
            "name": "Open banking batch",
            "type": "confidential",
            "grant_types": ["client_credentials"],
            "allowed_scopes": ["read"],
            "authentication_method": "self_signed_tls_client_auth",
            "tls_client_certificate_bound_access_tokens": true,
            "security_profile": "fapi2_security",
        }))
        .await;
    world
        .admin(
            Method::POST,
            &format!("/clients/{batch}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
    let (status, answer) = with_certificate(
        &world,
        "token",
        &batch,
        &[("grant_type", "client_credentials"), ("scope", "read")],
        Some(&own),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let confirmation = &claims_of(answer["access_token"].as_str().expect("a token"))["cnf"];
    assert_eq!(
        confirmation["x5t#S256"],
        URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&own))
    );
}
