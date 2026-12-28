//! FAPI-CIBA against the real server binary and a real database: a client
//! of backchannel authentication held to the profile, made through the
//! administration interface only when it keeps every rule; its requests,
//! refused unless signed with `PS256` or `ES256` and written for an hour at
//! most; and its poll, refused without its certificate, whose tokens are
//! bound to it.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "FAPI-CIBA", and
//! Decision 0104.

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
use hodor_kernel::{Caller, Digest as _, Secret, SystemClock, TenantContext, UserId};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{DpopKey, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const CIBA: &str = "urn:openid:params:grant-type:ciba";
const ANA: &str = "ana@example.com";
const PASSWORD: &str = "correct horse battery staple";
const ISSUER: &str = "http://localhost:8080/tenants/acme";
const NOTIFY: &str = "https://desk.example.com/ciba/notify";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// Ana, who may sign in, with a password.
    ana: UserId,
    /// The application the clients belong to.
    application: String,
    /// The API key of the tenant's authentication device service.
    device: String,
}

/// A client of the call centre held to FAPI-CIBA, which proves who it is
/// with `private_key_jwt` and `signer`, signs its requests with the same
/// key, and holds `certificate`, which the web server in front forwards.
struct Desk {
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

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON")
}

fn header_of(token: &str) -> Value {
    let header = token.split('.').next().expect("a header");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).expect("base64url")).expect("JSON")
}

/// A tenant `acme` with an administrator, Ana, a signing key, an
/// authentication device service, the application Call centre, and
/// backchannel authentication turned on, served by a server that trusts
/// 127.0.0.1 to forward client certificates in `Client-Cert`.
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
    let context = TenantContext::assume(tenant.id());
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    let mut people = Vec::new();
    for email in ["root@example.com", ANA] {
        let created = identity
            .create(
                &context,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .unwrap_or_else(|error| panic!("{email}: {error:?}"));
        people.push(created.id());
    }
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
        people[1],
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
    let authorization =
        AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone());
    authorization
        .assign(
            &context,
            people[0],
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("role");
    let (_, secret) = AccessTokenService::new(
        units(),
        Arc::new(PgAccessTokenStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    )
    .issue(
        &context,
        people[0],
        "FAPI-CIBA",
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
        ana: people[1],
        application: String::new(),
        device: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let account = world
        .admin(
            Method::POST,
            "/service-accounts",
            Some(json!({ "name": "Telephone application", "owners": [people[0]] })),
        )
        .await;
    let account = account["id"].as_str().expect("id").to_owned();
    authorization
        .assign(
            &context,
            account.parse().expect("an identifier"),
            Role::AuthenticationDeviceService,
            Caller::system(),
        )
        .await
        .expect("role");
    let made = world
        .admin(
            Method::POST,
            &format!("/service-accounts/{account}/api-keys"),
            Some(json!({
                "name": "Telephone application",
                "scopes": ["backchannel-authentication:answer"],
            })),
        )
        .await;
    world.device = made["api_key"].as_str().expect("the key").to_owned();
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Call centre", "first_party": true })),
        )
        .await;
    world.application = application["id"].as_str().expect("id").to_owned();
    world
        .admin(
            Method::PUT,
            "/backchannel-authentication",
            Some(json!({
                "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5,
                "device_service_assurance": "multi_factor",
            })),
        )
        .await;
    world
}

/// The settings of a client held to FAPI-CIBA that keeps every rule.
fn kept() -> Value {
    json!({
        "name": "Bank call centre",
        "type": "confidential",
        "grant_types": [CIBA, "refresh_token"],
        "allowed_scopes": ["openid", "offline_access"],
        "authentication_method": "private_key_jwt",
        "backchannel_authentication_request_signing_alg": "ES256",
        "tls_client_certificate_bound_access_tokens": true,
        "id_token_signed_response_alg": "PS256",
        "security_profile": "fapi_ciba",
    })
}

impl World {
    async fn admin_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!(
            "{}/tenants/acme/api/v1/administration{path}",
            self.server.base
        );
        let mut request = Client::new().request(method, url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// A request to the administration interface, which must succeed.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, answer) = self
            .admin_as(&self.administrator, method.clone(), path, body)
            .await;
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    /// A client held to FAPI-CIBA made with `settings`, with a key the
    /// administrator registered and a certificate of a bank's authority.
    async fn desk(&self, settings: Value) -> Desk {
        let created = self
            .admin(
                Method::POST,
                &format!("/applications/{}/clients", self.application),
                Some(settings),
            )
            .await;
        let id = created["id"].as_str().expect("id").to_owned();
        let signer = DpopKey::generate();
        let mut jwk = signer.jwk().clone();
        jwk["kid"] = json!("desk-1");
        self.admin(
            Method::POST,
            &format!("/clients/{id}/keys"),
            Some(json!({ "jwk": jwk })),
        )
        .await;
        let certificate = TestAuthority::root("Example Bank").issue(&Leaf::dns("desk.example.com"));
        Desk {
            id,
            signer,
            certificate,
        }
    }

    /// A form to an OAuth endpoint of `acme` from `desk`, proved by an
    /// assertion for the issuer, with its certificate in `Client-Cert`
    /// when `certificate` is true, as the web server in front forwards it.
    async fn oauth(
        &self,
        endpoint: &str,
        desk: &Desk,
        pairs: &[(&str, &str)],
        certificate: bool,
    ) -> (StatusCode, Value) {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.extend_pairs(pairs);
        form.append_pair("client_id", &desk.id);
        form.append_pair(
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        );
        form.append_pair("client_assertion", &desk.assertion());
        let mut request = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded");
        if certificate {
            request = request.header(
                "client-cert",
                format!(":{}:", STANDARD.encode(&desk.certificate)),
            );
        }
        let response = request.body(form.finish()).send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Ana approves the newest request waiting for her, through the
    /// tenant's authentication device service, vouching for multi-factor.
    async fn ana_approves_the_newest(&self) {
        let (status, listed) = self
            .admin_as(
                &self.device,
                Method::GET,
                &format!("/users/{}/backchannel-authentication-requests", self.ana),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        let request = listed["items"][0]["id"].as_str().expect("a request");
        let (status, answer) = self
            .admin_as(
                &self.device,
                Method::POST,
                &format!("/backchannel-authentication-requests/{request}:approve"),
                Some(json!({ "user_id": self.ana, "assurance": "multi_factor" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
}

impl Desk {
    /// A fresh client assertion for the issuer, signed with `ES256`.
    fn assertion(&self) -> String {
        let now = now();
        self.signer.signed(
            &json!({ "alg": "ES256", "kid": "desk-1" }),
            &json!({
                "iss": self.id, "sub": self.id, "aud": ISSUER,
                "iat": now, "exp": now + 60,
                "jti": DpopKey::generate().thumbprint(),
            }),
        )
    }

    /// What the client signs: Ana's sign-in for `openid` and
    /// `offline_access`, written for five minutes.
    fn claims(&self) -> Value {
        let now = now();
        json!({
            "iss": self.id,
            "aud": ISSUER,
            "exp": now + 300,
            "iat": now,
            "nbf": now,
            "jti": DpopKey::generate().thumbprint(),
            "scope": "openid offline_access",
            "login_hint": ANA,
            "binding_message": "Transfer 4711",
        })
    }

    /// `claims` signed with the client's key, its header naming `alg`.
    fn request_as(&self, alg: &str, claims: &Value) -> String {
        self.signer
            .signed(&json!({ "alg": alg, "kid": "desk-1" }), claims)
    }
}

/// A change of the settings of a client that keeps every rule.
type Breaking = fn(&mut Value);

#[tokio::test]
async fn a_client_is_held_to_fapi_ciba_only_when_it_keeps_every_rule() {
    let world = world().await;
    let path = format!("/applications/{}/clients", world.application);
    let made = world.admin(Method::POST, &path, Some(kept())).await;
    assert_eq!(made["security_profile"], "fapi_ciba");
    assert_eq!(made["backchannel_token_delivery_mode"], "poll");

    // With mutual TLS, the subject of its certificate naming it, and
    // `PS256`. Ping is kept as well; the domain's tests hold it, as its
    // notification address must resolve when the client is saved.
    let mut mutual = kept();
    mutual["authentication_method"] = json!("tls_client_auth");
    mutual["tls_client_auth_subject_dn"] = json!("CN=desk.example.com");
    mutual["backchannel_authentication_request_signing_alg"] = json!("PS256");
    let made_mutual = world.admin(Method::POST, &path, Some(mutual)).await;
    assert_eq!(made_mutual["authentication_method"], "tls_client_auth");

    let breaking: [(&str, Breaking); 8] = [
        ("a secret", |settings| {
            settings["authentication_method"] = json!("client_secret_basic");
        }),
        ("push", |settings| {
            settings["backchannel_token_delivery_mode"] = json!("push");
            settings["backchannel_client_notification_endpoint"] = json!(NOTIFY);
            settings["tls_client_certificate_bound_access_tokens"] = json!(false);
        }),
        ("the code grant beside it", |settings| {
            settings["grant_types"] = json!([CIBA, "authorization_code"]);
            settings["redirect_uris"] = json!(["https://desk.example.com/callback"]);
        }),
        ("client credentials beside it", |settings| {
            settings["grant_types"] = json!([CIBA, "client_credentials"]);
        }),
        ("requests that need not be signed", |settings| {
            settings
                .as_object_mut()
                .expect("an object")
                .remove("backchannel_authentication_request_signing_alg");
        }),
        ("requests signed with RS256", |settings| {
            settings["backchannel_authentication_request_signing_alg"] = json!("RS256");
        }),
        ("tokens bound to nothing", |settings| {
            settings["tls_client_certificate_bound_access_tokens"] = json!(false);
        }),
        ("ID tokens signed with RS256", |settings| {
            settings["id_token_signed_response_alg"] = json!("RS256");
        }),
    ];
    for (case, change) in breaking {
        let mut settings = kept();
        change(&mut settings);
        let (status, answer) = world
            .admin_as(&world.administrator, Method::POST, &path, Some(settings))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{case}: {answer}");
        assert_eq!(
            answer["code"], "oauth.client_security_profile_unkept",
            "{case}: {answer}"
        );
    }

    // A client that keeps the rules is changed only into one that keeps
    // them too.
    let client = made["id"].as_str().expect("id");
    let (status, answer) = world
        .admin_as(
            &world.administrator,
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(json!({ "tls_client_certificate_bound_access_tokens": false })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "oauth.client_security_profile_unkept");
}

#[tokio::test]
async fn a_signed_request_is_approved_and_its_tokens_are_bound_to_the_certificate() {
    let world = world().await;
    let desk = world.desk(kept()).await;

    // Not signed, signed with another algorithm, or written for more than
    // an hour: refused, and no request waits for Ana.
    let unsigned = [("scope", "openid"), ("login_hint", ANA)];
    let (status, answer) = world.oauth("bc-authorize", &desk, &unsigned, true).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request", "{answer}");
    let mut seventy = desk.claims();
    seventy["exp"] = json!(now() + 70 * 60);
    let mut begun_long_ago = desk.claims();
    begun_long_ago["nbf"] = json!(now() - 70 * 60);
    begun_long_ago["iat"] = json!(now() - 70 * 60);
    for (case, request) in [
        ("exp 70 minutes ahead", desk.request_as("ES256", &seventy)),
        (
            "nbf 70 minutes past",
            desk.request_as("ES256", &begun_long_ago),
        ),
        (
            "PS256 for a client of ES256",
            desk.request_as("PS256", &desk.claims()),
        ),
    ] {
        let (status, answer) = world
            .oauth("bc-authorize", &desk, &[("request", &request)], true)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {answer}");
        assert_eq!(answer["error"], "invalid_request", "{case}: {answer}");
    }

    // Signed as the profile asks: accepted, and approved.
    let request = desk.request_as("ES256", &desk.claims());
    let (status, answer) = world
        .oauth("bc-authorize", &desk, &[("request", &request)], true)
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let auth_req_id = answer["auth_req_id"].as_str().expect("an identifier");
    world.ana_approves_the_newest().await;

    // A poll without the certificate is refused, and the request is still
    // there for the poll with it.
    let poll = [("grant_type", CIBA), ("auth_req_id", auth_req_id)];
    let (status, answer) = world.oauth("token", &desk, &poll, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_request", "{answer}");
    let (status, tokens) = world.oauth("token", &desk, &poll, true).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let thumbprint = URL_SAFE_NO_PAD.encode(Sha256Digest.sha256(&desk.certificate));
    let access = tokens["access_token"].as_str().expect("an access token");
    assert_eq!(claims_of(access)["cnf"]["x5t#S256"], thumbprint);
    let id_token = tokens["id_token"].as_str().expect("an ID token");
    assert_eq!(header_of(id_token)["alg"], "PS256");
    assert_eq!(claims_of(id_token)["sub"], world.ana.to_string());

    // Its refresh token is rotated, and the next access token bound too.
    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    let (status, refreshed) = world
        .oauth(
            "token",
            &desk,
            &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_ne!(refreshed["refresh_token"], tokens["refresh_token"]);
    assert_eq!(
        claims_of(refreshed["access_token"].as_str().expect("a token"))["cnf"]["x5t#S256"],
        thumbprint
    );
}
