//! The JWT bearer grant against the real server binary and a real
//! database: an administrator names an issuer of assertions; a client the
//! issuer lists trades an assertion, signed with a real P-256 key, for an
//! access token for a person or a workload, once; the token is in force
//! until the person is suspended or the issuer removed; discovery names
//! the grant; and every refusal of the assertion reads the same.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The JWT bearer
//! grant", and Decision 0133.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_adapters_crypto::{OsRandom, Sha256Digest};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgRoleAssignmentStore, PgTenantDirectory, PgTenantRepository,
    PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::AccessTokenService;
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, SystemClock, TenantContext, UserId};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

mod support;
use support::{DpopKey, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const PARTNER: &str = "https://tokens.partner.example";
const INVOICES: &str = "https://api.invoices.example";
const CI_JOB: &str = "repo:acme/billing:ref:refs/heads/main";

struct World {
    server: Server,
    database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// Ana, a person of the tenant.
    ana: UserId,
    /// The billing service account.
    billing: UserId,
    /// The partner's confidential client, with its secret.
    client: (String, String),
    /// The key the partner's token service signs its assertions with.
    key: DpopKey,
    /// The issuer of assertions, as the administration interface names it.
    issuer_id: String,
}

/// A tenant `acme` with an administrator, Ana, a service account, a
/// signing key, a resource server for invoices, the partner's client and
/// two issuers of assertions: the partner's for people, by user
/// identifier, and a continuous integration service's for the service
/// account, by binding.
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
    let mut users = Vec::new();
    for (kind, email) in [
        (UserKind::Human, Some("root@example.com")),
        (UserKind::Human, Some("ana@example.com")),
        (UserKind::ServiceAccount, None),
    ] {
        let created = identity
            .create(
                &context,
                CreateUser {
                    kind,
                    identifiers: email
                        .map(|email| vec![(IdentifierKind::Email, email.to_owned())])
                        .unwrap_or_default(),
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .unwrap_or_else(|error| panic!("{email:?}: {error:?}"));
        users.push(created.id());
    }
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &context,
            users[0],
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
        users[0],
        "Assertions",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let mut world = World {
        server,
        database,
        administrator: secret.expose().to_owned(),
        ana: users[1],
        billing: users[2],
        client: (String::new(), String::new()),
        key: DpopKey::generate(),
        issuer_id: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let invoices = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Invoices", "first_party": true })),
        )
        .await;
    world
        .admin(
            Method::POST,
            "/resource-servers",
            Some(json!({
                "application_id": invoices["id"], "audience": INVOICES, "name": "Invoices",
                "scopes": [
                    { "name": "invoices:read", "description": "Read invoices" },
                    { "name": "invoices:write", "description": "Write invoices" },
                ]
            })),
        )
        .await;
    let partner = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Partner", "first_party": false })),
        )
        .await;
    let client = world
        .admin(
            Method::POST,
            &format!(
                "/applications/{}/clients",
                partner["id"].as_str().expect("id")
            ),
            Some(json!({
                "name": "Partner token service",
                "type": "confidential",
                "grant_types": [JWT_BEARER],
                "allowed_scopes": ["invoices:read", "invoices:write"],
            })),
        )
        .await;
    world.client = (
        client["id"].as_str().expect("id").to_owned(),
        client["client_secret"].as_str().expect("secret").to_owned(),
    );
    let mut jwk = world.key.jwk().clone();
    jwk["kid"] = json!("partner-1");
    let issuer = world
        .admin(
            Method::POST,
            "/assertion-issuers",
            Some(json!({
                "issuer": PARTNER,
                "name": "Partner token service",
                "keys": [jwk.clone()],
                "algorithms": ["ES256"],
                "client_ids": [world.client.0],
                "scopes": ["invoices:read"],
                "subject_rule": { "kind": "user_id" },
            })),
        )
        .await;
    world.issuer_id = issuer["id"].as_str().expect("id").to_owned();
    world
        .admin(
            Method::POST,
            "/assertion-issuers",
            Some(json!({
                "issuer": "https://ci.example",
                "name": "Continuous integration",
                "keys": [jwk],
                "client_ids": [world.client.0],
                "scopes": ["invoices:write"],
                "subject_rule": {
                    "kind": "workload_bindings",
                    "bindings": [{ "subject": CI_JOB, "workload_id": world.billing.to_string() }],
                },
            })),
        )
        .await;
    world
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

fn random_jti() -> String {
    let mut jti = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut jti).expect("random");
    URL_SAFE_NO_PAD.encode(jti)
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

    /// The tenant's issuer, the audience of its assertions, at the
    /// address the tests' server says it is reached at.
    const fn tenant_issuer(&self) -> &'static str {
        "http://localhost:8080/tenants/acme"
    }

    /// An assertion of `iss` about `sub`, signed with the partner's key,
    /// with `extra` claims over the usual ones.
    fn assertion(&self, iss: &str, sub: &str, extra: &Value) -> String {
        let issued = now();
        let mut claims = json!({
            "iss": iss,
            "sub": sub,
            "aud": self.tenant_issuer(),
            "iat": issued,
            "exp": issued + 120,
            "jti": random_jti(),
        });
        for (name, value) in extra.as_object().into_iter().flatten() {
            claims[name] = value.clone();
        }
        self.key.signed(&json!({ "alg": "ES256" }), &claims)
    }

    /// Posts a form to an endpoint of the tenant as the partner's client.
    async fn post(&self, endpoint: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let response = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .basic_auth(&self.client.0, Some(&self.client.1))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs.iter().copied())
                    .finish(),
            )
            .send()
            .await
            .expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn trade(&self, assertion: &str) -> (StatusCode, Value) {
        self.post(
            "token",
            &[("grant_type", JWT_BEARER), ("assertion", assertion)],
        )
        .await
    }

    async fn active(&self, token: &str) -> bool {
        let (status, answer) = self.post("introspect", &[("token", token)]).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["active"] == json!(true)
    }

    /// The events of the grant recorded, oldest first.
    async fn events(&self) -> Vec<(String, Value)> {
        sqlx::query_as::<_, (String, Value)>(
            "SELECT event_type, payload FROM platform.outbox
             WHERE event_type LIKE 'oauth.jwt_bearer_%'
             ORDER BY occurred_at, id",
        )
        .fetch_all(self.database.owner())
        .await
        .expect("events")
    }
}

fn claims_of(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
}

#[tokio::test]
async fn a_client_trades_an_assertion_once_for_a_token_for_the_person() {
    let world = world().await;
    let assertion = world.assertion(PARTNER, &world.ana.to_string(), &json!({}));
    let (status, answer) = world.trade(&assertion).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["token_type"], "Bearer");
    assert_eq!(answer["scope"], "invoices:read");
    assert!(answer.get("refresh_token").is_none(), "{answer}");
    assert!(answer.get("id_token").is_none(), "{answer}");
    let token = answer["access_token"].as_str().expect("token").to_owned();
    let claims = claims_of(&token);
    assert_eq!(claims["sub"], world.ana.to_string());
    assert_eq!(claims["client_id"], world.client.0);
    assert_eq!(claims["aud"], INVOICES);
    assert!(claims.get("act").is_none());
    assert!(world.active(&token).await);

    // Used once.
    let (status, again) = world.trade(&assertion).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(again["error"], "invalid_grant");

    // Every refusal reads the same, the reason in the logs alone.
    let wrong_audience = world.assertion(
        PARTNER,
        &world.ana.to_string(),
        &json!({ "aud": "https://elsewhere.example" }),
    );
    let (status, refused) = world.trade(&wrong_audience).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused, again);
    let unknown = world.assertion("https://unknown.example", "x", &json!({}));
    assert_eq!(world.trade(&unknown).await.1, again);

    // A person suspended stops the token at once.
    world
        .admin(
            Method::POST,
            &format!("/users/{}:suspend", world.ana),
            Some(json!({ "reason": "a test" })),
        )
        .await;
    assert!(!world.active(&token).await);
    let (_, inactive) = world
        .trade(&world.assertion(PARTNER, &world.ana.to_string(), &json!({})))
        .await;
    assert_eq!(inactive, again);

    let events = world.events().await;
    let kinds: Vec<_> = events
        .iter()
        .map(|(kind, payload)| (kind.as_str(), payload["reason"].as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("oauth.jwt_bearer_token_issued", None),
            ("oauth.jwt_bearer_assertion_refused", Some("replayed")),
            (
                "oauth.jwt_bearer_assertion_refused",
                Some("subject_inactive")
            ),
        ]
    );
    assert_eq!(events[0].1["subject_id"], world.ana.to_string());
    assert_eq!(events[0].1["issuer"], PARTNER);
}

#[tokio::test]
async fn a_workload_is_named_by_its_binding_and_removing_the_issuer_stops_its_tokens() {
    let world = world().await;
    let (status, answer) = world
        .trade(&world.assertion("https://ci.example", CI_JOB, &json!({})))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let token = answer["access_token"].as_str().expect("token").to_owned();
    let claims = claims_of(&token);
    assert_eq!(claims["sub"], world.billing.to_string());
    assert_eq!(claims["principal_kind"], "service_account");
    assert_eq!(claims["scope"], "invoices:write");

    let (status, person) = world
        .trade(&world.assertion(PARTNER, &world.ana.to_string(), &json!({})))
        .await;
    assert_eq!(status, StatusCode::OK, "{person}");
    let of_person = person["access_token"].as_str().expect("token").to_owned();
    assert!(world.active(&of_person).await);

    // Removing the partner stops its tokens and refuses its assertions;
    // the other issuer's stay.
    world
        .admin(
            Method::DELETE,
            &format!("/assertion-issuers/{}", world.issuer_id),
            None,
        )
        .await;
    assert!(!world.active(&of_person).await);
    assert!(world.active(&token).await);
    let (status, refused) = world
        .trade(&world.assertion(PARTNER, &world.ana.to_string(), &json!({})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_grant");
}

#[tokio::test]
async fn discovery_names_the_grant_and_another_client_is_refused() {
    let world = world().await;
    let document: Value = Client::new()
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
    let grants = document["grant_types_supported"]
        .as_array()
        .expect("grants");
    assert!(grants.contains(&json!(JWT_BEARER)), "{grants:?}");

    // A confidential client without the grant is not allowed it.
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Other", "first_party": true })),
        )
        .await;
    let other = world
        .admin(
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(json!({
                "name": "Other",
                "type": "confidential",
                "grant_types": ["client_credentials"],
                "allowed_scopes": ["invoices:read"],
            })),
        )
        .await;
    let response = Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", world.server.base))
        .basic_auth(
            other["id"].as_str().expect("id"),
            other["client_secret"].as_str(),
        )
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", JWT_BEARER)
                .append_pair(
                    "assertion",
                    &world.assertion(PARTNER, &world.ana.to_string(), &json!({})),
                )
                .finish(),
        )
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let answer: Value = response.json().await.expect("JSON");
    assert_eq!(answer["error"], "unauthorized_client");

    // A public client may not be given the grant.
    let (status, refused) = world
        .admin_answer(
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(json!({
                "name": "Public",
                "type": "public",
                "grant_types": [JWT_BEARER],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["code"], "oauth.client_grants_invalid");
}
