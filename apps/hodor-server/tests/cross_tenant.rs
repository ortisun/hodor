//! The cross-tenant suite: everything that works in one tenant is
//! presented to another, which must refuse it.
//!
//! Specified in `docs/architecture/multi-tenancy.md`, "The cross-tenant
//! suite". Two tenants are set up to be as alike as two tenants can be: a
//! person with the same email address and the same password in each, and
//! an administrator in each. The real server binary answers, against a
//! real database.

use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, AwsLcVerifier, HashingLimits, LocalKeyProvider, OsRandom,
    SecretKeys, Sha256Digest,
};
use hodor_adapters_postgres::testing::{TestDatabase, tenant_rows};
use hodor_adapters_postgres::{
    KeyReportSigner, OutboxDispatcher, PgAccessTokenStore, PgAuditLog, PgDeliveryStore,
    PgEndpointStore, PgKeyStore, PgPasswordStore, PgRoleAssignmentStore, PgTenantDirectory,
    PgTenantPurgeStore, PgTenantRepository, PgUserRepository, TenantPurgeJob,
};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::{AccessTokenService, CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, Clock as _, Secret, SystemClock, TenantContext, UserId};
use hodor_keys::api::KeyService;
use hodor_tenant::api::{CreateTenant, PurgePorts, TenantPurgeService, TenantService};
use hodor_webhooks::api::WebhookFanOut;
use reqwest::header::COOKIE;
use reqwest::{Client, Method, StatusCode};
use std::sync::Arc;

mod support;
use support::{
    Answer, Browser, ClientWebServer, MEMORY_KIBIBYTES, PASSES, Server, encrypted_to_tenant,
    start_server, start_server_with,
};

const EMAIL: &str = "ana@example.com";
const PASSWORD: &str = "correct horse battery staple";
const SESSION_COOKIE: &str = "__Secure-hodor_session";

/// One of the two tenants, with its person and its administrator.
struct Tenant {
    slug: &'static str,
    context: TenantContext,
    /// The person with the shared email address and password.
    ana: UserId,
    administrator: UserId,
    administrator_token: String,
}

async fn create_tenant(database: &TestDatabase, slug: &'static str) -> Tenant {
    create_tenant_with(database, slug, false).await
}

/// A tenant made as [`create_tenant`] makes one; `system` makes it the
/// system tenant, whose slug must be `system`.
async fn create_tenant_with(database: &TestDatabase, slug: &'static str, system: bool) -> Tenant {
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
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            open_registration: true,
            system,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let context = TenantContext::assume(created.id());

    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    let mut people = Vec::new();
    for email in [EMAIL, "root@example.com"] {
        let user = identity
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
            .expect("user");
        people.push(user.id());
    }
    let (ana, administrator) = (people[0], people[1]);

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
    let password = Secret::from(PASSWORD.to_owned());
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
            password: &password,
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

    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &context,
            administrator,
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
        administrator,
        "cross-tenant suite",
        std::time::Duration::from_secs(1800)
            .try_into()
            .expect("duration"),
        Caller::system(),
    )
    .await
    .expect("token");

    Tenant {
        slug,
        context,
        ana,
        administrator,
        administrator_token: secret.expose().to_owned(),
    }
}

struct World {
    database: TestDatabase,
    server: Server,
    acme: Tenant,
    globex: Tenant,
}

async fn world() -> World {
    world_with(&[]).await
}

async fn world_with(settings: &[(&str, &str)]) -> World {
    let database = TestDatabase::start().await;
    let acme = create_tenant(&database, "acme").await;
    let globex = create_tenant(&database, "globex").await;
    let server = if settings.is_empty() {
        start_server(&database).await
    } else {
        start_server_with(&database, settings).await
    };
    World {
        database,
        server,
        acme,
        globex,
    }
}

impl World {
    /// A request to a tenant's administration interface with a token.
    async fn admin(
        &self,
        tenant: &Tenant,
        token: &str,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let url = format!(
            "{}/tenants/{}/api/v1/administration{path}",
            self.server.base, tenant.slug
        );
        let mut request = Client::new().request(method, url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (
            status,
            response.json().await.unwrap_or(serde_json::Value::Null),
        )
    }

    /// Replaces a document of the tenant that requires `If-Match`: reads
    /// its `ETag` with `token`, then puts `body` with it.
    async fn replace(
        &self,
        tenant: &Tenant,
        token: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let url = format!(
            "{}/tenants/{}/api/v1/administration{path}",
            self.server.base, tenant.slug
        );
        let read = Client::new()
            .get(&url)
            .bearer_auth(token)
            .send()
            .await
            .expect("read");
        let mut request = Client::new().put(&url).bearer_auth(token).json(&body);
        if let Some(tag) = read.headers().get(reqwest::header::ETAG) {
            request = request.header(reqwest::header::IF_MATCH, tag.clone());
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (
            status,
            response.json().await.unwrap_or(serde_json::Value::Null),
        )
    }

    /// A request carrying a session cookie that the caller chose, whatever
    /// a browser would have sent.
    async fn with_session_cookie(
        &self,
        tenant: &Tenant,
        method: Method,
        path: &str,
        cookie: &str,
        csrf_token: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let url = format!(
            "{}/tenants/{}/interaction{path}",
            self.server.base, tenant.slug
        );
        let mut request = Client::new()
            .request(method, url)
            .header(COOKIE, format!("{SESSION_COOKIE}={cookie}"));
        if let Some(token) = csrf_token {
            request = request.header("x-csrf-token", token);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (
            status,
            response.json().await.unwrap_or(serde_json::Value::Null),
        )
    }

    /// The token in the newest link sent to the shared address in a tenant.
    async fn newest_link_token(&self, tenant: &Tenant) -> String {
        let link: String = sqlx::query_scalar(
            "SELECT variables->>'link' FROM notification.message
             WHERE tenant_id = $1 AND variables ? 'link'
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(tenant.context.tenant_id().as_uuid())
        .fetch_one(self.database.owner())
        .await
        .expect("a message with a link");
        link.split_once("#token=").expect("token").1.to_owned()
    }

    /// Does the worker's part: turns every waiting event into an audit
    /// record.
    async fn record_events(&self) {
        let audit = AuditService::new(
            Arc::new(self.database.app().clone()),
            Arc::new(PgAuditLog),
            Arc::new(Sha256Digest),
            Arc::new(SystemClock),
        );
        let dispatcher = OutboxDispatcher::new(
            self.database.platform().clone(),
            self.database.app().clone(),
            vec![Arc::new(AuditHandler::new(audit))],
        );
        while dispatcher
            .dispatch_batch(100)
            .await
            .expect("dispatch")
            .delivered
            > 0
        {}
    }

    async fn post(
        &self,
        tenant: &Tenant,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        Browser::new(&self.server)
            .send(
                Method::POST,
                &format!("/tenants/{}/interaction/{path}", tenant.slug),
                Some(body),
            )
            .await
    }
}

/// Signs the shared person in to a tenant and returns the browser, its
/// session's identifier and its CSRF token.
async fn signed_in(world: &World, tenant: &Tenant) -> (Browser, String, String) {
    let mut browser = Browser::new(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, body) = browser
        .send(
            Method::GET,
            &format!("/tenants/{}/interaction/session", tenant.slug),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let session = body["session_id"].as_str().expect("session").to_owned();
    let csrf = body["csrf_token"].as_str().expect("token").to_owned();
    (browser, session, csrf)
}

#[tokio::test]
async fn a_session_of_one_tenant_is_no_session_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (browser, session, csrf) = signed_in(&world, acme).await;
    let (other_browser, other_session, _) = signed_in(&world, globex).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();

    // Every route for a signed-in person, with Acme's cookie and Acme's
    // CSRF token, presented to Globex.
    let end_one = format!("/sessions/{session}");
    let end_theirs = format!("/sessions/{other_session}");
    let sign_out_one = format!("/sessions/{session}/applications/{}", UserId::generate());
    let unlink_one = format!("/links/{}", UserId::generate());
    let routes = [
        (Method::GET, "/session"),
        (Method::GET, "/sign-ins"),
        (Method::GET, "/devices"),
        (Method::PUT, "/devices/current/trust"),
        (
            Method::DELETE,
            "/devices/00000000-0000-0000-0000-000000000000",
        ),
        (Method::GET, "/sessions"),
        (Method::DELETE, "/sessions"),
        (Method::DELETE, end_one.as_str()),
        // Even naming a session that does exist in Globex.
        (Method::DELETE, end_theirs.as_str()),
        (Method::DELETE, sign_out_one.as_str()),
        (Method::GET, "/consents/history"),
        (Method::GET, "/links"),
        (Method::POST, "/links/google"),
        (Method::POST, "/links/google/callback"),
        (Method::DELETE, unlink_one.as_str()),
        (Method::DELETE, "/session"),
    ];
    for (method, path) in &routes {
        let (status, body) = world
            .with_session_cookie(globex, method.clone(), path, &cookie, Some(&csrf))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(body["code"], "session.not_authenticated", "{method} {path}");
    }

    // Both people are still signed in where they signed in, as themselves.
    let (status, body) = world
        .with_session_cookie(acme, Method::GET, "/session", &cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user_id"], acme.ana.to_string());
    let other_cookie = &other_browser.cookies[SESSION_COOKIE];
    let (status, body) = world
        .with_session_cookie(globex, Method::GET, "/session", other_cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user_id"], globex.ana.to_string());
    assert_ne!(
        acme.ana, globex.ana,
        "the same address, two different people"
    );
}

#[tokio::test]
async fn a_sign_in_started_in_one_tenant_cannot_be_continued_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let mut browser = Browser::new(&world.server);
    let (status, _) = browser
        .send(Method::POST, "/tenants/acme/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(serde_json::json!({ "identifier": EMAIL })),
        )
        .await;
    assert_eq!(body["step"], "password");

    // The same browser, cookie and CSRF token, on Globex's paths. The
    // password is right in Globex too.
    for (method, path, body) in [
        (Method::GET, "/sign-in", None),
        (
            Method::POST,
            "/sign-in/steps/password",
            Some(serde_json::json!({ "password": PASSWORD })),
        ),
        (
            Method::POST,
            "/sign-in/steps/identifier",
            Some(serde_json::json!({ "identifier": EMAIL })),
        ),
        (Method::DELETE, "/sign-in", None),
    ] {
        let (status, answer) = browser
            .send(
                method.clone(),
                &format!("/tenants/{}/interaction{path}", globex.slug),
                body,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(
            answer["code"], "authentication.transaction_not_found",
            "{method} {path}"
        );
    }
    assert!(!browser.cookies.contains_key(SESSION_COOKIE));

    // It continues where it belongs, and signs Acme's person in.
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(serde_json::json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(body["status"], "completed");
    let (_, body) = browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(body["user_id"], acme.ana.to_string());
}

#[tokio::test]
async fn an_administrators_token_is_refused_by_every_operation_of_another_tenant() {
    // With keys and the certificate authority on, so that every operation
    // the interface has is routed.
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (status, document) = world
        .admin(acme, "", Method::GET, "/openapi.json", None)
        .await;
    assert_eq!(status, StatusCode::OK);

    let mut tried = 0;
    for (template, methods) in document["paths"].as_object().expect("paths") {
        for method in methods.as_object().expect("operations").keys() {
            // Name things that exist in Globex, so that only the token is
            // wrong.
            let path = template
                .replace("{user_id}", &globex.ana.to_string())
                .replace("{device_id}", &globex.ana.to_string())
                .replace("{session_id}", &globex.ana.to_string())
                .replace("{provider_id}", &globex.ana.to_string())
                .replace("{key_set}", "sig")
                .replace("{version_id}", &globex.ana.to_string())
                .replace("{application_id}", &globex.ana.to_string())
                .replace("{client_id}", &globex.ana.to_string())
                .replace("{claim_mapper_id}", &globex.ana.to_string())
                .replace("{secret_id}", &globex.ana.to_string())
                .replace("{key_id}", "a-key")
                .replace("{resource_server_id}", &globex.ana.to_string())
                .replace("{group_id}", &globex.ana.to_string())
                .replace("{organization_id}", &globex.ana.to_string())
                .replace("{unit_id}", &globex.ana.to_string())
                .replace("{invitation_id}", &globex.ana.to_string())
                .replace("{permission}", "document:read")
                .replace("{role}", "editor")
                .replace("{number}", "1")
                .replace("{simulation_id}", &globex.ana.to_string())
                .replace("{service_account_id}", &globex.ana.to_string())
                .replace("{agent_id}", &globex.ana.to_string())
                .replace("{endpoint_id}", &globex.ana.to_string())
                .replace("{delivery_id}", &globex.ana.to_string())
                .replace("{api_key_id}", &globex.ana.to_string())
                .replace("{entry_id}", &globex.ana.to_string())
                .replace("{trust_domain_id}", &globex.ana.to_string())
                .replace("{intermediate_id}", &globex.ana.to_string())
                .replace("{authority_id}", &globex.ana.to_string())
                .replace("{token_id}", &globex.ana.to_string())
                .replace("{issuer_id}", &globex.ana.to_string())
                .replace("{type_id}", &globex.ana.to_string())
                .replace("{request_id}", &globex.ana.to_string())
                .replace("{grant_id}", &globex.ana.to_string())
                .replace("{acceptance_id}", &globex.ana.to_string())
                .replace("{audit_stream_id}", &globex.ana.to_string())
                .replace("{domain_id}", &globex.ana.to_string())
                .replace("{rule_id}", &globex.ana.to_string())
                .replace("{template}", "email_verification")
                .replace("{language}", "en")
                .replace("{name}", "department");
            let method: Method = method.to_uppercase().parse().expect("method");
            let (status, body) = world
                .admin(
                    globex,
                    &acme.administrator_token,
                    method.clone(),
                    &path,
                    Some(serde_json::json!({ "email": "new@example.com", "reason": "x" })),
                )
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {template}");
            assert_eq!(
                body["code"], "admin.not_authenticated",
                "{method} {template}"
            );
            tried += 1;
        }
    }
    assert_eq!(tried, 306, "every documented operation was tried");

    // The token is good where it belongs, and nothing happened in Globex:
    // it has its two users, both active.
    let (status, _) = world
        .admin(acme, &acme.administrator_token, Method::GET, "/users", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, users) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/users",
            None,
        )
        .await;
    let statuses: Vec<&str> = users["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|user| user["status"].as_str())
        .collect();
    assert_eq!(statuses, ["active", "active"]);
}

#[tokio::test]
async fn an_administrator_cannot_reach_another_tenants_users_or_sessions_by_naming_them() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (browser, session, _) = signed_in(&world, acme).await;
    let token = &globex.administrator_token;

    // Globex's administrator, with a good token, names Acme's person and
    // Acme's session.
    for (method, path, body, code) in [
        (
            Method::GET,
            format!("/users/{}", acme.ana),
            None,
            "identity.user_not_found",
        ),
        (
            Method::POST,
            format!("/users/{}:suspend", acme.ana),
            Some(serde_json::json!({ "reason": "not mine to suspend" })),
            "identity.user_not_found",
        ),
        (
            Method::GET,
            format!("/users/{}/sessions", acme.ana),
            None,
            "identity.user_not_found",
        ),
        (
            Method::DELETE,
            format!("/sessions/{session}"),
            None,
            "session.not_found",
        ),
    ] {
        let (status, answer) = world
            .admin(globex, token, method.clone(), &path, body)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(answer["code"], code, "{method} {path}");
    }

    // Acme's person is still active and still signed in.
    let (_, user) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/users/{}", acme.ana),
            None,
        )
        .await;
    assert_eq!(user["status"], "active");
    let cookie = &browser.cookies[SESSION_COOKIE];
    let (status, _) = world
        .with_session_cookie(acme, Method::GET, "/session", cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn one_tenants_standard_claims_are_out_of_reach_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The same address in both tenants, each with claims of its own.
    for (tenant, name) in [(acme, "Ana of Acme"), (globex, "Ana of Globex")] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                &format!("/users/{}/claims", tenant.ana),
                Some(serde_json::json!({ "nickname": name, "phone_number": "+15555550100" })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    // Globex's administrator names Acme's person, to read or to replace.
    for method in [Method::GET, Method::PUT] {
        let path = if method == Method::GET {
            format!("/users/{}", acme.ana)
        } else {
            format!("/users/{}/claims", acme.ana)
        };
        let (status, answer) = world
            .admin(
                globex,
                &globex.administrator_token,
                method.clone(),
                &path,
                Some(serde_json::json!({ "nickname": "taken over" })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(answer["code"], "identity.user_not_found");
    }

    // Acme's session reads and changes no profile at Globex.
    let (browser, _, csrf) = signed_in(&world, acme).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();
    for method in [Method::GET, Method::PUT] {
        let (status, body) = world
            .with_session_cookie(globex, method.clone(), "/profile", &cookie, Some(&csrf))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(body["code"], "session.not_authenticated");
    }
    let (status, own) = world
        .with_session_cookie(acme, Method::GET, "/profile", &cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["claims"]["nickname"], "Ana of Acme");

    // Each person keeps their own.
    for (tenant, name) in [(acme, "Ana of Acme"), (globex, "Ana of Globex")] {
        let (_, user) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                &format!("/users/{}", tenant.ana),
                None,
            )
            .await;
        assert_eq!(user["claims"]["nickname"], name);
    }
}

#[tokio::test]
async fn one_tenants_custom_attributes_are_out_of_reach_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The same name in both tenants, of another type in each, with a value
    // of its own.
    for (tenant, definition, value) in [
        (
            acme,
            serde_json::json!({ "type": "text", "editable_by": "person" }),
            serde_json::json!("Sales"),
        ),
        (
            globex,
            serde_json::json!({ "type": "integer", "editable_by": "person" }),
            serde_json::json!(7),
        ),
    ] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                "/custom-attributes/department",
                Some(definition),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                &format!("/users/{}/attributes", tenant.ana),
                Some(serde_json::json!({ "department": value })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    // Globex's administrator names Acme's person.
    let (status, answer) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::PUT,
            &format!("/users/{}/attributes", acme.ana),
            Some(serde_json::json!({ "department": 9 })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer["code"], "identity.user_not_found");

    // Acme's session reads and changes no attribute at Globex.
    let (browser, _, csrf) = signed_in(&world, acme).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();
    for method in [Method::GET, Method::PUT] {
        let (status, body) = world
            .with_session_cookie(globex, method.clone(), "/attributes", &cookie, Some(&csrf))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(body["code"], "session.not_authenticated");
    }
    let (status, own) = world
        .with_session_cookie(acme, Method::GET, "/attributes", &cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(
        own["attributes"],
        serde_json::json!([{
            "name": "department", "display_name": "department", "type": "text",
            "max_length": 200, "required": false, "editable": true, "value": "Sales"
        }])
    );

    // Each person keeps their own, and the database holds each tenant's
    // schema apart.
    for (tenant, value) in [
        (acme, serde_json::json!("Sales")),
        (globex, serde_json::json!(7)),
    ] {
        let (_, user) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                &format!("/users/{}", tenant.ana),
                None,
            )
            .await;
        assert_eq!(user["attributes"]["department"], value);
        let (_, listed) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/custom-attributes",
                None,
            )
            .await;
        assert_eq!(listed["items"].as_array().map(Vec::len), Some(1));
    }
}

#[tokio::test]
async fn a_link_sent_in_one_tenant_does_not_work_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let new_password = "a different long passphrase";

    // A recovery link for Acme's person. The same address has an account
    // in Globex, with the same password.
    let (status, _) = world
        .post(acme, "recovery", serde_json::json!({ "email": EMAIL }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let recovery = world.newest_link_token(acme).await;
    let (status, body) = world
        .post(
            globex,
            "recovery/complete",
            serde_json::json!({ "token": recovery, "password": new_password }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "authentication.verification_token_invalid");

    // A registration link for an address that has no account in either.
    let (status, _) = world
        .post(
            acme,
            "registration",
            serde_json::json!({ "email": "bia@example.com" }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let registration = world.newest_link_token(acme).await;
    let (status, body) = world
        .post(
            globex,
            "registration/complete",
            serde_json::json!({ "token": registration, "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "authentication.verification_token_invalid");

    // Nothing changed in Globex: the old password still signs its person
    // in, and nobody was registered there.
    let (_, body) = Browser::new(&world.server)
        .sign_in(globex.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(body["status"], "completed");
    let (_, body) = Browser::new(&world.server)
        .sign_in(globex.slug, "bia@example.com", PASSWORD)
        .await;
    assert_eq!(body["status"], "rejected");

    // Both links still work where they belong, and sign the person in
    // there.
    let (status, body) = world
        .post(
            acme,
            "recovery/complete",
            serde_json::json!({ "token": recovery, "password": new_password }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "completed", "{body}");
    let (status, body) = world
        .post(
            acme,
            "registration/complete",
            serde_json::json!({ "token": registration, "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "completed", "{body}");
    // And changing the password in Acme changed nothing in Globex.
    let (_, body) = Browser::new(&world.server)
        .sign_in(globex.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(body["status"], "completed");
    let (_, body) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(body["status"], "rejected");
}

#[tokio::test]
async fn being_locked_out_in_one_tenant_does_not_lock_the_same_address_out_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);

    // Wrong passwords for the shared address in Acme until it is limited.
    let mut limited = false;
    for _ in 0..4 {
        let mut browser = Browser::new(&world.server);
        for _ in 0..3 {
            let (status, body) = browser.sign_in(acme.slug, EMAIL, "not the password").await;
            if status == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(body["code"], "authentication.too_many_attempts");
                limited = true;
            }
        }
    }
    assert!(limited, "the address was locked out in Acme");
    let (status, _) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "even the right password waits in Acme"
    );

    // The person with the same address in Globex signs in at once.
    let (status, body) = Browser::new(&world.server)
        .sign_in(globex.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "completed");
}

#[tokio::test]
async fn one_tenants_users_and_audit_log_name_nothing_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Something happens in each tenant, by each administrator.
    for tenant in [acme, globex] {
        let (status, _) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/users",
                Some(serde_json::json!({ "email": format!("new@{}.example", tenant.slug) })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    world.record_events().await;

    for (tenant, other) in [(acme, globex), (globex, acme)] {
        let token = &tenant.administrator_token;
        let (_, users) = world
            .admin(tenant, token, Method::GET, "/users", None)
            .await;
        let (_, log) = world
            .admin(tenant, token, Method::GET, "/audit-records?limit=200", None)
            .await;
        let (users, log) = (users.to_string(), log.to_string());

        // Its own people and its own administrator's doings are there.
        assert!(users.contains(&tenant.ana.to_string()));
        assert!(users.contains(&format!("new@{}.example", tenant.slug)));
        assert!(log.contains(&tenant.administrator.to_string()));
        assert!(log.contains("identity.user_created"));

        // Nothing of the other tenant is: not its people, not its
        // administrator, not its own identifier.
        for foreign in [
            other.ana.to_string(),
            other.administrator.to_string(),
            other.context.tenant_id().to_string(),
            format!("new@{}.example", other.slug),
        ] {
            assert!(!users.contains(&foreign), "{} lists {foreign}", tenant.slug);
            assert!(
                !log.contains(&foreign),
                "{}'s log names {foreign}",
                tenant.slug
            );
        }
    }
}

#[tokio::test]
async fn a_search_or_an_export_of_the_audit_log_never_reaches_another_tenant() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        let (status, _) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/users",
                Some(serde_json::json!({ "email": format!("new@{}.example", tenant.slug) })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    world.record_events().await;

    for (tenant, other) in [(acme, globex), (globex, acme)] {
        let token = &tenant.administrator_token;
        let administrator = format!("user:{}", tenant.administrator);
        let others = format!("user:{}", other.administrator);
        // Searched by its own administrator: found, with the address the
        // request came from.
        let (status, mine) = world
            .admin(
                tenant,
                token,
                Method::GET,
                &format!("/audit-records?filter[actor]={administrator}&filter[action]=identity.*"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{mine}");
        let items = mine["items"].as_array().expect("items");
        assert!(!items.is_empty());
        assert!(items.iter().all(|record| {
            record["action"]
                .as_str()
                .is_some_and(|action| action.starts_with("identity."))
        }));
        assert!(
            items
                .iter()
                .any(|record| record["action"] == "identity.user_created")
        );
        assert!(
            items.iter().all(|record| record["address"] == "127.0.0.1"),
            "{mine}"
        );

        // Every filter that would match the other tenant's records finds
        // nothing: its administrator, its users, the address they share.
        for query in [
            format!("filter[actor]={others}"),
            format!("filter[target]={}", other.ana),
            format!("filter[actor]={others}&filter[address]=127.0.0.0/8"),
            format!("filter[actor]={others}&sort=-sequence&cursor=-1000000"),
        ] {
            let (status, found) = world
                .admin(
                    tenant,
                    token,
                    Method::GET,
                    &format!("/audit-records?{query}"),
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{query}: {found}");
            assert_eq!(found["items"], serde_json::json!([]), "{query}");
        }

        // The export holds the tenant's own chain, and nothing of the
        // other's.
        let url = format!(
            "{}/tenants/{}/api/v1/administration/audit-records/export",
            world.server.base, tenant.slug
        );
        let export = reqwest::Client::new()
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .expect("response");
        assert_eq!(export.status(), StatusCode::OK);
        assert_eq!(
            export
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some("application/x-ndjson")
        );
        let body = export.text().await.expect("text");
        assert!(body.contains(&tenant.context.tenant_id().to_string()));
        for foreign in [
            other.ana.to_string(),
            other.administrator.to_string(),
            other.context.tenant_id().to_string(),
        ] {
            assert!(
                !body.contains(&foreign),
                "{}'s export names {foreign}",
                tenant.slug
            );
        }
    }
}

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";

#[tokio::test]
async fn a_tenants_key_set_names_none_of_another_tenants_keys() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let key_set = |tenant: &Tenant| {
        let url = format!("{}/tenants/{}/oauth2/jwks", world.server.base, tenant.slug);
        async move {
            let response = Client::new().get(url).send().await.expect("response");
            assert_eq!(response.status(), StatusCode::OK);
            let body: serde_json::Value = response.json().await.expect("JSON");
            body["keys"]
                .as_array()
                .expect("keys")
                .iter()
                .map(|key| key["kid"].as_str().expect("kid").to_owned())
                .collect::<Vec<_>>()
        }
    };
    // The first read gives each tenant keys of its own.
    let (first_acme, first_globex) = (key_set(acme).await, key_set(globex).await);
    assert!(first_acme.iter().all(|key| !first_globex.contains(key)));

    let mut made = Vec::new();
    for tenant in [acme, globex] {
        let (status, version) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/keys/sig:rotate",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{version}");
        made.push(version["id"].as_str().expect("id").to_owned());
    }
    let (acme_keys, globex_keys) = (key_set(acme).await, key_set(globex).await);
    assert!(acme_keys.contains(&made[0]) && !acme_keys.contains(&made[1]));
    assert!(globex_keys.contains(&made[1]) && !globex_keys.contains(&made[0]));

    // Acme's administrator cannot rotate or revoke Globex's keys, and a
    // version of Acme's is not found in Globex.
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::POST,
            &format!("/keys/sig/versions/{}:revoke", made[1]),
            Some(serde_json::json!({ "reason": "not mine" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::POST,
            &format!("/keys/sig/versions/{}:revoke", made[0]),
            Some(serde_json::json!({ "reason": "not ours" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "keys.version_not_found");
    assert!(
        key_set(acme).await.contains(&made[0]),
        "Acme's key is untouched"
    );
}

/// A code of an authenticator application with this secret, for a moment
/// `steps` periods of thirty seconds from now. The server's window takes
/// one period either way, and refuses a period it has seen.
fn application_code(secret: &[u8], steps: i64) -> String {
    use hodor_adapters_crypto::AwsLcHmacSha1;
    use hodor_credential::api::totp_code_at;
    let moment = hodor_kernel::Clock::now(&SystemClock) + time::Duration::seconds(30 * steps);
    totp_code_at(&AwsLcHmacSha1, secret, moment)
}

/// Puts an authenticator application in use for the signed-in person, the
/// way the person's own pages do, and answers its secret and the recovery
/// codes that came with it.
async fn enroll_application(browser: &mut Browser, tenant: &Tenant) -> (Vec<u8>, Vec<String>) {
    let base = format!(
        "/tenants/{}/interaction/factors/authenticator-application",
        tenant.slug
    );
    let (status, begun) = browser.send(Method::POST, &base, None).await;
    assert_eq!(status, StatusCode::CREATED, "{begun}");
    let secret = support::base32(begun["secret"].as_str().expect("secret"));
    let (status, confirmed) = browser
        .send(
            Method::POST,
            &format!("{base}/confirmation"),
            Some(serde_json::json!({ "code": application_code(&secret, 0) })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    let codes = confirmed["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|code| code.as_str().expect("code").to_owned())
        .collect();
    (secret, codes)
}

/// Registers a WebAuthn credential for the signed-in person with a
/// software authenticator, and answers the credential's identifier.
async fn register_key(
    browser: &mut Browser,
    tenant: &Tenant,
    authenticator: &hodor_adapters_crypto::testing::webauthn::SoftwareAuthenticator,
    passkey: bool,
) -> String {
    let base = format!(
        "/tenants/{}/interaction/webauthn/registrations",
        tenant.slug
    );
    let (status, begun) = browser
        .send(
            Method::POST,
            &base,
            Some(serde_json::json!({ "passkey": passkey })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{begun}");
    let registration = begun["registration_id"].as_str().expect("registration");
    let (status, made) = browser
        .send(
            Method::POST,
            &format!("{base}/{registration}"),
            Some(authenticator.register(&begun["public_key"])),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    made["id"].as_str().expect("id").to_owned()
}

/// Signs the shared person in up to the step after the password.
async fn waiting_after_password(world: &World, tenant: &Tenant) -> (Browser, serde_json::Value) {
    let mut browser = Browser::new(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    (browser, body)
}

#[tokio::test]
async fn an_authenticator_application_and_recovery_codes_of_one_tenant_mean_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);

    // In Acme the application is in use, and a recovery code stands in for
    // its code.
    let (mut browser, _, _) = signed_in(&world, acme).await;
    let (acme_secret, acme_codes) = enroll_application(&mut browser, acme).await;
    let (mut browser, body) = waiting_after_password(&world, acme).await;
    assert_eq!(body["step"], "totp", "{body}");
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/recovery_code",
            Some(serde_json::json!({ "code": acme_codes[0] })),
        )
        .await;
    assert_eq!(body["status"], "completed", "{body}");

    // Globex knows nothing of it: the same person signs in with the
    // password alone.
    let (mut browser, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (_, session) = browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(session["methods"], serde_json::json!(["password"]));

    // With an application of its own, Globex asks for a code, and refuses
    // Acme's codes and Acme's recovery codes.
    let (globex_secret, _) = enroll_application(&mut browser, globex).await;
    assert_ne!(acme_secret, globex_secret);
    let (mut browser, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["step"], "totp", "{body}");
    for (step, code) in [
        ("recovery_code", acme_codes[1].clone()),
        ("totp", application_code(&acme_secret, 1)),
    ] {
        let (status, body) = browser
            .send(
                Method::POST,
                &format!("/tenants/globex/interaction/sign-in/steps/{step}"),
                Some(serde_json::json!({ "code": code })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "rejected", "{step}: {body}");
    }

    // The factors of a person are reached only in their own tenant.
    let path = |user: UserId| format!("/users/{}/factors", user.as_uuid());
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::GET,
            &path(globex.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::DELETE,
            &format!("{}/authenticator-application", path(acme.ana)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "identity.user_not_found");

    // Acme is as it was: its application in use, nine codes left, and the
    // codes Globex refused still good here.
    let (status, factors) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &path(acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{factors}");
    assert_eq!(factors["authenticator_application"]["in_use"], true);
    assert_eq!(factors["recovery_codes"]["remaining"], 9);
    let (mut browser, _) = waiting_after_password(&world, acme).await;
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/recovery_code",
            Some(serde_json::json!({ "code": acme_codes[1] })),
        )
        .await;
    assert_eq!(body["status"], "completed", "{body}");
}

#[tokio::test]
async fn a_passkey_or_a_security_key_of_one_tenant_is_refused_by_another() {
    use hodor_adapters_crypto::testing::webauthn::SoftwareAuthenticator;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The relying party of the server, as `HODOR_PUBLIC_URL` leaves it.
    let origin = "http://localhost:8080";
    let passkey = SoftwareAuthenticator::passkey(origin);
    let acme_key = SoftwareAuthenticator::new(origin);
    let globex_key = SoftwareAuthenticator::new(origin);

    let (mut browser, _, _) = signed_in(&world, acme).await;
    register_key(&mut browser, acme, &passkey, true).await;
    let acme_key_id = register_key(&mut browser, acme, &acme_key, false).await;
    let (mut browser, _, _) = signed_in(&world, globex).await;
    register_key(&mut browser, globex, &globex_key, false).await;

    let with_passkey = |tenant: &'static str| {
        let mut browser = Browser::new(&world.server);
        let passkey = &passkey;
        async move {
            browser
                .send(
                    Method::POST,
                    &format!("/tenants/{tenant}/interaction/sign-in"),
                    None,
                )
                .await;
            let (_, options) = browser
                .send(
                    Method::POST,
                    &format!("/tenants/{tenant}/interaction/sign-in/steps/passkey/options"),
                    None,
                )
                .await;
            let (_, body) = browser
                .send(
                    Method::POST,
                    &format!("/tenants/{tenant}/interaction/sign-in/steps/passkey"),
                    Some(passkey.answer(&options["public_key"])),
                )
                .await;
            body
        }
    };
    assert_eq!(with_passkey("acme").await["status"], "completed");
    let refused = with_passkey("globex").await;
    assert_eq!(refused["status"], "rejected", "{refused}");
    assert_eq!(refused["step"], "identifier", "{refused}");

    // Globex offers only its own key, and refuses Acme's key's answer.
    let (mut browser, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["step"], "webauthn", "{body}");
    let (_, options) = browser
        .send(
            Method::POST,
            "/tenants/globex/interaction/sign-in/steps/webauthn/options",
            None,
        )
        .await;
    let offered: Vec<&str> = options["public_key"]["allowCredentials"]
        .as_array()
        .expect("credentials")
        .iter()
        .map(|credential| credential["id"].as_str().expect("id"))
        .collect();
    assert_eq!(offered, vec![globex_key.credential_id().as_str()]);
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/globex/interaction/sign-in/steps/webauthn",
            Some(acme_key.answer(&options["public_key"])),
        )
        .await;
    assert_eq!(body["status"], "rejected", "{body}");

    // Globex's administrator cannot remove Acme's key by naming it.
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::DELETE,
            &format!("/users/{}/factors/keys/{acme_key_id}", globex.ana.as_uuid()),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "credential.webauthn_credential_not_found");

    // Acme's key still answers in Acme.
    let (mut browser, body) = waiting_after_password(&world, acme).await;
    assert_eq!(body["step"], "webauthn", "{body}");
    let (_, options) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/webauthn/options",
            None,
        )
        .await;
    let (_, body) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/webauthn",
            Some(acme_key.answer(&options["public_key"])),
        )
        .await;
    assert_eq!(body["status"], "completed", "{body}");
}

#[tokio::test]
async fn one_tenants_assurance_levels_are_not_another_tenants() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let levels = serde_json::json!({ "levels": [
        { "acr": "urn:hodor:acr:mfa", "requirement": "multi_factor" },
        { "acr": "urn:acme:strong", "requirement": "phishing_resistant" },
    ] });
    let (status, body) = world
        .replace(
            acme,
            &acme.administrator_token,
            "/assurance-levels",
            levels.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::PUT,
            "/assurance-levels",
            Some(levels),
        )
        .await;
    // Refused before If-Match is asked for.
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let supported = |tenant: &'static str| {
        let url = format!(
            "{}/tenants/{tenant}/.well-known/openid-configuration",
            world.server.base
        );
        async move {
            let body: serde_json::Value = Client::new()
                .get(url)
                .send()
                .await
                .expect("response")
                .json()
                .await
                .expect("JSON");
            body["acr_values_supported"].clone()
        }
    };
    assert_eq!(
        supported("acme").await,
        serde_json::json!(["urn:hodor:acr:mfa", "urn:acme:strong"])
    );
    assert_eq!(
        supported("globex").await,
        serde_json::json!(["urn:hodor:acr:single-factor", "urn:hodor:acr:mfa"])
    );
}

const REDIRECT: &str = "https://billing.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const AUDIENCE: &str = "https://api.billing.example.com";

/// A third-party application of a tenant, with a resource server and a
/// confidential client allowed a code, refresh tokens and a token for
/// itself. Answers the client's identifier and its secret.
async fn third_party_client(world: &World, tenant: &Tenant) -> (String, String) {
    client_of(world, tenant, false).await
}

/// As [`third_party_client`], for an application of the tenant's own, whose
/// people are never asked for consent.
async fn first_party_client(world: &World, tenant: &Tenant) -> (String, String) {
    client_of(world, tenant, true).await
}

async fn client_of(world: &World, tenant: &Tenant, first_party: bool) -> (String, String) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, CreateResourceServer, GrantType, ResourceServerSettings, ScopeDefinition,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Billing".to_owned(),
                first_party,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    applications
        .create_resource_server(
            &tenant.context,
            CreateResourceServer {
                application_id: application.id(),
                audience: AUDIENCE.to_owned(),
                settings: ResourceServerSettings {
                    name: "Invoices".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "invoices:read".to_owned(),
                        description: "Read your invoices".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    let mut settings = ClientSettings::new(
        "Billing web",
        ClientType::Confidential,
        vec![
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
        ],
        vec![REDIRECT.to_owned()],
    );
    settings.allowed_scopes = vec![
        "openid".to_owned(),
        "offline_access".to_owned(),
        "invoices:read".to_owned(),
    ];
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (
        client.id().to_string(),
        secret.expect("a secret").expose().to_owned(),
    )
}

fn authorize_path(slug: &str, client_id: &str) -> String {
    authorize_path_with(slug, client_id, &[])
}

/// As [`authorize_path`], with more parameters, such as `organization`.
fn authorize_path_with(slug: &str, client_id: &str, more: &[(&str, &str)]) -> String {
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    format!(
        "/tenants/{slug}/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("scope", "openid offline_access invoices:read"),
                ("state", "the state"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .extend_pairs(more)
            .finish()
    )
}

/// A form sent to one of a tenant's OAuth endpoints, with a client's
/// identifier and secret as Basic authentication.
async fn oauth_form(
    world: &World,
    tenant: &Tenant,
    endpoint: &str,
    client: (&str, &str),
    pairs: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let request = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/{endpoint}",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded");
    let response = if client.1.starts_with("spiffe://") {
        request.body(support::spiffe::form(
            tenant.slug,
            client.0,
            client.1,
            pairs,
        ))
    } else {
        request.basic_auth(client.0, Some(client.1)).body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        )
    }
    .send()
    .await
    .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

async fn userinfo(world: &World, tenant: &Tenant, access: &str) -> StatusCode {
    Client::new()
        .get(format!(
            "{}/tenants/{}/oauth2/userinfo",
            world.server.base, tenant.slug
        ))
        .bearer_auth(access)
        .send()
        .await
        .expect("response")
        .status()
}

/// Whether a tenant's client is told a token is active.
async fn active(world: &World, tenant: &Tenant, client: (&str, &str), token: &str) -> bool {
    let (status, body) = oauth_form(world, tenant, "introspect", client, &[("token", token)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    if body["active"] == true {
        true
    } else {
        assert_eq!(body, serde_json::json!({ "active": false }), "nothing more");
        false
    }
}

#[tokio::test]
async fn an_applications_codes_tokens_clients_and_consents_mean_nothing_in_another_tenant() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_secret) = third_party_client(&world, acme).await;
    let (globex_client, globex_secret) = third_party_client(&world, globex).await;
    let acme_pair = (acme_client.as_str(), acme_secret.as_str());
    let globex_pair = (globex_client.as_str(), globex_secret.as_str());

    // The client of Acme is no client in Globex: an error page of Hodor's,
    // never a redirect to the address it names.
    let mut stranger = Browser::not_following(&world.server);
    let (_, body) = stranger.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location, _) = stranger
        .navigate(
            Method::GET,
            &authorize_path(globex.slug, &acme_client),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None, "nothing is sent to the client's address");
    // Nor posted to it, when the request asks for `form_post`.
    let (status, location, page) = stranger
        .navigate(
            Method::GET,
            &authorize_path_with(globex.slug, &acme_client, &[("response_mode", "form_post")]),
            None,
        )
        .await;
    assert_eq!((status, location), (StatusCode::BAD_REQUEST, None));
    assert!(
        page.contains("oauth.authorization_client_unknown"),
        "{page}"
    );
    assert!(
        !page.contains("<form") && !page.contains(REDIRECT),
        "{page}"
    );

    // In Acme, the person agrees and the application gets a code.
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location, _) = browser
        .navigate(Method::GET, &authorize_path(acme.slug, &acme_client), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location.as_deref(), Some("/tenants/acme/account/consent"));
    let (status, question) = browser
        .send(Method::GET, "/tenants/acme/interaction/consent", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{question}");
    let (status, answer) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/consent",
            Some(serde_json::json!({ "decision": "allow" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, location, _) = browser
        .navigate(Method::GET, "/tenants/acme/oauth2/authorize/resume", None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    let (address, query) = location.split_once('?').expect("a query");
    assert_eq!(address, REDIRECT);
    let code = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "code")
        .expect("a code")
        .1
        .into_owned();
    let redeem = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];

    // Acme's code at Globex: with Acme's client, which Globex does not
    // know, and with Globex's own client, to which it was not issued.
    let (status, body) = oauth_form(&world, globex, "token", acme_pair, &redeem).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let (status, body) = oauth_form(&world, globex, "token", globex_pair, &redeem).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");

    // The code still redeems where it belongs, once.
    let (status, tokens) = oauth_form(&world, acme, "token", acme_pair, &redeem).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"].as_str().expect("access").to_owned();
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();

    // The access token: refused by Globex's UserInfo, not active for
    // Globex's client, and still good in Acme.
    assert_eq!(
        userinfo(&world, globex, &access).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(!active(&world, globex, globex_pair, &access).await);
    assert_eq!(userinfo(&world, acme, &access).await, StatusCode::OK);
    assert!(active(&world, acme, acme_pair, &access).await);

    // The refresh token: Globex refuses it, revokes nothing with it, and
    // does not call it active.
    let refreshing = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
    ];
    let (status, body) = oauth_form(&world, globex, "token", globex_pair, &refreshing).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
    let (status, _) = oauth_form(
        &world,
        globex,
        "revoke",
        globex_pair,
        &[("token", &refresh)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the same empty answer as for any token"
    );
    let (status, _) =
        oauth_form(&world, globex, "revoke", globex_pair, &[("token", &access)]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!active(&world, globex, globex_pair, &refresh).await);
    assert!(active(&world, acme, acme_pair, &refresh).await);
    assert!(
        active(&world, acme, acme_pair, &access).await,
        "nothing was revoked"
    );
    let (status, refreshed) = oauth_form(&world, acme, "token", acme_pair, &refreshing).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "it still refreshes in Acme: {refreshed}"
    );

    // A token for the client itself: Acme's secret means nothing in Globex.
    let itself = [
        ("grant_type", "client_credentials"),
        ("scope", "invoices:read"),
    ];
    let (status, body) = oauth_form(&world, acme, "token", acme_pair, &itself).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = oauth_form(&world, globex, "token", acme_pair, &itself).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");

    // The consent: neither the person nor the administrator of Globex can
    // withdraw it, and it still stands in Acme. The page reads the session
    // first, which gives it the session's CSRF token.
    let (status, stranger_session) = stranger
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);

    // The application signed in with Acme's session: listed there only,
    // with its history, and signed out of it from nowhere else.
    let (_, acme_session) = browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    let acme_session = acme_session["session_id"]
        .as_str()
        .expect("session")
        .to_owned();
    let (status, sessions) = browser
        .send(Method::GET, "/tenants/acme/interaction/sessions", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        sessions.to_string().contains(&acme_client),
        "listed with its session in Acme: {sessions}"
    );
    let (status, sessions) = stranger
        .send(Method::GET, "/tenants/globex/interaction/sessions", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!sessions.to_string().contains(&acme_client), "{sessions}");
    let (status, history) = stranger
        .send(
            Method::GET,
            "/tenants/globex/interaction/consents/history",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["entries"], serde_json::json!([]));
    let (status, history) = browser
        .send(
            Method::GET,
            "/tenants/acme/interaction/consents/history",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["entries"][0]["action"], "given", "{history}");
    for (session, code) in [
        (acme_session.as_str(), "session.not_found"),
        (
            stranger_session["session_id"].as_str().expect("session"),
            "oauth.application_not_signed_in",
        ),
    ] {
        let (status, body) = stranger
            .send(
                Method::DELETE,
                &format!(
                    "/tenants/globex/interaction/sessions/{session}/applications/{acme_client}"
                ),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], code);
    }
    let refreshed = refreshed["refresh_token"].as_str().expect("refresh");
    assert!(
        active(&world, acme, acme_pair, refreshed).await,
        "nothing was signed out"
    );
    let (status, body) = stranger
        .send(
            Method::DELETE,
            &format!("/tenants/globex/interaction/consents/{acme_client}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "oauth.consent_not_found");
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::DELETE,
            &format!("/users/{}/consents/{acme_client}", acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::GET,
            &format!("/users/{}/consents", acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, consents) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/users/{}/consents", acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{consents}");
    assert!(
        consents.to_string().contains(&acme_client),
        "the consent stands in Acme: {consents}"
    );
}

/// A request of the tenant's own administrator, through the
/// administration interface.
async fn call(
    world: &World,
    tenant: &Tenant,
    method: Method,
    path: String,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    world
        .admin(tenant, &tenant.administrator_token, method, &path, body)
        .await
}

#[tokio::test]
async fn one_tenants_roles_bindings_and_policies_are_invisible_and_unusable_from_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (status, application) = call(
        &world,
        acme,
        Method::POST,
        "/applications".to_owned(),
        Some(serde_json::json!({ "name": "Documents", "first_party": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{application}");
    let application = application["id"].as_str().expect("id").to_owned();
    let (status, server) = call(
        &world,
        acme,
        Method::POST,
        "/resource-servers".to_owned(),
        Some(serde_json::json!({
            "application_id": application,
            "audience": "https://api.documents.example.com",
            "name": "Documents interface",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{server}");
    let server = server["id"].as_str().expect("id").to_owned();
    let namespace = "https://api.documents.example.com";
    for (method, path, body) in [
        (
            Method::PUT,
            format!("/resource-servers/{server}/permissions/document:read"),
            serde_json::json!({ "description": "Read" }),
        ),
        (
            Method::PUT,
            format!("/resource-servers/{server}/roles/reader"),
            serde_json::json!({ "permissions": [{ "name": "document:read" }] }),
        ),
        (
            Method::POST,
            "/role-assignments".to_owned(),
            serde_json::json!({
                "principal": { "kind": "user", "id": acme.ana.to_string() },
                "role": { "namespace": namespace, "name": "reader" },
            }),
        ),
        (
            Method::PUT,
            format!("/resource-servers/{server}/binding"),
            serde_json::json!({ "engine": "native" }),
        ),
    ] {
        let (status, body) = call(&world, acme, method, path.clone(), Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
    }

    // Globex's administrator, naming Acme's resource server and Acme's
    // person, reaches nothing of them.
    for path in [
        format!("/resource-servers/{server}/permissions"),
        format!("/resource-servers/{server}/roles/reader"),
        format!("/resource-servers/{server}/binding"),
        format!("/users/{}/role-assignments", acme.ana),
    ] {
        let (status, body) = call(&world, globex, Method::GET, path.clone(), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }
    let (status, _) = call(
        &world,
        globex,
        Method::PUT,
        format!("/resource-servers/{server}/roles/reader"),
        Some(serde_json::json!({ "permissions": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &world,
        globex,
        Method::POST,
        "/role-assignments:revoke".to_owned(),
        Some(serde_json::json!({
            "principal": { "kind": "user", "id": acme.ana.to_string() },
            "role": { "namespace": namespace, "name": "reader" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A role of Globex's own cannot be given to Acme's person.
    let (status, _) = call(
        &world,
        globex,
        Method::POST,
        "/role-assignments".to_owned(),
        Some(serde_json::json!({
            "principal": { "kind": "user", "id": acme.ana.to_string() },
            "role": { "namespace": namespace, "name": "reader" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for path in ["/roles", "/bindings", "/policy-versions"] {
        let (status, body) = call(&world, globex, Method::GET, path.to_owned(), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["items"], serde_json::json!([]), "{path}");
    }

    // A policy version of Acme's is no version of Globex's.
    let (status, drafted) = call(
        &world,
        acme,
        Method::POST,
        "/policy-versions".to_owned(),
        Some(serde_json::json!({ "files": [{
            "path": "policy.rego",
            "contents": format!(
                "package hodor.tenants.t{}\n\ndefault allow := false\n",
                acme.context.tenant_id().to_string().replace('-', "")
            ),
        }] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{drafted}");
    let number = drafted["number"].as_u64().expect("number");
    let (status, _) = call(
        &world,
        globex,
        Method::GET,
        format!("/policy-versions/{number}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &world,
        globex,
        Method::POST,
        format!("/policy-versions/{number}:validate"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A directory's client of a tenant that opened SCIM: the resource server
/// `urn:hodor:scim` and a client allowed the scope `scim`. Answers a token
/// the client got for itself.
async fn scim_token(world: &World, tenant: &Tenant) -> String {
    use base64::Engine as _;
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod,
        ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType,
        ResourceServerSettings, ScopeDefinition,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "SCIM".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    applications
        .create_resource_server(
            &tenant.context,
            CreateResourceServer {
                application_id: application.id(),
                audience: "urn:hodor:scim".to_owned(),
                settings: ResourceServerSettings {
                    name: "SCIM".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "scim".to_owned(),
                        description: "Provision users and groups".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    let mut settings = ClientSettings::new(
        "Directory",
        ClientType::Confidential,
        vec![GrantType::ClientCredentials],
        Vec::new(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.allowed_scopes = vec!["scim".to_owned()];
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let basic = base64::engine::general_purpose::STANDARD.encode(format!(
        "{}:{}",
        client.id(),
        secret.expect("a secret").expose()
    ));
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .header("authorization", format!("Basic {basic}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "client_credentials"),
                    ("resource", "urn:hodor:scim"),
                    ("scope", "scim"),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("token response");
    let body: serde_json::Value = response.json().await.expect("token body");
    body["access_token"].as_str().expect("a token").to_owned()
}

/// A request to a tenant's SCIM server. Answers the status, the challenge
/// and the body.
async fn scim(
    world: &World,
    tenant: &Tenant,
    token: &str,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let mut request = Client::new()
        .request(
            method,
            format!(
                "{}/tenants/{}/scim/v2{path}",
                world.server.base, tenant.slug
            ),
        )
        .bearer_auth(token);
    if let Some(body) = body {
        request = request
            .header("content-type", "application/scim+json")
            .body(body.to_string());
    }
    let response = request.send().await.expect("response");
    let challenge = response
        .headers()
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let status = response.status();
    (
        status,
        challenge,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_scim_clients_token_and_identifiers_mean_nothing_in_another_tenant() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_token = scim_token(&world, acme).await;
    let globex_token = scim_token(&world, globex).await;
    let user = |name: &str| serde_json::json!({ "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name });
    let group = |name: &str, members: serde_json::Value| {
        serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": name,
            "members": members,
        })
    };

    // In Acme, its directory sees its person and puts them in a group.
    let (status, _, person) = scim(
        &world,
        acme,
        &acme_token,
        Method::GET,
        &format!("/Users/{}", acme.ana),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{person}");
    assert_eq!(person["userName"], EMAIL);
    let (status, _, made) = scim(
        &world,
        acme,
        &acme_token,
        Method::POST,
        "/Groups",
        Some(group(
            "finance",
            serde_json::json!([{ "value": acme.ana.to_string() }]),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let acme_group = made["id"].as_str().expect("an id").to_owned();

    // Acme's token is not authenticated by Globex, on any route.
    let ana = acme.ana.to_string();
    let patch = serde_json::json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{ "op": "replace", "path": "displayName", "value": "intruder" }]
    });
    let routes = [
        (Method::PATCH, format!("/Users/{ana}"), Some(patch.clone())),
        (Method::DELETE, format!("/Users/{ana}"), None),
        (
            Method::PATCH,
            format!("/Groups/{acme_group}"),
            Some(patch.clone()),
        ),
        (
            Method::POST,
            "/Bulk".to_owned(),
            Some(
                serde_json::json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"], "Operations": [] }),
            ),
        ),
        (Method::GET, "/ServiceProviderConfig".to_owned(), None),
        (Method::GET, "/ResourceTypes".to_owned(), None),
        (Method::GET, "/Schemas".to_owned(), None),
        (Method::GET, "/Users".to_owned(), None),
        (Method::POST, "/Users".to_owned(), Some(user("intruder"))),
        (Method::GET, format!("/Users/{ana}"), None),
        (Method::PUT, format!("/Users/{ana}"), Some(user("intruder"))),
        (Method::GET, "/Groups".to_owned(), None),
        (
            Method::POST,
            "/Groups".to_owned(),
            Some(group("intruders", serde_json::json!([]))),
        ),
        (Method::GET, format!("/Groups/{acme_group}"), None),
        (
            Method::PUT,
            format!("/Groups/{acme_group}"),
            Some(group("intruders", serde_json::json!([]))),
        ),
        (Method::DELETE, format!("/Groups/{acme_group}"), None),
    ];
    for (method, path, body) in &routes {
        let (status, challenge, answer) = scim(
            &world,
            globex,
            &acme_token,
            method.clone(),
            path,
            body.clone(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path}: {answer}"
        );
        assert_eq!(
            challenge.as_deref(),
            Some("Bearer error=\"invalid_token\""),
            "{method} {path}"
        );
        assert_eq!(answer["status"], "401");
    }

    // Globex's own directory does not find Acme's person or group by
    // naming them, and cannot make Acme's person a member.
    for (method, path, body) in [
        (Method::GET, format!("/Users/{ana}"), None),
        (Method::PATCH, format!("/Users/{ana}"), Some(patch.clone())),
        (Method::DELETE, format!("/Users/{ana}"), None),
        (
            Method::PATCH,
            format!("/Groups/{acme_group}"),
            Some(patch.clone()),
        ),
        (
            Method::PUT,
            format!("/Users/{ana}"),
            Some(user("ana.silva")),
        ),
        (Method::GET, format!("/Groups/{acme_group}"), None),
        (
            Method::PUT,
            format!("/Groups/{acme_group}"),
            Some(group("finance", serde_json::json!([]))),
        ),
        (Method::DELETE, format!("/Groups/{acme_group}"), None),
    ] {
        let (status, _, answer) =
            scim(&world, globex, &globex_token, method.clone(), &path, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
    }
    let (status, _, answer) = scim(
        &world,
        globex,
        &globex_token,
        Method::POST,
        "/Groups",
        Some(group("finance", serde_json::json!([{ "value": ana }]))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["scimType"], "invalidValue");

    // Nor in a bulk request.
    let (status, _, answer) = scim(
        &world,
        globex,
        &globex_token,
        Method::POST,
        "/Bulk",
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
            "Operations": [
                { "method": "PATCH", "path": format!("/Users/{ana}"), "data": patch },
                { "method": "DELETE", "path": format!("/Groups/{acme_group}") },
                { "method": "POST", "path": "/Groups", "bulkId": "g", "data": group("finance", serde_json::json!([{ "value": ana }])) }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let statuses: Vec<&str> = answer["Operations"]
        .as_array()
        .expect("results")
        .iter()
        .map(|result| result["status"].as_str().expect("a status"))
        .collect();
    assert_eq!(statuses, ["404", "404", "400"]);

    // Globex finds its own person by the shared address, never Acme's.
    let (status, _, found) = scim(
        &world,
        globex,
        &globex_token,
        Method::GET,
        &format!("/Users?filter=userName%20eq%20%22{EMAIL}%22"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{found}");
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"][0]["id"], globex.ana.to_string());

    // Both tenants are as they were.
    let (status, _, kept) = scim(
        &world,
        acme,
        &acme_token,
        Method::GET,
        &format!("/Groups/{acme_group}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept["displayName"], "finance");
    assert_eq!(kept["members"][0]["value"], ana);
    let (_, _, groups) = scim(&world, globex, &globex_token, Method::GET, "/Groups", None).await;
    assert_eq!(groups["totalResults"], 0);
}

/// A service account of a tenant, owned by its person, with a client of an
/// application whose resource server defines `read`, bound to it. Answers
/// the service account and the client's identifier and secret, made
/// through the tenant's own administration interface.
async fn service_account_with_a_client(
    world: &World,
    tenant: &Tenant,
) -> (String, (String, String)) {
    let token = &tenant.administrator_token;
    let (status, account) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({
                "name": "Nightly export", "owners": [tenant.ana.to_string()]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{account}");
    let account = account["id"].as_str().expect("id").to_owned();
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Exports", "first_party": true })),
        )
        .await;
    let application = application["id"].as_str().expect("id").to_owned();
    let (status, _) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application, "audience": "urn:example:exports",
                "name": "Exports", "scopes": [{ "name": "read", "description": "Read" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    support::spiffe::trust(&world.database, &tenant.context).await;
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(serde_json::json!({
                "name": "Nightly export", "type": "confidential",
                "grant_types": ["client_credentials"], "allowed_scopes": ["read"],
                "spiffe_id":support::spiffe::id(&account), "principal": account
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    (
        account,
        (
            client["id"].as_str().expect("id").to_owned(),
            client["spiffe_id"].as_str().expect("SPIFFE ID").to_owned(),
        ),
    )
}

#[tokio::test]
async fn a_service_account_of_one_tenant_and_its_tokens_mean_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (account, client) = service_account_with_a_client(&world, acme).await;
    let (_, theirs) = service_account_with_a_client(&world, globex).await;
    let (status, issued) = oauth_form(
        &world,
        acme,
        "token",
        (&client.0, &client.1),
        &[("grant_type", "client_credentials"), ("scope", "read")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = issued["access_token"].as_str().expect("a token").to_owned();
    assert!(active(&world, acme, (&client.0, &client.1), &token).await);

    // Globex's administrator names Acme's service account on every
    // operation of an item, under both kinds' paths.
    let globex_token = &globex.administrator_token;
    for (method, path) in [
        (Method::GET, format!("/service-accounts/{account}")),
        (Method::PATCH, format!("/service-accounts/{account}")),
        (Method::POST, format!("/service-accounts/{account}:disable")),
        (Method::POST, format!("/service-accounts/{account}:enable")),
        (Method::DELETE, format!("/service-accounts/{account}")),
        (Method::GET, format!("/agents/{account}")),
    ] {
        let (status, body) = world
            .admin(
                globex,
                globex_token,
                method.clone(),
                &path,
                Some(serde_json::json!({ "name": "Taken over" })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(
            body["code"], "identity.workload_not_found",
            "{method} {path}"
        );
    }
    // Nor can it make Acme's person an owner, or bind a client to Acme's
    // service account.
    let (status, body) = world
        .admin(
            globex,
            globex_token,
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Spy", "owners": [acme.ana.to_string()] })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "identity.user_not_found");
    let (_, application) = world
        .admin(
            globex,
            globex_token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Spy", "first_party": true })),
        )
        .await;
    let (status, body) = world
        .admin(
            globex,
            globex_token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Spy", "type": "confidential",
                "grant_types": ["client_credentials"], "principal": account
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["code"], "oauth.client_principal_invalid");

    // Acme's token is nothing to Globex: not active at introspection by
    // Globex's own client, not authenticated at its Authorization API.
    assert!(!active(&world, globex, (&theirs.0, &theirs.1), &token).await);
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            world.server.base, globex.slug
        ))
        .bearer_auth(&token)
        .json(&serde_json::json!({
            "subject": { "type": "user", "id": account },
            "resource": { "type": "export", "id": "1" },
            "action": "read"
        }))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Everything still works where it belongs.
    let (status, read) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/service-accounts/{account}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["status"], "active");
    assert_eq!(read["name"], "Nightly export");
    assert!(active(&world, acme, (&client.0, &client.1), &token).await);
}

/// Something a tenant's administrator creates, by its path and body.
/// Answers its identifier.
async fn created(world: &World, tenant: &Tenant, path: &str, body: serde_json::Value) -> String {
    let (status, made) = call(world, tenant, Method::POST, path.to_owned(), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{path}: {made}");
    made["id"].as_str().expect("an id").to_owned()
}

/// A resource server of the tenant's own, the same in both tenants, with a
/// `reader` role. Answers the role's namespace.
async fn reader_role(world: &World, tenant: &Tenant) -> &'static str {
    let namespace = "https://api.documents.example.com";
    let application = created(
        world,
        tenant,
        "/applications",
        serde_json::json!({ "name": "Documents", "first_party": true }),
    )
    .await;
    let server = created(
        world,
        tenant,
        "/resource-servers",
        serde_json::json!({
            "application_id": application,
            "audience": namespace,
            "name": "Documents interface",
        }),
    )
    .await;
    for (path, body) in [
        (
            format!("/resource-servers/{server}/permissions/document:read"),
            serde_json::json!({ "description": "Read" }),
        ),
        (
            format!("/resource-servers/{server}/roles/reader"),
            serde_json::json!({ "permissions": [{ "name": "document:read" }] }),
        ),
    ] {
        let (status, body) = call(world, tenant, Method::PUT, path.clone(), Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
    }
    namespace
}

#[tokio::test]
async fn one_tenants_groups_and_the_roles_they_hold_are_out_of_reach_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let namespace = reader_role(&world, acme).await;
    reader_role(&world, globex).await;

    // In Acme, `finance` is inside `staff`, Ana is in `finance`, and
    // `staff` holds the reader role.
    let staff = created(
        &world,
        acme,
        "/groups",
        serde_json::json!({ "name": "staff" }),
    )
    .await;
    let finance = created(
        &world,
        acme,
        "/groups",
        serde_json::json!({ "name": "finance" }),
    )
    .await;
    let reader = serde_json::json!({ "namespace": namespace, "name": "reader" });
    for (path, body) in [
        (
            format!("/groups/{staff}/members"),
            serde_json::json!({ "kind": "group", "id": finance }),
        ),
        (
            format!("/groups/{finance}/members"),
            serde_json::json!({ "kind": "user", "id": acme.ana.to_string() }),
        ),
        (
            "/role-assignments".to_owned(),
            serde_json::json!({ "principal": { "kind": "group", "id": staff }, "role": reader }),
        ),
    ] {
        let (status, body) = call(&world, acme, Method::POST, path.clone(), Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
    }
    let (status, groups) = call(
        &world,
        acme,
        Method::GET,
        format!("/users/{}/groups", acme.ana),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{groups}");
    assert_eq!(groups["items"].as_array().expect("items").len(), 2);

    // Globex's administrator, naming Acme's groups, finds no such group,
    // whatever it asks of them.
    for (method, path, body) in [
        (Method::GET, format!("/groups/{staff}"), None),
        (
            Method::PATCH,
            format!("/groups/{staff}"),
            Some(serde_json::json!({ "name": "taken over" })),
        ),
        (Method::DELETE, format!("/groups/{staff}"), None),
        (Method::GET, format!("/groups/{staff}/members"), None),
        (
            Method::POST,
            format!("/groups/{staff}/members"),
            Some(serde_json::json!({ "kind": "user", "id": globex.ana.to_string() })),
        ),
        (
            Method::POST,
            format!("/groups/{finance}/members:remove"),
            Some(serde_json::json!({ "kind": "user", "id": acme.ana.to_string() })),
        ),
        (
            Method::GET,
            format!("/groups/{staff}/role-assignments"),
            None,
        ),
        (
            Method::POST,
            "/role-assignments".to_owned(),
            Some(
                serde_json::json!({ "principal": { "kind": "group", "id": staff }, "role": reader }),
            ),
        ),
        (
            Method::POST,
            "/role-assignments:revoke".to_owned(),
            Some(
                serde_json::json!({ "principal": { "kind": "group", "id": staff }, "role": reader }),
            ),
        ),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert_eq!(
            answer["code"], "identity.group_not_found",
            "{method} {path}"
        );
    }
    let (status, answer) = call(
        &world,
        globex,
        Method::GET,
        format!("/users/{}/groups", acme.ana),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer["code"], "identity.user_not_found");

    // Nor can Acme's person or Acme's group become a member of a group of
    // Globex's own.
    let theirs = created(
        &world,
        globex,
        "/groups",
        serde_json::json!({ "name": "staff" }),
    )
    .await;
    for (member, code) in [
        (
            serde_json::json!({ "kind": "user", "id": acme.ana.to_string() }),
            "identity.user_not_found",
        ),
        (
            serde_json::json!({ "kind": "group", "id": finance }),
            "identity.group_not_found",
        ),
    ] {
        let (status, answer) = call(
            &world,
            globex,
            Method::POST,
            format!("/groups/{theirs}/members"),
            Some(member.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{member}: {answer}");
        assert_eq!(answer["code"], code, "{member}");
    }

    // Globex's lists name only its own group, which has no member.
    let (_, listed) = call(&world, globex, Method::GET, "/groups".to_owned(), None).await;
    let names: Vec<&str> = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|group| group["id"].as_str())
        .collect();
    assert_eq!(names, [theirs.as_str()]);
    let (_, members) = call(
        &world,
        globex,
        Method::GET,
        format!("/groups/{theirs}/members"),
        None,
    )
    .await;
    assert_eq!(members["items"], serde_json::json!([]));

    // Acme's groups are as they were: Ana still in both, the role still
    // held by `staff`.
    let (_, groups) = call(
        &world,
        acme,
        Method::GET,
        format!("/users/{}/groups", acme.ana),
        None,
    )
    .await;
    assert_eq!(groups["items"].as_array().expect("items").len(), 2);
    let (_, held) = call(
        &world,
        acme,
        Method::GET,
        format!("/groups/{staff}/role-assignments"),
        None,
    )
    .await;
    assert_eq!(held["items"][0]["role"]["name"], "reader", "{held}");
    let (status, kept) = call(&world, acme, Method::GET, format!("/groups/{staff}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept["name"], "staff");
}

/// The claims of a signed token, unchecked: the token came straight from
/// the token endpoint.
fn claims_of(token: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = token.split('.').nth(1).expect("a payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON")
}

/// Where the authorization endpoint sends a signed-in browser, and the
/// parameters it adds to the redirect address.
async fn authorized(
    browser: &mut Browser,
    path: &str,
) -> std::collections::BTreeMap<String, String> {
    let (status, location, page) = browser.navigate(Method::GET, path, None).await;
    assert_eq!(status, StatusCode::FOUND, "{page}");
    let location = location.expect("a redirect");
    let (address, query) = location.split_once('?').expect("a query");
    assert_eq!(address, REDIRECT);
    form_urlencoded::parse(query.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

#[tokio::test]
async fn one_tenants_organizations_and_invitations_mean_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let namespace = reader_role(&world, globex).await;

    // In Acme, an organization with a department invites the shared
    // address. Globex has an organization of the same name.
    let initech = created(
        &world,
        acme,
        "/organizations",
        serde_json::json!({ "name": "Initech" }),
    )
    .await;
    let engineering = created(
        &world,
        acme,
        &format!("/organizations/{initech}/units"),
        serde_json::json!({ "parent_id": null, "name": "Engineering", "kind": "department" }),
    )
    .await;
    let (status, answer) = call(
        &world,
        acme,
        Method::POST,
        format!("/organizations/{initech}/invitations"),
        Some(serde_json::json!({ "email": EMAIL, "unit_ids": [engineering] })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    let token = world.newest_link_token(acme).await;
    let (_, pending) = call(
        &world,
        acme,
        Method::GET,
        format!("/organizations/{initech}/invitations"),
        None,
    )
    .await;
    let invitation = pending["items"][0]["id"]
        .as_str()
        .expect("a pending invitation")
        .to_owned();
    let theirs = created(
        &world,
        globex,
        "/organizations",
        serde_json::json!({ "name": "Initech" }),
    )
    .await;

    // Globex's administrator, naming Acme's organization, finds no such
    // organization, whatever it asks of it.
    let unit = serde_json::json!({ "parent_id": null, "name": "Taken over", "kind": "unit" });
    for (method, path, body) in [
        (Method::GET, format!("/organizations/{initech}"), None),
        (
            Method::PATCH,
            format!("/organizations/{initech}"),
            Some(serde_json::json!({ "name": "Taken over" })),
        ),
        (Method::DELETE, format!("/organizations/{initech}"), None),
        (Method::GET, format!("/organizations/{initech}/units"), None),
        (
            Method::POST,
            format!("/organizations/{initech}/units"),
            Some(unit.clone()),
        ),
        (
            Method::PUT,
            format!("/organizations/{initech}/units/{engineering}"),
            Some(unit.clone()),
        ),
        (
            Method::DELETE,
            format!("/organizations/{initech}/units/{engineering}"),
            None,
        ),
        (
            Method::GET,
            format!("/organizations/{initech}/members"),
            None,
        ),
        (
            Method::PUT,
            format!("/organizations/{initech}/members/{}", globex.ana),
            Some(serde_json::json!({ "unit_ids": [] })),
        ),
        (
            Method::DELETE,
            format!("/organizations/{initech}/members/{}", acme.ana),
            None,
        ),
        (
            Method::GET,
            format!("/organizations/{initech}/invitations"),
            None,
        ),
        (
            Method::POST,
            format!("/organizations/{initech}/invitations"),
            Some(serde_json::json!({ "email": EMAIL, "unit_ids": [] })),
        ),
        (
            Method::DELETE,
            format!("/organizations/{initech}/invitations/{invitation}"),
            None,
        ),
        (
            Method::POST,
            "/role-assignments".to_owned(),
            Some(serde_json::json!({
                "principal": { "kind": "user", "id": globex.ana.to_string() },
                "role": { "namespace": namespace, "name": "reader" },
                "organization_id": initech,
            })),
        ),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert_eq!(
            answer["code"], "identity.organization_not_found",
            "{method} {path}"
        );
    }

    // Nor can Acme's person become a member of Globex's own organization,
    // or Globex's person be put in Acme's department.
    for (path, body, code) in [
        (
            format!("/organizations/{theirs}/members/{}", acme.ana),
            serde_json::json!({ "unit_ids": [] }),
            "identity.user_not_found",
        ),
        (
            format!("/organizations/{theirs}/members/{}", globex.ana),
            serde_json::json!({ "unit_ids": [engineering] }),
            "identity.unit_not_found",
        ),
    ] {
        let (status, answer) = call(&world, globex, Method::PUT, path.clone(), Some(body)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {answer}");
        assert_eq!(answer["code"], code, "{path}");
    }
    let (status, answer) = call(
        &world,
        globex,
        Method::GET,
        format!("/users/{}/organizations", acme.ana),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer["code"], "identity.user_not_found");

    // Acme's link does not work at Globex: described, accepted with a
    // password, or accepted by the signed-in person who has the invited
    // address there.
    let (status, answer) = world
        .post(
            globex,
            "invitations/describe",
            serde_json::json!({ "token": token }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["code"], "identity.invitation_invalid");
    let (status, answer) = world
        .post(
            globex,
            "invitations/accept",
            serde_json::json!({ "token": token, "password": "a password of its own" }),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["code"], "identity.invitation_invalid");
    let (mut there, _, _) = signed_in(&world, globex).await;
    let (status, answer) = there
        .send(
            Method::POST,
            "/tenants/globex/interaction/invitations/accept",
            Some(serde_json::json!({ "token": token })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["code"], "identity.invitation_invalid");

    // Where it belongs, the link works, once.
    let (status, described) = world
        .post(
            acme,
            "invitations/describe",
            serde_json::json!({ "token": token }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{described}");
    assert_eq!(described["organization_name"], "Initech");
    assert_eq!(described["has_account"], true);
    let (mut here, _, _) = signed_in(&world, acme).await;
    let accept = serde_json::json!({ "token": token });
    let (status, answer) = here
        .send(
            Method::POST,
            "/tenants/acme/interaction/invitations/accept",
            Some(accept.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    let (status, _) = here
        .send(
            Method::POST,
            "/tenants/acme/interaction/invitations/accept",
            Some(accept),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, memberships) = call(
        &world,
        acme,
        Method::GET,
        format!("/users/{}/organizations", acme.ana),
        None,
    )
    .await;
    assert_eq!(
        memberships["items"].as_array().expect("items").len(),
        1,
        "{memberships}"
    );

    // Asked for at Globex's authorization endpoint, Acme's organization is
    // one the person is not a member of. In Acme the tokens carry it.
    let (globex_client, _) = first_party_client(&world, globex).await;
    let named = [("organization", initech.as_str())];
    let mut stranger = Browser::not_following(&world.server);
    let (_, body) = stranger.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let back = authorized(
        &mut stranger,
        &authorize_path_with(globex.slug, &globex_client, &named),
    )
    .await;
    assert_eq!(back.get("error").map(String::as_str), Some("access_denied"));
    assert!(!back.contains_key("code"));
    let (acme_client, acme_secret) = first_party_client(&world, acme).await;
    let mut member = Browser::not_following(&world.server);
    let (_, body) = member.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let back = authorized(
        &mut member,
        &authorize_path_with(acme.slug, &acme_client, &named),
    )
    .await;
    let code = back.get("code").expect("a code");
    let (status, tokens) = oauth_form(
        &world,
        acme,
        "token",
        (&acme_client, &acme_secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    for token in ["access_token", "id_token"] {
        let claims = claims_of(tokens[token].as_str().expect("a token"));
        assert_eq!(claims["org_id"], initech.as_str(), "{token}");
    }

    // Globex's lists name only its own organization, which has no member.
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/organizations".to_owned(),
        None,
    )
    .await;
    let organizations: Vec<&str> = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|organization| organization["id"].as_str())
        .collect();
    assert_eq!(organizations, [theirs.as_str()]);
    let (_, members) = call(
        &world,
        globex,
        Method::GET,
        format!("/organizations/{theirs}/members"),
        None,
    )
    .await;
    assert_eq!(members["items"], serde_json::json!([]));
}

#[tokio::test]
async fn a_person_deactivated_through_scim_in_one_tenant_stays_signed_in_to_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_token = scim_token(&world, acme).await;
    let (here, _, _) = signed_in(&world, acme).await;
    let (there, _, _) = signed_in(&world, globex).await;

    // Acme's directory deactivates its person.
    let (status, _, answer) = scim(
        &world,
        acme,
        &acme_token,
        Method::PATCH,
        &format!("/Users/{}", acme.ana),
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{ "op": "replace", "path": "active", "value": false }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["active"], false);

    // Her session in Acme ended; the person with the same address in
    // Globex is still signed in, and still signs in.
    let (status, _) = world
        .with_session_cookie(
            acme,
            Method::GET,
            "/session",
            &here.cookies[SESSION_COOKIE],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = world
        .with_session_cookie(
            globex,
            Method::GET,
            "/session",
            &there.cookies[SESSION_COOKIE],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = Browser::new(&world.server)
        .sign_in(globex.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(body["status"], "completed", "{body}");
    let (_, body) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_ne!(body["status"], "completed", "{body}");
}

#[tokio::test]
async fn a_service_accounts_api_key_of_one_tenant_means_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (account, _) = service_account_with_a_client(&world, acme).await;
    let (theirs, _) = service_account_with_a_client(&world, globex).await;
    // An active API key persisted by a previous release cannot authenticate anywhere.
    let (key_id, key) =
        support::legacy_key(&world.database, &acme.context, &account, "users:read", None).await;
    AuthorizationService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        Arc::new(SystemClock),
    )
    .assign(
        &acme.context,
        account.parse().expect("an identifier"),
        Role::TenantAuditor,
        Caller::system(),
    )
    .await
    .expect("a role");
    let (status, _) = world.admin(acme, &key, Method::GET, "/users", None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "retired even in the issuing tenant"
    );

    // Presented to Globex, at its administration interface and at its
    // Authorization API, it is not known.
    let (status, body) = world.admin(globex, &key, Method::GET, "/users", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "admin.not_authenticated");
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            world.server.base, globex.slug
        ))
        .bearer_auth(&key)
        .json(&serde_json::json!({
            "subject": { "type": "user", "id": account },
            "resource": { "type": "export", "id": "1" },
            "action": "read"
        }))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Globex's administrator cannot list, rotate or revoke it, under
    // Acme's workload or its own.
    let globex_token = &globex.administrator_token;
    for (method, path) in [
        (Method::GET, format!("/service-accounts/{account}/api-keys")),
        (
            Method::POST,
            format!("/service-accounts/{account}/api-keys/{key_id}:rotate"),
        ),
        (
            Method::DELETE,
            format!("/service-accounts/{account}/api-keys/{key_id}"),
        ),
        (
            Method::POST,
            format!("/service-accounts/{theirs}/api-keys/{key_id}:rotate"),
        ),
        (
            Method::DELETE,
            format!("/service-accounts/{theirs}/api-keys/{key_id}"),
        ),
    ] {
        let (status, body) = world
            .admin(globex, globex_token, method.clone(), &path, None)
            .await;
        if path.contains(&theirs) && method == Method::POST {
            assert_eq!(body["code"], "credential.workload_spiffe_required");
            continue;
        }
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert!(
            body["code"] == "identity.workload_not_found"
                || body["code"] == "credential.api_key_not_found",
            "{method} {path}: {body}"
        );
    }

    // Nor make one for Acme's workload.
    let (status, body) = world
        .admin(
            globex,
            globex_token,
            Method::POST,
            &format!("/service-accounts/{account}/api-keys"),
            Some(serde_json::json!({ "name": "Mine now", "scopes": ["users:read"] })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "identity.workload_not_found");
    let (_, keys) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/service-accounts/{account}/api-keys"),
            None,
        )
        .await;
    assert_eq!(keys["items"].as_array().map(Vec::len), Some(1), "{keys}");

    // The inventory remains visible, but the credential is still refused.
    let (status, _) = world.admin(acme, &key, Method::GET, "/users", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The person's access token in a tenant, from a code of its third-party
/// application, which they agree to.
async fn person_access_token(world: &World, tenant: &Tenant) -> String {
    let (client, secret) = third_party_client(world, tenant).await;
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, _, _) = browser
        .navigate(Method::GET, &authorize_path(tenant.slug, &client), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let (status, question) = browser
        .send(
            Method::GET,
            &format!("/tenants/{}/interaction/consent", tenant.slug),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{question}");
    let (status, answer) = browser
        .send(
            Method::POST,
            &format!("/tenants/{}/interaction/consent", tenant.slug),
            Some(serde_json::json!({ "decision": "allow" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, location, _) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/{}/oauth2/authorize/resume", tenant.slug),
            None,
        )
        .await;
    let location = location.expect("a redirect");
    let (_, query) = location.split_once('?').expect("a query");
    let code = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "code")
        .expect("a code")
        .1
        .into_owned();
    let (status, tokens) = oauth_form(
        world,
        tenant,
        "token",
        (&client, &secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    tokens["access_token"].as_str().expect("access").to_owned()
}

/// An agent of the tenant with a client that exchanges the person's
/// tokens for the invoices interface, and the agent's own token. Answers
/// the client's identifier and secret and the agent's token.
async fn agent_with_its_token(world: &World, tenant: &Tenant) -> ((String, String), String) {
    let token = &tenant.administrator_token;
    let (status, agent) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/agents",
            Some(serde_json::json!({ "name": "Assistant", "owners": [tenant.ana.to_string()] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{agent}");
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Assistant", "first_party": true })),
        )
        .await;
    support::spiffe::trust(&world.database, &tenant.context).await;
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Assistant", "type": "confidential",
                "grant_types": [
                    "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"
                ],
                "allowed_scopes": ["invoices:read"],
                "spiffe_id":support::spiffe::id(agent["id"].as_str().expect("id")), "principal": agent["id"],
                "exchange_rules": [{ "subject_audience": AUDIENCE, "audience": AUDIENCE }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    let pair = (
        client["id"].as_str().expect("id").to_owned(),
        client["spiffe_id"].as_str().expect("SPIFFE ID").to_owned(),
    );
    let (status, own) = oauth_form(
        world,
        tenant,
        "token",
        (&pair.0, &pair.1),
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    (
        pair,
        own["access_token"].as_str().expect("token").to_owned(),
    )
}

#[tokio::test]
async fn a_token_of_one_tenant_is_refused_by_another_as_subject_and_as_actor_of_an_exchange() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_person = person_access_token(&world, acme).await;
    let globex_person = person_access_token(&world, globex).await;
    let (acme_agent, acme_actor) = agent_with_its_token(&world, acme).await;
    let (globex_agent, globex_actor) = agent_with_its_token(&world, globex).await;
    let exchange = |subject: &str, actor: &str| {
        vec![
            (
                "grant_type".to_owned(),
                "urn:ietf:params:oauth:grant-type:token-exchange".to_owned(),
            ),
            ("subject_token".to_owned(), subject.to_owned()),
            (
                "subject_token_type".to_owned(),
                "urn:ietf:params:oauth:token-type:access_token".to_owned(),
            ),
            ("actor_token".to_owned(), actor.to_owned()),
            (
                "actor_token_type".to_owned(),
                "urn:ietf:params:oauth:token-type:access_token".to_owned(),
            ),
            ("audience".to_owned(), AUDIENCE.to_owned()),
        ]
    };

    // Where they belong, the exchange works.
    let pairs = exchange(&acme_person, &acme_actor);
    let pairs: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let (status, body) = oauth_form(
        &world,
        acme,
        "token",
        (&acme_agent.0, &acme_agent.1),
        &pairs,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Globex's agent presents Acme's person as subject, or Acme's agent's
    // token as actor: each is refused.
    for (subject, actor) in [
        (acme_person.as_str(), globex_actor.as_str()),
        (globex_person.as_str(), acme_actor.as_str()),
    ] {
        let form = exchange(subject, actor);
        let pairs: Vec<(&str, &str)> = form.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let (status, body) = oauth_form(
            &world,
            globex,
            "token",
            (&globex_agent.0, &globex_agent.1),
            &pairs,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_request", "{body}");
    }
    // And Globex's own pair works there, so the refusals were the tenant's.
    let form = exchange(&globex_person, &globex_actor);
    let pairs: Vec<(&str, &str)> = form.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let (status, body) = oauth_form(
        &world,
        globex,
        "token",
        (&globex_agent.0, &globex_agent.1),
        &pairs,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The documents of a tenant, answered by the native engine, the same in
/// both tenants: a resource server with the permission `document:read`,
/// and a client allowed to ask the tenant's Authorization API. Answers
/// the resource server and the client's identifier and secret.
async fn shared_documents(world: &World, tenant: &Tenant) -> (String, (String, String)) {
    let api = created(
        world,
        tenant,
        "/applications",
        serde_json::json!({ "name": "Authorization API", "first_party": true }),
    )
    .await;
    created(
        world,
        tenant,
        "/resource-servers",
        serde_json::json!({
            "application_id": api, "audience": "urn:hodor:authorization",
            "name": "Authorization API",
            "scopes": [{ "name": "authz:evaluate", "description": "Ask" }]
        }),
    )
    .await;
    let application = created(
        world,
        tenant,
        "/applications",
        serde_json::json!({ "name": "Documents", "first_party": true }),
    )
    .await;
    let server = created(
        world,
        tenant,
        "/resource-servers",
        serde_json::json!({
            "application_id": application, "audience": "urn:example:documents",
            "name": "Documents"
        }),
    )
    .await;
    for (path, body) in [
        (
            format!("/resource-servers/{server}/permissions/document:read"),
            serde_json::json!({ "description": "Read" }),
        ),
        (
            format!("/resource-servers/{server}/binding"),
            serde_json::json!({ "engine": "native" }),
        ),
    ] {
        let (status, body) = call(world, tenant, Method::PUT, path.clone(), Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
    }
    let (status, client) = call(
        world,
        tenant,
        Method::POST,
        format!("/applications/{application}/clients"),
        Some(serde_json::json!({
            "name": "Documents back end", "type": "confidential",
            "grant_types": ["client_credentials"], "allowed_scopes": ["authz:evaluate"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    (
        server,
        (
            client["id"].as_str().expect("id").to_owned(),
            client["client_secret"].as_str().expect("secret").to_owned(),
        ),
    )
}

/// Whether the tenant's Authorization API lets `subject` read `document`,
/// asked with a token of the tenant's own client.
async fn reads_document(
    world: &World,
    tenant: &Tenant,
    client: &(String, String),
    subject: &str,
    document: &str,
) -> String {
    let (status, issued) = oauth_form(
        world,
        tenant,
        "token",
        (&client.0, &client.1),
        &[
            ("grant_type", "client_credentials"),
            ("resource", "urn:hodor:authorization"),
            ("scope", "authz:evaluate"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            world.server.base, tenant.slug
        ))
        .bearer_auth(issued["access_token"].as_str().expect("a token"))
        .json(&serde_json::json!({
            "subject": { "type": "user", "id": subject },
            "resource": { "type": "document", "id": document },
            "action": "read"
        }))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let answer: serde_json::Value = response.json().await.expect("JSON");
    answer["decision"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn one_tenants_access_control_lists_are_never_read_or_reached_from_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_server, acme_client) = shared_documents(&world, acme).await;
    let (globex_server, globex_client) = shared_documents(&world, globex).await;
    let ana = acme.ana.to_string();
    let entry = created(
        &world,
        acme,
        &format!("/resource-servers/{acme_server}/access-entries"),
        serde_json::json!({
            "permission": "document:read", "resource_id": "d-42",
            "principal": { "kind": "user", "id": ana }
        }),
    )
    .await;
    let finance = created(
        &world,
        acme,
        "/groups",
        serde_json::json!({ "name": "finance" }),
    )
    .await;
    assert_eq!(
        reads_document(&world, acme, &acme_client, &ana, "d-42").await,
        "ALLOW"
    );

    // Globex asks about the same resource server, permission, resource
    // and principal: Acme's entry is never read there.
    assert_eq!(
        reads_document(&world, globex, &globex_client, &ana, "d-42").await,
        "DENY"
    );

    // Globex's administrator names Acme's entry: no such entry.
    for method in [Method::GET, Method::DELETE] {
        let (status, body) = call(
            &world,
            globex,
            method.clone(),
            format!("/access-entries/{entry}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(body["code"], "authorization.access_entry_not_found");
    }
    // Nor Acme's resource server, nor Acme's person or group as the
    // principal of an entry of its own.
    let (status, body) = call(
        &world,
        globex,
        Method::GET,
        format!("/resource-servers/{acme_server}/access-entries"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    for (principal, code) in [
        (
            serde_json::json!({ "kind": "user", "id": ana }),
            "identity.user_not_found",
        ),
        (
            serde_json::json!({ "kind": "group", "id": finance }),
            "identity.group_not_found",
        ),
    ] {
        let (status, body) = call(
            &world,
            globex,
            Method::POST,
            format!("/resource-servers/{globex_server}/access-entries"),
            Some(serde_json::json!({
                "permission": "document:read", "resource_id": "d-42", "principal": principal
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], code);
    }
    let (status, theirs) = call(
        &world,
        globex,
        Method::GET,
        format!("/resource-servers/{globex_server}/access-entries"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(theirs["items"], serde_json::json!([]));

    // Everything still stands where it belongs.
    let (status, kept) = call(
        &world,
        acme,
        Method::GET,
        format!("/access-entries/{entry}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept["resource_id"], "d-42");
    assert_eq!(
        reads_document(&world, acme, &acme_client, &ana, "d-42").await,
        "ALLOW"
    );
}

/// Where both tenants' endpoints point: a development exception nothing
/// listens on, since no delivery is sent in this suite.
const RECEIVER: &str = "127.0.0.1:9";

/// Registers an endpoint of a tenant subscribed to `session.started`, and
/// answers its identifier and what the answer said of its secrets.
async fn endpoint_of(world: &World, tenant: &Tenant) -> (String, serde_json::Value) {
    let (status, made) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/webhook-endpoints",
            Some(serde_json::json!({
                "url": format!("http://{RECEIVER}/{}", tenant.slug),
                "event_types": ["session.started"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    (
        made["endpoint"]["id"].as_str().expect("id").to_owned(),
        made["endpoint"]["secrets"].clone(),
    )
}

/// Does the worker's part for webhooks: every waiting event goes to the
/// audit log and is fanned out to the endpoints subscribed to it.
async fn fan_out(world: &World) {
    let audit = AuditService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    );
    let dispatcher = OutboxDispatcher::new(
        world.database.platform().clone(),
        world.database.app().clone(),
        vec![
            Arc::new(AuditHandler::new(audit)),
            Arc::new(WebhookFanOut::new(
                Arc::new(PgEndpointStore),
                Arc::new(PgDeliveryStore),
                Arc::new(SystemClock),
            )),
        ],
    );
    while dispatcher
        .dispatch_batch(100)
        .await
        .expect("dispatch")
        .delivered
        > 0
    {}
}

#[tokio::test]
async fn one_tenants_webhooks_and_their_deliveries_are_out_of_reach_of_another() {
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", RECEIVER),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (endpoint, secrets) = endpoint_of(&world, acme).await;
    let (theirs, _) = endpoint_of(&world, globex).await;

    // The person signs in to Acme: the event is Acme's, and only Acme's
    // endpoint gets a delivery of it, though Globex's is subscribed to the
    // same type.
    signed_in(&world, acme).await;
    fan_out(&world).await;
    let (status, listed) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/webhook-deliveries?endpoint_id={endpoint}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let deliveries = listed["items"].as_array().expect("items").clone();
    assert_eq!(deliveries.len(), 1, "{listed}");
    assert_eq!(deliveries[0]["event_type"], "session.started");
    let delivery = deliveries[0]["id"].as_str().expect("id").to_owned();
    let globex_token = &globex.administrator_token;
    let (_, theirs_listed) = world
        .admin(
            globex,
            globex_token,
            Method::GET,
            "/webhook-deliveries",
            None,
        )
        .await;
    assert_eq!(
        theirs_listed["items"],
        serde_json::json!([]),
        "{theirs_listed}"
    );

    // Globex's administrator names Acme's endpoint and Acme's delivery.
    for (method, path, body) in [
        (Method::GET, format!("/webhook-endpoints/{endpoint}"), None),
        (
            Method::PUT,
            format!("/webhook-endpoints/{endpoint}/subscriptions"),
            Some(serde_json::json!({ "event_types": ["identity.user_created"] })),
        ),
        (
            Method::POST,
            format!("/webhook-endpoints/{endpoint}:rotate-secret"),
            None,
        ),
        (
            Method::DELETE,
            format!("/webhook-endpoints/{endpoint}"),
            None,
        ),
        (
            Method::POST,
            format!("/webhook-deliveries/{delivery}:redeliver"),
            None,
        ),
    ] {
        let (status, answer) = world
            .admin(globex, globex_token, method.clone(), &path, body)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert!(
            answer["code"] == "webhooks.endpoint_not_found"
                || answer["code"] == "webhooks.delivery_not_found",
            "{method} {path}: {answer}"
        );
    }
    let (status, named) = world
        .admin(
            globex,
            globex_token,
            Method::GET,
            &format!("/webhook-deliveries?endpoint_id={endpoint}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(named["items"], serde_json::json!([]), "{named}");
    let (_, endpoints) = world
        .admin(
            globex,
            globex_token,
            Method::GET,
            "/webhook-endpoints",
            None,
        )
        .await;
    let ids: Vec<&str> = endpoints["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids, [theirs.as_str()], "only its own endpoint");

    // Acme's endpoint, its secret and its delivery are as they were.
    let (status, kept) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/webhook-endpoints/{endpoint}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept["event_types"], serde_json::json!(["session.started"]));
    assert_eq!(kept["secrets"], secrets);
    let (_, still) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/webhook-deliveries?endpoint_id={endpoint}"),
            None,
        )
        .await;
    assert_eq!(still["items"], listed["items"]);
}

#[tokio::test]
async fn one_tenants_alerts_and_audit_streams_are_out_of_reach_of_another() {
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", RECEIVER),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let globex_token = &globex.administrator_token;

    // Acme names its security contacts and makes a stream of each format.
    let (status, chosen) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::PUT,
            "/alerts",
            Some(serde_json::json!({
                "security_contacts": ["security@acme.example"],
                "turned_off": ["policy_published"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{chosen}");
    let mut streams = Vec::new();
    for body in [
        serde_json::json!({ "format": "syslog", "address": RECEIVER }),
        serde_json::json!({ "format": "json_lines", "address": format!("http://{RECEIVER}/acme") }),
    ] {
        let (status, made) = world
            .admin(
                acme,
                &acme.administrator_token,
                Method::POST,
                "/audit-streams",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        streams.push(made["audit_stream"]["id"].as_str().expect("id").to_owned());
    }

    // Globex sees its own choices and no stream.
    let (_, theirs) = world
        .admin(globex, globex_token, Method::GET, "/alerts", None)
        .await;
    assert_eq!(theirs["security_contacts"], serde_json::json!([]));
    assert_eq!(theirs["updated_at"], serde_json::Value::Null);
    let (_, listed) = world
        .admin(globex, globex_token, Method::GET, "/audit-streams", None)
        .await;
    assert_eq!(listed["items"], serde_json::json!([]), "{listed}");

    // Globex's administrator names Acme's streams.
    for stream in &streams {
        for (method, path) in [
            (Method::GET, format!("/audit-streams/{stream}")),
            (Method::DELETE, format!("/audit-streams/{stream}")),
            (Method::POST, format!("/audit-streams/{stream}:retry")),
            (
                Method::POST,
                format!("/audit-streams/{stream}:rotate-secret"),
            ),
        ] {
            let (status, answer) = world
                .admin(globex, globex_token, method.clone(), &path, None)
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
            assert_eq!(
                answer["code"], "webhooks.audit_stream_not_found",
                "{method} {path}"
            );
        }
    }

    // Globex replacing its own choices leaves Acme's as they were.
    let (status, _) = world
        .admin(
            globex,
            globex_token,
            Method::PUT,
            "/alerts",
            Some(serde_json::json!({ "security_contacts": [], "turned_off": ["key_revoked"] })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, kept) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/alerts",
            None,
        )
        .await;
    assert_eq!(kept, chosen);

    // Under row-level security, Globex's connection reads none of Acme's
    // rows, and Acme's rows are all Acme's.
    for (table, owners_of, of_acme) in [
        (
            "webhooks.alert_settings",
            "SELECT DISTINCT tenant_id::text FROM webhooks.alert_settings",
            "SELECT tenant_id::text FROM webhooks.alert_settings WHERE tenant_id = $1",
        ),
        (
            "webhooks.audit_stream",
            "SELECT DISTINCT tenant_id::text FROM webhooks.audit_stream",
            "SELECT tenant_id::text FROM webhooks.audit_stream WHERE tenant_id = $1",
        ),
        (
            "webhooks.audit_stream_secret",
            "SELECT DISTINCT tenant_id::text FROM webhooks.audit_stream_secret",
            "SELECT tenant_id::text FROM webhooks.audit_stream_secret WHERE tenant_id = $1",
        ),
    ] {
        let owners: Vec<(String,)> = sqlx::query_as(owners_of)
            .fetch_all(world.database.owner())
            .await
            .expect("owners");
        assert!(!owners.is_empty(), "{table}");
        assert!(
            owners
                .iter()
                .all(|(owner,)| *owner == acme.context.tenant_id().to_string()
                    || *owner == globex.context.tenant_id().to_string()),
            "{table}"
        );
        let mut uow = hodor_kernel::UnitOfWorkFactory::begin(world.database.app(), &globex.context)
            .await
            .expect("begin");
        let seen: Vec<(String,)> = sqlx::query_as(of_acme)
            .bind(acme.context.tenant_id().as_uuid())
            .fetch_all(hodor_adapters_postgres::connection(uow.as_mut()).expect("connection"))
            .await
            .expect("rows");
        assert!(seen.is_empty(), "{table}: Globex reads Acme's rows");
    }
    let (_, still) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/audit-streams",
            None,
        )
        .await;
    assert_eq!(still["items"].as_array().map(Vec::len), Some(2));
}

/// Turns on both ways of signing in by email in a tenant.
async fn offer_by_email(world: &World, tenant: &Tenant) {
    let tenants = TenantService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(world.database.app().clone())),
        Arc::new(SystemClock),
    );
    let mut settings = tenants
        .get(&tenant.context)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.email_sign_in.code = true;
    settings.authentication.email_sign_in.link = true;
    tenants
        .change_settings(&tenant.context, settings, Caller::system())
        .await
        .expect("settings");
}

/// A browser that started a sign-in in a tenant and asked for `step` for
/// the shared address, and what the message carries.
async fn asked_by_email(
    world: &World,
    tenant: &Tenant,
    step: &str,
    variable: &str,
) -> (Browser, String) {
    let mut browser = Browser::new(&world.server);
    browser
        .send(
            Method::POST,
            &format!("/tenants/{}/interaction/sign-in", tenant.slug),
            None,
        )
        .await;
    let (status, _) = browser
        .send(
            Method::POST,
            &format!(
                "/tenants/{}/interaction/sign-in/steps/{step}/send",
                tenant.slug
            ),
            Some(serde_json::json!({ "email": EMAIL })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let sent: String = sqlx::query_scalar(
        "SELECT variables->>$2 FROM notification.message
         WHERE tenant_id = $1 AND variables ? $2
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(tenant.context.tenant_id().as_uuid())
    .bind(variable)
    .fetch_one(world.database.owner())
    .await
    .expect("a message");
    let sent = match variable {
        "link" => sent.split_once("#token=").expect("a token").1.to_owned(),
        _ => sent,
    };
    (browser, sent)
}

async fn present_by_email(
    browser: &mut Browser,
    tenant: &Tenant,
    step: &str,
    field: &str,
    value: &str,
) -> (StatusCode, serde_json::Value) {
    browser
        .send(
            Method::POST,
            &format!("/tenants/{}/interaction/sign-in/steps/{step}", tenant.slug),
            Some(serde_json::json!({ field: value })),
        )
        .await
}

#[tokio::test]
async fn a_code_or_a_link_sent_in_one_tenant_signs_nobody_in_at_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    offer_by_email(&world, acme).await;
    offer_by_email(&world, globex).await;

    for (step, field, variable) in [
        ("email_code", "code", "code"),
        ("email_link", "token", "link"),
    ] {
        let (mut in_acme, acme_sent) = asked_by_email(&world, acme, step, variable).await;
        // Globex's own sign-in asked for the same address.
        let (mut in_globex, globex_sent) = asked_by_email(&world, globex, step, variable).await;

        // Acme's code or token, presented to Globex's sign-in.
        if acme_sent != globex_sent {
            let (_, body) = present_by_email(&mut in_globex, globex, step, field, &acme_sent).await;
            assert_eq!(body["status"], "rejected", "{step}: {body}");
        }
        // Acme's browser, cookie and CSRF token, on Globex's path.
        let (status, body) = present_by_email(&mut in_acme, globex, step, field, &acme_sent).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{step}");
        assert_eq!(body["code"], "authentication.transaction_not_found");
        assert!(!in_globex.cookies.contains_key(SESSION_COOKIE));

        // Each still signs its own person in where it belongs.
        for (browser, tenant, sent, person) in [
            (&mut in_acme, acme, &acme_sent, acme.ana),
            (&mut in_globex, globex, &globex_sent, globex.ana),
        ] {
            let (_, body) = present_by_email(browser, tenant, step, field, sent).await;
            assert_eq!(body["status"], "completed", "{step}: {body}");
            let (_, who) = browser
                .send(
                    Method::GET,
                    &format!("/tenants/{}/interaction/session", tenant.slug),
                    None,
                )
                .await;
            assert_eq!(who["user_id"], person.to_string());
        }
    }
}

/// Makes a tenant require a second factor of everyone who signs in.
async fn require_second_factor(world: &World, tenant: &Tenant) {
    let tenants = TenantService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(world.database.app().clone())),
        Arc::new(SystemClock),
    );
    let mut settings = tenants
        .get(&tenant.context)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.second_factor = hodor_tenant::api::SecondFactorPolicy::Required;
    tenants
        .change_settings(&tenant.context, settings, Caller::system())
        .await
        .expect("settings");
}

async fn enrollment(
    browser: &mut Browser,
    tenant: &Tenant,
    what: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    browser
        .send(
            Method::POST,
            &format!(
                "/tenants/{}/interaction/sign-in/steps/enrollment{what}",
                tenant.slug
            ),
            Some(body),
        )
        .await
}

#[tokio::test]
async fn an_enrollment_begun_in_one_tenant_cannot_be_finished_in_another() {
    use hodor_adapters_crypto::testing::webauthn::SoftwareAuthenticator;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    require_second_factor(&world, acme).await;
    require_second_factor(&world, globex).await;

    // In Acme, the shared person reaches the enrollment step and begins
    // an application.
    let (mut in_acme, body) = waiting_after_password(&world, acme).await;
    assert_eq!(body["step"], "enrollment", "{body}");
    let (status, application) = enrollment(
        &mut in_acme,
        acme,
        "/options",
        serde_json::json!({ "kind": "authenticator_application" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{application}");
    let acme_secret = support::base32(application["secret"].as_str().expect("secret"));

    // Acme's sign-in does not exist at Globex, whatever is asked of it.
    let mut carried = Browser::new(&world.server);
    carried.cookies = in_acme.cookies.clone();
    carried.csrf_token = in_acme.csrf_token.clone();
    for (what, body) in [
        (
            "/options",
            serde_json::json!({ "kind": "authenticator_application" }),
        ),
        (
            "",
            serde_json::json!({ "code": application_code(&acme_secret, 0) }),
        ),
    ] {
        let (status, body) = enrollment(&mut carried, globex, what, body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "authentication.transaction_not_found");
    }

    // Globex's own sign-in of the same person has begun nothing: the code
    // of Acme's secret, and the answer to a registration Acme began, are
    // rejections there.
    let (mut in_globex, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["step"], "enrollment", "{body}");
    let (_, body) = enrollment(
        &mut in_globex,
        globex,
        "",
        serde_json::json!({ "code": application_code(&acme_secret, 0) }),
    )
    .await;
    assert_eq!(body["status"], "rejected", "{body}");
    let (status, begun) = enrollment(
        &mut in_acme,
        acme,
        "/options",
        serde_json::json!({ "kind": "security_key" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{begun}");
    // The relying party of the server, as `HODOR_PUBLIC_URL` leaves it.
    let key = SoftwareAuthenticator::new("http://localhost:8080");
    let acme_answer = key.register(&begun["public_key"]);
    let (status, _) = enrollment(
        &mut in_globex,
        globex,
        "/options",
        serde_json::json!({ "kind": "security_key" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = enrollment(&mut in_globex, globex, "", acme_answer.clone()).await;
    assert_eq!(body["status"], "rejected", "{body}");

    // Acme finishes its own, and its factor means nothing at Globex: the
    // person there still has none, and sets one up of Globex's own.
    let (_, body) = enrollment(&mut in_acme, acme, "", acme_answer).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (_, body) = enrollment(
        &mut in_globex,
        globex,
        "/options",
        serde_json::json!({ "kind": "authenticator_application" }),
    )
    .await;
    let globex_secret = support::base32(body["secret"].as_str().expect("secret"));
    assert_ne!(globex_secret, acme_secret);
    let (_, body) = enrollment(
        &mut in_globex,
        globex,
        "",
        serde_json::json!({ "code": application_code(&globex_secret, 0) }),
    )
    .await;
    assert_eq!(body["status"], "completed", "{body}");

    // Each tenant asks for its own factor at the next sign-in.
    let (_, body) = waiting_after_password(&world, acme).await;
    assert_eq!(body["step"], "webauthn", "{body}");
    let (_, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["step"], "totp", "{body}");
}

#[tokio::test]
async fn wrong_codes_by_email_in_one_tenant_do_not_lock_the_same_address_out_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    offer_by_email(&world, acme).await;
    offer_by_email(&world, globex).await;

    // Five wrong codes for the shared address in Acme, in two sign-ins,
    // after which even the right password waits there.
    for tries in [4, 1] {
        let (mut browser, sent) = asked_by_email(&world, acme, "email_code", "code").await;
        let wrong = if sent == "000000" { "000001" } else { "000000" };
        for _ in 0..tries {
            let (_, body) = present_by_email(&mut browser, acme, "email_code", "code", wrong).await;
            assert_eq!(body["status"], "rejected", "{body}");
        }
    }
    let (status, body) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["code"], "authentication.too_many_attempts");

    // The person with the same address in Globex signs in at once, with
    // the password and with a code.
    let (status, body) = Browser::new(&world.server)
        .sign_in(globex.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "completed", "{body}");
    let (mut browser, sent) = asked_by_email(&world, globex, "email_code", "code").await;
    let (_, body) = present_by_email(&mut browser, globex, "email_code", "code", &sent).await;
    assert_eq!(body["status"], "completed", "{body}");
}

/// A first-party client of a new application of `tenant` that is told
/// when a session it signed a person in with ends.
async fn client_told_of_sign_outs(world: &World, tenant: &Tenant, address: &str) -> String {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
    .with_destinations(Arc::new(hodor_oauth::testing::FakeDestinations));
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Billing".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Billing web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.allowed_scopes = vec!["openid".to_owned()];
    settings.backchannel_logout_uri = Some(address.to_owned());
    applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client")
        .0
        .id()
        .to_string()
}

/// The person signs in to `tenant` and is sent back to `client` with a
/// code; answers the browser, still signed in.
async fn signed_in_to(world: &World, tenant: &Tenant, client: &str) -> Browser {
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let path = format!(
        "/tenants/{}/oauth2/authorize?{}",
        tenant.slug,
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .finish()
    );
    let (status, location, _) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location
            .as_deref()
            .is_some_and(|location| location.starts_with(REDIRECT) && location.contains("code=")),
        "{location:?}"
    );
    browser
}

#[tokio::test]
async fn a_sign_out_in_one_tenant_tells_none_of_another_tenants_clients() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_client =
        client_told_of_sign_outs(&world, acme, "https://billing.acme.example/logout").await;
    let globex_client =
        client_told_of_sign_outs(&world, globex, "https://billing.globex.example/logout").await;
    let mut in_acme = signed_in_to(&world, acme, &acme_client).await;
    let _in_globex = signed_in_to(&world, globex, &globex_client).await;

    // Signing out, as the account page does: with the session's CSRF
    // token.
    let (status, _) = in_acme
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = in_acme
        .send(Method::DELETE, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The worker's part: the outbox hands the end of the session to the
    // OAuth context, in the session's tenant.
    let dispatcher = OutboxDispatcher::new(
        world.database.platform().clone(),
        world.database.app().clone(),
        vec![Arc::new(hodor_oauth::api::BackChannelLogoutFanOut::new(
            Arc::new(hodor_adapters_postgres::PgSessionClients),
            Arc::new(hodor_adapters_postgres::PgClientStore),
            Arc::new(hodor_adapters_postgres::PgApplicationStore),
            Arc::new(hodor_adapters_postgres::PgLogoutDeliveryStore),
            Arc::new(SystemClock),
        ))],
    );
    while dispatcher
        .dispatch_batch(100)
        .await
        .expect("dispatch")
        .delivered
        > 0
    {}
    let made: Vec<(String, String)> =
        sqlx::query_as("SELECT tenant_id::text, client_id::text FROM oauth.logout_delivery")
            .fetch_all(world.database.owner())
            .await
            .expect("deliveries");
    assert_eq!(
        made,
        [(acme.context.tenant_id().to_string(), acme_client)],
        "Acme's client alone is told; Globex's session goes on"
    );
    let ended_in_globex: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session.session WHERE tenant_id = $1 AND revoked_at IS NOT NULL",
    )
    .bind(globex.context.tenant_id().as_uuid())
    .fetch_one(world.database.owner())
    .await
    .expect("sessions");
    assert_eq!(ended_in_globex, 0);
}

/// A pairwise client of a new first-party application of `tenant`, whose
/// sector is the host of `REDIRECT`, and the tokens the person gets from
/// it. Answers the client's identifier and secret, the tokens, and the
/// browser, still signed in.
async fn pairwise_tokens(
    world: &World,
    tenant: &Tenant,
) -> ((String, String), serde_json::Value, Browser) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType, SubjectType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Travel".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Travel web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.allowed_scopes = vec!["openid".to_owned()];
    settings.subject_type = SubjectType::Pairwise;
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let pair = (
        client.id().to_string(),
        secret.expect("a secret").expose().to_owned(),
    );
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let path = format!(
        "/tenants/{}/oauth2/authorize?{}",
        tenant.slug,
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", pair.0.as_str()),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .finish()
    );
    let (status, location, _) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    let (_, query) = location.split_once('?').expect("a query");
    let code = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "code")
        .expect("a code")
        .1
        .into_owned();
    let (status, tokens) = oauth_form(
        world,
        tenant,
        "token",
        (&pair.0, &pair.1),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    (pair, tokens, browser)
}

fn id_token_claims(tokens: &serde_json::Value) -> serde_json::Value {
    use base64::Engine as _;
    let token = tokens["id_token"].as_str().expect("an ID token");
    let payload = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON")
}

#[tokio::test]
async fn one_sector_in_two_tenants_knows_the_same_address_by_two_identifiers() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, in_acme, _) = pairwise_tokens(&world, acme).await;
    let (globex_client, in_globex, _) = pairwise_tokens(&world, globex).await;
    let acme_sub = id_token_claims(&in_acme)["sub"].clone();
    let globex_sub = id_token_claims(&in_globex)["sub"].clone();
    // The same address, the same sector, two tenants: two identifiers, and
    // neither is the person's user identifier there.
    assert_ne!(acme_sub, globex_sub);
    assert_ne!(acme_sub, acme.ana.to_string());
    assert_ne!(globex_sub, globex.ana.to_string());
    let secrets: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth.pairwise_secret")
        .fetch_one(world.database.owner())
        .await
        .expect("secrets");
    assert_eq!(secrets, 2, "a secret per tenant");

    // Acme's access token: the `sub` of the ID token at Acme's UserInfo,
    // nothing at Globex's, and not active for Globex's client.
    let access = in_acme["access_token"].as_str().expect("access");
    let answer: serde_json::Value = Client::new()
        .get(format!(
            "{}/tenants/acme/oauth2/userinfo",
            world.server.base
        ))
        .bearer_auth(access)
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    assert_eq!(answer["sub"], acme_sub);
    assert_eq!(
        userinfo(&world, globex, access).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(!active(&world, globex, (&globex_client.0, &globex_client.1), access).await);
    let (status, introspected) = oauth_form(
        &world,
        acme,
        "introspect",
        (&acme_client.0, &acme_client.1),
        &[("token", access)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(introspected["sub"], acme_sub);
}

/// The end-session endpoint of a tenant, with an ID token as the hint.
fn end_session_path(slug: &str, hint: &str) -> String {
    format!(
        "/tenants/{slug}/oauth2/logout?{}",
        form_urlencoded::Serializer::new(String::new())
            .append_pair("id_token_hint", hint)
            .finish()
    )
}

#[tokio::test]
async fn a_pairwise_id_token_of_one_tenant_ends_no_session_at_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The person is signed in to a pairwise client of the same sector in
    // each tenant.
    let (_, in_acme, mut acme_browser) = pairwise_tokens(&world, acme).await;
    let (_, _, mut globex_browser) = pairwise_tokens(&world, globex).await;
    let hint = in_acme["id_token"].as_str().expect("an ID token");

    // Acme's ID token, the hint of Globex's end-session endpoint in the
    // browser signed in to Globex: not an ID token of Globex, never a
    // redirect, and Globex's session goes on.
    let (status, location, body) = globex_browser
        .navigate(Method::GET, &end_session_path(globex.slug, hint), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(location, None);
    assert!(
        body.contains("oauth.logout_id_token_hint_invalid"),
        "{body}"
    );
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");
    // Acme's own browser, carried to Globex's path with its cookies: the
    // same refusal.
    let (status, location, _) = acme_browser
        .navigate(Method::GET, &end_session_path(globex.slug, hint), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);

    // Where it belongs, its pairwise `sub` and `sid` name the session, which
    // ends without asking; Globex's still goes on.
    let (status, location, _) = acme_browser
        .navigate(Method::GET, &end_session_path(acme.slug, hint), None)
        .await;
    assert!(status.is_redirection(), "{status}");
    assert!(
        location
            .as_deref()
            .is_some_and(|location| !location.contains("/account/sign-out")),
        "ended without asking: {location:?}"
    );
    let (status, _) = acme_browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_ne!(status, StatusCode::OK, "Acme's session ended");
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");
}

/// Gives `client` of `tenant` a front-channel logout address on the site
/// of `REDIRECT`, the same in both tenants.
async fn with_frontchannel_address(world: &World, tenant: &Tenant, client: &str) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{ApplicationPorts, ApplicationService};
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let id = client.parse().expect("a client identifier");
    let mut settings = applications
        .client(&tenant.context, id)
        .await
        .expect("client")
        .snapshot()
        .settings
        .clone();
    settings.frontchannel_logout_uri =
        Some("https://billing.example.com/frontchannel-logout".to_owned());
    applications
        .change_client(&tenant.context, id, settings, Caller::system())
        .await
        .expect("an address");
}

/// The frames a tenant's signed-out page is given for the cookies sent,
/// and the `frame-src` of its policy.
async fn signed_out_frames(
    world: &World,
    slug: &str,
    browser: &mut Browser,
) -> (Vec<String>, Option<String>) {
    let cookies = browser
        .cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    let page = Client::new()
        .get(format!(
            "{}/tenants/{slug}/account/signed-out",
            world.server.base
        ))
        .header(COOKIE, cookies)
        .send()
        .await
        .expect("page");
    assert_eq!(page.status(), StatusCode::OK);
    let frame_src = page.headers()["content-security-policy"]
        .to_str()
        .expect("policy")
        .split(';')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("frame-src ").map(str::to_owned));
    let (status, body) = browser
        .send(
            Method::GET,
            &format!("/tenants/{slug}/interaction/signed-out"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let frames = body["frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|frame| frame.as_str().expect("an address").to_owned())
        .collect();
    (frames, frame_src)
}

#[tokio::test]
async fn one_tenants_sign_out_never_frames_another_tenants_client() {
    let pages = std::env::temp_dir().join(format!(
        "hodor-cross-tenant-pages-{}",
        hodor_kernel::TenantId::generate()
    ));
    std::fs::create_dir_all(pages.join("assets")).expect("directory");
    std::fs::write(pages.join("index.html"), "<!doctype html>").expect("index");
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        (
            "HODOR_PAGES_DIRECTORY",
            pages.to_str().expect("a UTF-8 path"),
        ),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The person is signed in to a pairwise client of each tenant, both
    // with the same front-channel logout address.
    let (acme_client, in_acme, mut acme_browser) = pairwise_tokens(&world, acme).await;
    let (globex_client, in_globex, mut globex_browser) = pairwise_tokens(&world, globex).await;
    with_frontchannel_address(&world, acme, &acme_client.0).await;
    with_frontchannel_address(&world, globex, &globex_client.0).await;
    let acme_claims = id_token_claims(&in_acme);
    let globex_claims = id_token_claims(&in_globex);

    // Signing out of Acme with a hint that proves the session.
    let hint = in_acme["id_token"].as_str().expect("an ID token");
    let (status, location, _) = acme_browser
        .navigate(Method::GET, &end_session_path(acme.slug, hint), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        location.as_deref(),
        Some("/tenants/acme/account/signed-out?continue=logout")
    );

    // Where it belongs: Acme's client alone, with Acme's issuer and the
    // `sid` of Acme's ID token.
    let (frames, frame_src) = signed_out_frames(&world, acme.slug, &mut acme_browser).await;
    assert_eq!(frames.len(), 1, "{frames:?}");
    let parameters: std::collections::BTreeMap<String, String> =
        form_urlencoded::parse(frames[0].split_once('?').expect("a query").1.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(parameters["iss"], acme_claims["iss"].as_str().expect("iss"));
    assert_eq!(parameters["sid"], acme_claims["sid"].as_str().expect("sid"));
    assert_ne!(
        parameters["sid"],
        globex_claims["sid"].as_str().expect("sid")
    );
    assert_eq!(frame_src.as_deref(), Some("https://billing.example.com"));

    // The same cookie, carried to Globex's page and route: nothing, and no
    // frame allowed by the policy.
    let (frames, frame_src) = signed_out_frames(&world, globex.slug, &mut acme_browser).await;
    assert!(frames.is_empty(), "{frames:?}");
    assert_eq!(frame_src, None);
    // Nor is anything kept in Globex for Acme's sign-out.
    let kept_in_globex: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth.frontchannel_logout WHERE tenant_id = $1")
            .bind(globex.context.tenant_id().as_uuid())
            .fetch_one(world.database.owner())
            .await
            .expect("count");
    assert_eq!(kept_in_globex, 0);

    // Globex's session goes on; its own sign-out frames Globex's client
    // alone, with Globex's issuer, and Acme's page knows nothing of it.
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");
    let (status, _) = globex_browser
        .send(Method::DELETE, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (frames, _) = signed_out_frames(&world, globex.slug, &mut globex_browser).await;
    assert_eq!(frames.len(), 1, "{frames:?}");
    assert!(
        frames[0].contains("iss=http%3A%2F%2Flocalhost%3A8080%2Ftenants%2Fglobex"),
        "{}",
        frames[0]
    );
    assert!(
        frames[0].contains(&format!(
            "sid={}",
            globex_claims["sid"].as_str().expect("sid")
        )),
        "{}",
        frames[0]
    );
    let (frames, _) = signed_out_frames(&world, acme.slug, &mut globex_browser).await;
    assert!(frames.is_empty(), "{frames:?}");
    let _ = std::fs::remove_dir_all(&pages);
}

/// The ID token a person gets at a tenant's first-party client, as it
/// came, signed in with the shared address in `browser`.
async fn raw_id_token(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
    browser: &mut Browser,
) -> String {
    let back = authorized(browser, &authorize_path(tenant.slug, client.0)).await;
    let (status, tokens) = oauth_form(
        world,
        tenant,
        "token",
        client,
        &[
            ("grant_type", "authorization_code"),
            ("code", back.get("code").expect("a code")),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    tokens["id_token"].as_str().expect("an ID token").to_owned()
}

#[tokio::test]
async fn an_id_token_of_one_tenant_is_no_hint_at_another_tenants_authorization_endpoint() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_secret) = first_party_client(&world, acme).await;
    let (globex_client, _) = first_party_client(&world, globex).await;
    let mut acme_browser = Browser::not_following(&world.server);
    let (_, body) = acme_browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let hint = raw_id_token(
        &world,
        acme,
        (&acme_client, &acme_secret),
        &mut acme_browser,
    )
    .await;
    // The person with the same address, signed in to Globex.
    let mut globex_browser = Browser::not_following(&world.server);
    let (_, body) = globex_browser.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");

    // Acme's ID token, the hint of a request of Globex's client at Globex,
    // with `prompt=none` and without: not an ID token of Globex, so
    // `invalid_request` at the client's redirect address, never a code and
    // never a sign-in.
    for more in [
        vec![("id_token_hint", hint.as_str()), ("prompt", "none")],
        vec![("id_token_hint", hint.as_str())],
    ] {
        let back = authorized(
            &mut globex_browser,
            &authorize_path_with(globex.slug, &globex_client, &more),
        )
        .await;
        assert_eq!(
            back.get("error").map(String::as_str),
            Some("invalid_request")
        );
        assert_eq!(back.get("code"), None);
        assert_eq!(back.get("state").map(String::as_str), Some("the state"));
    }
    // Where it belongs, with `prompt=none`, it is answered with a code.
    let back = authorized(
        &mut acme_browser,
        &authorize_path_with(
            acme.slug,
            &acme_client,
            &[("id_token_hint", hint.as_str()), ("prompt", "none")],
        ),
    )
    .await;
    assert!(back.contains_key("code"), "{back:?}");
}

/// A tenant's published keys of `use` `enc`, by their `alg`, as `josekit`
/// reads them.
async fn published_encryption_keys(
    world: &World,
    tenant: &Tenant,
) -> std::collections::BTreeMap<String, josekit::jwk::Jwk> {
    let url = format!("{}/tenants/{}/oauth2/jwks", world.server.base, tenant.slug);
    let set: serde_json::Value = Client::new()
        .get(url)
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    set["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .filter(|key| key["use"] == "enc")
        .map(|key| {
            let serde_json::Value::Object(map) = key.clone() else {
                panic!("a key is an object")
            };
            (
                key["alg"].as_str().expect("alg").to_owned(),
                josekit::jwk::Jwk::from_map(map).expect("a key"),
            )
        })
        .collect()
}

/// An unsigned request object of `client`, for the request
/// [`authorize_path`] makes, encrypted with `ECDH-ES` to `key`.
fn request_object_to(key: &josekit::jwk::Jwk, client: &str) -> String {
    use base64::Engine as _;
    let encode = |value: serde_json::Value| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
    };
    let object = format!(
        "{}.{}.",
        encode(serde_json::json!({"alg": "none"})),
        encode(serde_json::json!({
            "client_id": client,
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid offline_access invoices:read",
            "state": "the state",
            "code_challenge": hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest),
            "code_challenge_method": "S256",
        }))
    );
    let mut header = josekit::jwe::JweHeader::new();
    header.set_content_encryption("A128GCM");
    header.set_key_id(key.key_id().expect("a kid"));
    josekit::jwe::serialize_compact(
        object.as_bytes(),
        &header,
        &josekit::jwe::ECDH_ES.encrypter_from_jwk(key).expect("key"),
    )
    .expect("encrypted")
}

/// A first-party client of `tenant` whose ID tokens are encrypted with
/// `ECDH-ES` to a key on P-256 of its own, with the PKCS#8 of that key.
async fn encrypting_client(world: &World, tenant: &Tenant) -> ((String, String), Vec<u8>) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{ApplicationPorts, ApplicationService, ClientId, EncryptionChoice};
    let (id, secret) = first_party_client(world, tenant).await;
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
    let pkcs8 = pair.to_pkcs8v1().expect("written").as_ref().to_vec();
    let point = pair.public_key().as_ref();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let client: ClientId = id.parse().expect("an identifier");
    applications
        .add_client_key(
            &tenant.context,
            client,
            &serde_json::json!({
                "kty": "EC", "crv": "P-256", "kid": "receiving", "use": "enc",
                "x": encode(&point[1..33]), "y": encode(&point[33..65]),
            })
            .to_string(),
            Caller::system(),
        )
        .await
        .expect("a key for encryption");
    let mut settings = applications
        .client(&tenant.context, client)
        .await
        .expect("client")
        .snapshot()
        .settings
        .clone();
    settings.id_token_encryption = Some(EncryptionChoice {
        key_management: hodor_kernel::KeyManagement::EcdhEs,
        content: hodor_kernel::ContentEncryption::A128CbcHs256,
    });
    applications
        .change_client(&tenant.context, client, settings, Caller::system())
        .await
        .expect("encrypted ID tokens");
    ((id, secret), pkcs8)
}

#[tokio::test]
async fn a_request_object_or_an_id_token_encrypted_in_one_tenant_means_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Each tenant publishes encryption keys of its own, and its
    // administrator rotates them in its tenant only.
    let (acme_keys, globex_keys) = (
        published_encryption_keys(&world, acme).await,
        published_encryption_keys(&world, globex).await,
    );
    assert_eq!(acme_keys.len(), 2);
    let kids = |keys: &std::collections::BTreeMap<String, josekit::jwk::Jwk>| {
        keys.values()
            .map(|key| key.key_id().expect("kid").to_owned())
            .collect::<Vec<_>>()
    };
    assert!(
        kids(&acme_keys)
            .iter()
            .all(|kid| !kids(&globex_keys).contains(kid))
    );
    let (status, rotated) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/keys/enc:rotate",
            Some(serde_json::json!({ "algorithm": "ECDH-ES" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let rotated = rotated["id"].as_str().expect("id").to_owned();
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::POST,
            &format!("/keys/enc/versions/{rotated}:revoke"),
            Some(serde_json::json!({ "reason": "not ours" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let acme_keys = published_encryption_keys(&world, acme).await;
    assert_eq!(acme_keys["ECDH-ES"].key_id(), Some(rotated.as_str()));
    assert!(!kids(&published_encryption_keys(&world, globex).await).contains(&rotated));

    // An object for Globex's client, encrypted to Acme's key, is refused at
    // Globex as one that does not decrypt; encrypted to Globex's own, it
    // is the request.
    let ((globex_client, _), globex_key) = encrypting_client(&world, globex).await;
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let stolen = request_object_to(&acme_keys["ECDH-ES"], &globex_client);
    let back = authorized(
        &mut browser,
        &authorize_path_with(globex.slug, &globex_client, &[("request", stolen.as_str())]),
    )
    .await;
    assert_eq!(
        back.get("error").map(String::as_str),
        Some("invalid_request_object"),
        "{back:?}"
    );
    assert_eq!(
        back.get("error_description").map(String::as_str),
        Some("the request object does not decrypt")
    );
    assert_eq!(back.get("code"), None);
    let own = request_object_to(&globex_keys["ECDH-ES"], &globex_client);
    let back = authorized(
        &mut browser,
        &authorize_path_with(globex.slug, &globex_client, &[("request", own.as_str())]),
    )
    .await;
    assert!(back.contains_key("code"), "{back:?}");

    // An ID token Acme encrypted to its client's key does not open with
    // Globex's client's key of the same algorithm, and opens with its own.
    let ((acme_client, acme_secret), acme_key) = encrypting_client(&world, acme).await;
    let mut acme_browser = Browser::not_following(&world.server);
    let (_, body) = acme_browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let encrypted = raw_id_token(
        &world,
        acme,
        (&acme_client, &acme_secret),
        &mut acme_browser,
    )
    .await;
    assert_eq!(encrypted.split('.').count(), 5, "encrypted");
    let open_with = |pkcs8: &[u8]| {
        josekit::jwe::deserialize_compact(
            &encrypted,
            &josekit::jwe::ECDH_ES
                .decrypter_from_der(pkcs8)
                .expect("key"),
        )
    };
    assert!(
        open_with(&globex_key).is_err(),
        "another tenant's client's key"
    );
    assert!(open_with(&acme_key).is_ok(), "its own client's key");
}

/// The ID token and the access token a person gets at a tenant's
/// first-party client, signed in with the shared address.
async fn first_party_tokens(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
) -> (serde_json::Value, serde_json::Value) {
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let back = authorized(&mut browser, &authorize_path(tenant.slug, client.0)).await;
    let code = back.get("code").expect("a code");
    let (status, tokens) = oauth_form(
        world,
        tenant,
        "token",
        client,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    (
        claims_of(tokens["id_token"].as_str().expect("an ID token")),
        claims_of(tokens["access_token"].as_str().expect("an access token")),
    )
}

#[tokio::test]
async fn one_tenants_claim_mappers_are_out_of_reach_of_another_and_read_only_their_own_tenant() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let finance = created(
        &world,
        acme,
        "/groups",
        serde_json::json!({ "name": "finance" }),
    )
    .await;
    let (status, _) = call(
        &world,
        acme,
        Method::POST,
        format!("/groups/{finance}/members"),
        Some(serde_json::json!({ "kind": "user", "id": acme.ana.to_string() })),
    )
    .await;
    assert!(status.is_success(), "{status}");
    let (acme_client, acme_secret) = first_party_client(&world, acme).await;
    let (globex_client, globex_secret) = first_party_client(&world, globex).await;
    let mappers = format!("/clients/{acme_client}/claim-mappers");
    let mapper = created(
        &world,
        acme,
        &mappers,
        serde_json::json!({
            "claim": "in_finance",
            "targets": ["id_token", "access_token"],
            "source": { "kind": "group_member", "group_id": finance },
        }),
    )
    .await;

    // Globex's administrator, naming Acme's client and mapper at Globex,
    // finds no such client.
    let replacement = serde_json::json!({
        "claim": "plan",
        "targets": ["userinfo"],
        "source": { "kind": "constant", "value": "gold" },
    });
    for (method, path, body) in [
        (Method::GET, mappers.clone(), None),
        (Method::POST, mappers.clone(), Some(replacement.clone())),
        (Method::GET, format!("{mappers}/{mapper}"), None),
        (
            Method::PUT,
            format!("{mappers}/{mapper}"),
            Some(replacement.clone()),
        ),
        (Method::DELETE, format!("{mappers}/{mapper}"), None),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert_eq!(answer["code"], "oauth.client_not_found", "{method} {path}");
    }
    // Acme's mapper, named under Globex's own client, is not one of it.
    let (status, answer) = call(
        &world,
        globex,
        Method::GET,
        format!("/clients/{globex_client}/claim-mappers/{mapper}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    assert_eq!(answer["code"], "oauth.claim_mapper_not_found");
    // A mapper of Globex cannot name Acme's group.
    let globex_mappers = format!("/clients/{globex_client}/claim-mappers");
    let (status, answer) = call(
        &world,
        globex,
        Method::POST,
        globex_mappers.clone(),
        Some(serde_json::json!({
            "claim": "in_finance",
            "targets": ["id_token"],
            "source": { "kind": "group_member", "group_id": finance },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["code"], "oauth.claim_mapper_group_unknown");

    // Globex's own mapper of the person's groups reads Globex's groups
    // only: the person with the same address is in none there.
    created(
        &world,
        globex,
        &globex_mappers,
        serde_json::json!({
            "claim": "teams",
            "targets": ["id_token", "access_token"],
            "source": { "kind": "groups" },
        }),
    )
    .await;
    let (identity, access) =
        first_party_tokens(&world, globex, (&globex_client, &globex_secret)).await;
    assert_eq!(identity["teams"], serde_json::json!([]));
    assert_eq!(access["teams"], serde_json::json!([]));
    assert!(
        identity.get("in_finance").is_none(),
        "Acme's mapper is Acme's"
    );

    // Where it belongs, the mapper writes the group, unchanged.
    let (identity, access) = first_party_tokens(&world, acme, (&acme_client, &acme_secret)).await;
    assert_eq!(identity["in_finance"], true);
    assert_eq!(access["in_finance"], true);
    assert!(
        identity.get("teams").is_none(),
        "Globex's mapper is Globex's"
    );
    let (_, listed) = call(&world, acme, Method::GET, mappers, None).await;
    assert_eq!(listed["items"][0]["id"], mapper.as_str());
    assert_eq!(listed["items"][0]["claim"], "in_finance");
}

#[tokio::test]
async fn one_tenants_second_factor_policy_asks_no_enrollment_of_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    require_second_factor(&world, acme).await;

    // In Acme the shared person, who has no second factor, is asked to set
    // one up after the password, and nobody is signed in yet.
    let (in_acme, body) = waiting_after_password(&world, acme).await;
    assert_eq!(
        (body["status"].as_str(), body["step"].as_str()),
        (Some("pending"), Some("enrollment")),
        "{body}"
    );
    assert!(!in_acme.cookies.contains_key(SESSION_COOKIE));

    // In Globex, which requires nothing more, the person with the same
    // address signs in with the password alone.
    let (mut in_globex, body) = waiting_after_password(&world, globex).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, who) = in_globex
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(who["methods"], serde_json::json!(["password"]));

    // Acme's sign-in, still waiting, is finished only by enrolling there.
    let mut carried = Browser::new(&world.server);
    carried.cookies = in_acme.cookies.clone();
    carried.csrf_token = in_acme.csrf_token.clone();
    let (status, body) = carried
        .send(Method::GET, "/tenants/acme/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["step"], "enrollment", "{body}");
}

/// A bundle of one `jwt-svid` key named `key_id`, for a trust domain.
fn bundle_naming(key_id: &str) -> serde_json::Value {
    serde_json::json!({
        "spiffe_sequence": 1,
        "keys": [{
            "use": "jwt-svid",
            "kty": "EC",
            "crv": "P-256",
            "kid": key_id,
            "x": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "y": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI",
        }],
    })
}

#[tokio::test]
async fn one_tenants_trust_domain_is_never_read_for_another_even_under_the_same_name() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let mut ids = Vec::new();
    for (tenant, key_id) in [(acme, "acme-key"), (globex, "globex-key")] {
        let (status, added) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/trust-domains",
                Some(serde_json::json!({
                    "name": "cluster.local",
                    "source": "uploaded",
                    "bundle": bundle_naming(key_id),
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{added}");
        ids.push(added["id"].as_str().expect("id").to_owned());
    }
    let (ours, theirs) = (&ids[0], &ids[1]);

    // Each tenant lists its own trust domain of that name, with its own
    // bundle, and nothing of the other's.
    for (tenant, own, other_key) in [(acme, ours, "globex-key"), (globex, theirs, "acme-key")] {
        let (status, listed) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/trust-domains",
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let items = listed["items"].as_array().expect("items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"].as_str(), Some(own.as_str()));
        assert!(!listed.to_string().contains(other_key));
    }

    // Globex's administrator names Acme's trust domain: it does not exist.
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        let (status, body) = world
            .admin(
                globex,
                &globex.administrator_token,
                method.clone(),
                &format!("/trust-domains/{ours}"),
                Some(serde_json::json!({ "source": "mesh" })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(body["code"], "keys.trust_domain_not_found", "{method}");
    }
    // Replacing and removing its own changes nothing of Acme's.
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::PUT,
            &format!("/trust-domains/{theirs}"),
            Some(serde_json::json!({ "source": "mesh" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::DELETE,
            &format!("/trust-domains/{theirs}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, kept) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/trust-domains/{ours}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept["source"], "uploaded");
    assert_eq!(kept["bundle"]["keys"][0]["kid"], "acme-key");

    // Globex may add `cluster.local` again: the name is Acme's only in Acme.
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({ "name": "cluster.local", "source": "mesh" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // A bundle endpoint at a private address is refused, in either tenant,
    // and nothing is stored.
    for url in [
        "https://127.0.0.1/bundle",
        "https://10.1.2.3/bundle",
        "https://169.254.169.254/latest",
        "https://localhost/bundle",
    ] {
        let (status, body) = world
            .admin(
                acme,
                &acme.administrator_token,
                Method::POST,
                "/trust-domains",
                Some(serde_json::json!({
                    "name": "private.example",
                    "source": "bundle_endpoint",
                    "bundle_endpoint_url": url,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{url}");
        assert!(
            body["code"] == "keys.bundle_endpoint_forbidden"
                || body["code"] == "keys.bundle_endpoint_unresolvable",
            "{url}: {body}"
        );
    }
    let (_, listed) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/trust-domains",
            None,
        )
        .await;
    assert_eq!(listed["items"].as_array().map(Vec::len), Some(1));
}

/// An authority of a tenant's `cluster.local`: a P-256 key made here, as
/// SPIRE would sign JWT-SVIDs with, under the same `kid` in both tenants.
struct SvidAuthority {
    pkcs8: Vec<u8>,
    public: Vec<u8>,
}

impl SvidAuthority {
    const KID: &'static str = "cluster-2026-11";

    fn new() -> Self {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("a key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("the key reads");
        Self {
            pkcs8: pkcs8.as_ref().to_vec(),
            public: pair.public_key().as_ref().to_vec(),
        }
    }

    fn bundle(&self) -> serde_json::Value {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let (x, y) = self.public[1..].split_at(32);
        serde_json::json!({ "keys": [{
            "use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": Self::KID,
            "x": encode(x), "y": encode(y),
        }] })
    }

    /// A JWT-SVID of `subject` for `audience`, made distinct by `nonce`.
    fn svid(&self, subject: &str, audience: &str, nonce: &str) -> String {
        self.svid_for(subject, &serde_json::json!(audience), nonce)
    }

    /// A JWT-SVID of `subject` whose `aud` is `audience` as given: one
    /// text, or an array.
    fn svid_for(&self, subject: &str, audience: &serde_json::Value, nonce: &str) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(Self::KID.to_owned());
        jsonwebtoken::encode(
            &header,
            &serde_json::json!({
                "sub": subject, "aud": audience, "iat": now, "exp": now + 300, "x-nonce": nonce,
            }),
            &jsonwebtoken::EncodingKey::from_ec_der(&self.pkcs8),
        )
        .expect("a JWT-SVID")
    }
}

/// A tenant trusting its own `cluster.local`, signed by `authority`, with
/// a service account's client bound to `spiffe_id` there. Answers the
/// client's identifier and the tenant's issuer.
async fn workload_bound_to(
    world: &World,
    tenant: &Tenant,
    authority: &SvidAuthority,
    spiffe_id: &str,
) -> (String, String) {
    let token = &tenant.administrator_token;
    let (status, added) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/trust-domains",
            Some(serde_json::json!({
                "name": "cluster.local", "source": "uploaded", "bundle": authority.bundle(),
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let (account, _) = service_account_with_a_client(world, tenant).await;
    let (_, applications) = world
        .admin(tenant, token, Method::GET, "/applications", None)
        .await;
    let application = applications["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["name"] == "Exports")
        .and_then(|item| item["id"].as_str())
        .expect("the application")
        .to_owned();
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(serde_json::json!({
                "name": "Nightly export", "type": "confidential",
                "authentication_method": "spiffe_jwt", "spiffe_id": spiffe_id,
                "grant_types": ["client_credentials"], "allowed_scopes": ["read"],
                "principal": account
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    let discovery: serde_json::Value = reqwest::get(format!(
        "{}/tenants/{}/.well-known/openid-configuration",
        world.server.base, tenant.slug
    ))
    .await
    .expect("response")
    .json()
    .await
    .expect("JSON");
    (
        client["id"].as_str().expect("id").to_owned(),
        discovery["issuer"].as_str().expect("issuer").to_owned(),
    )
}

/// A token request of `client` at `tenant`, proven with `svid`.
async fn token_with_svid(
    world: &World,
    tenant: &Tenant,
    client: &str,
    svid: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "client_credentials"),
                    ("client_id", client),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
                    ),
                    ("client_assertion", svid),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_jwt_svid_for_one_tenant_is_refused_by_another_under_the_same_trust_domain_name() {
    const EXPORT: &str = "spiffe://cluster.local/ns/payroll/sa/export";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_authority, globex_authority) = (SvidAuthority::new(), SvidAuthority::new());
    // Both tenants trust a `cluster.local` and bind the same identifier.
    let (acme_client, acme_issuer) = workload_bound_to(&world, acme, &acme_authority, EXPORT).await;
    let (globex_client, globex_issuer) =
        workload_bound_to(&world, globex, &globex_authority, EXPORT).await;

    // Acme's JWT-SVID, for Acme, at Globex: for Globex's client and for
    // Acme's, which Globex does not have.
    let for_acme = acme_authority.svid(EXPORT, &acme_issuer, "one");
    for client in [&globex_client, &acme_client] {
        let (status, body) = token_with_svid(&world, globex, client, &for_acme).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_client");
    }
    // Acme's authority, even for Globex's issuer and under the same kid:
    // Globex's `cluster.local` is its own.
    let forged = acme_authority.svid(EXPORT, &globex_issuer, "two");
    let (status, _) = token_with_svid(&world, globex, &globex_client, &forged).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Globex's own JWT-SVID, at Acme.
    let for_globex = globex_authority.svid(EXPORT, &globex_issuer, "three");
    let (status, _) = token_with_svid(&world, acme, &acme_client, &for_globex).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Each passes at its own tenant, the refusals elsewhere notwithstanding.
    let (status, body) = token_with_svid(&world, acme, &acme_client, &for_acme).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = token_with_svid(&world, globex, &globex_client, &for_globex).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A tenant's application with the scope `read`, a trust domain
/// `cluster.local` trusting `authority` when one is given, and a client of
/// `spiffe_x509` bound to `identity`. Answers the client's identifier.
async fn workload_client_trusting(
    world: &World,
    tenant: &Tenant,
    authority: Option<&hodor_adapters_crypto::testing::certificates::TestAuthority>,
    identity: &str,
) -> String {
    use hodor_adapters_crypto::testing::certificates::bundle;
    let token = &tenant.administrator_token;
    let (status, _) = world
        .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Shop", "first_party": true })),
        )
        .await;
    let (status, _) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application["id"],
                "audience": "https://api.shop.example",
                "name": "Shop interface",
                "scopes": [{ "name": "read", "description": "Reads orders" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    if let Some(authority) = authority {
        let (status, added) = world
            .admin(
                tenant,
                token,
                Method::POST,
                "/trust-domains",
                Some(serde_json::json!({
                    "name": "cluster.local",
                    "source": "uploaded",
                    "bundle": bundle(&[authority.bundle_element()]),
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{added}");
    }
    let (status, account) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Shop web", "owners": [tenant.ana] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{account}");
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Web",
                "type": "confidential",
                "authentication_method": "spiffe_x509",
                "spiffe_id": identity,
                "principal": account["id"],
                "grant_types": ["client_credentials"],
                "allowed_scopes": ["read"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    client["id"].as_str().expect("id").to_owned()
}

/// Asks a tenant's token endpoint for client credentials with the client's
/// identifier alone and a certificate in `Client-Cert`, as the trusted
/// proxy in front of Hodor would forward it.
async fn token_with_certificate(
    world: &World,
    tenant: &Tenant,
    client: &str,
    certificate: &[u8],
) -> StatusCode {
    token_with_chain(world, tenant, client, certificate, None).await
}

/// The same, with a certificate above it in `Client-Cert-Chain`.
async fn token_with_chain(
    world: &World,
    tenant: &Tenant,
    client: &str,
    certificate: &[u8],
    chain: Option<&[u8]>,
) -> StatusCode {
    use base64::Engine as _;
    let encoded = |der: &[u8]| {
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    let mut request = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("client-cert", encoded(certificate));
    if let Some(chain) = chain {
        request = request.header("client-cert-chain", encoded(chain));
    }
    request
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "client_credentials"),
                    ("client_id", client),
                    ("scope", "read"),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn a_certificate_of_one_tenants_trust_domain_is_refused_by_another_under_the_same_name() {
    use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let identity = "spiffe://cluster.local/ns/shop/sa/web";
    // Two meshes, each named `cluster.local`, each with an authority of its
    // own, and a client in each bound to the same identifier.
    let (acme_mesh, globex_mesh) = (TestAuthority::root("mesh"), TestAuthority::root("mesh"));
    let acme_client = workload_client_trusting(&world, acme, Some(&acme_mesh), identity).await;
    let globex_client =
        workload_client_trusting(&world, globex, Some(&globex_mesh), identity).await;
    let acme_certificate = acme_mesh.issue(&Leaf::uri(identity));
    let globex_certificate = globex_mesh.issue(&Leaf::uri(identity));

    // Each certificate proves its own tenant's client.
    for (tenant, client, certificate) in [
        (acme, &acme_client, &acme_certificate),
        (globex, &globex_client, &globex_certificate),
    ] {
        assert_eq!(
            token_with_certificate(&world, tenant, client, certificate).await,
            StatusCode::OK
        );
    }
    // Acme's certificate is refused by Globex's client of the same
    // identifier, under Globex's trust domain of the same name, and the
    // other way round.
    assert_eq!(
        token_with_certificate(&world, globex, &globex_client, &acme_certificate).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        token_with_certificate(&world, acme, &acme_client, &globex_certificate).await,
        StatusCode::UNAUTHORIZED
    );
    // Acme's client is unknown at Globex, whatever certificate comes with it.
    for certificate in [&acme_certificate, &globex_certificate] {
        assert_eq!(
            token_with_certificate(&world, globex, &acme_client, certificate).await,
            StatusCode::UNAUTHORIZED
        );
    }
}

/// The tenant's signing keys, an application `Shop` and a resource server
/// with the scope `read`; the application's identifier.
async fn shop(world: &World, tenant: &Tenant) -> String {
    let token = &tenant.administrator_token;
    let (status, _) = world
        .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Shop", "first_party": true })),
        )
        .await;
    let (status, _) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application["id"],
                "audience": "https://api.shop.example",
                "name": "Shop interface",
                "scopes": [{ "name": "read", "description": "Reads orders" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    application["id"].as_str().expect("id").to_owned()
}

/// A client of the client credentials grant of `application`, allowed
/// `read`, with `fields` besides.
async fn client_with(
    world: &World,
    tenant: &Tenant,
    application: &str,
    fields: serde_json::Value,
) -> String {
    let mut body = serde_json::json!({
        "name": "Billing server",
        "type": "confidential",
        "grant_types": ["client_credentials"],
        "allowed_scopes": ["read"],
    });
    for (field, value) in fields.as_object().expect("an object") {
        body[field] = value.clone();
    }
    let (status, client) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    client["id"].as_str().expect("id").to_owned()
}

#[tokio::test]
async fn one_tenants_authorities_for_client_certificates_and_clients_keys_authenticate_nothing_in_another()
 {
    use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority, self_signed};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_shop, globex_shop) = (shop(&world, acme).await, shop(&world, globex).await);
    let company = TestAuthority::root("Example Corp");
    let other = TestAuthority::root("Example Corp");
    let (status, added) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/client-certificate-authorities",
            Some(serde_json::json!({ "name": "Example Corp", "certificate": company.pem() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let acme_authority = added["id"].as_str().expect("id").to_owned();
    // Both tenants have a client of the same subject value; only Acme
    // trusts the company's authority.
    let subject = serde_json::json!({
        "authentication_method": "tls_client_auth",
        "tls_client_auth_san_dns": "billing.example.com",
    });
    let acme_client = client_with(&world, acme, &acme_shop, subject.clone()).await;
    let globex_client = client_with(&world, globex, &globex_shop, subject).await;
    let certificate = company.issue(&Leaf::dns("billing.example.com"));
    assert_eq!(
        token_with_certificate(&world, acme, &acme_client, &certificate).await,
        StatusCode::OK
    );
    assert_eq!(
        token_with_certificate(&world, globex, &globex_client, &certificate).await,
        StatusCode::UNAUTHORIZED,
        "Globex trusts no authority"
    );
    // Globex trusts an authority of its own, of the same name: the
    // company's certificate is still nothing there, and Globex's certificate
    // nothing at Acme.
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::POST,
            "/client-certificate-authorities",
            Some(serde_json::json!({ "name": "Example Corp", "certificate": other.pem() })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let globex_certificate = other.issue(&Leaf::dns("billing.example.com"));
    assert_eq!(
        token_with_certificate(&world, globex, &globex_client, &globex_certificate).await,
        StatusCode::OK
    );
    assert_eq!(
        token_with_certificate(&world, globex, &globex_client, &certificate).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        token_with_certificate(&world, acme, &acme_client, &globex_certificate).await,
        StatusCode::UNAUTHORIZED
    );
    // Acme's client is unknown at Globex.
    assert_eq!(
        token_with_certificate(&world, globex, &acme_client, &certificate).await,
        StatusCode::UNAUTHORIZED
    );
    // Acme's authority, read and removed by Globex's administrator, is not
    // found, and still authenticates where it belongs.
    for method in [Method::GET, Method::DELETE] {
        let (status, answer) = world
            .admin(
                globex,
                &globex.administrator_token,
                method,
                &format!("/client-certificate-authorities/{acme_authority}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
        assert_eq!(
            answer["code"],
            "oauth.client_certificate_authority_not_found"
        );
    }
    assert_eq!(
        token_with_certificate(&world, acme, &acme_client, &certificate).await,
        StatusCode::OK
    );

    // A certificate of one tenant's client's key, presented for the other
    // tenant's client of the same method and its own key.
    let mut clients = Vec::new();
    for (tenant, application) in [(acme, &acme_shop), (globex, &globex_shop)] {
        let (own, jwk) = self_signed(&Leaf::dns("billing.example.com"), "billing");
        let client = client_with(
            &world,
            tenant,
            application,
            serde_json::json!({ "authentication_method": "self_signed_tls_client_auth" }),
        )
        .await;
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                &format!("/clients/{client}/keys"),
                Some(serde_json::json!({ "jwk": jwk })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        clients.push((tenant, client, own));
    }
    let (acme_own, globex_own) = (&clients[0], &clients[1]);
    for (tenant, client, own) in [acme_own, globex_own] {
        assert_eq!(
            token_with_certificate(&world, tenant, client, own).await,
            StatusCode::OK
        );
    }
    assert_eq!(
        token_with_certificate(&world, globex, &globex_own.1, &acme_own.2).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        token_with_certificate(&world, acme, &acme_own.1, &globex_own.2).await,
        StatusCode::UNAUTHORIZED
    );
}

/// A first-party client of `tenant` that signs its request objects with a
/// P-256 key of its own, `kid` `signing` in every tenant; the private half
/// is returned.
async fn request_object_client(world: &World, tenant: &Tenant) -> (String, Vec<u8>) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod,
        ClientSettings, ClientType, CreateClient, GrantType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Billing".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Billing web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, _) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key");
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("pair");
    let point = pair.public_key().as_ref();
    let jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": "signing",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
    });
    applications
        .add_client_key(
            &tenant.context,
            client.id(),
            &jwk.to_string(),
            Caller::system(),
        )
        .await
        .expect("key");
    (client.id().to_string(), pkcs8.as_ref().to_vec())
}

/// Gives `client` of `tenant` the request object address `address`,
/// checked as the server checks it, with the development exception of
/// `web`.
async fn register_request_uri(
    world: &World,
    tenant: &Tenant,
    client: &str,
    web: &ClientWebServer,
    address: &str,
) {
    use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{ApplicationPorts, ApplicationService, ClientId};
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    })
    .with_destinations(Arc::new(
        GuardedHttpClient::new(OutboundPolicy {
            development_hosts: vec![web.host.clone()],
            ..OutboundPolicy::default()
        })
        .expect("guarded client"),
    ));
    let id: ClientId = client.parse().expect("client");
    let mut settings = applications
        .client(&tenant.context, id)
        .await
        .expect("client")
        .snapshot()
        .settings
        .clone();
    settings.request_uris = vec![address.to_owned()];
    applications
        .change_client(&tenant.context, id, settings, Caller::system())
        .await
        .expect("registered");
}

/// Seconds since 1970, as JSON Web Tokens write a time.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// `claims` as a JSON Web Token signed with `ES256` by `key`, under the
/// `kid` every client of this suite gives its key.
fn es256(claims: &serde_json::Value, key: &[u8]) -> String {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let encode = |value: &serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let input = format!(
        "{}.{}",
        encode(&serde_json::json!({"alg": "ES256", "kid": "signing"})),
        encode(claims)
    );
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key).expect("pair");
    let signature = pair
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("signature");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

/// A request object of `client` for `audience`, signed with `key`.
fn request_object(client: &str, audience: &str, key: &[u8]) -> String {
    es256(
        &serde_json::json!({
            "iss": client,
            "aud": audience,
            "exp": now_seconds() + 300,
            "client_id": client,
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid",
            "state": "inside",
            "code_challenge": hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest),
            "code_challenge_method": "S256",
        }),
        key,
    )
}

/// Where the authorization endpoint of `tenant` sends a signed-in browser
/// for `client` with `object`: the status, and the query of the redirect.
async fn with_request_object(
    browser: &mut Browser,
    tenant: &Tenant,
    client: &str,
    object: &str,
) -> (StatusCode, Option<String>) {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", client),
            ("response_type", "code"),
            ("scope", "openid"),
            ("redirect_uri", REDIRECT),
            ("request", object),
        ])
        .finish();
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/{}/oauth2/authorize?{query}", tenant.slug),
            None,
        )
        .await;
    (status, location)
}

#[tokio::test]
async fn a_request_object_signed_for_one_tenant_is_refused_by_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_key) = request_object_client(&world, acme).await;
    let (globex_client, globex_key) = request_object_client(&world, globex).await;
    let acme_issuer = "http://localhost:8080/tenants/acme";
    let globex_issuer = "http://localhost:8080/tenants/globex";
    let object = request_object(&acme_client, acme_issuer, &acme_key);

    // At Acme, the object is the request.
    let mut at_acme = Browser::not_following(&world.server);
    let (_, body) = at_acme.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location) = with_request_object(&mut at_acme, acme, &acme_client, &object).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );

    let mut at_globex = Browser::not_following(&world.server);
    let (_, body) = at_globex.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");

    // At Globex, Acme's client is nobody: Hodor's own page, and nothing is
    // checked or sent to an address.
    let (status, location) =
        with_request_object(&mut at_globex, globex, &acme_client, &object).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);

    // Named for Globex's own client, Acme's object is signed by a key
    // Globex's client does not have.
    let (status, location) =
        with_request_object(&mut at_globex, globex, &globex_client, &object).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    assert!(
        location.contains("error=invalid_request_object") && !location.contains("code="),
        "{location}"
    );

    // Globex's client's own object, made for Acme's issuer, is not for
    // Globex either; for Globex's issuer it is the request.
    let for_acme = request_object(&globex_client, acme_issuer, &globex_key);
    let (_, location) =
        with_request_object(&mut at_globex, globex, &globex_client, &for_acme).await;
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request_object")),
        "{location:?}"
    );
    let for_globex = request_object(&globex_client, globex_issuer, &globex_key);
    let (_, location) =
        with_request_object(&mut at_globex, globex, &globex_client, &for_globex).await;
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );
}

/// A client of a tenant that asks for certificate-bound tokens, of an
/// application with a resource server, allowed to ask the Authorization
/// API, which the tenant opens. Answers the client's identifier and secret.
async fn bound_client(world: &World, tenant: &Tenant) -> (String, String) {
    let token = &tenant.administrator_token;
    let (status, _) = world
        .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let mut shop = String::new();
    for (name, audience, scope) in [
        (
            "Authorization API",
            "urn:hodor:authorization",
            "authz:evaluate",
        ),
        ("Shop", "https://api.shop.example", "read"),
    ] {
        let (_, application) = world
            .admin(
                tenant,
                token,
                Method::POST,
                "/applications",
                Some(serde_json::json!({ "name": name, "first_party": true })),
            )
            .await;
        let (status, _) = world
            .admin(
                tenant,
                token,
                Method::POST,
                "/resource-servers",
                Some(serde_json::json!({
                    "application_id": application["id"],
                    "audience": audience,
                    "name": name,
                    "scopes": [{ "name": scope, "description": "A scope" }]
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        shop = application["id"].as_str().expect("id").to_owned();
    }
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!("/applications/{shop}/clients"),
            Some(serde_json::json!({
                "name": "Shop back end",
                "type": "confidential",
                "grant_types": ["client_credentials"],
                "allowed_scopes": ["authz:evaluate"],
                "tls_client_certificate_bound_access_tokens": true,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    (
        client["id"].as_str().expect("id").to_owned(),
        client["client_secret"]
            .as_str()
            .expect("a secret")
            .to_owned(),
    )
}

/// A form to a tenant's OAuth endpoint from a client of a secret, with the
/// certificate the trusted proxy forwards in `Client-Cert`, if any.
async fn bound_request(
    world: &World,
    tenant: &Tenant,
    endpoint: &str,
    client: &(String, String),
    pairs: &[(&str, &str)],
    certificate: Option<&[u8]>,
) -> serde_json::Value {
    use base64::Engine as _;
    let mut request = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/{endpoint}",
            world.server.base, tenant.slug
        ))
        .basic_auth(&client.0, Some(&client.1))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        );
    if let Some(certificate) = certificate {
        request = request.header(
            "client-cert",
            format!(
                ":{}:",
                base64::engine::general_purpose::STANDARD.encode(certificate)
            ),
        );
    }
    let response = request.send().await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.expect("JSON")
}

/// Asks a tenant's Authorization API with `token` and the certificate the
/// trusted proxy forwards, if any.
async fn evaluate_with(
    world: &World,
    tenant: &Tenant,
    token: &str,
    certificate: Option<&[u8]>,
) -> StatusCode {
    use base64::Engine as _;
    let mut request = Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            world.server.base, tenant.slug
        ))
        .bearer_auth(token)
        .json(&serde_json::json!({
            "subject": { "type": "user", "id": tenant.ana.to_string() },
            "resource": { "type": "order", "id": "order-1" },
            "action": "read",
        }));
    if let Some(certificate) = certificate {
        request = request.header(
            "client-cert",
            format!(
                ":{}:",
                base64::engine::general_purpose::STANDARD.encode(certificate)
            ),
        );
    }
    request.send().await.expect("response").status()
}

#[tokio::test]
async fn a_bound_token_of_one_tenant_is_refused_by_another_even_with_its_certificate() {
    use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_client = bound_client(&world, acme).await;
    let globex_client = bound_client(&world, globex).await;
    let certificate =
        TestAuthority::root("mesh").issue(&Leaf::uri("spiffe://cluster.local/ns/shop/sa/web"));
    let issued = bound_request(
        &world,
        acme,
        "token",
        &acme_client,
        &[
            ("grant_type", "client_credentials"),
            ("scope", "authz:evaluate"),
        ],
        Some(&certificate),
    )
    .await;
    let token = issued["access_token"].as_str().expect("a token");

    // Where it belongs, it is taken with its certificate alone, and
    // introspection answers its `cnf`.
    assert_ne!(
        evaluate_with(&world, acme, token, Some(&certificate)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        evaluate_with(&world, acme, token, None).await,
        StatusCode::UNAUTHORIZED
    );
    let answer = bound_request(
        &world,
        acme,
        "introspect",
        &acme_client,
        &[("token", token)],
        None,
    )
    .await;
    assert_eq!(answer["active"], true, "{answer}");
    assert!(answer["cnf"]["x5t#S256"].is_string(), "{answer}");

    // The other tenant refuses it, with the certificate it is bound to.
    assert_eq!(
        evaluate_with(&world, globex, token, Some(&certificate)).await,
        StatusCode::UNAUTHORIZED
    );
    let answer = bound_request(
        &world,
        globex,
        "introspect",
        &globex_client,
        &[("token", token)],
        Some(&certificate),
    )
    .await;
    assert_eq!(answer, serde_json::json!({ "active": false }));
}

/// A bundle of one `jwt-svid` key named `key_id`, at `sequence`.
fn bundle_numbered(key_id: &str, sequence: u64) -> serde_json::Value {
    let mut bundle = bundle_naming(key_id);
    bundle["spiffe_sequence"] = serde_json::json!(sequence);
    bundle
}

/// SPIFFE bundle endpoints on this machine, one a path: each answers the
/// bundle it was last given, and every path asked for is kept.
#[derive(Clone, Default)]
struct BundleEndpoints {
    bundles: Arc<std::sync::Mutex<std::collections::HashMap<String, String>>>,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
}

impl BundleEndpoints {
    /// Starts answering, and answers the host and port they are at.
    async fn start(&self) -> String {
        use axum::extract::State;
        use axum::http::Uri;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address").to_string();
        let app = axum::Router::new()
            .fallback(axum::routing::get(
                |State(endpoints): State<Self>, uri: Uri| async move {
                    let path = uri.path().to_owned();
                    endpoints
                        .asked
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(path.clone());
                    endpoints
                        .bundles
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&path)
                        .cloned()
                        .map_or((StatusCode::NOT_FOUND, String::new()), |bundle| {
                            (StatusCode::OK, bundle)
                        })
                },
            ))
            .with_state(self.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        address
    }

    fn serve(&self, path: &str, bundle: &serde_json::Value) {
        self.bundles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.to_owned(), bundle.to_string());
    }

    /// The paths asked for since the last time, and forgets them.
    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[tokio::test]
async fn one_tenants_bundle_endpoint_is_fetched_and_refreshed_for_that_tenant_alone() {
    use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
    use hodor_adapters_postgres::{PgDueRefreshes, PgTrustDomainStore};
    use hodor_keys::api::{BundleRefresher, TrustDomainPorts, TrustDomainService};
    const NAME: &str = "spire.example.org";
    let endpoints = BundleEndpoints::default();
    let address = endpoints.start().await;
    endpoints.serve("/acme", &bundle_numbered("acme-key", 1));
    endpoints.serve("/globex", &bundle_numbered("globex-key", 1));
    let world = world_with(&[("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", address.as_str())]).await;
    let (acme, globex) = (&world.acme, &world.globex);

    // Each tenant trusts a SPIRE of the same name, through its own bundle
    // endpoint, fetched when it is saved.
    for tenant in [acme, globex] {
        let (status, added) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/trust-domains",
                Some(serde_json::json!({
                    "name": NAME,
                    "source": "bundle_endpoint",
                    "bundle_endpoint_url": format!("http://{address}/{}", tenant.slug),
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{added}");
        assert_eq!(
            added["bundle"]["keys"][0]["kid"],
            format!("{}-key", tenant.slug)
        );
    }
    assert_eq!(endpoints.asked(), ["/acme", "/globex"]);

    // Acme's SPIRE rotates its authority. Both are due, and the worker's
    // refresher, which finds due trust domains across tenants, fetches
    // each from its own tenant's endpoint and records it in that tenant.
    endpoints.serve("/acme", &bundle_numbered("acme-key-2", 2));
    sqlx::query("UPDATE keys.trust_domain SET next_refresh_at = now() - interval '1 second'")
        .execute(world.database.owner())
        .await
        .expect("due");
    let guarded = || {
        Arc::new(
            GuardedHttpClient::new(OutboundPolicy {
                development_hosts: vec![address.clone()],
                ..OutboundPolicy::default()
            })
            .expect("client"),
        )
    };
    let refresher = BundleRefresher::new(
        TrustDomainService::new(TrustDomainPorts {
            units_of_work: Arc::new(world.database.app().clone()),
            store: Arc::new(PgTrustDomainStore),
            destinations: guarded(),
            http: guarded(),
            digest: Arc::new(Sha256Digest),
            clock: Arc::new(SystemClock),
        }),
        Arc::new(PgDueRefreshes::new(world.database.platform().clone())),
    );
    let leases = refresher.lease_due(10).await.expect("leases");
    assert_eq!(leases.len(), 2);
    for lease in leases {
        refresher.refresh(lease).await.expect("a refresh");
    }
    let mut asked = endpoints.asked();
    asked.sort();
    assert_eq!(asked, ["/acme", "/globex"]);

    // Acme's bundle changed, Globex's did not, and neither holds the
    // other's keys.
    for (tenant, key, other) in [
        (acme, "acme-key-2", "globex-key"),
        (globex, "globex-key", "acme-key"),
    ] {
        let (_, listed) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/trust-domains",
                None,
            )
            .await;
        let items = listed["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{listed}");
        assert_eq!(items[0]["bundle"]["keys"][0]["kid"], key, "{listed}");
        assert!(items[0]["refresh"]["failing_since"].is_null(), "{listed}");
        assert!(!listed.to_string().contains(other), "{listed}");
    }

    // The refresh is in Acme's audit log alone.
    world.record_events().await;
    for (tenant, refreshed) in [(acme, true), (globex, false)] {
        let (_, log) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/audit-records?limit=200",
                None,
            )
            .await;
        let log = log.to_string();
        assert!(log.contains("keys.trust_domain_added"), "{}", tenant.slug);
        assert_eq!(
            log.contains("keys.trust_bundle_refreshed"),
            refreshed,
            "{}",
            tenant.slug
        );
    }

    // When Acme's endpoint stops answering, Acme's fetch fails and keeps
    // its bundle; Globex's, due at the same time, reads.
    endpoints
        .bundles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove("/acme");
    sqlx::query("UPDATE keys.trust_domain SET next_refresh_at = now() - interval '1 second'")
        .execute(world.database.owner())
        .await
        .expect("due");
    for lease in refresher.lease_due(10).await.expect("leases") {
        refresher.refresh(lease).await.expect("a refresh");
    }
    for (tenant, failing) in [(acme, true), (globex, false)] {
        let (_, listed) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/trust-domains",
                None,
            )
            .await;
        let item = &listed["items"][0];
        assert_eq!(
            item["refresh"]["failing_since"].is_string(),
            failing,
            "{listed}"
        );
        assert!(item["bundle"]["keys"][0]["kid"].is_string(), "{listed}");
    }
}

#[tokio::test]
async fn one_authority_two_tenants_trust_proves_a_workload_to_the_tenant_its_jwt_svid_names_alone()
{
    const EXPORT: &str = "spiffe://cluster.local/ns/payroll/sa/export";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // One SPIRE, trusted by both tenants with the same bundle, and the
    // same identifier bound in each: only the audience tells them apart.
    let authority = SvidAuthority::new();
    let (acme_client, acme_issuer) = workload_bound_to(&world, acme, &authority, EXPORT).await;
    let (globex_client, globex_issuer) =
        workload_bound_to(&world, globex, &authority, EXPORT).await;

    // A JWT-SVID for Globex is refused by Acme, and that refusal does not
    // use it up: Globex then takes it.
    let for_globex = authority.svid(EXPORT, &globex_issuer, "one");
    let (status, body) = token_with_svid(&world, acme, &acme_client, &for_globex).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let (status, body) = token_with_svid(&world, globex, &globex_client, &for_globex).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The other way round.
    let for_acme = authority.svid(EXPORT, &acme_issuer, "two");
    let (status, _) = token_with_svid(&world, globex, &globex_client, &for_acme).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = token_with_svid(&world, acme, &acme_client, &for_acme).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Used once, at its own tenant; and still refused by the other.
    let (status, _) = token_with_svid(&world, acme, &acme_client, &for_acme).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = token_with_svid(&world, globex, &globex_client, &for_acme).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A JWT-SVID for both issuers is for neither.
    let for_both = authority.svid_for(
        EXPORT,
        &serde_json::json!([acme_issuer, globex_issuer]),
        "three",
    );
    for (tenant, client) in [(acme, &acme_client), (globex, &globex_client)] {
        let (status, _) = token_with_svid(&world, tenant, client, &for_both).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{}", tenant.slug);
    }
}

/// A tenant's client of `spiffe_x509` bound to `identity`, asking for
/// certificate-bound tokens for the Authorization API, which the tenant
/// opens; its `cluster.local` is given by `trust`. Answers the client's
/// identifier.
async fn mesh_client(
    world: &World,
    tenant: &Tenant,
    identity: &str,
    trust: serde_json::Value,
) -> String {
    let token = &tenant.administrator_token;
    let (status, _) = world
        .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, added) = world
        .admin(tenant, token, Method::POST, "/trust-domains", Some(trust))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Authorization API", "first_party": true })),
        )
        .await;
    let (status, _) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application["id"],
                "audience": "urn:hodor:authorization",
                "name": "Authorization API",
                "scopes": [{ "name": "authz:evaluate", "description": "Asks for decisions" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, account) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "Shop web", "owners": [tenant.ana] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{account}");
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Web",
                "type": "confidential",
                "authentication_method": "spiffe_x509",
                "spiffe_id": identity,
                "principal": account["id"],
                "grant_types": ["client_credentials"],
                "allowed_scopes": ["authz:evaluate"],
                "tls_client_certificate_bound_access_tokens": true,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    client["id"].as_str().expect("id").to_owned()
}

/// What Istio's sidecar writes in front of Hodor for a caller whose
/// certificate names `identity` and has the SHA-256 `hash`: its names and
/// `Hash`, without the certificate.
fn sidecar_header(identity: &str, hash: &str) -> String {
    format!("By=spiffe://cluster.local/ns/hodor/sa/hodor;Hash={hash};Subject=\"\";URI={identity}")
}

/// A token request of `client` at `tenant` with its identifier alone and
/// the header a sidecar wrote.
async fn token_through_the_mesh(
    world: &World,
    tenant: &Tenant,
    client: &str,
    header: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-forwarded-client-cert", header)
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "client_credentials"),
                    ("client_id", client),
                    ("resource", "urn:hodor:authorization"),
                    ("scope", "authz:evaluate"),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// Asks a tenant's Authorization API with `token` and the header a sidecar
/// wrote.
async fn evaluated_through_the_mesh(
    world: &World,
    tenant: &Tenant,
    token: &str,
    header: &str,
) -> StatusCode {
    Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/authorization/evaluate",
            world.server.base, tenant.slug
        ))
        .bearer_auth(token)
        .header("x-forwarded-client-cert", header)
        .json(&serde_json::json!({
            "subject": { "type": "user", "id": tenant.ana.to_string() },
            "resource": { "type": "order", "id": "order-1" },
            "action": "read",
        }))
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn a_mesh_one_tenant_trusts_forwards_identities_and_binds_tokens_for_that_tenant_alone() {
    use base64::Engine as _;
    const WEB: &str = "spiffe://cluster.local/ns/shop/sa/web";
    const HASH: &str = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4";
    const OTHER_HASH: &str = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "x-forwarded-client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Acme trusts its mesh to check certificates; Globex trusts a
    // `cluster.local` of the same name by a bundle, and binds the same
    // identifier.
    let acme_client = mesh_client(
        &world,
        acme,
        WEB,
        serde_json::json!({ "name": "cluster.local", "source": "mesh" }),
    )
    .await;
    let globex_client = mesh_client(
        &world,
        globex,
        WEB,
        serde_json::json!({
            "name": "cluster.local", "source": "uploaded", "bundle": bundle_naming("globex-key"),
        }),
    )
    .await;
    let header = sidecar_header(WEB, HASH);

    // Acme takes the names its mesh forwards, and binds the token to the
    // certificate's hash.
    let (status, issued) = token_through_the_mesh(&world, acme, &acme_client, &header).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let token = issued["access_token"].as_str().expect("a token");
    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        (0..HASH.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&HASH[at..at + 2], 16).expect("hexadecimal"))
            .collect::<Vec<_>>(),
    );
    assert_eq!(claims_of(token)["cnf"]["x5t#S256"], thumbprint);

    // Globex does not: its own `cluster.local` is not checked by a mesh,
    // so names forwarded without a certificate prove nothing there; and
    // Acme's client is unknown to it.
    for client in [&globex_client, &acme_client] {
        let (status, body) = token_through_the_mesh(&world, globex, client, &header).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_client");
    }

    // Acme's bound token is taken by Acme with the certificate it is bound
    // to, and refused by Acme with another; Globex refuses it with either.
    assert_ne!(
        evaluated_through_the_mesh(&world, acme, token, &header).await,
        StatusCode::UNAUTHORIZED
    );
    let other = sidecar_header(WEB, OTHER_HASH);
    assert_eq!(
        evaluated_through_the_mesh(&world, acme, token, &other).await,
        StatusCode::UNAUTHORIZED
    );
    for forwarded in [&header, &other] {
        assert_eq!(
            evaluated_through_the_mesh(&world, globex, token, forwarded).await,
            StatusCode::UNAUTHORIZED
        );
    }

    // Once Globex trusts its own mesh too, it takes its own client's
    // identity, and Acme's token is still refused there.
    let (_, listed) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/trust-domains",
            None,
        )
        .await;
    let id = listed["items"][0]["id"].as_str().expect("id").to_owned();
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::PUT,
            &format!("/trust-domains/{id}"),
            Some(serde_json::json!({ "source": "mesh" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = token_through_the_mesh(&world, globex, &globex_client, &header).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        evaluated_through_the_mesh(&world, globex, token, &header).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn one_tenants_certificate_authority_is_never_read_published_or_used_for_another() {
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let request = serde_json::json!({ "kind": "root", "trust_domains": ["cluster.local"] });
    let (status, created) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/certificate-authority",
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let bundle = |tenant: &Tenant| {
        let url = format!(
            "{}/tenants/{}/certificate-authority/bundle",
            world.server.base, tenant.slug
        );
        async move {
            let response = Client::new().get(url).send().await.expect("response");
            let status = response.status();
            (
                status,
                response
                    .json::<serde_json::Value>()
                    .await
                    .unwrap_or_default(),
            )
        }
    };

    // Globex has none: not to read, publish, install or remove, with its
    // own administrator's token.
    let token = &globex.administrator_token;
    for (method, path) in [
        (Method::GET, "/certificate-authority"),
        (Method::DELETE, "/certificate-authority"),
    ] {
        let (status, body) = world.admin(globex, token, method.clone(), path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(body["code"], "keys.authority_not_found", "{method} {path}");
    }
    let (status, body) = world
        .admin(
            globex,
            token,
            Method::POST,
            "/certificate-authority:install",
            Some(serde_json::json!({ "certificate": created["certificate"] })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "keys.authority_not_found");
    let (status, _) = bundle(globex).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, domains) = world
        .admin(globex, token, Method::GET, "/trust-domains", None)
        .await;
    assert_eq!(domains["items"], serde_json::json!([]));

    // Globex makes its own for a trust domain of the same name: another
    // key, another certificate, another bundle, and Acme's stays.
    let (status, theirs) = world
        .admin(
            globex,
            token,
            Method::POST,
            "/certificate-authority",
            Some(request),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{theirs}");
    assert_ne!(theirs["key"]["id"], created["key"]["id"]);
    assert_ne!(theirs["certificate"], created["certificate"]);
    let ((_, acme_bundle), (_, globex_bundle)) = (bundle(acme).await, bundle(globex).await);
    assert_ne!(acme_bundle, globex_bundle);
    let (_, read) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/certificate-authority",
            None,
        )
        .await;
    assert_eq!(read, created);

    // Globex removes its own; Acme's is untouched.
    let (status, _) = world
        .admin(
            globex,
            token,
            Method::DELETE,
            "/certificate-authority",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, kept) = bundle(acme).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept, acme_bundle);
    let (_, domains) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/trust-domains",
            None,
        )
        .await;
    assert_eq!(domains["items"][0]["name"], "cluster.local");
    assert_eq!(domains["items"][0]["bundle"], acme_bundle);
}

#[tokio::test]
async fn an_intermediate_of_one_tenants_authority_is_never_read_withdrawn_or_trusted_by_another() {
    use base64::Engine as _;
    use hodor_adapters_crypto::testing::certificates::{Leaf, MeshIntermediate, MeshRequest};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let identity = "spiffe://cluster.local/ns/shop/sa/web";
    // Each tenant has its own authority for a trust domain of the same
    // name, and a client bound to the same identifier.
    for tenant in [acme, globex] {
        let (status, created) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/certificate-authority",
                Some(serde_json::json!({ "kind": "root", "trust_domains": ["cluster.local"] })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }
    let acme_client = workload_client_trusting(&world, acme, None, identity).await;
    let globex_client = workload_client_trusting(&world, globex, None, identity).await;

    // Acme's authority signs a mesh's intermediate.
    let mesh = MeshIntermediate::new(&MeshRequest::authority("istio-ca"));
    async fn sign(
        world: &World,
        tenant: &Tenant,
        request: &str,
    ) -> (StatusCode, serde_json::Value) {
        world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/certificate-authority/intermediates",
                Some(serde_json::json!({ "certificate_signing_request": request })),
            )
            .await
    }
    let (status, signed) = sign(&world, acme, mesh.request()).await;
    assert_eq!(status, StatusCode::CREATED, "{signed}");
    let id = signed["id"].as_str().expect("id").to_owned();
    let der = |answer: &serde_json::Value| {
        let body: String = answer["certificate"]
            .as_str()
            .expect("PEM")
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("base64")
    };
    let acme_intermediate = der(&signed);
    let workload = mesh.issue(&Leaf::uri(identity));

    // Trusted by Acme; never by Globex, whose authority of the same name
    // did not sign it.
    assert_eq!(
        token_with_chain(
            &world,
            acme,
            &acme_client,
            &workload,
            Some(&acme_intermediate)
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        token_with_chain(
            &world,
            globex,
            &globex_client,
            &workload,
            Some(&acme_intermediate)
        )
        .await,
        StatusCode::UNAUTHORIZED
    );

    // Globex neither reads, lists nor withdraws Acme's intermediate.
    let token = &globex.administrator_token;
    let path = format!("/certificate-authority/intermediates/{id}");
    let (status, body) = world.admin(globex, token, Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "keys.intermediate_not_found");
    let (status, body) = world
        .admin(
            globex,
            token,
            Method::POST,
            &format!("{path}:withdraw"),
            Some(serde_json::json!({ "reason": "not ours" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "keys.intermediate_not_found");
    let (_, listed) = world
        .admin(
            globex,
            token,
            Method::GET,
            "/certificate-authority/intermediates",
            None,
        )
        .await;
    assert_eq!(listed["items"], serde_json::json!([]));

    // Acme withdraws it: refused at Acme from the next request. The
    // withdrawal is Acme's alone: Globex signs the same key and trusts it.
    let (status, _) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            &format!("{path}:withdraw"),
            Some(serde_json::json!({ "reason": "leaked" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        token_with_chain(
            &world,
            acme,
            &acme_client,
            &workload,
            Some(&acme_intermediate)
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    let (status, theirs) = sign(&world, globex, mesh.request()).await;
    assert_eq!(status, StatusCode::CREATED, "{theirs}");
    assert_eq!(
        token_with_chain(
            &world,
            globex,
            &globex_client,
            &workload,
            Some(&der(&theirs))
        )
        .await,
        StatusCode::OK
    );
    let (status, refused) = sign(&world, acme, mesh.request()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], "keys.intermediate_key_withdrawn");
}

/// A tenant's signing client, as `hodor-cert-manager-issuer` has one: the
/// authority's audience opened, a service account holding
/// `certificate_signer`, and its client with a secret. Answers the
/// client's identifier and secret.
async fn signing_client(world: &World, tenant: &Tenant) -> (String, String) {
    let token = &tenant.administrator_token;
    let (status, _) = world
        .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, created) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/certificate-authority",
            Some(serde_json::json!({ "kind": "root", "trust_domains": ["cluster.local"] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (_, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Certificate authority", "first_party": true })),
        )
        .await;
    let (status, _) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application["id"],
                "audience": "urn:hodor:certificate-authority",
                "name": "Certificate authority",
                "scopes": [{ "name": "certificate-authority:sign", "description": "Sign" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, account) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/service-accounts",
            Some(serde_json::json!({ "name": "cert-manager issuer", "owners": [tenant.ana] })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{account}");
    AuthorizationService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        Arc::new(SystemClock),
    )
    .assign(
        &tenant.context,
        account["id"]
            .as_str()
            .expect("id")
            .parse()
            .expect("an identifier"),
        Role::CertificateSigner,
        Caller::system(),
    )
    .await
    .expect("role");
    support::spiffe::trust(&world.database, &tenant.context).await;
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "cert-manager issuer",
                "type": "confidential",
                "spiffe_id":support::spiffe::id(account["id"].as_str().expect("id")), "principal": account["id"],
                "grant_types": ["client_credentials"],
                "allowed_scopes": ["certificate-authority:sign"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    (
        client["id"].as_str().expect("id").to_owned(),
        client["spiffe_id"].as_str().expect("SPIFFE ID").to_owned(),
    )
}

#[tokio::test]
async fn a_signing_token_of_one_tenant_signs_nothing_at_another() {
    use hodor_adapters_crypto::testing::certificates::{MeshIntermediate, MeshRequest};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Both tenants are set up alike: an authority of the same trust domain,
    // the same audience, and a service account that signs.
    let (client, secret) = signing_client(&world, acme).await;
    signing_client(&world, globex).await;
    let (status, answer) = oauth_form(
        &world,
        acme,
        "token",
        (&client, &secret),
        &[
            ("grant_type", "client_credentials"),
            ("resource", "urn:hodor:certificate-authority"),
            ("scope", "certificate-authority:sign"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let signing = answer["access_token"].as_str().expect("a token").to_owned();

    let mesh = MeshIntermediate::new(&MeshRequest::authority("istio-ca"));
    let body = serde_json::json!({ "certificate_signing_request": mesh.request() });
    let path = "/certificate-authority/intermediates";
    let (status, signed) = world
        .admin(acme, &signing, Method::POST, path, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{signed}");

    // At Globex: not authenticated, and nothing signed there.
    let (status, refused) = world
        .admin(globex, &signing, Method::POST, path, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["code"], "admin.not_authenticated");
    let (_, listed) = world
        .admin(globex, &globex.administrator_token, Method::GET, path, None)
        .await;
    assert_eq!(listed["items"], serde_json::json!([]));

    // It still signs where it belongs.
    let (status, again) = world
        .admin(acme, &signing, Method::POST, path, Some(body))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
}

/// A signed UserInfo answer of a tenant's first-party `client`, its
/// UserInfo answers now signed with `algorithm`, and the access token it
/// answered.
async fn signed_userinfo_answer(
    world: &World,
    tenant: &Tenant,
    client: &(String, String),
    algorithm: hodor_oauth::api::IdTokenAlgorithm,
) -> (String, String, String) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{ApplicationPorts, ApplicationService, ClientId};
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let id: ClientId = client.0.parse().expect("a client identifier");
    let mut settings = applications
        .client(&tenant.context, id)
        .await
        .expect("client")
        .snapshot()
        .settings
        .clone();
    settings.id_token_algorithm = algorithm;
    settings.userinfo_algorithm = Some(algorithm);
    applications
        .change_client(&tenant.context, id, settings, Caller::system())
        .await
        .expect("changed");
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let back = authorized(&mut browser, &authorize_path(tenant.slug, &client.0)).await;
    let (status, tokens) = oauth_form(
        world,
        tenant,
        "token",
        (&client.0, &client.1),
        &[
            ("grant_type", "authorization_code"),
            ("code", back.get("code").expect("a code")),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned();
    let identity = tokens["id_token"].as_str().expect("an ID token").to_owned();
    let response = Client::new()
        .get(format!(
            "{}/tenants/{}/oauth2/userinfo",
            world.server.base, tenant.slug
        ))
        .bearer_auth(&access)
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/jwt");
    (response.text().await.expect("body"), access, identity)
}

async fn key_set(world: &World, tenant: &Tenant) -> jsonwebtoken::jwk::JwkSet {
    Client::new()
        .get(format!(
            "{}/tenants/{}/oauth2/jwks",
            world.server.base, tenant.slug
        ))
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("a key set")
}

/// Whether some key of `set` verifies `token` as `algorithm`, whatever its
/// `kid`.
fn any_key_verifies(
    set: &jsonwebtoken::jwk::JwkSet,
    token: &str,
    algorithm: jsonwebtoken::Algorithm,
) -> bool {
    let mut validation = jsonwebtoken::Validation::new(algorithm);
    validation.set_required_spec_claims::<&str>(&[]);
    validation.validate_exp = false;
    validation.validate_aud = false;
    set.keys.iter().any(|jwk| {
        jsonwebtoken::DecodingKey::from_jwk(jwk).is_ok_and(|key| {
            jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation).is_ok()
        })
    })
}

#[tokio::test]
async fn a_signed_userinfo_answer_or_id_token_of_one_tenant_verifies_with_no_key_of_another() {
    use hodor_oauth::api::IdTokenAlgorithm;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let client = first_party_client(&world, acme).await;
    for (algorithm, library) in [
        (IdTokenAlgorithm::Es256, jsonwebtoken::Algorithm::ES256),
        (IdTokenAlgorithm::Rs256, jsonwebtoken::Algorithm::RS256),
        (IdTokenAlgorithm::Ps256, jsonwebtoken::Algorithm::PS256),
        (IdTokenAlgorithm::EdDsa, jsonwebtoken::Algorithm::EdDSA),
    ] {
        let name = algorithm.as_str();
        let (answer, access, identity) =
            signed_userinfo_answer(&world, acme, &client, algorithm).await;
        let (in_acme, in_globex) = (key_set(&world, acme).await, key_set(&world, globex).await);
        // The UserInfo answer and the ID token, both signed with the
        // client's algorithm by a key of Acme's.
        for (signed, what) in [(&answer, "UserInfo"), (&identity, "the ID token")] {
            let header = jsonwebtoken::decode_header(signed).expect("a header");
            assert_eq!(header.alg, library, "{name}: {what}");
            let kid = header.kid.expect("kid");
            // Each tenant has a key of every algorithm, its own.
            assert!(in_acme.find(&kid).is_some(), "{name}: {what}");
            assert!(
                in_globex.find(&kid).is_none(),
                "{name}: Globex names no key of {what}"
            );
            assert!(
                any_key_verifies(&in_acme, signed, library),
                "{name}: {what} checks where it belongs"
            );
            assert!(
                !any_key_verifies(&in_globex, signed, library),
                "{name}: no key of Globex verifies {what}"
            );
        }
        // The access token it answered is no token of Globex's.
        assert_eq!(
            userinfo(&world, globex, &access).await,
            StatusCode::UNAUTHORIZED,
            "{name}"
        );
    }
}

/// A signed introspection answer of `tenant`'s endpoint, asked for with
/// `Accept: application/token-introspection+jwt` by `client`: its status,
/// its `Content-Type` and its body.
async fn signed_introspection(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
    token: &str,
) -> (StatusCode, String, String) {
    use base64::Engine as _;
    let basic =
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", client.0, client.1));
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/introspect",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/token-introspection+jwt")
        .header("authorization", format!("Basic {basic}"))
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([("token", token)])
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    let kind = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, kind, response.text().await.expect("body"))
}

/// The claims of `answer`, checked against `set` as `tenant` signs them:
/// `typ` `token-introspection+jwt`, `ES256`, a key of the set, `iss` the
/// tenant's issuer and `aud` the caller.
fn introspection_claims(
    tenant: &Tenant,
    set: &jsonwebtoken::jwk::JwkSet,
    answer: &str,
    caller: &str,
) -> Option<serde_json::Value> {
    let header = jsonwebtoken::decode_header(answer).expect("a JSON Web Token");
    assert_eq!(header.typ.as_deref(), Some("token-introspection+jwt"));
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    let jwk = set.find(header.kid.as_deref()?)?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_audience(&[caller]);
    validation.set_issuer(&[format!("http://localhost:8080/tenants/{}", tenant.slug)]);
    validation.set_required_spec_claims(&["iss", "aud", "iat"]);
    validation.validate_exp = false;
    jsonwebtoken::decode::<serde_json::Value>(
        answer,
        &jsonwebtoken::DecodingKey::from_jwk(jwk).ok()?,
        &validation,
    )
    .ok()
    .map(|data| data.claims)
}

#[tokio::test]
async fn a_signed_introspection_answer_about_another_tenants_token_is_inactive_and_signed_by_the_callers_tenant()
 {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_secret) = first_party_client(&world, acme).await;
    let (globex_client, globex_secret) = first_party_client(&world, globex).await;
    let acme_pair = (acme_client.as_str(), acme_secret.as_str());
    let globex_pair = (globex_client.as_str(), globex_secret.as_str());

    // Acme's client gets an access token and a refresh token.
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let back = authorized(&mut browser, &authorize_path(acme.slug, &acme_client)).await;
    let (status, tokens) = oauth_form(
        &world,
        acme,
        "token",
        acme_pair,
        &[
            ("grant_type", "authorization_code"),
            ("code", back.get("code").expect("a code")),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access = tokens["access_token"].as_str().expect("access").to_owned();
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("refresh")
        .to_owned();

    for token in [&access, &refresh] {
        // Where it belongs, the signed answer says it is active, signed by
        // Acme's key and by none of Globex's.
        let (status, kind, answer) = signed_introspection(&world, acme, acme_pair, token).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(kind, "application/token-introspection+jwt");
        let (in_acme, in_globex) = (key_set(&world, acme).await, key_set(&world, globex).await);
        let claims = introspection_claims(acme, &in_acme, &answer, &acme_client)
            .expect("checks against Acme's key set");
        assert_eq!(claims["token_introspection"]["active"], true);
        assert!(
            introspection_claims(acme, &in_globex, &answer, &acme_client).is_none(),
            "no key of Globex's checks it"
        );
        assert!(!any_key_verifies(
            &in_globex,
            &answer,
            jsonwebtoken::Algorithm::ES256
        ));

        // At Globex, by Globex's client: not active, as the plain answer
        // says, signed by Globex for its own client.
        assert!(!active(&world, globex, globex_pair, token).await);
        let (status, kind, answer) = signed_introspection(&world, globex, globex_pair, token).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(kind, "application/token-introspection+jwt");
        let in_globex = key_set(&world, globex).await;
        let claims = introspection_claims(globex, &in_globex, &answer, &globex_client)
            .expect("checks against Globex's key set");
        assert_eq!(
            claims["token_introspection"],
            serde_json::json!({ "active": false }),
            "nothing more"
        );
        assert!(!any_key_verifies(
            &key_set(&world, acme).await,
            &answer,
            jsonwebtoken::Algorithm::ES256
        ));

        // Acme's client named at Globex is no client there.
        let (status, _, _) = signed_introspection(&world, globex, acme_pair, token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// What a tenant's discovery document says of registration, and what its
/// registration address answers.
async fn registration_reachable(world: &World, tenant: &Tenant) -> (serde_json::Value, StatusCode) {
    let document: serde_json::Value = Client::new()
        .get(format!(
            "{}/tenants/{}/.well-known/openid-configuration",
            world.server.base, tenant.slug
        ))
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    let status = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/register",
            world.server.base, tenant.slug
        ))
        .json(&serde_json::json!({ "redirect_uris": ["https://partner.example.com/cb"] }))
        .send()
        .await
        .expect("response")
        .status();
    (document["registration_endpoint"].clone(), status)
}

/// A third-party application of a tenant, for registered clients.
async fn partners_application(world: &World, tenant: &Tenant) -> String {
    let (status, body) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Partners", "first_party": false })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["id"].as_str().expect("id").to_owned()
}

/// Turns registration on in a tenant, by its administrator, naming
/// `application`.
async fn registration_on(
    world: &World,
    tenant: &Tenant,
    application: &str,
) -> (StatusCode, serde_json::Value) {
    world
        .replace(
            tenant,
            &tenant.administrator_token,
            "/client-registration",
            serde_json::json!({ "enabled": true, "application_id": application }),
        )
        .await
}

/// A registration at a tenant's registration endpoint, with an initial
/// access token or none.
async fn register(
    world: &World,
    tenant: &Tenant,
    token: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut request = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/register",
            world.server.base, tenant.slug
        ))
        .json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// Makes an initial access token in a tenant, by its administrator, that
/// allows `registrations`. Answers the token and its identifier.
async fn initial_access_token(
    world: &World,
    tenant: &Tenant,
    registrations: u32,
) -> (String, String) {
    let (status, made) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/client-registration/initial-access-tokens",
            Some(serde_json::json!({
                "name": "Partner portal team",
                "max_registrations": registrations
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    (
        made["initial_access_token"]
            .as_str()
            .expect("token")
            .to_owned(),
        made["id"].as_str().expect("id").to_owned(),
    )
}

#[tokio::test]
async fn one_tenants_registration_settings_and_initial_access_tokens_mean_nothing_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Off in both: discovery names no endpoint, and the address is none.
    for tenant in [acme, globex] {
        let (endpoint, status) = registration_reachable(&world, tenant).await;
        assert_eq!(endpoint, serde_json::Value::Null, "{}", tenant.slug);
        assert_eq!(status, StatusCode::NOT_FOUND, "{}", tenant.slug);
    }

    let acme_partners = partners_application(&world, acme).await;
    let globex_partners = partners_application(&world, globex).await;
    // Globex cannot name Acme's application.
    let (status, body) = registration_on(&world, globex, &acme_partners).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["code"],
        "oauth.client_registration_application_invalid"
    );

    let (status, body) = registration_on(&world, acme, &acme_partners).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, made) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/client-registration/initial-access-tokens",
            Some(serde_json::json!({ "name": "Partner portal team" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let token = made["initial_access_token"]
        .as_str()
        .expect("token")
        .to_owned();
    let token_id = made["id"].as_str().expect("id").to_owned();

    // Turning registration on in Acme leaves Globex off, and Globex's
    // administrator sees and reaches none of Acme's tokens.
    let (_, settings) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/client-registration",
            None,
        )
        .await;
    assert_eq!(settings["enabled"], false);
    let (_, listed) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/client-registration/initial-access-tokens",
            None,
        )
        .await;
    assert_eq!(listed["items"], serde_json::json!([]));
    for method in [Method::GET, Method::DELETE] {
        let (status, body) = world
            .admin(
                globex,
                &globex.administrator_token,
                method.clone(),
                &format!("/client-registration/initial-access-tokens/{token_id}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(body["code"], "oauth.initial_access_token_not_found");
    }
    let (endpoint, _) = registration_reachable(&world, globex).await;
    assert_eq!(endpoint, serde_json::Value::Null);

    // Presented to Globex's registration endpoint, once registration is on
    // there too, Acme's token is unknown, and not spent: it still allows
    // its registration where it belongs.
    let (status, _) = registration_on(&world, globex, &globex_partners).await;
    assert_eq!(status, StatusCode::OK);
    let partner = serde_json::json!({ "redirect_uris": ["https://partner.example.com/cb"] });
    let (status, refused) = register(&world, globex, Some(&token), partner.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_token");
    let (status, registered) = register(&world, acme, Some(&token), partner).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "allowed where it belongs: {registered}"
    );
    let (_, one) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/client-registration/initial-access-tokens/{token_id}"),
            None,
        )
        .await;
    assert_eq!(one["registrations"], 1);
    assert_eq!(one["status"], "used_up");
}

/// A first-party client of `tenant` with a secret, sent by `Basic`; its
/// identifier and secret.
async fn pushing_client(world: &World, tenant: &Tenant) -> (String, String) {
    first_party_client_of_scopes(world, tenant, &["openid"]).await
}

/// As [`pushing_client`], allowed to ask for `scopes`.
async fn first_party_client_of_scopes(
    world: &World,
    tenant: &Tenant,
    scopes: &[&str],
) -> (String, String) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Billing".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Billing web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.allowed_scopes = scopes.iter().map(|&scope| scope.to_owned()).collect();
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (
        client.id().to_string(),
        secret.expect("a secret").expose().to_owned(),
    )
}

/// Pushes a request of `client` at `tenant`: the status and the body.
async fn push_at(
    world: &World,
    tenant: &Tenant,
    client: &str,
    secret: &str,
) -> (StatusCode, serde_json::Value) {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let response = reqwest::Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/par",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "authorization",
            format!("Basic {}", STANDARD.encode(format!("{client}:{secret}"))),
        )
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("response_type", "code"),
                    ("redirect_uri", REDIRECT),
                    ("scope", "openid"),
                    ("state", "pushed"),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", "S256"),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// Where the authorization endpoint of `tenant` sends a signed-in browser
/// that brings `reference` for `client`: the status, and the redirect.
async fn with_reference(
    browser: &mut Browser,
    tenant: &Tenant,
    client: &str,
    reference: &str,
) -> (StatusCode, Option<String>) {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", client),
            ("request_uri", reference),
            ("redirect_uri", REDIRECT),
        ])
        .finish();
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/{}/oauth2/authorize?{query}", tenant.slug),
            None,
        )
        .await;
    (status, location)
}

#[tokio::test]
async fn a_reference_pushed_at_one_tenant_is_refused_by_another_and_used_once() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_secret) = pushing_client(&world, acme).await;
    let (globex_client, _) = pushing_client(&world, globex).await;

    // Acme's client cannot push at Globex: it is nobody there.
    let (status, body) = push_at(&world, globex, &acme_client, &acme_secret).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");

    let (status, body) = push_at(&world, acme, &acme_client, &acme_secret).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let reference = body["request_uri"]
        .as_str()
        .expect("a reference")
        .to_owned();

    // At Globex, Acme's client is unknown: Hodor's own page; and Globex's
    // own client does not find Acme's reference.
    let mut at_globex = Browser::not_following(&world.server);
    let (_, signed_in) = at_globex.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(&mut at_globex, globex, &acme_client, &reference).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);
    let (status, location) =
        with_reference(&mut at_globex, globex, &globex_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    assert!(
        location.contains("error=invalid_request_uri") && !location.contains("code="),
        "{location}"
    );

    // At Acme, the reference is the request, once.
    let mut at_acme = Browser::not_following(&world.server);
    let (_, signed_in) = at_acme.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(&mut at_acme, acme, &acme_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );
    let (_, location) = with_reference(&mut at_acme, acme, &acme_client, &reference).await;
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request_uri")
                && to.contains("state=pushed")
                && !to.contains("code=")),
        "used twice, refused as it was pushed: {location:?}"
    );

    // Taken and kept at Acme, it is still nothing at Globex: nothing of
    // Acme's pushed request, its state included, is answered there.
    let (status, location) =
        with_reference(&mut at_globex, globex, &globex_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request_uri")
                && !to.contains("state=")
                && !to.contains("code=")),
        "{location:?}"
    );
}

/// A tenant's administrator asks its authority to sign a request.
async fn signed_by_authority(
    world: &World,
    tenant: &Tenant,
    request: &str,
) -> (StatusCode, serde_json::Value) {
    world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/certificate-authority/intermediates",
            Some(serde_json::json!({ "certificate_signing_request": request })),
        )
        .await
}

/// The identifiers of a tenant's intermediates.
async fn intermediates_of(world: &World, tenant: &Tenant) -> Vec<String> {
    let (_, listed) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::GET,
            "/certificate-authority/intermediates",
            None,
        )
        .await;
    let mut found: Vec<String> = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_owned())
        .collect();
    found.sort();
    found
}

#[tokio::test]
async fn a_request_for_another_tenants_trust_domain_is_never_signed_and_signatures_stay_apart() {
    use hodor_adapters_crypto::testing::certificates::{MeshIntermediate, MeshRequest};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    for (tenant, domain) in [(acme, "east.acme.example"), (globex, "west.globex.example")] {
        let (status, created) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/certificate-authority",
                Some(serde_json::json!({ "kind": "root", "trust_domains": [domain] })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }

    // Requests naming Globex's trust domain, by a URI, by a DNS name and
    // by the name constraints they ask for: Acme's authority signs none,
    // and Globex's own signs each.
    let for_globex = [
        (
            MeshRequest {
                uris: vec!["spiffe://west.globex.example/ns/shop/sa/web".to_owned()],
                ..MeshRequest::authority("istio-ca")
            },
            "keys.intermediate_name_outside_trust_domains",
        ),
        (
            MeshRequest {
                dns_names: vec!["identity.linkerd.west.globex.example".to_owned()],
                ..MeshRequest::authority("identity.linkerd.west.globex.example")
            },
            "keys.intermediate_name_outside_trust_domains",
        ),
        (
            MeshRequest {
                permitted_dns_names: vec!["west.globex.example".to_owned()],
                ..MeshRequest::authority("istio-ca")
            },
            "keys.intermediate_constraints_widened",
        ),
    ];
    for (asked, code) in &for_globex {
        let mesh = MeshIntermediate::new(asked);
        let (status, refused) = signed_by_authority(&world, acme, mesh.request()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
        assert_eq!(refused["code"], *code);
        assert!(
            refused["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("west.globex.example"),
            "{refused}"
        );
        let (status, signed) = signed_by_authority(&world, globex, mesh.request()).await;
        assert_eq!(status, StatusCode::CREATED, "{signed}");
    }
    let mesh = MeshIntermediate::new(&MeshRequest::authority("istio-ca"));
    let (status, ours) = signed_by_authority(&world, acme, mesh.request()).await;
    assert_eq!(status, StatusCode::CREATED, "{ours}");
    let acme_intermediates = intermediates_of(&world, acme).await;
    let globex_intermediates = intermediates_of(&world, globex).await;
    assert_eq!(acme_intermediates, [ours["id"].as_str().expect("id")]);
    assert_eq!(globex_intermediates.len(), for_globex.len());

    // Each signature is recorded in the tenant whose authority signed it,
    // and in no other.
    world.record_events().await;
    for (tenant, own) in [(acme, &acme_intermediates), (globex, &globex_intermediates)] {
        let (_, records) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/audit-records?limit=200",
                None,
            )
            .await;
        let mut signed: Vec<String> = records["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|record| record["action"] == "keys.authority_signed")
            .filter_map(|record| record["details"]["intermediate_id"].as_str())
            .map(ToOwned::to_owned)
            .collect();
        signed.sort();
        assert_eq!(&signed, own, "{}", tenant.slug);
    }
}

#[tokio::test]
async fn an_intermediate_authority_of_one_tenant_takes_no_certificate_signed_for_another() {
    use base64::Engine as _;
    use hodor_adapters_crypto::testing::certificates::TestAuthority;
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_CERTIFICATE_AUTHORITY", "development"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Both tenants make an intermediate authority of the same trust domain,
    // to be signed by a root outside Hodor; one root signs both requests.
    let outside = TestAuthority::root("A root outside Hodor");
    let mut signed = Vec::new();
    for tenant in [acme, globex] {
        let (status, created) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/certificate-authority",
                Some(serde_json::json!({
                    "kind": "intermediate",
                    "trust_domains": ["cluster.local"],
                    "uri_constraints": false
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["state"], "awaiting_certificate");
        let request = created["certificate_signing_request"]
            .as_str()
            .expect("a request");
        let der = outside.sign_authority_request(request, &["cluster.local"]);
        signed.push(format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        ));
    }
    async fn install(
        world: &World,
        tenant: &Tenant,
        certificate: &str,
        above: &str,
    ) -> (StatusCode, serde_json::Value) {
        world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/certificate-authority:install",
                Some(serde_json::json!({ "certificate": certificate, "chain": [above] })),
            )
            .await
    }
    async fn bundle(world: &World, tenant: &Tenant) -> StatusCode {
        Client::new()
            .get(format!(
                "{}/tenants/{}/certificate-authority/bundle",
                world.server.base, tenant.slug
            ))
            .send()
            .await
            .expect("response")
            .status()
    }
    let above = outside.pem();

    // Acme's certificate, given to Globex: refused, and Globex still waits.
    let (status, refused) = install(&world, globex, &signed[0], &above).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["code"], "keys.authority_certificate_unsuitable");
    assert_eq!(refused["detail"], "it does not hold the authority's key");
    let (_, theirs) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/certificate-authority",
            None,
        )
        .await;
    assert_eq!(theirs["state"], "awaiting_certificate");
    assert_eq!(bundle(&world, globex).await, StatusCode::NOT_FOUND);

    // Installed where it belongs, Acme's authority is active and publishes
    // its bundle; Globex's publishes nothing and trusts nothing until it
    // installs its own.
    let (status, installed) = install(&world, acme, &signed[0], &above).await;
    assert_eq!(status, StatusCode::OK, "{installed}");
    assert_eq!(installed["state"], "active");
    assert_eq!(bundle(&world, acme).await, StatusCode::OK);
    assert_eq!(bundle(&world, globex).await, StatusCode::NOT_FOUND);
    let (_, domains) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/trust-domains",
            None,
        )
        .await;
    assert_eq!(domains["items"], serde_json::json!([]));
    let (status, installed) = install(&world, globex, &signed[1], &above).await;
    assert_eq!(status, StatusCode::OK, "{installed}");
    assert_eq!(bundle(&world, globex).await, StatusCode::OK);
}

#[tokio::test]
async fn a_request_object_address_of_one_tenants_client_is_never_fetched_for_another() {
    let web = ClientWebServer::start();
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", &web.host),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_key) = request_object_client(&world, acme).await;
    let (globex_client, _) = request_object_client(&world, globex).await;
    register_request_uri(&world, acme, &acme_client, &web, &web.url("/acme/")).await;
    let object = request_object(
        &acme_client,
        "http://localhost:8080/tenants/acme",
        &acme_key,
    );
    web.serve("/acme/one", Answer::content(object));
    let reference = web.url("/acme/one");

    // At Globex, Acme's client is nobody: Hodor's own page; and Globex's
    // own client registered no address. Nothing is fetched either time.
    let mut at_globex = Browser::not_following(&world.server);
    let (_, signed_in) = at_globex.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(&mut at_globex, globex, &acme_client, &reference).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);
    let (status, location) =
        with_reference(&mut at_globex, globex, &globex_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    assert!(
        location.contains("error=invalid_request_uri") && !location.contains("code="),
        "{location}"
    );
    assert!(
        web.asked().is_empty(),
        "nothing was fetched: {:?}",
        web.asked()
    );

    // At Acme, the object at the address is the request.
    let mut at_acme = Browser::not_following(&world.server);
    let (_, signed_in) = at_acme.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(&mut at_acme, acme, &acme_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );
    assert_eq!(web.asked(), ["/acme/one"]);
}

#[tokio::test]
async fn a_sub_asked_through_claims_never_names_the_same_person_of_another_tenant() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_secret) = first_party_client(&world, acme).await;
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");

    // The same address and password at Globex is another person: a request
    // of Acme's client that names Globex's never gets Acme's session.
    let of_globex =
        serde_json::json!({"id_token": {"sub": {"value": globex.ana.to_string()}}}).to_string();
    let back = authorized(
        &mut browser,
        &authorize_path_with(
            acme.slug,
            &acme_client,
            &[("claims", of_globex.as_str()), ("prompt", "none")],
        ),
    )
    .await;
    assert_eq!(
        back.get("error").map(String::as_str),
        Some("login_required")
    );
    assert!(!back.contains_key("code"));

    // Named by her identifier at Acme, she gets a code, and the ID token
    // names her as Acme knows her.
    let of_acme =
        serde_json::json!({"id_token": {"sub": {"value": acme.ana.to_string()}}}).to_string();
    let back = authorized(
        &mut browser,
        &authorize_path_with(acme.slug, &acme_client, &[("claims", of_acme.as_str())]),
    )
    .await;
    let code = back.get("code").expect("a code");
    let (status, tokens) = oauth_form(
        &world,
        acme,
        "token",
        (&acme_client, &acme_secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let identity = claims_of(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(identity["sub"], acme.ana.to_string());
}

/// A P-256 key named `kid`: its PKCS #8 document, to sign with, and its
/// public part as a JSON Web Key, to publish.
fn published_key(kid: &str) -> (Vec<u8>, serde_json::Value) {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .expect("key");
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("pair");
    let point = pair.public_key().as_ref();
    let jwk = serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
    });
    (pkcs8.as_ref().to_vec(), jwk)
}

/// A client of `tenant` using `private_key_jwt` whose keys are at
/// `address`, made through the administration interface.
async fn client_at(world: &World, tenant: &Tenant, address: &str) -> String {
    let (status, application) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Payroll", "first_party": true })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{application}");
    let (status, client) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Payroll export",
                "type": "confidential",
                "authentication_method": "private_key_jwt",
                "grant_types": ["client_credentials"],
                "jwks_uri": address,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    assert_eq!(client["jwks_uri"], address);
    client["id"].as_str().expect("id").to_owned()
}

/// An assertion of `client` for `issuer`, signed with `key` and naming
/// `kid`.
fn assertion_of(client: &str, issuer: &str, kid: &str, key: &[u8]) -> String {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let encode = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let input = format!(
        "{}.{}",
        encode(serde_json::json!({"alg": "ES256", "kid": kid})),
        encode(serde_json::json!({
            "iss": client,
            "sub": client,
            "aud": issuer,
            "exp": now + 60,
            "jti": UserId::generate().to_string(),
        }))
    );
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key).expect("pair");
    let signature = pair
        .sign(&SystemRandom::new(), input.as_bytes())
        .expect("signature");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

/// The status of `tenant`'s introspection endpoint for a client that
/// proves who it is with `assertion`, about a token nobody knows.
async fn introspected_with(world: &World, tenant: &Tenant, assertion: &str) -> StatusCode {
    Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/introspect",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("token", "unknown"),
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", assertion),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn one_tenants_client_keys_at_an_address_are_never_used_for_another_tenants_client() {
    let endpoints = BundleEndpoints::default();
    let address = endpoints.start().await;
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", address.as_str()),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Both clients publish a key of the same `kid`, each its own.
    let (acme_key, acme_jwk) = published_key("signing");
    let (globex_key, globex_jwk) = published_key("signing");
    endpoints.serve("/acme", &serde_json::json!({ "keys": [acme_jwk] }));
    endpoints.serve("/globex", &serde_json::json!({ "keys": [globex_jwk] }));
    let acme_client = client_at(&world, acme, &format!("http://{address}/acme")).await;
    let globex_client = client_at(&world, globex, &format!("http://{address}/globex")).await;
    assert!(endpoints.asked().is_empty(), "nothing fetched when saved");
    let acme_issuer = "http://localhost:8080/tenants/acme";
    let globex_issuer = "http://localhost:8080/tenants/globex";

    // Acme's client proves who it is at Acme with its key, fetched from
    // Acme's address alone.
    let acme_assertion = assertion_of(&acme_client, acme_issuer, "signing", &acme_key);
    assert_eq!(
        introspected_with(&world, acme, &acme_assertion).await,
        StatusCode::OK
    );
    assert_eq!(endpoints.asked(), ["/acme"]);

    // At Globex, Acme's client is nobody, and no address is asked.
    assert_eq!(
        introspected_with(
            &world,
            globex,
            &assertion_of(&acme_client, globex_issuer, "signing", &acme_key)
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert!(endpoints.asked().is_empty());

    // Globex's client is not proved by Acme's key, though it names the same
    // `kid` and Acme's set is kept: Globex's own address is fetched, and
    // its key alone proves the client.
    assert_eq!(
        introspected_with(
            &world,
            globex,
            &assertion_of(&globex_client, globex_issuer, "signing", &acme_key)
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(endpoints.asked(), ["/globex"]);
    assert_eq!(
        introspected_with(
            &world,
            globex,
            &assertion_of(&globex_client, globex_issuer, "signing", &globex_key)
        )
        .await,
        StatusCode::OK
    );
    // And Globex's key proves nothing for Acme's client at Acme.
    assert_eq!(
        introspected_with(
            &world,
            acme,
            &assertion_of(&acme_client, acme_issuer, "signing", &globex_key)
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert!(endpoints.asked().is_empty(), "both sets are kept");
}

/// Pushes `object` as the request of `client` at `tenant`, the client
/// proving who it is with an assertion signed by `key`: the status and the
/// body.
async fn push_object_at(
    world: &World,
    tenant: &Tenant,
    client: &str,
    key: &[u8],
    object: &str,
) -> (StatusCode, serde_json::Value) {
    use base64::Engine as _;
    let mut jti = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut jti).expect("random");
    let assertion = es256(
        &serde_json::json!({
            "iss": client,
            "sub": client,
            "aud": format!("http://localhost:8080/tenants/{}", tenant.slug),
            "exp": now_seconds() + 60,
            "jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jti),
        }),
        key,
    );
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/par",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    (
                        "client_assertion_type",
                        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                    ),
                    ("client_assertion", assertion.as_str()),
                    ("request", object),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_request_object_pushed_at_one_tenant_is_checked_with_that_tenants_keys_alone() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_key) = request_object_client(&world, acme).await;
    let (globex_client, globex_key) = request_object_client(&world, globex).await;
    let acme_issuer = "http://localhost:8080/tenants/acme";
    let globex_issuer = "http://localhost:8080/tenants/globex";
    let acme_object = request_object(&acme_client, acme_issuer, &acme_key);

    // Acme's client, with its own assertion and object, is nobody at Globex.
    let (status, body) =
        push_object_at(&world, globex, &acme_client, &acme_key, &acme_object).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");

    // Globex's client, proven, pushes Acme's object: not its own. Nor is an
    // object that names Globex's client and its issuer, signed by Acme's
    // client's key under the same `kid`. Each is answered at once, and
    // nothing is kept.
    let (status, body) =
        push_object_at(&world, globex, &globex_client, &globex_key, &acme_object).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request_object");
    assert!(body.get("request_uri").is_none(), "{body}");
    let forged = request_object(&globex_client, globex_issuer, &acme_key);
    let (status, body) = push_object_at(&world, globex, &globex_client, &globex_key, &forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request_object");
    assert!(body.get("request_uri").is_none(), "{body}");

    // Globex's client's own object, pushed at Globex, is the request there,
    // and its reference means nothing at Acme.
    let own = request_object(&globex_client, globex_issuer, &globex_key);
    let (status, body) = push_object_at(&world, globex, &globex_client, &globex_key, &own).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let reference = body["request_uri"]
        .as_str()
        .expect("a reference")
        .to_owned();
    let mut at_acme = Browser::not_following(&world.server);
    let (_, signed_in) = at_acme.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(&mut at_acme, acme, &acme_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request_uri") && !to.contains("code=")),
        "{location:?}"
    );
    let mut at_globex = Browser::not_following(&world.server);
    let (_, signed_in) = at_globex.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) =
        with_reference(&mut at_globex, globex, &globex_client, &reference).await;
    assert_eq!(status, StatusCode::FOUND);
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );

    // At Acme, Acme's client pushes its own object, and it is the request.
    let (status, body) = push_object_at(&world, acme, &acme_client, &acme_key, &acme_object).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let reference = body["request_uri"].as_str().expect("a reference");
    let (_, location) = with_reference(&mut at_acme, acme, &acme_client, reference).await;
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );
}

#[tokio::test]
async fn one_request_object_address_registered_in_two_tenants_vouches_for_neither_at_the_other() {
    let web = ClientWebServer::start();
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", &web.host),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, acme_key) = request_object_client(&world, acme).await;
    let (globex_client, globex_key) = request_object_client(&world, globex).await;
    // Both clients keep their objects under the same address.
    let shared = web.url("/shared/");
    register_request_uri(&world, acme, &acme_client, &web, &shared).await;
    register_request_uri(&world, globex, &globex_client, &web, &shared).await;
    web.serve(
        "/shared/acme",
        Answer::content(request_object(
            &acme_client,
            "http://localhost:8080/tenants/acme",
            &acme_key,
        )),
    );
    web.serve(
        "/shared/globex",
        Answer::content(request_object(
            &globex_client,
            "http://localhost:8080/tenants/globex",
            &globex_key,
        )),
    );

    // At Globex, Acme's object is fetched, as the address is registered
    // there too, and refused: no key of Globex's client signed it.
    let mut at_globex = Browser::not_following(&world.server);
    let (_, signed_in) = at_globex.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (status, location) = with_reference(
        &mut at_globex,
        globex,
        &globex_client,
        &web.url("/shared/acme"),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    assert!(
        location.contains("error=invalid_request_object") && !location.contains("code="),
        "{location}"
    );
    let (_, location) = with_reference(
        &mut at_globex,
        globex,
        &globex_client,
        &web.url("/shared/globex"),
    )
    .await;
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );

    // At Acme, the same holds the other way.
    let mut at_acme = Browser::not_following(&world.server);
    let (_, signed_in) = at_acme.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(signed_in["status"], "completed", "{signed_in}");
    let (_, location) =
        with_reference(&mut at_acme, acme, &acme_client, &web.url("/shared/globex")).await;
    assert!(
        location
            .as_deref()
            .is_some_and(|to| to.contains("error=invalid_request_object") && !to.contains("code=")),
        "{location:?}"
    );
    let (_, location) =
        with_reference(&mut at_acme, acme, &acme_client, &web.url("/shared/acme")).await;
    assert!(
        location.as_deref().is_some_and(|to| to.contains("code=")),
        "{location:?}"
    );
    assert_eq!(
        web.asked(),
        [
            "/shared/acme",
            "/shared/globex",
            "/shared/globex",
            "/shared/acme"
        ]
    );
}

#[tokio::test]
async fn claims_asked_through_the_claims_parameter_are_read_from_the_tenants_own_person() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The same address in both tenants, each with a nickname of its own.
    for (tenant, name) in [(acme, "Ana of Acme"), (globex, "Ana of Globex")] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                &format!("/users/{}/claims", tenant.ana),
                Some(serde_json::json!({ "nickname": name })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    let asked = serde_json::json!({"id_token": {"nickname": null}, "userinfo": {"nickname": null}})
        .to_string();
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let mut access_tokens = Vec::new();
    for (tenant, name) in [(acme, "Ana of Acme"), (globex, "Ana of Globex")] {
        let (client, secret) =
            first_party_client_of_scopes(&world, tenant, &["openid", "profile"]).await;
        let mut browser = Browser::not_following(&world.server);
        let (_, signed_in) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
        assert_eq!(signed_in["status"], "completed", "{signed_in}");
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client.as_str()),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("state", "the state"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
                ("claims", asked.as_str()),
            ])
            .finish();
        let back = authorized(
            &mut browser,
            &format!("/tenants/{}/oauth2/authorize?{query}", tenant.slug),
        )
        .await;
        let code = back.get("code").expect("a code");
        let (status, tokens) = oauth_form(
            &world,
            tenant,
            "token",
            (&client, &secret),
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tokens}");

        // Each tenant gives the nickname its own person has, in the ID token
        // and at UserInfo, as asked.
        let identity = claims_of(tokens["id_token"].as_str().expect("an ID token"));
        assert_eq!(identity["nickname"], name, "{identity}");
        let access = tokens["access_token"]
            .as_str()
            .expect("an access token")
            .to_owned();
        let info: serde_json::Value = Client::new()
            .get(format!(
                "{}/tenants/{}/oauth2/userinfo",
                world.server.base, tenant.slug
            ))
            .bearer_auth(&access)
            .send()
            .await
            .expect("response")
            .json()
            .await
            .expect("JSON");
        assert_eq!(info["nickname"], name, "{info}");
        access_tokens.push(access);
    }

    // The access token whose request asked for the nickname at UserInfo is
    // refused by the other tenant's UserInfo, each way.
    assert_eq!(
        userinfo(&world, globex, &access_tokens[0]).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        userinfo(&world, acme, &access_tokens[1]).await,
        StatusCode::UNAUTHORIZED
    );
}

/// A public client of `id_token` of a new first-party application of
/// `tenant`, and the ID token it is answered with in the fragment, for the
/// person signed in with the shared address. Answers the client, the token
/// and the browser, still signed in.
async fn browser_id_token(world: &World, tenant: &Tenant) -> (String, String, Browser) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType, ResponseType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Travel in the browser".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Travel in the browser",
        ClientType::Public,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.response_types = vec![ResponseType::IdToken];
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, _) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Public,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    let client = client.id().to_string();
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location, body) = browser
        .navigate(Method::GET, &id_token_request(tenant.slug, &client), None)
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("a redirect");
    let (_, fragment) = location.split_once('#').expect("a fragment");
    let token = form_urlencoded::parse(fragment.as_bytes())
        .find(|(name, _)| name == "id_token")
        .expect("an ID token")
        .1
        .into_owned();
    (client, token, browser)
}

/// A request of `client` for an ID token at `slug`'s authorization
/// endpoint.
fn id_token_request(slug: &str, client: &str) -> String {
    format!(
        "/tenants/{slug}/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "id_token"),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("nonce", "n-0S6_WzA2Mj"),
            ])
            .finish()
    )
}

/// The `kid` values of `slug`'s published key set.
async fn published_key_ids(world: &World, slug: &str) -> Vec<String> {
    let set: serde_json::Value = Client::new()
        .get(format!("{}/tenants/{slug}/oauth2/jwks", world.server.base))
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    set["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .filter_map(|key| key["kid"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn an_id_token_answered_in_one_tenants_fragment_is_nothing_at_another() {
    use base64::Engine as _;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_client, hint, mut acme_browser) = browser_id_token(&world, acme).await;
    let (_, _, mut globex_browser) = browser_id_token(&world, globex).await;

    // Its key is Acme's: Globex publishes no key that checks it.
    let header: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(hint.split('.').next().expect("a header"))
            .expect("base64url"),
    )
    .expect("JSON");
    let kid = header["kid"].as_str().expect("kid").to_owned();
    assert!(published_key_ids(&world, acme.slug).await.contains(&kid));
    assert!(!published_key_ids(&world, globex.slug).await.contains(&kid));

    // Acme's client is unknown at Globex's authorization endpoint: Hodor's
    // own page, nothing sent to the address.
    let (status, location, body) = globex_browser
        .navigate(
            Method::GET,
            &id_token_request(globex.slug, &acme_client),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);
    assert!(
        body.contains("oauth.authorization_client_unknown"),
        "{body}"
    );

    // As the hint of Globex's end-session endpoint, in the browser signed
    // in to Globex: not an ID token of Globex, and Globex's session goes on.
    let (status, location, body) = globex_browser
        .navigate(Method::GET, &end_session_path(globex.slug, &hint), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(location, None);
    assert!(
        body.contains("oauth.logout_id_token_hint_invalid"),
        "{body}"
    );
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");

    // Where it belongs, it names the session, which ends.
    let (status, _, _) = acme_browser
        .navigate(Method::GET, &end_session_path(acme.slug, &hint), None)
        .await;
    assert!(status.is_redirection(), "{status}");
    let (status, _) = acme_browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_ne!(status, StatusCode::OK, "Acme's session ended");
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");
}

#[tokio::test]
async fn an_id_token_hint_encrypted_to_one_tenant_is_nothing_at_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (_, hint, mut acme_browser) = browser_id_token(&world, acme).await;
    let (_, _, mut globex_browser) = browser_id_token(&world, globex).await;

    // Acme's hint encrypted to Acme's key is not read at Globex, and
    // encrypted to Globex's key it is still not one of Globex's ID tokens.
    // Nor does Acme read it encrypted to Globex's key.
    let to_acme = encrypted_to_tenant(&world.server, acme.slug, "RSA-OAEP-256", &hint).await;
    let to_globex = encrypted_to_tenant(&world.server, globex.slug, "ECDH-ES", &hint).await;
    for (at_globex, encrypted) in [(true, &to_acme), (true, &to_globex), (false, &to_globex)] {
        let (browser, slug) = if at_globex {
            (&mut globex_browser, globex.slug)
        } else {
            (&mut acme_browser, acme.slug)
        };
        let (status, location, body) = browser
            .navigate(Method::GET, &end_session_path(slug, encrypted), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{slug}: {body}");
        assert_eq!(location, None);
        assert!(
            body.contains("oauth.logout_id_token_hint_invalid"),
            "{body}"
        );
    }
    for (browser, slug) in [(&mut acme_browser, "acme"), (&mut globex_browser, "globex")] {
        let (status, _) = browser
            .send(
                Method::GET,
                &format!("/tenants/{slug}/interaction/session"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{slug}'s session goes on");
    }

    // Encrypted to its own tenant, it names Acme's session, which ends.
    let (status, _, _) = acme_browser
        .navigate(Method::GET, &end_session_path(acme.slug, &to_acme), None)
        .await;
    assert!(status.is_redirection(), "{status}");
    let (status, _) = acme_browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_ne!(status, StatusCode::OK, "Acme's session ended");
}

/// Sets a tenant's registration on, naming `application`, with `ways`.
async fn registration_ways(
    world: &World,
    tenant: &Tenant,
    application: &str,
    ways: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    world
        .replace(
            tenant,
            &tenant.administrator_token,
            "/client-registration",
            serde_json::json!({
                "enabled": true, "application_id": application, "ways": ways,
            }),
        )
        .await
}

/// Makes a client of `application` by the tenant's administrator.
async fn admin_client(
    world: &World,
    tenant: &Tenant,
    application: &str,
    body: &serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(body.clone()),
        )
        .await
}

#[tokio::test]
async fn a_client_of_a_profile_in_one_tenant_closes_open_registration_only_there() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_partners = partners_application(&world, acme).await;
    let globex_partners = partners_application(&world, globex).await;
    for (tenant, application) in [(acme, &acme_partners), (globex, &globex_partners)] {
        let (status, body) =
            registration_ways(&world, tenant, application, serde_json::json!(["open"])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let profile_client = serde_json::json!({
        "name": "Open banking",
        "type": "confidential",
        "grant_types": ["authorization_code"],
        "redirect_uris": [REDIRECT],
        "authentication_method": "private_key_jwt",
        "require_pushed_authorization_requests": true,
        "dpop_bound_access_tokens": true,
        "security_profile": "fapi2_security",
    });
    // While Globex allows open registration, no client of it is held to a
    // profile; once it allows only tokens, one is, and `open` is refused.
    let (status, body) = admin_client(&world, globex, &globex_partners, &profile_client).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["code"], "oauth.client_security_profile_unkept",
        "{body}"
    );
    let (status, body) = registration_ways(
        &world,
        globex,
        &globex_partners,
        serde_json::json!(["initial_access_token"]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = admin_client(&world, globex, &globex_partners, &profile_client).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = registration_ways(
        &world,
        globex,
        &globex_partners,
        serde_json::json!(["open"]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["code"], "oauth.client_registration_ways_invalid",
        "{body}"
    );

    // Settings that said `open` before the refusal, as an older Hodor left
    // them: the registration endpoint still refuses open registration at
    // Globex, and Acme, which holds no such client, stays open.
    sqlx::query(
        "UPDATE oauth.client_registration SET ways = ARRAY['open', 'initial_access_token']
         WHERE tenant_id = $1",
    )
    .bind(globex.context.tenant_id().as_uuid())
    .execute(world.database.owner())
    .await
    .expect("settings of an older Hodor");
    let registration = serde_json::json!({
        "redirect_uris": [REDIRECT],
        "client_name": "Partner portal",
        "scope": "openid"
    });
    let (status, body) = register(&world, globex, None, registration.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_token", "{body}");
    let (status, body) = register(&world, acme, None, registration).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn a_client_registered_in_one_tenant_is_unknown_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_partners = partners_application(&world, acme).await;
    let globex_partners = partners_application(&world, globex).await;
    for (tenant, application) in [(acme, &acme_partners), (globex, &globex_partners)] {
        let (status, body) = registration_on(&world, tenant, application).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (acme_token, _) = initial_access_token(&world, acme, 20).await;
    let (globex_token, _) = initial_access_token(&world, globex, 20).await;
    // Each tenant names its own registration endpoint.
    for tenant in [acme, globex] {
        let (endpoint, _) = registration_reachable(&world, tenant).await;
        assert_eq!(
            endpoint,
            format!(
                "http://localhost:8080/tenants/{}/oauth2/register",
                tenant.slug
            )
        );
    }

    let (status, registered) = register(
        &world,
        acme,
        Some(&acme_token),
        serde_json::json!({
            "redirect_uris": [REDIRECT],
            "client_name": "Partner portal",
            "scope": "openid"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    let client_id = registered["client_id"].as_str().expect("id").to_owned();
    let secret = registered["client_secret"]
        .as_str()
        .expect("secret")
        .to_owned();

    // Acme's registered client proves who it is at Acme, and is no client
    // at Globex: its secret is refused there, its authorization requests
    // get Hodor's own page, and Globex's administrator finds nothing.
    let pair = (client_id.as_str(), secret.as_str());
    let probe = [
        ("grant_type", "authorization_code"),
        ("code", "not-a-code"),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    let (status, body) = oauth_form(&world, acme, "token", pair, &probe).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant", "authenticated at Acme");
    let (status, body) = oauth_form(&world, globex, "token", pair, &probe).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let mut stranger = Browser::not_following(&world.server);
    let (_, body) = stranger.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location, page) = stranger
        .navigate(Method::GET, &authorize_path(globex.slug, &client_id), None)
        .await;
    assert_eq!((status, location), (StatusCode::BAD_REQUEST, None));
    assert!(
        page.contains("oauth.authorization_client_unknown"),
        "{page}"
    );
    let (status, body) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            &format!("/clients/{client_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, listed) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            &format!("/applications/{globex_partners}/clients"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["items"], serde_json::json!([]));
    let (_, mine) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/clients/{client_id}"),
            None,
        )
        .await;
    assert_eq!(mine["registered"], true);

    // Globex's token is refused at Acme, and Acme's at Globex.
    for (tenant, token) in [(acme, &globex_token), (globex, &acme_token)] {
        let (status, body) = register(
            &world,
            tenant,
            Some(token),
            serde_json::json!({ "redirect_uris": [REDIRECT] }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_token");
    }

    // The bound of an address is the tenant's: Acme's registrations from
    // this address leave Globex's count where it was.
    for _ in 1..10 {
        let (status, body) = register(
            &world,
            acme,
            Some(&acme_token),
            serde_json::json!({ "redirect_uris": [REDIRECT] }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (status, body) = register(
        &world,
        acme,
        Some(&acme_token),
        serde_json::json!({ "redirect_uris": [REDIRECT] }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let (status, body) = register(
        &world,
        globex,
        Some(&globex_token),
        serde_json::json!({ "redirect_uris": [REDIRECT] }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// A public client of `code` and `token` of a new first-party application
/// of `tenant`, marked for access tokens through the browser when
/// `marked`, otherwise of `code` alone. Answers its `client_id`.
async fn browser_token_client(world: &World, tenant: &Tenant, marked: bool) -> String {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, BrowserAccessTokens,
        ClientSettings, ClientType, CreateClient, GrantType, ResponseType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Travel in the browser".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Travel in the browser",
        ClientType::Public,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    if marked {
        settings.response_types = vec![ResponseType::Code, ResponseType::Token];
        settings.browser_access_tokens = Some(BrowserAccessTokens::asked(Vec::new()));
    }
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, _) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Public,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    client.id().to_string()
}

/// A request of `client` for an access token alone at `slug`'s
/// authorization endpoint.
fn token_request(slug: &str, client: &str) -> String {
    format!(
        "/tenants/{slug}/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "token"),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("state", "s-1"),
            ])
            .finish()
    )
}

/// The parameters of the fragment `location` ends with.
fn fragment_of(location: &str) -> std::collections::BTreeMap<String, String> {
    let (_, fragment) = location.split_once('#').expect("a fragment");
    form_urlencoded::parse(fragment.as_bytes())
        .into_owned()
        .collect()
}

#[tokio::test]
async fn the_mark_of_one_tenants_client_means_nothing_at_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_client = browser_token_client(&world, acme, true).await;
    let globex_client = browser_token_client(&world, globex, false).await;
    let mut acme_browser = Browser::not_following(&world.server);
    let (_, body) = acme_browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let mut globex_browser = Browser::not_following(&world.server);
    let (_, body) = globex_browser.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");

    // Where it belongs, the marked client gets its token in the fragment.
    let (status, location, body) = acme_browser
        .navigate(Method::GET, &token_request(acme.slug, &acme_client), None)
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let answer = fragment_of(&location.expect("a redirect"));
    let token = answer["access_token"].clone();
    assert_eq!(answer["expires_in"], "300");

    // Acme's client is unknown at Globex's authorization endpoint: Hodor's
    // own page, nothing sent to the address, whatever its mark.
    let (status, location, body) = globex_browser
        .navigate(Method::GET, &token_request(globex.slug, &acme_client), None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(location, None);
    assert!(
        body.contains("oauth.authorization_client_unknown"),
        "{body}"
    );

    // Globex's own client, not marked, is refused the type.
    let (status, location, _) = globex_browser
        .navigate(
            Method::GET,
            &token_request(globex.slug, &globex_client),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let refused = fragment_of(&location.expect("a redirect"));
    assert_eq!(refused["error"], "unauthorized_client");
    assert!(!refused.contains_key("access_token"));

    // Each tenant's posture names its own marked clients, and no other's.
    let (status, findings) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            "/posture/findings",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{findings}");
    let of_check = |findings: &serde_json::Value, check: &str| -> Vec<serde_json::Value> {
        findings["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|item| item["check"] == check)
            .cloned()
            .collect()
    };
    let items = of_check(&findings, "client_marked_for_browser_access_tokens");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["object"]["id"], acme_client.as_str());
    // Its administrators without a security key are its own too.
    let administrators = of_check(&findings, "administrator_without_phishing_resistant_factor");
    assert!(
        administrators
            .iter()
            .all(|item| item["object"]["id"] != globex.administrator.to_string().as_str()),
        "{findings}"
    );
    assert!(
        administrators
            .iter()
            .any(|item| item["object"]["id"] == acme.administrator.to_string().as_str()),
        "{findings}"
    );
    let (status, findings) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/posture/findings",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{findings}");
    assert!(of_check(&findings, "client_marked_for_browser_access_tokens").is_empty());
    assert!(
        of_check(&findings, "administrator_without_phishing_resistant_factor")
            .iter()
            .all(|item| item["object"]["id"] != acme.administrator.to_string().as_str()),
        "{findings}"
    );

    // The token reads Acme's UserInfo, and is nothing at Globex's.
    for (slug, expected) in [
        (acme.slug, StatusCode::OK),
        (globex.slug, StatusCode::UNAUTHORIZED),
    ] {
        let status = Client::new()
            .get(format!(
                "{}/tenants/{slug}/oauth2/userinfo",
                world.server.base
            ))
            .bearer_auth(&token)
            .send()
            .await
            .expect("response")
            .status();
        assert_eq!(status, expected, "{slug}");
    }
}

/// A request at a tenant's registration client address for `client_id`,
/// with a registration access token: the status and the body.
async fn at_registration_client_address(
    world: &World,
    tenant: &Tenant,
    method: Method,
    client_id: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut request = Client::new()
        .request(
            method,
            format!(
                "{}/tenants/{}/oauth2/register/{client_id}",
                world.server.base, tenant.slug
            ),
        )
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn one_tenants_registration_access_token_is_refused_at_the_others_registration_client_address()
 {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_partners = partners_application(&world, acme).await;
    let globex_partners = partners_application(&world, globex).await;
    for (tenant, application) in [(acme, &acme_partners), (globex, &globex_partners)] {
        let (status, body) = registration_on(&world, tenant, application).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let mut registered = Vec::new();
    for tenant in [acme, globex] {
        let (token, _) = initial_access_token(&world, tenant, 1).await;
        let (status, body) = register(
            &world,
            tenant,
            Some(&token),
            serde_json::json!({ "redirect_uris": [REDIRECT], "client_name": "Partner portal" }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            body["registration_client_uri"],
            format!(
                "http://localhost:8080/tenants/{}/oauth2/register/{}",
                tenant.slug,
                body["client_id"].as_str().expect("id")
            )
        );
        registered.push((
            body["client_id"].as_str().expect("id").to_owned(),
            body["registration_access_token"]
                .as_str()
                .expect("a registration access token")
                .to_owned(),
        ));
    }
    let (acme_client, acme_token) = &registered[0];
    let (globex_client, _) = &registered[1];

    // At Globex, Acme's token reads, changes and removes nothing: not
    // Acme's client by its identifier, which Globex does not know, and not
    // Globex's own client.
    for client in [acme_client, globex_client] {
        for method in [Method::GET, Method::PUT, Method::DELETE] {
            let body = (method == Method::PUT).then(|| {
                serde_json::json!({
                    "client_id": client,
                    "redirect_uris": [REDIRECT],
                    "client_name": "Taken over"
                })
            });
            let (status, refused) = at_registration_client_address(
                &world,
                globex,
                method.clone(),
                client,
                acme_token,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {refused}");
            assert_eq!(refused["error"], "invalid_token");
        }
    }

    // Both clients are as they were, and Acme's token still manages its
    // own registration where it belongs.
    let (status, globex_own) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            &format!("/clients/{globex_client}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{globex_own}");
    assert_eq!(globex_own["name"], "Partner portal");
    let (status, read) =
        at_registration_client_address(&world, acme, Method::GET, acme_client, acme_token, None)
            .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["client_name"], "Partner portal");
    assert_eq!(read["registration_access_token"], acme_token.as_str());
}

/// Every response type of OpenID Connect, the four that return an access
/// token among them.
const EVERY_RESPONSE_TYPE: [&str; 8] = [
    "code",
    "id_token",
    "code id_token",
    "none",
    "token",
    "id_token token",
    "code token",
    "code id_token token",
];

/// A confidential client of a new first-party application of `tenant`,
/// registered for every response type and marked for access tokens through
/// the browser. Answers its identifier and its secret.
async fn every_response_type_client(world: &World, tenant: &Tenant) -> (String, String) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, BrowserAccessTokens,
        ClientSettings, ClientType, CreateClient, GrantType, ResponseType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Notes".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Notes web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![REDIRECT.to_owned()],
    );
    settings.response_types = vec![
        ResponseType::Code,
        ResponseType::IdToken,
        ResponseType::CodeIdToken,
        ResponseType::None,
        ResponseType::Token,
        ResponseType::IdTokenToken,
        ResponseType::CodeToken,
        ResponseType::CodeIdTokenToken,
    ];
    settings.browser_access_tokens = Some(BrowserAccessTokens::asked(Vec::new()));
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (
        client.id().to_string(),
        secret.expect("a secret").expose().to_owned(),
    )
}

/// A request of `client` at `slug`'s authorization endpoint for
/// `response_type`, with a nonce, a state and PKCE, in `mode` when given.
fn browser_request(slug: &str, client: &str, response_type: &str, mode: Option<&str>) -> String {
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let mut pairs = vec![
        ("response_type", response_type),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "s-1"),
        ("nonce", "n-0S6_WzA2Mj"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if let Some(mode) = mode {
        pairs.push(("response_mode", mode));
    }
    format!(
        "/tenants/{slug}/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    )
}

/// The hidden fields of the page of `form_post`, by name.
fn posted(page: &str) -> std::collections::BTreeMap<String, String> {
    page.lines()
        .filter_map(|line| line.strip_prefix("<input type=\"hidden\" name=\""))
        .map(|rest| {
            let (name, rest) = rest.split_once("\" value=\"").expect("a value");
            let value = rest.strip_suffix("\">").expect("the end of the field");
            (name.to_owned(), value.replace("&amp;", "&"))
        })
        .collect()
}

#[tokio::test]
async fn an_answer_through_one_tenants_browser_in_any_response_type_or_mode_is_nothing_at_another()
{
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_client = every_response_type_client(&world, acme).await;
    let globex_client = every_response_type_client(&world, globex).await;
    let mut acme_browser = Browser::not_following(&world.server);
    let (_, body) = acme_browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let mut globex_browser = Browser::not_following(&world.server);
    let (_, body) = globex_browser.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");

    // Where it belongs, a code, an ID token and an access token in the
    // fragment, and the same posted by Hodor's page of `form_post`.
    let (status, location, body) = acme_browser
        .navigate(
            Method::GET,
            &browser_request(acme.slug, &acme_client.0, "code id_token token", None),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let answer = fragment_of(&location.expect("a redirect"));
    let (code, identity, access) = (
        answer["code"].clone(),
        answer["id_token"].clone(),
        answer["access_token"].clone(),
    );
    let (status, location, page) = acme_browser
        .navigate(
            Method::GET,
            &browser_request(
                acme.slug,
                &acme_client.0,
                "code id_token token",
                Some("form_post"),
            ),
            None,
        )
        .await;
    assert_eq!((status, location), (StatusCode::OK, None), "{page}");
    let posted_code = posted(&page)["code"].clone();
    // And a signed answer, in the query, signed by a key of Acme's.
    let (status, location, body) = acme_browser
        .navigate(
            Method::GET,
            &browser_request(acme.slug, &acme_client.0, "code", Some("jwt")),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("a redirect");
    let signed_answer = form_urlencoded::parse(
        location
            .split_once('?')
            .map_or("", |(_, query)| query)
            .as_bytes(),
    )
    .find(|(name, _)| name == "response")
    .map(|(_, value)| value.into_owned())
    .expect("a signed answer");

    // Acme's client is unknown at Globex's authorization endpoint, in every
    // response type and every mode: Hodor's own page, nothing sent to the
    // client's address and nothing posted to it, whatever its mark.
    for response_type in EVERY_RESPONSE_TYPE {
        for mode in [
            None,
            Some("query"),
            Some("fragment"),
            Some("form_post"),
            Some("query.jwt"),
            Some("fragment.jwt"),
            Some("form_post.jwt"),
            Some("jwt"),
        ] {
            let (status, location, page) = globex_browser
                .navigate(
                    Method::GET,
                    &browser_request(globex.slug, &acme_client.0, response_type, mode),
                    None,
                )
                .await;
            assert_eq!(
                (status, location),
                (StatusCode::BAD_REQUEST, None),
                "{response_type} {mode:?}"
            );
            assert!(
                page.contains("oauth.authorization_client_unknown"),
                "{response_type} {mode:?}: {page}"
            );
            assert!(
                !page.contains("<form") && !page.contains(REDIRECT),
                "{response_type} {mode:?}: {page}"
            );
        }
    }

    // Neither code redeems at Globex: with Acme's client, unknown there;
    // with Globex's own, not a code of Globex.
    for code in [&code, &posted_code] {
        let pairs = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ];
        let (status, body) = oauth_form(
            &world,
            globex,
            "token",
            (&acme_client.0, &acme_client.1),
            &pairs,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_client", "{body}");
        let (status, body) = oauth_form(
            &world,
            globex,
            "token",
            (&globex_client.0, &globex_client.1),
            &pairs,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_grant", "{body}");
    }

    // The access token reads Acme's UserInfo and is nothing at Globex's;
    // the ID token names a key of Acme's, which no key of Globex's checks.
    assert_eq!(userinfo(&world, acme, &access).await, StatusCode::OK);
    assert_eq!(
        userinfo(&world, globex, &access).await,
        StatusCode::UNAUTHORIZED
    );
    let kid = jsonwebtoken::decode_header(&identity)
        .expect("a header")
        .kid
        .expect("kid");
    let in_globex = key_set(&world, globex).await;
    assert!(in_globex.find(&kid).is_none());
    assert!(!any_key_verifies(
        &in_globex,
        &identity,
        jsonwebtoken::Algorithm::ES256
    ));
    // The signed answer names a key of Acme's too, which no key of
    // Globex's checks.
    let answer_kid = jsonwebtoken::decode_header(&signed_answer)
        .expect("a header")
        .kid
        .expect("kid");
    assert!(in_globex.find(&answer_kid).is_none());
    assert!(!any_key_verifies(
        &in_globex,
        &signed_answer,
        jsonwebtoken::Algorithm::ES256
    ));
    assert!(any_key_verifies(
        &key_set(&world, acme).await,
        &signed_answer,
        jsonwebtoken::Algorithm::ES256
    ));

    // Globex's attempts used nothing up: both codes still redeem at Acme.
    for code in [&code, &posted_code] {
        let (status, body) = oauth_form(
            &world,
            acme,
            "token",
            (&acme_client.0, &acme_client.1),
            &[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn an_issuer_of_software_statements_one_tenant_trusts_means_nothing_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        let partners = partners_application(&world, tenant).await;
        let (status, body) = world
            .replace(
                tenant,
                &tenant.administrator_token,
                "/client-registration",
                serde_json::json!({
                    "enabled": true,
                    "application_id": partners,
                    "ways": ["software_statement"],
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let key = hodor_adapters_crypto::testing::SigningKey::p256();
    let issuer = "https://directory.ecosystem.example";
    let (status, named) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/client-registration/software-statement-issuers",
            Some(serde_json::json!({
                "issuer": issuer,
                "name": "Ecosystem directory",
                "keys": [key.published("directory-1")],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{named}");
    let issuer_id = named["id"].as_str().expect("id").to_owned();

    // Globex's administrator sees and reaches nothing of it.
    let (_, listed) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/client-registration/software-statement-issuers",
            None,
        )
        .await;
    assert_eq!(listed["items"], serde_json::json!([]));
    for method in [Method::GET, Method::DELETE] {
        let (status, body) = world
            .admin(
                globex,
                &globex.administrator_token,
                method.clone(),
                &format!("/client-registration/software-statement-issuers/{issuer_id}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(body["code"], "oauth.software_statement_issuer_not_found");
    }

    // A statement of Acme's issuer is refused at Globex, and registers a
    // client at Acme.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let statement = key.token(
        &serde_json::json!({ "alg": "ES256", "kid": "directory-1" }),
        &serde_json::json!({
            "iss": issuer,
            "iat": now,
            "exp": now + 600,
            "client_name": "Partner portal",
            "redirect_uris": ["https://partner.example.com/cb"],
        }),
    );
    let body = serde_json::json!({ "software_statement": statement });
    let (status, refused) = register(&world, globex, None, body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "unapproved_software_statement");
    let (status, registered) = register(&world, acme, None, body).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "accepted where it belongs: {registered}"
    );
    assert_eq!(registered["client_name"], "Partner portal");
}

/// A form to a tenant's OAuth endpoint from a client of a secret, with a
/// DPoP proof of `key` made for `address`.
async fn with_proof(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
    pairs: &[(&str, &str)],
    key: &support::DpopKey,
    address: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .basic_auth(client.0, Some(client.1))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", key.proof("POST", address, None))
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// A tenant's UserInfo with `token` as DPoP and a proof of `key` made for
/// `address`.
async fn userinfo_as_dpop(
    world: &World,
    tenant: &Tenant,
    token: &str,
    key: &support::DpopKey,
    address: &str,
) -> StatusCode {
    Client::new()
        .get(format!(
            "{}/tenants/{}/oauth2/userinfo",
            world.server.base, tenant.slug
        ))
        .header("authorization", format!("DPoP {token}"))
        .header("dpop", key.proof("GET", address, Some(token)))
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn a_dpop_bound_token_of_one_tenant_is_refused_by_another_with_a_proof_of_its_key() {
    // The addresses a proof names are built from the public address.
    const PUBLIC_URL: &str = "http://localhost:8080";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (acme_id, acme_secret) = first_party_client(&world, acme).await;
    let (globex_id, globex_secret) = first_party_client(&world, globex).await;
    let key = support::DpopKey::generate();

    // In Acme, the person signs in and the code is redeemed with a proof.
    let mut browser = Browser::not_following(&world.server);
    let (_, body) = browser.sign_in(acme.slug, EMAIL, PASSWORD).await;
    assert_eq!(body["status"], "completed", "{body}");
    let (status, location, _) = browser
        .navigate(Method::GET, &authorize_path(acme.slug, &acme_id), None)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    let (_, query) = location.split_once('?').expect("a query");
    let code = form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "code")
        .expect("a code")
        .1
        .into_owned();
    let (status, tokens) = with_proof(
        &world,
        acme,
        (&acme_id, &acme_secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
        ],
        &key,
        &format!("{PUBLIC_URL}/tenants/acme/oauth2/token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let access = tokens["access_token"].as_str().expect("a token");

    // Globex's UserInfo refuses it with a fresh proof of its key, made for
    // Globex's address or for Acme's.
    for address in ["globex", "acme"] {
        assert_eq!(
            userinfo_as_dpop(
                &world,
                globex,
                access,
                &key,
                &format!("{PUBLIC_URL}/tenants/{address}/oauth2/userinfo"),
            )
            .await,
            StatusCode::UNAUTHORIZED,
            "a proof made for {address}"
        );
    }

    // A proof made for Acme's token endpoint is refused at Globex's; one
    // made for Globex's binds Globex's own client's token to the key.
    let asked = [
        ("grant_type", "client_credentials"),
        ("scope", "invoices:read"),
    ];
    let (status, refused) = with_proof(
        &world,
        globex,
        (&globex_id, &globex_secret),
        &asked,
        &key,
        &format!("{PUBLIC_URL}/tenants/acme/oauth2/token"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_dpop_proof");
    let (status, own) = with_proof(
        &world,
        globex,
        (&globex_id, &globex_secret),
        &asked,
        &key,
        &format!("{PUBLIC_URL}/tenants/globex/oauth2/token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["token_type"], "DPoP");

    // Where it belongs, the first token still reads UserInfo.
    assert_eq!(
        userinfo_as_dpop(
            &world,
            acme,
            access,
            &key,
            &format!("{PUBLIC_URL}/tenants/acme/oauth2/userinfo"),
        )
        .await,
        StatusCode::OK
    );
}

/// A client credentials request to a tenant's token endpoint with
/// `proof`, answered with the nonce of its `DPoP-Nonce` header.
async fn with_proof_for_nonce(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
    proof: String,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .basic_auth(client.0, Some(client.1))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", proof)
        .body("grant_type=client_credentials&scope=invoices%3Aread")
        .send()
        .await
        .expect("response");
    let status = response.status();
    let nonce = response
        .headers()
        .get("dpop-nonce")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
        nonce,
    )
}

#[tokio::test]
async fn one_tenant_s_dpop_nonce_means_nothing_at_another() {
    const PUBLIC_URL: &str = "http://localhost:8080";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                "/dpop",
                Some(serde_json::json!({ "nonces_required": true })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    // Acme's administrator cannot change Globex's policy.
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::PUT,
            "/dpop",
            Some(serde_json::json!({ "nonces_required": false })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (acme_id, acme_secret) = first_party_client(&world, acme).await;
    let (globex_id, globex_secret) = first_party_client(&world, globex).await;
    let key = support::DpopKey::generate();
    let acme_token = format!("{PUBLIC_URL}/tenants/acme/oauth2/token");
    let globex_token = format!("{PUBLIC_URL}/tenants/globex/oauth2/token");

    let (status, _, at_acme) = with_proof_for_nonce(
        &world,
        acme,
        (&acme_id, &acme_secret),
        key.proof("POST", &acme_token, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let at_acme = at_acme.expect("Acme's nonce");

    // Acme's nonce in a proof made for Globex is refused there, which gives
    // its own.
    let (status, refused, at_globex) = with_proof_for_nonce(
        &world,
        globex,
        (&globex_id, &globex_secret),
        key.proof_with_nonce("POST", &globex_token, None, Some(&at_acme)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "use_dpop_nonce");
    let at_globex = at_globex.expect("Globex's nonce");
    assert_ne!(at_acme, at_globex);

    // Each tenant's own nonce is good there.
    let (status, tokens, _) = with_proof_for_nonce(
        &world,
        globex,
        (&globex_id, &globex_secret),
        key.proof_with_nonce("POST", &globex_token, None, Some(&at_globex)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let (status, tokens, _) = with_proof_for_nonce(
        &world,
        acme,
        (&acme_id, &acme_secret),
        key.proof_with_nonce("POST", &acme_token, None, Some(&at_acme)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
}

/// An authorization request of a registered client with no code challenge,
/// from a browser nobody signed in to: where it is sent.
async fn without_a_challenge(world: &World, tenant: &Tenant, client_id: &str) -> String {
    let path = format!(
        "/tenants/{}/oauth2/authorize?{}",
        tenant.slug,
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("state", "the state"),
                ("nonce", "the nonce"),
            ])
            .finish()
    );
    let mut browser = Browser::not_following(&world.server);
    let (status, location, page) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND, "{page}");
    location.expect("a redirect")
}

#[tokio::test]
async fn a_tenant_that_lets_registered_clients_go_without_pkce_speaks_for_no_other() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Acme lets a confidential client that registers itself go without
    // PKCE (Decision 0089); Globex keeps the default.
    for (tenant, without_pkce) in [(acme, true), (globex, false)] {
        let application = partners_application(&world, tenant).await;
        let (status, body) = world
            .replace(
                tenant,
                &tenant.administrator_token,
                "/client-registration",
                serde_json::json!({
                    "enabled": true,
                    "application_id": application,
                    "policy": { "confidential_clients_without_pkce": without_pkce },
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["policy"]["confidential_clients_without_pkce"],
            without_pkce
        );
    }

    // The same registration in each tenant, with each tenant's token.
    let mut registered = Vec::new();
    for tenant in [acme, globex] {
        let (token, _) = initial_access_token(&world, tenant, 1).await;
        let (status, body) = register(
            &world,
            tenant,
            Some(&token),
            serde_json::json!({ "redirect_uris": [REDIRECT], "scope": "openid" }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        registered.push(body["client_id"].as_str().expect("id").to_owned());
    }
    let (acme_client, globex_client) = (&registered[0], &registered[1]);
    for (tenant, client_id, required) in [(acme, acme_client, false), (globex, globex_client, true)]
    {
        let (status, body) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                &format!("/clients/{client_id}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["require_pkce"], required, "{}", tenant.slug);
    }

    // Without a challenge, Acme's client is taken on to sign the person in;
    // Globex's is sent back to the client with `invalid_request`, Acme's
    // policy notwithstanding.
    let at_acme = without_a_challenge(&world, acme, acme_client).await;
    assert!(!at_acme.starts_with(REDIRECT), "{at_acme}");
    let at_globex = without_a_challenge(&world, globex, globex_client).await;
    assert!(at_globex.starts_with(REDIRECT), "{at_globex}");
    assert!(at_globex.contains("error=invalid_request"), "{at_globex}");
    // Acme's client is no client of Globex, without a challenge or with
    // one: Hodor's own page, never a redirect.
    let mut stranger = Browser::not_following(&world.server);
    let (status, location, page) = stranger
        .navigate(Method::GET, &authorize_path(globex.slug, acme_client), None)
        .await;
    assert_eq!((status, location), (StatusCode::BAD_REQUEST, None));
    assert!(
        page.contains("oauth.authorization_client_unknown"),
        "{page}"
    );
}

/// Turns session management on in `tenant`, through its own administrator.
async fn with_session_management(world: &World, tenant: &Tenant) {
    let (status, body) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::PUT,
            "/session-management",
            Some(serde_json::json!({ "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Whether `origin` is the origin of `client`, as `tenant`'s iframe asks.
async fn origin_registered(world: &World, tenant: &Tenant, client: &str, origin: &str) -> bool {
    let answer: serde_json::Value = Client::new()
        .get(format!(
            "{}/tenants/{}/oauth2/check-session/origin?{}",
            world.server.base,
            tenant.slug,
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([("client_id", client), ("origin", origin)])
                .finish()
        ))
        .send()
        .await
        .expect("answer")
        .json()
        .await
        .expect("JSON");
    answer["registered"].as_bool().expect("a yes or a no")
}

#[tokio::test]
async fn one_tenants_browser_state_and_clients_say_nothing_to_another_tenants_iframe() {
    use hodor_oauth::api::session_state_with;
    use hodor_protocol_http::BROWSER_STATE_COOKIE;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    with_session_management(&world, acme).await;

    // Acme's person signs in to Acme's client: the browser keeps Acme's
    // browser state.
    let (acme_client, _, mut acme_browser) = pairwise_tokens(&world, acme).await;
    let acme_state = acme_browser.cookies[BROWSER_STATE_COOKIE].clone();
    assert!(origin_registered(&world, acme, &acme_client.0, "https://billing.example.com").await);

    // Globex, which does not turn it on, says nothing of it, though Acme
    // does.
    let discovery: serde_json::Value = Client::new()
        .get(format!(
            "{}/tenants/globex/.well-known/openid-configuration",
            world.server.base
        ))
        .send()
        .await
        .expect("discovery")
        .json()
        .await
        .expect("JSON");
    assert!(discovery.get("check_session_iframe").is_none());
    for path in [
        "/tenants/globex/oauth2/check-session".to_owned(),
        format!(
            "/tenants/globex/oauth2/check-session/origin?client_id={}&origin=https%3A%2F%2Fbilling.example.com",
            acme_client.0
        ),
    ] {
        let status = Client::new()
            .get(format!("{}{path}", world.server.base))
            .send()
            .await
            .expect("answer")
            .status();
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }

    // Once Globex turns it on too, Acme's client is not Globex's, though
    // its origin is the origin of Globex's own client.
    with_session_management(&world, globex).await;
    let (globex_client, _, _) = pairwise_tokens(&world, globex).await;
    assert!(
        !origin_registered(
            &world,
            globex,
            &acme_client.0,
            "https://billing.example.com"
        )
        .await
    );
    assert!(
        origin_registered(
            &world,
            globex,
            &globex_client.0,
            "https://billing.example.com"
        )
        .await
    );

    // Acme's browser state, carried to Globex by a browser with no session
    // there, is forgotten, and Globex's `session_state` is made with no
    // browser state.
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let path = format!(
        "/tenants/globex/oauth2/authorize?{}",
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", globex_client.0.as_str()),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("prompt", "none"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .finish()
    );
    let (status, location, _) = acme_browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    let answer: std::collections::BTreeMap<String, String> =
        form_urlencoded::parse(location.split_once('?').expect("a query").1.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(answer["error"], "login_required");
    let session_state = &answer["session_state"];
    let salt = session_state.rsplit_once('.').expect("a salt").1;
    assert_eq!(
        &session_state_with(
            &Sha256Digest,
            &globex_client.0,
            "https://billing.example.com",
            "",
            salt
        ),
        session_state
    );
    assert_ne!(
        &session_state_with(
            &Sha256Digest,
            &globex_client.0,
            "https://billing.example.com",
            &acme_state,
            salt
        ),
        session_state
    );
    assert!(!acme_browser.cookies.contains_key(BROWSER_STATE_COOKIE));
}

/// A confidential client of the tenant with the backchannel authentication
/// grant, and its secret.
async fn backchannel_client(world: &World, tenant: &Tenant) -> (String, String) {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Call centre".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Call centre desk",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, secret) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (
        client.id().to_string(),
        secret.expect("a secret").expose().to_owned(),
    )
}

/// Posts a form with `Basic` credentials to an endpoint of the tenant.
async fn backchannel_post(
    world: &World,
    tenant: &Tenant,
    endpoint: &str,
    (client_id, secret): (&str, &str),
    pairs: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"));
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/{endpoint}",
            world.server.base, tenant.slug
        ))
        .header("authorization", format!("Basic {basic}"))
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
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_backchannel_authentication_request_means_nothing_in_another_tenant() {
    const CIBA: &str = "urn:openid:params:grant-type:ciba";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let policy = serde_json::json!({
        "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5,
    });
    for tenant in [acme, globex] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::PUT,
                "/backchannel-authentication",
                Some(policy.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }
    // Each tenant reads and sets only its own policy.
    for method in [Method::GET, Method::PUT] {
        let (status, _) = world
            .admin(
                globex,
                &acme.administrator_token,
                method.clone(),
                "/backchannel-authentication",
                Some(serde_json::json!({
                    "enabled": false, "lifetime_seconds": 120, "interval_seconds": 5,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
    }

    let (acme_id, acme_secret) = backchannel_client(&world, acme).await;
    let (globex_id, globex_secret) = backchannel_client(&world, globex).await;
    let (status, asked) = backchannel_post(
        &world,
        acme,
        "bc-authorize",
        (&acme_id, &acme_secret),
        &[("scope", "openid"), ("login_hint", EMAIL)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let auth_req_id = asked["auth_req_id"].as_str().expect("an identifier");
    let poll = [("grant_type", CIBA), ("auth_req_id", auth_req_id)];

    // Each tenant's authentication device service: a service account
    // holding `authentication_device_service`, with a key of the one scope.
    let mut devices = Vec::new();
    for tenant in [acme, globex] {
        let (status, account) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/service-accounts",
                Some(serde_json::json!({
                    "name": "Telephone application", "owners": [tenant.administrator],
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{account}");
        let account = account["id"].as_str().expect("id").to_owned();
        AuthorizationService::new(
            Arc::new(world.database.app().clone()),
            Arc::new(PgRoleAssignmentStore),
            Arc::new(SystemClock),
        )
        .assign(
            &tenant.context,
            account.parse().expect("an identifier"),
            Role::AuthenticationDeviceService,
            Caller::system(),
        )
        .await
        .expect("role");
        support::spiffe::trust(&world.database, &tenant.context).await;
        devices.push(
            support::spiffe::admin_token(
                &world.server.base,
                tenant.slug,
                &tenant.administrator_token,
                &account,
                "backchannel-authentication:answer",
            )
            .await,
        );
    }
    let (acme_device, globex_device) = (&devices[0], &devices[1]);
    // Listed only for Acme's Ana, by Acme's service.
    let list = |user: UserId| format!("/users/{user}/backchannel-authentication-requests");
    let (status, waiting) = world
        .admin(acme, acme_device, Method::GET, &list(acme.ana), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    assert_eq!(waiting["items"].as_array().expect("items").len(), 1);
    let request = waiting["items"][0]["id"].as_str().expect("id").to_owned();
    let (status, other) = world
        .admin(globex, globex_device, Method::GET, &list(globex.ana), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{other}");
    assert_eq!(
        other["items"],
        serde_json::json!([]),
        "not for Globex's Ana"
    );
    let (status, other) = world
        .admin(globex, globex_device, Method::GET, &list(acme.ana), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        other["items"],
        serde_json::json!([]),
        "nor by Acme's identifier"
    );
    let (status, _) = world
        .admin(globex, acme_device, Method::GET, &list(acme.ana), None)
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Acme's key is nothing at Globex"
    );

    // Globex's service cannot answer it, either way, naming either Ana.
    for (action, body) in [
        (
            "approve",
            serde_json::json!({ "user_id": acme.ana, "assurance": "multi_factor" }),
        ),
        (
            "approve",
            serde_json::json!({ "user_id": globex.ana, "assurance": "multi_factor" }),
        ),
        ("deny", serde_json::json!({ "user_id": acme.ana })),
        ("deny", serde_json::json!({ "user_id": globex.ana })),
    ] {
        let (status, refused) = world
            .admin(
                globex,
                globex_device,
                Method::POST,
                &format!("/backchannel-authentication-requests/{request}:{action}"),
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{action} {body}");
        assert_eq!(refused["code"], "oauth.backchannel_request_not_waiting");
    }
    // Acme's key at Globex is not authenticated.
    let (status, _) = world
        .admin(
            globex,
            acme_device,
            Method::POST,
            &format!("/backchannel-authentication-requests/{request}:deny"),
            Some(serde_json::json!({ "user_id": acme.ana })),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Nor does Ana's session of Globex list or answer it.
    let (mut browser, _, _) = signed_in(&world, globex).await;
    let cookie = browser
        .cookies
        .get(SESSION_COOKIE)
        .expect("session")
        .clone();
    let (status, listed_there) = browser
        .send(
            Method::GET,
            "/tenants/globex/interaction/backchannel-requests",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed_there}");
    assert_eq!(listed_there["requests"], serde_json::json!([]));
    let (status, refused) = browser
        .send(
            Method::POST,
            &format!("/tenants/globex/interaction/backchannel-requests/{request}"),
            Some(serde_json::json!({ "decision": "deny" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["code"], "oauth.backchannel_request_not_waiting");
    let (status, _) = world
        .with_session_cookie(acme, Method::GET, "/backchannel-requests", &cookie, None)
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Globex's session is none at Acme"
    );

    // Acme's own service approves it, and the tenant lets it vouch.
    let (status, _) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::PUT,
            "/backchannel-authentication",
            Some(serde_json::json!({
                "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5,
                "device_service_assurance": "multi_factor",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, approved) = world
        .admin(
            acme,
            acme_device,
            Method::POST,
            &format!("/backchannel-authentication-requests/{request}:approve"),
            Some(serde_json::json!({ "user_id": acme.ana, "assurance": "multi_factor" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    // Polled at Globex by Globex's own client, and by Acme's client named
    // there.
    let (status, answer) =
        backchannel_post(&world, globex, "token", (&globex_id, &globex_secret), &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert_eq!(answer["error"], "invalid_grant");
    let (status, answer) =
        backchannel_post(&world, globex, "token", (&acme_id, &acme_secret), &poll).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(answer["error"], "invalid_client");

    // It still belongs to Acme, and gives its tokens there once.
    let (status, tokens) =
        backchannel_post(&world, acme, "token", (&acme_id, &acme_secret), &poll).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert!(tokens["id_token"].is_string());
    let (status, again) =
        backchannel_post(&world, acme, "token", (&acme_id, &acme_secret), &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(again["error"], "invalid_grant");
}

/// The identifier of the one session `tenant`'s person has, as its
/// administrator lists them.
async fn the_session_of_ana(world: &World, tenant: &Tenant) -> String {
    let (status, body) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::GET,
            &format!("/users/{}/sessions", tenant.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sessions = body["items"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 1, "{body}");
    sessions[0]["session_id"]
        .as_str()
        .expect("an identifier")
        .to_owned()
}

#[tokio::test]
async fn an_administrators_end_of_a_session_frames_nothing_and_reaches_no_other_tenant() {
    let pages = std::env::temp_dir().join(format!(
        "hodor-cross-tenant-pages-{}",
        hodor_kernel::TenantId::generate()
    ));
    std::fs::create_dir_all(pages.join("assets")).expect("directory");
    std::fs::write(pages.join("index.html"), "<!doctype html>").expect("index");
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        (
            "HODOR_PAGES_DIRECTORY",
            pages.to_str().expect("a UTF-8 path"),
        ),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The person is signed in to a client of each tenant, both with the
    // same front-channel logout address.
    let (acme_client, _, mut acme_browser) = pairwise_tokens(&world, acme).await;
    let (globex_client, _, mut globex_browser) = pairwise_tokens(&world, globex).await;
    with_frontchannel_address(&world, acme, &acme_client.0).await;
    with_frontchannel_address(&world, globex, &globex_client.0).await;
    let in_acme = the_session_of_ana(&world, acme).await;
    let in_globex = the_session_of_ana(&world, globex).await;

    // Acme's administrator, given Globex's session: no such session in
    // Acme, and Globex's goes on.
    let (status, body) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::DELETE,
            &format!("/sessions/{in_globex}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session goes on");

    // Acme's own session, ended by its administrator: the browser was not
    // there, so no frame is kept for it in either tenant, and neither
    // tenant's signed-out page gives the browser one.
    let (status, body) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::DELETE,
            &format!("/sessions/{in_acme}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = acme_browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_ne!(status, StatusCode::OK, "Acme's session ended");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth.frontchannel_logout")
        .fetch_one(world.database.owner())
        .await
        .expect("count");
    assert_eq!(kept, 0, "no frame kept in any tenant");
    for slug in [acme.slug, globex.slug] {
        let (frames, frame_src) = signed_out_frames(&world, slug, &mut acme_browser).await;
        assert!(frames.is_empty(), "{slug}: {frames:?}");
        assert_eq!(frame_src, None, "{slug}");
    }
    let (status, _) = globex_browser
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK, "Globex's session still goes on");
    let _ = std::fs::remove_dir_all(&pages);
}

/// What `tenant` answers its client at the redirect address to a request
/// of `prompt=none` from `browser`.
async fn without_prompt(
    browser: &mut Browser,
    tenant: &Tenant,
    client: &str,
) -> std::collections::BTreeMap<String, String> {
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let path = format!(
        "/tenants/{}/oauth2/authorize?{}",
        tenant.slug,
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", client),
                ("redirect_uri", REDIRECT),
                ("scope", "openid"),
                ("prompt", "none"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .finish()
    );
    let (status, location, _) = browser.navigate(Method::GET, &path, None).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = location.expect("a redirect");
    assert!(location.starts_with(REDIRECT), "{location}");
    form_urlencoded::parse(location.split_once('?').expect("a query").1.as_bytes())
        .into_owned()
        .collect()
}

#[tokio::test]
async fn a_sign_out_at_one_tenant_forgets_that_tenants_browser_state_alone() {
    use hodor_oauth::api::session_state_with;
    use hodor_protocol_http::BROWSER_STATE_COOKIE;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    with_session_management(&world, acme).await;
    with_session_management(&world, globex).await;
    let origin = "https://billing.example.com";

    // The person signed in at both tenants: a browser state of each,
    // which the browser keeps at each tenant's path.
    let (acme_client, in_acme, acme_browser) = pairwise_tokens(&world, acme).await;
    let (globex_client, _, mut globex_browser) = pairwise_tokens(&world, globex).await;
    let acme_state = acme_browser.cookies[BROWSER_STATE_COOKIE].clone();
    let globex_state = globex_browser.cookies[BROWSER_STATE_COOKIE].clone();
    assert_ne!(acme_state, globex_state);

    // Signing out at Acme, with Acme's cookies as a browser sends them at
    // Acme's path: the browser state is forgotten there, and nowhere else.
    let hint = in_acme["id_token"].as_str().expect("an ID token");
    let cookies = acme_browser
        .cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    let ended = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
        .get(format!(
            "{}{}",
            world.server.base,
            end_session_path(acme.slug, hint)
        ))
        .header(COOKIE, cookies)
        .send()
        .await
        .expect("answer");
    assert!(ended.status().is_redirection(), "{}", ended.status());
    let set: Vec<String> = ended
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .map(|cookie| cookie.to_str().expect("ascii").to_owned())
        .collect();
    let forgotten = set
        .iter()
        .find(|cookie| cookie.starts_with(&format!("{BROWSER_STATE_COOKIE}=")))
        .expect("the browser state forgotten");
    assert!(forgotten.contains("Max-Age=0"), "{forgotten}");
    assert!(forgotten.contains("Path=/tenants/acme"), "{forgotten}");
    assert!(
        set.iter().all(|cookie| !cookie.contains("/tenants/globex")),
        "{set:?}"
    );

    // Globex's session and browser state are as they were: its answer's
    // `session_state` is made with the same browser state, which its
    // iframe reads, so Globex's client is told nothing changed.
    let answer = without_prompt(&mut globex_browser, globex, &globex_client.0).await;
    assert!(answer.contains_key("code"), "{answer:?}");
    assert_eq!(globex_browser.cookies[BROWSER_STATE_COOKIE], globex_state);
    let session_state = &answer["session_state"];
    let salt = session_state.rsplit_once('.').expect("a salt").1;
    assert_eq!(
        &session_state_with(&Sha256Digest, &globex_client.0, origin, &globex_state, salt),
        session_state
    );

    // Acme, asked again by a browser without Acme's state: signed out,
    // with a `session_state` of no browser state.
    let mut signed_out = Browser::not_following(&world.server);
    let answer = without_prompt(&mut signed_out, acme, &acme_client.0).await;
    assert_eq!(answer["error"], "login_required");
    let session_state = &answer["session_state"];
    let salt = session_state.rsplit_once('.').expect("a salt").1;
    assert_eq!(
        &session_state_with(&Sha256Digest, &acme_client.0, origin, "", salt),
        session_state
    );
}

/// A public client of a tenant that lists `origins`, through the tenant's
/// own administration interface.
async fn client_with_origins(world: &World, tenant: &Tenant, origins: &[&str]) -> String {
    let (status, application) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Billing", "first_party": true })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{application}");
    let application = application["id"].as_str().expect("id");
    let (status, client) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(serde_json::json!({
                "name": "Billing in the browser",
                "type": "public",
                "grant_types": ["authorization_code"],
                "redirect_uris": [REDIRECT],
                "allowed_scopes": ["openid"],
                "allowed_origins": origins,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    client["id"].as_str().expect("id").to_owned()
}

/// The `Access-Control-Allow-Origin` a tenant's endpoint answers `origin`
/// with, to a preflight and to a request naming `client`.
async fn allowed_origin(
    world: &World,
    tenant: &Tenant,
    path: &str,
    client: &str,
    origin: &str,
) -> (Option<String>, Option<String>) {
    let address = format!("{}/tenants/{}/oauth2{path}", world.server.base, tenant.slug);
    let read = |response: reqwest::Response| {
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let preflight = Client::new()
        .request(Method::OPTIONS, &address)
        .header("Origin", origin)
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .expect("preflight");
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", "not-a-code"),
            ("redirect_uri", REDIRECT),
            ("code_verifier", VERIFIER),
            ("token", "not-a-token"),
        ])
        .finish();
    let answer = Client::new()
        .post(&address)
        .header("Origin", origin)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("answer");
    (read(preflight), read(answer))
}

#[tokio::test]
async fn one_tenants_allowed_origins_are_never_answered_by_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    const ACME_APP: &str = "https://app.acme.example";
    const GLOBEX_APP: &str = "https://app.globex.example";
    let acme_client = client_with_origins(&world, acme, &[ACME_APP]).await;
    let globex_client = client_with_origins(&world, globex, &[GLOBEX_APP]).await;

    for path in ["/token", "/revoke", "/userinfo"] {
        // Each tenant answers its own clients' origins.
        assert_eq!(
            allowed_origin(&world, acme, path, &acme_client, ACME_APP).await,
            (Some(ACME_APP.to_owned()), Some(ACME_APP.to_owned())),
            "{path}"
        );
        assert_eq!(
            allowed_origin(&world, globex, path, &globex_client, GLOBEX_APP).await,
            (Some(GLOBEX_APP.to_owned()), Some(GLOBEX_APP.to_owned())),
            "{path}"
        );
        // And never the other's, not even for a request that names the
        // other tenant's client.
        for client in [&acme_client, &globex_client] {
            assert_eq!(
                allowed_origin(&world, globex, path, client, ACME_APP).await,
                (None, None),
                "{path}: Acme's origin at Globex"
            );
            assert_eq!(
                allowed_origin(&world, acme, path, client, GLOBEX_APP).await,
                (None, None),
                "{path}: Globex's origin at Acme"
            );
        }
    }

    // Globex's administrator cannot give Acme's client an origin.
    let (status, _) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::PATCH,
            &format!("/clients/{acme_client}"),
            Some(serde_json::json!({ "allowed_origins": [GLOBEX_APP] })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        allowed_origin(&world, acme, "/token", &acme_client, GLOBEX_APP).await,
        (None, None)
    );
}

/// Sets what a tenant does with a new password when the list of breached
/// passwords cannot be read.
async fn when_unreachable(world: &World, tenant: &Tenant, choice: &str) {
    let (status, body) = world
        .admin(
            tenant,
            &tenant.administrator_token,
            Method::PUT,
            "/breached-passwords",
            Some(serde_json::json!({ "reject": true, "when_unreachable": choice })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn one_tenants_choice_for_an_unreachable_breach_list_holds_for_its_people_alone() {
    // A range service on this machine where nothing listens.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let host = closed.local_addr().expect("address").to_string();
    drop(closed);
    let address = format!("http://{host}/range/");
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_BREACHED_PASSWORDS_FILE", ""),
        ("HODOR_BREACHED_PASSWORDS_RANGE_URL", &address),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", &host),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    when_unreachable(&world, acme, "refuse").await;
    when_unreachable(&world, globex, "allow").await;

    // The same address registers in both, with the same password.
    for tenant in [acme, globex] {
        let (status, _) = world
            .post(
                tenant,
                "registration",
                serde_json::json!({ "email": "bia@example.com" }),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let acme_link = world.newest_link_token(acme).await;
    let globex_link = world.newest_link_token(globex).await;
    let (status, body) = world
        .post(
            acme,
            "registration/complete",
            serde_json::json!({ "token": acme_link, "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "credential.breach_check_unavailable");
    let (status, body) = world
        .post(
            globex,
            "registration/complete",
            serde_json::json!({ "token": globex_link, "password": PASSWORD }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Each tenant's audit log holds its own decision, and not the other's.
    world.record_events().await;
    for (tenant, refused) in [(acme, true), (globex, false)] {
        let (_, log) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::GET,
                "/audit-records?limit=200",
                None,
            )
            .await;
        let unavailable: Vec<&serde_json::Value> = log["items"]
            .as_array()
            .expect("records")
            .iter()
            .filter(|record| record["action"] == "credential.breach_check_unavailable")
            .collect();
        assert_eq!(unavailable.len(), 1, "{}: {unavailable:?}", tenant.slug);
        assert_eq!(
            unavailable[0]["details"]["refused"], refused,
            "{}",
            tenant.slug
        );
    }
}

/// The names a list answers, by one field of its items, following every
/// cursor, in one tenant.
async fn every_name(world: &World, tenant: &Tenant, path: &str, field: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut address = path.to_owned();
    loop {
        let (status, page) = call(world, tenant, Method::GET, address.clone(), None).await;
        assert_eq!(status, StatusCode::OK, "{address}: {page}");
        found.extend(
            page["items"]
                .as_array()
                .expect("items")
                .iter()
                .map(|item| item[field].as_str().unwrap_or_default().to_owned()),
        );
        let Some(cursor) = page["next_cursor"].as_str() else {
            return found;
        };
        address = format!("{path}&cursor={cursor}");
    }
}

#[tokio::test]
async fn a_search_a_filter_or_a_cursor_never_reaches_another_tenants_list() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // The same names in both tenants, and one more in Globex.
    for tenant in [acme, globex] {
        for (email, name) in [("ivo@example.com", "Ivo"), ("ines@example.com", "Ines")] {
            created(
                &world,
                tenant,
                "/users",
                serde_json::json!({ "email": email, "display_name": name }),
            )
            .await;
        }
        for path in ["/groups", "/organizations"] {
            created(
                &world,
                tenant,
                path,
                serde_json::json!({ "name": "Imports" }),
            )
            .await;
        }
        created(
            &world,
            tenant,
            "/service-accounts",
            serde_json::json!({ "name": "Indexer", "owners": [tenant.ana.to_string()] }),
        )
        .await;
        let application = created(
            &world,
            tenant,
            "/applications",
            serde_json::json!({ "name": "Inventory", "first_party": false }),
        )
        .await;
        created(
            &world,
            tenant,
            &format!("/applications/{application}/clients"),
            serde_json::json!({
                "name": "Importer", "type": "confidential",
                "grant_types": ["client_credentials"]
            }),
        )
        .await;
        created(
            &world,
            tenant,
            "/identity-providers",
            serde_json::json!({
                "alias": "intranet", "display_name": "Intranet",
                "issuer": "https://accounts.example.com",
                "client_id": "hodor", "client_secret": "a secret of the provider"
            }),
        )
        .await;
    }
    created(
        &world,
        globex,
        "/users",
        serde_json::json!({ "email": "iris@example.com", "display_name": "Iris" }),
    )
    .await;

    for (path, field, acme_finds) in [
        (
            "/users?search=i&sort=display_name",
            "display_name",
            vec!["Indexer", "Ines", "Ivo"],
        ),
        (
            "/users?search=ivo%40&filter[kind]=human",
            "display_name",
            vec!["Ivo"],
        ),
        (
            "/users?filter[email]=IVO@example.com",
            "display_name",
            vec!["Ivo"],
        ),
        (
            "/groups?search=imp&filter[name]=imports",
            "name",
            vec!["Imports"],
        ),
        (
            "/organizations?search=i&sort=-name",
            "name",
            vec!["Imports"],
        ),
        (
            "/service-accounts?search=ind&filter[status]=active",
            "name",
            vec!["Indexer"],
        ),
        (
            "/applications?search=inv&filter[first_party]=false",
            "name",
            vec!["Inventory"],
        ),
        (
            "/identity-providers?search=int&filter[status]=enabled",
            "alias",
            vec!["intranet"],
        ),
    ] {
        let found = every_name(&world, acme, &format!("{path}&limit=1"), field).await;
        assert_eq!(found, acme_finds, "{path} in Acme");
    }
    let applications = every_name(&world, acme, "/applications?search=inv", "id").await;
    let clients = every_name(
        &world,
        acme,
        &format!(
            "/applications/{}/clients?search=imp&limit=1",
            applications[0]
        ),
        "name",
    )
    .await;
    assert_eq!(clients, ["Importer"]);
    let (status, _) = call(
        &world,
        globex,
        Method::GET,
        format!("/applications/{}/clients?search=imp", applications[0]),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "Acme's application, from Globex"
    );

    // A cursor read in Acme, given in Globex, pages Globex's own users from
    // that position on: its own Ines, made after Acme's, then Iris and Ivo,
    // never one of Acme's.
    let (_, first) = call(
        &world,
        acme,
        Method::GET,
        "/users?search=i&filter[kind]=human&sort=display_name&limit=1".to_owned(),
        None,
    )
    .await;
    assert_eq!(first["items"][0]["display_name"], "Ines");
    let cursor = first["next_cursor"].as_str().expect("more").to_owned();
    let (status, page) = call(
        &world,
        globex,
        Method::GET,
        format!("/users?search=i&filter[kind]=human&sort=display_name&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let acme_ids = every_name(&world, acme, "/users?search=i", "id").await;
    let names: Vec<&str> = page["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|user| {
            assert!(!acme_ids.contains(&user["id"].as_str().unwrap_or_default().to_owned()));
            user["display_name"].as_str().unwrap_or_default()
        })
        .collect();
    assert_eq!(names, ["Ines", "Iris", "Ivo"]);

    // By the moment of making, a page at a time, both ways agree: the
    // cursor holds the moment to the microsecond PostgreSQL keeps.
    for order in ["created_at", "updated_at"] {
        let ascending = every_name(
            &world,
            globex,
            &format!("/users?sort={order}&limit=2"),
            "id",
        )
        .await;
        let mut descending = every_name(
            &world,
            globex,
            &format!("/users?sort=-{order}&limit=3"),
            "id",
        )
        .await;
        descending.reverse();
        assert_eq!(ascending, descending, "{order}");
        assert!(ascending.len() >= 5, "{ascending:?}");
    }
}

/// Pushes a request to `tenant`'s pushed request endpoint as a client of
/// mutual TLS: its identifier, `certificate` in `Client-Cert` as the
/// trusted proxy forwards it, and `pairs`.
async fn push_with_certificate(
    world: &World,
    tenant: &Tenant,
    client: &str,
    certificate: &[u8],
    pairs: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    use base64::Engine as _;
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/par",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .header(
            "client-cert",
            format!(
                ":{}:",
                base64::engine::general_purpose::STANDARD.encode(certificate)
            ),
        )
        .body(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", client)
                .extend_pairs(pairs)
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

/// Issue-147 and Issue-153: a client's security profile, and the key a
/// client of `tls_client_auth` signs its request objects with (Decision
/// 0103), hold in the client's tenant alone, though both tenants trust the
/// same authority for client certificates.
#[tokio::test]
async fn a_security_profile_and_the_request_keys_of_a_client_of_mutual_tls_hold_in_their_tenant_alone()
 {
    use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority};
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TRUSTED_PROXIES", "127.0.0.1"),
        ("HODOR_FORWARDED_HEADER", "none"),
        ("HODOR_CLIENT_IDENTITY_HEADER", "client-cert"),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let company = TestAuthority::root("Example Bank");
    let certificate = company.issue(&Leaf::dns("bank.example.com"));
    let key = support::DpopKey::generate();
    let mut jwk = key.jwk().clone();
    jwk["kid"] = serde_json::json!("requests");
    let mut clients = Vec::new();
    for (tenant, profile) in [
        (acme, serde_json::json!("fapi1_advanced")),
        (globex, serde_json::Value::Null),
    ] {
        let application = shop(&world, tenant).await;
        let (status, _) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/client-certificate-authorities",
                Some(serde_json::json!({ "name": "Example Bank", "certificate": company.pem() })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        // The same client in each tenant, held to FAPI 1.0 Advanced in
        // Acme alone, each keeping the same key for its request objects.
        let client = client_with(
            &world,
            tenant,
            &application,
            serde_json::json!({
                "authentication_method": "tls_client_auth",
                "tls_client_auth_san_dns": "bank.example.com",
                "grant_types": ["authorization_code"],
                "response_types": ["code id_token", "code"],
                "redirect_uris": [REDIRECT],
                "allowed_scopes": ["openid"],
                "require_pkce": false,
                "tls_client_certificate_bound_access_tokens": true,
                "id_token_signed_response_alg": "PS256",
                "security_profile": profile,
            }),
        )
        .await;
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                &format!("/clients/{client}/keys"),
                Some(serde_json::json!({ "jwk": jwk })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        clients.push(client);
    }
    let (acme_client, globex_client) = (&clients[0], &clients[1]);
    let challenge = hodor_oauth::api::s256_challenge(VERIFIER, &Sha256Digest);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let object = |client: &str, tenant: &Tenant| {
        key.signed(
            &serde_json::json!({ "alg": "ES256", "kid": "requests" }),
            &serde_json::json!({
                "iss": client, "client_id": client,
                "aud": format!("http://localhost:8080/tenants/{}", tenant.slug),
                "exp": now + 300, "nbf": now - 5,
                "response_type": "code id_token", "redirect_uri": REDIRECT,
                "scope": "openid", "state": "pushed", "nonce": "a nonce",
                "code_challenge": challenge, "code_challenge_method": "S256",
            }),
        )
    };

    // In Acme the client's certificate and its signed request object push.
    let acme_object = object(acme_client, acme);
    let (status, pushed) = push_with_certificate(
        &world,
        acme,
        acme_client,
        &certificate,
        &[("request", &acme_object)],
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");

    // At Globex, Acme's client is unknown with the same certificate, which
    // Globex's authority vouches for, and the same object.
    let (status, refused) = push_with_certificate(
        &world,
        globex,
        acme_client,
        &certificate,
        &[("request", &acme_object)],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_client");

    // Globex's own client, held to no profile, pushes without a request
    // object; Acme's profile asks its client for one, and for nothing of
    // Globex's.
    let plain = [
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "pushed"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    let (status, pushed) =
        push_with_certificate(&world, globex, globex_client, &certificate, &plain).await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    let (status, refused) =
        push_with_certificate(&world, acme, acme_client, &certificate, &plain).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_request");

    // An object signed for Acme by the same key is refused at Globex for
    // Globex's own client: its audience is Acme.
    let (status, refused) = push_with_certificate(
        &world,
        globex,
        globex_client,
        &certificate,
        &[("request", &object(globex_client, acme))],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_request_object");
}

/// Waits, if the minute is about to end, for the next one: the counts of a
/// test then all fall in one window of the limits on requests.
async fn within_one_window() {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    if seconds % 60 > 45 {
        tokio::time::sleep(std::time::Duration::from_secs(61 - seconds % 60)).await;
    }
}

/// Asks a tenant's token endpoint for a token naming `client` with a
/// wrong secret, as a client that guesses does: the status, and the
/// `RateLimit` header.
async fn guess_a_secret(world: &World, tenant: &Tenant, client: &str) -> (StatusCode, String) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .basic_auth(client, Some("a guessed secret"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials")
        .send()
        .await
        .expect("answer");
    let limit = response
        .headers()
        .get("ratelimit")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (response.status(), limit)
}

#[tokio::test]
async fn one_tenants_bounds_on_requests_count_its_own_requests_alone() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Acme bounds what one address may send to its token endpoint, Globex
    // what may name one client.
    for (tenant, bound, count) in [(acme, "address", 3), (globex, "client", 2)] {
        let (status, body) = world
            .replace(
                tenant,
                &tenant.administrator_token,
                "/request-limits",
                serde_json::json!({ "limits": [
                    { "endpoint": "token", "bound": bound, "per_minute": count }
                ] }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // Each administrator reads the tenant's own bound alone.
    for (tenant, bound) in [(acme, "address"), (globex, "client")] {
        let (status, read) = call(
            &world,
            tenant,
            Method::GET,
            "/request-limits".to_owned(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["limits"].as_array().map(Vec::len), Some(1), "{read}");
        assert_eq!(read["limits"][0]["bound"], bound, "{read}");
    }
    within_one_window().await;

    // Globex refuses the third guess naming one client.
    for _ in 0..2 {
        let (status, limit) = guess_a_secret(&world, globex, "shared-client").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{limit}");
    }
    let (status, limit) = guess_a_secret(&world, globex, "shared-client").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limit.starts_with("\"client\";r=0;"), "{limit}");

    // Acme counted none of them: the same client, from the same address,
    // gets the three its own bound per address allows, and the fourth is
    // refused by that bound.
    for _ in 0..3 {
        let (status, limit) = guess_a_secret(&world, acme, "shared-client").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{limit}");
    }
    let (status, limit) = guess_a_secret(&world, acme, "shared-client").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limit.starts_with("\"address\";r=0;"), "{limit}");

    // Nor did Globex count Acme's: the same address, naming another
    // client, is still answered there.
    let (status, limit) = guess_a_secret(&world, globex, "another-client").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{limit}");

    // Each tenant's audit log records the refusal of its own bound, once.
    world.record_events().await;
    for (tenant, bound) in [(acme, "address"), (globex, "client")] {
        let (status, log) = call(
            &world,
            tenant,
            Method::GET,
            "/audit-records?filter[action]=tenant.request_limit_reached".to_owned(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{log}");
        let records = log["items"].as_array().expect("records");
        assert_eq!(records.len(), 1, "{}: {log}", tenant.slug);
        assert_eq!(records[0]["details"]["bound"], bound, "{}", tenant.slug);
    }
}

/// The `ETag` a tenant's administrator reads for a resource.
async fn tag_of(world: &World, tenant: &Tenant, path: &str) -> String {
    let response = Client::new()
        .get(format!(
            "{}/tenants/{}/api/v1/administration{path}",
            world.server.base, tenant.slug
        ))
        .bearer_auth(&tenant.administrator_token)
        .send()
        .await
        .expect("read");
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("an ETag")
        .to_owned()
}

/// A change by a tenant's administrator, sent with `If-Match`.
async fn changed_if_match(
    world: &World,
    tenant: &Tenant,
    method: Method,
    path: &str,
    tag: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .request(
            method,
            format!(
                "{}/tenants/{}/api/v1/administration{path}",
                world.server.base, tenant.slug
            ),
        )
        .bearer_auth(&tenant.administrator_token)
        .header(reqwest::header::IF_MATCH, tag)
        .json(&body)
        .send()
        .await
        .expect("answer");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_version_read_in_one_tenant_changes_nothing_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_ana = format!("/users/{}", acme.ana);
    let globex_ana = format!("/users/{}", globex.ana);
    let acme_tag = tag_of(&world, acme, &acme_ana).await;
    let globex_tag = tag_of(&world, globex, &globex_ana).await;
    assert_ne!(acme_tag, globex_tag, "two people, two versions");

    // Globex's administrator, holding Acme's tag, reaches neither Acme's
    // person nor, with it, Globex's own.
    let rename = serde_json::json!({ "display_name": "Renamed" });
    let (status, body) = changed_if_match(
        &world,
        globex,
        Method::PATCH,
        &acme_ana,
        &acme_tag,
        rename.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = changed_if_match(
        &world,
        globex,
        Method::PATCH,
        &globex_ana,
        &acme_tag,
        rename.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert_eq!(body["code"], "request.precondition_failed");
    assert_eq!(tag_of(&world, globex, &globex_ana).await, globex_tag);
    assert_eq!(tag_of(&world, acme, &acme_ana).await, acme_tag);

    // A change in one tenant never makes the other's version stale: both
    // read their bounds on requests, Acme replaces its own, and Globex's
    // tag is still good for Globex.
    let acme_limits = tag_of(&world, acme, "/request-limits").await;
    let globex_limits = tag_of(&world, globex, "/request-limits").await;
    let limits = |bound: &str| {
        serde_json::json!({ "limits": [
            { "endpoint": "token", "bound": bound, "per_minute": 100 }
        ] })
    };
    let (status, body) = changed_if_match(
        &world,
        acme,
        Method::PUT,
        "/request-limits",
        &acme_limits,
        limits("address"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = changed_if_match(
        &world,
        globex,
        Method::PUT,
        "/request-limits",
        &globex_limits,
        limits("client"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Acme's first tag is now stale in Acme alone.
    let (status, body) = changed_if_match(
        &world,
        acme,
        Method::PUT,
        "/request-limits",
        &acme_limits,
        limits("tenant"),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    for (tenant, bound) in [(acme, "address"), (globex, "client")] {
        let (_, read) = call(
            &world,
            tenant,
            Method::GET,
            "/request-limits".to_owned(),
            None,
        )
        .await;
        assert_eq!(read["limits"][0]["bound"], bound, "{}", tenant.slug);
    }
}

/// A creation by a tenant's administrator with an `Idempotency-Key`: the
/// status, whether it was a replay, and the body.
async fn created_with_key(
    world: &World,
    tenant: &Tenant,
    key: &str,
    body: serde_json::Value,
) -> (StatusCode, bool, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/api/v1/administration/users",
            world.server.base, tenant.slug
        ))
        .bearer_auth(&tenant.administrator_token)
        .header("idempotency-key", key)
        .json(&body)
        .send()
        .await
        .expect("answer");
    let status = response.status();
    let replayed = response
        .headers()
        .get("idempotent-replayed")
        .is_some_and(|value| value == "true");
    (
        status,
        replayed,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn an_idempotency_key_of_one_tenant_replays_nothing_in_another() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    const KEY: &str = "6f1c2d4e-9a87-4b1e-8f2a-3c9d0e5b7a10";
    let kim = serde_json::json!({ "email": "kim@example.com", "display_name": "Kim" });

    let (status, replayed, first) = created_with_key(&world, acme, KEY, kim.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert!(!replayed);
    let acme_kim = first["id"].as_str().expect("id").to_owned();
    let (status, replayed, again) = created_with_key(&world, acme, KEY, kim.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert!(replayed, "a repeat in Acme is answered the first answer");
    assert_eq!(again["id"], acme_kim.as_str());

    // The same key and the same request in Globex make Globex's own Kim.
    let (status, replayed, made) = created_with_key(&world, globex, KEY, kim.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert!(!replayed, "never Acme's answer");
    let globex_kim = made["id"].as_str().expect("id").to_owned();
    assert_ne!(globex_kim, acme_kim);
    let (status, _) = call(
        &world,
        globex,
        Method::GET,
        format!("/users/{acme_kim}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "Acme's Kim, from Globex");

    // From then on the key is Globex's too, for Globex's request alone.
    let (status, _, refused) = created_with_key(
        &world,
        globex,
        KEY,
        serde_json::json!({ "email": "kai@example.com" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["code"], "request.idempotency_key_reused");
    let (status, replayed, again) = created_with_key(&world, acme, KEY, kim.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    assert!(replayed);
    assert_eq!(again["id"], acme_kim.as_str());

    // One Kim in each tenant, each its own.
    for (tenant, own) in [(acme, &acme_kim), (globex, &globex_kim)] {
        let (_, found) = call(
            &world,
            tenant,
            Method::GET,
            "/users?filter[email]=kim@example.com".to_owned(),
            None,
        )
        .await;
        let items = found["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{}: {found}", tenant.slug);
        assert_eq!(items[0]["id"], own.as_str());
    }
}

#[tokio::test]
async fn a_tenant_deleted_and_purged_leaves_the_other_whole() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        signed_in(&world, tenant).await;
    }
    world.record_events().await;

    // Deleting a tenant is served in the system tenant alone: Globex's
    // administrator finds no such operation.
    let (status, body) = call(
        &world,
        globex,
        Method::DELETE,
        "/tenants/acme".to_owned(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let globex_before = tenant_rows(world.database.owner(), globex.context.tenant_id()).await;
    assert!(!globex_before.is_empty());

    // The system tenant, whose key signs the report, and Acme's deletion.
    let units = || Arc::new(world.database.app().clone());
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(world.database.app().clone())),
        Arc::new(SystemClock),
    );
    tenants
        .create(
            CreateTenant {
                slug: "system".to_owned(),
                display_name: "System".to_owned(),
                open_registration: false,
                system: true,
            },
            Caller::system(),
        )
        .await
        .expect("system tenant");
    tenants
        .schedule_deletion(
            &acme.context,
            Some(time::Duration::days(1)),
            Caller::system(),
        )
        .await
        .expect("deletion scheduled");

    // The worker's pass, two days later.
    let clock = Arc::new(FixedClock::at(SystemClock.now()));
    clock.advance(time::Duration::days(2));
    let root = SecretKeys::parse(&Secret::new(ROOT_KEY.to_owned())).expect("root keys");
    let keys = KeyService::new(
        units(),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(Arc::new(root))),
        clock.clone(),
    );
    let purge = TenantPurgeService::new(PurgePorts {
        units_of_work: units(),
        tenants: Arc::new(PgTenantRepository),
        directory: Arc::new(PgTenantDirectory::new(world.database.app().clone())),
        store: Arc::new(PgTenantPurgeStore::new(world.database.platform().clone())),
        signer: Arc::new(KeyReportSigner::new(keys, world.database.app().clone())),
        verifier: Arc::new(AwsLcVerifier),
        digest: Arc::new(Sha256Digest),
        clock,
    });
    let pass = TenantPurgeJob::new(world.database.platform().clone(), purge)
        .run()
        .await
        .expect("pass");
    assert!(pass.run.failures.is_empty(), "{:?}", pass.run.failures);
    assert_eq!(pass.run.finished, 1);

    // Nothing of Acme is left, and Globex has every row it had.
    assert_eq!(
        tenant_rows(world.database.owner(), acme.context.tenant_id()).await,
        Vec::<(String, i64)>::new()
    );
    assert_eq!(
        tenant_rows(world.database.owner(), globex.context.tenant_id()).await,
        globex_before
    );

    // Acme is as if it never existed: its routes, its administrator's
    // token, its person's password.
    let discovery = Client::new()
        .get(format!(
            "{}/tenants/acme/.well-known/openid-configuration",
            world.server.base
        ))
        .send()
        .await
        .expect("answer");
    assert_eq!(discovery.status(), StatusCode::NOT_FOUND);
    let (status, _) = call(&world, acme, Method::GET, "/users".to_owned(), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Globex goes on: its person signs in, its administrator reads its
    // people and its audit log, and its chain is intact.
    signed_in(&world, globex).await;
    let (status, people) = call(
        &world,
        globex,
        Method::GET,
        format!("/users?filter[email]={EMAIL}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{people}");
    assert_eq!(people["items"][0]["id"], globex.ana.to_string());
    world.record_events().await;
    let (status, log) = call(
        &world,
        globex,
        Method::GET,
        "/audit-records?limit=200".to_owned(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{log}");
    assert!(
        !log.to_string()
            .contains(&acme.context.tenant_id().to_string())
    );
    let verified = AuditService::new(
        units(),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    )
    .verify(&globex.context)
    .await
    .expect("verified");
    assert!(verified.is_intact(), "{verified:?}");
}

/// A read of `tenant`'s administration interface through a support grant.
async fn through_grant(
    world: &World,
    tenant: &Tenant,
    token: &str,
    grant: &str,
    method: Method,
    path: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .request(
            method,
            format!(
                "{}/tenants/{}/api/v1/administration{path}",
                world.server.base, tenant.slug
            ),
        )
        .bearer_auth(token)
        .header("hodor-support-grant", grant)
        .json(&serde_json::json!({ "reason": "x", "email": "mallory@example.com" }))
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_support_grant_reads_the_tenant_that_approved_it_and_no_other() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let system = create_tenant_with(&world.database, "system", true).await;
    let platform = &system.administrator_token;

    let (status, asked) = world
        .admin(
            &system,
            platform,
            Method::POST,
            "/tenants/acme/support-grants",
            Some(serde_json::json!({
                "reason": "Ticket 4512", "scope": ["users:read"], "minutes": 60
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let grant = asked["id"].as_str().expect("id").to_owned();

    // Not yet approved: nothing is read.
    let (status, refused) =
        through_grant(&world, acme, platform, &grant, Method::GET, "/users").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "admin.support_grant_not_in_force");

    // Globex neither sees nor answers Acme's grant.
    for (method, path) in [
        (Method::GET, format!("/support-grants/{grant}")),
        (Method::POST, format!("/support-grants/{grant}:approve")),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(answer["code"], "tenant.support_grant_not_found");
    }
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/support-grants".to_owned(),
        None,
    )
    .await;
    assert_eq!(listed["items"], serde_json::json!([]));
    // Nor does Globex reach the platform's routes.
    let (status, _) = call(
        &world,
        globex,
        Method::POST,
        "/tenants/acme/support-grants".to_owned(),
        Some(serde_json::json!({ "reason": "x", "scope": ["users:read"], "minutes": 60 })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, approved) = call(
        &world,
        acme,
        Method::POST,
        format!("/support-grants/{grant}:approve"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    // Acme is read, and only Acme.
    let (status, people) =
        through_grant(&world, acme, platform, &grant, Method::GET, "/users").await;
    assert_eq!(status, StatusCode::OK, "{people}");
    let ids: Vec<&str> = people["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|user| user["id"].as_str())
        .collect();
    assert!(ids.contains(&acme.ana.to_string().as_str()));
    assert!(!ids.contains(&globex.ana.to_string().as_str()));
    for path in ["/users", &format!("/users/{}", globex.ana)] {
        let (status, refused) =
            through_grant(&world, globex, platform, &grant, Method::GET, path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {refused}");
        assert_eq!(refused["code"], "admin.support_grant_not_in_force");
    }
    // Acme's person, named from the grant at Globex, is not found either way.
    let (status, _) = through_grant(
        &world,
        acme,
        platform,
        &grant,
        Method::GET,
        &format!("/users/{}", globex.ana),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A change, and a tenant's own token with the header, are refused.
    let (status, refused) = through_grant(
        &world,
        acme,
        platform,
        &grant,
        Method::POST,
        &format!("/users/{}:suspend", acme.ana),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    let (status, _) = through_grant(
        &world,
        acme,
        &globex.administrator_token,
        &grant,
        Method::GET,
        "/users",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Every row of grants is Acme's.
    let owners: Vec<sqlx::types::Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM tenant.support_grant")
            .fetch_all(world.database.owner())
            .await
            .expect("rows");
    assert_eq!(owners, [acme.context.tenant_id().as_uuid()]);

    // The reads are in Acme's log, and in no other.
    world.record_events().await;
    let (_, log) = call(
        &world,
        acme,
        Method::GET,
        "/audit-records?limit=200".to_owned(),
        None,
    )
    .await;
    let used: Vec<&serde_json::Value> = log["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter(|record| record["action"] == "tenant.support_grant_used")
        .collect();
    assert_eq!(used.len(), 2, "two reads were answered: {log}");
    assert_eq!(used[0]["details"]["grant_id"], grant.as_str());
    assert_eq!(used[0]["actor"]["id"], system.administrator.to_string());
    for (tenant, token) in [(globex, &globex.administrator_token), (&system, platform)] {
        let (_, log) = world
            .admin(tenant, token, Method::GET, "/audit-records?limit=200", None)
            .await;
        assert!(
            !log.to_string().contains("support_grant"),
            "{}: {log}",
            tenant.slug
        );
    }
}

/// A request of the console interface of `tenant`.
async fn console(
    browser: &mut Browser,
    tenant: &Tenant,
    method: Method,
    path: &str,
) -> (StatusCode, serde_json::Value) {
    browser
        .send(
            method,
            &format!("/tenants/{}/console/api{path}", tenant.slug),
            None,
        )
        .await
}

#[tokio::test]
async fn an_administrator_session_of_one_tenant_is_no_administrator_session_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Ana, with the same address and password in both tenants, administers
    // both.
    let authorization = AuthorizationService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        Arc::new(SystemClock),
    );
    for tenant in [acme, globex] {
        authorization
            .assign(
                &tenant.context,
                tenant.ana,
                Role::TenantAdministrator,
                Caller::system(),
            )
            .await
            .expect("role");
    }
    let (mut at_acme, _, _) = signed_in(&world, acme).await;
    let (mut at_globex, _, _) = signed_in(&world, globex).await;
    for (browser, tenant) in [(&mut at_acme, acme), (&mut at_globex, globex)] {
        let (status, me) = console(browser, tenant, Method::GET, "/me").await;
        assert_eq!(status, StatusCode::OK, "{}: {me}", tenant.slug);
        assert_eq!(me["console_session"]["state"], "active", "{me}");
        assert_eq!(me["console_session"]["idle_timeout_seconds"], 900, "{me}");
    }

    // Acme's cookie and CSRF token, presented to Globex's console.
    let cookie = at_acme.cookies[SESSION_COOKIE].clone();
    let csrf = at_acme.csrf_token.clone().expect("a CSRF token");
    for (method, path) in [
        (Method::GET, "/me"),
        (Method::GET, "/users"),
        (Method::POST, "/users"),
        (Method::POST, "/step-up"),
    ] {
        let response = Client::new()
            .request(
                method.clone(),
                format!("{}/tenants/globex/console/api{path}", world.server.base),
            )
            .header(COOKIE, format!("{SESSION_COOKIE}={cookie}"))
            .header("x-csrf-token", &csrf)
            .json(&serde_json::json!({ "email": "mallory@example.com" }))
            .send()
            .await
            .expect("response");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        let body: serde_json::Value = response.json().await.expect("problem");
        assert_eq!(body["code"], "console.not_authenticated", "{method} {path}");
    }

    // Acme shortens its idle limit and requires a passkey of its
    // administrators.
    let (status, policy) = world
        .replace(
            acme,
            &acme.administrator_token,
            "/administrator-sessions",
            serde_json::json!({ "idle_minutes": 5, "phishing_resistant_required": true }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    // Acme's Ana, who has no passkey, reaches only enrollment.
    let (_, me) = console(&mut at_acme, acme, Method::GET, "/me").await;
    assert_eq!(
        me["console_session"]["state"], "enrollment_required",
        "{me}"
    );
    let (status, refused) = console(&mut at_acme, acme, Method::GET, "/users").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "console.enrollment_required");
    // Globex's Ana goes on under Globex's own policy.
    let (_, me) = console(&mut at_globex, globex, Method::GET, "/me").await;
    assert_eq!(me["console_session"]["state"], "active", "{me}");
    assert_eq!(me["console_session"]["idle_timeout_seconds"], 900, "{me}");
    let (status, people) = console(&mut at_globex, globex, Method::GET, "/users").await;
    assert_eq!(status, StatusCode::OK, "{people}");
    assert!(
        !people.to_string().contains(&acme.ana.to_string()),
        "{people}"
    );
    let (_, theirs) = call(
        &world,
        globex,
        Method::GET,
        "/administrator-sessions".to_owned(),
        None,
    )
    .await;
    assert_eq!(
        theirs,
        serde_json::json!({ "idle_minutes": 15, "phishing_resistant_required": false })
    );

    // Each tenant's administrator sessions are its own rows, and Globex's
    // connection reads none of Acme's.
    let owners: Vec<(sqlx::types::Uuid,)> = sqlx::query_as(
        "SELECT DISTINCT tenant_id FROM session.administrator_session ORDER BY tenant_id",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("owners");
    let mut expected = vec![
        (acme.context.tenant_id().as_uuid(),),
        (globex.context.tenant_id().as_uuid(),),
    ];
    expected.sort();
    assert_eq!(owners, expected);
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(world.database.app(), &globex.context)
        .await
        .expect("begin");
    let seen: Vec<(sqlx::types::Uuid,)> =
        sqlx::query_as("SELECT id FROM session.administrator_session WHERE tenant_id = $1")
            .bind(acme.context.tenant_id().as_uuid())
            .fetch_all(hodor_adapters_postgres::connection(uow.as_mut()).expect("connection"))
            .await
            .expect("rows");
    assert!(
        seen.is_empty(),
        "Globex reads Acme's administrator sessions"
    );
}

#[tokio::test]
async fn a_break_glass_sign_in_is_found_in_its_tenant_and_not_in_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (status, marked) = call(
        &world,
        acme,
        Method::PUT,
        format!("/users/{}/break-glass", acme.ana),
        Some(serde_json::json!({ "reason": "Sealed in the safe" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{marked}");
    // Globex cannot read, mark again or take away Acme's mark.
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        let (status, answer) = call(
            &world,
            globex,
            method.clone(),
            format!("/users/{}/break-glass", acme.ana),
            Some(serde_json::json!({ "reason": "taken" })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(answer["code"], "identity.user_not_found", "{method}");
    }

    // The same address and password sign in to both tenants; only Acme's
    // person is marked.
    signed_in(&world, globex).await;
    signed_in(&world, acme).await;
    let used = |answer: &serde_json::Value| -> Vec<serde_json::Value> {
        answer["items"]
            .as_array()
            .expect("items")
            .iter()
            .filter(|finding| finding["check"] == "break_glass_account_used")
            .cloned()
            .collect()
    };
    let (_, acme_posture) = call(
        &world,
        acme,
        Method::GET,
        "/posture/findings".to_owned(),
        None,
    )
    .await;
    let found = used(&acme_posture);
    assert_eq!(found.len(), 1, "{acme_posture}");
    assert_eq!(found[0]["severity"], "high");
    assert_eq!(found[0]["object"]["id"], acme.ana.to_string());
    assert_eq!(found[0]["detail"]["uses"], 1);
    let (_, globex_posture) = call(
        &world,
        globex,
        Method::GET,
        "/posture/findings".to_owned(),
        None,
    )
    .await;
    assert!(used(&globex_posture).is_empty(), "{globex_posture}");
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/break-glass-accounts".to_owned(),
        None,
    )
    .await;
    assert_eq!(listed["items"], serde_json::json!([]));

    // The use is in Acme's log, with the session, and in no other.
    world.record_events().await;
    let (_, log) = call(
        &world,
        acme,
        Method::GET,
        "/audit-records?limit=200".to_owned(),
        None,
    )
    .await;
    let record = log["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|record| record["action"] == "identity.break_glass_account_used")
        .cloned()
        .expect("the use is recorded");
    assert_eq!(record["details"]["how"], "sign_in");
    assert_eq!(record["actor"]["id"], acme.ana.to_string());
    assert!(record["details"]["session_id"].is_string());
    let (_, log) = call(
        &world,
        globex,
        Method::GET,
        "/audit-records?limit=200".to_owned(),
        None,
    )
    .await;
    assert!(!log.to_string().contains("break_glass"), "{log}");
}

#[tokio::test]
async fn a_tenants_posture_its_acceptances_and_its_scores_are_its_own() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);

    // The server computed both tenants' postures when it started.
    let mut kept: Vec<(sqlx::types::Uuid, i16)> = Vec::new();
    for _ in 0..100 {
        kept =
            sqlx::query_as("SELECT tenant_id, score FROM tenant.posture_score ORDER BY tenant_id")
                .fetch_all(world.database.owner())
                .await
                .expect("scores");
        if kept.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let owners: std::collections::BTreeSet<sqlx::types::Uuid> =
        kept.iter().map(|(tenant, _)| *tenant).collect();
    assert!(
        owners.contains(&acme.context.tenant_id().as_uuid())
            && owners.contains(&globex.context.tenant_id().as_uuid()),
        "{kept:?}"
    );

    let acme_id = acme.context.tenant_id().to_string();
    let acceptance = |object_id: &str| {
        serde_json::json!({
            "check": "fewer_than_two_break_glass_accounts",
            "object_id": object_id,
            "reason": "The accounts are sealed on Monday",
            "days": 7,
        })
    };
    let (status, accepted) = call(
        &world,
        acme,
        Method::POST,
        "/posture/acceptances".to_owned(),
        Some(acceptance(&acme_id)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    let accepted_id = accepted["id"].as_str().expect("id").to_owned();

    // Globex can neither accept Acme's finding, nor see or withdraw Acme's
    // acceptance.
    let (status, refused) = call(
        &world,
        globex,
        Method::POST,
        "/posture/acceptances".to_owned(),
        Some(acceptance(&acme_id)),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "tenant.posture_finding_not_found");
    let (status, refused) = call(
        &world,
        globex,
        Method::DELETE,
        format!("/posture/acceptances/{accepted_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "tenant.posture_acceptance_not_found");
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/posture/acceptances".to_owned(),
        None,
    )
    .await;
    assert_eq!(listed["items"], serde_json::json!([]));

    // Each posture counts its own: Acme's accepted finding, and Globex's
    // findings name Globex alone.
    let (_, acme_posture) = call(&world, acme, Method::GET, "/posture".to_owned(), None).await;
    assert_eq!(acme_posture["findings"]["accepted"], 1, "{acme_posture}");
    assert_eq!(acme_posture["score"], 80, "{acme_posture}");
    let (_, globex_posture) = call(&world, globex, Method::GET, "/posture".to_owned(), None).await;
    assert_eq!(
        globex_posture["findings"]["accepted"], 0,
        "{globex_posture}"
    );
    assert_eq!(globex_posture["score"], 60, "{globex_posture}");
    let (_, globex_findings) = call(
        &world,
        globex,
        Method::GET,
        "/posture/findings".to_owned(),
        None,
    )
    .await;
    let written = globex_findings.to_string();
    assert!(!written.contains(&acme_id), "{written}");
    assert!(
        !written.contains(&acme.administrator.to_string()),
        "{written}"
    );

    // The rows are Acme's alone, and so is the record of the acceptance.
    let owners: Vec<(sqlx::types::Uuid,)> =
        sqlx::query_as("SELECT tenant_id FROM tenant.posture_acceptance")
            .fetch_all(world.database.owner())
            .await
            .expect("acceptances");
    assert_eq!(owners, vec![(acme.context.tenant_id().as_uuid(),)]);
    world.record_events().await;
    let (_, changes) = call(
        &world,
        acme,
        Method::GET,
        "/posture/changes".to_owned(),
        None,
    )
    .await;
    assert!(
        changes["items"]
            .as_array()
            .expect("items")
            .iter()
            .any(|record| record["action"] == "tenant.posture_finding_accepted"),
        "{changes}"
    );
    let (_, theirs) = call(
        &world,
        globex,
        Method::GET,
        "/posture/changes".to_owned(),
        None,
    )
    .await;
    assert!(
        !theirs.to_string().contains("posture_finding_accepted"),
        "{theirs}"
    );
    let (status, signals) = call(
        &world,
        globex,
        Method::GET,
        "/posture/signals".to_owned(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{signals}");
}

#[tokio::test]
async fn a_persons_data_is_exported_and_erased_in_their_tenant_only() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (mut browser, _, csrf) = signed_in(&world, acme).await;
    let (_, other_session, _) = signed_in(&world, globex).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();
    let others = [
        globex.ana.to_string(),
        globex.administrator.to_string(),
        acme.administrator.to_string(),
        other_session.clone(),
        "globex".to_owned(),
    ];

    // The person's own download holds nothing of the person with the same
    // address and password at Globex.
    let (status, export) = browser
        .send(Method::GET, "/tenants/acme/interaction/data", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert_eq!(export["person"]["id"], acme.ana.to_string());
    let text = export.to_string();
    for other in &others {
        assert!(!text.contains(other.as_str()), "the export holds {other}");
    }

    // An administrator's export, of their tenant's person only.
    let (status, export) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::GET,
            &format!("/users/{}/export", acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    let text = export.to_string();
    for other in &others {
        assert!(!text.contains(other.as_str()), "the export holds {other}");
    }
    let (status, answer) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            &format!("/users/{}/export", acme.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(answer["code"], "identity.user_not_found");
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::GET,
            &format!("/users/{}/export", globex.ana),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Acme's session neither downloads nor asks for a deletion at Globex.
    for (method, path) in [
        (Method::GET, "/data"),
        (Method::GET, "/deletion"),
        (Method::POST, "/deletion"),
    ] {
        let (status, body) = world
            .with_session_cookie(globex, method.clone(), path, &cookie, Some(&csrf))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(body["code"], "session.not_authenticated");
    }

    // Asking at Acme, then removed at once by Acme's administrator: the
    // person with the same address at Globex keeps everything.
    let (status, asked) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/deletion",
            Some(serde_json::json!({ "confirmation": "delete" })),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{asked}");
    let (status, removed) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::DELETE,
            &format!("/users/{}", acme.ana),
            None,
        )
        .await;
    assert!(status.is_success(), "{status} {removed}");
    let (_, body) = Browser::new(&world.server)
        .sign_in(acme.slug, EMAIL, PASSWORD)
        .await;
    assert_ne!(body["status"], "completed", "erased at Acme");
    let (mut still, _, _) = signed_in(&world, globex).await;
    let (status, export) = still
        .send(Method::GET, "/tenants/globex/interaction/data", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(export["person"]["identifiers"][0]["value"], EMAIL);
    assert_eq!(export["person"]["deletion_due_at"], serde_json::Value::Null);
    assert_eq!(
        export["sessions"].as_array().map(Vec::len),
        Some(2),
        "Globex's sessions are Globex's: {}",
        export["sessions"]
    );
}

#[tokio::test]
async fn the_account_pages_of_one_tenant_show_and_end_nothing_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (mut browser, session, csrf) = signed_in(&world, acme).await;
    let (mut other, other_session, _) = signed_in(&world, globex).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();

    // The routes of the account's second factors, consents, password and
    // address, with Acme's cookie and CSRF token, presented to Globex. The
    // routes of sessions, links, the profile, the attributes and the
    // person's data are presented by the cases above.
    let key = format!("/factors/keys/{}", UserId::generate());
    let registration = format!("/webauthn/registrations/{}", UserId::generate());
    let empty = serde_json::json!({});
    let routes = [
        (Method::GET, "/factors", empty.clone()),
        (
            Method::POST,
            "/factors/authenticator-application",
            empty.clone(),
        ),
        (
            Method::DELETE,
            "/factors/authenticator-application",
            empty.clone(),
        ),
        (
            Method::POST,
            "/factors/authenticator-application/confirmation",
            serde_json::json!({ "code": "123456" }),
        ),
        (
            Method::PATCH,
            key.as_str(),
            serde_json::json!({ "name": "Mine" }),
        ),
        (Method::DELETE, key.as_str(), empty.clone()),
        (Method::POST, "/factors/recovery-codes", empty.clone()),
        (Method::POST, "/webauthn/registrations", empty.clone()),
        (
            Method::POST,
            registration.as_str(),
            serde_json::json!({ "client_data": "e30", "attestation_object": "e30" }),
        ),
        (Method::GET, "/consents", empty.clone()),
        (
            Method::PUT,
            "/password",
            serde_json::json!({ "current_password": PASSWORD, "new_password": "another long password of hers" }),
        ),
        (
            Method::POST,
            "/email",
            serde_json::json!({ "email": "mallory@example.com" }),
        ),
    ];
    for (method, path, body) in &routes {
        // With a body of the shape each route takes, so that the session is
        // what is checked, not the shape of the request.
        let mut request = Client::new()
            .request(
                method.clone(),
                format!("{}/tenants/globex/interaction{path}", world.server.base),
            )
            .header(COOKIE, format!("{SESSION_COOKIE}={cookie}"))
            .header("x-csrf-token", &csrf);
        if *method != Method::GET {
            request = request.json(body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {body}");
        assert_eq!(body["code"], "session.not_authenticated", "{method} {path}");
    }

    // On Acme's own account page, the person's sessions are Acme's alone:
    // the session of the same address at Globex is neither listed nor
    // ended, one by one or with every other session.
    let (status, listed) = browser
        .send(Method::GET, "/tenants/acme/interaction/sessions", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let listed: Vec<&str> = listed["sessions"]
        .as_array()
        .expect("sessions")
        .iter()
        .filter_map(|one| one["session_id"].as_str())
        .collect();
    assert_eq!(listed, vec![session.as_str()]);
    let (status, body) = browser
        .send(
            Method::DELETE,
            &format!("/tenants/acme/interaction/sessions/{other_session}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "session.not_found");
    let (status, ended) = browser
        .send(Method::DELETE, "/tenants/acme/interaction/sessions", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["ended"], 0, "Acme has no other session of hers");

    // Nor are the factors, the links or the consents of Globex's person.
    let (status, factors) = browser
        .send(Method::GET, "/tenants/acme/interaction/factors", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{factors}");
    let (status, links) = browser
        .send(Method::GET, "/tenants/acme/interaction/links", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{links}");
    assert_eq!(links["links"], serde_json::json!([]));
    let (status, consents) = browser
        .send(Method::GET, "/tenants/acme/interaction/consents", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{consents}");
    assert_eq!(consents["consents"], serde_json::json!([]));
    for seen in [&factors, &links, &consents] {
        let text = seen.to_string();
        for other_one in [globex.ana.to_string(), other_session.clone()] {
            assert!(!text.contains(other_one.as_str()), "{text}");
        }
    }

    // Globex's person is still signed in, as herself.
    let (status, body) = other
        .send(Method::GET, "/tenants/globex/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["session_id"], other_session.as_str());
    assert_eq!(body["user_id"], globex.ana.to_string());
}

#[tokio::test]
async fn a_persons_data_exported_or_removed_through_the_console_is_of_its_tenant_alone() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Ana, with the same address and password in both tenants, administers
    // both.
    let authorization = AuthorizationService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        Arc::new(SystemClock),
    );
    for tenant in [acme, globex] {
        authorization
            .assign(
                &tenant.context,
                tenant.ana,
                Role::TenantAdministrator,
                Caller::system(),
            )
            .await
            .expect("role");
    }
    let (mut at_acme, _, _) = signed_in(&world, acme).await;
    let (mut at_globex, globex_session, _) = signed_in(&world, globex).await;
    let (status, me) = console(&mut at_acme, acme, Method::GET, "/me").await;
    assert_eq!(status, StatusCode::OK, "{me}");

    // The console's export of Acme's person holds nothing of Globex's.
    let (status, export) = console(
        &mut at_acme,
        acme,
        Method::GET,
        &format!("/users/{}/export", acme.ana),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert_eq!(export["person"]["id"], acme.ana.to_string());
    assert_eq!(export["tenant"], "acme");
    let text = export.to_string();
    for other in [
        globex.ana.to_string(),
        globex.administrator.to_string(),
        globex_session.clone(),
    ] {
        assert!(!text.contains(other.as_str()), "the export holds {other}");
    }

    // Acme's console naming Globex's person: no such user, to export or to
    // remove.
    for method in [Method::GET, Method::DELETE] {
        let path = if method == Method::GET {
            format!("/users/{}/export", globex.ana)
        } else {
            format!("/users/{}", globex.ana)
        };
        let (status, body) = console(&mut at_acme, acme, method.clone(), &path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
        assert_eq!(body["code"], "identity.user_not_found", "{method} {path}");
    }

    // Acme's cookie and CSRF token at Globex's console: neither the person's
    // export nor the audit log's.
    let cookie = at_acme.cookies[SESSION_COOKIE].clone();
    let csrf = at_acme.csrf_token.clone().expect("a CSRF token");
    for path in [
        format!("/users/{}/export", globex.ana),
        "/audit-records/export".to_owned(),
    ] {
        let response = Client::new()
            .get(format!(
                "{}/tenants/globex/console/api{path}",
                world.server.base
            ))
            .header(COOKIE, format!("{SESSION_COOKIE}={cookie}"))
            .header("x-csrf-token", &csrf)
            .send()
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        let body: serde_json::Value = response.json().await.expect("problem");
        assert_eq!(body["code"], "console.not_authenticated", "{path}");
    }

    // Globex's person is whole, and exports her own data at Globex's
    // console.
    let (status, export) = console(
        &mut at_globex,
        globex,
        Method::GET,
        &format!("/users/{}/export", globex.ana),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{export}");
    assert_eq!(export["person"]["identifiers"][0]["value"], EMAIL);
    assert!(
        !export.to_string().contains(&acme.ana.to_string()),
        "{export}"
    );
}

#[tokio::test]
async fn one_tenants_domains_are_out_of_reach_of_another_and_a_held_name_is_held_once() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (status, claimed) = call(
        &world,
        acme,
        Method::POST,
        "/domains".to_owned(),
        Some(serde_json::json!({ "name": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{claimed}");
    let id = claimed["id"].as_str().expect("id").to_owned();

    // Globex neither sees, checks nor releases Acme's domain by naming it.
    for (method, path) in [
        (Method::GET, format!("/domains/{id}")),
        (Method::POST, format!("/domains/{id}:verify")),
        (Method::DELETE, format!("/domains/{id}")),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(answer["code"], "tenant.domain_not_found", "{method} {path}");
    }
    let (_, listed) = call(&world, globex, Method::GET, "/domains".to_owned(), None).await;
    assert_eq!(listed["items"], serde_json::json!([]));

    // A claim blocks nobody: Globex claims the same name, with a record of
    // its own.
    let (status, globex_claim) = call(
        &world,
        globex,
        Method::POST,
        "/domains".to_owned(),
        Some(serde_json::json!({ "name": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{globex_claim}");
    assert_ne!(globex_claim["record"]["value"], claimed["record"]["value"]);

    // Acme proves it, as a check that found its record leaves it.
    sqlx::query(
        "UPDATE tenant.domain
         SET status = 'verified', verified_at = now(), checked_at = now(),
             check_outcome = 'found', next_check_at = now() + interval '1 day'
         WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(world.database.owner())
    .await
    .expect("verified");
    let (_, held) = call(&world, acme, Method::GET, format!("/domains/{id}"), None).await;
    assert_eq!(held["status"], "verified");

    // Globex can neither prove nor claim the name while Acme holds it, and
    // is not told who holds it.
    let globex_id = globex_claim["id"].as_str().expect("id");
    let (status, answer) = call(
        &world,
        globex,
        Method::POST,
        format!("/domains/{globex_id}:verify"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "tenant.domain_taken");
    assert!(!answer.to_string().contains("acme"), "{answer}");
    let (status, _) = call(
        &world,
        globex,
        Method::DELETE,
        format!("/domains/{globex_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, answer) = call(
        &world,
        globex,
        Method::POST,
        "/domains".to_owned(),
        Some(serde_json::json!({ "name": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "tenant.domain_taken");

    // The database holds the name once, for Acme.
    let held: Vec<(String,)> = sqlx::query_as(
        "SELECT tenant_id::text FROM platform.verified_domain WHERE name = 'example.com'",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("held");
    assert_eq!(held, vec![(acme.context.tenant_id().to_string(),)]);
}

#[tokio::test]
async fn an_apple_key_and_a_microsoft_list_of_one_tenant_serve_no_other() {
    use hodor_adapters_crypto::testing::SigningKey;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let apple = |key: &SigningKey| {
        serde_json::json!({
            "alias": "apple", "kind": "apple", "display_name": "Apple",
            "client_id": "com.example.signin", "client_secret": key.p8(),
            "apple": { "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" },
        })
    };
    let acme_apple = created(
        &world,
        acme,
        "/identity-providers",
        apple(&SigningKey::p256()),
    )
    .await;
    let globex_apple = created(
        &world,
        globex,
        "/identity-providers",
        apple(&SigningKey::p256()),
    )
    .await;
    let acme_microsoft = created(
        &world,
        acme,
        "/identity-providers",
        serde_json::json!({
            "alias": "microsoft", "kind": "microsoft", "display_name": "Microsoft",
            "client_id": "6731de76-14a6-49ae-97bc-6eba6914391e",
            "client_secret": "a secret of the provider",
            "microsoft": { "allowed_tenants": ["72f988bf-86f1-41af-91ab-2d7cd011db47"] },
        }),
    )
    .await;

    // Each tenant's key was handed to the key provider under that tenant:
    // two keys, each its tenant's.
    let held: Vec<(sqlx::types::Uuid, sqlx::types::Uuid)> = sqlx::query_as(
        "SELECT tenant_id, apple_key_version FROM federation.identity_provider
         WHERE kind = 'apple' ORDER BY tenant_id",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("held keys");
    assert_eq!(held.len(), 2);
    assert_ne!(held[0].1, held[1].1);

    // Neither tenant reaches the other's providers by their identifiers:
    // not to read them, change their list, or replace their key.
    for (path, method, body) in [
        (
            format!("/identity-providers/{acme_apple}"),
            Method::GET,
            None,
        ),
        (
            format!("/identity-providers/{acme_microsoft}"),
            Method::PATCH,
            Some(serde_json::json!({ "microsoft": { "any_tenant": true } })),
        ),
        (
            format!("/identity-providers/{acme_apple}/client-secret"),
            Method::PUT,
            Some(serde_json::json!({
                "client_secret": SigningKey::p256().p8(), "key_id": "NEWKEY7890"
            })),
        ),
    ] {
        let (status, answer) = call(&world, globex, method, path.clone(), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {answer}");
    }
    let (_, read) = call(
        &world,
        acme,
        Method::GET,
        format!("/identity-providers/{acme_microsoft}"),
        None,
    )
    .await;
    assert_eq!(read["microsoft"]["any_tenant"], false);
    let (_, read) = call(
        &world,
        globex,
        Method::GET,
        format!("/identity-providers/{globex_apple}"),
        None,
    )
    .await;
    assert!(
        read["callback_address"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/tenants/globex/interaction/sign-in/providers/apple/form-post"),
        "{read}"
    );

    // An answer posted to one tenant's form post address claims nothing
    // of another's: globex has no pending authorization, whatever acme has.
    let response = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
        .post(format!(
            "{}/tenants/globex/interaction/sign-in/providers/apple/form-post",
            world.server.base
        ))
        .header(reqwest::header::ORIGIN, "https://appleid.apple.com")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body("code=a-code&state=a-state-of-acme")
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let claimed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM federation.pending_authorization WHERE receipt_hash IS NOT NULL",
    )
    .fetch_one(world.database.owner())
    .await
    .expect("count");
    assert_eq!(claimed, 0);
}

/// Where a sign-in of `tenant` for [`EMAIL`] goes: the route of the
/// address, and the answer of the identifier step.
async fn sign_in_route(
    world: &World,
    tenant: &Tenant,
) -> (serde_json::Value, StatusCode, serde_json::Value) {
    let mut browser = Browser::new(&world.server);
    let (status, _) = browser
        .send(
            Method::POST,
            &format!("/tenants/{}/interaction/sign-in", tenant.slug),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, route) = browser
        .send(
            Method::POST,
            &format!("/tenants/{}/interaction/sign-in/route", tenant.slug),
            Some(serde_json::json!({ "address": EMAIL })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{route}");
    let (status, identified) = browser
        .send(
            Method::POST,
            &format!(
                "/tenants/{}/interaction/sign-in/steps/identifier",
                tenant.slug
            ),
            Some(serde_json::json!({ "identifier": EMAIL })),
        )
        .await;
    (route, status, identified)
}

/// `tenant` holds example.com verified, as a check that found its record
/// leaves it. Answers the domain's identifier.
async fn verified_example_com(world: &World, tenant: &Tenant) -> String {
    let (status, claimed) = call(
        world,
        tenant,
        Method::POST,
        "/domains".to_owned(),
        Some(serde_json::json!({ "name": "example.com" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{claimed}");
    let id = claimed["id"].as_str().expect("id").to_owned();
    sqlx::query(
        "UPDATE tenant.domain
         SET status = 'verified', verified_at = now(), checked_at = now(),
             check_outcome = 'found', next_check_at = now() + interval '1 day'
         WHERE id = $1::uuid",
    )
    .bind(&id)
    .execute(world.database.owner())
    .await
    .expect("verified");
    id
}

#[tokio::test]
async fn one_tenants_routing_rules_are_out_of_reach_of_another_and_route_its_own_sign_ins_alone() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        let (status, provider) = call(
            &world,
            tenant,
            Method::POST,
            "/identity-providers".to_owned(),
            Some(serde_json::json!({
                "alias": "corporate", "display_name": "Corporate",
                "issuer": "https://accounts.example.com",
                "client_id": "hodor", "client_secret": "a secret of the provider"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{provider}");
    }
    let (status, rule) = call(
        &world,
        acme,
        Method::POST,
        "/routing-rules".to_owned(),
        Some(serde_json::json!({
            "name": "Example's people",
            "domains": ["example.com"],
            "providers": ["corporate"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rule}");
    let id = rule["id"].as_str().expect("id").to_owned();

    // Globex neither reads, replaces nor removes Acme's rule by naming it.
    for (method, body) in [
        (Method::GET, None),
        (
            Method::PUT,
            Some(serde_json::json!({ "name": "Mine", "own_ways": true })),
        ),
        (Method::DELETE, None),
    ] {
        let (status, answer) = call(
            &world,
            globex,
            method.clone(),
            format!("/routing-rules/{id}"),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
        assert_eq!(
            answer["code"], "federation.routing_rule_not_found",
            "{method}"
        );
    }
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/routing-rules".to_owned(),
        None,
    )
    .await;
    assert_eq!(listed["items"], serde_json::json!([]));
    let (status, unchanged) = call(
        &world,
        acme,
        Method::GET,
        format!("/routing-rules/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unchanged, rule);

    // A domain Globex holds verified is not routed in Acme.
    let globex_domain = verified_example_com(&world, globex).await;
    let (route, status, identified) = sign_in_route(&world, acme).await;
    assert_eq!(route["routed"], false, "{route}");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(identified["step"], "password");

    // Once Acme holds it, Acme's sign-ins of the domain are routed, and
    // Globex's are not: its rules are its own.
    let (status, _) = call(
        &world,
        globex,
        Method::DELETE,
        format!("/domains/{globex_domain}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    verified_example_com(&world, acme).await;
    let (route, status, refused) = sign_in_route(&world, acme).await;
    assert_eq!(route["routed"], true, "{route}");
    assert_eq!(route["own_ways"], false);
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["code"], "authentication.method_not_offered");
    let (route, status, identified) = sign_in_route(&world, globex).await;
    assert_eq!(route["routed"], false, "{route}");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(identified["step"], "password");
}

#[tokio::test]
async fn a_facebook_or_linkedin_provider_of_one_tenant_serves_no_other() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let mut of_acme = Vec::new();
    for (alias, client_id) in [
        ("facebook", "1234567890123456"),
        ("linkedin", "86abcdefghij12"),
    ] {
        let body = |secret: &str| {
            serde_json::json!({
                "alias": alias, "kind": alias, "display_name": alias,
                "client_id": client_id, "client_secret": secret,
            })
        };
        of_acme.push(
            created(
                &world,
                acme,
                "/identity-providers",
                body("a secret of acme"),
            )
            .await,
        );
        created(
            &world,
            globex,
            "/identity-providers",
            body("a secret of globex"),
        )
        .await;
    }

    // Neither tenant reaches the other's providers by their identifiers.
    for id in &of_acme {
        for (method, suffix, body) in [
            (Method::GET, "", None),
            (
                Method::PATCH,
                "",
                Some(serde_json::json!({ "display_name": "Taken" })),
            ),
            (
                Method::PUT,
                "/client-secret",
                Some(serde_json::json!({ "client_secret": "a secret of globex" })),
            ),
            (Method::POST, ":disable", None),
        ] {
            let path = format!("/identity-providers/{id}{suffix}");
            let (status, answer) = call(&world, globex, method, path.clone(), body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {answer}");
        }
        let (_, read) = call(
            &world,
            acme,
            Method::GET,
            format!("/identity-providers/{id}"),
            None,
        )
        .await;
        assert_ne!(read["display_name"], "Taken", "{read}");
        assert_eq!(read["status"], "enabled", "{read}");
        assert!(
            read["callback_address"]
                .as_str()
                .unwrap_or_default()
                .contains("/tenants/acme/account/providers/"),
            "{read}"
        );
    }

    // Each tenant lists its own two, under its own callback addresses.
    for (tenant, slug) in [(acme, "acme"), (globex, "globex")] {
        let (_, listed) = call(
            &world,
            tenant,
            Method::GET,
            "/identity-providers?filter[kind]=facebook".to_owned(),
            None,
        )
        .await;
        let items = listed["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{listed}");
        assert!(
            items[0]["callback_address"]
                .as_str()
                .unwrap_or_default()
                .contains(&format!("/tenants/{slug}/")),
            "{listed}"
        );
    }
}

/// An OpenID provider on this machine, reached through the development
/// exception: its description, its keys, and a token endpoint that answers
/// the ID token it was last told to. Both tenants name it as `corporate`.
struct CorporateProvider {
    issuer: String,
    host: String,
    authority: SvidAuthority,
    id_token: Arc<std::sync::Mutex<String>>,
}

impl CorporateProvider {
    const ALIAS: &'static str = "corporate";
    const CLIENT_ID: &'static str = "hodor";

    async fn start() -> Self {
        use axum::routing::{get, post};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let host = listener.local_addr().expect("address").to_string();
        let issuer = format!("http://{host}");
        let authority = SvidAuthority::new();
        let description = serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/keys"),
        });
        let mut keys = authority.bundle();
        keys["keys"][0]["use"] = serde_json::json!("sig");
        let id_token: Arc<std::sync::Mutex<String>> = Arc::default();
        let answered = id_token.clone();
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || {
                    let description = description.clone();
                    async move { axum::Json(description) }
                }),
            )
            .route(
                "/keys",
                get(move || {
                    let keys = keys.clone();
                    async move { axum::Json(keys) }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let id_token = answered.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "access_token": "an-access-token", "token_type": "Bearer",
                            "expires_in": 300, "id_token": id_token,
                        }))
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            issuer,
            host,
            authority,
            id_token,
        }
    }

    /// The token endpoint's next ID token: of `subject`, vouching for the
    /// shared address, for the sign-in that sent `nonce`.
    fn will_answer(&self, subject: &str, nonce: &str) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some(SvidAuthority::KID.to_owned());
        let token = jsonwebtoken::encode(
            &header,
            &serde_json::json!({
                "iss": self.issuer, "sub": subject, "aud": Self::CLIENT_ID,
                "iat": now, "exp": now + 300, "nonce": nonce,
                "email": EMAIL, "email_verified": true, "name": "Ana",
            }),
            &jsonwebtoken::EncodingKey::from_ec_der(&self.authority.pkcs8),
        )
        .expect("an ID token");
        *self.id_token.lock().unwrap_or_else(|e| e.into_inner()) = token;
    }

    /// Adds the provider to `tenant`, linking by itself under `domains`.
    /// Answers its identifier.
    async fn add_to(&self, world: &World, tenant: &Tenant, domains: &[&str]) -> String {
        created(
            world,
            tenant,
            "/identity-providers",
            serde_json::json!({
                "alias": Self::ALIAS, "display_name": "Corporate",
                "issuer": self.issuer, "client_id": Self::CLIENT_ID,
                "client_secret": "a secret of the provider",
                "automatic_linking_domains": domains,
            }),
        )
        .await
    }

    /// A whole sign-in of `tenant` through the provider, as the person it
    /// knows as `subject`. Answers the browser, still in its sign-in, and
    /// what the provider's callback answered.
    async fn sign_in(
        &self,
        world: &World,
        tenant: &Tenant,
        subject: &str,
    ) -> (Browser, serde_json::Value) {
        let mut browser = Browser::new(&world.server);
        let base = format!("/tenants/{}/interaction/sign-in", tenant.slug);
        let (status, _) = browser.send(Method::POST, &base, None).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, chosen) = browser
            .send(
                Method::POST,
                &format!("{base}/providers/{}", Self::ALIAS),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{chosen}");
        let redirect = chosen["redirect"].as_str().expect("an address");
        let query = redirect.split_once('?').expect("a query").1;
        let sent: std::collections::HashMap<String, String> =
            form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect();
        self.will_answer(subject, &sent["nonce"]);
        let (status, answer) = browser
            .send(
                Method::POST,
                &format!("{base}/providers/{}/callback", Self::ALIAS),
                Some(serde_json::json!({ "code": "a-code", "state": sent["state"] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        (browser, answer)
    }
}

/// Who the browser is signed in to `tenant` as, if anyone.
async fn signed_in_as(browser: &mut Browser, tenant: &Tenant) -> Option<String> {
    if !browser.cookies.contains_key(SESSION_COOKIE) {
        return None;
    }
    let (status, body) = browser
        .send(
            Method::GET,
            &format!("/tenants/{}/interaction/session", tenant.slug),
            None,
        )
        .await;
    (status == StatusCode::OK).then(|| body["user_id"].as_str().unwrap_or_default().to_owned())
}

/// The links of `tenant`'s providers: each its subject and its user.
async fn links_of(world: &World, tenant: &Tenant) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT subject, user_id::text FROM federation.external_identity
         WHERE tenant_id = $1 ORDER BY subject",
    )
    .bind(tenant.context.tenant_id().as_uuid())
    .fetch_all(world.database.owner())
    .await
    .expect("links")
}

/// The pending links of every tenant: each its tenant, its sign-in and
/// the account it waits for.
async fn pending_links(world: &World) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT tenant_id::text, transaction_id::text, user_id::text
         FROM federation.pending_link ORDER BY tenant_id, transaction_id",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("pending links")
}

#[tokio::test]
async fn a_pending_link_of_one_tenant_is_never_seen_used_or_completed_in_another() {
    use hodor_adapters_postgres::PgPendingLinkStore;
    use hodor_authentication::api::TransactionId;
    use hodor_federation::api::{
        PENDING_LINK_LIFETIME, PendingLink, PendingLinkStore as _, Subject,
    };
    const SUBJECT: &str = "the-same-person-at-the-provider";
    let provider = CorporateProvider::start().await;
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", provider.host.as_str()),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_provider = provider.add_to(&world, acme, &[]).await;
    provider.add_to(&world, globex, &[]).await;

    // At Acme, the provider vouches for the address of Acme's Ana: refused,
    // and a link waits for her to prove her account.
    let (mut browser, answer) = provider.sign_in(&world, acme, SUBJECT).await;
    assert_eq!(answer["status"], "rejected", "{answer}");
    assert_eq!(
        answer["link"],
        serde_json::json!({ "provider": "corporate", "display_name": "Corporate" })
    );
    let waiting = pending_links(&world).await;
    assert_eq!(waiting.len(), 1);
    let (tenant, transaction, user) = waiting[0].clone();
    assert_eq!(tenant, acme.context.tenant_id().to_string());
    assert_eq!(user, acme.ana.to_string());
    let transaction: TransactionId = transaction.parse().expect("a sign-in");

    // Seen: Globex's sign-ins name no link waiting, and its unit of work
    // reads none of Acme's rows.
    let mut theirs = Browser::new(&world.server);
    let (status, _) = theirs
        .send(Method::POST, "/tenants/globex/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, described) = theirs
        .send(Method::GET, "/tenants/globex/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(described["link"].is_null(), "{described}");
    let (status, answer) = browser
        .send(Method::GET, "/tenants/globex/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    let store = PgPendingLinkStore;
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(world.database.app(), &globex.context)
        .await
        .expect("begin");
    assert!(
        store
            .find(uow.as_mut(), transaction)
            .await
            .expect("find")
            .is_none()
    );
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM federation.pending_link")
        .fetch_one(hodor_adapters_postgres::connection(uow.as_mut()).expect("connection"))
        .await
        .expect("count");
    assert_eq!(seen, 0, "Globex reads Acme's pending link");

    // Used: Globex can neither take Acme's pending link nor keep one that
    // names Acme's provider.
    assert!(
        store
            .take(uow.as_mut(), transaction)
            .await
            .expect("take")
            .is_none()
    );
    let refused = store
        .put(
            uow.as_mut(),
            &PendingLink {
                transaction_id: TransactionId::generate(),
                provider_id: acme_provider.parse().expect("a provider"),
                subject: Subject::parse("someone").expect("a subject"),
                user_id: globex.ana,
                expires_at: SystemClock.now() + PENDING_LINK_LIFETIME,
            },
        )
        .await
        .expect_err("Acme's provider, from Globex");
    assert_eq!(refused.code(), "federation.provider_not_found");
    drop(uow);
    assert_eq!(pending_links(&world).await.len(), 1, "still Acme's");

    // Completed: the browser that waits proves Globex's Ana on Globex's
    // paths, with the password that is right in Globex too. Nothing is
    // linked anywhere, and the link still waits in Acme.
    let (status, answer) = browser
        .send(
            Method::POST,
            "/tenants/globex/interaction/sign-in/steps/password",
            Some(serde_json::json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
    let mut globex_ana = Browser::new(&world.server);
    let (_, done) = globex_ana.sign_in(globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert!(links_of(&world, globex).await.is_empty());
    assert!(links_of(&world, acme).await.is_empty());
    assert_eq!(pending_links(&world).await, waiting);

    // In Acme, where it belongs, the same sign-in proves Acme's Ana and
    // makes the link: Acme's, to Acme's Ana.
    let (_, identified) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(serde_json::json!({ "identifier": EMAIL })),
        )
        .await;
    assert_eq!(identified["step"], "password", "{identified}");
    let (_, done) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(serde_json::json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(
        links_of(&world, acme).await,
        [(SUBJECT.to_owned(), acme.ana.to_string())]
    );
    assert!(pending_links(&world).await.is_empty());
    let (mut again, answer) = provider.sign_in(&world, acme, SUBJECT).await;
    assert_eq!(answer["status"], "completed", "{answer}");
    assert_eq!(
        signed_in_as(&mut again, acme).await,
        Some(acme.ana.to_string())
    );

    // Acme's link means nothing in Globex: the same person at the same
    // provider is refused there, and waits to prove Globex's account.
    let (mut theirs, answer) = provider.sign_in(&world, globex, SUBJECT).await;
    assert_eq!(answer["status"], "rejected", "{answer}");
    assert_eq!(answer["link"]["provider"], "corporate");
    assert_eq!(signed_in_as(&mut theirs, globex).await, None);
    assert!(links_of(&world, globex).await.is_empty());
    let waiting = pending_links(&world).await;
    assert_eq!(
        waiting
            .iter()
            .map(|(tenant, _, user)| (tenant.clone(), user.clone()))
            .collect::<Vec<_>>(),
        [(
            globex.context.tenant_id().to_string(),
            globex.ana.to_string()
        )]
    );
}

#[tokio::test]
async fn a_providers_group_mappings_and_what_they_gave_stay_in_their_tenant() {
    use hodor_adapters_postgres::PgMappedMembershipStore;
    use hodor_federation::api::{MappedMembership, MappedMembershipStore as _};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let finance = serde_json::json!({ "name": "Finance" });
    let acme_group = created(&world, acme, "/groups", finance.clone()).await;
    let globex_group = created(&world, globex, "/groups", finance).await;
    let provider = |group: &str| {
        serde_json::json!({
            "alias": "corporate", "display_name": "Corporate",
            "issuer": "https://login.corporate.example", "client_id": "hodor",
            "client_secret": "a secret of the provider",
            "group_mappings": [{ "claim": "groups", "value": "finance", "group_id": group }],
        })
    };

    // Globex cannot map to Acme's group: it has no such group.
    let (status, refused) = call(
        &world,
        globex,
        Method::POST,
        "/identity-providers".to_owned(),
        Some(provider(&acme_group)),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["code"], "federation.group_mappings_invalid");
    let acme_provider = created(&world, acme, "/identity-providers", provider(&acme_group)).await;
    created(
        &world,
        globex,
        "/identity-providers",
        provider(&globex_group),
    )
    .await;
    // Nor change Acme's provider to give its own.
    let (status, _) = call(
        &world,
        globex,
        Method::PATCH,
        format!("/identity-providers/{acme_provider}"),
        Some(serde_json::json!({ "group_mappings": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // What Acme's provider gave Acme's Ana is recorded in Acme alone.
    let store = PgMappedMembershipStore;
    let given = MappedMembership {
        provider_id: acme_provider.parse().expect("a provider"),
        user_id: acme.ana,
        group_id: acme_group.parse().expect("a group"),
        given_at: SystemClock.now(),
    };
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(world.database.app(), &acme.context)
        .await
        .expect("begin");
    store.insert(uow.as_mut(), &given).await.expect("given");
    uow.commit().await.expect("commit");

    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(world.database.app(), &globex.context)
        .await
        .expect("begin");
    assert!(
        store
            .of_person(uow.as_mut(), acme.ana)
            .await
            .expect("read")
            .is_empty()
    );
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM federation.mapped_membership")
        .fetch_one(hodor_adapters_postgres::connection(uow.as_mut()).expect("connection"))
        .await
        .expect("count");
    assert_eq!(seen, 0, "Globex reads Acme's records");
    assert!(
        !store
            .remove(
                uow.as_mut(),
                given.provider_id,
                given.user_id,
                given.group_id
            )
            .await
            .expect("remove")
    );
    let refused = store
        .insert(
            uow.as_mut(),
            &MappedMembership {
                user_id: globex.ana,
                ..given
            },
        )
        .await
        .expect_err("Acme's provider, from Globex");
    assert_eq!(refused.code(), "federation.provider_not_found");
    drop(uow);
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM federation.mapped_membership WHERE tenant_id = $1",
    )
    .bind(acme.context.tenant_id().as_uuid())
    .fetch_one(world.database.owner())
    .await
    .expect("count");
    assert_eq!(kept, 1, "still Acme's");
}

#[tokio::test]
async fn automatic_linking_needs_the_tenants_own_provider_and_its_own_verified_domain() {
    const SUBJECT: &str = "the-same-person-at-the-provider";
    let provider = CorporateProvider::start().await;
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", provider.host.as_str()),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    let acme_provider = provider.add_to(&world, acme, &["example.com"]).await;
    let globex_provider = provider.add_to(&world, globex, &[]).await;
    // Both Anas proved their address, as automatic linking needs: what
    // differs is the tenant's provider and the tenant's domain.
    sqlx::query(
        "UPDATE identity.user_identifier SET verified_at = now()
         WHERE kind = 'email' AND value_normalized = $1",
    )
    .bind(EMAIL)
    .execute(world.database.owner())
    .await
    .expect("verified addresses");

    // Globex neither reads nor changes the domains of Acme's provider by
    // naming it.
    for (method, body) in [
        (Method::GET, None),
        (
            Method::PATCH,
            Some(serde_json::json!({ "automatic_linking_domains": [] })),
        ),
    ] {
        let (status, answer) = call(
            &world,
            globex,
            method.clone(),
            format!("/identity-providers/{acme_provider}"),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
    }
    let (_, read) = call(
        &world,
        acme,
        Method::GET,
        format!("/identity-providers/{acme_provider}"),
        None,
    )
    .await;
    assert_eq!(
        read["automatic_linking_domains"],
        serde_json::json!(["example.com"])
    );
    let (_, read) = call(
        &world,
        globex,
        Method::GET,
        format!("/identity-providers/{globex_provider}"),
        None,
    )
    .await;
    assert_eq!(read["automatic_linking_domains"], serde_json::json!([]));

    // A domain Globex holds verified links nobody in Acme: Acme's provider
    // names it, but Acme does not hold it.
    let globex_domain = verified_example_com(&world, globex).await;
    let (mut browser, answer) = provider.sign_in(&world, acme, SUBJECT).await;
    assert_eq!(answer["status"], "rejected", "{answer}");
    assert_eq!(answer["link"]["provider"], "corporate");
    assert_eq!(signed_in_as(&mut browser, acme).await, None);
    assert!(links_of(&world, acme).await.is_empty());

    // Nor does Globex's provider naming the domain Globex holds link
    // anyone of Acme, or anyone of Globex's through Acme's settings.
    let (status, answer) = call(
        &world,
        globex,
        Method::PATCH,
        format!("/identity-providers/{globex_provider}"),
        Some(serde_json::json!({ "automatic_linking_domains": ["example.com"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = call(
        &world,
        globex,
        Method::DELETE,
        format!("/domains/{globex_domain}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    verified_example_com(&world, acme).await;
    let (mut theirs, answer) = provider.sign_in(&world, globex, SUBJECT).await;
    assert_eq!(answer["status"], "rejected", "{answer}");
    assert_eq!(signed_in_as(&mut theirs, globex).await, None);
    assert!(links_of(&world, globex).await.is_empty());

    // Once Acme holds the domain, Acme's provider links Acme's Ana by
    // itself, and only in Acme.
    let (mut ours, answer) = provider.sign_in(&world, acme, SUBJECT).await;
    assert_eq!(answer["status"], "completed", "{answer}");
    assert_eq!(
        signed_in_as(&mut ours, acme).await,
        Some(acme.ana.to_string())
    );
    assert_eq!(
        links_of(&world, acme).await,
        [(SUBJECT.to_owned(), acme.ana.to_string())]
    );
    assert!(links_of(&world, globex).await.is_empty());
}

/// A public client of the tenant with the device authorization grant, as
/// a television's: its identifier.
async fn device_client(world: &World, tenant: &Tenant) -> String {
    use hodor_adapters_postgres::{PgApplicationStore, PgClientStore, PgResourceServerStore};
    use hodor_oauth::api::{
        ApplicationPorts, ApplicationService, ApplicationSettings, ClientSettings, ClientType,
        CreateClient, GrantType,
    };
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(world.database.app().clone()),
        applications: Arc::new(PgApplicationStore),
        clients: Arc::new(PgClientStore),
        resource_servers: Arc::new(PgResourceServerStore),
        digest: Arc::new(Sha256Digest),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let application = applications
        .create_application(
            &tenant.context,
            ApplicationSettings {
                name: "Films".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut settings = ClientSettings::new(
        "Living-room television",
        ClientType::Public,
        vec![GrantType::DeviceCode],
        Vec::new(),
    );
    settings.allowed_scopes = vec!["openid".to_owned()];
    let (client, _) = applications
        .create_client(
            &tenant.context,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Public,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    client.id().to_string()
}

/// Posts a form to an endpoint of the tenant as a public client, which
/// names itself with its identifier.
async fn device_post(
    world: &World,
    tenant: &Tenant,
    endpoint: &str,
    client_id: &str,
    pairs: &[(&str, &str)],
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/{endpoint}",
            world.server.base, tenant.slug
        ))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", client_id)
                .extend_pairs(pairs.iter().copied())
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn a_device_s_codes_mean_nothing_in_another_tenant() {
    const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    for tenant in [acme, globex] {
        let (status, answer) = world
            .admin(
                tenant,
                &tenant.administrator_token,
                Method::POST,
                "/keys/sig:rotate",
                None,
            )
            .await;
        assert!(status.is_success(), "{answer}");
    }
    let acme_client = device_client(&world, acme).await;
    let globex_client = device_client(&world, globex).await;
    let (status, asked) = device_post(
        &world,
        acme,
        "device-authorization",
        &acme_client,
        &[("scope", "openid")],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let user_code = asked["user_code"].as_str().expect("a user code").to_owned();
    let device_code = asked["device_code"].as_str().expect("a device code");
    let poll = [("grant_type", DEVICE_CODE), ("device_code", device_code)];

    // Acme's client is no client at Globex.
    let (status, refused) =
        device_post(&world, globex, "device-authorization", &acme_client, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_client");
    let (status, refused) = device_post(&world, globex, "token", &acme_client, &poll).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_client");
    // Globex's own client, with Acme's device code, is told of no request.
    let (status, refused) = device_post(&world, globex, "token", &globex_client, &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_grant");

    // Ana, signed in at Globex, finds no device behind Acme's code, and
    // cannot answer it either way.
    let (mut browser, _, _) = signed_in(&world, globex).await;
    let at_globex = |path: &str| format!("/tenants/globex/interaction/device{path}");
    let (status, refused) = browser
        .send(
            Method::POST,
            &at_globex(""),
            Some(serde_json::json!({ "user_code": user_code })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    assert_eq!(refused["code"], "oauth.user_code_unknown");
    for decision in ["allow", "deny"] {
        let (status, refused) = browser
            .send(
                Method::POST,
                &at_globex("/answer"),
                Some(serde_json::json!({ "user_code": user_code, "decision": decision })),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{decision}: {refused}");
        assert_eq!(refused["code"], "oauth.user_code_unknown");
    }
    // Globex's session is no session at Acme.
    let cookie = browser.cookies[SESSION_COOKIE].clone();
    let (status, _) = world
        .with_session_cookie(acme, Method::POST, "/device", &cookie, None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // At Acme the request still waits, and Acme's Ana allows it.
    let (status, pending) = device_post(&world, acme, "token", &acme_client, &poll).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(pending["error"], "authorization_pending", "untouched");
    let (mut browser, _, _) = signed_in(&world, acme).await;
    let (status, answered) = browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/device/answer",
            Some(serde_json::json!({ "user_code": user_code, "decision": "allow" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["status"], "approved");
    // The row is Acme's alone.
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT t.slug FROM oauth.device_authorization d JOIN tenant.tenant t ON t.id = d.tenant_id",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("rows");
    assert_eq!(rows, [("acme".to_owned(),)]);
}

/// Puts a PNG file as a tenant's or an organization's logo through the
/// administration interface.
async fn put_logo(
    world: &World,
    tenant: &Tenant,
    token: &str,
    path: &str,
    file: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .put(format!(
            "{}/tenants/{}/api/v1/administration{path}",
            world.server.base, tenant.slug
        ))
        .bearer_auth(token)
        .header("content-type", "image/png")
        .body(file)
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn one_tenants_brand_logos_and_theme_are_never_served_or_changed_through_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    let (status, set) = put_logo(
        &world,
        acme,
        &acme.administrator_token,
        "/branding/logo",
        hodor_tenant::testing::png_file(6, 3, 1),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let sha256 = set["sha256"].as_str().expect("a name").to_owned();
    let (status, _) = world
        .replace(
            acme,
            &acme.administrator_token,
            "/branding",
            serde_json::json!({
                "name": "Acme",
                "default_language": "en",
                "sign_in_message": { "en": "Acme only." },
                "theme": {
                    "light": { "accent": "#0b5cad", "text_on_accent": "#ffffff", "accent_text": "#0b5cad" },
                    "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
                }
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let get = |path: String| fetch_anonymously(&world.server.base, path);
    let (status, acme_described) = get("/tenants/acme/interaction/tenant".to_owned()).await;
    assert_eq!(status, StatusCode::OK);
    let theme = acme_described["theme"]
        .as_str()
        .expect("a theme")
        .to_owned();
    assert_eq!(
        get(format!("/tenants/acme/branding/logos/{sha256}.png"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(get(theme.clone()).await.0, StatusCode::OK);

    // Globex's addresses do not serve Acme's logo or sheet, and its
    // description is its own.
    assert_eq!(
        get(format!("/tenants/globex/branding/logos/{sha256}.png"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(theme.replace("/tenants/acme/", "/tenants/globex/"))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (_, globex_described) = get("/tenants/globex/interaction/tenant".to_owned()).await;
    assert_eq!(globex_described["name"], "globex");
    assert_eq!(globex_described["logo"], serde_json::Value::Null);
    assert_eq!(globex_described["sign_in_message"], serde_json::json!({}));

    // Acme's administrator cannot reach Globex's brand, and Globex's
    // administrator cannot give Acme's organization a logo.
    let (status, _) = world
        .admin(
            globex,
            &acme.administrator_token,
            Method::GET,
            "/branding",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, organization) = world
        .admin(
            acme,
            &acme.administrator_token,
            Method::POST,
            "/organizations",
            Some(serde_json::json!({ "name": "Initech" })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{organization}");
    let organization = organization["id"].as_str().expect("an id").to_owned();
    let (status, refused) = put_logo(
        &world,
        globex,
        &globex.administrator_token,
        &format!("/organizations/{organization}/logo"),
        hodor_tenant::testing::png_file(6, 3, 2),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(refused["code"], "identity.organization_not_found");
    let (_, brand) = world
        .admin(
            globex,
            &globex.administrator_token,
            Method::GET,
            "/branding",
            None,
        )
        .await;
    assert_eq!(brand["logo"], serde_json::Value::Null);
    assert_eq!(brand["theme"], serde_json::Value::Null);
}

/// What anyone gets at a path of the server, without a token.
async fn fetch_anonymously(base: &str, path: String) -> (StatusCode, serde_json::Value) {
    let response = reqwest::get(format!("{base}{path}"))
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response
            .json::<serde_json::Value>()
            .await
            .unwrap_or_default(),
    )
}

/// Makes `name`, once verified, the host of `tenant`, as its administrator
/// would, with the domain's record published to a resolver of the test's
/// own.
async fn make_host(database: &TestDatabase, tenant: &Tenant, name: &str) {
    use hodor_adapters_postgres::{PgDomainHolders, PgDomainStore, PgHostDirectory, PgHostStore};
    use hodor_tenant::api::{
        DomainName, DomainPorts, DomainService, HostOffer, HostPorts, HostService,
    };
    let resolver = hodor_tenant::testing::FakeResolver::default();
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    });
    let hosts = HostService::new(HostPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgHostStore),
        domains: Arc::new(PgDomainStore),
        hosts: Arc::new(PgHostDirectory::new(database.app().clone())),
        directory: Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock: Arc::new(SystemClock),
        offer: HostOffer::new(
            Some(DomainName::parse(HOST_TARGET).expect("a name")),
            443,
            Vec::new(),
        ),
    });
    let domain = domains
        .claim(&tenant.context, name, Caller::system())
        .await
        .expect("claimed");
    resolver.publish(&domain);
    let domain = domains
        .verify(&tenant.context, domain.id(), Caller::system())
        .await
        .expect("verified");
    hosts
        .set(&tenant.context, domain.id(), Caller::system())
        .await
        .expect("made the host");
}

/// The name tenants point their hosts at, in the tests of hosts.
const HOST_TARGET: &str = "tenants.hodor.example";

#[tokio::test]
async fn a_session_of_one_tenant_is_no_session_at_another_tenants_host() {
    let world = world_with(&[("HODOR_TENANT_HOST_TARGET", HOST_TARGET)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    make_host(&world.database, globex, "login.globex.example").await;
    make_host(&world.database, acme, "login.acme.example").await;
    let (browser, _, csrf) = signed_in(&world, acme).await;
    let cookie = browser.cookies[SESSION_COOKIE].clone();

    // Acme's session, under either name, at Globex's host and at Acme's
    // own: a session is good only at the address it was started at.
    for host in ["login.globex.example", "login.acme.example"] {
        for name in ["__Host-hodor_session", SESSION_COOKIE] {
            let response = Client::new()
                .get(format!("{}/interaction/session", world.server.base))
                .header(reqwest::header::HOST, host)
                .header(COOKIE, format!("{name}={cookie}"))
                .header("x-csrf-token", &csrf)
                .send()
                .await
                .expect("response");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{name} at {host}"
            );
            let body: serde_json::Value = response.json().await.expect("a problem");
            assert_eq!(
                body["code"], "session.not_authenticated",
                "{name} at {host}"
            );
        }
    }
    // A path that names Acme at Globex's host is not found there.
    let response = Client::new()
        .get(format!(
            "{}/tenants/acme/interaction/session",
            world.server.base
        ))
        .header(reqwest::header::HOST, "login.globex.example")
        .header(COOKIE, format!("{SESSION_COOKIE}={cookie}"))
        .send()
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    // At the installation's address it is still Acme's session.
    let (status, body) = world
        .with_session_cookie(acme, Method::GET, "/session", &cookie, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user_id"], acme.ana.to_string());
}

/// A confidential client of the tenant with the JWT bearer grant, made
/// through the administration interface: its identifier and secret.
async fn assertion_client(world: &World, tenant: &Tenant) -> (String, String) {
    let token = &tenant.administrator_token;
    let (status, application) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/applications",
            Some(serde_json::json!({ "name": "Partner", "first_party": false })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{application}");
    let (status, client) = world
        .admin(
            tenant,
            token,
            Method::POST,
            &format!(
                "/applications/{}/clients",
                application["id"].as_str().expect("id")
            ),
            Some(serde_json::json!({
                "name": "Partner token service",
                "type": "confidential",
                "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
                "allowed_scopes": ["invoices:read"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{client}");
    let (status, server) = world
        .admin(
            tenant,
            token,
            Method::POST,
            "/resource-servers",
            Some(serde_json::json!({
                "application_id": application["id"], "audience": "https://api.invoices.example",
                "name": "Invoices",
                "scopes": [{ "name": "invoices:read", "description": "Read invoices" }]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{server}");
    (
        client["id"].as_str().expect("id").to_owned(),
        client["client_secret"].as_str().expect("secret").to_owned(),
    )
}

/// Trades `assertion` at the tenant's token endpoint as `client`.
async fn trade_assertion(
    world: &World,
    tenant: &Tenant,
    client: (&str, &str),
    assertion: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!(
            "{}/tenants/{}/oauth2/token",
            world.server.base, tenant.slug
        ))
        .basic_auth(client.0, Some(client.1))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                .append_pair("assertion", assertion)
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn one_tenants_issuers_of_assertions_and_their_assertions_mean_nothing_in_another() {
    const PARTNER: &str = "https://tokens.partner.example";
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let key = support::DpopKey::generate();
    let mut jwk = key.jwk().clone();
    jwk["kid"] = serde_json::json!("partner-1");
    let mut clients = Vec::new();
    let mut issuers = Vec::new();
    // Both tenants trust the same partner, each for its own client.
    for tenant in [acme, globex] {
        let token = &tenant.administrator_token;
        let (status, answer) = world
            .admin(tenant, token, Method::POST, "/keys/sig:rotate", None)
            .await;
        assert!(status.is_success(), "{answer}");
        let client = assertion_client(&world, tenant).await;
        let (status, issuer) = world
            .admin(
                tenant,
                token,
                Method::POST,
                "/assertion-issuers",
                Some(serde_json::json!({
                    "issuer": PARTNER,
                    "name": "Partner token service",
                    "keys": [jwk.clone()],
                    "client_ids": [client.0],
                    "scopes": ["invoices:read"],
                    "subject_rule": { "kind": "user_id" },
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{issuer}");
        clients.push(client);
        issuers.push(issuer["id"].as_str().expect("id").to_owned());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let assertion = |tenant: &Tenant, sub: UserId, jti: &str| {
        key.signed(
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({
                "iss": PARTNER,
                "sub": sub.to_string(),
                "aud": format!("http://localhost:8080/tenants/{}", tenant.slug),
                "iat": now,
                "exp": now + 120,
                "jti": jti,
            }),
        )
    };
    let acme_client = (clients[0].0.as_str(), clients[0].1.as_str());
    let globex_client = (clients[1].0.as_str(), clients[1].1.as_str());

    // Globex's administrator neither reads nor removes Acme's issuer.
    let one = format!("/assertion-issuers/{}", issuers[0]);
    for method in [Method::GET, Method::DELETE] {
        let (status, refused) = world
            .admin(
                globex,
                &globex.administrator_token,
                method.clone(),
                &one,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {refused}");
        assert_eq!(refused["code"], "oauth.assertion_issuer_not_found");
    }
    // Acme's client is no client at Globex.
    let (status, refused) = trade_assertion(
        &world,
        globex,
        acme_client,
        &assertion(globex, globex.ana, "a"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["error"], "invalid_client");
    // An assertion for Acme, or about Acme's person, is nothing at Globex.
    for (case, presented) in [
        ("for Acme", assertion(acme, globex.ana, "b")),
        ("about Acme's person", assertion(globex, acme.ana, "c")),
    ] {
        let (status, refused) = trade_assertion(&world, globex, globex_client, &presented).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: {refused}");
        assert_eq!(refused["error"], "invalid_grant", "{case}");
    }
    // Each tenant remembers its own assertions: the same `jti` is used
    // once in each.
    for (tenant, client) in [(acme, acme_client), (globex, globex_client)] {
        let (status, issued) = trade_assertion(
            &world,
            tenant,
            client,
            &assertion(tenant, tenant.ana, "same"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}: {issued}", tenant.slug);
    }
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT t.slug, count(*) FROM oauth.assertion_issuer i
         JOIN tenant.tenant t ON t.id = i.tenant_id GROUP BY t.slug ORDER BY t.slug",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("rows");
    assert_eq!(rows, [("acme".to_owned(), 1), ("globex".to_owned(), 1)]);
}

/// The issuer discovery names at the tenant host `host`.
async fn issuer_at(world: &World, host: &str) -> String {
    let response = Client::new()
        .get(format!(
            "{}/.well-known/openid-configuration",
            world.server.base
        ))
        .header(reqwest::header::HOST, host)
        .send()
        .await
        .expect("response");
    let found: serde_json::Value = response.json().await.expect("discovery");
    found["issuer"].as_str().expect("an issuer").to_owned()
}

/// Posts `assertion` to the token endpoint at the tenant host `host`.
async fn trade_assertion_at_host(
    world: &World,
    host: &str,
    client: (&str, &str),
    assertion: &str,
) -> (StatusCode, serde_json::Value) {
    let response = Client::new()
        .post(format!("{}/oauth2/token", world.server.base))
        .header(reqwest::header::HOST, host)
        .basic_auth(client.0, Some(client.1))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                .append_pair("assertion", assertion)
                .finish(),
        )
        .send()
        .await
        .expect("response");
    let status = response.status();
    (
        status,
        response.json().await.unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn an_assertion_is_for_the_issuer_of_the_address_the_request_reached() {
    const PARTNER: &str = "https://tokens.partner.example";
    let world = world_with(&[
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_TENANT_HOST_TARGET", HOST_TARGET),
    ])
    .await;
    let (acme, globex) = (&world.acme, &world.globex);
    make_host(&world.database, acme, "login.acme.example").await;
    make_host(&world.database, globex, "login.globex.example").await;
    let acme_host = issuer_at(&world, "login.acme.example").await;
    let globex_host = issuer_at(&world, "login.globex.example").await;
    let acme_installation = format!("http://localhost:8080/tenants/{}", acme.slug);
    assert_ne!(acme_host, acme_installation);

    let token = &acme.administrator_token;
    let (status, answer) = world
        .admin(acme, token, Method::POST, "/keys/sig:rotate", None)
        .await;
    assert!(status.is_success(), "{answer}");
    let client = assertion_client(&world, acme).await;
    let key = support::DpopKey::generate();
    let mut jwk = key.jwk().clone();
    jwk["kid"] = serde_json::json!("partner-1");
    let named = |issuer: &str| {
        serde_json::json!({
            "issuer": issuer,
            "name": "Partner token service",
            "keys": [jwk.clone()],
            "client_ids": [client.0],
            "scopes": ["invoices:read"],
            "subject_rule": { "kind": "user_id" },
        })
    };
    // Neither of the tenant's own issuers is ever an issuer of assertions.
    for own in [acme_host.as_str(), acme_installation.as_str()] {
        let (status, refused) = world
            .admin(
                acme,
                token,
                Method::POST,
                "/assertion-issuers",
                Some(named(own)),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{own}: {refused}");
        assert_eq!(refused["code"], "oauth.assertion_issuer_invalid", "{own}");
    }
    let (status, issuer) = world
        .admin(
            acme,
            token,
            Method::POST,
            "/assertion-issuers",
            Some(named(PARTNER)),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{issuer}");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let assertion = |audience: &str, jti: &str| {
        key.signed(
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({
                "iss": PARTNER,
                "sub": acme.ana.to_string(),
                "aud": audience,
                "iat": now,
                "exp": now + 120,
                "jti": jti,
            }),
        )
    };
    let client = (client.0.as_str(), client.1.as_str());
    // At the host, the host's issuer and its token endpoint.
    for (audience, jti) in [
        (acme_host.clone(), "host"),
        (format!("{acme_host}/oauth2/token"), "host endpoint"),
    ] {
        let (status, issued) = trade_assertion_at_host(
            &world,
            "login.acme.example",
            client,
            &assertion(&audience, jti),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{audience}: {issued}");
    }
    // At the host, the installation's issuer or another tenant's host is
    // not this address; at the installation's address, the host is not.
    for (audience, jti) in [
        (acme_installation.as_str(), "installation"),
        (globex_host.as_str(), "globex"),
    ] {
        let (status, refused) = trade_assertion_at_host(
            &world,
            "login.acme.example",
            client,
            &assertion(audience, jti),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{audience}: {refused}");
        assert_eq!(refused["error"], "invalid_grant", "{audience}");
    }
    let (status, refused) = trade_assertion(
        &world,
        acme,
        client,
        &assertion(&acme_host, "at the installation"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_grant");
    let (status, issued) = trade_assertion(
        &world,
        acme,
        client,
        &assertion(&acme_installation, "installation 2"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
}

/// A type of authorization details, `type_name`, of a payments interface.
fn details_type(type_name: &str) -> serde_json::Value {
    serde_json::json!({
        "type": type_name,
        "display": { "en": { "name": "Payment", "summary": "Pay {/amount}" } },
        "schema": {
            "type": "object",
            "required": ["amount"],
            "properties": { "amount": { "type": "string", "maxLength": 15 } }
        }
    })
}

#[tokio::test]
async fn one_tenants_types_of_authorization_details_are_out_of_reach_of_another() {
    let world = world().await;
    let (acme, globex) = (&world.acme, &world.globex);
    // Both tenants have the same resource server, the same type on it, and
    // a client that may ask for it.
    let mut servers = Vec::new();
    let mut types = Vec::new();
    let mut clients = Vec::new();
    for tenant in [acme, globex] {
        let application = created(
            &world,
            tenant,
            "/applications",
            serde_json::json!({ "name": "Payments", "first_party": false }),
        )
        .await;
        let server = created(
            &world,
            tenant,
            "/resource-servers",
            serde_json::json!({
                "application_id": application,
                "audience": "https://payments.example.com",
                "name": "Payments interface",
            }),
        )
        .await;
        let kind = created(
            &world,
            tenant,
            &format!("/resource-servers/{server}/authorization-details-types"),
            details_type("payment_initiation"),
        )
        .await;
        let client = created(
            &world,
            tenant,
            &format!("/applications/{application}/clients"),
            serde_json::json!({
                "name": "Shop",
                "type": "confidential",
                "grant_types": ["authorization_code"],
                "redirect_uris": ["https://shop.example.com/callback"],
                "authorization_details_types": ["payment_initiation"],
            }),
        )
        .await;
        servers.push(server);
        types.push(kind);
        clients.push(client);
    }
    // A type only Acme has.
    let only_acme = created(
        &world,
        acme,
        &format!(
            "/resource-servers/{}/authorization-details-types",
            servers[0]
        ),
        details_type("account_information"),
    )
    .await;

    let sample =
        serde_json::json!({ "detail": { "type": "payment_initiation", "amount": "1.00" } });
    let settings = serde_json::json!({
        "display": details_type("x")["display"],
        "schema": details_type("x")["schema"],
    });
    // Globex's administrator, naming Acme's resource server, finds none.
    let acme_types = format!(
        "/resource-servers/{}/authorization-details-types",
        servers[0]
    );
    let acme_one = format!("{acme_types}/{}", types[0]);
    for (method, path, body) in [
        (Method::GET, acme_types.clone(), None),
        (
            Method::POST,
            acme_types.clone(),
            Some(details_type("file_access")),
        ),
        (Method::GET, acme_one.clone(), None),
        (Method::PUT, acme_one.clone(), Some(settings.clone())),
        (Method::DELETE, acme_one.clone(), None),
        (
            Method::POST,
            format!("{acme_one}:check"),
            Some(sample.clone()),
        ),
    ] {
        let (status, answer) = call(&world, globex, method.clone(), path.clone(), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
        assert_eq!(
            answer["code"], "oauth.resource_server_not_found",
            "{method} {path}"
        );
    }
    // Acme's types, named under Globex's own resource server, are none of
    // it.
    for kind in [&types[0], &only_acme] {
        let one = format!(
            "/resource-servers/{}/authorization-details-types/{kind}",
            servers[1]
        );
        for (method, path, body) in [
            (Method::GET, one.clone(), None),
            (Method::PUT, one.clone(), Some(settings.clone())),
            (Method::DELETE, one.clone(), None),
            (Method::POST, format!("{one}:check"), Some(sample.clone())),
        ] {
            let (status, answer) = call(&world, globex, method.clone(), path.clone(), body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
            assert_eq!(
                answer["code"], "oauth.authorization_details_type_not_found",
                "{method} {path}"
            );
        }
    }
    // A client of Globex cannot be given a type only Acme has.
    let (status, answer) = call(
        &world,
        globex,
        Method::PATCH,
        format!("/clients/{}", clients[1]),
        Some(serde_json::json!({
            "authorization_details_types": ["payment_initiation", "account_information"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(
        answer["code"],
        "oauth.client_authorization_details_types_invalid"
    );

    // Acme removes its type: Acme's client loses it, Globex's keeps its own.
    let (status, answer) = call(&world, acme, Method::DELETE, acme_one.clone(), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
    for (tenant, client, kept) in [
        (acme, &clients[0], serde_json::json!([])),
        (
            globex,
            &clients[1],
            serde_json::json!(["payment_initiation"]),
        ),
    ] {
        let (status, read) = call(
            &world,
            tenant,
            Method::GET,
            format!("/clients/{client}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{read}");
        assert_eq!(read["authorization_details_types"], kept, "{}", tenant.slug);
    }
    let (status, listed) = call(
        &world,
        globex,
        Method::GET,
        format!(
            "/resource-servers/{}/authorization-details-types",
            servers[1]
        ),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["items"][0]["id"], types[1].as_str());
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT t.slug, count(*) FROM oauth.authorization_details_type d
         JOIN tenant.tenant t ON t.id = d.tenant_id GROUP BY t.slug ORDER BY t.slug",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("rows");
    assert_eq!(rows, [("acme".to_owned(), 1), ("globex".to_owned(), 1)]);
}

#[tokio::test]
async fn one_tenants_messages_and_sender_are_its_own() {
    let world = world_with(&[("HODOR_MAIL_TENANT_SENDERS", "on")]).await;
    let (acme, globex) = (&world.acme, &world.globex);
    let version = "/message-templates/email_verification/en";
    let (status, saved) = call(
        &world,
        acme,
        Method::PUT,
        version.to_owned(),
        Some(serde_json::json!({
            "subject": "Welcome to Acme",
            "body": "[Confirm your address at Acme]({{link}})"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["source"], "tenant");

    // Globex sends Hodor's own words, and lists no version of its own.
    let (_, read) = call(&world, globex, Method::GET, version.to_owned(), None).await;
    assert_eq!(read["source"], "built_in");
    assert!(!read.to_string().contains("Acme"));
    let (_, listed) = call(
        &world,
        globex,
        Method::GET,
        "/message-templates".to_owned(),
        None,
    )
    .await;
    assert!(
        listed["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|item| item["languages"] == serde_json::json!([]))
    );
    // Removing it in Globex finds nothing to remove; Acme's stays.
    let (status, removed) = call(&world, globex, Method::DELETE, version.to_owned(), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(removed["code"], "notification.template_not_found");

    // A domain Acme holds is no domain Globex holds.
    sqlx::query(
        "INSERT INTO platform.verified_domain (name, tenant_id, domain_id)
         VALUES ('acme.example', $1, gen_random_uuid())",
    )
    .bind(acme.context.tenant_id().as_uuid())
    .execute(world.database.owner())
    .await
    .expect("a verified domain");
    let sender = serde_json::json!({ "display_name": "Acme", "address": "no-reply@acme.example" });
    let (status, refused) = call(
        &world,
        globex,
        Method::PUT,
        "/message-sender".to_owned(),
        Some(sender.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["code"], "notification.sender_domain_not_verified");
    let (status, set) = call(
        &world,
        acme,
        Method::PUT,
        "/message-sender".to_owned(),
        Some(sender),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["in_use"], true);
    let (status, none) = call(
        &world,
        globex,
        Method::GET,
        "/message-sender".to_owned(),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(none["code"], "notification.sender_not_found");

    let (_, still) = call(&world, acme, Method::GET, version.to_owned(), None).await;
    assert_eq!(still["source"], "tenant");
}

#[tokio::test]
async fn saml_clients_belong_to_one_application_and_tenant() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let (a, b) = (&world.acme, &world.globex);
    let make = |tenant| {
        created(
            &world,
            tenant,
            "/applications",
            serde_json::json!({"name":"Payroll","first_party":true}),
        )
    };
    let one = make(a).await;
    let two = make(b).await;
    let path = |app: &str| format!("/applications/{app}/saml-clients");
    let acs = "https://payroll.example.org/acs?x=1&y=2";
    let registration =
        serde_json::json!({"entity_id":"urn:example:payroll","assertion_consumer_service":acs});
    let client = created(&world, a, &path(&one), registration.clone()).await;
    let (status, _) = call(&world, b, Method::GET, path(&one), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &world,
        a,
        Method::POST,
        path(&one),
        Some(registration.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:example:payroll">
        <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
           Location="https://payroll.example.org/acs?x=1&amp;y=2"/>
        </SPSSODescriptor></EntityDescriptor>"#;
    let imported = created(
        &world,
        b,
        &path(&two),
        serde_json::json!({"metadata_xml":xml}),
    )
    .await;
    assert_ne!(client, imported);
    for body in [
        serde_json::json!({"entity_id":"urn:invalid","assertion_consumer_service":"http://app.example/acs"}),
        serde_json::json!({"entity_id":"urn:invalid","metadata_xml":xml}),
        serde_json::json!({"metadata_xml":xml,"attributes":{"role":{"kind":"organization","attribute":"id"}}}),
        serde_json::json!({"metadata_xml":xml,"attributes":{"mail":{"kind":"unknown"}}}),
        serde_json::json!({"metadata_xml":"<!DOCTYPE md><md/>"}),
    ] {
        let (status, _) = call(&world, a, Method::POST, path(&one), Some(body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let remove = |id: &str| format!("{}/{id}", path(&two));
    assert_eq!(
        call(&world, b, Method::DELETE, remove(&client), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, list) = call(&world, b, Method::GET, path(&two), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["assertion_consumer_service"], acs);
    assert_eq!(list["items"][0]["entity_id"], registration["entity_id"]);
    assert!(list["items"][0].get("metadata_xml").is_none());
    assert_eq!(
        call(&world, b, Method::DELETE, remove(&imported), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&world, b, Method::GET, path(&two), None).await.1["items"],
        serde_json::json!([])
    );
    assert_eq!(
        call(&world, a, Method::GET, path(&one), None).await.1["items"][0]["id"],
        client
    );
}

#[tokio::test]
async fn saml_sso_pins_the_tenant_recipient_and_request() {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":true}),
    )
    .await;
    let acs = "https://books.example.org/acs";
    created(
        &world,
        tenant,
        &format!("/applications/{app}/saml-clients"),
        serde_json::json!({"entity_id":"urn:test:books","assertion_consumer_service":acs}),
    )
    .await;
    let mut browser = Browser::not_following(&world.server);
    let (status, _, metadata) = browser
        .navigate(Method::GET, "/tenants/acme/saml/idp/metadata", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let issuer = "http://localhost:8080/tenants/acme/saml/idp/metadata";
    assert!(metadata.contains(issuer) && metadata.contains("RSAKeyValue"));
    let now = OffsetDateTime::now_utc().format(&Rfc3339).expect("instant");
    let request = |dest: &str| saml_login_form("urn:test:books", dest, &now);
    let sso = "/tenants/acme/saml/idp/sso";
    let valid = request(acs);
    assert_eq!(
        browser.navigate(Method::POST, sso, Some(&valid)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, login) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(login["status"], "completed");
    for body in [
        request("https://books.example.org/acs/other"),
        format!("{valid}&SAMLRequest=duplicate"),
        format!("{valid}&Signature=ignored"),
    ] {
        let (status, _, reply) = browser.navigate(Method::POST, sso, Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!reply.contains("SAMLResponse"));
    }
    let (status, _, html) = browser.navigate(Method::POST, sso, Some(&valid)).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains(acs) && html.contains("RelayState"));
    let xml = saml_response_xml(&html);
    assert_eq!(xml.matches("<ds:SignatureValue>").count(), 2);
    for wanted in [
        "InResponseTo=\"_req1\"",
        issuer,
        "urn:test:books",
        acs,
        "nameid-format:persistent",
    ] {
        assert!(xml.contains(wanted), "missing {wanted}");
    }
    assert!(!xml.contains(EMAIL));
    assert_eq!(
        browser.navigate(Method::POST, sso, Some(&valid)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, login) = browser.sign_in(world.globex.slug, EMAIL, PASSWORD).await;
    assert_eq!(login["status"], "completed");
    assert_eq!(
        browser
            .navigate(Method::POST, "/tenants/globex/saml/idp/sso", Some(&valid))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

fn saml_response_xml(html: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let value = html
        .split_once("name=\"SAMLResponse\" value=\"")
        .expect("response")
        .1
        .split('"')
        .next()
        .expect("value");
    String::from_utf8(STANDARD.decode(value).expect("base64")).expect("XML")
}

#[tokio::test]
async fn saml_subjects_are_pairwise_per_application_or_fresh_per_request() {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let acs = "https://books.example.org/acs";
    for (name, entities) in [
        ("Books", &["urn:books", "urn:books:mobile"][..]),
        ("Other", &["urn:other"][..]),
    ] {
        let app = created(
            &world,
            tenant,
            "/applications",
            serde_json::json!({"name":name,"first_party":true}),
        )
        .await;
        for entity in entities {
            created(
                &world,
                tenant,
                &format!("/applications/{app}/saml-clients"),
                serde_json::json!({"entity_id":entity,"assertion_consumer_service":acs}),
            )
            .await;
        }
    }
    let mut browser = Browser::not_following(&world.server);
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    let now = OffsetDateTime::now_utc().format(&Rfc3339).expect("instant");
    let transient =
        r#"<p:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/>"#;
    let mut subjects = Vec::new();
    for (entity, id, policy) in [
        ("urn:books", "_books", ""),
        ("urn:books:mobile", "_mobile", ""),
        ("urn:other", "_other", ""),
        ("urn:books", "_first", transient),
        ("urn:books", "_second", transient),
    ] {
        let form = saml_form(entity, acs, &now, id, policy);
        let (status, _, html) = browser
            .navigate(Method::POST, "/tenants/acme/saml/idp/sso", Some(&form))
            .await;
        assert_eq!(status, StatusCode::OK);
        let xml = saml_response_xml(&html);
        assert!(xml.contains(&format!("<saml:Audience>{entity}</saml:Audience>")));
        assert_eq!(xml.matches(&format!("InResponseTo=\"{id}\"")).count(), 2);
        let format = if policy.is_empty() {
            "persistent"
        } else {
            "transient"
        };
        let (_, tail) = xml
            .split_once(&format!("nameid-format:{format}\">"))
            .expect("requested format");
        let (subject, _) = tail.split_once("</saml:NameID>").expect("subject");
        assert!(!subject.is_empty() && subject != EMAIL && subject != tenant.ana.to_string());
        subjects.push(subject.to_owned());
    }
    assert_eq!(subjects[0], subjects[1]);
    subjects.sort();
    subjects.dedup();
    assert_eq!(subjects.len(), 4);
}

#[tokio::test]
async fn saml_email_requires_both_registration_and_verification() {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":true}),
    )
    .await;
    let path = format!("/applications/{app}/saml-clients");
    let acs = "https://books.example.org/acs";
    for (entity, email) in [("urn:books", true), ("urn:other", false)] {
        created(
            &world,
            tenant,
            &path,
            serde_json::json!({
                "entity_id":entity, "assertion_consumer_service":acs, "email_name_id":email,
                "attributes":{"mail":{"kind":"attribute","attribute":"email"},
                    "department":{"kind":"constant","value":["R&D","Sales"]},
                    "missing":{"kind":"custom_attribute","attribute":"missing"}}
            }),
        )
        .await;
    }
    let mut browser = Browser::not_following(&world.server);
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    let sso = "/tenants/acme/saml/idp/sso";
    let now = OffsetDateTime::now_utc().format(&Rfc3339).expect("instant");
    let form = |entity, id| {
        saml_form(
            entity,
            acs,
            &now,
            id,
            r#"<p:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"/>"#,
        )
    };
    assert_eq!(
        browser
            .navigate(Method::POST, sso, Some(&form("urn:books", "_unverified")))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let identity = IdentityService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgUserRepository),
        Arc::new(SystemClock),
    );
    let ana = identity
        .get(&tenant.context, tenant.ana)
        .await
        .expect("ana");
    let email = ana
        .primary_identifier(IdentifierKind::Email)
        .expect("email");
    identity
        .verify_identifier(&tenant.context, tenant.ana, email.id, Caller::system())
        .await
        .expect("verified");
    assert_eq!(
        browser
            .navigate(Method::POST, sso, Some(&form("urn:other", "_disabled")))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, html) = browser
        .navigate(Method::POST, sso, Some(&form("urn:books", "_verified")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let xml = saml_response_xml(&html);
    assert!(xml.contains("emailAddress\">ana@example.com</saml:NameID>"));
    assert!(xml.contains("Name=\"mail\"><saml:AttributeValue>ana@example.com"));
    assert!(xml.contains(">R&amp;D<") && xml.contains(">Sales<"));
    assert!(!xml.contains("missing"));
}

fn saml_login_form(entity: &str, dest: &str, now: &str) -> String {
    saml_form(entity, dest, now, "_req1", "")
}

fn saml_form(entity: &str, dest: &str, now: &str, id: &str, policy: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let xml = format!(
        concat!(
            r#"<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="{id}" Version="2.0""#,
            r#" IssueInstant="{now}" Destination="http://localhost:8080/tenants/acme/saml/idp/sso""#,
            r#" AssertionConsumerServiceURL="{dest}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">"#,
            r#"<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">{entity}</Issuer>{policy}</p:AuthnRequest>"#
        ),
        id = id,
        policy = policy,
        entity = entity,
        dest = dest,
        now = now
    );
    form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLRequest", &STANDARD.encode(xml))
        .append_pair("RelayState", "state")
        .finish()
}

#[tokio::test]
async fn saml_sign_on_requires_consent_for_partners_and_refuses_disabled_apps() {
    use time::{OffsetDateTime, format_description::well_known::Rfc3339};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let mut browser = Browser::not_following(&world.server);
    let (_, login) = browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(login["status"], "completed");
    let acs = "https://sp.example/consume";
    let sso = "/tenants/acme/saml/idp/sso";
    for (name, first_party) in [("Partner", false), ("Inactive", true)] {
        let app = created(
            &world,
            tenant,
            "/applications",
            serde_json::json!({"name":name,"first_party":first_party}),
        )
        .await;
        let entity = format!("urn:test:{name}");
        created(
            &world,
            tenant,
            &format!("/applications/{app}/saml-clients"),
            serde_json::json!({"entity_id":entity,"assertion_consumer_service":acs}),
        )
        .await;
        if first_party {
            let path = format!("/applications/{app}:disable");
            assert_eq!(
                call(&world, tenant, Method::POST, path, None).await.0,
                StatusCode::OK
            );
        }
        let now = OffsetDateTime::now_utc().format(&Rfc3339).expect("instant");
        let body = saml_login_form(&entity, acs, &now);
        let (status, _, response) = browser.navigate(Method::POST, sso, Some(&body)).await;
        assert!(!response.contains("SAMLResponse"));
        if first_party {
            assert_eq!(status, StatusCode::BAD_REQUEST);
            continue;
        }
        assert_eq!(status, StatusCode::OK);
        assert!(response.contains("Partner") && response.contains(acs));
        let consent = "/tenants/acme/saml/idp/consent";
        let ticket = saml_ticket(&response);
        let allow = format!("ticket={ticket}&choice=allow");
        let deny = format!("ticket={ticket}&choice=deny");
        let mut other = Browser::not_following(&world.server);
        other.sign_in(tenant.slug, EMAIL, PASSWORD).await;
        assert_eq!(
            other.navigate(Method::POST, consent, Some(&allow)).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser.navigate(Method::POST, consent, Some(&deny)).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            browser
                .navigate(Method::POST, consent, Some(&allow))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            browser.navigate(Method::POST, sso, Some(&body)).await.0,
            StatusCode::BAD_REQUEST
        );

        let next = saml_form(&entity, acs, &now, "_second", "");
        let (_, _, prompt) = browser.navigate(Method::POST, sso, Some(&next)).await;
        let allow = format!("ticket={}&choice=allow", saml_ticket(&prompt));
        let (status, _, html) = browser.navigate(Method::POST, consent, Some(&allow)).await;
        assert_eq!(status, StatusCode::OK, "{html}");
        assert!(html.contains("RelayState"));
        assert_eq!(
            saml_response_xml(&html)
                .matches("InResponseTo=\"_second\"")
                .count(),
            2
        );
        assert_eq!(
            browser
                .navigate(Method::POST, consent, Some(&allow))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
}

fn saml_ticket(page: &str) -> &str {
    page.split_once("name=\"ticket\" value=\"")
        .expect("consent form")
        .1
        .split('"')
        .next()
        .expect("ticket")
}

#[tokio::test]
async fn saml_launch_uses_only_the_registered_destination_and_a_fresh_decision() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":true}),
    )
    .await;
    let acs = "https://books.example.org/acs";
    created(
        &world,
        tenant,
        &format!("/applications/{app}/saml-clients"),
        serde_json::json!({"entity_id":"urn:test:books","assertion_consumer_service":acs,
          "attributes":{"team":{"kind":"constant","value":"Sales"}}}),
    )
    .await;
    let mut browser = Browser::not_following(&world.server);
    let launch = "/tenants/acme/saml/idp/launch?entity_id=urn:test:books";
    let consent = "/tenants/acme/saml/idp/consent";
    assert_eq!(
        browser.navigate(Method::GET, launch, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    assert_eq!(
        browser
            .navigate(
                Method::GET,
                &format!("{launch}&acs=https://other.example"),
                None
            )
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, prompt) = browser.navigate(Method::GET, launch, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!prompt.contains("SAMLResponse") && prompt.contains("team"));
    let allow = format!("ticket={}&choice=allow", saml_ticket(&prompt));
    let (status, _, html) = browser.navigate(Method::POST, consent, Some(&allow)).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    let xml = saml_response_xml(&html);
    assert!(!xml.contains("InResponseTo") && !html.contains("RelayState"));
    assert!(xml.contains(acs) && xml.contains("urn:test:books") && xml.contains(">Sales<"));
    assert_eq!(
        browser
            .navigate(Method::POST, consent, Some(&allow))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (_, _, prompt) = browser.navigate(Method::GET, launch, None).await;
    let pending = format!("ticket={}&choice=allow", saml_ticket(&prompt));
    assert_ne!(pending, allow);
    assert_eq!(
        call(
            &world,
            tenant,
            Method::POST,
            format!("/applications/{app}:disable"),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        browser
            .navigate(Method::POST, consent, Some(&pending))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
#[ignore = "requires Chromium, Node-SAML and OpenSSL 3, see docs/development/test-environments.md"]
async fn saml_browser_sign_on_with_node_saml_as_service_provider() {
    saml_browser_sign_on("node", "https://books.example.org/acs").await;
}

#[tokio::test]
#[ignore = "requires Chromium, Docker and OpenSSL 3, see docs/development/test-environments.md"]
async fn saml_browser_sign_on_with_keycloak_as_service_provider() {
    saml_browser_sign_on(
        "keycloak",
        "https://keycloak.example.org/realms/books/broker/hodor/endpoint",
    )
    .await;
}

#[tokio::test]
#[ignore = "requires the SimpleSAMLphp test image, see docs/development/test-environments.md"]
async fn saml_browser_sign_on_with_simplesamlphp_as_service_provider() {
    saml_browser_sign_on(
        "simple",
        "https://simple.example.org/module.php/saml/sp/saml2-acs.php/books",
    )
    .await;
}

async fn register_books(world: &World, acs: &str) {
    let tenant = &world.acme;
    let app = created(
        world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":false}),
    )
    .await;
    let registration = serde_json::json!({
        "metadata_xml":hodor_saml::metadata_naming("urn:test:books", &[acs]),
        "attributes":{"team":{"kind":"constant","value":"Sales"}}
    });
    created(
        world,
        tenant,
        &format!("/applications/{app}/saml-clients"),
        registration,
    )
    .await;
}

// Keep the same server and registrations available for local inspection.
// The advertised issuer is fixed, while the HTTP listener is ephemeral.
#[tokio::test]
#[ignore = "disposable deployment for docs/security/saml-review.md"]
#[expect(
    clippy::print_stderr,
    reason = "tell the reviewer the ephemeral local URLs and inspection window"
)]
async fn saml_review_deployment() {
    let seconds = std::env::var("SAML_REVIEW_SECONDS")
        .map_or(0, |s| s.parse::<u64>().expect("whole seconds"));
    assert!(seconds <= 3600, "review window exceeds one hour");
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    register_books(&world, "https://books.example.org/acs").await;
    let _provider = register_saml_provider(&world).await;
    let mut browser = Browser::not_following(&world.server);
    for (path, descriptor, usage) in [
        (
            "/tenants/acme/saml/idp/metadata",
            "IDPSSODescriptor",
            "signing",
        ),
        (
            "/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
            "SPSSODescriptor",
            "encryption",
        ),
    ] {
        let (status, _, xml) = browser.navigate(Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(xml.contains(descriptor));
        assert!(xml.contains(&format!(r#"entityID="http://localhost:8080{path}""#)));
        assert!(xml.contains(&format!(r#"KeyDescriptor use="{usage}""#)));
        eprintln!("{descriptor} {}{path}", world.server.base);
    }
    browser.sign_in(world.acme.slug, EMAIL, PASSWORD).await;
    let (status, _, prompt) = browser
        .navigate(
            Method::GET,
            "/tenants/acme/saml/idp/launch?entity_id=urn:test:books",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(prompt.contains("team") && !prompt.contains("SAMLResponse"));
    eprintln!("Review server ready for {seconds} seconds");
    tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
}

async fn saml_browser_sign_on(peer: &str, acs: &str) {
    use std::process::{Command, Stdio};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    register_books(&world, acs).await;
    let tenant = &world.acme;
    let mut browser = Browser::not_following(&world.server);
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    let mut child = Command::new("node")
        .arg("../../deploy/test-environment/saml/service-provider.mjs")
        .stdin(Stdio::piped())
        .spawn()
        .expect("Node.js");
    serde_json::to_writer(
        child.stdin.take().expect("pipe"),
        &serde_json::json!({
            "base":world.server.base, "session":browser.cookies[SESSION_COOKIE],
            "peer":peer, "acs":acs
        }),
    )
    .expect("test session");
    assert!(child.wait().expect("browser test").success());
}

#[tokio::test]
async fn saml_signed_requests_follow_the_current_pins_even_after_consent() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hodor_saml::testing::{TestIdentityProvider, signature_template};
    use time::format_description::well_known::Rfc3339;
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let entity = "urn:test:books";
    let acs = "https://books.example.org/acs";
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":false}),
    )
    .await;
    let old = TestIdentityProvider::rsa(entity);
    let next = TestIdentityProvider::ecdsa(entity);
    let path = format!("/applications/{app}/saml-clients");
    let both = [old.certificate_pem(), next.certificate_pem()];
    let client=created(&world,tenant,&path,serde_json::json!({"entity_id":entity,"assertion_consumer_service":acs,"signing_certificates":both})).await;
    let endpoint = format!("{path}/{client}");
    let mut browser = Browser::not_following(&world.server);
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    let now = time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("time");
    let signed = |provider: &TestIdentityProvider, id: &str| {
        let template = signature_template(id, provider.signature_algorithm(), true);
        let form = saml_form(entity, acs, &now, id, &template);
        let (_, input) = form_urlencoded::parse(form.as_bytes())
            .next()
            .expect("request");
        let xml =
            String::from_utf8(STANDARD.decode(input.as_bytes()).expect("encoding")).expect("xml");
        form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLRequest", &STANDARD.encode(provider.sign(&xml)))
            .finish()
    };
    let sso = "/tenants/acme/saml/idp/sso";
    let unsigned = saml_form(entity, acs, &now, "_before", "");
    assert_eq!(
        browser.navigate(Method::POST, sso, Some(&unsigned)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, question) = browser
        .navigate(Method::POST, sso, Some(&signed(&old, "_before")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let pending = format!("ticket={}&choice=allow", saml_ticket(&question));
    assert_eq!(
        browser
            .navigate(Method::POST, sso, Some(&signed(&next, "_next")))
            .await
            .0,
        StatusCode::OK
    );
    let rotate = serde_json::json!({"previous_signing_certificates":both,"signing_certificates":[next.certificate_pem()]});
    for expected in [StatusCode::NO_CONTENT, StatusCode::CONFLICT] {
        let (status, body) = call(
            &world,
            tenant,
            Method::PATCH,
            endpoint.clone(),
            Some(rotate.clone()),
        )
        .await;
        assert_eq!(status, expected, "{body}");
    }
    assert_eq!(
        browser
            .navigate(
                Method::POST,
                "/tenants/acme/saml/idp/consent",
                Some(&pending)
            )
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        browser
            .navigate(Method::POST, sso, Some(&signed(&old, "_after")))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, _, question) = browser
        .navigate(Method::POST, sso, Some(&signed(&next, "_after")))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, answer) = browser
        .navigate(
            Method::POST,
            "/tenants/acme/saml/idp/consent",
            Some(&format!("ticket={}&choice=allow", saml_ticket(&question))),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(answer.contains("SAMLResponse"));
}

#[tokio::test]
async fn saml_logout_ends_the_openid_session_and_notifies_the_other_clients() {
    saml_logout_round_trip(true).await;
}

#[tokio::test]
async fn saml_participants_receive_signed_requests_on_openid_logout() {
    saml_logout_round_trip(false).await;
}

async fn saml_logout_round_trip(from_saml: bool) {
    use hodor_saml::{LogoutRedirect, LogoutRequest, testing::TestIdentityProvider};
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let (client, tokens, mut browser) = pairwise_tokens(&world, tenant).await;
    with_frontchannel_address(&world, tenant, &client.0).await;
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":true}),
    )
    .await;
    let mut entries = Vec::new();
    for name in ["books", "reports"] {
        let entity = format!("urn:test:{name}");
        let sp = TestIdentityProvider::rsa(&entity);
        created(&world,tenant,&format!("/applications/{app}/saml-clients"),serde_json::json!({
            "entity_id":entity,"assertion_consumer_service":format!("https://{name}.example.org/acs"),
            "single_logout_service":format!("https://{name}.example.org/logout"),
            "signing_certificates":[sp.certificate_pem()]
        })).await;
        let (status, _, prompt) = browser
            .navigate(
                Method::GET,
                &format!("/tenants/acme/saml/idp/launch?entity_id={entity}"),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let ticket = format!("ticket={}&choice=allow", saml_ticket(&prompt));
        let (status, _, html) = browser
            .navigate(
                Method::POST,
                "/tenants/acme/saml/idp/consent",
                Some(&ticket),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let xml = saml_response_xml(&html);
        let subject = xml
            .split_once("nameid-format:persistent\">")
            .expect("subject")
            .1
            .split_once("</saml:NameID>")
            .expect("subject")
            .0
            .to_owned();
        let index = xml
            .split_once("SessionIndex=\"")
            .expect("index")
            .1
            .split_once('"')
            .expect("index")
            .0
            .to_owned();
        entries.push((sp, subject, index));
    }
    let old_cookie = browser.cookies[SESSION_COOKIE].clone();
    if from_saml {
        let (sp, subject, index) = &entries[0];
        let url = |index: &str| {
            let message = LogoutRequest {
                id: "_end".into(),
                issuer: sp.entity_id().to_owned(),
                subject: subject.clone(),
                format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
                index: index.to_owned(),
            };
            sp.logout_url(LogoutRedirect::request(
                &message,
                "http://localhost:8080/tenants/acme/saml/idp/slo",
                time::OffsetDateTime::now_utc(),
            ))
            .trim_start_matches("http://localhost:8080")
            .to_owned()
        };
        let valid = url(index);
        let unsigned = valid.split_once('&').expect("signature").0;
        for refused in [unsigned, &url(&entries[1].2)] {
            assert_eq!(
                browser.navigate(Method::GET, refused, None).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let (status, _, page) = browser.navigate(Method::GET, &valid, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("https://billing.example.com/frontchannel-logout?"));
        assert!(page.contains("https://reports.example.org/logout?SAMLRequest="));
        assert!(page.contains("https://books.example.org/logout?SAMLResponse="));
        assert!(!page.contains("https://books.example.org/logout?SAMLRequest="));
    } else {
        let hint = tokens["id_token"].as_str().expect("id token");
        let (status, location, _) = browser
            .navigate(Method::GET, &end_session_path(tenant.slug, hint), None)
            .await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            location.as_deref(),
            Some("/tenants/acme/account/signed-out?continue=logout")
        );
        let (_, reply) = browser
            .send(Method::GET, "/tenants/acme/interaction/signed-out", None)
            .await;
        let frames = reply["frames"].as_array().expect("frames");
        assert_eq!(frames.len(), 3);
        for name in ["books", "reports"] {
            assert!(frames.iter().any(|f| f.as_str().is_some_and(|url| {
                url.starts_with(&format!("https://{name}.example.org/logout?SAMLRequest="))
                    && url.contains("&Signature=")
            })));
        }
    }
    browser
        .cookies
        .insert(SESSION_COOKIE.to_owned(), old_cookie);
    assert_eq!(
        browser
            .send(Method::GET, "/tenants/acme/interaction/session", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn saml_upstream_logout_is_bound_to_the_verified_session() {
    saml_upstream_round_trip(true, Protection::Plain).await;
}

#[tokio::test]
async fn saml_upstream_receives_a_signed_request_on_browser_logout() {
    saml_upstream_round_trip(false, Protection::Plain).await;
}

#[tokio::test]
async fn saml_encrypted_assertion_survives_tenant_key_rotation() {
    saml_upstream_round_trip(true, Protection::Rotated).await;
}

#[tokio::test]
async fn saml_encrypted_attributes_and_identifier_complete_one_sign_in() {
    saml_upstream_round_trip(false, Protection::Fields).await;
}

#[tokio::test]
async fn saml_encrypted_for_another_tenant_cannot_create_a_session() {
    saml_upstream_round_trip(false, Protection::OtherTenant).await;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protection {
    Plain,
    Rotated,
    Fields,
    OtherTenant,
}

async fn register_saml_provider(world: &World) -> hodor_saml::testing::TestIdentityProvider {
    let provider = hodor_saml::testing::TestIdentityProvider::rsa("urn:test:corp");
    created(
        world,
        &world.acme,
        "/identity-providers",
        serde_json::json!({
            "alias": "corp", "kind": "saml", "display_name": "Corp",
            "issuer": provider.entity_id(), "trusts_email": true, "creates_users": true,
            "saml": {
                "single_sign_on_address": "https://corp.example.org/sso",
                "certificate": provider.certificate_pem(),
                "single_logout_address": "https://corp.example.org/logout"
            }
        }),
    )
    .await;
    provider
}

#[tokio::test]
#[ignore = "requires Chromium and the SimpleSAMLphp test image"]
async fn saml_browser_sign_on_with_simplesamlphp_as_identity_provider() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let issuer = "https://simple.example.org/saml2/idp/metadata.php";
    let certificate = include_str!("../../../deploy/dev-saml-provider/certificate.pem");
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    created(
        &world,
        &world.acme,
        "/identity-providers",
        serde_json::json!({
            "alias":"corp", "kind":"saml", "display_name":"SimpleSAMLphp",
            "issuer":issuer,
            "trusts_email":true, "creates_users":true,
            "saml":{
                "single_sign_on_address":"https://simple.example.org/saml2/idp/SSOService.php",
                "certificate":certificate
            }
        }),
    )
    .await;
    let mut browser = Browser::not_following(&world.server);
    let base = "/tenants/acme/interaction/sign-in";
    let path = format!("{base}/providers/corp");
    assert_eq!(
        browser.send(Method::POST, base, None).await.0,
        StatusCode::CREATED
    );
    let (status, chosen) = browser.send(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let mut child = Command::new("node")
        .arg("../../deploy/test-environment/saml/identity-provider.mjs")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("Node.js");
    child
        .stdin
        .take()
        .expect("pipe")
        .write_all(chosen["redirect"].as_str().expect("redirect").as_bytes())
        .expect("request");
    let output = child.wait_with_output().expect("browser test");
    assert!(output.status.success());
    let form = String::from_utf8(output.stdout).expect("form");
    let (id, _) = saml_request_fields(chosen["redirect"].as_str().expect("redirect"));
    let sp = hodor_federation::api::saml_service_provider("http://localhost:8080", "acme", "corp");
    let value = form_urlencoded::parse(form.as_bytes())
        .find(|(name, _)| name == "SAMLResponse")
        .expect("SAMLResponse")
        .1;
    let assertion = hodor_saml::check_response(
        &value,
        &hodor_saml::Expected {
            service_provider: &sp,
            issuer,
            key: &hodor_saml::IdentityProviderKey::from_certificate(certificate).expect("fixture"),
            request_id: &id,
            now: time::OffsetDateTime::now_utc(),
        },
    )
    .expect("SimpleSAMLphp assertion");
    assert_eq!(assertion.name_id(), "reader@example.org");
    let result = finish_saml_post(&mut browser, &path, &form).await;
    assert!(
        browser.cookies.contains_key(SESSION_COOKIE),
        "callback status {}",
        result["status"]
    );
    let (status, session) = browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(session["user_id"].is_string());
}

async fn finish_saml_post(browser: &mut Browser, path: &str, form: &str) -> serde_json::Value {
    let (status, location, text) = browser
        .navigate(Method::POST, &format!("{path}/saml"), Some(form))
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{text}");
    let location = location.expect("callback");
    let params = form_urlencoded::parse(location.split_once('?').expect("query").1.as_bytes())
        .into_owned()
        .collect::<std::collections::HashMap<String, String>>();
    let (status, body) = browser
        .send(
            Method::POST,
            &format!("{path}/callback"),
            Some(serde_json::json!({"state":params["state"],"receipt":params["receipt"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn saml_request_fields(redirect: &str) -> (String, String) {
    use base64::Engine as _;
    let sent = form_urlencoded::parse(redirect.split_once('?').expect("query").1.as_bytes())
        .into_owned()
        .collect::<std::collections::HashMap<String, String>>();
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(&sent["SAMLRequest"])
        .expect("base64");
    let request =
        String::from_utf8(miniz_oxide::inflate::decompress_to_vec(&compressed).expect("deflate"))
            .expect("xml");
    let id = request
        .split_once(" ID=\"")
        .expect("id")
        .1
        .split_once('"')
        .expect("end")
        .0;
    (id.to_owned(), sent["RelayState"].clone())
}

async fn saml_upstream_round_trip(from_provider: bool, protect: Protection) {
    use base64::Engine as _;
    use hodor_saml::{
        LogoutRedirect, LogoutRequest,
        testing::{ResponseDraft, encode},
    };
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let provider = register_saml_provider(&world).await;
    let mut browser = Browser::not_following(&world.server);
    let base = "/tenants/acme/interaction/sign-in";
    let path = format!("{base}/providers/corp");
    let (status, _, metadata) = browser
        .navigate(Method::GET, &format!("{path}/saml/metadata"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(metadata.contains("http://localhost:8080/tenants/acme/saml/sp/corp/slo"));
    let (status, _) = browser.send(Method::POST, base, None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, chosen) = browser.send(Method::POST, &path, None).await;
    assert_eq!(status, StatusCode::OK, "{chosen}");
    let (id, relay) = saml_request_fields(chosen["redirect"].as_str().expect("redirect"));
    let sp = hodor_federation::api::saml_service_provider("http://localhost:8080", "acme", "corp");
    let draft = ResponseDraft {
        name_id: "corp-person".into(),
        attributes: vec![("email".into(), vec!["corp-person@example.org".into()])],
        ..ResponseDraft::good(&sp, &provider, &id, time::OffsetDateTime::now_utc())
    };
    let mut response = provider.respond(&draft);
    if protect == Protection::OtherTenant {
        let jwks = published_encryption_keys(&world, &world.globex).await;
        let key = &jwks["RSA-OAEP-256"];
        let component = |name: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(
                    key.parameter(name)
                        .and_then(serde_json::Value::as_str)
                        .expect("key parameter"),
                )
                .expect("base64url")
        };
        let other = hodor_saml::EncryptionKey::for_rsa(&component("n"), &component("e"));
        response = other.protect(&response, "Assertion");
    } else if protect != Protection::Plain {
        let parameter = |name: &str| {
            let value = metadata
                .split_once(&format!("<ds:{name}>"))
                .expect("RSA parameter")
                .1
                .split_once('<')
                .expect("end")
                .0;
            base64::engine::general_purpose::STANDARD
                .decode(value)
                .expect("base64")
        };
        let key = hodor_saml::EncryptionKey::for_rsa(&parameter("Modulus"), &parameter("Exponent"));
        if protect == Protection::Fields {
            response = key.protect(&key.protect(&response, "NameID"), "Attribute");
        } else {
            response = key.protect(&response, "Assertion");
            let acme = &world.acme;
            let (status, rotated) = world
                .admin(
                    acme,
                    &acme.administrator_token,
                    Method::POST,
                    "/keys/enc:rotate",
                    Some(serde_json::json!({"algorithm":"RSA-OAEP-256"})),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{rotated}");
            let (_, _, next) = browser
                .navigate(Method::GET, &format!("{path}/saml/metadata"), None)
                .await;
            assert_ne!(metadata, next);
        }
    }
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &encode(&response))
        .append_pair("RelayState", &relay)
        .finish();
    let body = finish_saml_post(&mut browser, &path, &form).await;
    if protect == Protection::OtherTenant {
        assert_eq!(body["status"], "rejected");
        assert!(!browser.cookies.contains_key(SESSION_COOKIE));
        return;
    }
    let old = browser.cookies[SESSION_COOKIE].clone();
    let session = "/tenants/acme/interaction/session";
    if from_provider {
        let url = |index: &str| {
            let request = LogoutRequest {
                id: "_end".into(),
                issuer: provider.entity_id().into(),
                subject: draft.name_id.clone(),
                format: draft.name_id_format.clone().expect("format"),
                index: index.into(),
            };
            provider
                .logout_url(LogoutRedirect::request(
                    &request,
                    "http://localhost:8080/tenants/acme/saml/sp/corp/slo",
                    time::OffsetDateTime::now_utc(),
                ))
                .trim_start_matches("http://localhost:8080")
                .to_owned()
        };
        let valid = url(draft.session_index.as_deref().expect("session"));
        for refused in [valid.split_once('&').expect("signature").0, &url("_other")] {
            assert_eq!(
                browser.navigate(Method::GET, refused, None).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        let (status, location, text) = browser.navigate(Method::GET, &valid, None).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{text}");
        let response = location.expect("signed response");
        assert!(response.starts_with("https://corp.example.org/logout?SAMLResponse="));
        assert!(response.contains("&Signature="));
    } else {
        assert_eq!(
            browser.send(Method::GET, session, None).await.0,
            StatusCode::OK
        );
        let (status, _) = browser.send(Method::DELETE, session, None).await;
        assert!(status.is_success(), "{status}");
        let (_, reply) = browser
            .send(Method::GET, "/tenants/acme/interaction/signed-out", None)
            .await;
        let frame = reply["frames"][0].as_str().expect("upstream frame");
        assert!(frame.starts_with("https://corp.example.org/logout?SAMLRequest="));
        assert!(frame.contains("&Signature="));
    }
    browser.cookies.insert(SESSION_COOKIE.to_owned(), old);
    assert_eq!(
        browser.send(Method::GET, session, None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn saml_encryption_is_pinned_at_registration_and_required_at_issuance() {
    let world = world_with(&[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let tenant = &world.acme;
    let app = created(
        &world,
        tenant,
        "/applications",
        serde_json::json!({"name":"Books","first_party":true}),
    )
    .await;
    let path = format!("/applications/{app}/saml-clients");
    let entity = "urn:test:books";
    let acs = "https://books.example.org/acs";
    let registration = |cert: &str| {
        serde_json::json!({
            "entity_id":entity, "assertion_consumer_service":acs, "encryption_certificate":cert,
            "attributes":{"team":{"kind":"constant","value":"private team"}}
        })
    };
    let invalid = hodor_saml::testing::TestIdentityProvider::ecdsa(entity);
    let (status, _) = call(
        &world,
        tenant,
        Method::POST,
        path.clone(),
        Some(registration(invalid.certificate_pem())),
    )
    .await;
    assert_eq!(status.as_u16(), 422);
    let recipient = hodor_saml::testing::TestIdentityProvider::rsa(entity);
    created(
        &world,
        tenant,
        &path,
        registration(recipient.certificate_pem()),
    )
    .await;
    let (_, clients) = call(&world, tenant, Method::GET, path, None).await;
    assert_eq!(
        clients["items"][0]["encryption_certificate"],
        recipient.certificate_pem()
    );
    let mut browser = Browser::not_following(&world.server);
    browser.sign_in(tenant.slug, EMAIL, PASSWORD).await;
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("time");
    let (status, _, page) = browser
        .navigate(
            Method::POST,
            "/tenants/acme/saml/idp/sso",
            Some(&saml_login_form(entity, acs, &now)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let xml = saml_response_xml(&page);
    assert!(xml.contains("<saml:EncryptedAssertion>"));
    assert!(!xml.contains("private team") && !xml.contains("<saml:Assertion "));
}
