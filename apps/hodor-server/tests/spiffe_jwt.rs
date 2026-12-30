//! A service account or agent client proves who it is with a JWT-SVID
//! (`spiffe_jwt`, draft-ietf-oauth-spiffe-client-auth-03), against the real
//! server binary and a real database: the trust domain and the client set
//! up through the administration interface, the JWT-SVID signed by a key
//! made here whose bundle the tenant holds, and presented at the token,
//! introspection and revocation endpoints.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The SPIFFE
//! identifier of a client" and "Checking a JWT-SVID".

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
use hodor_kernel::{Caller, SystemClock, TenantContext};
use hodor_oauth::api::{SPIFFE_ASSERTION_TYPE, SPIFFE_CLIENT_AUTHENTICATION_DRAFT};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

mod support;
use support::spiffe::Authority;
use support::{Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const EXPORTS: &str = "urn:example:exports";
const EXPORT: &str = "spiffe://cluster.local/ns/payroll/sa/export";
const IMPORT: &str = "spiffe://cluster.local/ns/payroll/sa/import";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    database: TestDatabase,
    tenant: TenantContext,
    /// The tenant administrator's token for the administration interface.
    administrator: String,
    /// The person who owns the workloads.
    ana: String,
}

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
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    let mut people = Vec::new();
    for email in ["ana@example.com", "root@example.com"] {
        let user = identity
            .create(
                &tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("a person");
        people.push(user.id());
    }
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &tenant,
            people[1],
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
        &tenant,
        people[1],
        "workloads",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    World {
        server,
        database,
        tenant,
        administrator: secret.expose().to_owned(),
        ana: people[0].to_string(),
    }
}

impl World {
    /// A request to the administration interface as the administrator.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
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

    async fn created(&self, path: &str, body: Value) -> Value {
        let (status, answer) = self.admin(Method::POST, path, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{path}: {answer}");
        answer
    }

    /// A form to an OAuth endpoint of the tenant `slug`, with no
    /// `Authorization` header.
    async fn oauth(
        &self,
        slug: &str,
        endpoint: &str,
        pairs: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let response = Client::new()
            .post(format!(
                "{}/tenants/{slug}/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs)
                    .finish(),
            )
            .send()
            .await
            .expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn discovery(&self) -> Value {
        reqwest::get(format!(
            "{}/tenants/acme/.well-known/openid-configuration",
            self.server.base
        ))
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON")
    }
}

/// The application that owns the resource server, and a service account.
async fn exports_and_a_service_account(world: &World) -> (String, String) {
    let application = world
        .created(
            "/applications",
            json!({ "name": "Exports", "first_party": true }),
        )
        .await;
    let application = application["id"].as_str().expect("id").to_owned();
    world
        .created(
            "/resource-servers",
            json!({
                "application_id": application, "audience": EXPORTS, "name": "Exports",
                "scopes": [{ "name": "read", "description": "Read" }]
            }),
        )
        .await;
    let account = world
        .created(
            "/service-accounts",
            json!({ "name": "Nightly export", "owners": [world.ana] }),
        )
        .await;
    (application, account["id"].as_str().expect("id").to_owned())
}

fn client_body(account: &str, spiffe_id: &str) -> Value {
    json!({
        "name": "Nightly export", "type": "confidential",
        "authentication_method": "spiffe_jwt", "spiffe_id": spiffe_id,
        "grant_types": ["client_credentials"], "allowed_scopes": ["read"],
        "principal": account
    })
}

fn with_svid<'a>(
    client: &'a str,
    svid: &'a str,
    rest: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut pairs = rest.to_vec();
    pairs.extend([
        ("client_id", client),
        ("client_assertion_type", SPIFFE_ASSERTION_TYPE),
        ("client_assertion", svid),
    ]);
    pairs
}

#[tokio::test]
async fn a_service_account_proves_who_it_is_with_a_jwt_svid_at_every_endpoint() {
    proves_with_svid("service_account").await;
}

#[tokio::test]
async fn an_agent_proves_who_it_is_with_a_jwt_svid_at_every_endpoint() {
    proves_with_svid("agent").await;
}

async fn proves_with_svid(kind: &str) {
    let world = world().await;
    let cluster = Authority::new("cluster-2026-11");
    world
        .created(
            "/trust-domains",
            json!({ "name": "cluster.local", "source": "uploaded", "bundle": cluster.bundle() }),
        )
        .await;
    let (application, account) = exports_and_a_service_account(&world).await;
    let account = if kind == "agent" {
        world
            .created("/agents", json!({"name":"Assistant","owners":[world.ana]}))
            .await["id"]
            .as_str()
            .expect("agent")
            .to_owned()
    } else {
        account
    };
    let client = world
        .created(
            &format!("/applications/{application}/clients"),
            client_body(&account, EXPORT),
        )
        .await;
    assert_eq!(client["authentication_method"], "spiffe_jwt");
    assert_eq!(client["spiffe_id"], EXPORT);
    assert!(client.get("client_secret").is_none(), "{client}");
    let client = client["id"].as_str().expect("id").to_owned();

    // The metadata names the method at all three endpoints.
    let discovery = world.discovery().await;
    for list in [
        "token_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_methods_supported",
    ] {
        assert!(
            discovery[list]
                .as_array()
                .expect("a list")
                .contains(&json!("spiffe_jwt")),
            "{list}: {discovery}"
        );
    }
    assert_eq!(
        SPIFFE_CLIENT_AUTHENTICATION_DRAFT,
        "draft-ietf-oauth-spiffe-client-auth-03"
    );
    let issuer = discovery["issuer"].as_str().expect("issuer").to_owned();

    // A token with a JWT-SVID.
    let svid = cluster.svid(EXPORT, &issuer);
    let (status, issued) = world
        .oauth(
            "acme",
            "token",
            &with_svid(&client, &svid, &[("grant_type", "client_credentials")]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let access = issued["access_token"].as_str().expect("a token").to_owned();
    let payload = access.split('.').nth(1).expect("claims");
    let claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("JSON");
    assert_eq!(claims["sub"], account.as_str());
    assert_eq!(claims["principal_kind"], kind);
    assert_eq!(claims["client_id"], client.as_str());

    // Presented a second time, it is refused.
    let (status, again) = world
        .oauth(
            "acme",
            "token",
            &with_svid(&client, &svid, &[("grant_type", "client_credentials")]),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{again}");
    assert_eq!(again["error"], "invalid_client");

    // Introspection and revocation, each with a JWT-SVID of its own.
    let introspected = cluster.svid(EXPORT, &issuer);
    let (status, answer) = world
        .oauth(
            "acme",
            "introspect",
            &with_svid(&client, &introspected, &[("token", &access)]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["active"], true);
    let revoking = cluster.svid(EXPORT, &issuer);
    let (status, _) = world
        .oauth(
            "acme",
            "revoke",
            &with_svid(&client, &revoking, &[("token", &access)]),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let checking = cluster.svid(EXPORT, &issuer);
    let (status, answer) = world
        .oauth(
            "acme",
            "introspect",
            &with_svid(&client, &checking, &[("token", &access)]),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer, json!({ "active": false }));
    // The JWT-SVID that introspected once does not introspect again.
    let (status, _) = world
        .oauth(
            "acme",
            "introspect",
            &with_svid(&client, &introspected, &[("token", &access)]),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_jwt_svid_of_another_trust_domain_identifier_or_issuer_is_refused() {
    let world = world().await;
    let cluster = Authority::new("cluster-2026-11");
    let partner = Authority::new("partner-2026-11");
    for (name, authority) in [("cluster.local", &cluster), ("partner.example", &partner)] {
        world
            .created(
                "/trust-domains",
                json!({ "name": name, "source": "uploaded", "bundle": authority.bundle() }),
            )
            .await;
    }
    let (application, account) = exports_and_a_service_account(&world).await;
    let client = world
        .created(
            &format!("/applications/{application}/clients"),
            client_body(&account, EXPORT),
        )
        .await;
    let client = client["id"].as_str().expect("id").to_owned();
    let issuer = world.discovery().await["issuer"]
        .as_str()
        .expect("issuer")
        .to_owned();
    let refused = |svid: String| {
        let world = &world;
        let client = client.clone();
        async move {
            let (status, answer) = world
                .oauth(
                    "acme",
                    "token",
                    &with_svid(&client, &svid, &[("grant_type", "client_credentials")]),
                )
                .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
            assert_eq!(answer["error"], "invalid_client");
        }
    };
    // Signed by the authority of another trust domain the tenant trusts.
    refused(partner.svid(EXPORT, &issuer)).await;
    // Signed by a key no bundle holds, under the right kid.
    refused(Authority::new("cluster-2026-11").svid(EXPORT, &issuer)).await;
    // Of another workload of the same trust domain.
    refused(cluster.svid(IMPORT, &issuer)).await;
    // For another tenant's issuer, or for an endpoint.
    let globex = issuer.replace("/tenants/acme", "/tenants/globex");
    refused(cluster.svid(EXPORT, &globex)).await;
    refused(cluster.svid(EXPORT, &format!("{issuer}/oauth2/token"))).await;
    // Without `client_id`.
    let svid = cluster.svid(EXPORT, &issuer);
    let (status, _) = world
        .oauth(
            "acme",
            "token",
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", SPIFFE_ASSERTION_TYPE),
                ("client_assertion", &svid),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The right one still passes: nothing refused was remembered.
    let (status, issued) = world
        .oauth(
            "acme",
            "token",
            &with_svid(&client, &svid, &[("grant_type", "client_credentials")]),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");

    // Once the trust domain is removed, its workloads are refused.
    let (_, listed) = world.admin(Method::GET, "/trust-domains", None).await;
    let cluster_id = listed["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["name"] == "cluster.local")
        .and_then(|item| item["id"].as_str())
        .expect("cluster.local")
        .to_owned();
    let (status, _) = world
        .admin(
            Method::DELETE,
            &format!("/trust-domains/{cluster_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    refused(cluster.svid(EXPORT, &issuer)).await;
}

#[tokio::test]
async fn a_spiffe_id_names_exactly_one_workload() {
    let world = world().await;
    let (application, account) = exports_and_a_service_account(&world).await;
    let clients = format!("/applications/{application}/clients");
    let refused = |body: Value| {
        let world = &world;
        let clients = clients.clone();
        async move {
            let (status, answer) = world.admin(Method::POST, &clients, Some(body)).await;
            (
                status,
                answer["code"].as_str().unwrap_or_default().to_owned(),
            )
        }
    };
    // A prefix, a malformed identifier, none, or one with another method.
    for spiffe_id in [
        json!("spiffe://cluster.local/ns/payroll/*"),
        json!("spiffe://cluster.local"),
        json!("https://cluster.local/ns/payroll"),
        json!(null),
    ] {
        let mut body = client_body(&account, EXPORT);
        body["spiffe_id"] = spiffe_id.clone();
        assert_eq!(
            refused(body).await,
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "oauth.client_spiffe_id_invalid".to_owned()
            ),
            "{spiffe_id}"
        );
    }
    let mut with_secret = client_body(&account, EXPORT);
    with_secret["authentication_method"] = json!("client_secret_basic");
    assert_eq!(
        refused(with_secret).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.client_spiffe_id_invalid".to_owned()
        )
    );
    // A person cannot be a workload.
    let agent = world
        .created(
            "/agents",
            json!({ "name": "Assistant", "owners": [world.ana] }),
        )
        .await;
    let agent = agent["id"].as_str().expect("id").to_owned();
    assert_eq!(
        refused(client_body(&world.ana, EXPORT)).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "oauth.client_principal_invalid".to_owned()
        )
    );

    // One workload per identifier in the tenant (Decision 0058):
    // another client of the same service account may share it, a client
    // of another may not.
    let other = world
        .created(
            "/service-accounts",
            json!({ "name": "Nightly import", "owners": [world.ana] }),
        )
        .await;
    let other = other["id"].as_str().expect("id").to_owned();
    world.created(&clients, client_body(&account, EXPORT)).await;
    assert_eq!(
        refused(client_body(&other, EXPORT)).await,
        (
            StatusCode::CONFLICT,
            "oauth.client_spiffe_id_taken".to_owned()
        )
    );
    assert_eq!(
        refused(client_body(&agent, EXPORT)).await,
        (
            StatusCode::CONFLICT,
            "oauth.client_spiffe_id_taken".to_owned()
        )
    );
    let sharing = world.created(&clients, client_body(&account, EXPORT)).await;
    let sharing = sharing["id"].as_str().expect("id").to_owned();
    let (status, answer) = world
        .admin(
            Method::PATCH,
            &format!("/clients/{sharing}"),
            Some(json!({ "authentication_method": "client_secret_basic" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    let second = world.created(&clients, client_body(&other, IMPORT)).await;
    let second = second["id"].as_str().expect("id").to_owned();
    let (status, answer) = world
        .admin(
            Method::PATCH,
            &format!("/clients/{second}"),
            Some(json!({ "spiffe_id": EXPORT })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(answer["code"], "oauth.client_spiffe_id_taken");
}

#[tokio::test]
async fn existing_bindings_cannot_use_their_old_secret_and_can_be_migrated() {
    let world = world().await;
    let (application, account) = exports_and_a_service_account(&world).await;
    let clients = format!("/applications/{application}/clients");
    let mut body = client_body(&account, EXPORT);
    body["authentication_method"] = json!("client_secret_post");
    body.as_object_mut()
        .expect("client object")
        .remove("spiffe_id");
    let (status, _) = world
        .admin(Method::POST, &clients, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    body.as_object_mut()
        .expect("client object")
        .remove("principal");
    let client = world.created(&clients, body).await;
    let id = client["id"].as_str().expect("id");
    let secret = client["client_secret"].as_str().expect("client_secret");
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", id),
        ("client_secret", secret),
    ];
    assert_eq!(world.oauth("acme", "token", &pairs).await.0, StatusCode::OK);
    // Simulate a binding made before the upgrade, retaining its working secret.
    let updated = sqlx::query(
        "UPDATE oauth.client SET principal_id = $1::text::uuid WHERE id = $2::text::uuid",
    )
    .bind(&account)
    .bind(id)
    .execute(world.database.owner())
    .await
    .expect("seed a legacy binding");
    assert_eq!(updated.rows_affected(), 1);
    let (status, error) = world.oauth("acme", "token", &pairs).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(error["error"], "invalid_client");
    let (status, result) = world
        .admin(
            Method::PATCH,
            &format!("/clients/{id}"),
            Some(json!({"authentication_method":"spiffe_jwt","spiffe_id":EXPORT})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["principal"], account);
    assert_eq!(result["spiffe_id"], EXPORT);
    assert_eq!(
        world.oauth("acme", "token", &pairs).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn cutover_revokes_old_workload_tokens_and_keys_only() {
    let world = world().await;
    let (application, account) = exports_and_a_service_account(&world).await;
    let client = world
        .created(
            &format!("/applications/{application}/clients"),
            client_body(&account, EXPORT),
        )
        .await;
    let agent = world
        .created("/agents", json!({"name":"Assistant","owners":[world.ana]}))
        .await;
    let (key, _) =
        support::legacy_key(&world.database, &world.tenant, &account, "users:read", None).await;
    let pool = world.database.owner();
    for (token, principal) in [
        ("service", Some(account.as_str())),
        ("delegated", agent["id"].as_str()),
        ("person", Some(world.ana.as_str())),
        ("application", None),
    ] {
        sqlx::query(
            "INSERT INTO oauth.access_token (tenant_id,token_id,client_id,principal_id,expires_at)
                   VALUES ($1,$2,$3::text::uuid,$4::text::uuid,now()+interval '5 minutes')",
        )
        .bind(world.tenant.tenant_id().as_uuid())
        .bind(token)
        .bind(client["id"].as_str().expect("id"))
        .bind(principal)
        .execute(pool)
        .await
        .expect("old access token");
    }
    let mut tx = pool.begin().await.expect("begin migration");
    sqlx::raw_sql(include_str!("../../../migrations/0209_workload_spiffe.sql"))
        .execute(&mut *tx)
        .await
        .expect("apply migration");
    tx.commit().await.expect("commit migration");
    let revoked: Vec<String> = sqlx::query_scalar(
        "SELECT token_id FROM oauth.access_token WHERE revoked_at IS NOT NULL ORDER BY token_id",
    )
    .fetch_all(pool)
    .await
    .expect("read workload tokens");
    assert_eq!(revoked, ["delegated", "service"]);
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM credential.api_key WHERE id=$1::text::uuid",
    )
    .bind(key)
    .fetch_one(pool)
    .await
    .expect("read key revocation");
    assert!(revoked);
    let protected:bool = sqlx::query_scalar("SELECT bool_and(relforcerowsecurity) FROM pg_class WHERE oid IN ('identity.user'::regclass,'oauth.access_token'::regclass,'credential.api_key'::regclass)").fetch_one(pool).await.expect("check forced row security");
    assert!(protected);
}
