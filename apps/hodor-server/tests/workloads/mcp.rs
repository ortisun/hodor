//! Real MCP checks with Hodor-issued tokens and a native role binding.
use super::*;
use reqwest::{RequestBuilder, Response};

const RESOURCE: &str = "https://login.example.com/tenants/acme/mcp";
const PATH: &str = "/tenants/acme/mcp";

fn post(world: &World, body: &Value) -> RequestBuilder {
    Client::new()
        .post(format!("{}{PATH}", world.server.base))
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-11-25")
        .json(body)
}

async fn result(response: Response) -> Value {
    let status = response.status();
    let body: Value = response.json().await.expect("JSON");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 17);
    assert!(body.get("error").is_none(), "{body}");
    body["result"].clone()
}

fn call(name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

async fn setup() -> (World, String, String) {
    let world = configured_world(&[
        ("HODOR_MCP_ENABLED", "true"),
        ("HODOR_PUBLIC_URL", "https://login.example.com"),
    ])
    .await;
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let (account, client, payroll) = payroll_and_its_service_account(&world).await;
    let (status, token) = world.token(&client).await;
    assert_eq!(status, StatusCode::OK);
    let wrong = post(&world, &call("hodor_whoami", json!({})))
        .bearer_auth(token["access_token"].as_str().expect("authorization token"))
        .send()
        .await
        .expect("wrong audience");
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    let app = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({"name":"Hodor MCP","first_party":true})),
        )
        .await;
    world.admin(Method::POST, "/resource-servers", Some(json!({
        "application_id":app["id"],"audience":RESOURCE,"name":"Hodor MCP",
        "scopes":[{"name":"mcp:identity","description":"Identify"},{"name":"mcp:check","description":"Check access"}]
    }))).await;
    (world, account, payroll)
}

async fn machine_token(world: &World, application: &str, principal: &str, scope: &str) -> String {
    let client = world
        .admin(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(json!({
                "name":principal, "type":"confidential","grant_types":["client_credentials"],
                "principal":principal, "spiffe_id":support::spiffe::id(principal), "allowed_scopes":["mcp:identity","mcp:check"]
            })),
        )
        .await;
    let credentials = (
        client["id"].as_str().expect("id").to_owned(),
        client["spiffe_id"].as_str().expect("SPIFFE ID").to_owned(),
    );
    let (status, issued) = world
        .oauth(
            "token",
            &credentials,
            &[
                ("grant_type", "client_credentials"),
                ("resource", RESOURCE),
                ("scope", scope),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    issued["access_token"].as_str().expect("token").to_owned()
}

#[tokio::test]
async fn service_accounts_and_agents_use_only_their_own_permissions() {
    let (world, account, payroll) = setup().await;
    let who = call("hodor_whoami", json!({}));
    let check = call(
        "hodor_check_access",
        json!({"resource_type":"invoice","resource_id":"42","action":"approve"}),
    );
    let service = machine_token(&world, &payroll, &account, "mcp:identity mcp:check").await;
    let identity = result(
        post(&world, &who)
            .bearer_auth(&service)
            .send()
            .await
            .expect("identity"),
    )
    .await;
    assert_eq!(
        identity["structuredContent"]["principal_kind"],
        "service_account"
    );
    assert_eq!(identity["structuredContent"]["subject"], account);
    assert!(!identity.to_string().contains(&service));
    let allowed = result(
        post(&world, &check)
            .bearer_auth(&service)
            .send()
            .await
            .expect("check"),
    )
    .await;
    assert_eq!(
        allowed["structuredContent"]["decision"], "ALLOW",
        "{allowed}"
    );
    let mut forged = check.clone();
    forged["params"]["arguments"]["subject"] = json!(world.ana.to_string());
    assert_eq!(
        post(&world, &forged)
            .bearer_auth(&service)
            .send()
            .await
            .expect("forged")
            .status(),
        400
    );
    let agent = world
        .admin(
            Method::POST,
            "/agents",
            Some(json!({"name":"Assistant","owners":[world.ana.to_string()]})),
        )
        .await;
    let agent = agent["id"].as_str().expect("agent");
    let check_only = machine_token(&world, &payroll, agent, "mcp:check").await;
    let tools = result(
        post(
            &world,
            &json!({"jsonrpc":"2.0","id":17,"method":"tools/list"}),
        )
        .bearer_auth(&check_only)
        .send()
        .await
        .expect("tools"),
    )
    .await;
    assert_eq!(tools["tools"].as_array().expect("tools").len(), 1);
    assert_eq!(tools["tools"][0]["name"], "hodor_check_access");
    let denied = result(
        post(&world, &check)
            .bearer_auth(&check_only)
            .send()
            .await
            .expect("denied"),
    )
    .await;
    assert_eq!(denied["structuredContent"]["decision"], "DENY");
    let forbidden = post(&world, &who)
        .bearer_auth(&check_only)
        .send()
        .await
        .expect("limited");
    assert_eq!(forbidden.status(), 403);
    assert!(
        forbidden.headers()["www-authenticate"]
            .to_str()
            .expect("challenge")
            .contains("mcp:identity")
    );
    world
        .admin(Method::POST, &format!("/agents/{agent}:disable"), None)
        .await;
    assert_eq!(
        post(&world, &check)
            .bearer_auth(&check_only)
            .send()
            .await
            .expect("disabled")
            .status(),
        401
    );
}

#[tokio::test]
async fn discovery_authentication_origin_and_protocol_version_are_checked() {
    let (world, account, payroll) = setup().await;
    let ping = json!({"jsonrpc":"2.0","id":17,"method":"ping"});
    TenantService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(world.database.app().clone())),
        Arc::new(SystemClock),
    )
    .create(
        CreateTenant {
            slug: "globex".to_owned(),
            display_name: "Globex".to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("second tenant");
    let challenge = post(&world, &ping).send().await.expect("missing");
    assert_eq!(challenge.status(), 401);
    let metadata_path = format!("/.well-known/oauth-protected-resource{PATH}");
    assert!(
        challenge.headers()["www-authenticate"]
            .to_str()
            .expect("header")
            .contains(&metadata_path)
    );
    let metadata: Value = reqwest::get(format!("{}{metadata_path}", world.server.base))
        .await
        .expect("metadata")
        .json()
        .await
        .expect("JSON");
    assert_eq!(metadata["resource"], RESOURCE);
    assert_eq!(
        metadata["authorization_servers"][0],
        "https://login.example.com/tenants/acme"
    );
    let discovery: Value = reqwest::get(format!(
        "{}/.well-known/oauth-authorization-server/tenants/acme",
        world.server.base
    ))
    .await
    .expect("issuer")
    .json()
    .await
    .expect("JSON");
    assert_eq!(discovery["issuer"], metadata["authorization_servers"][0]);
    assert_eq!(
        reqwest::get(format!("{}{PATH}", world.server.base))
            .await
            .expect("GET")
            .status(),
        405
    );
    assert_eq!(
        post(&world, &ping)
            .header("origin", "https://elsewhere.example")
            .send()
            .await
            .expect("origin")
            .status(),
        403
    );
    let token = machine_token(&world, &payroll, &account, "mcp:identity").await;
    let other = Client::new()
        .post(format!("{}/tenants/globex/mcp", world.server.base))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(&token)
        .json(&ping)
        .send()
        .await
        .expect("different tenant");
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(
        world.evaluate(&token, &account).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&world, &ping)
            .bearer_auth(&token)
            .bearer_auth(&token)
            .send()
            .await
            .expect("duplicate")
            .status(),
        401
    );
    let discover = json!({"jsonrpc":"2.0","id":17,"method":"server/discover","params":{"_meta":{
        "io.modelcontextprotocol/protocolVersion":"2026-07-28",
        "io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},
        "io.modelcontextprotocol/clientCapabilities":{}
    }}});
    let modern = |method: &str| {
        Client::new()
            .post(format!("{}{PATH}", world.server.base))
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", method)
            .bearer_auth(&token)
            .json(&discover)
    };
    let found = result(modern("server/discover").send().await.expect("discover")).await;
    assert_eq!(found["supportedVersions"][0], "2026-07-28");
    assert_eq!(
        modern("tools/call")
            .send()
            .await
            .expect("mismatch")
            .status(),
        400
    );
    for path in [
        "/t/acme/oauth2/jwks",
        "/tenants/acme/api/v1/admin/users",
        "/.well-known/oauth-protected-resource/tenants/missing/mcp",
    ] {
        assert_eq!(
            reqwest::get(format!("{}{path}", world.server.base))
                .await
                .expect("retired")
                .status(),
            404,
            "{path}"
        );
    }
}

/// The Python client is deliberately optional for the Rust test suite.
#[tokio::test]
#[ignore = "requires python3 with the MCP SDK from docs/operations/mcp.md"]
async fn official_sdk_lists_and_invokes_both_tools() {
    let (world, account, payroll) = setup().await;
    let token = machine_token(&world, &payroll, &account, "mcp:identity mcp:check").await;
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/demo/mcp_client.py"
        ))
        .env("HODOR_MCP_URL", format!("{}{PATH}", world.server.base))
        .env("HODOR_MCP_TOKEN", token)
        .output()
        .expect("Python");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("client output");
    assert!(stdout.contains(&account));
    assert!(stdout.contains("\"decision\": \"ALLOW\""));
}

#[tokio::test]
async fn a_person_signs_in_with_pkce_and_can_only_ask_about_their_own_identity() {
    use hodor_adapters_crypto::{Argon2Parameters, Argon2idHasher, HashingLimits};
    use hodor_adapters_postgres::PgPasswordStore;
    use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
    use hodor_kernel::Secret;
    use hodor_oauth::api::s256_challenge;
    const PASSWORD: &str = "a human password for this test only";
    const REDIRECT: &str = "http://127.0.0.1:8765/callback";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let (world, _, payroll) = setup().await;
    let hasher = Argon2idHasher::new(
        Argon2Parameters {
            memory_kibibytes: support::MEMORY_KIBIBYTES,
            passes: support::PASSES,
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
        Arc::new(world.database.app().clone()),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        Arc::new(SystemClock),
    )
    .set_password(
        &world.tenant,
        world.ana,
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
    let client = world
        .admin(
            Method::POST,
            &format!("/applications/{payroll}/clients"),
            Some(json!({
                "name":"Desktop","type":"public","grant_types":["authorization_code"],
                "redirect_uris":[REDIRECT],"allowed_scopes":["mcp:identity"]
            })),
        )
        .await;
    let id = client["id"].as_str().expect("client id");
    let mut browser = Browser::not_following(&world.server);
    let (_, answer) = browser.sign_in("acme", "ana@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed", "{answer}");
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", id),
            ("response_type", "code"),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
            ("scope", "mcp:identity"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/acme/oauth2/authorize?{query}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("location");
    let (base, query) = location.split_once('?').expect("query");
    assert_eq!(base, REDIRECT);
    let (_, code) = form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == "code")
        .expect("code");
    let response = Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", world.server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("client_id", id),
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", VERIFIER),
                    ("resource", RESOURCE),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("redeem");
    let tokens: Value = response.json().await.expect("tokens");
    let token = tokens["access_token"].as_str().expect("access token");
    let identity = result(
        post(&world, &call("hodor_whoami", json!({})))
            .bearer_auth(token)
            .send()
            .await
            .expect("whoami"),
    )
    .await;
    assert_eq!(identity["structuredContent"]["principal_kind"], "user");
    assert_eq!(
        identity["structuredContent"]["subject"],
        world.ana.to_string()
    );
    assert_eq!(
        post(
            &world,
            &call(
                "hodor_check_access",
                json!({"resource_type":"invoice","action":"approve"})
            )
        )
        .bearer_auth(token)
        .send()
        .await
        .expect("limited")
        .status(),
        403
    );
}

#[tokio::test]
async fn endpoint_and_discovery_are_off_by_default() {
    let world = world().await;
    let response = post(&world, &json!({})).send().await.expect("off");
    assert_eq!(response.status(), 404);
    assert_eq!(
        reqwest::get(format!(
            "{}/.well-known/oauth-protected-resource{PATH}",
            world.server.base
        ))
        .await
        .expect("off")
        .status(),
        404
    );
}

#[tokio::test]
async fn only_the_configured_tenant_advertises_metadata_documents() {
    let world = world().await;
    let url = "https://agent.example/client.json";
    let bindings = json!([{
        "tenant_id": world.tenant.tenant_id(),
        "client_id": "0194a387-2fc3-7a92-aba4-b306e93afe26",
        "document_url":url
    }])
    .to_string();
    let server = start_server_with(
        &world.database,
        &[
            ("HODOR_SECRET_KEYS", ROOT_KEY),
            ("HODOR_MCP_ENABLED", "true"),
            ("HODOR_MCP_CLIENT_DOCUMENTS", &bindings),
            ("HODOR_PUBLIC_URL", "https://login.example.com"),
        ],
    )
    .await;
    for (base, advertised) in [(&server.base, true), (&world.server.base, false)] {
        let metadata: Value = reqwest::get(format!(
            "{base}/.well-known/oauth-authorization-server/tenants/acme"
        ))
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
        assert_eq!(
            metadata["client_id_metadata_document_supported"] == true,
            advertised,
            "{metadata}"
        );
    }
    let response = Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("client_id", url),
                    ("resource", RESOURCE),
                    ("redirect_uri", "https://agent.example/callback"),
                    ("code", "invalid"),
                    ("code_verifier", "invalid"),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("token");
    let body: Value = response.json().await.expect("error");
    assert_eq!(
        body["error"], "invalid_client",
        "a document never creates a missing registration"
    );
}
