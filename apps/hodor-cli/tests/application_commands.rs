//! The commands for applications, clients and resource servers, run as
//! the real binary against a real database.

use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

fn run(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .output()
        .expect("the command-line tool should run")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// What a command printed after `prefix ` on its first line that has it.
fn value(output: &Output, prefix: &str) -> String {
    text(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{prefix} ")))
        .unwrap_or_else(|| panic!("no `{prefix}` in {output:?}"))
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn an_operator_registers_an_application_with_a_client_and_a_resource_server() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");

    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    assert!(added.status.success(), "{added:?}");
    let application = value(&added, "application");
    let listed = run(&database, &["application", "list", "--tenant", "acme"]);
    assert_eq!(
        text(&listed.stdout),
        format!("{application} enabled first-party Billing")
    );

    let client = run(
        &database,
        &[
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--grant",
            "refresh_token",
            "--redirect-uri",
            "https://billing.example.com/callback",
            "--scope",
            "openid",
        ],
    );
    assert!(client.status.success(), "{client:?}");
    let client_id = value(&client, "client");
    let first = value(&client, "secret");
    assert!(first.starts_with("hodor_cs_"), "{client:?}");
    assert!(text(&client.stdout).contains("\nexpires "));

    let clients = run(
        &database,
        &[
            "client",
            "list",
            "--tenant",
            "acme",
            "--application",
            &application,
        ],
    );
    assert_eq!(
        text(&clients.stdout),
        format!("{client_id} enabled confidential client_secret_basic Billing web site")
    );
    // The list never shows a secret.
    assert!(!text(&clients.stdout).contains(&first));

    let rotated = run(
        &database,
        &[
            "client",
            "rotate-secret",
            "--tenant",
            "acme",
            "--id",
            &client_id,
            "--keep-previous-days",
            "0",
        ],
    );
    assert!(rotated.status.success(), "{rotated:?}");
    let second = value(&rotated, "secret");
    assert!(second.starts_with("hodor_cs_"));
    assert_ne!(first, second);

    let disabled = run(
        &database,
        &["client", "disable", "--tenant", "acme", "--id", &client_id],
    );
    assert_eq!(
        text(&disabled.stdout),
        format!("client {client_id} disabled")
    );

    let server = run(
        &database,
        &[
            "resource-server",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--audience",
            "https://api.billing.example.com",
            "--name",
            "Billing interface",
            "--scope",
            "invoices:read=Read your invoices",
            "--scope",
            "invoices:write",
        ],
    );
    assert!(server.status.success(), "{server:?}");
    let servers = run(&database, &["resource-server", "list", "--tenant", "acme"]);
    assert!(
        text(&servers.stdout).ends_with(
            "https://api.billing.example.com Billing interface [invoices:read invoices:write]"
        ),
        "{servers:?}"
    );

    let disabled = run(
        &database,
        &[
            "application",
            "disable",
            "--tenant",
            "acme",
            "--id",
            &application,
        ],
    );
    assert_eq!(
        text(&disabled.stdout),
        format!("application {application} disabled")
    );
}

#[tokio::test]
async fn what_the_oauth_context_refuses_the_tool_refuses_with_the_same_code() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
        ],
    );
    let application = value(&added, "application");
    // Third party unless said.
    let listed = run(&database, &["application", "list", "--tenant", "acme"]);
    assert!(text(&listed.stdout).contains(" third-party "));

    let public_with_a_secret = run(
        &database,
        &[
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Mobile",
            "--type",
            "public",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "com.example.billing:/callback",
            "--method",
            "client_secret_post",
        ],
    );
    assert!(!public_with_a_secret.status.success());
    assert!(
        text(&public_with_a_secret.stderr).contains("oauth.client_authentication_method_invalid"),
        "{public_with_a_secret:?}"
    );

    let unknown_tenant = run(&database, &["application", "list", "--tenant", "nowhere"]);
    assert!(!unknown_tenant.status.success());
    assert!(text(&unknown_tenant.stderr).contains("tenant.not_found"));

    let unknown_client = run(
        &database,
        &[
            "client",
            "enable",
            "--tenant",
            "acme",
            "--id",
            "not-a-client",
        ],
    );
    assert!(!unknown_client.status.success());
    assert!(text(&unknown_client.stderr).contains("oauth.client_not_found"));
}

#[tokio::test]
async fn a_client_is_given_a_back_channel_logout_address_checked_as_the_server_checks_it() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |address: &str, development_hosts: &str| {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args([
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Billing web site",
                "--type",
                "confidential",
                "--grant",
                "authorization_code",
                "--redirect-uri",
                "https://billing.example.com/callback",
                "--backchannel-logout-uri",
                address,
                "--backchannel-logout-session-required",
            ])
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", development_hosts)
            .output()
            .expect("the command-line tool should run")
    };

    // An address on this machine is refused, unless it is one of the
    // development exception, as the server has it.
    let refused = client("https://localhost/logout", "");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_backchannel_logout_uri_forbidden"),
        "{refused:?}"
    );
    let made = client("http://relay:8080/logout", "relay:8080");
    assert!(made.status.success(), "{made:?}");
    let id = value(&made, "client");
    let stored: (Option<String>, bool) = sqlx::query_as(
        "SELECT backchannel_logout_uri, backchannel_logout_session_required
         FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(stored, (Some("http://relay:8080/logout".to_owned()), true));
}

#[tokio::test]
async fn a_client_is_given_a_key_set_address_checked_and_not_fetched() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |method: &str, address: &str, development_hosts: &str| {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args([
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Billing web site",
                "--type",
                "confidential",
                "--grant",
                "authorization_code",
                "--redirect-uri",
                "https://billing.example.com/callback",
                "--method",
                method,
                "--jwks-uri",
                address,
            ])
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", development_hosts)
            .output()
            .expect("the command-line tool should run")
    };

    let refused = client("private_key_jwt", "https://localhost/jwks", "");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_jwks_uri_forbidden"),
        "{refused:?}"
    );
    // A confidential client with a secret may have an address too: its keys
    // there are the ones answers are encrypted to.
    let secret = client(
        "client_secret_basic",
        "http://127.0.0.1:9/jwks",
        "127.0.0.1:9",
    );
    assert!(secret.status.success(), "{secret:?}");
    assert!(text(&secret.stdout).contains("secret"), "{secret:?}");
    // Nothing listens at the development exception's address: the address
    // is checked, and not fetched.
    let made = client("private_key_jwt", "http://127.0.0.1:9/jwks", "127.0.0.1:9");
    assert!(made.status.success(), "{made:?}");
    assert!(
        !text(&made.stdout).contains("secret"),
        "a client with keys gets no secret: {made:?}"
    );
    let id = value(&made, "client");
    let stored: Option<String> =
        sqlx::query_scalar("SELECT jwks_uri FROM oauth.client WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(stored.as_deref(), Some("http://127.0.0.1:9/jwks"));
}

#[tokio::test]
async fn a_client_asks_for_its_answers_encrypted_to_its_key_set_address() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |encryption: &[&str]| {
        let mut args = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
            "--jwks-uri",
            "http://127.0.0.1:9/jwks",
        ];
        args.extend_from_slice(encryption);
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args(args)
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", "127.0.0.1:9")
            .output()
            .expect("the command-line tool should run")
    };

    let refused = client(&["--authorization-encrypted-response-alg", "RSA1_5"]);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_encryption_invalid"),
        "{refused:?}"
    );
    let made = client(&[
        "--authorization-encrypted-response-alg",
        "ECDH-ES+A256KW",
        "--authorization-encrypted-response-enc",
        "A256GCM",
        "--userinfo-encrypted-response-alg",
        "RSA-OAEP-256",
        "--introspection-encrypted-response-alg",
        "ECDH-ES",
        "--introspection-encrypted-response-enc",
        "A128GCM",
    ]);
    assert!(made.status.success(), "{made:?}");
    let id = value(&made, "client");
    // Three pairs of algorithm and content encryption, as stored.
    type Stored = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let stored: Stored = sqlx::query_as(
        "SELECT authorization_encrypted_response_alg, authorization_encrypted_response_enc,
                    userinfo_encrypted_response_alg, userinfo_encrypted_response_enc,
                    introspection_encrypted_response_alg, introspection_encrypted_response_enc
             FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(
        stored,
        (
            Some("ECDH-ES+A256KW".to_owned()),
            Some("A256GCM".to_owned()),
            Some("RSA-OAEP-256".to_owned()),
            Some("A128CBC-HS256".to_owned()),
            Some("ECDH-ES".to_owned()),
            Some("A128GCM".to_owned()),
        ),
        "the default content encryption written"
    );
}

#[tokio::test]
async fn a_client_is_given_the_origins_a_browser_calls_from() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |origins: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing in the browser",
            "--type",
            "public",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        for origin in origins {
            arguments.extend(["--allowed-origin", origin]);
        }
        run(&database, &arguments)
    };

    // A path, or a pattern, is refused.
    for refused in [
        client(&["https://billing.example.com/"]),
        client(&["https://*.example.com"]),
    ] {
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr).contains("oauth.client_allowed_origin_invalid"),
            "{refused:?}"
        );
    }
    let made = client(&["HTTPS://Billing.Example.com", "http://127.0.0.1:5173"]);
    assert!(made.status.success(), "{made:?}");
    let id = value(&made, "client");
    let stored: (Vec<String>,) =
        sqlx::query_as("SELECT allowed_origins FROM oauth.client WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(
        stored.0,
        ["https://billing.example.com", "http://127.0.0.1:5173"]
    );
}

#[tokio::test]
async fn a_client_is_given_a_front_channel_logout_address_on_its_own_site() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |address: &str| {
        run(
            &database,
            &[
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Billing web site",
                "--type",
                "public",
                "--grant",
                "authorization_code",
                "--redirect-uri",
                "https://billing.example.com/callback",
                "--frontchannel-logout-uri",
                address,
                "--frontchannel-logout-session-required",
            ],
        )
    };

    // Another site than the redirect address's is refused.
    let refused = client("https://evil.example.net/logout");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_frontchannel_logout_uri_invalid"),
        "{refused:?}"
    );
    let made = client("https://billing.example.com/frontchannel-logout");
    assert!(made.status.success(), "{made:?}");
    let id = value(&made, "client");
    let stored: (Option<String>, bool) = sqlx::query_as(
        "SELECT frontchannel_logout_uri, frontchannel_logout_session_required
         FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(
        stored,
        (
            Some("https://billing.example.com/frontchannel-logout".to_owned()),
            true
        )
    );
}

/// Answers every request on a port of this machine with `body` as JSON,
/// as a sector identifier address would; answers the address.
fn sector_document(body: &'static str) -> String {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("127.0.0.1:{}", address.port())
}

#[tokio::test]
async fn a_client_is_made_pairwise_and_its_sector_identifier_address_fetched() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let host = sector_document(
        r#"["https://billing.example.com/callback", "https://billing.example.net/callback"]"#,
    );
    let client = |extra: &[&str], development_hosts: &str| {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args([
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Billing web site",
                "--type",
                "confidential",
                "--grant",
                "authorization_code",
                "--redirect-uri",
                "https://billing.example.com/callback",
                "--redirect-uri",
                "https://billing.example.net/callback",
                "--subject-type",
                "pairwise",
            ])
            .args(extra)
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", development_hosts)
            .output()
            .expect("the command-line tool should run")
    };
    // Two hosts and no address: no sector.
    let refused = client(&[], "");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_sector_identifier_uri_required"),
        "{refused:?}"
    );
    // An address on this machine, outside the development exception.
    let address = format!("http://{host}/redirect_uris.json");
    let refused = client(&["--sector-identifier-uri", &address], "");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_sector_identifier_uri_"),
        "{refused:?}"
    );
    // Fetched with the development exception, and listing both addresses.
    let made = client(&["--sector-identifier-uri", &address], &host);
    assert!(made.status.success(), "{made:?}");
    let id = value(&made, "client");
    let stored: (String, Option<String>) = sqlx::query_as(
        "SELECT subject_type, sector_identifier_uri FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(stored, ("pairwise".to_owned(), Some(address)));
    // An unknown subject type is refused with the context's code.
    let unknown = Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args([
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
            "--subject-type",
            "secret",
        ])
        .env("HODOR_DATABASE_URL", database.app_url())
        .output()
        .expect("the command-line tool should run");
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("oauth.client_subject_type_invalid"));
}

#[tokio::test]
async fn a_client_is_told_how_it_signs_its_request_objects() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |extra: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        arguments.extend_from_slice(extra);
        run(&database, &arguments)
    };
    let stored = |id: String| {
        let database = &database;
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT request_object_signing_alg FROM oauth.client WHERE id = $1::uuid",
            )
            .bind(id)
            .fetch_one(database.owner())
            .await
            .expect("client")
        }
    };

    // None chosen unless given.
    let plain = client(&[]);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(stored(value(&plain, "client")).await, None);

    // `none`, as the conformance suite's clients are made.
    let unsigned = client(&["--request-object-signing-alg", "none"]);
    assert!(unsigned.status.success(), "{unsigned:?}");
    assert_eq!(
        stored(value(&unsigned, "client")).await.as_deref(),
        Some("none")
    );

    // An algorithm Hodor does not check is refused with the context's code.
    let refused = client(&["--request-object-signing-alg", "HS256"]);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_request_object_algorithm_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_client_is_told_how_its_id_tokens_userinfo_and_signed_answers_are_signed() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |extra: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        arguments.extend_from_slice(extra);
        run(&database, &arguments)
    };
    let stored = |id: String| {
        let database = &database;
        async move {
            sqlx::query_as::<_, (String, Option<String>, String, String)>(
                "SELECT id_token_algorithm, userinfo_signed_response_alg,
                        authorization_signed_response_alg, introspection_signed_response_alg
                 FROM oauth.client WHERE id = $1::uuid",
            )
            .bind(id)
            .fetch_one(database.owner())
            .await
            .expect("client")
        }
    };

    // ES256, answers in JSON and signed answers with ES256 unless given.
    let plain = client(&[]);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(
        stored(value(&plain, "client")).await,
        (
            "ES256".to_owned(),
            None,
            "ES256".to_owned(),
            "ES256".to_owned()
        )
    );

    for (id_token, userinfo, authorization, introspection) in [
        ("RS256", "PS256", "EdDSA", "ES256"),
        ("PS256", "EdDSA", "RS256", "RS256"),
        ("EdDSA", "ES256", "PS256", "EdDSA"),
        ("ES256", "RS256", "ES256", "PS256"),
    ] {
        let made = client(&[
            "--id-token-algorithm",
            id_token,
            "--userinfo-signed-response-alg",
            userinfo,
            "--authorization-signed-response-alg",
            authorization,
            "--introspection-signed-response-alg",
            introspection,
        ]);
        assert!(made.status.success(), "{made:?}");
        assert_eq!(
            stored(value(&made, "client")).await,
            (
                id_token.to_owned(),
                Some(userinfo.to_owned()),
                authorization.to_owned(),
                introspection.to_owned(),
            )
        );
    }

    // An algorithm no tenant signs with is refused with the context's code,
    // and nothing is made.
    for (option, name, code) in [
        (
            "--id-token-algorithm",
            "HS256",
            "oauth.client_id_token_algorithm_invalid",
        ),
        (
            "--userinfo-signed-response-alg",
            "none",
            "oauth.client_userinfo_algorithm_invalid",
        ),
        (
            "--userinfo-signed-response-alg",
            "ES384",
            "oauth.client_userinfo_algorithm_invalid",
        ),
        (
            "--authorization-signed-response-alg",
            "none",
            "oauth.client_authorization_algorithm_invalid",
        ),
        (
            "--introspection-signed-response-alg",
            "none",
            "oauth.client_introspection_algorithm_invalid",
        ),
    ] {
        let refused = client(&[option, name]);
        assert!(!refused.status.success(), "{option} {name}");
        assert!(text(&refused.stderr).contains(code), "{refused:?}");
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth.client")
        .fetch_one(database.owner())
        .await
        .expect("count");
    assert_eq!(count, 5, "the refused clients were not made");
}

#[tokio::test]
async fn a_client_is_made_to_push_its_requests() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |extra: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        arguments.extend_from_slice(extra);
        run(&database, &arguments)
    };
    let stored = |id: String| {
        let database = &database;
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT require_pushed_authorization_requests FROM oauth.client WHERE id = $1::uuid",
            )
            .bind(id)
            .fetch_one(database.owner())
            .await
            .expect("client")
        }
    };
    let plain = client(&[]);
    assert!(plain.status.success(), "{plain:?}");
    assert!(!stored(value(&plain, "client")).await, "not unless asked");
    let strict = client(&["--require-pushed-authorization-requests"]);
    assert!(strict.status.success(), "{strict:?}");
    assert!(stored(value(&strict, "client")).await);
}

#[tokio::test]
async fn a_client_is_given_request_object_addresses_checked_as_the_server_checks_them() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |addresses: &[&str], development_hosts: &str| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing web site",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        for address in addresses {
            arguments.extend_from_slice(&["--request-uri", address]);
        }
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args(arguments)
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", development_hosts)
            .output()
            .expect("the command-line tool should run")
    };

    // An address on this machine is refused, unless it is one of the
    // development exception, as the server has it; one without a path is
    // refused whatever it leads to.
    let refused = client(&["https://localhost/requests/"], "");
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_request_uri_forbidden"),
        "{refused:?}"
    );
    let refused = client(&["http://relay:8080"], "relay:8080");
    assert!(
        text(&refused.stderr).contains("oauth.client_request_uri_invalid"),
        "{refused:?}"
    );
    let made = client(
        &[
            "http://relay:8080/requests/",
            "http://relay:8080/object.jwt",
        ],
        "relay:8080",
    );
    assert!(made.status.success(), "{made:?}");
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT request_uris FROM oauth.client WHERE id = $1::uuid")
            .bind(value(&made, "client"))
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(
        stored,
        [
            "http://relay:8080/requests/",
            "http://relay:8080/object.jwt"
        ]
    );
}

#[tokio::test]
async fn a_client_is_given_the_response_types_it_is_answered_with() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |types: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing in the browser",
            "--type",
            "public",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
        ];
        for kind in types {
            arguments.extend(["--response-type", kind]);
        }
        run(&database, &arguments)
    };
    let stored = |id: String| {
        let database = &database;
        async move {
            let types: Vec<String> =
                sqlx::query_scalar("SELECT response_types FROM oauth.client WHERE id = $1::uuid")
                    .bind(id)
                    .fetch_one(database.owner())
                    .await
                    .expect("client");
            types
        }
    };

    // `code` alone unless given.
    let plain = client(&[]);
    assert!(plain.status.success(), "{plain:?}");
    assert_eq!(stored(value(&plain, "client")).await, ["code"]);

    // Given once per type, a type of two words in either order.
    let every = client(&["id_token", "id_token code", "none"]);
    assert!(every.status.success(), "{every:?}");
    assert_eq!(
        stored(value(&every, "client")).await,
        ["id_token", "code id_token", "none"]
    );

    // A type that returns an access token is refused with the context's
    // code.
    let refused = client(&["id_token token"]);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_response_types_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_client_is_marked_for_access_tokens_through_the_browser() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |more: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing in the browser",
            "--type",
            "public",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://billing.example.com/callback",
            "--response-type",
            "code",
            "--response-type",
            "id_token token",
        ];
        arguments.extend_from_slice(more);
        run(&database, &arguments)
    };

    // Without the mark, a type that returns an access token is refused.
    let refused = client(&[]);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("oauth.client_response_types_invalid"),
        "{refused:?}"
    );
    // A scope of the mark needs the mark.
    let alone = client(&["--browser-access-token-scope", "groups"]);
    assert!(!alone.status.success(), "{alone:?}");

    let marked = client(&[
        "--browser-access-tokens",
        "--browser-access-token-scope",
        "groups",
    ]);
    assert!(marked.status.success(), "{marked:?}");
    let id = value(&marked, "client");
    let (types, mark): (Vec<String>, serde_json::Value) = sqlx::query_as(
        "SELECT response_types, browser_access_tokens FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(types, ["code", "id_token token"]);
    assert_eq!(mark["scopes"], serde_json::json!(["groups"]));
    assert_eq!(
        mark["marked_by"],
        serde_json::json!({ "kind": "system" }),
        "set by Hodor itself, for the operator"
    );
    assert!(mark["marked_at"].is_string());

    // The mark asks for no refresh token.
    let refresh = client(&[
        "--browser-access-tokens",
        "--browser-access-token-scope",
        "offline_access",
    ]);
    assert!(!refresh.status.success());
    assert!(
        text(&refresh.stderr).contains("oauth.client_browser_access_tokens_invalid"),
        "{refresh:?}"
    );
    // Nor is a client that requires DPoP proofs marked: the browser brings
    // no proof.
    let key_bound = client(&["--browser-access-tokens", "--dpop-bound-tokens"]);
    assert!(!key_bound.status.success());
    assert!(
        text(&key_bound.stderr).contains("oauth.client_browser_access_tokens_invalid"),
        "{key_bound:?}"
    );
}

#[tokio::test]
async fn a_client_may_require_dpop_proofs() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Billing",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let bound = run(
        &database,
        &[
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing on the phone",
            "--type",
            "public",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "com.example.billing:/callback",
            "--dpop-bound-tokens",
        ],
    );
    assert!(bound.status.success(), "{bound:?}");
    let id = value(&bound, "client");
    let required: bool =
        sqlx::query_scalar("SELECT dpop_bound_access_tokens FROM oauth.client WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert!(required);
}

#[tokio::test]
async fn a_client_may_ask_for_a_sign_in_through_the_backchannel() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Call centre",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |extra: &[&str]| {
        let mut args = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Call centre desk",
            "--type",
            "confidential",
            "--grant",
            "urn:openid:params:grant-type:ciba",
            "--scope",
            "openid",
        ];
        args.extend_from_slice(extra);
        run(&database, &args)
    };
    let added = client(&["--backchannel-signing-alg", "PS256"]);
    assert!(added.status.success(), "{added:?}");
    let id = value(&added, "client");
    let (mode, algorithm): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT backchannel_token_delivery_mode, backchannel_authentication_request_signing_alg
         FROM oauth.client WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(database.owner())
    .await
    .expect("client");
    assert_eq!(mode.as_deref(), Some("poll"));
    assert_eq!(algorithm.as_deref(), Some("PS256"));
    let unsigned = client(&["--backchannel-signing-alg", "none"]);
    assert!(!unsigned.status.success());
    assert!(
        text(&unsigned.stderr).contains("oauth.client_backchannel_authentication_invalid"),
        "{unsigned:?}"
    );

    // Ping and push name where the client is notified, checked by the
    // guarded client: a private network is refused, unless it is one of the
    // development exception.
    let notified = |mode: &str, address: &str, development_hosts: &str| {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args([
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Call centre desk",
                "--type",
                "confidential",
                "--grant",
                "urn:openid:params:grant-type:ciba",
                "--scope",
                "openid",
                "--backchannel-delivery-mode",
                mode,
                "--backchannel-notification-endpoint",
                address,
            ])
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", development_hosts)
            .output()
            .expect("the command-line tool should run")
    };
    for private in ["https://10.0.0.7/notify", "https://localhost/notify"] {
        let refused = notified("ping", private, "");
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr)
                .contains("oauth.client_backchannel_notification_endpoint_forbidden"),
            "{refused:?}"
        );
    }
    let without = client(&["--backchannel-delivery-mode", "push"]);
    assert!(!without.status.success(), "push needs an endpoint");
    assert!(
        text(&without.stderr).contains("oauth.client_backchannel_authentication_invalid"),
        "{without:?}"
    );
    for mode in ["ping", "push"] {
        let made = notified(mode, "http://desk:8080/notify", "desk:8080");
        assert!(made.status.success(), "{made:?}");
        let id = value(&made, "client");
        let stored: (Option<String>, Option<String>) = sqlx::query_as(
            "SELECT backchannel_token_delivery_mode, backchannel_client_notification_endpoint
             FROM oauth.client WHERE id = $1::uuid",
        )
        .bind(&id)
        .fetch_one(database.owner())
        .await
        .expect("client");
        assert_eq!(
            stored,
            (
                Some(mode.to_owned()),
                Some("http://desk:8080/notify".to_owned())
            )
        );
    }
}

#[tokio::test]
async fn a_client_may_be_held_to_the_fapi_2_0_security_profile() {
    let database = TestDatabase::start().await;
    let created = run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        &database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Bank",
            "--first-party",
        ],
    );
    let application = value(&added, "application");
    let client = |more: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Open banking",
            "--type",
            "confidential",
            "--grant",
            "authorization_code",
            "--redirect-uri",
            "https://bank.example.com/callback",
            "--method",
            "private_key_jwt",
            "--id-token-algorithm",
            "PS256",
            "--require-pushed-authorization-requests",
        ];
        arguments.extend_from_slice(more);
        run(&database, &arguments)
    };

    // A client that would break a rule is not made, and the rule is named.
    let unbound = client(&["--security-profile", "fapi2_security"]);
    assert!(!unbound.status.success());
    let said = text(&unbound.stderr);
    assert!(
        said.contains("oauth.client_security_profile_unkept") && said.contains("binds its tokens"),
        "{unbound:?}"
    );
    let unknown = client(&["--dpop-bound-tokens", "--security-profile", "fapi2"]);
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("oauth.client_security_profile_invalid"),
        "{unknown:?}"
    );

    let held = client(&[
        "--dpop-bound-tokens",
        "--security-profile",
        "fapi2_security",
    ]);
    assert!(held.status.success(), "{held:?}");
    let id = value(&held, "client");
    let profile: Option<String> =
        sqlx::query_scalar("SELECT security_profile FROM oauth.client WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(profile.as_deref(), Some("fapi2_security"));

    // FAPI 2.0 Message Signing keeps the same rules, and is stored by name.
    let unbound = client(&["--security-profile", "fapi2_message_signing"]);
    assert!(!unbound.status.success());
    assert!(
        text(&unbound.stderr).contains("binds its tokens"),
        "{unbound:?}"
    );
    let signing = client(&[
        "--dpop-bound-tokens",
        "--security-profile",
        "fapi2_message_signing",
    ]);
    assert!(signing.status.success(), "{signing:?}");
    let id = value(&signing, "client");
    let profile: Option<String> =
        sqlx::query_scalar("SELECT security_profile FROM oauth.client WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(profile.as_deref(), Some("fapi2_message_signing"));

    // FAPI 1.0 Advanced: its tokens bound to its certificate, whatever the
    // way it proves who it is, and answered with `code id_token`.
    let unbound = client(&[
        "--response-type",
        "code id_token",
        "--security-profile",
        "fapi1_advanced",
    ]);
    assert!(!unbound.status.success());
    assert!(
        text(&unbound.stderr).contains("binds its tokens to its certificate"),
        "{unbound:?}"
    );
    let advanced = client(&[
        "--bound-tokens",
        "--response-type",
        "code id_token",
        "--security-profile",
        "fapi1_advanced",
    ]);
    assert!(advanced.status.success(), "{advanced:?}");
    let profile: Option<String> =
        sqlx::query_scalar("SELECT security_profile FROM oauth.client WHERE id = $1::uuid")
            .bind(value(&advanced, "client"))
            .fetch_one(database.owner())
            .await
            .expect("client");
    assert_eq!(profile.as_deref(), Some("fapi1_advanced"));
}
