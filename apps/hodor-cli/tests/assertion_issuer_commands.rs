//! The commands for a tenant's issuers of assertions for the JWT bearer
//! grant, run as the real binary against a real database.

use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

fn run(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_PUBLIC_URL", "https://auth.example")
        .env_remove("HODOR_OUTBOUND_DEVELOPMENT_HOSTS")
        .output()
        .expect("the command-line tool should run")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// The first word after `prefix ` on the first line that has it.
fn value(output: &Output, prefix: &str) -> String {
    assert!(output.status.success(), "{output:?}");
    text(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{prefix} ")))
        .unwrap_or_else(|| panic!("no `{prefix}` in {output:?}"))
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn refused(output: &Output, code: &str) {
    assert!(!output.status.success(), "{output:?}");
    assert!(text(&output.stderr).contains(code), "{output:?}");
}

const KEY: &str = r#"{"kty":"EC","crv":"P-256","kid":"ci-1","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

#[tokio::test]
async fn an_operator_names_lists_and_removes_issuers_of_assertions() {
    let database = TestDatabase::start().await;
    for slug in ["acme", "globex"] {
        let created = run(
            &database,
            &["tenant", "create", "--slug", slug, "--name", slug],
        );
        assert!(created.status.success(), "{created:?}");
    }
    let bootstrapped = run(
        &database,
        &[
            "admin",
            "bootstrap",
            "--tenant",
            "acme",
            "--email",
            "ana@example.com",
        ],
    );
    assert!(bootstrapped.status.success(), "{bootstrapped:?}");
    let (ana,): (sqlx::types::Uuid,) = sqlx::query_as(
        "SELECT user_id FROM identity.user_identifier WHERE value_normalized = 'ana@example.com'",
    )
    .fetch_one(database.owner())
    .await
    .expect("the person");
    let made = run(
        &database,
        &[
            "service-account",
            "create",
            "--tenant",
            "acme",
            "--name",
            "Nightly export",
            "--owner",
            &ana.to_string(),
        ],
    );
    assert!(made.status.success(), "{made:?}");
    let export = text(&made.stdout)
        .split_whitespace()
        .nth(1)
        .expect("the service account")
        .to_owned();
    let application = value(
        &run(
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
        ),
        "application",
    );
    let client = value(
        &run(
            &database,
            &[
                "client",
                "add",
                "--tenant",
                "acme",
                "--application",
                &application,
                "--name",
                "Pipeline",
                "--type",
                "confidential",
                "--grant",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "--scope",
                "invoices:read",
            ],
        ),
        "client",
    );

    let add = |tenant: &str, issuer: &str, extra: &[&str]| {
        let mut arguments = vec![
            "assertion-issuer",
            "add",
            "--tenant",
            tenant,
            "--issuer",
            issuer,
            "--name",
            "Continuous integration",
            "--client",
            &client,
            "--scope",
            "invoices:read",
        ];
        arguments.extend_from_slice(extra);
        run(&database, &arguments)
    };
    let binding = format!("repo:acme/billing={export}");
    refused(
        &add(
            "acme",
            "https://ci.example.com",
            &[
                "--key",
                KEY,
                "--subject-rule",
                "workload_bindings",
                "--binding",
                &binding,
            ],
        ),
        "oauth.assertion_issuer_subject_invalid",
    );
    let issuer = value(
        &add(
            "acme",
            "https://ci.example.com",
            &["--key", KEY, "--subject-rule", "user_id"],
        ),
        "issuer",
    );
    refused(
        &add(
            "acme",
            "https://ci.example.com",
            &["--key", KEY, "--subject-rule", "user_id"],
        ),
        "oauth.assertion_issuer_taken",
    );
    // Never the tenant's own issuer, never keys and an address together,
    // and never an address that leads somewhere Hodor may not call.
    refused(
        &add(
            "acme",
            "https://auth.example/tenants/acme",
            &["--key", KEY, "--subject-rule", "user_id"],
        ),
        "oauth.assertion_issuer_invalid",
    );
    refused(
        &add(
            "acme",
            "https://other.example.com",
            &[
                "--key",
                KEY,
                "--jwks-uri",
                "https://other.example.com/jwks",
                "--subject-rule",
                "user_id",
            ],
        ),
        "oauth.assertion_issuer_invalid",
    );
    refused(
        &add(
            "acme",
            "https://inside.example.com",
            &[
                "--jwks-uri",
                "https://127.0.0.1/jwks",
                "--subject-rule",
                "user_id",
            ],
        ),
        "oauth.client_jwks_uri_forbidden",
    );
    // A workload binding cannot name a person either.
    let person = format!("repo:acme/other={ana}");
    refused(
        &add(
            "acme",
            "https://other.example.com",
            &[
                "--key",
                KEY,
                "--subject-rule",
                "workload_bindings",
                "--binding",
                &person,
            ],
        ),
        "oauth.assertion_issuer_subject_invalid",
    );

    let listed = run(&database, &["assertion-issuer", "list", "--tenant", "acme"]);
    assert!(listed.status.success(), "{listed:?}");
    let said = text(&listed.stdout);
    assert!(said.starts_with(&issuer), "{listed:?}");
    assert!(
        said.contains("https://ci.example.com keys 1 user_id"),
        "{listed:?}"
    );

    // Another tenant sees none of it, cannot remove it, and cannot name a
    // client of another tenant.
    let elsewhere = run(
        &database,
        &["assertion-issuer", "list", "--tenant", "globex"],
    );
    assert!(elsewhere.status.success(), "{elsewhere:?}");
    assert_eq!(text(&elsewhere.stdout), "", "{elsewhere:?}");
    refused(
        &run(
            &database,
            &[
                "assertion-issuer",
                "remove",
                "--tenant",
                "globex",
                "--id",
                &issuer,
            ],
        ),
        "oauth.assertion_issuer_not_found",
    );
    refused(
        &add(
            "globex",
            "https://ci.example.com",
            &["--key", KEY, "--subject-rule", "user_id"],
        ),
        "oauth.assertion_issuer_client_invalid",
    );

    let removed = run(
        &database,
        &[
            "assertion-issuer",
            "remove",
            "--tenant",
            "acme",
            "--id",
            &issuer,
        ],
    );
    assert_eq!(value(&removed, "removed"), issuer);
    let listed = run(&database, &["assertion-issuer", "list", "--tenant", "acme"]);
    assert_eq!(text(&listed.stdout), "", "{listed:?}");
}
