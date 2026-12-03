//! The commands for a tenant's authorities for client certificates, and a
//! client of `tls_client_auth` with a subject value, run as the real binary
//! against a real database.

use hodor_adapters_crypto::testing::certificates::{Leaf, TestAuthority};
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

/// Writes `pem` to a file of its own in the temporary folder.
fn written(name: &str, pem: &str) -> std::path::PathBuf {
    let directory =
        std::env::temp_dir().join(format!("hodor-client-authorities-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a folder");
    let file = directory.join(name);
    std::fs::write(&file, pem).expect("written");
    file
}

#[tokio::test]
async fn an_operator_adds_lists_and_removes_authorities_and_names_a_client_s_subject() {
    let database = TestDatabase::start().await;
    for slug in ["acme", "globex"] {
        let created = run(
            &database,
            &["tenant", "create", "--slug", slug, "--name", slug],
        );
        assert!(created.status.success(), "{created:?}");
    }
    let company = TestAuthority::root("Example Corp");
    let file = written("company.pem", &company.pem());
    let path = file.to_str().expect("a path");
    let add = |tenant: &str, name: &str, path: &str| {
        run(
            &database,
            &[
                "client-certificate-authority",
                "add",
                "--tenant",
                tenant,
                "--name",
                name,
                "--certificate",
                path,
            ],
        )
    };
    let authority = value(&add("acme", "Example Corp", path), "authority");
    refused(
        &add("acme", "Example Corp again", path),
        "oauth.client_certificate_authority_taken",
    );
    let leaf = written(
        "leaf.pem",
        &company.issue_pem(&Leaf::dns("billing.example.com")),
    );
    refused(
        &add("acme", "A leaf", leaf.to_str().expect("a path")),
        "oauth.client_certificate_authority_invalid",
    );
    let listed = run(
        &database,
        &["client-certificate-authority", "list", "--tenant", "acme"],
    );
    assert!(listed.status.success(), "{listed:?}");
    assert!(text(&listed.stdout).starts_with(&authority), "{listed:?}");
    assert!(
        text(&listed.stdout).contains("CN=Example Corp"),
        "{listed:?}"
    );

    // Another tenant sees none of it, cannot remove it, and may add the same
    // authority for itself.
    let elsewhere = run(
        &database,
        &["client-certificate-authority", "list", "--tenant", "globex"],
    );
    assert_eq!(text(&elsewhere.stdout), "", "{elsewhere:?}");
    refused(
        &run(
            &database,
            &[
                "client-certificate-authority",
                "remove",
                "--tenant",
                "globex",
                "--id",
                &authority,
            ],
        ),
        "oauth.client_certificate_authority_not_found",
    );
    value(&add("globex", "Example Corp", path), "authority");

    // A client of `tls_client_auth` named by a DNS name, and one naming two
    // members, refused.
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
    let client = |extra: &[&str]| {
        let mut arguments = vec![
            "client",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--name",
            "Billing server",
            "--type",
            "confidential",
            "--method",
            "tls_client_auth",
            "--grant",
            "client_credentials",
        ];
        arguments.extend_from_slice(extra);
        run(&database, &arguments)
    };
    let made = client(&["--tls-client-auth-san-dns", "billing.example.com"]);
    let id = value(&made, "client");
    assert!(!text(&made.stdout).contains("secret"), "{made:?}");
    refused(
        &client(&[
            "--tls-client-auth-san-dns",
            "billing.example.com",
            "--tls-client-auth-subject-dn",
            "CN=billing",
        ]),
        "oauth.client_certificate_subject_invalid",
    );
    refused(
        &client(&["--tls-client-auth-san-ip", "not an address"]),
        "oauth.client_certificate_subject_invalid",
    );
    assert!(!id.is_empty());

    let removed = run(
        &database,
        &[
            "client-certificate-authority",
            "remove",
            "--tenant",
            "acme",
            "--id",
            &authority,
        ],
    );
    assert!(removed.status.success(), "{removed:?}");
    let listed = run(
        &database,
        &["client-certificate-authority", "list", "--tenant", "acme"],
    );
    assert_eq!(text(&listed.stdout), "", "{listed:?}");
}
