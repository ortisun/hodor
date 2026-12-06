//! The commands for the types of authorization details of a resource
//! server, and the types a client may ask for, run as the real binary
//! against a real database.

use hodor_adapters_postgres::testing::TestDatabase;
use sqlx::types::Uuid;
use std::path::{Path, PathBuf};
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

fn refused(output: &Output, code: &str) {
    assert!(!output.status.success(), "{output:?}");
    assert!(text(&output.stderr).contains(code), "{output:?}");
}

/// A folder of its own for the files of one test.
fn folder() -> PathBuf {
    let path = std::env::temp_dir().join(format!("hodor-details-types-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&path).expect("folder");
    path
}

fn file(folder: &Path, name: &str, contents: &str) -> String {
    let path = folder.join(name);
    std::fs::write(&path, contents).expect("written");
    path.to_string_lossy().into_owned()
}

const SCHEMA: &str = r#"{
  "type": "object",
  "required": ["instructedAmount", "creditorName"],
  "properties": {
    "instructedAmount": {
      "type": "object",
      "required": ["currency", "amount"],
      "properties": {
        "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
        "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
      }
    },
    "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 }
  }
}"#;

const SUMMARY: &str = "en=Pay {/instructedAmount/amount} {/instructedAmount/currency} to \
                       {/creditorName}";

/// A tenant, an application and its resource server; answers the
/// application's and the resource server's identifiers.
fn payments(database: &TestDatabase) -> (String, String) {
    let created = run(
        database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );
    assert!(created.status.success(), "{created:?}");
    let added = run(
        database,
        &[
            "application",
            "add",
            "--tenant",
            "acme",
            "--name",
            "Payments",
        ],
    );
    assert!(added.status.success(), "{added:?}");
    let application = value(&added, "application");
    let server = run(
        database,
        &[
            "resource-server",
            "add",
            "--tenant",
            "acme",
            "--application",
            &application,
            "--audience",
            "https://payments.example.com",
            "--name",
            "Payments interface",
        ],
    );
    assert!(server.status.success(), "{server:?}");
    let server = value(&server, "resource-server");
    (application, server)
}

fn client(database: &TestDatabase, application: &str, types: &[&str]) -> Output {
    let mut arguments = vec![
        "client",
        "add",
        "--tenant",
        "acme",
        "--application",
        application,
        "--name",
        "Shop",
        "--type",
        "confidential",
        "--grant",
        "authorization_code",
        "--redirect-uri",
        "https://shop.example.com/callback",
    ];
    for kind in types {
        arguments.extend(["--authorization-details-type", kind]);
    }
    run(database, &arguments)
}

async fn types_of_clients(database: &TestDatabase) -> Vec<Vec<String>> {
    sqlx::query_scalar("SELECT authorization_details_types FROM oauth.client ORDER BY id")
        .fetch_all(database.owner())
        .await
        .expect("clients")
}

#[tokio::test]
async fn an_operator_registers_checks_changes_and_removes_a_type_of_authorization_details() {
    let database = TestDatabase::start().await;
    let (application, server) = payments(&database);
    let files = folder();
    let schema = file(&files, "payment.schema.json", SCHEMA);

    let added = run(
        &database,
        &[
            "resource-server",
            "add-details-type",
            "--tenant",
            "acme",
            "--resource-server",
            &server,
            "--type",
            "payment_initiation",
            "--schema",
            &schema,
            "--name",
            "en=Payment",
            "--name",
            "pt-BR=Pagamento",
            "--summary",
            SUMMARY,
            "--summary",
            "pt-BR=Pagar {/instructedAmount/amount} {/instructedAmount/currency} a \
             {/creditorName}",
        ],
    );
    assert!(added.status.success(), "{added:?}");
    let kind = value(&added, "authorization-details-type");

    let listed = run(
        &database,
        &[
            "resource-server",
            "details-types",
            "--tenant",
            "acme",
            "--resource-server",
            &server,
        ],
    );
    assert_eq!(
        text(&listed.stdout),
        format!("{kind} payment_initiation Payment")
    );

    let detail = file(
        &files,
        "detail.json",
        r#"{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"45.00"},
            "creditorName":"Merchant A"}"#,
    );
    let checked = run(
        &database,
        &[
            "resource-server",
            "check-details-type",
            "--tenant",
            "acme",
            "--id",
            &kind,
            "--detail",
            &detail,
        ],
    );
    assert!(checked.status.success(), "{checked:?}");
    assert_eq!(
        text(&checked.stdout),
        "valid\nen: Pay \"45.00\" \"EUR\" to \"Merchant A\"\n\
         pt-BR: Pagar \"45.00\" \"EUR\" a \"Merchant A\""
    );

    let wrong = file(
        &files,
        "wrong.json",
        r#"{"type":"payment_initiation","instructedAmount":{"currency":"euro","amount":"45.00"},
            "creditorName":"Merchant A"}"#,
    );
    let failed = run(
        &database,
        &[
            "resource-server",
            "check-details-type",
            "--tenant",
            "acme",
            "--id",
            &kind,
            "--detail",
            &wrong,
        ],
    );
    refused(&failed, "/instructedAmount/currency: ");
    assert!(text(&failed.stdout).is_empty(), "{failed:?}");

    // A client may ask for it, once given it; not for a type the tenant
    // does not have.
    let given = client(&database, &application, &["payment_initiation"]);
    assert!(given.status.success(), "{given:?}");
    refused(
        &client(&database, &application, &["account_information"]),
        "oauth.client_authorization_details_types_invalid",
    );
    assert_eq!(
        types_of_clients(&database).await,
        vec![vec!["payment_initiation".to_owned()]]
    );

    let changed = run(
        &database,
        &[
            "resource-server",
            "change-details-type",
            "--tenant",
            "acme",
            "--id",
            &kind,
            "--schema",
            &schema,
            "--name",
            "en=Payment order",
            "--summary",
            SUMMARY,
        ],
    );
    assert_eq!(
        text(&changed.stdout),
        format!("authorization-details-type {kind} changed")
    );
    let listed = run(
        &database,
        &[
            "resource-server",
            "details-types",
            "--tenant",
            "acme",
            "--resource-server",
            &server,
        ],
    );
    assert_eq!(
        text(&listed.stdout),
        format!("{kind} payment_initiation Payment order")
    );

    let removed = run(
        &database,
        &[
            "resource-server",
            "remove-details-type",
            "--tenant",
            "acme",
            "--id",
            &kind,
        ],
    );
    assert_eq!(
        text(&removed.stdout),
        format!("authorization-details-type {kind} removed")
    );
    // The client no longer may ask for it.
    assert_eq!(
        types_of_clients(&database).await,
        vec![Vec::<String>::new()]
    );
    refused(
        &run(
            &database,
            &[
                "resource-server",
                "check-details-type",
                "--tenant",
                "acme",
                "--id",
                &kind,
                "--detail",
                &detail,
            ],
        ),
        "oauth.authorization_details_type_not_found",
    );
    std::fs::remove_dir_all(files).expect("removed");
}

#[tokio::test]
async fn what_the_oauth_context_refuses_of_a_type_the_tool_refuses_with_the_same_code() {
    let database = TestDatabase::start().await;
    let (_, server) = payments(&database);
    let files = folder();
    let schema = file(&files, "payment.schema.json", SCHEMA);
    let not_json = file(&files, "not.json", "{ this is not JSON");
    let add = |type_name: &str, schema: &str, names: &[&str], summaries: &[&str]| {
        let mut arguments = vec![
            "resource-server",
            "add-details-type",
            "--tenant",
            "acme",
            "--resource-server",
            &server,
            "--type",
            type_name,
            "--schema",
            schema,
        ];
        for name in names {
            arguments.extend(["--name", name]);
        }
        for summary in summaries {
            arguments.extend(["--summary", summary]);
        }
        run(&database, &arguments)
    };
    for (output, code) in [
        (
            add("payment initiation", &schema, &["en=Payment"], &[SUMMARY]),
            "oauth.authorization_details_type_invalid",
        ),
        (
            add("payment", &not_json, &["en=Payment"], &[SUMMARY]),
            "oauth.authorization_details_schema_invalid",
        ),
        (
            add("payment", &schema, &["pt-BR=Pagamento"], &["pt-BR=Pagar"]),
            "oauth.authorization_details_display_invalid",
        ),
        (
            add("payment", &schema, &["Payment"], &[SUMMARY]),
            "oauth.authorization_details_display_invalid",
        ),
        (
            add(
                "payment",
                &schema,
                &["en=Payment", "pt-BR=Pagamento"],
                &[SUMMARY],
            ),
            "oauth.authorization_details_display_invalid",
        ),
    ] {
        refused(&output, code);
    }
    let added = add("payment", &schema, &["en=Payment"], &[SUMMARY]);
    assert!(added.status.success(), "{added:?}");
    refused(
        &add("payment", &schema, &["en=Payment"], &[SUMMARY]),
        "oauth.authorization_details_type_taken",
    );

    let unknown = Uuid::now_v7().to_string();
    refused(
        &run(
            &database,
            &[
                "resource-server",
                "details-types",
                "--tenant",
                "acme",
                "--resource-server",
                &unknown,
            ],
        ),
        "oauth.resource_server_not_found",
    );
    for command in ["remove-details-type", "change-details-type"] {
        let mut arguments = vec!["resource-server", command, "--tenant", "acme", "--id", "x"];
        if command == "change-details-type" {
            arguments.extend(["--schema", &schema, "--name", "en=P", "--summary", "en=P"]);
        }
        refused(
            &run(&database, &arguments),
            "oauth.authorization_details_type_not_found",
        );
    }
    std::fs::remove_dir_all(files).expect("removed");
}
