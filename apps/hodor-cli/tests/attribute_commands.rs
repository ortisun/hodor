//! The commands for a tenant's custom attributes and a person's values,
//! run as the real binary against a real database.

use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

fn run(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .output()
        .expect("the command-line tool should run")
}

fn said(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn refused(output: &Output) -> String {
    assert!(!output.status.success(), "it should be refused");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

async fn with_tenants(database: &TestDatabase) {
    for slug in ["acme", "globex"] {
        said(&run(
            database,
            &["tenant", "create", "--slug", slug, "--name", slug],
        ));
        said(&run(
            database,
            &[
                "admin",
                "bootstrap",
                "--tenant",
                slug,
                "--email",
                "ana@example.com",
            ],
        ));
    }
}

#[tokio::test]
async fn an_operator_defines_attributes_and_sets_a_persons_values() {
    let database = TestDatabase::start().await;
    with_tenants(&database).await;
    let define = |more: &[&str]| {
        let mut arguments = vec!["attribute", "define", "--tenant", "acme"];
        arguments.extend_from_slice(more);
        run(&database, &arguments)
    };
    assert_eq!(
        said(&define(&[
            "--name",
            "department",
            "--type",
            "text",
            "--display-name",
            "Department",
            "--allowed-value",
            "Sales",
            "--allowed-value",
            "Support",
            "--scim-attribute",
            "department",
        ])),
        "defined department text"
    );
    assert_eq!(
        said(&define(&[
            "--name",
            "badge_number",
            "--type",
            "integer",
            "--minimum",
            "-50000",
            "--editable-by",
            "person",
        ])),
        "defined badge_number integer"
    );
    assert!(
        refused(&define(&[
            "--name",
            "contractor",
            "--type",
            "boolean",
            "--max-length",
            "3",
        ]))
        .contains("identity.attribute_definition_invalid")
    );
    assert!(
        refused(&define(&["--name", "groups", "--type", "text"]))
            .contains("identity.attribute_name_reserved")
    );
    assert_eq!(
        said(&run(&database, &["attribute", "list", "--tenant", "acme"])),
        "department text optional administrators Department\n\
         badge_number integer optional person badge_number"
    );
    assert_eq!(
        said(&run(
            &database,
            &[
                "attribute",
                "list",
                "--tenant",
                "acme",
                "--filter",
                "editable_by=person"
            ]
        )),
        "badge_number integer optional person badge_number"
    );

    let attributes = |more: &[&str]| {
        let mut arguments = vec![
            "user",
            "attributes",
            "--tenant",
            "acme",
            "--user",
            "ana@example.com",
        ];
        arguments.extend_from_slice(more);
        run(&database, &arguments)
    };
    assert_eq!(said(&attributes(&[])), "", "a new person has none");
    assert_eq!(
        said(&attributes(&[
            "--set",
            "department=Sales",
            "--set",
            "badge_number=-31337"
        ])),
        "badge_number -31337\ndepartment Sales"
    );
    // A value that breaks the schema is refused, naming the attribute and
    // never the value.
    let broken = refused(&attributes(&["--set", "department=Marketing"]));
    assert!(broken.contains("identity.attribute_invalid"), "{broken}");
    assert!(broken.contains("department"), "{broken}");
    assert!(!broken.contains("Marketing"), "{broken}");
    let unknown = refused(&attributes(&["--set", "shoe_size=42"]));
    assert!(unknown.contains("identity.attribute_unknown"), "{unknown}");
    assert_eq!(
        said(&attributes(&["--unset", "badge_number"])),
        "department Sales"
    );

    // No event or log of the database carries a value.
    let recorded: String = sqlx::query_scalar(
        "SELECT coalesce(string_agg(to_jsonb(o)::text, ''), '') FROM platform.outbox o",
    )
    .fetch_one(database.owner())
    .await
    .expect("events");
    assert!(
        recorded.contains("identity.attributes_changed"),
        "{recorded}"
    );
    for value in ["Sales", "31337"] {
        assert!(!recorded.contains(value), "{value} is in an event");
    }

    // Removing it removes every value of it.
    assert_eq!(
        said(&run(
            &database,
            &[
                "attribute",
                "remove",
                "--tenant",
                "acme",
                "--name",
                "department"
            ]
        )),
        "removed department 1"
    );
    assert_eq!(said(&attributes(&[])), "");
}

#[tokio::test]
async fn one_tenants_attributes_are_out_of_reach_of_another() {
    let database = TestDatabase::start().await;
    with_tenants(&database).await;
    said(&run(
        &database,
        &[
            "attribute",
            "define",
            "--tenant",
            "acme",
            "--name",
            "clearance",
            "--type",
            "text",
        ],
    ));
    assert_eq!(
        said(&run(
            &database,
            &["attribute", "list", "--tenant", "globex"]
        )),
        ""
    );
    assert!(
        refused(&run(
            &database,
            &[
                "user",
                "attributes",
                "--tenant",
                "globex",
                "--user",
                "ana@example.com",
                "--set",
                "clearance=high"
            ]
        ))
        .contains("identity.attribute_unknown")
    );
    assert!(
        refused(&run(
            &database,
            &[
                "attribute",
                "remove",
                "--tenant",
                "globex",
                "--name",
                "clearance"
            ]
        ))
        .contains("identity.attribute_not_found")
    );
    assert_eq!(
        said(&run(&database, &["attribute", "list", "--tenant", "acme"])),
        "clearance text optional administrators clearance"
    );
}
