//! The commands for the tenant's users and a person's standard claims,
//! run as the real binary
//! against a real database.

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

#[tokio::test]
async fn an_operator_gives_and_removes_a_persons_standard_claims() {
    let database = TestDatabase::start().await;
    said(&run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    ));
    said(&run(
        &database,
        &[
            "admin",
            "bootstrap",
            "--tenant",
            "acme",
            "--email",
            "ana@example.com",
        ],
    ));
    let claims = |more: &[&str]| {
        let mut arguments = vec![
            "user",
            "claims",
            "--tenant",
            "acme",
            "--user",
            "ana@example.com",
        ];
        arguments.extend_from_slice(more);
        run(&database, &arguments)
    };

    assert_eq!(said(&claims(&[])), "", "a new person has none");
    let printed = said(&claims(&[
        "--given-name",
        "Ana",
        "--family-name",
        "Silva",
        "--birthdate",
        "1990-04-12",
        "--phone-number",
        "+55 11 91234-5678",
        "--phone-number-verified",
        "true",
        "--locality",
        "São Paulo",
        "--country",
        "BR",
    ]));
    assert_eq!(
        printed,
        "given_name Ana\nfamily_name Silva\nbirthdate 1990-04-12\nphone_number \
         +5511912345678\naddress.locality São Paulo\naddress.country BR\n\
         phone_number_verified true"
    );

    // Others are kept, an empty value removes one, and a new number is not
    // verified unless said.
    let printed = said(&claims(&[
        "--family-name",
        "",
        "--phone-number",
        "+351912345678",
    ]));
    assert!(printed.contains("given_name Ana"), "{printed}");
    assert!(!printed.contains("family_name"), "{printed}");
    assert!(printed.contains("phone_number_verified false"), "{printed}");

    // Named by its identifier too.
    let (id,): (sqlx::types::Uuid,) = sqlx::query_as(
        "SELECT user_id FROM identity.user_identifier WHERE value_normalized = 'ana@example.com'",
    )
    .fetch_one(database.owner())
    .await
    .expect("the user");
    let by_id = said(&run(
        &database,
        &[
            "user",
            "claims",
            "--tenant",
            "acme",
            "--user",
            &id.to_string(),
        ],
    ));
    assert!(by_id.contains("given_name Ana"));

    // A claim that breaks its rule is refused with the identity context's
    // code, and its value is not repeated.
    let error = refused(&claims(&["--birthdate", "31/12/1999"]));
    assert!(error.contains("identity.claim_invalid"), "{error}");
    assert!(!error.contains("1999"), "{error}");
    let nobody = refused(&run(
        &database,
        &[
            "user",
            "claims",
            "--tenant",
            "acme",
            "--user",
            "nobody@example.com",
        ],
    ));
    assert!(nobody.contains("identity.user_not_found"), "{nobody}");
}

#[tokio::test]
async fn an_operator_lists_the_users_with_a_filter_a_search_and_an_order() {
    let database = TestDatabase::start().await;
    said(&run(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    ));
    said(&run(
        &database,
        &[
            "admin",
            "bootstrap",
            "--tenant",
            "acme",
            "--email",
            "ana@example.com",
        ],
    ));
    let list = |options: &[&str]| {
        let mut arguments = vec!["user", "list", "--tenant", "acme"];
        arguments.extend_from_slice(options);
        said(&run(&database, &arguments))
    };
    let everyone = list(&[]);
    let ana = everyone
        .lines()
        .find(|line| line.contains("ana@example.com"))
        .expect("Ana is listed");
    let id = ana.split_whitespace().next().expect("an identifier");
    assert!(
        ana.starts_with(&format!("{id} human active ana@example.com")),
        "{ana}"
    );
    said(&run(
        &database,
        &[
            "service-account",
            "create",
            "--tenant",
            "acme",
            "--name",
            "Nightly export",
            "--owner",
            id,
        ],
    ));

    assert_eq!(list(&["--search", "ANA@"]), ana);
    assert_eq!(list(&["--filter", "email=Ana@Example.com"]), ana);
    assert_eq!(
        list(&["--filter", "kind=human", "--filter", "status=active"]),
        ana
    );
    let export = list(&["--filter", "kind=service_account"]);
    assert!(
        export.ends_with("service_account active - Nightly export"),
        "{export}"
    );
    let newest_first = list(&["--sort=-created_at"]);
    assert_eq!(newest_first.lines().next(), Some(export.as_str()));
    assert_eq!(list(&["--search", "nobody"]), "");
    for wrong in [
        &["--filter", "nickname=x"][..],
        &["--filter", "status"],
        &["--sort", "email"],
    ] {
        let mut arguments = vec!["user", "list", "--tenant", "acme"];
        arguments.extend_from_slice(wrong);
        let said = refused(&run(&database, &arguments));
        assert!(said.contains("request.query_invalid"), "{wrong:?}: {said}");
    }
}

#[tokio::test]
async fn an_operator_marks_lists_and_unmarks_break_glass_accounts_and_a_bootstrap_is_a_use() {
    let database = TestDatabase::start().await;
    for slug in ["acme", "globex"] {
        said(&run(
            &database,
            &["tenant", "create", "--slug", slug, "--name", slug],
        ));
    }
    let bootstrap = |tenant: &str| {
        run(
            &database,
            &[
                "admin",
                "bootstrap",
                "--tenant",
                tenant,
                "--email",
                "emergency@example.com",
            ],
        )
    };
    said(&bootstrap("acme"));
    let marked = said(&run(
        &database,
        &[
            "user",
            "break-glass",
            "--tenant",
            "acme",
            "--user",
            "emergency@example.com",
            "--reason",
            "Sealed in the safe",
        ],
    ));
    let words: Vec<&str> = marked.split(' ').collect();
    assert_eq!(words[0], "break-glass");
    assert_eq!(words[2], "marked");
    let id = words[1].to_owned();

    let listed = || {
        said(&run(
            &database,
            &["user", "break-glass-accounts", "--tenant", "acme"],
        ))
    };
    let line = listed();
    assert!(
        line.starts_with(&format!("{id} emergency@example.com uses 0 marked ")),
        "{line}"
    );
    assert!(!line.contains("last-used"), "{line}");

    // A token of `admin bootstrap` for the account is a use of it.
    said(&bootstrap("acme"));
    let line = listed();
    assert!(line.contains(" uses 1 marked "), "{line}");
    assert!(line.contains(" last-used "), "{line}");

    // The same address in globex is another person, unmarked.
    said(&bootstrap("globex"));
    assert_eq!(
        said(&run(
            &database,
            &["user", "break-glass-accounts", "--tenant", "globex"]
        )),
        ""
    );
    let refused_here = refused(&run(
        &database,
        &[
            "user",
            "break-glass",
            "--tenant",
            "globex",
            "--user",
            "emergency@example.com",
            "--remove",
        ],
    ));
    assert!(
        refused_here.contains("identity.break_glass_account_not_found"),
        "{refused_here}"
    );

    // Marking again starts the count from nothing.
    said(&run(
        &database,
        &[
            "user",
            "break-glass",
            "--tenant",
            "acme",
            "--user",
            &id,
            "--reason",
            "Sealed again",
        ],
    ));
    assert!(listed().contains(" uses 0 marked "));

    let too_long = "a".repeat(501);
    let invalid = refused(&run(
        &database,
        &[
            "user",
            "break-glass",
            "--tenant",
            "acme",
            "--user",
            &id,
            "--reason",
            &too_long,
        ],
    ));
    assert!(
        invalid.contains("identity.break_glass_reason_invalid"),
        "{invalid}"
    );

    assert_eq!(
        said(&run(
            &database,
            &[
                "user",
                "break-glass",
                "--tenant",
                "acme",
                "--user",
                &id,
                "--remove"
            ],
        )),
        format!("break-glass {id} removed")
    );
    assert_eq!(listed(), "");
}
