//! The provider commands, run as the real binary against a real database.

use hodor_adapters_crypto::{OsRandom, SecretKeys};
use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

const CLIENT_SECRET: &str = "the-client-secret-of-the-provider";

struct Tool<'a> {
    database: &'a TestDatabase,
    keys: String,
}

impl Tool<'_> {
    fn run(&self, arguments: &[&str], client_secret: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hodor-cli"));
        command
            .args(arguments)
            .env("HODOR_DATABASE_URL", self.database.app_url())
            .env("HODOR_SECRET_KEYS", &self.keys)
            .env("HODOR_PUBLIC_URL", "https://auth.example")
            .env_remove("HODOR_PROVIDER_CLIENT_SECRET");
        if let Some(secret) = client_secret {
            command.env("HODOR_PROVIDER_CLIENT_SECRET", secret);
        }
        command.output().expect("the command-line tool should run")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

const ADD: [&str; 12] = [
    "provider",
    "add",
    "--tenant",
    "acme",
    "--alias",
    "example",
    "--name",
    "Example",
    "--issuer",
    "https://accounts.example.com",
    "--client-id",
    "hodor",
];

#[tokio::test]
async fn an_operator_adds_lists_disables_and_enables_a_provider() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    let created = tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    assert!(created.status.success(), "{created:?}");

    let added = tool.run(&ADD, Some(CLIENT_SECRET));
    assert!(added.status.success(), "{added:?}");
    let said = text(&added.stdout);
    assert!(
        said.starts_with("created example enabled https://accounts.example.com "),
        "{said}"
    );
    assert!(
        said.contains("register this address at the provider: https://auth.example/tenants/acme/account/providers/example/callback"),
        "{said}"
    );
    // The secret is said nowhere, and stored nowhere in the clear.
    assert!(!said.contains(CLIENT_SECRET));
    let stored: String = sqlx::query_scalar(
        "SELECT string_agg(to_jsonb(t)::text || encode(t.client_secret, 'escape'), '')
         FROM federation.identity_provider t",
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    assert!(stored.contains("accounts.example.com"));
    assert!(!stored.contains(CLIENT_SECRET));

    let listed = tool.run(&["provider", "list", "--tenant", "acme"], None);
    assert_eq!(
        text(&listed.stdout),
        "example enabled https://accounts.example.com https://auth.example/tenants/acme/account/providers/example/callback\n\
         \x20 on-disable keep\n\
         \x20 precedence -\n\
         \x20 group-mappings 0"
    );

    let disabled = tool.run(
        &[
            "provider", "disable", "--tenant", "acme", "--alias", "example",
        ],
        None,
    );
    assert!(
        text(&disabled.stdout).starts_with("example disabled "),
        "{disabled:?}"
    );
    let enabled = tool.run(
        &[
            "provider", "enable", "--tenant", "acme", "--alias", "example",
        ],
        None,
    );
    assert!(
        text(&enabled.stdout).starts_with("example enabled "),
        "{enabled:?}"
    );
}

#[tokio::test]
async fn an_operator_names_the_custom_attributes_a_provider_gives() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    let created = tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    assert!(created.status.success(), "{created:?}");
    let mut arguments = ADD.to_vec();
    arguments.extend([
        "--custom-attribute",
        "department=dept",
        "--custom-attribute",
        "badge_number = badge",
    ]);
    let added = tool.run(&arguments, Some(CLIENT_SECRET));
    assert!(added.status.success(), "{added:?}");
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT custom_attributes FROM federation.identity_provider")
            .fetch_one(database.owner())
            .await
            .expect("stored");
    assert_eq!(
        stored,
        serde_json::json!({ "department": "dept", "badge_number": "badge" })
    );

    let mut malformed = ADD.to_vec();
    malformed[5] = "other";
    malformed.extend(["--custom-attribute", "department"]);
    let refused = tool.run(&malformed, Some(CLIENT_SECRET));
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("federation.custom_attributes_invalid"),
        "{refused:?}"
    );
    let mut spaced = ADD.to_vec();
    spaced[5] = "other";
    spaced.extend(["--custom-attribute", "department=the dept"]);
    let refused = tool.run(&spaced, Some(CLIENT_SECRET));
    assert!(
        text(&refused.stderr).contains("federation.custom_attributes_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_operator_names_the_domains_a_provider_links_by_itself() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    let created = tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    assert!(created.status.success(), "{created:?}");
    let mut arguments = ADD.to_vec();
    arguments.extend([
        "--automatic-linking-domain",
        "Example.com",
        "--automatic-linking-domain",
        "staff.example.org",
    ]);
    let added = tool.run(&arguments, Some(CLIENT_SECRET));
    assert!(added.status.success(), "{added:?}");
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT automatic_linking_domains FROM federation.identity_provider")
            .fetch_one(database.owner())
            .await
            .expect("stored");
    assert_eq!(stored, ["example.com", "staff.example.org"]);

    let mut twice = ADD.to_vec();
    twice[5] = "other";
    twice.extend([
        "--automatic-linking-domain",
        "example.com",
        "--automatic-linking-domain",
        "EXAMPLE.com",
    ]);
    let refused = tool.run(&twice, Some(CLIENT_SECRET));
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("federation.automatic_linking_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn what_cannot_be_done_is_refused_with_its_reason() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );

    // No secret in the environment.
    let refused = tool.run(&ADD, None);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("HODOR_PROVIDER_CLIENT_SECRET"),
        "{refused:?}"
    );

    // A tenant that does not exist, an alias nobody has, a taken alias.
    let mut elsewhere = ADD;
    elsewhere[3] = "nobody";
    let refused = tool.run(&elsewhere, Some(CLIENT_SECRET));
    assert!(!refused.status.success());
    let refused = tool.run(
        &[
            "provider", "disable", "--tenant", "acme", "--alias", "missing",
        ],
        None,
    );
    assert!(
        text(&refused.stderr).contains("federation.provider_not_found"),
        "{refused:?}"
    );
    assert!(tool.run(&ADD, Some(CLIENT_SECRET)).status.success());
    let again = tool.run(&ADD, Some(CLIENT_SECRET));
    assert!(
        text(&again.stderr).contains("federation.alias_taken"),
        "{again:?}"
    );

    // Without the keys nothing is added.
    let without_keys = Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(["provider", "list", "--tenant", "acme"])
        .env("HODOR_DATABASE_URL", database.app_url())
        .env_remove("HODOR_SECRET_KEYS")
        .output()
        .expect("the command-line tool should run");
    assert!(!without_keys.status.success());
    assert!(
        text(&without_keys.stderr).contains("HODOR_SECRET_KEYS"),
        "{without_keys:?}"
    );
}

#[tokio::test]
async fn an_operator_adds_a_directory_on_the_list_and_no_other() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    let add = |issuer: &'static str| {
        [
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "company",
            "--kind",
            "ldap",
            "--name",
            "Company",
            "--issuer",
            issuer,
            "--client-id",
            "cn=hodor,ou=services,dc=example,dc=com",
            "--base",
            "ou=people,dc=example,dc=com",
            "--filter",
            "(uid={identifier})",
        ]
    };
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args(arguments)
            .env("HODOR_DATABASE_URL", database.app_url())
            .env("HODOR_SECRET_KEYS", &tool.keys)
            .env("HODOR_DIRECTORY_HOSTS", "ldap.example.com:636")
            .env("HODOR_PROVIDER_CLIENT_SECRET", "the bind password")
            .output()
            .expect("the command-line tool should run")
    };

    let refused = run(&add("ldaps://ldap.elsewhere.example"));
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("federation.directory_not_allowed"),
        "{refused:?}"
    );

    let added = run(&add("ldaps://ldap.example.com"));
    assert!(added.status.success(), "{added:?}");
    let said = text(&added.stdout);
    // Nobody leaves for a directory: there is no address to register.
    assert_eq!(said, "created company enabled ldaps://ldap.example.com -");
}

#[tokio::test]
async fn an_operator_adds_a_saml_provider_without_a_secret() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    // The development SAML provider's certificate, which the stack uses.
    let certificate = include_str!("../../../deploy/dev-saml-provider/certificate.pem");
    let added = tool.run(
        &[
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "corp",
            "--kind",
            "saml",
            "--name",
            "Corp",
            "--issuer",
            "urn:hodor:development-saml-provider",
            "--sign-on-address",
            "https://idp.corp.example/sso",
            "--certificate",
            certificate,
            "--trust-email",
        ],
        None,
    );
    assert!(added.status.success(), "{added:?}");
    let metadata =
        "https://auth.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata";
    assert_eq!(
        text(&added.stdout),
        format!(
            "created corp enabled urn:hodor:development-saml-provider {metadata}\n\
             give this metadata to the identity provider: {metadata}"
        )
    );
    let listed = tool.run(&["provider", "list", "--tenant", "acme"], None);
    assert_eq!(
        text(&listed.stdout),
        format!(
            "corp enabled urn:hodor:development-saml-provider {metadata}\n\
             \x20 on-disable keep\n\
             \x20 precedence -\n\
             \x20 group-mappings 0"
        )
    );

    let refused = tool.run(
        &[
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "broken",
            "--kind",
            "saml",
            "--name",
            "Broken",
            "--issuer",
            "urn:broken",
            "--sign-on-address",
            "https://idp.corp.example/sso",
            "--certificate",
            "not a certificate",
        ],
        None,
    );
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("federation.saml_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_operator_adds_apple_and_microsoft() {
    use hodor_adapters_crypto::testing::SigningKey;
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    let key = SigningKey::p256().p8();
    let added = tool.run(
        &[
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "apple",
            "--kind",
            "apple",
            "--name",
            "Apple",
            "--client-id",
            "com.example.signin",
            "--team-id",
            "A1B2C3D4E5",
            "--key-id",
            "KEY1234567",
        ],
        Some(&key),
    );
    assert!(added.status.success(), "{added:?}");
    let form_post =
        "https://auth.example/tenants/acme/interaction/sign-in/providers/apple/form-post";
    assert_eq!(
        text(&added.stdout),
        format!(
            "created apple enabled https://appleid.apple.com {form_post}\n\
             register this address at the provider: {form_post}"
        )
    );
    // The key is held by the key provider: the file is stored nowhere.
    let stored: String = sqlx::query_scalar(
        "SELECT string_agg(to_jsonb(t)::text || encode(t.apple_key_material, 'base64'), '')
         FROM federation.identity_provider t",
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    let body: String = key
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(stored.contains("A1B2C3D4E5"));
    assert!(!stored.contains(&body));

    let added = tool.run(
        &[
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "microsoft",
            "--kind",
            "microsoft",
            "--name",
            "Microsoft",
            "--client-id",
            "6731de76-14a6-49ae-97bc-6eba6914391e",
            "--allowed-tenant",
            "72f988bf-86f1-41af-91ab-2d7cd011db47",
            "--allowed-tenant",
            "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4",
        ],
        Some(CLIENT_SECRET),
    );
    assert!(added.status.success(), "{added:?}");
    let callback = "https://auth.example/tenants/acme/account/providers/microsoft/callback";
    assert_eq!(
        text(&added.stdout),
        format!(
            "created microsoft enabled https://login.microsoftonline.com/organizations/v2.0 {callback}\n\
             register this address at the provider: {callback}"
        )
    );

    // Both ways of letting organizations in, or neither, are refused.
    for extra in [&["--any-tenant"][..], &[][..]] {
        let mut arguments = vec![
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "broken",
            "--kind",
            "microsoft",
            "--name",
            "Broken",
            "--client-id",
            "6731de76-14a6-49ae-97bc-6eba6914391e",
        ];
        if !extra.is_empty() {
            arguments.extend(["--allowed-tenant", "72f988bf-86f1-41af-91ab-2d7cd011db47"]);
        }
        arguments.extend(extra);
        let refused = tool.run(&arguments, Some(CLIENT_SECRET));
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr).contains("federation.microsoft_invalid"),
            "{refused:?}"
        );
    }
    // A file that is not a key on P-256 is refused for Apple.
    let refused = tool.run(
        &[
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            "bad-apple",
            "--kind",
            "apple",
            "--name",
            "Apple",
            "--client-id",
            "com.example.signin",
            "--team-id",
            "A1B2C3D4E5",
            "--key-id",
            "KEY1234567",
        ],
        Some("not a key"),
    );
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("federation.client_secret_invalid"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_operator_adds_facebook_and_linkedin_which_trust_no_address() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    let add = |alias: &'static str, kind: &'static str, client_id: &'static str| {
        vec![
            "provider",
            "add",
            "--tenant",
            "acme",
            "--alias",
            alias,
            "--kind",
            kind,
            "--name",
            alias,
            "--client-id",
            client_id,
        ]
    };
    for (alias, kind, client_id, issuer) in [
        (
            "facebook",
            "facebook",
            "1234567890123456",
            "https://www.facebook.com",
        ),
        (
            "linkedin",
            "linkedin",
            "86abcdefghij12",
            "https://www.linkedin.com/oauth",
        ),
    ] {
        let added = tool.run(&add(alias, kind, client_id), Some(CLIENT_SECRET));
        assert!(added.status.success(), "{added:?}");
        let callback =
            format!("https://auth.example/tenants/acme/account/providers/{alias}/callback");
        assert_eq!(
            text(&added.stdout),
            format!(
                "created {alias} enabled {issuer} {callback}\n\
                 register this address at the provider: {callback}"
            )
        );
    }
    // Facebook creates nobody without being told; LinkedIn may.
    let stored: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT kind, creates_users, trusts_email FROM federation.identity_provider ORDER BY kind",
    )
    .fetch_all(database.owner())
    .await
    .expect("providers");
    assert_eq!(
        stored,
        [
            ("facebook".to_owned(), false, false),
            ("linkedin".to_owned(), true, false)
        ]
    );

    // Neither is trusted with addresses.
    for (kind, code) in [
        ("facebook", "federation.facebook_invalid"),
        ("linkedin", "federation.linkedin_invalid"),
    ] {
        let mut arguments = add("trusting", kind, "1234567890123456");
        arguments.push("--trust-email");
        let refused = tool.run(&arguments, Some(CLIENT_SECRET));
        assert!(!refused.status.success());
        assert!(text(&refused.stderr).contains(code), "{refused:?}");
    }
}

#[tokio::test]
async fn an_operator_sets_and_changes_what_a_provider_keeps_up_to_date() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    let created = tool.run(
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        None,
    );
    assert!(created.status.success(), "{created:?}");
    let tenant: sqlx::types::Uuid =
        sqlx::query_scalar("SELECT id FROM tenant.tenant WHERE slug = 'acme'")
            .fetch_one(database.owner())
            .await
            .expect("the tenant");
    let finance = sqlx::types::Uuid::new_v4();
    let staff = sqlx::types::Uuid::new_v4();
    for (id, name) in [(finance, "Finance"), (staff, "Staff")] {
        sqlx::query(
            "INSERT INTO identity.\"group\" (tenant_id, id, name, name_normalized, created_at,
                 updated_at)
             VALUES ($1, $2, $3, lower($3), now(), now())",
        )
        .bind(tenant)
        .bind(id)
        .bind(name)
        .execute(database.owner())
        .await
        .expect("a group");
    }

    // Added with a policy, a precedence and a mapping, the group by name.
    let mut arguments = ADD.to_vec();
    let staff_id = staff.to_string();
    arguments.extend([
        "--custom-attribute",
        "department=dept",
        "--on-disable",
        "end_sessions",
        "--precedence",
        "given_name=provider",
        "--precedence",
        "custom_attributes.department = person",
        "--group-mapping",
        "groups",
        "cn=finance,ou=groups,dc=example,dc=com",
        "finance",
        "--group-mapping",
        "groups",
        "-staff-",
        &staff_id,
    ]);
    let added = tool.run(&arguments, Some(CLIENT_SECRET));
    assert!(added.status.success(), "{added:?}");
    let (on_disable, precedence, mappings): (String, serde_json::Value, serde_json::Value) =
        sqlx::query_as(
            "SELECT on_disable, precedence, group_mappings FROM federation.identity_provider",
        )
        .fetch_one(database.owner())
        .await
        .expect("stored");
    assert_eq!(on_disable, "end_sessions");
    assert_eq!(
        precedence,
        serde_json::json!({ "given_name": "provider", "custom_attributes.department": "person" })
    );
    assert_eq!(
        mappings,
        serde_json::json!([
            { "claim": "groups", "value": "cn=finance,ou=groups,dc=example,dc=com",
              "group_id": finance.to_string() },
            { "claim": "groups", "value": "-staff-", "group_id": staff.to_string() },
        ])
    );
    let listed = tool.run(&["provider", "list", "--tenant", "acme"], None);
    let said = text(&listed.stdout);
    assert!(said.contains("\n  on-disable end_sessions\n"), "{said}");
    assert!(
        said.contains("\n  precedence custom_attributes.department=person given_name=provider\n"),
        "{said}"
    );
    assert!(said.ends_with("\n  group-mappings 2"), "{said}");

    // Changed: what is given is replaced whole, the rest stays.
    let changed = tool.run(
        &[
            "provider",
            "change",
            "--tenant",
            "acme",
            "--alias",
            "example",
            "--no-group-mappings",
            "--precedence",
            "name=once",
            "--automatic-linking-domain",
            "example.com",
        ],
        None,
    );
    assert!(changed.status.success(), "{changed:?}");
    let said = text(&changed.stdout);
    assert!(said.contains("\n  on-disable end_sessions\n"), "{said}");
    assert!(said.contains("\n  precedence name=once\n"), "{said}");
    assert!(said.ends_with("\n  group-mappings 0"), "{said}");
    let domains: Vec<String> =
        sqlx::query_scalar("SELECT automatic_linking_domains FROM federation.identity_provider")
            .fetch_one(database.owner())
            .await
            .expect("stored");
    assert_eq!(domains, ["example.com"]);

    // Disabled with its own policy, the run is printed; with another this
    // time, that one runs.
    let disabled = tool.run(
        &[
            "provider", "disable", "--tenant", "acme", "--alias", "example",
        ],
        None,
    );
    let said = text(&disabled.stdout);
    assert!(said.starts_with("example disabled "), "{disabled:?}");
    assert!(
        said.contains("\n  policy-run end_sessions 0 since "),
        "{said}"
    );
    let again = tool.run(
        &[
            "provider", "disable", "--tenant", "acme", "--alias", "example", "--policy", "unlink",
        ],
        None,
    );
    assert!(
        text(&again.stdout).contains("\n  policy-run unlink 0 since "),
        "{again:?}"
    );
    let enabled = tool.run(
        &[
            "provider", "enable", "--tenant", "acme", "--alias", "example",
        ],
        None,
    );
    assert!(enabled.status.success(), "{enabled:?}");
    let listed = tool.run(&["provider", "list", "--tenant", "acme"], None);
    assert!(!text(&listed.stdout).contains("policy-run"), "{listed:?}");

    // What breaks a rule is refused with its reason.
    for (arguments, code) in [
        (
            vec!["--policy", "forget"],
            "federation.disable_policy_invalid",
        ),
        (
            vec!["--on-disable", "forget"],
            "federation.disable_policy_invalid",
        ),
        (
            vec!["--precedence", "email=provider"],
            "federation.precedence_invalid",
        ),
        (
            vec!["--precedence", "name"],
            "federation.precedence_invalid",
        ),
        (
            vec!["--group-mapping", "groups", "sales", "Sales"],
            "federation.group_mappings_invalid",
        ),
    ] {
        let command = if arguments[0] == "--policy" {
            "disable"
        } else {
            "change"
        };
        let mut full = vec![
            "provider", command, "--tenant", "acme", "--alias", "example",
        ];
        full.extend(arguments);
        let refused = tool.run(&full, None);
        assert!(!refused.status.success(), "{full:?}");
        assert!(
            text(&refused.stderr).contains(code),
            "{full:?}: {refused:?}"
        );
    }
}
