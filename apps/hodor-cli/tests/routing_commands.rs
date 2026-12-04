//! The routing commands, run as the real binary against a real database.

use hodor_adapters_crypto::{OsRandom, SecretKeys};
use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

struct Tool<'a> {
    database: &'a TestDatabase,
    keys: String,
}

impl Tool<'_> {
    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args(arguments)
            .env("HODOR_DATABASE_URL", self.database.app_url())
            .env("HODOR_SECRET_KEYS", &self.keys)
            .env("HODOR_PUBLIC_URL", "https://auth.example")
            .env("HODOR_PROVIDER_CLIENT_SECRET", "a-client-secret")
            .output()
            .expect("the command-line tool should run")
    }

    /// Runs `routing` with `arguments`, expecting it to succeed, and
    /// answers what it printed.
    fn routing(&self, arguments: &[&str]) -> String {
        let mut all = vec!["routing"];
        all.extend_from_slice(arguments);
        let output = self.run(&all);
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    fn provider(&self, tenant: &str, alias: &str) {
        let issuer = format!("https://{alias}.example.org");
        let added = self.run(&[
            "provider",
            "add",
            "--tenant",
            tenant,
            "--alias",
            alias,
            "--name",
            alias,
            "--issuer",
            &issuer,
            "--client-id",
            "hodor",
        ]);
        assert!(added.status.success(), "{added:?}");
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn tool(database: &TestDatabase) -> Tool<'_> {
    let tool = Tool {
        database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
    };
    for slug in ["acme", "globex"] {
        let created = tool.run(&["tenant", "create", "--slug", slug, "--name", slug]);
        assert!(created.status.success(), "{created:?}");
    }
    tool
}

/// The identifier on the first line of a rule's lines.
fn id_of(lines: &str) -> String {
    lines
        .split_whitespace()
        .next()
        .expect("an identifier")
        .to_owned()
}

#[tokio::test]
async fn an_operator_adds_lists_changes_and_removes_a_routing_rule() {
    let database = TestDatabase::start().await;
    let tool = tool(&database);
    tool.provider("acme", "corporate");
    tool.provider("acme", "partners");

    let application = "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f";
    let added = tool.routing(&[
        "add",
        "--tenant",
        "acme",
        "--name",
        "Example's people",
        "--priority",
        "10",
        "--application",
        application,
        "--domain",
        "Example.COM",
        "--domain",
        "example.org",
        "--network",
        "203.0.113.0/24",
        "--provider",
        "partners",
        "--provider",
        "corporate",
    ]);
    let id = id_of(&added);
    assert_eq!(
        added,
        format!(
            "{id} 10 Example's people\n\
             application {application}\n\
             domains example.com,example.org\n\
             networks 203.0.113.0/24\n\
             providers partners,corporate\n\
             own-ways off"
        )
    );
    let everyone = tool.routing(&[
        "add",
        "--tenant",
        "acme",
        "--name",
        "Everyone",
        "--own-ways",
        "on",
    ]);
    let everyone_id = id_of(&everyone);
    assert_eq!(
        everyone,
        format!(
            "{everyone_id} 100 Everyone\napplication -\ndomains -\nnetworks -\nproviders -\nown-ways on"
        )
    );
    assert_eq!(
        tool.routing(&["list", "--tenant", "acme"]),
        format!("{added}\n{everyone}"),
        "by priority"
    );

    // A change replaces the rule: what is not given is empty, or off.
    let changed = tool.routing(&[
        "change",
        "--tenant",
        "acme",
        "--rule",
        &id,
        "--name",
        "Corporate only",
        "--provider",
        "corporate",
    ]);
    assert_eq!(
        changed,
        format!(
            "{id} 100 Corporate only\napplication -\ndomains -\nnetworks -\nproviders corporate\nown-ways off"
        )
    );
    assert_eq!(
        tool.routing(&["list", "--tenant", "acme"]),
        format!("{changed}\n{everyone}"),
        "the same priority: the oldest first"
    );

    assert_eq!(
        tool.routing(&["remove", "--tenant", "acme", "--rule", &id]),
        format!("{id} removed")
    );
    assert_eq!(tool.routing(&["list", "--tenant", "acme"]), everyone);

    let types: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM platform.outbox
         WHERE event_type LIKE 'federation.routing_rule%' ORDER BY occurred_at, id",
    )
    .fetch_all(database.owner())
    .await
    .expect("events");
    assert_eq!(
        types,
        [
            "federation.routing_rule_created",
            "federation.routing_rule_created",
            "federation.routing_rule_changed",
            "federation.routing_rule_removed"
        ]
    );
}

#[tokio::test]
async fn a_routing_rule_is_refused_with_the_code_the_interface_gives() {
    let database = TestDatabase::start().await;
    let tool = tool(&database);
    tool.provider("globex", "theirs");
    for (arguments, code) in [
        (
            vec!["--name", "Nothing offered"],
            "federation.routing_rule_invalid",
        ),
        (
            vec!["--name", "Another tenant's", "--provider", "theirs"],
            "federation.routing_rule_invalid",
        ),
        (
            vec![
                "--name",
                "Bad range",
                "--network",
                "10.0.0.1/8",
                "--own-ways",
                "on",
            ],
            "federation.routing_rule_invalid",
        ),
    ] {
        let mut all = vec!["routing", "add", "--tenant", "acme"];
        all.extend(arguments.iter());
        let refused = tool.run(&all);
        assert!(!refused.status.success(), "{arguments:?}");
        assert!(
            text(&refused.stderr).contains(code),
            "{arguments:?}: {}",
            text(&refused.stderr)
        );
    }
    let theirs = tool.routing(&[
        "add",
        "--tenant",
        "globex",
        "--name",
        "Theirs",
        "--provider",
        "theirs",
    ]);
    // Acme neither changes nor removes Globex's rule.
    for arguments in [
        vec!["routing", "remove", "--tenant", "acme", "--rule"],
        vec![
            "routing",
            "change",
            "--tenant",
            "acme",
            "--name",
            "Mine",
            "--own-ways",
            "on",
            "--rule",
        ],
    ] {
        let mut all = arguments.clone();
        let id = id_of(&theirs);
        all.push(&id);
        let refused = tool.run(&all);
        assert!(!refused.status.success());
        assert!(
            text(&refused.stderr).contains("federation.routing_rule_not_found"),
            "{}",
            text(&refused.stderr)
        );
    }
    assert_eq!(tool.routing(&["list", "--tenant", "acme"]), "");
    assert_eq!(tool.routing(&["list", "--tenant", "globex"]), theirs);
}
