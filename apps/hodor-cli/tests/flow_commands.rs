//! The commands of a tenant's sign-in flow, run as the real binary against
//! a real database. See `docs/guide/people/edit-the-sign-in-flow.md`.

use hodor_adapters_crypto::{OsRandom, SecretKeys};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgPasswordStore, PgTenantDirectory};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_credential::testing::FakeHasher;
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext, UserId};
use hodor_tenant::api::TenantDirectory as _;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;

struct Tool<'a> {
    database: &'a TestDatabase,
    keys: String,
    files: PathBuf,
}

impl Tool<'_> {
    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
            .args(arguments)
            .env("HODOR_DATABASE_URL", self.database.app_url())
            .env("HODOR_SECRET_KEYS", &self.keys)
            .env("HODOR_PUBLIC_URL", "https://auth.example")
            .output()
            .expect("the command-line tool should run")
    }

    /// Runs `flow` with `arguments` for Acme, expecting it to succeed, and
    /// answers what it printed.
    fn flow(&self, arguments: &[&str]) -> String {
        let output = self.flow_output(arguments);
        assert!(
            output.status.success(),
            "{arguments:?}: {}",
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    /// Runs `flow` with `arguments` for Acme, expecting it to be refused,
    /// and answers what it said.
    fn refused(&self, arguments: &[&str]) -> String {
        let output = self.flow_output(arguments);
        assert!(!output.status.success(), "{arguments:?} was not refused");
        text(&output.stderr)
    }

    fn flow_output(&self, arguments: &[&str]) -> Output {
        let mut all = vec!["flow"];
        all.extend_from_slice(arguments);
        all.extend_from_slice(&["--tenant", "acme"]);
        self.run(&all)
    }

    fn file(&self, name: &str, contents: &serde_json::Value) -> String {
        let path = self.files.join(name);
        std::fs::write(&path, contents.to_string()).expect("written");
        path.display().to_string()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn tool(database: &TestDatabase) -> Tool<'_> {
    let files = std::env::temp_dir().join(format!(
        "hodor-cli-flow-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&files).expect("a folder");
    let tool = Tool {
        database,
        keys: format!("test:{}", SecretKeys::generate(&OsRandom).expose()),
        files,
    };
    let created = tool.run(&["tenant", "create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{created:?}");
    tool
}

/// An administrator of Acme who signs in with a password.
async fn administrator(tool: &Tool<'_>) -> UserId {
    let output = tool.run(&[
        "admin",
        "bootstrap",
        "--tenant",
        "acme",
        "--email",
        "root@acme.example",
    ]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let printed = text(&output.stdout);
    let user: UserId = printed
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|id| id.parse().ok())
        .expect("the user");
    let directory = PgTenantDirectory::new(tool.database.app().clone());
    let tenant = TenantContext::assume(
        directory
            .find_by_slug("acme")
            .await
            .expect("directory")
            .expect("acme")
            .tenant_id,
    );
    let password = Secret::from("correct horse battery staple".to_owned());
    CredentialService::new(
        Arc::new(tool.database.app().clone()),
        Arc::new(PgPasswordStore),
        Arc::new(FakeHasher::default()),
        Arc::new(SystemClock),
    )
    .set_password(
        &tenant,
        user,
        NewPassword {
            password: &password,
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
    user
}

fn a_password_alone() -> serde_json::Value {
    serde_json::json!({
        "description": "A password for everyone",
        "minimum_assurance": "single_factor",
        "steps": [
            { "authenticator": "identifier", "requirement": "required" },
            { "authenticator": "password", "requirement": "required" },
        ],
    })
}

#[tokio::test]
async fn an_operator_drafts_simulates_publishes_and_rolls_back_a_version() {
    let database = TestDatabase::start().await;
    let tool = tool(&database);

    assert_eq!(tool.flow(&["show"]), "in force\tbuilt-in");
    let built_in: serde_json::Value =
        serde_json::from_str(&tool.flow(&["built-in"])).expect("a document");
    assert_eq!(built_in["steps"][0]["authenticator"], "identifier");

    // A version from the built-in flow is kept with its errors: this tenant
    // has turned on neither sign-in by email nor a provider.
    let drafted = tool.flow(&["draft", "--from", "built-in"]);
    assert!(drafted.starts_with("1\tdraft\tinvalid\t"), "{drafted}");
    assert!(drafted.contains("not_offered"), "{drafted}");

    let file = tool.file("flow.json", &a_password_alone());
    let drafted = tool.flow(&["draft", "--file", &file]);
    assert!(
        drafted.starts_with("2\tdraft\tvalid\t0 errors"),
        "{drafted}"
    );

    // Nobody could repair the flow: publishing is refused.
    let refused = tool.refused(&["publish", "--version", "2"]);
    assert!(
        refused.contains("authentication.flow_would_lock_out"),
        "{refused}"
    );

    let administrator = administrator(&tool).await;
    let cases = tool.file(
        "cases.json",
        &serde_json::json!({ "cases": [
            { "person": { "user_id": administrator } },
            { "person": { "means": ["totp"] } },
        ] }),
    );
    let simulated = tool.flow(&["simulate", "--version", "2", "--cases", &cases]);
    let lines: Vec<&str> = simulated.lines().collect();
    assert_eq!(lines.len(), 2, "{simulated}");
    assert!(
        lines[0].starts_with("0\tdiffers\tthis version: password → completes"),
        "{simulated}"
    );
    assert!(
        lines[1].contains("this version: cannot complete, assurance_not_reachable"),
        "{simulated}"
    );

    let published = tool.flow(&["publish", "--version", "2"]);
    assert!(
        published.starts_with("in force\t2\tprevious built-in\t"),
        "{published}"
    );
    let refused = tool.refused(&["change", "--version", "2", "--file", &file]);
    assert!(
        refused.contains("authentication.flow_version_final"),
        "{refused}"
    );

    // Report-only beside it, then ended.
    let drafted = tool.flow(&["draft", "--from", "2"]);
    assert!(drafted.starts_with("3\tdraft\tvalid"), "{drafted}");
    let started = tool.flow(&["report-only", "start", "--version", "3", "--days", "3"]);
    assert!(
        started.starts_with("in force\t2\nreport-only\t3\tuntil "),
        "{started}"
    );
    assert_eq!(
        tool.flow(&["report-only", "results"]),
        "version 3 beside version 2\tsame 0\tasks_more 0\tasks_less 0\tasks_otherwise 0\tcannot_complete 0"
    );
    assert_eq!(tool.flow(&["report-only", "stop"]), "report-only ended");

    let versions = tool.flow(&["versions"]);
    let numbers: Vec<&str> = versions
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    assert_eq!(numbers, ["3", "2", "1"], "{versions}");
    let second = versions.lines().nth(1).expect("2");
    assert!(second.starts_with("2\tfinal\t"), "{versions}");
    assert!(second.contains("\tdrafted by -\tchanged "), "{versions}");
    assert!(second.ends_with("\tin force"), "{versions}");
    let read = tool.flow(&["get", "--version", "2"]);
    assert!(read.contains("\"A password for everyone\""), "{read}");
    assert!(read.contains("\n2\tfinal\tvalid"), "{read}");

    // Removing a draft, and the way back that asks for nothing.
    assert_eq!(tool.flow(&["remove", "--version", "1"]), "removed\t1");
    let rolled_back = tool.flow(&["rollback", "--version", "built-in"]);
    assert!(
        rolled_back.starts_with("in force\tbuilt-in\tprevious 2\t"),
        "{rolled_back}"
    );
    std::fs::remove_dir_all(&tool.files).ok();
}
