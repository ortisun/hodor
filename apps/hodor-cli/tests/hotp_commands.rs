//! Importing and removing a hardware HOTP token, run as the real binary
//! against a real database. See `docs/architecture/contexts/credential.md`,
//! "Command-line tool".

use hodor_adapters_crypto::{OsRandom, SecretKeys};
use hodor_adapters_postgres::testing::TestDatabase;
use std::path::PathBuf;
use std::process::{Command, Output};

const LOGIN: &str = "ana@example.com";

/// RFC 4226's secret, "12345678901234567890", in hexadecimal.
const SECRET_IN_HEXADECIMAL: &str = "3132333435363738393031323334353637383930";

struct Tool<'a> {
    database: &'a TestDatabase,
    keys: Option<String>,
}

impl Tool<'_> {
    fn run(&self, arguments: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hodor-cli"));
        command
            .args(arguments)
            .env("HODOR_DATABASE_URL", self.database.app_url());
        match &self.keys {
            Some(keys) => command.env("HODOR_SECRET_KEYS", keys),
            None => command.env_remove("HODOR_SECRET_KEYS"),
        };
        command.output().expect("the command-line tool should run")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// A file holding `content`, removed when dropped.
struct SecretFile(PathBuf);

impl SecretFile {
    fn holding(name: &str, content: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hodor-cli-hotp-{}-{name}", std::process::id()));
        std::fs::write(&path, content).expect("written");
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("a path in UTF-8")
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn an_operator_imports_a_hardware_token_and_removes_it() {
    let database = TestDatabase::start().await;
    let tool = Tool {
        database: &database,
        keys: Some(format!("test:{}", SecretKeys::generate(&OsRandom).expose())),
    };
    assert!(
        tool.run(&["tenant", "create", "--slug", "acme", "--name", "Acme Inc"])
            .status
            .success()
    );
    let made = tool.run(&["admin", "bootstrap", "--tenant", "acme", "--email", LOGIN]);
    assert!(made.status.success(), "{made:?}");
    let user: String = sqlx::query_scalar(
        "SELECT u.id::text FROM identity.\"user\" u JOIN tenant.tenant t ON t.id = u.tenant_id
         WHERE t.slug = 'acme'",
    )
    .fetch_one(database.owner())
    .await
    .expect("the person");

    let file = SecretFile::holding("hexadecimal", &format!("{SECRET_IN_HEXADECIMAL}\n"));
    let imported = tool.run(&[
        "hotp",
        "import",
        "--tenant",
        "acme",
        "--user",
        LOGIN,
        "--secret-file",
        file.path(),
        "--digits",
        "8",
        "--counter",
        "5",
    ]);
    assert!(imported.status.success(), "{imported:?}");
    let said = text(&imported.stdout);
    let mut lines = said.lines();
    assert_eq!(
        lines.next(),
        Some(format!("hotp {user} in-use digits 8 counter 5").as_str())
    );
    assert_eq!(
        lines.next(),
        Some("recovery codes, shown once: 10"),
        "a first second factor comes with recovery codes"
    );
    assert_eq!(lines.count(), 10);
    // Neither the secret nor the file's name is shown, and only the sealed
    // secret is stored.
    assert!(!said.contains(SECRET_IN_HEXADECIMAL));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT sealed_secret FROM credential.hotp")
        .fetch_one(database.owner())
        .await
        .expect("stored");
    assert!(
        !stored
            .windows(20)
            .any(|window| window == b"12345678901234567890")
    );

    // The same person named by their identifier; a token in Base32 takes
    // the place of the one in use, and the recovery codes stay.
    let file = SecretFile::holding("base32", "GEZDGNBV GY3TQOJQ GEZDGNBV GY3TQOJQ");
    let again = tool.run(&[
        "hotp",
        "import",
        "--tenant",
        "acme",
        "--user",
        &user,
        "--secret-file",
        file.path(),
    ]);
    assert_eq!(
        text(&again.stdout),
        format!("hotp {user} in-use digits 6 counter 0")
    );
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM credential.hotp")
        .fetch_one(database.owner())
        .await
        .expect("count");
    assert_eq!(tokens, 1);

    let removed = tool.run(&["hotp", "remove", "--tenant", "acme", "--user", LOGIN]);
    assert_eq!(text(&removed.stdout), format!("hotp {user} removed"));
    let none = tool.run(&["hotp", "remove", "--tenant", "acme", "--user", LOGIN]);
    assert!(!none.status.success());
    assert!(
        text(&none.stderr).contains("credential.hotp_not_found"),
        "{none:?}"
    );
}

#[tokio::test]
async fn a_secret_that_is_not_one_or_a_token_of_seven_digits_is_refused() {
    let database = TestDatabase::start().await;
    let keys = Some(format!("test:{}", SecretKeys::generate(&OsRandom).expose()));
    let tool = Tool {
        database: &database,
        keys: keys.clone(),
    };
    assert!(
        tool.run(&["tenant", "create", "--slug", "acme", "--name", "Acme"])
            .status
            .success()
    );
    assert!(
        tool.run(&["admin", "bootstrap", "--tenant", "acme", "--email", LOGIN])
            .status
            .success()
    );
    let import = |file: &str, digits: &str| {
        tool.run(&[
            "hotp",
            "import",
            "--tenant",
            "acme",
            "--user",
            LOGIN,
            "--secret-file",
            file,
            "--digits",
            digits,
        ])
    };
    for (content, digits, code) in [
        ("not a secret!", "6", "credential.hotp_secret_invalid"),
        // Eight bytes: shorter than RFC 4226 allows.
        ("3132333435363738", "6", "credential.hotp_secret_invalid"),
        (SECRET_IN_HEXADECIMAL, "7", "credential.hotp_digits_invalid"),
    ] {
        let file = SecretFile::holding(code, content);
        let refused = import(file.path(), digits);
        assert!(!refused.status.success());
        assert!(text(&refused.stderr).contains(code), "{refused:?}");
    }
    let missing = import("/nonexistent/hodor-secret", "6");
    assert!(
        text(&missing.stderr).contains("credential.hotp_secret_invalid"),
        "{missing:?}"
    );

    let without_keys = Tool {
        database: &database,
        keys: None,
    };
    let file = SecretFile::holding("no-keys", SECRET_IN_HEXADECIMAL);
    let refused = without_keys.run(&[
        "hotp",
        "import",
        "--tenant",
        "acme",
        "--user",
        LOGIN,
        "--secret-file",
        file.path(),
    ]);
    assert!(
        text(&refused.stderr).contains("secret.keys_missing"),
        "{refused:?}"
    );
}
