//! The audit command, run as the real binary against a real database.

use hodor_adapters_crypto::Sha256Digest;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{AuditChainHeads, AuditRetention, OutboxDispatcher, PgAuditLog};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_kernel::{Clock, SystemClock, Timestamp};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;

fn cli(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .output()
        .expect("the command-line tool should run")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// The command-line tool with no database at all.
fn offline(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(arguments)
        .env_remove("HODOR_DATABASE_URL")
        .output()
        .expect("the command-line tool should run")
}

/// A clock stopped some days ago.
struct DaysAgo(i64);

impl Clock for DaysAgo {
    fn now(&self) -> Timestamp {
        SystemClock.now() - time::Duration::days(self.0)
    }
}

/// A file of this test's own, removed by the caller.
fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "hodor-cli-audit-{}-{name}",
        std::process::id() as u128 * 1_000_000
            + u128::from(time::OffsetDateTime::now_utc().nanosecond())
    ))
}

/// Does the worker's part: turns every waiting event into an audit record.
async fn record_events(database: &TestDatabase) {
    record_events_days_ago(database, 0).await;
}

/// The worker's part, as if it had run `days` ago.
async fn record_events_days_ago(database: &TestDatabase, days: i64) {
    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(DaysAgo(days)),
    );
    let dispatcher = OutboxDispatcher::new(
        database.platform().clone(),
        database.app().clone(),
        vec![Arc::new(AuditHandler::new(audit))],
    );
    while dispatcher
        .dispatch_batch(100)
        .await
        .expect("dispatch")
        .delivered
        > 0
    {}
}

#[tokio::test]
async fn an_intact_chain_is_reported_and_a_changed_record_is_found() {
    let database = TestDatabase::start().await;
    let commands: [&[&str]; 3] = [
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
        &["tenant", "suspend", "--slug", "acme", "--reason", "unpaid"],
        &["tenant", "reactivate", "--slug", "acme"],
    ];
    for arguments in commands {
        let output = cli(&database, arguments);
        assert!(output.status.success(), "{}", text(&output.stderr));
    }
    record_events(&database).await;
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM audit.record")
        .fetch_one(database.owner())
        .await
        .expect("count");
    assert!(records >= 3, "{records} records");

    let intact = cli(&database, &["audit", "verify", "--tenant", "acme"]);
    assert!(intact.status.success(), "{}", text(&intact.stderr));
    assert_eq!(text(&intact.stdout), format!("intact: {records} records"));

    // Someone who owns the table switches its protection off and rewrites
    // why the tenant was suspended.
    for statement in [
        "ALTER TABLE audit.record DISABLE TRIGGER record_is_append_only",
        "UPDATE audit.record SET details = jsonb_set(details, '{reason}', '\"nothing\"')
         WHERE action = 'tenant.suspended'",
        "ALTER TABLE audit.record ENABLE TRIGGER record_is_append_only",
    ] {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .expect("forced change");
    }
    let changed: i64 =
        sqlx::query_scalar("SELECT sequence FROM audit.record WHERE action = 'tenant.suspended'")
            .fetch_one(database.owner())
            .await
            .expect("sequence");

    let broken = cli(&database, &["audit", "verify", "--tenant", "acme"]);
    assert!(!broken.status.success());
    let message = text(&broken.stderr);
    assert!(
        message.contains(&format!("broken at record {changed}")),
        "{message}"
    );
    assert!(message.contains("it was changed"), "{message}");
}

#[tokio::test]
async fn a_tenant_with_no_records_is_intact_and_an_unknown_tenant_is_an_error() {
    let database = TestDatabase::start().await;
    cli(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    );

    // Nothing has been recorded yet: the worker has not run.
    let empty = cli(&database, &["audit", "verify", "--tenant", "acme"]);
    assert!(empty.status.success(), "{}", text(&empty.stderr));
    assert_eq!(text(&empty.stdout), "intact: 0 records");

    let unknown = cli(&database, &["audit", "verify", "--tenant", "nobody"]);
    assert!(!unknown.status.success());
    assert!(text(&unknown.stderr).contains("tenant.not_found"));
}

fn succeeded(output: &Output) -> String {
    assert!(output.status.success(), "{}", text(&output.stderr));
    text(&output.stdout)
}

#[tokio::test]
async fn an_export_verifies_without_the_database_and_holds_only_its_tenant() {
    let database = TestDatabase::start().await;
    for arguments in [
        &["tenant", "create", "--slug", "acme", "--name", "Acme"][..],
        &["tenant", "suspend", "--slug", "acme", "--reason", "unpaid"],
        &["tenant", "reactivate", "--slug", "acme"],
        &["tenant", "create", "--slug", "globex", "--name", "Globex"],
        &[
            "tenant", "suspend", "--slug", "globex", "--reason", "unpaid",
        ],
    ] {
        succeeded(&cli(&database, arguments));
    }
    record_events(&database).await;
    let (acme, records): (sqlx::types::Uuid, i64) = sqlx::query_as(
        "SELECT t.id, (SELECT count(*) FROM audit.record r WHERE r.tenant_id = t.id)
         FROM tenant.tenant t WHERE t.slug = 'acme'",
    )
    .fetch_one(database.owner())
    .await
    .expect("acme");

    let export = succeeded(&cli(&database, &["audit", "export", "--tenant", "acme"]));
    let lines: Vec<&str> = export.lines().collect();
    assert_eq!(
        lines.len() as i64,
        records + 2,
        "a first line, the records, a last line"
    );
    for line in &lines[1..lines.len() - 1] {
        let record: serde_json::Value = serde_json::from_str(line).expect("a record");
        assert!(record["hash"].as_str().is_some_and(|hash| hash.len() == 64));
    }
    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("the first line");
    assert_eq!(first["tenant_id"], acme.to_string());
    assert!(
        !export.contains("globex"),
        "another tenant's records are not exported"
    );

    let file = scratch("acme.ndjson");
    std::fs::write(&file, &export).expect("written");
    let path = file.to_str().expect("a path");
    assert_eq!(
        succeeded(&offline(&["audit", "verify", "--file", path])),
        format!("intact: {records} records, 1 to {records}")
    );

    // A part verifies on its own, from the record before it.
    let part = succeeded(&cli(
        &database,
        &[
            "audit", "export", "--tenant", "acme", "--from", "2", "--to", "2",
        ],
    ));
    std::fs::write(&file, &part).expect("written");
    assert_eq!(
        succeeded(&offline(&["audit", "verify", "--file", path])),
        "intact: 1 records, 2 to 2"
    );

    // A changed record, and a file cut short, are found.
    let changed = export.replacen("\"tenant.suspended\"", "\"tenant.reactivated\"", 1);
    std::fs::write(&file, &changed).expect("written");
    let broken = offline(&["audit", "verify", "--file", path]);
    assert!(!broken.status.success());
    let message = text(&broken.stderr);
    assert!(
        message.contains("the audit export of acme is broken at record"),
        "{message}"
    );
    assert!(message.contains("it was changed"), "{message}");
    let cut_short: String = lines[..lines.len() - 2].join("\n");
    std::fs::write(&file, cut_short).expect("written");
    let broken = offline(&["audit", "verify", "--file", path]);
    assert!(!broken.status.success());
    std::fs::remove_file(&file).expect("removed");

    // Each export is recorded in acme's chain, by the system, with its run
    // and its count; globex, whose records were never exported, has none.
    record_events(&database).await;
    let exports: Vec<(String, serde_json::Value, serde_json::Value)> = sqlx::query_as(
        "SELECT t.slug, r.actor, r.details FROM audit.record r
         JOIN tenant.tenant t ON t.id = r.tenant_id
         WHERE r.action = 'audit.exported' ORDER BY r.sequence",
    )
    .fetch_all(database.owner())
    .await
    .expect("the records of the exports");
    assert_eq!(exports.len(), 2, "{exports:?}");
    for (slug, actor, _) in &exports {
        assert_eq!(slug, "acme");
        assert_eq!(actor, &serde_json::json!({ "kind": "system" }));
    }
    assert_eq!(
        exports[0].2,
        serde_json::json!({
            "first_sequence": 1,
            "last_sequence": records,
            "records": records,
            "next_sequence": null,
        })
    );
    assert_eq!(exports[1].2["first_sequence"], 2);
    assert_eq!(exports[1].2["records"], 1);
    // The chain, the records of the exports included, still verifies.
    assert!(
        succeeded(&cli(&database, &["audit", "verify", "--tenant", "acme"]))
            .starts_with("intact: ")
    );
}

#[tokio::test]
async fn a_chain_cut_by_retention_verifies_from_its_anchor() {
    let database = TestDatabase::start().await;
    succeeded(&cli(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    ));
    succeeded(&cli(
        &database,
        &["tenant", "suspend", "--slug", "acme", "--reason", "unpaid"],
    ));
    succeeded(&cli(&database, &["tenant", "reactivate", "--slug", "acme"]));
    record_events_days_ago(&database, 100).await;
    let old: i64 = sqlx::query_scalar("SELECT max(sequence) FROM audit.record")
        .fetch_one(database.owner())
        .await
        .expect("count");

    assert_eq!(
        succeeded(&cli(&database, &["tenant", "retention", "--slug", "acme"])),
        "acme retention audit-records forever sessions installation account-deletion-grace 14 sign-in-history installation"
    );
    let refused = cli(
        &database,
        &[
            "tenant",
            "retention",
            "--slug",
            "acme",
            "--audit-records",
            "29",
        ],
    );
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("tenant.settings_invalid"));
    assert_eq!(
        succeeded(&cli(
            &database,
            &[
                "tenant",
                "retention",
                "--slug",
                "acme",
                "--audit-records",
                "30",
                "--sessions",
                "3",
                "--account-deletion-grace",
                "0"
            ],
        )),
        "acme retention audit-records 30 sessions 3 account-deletion-grace 0 sign-in-history installation"
    );
    let refused = cli(
        &database,
        &[
            "tenant",
            "retention",
            "--slug",
            "acme",
            "--account-deletion-grace",
            "31",
        ],
    );
    assert!(!refused.status.success());
    assert!(text(&refused.stderr).contains("tenant.settings_invalid"));
    record_events(&database).await;

    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    );
    let report = AuditRetention::new(database.platform().clone(), audit)
        .run(SystemClock.now(), 1_000)
        .await
        .expect("cut");
    assert_eq!(report.removed as i64, old);
    record_events(&database).await;

    // The change of retention, and the cut itself.
    assert_eq!(
        succeeded(&cli(&database, &["audit", "verify", "--tenant", "acme"])),
        format!("intact: 2 records, {} to {}", old + 1, old + 2)
    );
    let export = succeeded(&cli(&database, &["audit", "export", "--tenant", "acme"]));
    let file = scratch("cut.ndjson");
    std::fs::write(&file, &export).expect("written");
    assert_eq!(
        succeeded(&offline(&[
            "audit",
            "verify",
            "--file",
            file.to_str().expect("a path")
        ])),
        format!("intact: 2 records, {} to {}", old + 1, old + 2)
    );
    std::fs::remove_file(&file).expect("removed");
}

#[tokio::test]
async fn a_chain_rewritten_whole_is_found_from_the_hash_kept_outside() {
    let database = TestDatabase::start().await;
    succeeded(&cli(
        &database,
        &["tenant", "create", "--slug", "acme", "--name", "Acme"],
    ));
    succeeded(&cli(
        &database,
        &["tenant", "suspend", "--slug", "acme", "--reason", "unpaid"],
    ));
    record_events(&database).await;

    // The worker writes the head outside.
    let heads = AuditChainHeads::new(database.platform().clone())
        .read(SystemClock.now(), None)
        .await
        .expect("heads");
    assert_eq!(heads.len(), 1);
    let kept = heads[0].head.sequence;
    let anchors = scratch("anchors.ndjson");
    let lines: String = heads.iter().map(|head| head.line() + "\n").collect();
    std::fs::write(&anchors, lines).expect("written");
    let anchors_path = anchors.to_str().expect("a path");
    assert_eq!(
        succeeded(&cli(
            &database,
            &[
                "audit",
                "verify",
                "--tenant",
                "acme",
                "--anchors",
                anchors_path
            ],
        )),
        format!("intact: {kept} records; 1 hashes kept outside agree")
    );

    // Someone who owns the tables removes the whole chain and lets a new
    // one, with other contents, grow in its place: on its own, it
    // verifies.
    for statement in [
        "ALTER TABLE audit.record DISABLE TRIGGER record_is_append_only",
        "DELETE FROM audit.record",
        "ALTER TABLE audit.record ENABLE TRIGGER record_is_append_only",
        "UPDATE audit.chain_head SET sequence = 0, hash = decode(repeat('00', 32), 'hex')",
    ] {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .expect("forced change");
    }
    for _ in 0..kept {
        succeeded(&cli(&database, &["tenant", "reactivate", "--slug", "acme"]));
        succeeded(&cli(
            &database,
            &["tenant", "suspend", "--slug", "acme", "--reason", "x"],
        ));
    }
    record_events(&database).await;
    succeeded(&cli(&database, &["audit", "verify", "--tenant", "acme"]));

    let found = cli(
        &database,
        &[
            "audit",
            "verify",
            "--tenant",
            "acme",
            "--anchors",
            anchors_path,
        ],
    );
    assert!(!found.status.success());
    let message = text(&found.stderr);
    assert!(
        message.contains(&format!(
            "broken at record {kept}: its hash is not the one kept outside"
        )),
        "{message}"
    );

    // Cut short instead: the chain ends before the kept hash.
    for statement in [
        "ALTER TABLE audit.record DISABLE TRIGGER record_is_append_only",
        "DELETE FROM audit.record",
        "ALTER TABLE audit.record ENABLE TRIGGER record_is_append_only",
        "UPDATE audit.chain_head SET sequence = 0, hash = decode(repeat('00', 32), 'hex')",
    ] {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .expect("forced change");
    }
    let found = cli(
        &database,
        &[
            "audit",
            "verify",
            "--tenant",
            "acme",
            "--anchors",
            anchors_path,
        ],
    );
    assert!(!found.status.success());
    assert!(text(&found.stderr).contains("the chain ends before a hash kept outside"));
    std::fs::remove_file(&anchors).expect("removed");
}

/// What `audit verify --file` said on its standard error, having failed.
fn refused(path: &str) -> String {
    let output = offline(&["audit", "verify", "--file", path]);
    assert!(!output.status.success(), "{}", text(&output.stdout));
    text(&output.stderr)
}

#[test]
fn a_file_that_cannot_be_read_is_refused_saying_why() {
    let cannot = "audit.export_unreadable: the export cannot be read: ";

    let missing = scratch("missing.ndjson");
    let said = refused(missing.to_str().expect("a path"));
    assert!(
        said.contains(&format!("{cannot}the file was not found")),
        "{said}"
    );

    let file = scratch("unreadable.ndjson");
    let path = file.to_str().expect("a path");
    std::fs::write(&file, "{\"export\":\"hodor.audit.v1\"}\n").expect("written");
    let said = refused(path);
    assert!(
        said.contains(&format!("{cannot}line 1 lacks the field tenant_id")),
        "{said}"
    );

    std::fs::write(&file, "\n{\"export\":\"hodor.audit.v1\",\n").expect("written");
    let said = refused(path);
    assert!(
        said.contains(&format!("{cannot}line 2 is not JSON")),
        "{said}"
    );

    std::fs::write(&file, [0xff, 0xfe, 0x00]).expect("written");
    let said = refused(path);
    assert!(
        said.contains(&format!("{cannot}the file is not UTF-8 text")),
        "{said}"
    );
    std::fs::remove_file(&file).expect("removed");
}

#[cfg(unix)]
#[test]
fn a_file_its_user_may_not_read_is_refused_saying_so() {
    use std::os::unix::fs::PermissionsExt as _;

    let folder = scratch("closed");
    std::fs::create_dir(&folder).expect("created");
    let file = folder.join("audit.ndjson");
    std::fs::write(&file, "{}\n").expect("written");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).expect("closed");
    // The superuser reads whatever the permissions say: there is nothing to
    // check when the tests run as it.
    let readable = std::fs::read(&file).is_ok();
    let path = file.to_str().expect("a path");
    let said = (!readable).then(|| refused(path));
    // The same folder given as the hashes kept outside, with an export that
    // is there.
    let export = scratch("open.ndjson");
    std::fs::write(&export, "{}\n").expect("written");
    let kept = (!readable).then(|| {
        let output = offline(&[
            "audit",
            "verify",
            "--file",
            export.to_str().expect("a path"),
            "--anchors",
            path,
        ]);
        assert!(!output.status.success());
        text(&output.stderr)
    });
    std::fs::remove_file(&export).expect("removed");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).expect("opened");
    std::fs::remove_dir_all(&folder).expect("removed");
    if let Some(said) = said {
        assert!(
            said.contains(
                "audit.export_unreadable: the export cannot be read: \
                 permission to read the file was denied"
            ),
            "{said}"
        );
    }
    if let Some(kept) = kept {
        assert!(
            kept.contains(
                "audit.kept_hashes_unreadable: the file of hashes kept outside cannot be \
                 read: permission to read the file was denied"
            ),
            "{kept}"
        );
    }
}

#[test]
fn a_file_of_kept_hashes_that_cannot_be_read_is_refused_saying_why() {
    let cannot = "audit.kept_hashes_unreadable: the file of hashes kept outside cannot be read: ";
    // The hashes kept outside are read before the export, which only has to
    // be there.
    let export = scratch("export.ndjson");
    std::fs::write(&export, "{}\n").expect("written");
    let export_path = export.to_str().expect("a path");
    let anchors = scratch("anchors.ndjson");
    let anchors_path = anchors.to_str().expect("a path");
    let refused_with = |anchors: &str| {
        let output = offline(&[
            "audit",
            "verify",
            "--file",
            export_path,
            "--anchors",
            anchors,
        ]);
        assert!(!output.status.success(), "{}", text(&output.stdout));
        text(&output.stderr)
    };

    let said = refused_with(anchors_path);
    assert!(
        said.contains(&format!("{cannot}the file was not found")),
        "{said}"
    );

    let secret = "a hash nobody else may read";
    std::fs::write(
        &anchors,
        format!(
            "{{\"tenant_id\":\"0193f0a1-0000-7000-8000-000000000000\",\"tenant\":\"acme\",\
             \"sequence\":1,\"hash\":\"{secret}\",\"written_at\":\"2026-12-04T00:00:00Z\"}}\n"
        ),
    )
    .expect("written");
    let said = refused_with(anchors_path);
    assert!(
        said.contains(&format!(
            "{cannot}line 1 has a field hash that is not 32 bytes in hexadecimal"
        )),
        "{said}"
    );
    assert!(!said.contains(secret), "{said}");

    std::fs::write(&anchors, "{\"tenant\":\"acme\"}\n").expect("written");
    let said = refused_with(anchors_path);
    assert!(
        said.contains(&format!("{cannot}line 1 lacks the field tenant_id")),
        "{said}"
    );

    std::fs::remove_file(&anchors).expect("removed");
    std::fs::remove_file(&export).expect("removed");
}
