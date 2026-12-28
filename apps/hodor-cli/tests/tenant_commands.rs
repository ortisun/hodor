//! The tenant commands, run as the real binary against a real database.

use hodor_adapters_postgres::testing::TestDatabase;
use std::process::{Command, Output};

fn cli(database: &TestDatabase, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .arg("tenant")
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .output()
        .expect("the command-line tool should run")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_owned()
}

#[tokio::test]
async fn tenants_are_created_listed_suspended_and_reactivated() {
    let database = TestDatabase::start().await;

    let created = cli(
        &database,
        &["create", "--slug", "acme", "--name", "Acme Corporation"],
    );
    assert!(created.status.success(), "{}", stderr(&created));
    assert!(
        stdout(&created).starts_with("created acme "),
        "{}",
        stdout(&created)
    );

    cli(
        &database,
        &[
            "create",
            "--slug",
            "globex",
            "--name",
            "Globex",
            "--open-registration",
        ],
    );

    let listed = stdout(&cli(&database, &["list"]));
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "{listed}");
    assert!(
        lines[0].starts_with("acme ") && lines[0].ends_with(" active"),
        "{listed}"
    );
    assert!(
        lines[1].starts_with("globex ") && lines[1].ends_with(" active"),
        "{listed}"
    );

    let suspended = cli(
        &database,
        &["suspend", "--slug", "acme", "--reason", "unpaid invoice"],
    );
    assert_eq!(stdout(&suspended), "acme suspended");
    assert!(stdout(&cli(&database, &["list"])).contains(" suspended"));

    let reactivated = cli(&database, &["reactivate", "--slug", "acme"]);
    assert_eq!(stdout(&reactivated), "acme active");
}

#[tokio::test]
async fn creating_the_system_tenant_is_safe_to_repeat() {
    let database = TestDatabase::start().await;

    let first = stdout(&cli(&database, &["create-system"]));
    let second = stdout(&cli(&database, &["create-system"]));

    assert!(first.starts_with("created system "), "{first}");
    assert_eq!(second, first.replacen("created", "exists", 1));
    assert_eq!(stdout(&cli(&database, &["list"])).lines().count(), 1);
}

#[tokio::test]
async fn failures_exit_non_zero_with_the_error_code() {
    let database = TestDatabase::start().await;
    cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);

    for (arguments, code) in [
        (
            vec!["create", "--slug", "acme", "--name", "Again"],
            "tenant.slug_taken",
        ),
        (
            vec!["create", "--slug", "system", "--name", "Sneaky"],
            "tenant.slug_reserved",
        ),
        (
            vec!["create", "--slug", "Not Valid", "--name", "Bad"],
            "tenant.slug_invalid",
        ),
        (
            vec!["suspend", "--slug", "nobody", "--reason", "x"],
            "tenant.not_found",
        ),
        (
            vec!["reactivate", "--slug", "acme"],
            "tenant.invalid_transition",
        ),
    ] {
        let output = cli(&database, &arguments);
        assert!(!output.status.success(), "{arguments:?} should fail");
        assert!(
            stderr(&output).contains(code),
            "{arguments:?}: {}",
            stderr(&output)
        );
    }
    assert_eq!(stdout(&cli(&database, &["list"])).lines().count(), 1);
}

#[tokio::test]
async fn the_depth_of_groups_is_set_within_its_bounds() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));

    let set = cli(
        &database,
        &["group-depth", "--slug", "acme", "--depth", "3"],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(stdout(&set), "acme group-depth 3");
    let (depth,): (Option<i32>,) =
        sqlx::query_as("SELECT (settings -> 'groups' ->> 'max_depth')::integer FROM tenant.tenant")
            .fetch_one(database.owner())
            .await
            .expect("the setting");
    assert_eq!(depth, Some(3));

    for refused in ["0", "11"] {
        let out = cli(
            &database,
            &["group-depth", "--slug", "acme", "--depth", refused],
        );
        assert!(!out.status.success(), "{refused} was accepted");
    }
}

#[tokio::test]
async fn signing_in_by_email_is_turned_on_and_off_one_method_at_a_time() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = || async {
        let (policy,): (Option<String>,) = sqlx::query_as(
            "SELECT (settings -> 'authentication' -> 'email_sign_in')::text FROM tenant.tenant",
        )
        .fetch_one(database.owner())
        .await
        .expect("the setting");
        policy
    };
    let shown = cli(&database, &["email-sign-in", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(stdout(&shown), "acme email-sign-in code off link off");

    let set = cli(
        &database,
        &["email-sign-in", "--slug", "acme", "--code", "on"],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(stdout(&set), "acme email-sign-in code on link off");
    let set = cli(
        &database,
        &["email-sign-in", "--slug", "acme", "--link", "on"],
    );
    assert_eq!(stdout(&set), "acme email-sign-in code on link on");
    let set = cli(
        &database,
        &[
            "email-sign-in",
            "--slug",
            "acme",
            "--code",
            "off",
            "--link",
            "on",
        ],
    );
    assert_eq!(stdout(&set), "acme email-sign-in code off link on");
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"code": false, "link": true}"#)
    );
    let refused = cli(
        &database,
        &["email-sign-in", "--slug", "acme", "--code", "yes"],
    );
    assert!(!refused.status.success(), "an unknown value was accepted");
    let unknown = cli(
        &database,
        &["email-sign-in", "--slug", "nowhere", "--code", "on"],
    );
    assert!(!unknown.status.success(), "an unknown tenant was accepted");
}

#[tokio::test]
async fn the_policy_on_breached_passwords_is_set_one_choice_at_a_time() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = || async {
        let (policy,): (Option<String>,) = sqlx::query_as(
            "SELECT jsonb_build_object('reject_breached', settings -> 'password' -> 'reject_breached',
                                       'breached_unreachable', settings -> 'password' -> 'breached_unreachable')::text
             FROM tenant.tenant",
        )
        .fetch_one(database.owner())
        .await
        .expect("the setting");
        policy
    };
    let shown = cli(&database, &["breached-passwords", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme breached-passwords reject on when-unreachable allow"
    );
    let set = cli(
        &database,
        &[
            "breached-passwords",
            "--slug",
            "acme",
            "--when-unreachable",
            "refuse",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme breached-passwords reject on when-unreachable refuse"
    );
    let set = cli(
        &database,
        &["breached-passwords", "--slug", "acme", "--reject", "off"],
    );
    assert_eq!(
        stdout(&set),
        "acme breached-passwords reject off when-unreachable refuse"
    );
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"reject_breached": false, "breached_unreachable": "refuse"}"#)
    );
    let refused = cli(
        &database,
        &[
            "breached-passwords",
            "--slug",
            "acme",
            "--when-unreachable",
            "maybe",
        ],
    );
    assert!(!refused.status.success(), "an unknown value was accepted");
}

#[tokio::test]
async fn the_life_and_the_requirement_of_pushed_requests_are_set_within_their_bounds() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let shown = cli(&database, &["pushed-requests", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme pushed-requests seconds 60 required off"
    );

    let set = cli(
        &database,
        &["pushed-requests", "--slug", "acme", "--seconds", "600"],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme pushed-requests seconds 600 required off"
    );
    let set = cli(
        &database,
        &["pushed-requests", "--slug", "acme", "--required", "on"],
    );
    assert_eq!(stdout(&set), "acme pushed-requests seconds 600 required on");
    let (policy,): (Option<String>,) =
        sqlx::query_as("SELECT (settings -> 'pushed_requests')::text FROM tenant.tenant")
            .fetch_one(database.owner())
            .await
            .expect("the setting");
    assert_eq!(
        policy.as_deref(),
        Some(r#"{"required": true, "lifetime_seconds": 600}"#)
    );

    for refused in ["9", "601"] {
        let out = cli(
            &database,
            &["pushed-requests", "--slug", "acme", "--seconds", refused],
        );
        assert!(!out.status.success(), "{refused} was accepted");
        assert!(
            stderr(&out).contains("tenant.settings_invalid"),
            "{}",
            stderr(&out)
        );
    }
}

#[tokio::test]
async fn a_tenant_asks_for_dpop_nonces_or_does_not() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = || async {
        let (policy,): (Option<String>,) =
            sqlx::query_as("SELECT (settings -> 'dpop')::text FROM tenant.tenant")
                .fetch_one(database.owner())
                .await
                .expect("the setting");
        policy
    };
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"nonces_required": false}"#),
        "a new tenant does not ask for nonces"
    );
    let set = cli(&database, &["dpop", "--slug", "acme", "--nonces", "on"]);
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(stdout(&set), "acme dpop nonces on");
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"nonces_required": true}"#)
    );
    let set = cli(&database, &["dpop", "--slug", "acme", "--nonces", "off"]);
    assert_eq!(stdout(&set), "acme dpop nonces off");
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"nonces_required": false}"#)
    );
    let refused = cli(&database, &["dpop", "--slug", "acme", "--nonces", "yes"]);
    assert!(!refused.status.success(), "an unknown value was accepted");
    let unknown = cli(&database, &["dpop", "--slug", "nowhere", "--nonces", "on"]);
    assert!(!unknown.status.success(), "an unknown tenant was accepted");
}

#[tokio::test]
async fn a_tenant_sets_reads_and_clears_its_own_bounds_on_requests() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = cli(&database, &["request-limits", "--slug", "acme"]);
    assert!(read.status.success(), "{}", stderr(&read));
    assert_eq!(stdout(&read), "acme request-limits none");

    let set = cli(
        &database,
        &[
            "request-limits",
            "--slug",
            "acme",
            "--limit",
            "token.address=100",
            "--limit",
            "registration.client=5",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme request-limits token.address=100\nacme request-limits registration.client=5"
    );
    let (stored,): (Option<String>,) =
        sqlx::query_as("SELECT (settings -> 'request_limits')::text FROM tenant.tenant")
            .fetch_one(database.owner())
            .await
            .expect("the setting");
    assert_eq!(
        stored.as_deref(),
        Some(
            r#"[{"bound": "address", "endpoint": "token", "per_minute": 100}, {"bound": "client", "endpoint": "registration", "per_minute": 5}]"#
        )
    );
    let read = cli(&database, &["request-limits", "--slug", "acme"]);
    assert_eq!(stdout(&read), stdout(&set));

    for refused in [
        "token.address=0",
        "interaction.client=5",
        "userinfo.address=5",
        "token=5",
        "token.address=many",
    ] {
        let answer = cli(
            &database,
            &["request-limits", "--slug", "acme", "--limit", refused],
        );
        assert!(!answer.status.success(), "{refused} was accepted");
    }
    let twice = cli(
        &database,
        &[
            "request-limits",
            "--slug",
            "acme",
            "--limit",
            "token.address=5",
            "--limit",
            "token.address=6",
        ],
    );
    assert!(
        !twice.status.success(),
        "one bound given twice was accepted"
    );
    let both = cli(
        &database,
        &[
            "request-limits",
            "--slug",
            "acme",
            "--limit",
            "token.address=5",
            "--clear",
        ],
    );
    assert!(!both.status.success(), "--limit with --clear was accepted");

    let cleared = cli(&database, &["request-limits", "--slug", "acme", "--clear"]);
    assert!(cleared.status.success(), "{}", stderr(&cleared));
    assert_eq!(stdout(&cleared), "acme request-limits none");
    let unknown = cli(&database, &["request-limits", "--slug", "nowhere"]);
    assert!(!unknown.status.success(), "an unknown tenant was accepted");
}

#[tokio::test]
async fn a_tenant_turns_session_management_on_and_off() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = || async {
        let (policy,): (Option<String>,) =
            sqlx::query_as("SELECT (settings -> 'session_management')::text FROM tenant.tenant")
                .fetch_one(database.owner())
                .await
                .expect("the setting");
        policy
    };
    assert_eq!(
        read().await.as_deref(),
        Some(r#"{"enabled": false}"#),
        "off unless the tenant turns it on"
    );
    let set = cli(
        &database,
        &["session-management", "--slug", "acme", "--enabled", "on"],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(stdout(&set), "acme session-management enabled on");
    assert_eq!(read().await.as_deref(), Some(r#"{"enabled": true}"#));
    let set = cli(
        &database,
        &["session-management", "--slug", "acme", "--enabled", "off"],
    );
    assert_eq!(stdout(&set), "acme session-management enabled off");
    assert_eq!(read().await.as_deref(), Some(r#"{"enabled": false}"#));
    let refused = cli(
        &database,
        &["session-management", "--slug", "acme", "--enabled", "yes"],
    );
    assert!(!refused.status.success(), "an unknown value was accepted");
    let unknown = cli(
        &database,
        &["session-management", "--slug", "nowhere", "--enabled", "on"],
    );
    assert!(!unknown.status.success(), "an unknown tenant was accepted");
}

#[tokio::test]
async fn a_tenant_offers_backchannel_authentication_within_its_bounds() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let shown = cli(&database, &["backchannel-authentication", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme backchannel-authentication enabled off seconds 120 interval 5 approval-assurance multi-factor email off device-service-assurance none",
        "off by default"
    );
    let set = cli(
        &database,
        &[
            "backchannel-authentication",
            "--slug",
            "acme",
            "--enabled",
            "on",
            "--seconds",
            "300",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme backchannel-authentication enabled on seconds 300 interval 5 approval-assurance multi-factor email off device-service-assurance none"
    );
    let set = cli(
        &database,
        &[
            "backchannel-authentication",
            "--slug",
            "acme",
            "--interval",
            "10",
        ],
    );
    assert_eq!(
        stdout(&set),
        "acme backchannel-authentication enabled on seconds 300 interval 10 approval-assurance multi-factor email off device-service-assurance none",
        "what is not given stays as it was"
    );
    for (flag, value) in [
        ("--seconds", "9"),
        ("--seconds", "601"),
        ("--interval", "4"),
        ("--interval", "61"),
    ] {
        let refused = cli(
            &database,
            &["backchannel-authentication", "--slug", "acme", flag, value],
        );
        assert!(!refused.status.success(), "{flag} {value} was accepted");
        assert!(
            stderr(&refused).contains("tenant.settings_invalid"),
            "{}",
            stderr(&refused)
        );
    }
    let set = cli(
        &database,
        &[
            "backchannel-authentication",
            "--slug",
            "acme",
            "--approval-assurance",
            "phishing-resistant",
            "--email",
            "on",
            "--device-service-assurance",
            "multi-factor",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme backchannel-authentication enabled on seconds 300 interval 10 \
         approval-assurance phishing-resistant email on device-service-assurance multi-factor"
    );
    let set = cli(
        &database,
        &[
            "backchannel-authentication",
            "--slug",
            "acme",
            "--device-service-assurance",
            "none",
        ],
    );
    assert_eq!(
        stdout(&set),
        "acme backchannel-authentication enabled on seconds 300 interval 10 \
         approval-assurance phishing-resistant email on device-service-assurance none"
    );
    let refused = cli(
        &database,
        &[
            "backchannel-authentication",
            "--slug",
            "acme",
            "--approval-assurance",
            "none",
        ],
    );
    assert!(
        !refused.status.success(),
        "an approval assurance of none was accepted"
    );
}

#[tokio::test]
async fn the_scim_deprovisioning_policy_is_set_by_name() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let read = || async {
        let (policy,): (Option<String>,) = sqlx::query_as(
            "SELECT settings -> 'provisioning' ->> 'deprovisioning' FROM tenant.tenant",
        )
        .fetch_one(database.owner())
        .await
        .expect("the setting");
        policy
    };
    for (policy, stored) in [("delete", "delete"), ("deactivate", "deactivate")] {
        let set = cli(
            &database,
            &["scim-deprovisioning", "--slug", "acme", "--policy", policy],
        );
        assert!(set.status.success(), "{}", stderr(&set));
        assert_eq!(stdout(&set), format!("acme scim-deprovisioning {stored}"));
        assert_eq!(read().await.as_deref(), Some(stored));
    }
    let refused = cli(
        &database,
        &[
            "scim-deprovisioning",
            "--slug",
            "acme",
            "--policy",
            "suspend",
        ],
    );
    assert!(!refused.status.success(), "an unknown policy was accepted");
}

/// Purges what is due as the worker would, a year from now.
async fn purge_as_the_worker(database: &TestDatabase) {
    use hodor_adapters_crypto::{
        AwsLcVerifier, LocalKeyProvider, OsRandom, SecretKeys, Sha256Digest,
    };
    use hodor_adapters_postgres::{
        KeyReportSigner, PgKeyStore, PgTenantDirectory, PgTenantPurgeStore, PgTenantRepository,
        TenantPurgeJob,
    };
    use hodor_kernel::clock::testing::FixedClock;
    use hodor_kernel::{Clock as _, Secret, SystemClock};
    use hodor_keys::api::KeyService;
    use hodor_tenant::api::{PurgePorts, TenantPurgeService};
    use std::sync::Arc;

    let clock = Arc::new(FixedClock::at(
        SystemClock.now() + time::Duration::days(365),
    ));
    let root = Secret::new(format!("root:{}", SecretKeys::generate(&OsRandom).expose()));
    let keys = KeyService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(Arc::new(
            SecretKeys::parse(&root).expect("root keys"),
        ))),
        clock.clone(),
    );
    let purge = TenantPurgeService::new(PurgePorts {
        units_of_work: Arc::new(database.app().clone()),
        tenants: Arc::new(PgTenantRepository),
        directory: Arc::new(PgTenantDirectory::new(database.app().clone())),
        store: Arc::new(PgTenantPurgeStore::new(database.platform().clone())),
        signer: Arc::new(KeyReportSigner::new(keys, database.app().clone())),
        verifier: Arc::new(AwsLcVerifier),
        digest: Arc::new(Sha256Digest),
        clock,
    });
    let pass = TenantPurgeJob::new(database.platform().clone(), purge)
        .run()
        .await
        .expect("pass");
    assert!(pass.run.failures.is_empty(), "{:?}", pass.run.failures);
    assert_eq!(pass.run.finished, 1);
}

#[tokio::test]
async fn a_tenant_is_deleted_its_deletion_cancelled_and_its_purge_report_checked() {
    let database = TestDatabase::start().await;
    cli(&database, &["create-system"]);
    cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);

    let refused = cli(&database, &["delete", "--slug", "system"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("tenant.system_tenant_protected"),
        "{}",
        stderr(&refused)
    );
    let refused = cli(
        &database,
        &["delete", "--slug", "acme", "--grace-days", "3651"],
    );
    assert!(
        stderr(&refused).contains("tenant.deletion_grace_too_long"),
        "{}",
        stderr(&refused)
    );

    let deleted = cli(
        &database,
        &["delete", "--slug", "acme", "--grace-days", "1"],
    );
    assert!(deleted.status.success(), "{}", stderr(&deleted));
    assert!(
        stdout(&deleted).starts_with("acme pending_deletion 20"),
        "{}",
        stdout(&deleted)
    );
    let cancelled = cli(&database, &["cancel-deletion", "--slug", "acme"]);
    assert_eq!(stdout(&cancelled), "acme suspended");
    let deleted = cli(&database, &["delete", "--slug", "acme"]);
    assert!(deleted.status.success(), "{}", stderr(&deleted));

    let early = cli(&database, &["purge-report", "--slug", "acme"]);
    assert!(!early.status.success());
    assert!(
        stderr(&early).contains("tenant.purge_report_not_found"),
        "{}",
        stderr(&early)
    );

    purge_as_the_worker(&database).await;
    let listed = stdout(&cli(&database, &["list"]));
    assert!(
        listed.contains("acme ") && listed.contains(" deleted"),
        "{listed}"
    );

    let read = cli(&database, &["purge-report", "--slug", "acme"]);
    assert!(read.status.success(), "{}", stderr(&read));
    let printed = stdout(&read);
    let (report, verdict) = printed.split_once('\n').expect("two lines");
    let report: serde_json::Value = serde_json::from_str(report).expect("the report");
    assert_eq!(report["slug"], "acme");
    assert_eq!(report["deletion_requested_by"]["kind"], "system");
    assert!(report["rows"].as_u64().expect("rows") > 0);
    assert!(
        verdict.starts_with("signature verified with key "),
        "{verdict}"
    );

    // A report whose signature was changed does not verify.
    sqlx::query(
        "UPDATE tenant.purge
         SET report = split_part(report, '.', 1) || '.' || split_part(report, '.', 2)
                      || '.' || repeat('A', 86)",
    )
    .execute(database.owner())
    .await
    .expect("tampered");
    let forged = cli(&database, &["purge-report", "--slug", "acme"]);
    assert!(!forged.status.success());
    assert!(
        stderr(&forged).contains("tenant.purge_report_not_verified"),
        "{}",
        stderr(&forged)
    );
}

#[tokio::test]
async fn the_password_and_session_policies_are_set_one_value_at_a_time() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));

    let shown = cli(&database, &["password-policy", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme password-policy min-length 12 max-length 128 history-depth 5"
    );
    let set = cli(
        &database,
        &[
            "password-policy",
            "--slug",
            "acme",
            "--min-length",
            "15",
            "--history-depth",
            "10",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme password-policy min-length 15 max-length 128 history-depth 10"
    );
    let (length,): (Option<i32>,) = sqlx::query_as(
        "SELECT (settings -> 'password' ->> 'min_length')::integer FROM tenant.tenant",
    )
    .fetch_one(database.owner())
    .await
    .expect("the setting");
    assert_eq!(length, Some(15));
    for refused in [
        ["--min-length", "4"],
        ["--history-depth", "25"],
        ["--max-length", "10"],
    ] {
        let out = cli(
            &database,
            &["password-policy", "--slug", "acme", refused[0], refused[1]],
        );
        assert!(!out.status.success(), "{refused:?} was accepted");
    }

    let shown = cli(&database, &["session-policy", "--slug", "acme"]);
    assert_eq!(
        stdout(&shown),
        "acme session-policy idle-seconds 1800 absolute-seconds 43200"
    );
    let set = cli(
        &database,
        &["session-policy", "--slug", "acme", "--idle-seconds", "900"],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme session-policy idle-seconds 900 absolute-seconds 43200"
    );
    let longer_than_the_session = cli(
        &database,
        &[
            "session-policy",
            "--slug",
            "acme",
            "--idle-seconds",
            "50000",
        ],
    );
    assert!(!longer_than_the_session.status.success());
}

#[tokio::test]
async fn administrators_sessions_are_set_and_printed() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));

    let shown = cli(&database, &["administrator-sessions", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme administrator-sessions idle-minutes 15 phishing-resistant off"
    );
    let set = cli(
        &database,
        &[
            "administrator-sessions",
            "--slug",
            "acme",
            "--idle-minutes",
            "10",
            "--phishing-resistant",
            "on",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme administrator-sessions idle-minutes 10 phishing-resistant on"
    );
    let (stored,): (Option<serde_json::Value>,) =
        sqlx::query_as("SELECT settings -> 'administrator_sessions' FROM tenant.tenant")
            .fetch_one(database.owner())
            .await
            .expect("the setting");
    assert_eq!(
        stored,
        Some(serde_json::json!({
            "idle_timeout_seconds": 600,
            "phishing_resistant_required": true
        }))
    );
    for refused in ["4", "16"] {
        let out = cli(
            &database,
            &[
                "administrator-sessions",
                "--slug",
                "acme",
                "--idle-minutes",
                refused,
            ],
        );
        assert!(!out.status.success(), "{refused} minutes were accepted");
    }
}

#[tokio::test]
async fn registration_is_opened_closed_and_printed() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));

    let shown = cli(&database, &["registration", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(stdout(&shown), "acme registration closed");
    let opened = cli(
        &database,
        &["registration", "--slug", "acme", "--policy", "open"],
    );
    assert_eq!(stdout(&opened), "acme registration open");
    let (policy,): (Option<String>,) =
        sqlx::query_as("SELECT settings ->> 'registration' FROM tenant.tenant")
            .fetch_one(database.owner())
            .await
            .expect("the setting");
    assert_eq!(policy.as_deref(), Some("open"));
    let closed = cli(
        &database,
        &["registration", "--slug", "acme", "--policy", "closed"],
    );
    assert_eq!(stdout(&closed), "acme registration closed");
    let refused = cli(
        &database,
        &["registration", "--slug", "acme", "--policy", "sometimes"],
    );
    assert!(!refused.status.success());
}

#[tokio::test]
async fn an_operator_lists_a_tenants_support_grants_and_ends_one_at_once() {
    use hodor_adapters_postgres::{PgSupportGrantStore, PgTenantDirectory};
    use hodor_kernel::{Actor, Caller, CorrelationId, SystemClock, TenantContext, UserId};
    use hodor_tenant::api::{SupportGrantService, SupportRequest, TenantDirectory as _};
    use std::sync::Arc;

    let database = TestDatabase::start().await;
    cli(&database, &["create-system"]);
    for slug in ["acme", "globex"] {
        cli(&database, &["create", "--slug", slug, "--name", slug]);
    }
    let directory = PgTenantDirectory::new(database.app().clone());
    let system = directory
        .find_by_slug("system")
        .await
        .expect("directory")
        .expect("system");
    let grants = SupportGrantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSupportGrantStore),
        Arc::new(directory),
        Arc::new(SystemClock),
    );
    let support = UserId::generate();
    let grant = grants
        .ask(
            &TenantContext::assume(system.tenant_id),
            "acme",
            SupportRequest {
                requested_by: support,
                requester: "support@hodor.example".to_owned(),
                reason: "Ticket 4512".to_owned(),
                scope: vec!["users:read".to_owned(), "audit:read".to_owned()],
                minutes: 60,
            },
            Caller {
                actor: Actor::User(support),
                correlation_id: CorrelationId::generate(),
            },
        )
        .await
        .expect("asked");

    let listed = stdout(&cli(&database, &["support-grants", "--slug", "acme"]));
    let prefix = format!(
        "{} requested support@hodor.example audit:read,users:read expires ",
        grant.id()
    );
    assert!(listed.starts_with(&prefix), "{listed}");
    assert_eq!(listed.lines().count(), 1);
    assert_eq!(
        stdout(&cli(&database, &["support-grants", "--slug", "globex"])),
        "",
        "a grant of acme is nothing of globex"
    );

    let id = grant.id().to_string();
    let refused = cli(
        &database,
        &["end-support-grant", "--slug", "globex", "--grant", &id],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("tenant.support_grant_not_found"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        stdout(&cli(
            &database,
            &["end-support-grant", "--slug", "acme", "--grant", &id]
        )),
        format!("{id} ended")
    );
    let listed = stdout(&cli(&database, &["support-grants", "--slug", "acme"]));
    assert_eq!(
        listed,
        format!("{id} ended support@hodor.example audit:read,users:read expires -")
    );
    let again = cli(
        &database,
        &["end-support-grant", "--slug", "acme", "--grant", &id],
    );
    assert!(
        stderr(&again).contains("tenant.support_grant_invalid_transition"),
        "{}",
        stderr(&again)
    );
    let malformed = cli(
        &database,
        &["end-support-grant", "--slug", "acme", "--grant", "nope"],
    );
    assert!(stderr(&malformed).contains("tenant.support_grant_not_found"));
}

/// A DNS server in a container serving `zone` as `example.com`, and the
/// address of its UDP port, as `HODOR_DNS_RESOLVERS` names it.
async fn dns_server(
    zone: String,
) -> (
    testcontainers::ContainerAsync<testcontainers::GenericImage>,
    String,
) {
    use testcontainers::ImageExt as _;
    use testcontainers::core::IntoContainerPort as _;
    let started = hodor_test_containers::start(
        "the DNS server",
        || {
            testcontainers::GenericImage::new("coredns/coredns", "1.12.4")
                .with_copy_to(
                    "/Corefile",
                    b"example.com:53 {\n    file /zones/example.com\n}\n".to_vec(),
                )
                .with_copy_to("/zones/example.com", zone.clone().into_bytes())
                .with_cmd(["-conf", "/Corefile"])
        },
        &[53.udp()],
    )
    .await;
    let address = format!("{}:{}", hodor_test_containers::HOST, started.port(53.udp()));
    (started.into_container(), address)
}

fn cli_with_resolvers(database: &TestDatabase, resolvers: &str, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .arg("tenant")
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_DNS_RESOLVERS", resolvers)
        .output()
        .expect("the command-line tool should run")
}

#[tokio::test]
async fn an_operator_claims_verifies_lists_and_releases_a_tenants_domains() {
    let database = TestDatabase::start().await;
    cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);

    let claimed = cli(
        &database,
        &["claim-domain", "--slug", "acme", "--domain", "Example.com"],
    );
    assert!(claimed.status.success(), "{}", stderr(&claimed));
    let output = stdout(&claimed);
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 2, "{output}");
    assert!(lines[0].ends_with(" example.com unverified"), "{output}");
    let record = lines[1]
        .strip_prefix("_hodor-challenge.example.com TXT ")
        .expect("the record to publish");
    assert!(record.starts_with("hodor-domain-verification="), "{output}");
    cli(
        &database,
        &[
            "claim-domain",
            "--slug",
            "acme",
            "--domain",
            "missing.example.com",
        ],
    );

    let zone = format!(
        "$ORIGIN example.com.\n\
         @ 3600 IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 60\n\
         @ 3600 IN NS ns.example.com.\n\
         ns 3600 IN A 192.0.2.53\n\
         _hodor-challenge 3600 IN TXT \"{record}\"\n"
    );
    let (_server, resolvers) = dns_server(zone).await;
    let verify = |domain: &str| {
        cli_with_resolvers(
            &database,
            &resolvers,
            &["verify-domain", "--slug", "acme", "--domain", domain],
        )
    };
    // The server may take a moment to load its zone.
    let mut verified = verify("example.com");
    for _ in 0..50 {
        if verified.status.success() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        verified = verify("example.com");
    }
    assert!(verified.status.success(), "{}", stderr(&verified));
    assert_eq!(stdout(&verified), "example.com verified found");

    let missing = verify("missing.example.com");
    assert!(!missing.status.success());
    assert_eq!(
        stdout(&missing),
        "missing.example.com unverified record_missing"
    );

    let listed = stdout(&cli(&database, &["domains", "--slug", "acme"]));
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 2, "{listed}");
    assert!(
        lines[0].contains(" example.com verified found "),
        "{listed}"
    );
    assert!(
        lines[1].ends_with(" missing.example.com unverified record_missing -"),
        "{listed}"
    );

    let released = cli(
        &database,
        &[
            "release-domain",
            "--slug",
            "acme",
            "--domain",
            "example.com",
        ],
    );
    assert_eq!(stdout(&released), "example.com released");
    let again = cli(
        &database,
        &[
            "release-domain",
            "--slug",
            "acme",
            "--domain",
            "example.com",
        ],
    );
    assert!(!again.status.success());
    assert!(
        stderr(&again).contains("tenant.domain_not_found"),
        "{}",
        stderr(&again)
    );
    let invalid = cli(
        &database,
        &["claim-domain", "--slug", "acme", "--domain", "intranet"],
    );
    assert!(!invalid.status.success());
    assert!(
        stderr(&invalid).contains("tenant.domain_name_invalid"),
        "{}",
        stderr(&invalid)
    );
}

/// A directory of this test's own for the files it gives the tool.
fn files(name: &str) -> std::path::PathBuf {
    let directory =
        std::env::temp_dir().join(format!("hodor-cli-branding-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory");
    directory
}

#[tokio::test]
async fn a_brand_is_printed_changed_in_parts_and_a_theme_below_level_aa_refused() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let shown = cli(&database, &["branding", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme branding name Acme default-language en sign-in-messages none theme none logo none"
    );

    let directory = files("brand");
    let theme = directory.join("acme-theme.json");
    std::fs::write(
        &theme,
        r##"{
          "light": { "accent": "#0b5cad", "text_on_accent": "#ffffff", "accent_text": "#0b5cad" },
          "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
        }"##,
    )
    .expect("the theme");
    let changed = cli(
        &database,
        &[
            "branding",
            "--slug",
            "acme",
            "--name",
            "Acme Corporation",
            "--default-language",
            "pt-BR",
            "--sign-in-message",
            "en=Use your Acme account.",
            "--sign-in-message",
            "pt-BR=Use a sua conta da Acme.",
            "--theme",
            theme.to_str().expect("a path"),
        ],
    );
    assert!(changed.status.success(), "{}", stderr(&changed));
    assert_eq!(
        stdout(&changed),
        "acme branding name Acme Corporation default-language pt-BR sign-in-messages en,pt-BR \
         theme custom logo none"
    );
    // What is not given stays.
    let renamed = cli(&database, &["branding", "--slug", "acme", "--name", "Acme"]);
    assert_eq!(
        stdout(&renamed),
        "acme branding name Acme default-language pt-BR sign-in-messages en,pt-BR theme custom \
         logo none"
    );

    let pale = directory.join("pale-theme.json");
    std::fs::write(
        &pale,
        r##"{
          "light": { "accent": "#0b5cad", "text_on_accent": "#ffffff", "accent_text": "#7fb2c0" },
          "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
        }"##,
    )
    .expect("the theme");
    let refused = cli(
        &database,
        &[
            "branding",
            "--slug",
            "acme",
            "--theme",
            pale.to_str().expect("a path"),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains(
            "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a \
             contrast of 2.32 to 1, below 4.5 to 1"
        ),
        "{}",
        stderr(&refused)
    );
    let refused = cli(
        &database,
        &["branding", "--slug", "acme", "--default-language", "fr"],
    );
    assert!(!refused.status.success());

    let back = cli(
        &database,
        &[
            "branding",
            "--slug",
            "acme",
            "--no-theme",
            "--no-sign-in-message",
        ],
    );
    assert_eq!(
        stdout(&back),
        "acme branding name Acme default-language pt-BR sign-in-messages none theme none logo none"
    );
    let (name,): (String,) = sqlx::query_as("SELECT display_name FROM tenant.tenant")
        .fetch_one(database.owner())
        .await
        .expect("the name");
    assert_eq!(name, "Acme");
    std::fs::remove_dir_all(directory).expect("removed");
}

#[tokio::test]
async fn a_logo_is_set_from_a_png_file_written_again_and_removed() {
    let database = TestDatabase::start().await;
    cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    let directory = files("logo");
    let png = directory.join("acme-logo.png");
    std::fs::write(
        &png,
        hodor_tenant::testing::png_file_with_text("<script>alert(1)</script>"),
    )
    .expect("the file");

    let set = cli(
        &database,
        &[
            "logo",
            "--slug",
            "acme",
            "--png",
            png.to_str().expect("a path"),
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    let printed = stdout(&set);
    let parts: Vec<&str> = printed.split(' ').collect();
    assert_eq!(parts.len(), 4, "{printed}");
    assert_eq!((parts[0], parts[1], parts[3]), ("acme", "logo", "2x2"));
    let (sha256, stored): (String, Vec<u8>) =
        sqlx::query_as("SELECT sha256, png FROM tenant.logo WHERE organization_id IS NULL")
            .fetch_one(database.owner())
            .await
            .expect("the logo");
    assert_eq!(sha256, parts[2]);
    assert!(!String::from_utf8_lossy(&stored).contains("script"));
    let shown = cli(&database, &["branding", "--slug", "acme"]);
    assert!(
        stdout(&shown).ends_with(&format!("logo {sha256}")),
        "{}",
        stdout(&shown)
    );

    // Not a PNG, too large, an unknown organization, or neither option.
    let svg = directory.join("logo.svg");
    std::fs::write(&svg, "<svg xmlns=\"http://www.w3.org/2000/svg\"/>").expect("the file");
    let refused = cli(
        &database,
        &[
            "logo",
            "--slug",
            "acme",
            "--png",
            svg.to_str().expect("a path"),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("tenant.logo_invalid"),
        "{}",
        stderr(&refused)
    );
    let large = directory.join("large.png");
    std::fs::write(&large, hodor_tenant::testing::png_file_of_noise(300)).expect("the file");
    let refused = cli(
        &database,
        &[
            "logo",
            "--slug",
            "acme",
            "--png",
            large.to_str().expect("a path"),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("tenant.logo_too_large"),
        "{}",
        stderr(&refused)
    );
    let refused = cli(
        &database,
        &[
            "logo",
            "--slug",
            "acme",
            "--organization",
            "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f",
            "--png",
            png.to_str().expect("a path"),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("identity.organization_not_found"),
        "{}",
        stderr(&refused)
    );
    assert!(!cli(&database, &["logo", "--slug", "acme"]).status.success());

    let removed = cli(&database, &["logo", "--slug", "acme", "--remove"]);
    assert!(removed.status.success(), "{}", stderr(&removed));
    assert_eq!(stdout(&removed), "acme logo removed");
    let again = cli(&database, &["logo", "--slug", "acme", "--remove"]);
    assert!(!again.status.success());
    assert!(
        stderr(&again).contains("tenant.logo_not_found"),
        "{}",
        stderr(&again)
    );
    std::fs::remove_dir_all(directory).expect("removed");
}

/// Marks `name`, claimed by the tenant, verified, as a check that found
/// its record would: the trigger of the domains writes it into the
/// platform's table of held names.
async fn verified_by_hand(database: &TestDatabase, name: &str) {
    sqlx::query(
        "UPDATE tenant.domain
         SET status = 'verified', verified_at = now(), next_check_at = now() + interval '1 day',
             checked_at = now(), check_outcome = 'found', version = version + 1
         WHERE name = $1",
    )
    .bind(name)
    .execute(database.owner())
    .await
    .expect("verified");
}

fn cli_offering_hosts(database: &TestDatabase, arguments: &[&str]) -> Output {
    cli_with(
        database,
        &[
            ("HODOR_TENANT_HOST_TARGET", "tenants.hodor.test"),
            ("HODOR_PUBLIC_URL", "https://hodor.test"),
        ],
        arguments,
    )
}

fn cli_with(database: &TestDatabase, settings: &[(&str, &str)], arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .arg("tenant")
        .args(arguments)
        .env("HODOR_DATABASE_URL", database.app_url())
        .envs(settings.iter().copied())
        .output()
        .expect("the command-line tool should run")
}

#[tokio::test]
async fn an_operator_makes_lists_and_removes_a_tenants_host() {
    let database = TestDatabase::start().await;
    cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    for name in ["login.acme.test", "hodor.test"] {
        cli(
            &database,
            &["claim-domain", "--slug", "acme", "--domain", name],
        );
        verified_by_hand(&database, name).await;
    }

    let none = cli_offering_hosts(&database, &["host", "--slug", "acme"]);
    assert!(none.status.success(), "{}", stderr(&none));
    assert_eq!(stdout(&none), "acme host none");

    // Without a target the installation offers no hosts.
    let not_offered = cli(
        &database,
        &["host", "--slug", "acme", "--domain", "login.acme.test"],
    );
    assert!(!not_offered.status.success());
    assert!(
        stderr(&not_offered).contains("tenant.hosts_not_offered"),
        "{}",
        stderr(&not_offered)
    );
    let reserved = cli_offering_hosts(
        &database,
        &["host", "--slug", "acme", "--domain", "hodor.test"],
    );
    assert!(
        stderr(&reserved).contains("tenant.host_reserved"),
        "{}",
        stderr(&reserved)
    );

    let made = cli_offering_hosts(
        &database,
        &["host", "--slug", "acme", "--domain", "login.acme.test"],
    );
    assert!(made.status.success(), "{}", stderr(&made));
    assert_eq!(
        stdout(&made),
        "acme host login.acme.test issuer https://login.acme.test"
    );
    let read = cli_offering_hosts(&database, &["host", "--slug", "acme"]);
    assert_eq!(stdout(&read), stdout(&made));
    let listed = cli(&database, &["hosts"]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    assert_eq!(stdout(&listed), "login.acme.test acme active");

    let removed = cli_offering_hosts(&database, &["host", "--slug", "acme", "--remove"]);
    assert_eq!(stdout(&removed), "acme host removed");
    let again = cli_offering_hosts(&database, &["host", "--slug", "acme", "--remove"]);
    assert!(
        stderr(&again).contains("tenant.host_not_found"),
        "{}",
        stderr(&again)
    );
    assert_eq!(stdout(&cli(&database, &["hosts"])), "");

    // Releasing the domain of a host removes the host.
    cli_offering_hosts(
        &database,
        &["host", "--slug", "acme", "--domain", "login.acme.test"],
    );
    let released = cli(
        &database,
        &[
            "release-domain",
            "--slug",
            "acme",
            "--domain",
            "login.acme.test",
        ],
    );
    assert!(released.status.success(), "{}", stderr(&released));
    assert_eq!(stdout(&cli(&database, &["hosts"])), "");

    let invalid_port = Command::new(env!("CARGO_BIN_EXE_hodor-cli"))
        .args(["tenant", "host", "--slug", "acme"])
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_TENANT_HOST_TARGET", "tenants.hodor.test")
        .env("HODOR_TENANT_HOST_PORT", "0")
        .output()
        .expect("the command-line tool should run");
    assert!(!invalid_port.status.success());
    assert!(
        stderr(&invalid_port).contains("configuration.tenant_host_port_invalid"),
        "{}",
        stderr(&invalid_port)
    );
}

#[tokio::test]
async fn the_text_message_policy_is_set_one_choice_at_a_time() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let shown = cli(&database, &["text-messages", "--slug", "acme"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert_eq!(
        stdout(&shown),
        "acme text-messages phone-numbers off sign-in off second-factor off countries none"
    );

    // A use needs phone numbers, and phone numbers need a country.
    let refused = cli(
        &database,
        &["text-messages", "--slug", "acme", "--sign-in", "on"],
    );
    assert!(!refused.status.success(), "a use without phone numbers");
    assert!(
        stderr(&refused).contains("tenant.settings_invalid"),
        "{}",
        stderr(&refused)
    );
    let refused = cli(
        &database,
        &["text-messages", "--slug", "acme", "--phone-numbers", "on"],
    );
    assert!(!refused.status.success(), "phone numbers without a country");

    let set = cli(
        &database,
        &[
            "text-messages",
            "--slug",
            "acme",
            "--phone-numbers",
            "on",
            "--second-factor",
            "on",
            "--country",
            "55",
            "--country",
            "351",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme text-messages phone-numbers on sign-in off second-factor on countries 55,351"
    );
    let set = cli(
        &database,
        &["text-messages", "--slug", "acme", "--sign-in", "on"],
    );
    assert_eq!(
        stdout(&set),
        "acme text-messages phone-numbers on sign-in on second-factor on countries 55,351"
    );
    let refused = cli(
        &database,
        &["text-messages", "--slug", "acme", "--country", "800"],
    );
    assert!(!refused.status.success(), "a code that is not a country");
    let set = cli(
        &database,
        &[
            "text-messages",
            "--slug",
            "acme",
            "--phone-numbers",
            "off",
            "--sign-in",
            "off",
            "--second-factor",
            "off",
            "--no-countries",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));
    assert_eq!(
        stdout(&set),
        "acme text-messages phone-numbers off sign-in off second-factor off countries none"
    );
    let (stored,): (Option<String>,) = sqlx::query_as(
        "SELECT (settings -> 'authentication' -> 'text_messages')::text FROM tenant.tenant",
    )
    .fetch_one(database.owner())
    .await
    .expect("the setting");
    assert_eq!(
        stored.as_deref(),
        Some(
            r#"{"sign_in": false, "countries": [], "phone_numbers": false, "second_factor": false}"#
        )
    );
}

#[tokio::test]
async fn a_version_of_a_template_is_printed_previewed_saved_and_removed() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let version = [
        "message-template",
        "--slug",
        "acme",
        "--template",
        "email_verification",
        "--language",
        "pt-br",
    ];

    let own = cli(&database, &version);
    assert!(own.status.success(), "{}", stderr(&own));
    let printed = stdout(&own);
    assert!(
        printed.starts_with("email_verification pt-BR built_in\n"),
        "{printed}"
    );
    assert!(printed.contains("({{link}})"), "{printed}");

    let folder = files("messages");
    let body = folder.join("verification.pt-BR.md");
    std::fs::write(&body, "Olá,\n\n[Confirmar o endereço]({{link}})\n").expect("a body");
    let body = body.to_str().expect("a path");
    let preview = folder.join("preview");
    let preview_path = preview.to_str().expect("a path");
    let subject = "Confirme seu endereço em {{tenant_name}}";
    let previewed = cli_with(
        &database,
        &[("HODOR_PUBLIC_URL", "https://login.example.com")],
        &[
            &version[..],
            &[
                "--subject",
                subject,
                "--body",
                body,
                "--preview",
                preview_path,
            ],
        ]
        .concat(),
    );
    assert!(previewed.status.success(), "{}", stderr(&previewed));
    assert_eq!(
        stdout(&previewed),
        format!("email_verification pt-BR previewed in {preview_path}")
    );
    assert_eq!(
        std::fs::read_to_string(preview.join("subject.txt")).expect("subject"),
        "Confirme seu endereço em Acme"
    );
    let html = std::fs::read_to_string(preview.join("message.html")).expect("html");
    assert!(html.starts_with("<!DOCTYPE html>"), "{html}");
    let text = std::fs::read_to_string(preview.join("message.txt")).expect("text");
    assert!(
        text.contains(
            "https://login.example.com/tenants/acme/account/complete-registration#token=preview"
        ),
        "{text}"
    );
    // A preview saves nothing.
    assert!(stdout(&cli(&database, &version)).contains(" built_in\n"));

    let saved = cli(
        &database,
        &[&version[..], &["--subject", subject, "--body", body]].concat(),
    );
    assert_eq!(stdout(&saved), "email_verification pt-BR saved");
    let printed = stdout(&cli(&database, &version));
    assert_eq!(
        printed,
        format!(
            "email_verification pt-BR tenant\n{subject}\n\nOlá,\n\n[Confirmar o endereço]({{{{link}}}})"
        )
    );

    // A body that breaks the template language exits non-zero with its
    // code.
    std::fs::write(folder.join("broken.md"), "<b>{{link}}</b>").expect("a body");
    let broken = cli(
        &database,
        &[
            &version[..],
            &[
                "--subject",
                subject,
                "--body",
                folder.join("broken.md").to_str().expect("a path"),
            ],
        ]
        .concat(),
    );
    assert!(!broken.status.success());
    assert!(
        stderr(&broken).contains("notification.template_invalid"),
        "{}",
        stderr(&broken)
    );

    let removed = cli(&database, &[&version[..], &["--remove"]].concat());
    assert_eq!(stdout(&removed), "email_verification pt-BR removed");
    let again = cli(&database, &[&version[..], &["--remove"]].concat());
    assert!(stderr(&again).contains("notification.template_not_found"));
}

#[tokio::test]
async fn a_sender_is_set_only_when_allowed_and_on_a_domain_the_tenant_holds() {
    let database = TestDatabase::start().await;
    let created = cli(&database, &["create", "--slug", "acme", "--name", "Acme"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let allowed = [("HODOR_MAIL_TENANT_SENDERS", "on")];
    let set = [
        "message-sender",
        "--slug",
        "acme",
        "--display-name",
        "Acme",
        "--address",
        "no-reply@acme.example",
    ];

    assert_eq!(
        stdout(&cli(&database, &["message-sender", "--slug", "acme"])),
        "acme message-sender none"
    );
    let refused = cli(&database, &set);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("notification.tenant_senders_not_allowed"),
        "{}",
        stderr(&refused)
    );
    let not_held = cli_with(&database, &allowed, &set);
    assert!(
        stderr(&not_held).contains("notification.sender_domain_not_verified"),
        "{}",
        stderr(&not_held)
    );

    // The tenant holds the domain, as the tenant context's trigger writes
    // it once the domain is proved.
    sqlx::query(
        "INSERT INTO platform.verified_domain (name, tenant_id, domain_id)
         SELECT 'acme.example', id, gen_random_uuid() FROM tenant.tenant WHERE slug = 'acme'",
    )
    .execute(database.owner())
    .await
    .expect("a verified domain");
    let held = cli_with(&database, &allowed, &set);
    assert!(held.status.success(), "{}", stderr(&held));
    assert_eq!(
        stdout(&held),
        "acme message-sender Acme no-reply@acme.example in use"
    );
    assert_eq!(
        stdout(&cli(&database, &["message-sender", "--slug", "acme"])),
        "acme message-sender Acme no-reply@acme.example not in use: not allowed"
    );

    sqlx::query("DELETE FROM platform.verified_domain WHERE name = 'acme.example'")
        .execute(database.owner())
        .await
        .expect("released");
    assert_eq!(
        stdout(&cli_with(
            &database,
            &allowed,
            &["message-sender", "--slug", "acme"]
        )),
        "acme message-sender Acme no-reply@acme.example not in use: domain not verified"
    );
    let removed = cli(&database, &["message-sender", "--slug", "acme", "--remove"]);
    assert_eq!(stdout(&removed), "acme message-sender none");
}
