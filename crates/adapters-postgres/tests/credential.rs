//! The password store on PostgreSQL.

use hodor_adapters_postgres::PgPasswordStore;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_credential::api::{CredentialService, NewPassword, PasswordCheck, PasswordRules};
use hodor_credential::testing::{FakeHasher, Ports, run_contract};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, Secret, TenantContext, TenantId, Timestamp, UserId};
use std::sync::Arc;

const RULES: PasswordRules = PasswordRules {
    min_length: 12,
    max_length: 128,
    history_depth: 2,
    reject_breached: false,
    refuse_when_unreachable: false,
};

fn secret(value: &str) -> Secret<String> {
    Secret::from(value.to_owned())
}

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_contract(Ports {
        units_of_work: database.app(),
        passwords: &PgPasswordStore,
    })
    .await;
}

#[tokio::test]
async fn the_use_cases_work_end_to_end_on_postgres() {
    let database = TestDatabase::start().await;
    let hasher = Arc::new(FakeHasher::default());
    let service = CredentialService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgPasswordStore),
        hasher.clone(),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let set = async |password: &str| {
        let password = secret(password);
        let new = NewPassword {
            password: &password,
            rules: RULES,
            own_names: &[],
        };
        service
            .set_password(&tenant, user, new, false, Caller::system())
            .await
    };

    set("password number 1").await.expect("first");
    set("password number 2").await.expect("second");
    set("password number 3").await.expect("third");
    assert_eq!(
        set("password number 1").await.expect_err("reuse").code(),
        "credential.password_reused"
    );

    // Renewal after the parameters are raised is written back.
    hasher.raise_parameters();
    let check = service
        .verify_password(&tenant, Some(user), &secret("password number 3"))
        .await
        .expect("verify");
    assert_eq!(check, PasswordCheck::Verified { must_change: false });

    let (stored, history, events): (String, i64, i64) = sqlx::query_as(
        "SELECT (SELECT password_hash FROM credential.password),
                (SELECT count(*) FROM credential.password_history),
                (SELECT count(*) FROM platform.outbox)",
    )
    .fetch_one(database.owner())
    .await
    .expect("state");
    assert_eq!(
        stored, "fake$1$password number 3",
        "the renewed hash was stored"
    );
    assert_eq!(history, 2, "trimmed to the history depth");
    assert_eq!(
        events, 3,
        "one event per password set, none for the renewal"
    );

    service
        .remove_password(&tenant, user, Caller::system())
        .await
        .expect("remove");
    let left: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM credential.password),
                (SELECT count(*) FROM credential.password_history)",
    )
    .fetch_one(database.owner())
    .await
    .expect("state");
    assert_eq!(left, (0, 0), "the history goes with the password");
}

#[tokio::test]
async fn the_postgres_store_of_authenticator_applications_passes_the_contract() {
    use hodor_adapters_postgres::PgTotpStore;
    use hodor_credential::testing::{TotpPorts, run_totp_contract};
    let database = TestDatabase::start().await;
    run_totp_contract(TotpPorts {
        units_of_work: database.app(),
        totps: &PgTotpStore,
    })
    .await;
}

#[tokio::test]
async fn a_code_presented_twice_at_once_is_accepted_once_on_postgres() {
    use hodor_adapters_postgres::PgTotpStore;
    use hodor_credential::api::{STEP_SECONDS, TotpCheck, TotpService, totp_code_at};
    use hodor_credential::testing::{FakeHmacSha1, base32_secret};
    use hodor_kernel::Clock;
    use hodor_kernel::random::testing::CountingRandom;
    use hodor_kernel::sealing::testing::FakeSecretBox;

    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + time::Duration::seconds(STEP_SECONDS * 60_000_000),
    ));
    let service = TotpService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTotpStore),
        Arc::new(FakeSecretBox),
        Arc::new(FakeHmacSha1),
        Arc::new(CountingRandom::default()),
        clock.clone(),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let enrollment = service
        .begin_enrollment(&tenant, user, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = base32_secret(enrollment.secret());
    let phone = |moment| secret_code(totp_code_at(&FakeHmacSha1, &secret, moment));
    service
        .confirm_enrollment(&tenant, user, &phone(clock.now()), Caller::system())
        .await
        .expect("confirm");
    clock.advance(time::Duration::seconds(STEP_SECONDS));

    let code = phone(clock.now());
    let (first, second) = tokio::join!(
        service.verify(&tenant, Some(user), &code),
        service.verify(&tenant, Some(user), &code),
    );
    let answers = [first, second];
    let verified = answers
        .iter()
        .filter(|answer| matches!(answer, Ok(TotpCheck::Verified)))
        .count();
    assert_eq!(verified, 1, "{answers:?}");

    // Only the sealed secret is stored, and the events name no secret.
    let (stored, events): (Vec<u8>, String) = sqlx::query_as(
        "SELECT (SELECT sealed_secret FROM credential.totp),
                (SELECT string_agg(payload::text, ' ') FROM platform.outbox)",
    )
    .fetch_one(database.owner())
    .await
    .expect("state");
    assert!(
        !stored
            .windows(secret.len())
            .any(|window| window == secret.as_slice())
    );
    assert!(!events.contains(enrollment.secret()), "{events}");
}

#[tokio::test]
async fn the_postgres_store_of_hotp_tokens_passes_the_contract() {
    use hodor_adapters_postgres::PgHotpStore;
    use hodor_credential::testing::{HotpPorts, run_hotp_contract};
    let database = TestDatabase::start().await;
    run_hotp_contract(HotpPorts {
        units_of_work: database.app(),
        hotps: &PgHotpStore,
    })
    .await;
}

#[tokio::test]
async fn an_hotp_code_presented_twice_at_once_is_accepted_once_on_postgres() {
    use hodor_adapters_postgres::PgHotpStore;
    use hodor_credential::api::{HotpCheck, HotpDigits, HotpService, hotp_code};
    use hodor_credential::testing::{FakeHmacSha1, base32_secret};
    use hodor_kernel::random::testing::CountingRandom;
    use hodor_kernel::sealing::testing::FakeSecretBox;

    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + time::Duration::days(20_000),
    ));
    let service = HotpService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgHotpStore),
        Arc::new(FakeSecretBox),
        Arc::new(FakeHmacSha1),
        Arc::new(CountingRandom::default()),
        clock,
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let enrollment = service
        .begin_enrollment(&tenant, user, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = base32_secret(enrollment.secret());
    let token = |counter| secret_code(hotp_code(&FakeHmacSha1, &secret, counter, HotpDigits::Six));
    service
        .confirm_enrollment(&tenant, user, &token(0), Caller::system())
        .await
        .expect("confirm");

    let code = token(3);
    let (first, second) = tokio::join!(
        service.verify(&tenant, Some(user), &code),
        service.verify(&tenant, Some(user), &code),
    );
    let answers = [first, second];
    let verified = answers
        .iter()
        .filter(|answer| matches!(answer, Ok(HotpCheck::Verified)))
        .count();
    assert_eq!(verified, 1, "{answers:?}");
    // A code of a counter already passed is refused even though it is
    // right.
    assert_eq!(
        service
            .verify(&tenant, Some(user), &token(2))
            .await
            .expect("verify"),
        HotpCheck::Rejected
    );

    // Only the sealed secret is stored, and the events name no secret.
    let (stored, counter, events): (Vec<u8>, i64, String) = sqlx::query_as(
        "SELECT (SELECT sealed_secret FROM credential.hotp),
                (SELECT next_counter FROM credential.hotp),
                (SELECT string_agg(payload::text, ' ') FROM platform.outbox)",
    )
    .fetch_one(database.owner())
    .await
    .expect("state");
    assert_eq!(counter, 4);
    assert!(
        !stored
            .windows(secret.len())
            .any(|window| window == secret.as_slice())
    );
    assert!(!events.contains(enrollment.secret()), "{events}");
}

fn secret_code(value: String) -> Secret<String> {
    Secret::from(value)
}

#[tokio::test]
async fn the_postgres_store_of_recovery_codes_passes_the_contract() {
    use hodor_adapters_postgres::PgRecoveryCodeStore;
    use hodor_credential::testing::{RecoveryCodePorts, run_recovery_code_contract};
    let database = TestDatabase::start().await;
    run_recovery_code_contract(RecoveryCodePorts {
        units_of_work: database.app(),
        codes: &PgRecoveryCodeStore,
    })
    .await;
}

#[tokio::test]
async fn a_recovery_code_presented_many_times_at_once_is_accepted_once_on_postgres() {
    use hodor_adapters_postgres::PgRecoveryCodeStore;
    use hodor_credential::api::{RecoveryCodeCheck, RecoveryCodeService};
    use hodor_kernel::random::testing::{CountingRandom, FakeDigest};

    let database = TestDatabase::start().await;
    let service = RecoveryCodeService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgRecoveryCodeStore),
        Arc::new(FakeDigest),
        Arc::new(CountingRandom::default()),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let codes = service
        .generate(&tenant, user, Caller::system())
        .await
        .expect("generate");
    let code = secret(codes.codes().next().expect("a code"));

    let attempt = || service.verify(&tenant, Some(user), &code, Caller::system());
    let (first, second, third, fourth, fifth, sixth) = tokio::join!(
        attempt(),
        attempt(),
        attempt(),
        attempt(),
        attempt(),
        attempt()
    );
    let answers = [first, second, third, fourth, fifth, sixth];
    let verified = answers
        .iter()
        .filter(|answer| matches!(answer, Ok(RecoveryCodeCheck::Verified { .. })))
        .count();
    assert_eq!(verified, 1, "{answers:?}");
    assert!(
        answers.iter().all(|answer| matches!(
            answer,
            Ok(RecoveryCodeCheck::Verified { remaining: 9 } | RecoveryCodeCheck::Rejected)
        )),
        "{answers:?}"
    );

    // Only hashes are stored, and the events name no code.
    let (stored, events): (Vec<u8>, String) = sqlx::query_as(
        "SELECT (SELECT string_agg(code_hash, ''::bytea) FROM credential.recovery_code),
                (SELECT string_agg(payload::text, ' ') FROM platform.outbox)",
    )
    .fetch_one(database.owner())
    .await
    .expect("state");
    for code in codes.codes() {
        let bare = code.replace('-', "");
        assert!(
            !stored
                .windows(bare.len())
                .any(|window| window == bare.as_bytes())
        );
        assert!(
            !events.contains(code) && !events.contains(&bare),
            "{events}"
        );
    }
}

#[tokio::test]
async fn two_sets_generated_at_once_leave_one_set_on_postgres() {
    use hodor_adapters_postgres::PgRecoveryCodeStore;
    use hodor_credential::api::{RecoveryCodeCheck, RecoveryCodeService};
    use hodor_kernel::ErrorKind;
    use hodor_kernel::random::testing::{CountingRandom, FakeDigest};

    let database = TestDatabase::start().await;
    let service = RecoveryCodeService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgRecoveryCodeStore),
        Arc::new(FakeDigest),
        Arc::new(CountingRandom::default()),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let (first, second) = tokio::join!(
        service.generate(&tenant, user, Caller::system()),
        service.generate(&tenant, user, Caller::system()),
    );
    let made: Vec<_> = [first, second]
        .into_iter()
        .filter_map(|answer| match answer {
            Ok(codes) => Some(codes),
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::Conflict, "{error:?}");
                assert_eq!(error.code(), "credential.recovery_codes_conflict");
                None
            }
        })
        .collect();
    assert!(!made.is_empty());
    let (sets, codes): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM credential.recovery_code_set),
                (SELECT count(*) FROM credential.recovery_code)",
    )
    .fetch_one(database.owner())
    .await
    .expect("count");
    assert_eq!((sets, codes), (1, 10));
    // The codes in force are those of the last set that was stored.
    let last = made.last().expect("a set");
    let code = secret(last.codes().next().expect("a code"));
    if made.len() == 1 {
        assert_eq!(
            service
                .verify(&tenant, Some(user), &code, Caller::system())
                .await
                .expect("verify"),
            RecoveryCodeCheck::Verified { remaining: 9 }
        );
    }
}
