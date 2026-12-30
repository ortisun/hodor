//! The use cases of HOTP tokens, run against the in-memory store.

use hodor_credential::api::{
    HOTP_ENROLLMENT_LIFETIME, HotpCheck, HotpDigits, HotpEnrollment, HotpService, HotpStore,
    hotp_code,
};
use hodor_credential::testing::{
    FakeHmacSha1, HotpPorts, InMemoryHotps, base32_secret, run_hotp_contract,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, Secret, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId};
use std::sync::Arc;
use time::Duration;

struct World {
    service: HotpService,
    clock: Arc<FixedClock>,
    store: InMemoryHotps,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
    user: UserId,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let store = InMemoryHotps::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    World {
        service: HotpService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(store.clone()),
            Arc::new(FakeSecretBox),
            Arc::new(FakeHmacSha1),
            Arc::new(CountingRandom::default()),
            clock.clone(),
        ),
        clock,
        store,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
        user: UserId::generate(),
    }
}

fn code(value: &str) -> Secret<String> {
    Secret::from(value.to_owned())
}

/// A token: a secret and the counter its button is at.
struct Token {
    secret: Vec<u8>,
    digits: HotpDigits,
    counter: u64,
}

impl Token {
    fn of(enrollment: &HotpEnrollment) -> Self {
        Self {
            secret: base32_secret(enrollment.secret()),
            digits: HotpDigits::Six,
            counter: 0,
        }
    }

    /// Presses the button: the code of the counter, which then moves on.
    fn press(&mut self) -> String {
        let shown = self.at(self.counter);
        self.counter += 1;
        shown
    }

    fn at(&self, counter: u64) -> String {
        hotp_code(&FakeHmacSha1, &self.secret, counter, self.digits)
    }
}

impl World {
    async fn begin(&self) -> HotpEnrollment {
        self.service
            .begin_enrollment(&self.tenant, self.user, "Acme", "ana@example.com")
            .await
            .expect("begin")
    }

    async fn enrolled(&self) -> Token {
        let enrollment = self.begin().await;
        let mut token = Token::of(&enrollment);
        self.service
            .confirm_enrollment(
                &self.tenant,
                self.user,
                &code(&token.press()),
                Caller::system(),
            )
            .await
            .expect("confirm");
        token
    }

    async fn check(&self, typed: &str) -> HotpCheck {
        self.service
            .verify(&self.tenant, Some(self.user), &code(typed))
            .await
            .expect("verify")
    }

    async fn resynchronize(&self, first: &str, second: &str) -> HotpCheck {
        self.service
            .resynchronize(
                &self.tenant,
                Some(self.user),
                &code(first),
                &code(second),
                Caller::system(),
            )
            .await
            .expect("resynchronize")
    }

    async fn next_counter(&self) -> Option<u64> {
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        self.store
            .active(uow.as_mut(), self.user)
            .await
            .expect("active")
            .map(|token| token.snapshot().next_counter)
    }

    fn event_types(&self) -> Vec<String> {
        self.units_of_work
            .committed_events()
            .iter()
            .map(|event| event.event_type.clone())
            .collect()
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let hotps = InMemoryHotps::default();
    run_hotp_contract(HotpPorts {
        units_of_work: &units_of_work,
        hotps: &hotps,
    })
    .await;
}

#[tokio::test]
async fn the_secret_is_given_once_with_an_hotp_address_and_stored_only_sealed() {
    let world = world();
    let enrollment = world.begin().await;
    let secret = base32_secret(enrollment.secret());
    assert_eq!(secret.len(), 20);
    assert!(
        enrollment
            .address()
            .starts_with("otpauth://hotp/Acme:ana%40example.com?secret=")
    );
    assert!(enrollment.address().ends_with("&counter=0"));
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    let stored = world
        .store
        .pending(uow.as_mut(), world.user)
        .await
        .expect("pending")
        .expect("waiting");
    let sealed = stored.snapshot().sealed_secret.as_bytes();
    assert!(
        !sealed
            .windows(secret.len())
            .any(|window| window == secret.as_slice()),
        "the secret is stored in the clear"
    );
    // Beginning puts nothing in use and records nothing.
    assert_eq!(world.next_counter().await, None);
    assert!(world.event_types().is_empty());
}

#[tokio::test]
async fn confirming_puts_the_token_in_use_past_the_confirming_code() {
    let world = world();
    let enrollment = world.begin().await;
    let mut token = Token::of(&enrollment);
    // Pressed a few times before the person typed a code: still inside
    // the window.
    token.press();
    token.press();
    let typed = token.press();
    world
        .service
        .confirm_enrollment(&world.tenant, world.user, &code(&typed), Caller::system())
        .await
        .expect("confirm");
    assert_eq!(world.next_counter().await, Some(3));
    assert_eq!(world.event_types(), ["credential.hotp_enrolled"]);
    let payload = &world.units_of_work.committed_events()[0].payload;
    assert_eq!(payload["how"], "enrolled");
    // The confirming code is used.
    assert_eq!(world.check(&typed).await, HotpCheck::Rejected);
    assert_eq!(world.check(&token.press()).await, HotpCheck::Verified);
}

#[tokio::test]
async fn a_wrong_code_or_a_late_one_does_not_confirm() {
    let world = world();
    let enrollment = world.begin().await;
    let token = Token::of(&enrollment);
    let wrong = world
        .service
        .confirm_enrollment(
            &world.tenant,
            world.user,
            &code(&token.at(10)),
            Caller::system(),
        )
        .await
        .expect_err("outside the window");
    assert_eq!(wrong.code(), "credential.hotp_code_wrong");
    world.clock.advance(HOTP_ENROLLMENT_LIFETIME);
    let late = world
        .service
        .confirm_enrollment(
            &world.tenant,
            world.user,
            &code(&token.at(0)),
            Caller::system(),
        )
        .await
        .expect_err("waited too long");
    assert_eq!(late.code(), "credential.hotp_enrollment_not_found");
    assert_eq!(world.next_counter().await, None);
}

#[tokio::test]
async fn a_code_is_accepted_once_within_ten_counters_and_the_counter_never_goes_back() {
    let world = world();
    let mut token = world.enrolled().await;
    let next = token.press();
    assert_eq!(world.check(&next).await, HotpCheck::Verified);
    assert_eq!(world.check(&next).await, HotpCheck::Rejected, "used");

    // Nine presses away from Hodor: the tenth code is the last of the
    // window.
    for _ in 0..9 {
        token.press();
    }
    let tenth = token.press();
    assert_eq!(world.check(&tenth).await, HotpCheck::Verified);
    let after = world.next_counter().await.expect("in use");
    assert_eq!(after, token.counter);

    // A code of a counter before the stored one is refused although it is
    // right.
    assert_eq!(world.check(&token.at(after - 2)).await, HotpCheck::Rejected);
    assert_eq!(world.next_counter().await, Some(after));

    // Eleven presses away: outside the window.
    for _ in 0..10 {
        token.press();
    }
    assert_eq!(world.check(&token.press()).await, HotpCheck::Rejected);
    assert_eq!(world.next_counter().await, Some(after));
}

#[tokio::test]
async fn what_is_not_a_code_is_rejected_alike() {
    let world = world();
    let mut token = world.enrolled().await;
    for typed in ["", "12345", "1234567", "abcdef", "12 34 5"] {
        assert_eq!(world.check(typed).await, HotpCheck::Rejected, "{typed}");
    }
    let spaced = token.press();
    let spaced = format!("{} {}", &spaced[..3], &spaced[3..]);
    assert_eq!(world.check(&spaced).await, HotpCheck::Verified);
    // Nobody, or a person without a token, is rejected.
    assert_eq!(
        world
            .service
            .verify(&world.tenant, None, &code(&token.at(token.counter)))
            .await
            .expect("verify"),
        HotpCheck::Rejected
    );
    assert_eq!(
        world
            .service
            .verify(
                &world.tenant,
                Some(UserId::generate()),
                &code(&token.at(token.counter))
            )
            .await
            .expect("verify"),
        HotpCheck::Rejected
    );
}

#[tokio::test]
async fn two_codes_in_a_row_bring_back_a_token_that_drifted() {
    let world = world();
    let mut token = world.enrolled().await;
    let stored = world.next_counter().await.expect("in use");
    // Pressed 500 times away from Hodor.
    for _ in 0..500 {
        token.press();
    }
    let lost = token.press();
    assert_eq!(world.check(&lost).await, HotpCheck::Rejected);

    // Two codes that are not in a row are not enough.
    let first = token.press();
    token.press();
    let third = token.press();
    assert_eq!(
        world.resynchronize(&first, &third).await,
        HotpCheck::Rejected
    );
    assert!(
        world
            .event_types()
            .ends_with(&["credential.hotp_enrolled".to_owned()])
    );

    let first = token.press();
    let second = token.press();
    assert_eq!(
        world.resynchronize(&first, &second).await,
        HotpCheck::Verified
    );
    assert_eq!(world.next_counter().await, Some(token.counter));
    let resynchronized = world.units_of_work.committed_events().pop().expect("event");
    assert_eq!(resynchronized.event_type, "credential.hotp_resynchronized");
    assert_eq!(
        resynchronized.payload["passed_over"],
        token.counter - 2 - stored
    );
    // The pair cannot be used again, and the next press works.
    assert_eq!(
        world.resynchronize(&first, &second).await,
        HotpCheck::Rejected
    );
    assert_eq!(world.check(&token.press()).await, HotpCheck::Verified);
}

#[tokio::test]
async fn resynchronizing_looks_no_further_than_a_thousand_counters() {
    let world = world();
    let mut token = world.enrolled().await;
    let stored = world.next_counter().await.expect("in use");
    // The last pair within the thousand: the first code at stored + 999.
    token.counter = stored + 999;
    let first = token.press();
    let second = token.press();
    assert_eq!(
        world.resynchronize(&first, &second).await,
        HotpCheck::Verified
    );

    let stored = world.next_counter().await.expect("in use");
    token.counter = stored + 1_000;
    let first = token.press();
    let second = token.press();
    assert_eq!(
        world.resynchronize(&first, &second).await,
        HotpCheck::Rejected
    );
    assert_eq!(world.next_counter().await, Some(stored));
}

#[tokio::test]
async fn an_imported_token_is_in_use_at_once_with_its_digits_and_counter() {
    let world = world();
    let secret = b"12345678901234567890".to_vec();
    world
        .service
        .import(
            &world.tenant,
            world.user,
            &Secret::new(secret.clone()),
            HotpDigits::Eight,
            40,
            Caller::system(),
        )
        .await
        .expect("import");
    assert_eq!(world.next_counter().await, Some(40));
    let event = &world.units_of_work.committed_events()[0];
    assert_eq!(event.event_type, "credential.hotp_enrolled");
    assert_eq!(event.payload["how"], "imported");
    let token = Token {
        secret,
        digits: HotpDigits::Eight,
        counter: 41,
    };
    let shown = token.at(41);
    assert_eq!(shown.len(), 8);
    assert_eq!(world.check(&shown).await, HotpCheck::Verified);
    assert_eq!(world.check(&shown[..6]).await, HotpCheck::Rejected);

    for length in [15, 65] {
        let refused = world
            .service
            .import(
                &world.tenant,
                world.user,
                &Secret::new(vec![7; length]),
                HotpDigits::Six,
                0,
                Caller::system(),
            )
            .await
            .expect_err("refused");
        assert_eq!(refused.code(), "credential.hotp_secret_invalid");
    }
}

#[tokio::test]
async fn removing_takes_the_token_away_and_says_so() {
    let world = world();
    let mut token = world.enrolled().await;
    assert!(
        world
            .service
            .has_hotp(&world.tenant, world.user)
            .await
            .expect("has")
    );
    assert!(
        world
            .service
            .remove(&world.tenant, world.user, Caller::system())
            .await
            .expect("remove")
    );
    assert_eq!(world.check(&token.press()).await, HotpCheck::Rejected);
    assert!(
        !world
            .service
            .remove(&world.tenant, world.user, Caller::system())
            .await
            .expect("again")
    );
    assert_eq!(
        world.event_types(),
        ["credential.hotp_enrolled", "credential.hotp_removed"]
    );
}

#[tokio::test]
async fn another_tenant_knows_nothing_of_the_token() {
    let world = world();
    let mut token = world.enrolled().await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(
        !world
            .service
            .has_hotp(&elsewhere, world.user)
            .await
            .expect("has")
    );
    assert_eq!(
        world
            .service
            .verify(&elsewhere, Some(world.user), &code(&token.press()))
            .await
            .expect("verify"),
        HotpCheck::Rejected
    );
}
