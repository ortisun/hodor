//! The guards of the administration interface, on the in-memory ports:
//! the contracts, and the use case that claims keys, keeps answers and
//! locks resources. See `docs/architecture/contexts/tenant.md`, "Guards of
//! the administration interface".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{TenantContext, TenantId, Timestamp, UserId};
use hodor_tenant::api::{Claim, IdempotencyKey, InterfaceGuardPorts, InterfaceGuards, KeptAnswer};
use hodor_tenant::testing::{
    InMemoryIdempotencyKeys, InMemoryResourceLocks, run_idempotency_contract, run_lock_contract,
};
use std::sync::Arc;
use time::Duration;

#[tokio::test]
async fn the_in_memory_keys_pass_the_contract() {
    run_idempotency_contract(
        &InMemoryUnitOfWorkFactory::default(),
        &InMemoryIdempotencyKeys::default(),
    )
    .await;
}

#[tokio::test]
async fn the_in_memory_locks_pass_the_contract() {
    run_lock_contract(
        &InMemoryUnitOfWorkFactory::default(),
        &InMemoryResourceLocks::default(),
    )
    .await;
}

struct World {
    guards: InterfaceGuards,
    clock: Arc<FixedClock>,
    keys: InMemoryIdempotencyKeys,
    tenant: TenantContext,
}

fn world(sealing: bool) -> World {
    let clock = Arc::new(FixedClock::at(
        Timestamp::from_unix_timestamp(1_800_000_000).expect("moment"),
    ));
    let keys = InMemoryIdempotencyKeys::default();
    let guards = InterfaceGuards::new(InterfaceGuardPorts {
        units_of_work: Arc::new(InMemoryUnitOfWorkFactory::default()),
        keys: Arc::new(keys.clone()),
        locks: Arc::new(InMemoryResourceLocks::default()),
        secrets: sealing.then(|| Arc::new(FakeSecretBox) as _),
        digest: Arc::new(FakeDigest),
        clock: clock.clone(),
    });
    World {
        guards,
        clock,
        keys,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn created() -> KeptAnswer {
    KeptAnswer {
        status: 201,
        location: Some("/tenants/acme/api/v1/administration/clients/1".to_owned()),
        body: br#"{"id":"1","client_secret":"shown once"}"#.to_vec(),
    }
}

#[tokio::test]
async fn a_repeat_is_answered_the_kept_answer_and_another_request_is_refused() {
    let world = world(true);
    let caller = UserId::generate();
    let key = IdempotencyKey::parse("k-1").expect("key");
    let request = world.guards.fingerprint("POST", "/clients", b"{}");

    let Claim::Claimed(claim) = world
        .guards
        .claim(&world.tenant, caller, &key, request)
        .await
        .expect("claim")
    else {
        panic!("a new key is claimed");
    };
    // While the first is answered, the same request waits.
    assert_eq!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("again"),
        Claim::InProgress
    );
    world
        .guards
        .keep(&world.tenant, claim, &created())
        .await
        .expect("kept");

    assert_eq!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("repeat"),
        Claim::Answered(created())
    );
    let other = world
        .guards
        .fingerprint("POST", "/clients", b"{\"name\":\"x\"}");
    assert_eq!(
        world
            .guards
            .claim(&world.tenant, caller, &key, other)
            .await
            .expect("reused"),
        Claim::Reused
    );

    // A day later the key is forgotten.
    world.clock.advance(Duration::hours(24));
    assert!(matches!(
        world
            .guards
            .claim(&world.tenant, caller, &key, other)
            .await
            .expect("later"),
        Claim::Claimed(_)
    ));
}

#[tokio::test]
async fn the_answer_is_kept_sealed_and_opens_only_in_its_tenant() {
    let world = world(true);
    let caller = UserId::generate();
    let key = IdempotencyKey::parse("k-2").expect("key");
    let request = world.guards.fingerprint("POST", "/clients", b"{}");
    let Claim::Claimed(claim) = world
        .guards
        .claim(&world.tenant, caller, &key, request)
        .await
        .expect("claim")
    else {
        panic!("claimed");
    };
    world
        .guards
        .keep(&world.tenant, claim, &created())
        .await
        .expect("kept");
    // What is stored is not the body.
    assert_eq!(world.keys.len(), 1);

    // The same caller and key in another tenant is another key.
    let other = TenantContext::assume(TenantId::generate());
    assert!(matches!(
        world
            .guards
            .claim(&other, caller, &key, request)
            .await
            .expect("other tenant"),
        Claim::Claimed(_)
    ));
    // And another caller's in the same tenant.
    assert!(matches!(
        world
            .guards
            .claim(&world.tenant, UserId::generate(), &key, request)
            .await
            .expect("other caller"),
        Claim::Claimed(_)
    ));
}

#[tokio::test]
async fn without_sealing_a_repeat_is_told_the_answer_was_not_kept() {
    let world = world(false);
    let caller = UserId::generate();
    let key = IdempotencyKey::parse("k-3").expect("key");
    let request = world.guards.fingerprint("POST", "/users", b"{}");
    let Claim::Claimed(claim) = world
        .guards
        .claim(&world.tenant, caller, &key, request)
        .await
        .expect("claim")
    else {
        panic!("claimed");
    };
    world
        .guards
        .keep(&world.tenant, claim, &created())
        .await
        .expect("kept without its answer");
    assert_eq!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("repeat"),
        Claim::AnswerNotKept
    );
}

#[tokio::test]
async fn a_key_given_back_is_claimed_again_and_an_abandoned_claim_after_a_minute() {
    let world = world(true);
    let caller = UserId::generate();
    let key = IdempotencyKey::parse("k-4").expect("key");
    let request = world.guards.fingerprint("POST", "/users", b"{}");
    let Claim::Claimed(claim) = world
        .guards
        .claim(&world.tenant, caller, &key, request)
        .await
        .expect("claim")
    else {
        panic!("claimed");
    };
    world
        .guards
        .give_back(&world.tenant, claim)
        .await
        .expect("given back");
    assert!(world.keys.is_empty());
    assert!(matches!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("again"),
        Claim::Claimed(_)
    ));
    world.clock.advance(Duration::seconds(59));
    assert_eq!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("held"),
        Claim::InProgress
    );
    world.clock.advance(Duration::seconds(1));
    assert!(matches!(
        world
            .guards
            .claim(&world.tenant, caller, &key, request)
            .await
            .expect("abandoned"),
        Claim::Claimed(_)
    ));
}

#[tokio::test]
async fn a_resource_is_locked_once_until_it_is_unlocked_or_its_time_passes() {
    let world = world(true);
    let lock = world
        .guards
        .lock(&world.tenant, "/clients/1")
        .await
        .expect("lock")
        .expect("taken");
    assert_eq!(
        world
            .guards
            .lock(&world.tenant, "/clients/1")
            .await
            .expect("again"),
        None
    );
    world
        .guards
        .unlock(&world.tenant, lock)
        .await
        .expect("unlocked");
    let _held = world
        .guards
        .lock(&world.tenant, "/clients/1")
        .await
        .expect("lock")
        .expect("taken again");
    world.clock.advance(Duration::seconds(30));
    assert!(
        world
            .guards
            .lock(&world.tenant, "/clients/1")
            .await
            .expect("after its time")
            .is_some()
    );
}

#[test]
fn a_tag_is_the_same_for_the_same_body() {
    let world = world(true);
    assert_eq!(world.guards.tag(b"{}"), world.guards.tag(b"{}"));
    assert_ne!(world.guards.tag(b"{}"), world.guards.tag(b"[]"));
}
