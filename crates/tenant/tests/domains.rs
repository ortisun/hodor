//! Verified domains, run against the in-memory ports and a resolver that
//! answers what each test tells it: claimed by one tenant, proved by its
//! record, checked again by the worker, and held by one tenant at a time.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, Clock as _, TenantContext, TenantId, Timestamp, UserId};
use hodor_tenant::api::{
    CHECK_INTERVAL, CHECK_SKIPPED, DomainCheckLease, DomainChecker, DomainPorts, DomainResolver,
    DomainService, DomainStatus, GRACE, MOST_DOMAINS, RETRY_INTERVAL, TenantDomain, TxtAnswer,
};
use hodor_tenant::testing::{DomainStorePorts, FakeResolver, InMemoryDomains, run_domain_contract};
use std::sync::Arc;
use time::Duration;

const START: Timestamp = Timestamp::UNIX_EPOCH;

struct World {
    service: DomainService,
    checker: DomainChecker,
    store: InMemoryDomains,
    resolver: FakeResolver,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    acme: TenantContext,
    globex: TenantContext,
}

fn world_with(resolver: Arc<dyn DomainResolver>, fake: FakeResolver) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let store = InMemoryDomains::default();
    let clock = Arc::new(FixedClock::at(START));
    let service = DomainService::new(DomainPorts {
        units_of_work: Arc::new(units_of_work.clone()),
        store: Arc::new(store.clone()),
        holders: Arc::new(store.clone()),
        hosts: Arc::new(store.clone()),
        resolver,
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    let checker = DomainChecker::new(service.clone(), Arc::new(store.clone()));
    World {
        service,
        checker,
        store,
        resolver: fake,
        clock,
        units_of_work,
        acme: TenantContext::assume(TenantId::generate()),
        globex: TenantContext::assume(TenantId::generate()),
    }
}

fn world() -> World {
    let resolver = FakeResolver::default();
    world_with(Arc::new(resolver.clone()), resolver)
}

fn administrator() -> Caller {
    Caller {
        actor: Actor::User(UserId::generate()),
        ..Caller::system()
    }
}

impl World {
    async fn claim(&self, tenant: &TenantContext, name: &str) -> TenantDomain {
        self.service
            .claim(tenant, name, administrator())
            .await
            .expect("claimed")
    }

    async fn verified(&self, tenant: &TenantContext, name: &str) -> TenantDomain {
        let domain = self.claim(tenant, name).await;
        self.resolver.publish(&domain);
        let domain = self
            .service
            .verify(tenant, domain.id(), administrator())
            .await
            .expect("verified");
        assert_eq!(domain.status(), DomainStatus::Verified);
        domain
    }

    async fn lease_all(&self) -> Vec<DomainCheckLease> {
        self.checker
            .lease_due(DomainChecker::CONCURRENCY)
            .await
            .expect("leased")
    }

    /// Runs the worker once: leases what is due and checks it.
    async fn run_worker(&self) -> Vec<&'static str> {
        let mut outcomes = Vec::new();
        for lease in self.lease_all().await {
            outcomes.push(self.checker.check(lease).await.expect("checked"));
        }
        outcomes
    }

    fn event_types(&self) -> Vec<String> {
        self.units_of_work.committed_event_types()
    }
}

#[tokio::test]
async fn the_in_memory_store_keeps_the_contract() {
    let store = InMemoryDomains::default();
    run_domain_contract(DomainStorePorts {
        units_of_work: &InMemoryUnitOfWorkFactory::default(),
        store: &store,
        holders: &store,
        due: &store,
    })
    .await;
}

#[tokio::test]
async fn a_claim_gives_a_record_of_its_own_to_publish() {
    let world = world();
    let domain = world.claim(&world.acme, " Example.COM. ").await;
    assert_eq!(domain.name().as_str(), "example.com");
    assert_eq!(domain.status(), DomainStatus::Unverified);
    assert_eq!(domain.record_name(), "_hodor-challenge.example.com");
    let other = world.claim(&world.globex, "example.com").await;
    assert_ne!(domain.record_value(), other.record_value());
    assert_eq!(
        world.event_types(),
        ["tenant.domain_claimed", "tenant.domain_claimed"]
    );
    let event = &world.units_of_work.committed_events()[0];
    assert_eq!(event.payload["name"], "example.com");
    assert!(
        !event
            .payload
            .to_string()
            .contains(domain.snapshot().token.as_str())
    );
    // Claiming asks nothing of DNS.
    assert!(world.resolver.asked().is_empty());
}

#[tokio::test]
async fn a_claim_that_breaks_a_rule_is_refused() {
    let world = world();
    let invalid = world
        .service
        .claim(&world.acme, "ana@example.com", administrator())
        .await
        .expect_err("not a domain");
    assert_eq!(invalid.code(), "tenant.domain_name_invalid");
    world.claim(&world.acme, "example.com").await;
    let again = world
        .service
        .claim(&world.acme, "EXAMPLE.com", administrator())
        .await
        .expect_err("claimed already");
    assert_eq!(again.code(), "tenant.domain_already_claimed");
}

#[tokio::test]
async fn a_tenant_claims_at_most_fifty_domains() {
    let world = world();
    for number in 0..MOST_DOMAINS {
        world
            .claim(&world.acme, &format!("d{number}.example.com"))
            .await;
    }
    let refused = world
        .service
        .claim(&world.acme, "one-more.example.com", administrator())
        .await
        .expect_err("too many");
    assert_eq!(refused.code(), "tenant.too_many_domains");
    // Another tenant's count is its own.
    world.claim(&world.globex, "one-more.example.com").await;
    assert_eq!(
        world.service.list(&world.acme).await.expect("list").len(),
        MOST_DOMAINS
    );
}

#[tokio::test]
async fn verifying_looks_the_record_up_and_says_what_it_found() {
    let world = world();
    let domain = world.claim(&world.acme, "example.com").await;
    let id = domain.id();

    let missing = world
        .service
        .verify(&world.acme, id, administrator())
        .await
        .expect("checked");
    assert_eq!(missing.status(), DomainStatus::Unverified);
    assert_eq!(
        missing.snapshot().check_outcome.map(|o| o.as_str()),
        Some("record_missing")
    );
    assert_eq!(world.resolver.asked(), ["_hodor-challenge.example.com"]);

    world.resolver.answer(
        "_hodor-challenge.example.com",
        TxtAnswer::Records(vec!["hodor-domain-verification=someone-elses".to_owned()]),
    );
    let mismatch = world
        .service
        .verify(&world.acme, id, administrator())
        .await
        .expect("checked");
    assert_eq!(
        mismatch.snapshot().check_outcome.map(|o| o.as_str()),
        Some("record_mismatch")
    );

    world
        .resolver
        .answer("_hodor-challenge.example.com", TxtAnswer::Failed);
    let failed = world
        .service
        .verify(&world.acme, id, administrator())
        .await
        .expect("checked");
    assert_eq!(
        failed.snapshot().check_outcome.map(|o| o.as_str()),
        Some("lookup_failed")
    );
    assert_eq!(world.event_types(), ["tenant.domain_claimed"]);

    world.resolver.publish(&domain);
    world.clock.advance(Duration::minutes(3));
    let verified = world
        .service
        .verify(&world.acme, id, administrator())
        .await
        .expect("verified");
    assert_eq!(verified.status(), DomainStatus::Verified);
    assert_eq!(
        verified.snapshot().verified_at,
        Some(START + Duration::minutes(3))
    );
    assert_eq!(
        verified.snapshot().next_check_at,
        Some(START + Duration::minutes(3) + CHECK_INTERVAL)
    );
    // The answer is the domain as stored, with the version stored.
    assert_eq!(
        world.service.get(&world.acme, id).await.expect("read"),
        verified
    );
    assert_eq!(
        world.event_types(),
        ["tenant.domain_claimed", "tenant.domain_verified"]
    );
}

#[tokio::test]
async fn a_name_another_tenant_holds_is_neither_claimed_nor_verified() {
    let world = world();
    let globex_claim = world.claim(&world.globex, "example.com").await;
    world.verified(&world.acme, "example.com").await;

    let claim = world
        .service
        .claim(&world.globex, "example.com", administrator())
        .await
        .expect_err("held");
    assert_eq!(claim.code(), "tenant.domain_taken");
    assert!(!claim.message().contains("acme"));

    // Even with its own record published, globex cannot prove it, and
    // nothing is looked up for it.
    world.resolver.publish(&globex_claim);
    let asked = world.resolver.asked().len();
    let verify = world
        .service
        .verify(&world.globex, globex_claim.id(), administrator())
        .await
        .expect_err("held");
    assert_eq!(verify.code(), "tenant.domain_taken");
    assert_eq!(world.resolver.asked().len(), asked);

    // Once acme releases it, globex proves it.
    let acme_domain = world
        .service
        .find(&world.acme, "example.com")
        .await
        .expect("acme's");
    world
        .service
        .release(&world.acme, acme_domain.id(), administrator())
        .await
        .expect("released");
    let proved = world
        .service
        .verify(&world.globex, globex_claim.id(), administrator())
        .await
        .expect("verified");
    assert_eq!(proved.status(), DomainStatus::Verified);
}

/// A resolver that, while it is asked, lets another tenant verify the
/// same name, as a race of two tenants would.
struct RacingResolver {
    inner: FakeResolver,
    race: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[async_trait::async_trait]
impl DomainResolver for RacingResolver {
    async fn txt(&self, name: &str) -> TxtAnswer {
        let race = self.race.lock().expect("race").take();
        if let Some(race) = race {
            race();
        }
        self.inner.txt(name).await
    }
}

#[tokio::test]
async fn two_tenants_racing_for_a_name_do_not_both_hold_it() {
    let fake = FakeResolver::default();
    let racing = Arc::new(RacingResolver {
        inner: fake.clone(),
        race: std::sync::Mutex::new(None),
    });
    let world = world_with(racing.clone(), fake);
    let acme_domain = world.claim(&world.acme, "example.com").await;
    let globex_domain = world.claim(&world.globex, "example.com").await;
    world.resolver.publish(&acme_domain);
    let store = world.store.clone();
    let globex = world.globex.tenant_id();
    let globex_id = globex_domain.id();
    *racing.race.lock().expect("race") = Some(Box::new(move || {
        // Globex proves the name while acme's lookup is under way.
        store.change(globex, globex_id, |domain| {
            domain.record_check(hodor_tenant::api::CheckOutcome::Found, START);
        });
    }));
    let refused = world
        .service
        .verify(&world.acme, acme_domain.id(), administrator())
        .await
        .expect_err("globex won");
    assert_eq!(refused.code(), "tenant.domain_taken");
    let stored = world
        .service
        .get(&world.acme, acme_domain.id())
        .await
        .expect("stored");
    assert_eq!(stored.status(), DomainStatus::Unverified);
}

#[tokio::test]
async fn a_domain_that_changed_during_the_lookup_is_not_overwritten() {
    let fake = FakeResolver::default();
    let racing = Arc::new(RacingResolver {
        inner: fake.clone(),
        race: std::sync::Mutex::new(None),
    });
    let world = world_with(racing.clone(), fake);
    let domain = world.claim(&world.acme, "example.com").await;
    world.resolver.publish(&domain);
    let store = world.store.clone();
    let acme = world.acme.tenant_id();
    let id = domain.id();
    *racing.race.lock().expect("race") = Some(Box::new(move || {
        store.change(acme, id, |_| {});
    }));
    let refused = world
        .service
        .verify(&world.acme, id, administrator())
        .await
        .expect_err("changed");
    assert_eq!(refused.code(), "tenant.domain_changed");
}

#[tokio::test]
async fn the_worker_checks_a_verified_domain_every_day() {
    let world = world();
    world.verified(&world.acme, "example.com").await;
    assert!(world.run_worker().await.is_empty());
    world.clock.advance(CHECK_INTERVAL);
    assert_eq!(world.run_worker().await, ["found"]);
    let domain = world
        .service
        .find(&world.acme, "example.com")
        .await
        .expect("domain");
    assert_eq!(domain.status(), DomainStatus::Verified);
    assert_eq!(
        domain.snapshot().next_check_at,
        Some(START + CHECK_INTERVAL * 2)
    );
    assert_eq!(domain.snapshot().leased_until, None);
    // An unverified claim is never checked by the worker.
    world.claim(&world.globex, "unproved.example.com").await;
    world.clock.advance(CHECK_INTERVAL * 10);
    assert_eq!(world.run_worker().await, ["found"]);
}

#[tokio::test]
async fn a_record_that_disappears_is_given_72_hours_then_the_domain_is_lost() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    let first_failure = world.clock.now();
    assert_eq!(world.run_worker().await, ["record_missing"]);
    let failing = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect("domain");
    assert_eq!(failing.status(), DomainStatus::Failing);
    assert_eq!(failing.snapshot().failing_since, Some(first_failure));
    assert!(failing.needs_attention());

    // Hourly checks until the grace ends, the record missing at each.
    for hour in 1..72 {
        world.clock.advance(RETRY_INTERVAL);
        assert_eq!(world.run_worker().await, ["record_missing"], "hour {hour}");
        let still = world
            .service
            .get(&world.acme, domain.id())
            .await
            .expect("domain");
        assert_eq!(still.status(), DomainStatus::Failing, "hour {hour}");
    }
    world.clock.advance(RETRY_INTERVAL);
    assert_eq!(world.run_worker().await, ["record_missing"]);
    let lost = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect("domain");
    assert_eq!(lost.status(), DomainStatus::Unverified);
    assert_eq!(lost.snapshot().lost_at, Some(first_failure + GRACE));
    assert!(lost.needs_attention());
    assert_eq!(
        world.event_types(),
        [
            "tenant.domain_claimed",
            "tenant.domain_verified",
            "tenant.domain_check_failed",
            "tenant.domain_verification_lost",
        ]
    );
    let lost_event = &world.units_of_work.committed_events()[3];
    assert_eq!(lost_event.metadata.actor, Actor::System);
    assert_eq!(lost_event.payload["outcome"], "record_missing");

    // Lost, it is no longer checked, and another tenant can hold the name.
    world.clock.advance(CHECK_INTERVAL * 3);
    assert!(world.run_worker().await.is_empty());
    world.verified(&world.globex, "example.com").await;
}

#[tokio::test]
async fn a_domain_stays_verified_through_four_days_of_failed_lookups() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::Failed);
    world.clock.advance(CHECK_INTERVAL);
    let first_failure = world.clock.now();
    for hour in 0..96 {
        if hour > 0 {
            world.clock.advance(RETRY_INTERVAL);
        }
        assert_eq!(world.run_worker().await, ["lookup_failed"], "hour {hour}");
        let still = world
            .service
            .get(&world.acme, domain.id())
            .await
            .expect("domain");
        assert_eq!(still.status(), DomainStatus::Verified, "hour {hour}");
        assert_eq!(still.snapshot().lookup_failing_since, Some(first_failure));
        assert_eq!(still.snapshot().failing_since, None);
        assert!(still.needs_attention(), "the posture shows it");
    }
    // Still held: another tenant can neither prove nor claim it.
    let theirs = world.claim(&world.globex, "other.example.com").await;
    assert_eq!(theirs.status(), DomainStatus::Unverified);
    let refused = world
        .service
        .claim(&world.globex, "example.com", administrator())
        .await
        .expect_err("held");
    assert_eq!(refused.code(), "tenant.domain_taken");
    // A failed lookup is the resolver's, not the tenant's: no event.
    assert_eq!(
        world.event_types(),
        [
            "tenant.domain_claimed",
            "tenant.domain_verified",
            "tenant.domain_claimed",
        ]
    );

    // The resolver answers again: the record is there, and all is well.
    world.resolver.publish(&domain);
    world.clock.advance(RETRY_INTERVAL);
    assert_eq!(world.run_worker().await, ["found"]);
    let well = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect("domain");
    assert_eq!(well.status(), DomainStatus::Verified);
    assert_eq!(well.snapshot().lookup_failing_since, None);
    assert!(!well.needs_attention());
}

#[tokio::test]
async fn a_failing_domain_is_not_lost_while_its_lookups_fail_and_is_lost_at_the_next_answer() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    let first_failure = world.clock.now();
    assert_eq!(world.run_worker().await, ["record_missing"]);

    // The resolver fails for 100 hours, past the grace: nothing is lost.
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::Failed);
    for hour in 1..=100 {
        world.clock.advance(RETRY_INTERVAL);
        assert_eq!(world.run_worker().await, ["lookup_failed"], "hour {hour}");
    }
    let still = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect("domain");
    assert_eq!(still.status(), DomainStatus::Failing);
    assert_eq!(still.snapshot().failing_since, Some(first_failure));
    assert!(still.snapshot().lookup_failing_since.is_some());

    // DNS answers again that the record is missing: the grace had ended.
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(RETRY_INTERVAL);
    assert_eq!(world.run_worker().await, ["record_missing"]);
    let lost = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect("domain");
    assert_eq!(lost.status(), DomainStatus::Unverified);
    assert_eq!(lost.snapshot().lookup_failing_since, None);
}

#[tokio::test]
async fn failed_lookups_of_several_tenants_in_one_pass_are_told_once() {
    let world = world();
    let acme = world.verified(&world.acme, "acme.example").await;
    let globex = world.verified(&world.globex, "globex.example").await;
    let second = world.verified(&world.acme, "eu.acme.example").await;
    for domain in [&acme, &globex, &second] {
        world
            .resolver
            .answer(&domain.record_name(), TxtAnswer::Failed);
    }
    world.clock.advance(CHECK_INTERVAL);
    assert_eq!(world.run_worker().await.len(), 3);
    let told = world.checker.take_failed_lookups();
    assert_eq!(told.len(), 1, "one pass, told once");
    assert_eq!(told[0].domains, 3);
    assert_eq!(told[0].tenants, 2);
    assert!(told[0].is_the_resolvers());
    assert!(world.checker.take_failed_lookups().is_empty());

    // One tenant's failed lookup alone is its own, with its record's name.
    world.resolver.publish(&globex);
    world.resolver.publish(&second);
    world.clock.advance(RETRY_INTERVAL);
    let mut outcomes = world.run_worker().await;
    outcomes.sort_unstable();
    assert_eq!(outcomes, ["found", "found", "lookup_failed"]);
    let told = world.checker.take_failed_lookups();
    assert_eq!(told.len(), 1);
    assert_eq!((told[0].domains, told[0].tenants), (1, 1));
    assert!(!told[0].is_the_resolvers());
    assert_eq!(told[0].record_names, [acme.record_name()]);

    // A pass whose lookups all answered tells nothing.
    world.resolver.publish(&acme);
    world.clock.advance(RETRY_INTERVAL);
    assert_eq!(world.run_worker().await, ["found"]);
    assert!(world.checker.take_failed_lookups().is_empty());
}

#[tokio::test]
async fn a_failing_domain_whose_record_comes_back_recovers() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    assert_eq!(world.run_worker().await, ["record_missing"]);
    world.resolver.publish(&domain);
    // An administrator may check it at once, as the guide says.
    let recovered = world
        .service
        .verify(&world.acme, domain.id(), administrator())
        .await
        .expect("checked");
    assert_eq!(recovered.status(), DomainStatus::Verified);
    assert!(world.run_worker().await.is_empty());
    assert_eq!(
        world.event_types()[2..],
        [
            "tenant.domain_check_failed",
            "tenant.domain_check_recovered"
        ]
    );
}

#[tokio::test]
async fn a_lease_is_taken_by_one_worker_and_a_changed_domain_skipped() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world.clock.advance(CHECK_INTERVAL);
    let leases = world.lease_all().await;
    assert_eq!(leases.len(), 1);
    // A second worker finds nothing to take while the lease holds.
    assert!(world.lease_all().await.is_empty());
    // Released and claimed again while it was being looked up: skipped.
    world
        .service
        .release(&world.acme, domain.id(), administrator())
        .await
        .expect("released");
    let lease = leases.into_iter().next().expect("a lease");
    assert_eq!(
        world.checker.check(lease).await.expect("checked"),
        CHECK_SKIPPED
    );
    assert_eq!(
        world.event_types().last().map(String::as_str),
        Some("tenant.domain_released")
    );
}

#[tokio::test]
async fn a_lease_that_ran_out_is_taken_over() {
    let world = world();
    world.verified(&world.acme, "example.com").await;
    world.clock.advance(CHECK_INTERVAL);
    let first = world.lease_all().await;
    assert_eq!(first.len(), 1);
    world.clock.advance(DomainChecker::lease_length());
    let second = world.lease_all().await;
    assert_eq!(second.len(), 1);
    // The first worker's check comes late and is skipped.
    let late = first.into_iter().next().expect("lease");
    assert_eq!(
        world.checker.check(late).await.expect("checked"),
        CHECK_SKIPPED
    );
    let current = second.into_iter().next().expect("lease");
    assert_eq!(
        world.checker.check(current).await.expect("checked"),
        "found"
    );
}

#[tokio::test]
async fn releasing_frees_the_name_and_says_the_state_it_was_in() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    world
        .service
        .release(&world.acme, domain.id(), administrator())
        .await
        .expect("released");
    let gone = world
        .service
        .get(&world.acme, domain.id())
        .await
        .expect_err("gone");
    assert_eq!(gone.code(), "tenant.domain_not_found");
    let event = world.units_of_work.committed_events().pop().expect("event");
    assert_eq!(event.event_type, "tenant.domain_released");
    assert_eq!(event.payload["status"], "verified");
    let again = world
        .service
        .release(&world.acme, domain.id(), administrator())
        .await
        .expect_err("gone");
    assert_eq!(again.code(), "tenant.domain_not_found");
    // Claimed again, it has a new token.
    let reclaimed = world.claim(&world.acme, "example.com").await;
    assert_ne!(reclaimed.record_value(), domain.record_value());
}

#[tokio::test]
async fn one_tenant_never_reads_or_changes_another_tenants_domain() {
    let world = world();
    let domain = world.verified(&world.acme, "example.com").await;
    let globex = &world.globex;
    for error in [
        world
            .service
            .get(globex, domain.id())
            .await
            .expect_err("get"),
        world
            .service
            .find(globex, "example.com")
            .await
            .expect_err("find"),
        world
            .service
            .verify(globex, domain.id(), administrator())
            .await
            .expect_err("verify"),
        world
            .service
            .release(globex, domain.id(), administrator())
            .await
            .expect_err("release"),
    ] {
        assert_eq!(error.code(), "tenant.domain_not_found");
    }
    assert!(world.service.list(globex).await.expect("list").is_empty());
    assert_eq!(
        world
            .service
            .get(&world.acme, domain.id())
            .await
            .expect("still"),
        domain
    );
}
