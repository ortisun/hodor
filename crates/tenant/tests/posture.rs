//! The security posture's acceptances and days, run against the in-memory
//! ports: an acceptance lasts its days and is replaced, withdrawn and
//! forgotten as the specification says, the trend keeps the last
//! computation of each day, and nothing of one tenant reaches another.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, CorrelationId, TenantContext, Timestamp, UserId};
use hodor_tenant::api::{
    AcceptFinding, CreateTenant, PostureAcceptanceId, PostureCheck, PostureService, PostureSummary,
    TenantService,
};
use hodor_tenant::testing::{
    InMemoryPosture, InMemoryTenants, PosturePorts, in_memory_posture, run_posture_contract,
};
use std::sync::Arc;
use time::Duration;

struct World {
    posture: PostureService,
    tenants: TenantService,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    acme: TenantContext,
    globex: TenantContext,
    administrator: Caller,
}

async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let tenants = InMemoryTenants::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH + Duration::days(400)));
    let service = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(tenants.clone()),
        Arc::new(tenants.clone()),
        clock.clone(),
    );
    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let tenant = service
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
                    open_registration: false,
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(tenant.id()));
    }
    let globex = contexts.pop().expect("globex");
    let acme = contexts.pop().expect("acme");
    World {
        posture: in_memory_posture(
            Arc::new(units_of_work.clone()),
            InMemoryPosture::default(),
            tenants,
            clock.clone(),
        ),
        tenants: service,
        clock,
        units_of_work,
        acme,
        globex,
        administrator: Caller {
            actor: Actor::User(UserId::generate()),
            correlation_id: CorrelationId::generate(),
        },
    }
}

fn finding(check: PostureCheck, object_id: &str, reason: &str, days: u32) -> AcceptFinding {
    AcceptFinding {
        check: check.name().to_owned(),
        object_id: object_id.to_owned(),
        reason: reason.to_owned(),
        days,
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    run_posture_contract(PosturePorts {
        units_of_work: &units_of_work,
        store: &InMemoryPosture::default(),
    })
    .await;
}

#[tokio::test]
async fn an_acceptance_is_given_recorded_and_listed_until_long_after_it_ended() {
    let world = world().await;
    let accepted = world
        .posture
        .accept(
            &world.acme,
            finding(
                PostureCheck::ClientMarkedForBrowserAccessTokens,
                "client-1",
                "Retired in January",
                7,
            ),
            world.administrator,
        )
        .await
        .expect("accepted");
    let now = world.posture.now();
    assert_eq!(accepted.snapshot().accepted_by, world.administrator.actor);
    assert_eq!(accepted.snapshot().expires_at, now + Duration::days(7));
    assert!(accepted.in_force_at(now));
    let events = world.units_of_work.committed_events();
    let event = events.last().expect("an event");
    assert_eq!(event.event_type, "tenant.posture_finding_accepted");
    assert_eq!(event.metadata.actor, world.administrator.actor);
    assert_eq!(
        event.payload["check"],
        "client_marked_for_browser_access_tokens"
    );
    assert_eq!(event.payload["object_id"], "client-1");
    assert_eq!(event.payload["reason"], "Retired in January");

    world.clock.advance(Duration::days(8));
    let listed = world
        .posture
        .acceptances(&world.acme)
        .await
        .expect("listed");
    assert_eq!(listed, vec![accepted.clone()]);
    assert!(!listed[0].in_force_at(world.posture.now()));

    world.clock.advance(Duration::days(90));
    assert!(
        world
            .posture
            .acceptances(&world.acme)
            .await
            .expect("listed")
            .is_empty()
    );
}

#[tokio::test]
async fn accepting_a_finding_again_replaces_its_acceptance() {
    let world = world().await;
    let first = world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::BindingFailsOpen, "rs-1", "first", 7),
            world.administrator,
        )
        .await
        .expect("first");
    world.clock.advance(Duration::hours(1));
    let second = world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::BindingFailsOpen, "rs-1", "second", 30),
            world.administrator,
        )
        .await
        .expect("second");
    assert_ne!(first.id(), second.id());
    let other = world
        .posture
        .accept(
            &world.acme,
            finding(
                PostureCheck::ClientWeakenedSetting,
                "rs-1",
                "another check",
                30,
            ),
            world.administrator,
        )
        .await
        .expect("another check of the same object");
    assert_eq!(
        world
            .posture
            .acceptances(&world.acme)
            .await
            .expect("listed"),
        vec![other, second]
    );
}

#[tokio::test]
async fn a_withdrawn_acceptance_is_gone_and_recorded() {
    let world = world().await;
    let accepted = world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::BindingFailsOpen, "rs-1", "why", 7),
            world.administrator,
        )
        .await
        .expect("accepted");
    world
        .posture
        .withdraw(&world.acme, accepted.id(), world.administrator)
        .await
        .expect("withdrawn");
    assert!(
        world
            .posture
            .acceptances(&world.acme)
            .await
            .expect("listed")
            .is_empty()
    );
    assert_eq!(
        world
            .units_of_work
            .committed_event_types()
            .last()
            .map(String::as_str),
        Some("tenant.posture_acceptance_withdrawn")
    );
    let again = world
        .posture
        .withdraw(&world.acme, accepted.id(), world.administrator)
        .await
        .expect_err("withdrawn already");
    assert_eq!(again.code(), "tenant.posture_acceptance_not_found");
    let unknown = world
        .posture
        .withdraw(
            &world.acme,
            PostureAcceptanceId::generate(),
            world.administrator,
        )
        .await
        .expect_err("unknown");
    assert_eq!(unknown.code(), "tenant.posture_acceptance_not_found");
}

#[tokio::test]
async fn a_tenant_keeps_at_most_500_acceptances_and_forgets_those_long_ended() {
    let world = world().await;
    for index in 0..500 {
        world
            .posture
            .accept(
                &world.acme,
                finding(
                    PostureCheck::ClientWeakenedSetting,
                    &format!("client-{index}"),
                    "why",
                    1,
                ),
                world.administrator,
            )
            .await
            .expect("accepted");
    }
    let refused = world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::ClientWeakenedSetting, "client-500", "why", 1),
            world.administrator,
        )
        .await
        .expect_err("the 501st");
    assert_eq!(refused.code(), "tenant.posture_acceptances_too_many");
    world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::ClientWeakenedSetting, "client-7", "again", 1),
            world.administrator,
        )
        .await
        .expect("accepting one of the 500 again replaces it");
    world
        .posture
        .accept(
            &world.globex,
            finding(PostureCheck::ClientWeakenedSetting, "client-500", "why", 1),
            world.administrator,
        )
        .await
        .expect("another tenant counts its own");

    world.clock.advance(Duration::days(91));
    world
        .posture
        .accept(
            &world.acme,
            finding(PostureCheck::ClientWeakenedSetting, "client-500", "why", 1),
            world.administrator,
        )
        .await
        .expect("those that ended 90 days before are forgotten first");
    assert_eq!(
        world
            .posture
            .acceptances(&world.acme)
            .await
            .expect("listed")
            .len(),
        1
    );
}

#[tokio::test]
async fn an_acceptance_that_breaks_a_rule_is_refused_and_records_nothing() {
    let world = world().await;
    let before = world.units_of_work.committed_events().len();
    for refused in [
        finding(PostureCheck::BindingFailsOpen, "rs-1", "", 7),
        finding(PostureCheck::BindingFailsOpen, "rs-1", "why", 91),
        finding(PostureCheck::BindingFailsOpen, "", "why", 7),
    ] {
        let error = world
            .posture
            .accept(&world.acme, refused, world.administrator)
            .await
            .expect_err("refused");
        assert_eq!(error.code(), "tenant.posture_acceptance_invalid");
    }
    let mut unknown = finding(PostureCheck::BindingFailsOpen, "rs-1", "why", 7);
    unknown.check = "audit_delivery_failing".to_owned();
    let error = world
        .posture
        .accept(&world.acme, unknown, world.administrator)
        .await
        .expect_err("unknown check");
    assert_eq!(error.code(), "tenant.posture_acceptance_invalid");
    assert_eq!(world.units_of_work.committed_events().len(), before);
}

#[tokio::test]
async fn the_trend_holds_the_last_computation_of_each_of_the_30_days_before_today() {
    let world = world().await;
    let start = world.posture.now();
    let worse = PostureSummary::of([(PostureCheck::FewerThanTwoBreakGlassAccounts, false)]);
    let better = PostureSummary::of([]);
    for day in 0..40 {
        let at = start + Duration::days(day);
        world
            .posture
            .keep_day(&world.acme, &worse, at)
            .await
            .expect("kept");
        world
            .posture
            .keep_day(&world.acme, &better, at + Duration::hours(1))
            .await
            .expect("kept again");
    }
    let today = (start + Duration::days(40)).date();
    let trend = world
        .posture
        .trend(&world.acme, today)
        .await
        .expect("trend");
    assert_eq!(trend.len(), 30);
    assert_eq!(trend[0].day, today - Duration::days(30));
    assert_eq!(trend[29].day, today - Duration::days(1));
    assert!(
        trend
            .iter()
            .all(|day| day.score == 100 && day.failing.is_empty())
    );
    assert!(
        world
            .posture
            .trend(&world.globex, today)
            .await
            .expect("trend")
            .is_empty()
    );
}

#[tokio::test]
async fn the_tenants_without_a_score_today_are_the_active_ones_not_computed_yet() {
    let world = world().await;
    let mut missing = world.posture.tenants_without_a_day().await.expect("listed");
    missing.sort_by_key(TenantContext::tenant_id);
    let mut both = vec![world.acme.clone(), world.globex.clone()];
    both.sort_by_key(TenantContext::tenant_id);
    assert_eq!(missing, both);

    world
        .posture
        .keep_day(&world.acme, &PostureSummary::of([]), world.posture.now())
        .await
        .expect("kept");
    assert_eq!(
        world.posture.tenants_without_a_day().await.expect("listed"),
        vec![world.globex.clone()]
    );
    world
        .tenants
        .suspend(&world.globex, "billing", Caller::system())
        .await
        .expect("suspended");
    assert!(
        world
            .posture
            .tenants_without_a_day()
            .await
            .expect("listed")
            .is_empty()
    );
    world.clock.advance(Duration::days(1));
    assert_eq!(
        world.posture.tenants_without_a_day().await.expect("listed"),
        vec![world.acme.clone()]
    );
}
