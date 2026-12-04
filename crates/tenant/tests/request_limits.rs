//! Admitting requests of limited endpoints, run against the in-memory
//! ports. See `docs/architecture/contexts/tenant.md`, "Limits on
//! requests".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, CorrelationId, ErrorKind, TenantContext, TenantId, Timestamp};
use hodor_tenant::api::{
    Bound, Caller, CreateTenant, LimitedEndpoint, LimitedRequest, RequestLimit,
    RequestLimitCeilings, RequestLimitPolicy, RequestLimits, TenantService,
};
use hodor_tenant::testing::{InMemoryRequestLimiter, InMemoryTenants, run_limiter_contract};
use std::sync::Arc;
use time::Duration;

struct World {
    tenants: TenantService,
    limits: RequestLimits,
    units_of_work: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
}

/// A moment twenty seconds into a minute.
fn moment() -> Timestamp {
    Timestamp::from_unix_timestamp(1_800_000_020).expect("moment")
}

fn world(ceilings: &str) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stored = InMemoryTenants::default();
    let clock = Arc::new(FixedClock::at(moment()));
    let tenants = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(stored.clone()),
        Arc::new(stored.clone()),
        clock.clone(),
    );
    let limits = RequestLimits::new(
        Arc::new(units_of_work.clone()),
        Arc::new(stored),
        Arc::new(InMemoryRequestLimiter::default()),
        RequestLimitCeilings::parse(ceilings).expect("ceilings"),
        clock.clone(),
    );
    World {
        tenants,
        limits,
        units_of_work,
        clock,
    }
}

fn caller() -> Caller {
    Caller {
        actor: Actor::System,
        correlation_id: CorrelationId::generate(),
    }
}

async fn tenant(world: &World, slug: &str) -> TenantContext {
    let tenant = world
        .tenants
        .create(
            CreateTenant {
                slug: slug.to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: false,
                system: false,
            },
            caller(),
        )
        .await
        .expect("tenant");
    TenantContext::assume(tenant.id())
}

fn request<'a>(
    endpoint: LimitedEndpoint,
    client_id: Option<&'a str>,
    address: u8,
) -> LimitedRequest<'a> {
    LimitedRequest {
        endpoint,
        client_id,
        client_key: client_id.map(|id| {
            let mut key = [0_u8; 32];
            for (place, byte) in key.iter_mut().zip(id.bytes()) {
                *place = byte;
            }
            key
        }),
        address_key: Some([address; 32]),
        correlation_id: CorrelationId::generate(),
    }
}

fn reached(world: &World) -> Vec<serde_json::Value> {
    world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type == "tenant.request_limit_reached")
        .map(|event| event.payload)
        .collect()
}

#[tokio::test]
async fn the_in_memory_limiter_passes_the_contract() {
    run_limiter_contract(
        &InMemoryUnitOfWorkFactory::default(),
        &InMemoryRequestLimiter::default(),
    )
    .await;
}

#[tokio::test]
async fn a_request_within_every_bound_is_admitted_and_counted_narrowest_first() {
    let world = world("");
    let acme = tenant(&world, "acme").await;
    let admission = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Token, Some("app"), 1))
        .await
        .expect("admitted");
    assert!(admission.admitted());
    let bounds: Vec<_> = admission
        .counted
        .iter()
        .map(|counted| (counted.bound, counted.per_minute, counted.count))
        .collect();
    assert_eq!(
        bounds,
        [
            (Bound::Address, 600, 1),
            (Bound::Client, 3_000, 1),
            (Bound::Tenant, 30_000, 1),
        ]
    );
    assert_eq!(admission.seconds_left, 40);
    assert_eq!(
        admission.tightest().map(|counted| counted.bound),
        Some(Bound::Address)
    );
}

#[tokio::test]
async fn a_request_past_a_bound_is_refused_and_not_counted_by_the_wider_ones() {
    let world = world("token.address=2,token.tenant=3");
    let acme = tenant(&world, "acme").await;
    for _ in 0..2 {
        assert!(
            world
                .limits
                .admit(&acme, &request(LimitedEndpoint::Token, Some("app"), 1))
                .await
                .expect("counted")
                .admitted()
        );
    }
    // Past the address's bound, many times: the tenant's is not spent.
    for _ in 0..5 {
        let refused = world
            .limits
            .admit(&acme, &request(LimitedEndpoint::Token, Some("app"), 1))
            .await
            .expect("counted");
        assert_eq!(
            refused.refused_by().map(|counted| counted.bound),
            Some(Bound::Address)
        );
        assert_eq!(refused.counted.len(), 1, "nothing wider is counted");
    }
    // Another address still has the one request the tenant has left.
    let admitted = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Token, Some("app"), 2))
        .await
        .expect("counted");
    assert!(admitted.admitted());
    assert_eq!(admitted.counted[2].count, 3);
    let refused = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Token, Some("app"), 3))
        .await
        .expect("counted");
    assert_eq!(
        refused.refused_by().map(|counted| counted.bound),
        Some(Bound::Tenant)
    );
}

#[tokio::test]
async fn the_first_refusal_of_a_window_is_recorded_once_without_the_address() {
    let world = world("pushed_request.client=1");
    let acme = tenant(&world, "acme").await;
    for address in 1..=4 {
        world
            .limits
            .admit(
                &acme,
                &request(LimitedEndpoint::PushedRequest, Some("app"), address),
            )
            .await
            .expect("counted");
    }
    let events = reached(&world);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["endpoint"], "pushed_request");
    assert_eq!(events[0]["bound"], "client");
    assert_eq!(events[0]["per_minute"], 1);
    assert_eq!(events[0]["client_id"], "app");
    assert!(events[0].get("address").is_none());
    let recorded = world.units_of_work.committed_events();
    let recorded = recorded
        .iter()
        .find(|event| event.event_type == "tenant.request_limit_reached")
        .expect("recorded");
    assert_eq!(recorded.metadata.actor, Actor::Anonymous);
    assert_eq!(recorded.metadata.tenant_id, acme.tenant_id());

    // The next window counts again, and records again.
    world.clock.advance(Duration::seconds(60));
    for address in 1..=2 {
        world
            .limits
            .admit(
                &acme,
                &request(LimitedEndpoint::PushedRequest, Some("app"), address),
            )
            .await
            .expect("counted");
    }
    assert_eq!(reached(&world).len(), 2);
}

#[tokio::test]
async fn a_refusal_per_address_records_no_client() {
    let world = world("interaction.address=1");
    let acme = tenant(&world, "acme").await;
    for _ in 0..2 {
        world
            .limits
            .admit(&acme, &request(LimitedEndpoint::Interaction, None, 9))
            .await
            .expect("counted");
    }
    let events = reached(&world);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["bound"], "address");
    assert!(events[0].get("client_id").is_none());
}

#[tokio::test]
async fn the_tenant_s_own_bound_applies_below_the_ceiling_only() {
    let world = world("revocation.address=5");
    let acme = tenant(&world, "acme").await;
    let found = world.tenants.get(&acme).await.expect("tenant");
    let mut settings = found.snapshot().settings.clone();
    settings.request_limits = RequestLimitPolicy::new(vec![
        RequestLimit {
            endpoint: LimitedEndpoint::Revocation,
            bound: Bound::Address,
            per_minute: 50,
        },
        RequestLimit {
            endpoint: LimitedEndpoint::Revocation,
            bound: Bound::Client,
            per_minute: 2,
        },
    ]);
    world
        .tenants
        .change_settings(&acme, settings, caller())
        .await
        .expect("changed");
    let first = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Revocation, Some("app"), 1))
        .await
        .expect("counted");
    let bounds: Vec<_> = first
        .counted
        .iter()
        .map(|counted| (counted.bound, counted.per_minute))
        .collect();
    assert_eq!(
        bounds,
        [
            (Bound::Address, 5),
            (Bound::Client, 2),
            (Bound::Tenant, 6_000)
        ]
    );
    world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Revocation, Some("app"), 2))
        .await
        .expect("counted");
    let refused = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Revocation, Some("app"), 3))
        .await
        .expect("counted");
    assert_eq!(
        refused.refused_by().map(|counted| counted.bound),
        Some(Bound::Client)
    );
}

#[tokio::test]
async fn one_tenant_s_requests_never_count_against_another() {
    let world = world("token.tenant=2");
    let acme = tenant(&world, "acme").await;
    let globex = tenant(&world, "globex").await;
    for address in 1..=3 {
        world
            .limits
            .admit(
                &acme,
                &request(LimitedEndpoint::Token, Some("app"), address),
            )
            .await
            .expect("counted");
    }
    let other = world
        .limits
        .admit(&globex, &request(LimitedEndpoint::Token, Some("app"), 1))
        .await
        .expect("counted");
    assert!(other.admitted());
    assert!(other.counted.iter().all(|counted| counted.count == 1));
}

#[tokio::test]
async fn a_request_that_names_no_client_or_no_address_is_counted_by_what_it_has() {
    let world = world("");
    let acme = tenant(&world, "acme").await;
    let mut nameless = request(LimitedEndpoint::Token, None, 1);
    nameless.address_key = None;
    let admission = world.limits.admit(&acme, &nameless).await.expect("counted");
    let bounds: Vec<_> = admission
        .counted
        .iter()
        .map(|counted| counted.bound)
        .collect();
    assert_eq!(bounds, [Bound::Tenant]);

    let long = "c".repeat(256);
    let admission = world
        .limits
        .admit(&acme, &request(LimitedEndpoint::Token, Some(&long), 1))
        .await
        .expect("counted");
    let bounds: Vec<_> = admission
        .counted
        .iter()
        .map(|counted| counted.bound)
        .collect();
    assert_eq!(bounds, [Bound::Address, Bound::Tenant], "too long to count");

    let admission = world
        .limits
        .admit(
            &acme,
            &request(LimitedEndpoint::Interaction, Some("app"), 1),
        )
        .await
        .expect("counted");
    let bounds: Vec<_> = admission
        .counted
        .iter()
        .map(|counted| counted.bound)
        .collect();
    assert_eq!(
        bounds,
        [Bound::Address, Bound::Tenant],
        "no bound per client"
    );
}

#[tokio::test]
async fn a_tenant_that_does_not_exist_is_not_found() {
    let world = world("");
    let error = world
        .limits
        .admit(
            &TenantContext::assume(TenantId::generate()),
            &request(LimitedEndpoint::Token, None, 1),
        )
        .await
        .expect_err("no tenant");
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[tokio::test]
async fn a_tenant_s_policy_that_breaks_a_rule_is_refused_whole() {
    let world = world("");
    let acme = tenant(&world, "acme").await;
    let found = world.tenants.get(&acme).await.expect("tenant");
    let mut settings = found.snapshot().settings.clone();
    settings.request_limits = RequestLimitPolicy::new(vec![RequestLimit {
        endpoint: LimitedEndpoint::IdentityProvider,
        bound: Bound::Client,
        per_minute: 5,
    }]);
    let error = world
        .tenants
        .change_settings(&acme, settings, caller())
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "tenant.settings_invalid");
}
