//! Routing rules through their use cases, on the in-memory stores: the
//! operations, the route of a sign-in and what the authentication context
//! is answered through `SignInRouting`.

use hodor_authentication::api::{RoutingQuestion, SignInRouting as _};
use hodor_federation::api::{
    CreateProvider, FederationService, Given, ProviderKind, ProviderSettings, ProviderStatus,
    Route, RouteQuestion, RoutingPorts, RoutingRuleInput, RoutingService,
};
use hodor_federation::testing::{
    InMemoryFederation, InMemoryRoutingRules, InMemoryVerifiedDomains,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, Secret, TenantContext, TenantId, Timestamp};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

struct World {
    routing: RoutingService,
    federation: FederationService,
    verified: InMemoryVerifiedDomains,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryFederation::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + time::Duration::days(20_000),
    ));
    let verified = InMemoryVerifiedDomains::default();
    let federation = FederationService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(stores.clone()),
        Arc::new(stores.clone()),
        Arc::new(FakeSecretBox),
        clock.clone(),
    );
    let routing = RoutingService::new(RoutingPorts {
        units_of_work: Arc::new(units_of_work.clone()),
        rules: Arc::new(InMemoryRoutingRules::default()),
        providers: Arc::new(stores),
        verified: Arc::new(verified.clone()),
        clock,
    });
    let world = World {
        routing,
        federation,
        verified,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    };
    for alias in ["corporate", "partners", "social"] {
        world.provider(&world.tenant, alias).await;
    }
    world
}

impl World {
    async fn provider(&self, tenant: &TenantContext, alias: &str) {
        self.federation
            .create_provider(
                tenant,
                CreateProvider {
                    alias: alias.to_owned(),
                    kind: ProviderKind::OpenIdConnect,
                    settings: ProviderSettings {
                        saml: None,
                        display_name: format!("The {alias} provider"),
                        issuer: format!("https://{alias}.example.org"),
                        client_id: "hodor".to_owned(),
                        scopes: ProviderSettings::default_scopes(),
                        creates_users: true,
                        trusts_email: false,
                        automatic_linking_domains: Vec::new(),
                        directory: None,
                        apple: None,
                        microsoft: None,
                        custom_attributes: Default::default(),
                        precedence: Default::default(),
                        group_mappings: Vec::new(),
                        on_disable: Default::default(),
                    },
                    client_secret: Secret::from("secret".to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("provider");
    }

    /// Adds a provider of a kind with no settings of its own, such as
    /// Facebook or LinkedIn, with what the kind is given by default.
    async fn provider_of(&self, alias: &str, kind: ProviderKind, issuer: &str) {
        self.federation
            .create_provider(
                &self.tenant,
                CreateProvider {
                    alias: alias.to_owned(),
                    kind,
                    settings: ProviderSettings {
                        saml: None,
                        display_name: format!("The {alias} provider"),
                        issuer: issuer.to_owned(),
                        client_id: "1234567890123456".to_owned(),
                        scopes: ProviderSettings::default_scopes_for(kind),
                        creates_users: ProviderSettings::creates_users_by_default(kind),
                        trusts_email: false,
                        automatic_linking_domains: Vec::new(),
                        directory: None,
                        apple: None,
                        microsoft: None,
                        custom_attributes: Default::default(),
                        precedence: Default::default(),
                        group_mappings: Vec::new(),
                        on_disable: Default::default(),
                    },
                    client_secret: Secret::from("secret".to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("provider");
    }

    async fn add(&self, input: RoutingRuleInput) -> String {
        self.routing
            .create(&self.tenant, &input, Caller::system())
            .await
            .expect("added")
            .rule
            .id()
            .to_string()
    }

    async fn route(&self, question: RouteQuestion<'_>) -> Route {
        self.routing
            .route(&self.tenant, question)
            .await
            .expect("route")
    }

    async fn route_of(&self, address: &str) -> Route {
        self.route(RouteQuestion {
            application: None,
            client_address: None,
            given: Given::Address(address),
        })
        .await
    }
}

fn rule(name: &str) -> RoutingRuleInput {
    RoutingRuleInput {
        name: name.to_owned(),
        ..RoutingRuleInput::default()
    }
}

fn to_corporate(domain: &str) -> RoutingRuleInput {
    RoutingRuleInput {
        domains: vec![domain.to_owned()],
        providers: vec!["corporate".to_owned()],
        ..rule("Example's people")
    }
}

fn aliases(route: &Route) -> Vec<&str> {
    route
        .providers
        .iter()
        .map(|provider| provider.alias.as_str())
        .collect()
}

fn address(given: &str) -> IpAddr {
    given.parse().expect("an address")
}

#[tokio::test]
async fn a_rule_is_added_read_replaced_and_removed_with_its_events() {
    let world = world().await;
    let added = world
        .routing
        .create(
            &world.tenant,
            &RoutingRuleInput {
                providers: vec!["partners".to_owned(), "corporate".to_owned()],
                networks: vec!["203.0.113.7".to_owned()],
                ..to_corporate("Example.COM.")
            },
            Caller::system(),
        )
        .await
        .expect("added");
    assert_eq!(added.providers, ["partners", "corporate"]);
    let parts = added.rule.parts();
    assert_eq!(parts.priority, 100);
    assert_eq!(parts.domains[0].as_str(), "example.com");
    assert_eq!(parts.networks[0].to_string(), "203.0.113.7/32");
    assert!(!parts.own_ways);

    let id = added.rule.id();
    let read = world.routing.get(&world.tenant, id).await.expect("read");
    assert_eq!(read, added);

    let replaced = world
        .routing
        .replace(
            &world.tenant,
            id,
            &RoutingRuleInput {
                own_ways: true,
                ..rule("Everyone")
            },
            Caller::system(),
        )
        .await
        .expect("replaced");
    assert!(replaced.providers.is_empty(), "what is left out is empty");
    assert!(replaced.rule.parts().domains.is_empty());
    assert_eq!(replaced.rule.snapshot().version, 1);
    assert_eq!(
        world.routing.get(&world.tenant, id).await.expect("read"),
        replaced
    );

    world
        .routing
        .remove(&world.tenant, id, Caller::system())
        .await
        .expect("removed");
    let gone = world
        .routing
        .get(&world.tenant, id)
        .await
        .expect_err("gone");
    assert_eq!(gone.code(), "federation.routing_rule_not_found");
    let missing = world
        .routing
        .remove(&world.tenant, id, Caller::system())
        .await
        .expect_err("gone");
    assert_eq!(missing.code(), "federation.routing_rule_not_found");

    let types: Vec<String> = world
        .units_of_work
        .committed_event_types()
        .into_iter()
        .filter(|kind| kind.starts_with("federation.routing_rule"))
        .collect();
    assert_eq!(
        types,
        [
            "federation.routing_rule_created",
            "federation.routing_rule_changed",
            "federation.routing_rule_removed"
        ]
    );
    let events = format!("{:?}", world.units_of_work.committed_events());
    assert!(
        !events.contains("example.com"),
        "an event carries the name only"
    );
}

#[tokio::test]
async fn a_provider_the_tenant_does_not_have_is_named_in_the_refusal() {
    let world = world().await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    world.provider(&elsewhere, "theirs").await;
    let refused = world
        .routing
        .create(
            &world.tenant,
            &RoutingRuleInput {
                providers: vec!["corporate".to_owned(), "theirs".to_owned()],
                ..rule("Another tenant's provider")
            },
            Caller::system(),
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "federation.routing_rule_invalid");
    assert!(
        refused.message().contains("`theirs`"),
        "{}",
        refused.message()
    );
    assert!(
        world
            .routing
            .list(&world.tenant)
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn a_tenant_has_at_most_fifty_rules() {
    let world = world().await;
    for number in 0..50 {
        world
            .add(RoutingRuleInput {
                own_ways: true,
                ..rule(&format!("Rule {number}"))
            })
            .await;
    }
    let refused = world
        .routing
        .create(
            &world.tenant,
            &RoutingRuleInput {
                own_ways: true,
                ..rule("The fifty-first")
            },
            Caller::system(),
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "federation.too_many_routing_rules");
}

#[tokio::test]
async fn the_list_is_by_priority_then_oldest_first() {
    let world = world().await;
    for (name, priority) in [("default", None), ("early", Some(5)), ("late", Some(900))] {
        world
            .add(RoutingRuleInput {
                priority,
                own_ways: true,
                ..rule(name)
            })
            .await;
    }
    world
        .add(RoutingRuleInput {
            own_ways: true,
            ..rule("default, newer")
        })
        .await;
    let names: Vec<String> = world
        .routing
        .list(&world.tenant)
        .await
        .expect("list")
        .into_iter()
        .map(|named| named.rule.parts().name.clone())
        .collect();
    assert_eq!(names, ["early", "default", "default, newer", "late"]);
}

#[tokio::test]
async fn without_a_rule_every_enabled_provider_is_offered_with_hodors_own_ways() {
    let world = world().await;
    let route = world
        .route(RouteQuestion {
            application: None,
            client_address: None,
            given: Given::Nothing,
        })
        .await;
    assert!(!route.routed && route.own_ways && !route.by_address);
    assert_eq!(aliases(&route), ["corporate", "partners", "social"]);
}

#[tokio::test]
async fn a_verified_domain_routes_and_the_route_never_depends_on_an_account() {
    let world = world().await;
    world.add(to_corporate("example.com")).await;
    world
        .verified
        .verify(world.tenant.tenant_id(), "example.com");

    let ana = world.route_of("ana@example.com").await;
    let nobody = world.route_of("Nobody@EXAMPLE.com.").await;
    assert_eq!(ana, nobody, "two addresses of one domain have one route");
    assert!(ana.routed && !ana.own_ways && ana.by_address);
    assert_eq!(aliases(&ana), ["corporate"]);

    let by_domain = world
        .route(RouteQuestion {
            application: None,
            client_address: None,
            given: Given::Domain("example.com"),
        })
        .await;
    assert_eq!(by_domain, ana, "a domain alone routes as its addresses do");

    let before = world
        .route(RouteQuestion {
            application: None,
            client_address: None,
            given: Given::Nothing,
        })
        .await;
    assert!(
        !before.routed && before.by_address,
        "before an address, a rule with domains cannot match, and the page asks for one"
    );
    let username = world.route_of("ana.souza").await;
    assert!(
        !username.routed,
        "something that is not an address has no domain"
    );
}

#[tokio::test]
async fn an_unverified_domain_or_one_another_tenant_holds_routes_nothing() {
    let world = world().await;
    world.add(to_corporate("example.com")).await;
    assert!(
        !world.route_of("ana@example.com").await.routed,
        "claimed, not proved"
    );

    let elsewhere = TenantId::generate();
    world.verified.verify(elsewhere, "example.com");
    let route = world.route_of("ana@example.com").await;
    assert!(!route.routed && route.own_ways);
    assert_eq!(
        aliases(&route),
        ["corporate", "partners", "social"],
        "answered as a domain no rule routes"
    );

    world
        .verified
        .verify(world.tenant.tenant_id(), "example.com");
    assert!(world.route_of("ana@example.com").await.routed);
    world.verified.release("example.com");
    assert!(
        !world.route_of("ana@example.com").await.routed,
        "a domain lost stops routing at once"
    );
}

#[tokio::test]
async fn a_rule_of_one_application_is_never_applied_to_another() {
    let world = world().await;
    let application = Uuid::now_v7();
    world
        .add(RoutingRuleInput {
            application_id: Some(application),
            providers: vec!["partners".to_owned()],
            ..rule("The partner portal")
        })
        .await;
    let of = |application: Option<Uuid>| RouteQuestion {
        application,
        client_address: None,
        given: Given::Nothing,
    };
    let route = world.route(of(Some(application))).await;
    assert!(route.routed && !route.own_ways);
    assert_eq!(aliases(&route), ["partners"]);
    assert!(!world.route(of(Some(Uuid::now_v7()))).await.routed);
    assert!(!world.route(of(None)).await.routed);
}

#[tokio::test]
async fn the_applications_rules_come_before_the_tenants_whatever_their_priority() {
    let world = world().await;
    let application = Uuid::now_v7();
    world
        .add(RoutingRuleInput {
            priority: Some(1),
            providers: vec!["social".to_owned()],
            ..rule("The tenant")
        })
        .await;
    world
        .add(RoutingRuleInput {
            priority: Some(1000),
            application_id: Some(application),
            providers: vec!["partners".to_owned()],
            own_ways: true,
            ..rule("The application")
        })
        .await;
    let route = world
        .route(RouteQuestion {
            application: Some(application),
            client_address: None,
            given: Given::Nothing,
        })
        .await;
    assert_eq!(aliases(&route), ["partners"]);
    assert!(route.own_ways);
}

#[tokio::test]
async fn a_network_routes_the_sign_ins_that_come_from_it() {
    let world = world().await;
    world
        .add(RoutingRuleInput {
            networks: vec!["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()],
            providers: vec!["corporate".to_owned()],
            ..rule("The office")
        })
        .await;
    let from = |client: Option<IpAddr>| RouteQuestion {
        application: None,
        client_address: client,
        given: Given::Nothing,
    };
    assert!(world.route(from(Some(address("10.2.3.4")))).await.routed);
    assert!(world.route(from(Some(address("2001:db8::9")))).await.routed);
    assert!(!world.route(from(Some(address("192.0.2.1")))).await.routed);
    assert!(!world.route(from(None)).await.routed);
}

#[tokio::test]
async fn a_disabled_provider_is_left_out_and_never_falls_back_to_a_password() {
    let world = world().await;
    world
        .add(RoutingRuleInput {
            providers: vec!["corporate".to_owned(), "partners".to_owned()],
            ..to_corporate("example.com")
        })
        .await;
    world
        .verified
        .verify(world.tenant.tenant_id(), "example.com");
    let corporate = world
        .federation
        .provider_by_alias(&world.tenant, "corporate")
        .await
        .expect("provider");
    world
        .federation
        .set_provider_status(
            &world.tenant,
            corporate.id(),
            ProviderStatus::Disabled,
            Caller::system(),
        )
        .await
        .expect("disabled");
    let route = world.route_of("ana@example.com").await;
    assert_eq!(aliases(&route), ["partners"]);

    let partners = world
        .federation
        .provider_by_alias(&world.tenant, "partners")
        .await
        .expect("provider");
    world
        .federation
        .set_provider_status(
            &world.tenant,
            partners.id(),
            ProviderStatus::Disabled,
            Caller::system(),
        )
        .await
        .expect("disabled");
    let route = world.route_of("ana@example.com").await;
    assert!(route.routed && route.providers.is_empty() && !route.own_ways);
}

#[tokio::test]
async fn the_authentication_context_is_answered_whether_hodors_own_ways_are_allowed() {
    let world = world().await;
    let application = Uuid::now_v7();
    world.add(to_corporate("example.com")).await;
    world
        .add(RoutingRuleInput {
            application_id: Some(application),
            networks: vec!["198.51.100.0/24".to_owned()],
            providers: vec!["partners".to_owned()],
            ..rule("Partners from their network")
        })
        .await;
    world
        .verified
        .verify(world.tenant.tenant_id(), "example.com");
    let allowed =
        |address: Option<&'static str>, application: Option<Uuid>, client: Option<&'static str>| {
            let routing = world.routing.clone();
            let tenant = world.tenant.clone();
            async move {
                routing
                    .own_ways_allowed(
                        &tenant,
                        RoutingQuestion {
                            address,
                            application,
                            client_address: client,
                        },
                    )
                    .await
                    .expect("answered")
            }
        };
    assert!(!allowed(Some("ana@example.com"), None, None).await);
    assert!(allowed(Some("ana@other.example"), None, None).await);
    assert!(allowed(Some("ana.souza"), None, None).await);
    assert!(allowed(None, None, None).await);
    assert!(!allowed(None, Some(application), Some("198.51.100.4")).await);
    assert!(allowed(None, Some(application), Some("192.0.2.4")).await);
    assert!(allowed(None, Some(application), Some("not an address")).await);
}

#[tokio::test]
async fn a_rule_offers_facebook_and_linkedin_by_their_kind_and_never_an_address_of_apples_relay() {
    let world = world().await;
    world
        .provider_of(
            "facebook",
            ProviderKind::Facebook,
            "https://www.facebook.com",
        )
        .await;
    world
        .provider_of(
            "linkedin",
            ProviderKind::LinkedIn,
            "https://www.linkedin.com/oauth",
        )
        .await;
    world
        .add(RoutingRuleInput {
            domains: vec!["example.com".to_owned()],
            providers: vec!["linkedin".to_owned(), "facebook".to_owned()],
            ..rule("Example's people, by their social accounts")
        })
        .await;
    world
        .verified
        .verify(world.tenant.tenant_id(), "example.com");

    // Offered in the rule's order, each with its kind, so that the page
    // sends the person to each the way its kind signs in.
    let routed = world.route_of("ana@example.com").await;
    assert!(routed.routed && !routed.own_ways, "{routed:?}");
    let offered: Vec<(&str, ProviderKind)> = routed
        .providers
        .iter()
        .map(|provider| (provider.alias.as_str(), provider.kind))
        .collect();
    assert_eq!(
        offered,
        [
            ("linkedin", ProviderKind::LinkedIn),
            ("facebook", ProviderKind::Facebook)
        ]
    );

    // An address of Apple's private relay has no domain a rule matches,
    // whatever the rules offer.
    let relayed = world.route_of("abc123@privaterelay.appleid.com").await;
    assert!(!relayed.routed, "{relayed:?}");
    assert!(relayed.own_ways);
}
