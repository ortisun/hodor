//! The use cases of routing rules: managing a tenant's rules, and the
//! route of a sign-in, which the sign-in page asks for and every way in of
//! the authentication context holds to through `SignInRouting`.
//!
//! See `docs/architecture/contexts/federation.md`, "Routing and home
//! realm discovery", and Decision 0125. A route depends only on the domain
//! of the address given, the application, the address the sign-in comes
//! from and the tenant's rules: never on whether anyone has the address.

use crate::application::ports::{ProviderStore, RoutingRuleStore, VerifiedDomains};
use crate::application::sign_in::OfferedProvider;
use crate::domain::event::FederationEvent;
use crate::domain::provider::{IdentityProvider, ProviderId};
use crate::domain::routing::{
    MOST_ROUTING_RULES, RoutingRule, RoutingRuleId, RoutingRuleInput, RoutingRuleParts,
    SignInFacts, deciding_rule, domain_given, domain_is_named, domain_of_address,
    routes_by_address, routing_rule_not_found, too_many_routing_rules, unknown_provider,
};
use hodor_authentication::api::{RoutingQuestion, SignInRouting};
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWork,
    UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

/// What the use cases of routing need.
#[derive(Clone)]
pub struct RoutingPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The tenant's rules.
    pub rules: Arc<dyn RoutingRuleStore>,
    /// The tenant's providers, which rules name.
    pub providers: Arc<dyn ProviderStore>,
    /// Whether the tenant holds a domain verified.
    pub verified: Arc<dyn VerifiedDomains>,
    /// Tells the time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RoutingPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingPorts").finish_non_exhaustive()
    }
}

/// A rule with its providers named by alias, as the interfaces show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRoutingRule {
    /// The rule.
    pub rule: RoutingRule,
    /// The aliases of its providers, in its order.
    pub providers: Vec<String>,
}

/// What was given of the person signing in, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Given<'a> {
    /// Nothing yet: only rules without domains can match.
    Nothing,
    /// What the person typed as their address; its domain is what follows
    /// its last `@`, and something that is not an address has none.
    Address(&'a str),
    /// A domain alone, as `domain_hint` gives it.
    Domain(&'a str),
}

/// The facts of one sign-in a route is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteQuestion<'a> {
    /// The application the sign-in is made for, if any.
    pub application: Option<Uuid>,
    /// The address the request comes from, if known.
    pub client_address: Option<IpAddr>,
    /// The address or the domain given.
    pub given: Given<'a>,
}

/// What the rule that decides a sign-in chose, or the tenant's default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// Whether a rule decided. Without one, every enabled provider is
    /// offered and Hodor's own ways are allowed.
    pub routed: bool,
    /// The providers to offer, enabled ones only, in order.
    pub providers: Vec<OfferedProvider>,
    /// Whether Hodor's own ways are allowed.
    pub own_ways: bool,
    /// Whether a rule tried for the sign-in names a domain: the page then
    /// asks for the route of the address before it submits the identifier.
    pub by_address: bool,
}

/// What deciding a sign-in found: the rule that decides, if any, and
/// whether a rule tried names a domain.
struct Decision {
    rule: Option<RoutingRule>,
    by_address: bool,
}

/// Manages a tenant's routing rules, and answers the route of a sign-in.
#[derive(Clone)]
pub struct RoutingService {
    ports: RoutingPorts,
}

impl std::fmt::Debug for RoutingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingService").finish_non_exhaustive()
    }
}

fn offered(provider: &IdentityProvider) -> OfferedProvider {
    OfferedProvider {
        alias: provider.alias().as_str().to_owned(),
        display_name: provider.snapshot().settings.display_name.clone(),
        kind: provider.snapshot().kind,
    }
}

impl RoutingService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: RoutingPorts) -> Self {
        Self { ports }
    }

    /// The parts of checked input, its aliases turned into the tenant's
    /// providers.
    async fn parts_of(
        &self,
        uow: &mut dyn UnitOfWork,
        input: &RoutingRuleInput,
    ) -> Result<RoutingRuleParts, DomainError> {
        let checked = input.check()?;
        let mut providers: Vec<ProviderId> = Vec::with_capacity(checked.providers.len());
        for alias in &checked.providers {
            let provider = self
                .ports
                .providers
                .find_by_alias(uow, alias)
                .await?
                .ok_or_else(|| unknown_provider(alias.as_str()))?;
            providers.push(provider.id());
        }
        Ok(RoutingRuleParts::of(checked, providers))
    }

    /// `rules` with their providers named by alias. Providers are never
    /// removed, so every identifier names one.
    async fn named(
        &self,
        uow: &mut dyn UnitOfWork,
        rules: Vec<RoutingRule>,
    ) -> Result<Vec<NamedRoutingRule>, DomainError> {
        let aliases: BTreeMap<ProviderId, String> = self
            .ports
            .providers
            .list(uow)
            .await?
            .iter()
            .map(|provider| (provider.id(), provider.alias().as_str().to_owned()))
            .collect();
        Ok(rules
            .into_iter()
            .map(|rule| NamedRoutingRule {
                providers: rule
                    .parts()
                    .providers
                    .iter()
                    .map(|id| aliases.get(id).cloned().unwrap_or_else(|| id.to_string()))
                    .collect(),
                rule,
            })
            .collect())
    }

    async fn named_one(
        &self,
        uow: &mut dyn UnitOfWork,
        rule: RoutingRule,
    ) -> Result<NamedRoutingRule, DomainError> {
        self.named(uow, vec![rule])
            .await?
            .pop()
            .ok_or_else(routing_rule_not_found)
    }

    /// Adds a rule to `tenant`, as `caller`.
    ///
    /// # Errors
    ///
    /// `Invalid` with `federation.routing_rule_invalid`, naming the part or
    /// the alias; `Conflict` with `federation.too_many_routing_rules`.
    pub async fn create(
        &self,
        tenant: &TenantContext,
        input: &RoutingRuleInput,
        caller: Caller,
    ) -> Result<NamedRoutingRule, DomainError> {
        input.check()?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        if self.ports.rules.list(uow.as_mut()).await?.len() >= MOST_ROUTING_RULES {
            return Err(too_many_routing_rules());
        }
        let parts = self.parts_of(uow.as_mut(), input).await?;
        let (rule, event) = RoutingRule::create(parts, self.ports.clock.now());
        self.ports.rules.insert(uow.as_mut(), &rule).await?;
        self.record(uow.as_mut(), caller, &event)?;
        let named = self.named_one(uow.as_mut(), rule).await?;
        uow.commit().await?;
        Ok(named)
    }

    /// Replaces every part of the rule `id` but its identifier, as
    /// `caller`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `federation.routing_rule_not_found`; `Invalid` with
    /// `federation.routing_rule_invalid`; `Conflict` with
    /// `federation.routing_rule_modified_concurrently`.
    pub async fn replace(
        &self,
        tenant: &TenantContext,
        id: RoutingRuleId,
        input: &RoutingRuleInput,
        caller: Caller,
    ) -> Result<NamedRoutingRule, DomainError> {
        input.check()?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut rule = self
            .ports
            .rules
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(routing_rule_not_found)?;
        let parts = self.parts_of(uow.as_mut(), input).await?;
        let event = rule.replace(parts, self.ports.clock.now());
        self.ports.rules.update(uow.as_mut(), &rule).await?;
        self.record(uow.as_mut(), caller, &event)?;
        let mut stored = rule.snapshot().clone();
        stored.version += 1;
        let named = self
            .named_one(uow.as_mut(), RoutingRule::from_snapshot(stored))
            .await?;
        uow.commit().await?;
        Ok(named)
    }

    /// Removes the rule `id`, as `caller`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `federation.routing_rule_not_found`.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        id: RoutingRuleId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let rule = self
            .ports
            .rules
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(routing_rule_not_found)?;
        if !self.ports.rules.remove(uow.as_mut(), id).await? {
            return Err(routing_rule_not_found());
        }
        self.record(uow.as_mut(), caller, &rule.removed())?;
        uow.commit().await
    }

    /// One rule of `tenant`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `federation.routing_rule_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        id: RoutingRuleId,
    ) -> Result<NamedRoutingRule, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let rule = self
            .ports
            .rules
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(routing_rule_not_found)?;
        self.named_one(uow.as_mut(), rule).await
    }

    /// Every rule of `tenant`, by priority, lowest first, then oldest
    /// first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(&self, tenant: &TenantContext) -> Result<Vec<NamedRoutingRule>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let mut rules = self.ports.rules.list(uow.as_mut()).await?;
        rules.sort_by(RoutingRule::listing_order);
        self.named(uow.as_mut(), rules).await
    }

    /// Which rule decides a sign-in of the tenant of `uow`, if any. The
    /// tenant's own verified domains are read only when a rule tried names
    /// the domain given.
    async fn decide(
        &self,
        uow: &mut dyn UnitOfWork,
        question: &RouteQuestion<'_>,
    ) -> Result<Decision, DomainError> {
        let rules = self.ports.rules.list(uow).await?;
        if rules.is_empty() {
            return Ok(Decision {
                rule: None,
                by_address: false,
            });
        }
        let domain = match question.given {
            Given::Nothing => None,
            Given::Address(typed) => domain_of_address(typed),
            Given::Domain(given) => domain_given(given),
        };
        let held = match &domain {
            Some(domain) if domain_is_named(&rules, question.application, domain) => {
                self.ports.verified.holds(uow, domain).await?
            }
            _ => false,
        };
        let facts = SignInFacts {
            application: question.application,
            domain: domain.as_deref(),
            client: question.client_address,
        };
        Ok(Decision {
            rule: deciding_rule(&rules, &facts, held).cloned(),
            by_address: routes_by_address(&rules, question.application),
        })
    }

    /// The route of one sign-in of `tenant`: the providers the page offers
    /// and whether Hodor's own ways are allowed. Asking changes nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn route(
        &self,
        tenant: &TenantContext,
        question: RouteQuestion<'_>,
    ) -> Result<Route, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let decision = self.decide(uow.as_mut(), &question).await?;
        let enabled: Vec<IdentityProvider> = self
            .ports
            .providers
            .list(uow.as_mut())
            .await?
            .into_iter()
            .filter(IdentityProvider::is_enabled)
            .collect();
        Ok(match decision.rule {
            None => Route {
                routed: false,
                providers: enabled.iter().map(offered).collect(),
                own_ways: true,
                by_address: decision.by_address,
            },
            Some(rule) => Route {
                routed: true,
                providers: rule
                    .parts()
                    .providers
                    .iter()
                    .filter_map(|id| enabled.iter().find(|provider| provider.id() == *id))
                    .map(offered)
                    .collect(),
                own_ways: rule.parts().own_ways,
                by_address: decision.by_address,
            },
        })
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &FederationEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}

/// Every way in of the authentication context asks the route here.
#[async_trait::async_trait]
impl SignInRouting for RoutingService {
    async fn own_ways_allowed(
        &self,
        tenant: &TenantContext,
        question: RoutingQuestion<'_>,
    ) -> Result<bool, DomainError> {
        let question = RouteQuestion {
            application: question.application,
            client_address: question
                .client_address
                .and_then(|address| address.trim().parse().ok()),
            given: question.address.map_or(Given::Nothing, Given::Address),
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let decision = self.decide(uow.as_mut(), &question).await?;
        Ok(decision.rule.is_none_or(|rule| rule.parts().own_ways))
    }
}
