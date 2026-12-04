//! Routing rules: which providers the sign-in page offers, and whether
//! Hodor's own ways are allowed, for the sign-ins a rule matches.
//!
//! See `docs/architecture/contexts/federation.md`, "Routing and home realm
//! discovery", and Decision 0125. Everything here is computation: which
//! rule decides is worked out from the rules, the facts of a sign-in and
//! whether the tenant holds the domain of its address verified, which the
//! application layer reads.

use crate::domain::event::FederationEvent;
use crate::domain::provider::{Alias, ProviderId};
use hodor_kernel::{DomainError, Timestamp, to_the_microsecond};
use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

hodor_kernel::define_id!(
    /// Identifies a routing rule of a tenant.
    RoutingRuleId
);

/// Most routing rules a tenant has.
pub const MOST_ROUTING_RULES: usize = 50;
/// Most domains one rule names.
pub const MOST_RULE_DOMAINS: usize = 20;
/// Most ranges of addresses one rule names.
pub const MOST_RULE_NETWORKS: usize = 20;
/// Most providers one rule offers.
pub const MOST_RULE_PROVIDERS: usize = 10;
/// Longest name of a rule, in characters.
pub const LONGEST_RULE_NAME: usize = 64;
/// The priority of a rule that is given none.
pub const DEFAULT_PRIORITY: u16 = 100;
/// The lowest and the highest priority.
pub const PRIORITIES: std::ops::RangeInclusive<i64> = 1..=1000;

/// Longest name of a domain, in characters.
const LONGEST_DOMAIN_NAME: usize = 253;
/// Longest label of a domain name, in characters.
const LONGEST_LABEL: usize = 63;
/// Top-level names under which no domain is a tenant's.
const REFUSED_SUFFIXES: [&str; 4] = ["localhost", "local", "invalid", "arpa"];

/// A rule breaks a rule of its parts; `detail` names the part or the
/// alias, and is what the caller reads.
#[must_use]
pub fn routing_rule_invalid(detail: impl Into<String>) -> DomainError {
    DomainError::invalid("federation.routing_rule_invalid", detail.into())
}

/// No routing rule has this identifier in this tenant.
#[must_use]
pub fn routing_rule_not_found() -> DomainError {
    DomainError::not_found(
        "federation.routing_rule_not_found",
        "there is no such routing rule",
    )
}

/// The tenant already has as many rules as it may.
#[must_use]
pub fn too_many_routing_rules() -> DomainError {
    DomainError::conflict(
        "federation.too_many_routing_rules",
        "this tenant already has 50 routing rules",
    )
}

/// Someone else changed the rule first.
#[must_use]
pub fn routing_rule_modified_concurrently() -> DomainError {
    DomainError::conflict(
        "federation.routing_rule_modified_concurrently",
        "the routing rule was changed by someone else; read it again",
    )
}

fn stored_invalid(detail: String) -> DomainError {
    DomainError::internal(
        "federation.stored_data_invalid",
        "a stored routing rule could not be read",
    )
    .with_detail(detail)
}

/// A domain a rule routes, written as the names of verified domains are:
/// lowercased, without a final dot, in ASCII, an internationalized name
/// in its `xn--` form. It is the rule of "Names of domains" of the tenant
/// context, kept here as well because this context does not depend on
/// that one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutedDomain(String);

impl RoutedDomain {
    /// Reads a name given by a person or a program, or `None` when it
    /// breaks a rule of "Names of domains".
    #[must_use]
    pub fn parse(given: &str) -> Option<Self> {
        let trimmed = given.trim();
        let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if name.is_empty() || name.len() > LONGEST_DOMAIN_NAME || !name.is_ascii() {
            return None;
        }
        let name = name.to_ascii_lowercase();
        let labels: Vec<&str> = name.split('.').collect();
        if labels.len() < 2 {
            return None;
        }
        let well_formed = labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= LONGEST_LABEL
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
        let last = labels.last().copied().unwrap_or_default();
        if !well_formed
            || last.bytes().all(|byte| byte.is_ascii_digit())
            || REFUSED_SUFFIXES.contains(&last)
        {
            return None;
        }
        Some(Self(name))
    }

    /// Reads a name from storage, where it was kept once read.
    ///
    /// # Errors
    ///
    /// `Internal` with `federation.stored_data_invalid` for a name that
    /// does not read back as it was kept.
    pub fn from_stored(stored: &str) -> Result<Self, DomainError> {
        Self::parse(stored)
            .filter(|name| name.0 == stored)
            .ok_or_else(|| stored_invalid(format!("unreadable domain `{stored}`")))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RoutedDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The domain of what a person typed as their address: what follows its
/// last `@`, trimmed, lowercased and without a final dot. `None` for
/// something that is not an address, which has no domain.
#[must_use]
pub fn domain_of_address(typed: &str) -> Option<String> {
    let (_, domain) = typed.trim().rsplit_once('@')?;
    domain_given(domain)
}

/// The domain of the addresses Apple's private relay gives (Decision
/// 0124): Apple's, never an organization's.
const APPLE_RELAY_DOMAIN: &str = "privaterelay.appleid.com";

/// A domain given alone, as `domain_hint` gives it: trimmed, lowercased
/// and without a final dot. `None` when nothing is left, and for Apple's
/// private relay and the names under it, which no rule matches: a relay
/// address is never matched against a domain the tenant verified.
#[must_use]
pub fn domain_given(given: &str) -> Option<String> {
    let trimmed = given.trim();
    let name = trimmed.strip_suffix('.').unwrap_or(trimmed).to_lowercase();
    let relay = name == APPLE_RELAY_DOMAIN
        || name
            .strip_suffix(APPLE_RELAY_DOMAIN)
            .is_some_and(|rest| rest.ends_with('.'));
    (!name.is_empty() && !relay).then_some(name)
}

/// A range of IP addresses, IPv4 or IPv6: an address and how many of its
/// leading bits every address of the range shares. Written as CIDR, such
/// as `203.0.113.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetworkRange {
    network: IpAddr,
    prefix: u8,
}

impl NetworkRange {
    /// Reads a range written as CIDR, or an address alone, which is a
    /// range of one. The bits after the prefix must be zero. `None` when
    /// it is not such a range.
    #[must_use]
    pub fn parse(given: &str) -> Option<Self> {
        let given = given.trim();
        let (address, prefix) = match given.split_once('/') {
            Some((address, prefix)) => {
                if prefix.is_empty()
                    || prefix.len() > 3
                    || !prefix.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return None;
                }
                (address, Some(prefix.parse::<u8>().ok()?))
            }
            None => (given, None),
        };
        let network: IpAddr = address.parse().ok()?;
        let longest = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(longest);
        if prefix > longest {
            return None;
        }
        let range = Self { network, prefix };
        (range.masked(network) == network).then_some(range)
    }

    /// Reads a range from storage, where it was kept as Hodor writes it.
    ///
    /// # Errors
    ///
    /// `Internal` with `federation.stored_data_invalid` for a range that
    /// does not read back as it was kept.
    pub fn from_stored(stored: &str) -> Result<Self, DomainError> {
        Self::parse(stored)
            .filter(|range| range.to_string() == stored)
            .ok_or_else(|| stored_invalid(format!("unreadable network `{stored}`")))
    }

    /// `address` with every bit after this range's prefix cleared.
    fn masked(self, address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V4(address) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        }
    }

    /// Whether `address` is in this range. An IPv4 address written as
    /// IPv6, as a listener of both families may see it, is read as the
    /// IPv4 address it is.
    #[must_use]
    pub fn contains(self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
            IpAddr::V4(_) => address,
        };
        address.is_ipv4() == self.network.is_ipv4() && self.masked(address) == self.network
    }
}

impl std::fmt::Display for NetworkRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// What a person or a program gives for a rule, before it is checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingRuleInput {
    /// What administrators read.
    pub name: String,
    /// 1 to 1000; 100 when not given.
    pub priority: Option<i64>,
    /// The application whose sign-ins it applies to; none for the tenant.
    pub application_id: Option<Uuid>,
    /// The domains of the addresses it routes.
    pub domains: Vec<String>,
    /// The ranges of addresses the sign-ins come from.
    pub networks: Vec<String>,
    /// The aliases of the providers it offers, in order.
    pub providers: Vec<String>,
    /// Whether Hodor's own ways are allowed.
    pub own_ways: bool,
}

/// A rule's input once every part keeps its rule; its providers are still
/// aliases, which the tenant's providers turn into identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRuleInput {
    /// What administrators read.
    pub name: String,
    /// 1 to 1000.
    pub priority: u16,
    /// The application whose sign-ins it applies to.
    pub application_id: Option<Uuid>,
    /// The domains, each once.
    pub domains: Vec<RoutedDomain>,
    /// The ranges, each once.
    pub networks: Vec<NetworkRange>,
    /// The providers' aliases, each once, in order.
    pub providers: Vec<Alias>,
    /// Whether Hodor's own ways are allowed.
    pub own_ways: bool,
}

/// No provider of the tenant has this alias.
#[must_use]
pub fn unknown_provider(alias: &str) -> DomainError {
    routing_rule_invalid(format!(
        "providers: the tenant has no identity provider `{alias}`"
    ))
}

impl RoutingRuleInput {
    /// Checks every part against its rule, in the order of the table "A
    /// routing rule".
    ///
    /// # Errors
    ///
    /// `Invalid` with `federation.routing_rule_invalid`, the message naming
    /// the part, or the alias that cannot be one.
    pub fn check(&self) -> Result<CheckedRuleInput, DomainError> {
        let name = self.name.trim();
        let length = name.chars().count();
        if !(1..=LONGEST_RULE_NAME).contains(&length) || name.chars().any(char::is_control) {
            return Err(routing_rule_invalid(
                "name: a name is 1 to 64 characters, none of them a control character",
            ));
        }
        let priority = match self.priority {
            None => DEFAULT_PRIORITY,
            Some(priority) if PRIORITIES.contains(&priority) => {
                u16::try_from(priority).unwrap_or(DEFAULT_PRIORITY)
            }
            Some(_) => return Err(routing_rule_invalid("priority: a priority is 1 to 1000")),
        };
        if self.domains.len() > MOST_RULE_DOMAINS {
            return Err(routing_rule_invalid("domains: a rule names at most 20"));
        }
        let mut domains: Vec<RoutedDomain> = Vec::with_capacity(self.domains.len());
        for given in &self.domains {
            let domain = RoutedDomain::parse(given).ok_or_else(|| {
                routing_rule_invalid(format!(
                    "domains: `{given}` is not a domain name as DNS writes it"
                ))
            })?;
            if domains.contains(&domain) {
                return Err(routing_rule_invalid(format!(
                    "domains: `{domain}` is named twice"
                )));
            }
            domains.push(domain);
        }
        if self.networks.len() > MOST_RULE_NETWORKS {
            return Err(routing_rule_invalid("networks: a rule names at most 20"));
        }
        let mut networks: Vec<NetworkRange> = Vec::with_capacity(self.networks.len());
        for given in &self.networks {
            let network = NetworkRange::parse(given).ok_or_else(|| {
                routing_rule_invalid(format!(
                    "networks: `{given}` is not a range of addresses written as CIDR, with \
                     every bit after the prefix zero"
                ))
            })?;
            if networks.contains(&network) {
                return Err(routing_rule_invalid(format!(
                    "networks: `{network}` is named twice"
                )));
            }
            networks.push(network);
        }
        if self.providers.len() > MOST_RULE_PROVIDERS {
            return Err(routing_rule_invalid("providers: a rule offers at most 10"));
        }
        let mut providers: Vec<Alias> = Vec::with_capacity(self.providers.len());
        for given in &self.providers {
            let alias = Alias::parse(given).map_err(|_| unknown_provider(given))?;
            if providers.contains(&alias) {
                return Err(routing_rule_invalid(format!(
                    "providers: `{}` is named twice",
                    alias.as_str()
                )));
            }
            providers.push(alias);
        }
        if providers.is_empty() && !self.own_ways {
            return Err(routing_rule_invalid(
                "providers: a rule offers at least one provider, or allows Hodor's own ways",
            ));
        }
        Ok(CheckedRuleInput {
            name: name.to_owned(),
            priority,
            application_id: self.application_id,
            domains,
            networks,
            providers,
            own_ways: self.own_ways,
        })
    }
}

/// A rule's parts, its providers by identifier: what is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRuleParts {
    /// What administrators read.
    pub name: String,
    /// 1 to 1000. Lower is tried first.
    pub priority: u16,
    /// The application whose sign-ins it applies to; none for the tenant.
    pub application_id: Option<Uuid>,
    /// The domains of the addresses it routes.
    pub domains: Vec<RoutedDomain>,
    /// The ranges the sign-ins come from.
    pub networks: Vec<NetworkRange>,
    /// The providers it offers, in order.
    pub providers: Vec<ProviderId>,
    /// Whether Hodor's own ways are allowed.
    pub own_ways: bool,
}

impl RoutingRuleParts {
    /// The parts of checked input whose aliases are `providers`, in their
    /// order.
    #[must_use]
    pub fn of(checked: CheckedRuleInput, providers: Vec<ProviderId>) -> Self {
        Self {
            name: checked.name,
            priority: checked.priority,
            application_id: checked.application_id,
            domains: checked.domains,
            networks: checked.networks,
            providers,
            own_ways: checked.own_ways,
        }
    }
}

/// The state of a routing rule as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRuleSnapshot {
    /// Never changes.
    pub id: RoutingRuleId,
    /// Everything but the identifier and the times.
    pub parts: RoutingRuleParts,
    /// When it was added.
    pub created_at: Timestamp,
    /// When it was last replaced.
    pub updated_at: Timestamp,
    /// For optimistic locking: one more on every stored change.
    pub version: u32,
}

/// A tenant's routing rule: for the sign-ins it matches, which providers
/// the page offers and whether Hodor's own ways are allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRule {
    state: RoutingRuleSnapshot,
}

impl RoutingRule {
    /// A new rule, added at `now`, and the event that says so.
    #[must_use]
    pub fn create(parts: RoutingRuleParts, now: Timestamp) -> (Self, FederationEvent) {
        let now = to_the_microsecond(now);
        let rule = Self {
            state: RoutingRuleSnapshot {
                id: RoutingRuleId::generate(),
                parts,
                created_at: now,
                updated_at: now,
                version: 0,
            },
        };
        let event = FederationEvent::RoutingRuleCreated {
            rule_id: rule.id(),
            name: rule.state.parts.name.clone(),
        };
        (rule, event)
    }

    /// A rule as it was stored.
    #[must_use]
    pub const fn from_snapshot(state: RoutingRuleSnapshot) -> Self {
        Self { state }
    }

    /// Its stored state.
    #[must_use]
    pub const fn snapshot(&self) -> &RoutingRuleSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> RoutingRuleId {
        self.state.id
    }

    /// Its parts.
    #[must_use]
    pub const fn parts(&self) -> &RoutingRuleParts {
        &self.state.parts
    }

    /// Replaces every part but the identifier, at `now`, and says so.
    pub fn replace(&mut self, parts: RoutingRuleParts, now: Timestamp) -> FederationEvent {
        self.state.parts = parts;
        self.state.updated_at = to_the_microsecond(now);
        FederationEvent::RoutingRuleChanged {
            rule_id: self.id(),
            name: self.state.parts.name.clone(),
        }
    }

    /// The event that says it was removed.
    #[must_use]
    pub fn removed(&self) -> FederationEvent {
        FederationEvent::RoutingRuleRemoved {
            rule_id: self.id(),
            name: self.state.parts.name.clone(),
        }
    }

    /// Whether the rule names `domain` among its domains.
    #[must_use]
    pub fn names_domain(&self, domain: &str) -> bool {
        self.state
            .parts
            .domains
            .iter()
            .any(|named| named.as_str() == domain)
    }

    /// Whether the rule matches a sign-in: each of its criteria holds,
    /// one it leaves empty holding for every sign-in. `domain_held` says
    /// whether the tenant holds the domain of the sign-in's address
    /// verified.
    #[must_use]
    pub fn matches(&self, sign_in: &SignInFacts<'_>, domain_held: bool) -> bool {
        let parts = &self.state.parts;
        let application = parts
            .application_id
            .is_none_or(|application| sign_in.application == Some(application));
        let domains = parts.domains.is_empty()
            || sign_in
                .domain
                .is_some_and(|domain| domain_held && self.names_domain(domain));
        let networks = parts.networks.is_empty()
            || sign_in.client.is_some_and(|client| {
                parts
                    .networks
                    .iter()
                    .any(|network| network.contains(client))
            });
        application && domains && networks
    }

    /// The order rules are listed and tried in among their kind: by
    /// priority, lowest first, then oldest first.
    #[must_use]
    pub fn listing_order(&self, other: &Self) -> Ordering {
        (self.state.parts.priority, self.state.created_at, self.id()).cmp(&(
            other.state.parts.priority,
            other.state.created_at,
            other.id(),
        ))
    }
}

/// What a sign-in tells about itself, for the rules to match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignInFacts<'a> {
    /// The application it is made for, if any.
    pub application: Option<Uuid>,
    /// The domain of the address given, if one was, as
    /// [`domain_of_address`] reads it.
    pub domain: Option<&'a str>,
    /// The address it comes from, if known.
    pub client: Option<IpAddr>,
}

/// The rules tried for a sign-in, in the order they are tried: those of
/// its application, then the tenant's, each by priority, then oldest
/// first. A rule of another application is not among them.
#[must_use]
pub fn tried_for(rules: &[RoutingRule], application: Option<Uuid>) -> Vec<&RoutingRule> {
    let mut of_application: Vec<&RoutingRule> = rules
        .iter()
        .filter(|rule| {
            rule.parts().application_id.is_some() && rule.parts().application_id == application
        })
        .collect();
    let mut of_tenant: Vec<&RoutingRule> = rules
        .iter()
        .filter(|rule| rule.parts().application_id.is_none())
        .collect();
    of_application.sort_by(|a, b| a.listing_order(b));
    of_tenant.sort_by(|a, b| a.listing_order(b));
    of_application.extend(of_tenant);
    of_application
}

/// Whether any rule tried for a sign-in of `application` names `domain`:
/// only then is it worth asking whether the tenant holds it.
#[must_use]
pub fn domain_is_named(rules: &[RoutingRule], application: Option<Uuid>, domain: &str) -> bool {
    tried_for(rules, application)
        .iter()
        .any(|rule| rule.names_domain(domain))
}

/// The rule that decides a sign-in: the first, in the order of
/// [`tried_for`], that matches it. `None` when none does, and the tenant's
/// default holds.
#[must_use]
pub fn deciding_rule<'r>(
    rules: &'r [RoutingRule],
    sign_in: &SignInFacts<'_>,
    domain_held: bool,
) -> Option<&'r RoutingRule> {
    tried_for(rules, sign_in.application)
        .into_iter()
        .find(|rule| rule.matches(sign_in, domain_held))
}

/// Whether the page asks for the route of an address before it submits
/// the identifier: some rule of the tenant, or of the sign-in's
/// application, names a domain.
#[must_use]
pub fn routes_by_address(rules: &[RoutingRule], application: Option<Uuid>) -> bool {
    tried_for(rules, application)
        .iter()
        .any(|rule| !rule.parts().domains.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: Timestamp = Timestamp::UNIX_EPOCH;

    fn input(name: &str) -> RoutingRuleInput {
        RoutingRuleInput {
            name: name.to_owned(),
            own_ways: true,
            ..RoutingRuleInput::default()
        }
    }

    fn rule_at(parts: RoutingRuleParts, at: Timestamp) -> RoutingRule {
        RoutingRule::create(parts, at).0
    }

    fn parts(name: &str) -> RoutingRuleParts {
        RoutingRuleParts {
            name: name.to_owned(),
            priority: DEFAULT_PRIORITY,
            application_id: None,
            domains: Vec::new(),
            networks: Vec::new(),
            providers: vec![ProviderId::generate()],
            own_ways: false,
        }
    }

    fn domain(name: &str) -> RoutedDomain {
        RoutedDomain::parse(name).expect("a domain")
    }

    fn network(given: &str) -> NetworkRange {
        NetworkRange::parse(given).expect("a range")
    }

    fn address(given: &str) -> IpAddr {
        given.parse().expect("an address")
    }

    fn later(seconds: u64) -> Timestamp {
        START + std::time::Duration::from_secs(seconds)
    }

    fn names(rules: &[&RoutingRule]) -> Vec<String> {
        rules.iter().map(|rule| rule.parts().name.clone()).collect()
    }

    #[test]
    fn a_domain_is_written_as_a_verified_domain_is() {
        assert_eq!(domain(" Example.COM. ").as_str(), "example.com");
        assert_eq!(
            domain("xn--bcher-kva.example").as_str(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            domain("eu.login.example.co.uk").as_str(),
            "eu.login.example.co.uk"
        );
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(domain(&longest).as_str(), longest);
    }

    #[test]
    fn a_domain_that_breaks_a_rule_of_names_is_refused() {
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        let long_label = format!("{}.com", "a".repeat(64));
        for given in [
            "",
            ".",
            "com",
            "ana@example.com",
            "example..com",
            ".example.com",
            "-example.com",
            "example-.com",
            "exa_mple.com",
            "exa mple.com",
            "bücher.example",
            "192.168.0.1",
            "example.123",
            "localhost",
            "printer.localhost",
            "nas.local",
            "x.invalid",
            "1.0.168.192.in-addr.arpa",
            "*.example.com",
            "https://example.com",
            too_long.as_str(),
            long_label.as_str(),
        ] {
            assert!(RoutedDomain::parse(given).is_none(), "{given}");
        }
    }

    #[test]
    fn a_stored_domain_reads_only_as_it_was_kept() {
        assert_eq!(
            RoutedDomain::from_stored("example.com").expect("read"),
            domain("example.com")
        );
        for stored in ["Example.com", "example.com.", "com"] {
            assert_eq!(
                RoutedDomain::from_stored(stored).expect_err(stored).code(),
                "federation.stored_data_invalid"
            );
        }
    }

    #[test]
    fn the_domain_of_an_address_follows_its_last_at_sign() {
        assert_eq!(
            domain_of_address(" Ana@Example.COM. ").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            domain_of_address("\"a@b\"@example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(domain_of_address("ana"), None);
        assert_eq!(domain_of_address("ana@"), None);
        assert_eq!(
            domain_given(" Example.COM. ").as_deref(),
            Some("example.com")
        );
        assert_eq!(domain_given("  "), None);
    }

    #[test]
    fn an_address_of_apples_private_relay_has_no_domain_a_rule_can_match() {
        assert_eq!(domain_of_address("abc123@privaterelay.appleid.com"), None);
        assert_eq!(domain_of_address("abc123@PrivateRelay.AppleID.com."), None);
        assert_eq!(domain_given("privaterelay.appleid.com"), None);
        assert_eq!(domain_given("mail.privaterelay.appleid.com"), None);
        assert_eq!(
            domain_given("notprivaterelay.appleid.com").as_deref(),
            Some("notprivaterelay.appleid.com")
        );
    }

    #[test]
    fn a_range_is_written_as_cidr_and_an_address_alone_is_a_range_of_one() {
        assert_eq!(network("203.0.113.0/24").to_string(), "203.0.113.0/24");
        assert_eq!(network(" 203.0.113.7 ").to_string(), "203.0.113.7/32");
        assert_eq!(network("2001:db8::/32").to_string(), "2001:db8::/32");
        assert_eq!(network("2001:DB8::1").to_string(), "2001:db8::1/128");
        assert_eq!(network("0.0.0.0/0").to_string(), "0.0.0.0/0");
        assert_eq!(network("::/0").to_string(), "::/0");
        for refused in [
            "",
            "example.com",
            "203.0.113.1/24",
            "203.0.113.0/33",
            "2001:db8::1/32",
            "2001:db8::/129",
            "203.0.113.0/",
            "203.0.113.0/+8",
            "203.0.113.0/-8",
            "203.0.113.0/0024",
            "203.0.113/24",
        ] {
            assert!(NetworkRange::parse(refused).is_none(), "{refused}");
        }
        assert_eq!(
            NetworkRange::from_stored("203.0.113.0/24").expect("read"),
            network("203.0.113.0/24")
        );
        assert_eq!(
            NetworkRange::from_stored("203.0.113.7")
                .expect_err("as Hodor writes it")
                .code(),
            "federation.stored_data_invalid"
        );
    }

    #[test]
    fn a_range_holds_its_addresses_and_no_other() {
        let office = network("203.0.113.0/24");
        assert!(office.contains(address("203.0.113.0")));
        assert!(office.contains(address("203.0.113.255")));
        assert!(!office.contains(address("203.0.114.1")));
        assert!(!office.contains(address("2001:db8::1")));
        assert!(
            office.contains(address("::ffff:203.0.113.9")),
            "an IPv4 address written as IPv6 is that IPv4 address"
        );
        let one = network("198.51.100.7");
        assert!(one.contains(address("198.51.100.7")));
        assert!(!one.contains(address("198.51.100.8")));
        let everything = network("0.0.0.0/0");
        assert!(everything.contains(address("192.0.2.1")));
        assert!(!everything.contains(address("2001:db8::1")));
        let six = network("2001:db8::/32");
        assert!(six.contains(address("2001:db8:ffff::1")));
        assert!(!six.contains(address("2001:db9::1")));
        assert!(network("::/0").contains(address("2001:db8::1")));
    }

    #[test]
    fn input_left_out_takes_its_default() {
        let checked = RoutingRuleInput {
            name: "  Example's people  ".to_owned(),
            providers: vec!["corporate".to_owned()],
            ..RoutingRuleInput::default()
        }
        .check()
        .expect("valid");
        assert_eq!(checked.name, "Example's people");
        assert_eq!(checked.priority, 100);
        assert_eq!(checked.application_id, None);
        assert!(checked.domains.is_empty() && checked.networks.is_empty());
        assert!(!checked.own_ways);
        assert_eq!(checked.providers[0].as_str(), "corporate");
    }

    #[test]
    fn every_part_keeps_its_rule_and_the_refusal_names_it() {
        let refused = |change: &dyn Fn(&mut RoutingRuleInput)| {
            let mut given = input("A rule");
            change(&mut given);
            let error = given.check().expect_err("refused");
            assert_eq!(error.code(), "federation.routing_rule_invalid");
            error.message().to_owned()
        };
        assert!(refused(&|i| i.name = "   ".to_owned()).starts_with("name:"));
        assert!(refused(&|i| i.name = "a".repeat(65)).starts_with("name:"));
        assert!(refused(&|i| i.name = "line\nbreak".to_owned()).starts_with("name:"));
        assert!(refused(&|i| i.priority = Some(0)).starts_with("priority:"));
        assert!(refused(&|i| i.priority = Some(1001)).starts_with("priority:"));
        assert!(refused(&|i| i.priority = Some(-5)).starts_with("priority:"));
        assert!(
            refused(&|i| i.domains = vec!["not a domain".to_owned()]).contains("`not a domain`")
        );
        assert!(
            refused(&|i| i.domains = vec!["example.com".to_owned(), "EXAMPLE.com.".to_owned()])
                .starts_with("domains:")
        );
        assert!(
            refused(&|i| {
                i.domains = (0..21).map(|n| format!("d{n}.example.com")).collect();
            })
            .starts_with("domains:")
        );
        assert!(refused(&|i| i.networks = vec!["10.0.0.1/8".to_owned()]).starts_with("networks:"));
        assert!(
            refused(&|i| i.networks = vec!["10.0.0.0/8".to_owned(), "10.0.0.0/8".to_owned()])
                .starts_with("networks:")
        );
        assert!(
            refused(&|i| i.networks = (0..21).map(|n| format!("10.0.0.{n}")).collect())
                .starts_with("networks:")
        );
        assert!(
            refused(&|i| i.providers = vec!["Not An Alias".to_owned()]).contains("`Not An Alias`")
        );
        assert!(
            refused(&|i| i.providers = vec!["corporate".to_owned(), "corporate".to_owned()])
                .starts_with("providers:")
        );
        assert!(
            refused(&|i| i.providers = (0..11).map(|n| format!("p{n}")).collect())
                .starts_with("providers:")
        );
        assert!(refused(&|i| i.own_ways = false).starts_with("providers:"));

        let most = RoutingRuleInput {
            name: "a".repeat(64),
            priority: Some(1000),
            domains: (0..20).map(|n| format!("d{n}.example.com")).collect(),
            networks: (0..20).map(|n| format!("10.0.0.{n}")).collect(),
            providers: (0..10).map(|n| format!("p{n}")).collect(),
            ..RoutingRuleInput::default()
        };
        assert!(most.check().is_ok(), "the most of each part is accepted");
        assert!(
            RoutingRuleInput {
                priority: Some(1),
                ..input("first")
            }
            .check()
            .is_ok()
        );
    }

    #[test]
    fn creating_replacing_and_removing_say_so_with_the_name_alone() {
        let (mut rule, created) = RoutingRule::create(parts("Example's people"), START);
        assert_eq!(
            created,
            FederationEvent::RoutingRuleCreated {
                rule_id: rule.id(),
                name: "Example's people".to_owned()
            }
        );
        assert_eq!(rule.snapshot().created_at, START);
        let changed = rule.replace(parts("Renamed"), later(5));
        assert_eq!(
            changed,
            FederationEvent::RoutingRuleChanged {
                rule_id: rule.id(),
                name: "Renamed".to_owned()
            }
        );
        assert_eq!(rule.snapshot().updated_at, later(5));
        assert_eq!(rule.snapshot().created_at, START);
        assert_eq!(
            rule.removed(),
            FederationEvent::RoutingRuleRemoved {
                rule_id: rule.id(),
                name: "Renamed".to_owned()
            }
        );
    }

    #[test]
    fn times_are_kept_to_the_microsecond() {
        let moment = START + time::Duration::nanoseconds(1_234_567);
        let (mut rule, _) = RoutingRule::create(parts("A rule"), moment);
        assert_eq!(rule.snapshot().created_at.nanosecond(), 1_234_000);
        rule.replace(parts("A rule"), moment);
        assert_eq!(rule.snapshot().updated_at.nanosecond(), 1_234_000);
    }

    #[test]
    fn the_rules_of_the_application_are_tried_before_the_tenants_each_by_priority_then_age() {
        let application = Uuid::now_v7();
        let other = Uuid::now_v7();
        let of = |name: &str, priority: u16, application_id: Option<Uuid>, at: u64| {
            rule_at(
                RoutingRuleParts {
                    priority,
                    application_id,
                    ..parts(name)
                },
                later(at),
            )
        };
        let rules = vec![
            of("tenant, first", 1, None, 9),
            of("application, older", 500, Some(application), 1),
            of("application, newer", 500, Some(application), 2),
            of("application, low", 900, Some(application), 0),
            of("another application", 1, Some(other), 0),
            of("tenant, second", 2, None, 0),
        ];
        assert_eq!(
            names(&tried_for(&rules, Some(application))),
            [
                "application, older",
                "application, newer",
                "application, low",
                "tenant, first",
                "tenant, second"
            ]
        );
        assert_eq!(
            names(&tried_for(&rules, None)),
            ["tenant, first", "tenant, second"],
            "a sign-in without an application tries the tenant's alone"
        );
    }

    #[test]
    fn a_rule_matches_when_each_of_its_criteria_holds() {
        let application = Uuid::now_v7();
        let rule = rule_at(
            RoutingRuleParts {
                application_id: Some(application),
                domains: vec![domain("example.com")],
                networks: vec![network("203.0.113.0/24")],
                ..parts("all three")
            },
            START,
        );
        let inside = SignInFacts {
            application: Some(application),
            domain: Some("example.com"),
            client: Some(address("203.0.113.5")),
        };
        assert!(rule.matches(&inside, true));
        assert!(
            !rule.matches(&inside, false),
            "a domain the tenant does not hold verified matches nothing"
        );
        assert!(!rule.matches(
            &SignInFacts {
                application: Some(Uuid::now_v7()),
                ..inside
            },
            true
        ));
        assert!(!rule.matches(
            &SignInFacts {
                application: None,
                ..inside
            },
            true
        ));
        assert!(!rule.matches(
            &SignInFacts {
                domain: Some("other.example"),
                ..inside
            },
            true
        ));
        assert!(
            !rule.matches(
                &SignInFacts {
                    domain: None,
                    ..inside
                },
                true
            ),
            "a rule with domains matches no sign-in before an address"
        );
        assert!(!rule.matches(
            &SignInFacts {
                client: Some(address("198.51.100.1")),
                ..inside
            },
            true
        ));
        assert!(!rule.matches(
            &SignInFacts {
                client: None,
                ..inside
            },
            true
        ));

        let everyone = rule_at(parts("everyone"), START);
        assert!(everyone.matches(&SignInFacts::default(), false));
        assert!(everyone.matches(&inside, false));
    }

    #[test]
    fn the_first_rule_that_matches_decides() {
        let application = Uuid::now_v7();
        let rules = vec![
            rule_at(
                RoutingRuleParts {
                    priority: 1,
                    domains: vec![domain("example.com")],
                    ..parts("example by domain")
                },
                START,
            ),
            rule_at(
                RoutingRuleParts {
                    priority: 5,
                    networks: vec![network("10.0.0.0/8")],
                    ..parts("the office")
                },
                START,
            ),
            rule_at(
                RoutingRuleParts {
                    priority: 900,
                    application_id: Some(application),
                    ..parts("the application")
                },
                START,
            ),
        ];
        let decided = |facts: SignInFacts<'_>, held: bool| {
            deciding_rule(&rules, &facts, held).map(|rule| rule.parts().name.clone())
        };
        assert_eq!(
            decided(
                SignInFacts {
                    application: Some(application),
                    domain: Some("example.com"),
                    client: Some(address("10.1.1.1")),
                },
                true
            )
            .as_deref(),
            Some("the application"),
            "the application's rule comes first, whatever its priority"
        );
        assert_eq!(
            decided(
                SignInFacts {
                    domain: Some("example.com"),
                    client: Some(address("10.1.1.1")),
                    ..SignInFacts::default()
                },
                true
            )
            .as_deref(),
            Some("example by domain")
        );
        assert_eq!(
            decided(
                SignInFacts {
                    domain: Some("example.com"),
                    client: Some(address("10.1.1.1")),
                    ..SignInFacts::default()
                },
                false
            )
            .as_deref(),
            Some("the office"),
            "an unverified domain routes nothing, and the next rule decides"
        );
        assert_eq!(
            decided(
                SignInFacts {
                    application: Some(Uuid::now_v7()),
                    ..SignInFacts::default()
                },
                false
            ),
            None,
            "a rule of one application is never tried for another"
        );
    }

    #[test]
    fn whether_the_page_asks_for_an_address_depends_on_the_rules_tried() {
        let application = Uuid::now_v7();
        let by_domain_for_application = rule_at(
            RoutingRuleParts {
                application_id: Some(application),
                domains: vec![domain("example.com")],
                ..parts("one application")
            },
            START,
        );
        let rules = vec![
            by_domain_for_application,
            rule_at(parts("the tenant"), START),
        ];
        assert!(routes_by_address(&rules, Some(application)));
        assert!(!routes_by_address(&rules, None));
        assert!(!routes_by_address(&rules, Some(Uuid::now_v7())));
        assert!(domain_is_named(&rules, Some(application), "example.com"));
        assert!(!domain_is_named(&rules, None, "example.com"));
    }
}
