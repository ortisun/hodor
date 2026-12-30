//! Flows: a sign-in procedure as data.

use hodor_session::api::Assurance;
use std::net::IpAddr;
use uuid::Uuid;

/// The name of the flow the server builds from what the installation
/// offers, in force for a tenant that published no version of its own.
pub const BUILT_IN: &str = "built-in";

/// The name of a flow written by a tenant: one of its numbered versions.
pub const TENANT: &str = "tenant";

/// A fact about a sign-in that decides whether a conditional step is
/// performed, alone or combined with others. A small closed set, not a
/// language: whether a condition can hold must be decidable. See
/// `docs/architecture/contexts/authentication.md`, "Steps and
/// authenticators".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    /// The methods satisfied so far do not reach the assurance the sign-in
    /// must reach: the flow's minimum, raised by the tenant's policy.
    AssuranceNotReached,
    /// The methods satisfied so far are not yet multi-factor: a further
    /// factor adds nothing to a sign-in that already is.
    MultiFactorNotReached,
    /// The methods satisfied so far are not yet multi-factor, or do not
    /// reach the assurance the sign-in must reach: the condition of a step
    /// that can make a sign-in phishing-resistant.
    StrongerAssuranceNeeded,
    /// The sign-in is a step-up.
    StepUp,
    /// New browser for the person.
    NewDevice,
    /// Current browser explicitly trusted by this person.
    TrustedDevice,
    /// Whether the network is new.
    NewAddress,
    /// Whether the country is new.
    NewCountry,
    /// Whether travel appears impossible.
    ImpossibleTravel,
    /// Whether the place is unknown.
    PlaceUnknown,

    /// The sign-in's application is one of these.
    ApplicationIn(Vec<Uuid>),
    /// The address the sign-in came from is in one of these ranges.
    AddressIn(Vec<AddressRange>),
    /// The person is a member of one of these groups, directly or through
    /// a group inside it.
    MemberOf(Vec<Uuid>),
    /// Every condition listed holds.
    All(Vec<Condition>),
    /// At least one condition listed holds.
    Any(Vec<Condition>),
    /// The condition does not hold.
    Not(Box<Condition>),
}

impl Condition {
    /// The name of a fact as a document writes it, for the facts that
    /// take no value.
    #[must_use]
    pub const fn fact_name(&self) -> Option<&'static str> {
        match self {
            Self::AssuranceNotReached => Some("assurance_not_reached"),
            Self::MultiFactorNotReached => Some("multi_factor_not_reached"),
            Self::StrongerAssuranceNeeded => Some("stronger_assurance_needed"),
            Self::NewAddress => Some("new_address"),
            Self::NewCountry => Some("new_country"),
            Self::ImpossibleTravel => Some("impossible_travel"),
            Self::PlaceUnknown => Some("place_unknown"),
            Self::NewDevice => Some("new_device"),
            Self::TrustedDevice => Some("trusted_device"),
            Self::StepUp => Some("step_up"),
            _ => None,
        }
    }

    /// The fact a document names, if it names one.
    #[must_use]
    pub fn fact(name: &str) -> Option<Self> {
        match name {
            "assurance_not_reached" => Some(Self::AssuranceNotReached),
            "multi_factor_not_reached" => Some(Self::MultiFactorNotReached),
            "stronger_assurance_needed" => Some(Self::StrongerAssuranceNeeded),
            "new_address" => Some(Self::NewAddress),
            "new_country" => Some(Self::NewCountry),
            "impossible_travel" => Some(Self::ImpossibleTravel),
            "place_unknown" => Some(Self::PlaceUnknown),
            "new_device" => Some(Self::NewDevice),
            "trusted_device" => Some(Self::TrustedDevice),
            "step_up" => Some(Self::StepUp),
            _ => None,
        }
    }

    /// Every fact a document may name, in a fixed order.
    pub const FACTS: [&'static str; 10] = [
        "assurance_not_reached",
        "multi_factor_not_reached",
        "stronger_assurance_needed",
        "step_up",
        "new_device",
        "trusted_device",
        "new_address",
        "new_country",
        "impossible_travel",
        "place_unknown",
    ];

    /// Every member a document may write besides `fact`, in a fixed order.
    pub const MEMBERS: [&'static str; 6] = [
        "application_in",
        "address_in",
        "member_of",
        "all",
        "any",
        "not",
    ];

    /// Whether the condition is about the assurance reached so far.
    #[must_use]
    pub const fn is_about_assurance(&self) -> bool {
        matches!(
            self,
            Self::AssuranceNotReached | Self::MultiFactorNotReached | Self::StrongerAssuranceNeeded
        )
    }

    /// How many facts the condition holds, counting each entry of a
    /// combination: what the limit on a condition's size counts.
    #[must_use]
    pub fn facts(&self) -> usize {
        match self {
            Self::All(each) | Self::Any(each) => each.iter().map(Self::facts).sum(),
            Self::Not(inner) => inner.facts(),
            _ => 1,
        }
    }

    /// How deep `all`, `any` and `not` are nested: 0 for a fact alone.
    #[must_use]
    pub fn depth(&self) -> usize {
        match self {
            Self::All(each) | Self::Any(each) => {
                1 + each.iter().map(Self::depth).max().unwrap_or(0)
            }
            Self::Not(inner) => 1 + inner.depth(),
            _ => 0,
        }
    }
}

/// A range of addresses written as CIDR, such as `203.0.113.0/24` or
/// `2001:db8::/32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    network: IpAddr,
    prefix: u8,
}

impl AddressRange {
    /// Reads a range written as CIDR. An address alone is the range of
    /// that one address.
    #[must_use]
    pub fn parse(written: &str) -> Option<Self> {
        let (address, prefix) = match written.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (written, None),
        };
        let network: IpAddr = address.parse().ok()?;
        let longest = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) => {
                prefix.parse::<u8>().ok().filter(|p| *p <= longest)?
            }
            Some(_) => return None,
            None => longest,
        };
        Some(Self { network, prefix })
    }

    /// Whether an address is in the range.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V4(address)) => self.contains_mapped(network, address),
            (IpAddr::V4(_), IpAddr::V6(address)) => address
                .to_ipv4_mapped()
                .is_some_and(|mapped| self.contains(IpAddr::V4(mapped))),
        }
    }

    fn contains_mapped(&self, network: std::net::Ipv6Addr, address: std::net::Ipv4Addr) -> bool {
        Self {
            network: IpAddr::V6(network),
            prefix: self.prefix,
        }
        .contains(IpAddr::V6(address.to_ipv6_mapped()))
    }
}

impl std::fmt::Display for AddressRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// How a step is required.
///
/// A step that is performed is satisfied in the same way whatever its
/// requirement. Whether a step that is not required is performed is
/// decided by the engine when the sign-in reaches it; the person signing
/// in can never decline it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    /// The step must be satisfied for the flow to continue.
    Required,
    /// The step is performed when the person has the means for it, and
    /// passed over when they do not.
    Optional,
    /// The step is performed when its condition holds and the person has
    /// the means for it, and passed over otherwise.
    Conditional(Condition),
}

impl Requirement {
    /// Whether the step is performed in every sign-in.
    #[must_use]
    pub const fn is_required(&self) -> bool {
        matches!(self, Self::Required)
    }

    /// The word a document writes for the requirement.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::Conditional(_) => "conditional",
        }
    }
}

/// One step of a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStep {
    /// Names the step within the flow, and what input it expects.
    pub key: String,
    /// The kind of authenticator that performs the step. Empty for a
    /// choice, whose options each name theirs.
    pub authenticator: String,
    /// How the step is required.
    pub requirement: Requirement,
    /// Kinds of authenticator that may satisfy the step in its place, each
    /// submitted under its own kind as key. Only for a step that is not
    /// required.
    pub substitutes: Vec<String>,
    /// For a choice, the kinds of authenticator the person may choose
    /// among, in order, each submitted under its own kind; empty for a
    /// step of one authenticator.
    pub options: Vec<String>,
}

impl FlowStep {
    /// A step of one authenticator, keyed by its kind.
    #[must_use]
    pub fn of(authenticator: &str, requirement: Requirement) -> Self {
        Self {
            key: authenticator.to_owned(),
            authenticator: authenticator.to_owned(),
            requirement,
            substitutes: Vec::new(),
            options: Vec::new(),
        }
    }

    /// Whether the step is a choice among several authenticators.
    #[must_use]
    pub fn is_choice(&self) -> bool {
        !self.options.is_empty()
    }

    /// The kinds of authenticator that perform the step: its own, or the
    /// options of a choice.
    #[must_use]
    pub fn kinds(&self) -> Vec<&str> {
        if self.is_choice() {
            self.options.iter().map(String::as_str).collect()
        } else {
            vec![self.authenticator.as_str()]
        }
    }
}

/// A sign-in procedure: an ordered list of steps interpreted by the
/// engine. A version never changes once it can run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthFlow {
    /// The flow's name: [`BUILT_IN`], or [`TENANT`] for a version of a
    /// tenant's own.
    pub name: String,
    /// The flow's version: 1 for the built-in flow, the number of a
    /// tenant's version otherwise.
    pub version: u32,
    /// The steps, in order.
    pub steps: Vec<FlowStep>,
    /// Steps that, satisfied at the very start, take the place of every
    /// required step of `steps`. The steps that are not required still
    /// apply after them.
    pub alternatives: Vec<FlowStep>,
    /// How strongly the user must have proved their identity for the flow
    /// to complete.
    pub minimum_assurance: Assurance,
}

impl AuthFlow {
    /// The flow every tenant uses in Milestone 1: a login identifier, then
    /// a password. The server adds the steps the installation offers.
    #[must_use]
    pub fn built_in() -> Self {
        Self {
            name: BUILT_IN.to_owned(),
            version: 1,
            steps: vec![
                FlowStep::of("identifier", Requirement::Required),
                FlowStep::of("password", Requirement::Required),
            ],
            alternatives: Vec::new(),
            minimum_assurance: Assurance::SingleFactor,
        }
    }

    /// Whether this is a version of a tenant's own.
    #[must_use]
    pub fn is_tenants(&self) -> bool {
        self.name == TENANT
    }

    /// How many steps are required. They come first: a valid flow has
    /// every step that is not required after them.
    #[must_use]
    pub fn required_steps(&self) -> usize {
        self.steps
            .iter()
            .take_while(|step| step.requirement.is_required())
            .count()
    }

    /// The same flow with one more step at the end: this key, performed
    /// by this kind of authenticator, required in this way.
    #[must_use]
    pub fn with_step(mut self, key: &str, authenticator: &str, requirement: Requirement) -> Self {
        self.steps.push(FlowStep {
            key: key.to_owned(),
            authenticator: authenticator.to_owned(),
            requirement,
            substitutes: Vec::new(),
            options: Vec::new(),
        });
        self
    }

    /// The same flow with one more substitute for the step with this key:
    /// an authenticator of this kind may satisfy it in its place. A key
    /// that names no step changes nothing; validation then still holds.
    #[must_use]
    pub fn with_substitute(mut self, key: &str, authenticator: &str) -> Self {
        if let Some(step) = self.steps.iter_mut().find(|step| step.key == key) {
            step.substitutes.push(authenticator.to_owned());
        }
        self
    }

    /// The same flow with one more alternative: a step with this key,
    /// performed by this kind of authenticator.
    #[must_use]
    pub fn with_alternative(mut self, key: &str, authenticator: &str) -> Self {
        self.alternatives.push(FlowStep {
            key: key.to_owned(),
            authenticator: authenticator.to_owned(),
            requirement: Requirement::Required,
            substitutes: Vec::new(),
            options: Vec::new(),
        });
        self
    }

    /// The same flow, named as a tenant's version of this number.
    #[must_use]
    pub fn as_tenants(mut self, number: u32) -> Self {
        self.name = TENANT.to_owned();
        self.version = number;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::{AddressRange, Condition};
    use std::net::IpAddr;

    fn address(written: &str) -> IpAddr {
        written.parse().expect("an address")
    }

    #[test]
    fn a_range_holds_the_addresses_of_its_prefix_and_no_other() {
        let office = AddressRange::parse("203.0.113.0/24").expect("a range");
        assert!(office.contains(address("203.0.113.7")));
        assert!(!office.contains(address("203.0.114.7")));
        assert!(office.contains(address("::ffff:203.0.113.9")));
        let one = AddressRange::parse("198.51.100.7").expect("one address");
        assert!(one.contains(address("198.51.100.7")));
        assert!(!one.contains(address("198.51.100.8")));
        let all = AddressRange::parse("0.0.0.0/0").expect("every address");
        assert!(all.contains(address("192.0.2.1")));
        let six = AddressRange::parse("2001:db8::/32").expect("a range of the sixth version");
        assert!(six.contains(address("2001:db8:1::1")));
        assert!(!six.contains(address("2001:db9::1")));
        assert!(!six.contains(address("203.0.113.7")));
    }

    #[test]
    fn a_range_that_is_not_cidr_is_refused() {
        for written in [
            "",
            "203.0.113.0/33",
            "203.0.113.0/",
            "203.0.113/24",
            "office",
            "2001:db8::/129",
            "203.0.113.0/+4",
        ] {
            assert!(AddressRange::parse(written).is_none(), "{written}");
        }
    }

    #[test]
    fn a_condition_counts_its_facts_and_its_depth() {
        let condition = Condition::All(vec![
            Condition::StrongerAssuranceNeeded,
            Condition::Not(Box::new(Condition::Any(vec![
                Condition::StepUp,
                Condition::MemberOf(vec![]),
            ]))),
        ]);
        assert_eq!(condition.facts(), 3);
        assert_eq!(condition.depth(), 3);
        assert_eq!(Condition::StepUp.depth(), 0);
    }
}
