//! Limits on requests: the limited endpoints, their bounds, the
//! installation's ceilings, the tenant's own bounds and the window they
//! are counted in.
//!
//! See `docs/architecture/contexts/tenant.md`, "Limits on requests", and
//! Decision 0105.

use hodor_kernel::{DomainError, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use time::Duration;

/// The longest a window lasts, and the only length there is: one minute.
pub const WINDOW_SECONDS: u32 = 60;

/// The most requests a minute any bound may be set to.
pub const MOST_PER_MINUTE: u32 = 1_000_000;

/// The longest client identifier counted per client. A longer one is
/// counted per address and per tenant only.
pub const LONGEST_COUNTED_CLIENT_ID: usize = 255;

fn invalid(message: &'static str) -> DomainError {
    DomainError::invalid("tenant.settings_invalid", message)
}

/// An endpoint whose requests are counted, by its name in settings,
/// metrics and events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitedEndpoint {
    /// `POST /oauth2/token`.
    Token,
    /// `POST /oauth2/par`.
    PushedRequest,
    /// `POST /oauth2/bc-authorize`.
    BackchannelAuthentication,
    /// `POST /oauth2/revoke`.
    Revocation,
    /// `POST /oauth2/introspect`.
    Introspection,
    /// `GET` and `POST /oauth2/authorize`.
    Authorization,
    /// The registration endpoint and the management of a registration.
    Registration,
    /// Every request under `/api/v1/authorization`.
    AuthorizationApi,
    /// Every request under `/interaction` but the start of a sign-in
    /// through an identity provider.
    Interaction,
    /// The start of a sign-in through an identity provider.
    IdentityProvider,
    /// `POST /oauth2/device-authorization`.
    DeviceAuthorization,
    /// `POST /interaction/device` and `POST /interaction/device/answer`:
    /// a user code typed on the device page.
    DeviceVerification,
    /// Not a route: each asking for a code by text message, counted by the
    /// authentication context before anything is sent (Decision 0134).
    TextMessage,
}

impl LimitedEndpoint {
    /// Every limited endpoint, in the order of the table of the
    /// documentation.
    pub const ALL: [Self; 13] = [
        Self::Token,
        Self::PushedRequest,
        Self::BackchannelAuthentication,
        Self::Revocation,
        Self::Introspection,
        Self::Authorization,
        Self::Registration,
        Self::AuthorizationApi,
        Self::Interaction,
        Self::IdentityProvider,
        Self::DeviceAuthorization,
        Self::DeviceVerification,
        Self::TextMessage,
    ];

    /// Its name in settings, metrics and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::PushedRequest => "pushed_request",
            Self::BackchannelAuthentication => "backchannel_authentication",
            Self::Revocation => "revocation",
            Self::Introspection => "introspection",
            Self::Authorization => "authorization",
            Self::Registration => "registration",
            Self::AuthorizationApi => "authorization_api",
            Self::Interaction => "interaction",
            Self::IdentityProvider => "identity_provider",
            Self::DeviceAuthorization => "device_authorization",
            Self::DeviceVerification => "device_verification",
            Self::TextMessage => "text_message",
        }
    }

    /// The limited endpoint a name stands for, if any.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|endpoint| endpoint.as_str() == name)
    }

    /// Whether its requests are counted per client.
    #[must_use]
    pub const fn counts_clients(self) -> bool {
        !matches!(
            self,
            Self::AuthorizationApi
                | Self::Interaction
                | Self::IdentityProvider
                | Self::DeviceVerification
                | Self::TextMessage
        )
    }

    /// Whether it has this bound.
    #[must_use]
    pub const fn has(self, bound: Bound) -> bool {
        match bound {
            Bound::Client => self.counts_clients(),
            Bound::Tenant | Bound::Address => true,
        }
    }

    /// The installation's default ceiling of one of its bounds, in
    /// requests a minute; `None` for a bound it does not have.
    #[must_use]
    pub const fn default_ceiling(self, bound: Bound) -> Option<u32> {
        let (tenant, client, address) = match self {
            Self::Token | Self::Authorization => (30_000, 3_000, 600),
            Self::PushedRequest
            | Self::BackchannelAuthentication
            | Self::Revocation
            | Self::DeviceAuthorization => (6_000, 600, 120),
            Self::Introspection => (60_000, 6_000, 3_000),
            Self::Registration => (600, 60, 30),
            Self::AuthorizationApi => (120_000, 0, 30_000),
            Self::Interaction => (60_000, 0, 1_200),
            Self::IdentityProvider => (6_000, 0, 60),
            // A person types a code, never a client; an address that
            // guesses reaches 20 codes a minute (Decision 0128).
            Self::DeviceVerification => (6_000, 0, 20),
            // What a tenant's texts cost in a minute, and what one address
            // makes Hodor send (Decision 0134).
            Self::TextMessage => (60, 0, 10),
        };
        if !self.has(bound) {
            return None;
        }
        Some(match bound {
            Bound::Tenant => tenant,
            Bound::Client => client,
            Bound::Address => address,
        })
    }
}

/// The address counted: an IPv4 address as it is, an IPv6 one by its
/// network of 64 bits, which one host usually holds whole.
#[must_use]
pub fn counted_address(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => {
            let segments = address.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
    }
}

impl fmt::Display for LimitedEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What a bound counts: the requests from one address, naming one client,
/// or to the whole tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bound {
    /// Every request of the endpoint to the tenant.
    Tenant,
    /// The requests that name one client.
    Client,
    /// The requests from one address, or one IPv6 network of 64 bits.
    Address,
}

impl Bound {
    /// Every bound, widest first.
    pub const ALL: [Self; 3] = [Self::Tenant, Self::Client, Self::Address];

    /// Every bound in the order a request is counted: narrowest first.
    pub const NARROWEST_FIRST: [Self; 3] = [Self::Address, Self::Client, Self::Tenant];

    /// Its name in settings, headers, metrics and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Client => "client",
            Self::Address => "address",
        }
    }

    /// The bound a name stands for, if any.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|bound| bound.as_str() == name)
    }
}

impl fmt::Display for Bound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The installation's ceilings: the most requests a minute each bound of
/// each limited endpoint may take, set by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RequestLimitCeilings {
    replaced: BTreeMap<(LimitedEndpoint, Bound), u32>,
}

impl RequestLimitCeilings {
    /// Reads `HODOR_REQUEST_LIMITS`: `endpoint.bound=count` pairs separated
    /// by commas, each replacing one default. Spaces around a pair are
    /// ignored, and an empty text replaces nothing.
    ///
    /// # Errors
    ///
    /// Says why, for a pair that is not `endpoint.bound=count`, an endpoint
    /// or a bound it does not know, a bound the endpoint does not have, a
    /// pair given twice, or a count outside 1 to 1,000,000.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut replaced = BTreeMap::new();
        for pair in text
            .split(',')
            .map(str::trim)
            .filter(|pair| !pair.is_empty())
        {
            let (name, count) = pair
                .split_once('=')
                .ok_or_else(|| format!("`{pair}` is not `endpoint.bound=count`"))?;
            let (endpoint, bound) = name
                .trim()
                .split_once('.')
                .ok_or_else(|| format!("`{name}` is not `endpoint.bound`"))?;
            let endpoint = LimitedEndpoint::from_name(endpoint)
                .ok_or_else(|| format!("`{endpoint}` is not a limited endpoint"))?;
            let bound =
                Bound::from_name(bound).ok_or_else(|| format!("`{bound}` is not a bound"))?;
            if !endpoint.has(bound) {
                return Err(format!("`{endpoint}` has no bound per {bound}"));
            }
            let count: u32 = count
                .trim()
                .parse()
                .ok()
                .filter(|count| (1..=MOST_PER_MINUTE).contains(count))
                .ok_or_else(|| {
                    format!("the ceiling of `{endpoint}.{bound}` must be from 1 to 1000000")
                })?;
            if replaced.insert((endpoint, bound), count).is_some() {
                return Err(format!("`{endpoint}.{bound}` is given twice"));
            }
        }
        Ok(Self { replaced })
    }

    /// The ceiling of one bound of an endpoint, in requests a minute;
    /// `None` for a bound the endpoint does not have.
    #[must_use]
    pub fn of(&self, endpoint: LimitedEndpoint, bound: Bound) -> Option<u32> {
        let default = endpoint.default_ceiling(bound)?;
        Some(
            self.replaced
                .get(&(endpoint, bound))
                .copied()
                .unwrap_or(default),
        )
    }
}

/// A bound a tenant set for itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLimit {
    /// The limited endpoint.
    pub endpoint: LimitedEndpoint,
    /// Which of its bounds.
    pub bound: Bound,
    /// The most requests a minute.
    pub per_minute: u32,
}

/// The tenant's own bounds on requests. Empty unless the tenant set some:
/// the installation's ceilings are then in force.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestLimitPolicy(Vec<RequestLimit>);

impl RequestLimitPolicy {
    /// The policy of these bounds. Checked with the other settings.
    #[must_use]
    pub const fn new(limits: Vec<RequestLimit>) -> Self {
        Self(limits)
    }

    /// The bounds the tenant set, in the order it gave them.
    #[must_use]
    pub fn limits(&self) -> &[RequestLimit] {
        &self.0
    }

    /// The tenant's own bound of an endpoint, if it set one.
    #[must_use]
    pub fn own(&self, endpoint: LimitedEndpoint, bound: Bound) -> Option<u32> {
        self.0
            .iter()
            .find(|limit| limit.endpoint == endpoint && limit.bound == bound)
            .map(|limit| limit.per_minute)
    }

    /// The bound in force: the lower of the tenant's own and the ceiling;
    /// `None` for a bound the endpoint does not have.
    #[must_use]
    pub fn in_force(
        &self,
        ceilings: &RequestLimitCeilings,
        endpoint: LimitedEndpoint,
        bound: Bound,
    ) -> Option<u32> {
        let ceiling = ceilings.of(endpoint, bound)?;
        Some(
            self.own(endpoint, bound)
                .map_or(ceiling, |own| own.min(ceiling)),
        )
    }

    pub(crate) fn validate(&self) -> Result<(), DomainError> {
        for (index, limit) in self.0.iter().enumerate() {
            if !limit.endpoint.has(limit.bound) {
                return Err(invalid(
                    "a limited endpoint is given a bound it does not have",
                ));
            }
            if !(1..=MOST_PER_MINUTE).contains(&limit.per_minute) {
                return Err(invalid(
                    "a bound on requests must be from 1 to 1000000 a minute",
                ));
            }
            if self.0[..index]
                .iter()
                .any(|other| other.endpoint == limit.endpoint && other.bound == limit.bound)
            {
                return Err(invalid(
                    "a bound on requests of one endpoint is given twice",
                ));
            }
        }
        Ok(())
    }
}

/// The fixed window of one minute a request is counted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// When it starts: on the minute.
    pub start: Timestamp,
    /// When it ends, one minute later.
    pub end: Timestamp,
}

impl Window {
    /// The window that holds `now`.
    #[must_use]
    pub fn containing(now: Timestamp) -> Self {
        let seconds = now.unix_timestamp();
        let start = seconds - seconds.rem_euclid(i64::from(WINDOW_SECONDS));
        let start = Timestamp::from_unix_timestamp(start).unwrap_or(now);
        Self {
            start,
            end: start + Duration::seconds(i64::from(WINDOW_SECONDS)),
        }
    }

    /// The whole seconds from `now` to its end, at least one, as
    /// `Retry-After` gives them.
    #[must_use]
    pub fn seconds_left(&self, now: Timestamp) -> u32 {
        let left = (self.end - now).as_seconds_f64().ceil();
        // Within 1 and the window's length: never more than a minute.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "clamped to 1..=60 first"
        )]
        let left = left.clamp(1.0, f64::from(WINDOW_SECONDS)) as u32;
        left
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_counted_whole_and_an_ipv6_one_by_its_network() {
        let v4: IpAddr = "203.0.113.7".parse().expect("address");
        assert_eq!(counted_address(v4), "203.0.113.7");
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().expect("address");
        assert_eq!(counted_address(mapped), "203.0.113.7");
        let one: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("address");
        let other: IpAddr = "2001:db8:1:2:bbbb::9".parse().expect("address");
        assert_eq!(counted_address(one), "2001:db8:1:2::/64");
        assert_eq!(counted_address(one), counted_address(other));
    }

    #[test]
    fn every_endpoint_has_a_tenant_and_an_address_bound_and_most_a_client_one() {
        for endpoint in LimitedEndpoint::ALL {
            assert!(endpoint.default_ceiling(Bound::Tenant).is_some());
            assert!(endpoint.default_ceiling(Bound::Address).is_some());
        }
        for endpoint in [
            LimitedEndpoint::AuthorizationApi,
            LimitedEndpoint::Interaction,
            LimitedEndpoint::IdentityProvider,
            LimitedEndpoint::DeviceVerification,
            LimitedEndpoint::TextMessage,
        ] {
            assert_eq!(endpoint.default_ceiling(Bound::Client), None);
        }
        assert_eq!(
            LimitedEndpoint::TextMessage.default_ceiling(Bound::Tenant),
            Some(60)
        );
        assert_eq!(
            LimitedEndpoint::TextMessage.default_ceiling(Bound::Address),
            Some(10)
        );
        assert_eq!(
            LimitedEndpoint::DeviceVerification.default_ceiling(Bound::Address),
            Some(20)
        );
        assert_eq!(
            LimitedEndpoint::DeviceAuthorization.default_ceiling(Bound::Client),
            Some(600)
        );
        assert_eq!(
            LimitedEndpoint::Token.default_ceiling(Bound::Client),
            Some(3_000)
        );
    }

    #[test]
    fn a_narrower_bound_is_never_wider_than_a_wider_one_by_default() {
        for endpoint in LimitedEndpoint::ALL {
            let tenant = endpoint.default_ceiling(Bound::Tenant).unwrap_or(0);
            let address = endpoint.default_ceiling(Bound::Address).unwrap_or(0);
            assert!(address <= tenant, "{endpoint}");
            if let Some(client) = endpoint.default_ceiling(Bound::Client) {
                assert!(address <= client && client <= tenant, "{endpoint}");
            }
        }
    }

    #[test]
    fn names_read_back() {
        for endpoint in LimitedEndpoint::ALL {
            assert_eq!(
                LimitedEndpoint::from_name(endpoint.as_str()),
                Some(endpoint)
            );
        }
        for bound in Bound::ALL {
            assert_eq!(Bound::from_name(bound.as_str()), Some(bound));
        }
        assert_eq!(LimitedEndpoint::from_name("userinfo"), None);
    }

    #[test]
    fn the_operator_replaces_some_ceilings() {
        let ceilings = RequestLimitCeilings::parse(" token.address=1200 , interaction.tenant=5")
            .expect("read");
        assert_eq!(
            ceilings.of(LimitedEndpoint::Token, Bound::Address),
            Some(1200)
        );
        assert_eq!(
            ceilings.of(LimitedEndpoint::Interaction, Bound::Tenant),
            Some(5)
        );
        assert_eq!(
            ceilings.of(LimitedEndpoint::Token, Bound::Client),
            Some(3_000)
        );
        assert_eq!(
            RequestLimitCeilings::parse(""),
            Ok(RequestLimitCeilings::default())
        );
    }

    #[test]
    fn the_operator_is_refused_what_cannot_be_a_ceiling() {
        for wrong in [
            "token",
            "token=5",
            "token.address",
            "userinfo.address=5",
            "token.person=5",
            "interaction.client=5",
            "token.address=0",
            "token.address=1000001",
            "token.address=many",
            "token.address=5,token.address=6",
        ] {
            assert!(RequestLimitCeilings::parse(wrong).is_err(), "{wrong}");
        }
    }

    fn limit(endpoint: LimitedEndpoint, bound: Bound, per_minute: u32) -> RequestLimit {
        RequestLimit {
            endpoint,
            bound,
            per_minute,
        }
    }

    #[test]
    fn the_bound_in_force_is_the_lower_of_the_tenant_s_and_the_ceiling() {
        let ceilings = RequestLimitCeilings::parse("token.address=100").expect("read");
        let policy = RequestLimitPolicy::new(vec![
            limit(LimitedEndpoint::Token, Bound::Address, 10),
            limit(LimitedEndpoint::Token, Bound::Client, 5_000),
        ]);
        assert_eq!(
            policy.in_force(&ceilings, LimitedEndpoint::Token, Bound::Address),
            Some(10)
        );
        // Above the ceiling: kept, and the ceiling is in force.
        assert_eq!(
            policy.in_force(&ceilings, LimitedEndpoint::Token, Bound::Client),
            Some(3_000)
        );
        assert_eq!(
            policy.in_force(&ceilings, LimitedEndpoint::Token, Bound::Tenant),
            Some(30_000)
        );
        assert_eq!(
            policy.in_force(&ceilings, LimitedEndpoint::Interaction, Bound::Client),
            None
        );
    }

    #[test]
    fn a_policy_is_checked_whole() {
        assert!(RequestLimitPolicy::default().validate().is_ok());
        assert!(
            RequestLimitPolicy::new(vec![limit(LimitedEndpoint::Token, Bound::Address, 1)])
                .validate()
                .is_ok()
        );
        for wrong in [
            vec![limit(LimitedEndpoint::Token, Bound::Address, 0)],
            vec![limit(LimitedEndpoint::Token, Bound::Address, 1_000_001)],
            vec![limit(LimitedEndpoint::Interaction, Bound::Client, 5)],
            vec![
                limit(LimitedEndpoint::Token, Bound::Address, 5),
                limit(LimitedEndpoint::Token, Bound::Address, 6),
            ],
        ] {
            let error = RequestLimitPolicy::new(wrong)
                .validate()
                .expect_err("refused");
            assert_eq!(error.code(), "tenant.settings_invalid");
        }
    }

    #[test]
    fn a_policy_is_written_as_a_list() {
        let policy = RequestLimitPolicy::new(vec![limit(
            LimitedEndpoint::PushedRequest,
            Bound::Client,
            7,
        )]);
        let written = serde_json::to_value(&policy).expect("written");
        assert_eq!(
            written,
            serde_json::json!([{ "endpoint": "pushed_request", "bound": "client", "per_minute": 7 }])
        );
        let read: RequestLimitPolicy = serde_json::from_value(written).expect("read");
        assert_eq!(read, policy);
    }

    #[test]
    fn a_window_starts_on_the_minute() {
        let now = Timestamp::from_unix_timestamp(1_000_000_043).expect("time");
        let window = Window::containing(now);
        assert_eq!(window.start.unix_timestamp(), 1_000_000_020);
        assert_eq!(window.end.unix_timestamp(), 1_000_000_080);
        assert_eq!(window.seconds_left(now), 37);
        assert_eq!(
            Window::containing(window.start).start,
            window.start,
            "the first second is the window's own"
        );
        assert_eq!(window.seconds_left(window.end), 1);
        assert_eq!(
            window.seconds_left(now + Duration::milliseconds(500)),
            37,
            "a part of a second counts whole"
        );
    }
}
