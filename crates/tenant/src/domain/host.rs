//! A tenant's host: one of its verified domains, on which every address of
//! the tenant is answered without the path prefix, under an issuer of its
//! own.
//!
//! See `docs/architecture/contexts/tenant.md`, "A tenant's host", and
//! Decision 0131.

use crate::domain::domains::{DomainName, DomainStatus, TenantDomain, TenantDomainId};
use hodor_kernel::{Actor, DomainError, DomainEvent, Timestamp};
use serde::Serialize;

hodor_kernel::define_id!(
    /// Identifies a tenant's host, in the interface and the audit log.
    TenantHostId
);

/// The port a browser reaches HTTPS at when an address names none.
pub const HTTPS_PORT: u16 = 443;

/// What the installation offers tenants for their hosts: the name their
/// hosts are pointed at, the port its web server answers them at, and the
/// names no tenant may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOffer {
    target: Option<DomainName>,
    port: u16,
    reserved: Vec<String>,
}

impl HostOffer {
    /// An installation that offers no hosts.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            target: None,
            port: HTTPS_PORT,
            reserved: Vec::new(),
        }
    }

    /// An installation whose hosts are pointed at `target` and answered at
    /// `port`, where `reserved` names its own hosts: those of its public
    /// address and of its address for mutual TLS. The target is reserved
    /// too.
    #[must_use]
    pub fn new(target: Option<DomainName>, port: u16, reserved: Vec<String>) -> Self {
        let mut reserved: Vec<String> = reserved
            .into_iter()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        if let Some(target) = &target {
            reserved.push(target.as_str().to_owned());
        }
        Self {
            target,
            port,
            reserved,
        }
    }

    /// What the installation's settings offer: `target`, the value of
    /// `HODOR_TENANT_HOST_TARGET`, empty when hosts are not offered;
    /// `port`, of `HODOR_TENANT_HOST_PORT`; and `own_addresses`, the
    /// installation's addresses, `HODOR_PUBLIC_URL` and
    /// `HODOR_MTLS_PUBLIC_URL`, whose hosts are reserved, empty ones left
    /// out.
    ///
    /// # Errors
    ///
    /// `configuration.tenant_host_port_invalid` for the port 0;
    /// `configuration.tenant_host_target_invalid` for a target that is not
    /// a domain name, or is the host of one of the installation's
    /// addresses.
    pub fn configured(
        target: &str,
        port: u16,
        own_addresses: &[&str],
    ) -> Result<Self, DomainError> {
        if port == 0 {
            return Err(DomainError::invalid(
                "configuration.tenant_host_port_invalid",
                "HODOR_TENANT_HOST_PORT is a port from 1 to 65535",
            ));
        }
        let reserved: Vec<String> = own_addresses
            .iter()
            .map(|address| address.trim())
            .filter(|address| !address.is_empty())
            .filter_map(host_of_address)
            .collect();
        let target = target.trim();
        if target.is_empty() {
            return Ok(Self::new(None, port, reserved));
        }
        let invalid = || {
            DomainError::invalid(
                "configuration.tenant_host_target_invalid",
                "HODOR_TENANT_HOST_TARGET is a domain name, not the host of HODOR_PUBLIC_URL or of HODOR_MTLS_PUBLIC_URL",
            )
        };
        let target = DomainName::parse(target).map_err(|_| invalid())?;
        if reserved.iter().any(|name| name == target.as_str()) {
            return Err(invalid());
        }
        Ok(Self::new(Some(target), port, reserved))
    }

    /// The name tenants point their host at, when the installation offers
    /// hosts.
    #[must_use]
    pub const fn target(&self) -> Option<&DomainName> {
        self.target.as_ref()
    }

    /// Whether the installation offers hosts.
    #[must_use]
    pub const fn is_offered(&self) -> bool {
        self.target.is_some()
    }

    /// The port hosts are answered at.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Whether `name` is one of the installation's own.
    #[must_use]
    pub fn is_reserved(&self, name: &DomainName) -> bool {
        self.reserved
            .iter()
            .any(|reserved| reserved == name.as_str())
    }

    /// The origin of a host: `https://` and its name, followed by the port
    /// when it is not 443.
    #[must_use]
    pub fn origin_of(&self, name: &str) -> String {
        origin_of(name, self.port)
    }
}

/// The host of an address written as `HODOR_PUBLIC_URL` is, a scheme, a
/// host and perhaps a port and a path: lowercased, without its port and
/// one final dot.
fn host_of_address(address: &str) -> Option<String> {
    let authority = address
        .split_once("://")
        .map_or(address, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split_once(']')?.0
    } else {
        authority.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The origin, and the issuer, of the host `name` answered at `port`:
/// `https://{name}`, followed by `:{port}` when it is not 443.
#[must_use]
pub fn origin_of(name: &str, port: u16) -> String {
    if port == HTTPS_PORT {
        format!("https://{name}")
    } else {
        format!("https://{name}:{port}")
    }
}

/// The installation offers no hosts.
#[must_use]
pub fn hosts_not_offered() -> DomainError {
    DomainError::conflict(
        "tenant.hosts_not_offered",
        "this installation offers no hosts of their own to tenants",
    )
}

/// The domain is not verified.
#[must_use]
pub fn host_domain_not_verified() -> DomainError {
    DomainError::conflict(
        "tenant.host_domain_not_verified",
        "a host is made only on a domain that is verified",
    )
}

/// The name is one of the installation's own.
#[must_use]
pub fn host_reserved() -> DomainError {
    DomainError::conflict(
        "tenant.host_reserved",
        "this name is the installation's own and cannot be a tenant's host",
    )
}

/// The tenant has no host.
#[must_use]
pub fn host_not_found() -> DomainError {
    DomainError::not_found("tenant.host_not_found", "the tenant has no host")
}

/// The host changed while it was being changed.
#[must_use]
pub fn host_changed() -> DomainError {
    DomainError::conflict(
        "tenant.host_changed",
        "the host changed while it was being changed; read it again",
    )
}

/// Why a host was removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRemoval {
    /// An administrator or an operator removed it.
    Removed,
    /// Its domain was released.
    DomainReleased,
    /// Its domain lost its verification after its grace.
    DomainLost,
}

impl HostRemoval {
    /// Its name, as events write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::DomainReleased => "domain_released",
            Self::DomainLost => "domain_lost",
        }
    }
}

/// What a host holds, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantHostSnapshot {
    /// Its identifier.
    pub id: TenantHostId,
    /// The domain it is made on.
    pub domain_id: TenantDomainId,
    /// Its name: the domain's, copied when it was made.
    pub name: DomainName,
    /// Who made it.
    pub made_by: Actor,
    /// When.
    pub made_at: Timestamp,
    /// Its version, for optimistic locking.
    pub version: u32,
}

/// A tenant's host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantHost {
    snapshot: TenantHostSnapshot,
}

impl TenantHost {
    /// A host made at `now` by `actor` on `domain`, under what the
    /// installation offers, replacing `replaced` when the tenant had one.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.hosts_not_offered`, `tenant.host_reserved`
    /// or `tenant.host_domain_not_verified`.
    pub fn make(
        domain: &TenantDomain,
        offer: &HostOffer,
        replaced: Option<&Self>,
        actor: Actor,
        now: Timestamp,
    ) -> Result<(Self, TenantHostEvent), DomainError> {
        if !offer.is_offered() {
            return Err(hosts_not_offered());
        }
        if offer.is_reserved(domain.name()) {
            return Err(host_reserved());
        }
        if domain.status() != DomainStatus::Verified {
            return Err(host_domain_not_verified());
        }
        let host = Self {
            snapshot: TenantHostSnapshot {
                id: TenantHostId::generate(),
                domain_id: domain.id(),
                name: domain.name().clone(),
                made_by: actor,
                made_at: now,
                version: 0,
            },
        };
        let event = TenantHostEvent::Set {
            host_id: host.id(),
            name: host.name().to_string(),
            domain_id: host.domain_id(),
            issuer: offer.origin_of(host.name().as_str()),
            replaced: replaced.map(|old| old.name().to_string()),
        };
        Ok((host, event))
    }

    /// A host as it was stored.
    #[must_use]
    pub const fn from_snapshot(snapshot: TenantHostSnapshot) -> Self {
        Self { snapshot }
    }

    /// What it holds.
    #[must_use]
    pub const fn snapshot(&self) -> &TenantHostSnapshot {
        &self.snapshot
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> TenantHostId {
        self.snapshot.id
    }

    /// The domain it is made on.
    #[must_use]
    pub const fn domain_id(&self) -> TenantDomainId {
        self.snapshot.domain_id
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &DomainName {
        &self.snapshot.name
    }

    /// Its version.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.snapshot.version
    }

    /// The event of its removal, for `reason`.
    #[must_use]
    pub fn removed(&self, reason: HostRemoval) -> TenantHostEvent {
        TenantHostEvent::Removed {
            host_id: self.id(),
            name: self.name().to_string(),
            reason: reason.as_str(),
        }
    }
}

/// What happens to a tenant's host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TenantHostEvent {
    /// A host was made, perhaps replacing another.
    Set {
        /// The host.
        host_id: TenantHostId,
        /// Its name.
        name: String,
        /// Its domain.
        domain_id: TenantDomainId,
        /// Its issuer.
        issuer: String,
        /// The name of the host it replaced.
        replaced: Option<String>,
    },
    /// A host was removed.
    Removed {
        /// The host.
        host_id: TenantHostId,
        /// Its name.
        name: String,
        /// Why: `removed`, `domain_released` or `domain_lost`.
        reason: &'static str,
    },
}

impl DomainEvent for TenantHostEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Set { .. } => "tenant.host_set",
            Self::Removed { .. } => "tenant.host_removed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_reserve_the_installations_own_names() {
        let offer = HostOffer::configured(
            "Tenants.Hodor.Example.NET.",
            8443,
            &[
                "https://Hodor.example.net:8443/",
                "",
                "https://mtls.hodor.example.net",
            ],
        )
        .expect("offered");
        assert_eq!(
            offer.target().map(DomainName::as_str),
            Some("tenants.hodor.example.net")
        );
        assert_eq!(offer.port(), 8443);
        for reserved in [
            "hodor.example.net",
            "mtls.hodor.example.net",
            "tenants.hodor.example.net",
        ] {
            assert!(offer.is_reserved(&DomainName::parse(reserved).expect("a name")));
        }
        assert!(!offer.is_reserved(&DomainName::parse("login.example.com").expect("a name")));
        assert!(
            !HostOffer::configured("", 443, &["https://hodor.example.net"])
                .expect("none")
                .is_offered()
        );
        for (target, port, code) in [
            (
                "tenants.example.net",
                0,
                "configuration.tenant_host_port_invalid",
            ),
            (
                "not a name",
                443,
                "configuration.tenant_host_target_invalid",
            ),
            (
                "hodor.example.net",
                443,
                "configuration.tenant_host_target_invalid",
            ),
        ] {
            let refused = HostOffer::configured(target, port, &["https://hodor.example.net"])
                .expect_err(target);
            assert_eq!(refused.code(), code, "{target}");
        }
    }
    use crate::domain::domains::{CheckOutcome, VerificationToken};
    use hodor_kernel::random::testing::CountingRandom;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn name(given: &str) -> DomainName {
        DomainName::parse(given).expect("a name")
    }

    fn claimed(given: &str) -> TenantDomain {
        let token = VerificationToken::generate(&CountingRandom::default());
        TenantDomain::claim(name(given), token, Actor::System, NOW).0
    }

    fn verified(given: &str) -> TenantDomain {
        let mut domain = claimed(given);
        domain.record_check(CheckOutcome::Found, NOW);
        domain
    }

    fn offer() -> HostOffer {
        HostOffer::new(
            Some(name("tenants.hodor.example.net")),
            443,
            vec!["hodor.example.net".into(), "mtls.hodor.example.net.".into()],
        )
    }

    #[test]
    fn a_host_is_made_on_a_verified_domain_with_its_name() {
        let domain = verified("login.example.com");
        let (host, event) =
            TenantHost::make(&domain, &offer(), None, Actor::System, NOW).expect("a host is made");
        assert_eq!(host.name().as_str(), "login.example.com");
        assert_eq!(host.domain_id(), domain.id());
        assert_eq!(host.version(), 0);
        assert_eq!(event.event_type(), "tenant.host_set");
        let written = serde_json::to_value(&event).expect("the event is written");
        assert_eq!(written["issuer"], "https://login.example.com");
        assert_eq!(written["replaced"], serde_json::Value::Null);
    }

    #[test]
    fn making_a_host_names_the_one_it_replaces() {
        let old = TenantHost::make(
            &verified("old.example.com"),
            &offer(),
            None,
            Actor::System,
            NOW,
        )
        .expect("a host")
        .0;
        let (_, event) = TenantHost::make(
            &verified("login.example.com"),
            &offer(),
            Some(&old),
            Actor::System,
            NOW,
        )
        .expect("a host");
        let written = serde_json::to_value(&event).expect("the event is written");
        assert_eq!(written["replaced"], "old.example.com");
    }

    #[test]
    fn a_host_is_refused_when_the_installation_offers_none() {
        let refused = TenantHost::make(
            &verified("login.example.com"),
            &HostOffer::none(),
            None,
            Actor::System,
            NOW,
        )
        .expect_err("no hosts are offered");
        assert_eq!(refused.code(), "tenant.hosts_not_offered");
    }

    #[test]
    fn a_host_is_refused_on_a_domain_that_is_not_verified() {
        let unverified = claimed("login.example.com");
        let mut failing = verified("login.example.com");
        failing.record_check(CheckOutcome::RecordMissing, NOW);
        assert_eq!(failing.status(), DomainStatus::Failing);
        for domain in [unverified, failing] {
            let refused = TenantHost::make(&domain, &offer(), None, Actor::System, NOW)
                .expect_err("not verified");
            assert_eq!(refused.code(), "tenant.host_domain_not_verified");
        }
    }

    #[test]
    fn the_installations_own_names_are_reserved() {
        for reserved in [
            "hodor.example.net",
            "mtls.hodor.example.net",
            "tenants.hodor.example.net",
        ] {
            let refused = TenantHost::make(&verified(reserved), &offer(), None, Actor::System, NOW)
                .expect_err("reserved");
            assert_eq!(refused.code(), "tenant.host_reserved", "{reserved}");
        }
    }

    #[test]
    fn the_issuer_names_the_port_only_when_it_is_not_443() {
        assert_eq!(
            origin_of("login.example.com", 443),
            "https://login.example.com"
        );
        assert_eq!(
            origin_of("login.example.com", 8443),
            "https://login.example.com:8443"
        );
    }

    #[test]
    fn a_removal_says_why() {
        let host = TenantHost::make(
            &verified("login.example.com"),
            &offer(),
            None,
            Actor::System,
            NOW,
        )
        .expect("a host")
        .0;
        for (reason, written) in [
            (HostRemoval::Removed, "removed"),
            (HostRemoval::DomainReleased, "domain_released"),
            (HostRemoval::DomainLost, "domain_lost"),
        ] {
            let event = host.removed(reason);
            assert_eq!(event.event_type(), "tenant.host_removed");
            let value = serde_json::to_value(&event).expect("the event is written");
            assert_eq!(value["reason"], written);
            assert_eq!(value["name"], "login.example.com");
        }
    }
}
