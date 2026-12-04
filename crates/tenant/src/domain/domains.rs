//! Verified domains: a domain a tenant claims, proves with a DNS TXT
//! record holding a token it is given, and keeps proving.
//!
//! See `docs/architecture/contexts/tenant.md`, "Verified domains", and
//! Decision 0123.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{Actor, DomainError, DomainEvent, RandomSource, Timestamp};
use serde::Serialize;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a domain of a tenant, in the interface and the audit
    /// log.
    TenantDomainId
);

/// Most domains a tenant claims, in any state.
pub const MOST_DOMAINS: usize = 50;

/// Longest name of a domain, in characters.
pub const LONGEST_DOMAIN_NAME: usize = 253;

/// Longest label of a name, in characters.
const LONGEST_LABEL: usize = 63;

/// The label the record is published under, before the domain's name.
pub const RECORD_LABEL: &str = "_hodor-challenge";

/// What the record's value starts with, before the token.
pub const RECORD_VALUE_PREFIX: &str = "hodor-domain-verification=";

/// How many random bytes a token holds.
pub const TOKEN_BYTES: usize = 32;

/// How many characters a token is written in: 32 bytes in base64url
/// without padding.
pub const TOKEN_LENGTH: usize = 43;

/// How long after a check that found the record the next is made.
pub const CHECK_INTERVAL: Duration = Duration::hours(24);

/// How long after a check that did not find the record of a domain that
/// was verified the next is made.
pub const RETRY_INTERVAL: Duration = Duration::hours(1);

/// How long a domain whose checks fail stays verified, from the first
/// failure.
pub const GRACE: Duration = Duration::hours(72);

/// The longest a lookup may take.
pub const LOOKUP_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Top-level names under which nothing is claimed.
const REFUSED_SUFFIXES: [&str; 4] = ["localhost", "local", "invalid", "arpa"];

/// The name of a domain, as DNS writes it: lowercased, without a final
/// dot, in ASCII.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName(String);

/// The name breaks its rule.
#[must_use]
pub fn domain_name_invalid() -> DomainError {
    DomainError::invalid(
        "tenant.domain_name_invalid",
        "a domain is a name of two labels or more, as DNS writes it, of at most 253 characters",
    )
}

impl DomainName {
    /// Reads a name given by a person or a program.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.domain_name_invalid` for a name that breaks
    /// a rule of "Names of domains".
    pub fn parse(given: &str) -> Result<Self, DomainError> {
        let trimmed = given.trim();
        let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
        if name.is_empty() || name.len() > LONGEST_DOMAIN_NAME || !name.is_ascii() {
            return Err(domain_name_invalid());
        }
        let name = name.to_ascii_lowercase();
        let labels: Vec<&str> = name.split('.').collect();
        if labels.len() < 2 {
            return Err(domain_name_invalid());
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
        if !well_formed || last.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(domain_name_invalid());
        }
        if REFUSED_SUFFIXES.contains(&last) {
            return Err(domain_name_invalid());
        }
        Ok(Self(name))
    }

    /// Reads a name from storage, where it was kept once read.
    ///
    /// # Errors
    ///
    /// `Internal` with `tenant.stored_data_invalid` for a name that does
    /// not read.
    pub fn from_stored(stored: &str) -> Result<Self, DomainError> {
        Self::parse(stored)
            .ok()
            .filter(|name| name.0 == stored)
            .ok_or_else(|| stored_invalid(&format!("unreadable domain name `{stored}`")))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name the record is published under.
    #[must_use]
    pub fn record_name(&self) -> String {
        format!("{RECORD_LABEL}.{}", self.0)
    }
}

impl std::fmt::Display for DomainName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn stored_invalid(detail: &str) -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "the operation could not be completed",
    )
    .with_detail(detail.to_owned())
}

/// The token a claim's record holds: 32 random bytes, in base64url without
/// padding. Published in DNS, so not a secret, but unguessable, so that
/// only the tenant it was given to can prove the domain with it.
#[derive(Clone, PartialEq, Eq)]
pub struct VerificationToken(String);

impl std::fmt::Debug for VerificationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Kept out of logs all the same: it is the tenant's to publish.
        f.write_str("VerificationToken(..)")
    }
}

impl VerificationToken {
    /// A new token from `random`.
    #[must_use]
    pub fn generate(random: &dyn RandomSource) -> Self {
        let mut bytes = [0_u8; TOKEN_BYTES];
        random.fill(&mut bytes);
        Self(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Reads a token from storage.
    ///
    /// # Errors
    ///
    /// `Internal` with `tenant.stored_data_invalid` for a token that is not
    /// 43 characters of base64url.
    pub fn from_stored(stored: &str) -> Result<Self, DomainError> {
        let readable = stored.len() == TOKEN_LENGTH
            && URL_SAFE_NO_PAD
                .decode(stored)
                .is_ok_and(|bytes| bytes.len() == TOKEN_BYTES);
        if !readable {
            return Err(stored_invalid("unreadable domain token"));
        }
        Ok(Self(stored.to_owned()))
    }

    /// The token, as it is written in the record.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Where a domain is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainStatus {
    /// Claimed and not proved, or lost after its grace.
    Unverified,
    /// The last check found the record.
    Verified,
    /// Verified, and the checks since `failing_since` did not find the
    /// record; still held until its grace ends.
    Failing,
}

impl DomainStatus {
    /// The name it is stored and written under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified => "verified",
            Self::Failing => "failing",
        }
    }

    /// Reads a stored name.
    ///
    /// # Errors
    ///
    /// `Internal` with `tenant.stored_data_invalid` for another name.
    pub fn from_name(name: &str) -> Result<Self, DomainError> {
        match name {
            "unverified" => Ok(Self::Unverified),
            "verified" => Ok(Self::Verified),
            "failing" => Ok(Self::Failing),
            _ => Err(stored_invalid(&format!("unknown domain status `{name}`"))),
        }
    }

    /// Whether a domain in this state is held against other tenants, and
    /// counts as verified for routing and a host.
    #[must_use]
    pub const fn is_held(self) -> bool {
        matches!(self, Self::Verified | Self::Failing)
    }
}

/// What a check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckOutcome {
    /// A TXT record holds the value.
    Found,
    /// The name has no TXT record, or does not exist.
    RecordMissing,
    /// The name has TXT records, none of which holds the value.
    RecordMismatch,
    /// The resolver did not answer in time, or answered with an error.
    LookupFailed,
}

impl CheckOutcome {
    /// Every outcome.
    pub const ALL: [Self; 4] = [
        Self::Found,
        Self::RecordMissing,
        Self::RecordMismatch,
        Self::LookupFailed,
    ];

    /// The name it is stored and written under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::RecordMissing => "record_missing",
            Self::RecordMismatch => "record_mismatch",
            Self::LookupFailed => "lookup_failed",
        }
    }

    /// Reads a stored name.
    ///
    /// # Errors
    ///
    /// `Internal` with `tenant.stored_data_invalid` for another name.
    pub fn from_name(name: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.as_str() == name)
            .ok_or_else(|| stored_invalid(&format!("unknown check outcome `{name}`")))
    }
}

/// What a resolver answered for the TXT records of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxtAnswer {
    /// The name's TXT records, each one's strings joined as they are.
    Records(Vec<String>),
    /// The name has no TXT record, or does not exist.
    NoRecords,
    /// The lookup failed: no answer in time, or an error.
    Failed,
}

/// What a domain holds, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDomainSnapshot {
    /// Its identifier.
    pub id: TenantDomainId,
    /// Its name.
    pub name: DomainName,
    /// The token of its record.
    pub token: VerificationToken,
    /// Where it is.
    pub status: DomainStatus,
    /// Who claimed it.
    pub claimed_by: Actor,
    /// When.
    pub claimed_at: Timestamp,
    /// When it was last proved after being unverified.
    pub verified_at: Option<Timestamp>,
    /// When it was last checked.
    pub checked_at: Option<Timestamp>,
    /// What that check found.
    pub check_outcome: Option<CheckOutcome>,
    /// When the first of the definitive failures in a row was found: the
    /// record missing or not matching.
    pub failing_since: Option<Timestamp>,
    /// When the first of the lookups that failed in a row was made, while
    /// the domain is held.
    pub lookup_failing_since: Option<Timestamp>,
    /// When it lost its verification.
    pub lost_at: Option<Timestamp>,
    /// When the worker checks it next.
    pub next_check_at: Option<Timestamp>,
    /// Until when a worker holds it for a check.
    pub leased_until: Option<Timestamp>,
    /// Its version, for optimistic locking.
    pub version: u32,
}

/// A domain of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDomain {
    snapshot: TenantDomainSnapshot,
}

/// The tenant has no domain with the identifier or the name.
#[must_use]
pub fn domain_not_found() -> DomainError {
    DomainError::not_found("tenant.domain_not_found", "the domain does not exist")
}

/// Another tenant holds the name. Never says which.
#[must_use]
pub fn domain_taken() -> DomainError {
    DomainError::conflict("tenant.domain_taken", "another tenant holds this domain")
}

/// The tenant claimed the name already.
#[must_use]
pub fn domain_already_claimed() -> DomainError {
    DomainError::conflict(
        "tenant.domain_already_claimed",
        "the tenant claimed this domain already",
    )
}

/// The tenant claims as many domains as it may.
#[must_use]
pub fn too_many_domains() -> DomainError {
    DomainError::conflict(
        "tenant.too_many_domains",
        "a tenant claims at most 50 domains",
    )
}

/// The domain changed while it was being changed.
#[must_use]
pub fn domain_changed() -> DomainError {
    DomainError::conflict(
        "tenant.domain_changed",
        "the domain changed while it was being changed; read it again",
    )
}

impl TenantDomain {
    /// A domain claimed at `now` by `actor`, with `token`.
    #[must_use]
    pub fn claim(
        name: DomainName,
        token: VerificationToken,
        actor: Actor,
        now: Timestamp,
    ) -> (Self, TenantDomainEvent) {
        let domain = Self {
            snapshot: TenantDomainSnapshot {
                id: TenantDomainId::generate(),
                name,
                token,
                status: DomainStatus::Unverified,
                claimed_by: actor,
                claimed_at: now,
                verified_at: None,
                checked_at: None,
                check_outcome: None,
                failing_since: None,
                lookup_failing_since: None,
                lost_at: None,
                next_check_at: None,
                leased_until: None,
                version: 0,
            },
        };
        let event = TenantDomainEvent::Claimed {
            domain_id: domain.id(),
            name: domain.snapshot.name.to_string(),
        };
        (domain, event)
    }

    /// A domain as it was stored.
    #[must_use]
    pub const fn from_snapshot(snapshot: TenantDomainSnapshot) -> Self {
        Self { snapshot }
    }

    /// What it holds.
    #[must_use]
    pub const fn snapshot(&self) -> &TenantDomainSnapshot {
        &self.snapshot
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> TenantDomainId {
        self.snapshot.id
    }

    /// Its name.
    #[must_use]
    pub const fn name(&self) -> &DomainName {
        &self.snapshot.name
    }

    /// Where it is.
    #[must_use]
    pub const fn status(&self) -> DomainStatus {
        self.snapshot.status
    }

    /// Its version, for optimistic locking.
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.snapshot.version
    }

    /// The name its record is published under.
    #[must_use]
    pub fn record_name(&self) -> String {
        self.snapshot.name.record_name()
    }

    /// The value its record holds.
    #[must_use]
    pub fn record_value(&self) -> String {
        format!("{RECORD_VALUE_PREFIX}{}", self.snapshot.token.as_str())
    }

    /// What `answer` says of this domain's record.
    #[must_use]
    pub fn outcome_of(&self, answer: &TxtAnswer) -> CheckOutcome {
        match answer {
            TxtAnswer::Failed => CheckOutcome::LookupFailed,
            TxtAnswer::NoRecords => CheckOutcome::RecordMissing,
            TxtAnswer::Records(records) if records.is_empty() => CheckOutcome::RecordMissing,
            TxtAnswer::Records(records) => {
                let value = self.record_value();
                if records.contains(&value) {
                    CheckOutcome::Found
                } else {
                    CheckOutcome::RecordMismatch
                }
            }
        }
    }

    /// Records a check made at `now` that found `outcome`, by an
    /// administrator or the worker, and answers its event when it changed
    /// the domain's state. Ends any lease.
    ///
    /// Only a definitive answer, the record missing or not matching, starts
    /// or ends the grace. A lookup that failed says nothing about who
    /// controls the domain: the domain keeps its state, is checked again
    /// in an hour, and is never lost for it.
    pub fn record_check(
        &mut self,
        outcome: CheckOutcome,
        now: Timestamp,
    ) -> Option<TenantDomainEvent> {
        let state = &mut self.snapshot;
        state.checked_at = Some(now);
        state.check_outcome = Some(outcome);
        state.leased_until = None;
        let name = state.name.to_string();
        let domain_id = state.id;
        if outcome == CheckOutcome::LookupFailed {
            if state.status.is_held() {
                state.lookup_failing_since.get_or_insert(now);
                state.next_check_at = Some(now + RETRY_INTERVAL);
            }
            return None;
        }
        // DNS answered, whatever it said.
        state.lookup_failing_since = None;
        let found = outcome == CheckOutcome::Found;
        match (state.status, found) {
            (DomainStatus::Unverified, true) => {
                state.status = DomainStatus::Verified;
                state.verified_at = Some(now);
                state.failing_since = None;
                state.lost_at = None;
                state.next_check_at = Some(now + CHECK_INTERVAL);
                Some(TenantDomainEvent::Verified { domain_id, name })
            }
            (DomainStatus::Unverified, false) => None,
            (DomainStatus::Verified, true) => {
                state.next_check_at = Some(now + CHECK_INTERVAL);
                None
            }
            (DomainStatus::Verified, false) => {
                state.status = DomainStatus::Failing;
                state.failing_since = Some(now);
                state.next_check_at = Some(now + RETRY_INTERVAL);
                Some(TenantDomainEvent::CheckFailed {
                    domain_id,
                    name,
                    outcome: outcome.as_str(),
                })
            }
            (DomainStatus::Failing, true) => {
                let failing_since = state.failing_since.unwrap_or(now);
                state.status = DomainStatus::Verified;
                state.failing_since = None;
                state.next_check_at = Some(now + CHECK_INTERVAL);
                Some(TenantDomainEvent::CheckRecovered {
                    domain_id,
                    name,
                    failing_since,
                })
            }
            (DomainStatus::Failing, false) => {
                let failing_since = *state.failing_since.get_or_insert(now);
                if now - failing_since < GRACE {
                    state.next_check_at = Some(now + RETRY_INTERVAL);
                    return None;
                }
                state.status = DomainStatus::Unverified;
                state.lost_at = Some(now);
                state.next_check_at = None;
                Some(TenantDomainEvent::VerificationLost {
                    domain_id,
                    name,
                    outcome: outcome.as_str(),
                    failing_since,
                })
            }
        }
    }

    /// Whether the worker should check it at `now`: held, due, and not
    /// held by another worker.
    #[must_use]
    pub fn is_due(&self, now: Timestamp) -> bool {
        let state = &self.snapshot;
        state.status.is_held()
            && state.next_check_at.is_some_and(|due| due <= now)
            && state.leased_until.is_none_or(|until| until <= now)
    }

    /// Holds it for a check by one worker, from `now` until `until`.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.domain_changed` when it is not due.
    pub fn lease(&mut self, now: Timestamp, until: Timestamp) -> Result<(), DomainError> {
        if !self.is_due(now) {
            return Err(domain_changed());
        }
        self.snapshot.leased_until = Some(until);
        Ok(())
    }

    /// Whether the posture reports it: failing, verified and its lookups
    /// failing, or lost and neither verified again nor released.
    #[must_use]
    pub fn needs_attention(&self) -> bool {
        match self.snapshot.status {
            DomainStatus::Failing => true,
            DomainStatus::Unverified => self.snapshot.lost_at.is_some(),
            DomainStatus::Verified => self.snapshot.lookup_failing_since.is_some(),
        }
    }

    /// The event of its release.
    #[must_use]
    pub fn released(&self) -> TenantDomainEvent {
        TenantDomainEvent::Released {
            domain_id: self.id(),
            name: self.snapshot.name.to_string(),
            status: self.snapshot.status.as_str(),
        }
    }
}

/// What happens to a tenant's domains. None carries the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TenantDomainEvent {
    /// A domain was claimed.
    Claimed {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
    },
    /// An unverified domain was proved.
    Verified {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
    },
    /// A check of a verified domain did not find its record, the first of
    /// a run.
    CheckFailed {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
        /// What the check found.
        outcome: &'static str,
    },
    /// A check of a failing domain found its record again.
    CheckRecovered {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
        /// Since when it failed.
        #[serde(with = "time::serde::rfc3339")]
        failing_since: Timestamp,
    },
    /// A failing domain's grace ended.
    VerificationLost {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
        /// What the last check found.
        outcome: &'static str,
        /// Since when it failed.
        #[serde(with = "time::serde::rfc3339")]
        failing_since: Timestamp,
    },
    /// A domain was released.
    Released {
        /// The domain.
        domain_id: TenantDomainId,
        /// Its name.
        name: String,
        /// The state it was in.
        status: &'static str,
    },
}

impl DomainEvent for TenantDomainEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Claimed { .. } => "tenant.domain_claimed",
            Self::Verified { .. } => "tenant.domain_verified",
            Self::CheckFailed { .. } => "tenant.domain_check_failed",
            Self::CheckRecovered { .. } => "tenant.domain_check_recovered",
            Self::VerificationLost { .. } => "tenant.domain_verification_lost",
            Self::Released { .. } => "tenant.domain_released",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::random::testing::CountingRandom;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn name(given: &str) -> DomainName {
        DomainName::parse(given).expect("a name")
    }

    fn claimed() -> TenantDomain {
        let token = VerificationToken::generate(&CountingRandom::default());
        TenantDomain::claim(name("example.com"), token, Actor::System, NOW).0
    }

    fn verified() -> TenantDomain {
        let mut domain = claimed();
        domain.record_check(CheckOutcome::Found, NOW);
        domain
    }

    #[test]
    fn a_name_is_lowercased_and_loses_its_final_dot() {
        assert_eq!(name(" Example.COM. ").as_str(), "example.com");
        assert_eq!(
            name("xn--bcher-kva.example").as_str(),
            "xn--bcher-kva.example"
        );
        assert_eq!(
            name("eu.login.example.co.uk").as_str(),
            "eu.login.example.co.uk"
        );
        assert_eq!(
            name("a1-b.example.com").record_name(),
            "_hodor-challenge.a1-b.example.com"
        );
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest.len(), 253);
        assert_eq!(name(&longest).as_str(), longest);
    }

    #[test]
    fn a_name_that_breaks_a_rule_is_refused() {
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
            "intranet",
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
            let refused = DomainName::parse(given).expect_err(given);
            assert_eq!(refused.code(), "tenant.domain_name_invalid", "{given}");
        }
    }

    #[test]
    fn a_stored_name_reads_only_as_it_was_kept() {
        assert_eq!(
            DomainName::from_stored("example.com").expect("read"),
            name("example.com")
        );
        for stored in ["Example.com", "example.com.", "com"] {
            assert_eq!(
                DomainName::from_stored(stored).expect_err(stored).code(),
                "tenant.stored_data_invalid"
            );
        }
    }

    #[test]
    fn a_token_is_32_random_bytes_in_base64url() {
        let random = CountingRandom::default();
        let first = VerificationToken::generate(&random);
        let second = VerificationToken::generate(&random);
        assert_eq!(first.as_str().len(), TOKEN_LENGTH);
        assert_ne!(first, second);
        assert_eq!(
            VerificationToken::from_stored(first.as_str()).expect("read"),
            first
        );
        assert_eq!(format!("{first:?}"), "VerificationToken(..)");
        for stored in [
            "",
            "short",
            &"=".repeat(43),
            &format!("{}A", first.as_str()),
        ] {
            assert!(VerificationToken::from_stored(stored).is_err(), "{stored}");
        }
    }

    #[test]
    fn a_claim_is_unverified_and_says_what_to_publish() {
        let (domain, event) = TenantDomain::claim(
            name("example.com"),
            VerificationToken::generate(&CountingRandom::default()),
            Actor::System,
            NOW,
        );
        assert_eq!(domain.status(), DomainStatus::Unverified);
        assert_eq!(domain.record_name(), "_hodor-challenge.example.com");
        assert!(
            domain
                .record_value()
                .starts_with("hodor-domain-verification=")
        );
        assert_eq!(
            domain.record_value().len(),
            RECORD_VALUE_PREFIX.len() + TOKEN_LENGTH
        );
        assert_eq!(domain.snapshot().next_check_at, None);
        assert_eq!(event.event_type(), "tenant.domain_claimed");
        let written = serde_json::to_string(&event).expect("JSON");
        assert!(!written.contains(domain.snapshot().token.as_str()));
        assert!(!domain.is_due(NOW + Duration::days(30)));
    }

    #[test]
    fn only_a_record_holding_the_value_exactly_is_found() {
        let domain = claimed();
        let value = domain.record_value();
        let outcome = |answer: TxtAnswer| domain.outcome_of(&answer);
        assert_eq!(
            outcome(TxtAnswer::Records(vec![
                "v=spf1 -all".to_owned(),
                value.clone()
            ])),
            CheckOutcome::Found
        );
        assert_eq!(outcome(TxtAnswer::NoRecords), CheckOutcome::RecordMissing);
        assert_eq!(
            outcome(TxtAnswer::Records(Vec::new())),
            CheckOutcome::RecordMissing
        );
        assert_eq!(outcome(TxtAnswer::Failed), CheckOutcome::LookupFailed);
        for near in [
            format!("{value} "),
            format!("\"{value}\""),
            value.to_uppercase(),
            value.trim_start_matches(RECORD_VALUE_PREFIX).to_owned(),
            format!("{RECORD_VALUE_PREFIX}{}", "A".repeat(TOKEN_LENGTH)),
        ] {
            assert_eq!(
                outcome(TxtAnswer::Records(vec![near.clone()])),
                CheckOutcome::RecordMismatch,
                "{near}"
            );
        }
    }

    #[test]
    fn a_check_that_finds_the_record_verifies_an_unverified_domain() {
        let mut domain = claimed();
        assert_eq!(domain.record_check(CheckOutcome::RecordMissing, NOW), None);
        assert_eq!(domain.status(), DomainStatus::Unverified);
        assert_eq!(
            domain.snapshot().check_outcome,
            Some(CheckOutcome::RecordMissing)
        );
        assert_eq!(domain.snapshot().next_check_at, None);
        assert!(!domain.needs_attention());

        let at = NOW + Duration::minutes(5);
        let event = domain
            .record_check(CheckOutcome::Found, at)
            .expect("an event");
        assert_eq!(event.event_type(), "tenant.domain_verified");
        assert_eq!(domain.status(), DomainStatus::Verified);
        assert_eq!(domain.snapshot().verified_at, Some(at));
        assert_eq!(domain.snapshot().next_check_at, Some(at + CHECK_INTERVAL));
        assert!(domain.status().is_held());
    }

    #[test]
    fn a_verified_domain_fails_for_72_hours_then_is_lost() {
        let mut domain = verified();
        let first = NOW + CHECK_INTERVAL;
        let event = domain
            .record_check(CheckOutcome::RecordMissing, first)
            .expect("the first failure");
        assert_eq!(event.event_type(), "tenant.domain_check_failed");
        assert_eq!(
            serde_json::to_value(&event).expect("JSON")["outcome"],
            "record_missing"
        );
        assert_eq!(domain.status(), DomainStatus::Failing);
        assert!(domain.status().is_held());
        assert!(domain.needs_attention());
        assert_eq!(domain.snapshot().failing_since, Some(first));
        assert_eq!(
            domain.snapshot().next_check_at,
            Some(first + RETRY_INTERVAL)
        );

        // Each definitive failure counts, and none says more until the end.
        let mut at = first;
        for outcome in [CheckOutcome::RecordMismatch, CheckOutcome::RecordMissing] {
            at += Duration::hours(30);
            assert_eq!(domain.record_check(outcome, at), None);
            assert_eq!(domain.status(), DomainStatus::Failing);
        }
        let just_before = first + GRACE - Duration::seconds(1);
        assert_eq!(
            domain.record_check(CheckOutcome::RecordMissing, just_before),
            None
        );

        let end = first + GRACE;
        let lost = domain
            .record_check(CheckOutcome::RecordMismatch, end)
            .expect("the loss");
        assert_eq!(lost.event_type(), "tenant.domain_verification_lost");
        assert_eq!(domain.status(), DomainStatus::Unverified);
        assert!(!domain.status().is_held());
        assert_eq!(domain.snapshot().lost_at, Some(end));
        assert_eq!(domain.snapshot().failing_since, Some(first));
        assert_eq!(domain.snapshot().next_check_at, None);
        assert!(domain.needs_attention());

        // Proving it again clears the loss.
        let again = end + Duration::hours(2);
        let event = domain
            .record_check(CheckOutcome::Found, again)
            .expect("verified");
        assert_eq!(event.event_type(), "tenant.domain_verified");
        assert_eq!(domain.snapshot().lost_at, None);
        assert_eq!(domain.snapshot().failing_since, None);
        assert!(!domain.needs_attention());
    }

    #[test]
    fn a_failing_domain_that_finds_its_record_recovers() {
        let mut domain = verified();
        let first = NOW + CHECK_INTERVAL;
        domain.record_check(CheckOutcome::RecordMismatch, first);
        let back = first + Duration::hours(5);
        let event = domain
            .record_check(CheckOutcome::Found, back)
            .expect("recovered");
        assert_eq!(event.event_type(), "tenant.domain_check_recovered");
        assert_eq!(domain.status(), DomainStatus::Verified);
        assert_eq!(domain.snapshot().failing_since, None);
        assert_eq!(domain.snapshot().verified_at, Some(NOW));
        assert_eq!(domain.snapshot().next_check_at, Some(back + CHECK_INTERVAL));
        // A later failure starts a new grace.
        let later = back + CHECK_INTERVAL;
        assert!(
            domain
                .record_check(CheckOutcome::RecordMissing, later)
                .is_some()
        );
        assert_eq!(domain.snapshot().failing_since, Some(later));
    }

    #[test]
    fn a_failed_lookup_keeps_the_state_and_never_loses_the_domain() {
        // Verified: still verified, checked hourly, shown on the posture.
        let mut domain = verified();
        let first = NOW + CHECK_INTERVAL;
        assert_eq!(domain.record_check(CheckOutcome::LookupFailed, first), None);
        assert_eq!(domain.status(), DomainStatus::Verified);
        assert_eq!(domain.snapshot().lookup_failing_since, Some(first));
        assert_eq!(domain.snapshot().failing_since, None);
        assert_eq!(
            domain.snapshot().next_check_at,
            Some(first + RETRY_INTERVAL)
        );
        assert!(domain.needs_attention());
        let later = first + GRACE * 2;
        assert_eq!(domain.record_check(CheckOutcome::LookupFailed, later), None);
        assert_eq!(domain.status(), DomainStatus::Verified);
        assert_eq!(domain.snapshot().lookup_failing_since, Some(first));

        // The next answer of DNS clears it, and a missing record starts
        // the grace then, not when the lookups started failing.
        let answered = later + RETRY_INTERVAL;
        assert!(
            domain
                .record_check(CheckOutcome::RecordMissing, answered)
                .is_some()
        );
        assert_eq!(domain.status(), DomainStatus::Failing);
        assert_eq!(domain.snapshot().lookup_failing_since, None);
        assert_eq!(domain.snapshot().failing_since, Some(answered));

        // Failing: lookups that fail past the grace lose nothing.
        let past = answered + GRACE * 2;
        assert_eq!(domain.record_check(CheckOutcome::LookupFailed, past), None);
        assert_eq!(domain.status(), DomainStatus::Failing);
        assert_eq!(domain.snapshot().lookup_failing_since, Some(past));
        // The next definitive failure ends the grace that ran meanwhile.
        let lost = domain
            .record_check(CheckOutcome::RecordMissing, past + RETRY_INTERVAL)
            .expect("lost");
        assert_eq!(lost.event_type(), "tenant.domain_verification_lost");
        assert_eq!(domain.snapshot().lookup_failing_since, None);

        // Unverified: a failed lookup is kept as the outcome, and no more.
        assert_eq!(
            domain.record_check(CheckOutcome::LookupFailed, past + GRACE),
            None
        );
        assert_eq!(domain.status(), DomainStatus::Unverified);
        assert_eq!(domain.snapshot().lookup_failing_since, None);
        assert_eq!(domain.snapshot().next_check_at, None);
    }

    #[test]
    fn a_verified_domain_found_again_is_checked_in_a_day() {
        let mut domain = verified();
        let at = NOW + CHECK_INTERVAL;
        assert_eq!(domain.record_check(CheckOutcome::Found, at), None);
        assert_eq!(domain.snapshot().next_check_at, Some(at + CHECK_INTERVAL));
    }

    #[test]
    fn a_lease_is_taken_only_when_due_and_free() {
        let mut domain = verified();
        assert!(!domain.is_due(NOW));
        assert!(domain.lease(NOW, NOW + Duration::seconds(30)).is_err());
        let due = NOW + CHECK_INTERVAL;
        domain
            .lease(due, due + Duration::seconds(30))
            .expect("leased");
        assert!(!domain.is_due(due + Duration::seconds(10)));
        assert!(domain.lease(due, due + Duration::seconds(30)).is_err());
        // A lease that ran out is taken over.
        assert!(domain.is_due(due + Duration::seconds(30)));
        // A check ends the lease.
        domain.record_check(CheckOutcome::Found, due);
        assert_eq!(domain.snapshot().leased_until, None);
    }

    #[test]
    fn releasing_says_the_state_it_was_in() {
        let event = verified().released();
        assert_eq!(event.event_type(), "tenant.domain_released");
        assert_eq!(
            serde_json::to_value(&event).expect("JSON")["status"],
            "verified"
        );
    }

    #[test]
    fn states_and_outcomes_read_back_from_their_names() {
        for status in [
            DomainStatus::Unverified,
            DomainStatus::Verified,
            DomainStatus::Failing,
        ] {
            assert_eq!(
                DomainStatus::from_name(status.as_str()).expect("read"),
                status
            );
        }
        for outcome in CheckOutcome::ALL {
            assert_eq!(
                CheckOutcome::from_name(outcome.as_str()).expect("read"),
                outcome
            );
        }
        assert!(DomainStatus::from_name("pending").is_err());
        assert!(CheckOutcome::from_name("missing").is_err());
    }
}
