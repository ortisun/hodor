//! Support grants: how one platform administrator reads one tenant, for a
//! reason, a time and permissions that only read, once the tenant
//! approved it.
//!
//! See `docs/architecture/contexts/tenant.md`, "Support grants", and
//! Decision 0117.

use hodor_kernel::{Actor, DomainError, DomainEvent, ErrorKind, Timestamp, UserId};
use serde::Serialize;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a support grant, in the header of each read through it
    /// and in the audit log.
    SupportGrantId
);

/// Longest reason, in characters, once trimmed.
pub const LONGEST_SUPPORT_REASON: usize = 1000;

/// Most permissions a grant holds.
pub const MOST_SUPPORT_PERMISSIONS: usize = 21;

/// Fewest minutes a grant lasts once approved.
pub const FEWEST_SUPPORT_MINUTES: u32 = 15;

/// Most minutes a grant lasts once approved.
pub const MOST_SUPPORT_MINUTES: u32 = 480;

/// How long a request waits for the tenant's answer.
pub const SUPPORT_ANSWER_WINDOW: Duration = Duration::hours(24);

/// Longest address of the platform administrator kept with a grant.
pub const LONGEST_REQUESTER: usize = 320;

/// Where a grant is, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportGrantStatus {
    /// Asked, waiting for the tenant's answer.
    Requested,
    /// Approved by the tenant.
    Approved,
    /// Denied by the tenant.
    Denied,
    /// Ended by the tenant or the platform administrator.
    Ended,
}

impl SupportGrantStatus {
    /// The name it is stored under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Ended => "ended",
        }
    }

    /// Reads a stored name.
    ///
    /// # Errors
    ///
    /// `Internal` with `tenant.stored_data_invalid` for another name.
    pub fn from_name(name: &str) -> Result<Self, DomainError> {
        match name {
            "requested" => Ok(Self::Requested),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            "ended" => Ok(Self::Ended),
            _ => Err(DomainError::internal(
                "tenant.stored_data_invalid",
                "the operation could not be completed",
            )
            .with_detail(format!("unknown support grant status `{name}`"))),
        }
    }
}

/// Where a grant is, at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportGrantState {
    /// Waiting for an answer, before its 24 hours.
    Requested,
    /// Approved, before its minutes have passed.
    Active,
    /// Denied.
    Denied,
    /// Ended.
    Ended,
    /// Its time passed, before an answer or after the approval.
    Expired,
}

impl SupportGrantState {
    /// The name the administration interface writes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Active => "active",
            Self::Denied => "denied",
            Self::Ended => "ended",
            Self::Expired => "expired",
        }
    }
}

/// Who ended a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndedBy {
    /// The tenant, or an operator for it.
    Tenant,
    /// The platform administrator, who withdrew it.
    Platform,
}

impl EndedBy {
    /// The name its event carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Platform => "platform",
        }
    }
}

/// What a platform administrator asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportRequest {
    /// The platform administrator, by their identifier in the system
    /// tenant.
    pub requested_by: UserId,
    /// Their primary address there, or empty.
    pub requester: String,
    /// Why.
    pub reason: String,
    /// The permissions, by name. Which permissions only read is the
    /// authorization context's to say, and the caller checks it.
    pub scope: Vec<String>,
    /// How long, once approved.
    pub minutes: u32,
}

/// What a grant holds, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportGrantSnapshot {
    /// Its identifier.
    pub id: SupportGrantId,
    /// The platform administrator who asked, in the system tenant.
    pub requested_by: UserId,
    /// Their primary address when they asked, or empty.
    pub requester: String,
    /// Why.
    pub reason: String,
    /// The permissions, sorted, each once.
    pub scope: Vec<String>,
    /// How long, once approved.
    pub minutes: u32,
    /// When it was asked.
    pub requested_at: Timestamp,
    /// Where it is, as stored.
    pub status: SupportGrantStatus,
    /// Who approved or denied it.
    pub answered_by: Option<Actor>,
    /// When.
    pub answered_at: Option<Timestamp>,
    /// When a request expires, then when the approved grant ends.
    pub expires_at: Timestamp,
    /// Who ended it.
    pub ended_by: Option<Actor>,
    /// When.
    pub ended_at: Option<Timestamp>,
    /// Its version, for optimistic locking.
    pub version: u32,
}

/// A support grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportGrant {
    snapshot: SupportGrantSnapshot,
}

/// Why a read through a grant is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The grant is not in force for this person.
    NotInForce,
    /// It does not hold the permission.
    OutsideScope,
}

impl From<Refusal> for DomainError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NotInForce => not_in_force(),
            Refusal::OutsideScope => DomainError::new(
                ErrorKind::Forbidden,
                "tenant.support_grant_outside_scope",
                "the support grant does not hold the permission of this operation",
            ),
        }
    }
}

/// The one answer for a grant that does not exist here, is another
/// person's, or is not in force.
#[must_use]
pub fn not_in_force() -> DomainError {
    DomainError::new(
        ErrorKind::Forbidden,
        "tenant.support_grant_not_in_force",
        "the support grant is not in force",
    )
}

/// The tenant has no grant with the identifier.
#[must_use]
pub fn support_grant_not_found() -> DomainError {
    DomainError::not_found(
        "tenant.support_grant_not_found",
        "the support grant does not exist",
    )
}

fn invalid_transition(detail: &str) -> DomainError {
    DomainError::conflict(
        "tenant.support_grant_invalid_transition",
        "the support grant is not in a state that allows this",
    )
    .with_detail(detail.to_owned())
}

fn checked_reason(reason: &str) -> Result<String, DomainError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > LONGEST_SUPPORT_REASON {
        return Err(DomainError::invalid(
            "tenant.support_grant_reason_invalid",
            "the reason of a support grant is 1 to 1000 characters",
        ));
    }
    Ok(reason.to_owned())
}

/// The scope sorted, each once, if it is 1 to 20 names of the shape
/// `resource:read`.
fn checked_scope(scope: &[String]) -> Result<Vec<String>, DomainError> {
    let mut scope: Vec<String> = scope.iter().map(|name| name.trim().to_owned()).collect();
    scope.sort();
    scope.dedup();
    let well_formed = scope.iter().all(|name| {
        name.strip_suffix(":read").is_some_and(|resource| {
            !resource.is_empty()
                && resource
                    .chars()
                    .all(|character| character.is_ascii_lowercase() || character == '-')
        })
    });
    if scope.is_empty() || scope.len() > MOST_SUPPORT_PERMISSIONS || !well_formed {
        return Err(scope_invalid());
    }
    Ok(scope)
}

/// The scope breaks its rule.
#[must_use]
pub fn scope_invalid() -> DomainError {
    DomainError::invalid(
        "tenant.support_grant_scope_invalid",
        "the scope of a support grant is 1 to 20 permissions that only read",
    )
}

impl SupportGrant {
    /// A grant asked at `now`.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.support_grant_reason_invalid`,
    /// `tenant.support_grant_scope_invalid` or
    /// `tenant.support_grant_minutes_invalid`.
    pub fn request(
        request: SupportRequest,
        now: Timestamp,
    ) -> Result<(Self, SupportGrantEvent), DomainError> {
        let reason = checked_reason(&request.reason)?;
        let scope = checked_scope(&request.scope)?;
        if !(FEWEST_SUPPORT_MINUTES..=MOST_SUPPORT_MINUTES).contains(&request.minutes) {
            return Err(DomainError::invalid(
                "tenant.support_grant_minutes_invalid",
                "a support grant lasts 15 to 480 minutes",
            ));
        }
        let requester: String = request
            .requester
            .trim()
            .chars()
            .take(LONGEST_REQUESTER)
            .collect();
        let grant = Self {
            snapshot: SupportGrantSnapshot {
                id: SupportGrantId::generate(),
                requested_by: request.requested_by,
                requester,
                reason,
                scope,
                minutes: request.minutes,
                requested_at: now,
                status: SupportGrantStatus::Requested,
                answered_by: None,
                answered_at: None,
                expires_at: now + SUPPORT_ANSWER_WINDOW,
                ended_by: None,
                ended_at: None,
                version: 0,
            },
        };
        let event = SupportGrantEvent::Requested {
            grant_id: grant.id(),
            requested_by: RequestedBy {
                id: grant.snapshot.requested_by,
                name: grant.snapshot.requester.clone(),
            },
            reason: grant.snapshot.reason.clone(),
            scope: grant.snapshot.scope.clone(),
            minutes: grant.snapshot.minutes,
        };
        Ok((grant, event))
    }

    /// Where it is at `now`.
    #[must_use]
    pub fn state_at(&self, now: Timestamp) -> SupportGrantState {
        match self.snapshot.status {
            SupportGrantStatus::Requested if now < self.snapshot.expires_at => {
                SupportGrantState::Requested
            }
            SupportGrantStatus::Approved if now < self.snapshot.expires_at => {
                SupportGrantState::Active
            }
            SupportGrantStatus::Requested | SupportGrantStatus::Approved => {
                SupportGrantState::Expired
            }
            SupportGrantStatus::Denied => SupportGrantState::Denied,
            SupportGrantStatus::Ended => SupportGrantState::Ended,
        }
    }

    /// Approves a grant waiting for an answer: it is in force from `now`
    /// for its minutes.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.support_grant_invalid_transition` unless it
    /// waits for an answer.
    pub fn approve(&mut self, by: Actor, now: Timestamp) -> Result<SupportGrantEvent, DomainError> {
        if self.state_at(now) != SupportGrantState::Requested {
            return Err(invalid_transition(
                "only a grant waiting for an answer is approved",
            ));
        }
        let snapshot = &mut self.snapshot;
        snapshot.status = SupportGrantStatus::Approved;
        snapshot.answered_by = Some(by);
        snapshot.answered_at = Some(now);
        snapshot.expires_at = now + Duration::minutes(i64::from(snapshot.minutes));
        Ok(SupportGrantEvent::Approved {
            grant_id: snapshot.id,
            expires_at: snapshot.expires_at,
        })
    }

    /// Denies a grant waiting for an answer.
    ///
    /// # Errors
    ///
    /// As [`SupportGrant::approve`].
    pub fn deny(&mut self, by: Actor, now: Timestamp) -> Result<SupportGrantEvent, DomainError> {
        if self.state_at(now) != SupportGrantState::Requested {
            return Err(invalid_transition(
                "only a grant waiting for an answer is denied",
            ));
        }
        let snapshot = &mut self.snapshot;
        snapshot.status = SupportGrantStatus::Denied;
        snapshot.answered_by = Some(by);
        snapshot.answered_at = Some(now);
        Ok(SupportGrantEvent::Denied {
            grant_id: snapshot.id,
        })
    }

    /// Ends a grant waiting for an answer or in force, at once.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.support_grant_invalid_transition` for a
    /// grant denied, ended or expired.
    pub fn end(
        &mut self,
        by: Actor,
        side: EndedBy,
        now: Timestamp,
    ) -> Result<SupportGrantEvent, DomainError> {
        if !matches!(
            self.state_at(now),
            SupportGrantState::Requested | SupportGrantState::Active
        ) {
            return Err(invalid_transition(
                "only a grant waiting for an answer or in force is ended",
            ));
        }
        let snapshot = &mut self.snapshot;
        snapshot.status = SupportGrantStatus::Ended;
        snapshot.ended_by = Some(by);
        snapshot.ended_at = Some(now);
        Ok(SupportGrantEvent::Ended {
            grant_id: snapshot.id,
            by: side.as_str(),
        })
    }

    /// Admits a read by `person` that needs `permission`, at `now`.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotInForce`] unless the grant is in force and was asked
    /// by `person`; [`Refusal::OutsideScope`] when it does not hold
    /// `permission`.
    pub fn admit(&self, person: UserId, permission: &str, now: Timestamp) -> Result<(), Refusal> {
        if self.snapshot.requested_by != person || self.state_at(now) != SupportGrantState::Active {
            return Err(Refusal::NotInForce);
        }
        if !self.snapshot.scope.iter().any(|held| held == permission) {
            return Err(Refusal::OutsideScope);
        }
        Ok(())
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> SupportGrantId {
        self.snapshot.id
    }

    /// What it holds.
    #[must_use]
    pub const fn snapshot(&self) -> &SupportGrantSnapshot {
        &self.snapshot
    }

    /// Rebuilds a grant from storage.
    #[must_use]
    pub const fn from_snapshot(snapshot: SupportGrantSnapshot) -> Self {
        Self { snapshot }
    }
}

/// The platform administrator who asked, as an event carries them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestedBy {
    /// Their identifier in the system tenant.
    pub id: UserId,
    /// Their primary address there, or empty.
    pub name: String,
}

/// What happens to support grants, recorded in the tenant they reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SupportGrantEvent {
    /// A platform administrator asked for a grant.
    Requested {
        /// The grant.
        grant_id: SupportGrantId,
        /// Who asked.
        requested_by: RequestedBy,
        /// Why.
        reason: String,
        /// Which permissions.
        scope: Vec<String>,
        /// For how long once approved.
        minutes: u32,
    },
    /// The tenant approved it.
    Approved {
        /// The grant.
        grant_id: SupportGrantId,
        /// When it ends.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// The tenant denied it.
    Denied {
        /// The grant.
        grant_id: SupportGrantId,
    },
    /// It was ended.
    Ended {
        /// The grant.
        grant_id: SupportGrantId,
        /// `tenant` or `platform`.
        by: &'static str,
    },
    /// A read through it was admitted.
    Used {
        /// The grant.
        grant_id: SupportGrantId,
        /// The operation, as the interface writes it: a method and a path
        /// with its parameters named.
        operation: String,
        /// The path read.
        path: String,
    },
}

impl DomainEvent for SupportGrantEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Requested { .. } => "tenant.support_grant_requested",
            Self::Approved { .. } => "tenant.support_grant_approved",
            Self::Denied { .. } => "tenant.support_grant_denied",
            Self::Ended { .. } => "tenant.support_grant_ended",
            Self::Used { .. } => "tenant.support_grant_used",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn asked(scope: &[&str], minutes: u32) -> Result<SupportGrant, DomainError> {
        SupportGrant::request(
            SupportRequest {
                requested_by: UserId::generate(),
                requester: "support@hodor.example".to_owned(),
                reason: "  Ticket 4512  ".to_owned(),
                scope: scope.iter().map(|name| (*name).to_owned()).collect(),
                minutes,
            },
            NOW,
        )
        .map(|(grant, _)| grant)
    }

    fn grant() -> SupportGrant {
        asked(&["users:read", "audit:read", "users:read"], 60).expect("asked")
    }

    #[test]
    fn a_request_keeps_a_trimmed_reason_and_a_sorted_scope_and_waits_a_day() {
        let grant = grant();
        assert_eq!(grant.snapshot().reason, "Ticket 4512");
        assert_eq!(grant.snapshot().scope, vec!["audit:read", "users:read"]);
        assert_eq!(grant.state_at(NOW), SupportGrantState::Requested);
        assert_eq!(
            grant.state_at(NOW + Duration::hours(24)),
            SupportGrantState::Expired
        );
    }

    #[test]
    fn a_request_breaking_a_rule_is_refused() {
        for (scope, minutes, code) in [
            (vec![], 60, "tenant.support_grant_scope_invalid"),
            (
                vec!["users:write"],
                60,
                "tenant.support_grant_scope_invalid",
            ),
            (vec!["users"], 60, "tenant.support_grant_scope_invalid"),
            (vec![":read"], 60, "tenant.support_grant_scope_invalid"),
            (
                vec!["users:read"],
                14,
                "tenant.support_grant_minutes_invalid",
            ),
            (
                vec!["users:read"],
                481,
                "tenant.support_grant_minutes_invalid",
            ),
        ] {
            let error = asked(&scope, minutes).expect_err("refused");
            assert_eq!(error.code(), code, "{scope:?} {minutes}");
        }
        let many: Vec<String> = (0..21)
            .map(|index| format!("r{}:read", "a".repeat(index)))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            asked(&many, 60).expect_err("too many").code(),
            "tenant.support_grant_scope_invalid"
        );
        for reason in ["", "  ", &"a".repeat(1001)] {
            let error = SupportGrant::request(
                SupportRequest {
                    requested_by: UserId::generate(),
                    requester: String::new(),
                    reason: reason.to_owned(),
                    scope: vec!["users:read".to_owned()],
                    minutes: 60,
                },
                NOW,
            )
            .expect_err("reason");
            assert_eq!(error.code(), "tenant.support_grant_reason_invalid");
        }
        assert!(asked(&["users:read"], 15).is_ok());
        assert!(asked(&["users:read"], 480).is_ok());
    }

    #[test]
    fn an_approved_grant_is_in_force_for_its_minutes_from_the_approval() {
        let mut grant = grant();
        let approved_at = NOW + Duration::hours(3);
        grant.approve(Actor::System, approved_at).expect("approved");
        assert_eq!(grant.state_at(approved_at), SupportGrantState::Active);
        assert_eq!(
            grant.state_at(approved_at + Duration::minutes(59)),
            SupportGrantState::Active
        );
        assert_eq!(
            grant.state_at(approved_at + Duration::minutes(60)),
            SupportGrantState::Expired
        );
    }

    #[test]
    fn only_a_waiting_grant_is_answered() {
        let mut expired = grant();
        assert_eq!(
            expired
                .approve(Actor::System, NOW + Duration::hours(25))
                .expect_err("expired")
                .code(),
            "tenant.support_grant_invalid_transition"
        );
        let mut denied = grant();
        denied.deny(Actor::System, NOW).expect("denied");
        assert_eq!(denied.state_at(NOW), SupportGrantState::Denied);
        assert!(denied.approve(Actor::System, NOW).is_err());
        assert!(denied.end(Actor::System, EndedBy::Tenant, NOW).is_err());
        let mut approved = grant();
        approved.approve(Actor::System, NOW).expect("approved");
        assert!(approved.deny(Actor::System, NOW).is_err());
        assert!(approved.approve(Actor::System, NOW).is_err());
    }

    #[test]
    fn a_grant_is_ended_waiting_or_in_force_and_never_again() {
        let mut waiting = grant();
        let event = waiting
            .end(Actor::System, EndedBy::Platform, NOW)
            .expect("withdrawn");
        assert_eq!(waiting.state_at(NOW), SupportGrantState::Ended);
        assert_eq!(event.event_type(), "tenant.support_grant_ended");
        let mut active = grant();
        active.approve(Actor::System, NOW).expect("approved");
        active
            .end(Actor::System, EndedBy::Tenant, NOW)
            .expect("ended");
        assert_eq!(active.state_at(NOW), SupportGrantState::Ended);
        assert!(active.end(Actor::System, EndedBy::Tenant, NOW).is_err());
        assert!(active.approve(Actor::System, NOW).is_err());
    }

    #[test]
    fn only_the_person_who_asked_reads_while_in_force_within_the_scope() {
        let mut grant = grant();
        let person = grant.snapshot().requested_by;
        assert_eq!(
            grant.admit(person, "users:read", NOW),
            Err(Refusal::NotInForce)
        );
        grant.approve(Actor::System, NOW).expect("approved");
        assert_eq!(grant.admit(person, "users:read", NOW), Ok(()));
        assert_eq!(
            grant.admit(UserId::generate(), "users:read", NOW),
            Err(Refusal::NotInForce)
        );
        assert_eq!(
            grant.admit(person, "keys:read", NOW),
            Err(Refusal::OutsideScope)
        );
        assert_eq!(
            grant.admit(person, "users:read", NOW + Duration::minutes(60)),
            Err(Refusal::NotInForce)
        );
        grant
            .end(Actor::System, EndedBy::Tenant, NOW)
            .expect("ended");
        assert_eq!(
            grant.admit(person, "users:read", NOW),
            Err(Refusal::NotInForce)
        );
    }
}
