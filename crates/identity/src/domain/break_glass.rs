//! Break-glass accounts: persons a tenant keeps sealed for the day every
//! other way in has failed, every use of whom is recorded and counted.
//!
//! See `docs/architecture/contexts/identity.md`, "Break-glass accounts",
//! and Decision 0117.

use crate::domain::user::{User, UserKind, UserStatus};
use hodor_kernel::{Actor, DomainError, DomainEvent, Timestamp, UserId};
use serde::Serialize;

/// Most persons a tenant marks as break-glass accounts.
pub const MAX_BREAK_GLASS_ACCOUNTS: usize = 10;

/// Longest reason, in characters, once trimmed.
pub const LONGEST_BREAK_GLASS_REASON: usize = 500;

/// How a break-glass account was used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BreakGlassUse {
    /// A sign-in the account completed, wherever it started.
    SignIn,
    /// A step-up of the account's session.
    StepUp,
    /// An access token `hodor-cli admin bootstrap` issued for it.
    AccessToken,
}

impl BreakGlassUse {
    /// The name its event carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignIn => "sign_in",
            Self::StepUp => "step_up",
            Self::AccessToken => "access_token",
        }
    }
}

/// What a break-glass account's mark holds, as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassAccountSnapshot {
    /// The person marked.
    pub user_id: UserId,
    /// Why the tenant keeps the account.
    pub reason: String,
    /// When it was last marked.
    pub marked_at: Timestamp,
    /// Who last marked it.
    pub marked_by: Actor,
    /// How many times it was used since it was last marked.
    pub uses: u32,
    /// The first use since it was last marked.
    pub first_used_at: Option<Timestamp>,
    /// The last use since it was last marked.
    pub last_used_at: Option<Timestamp>,
}

/// The mark of a break-glass account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassAccount {
    snapshot: BreakGlassAccountSnapshot,
}

/// The reason, trimmed, if it keeps the rule.
fn checked_reason(reason: &str) -> Result<String, DomainError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > LONGEST_BREAK_GLASS_REASON {
        return Err(DomainError::invalid(
            "identity.break_glass_reason_invalid",
            "the reason of a break-glass account is 1 to 500 characters",
        ));
    }
    Ok(reason.to_owned())
}

impl BreakGlassAccount {
    /// Marks `user` as a break-glass account, or marks it again: the reason
    /// is replaced and the count of uses starts again from nothing.
    ///
    /// # Errors
    ///
    /// `Invalid` with `identity.break_glass_account_not_a_person` for a
    /// service account or an agent, `NotFound` with
    /// `identity.user_not_found` for a deleted user, and `Invalid` with
    /// `identity.break_glass_reason_invalid` for a reason that breaks its
    /// rule.
    pub fn mark(
        user: &User,
        reason: &str,
        by: Actor,
        now: Timestamp,
    ) -> Result<(Self, BreakGlassEvent), DomainError> {
        if user.status() == UserStatus::Deleted {
            return Err(DomainError::not_found(
                "identity.user_not_found",
                "the user does not exist",
            ));
        }
        if user.kind() != UserKind::Human {
            return Err(DomainError::invalid(
                "identity.break_glass_account_not_a_person",
                "only a person can be a break-glass account",
            ));
        }
        let reason = checked_reason(reason)?;
        let event = BreakGlassEvent::Marked {
            user_id: user.id(),
            reason: reason.clone(),
        };
        let account = Self {
            snapshot: BreakGlassAccountSnapshot {
                user_id: user.id(),
                reason,
                marked_at: now,
                marked_by: by,
                uses: 0,
                first_used_at: None,
                last_used_at: None,
            },
        };
        Ok((account, event))
    }

    /// Counts a use made at `now`.
    #[must_use]
    pub fn used(
        mut self,
        how: BreakGlassUse,
        session_id: Option<String>,
        now: Timestamp,
    ) -> (Self, BreakGlassEvent) {
        let snapshot = &mut self.snapshot;
        snapshot.uses = snapshot.uses.saturating_add(1);
        snapshot.first_used_at.get_or_insert(now);
        snapshot.last_used_at = Some(now);
        let event = BreakGlassEvent::Used {
            user_id: snapshot.user_id,
            how: how.as_str(),
            session_id,
        };
        (self, event)
    }

    /// The event of taking the mark away.
    #[must_use]
    pub const fn unmarked(&self) -> BreakGlassEvent {
        BreakGlassEvent::Unmarked {
            user_id: self.snapshot.user_id,
        }
    }

    /// The person marked.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.snapshot.user_id
    }

    /// Whether it was used since it was last marked.
    #[must_use]
    pub const fn was_used(&self) -> bool {
        self.snapshot.uses > 0
    }

    /// What the mark holds.
    #[must_use]
    pub const fn snapshot(&self) -> &BreakGlassAccountSnapshot {
        &self.snapshot
    }

    /// Rebuilds a mark from storage.
    #[must_use]
    pub const fn from_snapshot(snapshot: BreakGlassAccountSnapshot) -> Self {
        Self { snapshot }
    }
}

/// What happens to break-glass accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum BreakGlassEvent {
    /// A person was marked, or marked again.
    Marked {
        /// The person.
        user_id: UserId,
        /// Why the tenant keeps the account.
        reason: String,
    },
    /// The mark was taken away.
    Unmarked {
        /// The person.
        user_id: UserId,
    },
    /// The account was used.
    Used {
        /// The person.
        user_id: UserId,
        /// `sign_in`, `step_up` or `access_token`.
        how: &'static str,
        /// The session of a sign-in or a step-up.
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
}

impl DomainEvent for BreakGlassEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Marked { .. } => "identity.break_glass_account_marked",
            Self::Unmarked { .. } => "identity.break_glass_account_unmarked",
            Self::Used { .. } => "identity.break_glass_account_used",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::identifier::{IdentifierKind, NormalizedIdentifier};
    use crate::domain::user::Profile;
    use time::Duration;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn person(kind: UserKind) -> User {
        let identifiers = if kind == UserKind::Human {
            vec![
                NormalizedIdentifier::parse(IdentifierKind::Email, "emergency@example.com")
                    .expect("address"),
            ]
        } else {
            Vec::new()
        };
        let profile = Profile {
            display_name: Some("Emergency".to_owned()),
            locale: None,
        };
        User::create(kind, identifiers, profile, true, NOW)
            .expect("user")
            .0
    }

    #[test]
    fn a_person_is_marked_with_a_trimmed_reason_and_no_use() {
        let user = person(UserKind::Human);
        let (account, event) =
            BreakGlassAccount::mark(&user, "  In the safe  ", Actor::System, NOW).expect("marked");
        assert_eq!(account.snapshot().reason, "In the safe");
        assert_eq!(account.snapshot().uses, 0);
        assert!(!account.was_used());
        assert_eq!(event.event_type(), "identity.break_glass_account_marked");
    }

    #[test]
    fn a_workload_is_never_marked() {
        for kind in [UserKind::ServiceAccount, UserKind::Agent] {
            let error = BreakGlassAccount::mark(&person(kind), "reason", Actor::System, NOW)
                .expect_err("not a person");
            assert_eq!(error.code(), "identity.break_glass_account_not_a_person");
        }
    }

    #[test]
    fn a_reason_is_one_to_five_hundred_characters() {
        let user = person(UserKind::Human);
        for reason in ["", "   ", &"a".repeat(501)] {
            let error = BreakGlassAccount::mark(&user, reason, Actor::System, NOW)
                .expect_err("reason breaks its rule");
            assert_eq!(error.code(), "identity.break_glass_reason_invalid");
        }
        assert!(BreakGlassAccount::mark(&user, &"é".repeat(500), Actor::System, NOW).is_ok());
    }

    #[test]
    fn each_use_is_counted_with_the_first_and_the_last() {
        let user = person(UserKind::Human);
        let (account, _) =
            BreakGlassAccount::mark(&user, "reason", Actor::System, NOW).expect("marked");
        let later = NOW + Duration::hours(1);
        let (account, event) =
            account.used(BreakGlassUse::SignIn, Some("session".to_owned()), later);
        let (account, _) = account.used(BreakGlassUse::StepUp, None, later + Duration::minutes(5));
        assert!(account.was_used());
        assert_eq!(account.snapshot().uses, 2);
        assert_eq!(account.snapshot().first_used_at, Some(later));
        assert_eq!(
            account.snapshot().last_used_at,
            Some(later + Duration::minutes(5))
        );
        assert_eq!(event.event_type(), "identity.break_glass_account_used");
        assert_eq!(
            serde_json::to_value(&event).expect("json"),
            serde_json::json!({
                "user_id": user.id(),
                "how": "sign_in",
                "session_id": "session",
            })
        );
    }

    #[test]
    fn marking_again_starts_the_count_from_nothing() {
        let user = person(UserKind::Human);
        let (account, _) =
            BreakGlassAccount::mark(&user, "reason", Actor::System, NOW).expect("marked");
        let (used, _) = account.used(BreakGlassUse::AccessToken, None, NOW);
        assert!(used.was_used());
        let (again, _) = BreakGlassAccount::mark(&user, "sealed again", Actor::System, NOW)
            .expect("marked again");
        assert!(!again.was_used());
        assert_eq!(again.snapshot().first_used_at, None);
    }
}
