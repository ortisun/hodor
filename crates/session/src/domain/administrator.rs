//! The administrator session: the admin console's own record of an
//! administrator's use of it, held beside the person's session.
//!
//! Specified in `docs/architecture/admin-console.md`, "Administrator
//! sessions", and Decision 0115.

use crate::domain::event::SessionEvent;
use crate::domain::session::{Assurance, Session, SessionId, SessionState};
use hodor_kernel::{Timestamp, UserId};
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies an administrator session. Safe to show and to log: it
    /// grants nothing.
    AdministratorSessionId
);

/// What the tenant requires of administrator sessions at the moment of a
/// request: its administrator session policy, read at every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdministratorRequirement {
    /// How long an administrator session lasts without a request of the
    /// console.
    pub idle: Duration,
    /// The least assurance the person's session must have for one to be
    /// in force or to start.
    pub assurance: Assurance,
}

/// The state of an administrator session as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministratorSessionSnapshot {
    /// The administrator session's identifier, new each time one starts.
    pub id: AdministratorSessionId,
    /// The person's session it belongs to.
    pub session_id: SessionId,
    /// Whose it is: the session's user.
    pub user_id: UserId,
    /// When it started.
    pub started_at: Timestamp,
    /// When the console last asked for it, to the nearest 15 seconds.
    pub last_activity_at: Timestamp,
    /// When it ends whatever the activity: 12 hours after it started.
    pub absolute_expires_at: Timestamp,
    /// The assurance of the person's session when it started.
    pub assurance: Assurance,
}

/// The admin console's own record of an administrator's use of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdministratorSession {
    state: AdministratorSessionSnapshot,
}

/// What the console interface may do for a request, as decided by
/// [`AdministratorSession::admit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// The administrator session in force goes on. `changed` says whether
    /// its last activity moved and must be stored.
    Continued {
        /// The administrator session.
        administrator: AdministratorSession,
        /// Whether it needs storing.
        changed: bool,
    },
    /// A new administrator session started, replacing any before it.
    Started {
        /// The new administrator session.
        administrator: AdministratorSession,
        /// `session.administrator_session_started`.
        event: SessionEvent,
    },
    /// None is in force and none may start until the person proves who
    /// they are again.
    ReauthenticationRequired,
}

impl AdministratorSession {
    /// How long an administrator session lasts at most, whatever the
    /// activity: Requirement-Console-01.
    pub const ABSOLUTE: Duration = Duration::hours(12);

    /// How recent a sign-in or a step-up must be for an administrator
    /// session to start: the recent sign-in of the authentication context.
    pub const FRESH_SIGN_IN: Duration = Duration::minutes(5);

    /// Activity closer together than this is not recorded, so that a busy
    /// console does not write at every request.
    pub const ACTIVITY_RESOLUTION: Duration = Duration::seconds(15);

    /// Rebuilds an administrator session from stored state.
    #[must_use]
    pub const fn from_snapshot(state: AdministratorSessionSnapshot) -> Self {
        Self { state }
    }

    /// Its current state, for storage and for reading.
    #[must_use]
    pub const fn snapshot(&self) -> &AdministratorSessionSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> AdministratorSessionId {
        self.state.id
    }

    /// The person's session it belongs to.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.state.session_id
    }

    /// The moment it ends if the console is not used again: the earlier of
    /// the idle limit and its 12 hours.
    #[must_use]
    pub fn ends_at(&self, idle: Duration) -> Timestamp {
        (self.state.last_activity_at + idle).min(self.state.absolute_expires_at)
    }

    /// Whether it is in force at `now` for `session`: the person's session
    /// it belongs to is active, neither of its limits has passed, and the
    /// person's session reaches what the tenant requires. Computed from
    /// the stored times; nothing has to run for it to end.
    #[must_use]
    pub fn in_force_at(
        &self,
        session: &Session,
        requirement: AdministratorRequirement,
        now: Timestamp,
    ) -> bool {
        self.state.session_id == session.id()
            && session.state_at(now) == SessionState::Active
            && now < self.ends_at(requirement.idle)
            && session.snapshot().assurance >= requirement.assurance
    }

    /// Decides what the console interface may do for a request of
    /// `session`, given the administrator session stored for it, if any.
    ///
    /// The one in force goes on, and its activity is recorded at most
    /// every 15 seconds. Otherwise a new one starts only if the person
    /// proved who they are within five minutes, after the one before
    /// ended, and the session reaches what the tenant requires: an ended
    /// administrator session is never revived by the proof it started on.
    #[must_use]
    pub fn admit(
        previous: Option<Self>,
        session: &Session,
        requirement: AdministratorRequirement,
        now: Timestamp,
    ) -> Admission {
        if session.state_at(now) != SessionState::Active {
            return Admission::ReauthenticationRequired;
        }
        if let Some(mut administrator) = previous.clone() {
            if administrator.in_force_at(session, requirement, now) {
                let changed = administrator.record_activity(now);
                return Admission::Continued {
                    administrator,
                    changed,
                };
            }
        }
        let state = session.snapshot();
        let fresh = now - state.signed_in_at < Self::FRESH_SIGN_IN;
        let proven_after_the_end = previous.as_ref().is_none_or(|ended| {
            let ended_at = ended.ends_at(requirement.idle);
            ended.session_id() != session.id() || now < ended_at || state.signed_in_at >= ended_at
        });
        if !fresh || !proven_after_the_end || state.assurance < requirement.assurance {
            return Admission::ReauthenticationRequired;
        }
        let administrator = Self {
            state: AdministratorSessionSnapshot {
                id: AdministratorSessionId::generate(),
                session_id: session.id(),
                user_id: session.user_id(),
                started_at: now,
                last_activity_at: now,
                absolute_expires_at: now + Self::ABSOLUTE,
                assurance: state.assurance,
            },
        };
        let event = SessionEvent::AdministratorSessionStarted {
            administrator_session_id: administrator.id(),
            session_id: session.id(),
            user_id: session.user_id(),
            assurance: state.assurance.as_str(),
        };
        Admission::Started {
            administrator,
            event,
        }
    }

    /// Records that the console asked for it. Returns whether anything
    /// changed and needs storing: nothing does when it was asked for less
    /// than 15 seconds ago.
    fn record_activity(&mut self, now: Timestamp) -> bool {
        if now < self.state.last_activity_at + Self::ACTIVITY_RESOLUTION {
            return false;
        }
        self.state.last_activity_at = now;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::session::{ClientInfo, SessionTimeouts};
    use crate::testing::SequentialRandom;
    use hodor_kernel::random::testing::FakeDigest;

    const START: Timestamp = Timestamp::UNIX_EPOCH;
    const FIFTEEN_MINUTES: AdministratorRequirement = AdministratorRequirement {
        idle: Duration::minutes(15),
        assurance: Assurance::SingleFactor,
    };

    fn session_signed_in_at(at: Timestamp, assurance: Assurance) -> Session {
        let (session, _, _) = Session::start(
            UserId::generate(),
            assurance,
            vec!["password".to_owned()],
            SessionTimeouts {
                idle: Duration::hours(24),
                absolute: Duration::hours(24),
            },
            ClientInfo::default(),
            at,
            &SequentialRandom::default(),
            &FakeDigest,
        )
        .expect("a session");
        session
    }

    fn raised(mut session: Session, at: Timestamp, assurance: Assurance) -> Session {
        session
            .raise(
                &["password".to_owned()],
                assurance,
                at,
                &SequentialRandom::default(),
                &FakeDigest,
            )
            .expect("raised");
        session
    }

    fn started(
        session: &Session,
        requirement: AdministratorRequirement,
        now: Timestamp,
    ) -> AdministratorSession {
        match AdministratorSession::admit(None, session, requirement, now) {
            Admission::Started { administrator, .. } => administrator,
            other => panic!("expected a start, got {other:?}"),
        }
    }

    #[test]
    fn a_fresh_sign_in_starts_one_that_ends_after_12_hours() {
        let session = session_signed_in_at(START, Assurance::SingleFactor);
        let now = START + Duration::minutes(4);
        let Admission::Started {
            administrator,
            event,
        } = AdministratorSession::admit(None, &session, FIFTEEN_MINUTES, now)
        else {
            panic!("a sign-in of four minutes ago starts one");
        };
        let state = administrator.snapshot();
        assert_eq!(state.session_id, session.id());
        assert_eq!(state.user_id, session.user_id());
        assert_eq!(state.started_at, now);
        assert_eq!(state.absolute_expires_at, now + Duration::hours(12));
        assert_eq!(state.assurance, Assurance::SingleFactor);
        assert_eq!(
            hodor_kernel::DomainEvent::event_type(&event),
            "session.administrator_session_started"
        );
    }

    #[test]
    fn a_sign_in_older_than_five_minutes_starts_none() {
        let session = session_signed_in_at(START, Assurance::MultiFactor);
        let now = START + Duration::minutes(5);
        assert_eq!(
            AdministratorSession::admit(None, &session, FIFTEEN_MINUTES, now),
            Admission::ReauthenticationRequired
        );
    }

    #[test]
    fn activity_keeps_it_in_force_and_is_recorded_every_15_seconds() {
        let session = session_signed_in_at(START, Assurance::SingleFactor);
        let administrator = started(&session, FIFTEEN_MINUTES, START);
        let soon = START + Duration::seconds(10);
        let Admission::Continued {
            administrator,
            changed,
        } = AdministratorSession::admit(Some(administrator), &session, FIFTEEN_MINUTES, soon)
        else {
            panic!("in force");
        };
        assert!(!changed, "ten seconds later nothing is written");
        let later = START + Duration::minutes(14);
        let Admission::Continued {
            administrator,
            changed,
        } = AdministratorSession::admit(Some(administrator), &session, FIFTEEN_MINUTES, later)
        else {
            panic!("in force after 14 minutes");
        };
        assert!(changed);
        assert_eq!(administrator.snapshot().last_activity_at, later);
        let much_later = later + Duration::minutes(14);
        assert!(
            administrator.in_force_at(&session, FIFTEEN_MINUTES, much_later),
            "28 minutes after it started, 14 after the last request"
        );
    }

    #[test]
    fn it_ends_after_the_idle_limit_and_the_same_sign_in_does_not_revive_it() {
        let session = session_signed_in_at(START, Assurance::SingleFactor);
        let five_minutes = AdministratorRequirement {
            idle: Duration::minutes(5),
            ..FIFTEEN_MINUTES
        };
        let administrator = started(&session, five_minutes, START + Duration::seconds(10));
        let idle = START + Duration::seconds(10) + Duration::minutes(5);
        assert!(!administrator.in_force_at(&session, five_minutes, idle));
        assert_eq!(
            AdministratorSession::admit(Some(administrator.clone()), &session, five_minutes, idle),
            Admission::ReauthenticationRequired,
            "the sign-in is under five minutes old, and is before the end"
        );
        let stepped_up = raised(
            session,
            idle + Duration::minutes(1),
            Assurance::SingleFactor,
        );
        let Admission::Started {
            administrator: renewed,
            ..
        } = AdministratorSession::admit(
            Some(administrator.clone()),
            &stepped_up,
            five_minutes,
            idle + Duration::minutes(2),
        )
        else {
            panic!("a step-up after the end starts a new one");
        };
        assert_ne!(renewed.id(), administrator.id());
    }

    #[test]
    fn it_ends_12_hours_after_it_started_whatever_the_activity() {
        let mut session = session_signed_in_at(START, Assurance::SingleFactor);
        let mut administrator = started(&session, FIFTEEN_MINUTES, START);
        let mut now = START;
        while now < START + Duration::hours(12) - Duration::minutes(10) {
            now += Duration::minutes(10);
            session = raised(session, now, Assurance::SingleFactor);
            match AdministratorSession::admit(Some(administrator), &session, FIFTEEN_MINUTES, now) {
                Admission::Continued {
                    administrator: going_on,
                    ..
                } => administrator = going_on,
                other => panic!("in force at {now}: {other:?}"),
            }
        }
        let twelve_hours = START + Duration::hours(12);
        assert!(!administrator.in_force_at(&session, FIFTEEN_MINUTES, twelve_hours));
        assert_eq!(
            administrator.ends_at(FIFTEEN_MINUTES.idle),
            twelve_hours,
            "the 12 hours come before the idle limit"
        );
    }

    #[test]
    fn a_shorter_idle_limit_applies_to_one_already_in_force() {
        let session = session_signed_in_at(START, Assurance::SingleFactor);
        let administrator = started(&session, FIFTEEN_MINUTES, START);
        let now = START + Duration::minutes(6);
        assert!(administrator.in_force_at(&session, FIFTEEN_MINUTES, now));
        let five_minutes = AdministratorRequirement {
            idle: Duration::minutes(5),
            ..FIFTEEN_MINUTES
        };
        assert!(!administrator.in_force_at(&session, five_minutes, now));
    }

    #[test]
    fn under_the_rule_only_a_phishing_resistant_session_starts_or_keeps_one() {
        let rule = AdministratorRequirement {
            assurance: Assurance::PhishingResistant,
            ..FIFTEEN_MINUTES
        };
        let session = session_signed_in_at(START, Assurance::MultiFactor);
        let administrator = started(&session, FIFTEEN_MINUTES, START);
        let now = START + Duration::minutes(1);
        assert!(
            !administrator.in_force_at(&session, rule, now),
            "the rule turned on ends the one in force"
        );
        assert_eq!(
            AdministratorSession::admit(Some(administrator.clone()), &session, rule, now),
            Admission::ReauthenticationRequired
        );
        let with_a_key = raised(session, now, Assurance::PhishingResistant);
        assert!(
            administrator.in_force_at(&with_a_key, rule, now),
            "a step-up with a security key meets the rule"
        );
        let fresh = session_signed_in_at(now, Assurance::PhishingResistant);
        let Admission::Started { administrator, .. } =
            AdministratorSession::admit(None, &fresh, rule, now)
        else {
            panic!("a sign-in with a security key starts one");
        };
        assert_eq!(
            administrator.snapshot().assurance,
            Assurance::PhishingResistant
        );
    }

    #[test]
    fn it_ends_with_the_persons_session() {
        let mut session = session_signed_in_at(START, Assurance::SingleFactor);
        let administrator = started(&session, FIFTEEN_MINUTES, START);
        let now = START + Duration::minutes(1);
        session.revoke("signed out", now);
        assert!(!administrator.in_force_at(&session, FIFTEEN_MINUTES, now));
        assert_eq!(
            AdministratorSession::admit(Some(administrator), &session, FIFTEEN_MINUTES, now),
            Admission::ReauthenticationRequired
        );
    }

    #[test]
    fn one_of_another_session_is_not_in_force_for_this_one() {
        let first = session_signed_in_at(START, Assurance::SingleFactor);
        let second = session_signed_in_at(START, Assurance::SingleFactor);
        let administrator = started(&first, FIFTEEN_MINUTES, START);
        assert!(!administrator.in_force_at(&second, FIFTEEN_MINUTES, START));
    }
}
