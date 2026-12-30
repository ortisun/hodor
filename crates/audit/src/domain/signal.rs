//! The signals of the security posture the audit log counts, and the
//! records that are administrative changes.
//!
//! See `docs/architecture/contexts/audit.md`, "Administrative changes" and
//! "Counting signals", and Decision 0116.

use crate::domain::record::AuditRecord;
use hodor_kernel::{Actor, Timestamp};

/// The contexts every action of which a sign-in or a session writes.
pub const SELF_SERVICE_CONTEXTS: [&str; 2] = ["authentication", "session"];

/// The actions outside those contexts that a sign-in, a token or a
/// person's own account writes. A new event a person writes about
/// themself is added here with the event.
pub const SELF_SERVICE_ACTIONS: [&str; 30] = [
    "oauth.authorization_code_issued",
    "oauth.access_token_issued",
    "oauth.id_token_issued",
    "oauth.browser_access_token_issued",
    "oauth.client_access_token_issued",
    "oauth.refresh_token_family_started",
    "oauth.refresh_token_rotated",
    "oauth.refresh_token_family_revoked",
    "oauth.access_token_revoked",
    "oauth.token_exchanged",
    "oauth.initial_access_token_used",
    "oauth.consent_given",
    "oauth.consent_refused",
    "oauth.backchannel_authentication_requested",
    "oauth.backchannel_authentication_approved",
    "oauth.backchannel_authentication_denied",
    "oauth.device_authorization_requested",
    "oauth.device_authorization_approved",
    "oauth.device_authorization_denied",
    "oauth.jwt_bearer_token_issued",
    "oauth.jwt_bearer_assertion_refused",
    "credential.password_changed",
    "credential.totp_enrolled",
    "credential.webauthn_registered",
    "credential.recovery_codes_generated",
    "credential.breach_check_unavailable",
    "federation.identity_linked",
    "identity.deletion_requested",
    "identity.deletion_cancelled",
    "identity.personal_data_exported",
];

/// The uses and limits written while something else happens.
const USES_AND_LIMITS: [&str; 3] = [
    "identity.break_glass_account_used",
    "tenant.support_grant_used",
    "tenant.request_limit_reached",
];

/// Whether an action is one a sign-in, a token or a person's own account
/// writes, rather than an administrative change.
#[must_use]
pub fn is_self_service(action: &str) -> bool {
    let context = action
        .split_once('.')
        .map_or(action, |(context, _)| context);
    SELF_SERVICE_CONTEXTS.contains(&context)
        || SELF_SERVICE_ACTIONS.contains(&action)
        || USES_AND_LIMITS.contains(&action)
}

/// Every action that is not an administrative change, for a store that
/// filters by name.
#[must_use]
pub fn self_service_actions() -> Vec<&'static str> {
    SELF_SERVICE_ACTIONS
        .iter()
        .chain(USES_AND_LIMITS.iter())
        .copied()
        .collect()
}

/// Whether a record is an administrative change: its actor a person or a
/// workload, and its action not one of those a sign-in, a token or a
/// person's own account writes.
#[must_use]
pub fn is_administrative(record: &AuditRecord) -> bool {
    matches!(record.actor, Actor::User(_)) && !is_self_service(&record.action)
}

/// A signal of the posture counted from the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Signal {
    /// Sign-ins completed.
    SignInsSucceeded,
    /// Sign-ins refused.
    SignInsFailed,
    /// Identifiers or addresses locked out.
    Lockouts,
    /// Sessions raised by a step-up.
    StepUps,
    /// Refresh token families revoked because a token was used twice.
    RefreshTokenReuse,
}

/// The reason of a refresh token family revoked for a token used twice.
const REUSED: &str = "refresh_token_reused";

impl Signal {
    /// Every signal, in the order the posture lists them.
    pub const ALL: [Self; 5] = [
        Self::SignInsSucceeded,
        Self::SignInsFailed,
        Self::Lockouts,
        Self::StepUps,
        Self::RefreshTokenReuse,
    ];

    /// The name the interface writes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SignInsSucceeded => "sign_ins_succeeded",
            Self::SignInsFailed => "sign_ins_failed",
            Self::Lockouts => "lockouts",
            Self::StepUps => "step_ups",
            Self::RefreshTokenReuse => "refresh_token_reuse",
        }
    }

    /// The action of the records it counts.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::SignInsSucceeded => "authentication.succeeded",
            Self::SignInsFailed => "authentication.failed",
            Self::Lockouts => "authentication.locked_out",
            Self::StepUps => "session.raised",
            Self::RefreshTokenReuse => "oauth.refresh_token_family_revoked",
        }
    }

    /// The `reason` its records must carry, when it counts only some.
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::RefreshTokenReuse => Some(REUSED),
            _ => None,
        }
    }

    /// The signal a record counts for, if any.
    #[must_use]
    pub fn of(record: &AuditRecord) -> Option<Self> {
        Self::of_action(
            &record.action,
            record
                .details
                .get("reason")
                .and_then(|reason| reason.as_str()),
        )
    }

    /// The signal of an action with the `reason` its details carry.
    #[must_use]
    pub fn of_action(action: &str, reason: Option<&str>) -> Option<Self> {
        Self::ALL.into_iter().find(|signal| {
            signal.action() == action && signal.reason().is_none_or(|wanted| reason == Some(wanted))
        })
    }
}

/// How many records of a signal fell in one hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalCount {
    /// The signal.
    pub signal: Signal,
    /// The start of the hour.
    pub hour: Timestamp,
    /// How many.
    pub count: u64,
}

/// The start of the hour of a moment, in UTC.
#[must_use]
pub fn hour_of(moment: Timestamp) -> Timestamp {
    let seconds = moment.unix_timestamp();
    Timestamp::from_unix_timestamp(seconds - seconds.rem_euclid(3600))
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_ins_tokens_and_a_persons_own_account_are_self_service() {
        for action in [
            "authentication.succeeded",
            "authentication.email_change_requested",
            "session.started",
            "session.administrator_session_started",
            "oauth.access_token_issued",
            "oauth.consent_given",
            "oauth.jwt_bearer_token_issued",
            "credential.password_changed",
            "identity.break_glass_account_used",
            "tenant.support_grant_used",
        ] {
            assert!(is_self_service(action), "{action}");
        }
        for action in [
            "identity.user_suspended",
            "oauth.client_created",
            "oauth.assertion_issuer_added",
            "oauth.authorization_details_type_created",
            "oauth.authorization_details_type_removed",
            "oauth.consent_withdrawn",
            "credential.totp_removed",
            "tenant.posture_finding_accepted",
            "authorization.role_assigned",
            "sessions",
        ] {
            assert!(!is_self_service(action), "{action}");
        }
        assert_eq!(self_service_actions().len(), 33);
    }

    #[test]
    fn a_signal_counts_its_action_and_only_the_reason_it_names() {
        assert_eq!(
            Signal::of_action("authentication.failed", None),
            Some(Signal::SignInsFailed)
        );
        assert_eq!(
            Signal::of_action("oauth.refresh_token_family_revoked", Some(REUSED)),
            Some(Signal::RefreshTokenReuse)
        );
        assert_eq!(
            Signal::of_action(
                "oauth.refresh_token_family_revoked",
                Some("revoked_by_client")
            ),
            None
        );
        assert_eq!(Signal::of_action("session.started", None), None);
        let names: Vec<&str> = Signal::ALL.into_iter().map(Signal::name).collect();
        assert_eq!(
            names,
            [
                "sign_ins_succeeded",
                "sign_ins_failed",
                "lockouts",
                "step_ups",
                "refresh_token_reuse"
            ]
        );
    }

    #[test]
    fn an_hour_starts_on_the_hour() {
        let moment = Timestamp::UNIX_EPOCH + time::Duration::seconds(7_384);
        assert_eq!(
            hour_of(moment),
            Timestamp::UNIX_EPOCH + time::Duration::hours(2)
        );
        assert_eq!(hour_of(hour_of(moment)), hour_of(moment));
    }
}
