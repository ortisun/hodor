//! What happens during sign-ins, as other contexts hear about it.
//!
//! Events never carry the identifier that was typed, an email address, a
//! token, a code, a link or anything about a password.

use crate::domain::flow_version::FlowRef;
use hodor_kernel::{DomainEvent, Timestamp, UserId};
use serde::Serialize;

/// An event of the authentication context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AuthenticationEvent {
    /// A sign-in completed and a session started.
    Succeeded {
        /// Who signed in.
        user_id: UserId,
        /// The session that started, by its identifier.
        session_id: String,
        /// The methods that were satisfied.
        methods: Vec<String>,
        /// Only coarse facts, no address or coordinates.
        #[serde(skip_serializing_if = "Option::is_none")]
        signals: Option<crate::api::RiskSignals>,
    },
    /// A step of a sign-in was rejected.
    Failed {
        /// The step that was rejected.
        step: String,
        /// The user it was attempted for, when the identifier belongs to
        /// someone.
        user_id: Option<UserId>,
    },
    /// An identifier or an address reached its limit of failed attempts.
    LockedOut {
        /// `identifier`, `address`, `text_message_number` or
        /// `text_message_address`.
        subject: &'static str,
        /// When the lockout ends.
        #[serde(with = "time::serde::rfc3339")]
        until: Timestamp,
    },
    /// A person finished registering.
    RegistrationCompleted {
        /// The user that was created.
        user_id: UserId,
    },
    /// A recovery link was sent to a user.
    RecoveryRequested {
        /// Whose password may be chosen anew.
        user_id: UserId,
    },
    /// A person chose a new password with a recovery link.
    PasswordReset {
        /// Whose password it is.
        user_id: UserId,
    },
    /// A person chose a new password in place of a temporary one, during
    /// a sign-in.
    TemporaryPasswordReplaced {
        /// Whose password it is.
        user_id: UserId,
    },
    /// An administrator gave a person a temporary password.
    TemporaryPasswordGiven {
        /// Whose password it is.
        user_id: UserId,
    },
    /// A person changed their own password on the account page.
    PasswordChanged {
        /// Whose password it is.
        user_id: UserId,
    },
    /// A link to make a new address a person's was sent. Never recorded
    /// when the address is another person's.
    EmailChangeRequested {
        /// Whose address would change.
        user_id: UserId,
    },
    /// A person followed the link, and their address was replaced.
    EmailChanged {
        /// Whose address changed.
        user_id: UserId,
    },
    /// A code or a link to sign in was sent to a person.
    EmailSignInSent {
        /// Who may sign in with it.
        user_id: UserId,
        /// `email_code` or `email_link`.
        method: &'static str,
    },
    /// A code by text message was queued for a person. Never carries the
    /// number or the code.
    TextMessageSent {
        /// Whose number it went to.
        user_id: UserId,
        /// `sign_in`, `second_factor` or `phone_verification`.
        purpose: &'static str,
    },
    /// A person put a second factor in use during a sign-in.
    SecondFactorEnrolled {
        /// Whose factor it is.
        user_id: UserId,
        /// `authenticator_application`, `security_key` or `passkey`.
        kind: &'static str,
    },
    /// A version of the tenant's flow was drafted.
    FlowVersionDrafted {
        /// Its number.
        flow_version: u32,
        /// The SHA-256 of its document, in hexadecimal.
        digest: String,
        /// What it was drafted from, if from something.
        drafted_from: Option<FlowRef>,
    },
    /// A draft's document was replaced.
    FlowVersionChanged {
        /// Its number.
        flow_version: u32,
        /// The SHA-256 of its new document, in hexadecimal.
        digest: String,
    },
    /// A draft was removed.
    FlowVersionRemoved {
        /// Its number.
        flow_version: u32,
    },
    /// A version, or the built-in flow, was put in force.
    FlowPublished {
        /// What was put in force.
        published: FlowRef,
        /// The SHA-256 of its document, in hexadecimal; `None` for the
        /// built-in flow.
        digest: Option<String>,
        /// What was in force before.
        previous: FlowRef,
        /// Whether it was a rollback.
        rollback: bool,
        /// How many administrators could not sign in under it.
        locked_out: usize,
    },
    /// A version was put in report-only.
    FlowReportOnlyStarted {
        /// Its number.
        flow_version: u32,
        /// The SHA-256 of its document, in hexadecimal.
        digest: String,
        /// When the run ends.
        #[serde(with = "time::serde::rfc3339")]
        until: Timestamp,
    },
    /// Report-only ended.
    FlowReportOnlyEnded {
        /// The version that was in report-only.
        flow_version: u32,
        /// How many records the run made.
        records: u32,
        /// `stopped`, `expired`, `published` or `full`.
        because: String,
    },
    /// A version was simulated against people of the tenant.
    FlowSimulated {
        /// Its number.
        flow_version: u32,
        /// How many cases.
        cases: usize,
        /// The people named.
        targets: Vec<UserId>,
    },
}

impl DomainEvent for AuthenticationEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Succeeded { .. } => "authentication.succeeded",
            Self::Failed { .. } => "authentication.failed",
            Self::LockedOut { .. } => "authentication.locked_out",
            Self::RegistrationCompleted { .. } => "authentication.registration_completed",
            Self::RecoveryRequested { .. } => "authentication.recovery_requested",
            Self::PasswordReset { .. } => "authentication.password_reset",
            Self::TemporaryPasswordReplaced { .. } => "authentication.temporary_password_replaced",
            Self::TemporaryPasswordGiven { .. } => "authentication.temporary_password_given",
            Self::PasswordChanged { .. } => "authentication.password_changed",
            Self::EmailChangeRequested { .. } => "authentication.email_change_requested",
            Self::EmailChanged { .. } => "authentication.email_changed",
            Self::EmailSignInSent { .. } => "authentication.email_sign_in_sent",
            Self::TextMessageSent { .. } => "authentication.text_message_sent",
            Self::SecondFactorEnrolled { .. } => "authentication.second_factor_enrolled",
            Self::FlowVersionDrafted { .. } => "authentication.flow_version_drafted",
            Self::FlowVersionChanged { .. } => "authentication.flow_version_changed",
            Self::FlowVersionRemoved { .. } => "authentication.flow_version_removed",
            Self::FlowPublished { .. } => "authentication.flow_published",
            Self::FlowReportOnlyStarted { .. } => "authentication.flow_report_only_started",
            Self::FlowReportOnlyEnded { .. } => "authentication.flow_report_only_ended",
            Self::FlowSimulated { .. } => "authentication.flow_simulated",
        }
    }
}
