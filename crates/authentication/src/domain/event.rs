//! What happens during sign-ins, as other contexts hear about it.
//!
//! Events never carry the identifier that was typed, an email address, a
//! token, a code, a link or anything about a password.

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
        }
    }
}
