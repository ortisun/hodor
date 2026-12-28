//! What happens to sessions, as other contexts hear about it.
//!
//! Events carry identifiers and never a token or its hash.

use crate::domain::administrator::AdministratorSessionId;
use crate::domain::session::SessionId;
use hodor_kernel::{DomainEvent, UserId};
use serde::Serialize;

/// An event of the session context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SessionEvent {
    /// A person explicitly trusted a browser using fresh multi-factor proof.
    DeviceTrusted {
        /// Person who gave trust.
        user_id: UserId,
        /// Device granted trust.
        device_id: crate::api::DeviceId,
        /// Unix time at which trust ends.
        trusted_until: i64,
    },
    /// The person or an administrator forgot a browser.
    DeviceForgotten {
        /// Owner.
        user_id: UserId,
        /// Removed device.
        device_id: crate::api::DeviceId,
    },
    /// A sign-in completed without an available session slot.
    RefusedByLimit {
        /// The authenticated person.
        user_id: UserId,
        /// The number of active sessions allowed.
        maximum: u8,
        /// Methods proved before the request was refused.
        methods: Vec<String>,
    },
    /// A session started.
    Started {
        /// The session.
        session_id: SessionId,
        /// Whose session it is.
        user_id: UserId,
        /// `single_factor`, `multi_factor` or `phishing_resistant`.
        assurance: &'static str,
        /// The methods used to sign in.
        methods: Vec<String>,
    },
    /// A step-up raised a session.
    Raised {
        /// The session.
        session_id: SessionId,
        /// Whose session it is.
        user_id: UserId,
        /// The session's assurance now.
        assurance: &'static str,
        /// The methods the step-up proved.
        methods: Vec<String>,
    },
    /// The admin console started an administrator session beside a
    /// session. Its end is not an event.
    AdministratorSessionStarted {
        /// The administrator session.
        administrator_session_id: AdministratorSessionId,
        /// The person's session it belongs to.
        session_id: SessionId,
        /// Whose it is.
        user_id: UserId,
        /// The session's assurance when it started.
        assurance: &'static str,
    },
    /// A session was ended on purpose.
    Revoked {
        /// The session.
        session_id: SessionId,
        /// Whose session it was.
        user_id: UserId,
        /// Why.
        reason: String,
    },
}

impl DomainEvent for SessionEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::RefusedByLimit { .. } => "session.refused_by_limit",
            Self::DeviceTrusted { .. } => "session.device_trusted",
            Self::DeviceForgotten { .. } => "session.device_forgotten",
            Self::Started { .. } => "session.started",
            Self::Revoked { .. } => "session.revoked",
            Self::Raised { .. } => "session.raised",
            Self::AdministratorSessionStarted { .. } => "session.administrator_session_started",
        }
    }
}
