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
            Self::Started { .. } => "session.started",
            Self::Revoked { .. } => "session.revoked",
            Self::Raised { .. } => "session.raised",
            Self::AdministratorSessionStarted { .. } => "session.administrator_session_started",
        }
    }
}
