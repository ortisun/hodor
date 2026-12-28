//! What happens to messages, and to a tenant's versions and sender, as
//! other contexts hear about it.
//!
//! Events about messages carry the message's identifier, its template and
//! its status, and once it is sent which version and which address were
//! used. They never carry the recipient or the variables.

use crate::domain::message::MessageId;
use hodor_kernel::DomainEvent;
use serde::Serialize;

/// An event of the notification context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NotificationEvent {
    /// The mail server, or the text message gateway, accepted a message.
    MessageSent {
        /// The message.
        message_id: MessageId,
        /// Which message it was.
        template: &'static str,
        /// `email` or `text_message`.
        channel: &'static str,
        /// For an email, the tag of the version used.
        #[serde(skip_serializing_if = "Option::is_none")]
        language: Option<String>,
        /// For an email, `tenant` or `built_in`: whose version it was.
        #[serde(skip_serializing_if = "Option::is_none")]
        template_source: Option<&'static str>,
        /// For an email, `tenant` or `installation`: whose address it went
        /// from.
        #[serde(skip_serializing_if = "Option::is_none")]
        sender: Option<&'static str>,
    },
    /// A message failed for good or expired.
    MessageFailed {
        /// The message.
        message_id: MessageId,
        /// Which message it was.
        template: &'static str,
        /// `failed` or `expired`.
        status: &'static str,
    },
    /// A tenant's version of a template was saved.
    TemplateChanged {
        /// The template.
        template: &'static str,
        /// The tag of its language.
        language: String,
        /// The subject saved.
        subject: String,
        /// The body saved.
        body: String,
    },
    /// A tenant's version of a template was removed.
    TemplateRemoved {
        /// The template.
        template: &'static str,
        /// The tag of its language.
        language: String,
    },
    /// The tenant's sender was set or replaced.
    SenderChanged {
        /// Its display name.
        display_name: String,
        /// Its address.
        address: String,
    },
    /// The tenant's sender was removed.
    SenderRemoved {},
}

impl DomainEvent for NotificationEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::MessageSent { .. } => "notification.message_sent",
            Self::MessageFailed { .. } => "notification.message_failed",
            Self::TemplateChanged { .. } => "notification.template_changed",
            Self::TemplateRemoved { .. } => "notification.template_removed",
            Self::SenderChanged { .. } => "notification.sender_changed",
            Self::SenderRemoved {} => "notification.sender_removed",
        }
    }
}
