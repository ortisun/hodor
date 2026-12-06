//! The notification context.
//!
//! Sends messages to people: email, and text messages with a code. Other contexts say what to tell
//! whom; this context writes the message in the person's language and gets
//! it delivered. A message is queued in the transaction of the change that
//! causes it, and delivered later by the worker.
//!
//! The specification is `docs/architecture/contexts/notification.md`; this
//! crate follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::ports::{
        EmailSender, MessageQueue, PendingMessages, TextMessageSender,
    };
    pub use crate::application::service::{
        DeliveryReport, DeliveryService, EnqueueMessage, Notifier, TenantMessagePorts,
        TextMessageCounts,
    };
    pub use crate::domain::email::{Email, FromAddress};
    pub use crate::domain::event::NotificationEvent;
    pub use crate::domain::links::LinkBase;
    pub use crate::domain::message::{
        Locale, MAX_ATTEMPTS, Message, MessageId, MessageSnapshot, MessageStatus, SenderUsed,
        SentWith,
    };
    pub use crate::domain::template::{Channel, Template};
    pub use crate::domain::text_message::TextMessage;

    /// A tenant's messages: `docs/architecture/contexts/notification.md`,
    /// "A tenant's messages".
    pub use crate::application::ports::{
        MessageBrand, MessageBrandRead, MessageSenders, MessageTemplates, SenderDomains,
    };
    pub use crate::application::tenant_messages::{
        MessagePorts, MessageService, Preview, PreviewRequest, SenderRead, TemplateSummary,
        VersionRead,
    };
    pub use crate::domain::language::{LanguageTag, MOST_LANGUAGES, TemplateSource, choose};
    pub use crate::domain::template_language::{LONGEST_BODY, LONGEST_SUBJECT, MOST_LINKS};
    pub use crate::domain::tenant_messages::{
        LONGEST_LOCAL_PART, LONGEST_SENDER_NAME, MessagePreview, MessageSender, NotInUse,
        PREVIEW_LIFETIME, PreviewId, TemplateVersion, check as check_version,
    };
    pub use crate::domain::writing::{Palette, Rgb, Written};
}
