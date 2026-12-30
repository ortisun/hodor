//! What the notification context needs from storage, from a mail server,
//! and from the tenant context.

use crate::domain::email::Email;
use crate::domain::language::LanguageTag;
use crate::domain::message::{Message, MessageId};
use crate::domain::template::Template;
use crate::domain::tenant_messages::{MessagePreview, MessageSender, PreviewId, TemplateVersion};
use crate::domain::text_message::TextMessage;
use crate::domain::writing::Palette;
use hodor_kernel::{DomainError, TenantId, Timestamp, UnitOfWork};

/// Stores the messages of a tenant. Every method works inside the tenant
/// the unit of work is bound to.
#[async_trait::async_trait]
pub trait MessageQueue: Send + Sync {
    /// Stores a new message.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(&self, uow: &mut dyn UnitOfWork, message: &Message) -> Result<(), DomainError>;

    /// Takes a pending message of the tenant for delivery. Until the unit
    /// of work ends, nobody else can take it. Finds nothing if the tenant
    /// has no such message, if it is no longer pending, or if someone else
    /// has taken it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: MessageId,
    ) -> Result<Option<Message>, DomainError>;

    /// Stores what delivery did to a message.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such message.
    async fn update(&self, uow: &mut dyn UnitOfWork, message: &Message) -> Result<(), DomainError>;
}

/// Finds work across tenants. The one port of this context that is not
/// bound to a tenant; only the worker is given it.
#[async_trait::async_trait]
pub trait PendingMessages: Send + Sync {
    /// Returns up to `limit` pending messages whose next try is due at
    /// `now`, the longest waiting first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, MessageId)>, DomainError>;
}

/// Hands a written message to a mail server.
#[async_trait::async_trait]
pub trait EmailSender: Send + Sync {
    /// Sends the message. Success means the mail server accepted it.
    ///
    /// # Errors
    ///
    /// Returns an error of the kind `Invalid` if the message can never be
    /// sent, for example because its recipient cannot be addressed; it is
    /// not tried again. Returns any other error if the mail server refused
    /// the message or could not be reached; it is tried again later. The
    /// error's detail is kept for operators.
    async fn send(&self, email: &Email) -> Result<(), DomainError>;
}

/// Hands a written text message to the installation's text message
/// gateway. Implemented by the `adapters-sms` crate.
#[async_trait::async_trait]
pub trait TextMessageSender: Send + Sync {
    /// The gateway's name, as the metric of texts sent labels it: `twilio`
    /// or `http`.
    fn provider(&self) -> &'static str;

    /// Sends the text. Success means the gateway accepted it.
    ///
    /// # Errors
    ///
    /// Returns an error of the kind `Invalid` if the text can never be
    /// sent, for example because the number cannot receive texts; it is
    /// not tried again. Returns any other error if the gateway refused it
    /// or could not be reached; it is tried again later. The error's
    /// detail is kept for operators, and never holds the number or the
    /// body.
    async fn send(&self, text: &TextMessage) -> Result<(), DomainError>;
}

/// Stores a tenant's versions of the templates and the console's previews.
/// Every method works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait MessageTemplates: Send + Sync {
    /// Every template and language the tenant wrote a version of, in order
    /// of template and tag.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn written(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<(Template, LanguageTag)>, DomainError>;

    /// The tenant's versions of one template, in every language.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn versions_of(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
    ) -> Result<Vec<TemplateVersion>, DomainError>;

    /// The tenant's version of a template in a language, if it wrote one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<Option<TemplateVersion>, DomainError>;

    /// Stores a version, replacing the one of the same template and
    /// language.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &TemplateVersion,
    ) -> Result<(), DomainError>;

    /// Removes a version. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<bool, DomainError>;

    /// Keeps a preview for the console.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn keep_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        preview: &MessagePreview,
    ) -> Result<(), DomainError>;

    /// A preview kept, if it is the tenant's and has not expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PreviewId,
        now: Timestamp,
    ) -> Result<Option<MessagePreview>, DomainError>;
}

/// Stores a tenant's sender, at most one.
#[async_trait::async_trait]
pub trait MessageSenders: Send + Sync {
    /// The tenant's sender, if it names one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<MessageSender>, DomainError>;

    /// Stores the sender, replacing the one before.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        sender: &MessageSender,
    ) -> Result<(), DomainError>;

    /// Removes the sender. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(&self, uow: &mut dyn UnitOfWork) -> Result<bool, DomainError>;
}

/// What a message shows of its tenant's brand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageBrandRead {
    /// The tenant's name.
    pub name: String,
    /// The language messages fall back to before English.
    pub default_language: Option<LanguageTag>,
    /// The light appearance of the tenant's theme, or none for Hodor's.
    pub palette: Option<Palette>,
}

/// Reads the tenant's name, default language and theme. Answered by the
/// tenant context.
#[async_trait::async_trait]
pub trait MessageBrand: Send + Sync {
    /// The brand of the tenant of the unit of work: an empty name, no
    /// default language and no palette when the tenant has no row.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn brand(&self, uow: &mut dyn UnitOfWork) -> Result<MessageBrandRead, DomainError>;
}

/// Says whether the tenant holds a domain. Answered by the tenant context
/// from the verified domains.
#[async_trait::async_trait]
pub trait SenderDomains: Send + Sync {
    /// Whether the tenant of the unit of work holds `domain`, written in
    /// lowercase, `verified` or `failing`. A domain another tenant holds is
    /// answered as one nobody holds.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn holds(&self, uow: &mut dyn UnitOfWork, domain: &str) -> Result<bool, DomainError>;
}
