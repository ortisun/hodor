//! Text messages: what the queue hands to the installation's text message
//! gateway. See `docs/architecture/contexts/notification.md`, "Text
//! messages".

use crate::domain::message::MessageId;

/// A text message ready to hand to a gateway.
#[derive(Clone, PartialEq, Eq)]
pub struct TextMessage {
    /// The message of the queue it was written from, which a gateway may
    /// name the text by.
    pub message_id: MessageId,
    /// The phone number to send to, in E.164, such as `+5511912345678`.
    pub to: String,
    /// The text, which holds a code.
    pub body: String,
}

impl std::fmt::Debug for TextMessage {
    /// The number and the body are left out: the body holds a code, and
    /// the number is personal data.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TextMessage")
            .field("message_id", &self.message_id)
            .finish_non_exhaustive()
    }
}
