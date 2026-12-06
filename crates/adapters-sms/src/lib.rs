//! Text message adapter.
//!
//! Implements the notification context's [`TextMessageSender`] twice: for
//! Twilio's Programmable Messaging, and for a relay of the operator's,
//! which speaks to whichever provider the operator has a contract with.
//! Both speak through the kernel's [`HttpClient`] port, which the server and
//! the worker answer with the guarded outbound client. A separate crate so
//! that what text messages need stays out of every binary that sends none.
//!
//! See `docs/architecture/contexts/notification.md`, "The gateway", and
//! Decision 0134.

mod relay;
mod settings;
mod twilio;

pub use relay::RelaySender;
pub use settings::{
    DEFAULT_TWILIO_URL, GatewaySettings, RelaySettings, SettingsError, TwilioOrigin,
    TwilioSettings, text_message_sender,
};
pub use twilio::TwilioSender;

use hodor_kernel::{DomainError, ErrorKind};

/// The text can never be delivered: the gateway said the number cannot
/// receive it. Not tried again.
pub(crate) fn refused(detail: String) -> DomainError {
    DomainError::new(
        ErrorKind::Invalid,
        "notification.text_message_refused",
        "the gateway refused the text message for good",
    )
    .with_detail(detail)
}

/// The gateway did not accept the text this time. Tried again.
pub(crate) fn not_accepted(detail: String) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "notification.text_message_not_accepted",
        "the gateway did not accept the text message",
    )
    .with_detail(detail)
}

/// The gateway could not be reached. Tried again, whatever the outbound
/// client said: a gateway set up wrongly refuses everything, and dropping
/// every text at once would be worse. The detail is the client's code,
/// which never repeats the address.
pub(crate) fn unreachable(error: &DomainError) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "notification.text_message_gateway_unreachable",
        "the text message gateway could not be reached",
    )
    .with_detail(error.code().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_for_good_is_invalid_and_the_others_are_tried_again() {
        assert_eq!(refused("twilio 21211".into()).kind(), ErrorKind::Invalid);
        assert_eq!(
            not_accepted("twilio answered 500".into()).kind(),
            ErrorKind::Unavailable
        );
        let invalid_address =
            DomainError::invalid("http.url_invalid", "the address cannot be called");
        let error = unreachable(&invalid_address);
        assert_eq!(error.kind(), ErrorKind::Unavailable);
        assert_eq!(error.detail(), Some("http.url_invalid"));
    }
}
