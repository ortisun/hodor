//! A message ready to hand to a mail server.

/// The address a message comes from, when it is not the installation's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromAddress {
    /// The name shown before the address.
    pub display_name: String,
    /// The address, which is also the envelope's sender.
    pub address: String,
}

/// A message ready to hand to a mail server: sent as
/// `multipart/alternative`, the text first and the HTML second.
#[derive(Clone, PartialEq, Eq)]
pub struct Email {
    /// The address to send to.
    pub recipient: String,
    /// The tenant's sender, or `None` for the installation's address.
    pub from: Option<FromAddress>,
    /// The subject line.
    pub subject: String,
    /// The text alternative.
    pub body: String,
    /// The HTML, a whole document Hodor wrote.
    pub html: String,
}

impl std::fmt::Debug for Email {
    /// The text and the HTML are left out: they may contain a link that is
    /// as good as a token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Email")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}
