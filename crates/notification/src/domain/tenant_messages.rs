//! What a tenant keeps of its messages: its versions of the templates, its
//! sender, and the previews the console shows.
//!
//! See `docs/architecture/contexts/notification.md`, "A tenant's
//! messages", and Decision 0132.

use crate::domain::language::LanguageTag;
use crate::domain::template::Template;
use crate::domain::template_language::parse;
use hodor_kernel::{Actor, DomainError, Timestamp};
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies a preview the console shows.
    PreviewId
);

/// How long the console's preview of a message is kept.
pub const PREVIEW_LIFETIME: Duration = Duration::minutes(5);
/// The longest display name of a sender.
pub const LONGEST_SENDER_NAME: usize = 100;
/// The longest local part of a sender's address.
pub const LONGEST_LOCAL_PART: usize = 64;

/// A tenant's version of a template in a language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateVersion {
    /// The template.
    pub template: Template,
    /// The language.
    pub language: LanguageTag,
    /// The subject, in the template language.
    pub subject: String,
    /// The body, in the template language.
    pub body: String,
    /// Who saved it.
    pub changed_by: Actor,
    /// When.
    pub changed_at: Timestamp,
}

impl TemplateVersion {
    /// A version checked against the template language and the template's
    /// variables.
    ///
    /// # Errors
    ///
    /// Returns `notification.template_invalid`,
    /// `notification.template_variable_unknown` or
    /// `notification.template_variable_required` when a rule is broken.
    pub fn write(
        template: Template,
        language: LanguageTag,
        subject: &str,
        body: &str,
        changed_by: Actor,
        changed_at: Timestamp,
    ) -> Result<Self, DomainError> {
        check(template, subject, body)?;
        Ok(Self {
            template,
            language,
            subject: subject.to_owned(),
            body: body.to_owned(),
            changed_by,
            changed_at,
        })
    }
}

/// Checks a subject and a body as saving does.
///
/// # Errors
///
/// As [`TemplateVersion::write`].
pub fn check(template: Template, subject: &str, body: &str) -> Result<(), DomainError> {
    let parsed = parse(subject, body)?;
    template.check(&parsed)
}

/// A tenant's sender: the address its messages come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSender {
    /// The name shown before the address.
    pub display_name: String,
    /// The address: a local part, `@`, and one of the tenant's verified
    /// domains, written in lowercase.
    pub address: String,
    /// Who set it.
    pub changed_by: Actor,
    /// When.
    pub changed_at: Timestamp,
}

fn sender_invalid(message: impl Into<String>) -> DomainError {
    DomainError::invalid("notification.sender_invalid", message.into())
}

impl MessageSender {
    /// A sender whose name and address follow their rules. Whether the
    /// tenant holds the domain is asked apart.
    ///
    /// # Errors
    ///
    /// Returns `notification.sender_invalid` for a display name or an
    /// address that breaks its rule.
    pub fn new(
        display_name: &str,
        address: &str,
        changed_by: Actor,
        changed_at: Timestamp,
    ) -> Result<Self, DomainError> {
        let length = display_name.chars().count();
        if length == 0 || length > LONGEST_SENDER_NAME {
            return Err(sender_invalid(format!(
                "a display name is 1 to {LONGEST_SENDER_NAME} characters"
            )));
        }
        if display_name.chars().any(char::is_control) || display_name.trim() != display_name {
            return Err(sender_invalid(
                "a display name has no control character and no space at either end",
            ));
        }
        let (local, domain) = address
            .rsplit_once('@')
            .ok_or_else(|| sender_invalid("an address is a local part, @ and a domain"))?;
        if !dot_atom(local) {
            return Err(sender_invalid(format!(
                "the local part of an address is 1 to {LONGEST_LOCAL_PART} characters of the \
                 dot-atom form, in ASCII, such as no-reply"
            )));
        }
        let domain = domain.to_ascii_lowercase();
        if !domain_name(&domain) {
            return Err(sender_invalid(
                "the domain of the address is not a domain name",
            ));
        }
        Ok(Self {
            display_name: display_name.to_owned(),
            address: format!("{local}@{domain}"),
            changed_by,
            changed_at,
        })
    }

    /// The domain of the address.
    #[must_use]
    pub fn domain(&self) -> &str {
        self.address
            .rsplit_once('@')
            .map_or("", |(_, domain)| domain)
    }
}

/// The dot-atom form of RFC 5322: characters of `atext` in runs separated
/// by single dots.
fn dot_atom(local: &str) -> bool {
    const SPECIALS: &str = "!#$%&'*+/=?^_`{|}~-";
    !local.is_empty()
        && local.len() <= LONGEST_LOCAL_PART
        && local.split('.').all(|run| {
            !run.is_empty()
                && run
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || SPECIALS.contains(c))
        })
}

/// Labels of letters, digits and hyphens, at least two of them.
fn domain_name(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// Why a sender is not used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotInUse {
    /// The tenant no longer holds the domain `verified` or `failing`.
    DomainNotVerified,
    /// `HODOR_MAIL_TENANT_SENDERS` is not `on`.
    NotAllowed,
}

impl NotInUse {
    /// The name it is answered under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DomainNotVerified => "domain_not_verified",
            Self::NotAllowed => "not_allowed",
        }
    }
}

/// A preview the console shows in a frame: its HTML, for the person who
/// asked, for five minutes.
#[derive(Clone, PartialEq, Eq)]
pub struct MessagePreview {
    /// The preview.
    pub id: PreviewId,
    /// Who asked; only they read it.
    pub asked_by: Actor,
    /// The HTML Hodor wrote.
    pub html: String,
    /// When it stops being served.
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for MessagePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessagePreview")
            .field("id", &self.id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(display_name: &str, address: &str) -> Result<MessageSender, DomainError> {
        MessageSender::new(display_name, address, Actor::System, Timestamp::UNIX_EPOCH)
    }

    #[test]
    fn a_sender_has_a_name_and_an_address_of_the_dot_atom_form() {
        let found = sender("Acme", "no-reply@Acme.Example").expect("good");
        assert_eq!(found.address, "no-reply@acme.example");
        assert_eq!(found.domain(), "acme.example");
        assert!(sender("Acme Bank, \"Support\"", "first.last+tag@acme.example").is_ok());
        assert!(
            sender(
                &"n".repeat(100),
                &format!("{}@acme.example", "l".repeat(64))
            )
            .is_ok()
        );
        for (name, address) in [
            ("", "no-reply@acme.example"),
            (" Acme", "no-reply@acme.example"),
            ("Acme\n", "no-reply@acme.example"),
            (&"n".repeat(101), "no-reply@acme.example"),
            ("Acme", "no-reply"),
            ("Acme", "@acme.example"),
            ("Acme", "no..reply@acme.example"),
            ("Acme", ".no-reply@acme.example"),
            ("Acme", "nó-reply@acme.example"),
            ("Acme", "no reply@acme.example"),
            ("Acme", "\"quoted\"@acme.example"),
            ("Acme", &format!("{}@acme.example", "l".repeat(65))),
            ("Acme", "no-reply@localhost"),
            ("Acme", "no-reply@acme..example"),
            ("Acme", "no-reply@-acme.example"),
            ("Acme", "no-reply@[192.0.2.1]"),
            ("Acme", "Acme <no-reply@acme.example>"),
        ] {
            let error = sender(name, address).expect_err(address);
            assert_eq!(
                error.code(),
                "notification.sender_invalid",
                "{name:?} {address:?}"
            );
        }
    }

    #[test]
    fn a_version_is_checked_when_written() {
        let english = LanguageTag::english();
        let write = |body: &str| {
            TemplateVersion::write(
                Template::EmailVerification,
                english.clone(),
                "Confirm",
                body,
                Actor::System,
                Timestamp::UNIX_EPOCH,
            )
        };
        assert!(write("[Confirm]({{link}})").is_ok());
        assert_eq!(
            write("No link.").expect_err("required").code(),
            "notification.template_variable_required"
        );
        assert_eq!(
            write("<p>").expect_err("invalid").code(),
            "notification.template_invalid"
        );
    }
}
