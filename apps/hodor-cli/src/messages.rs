//! A tenant's messages, from the command line: `hodor-cli tenant
//! message-template` and `hodor-cli tenant message-sender`. Specified in
//! `docs/architecture/contexts/notification.md`, "Command-line tool", and
//! Decision 0132.

use hodor_adapters_postgres::{
    Database, PgMessageBrand, PgMessageSenders, PgMessageTemplates, PgSenderDomains,
};
use hodor_kernel::{Caller, DomainError, SystemClock, TenantContext};
use hodor_notification::api::{
    LinkBase, MessagePorts, MessageService, NotInUse, PreviewRequest, SenderRead,
};
use std::path::Path;
use std::sync::Arc;

/// The use cases of a tenant's messages. `senders_allowed` is
/// `HODOR_MAIL_TENANT_SENDERS`.
pub(crate) fn service(database: &Database, senders_allowed: bool) -> MessageService {
    MessageService::new(
        MessagePorts {
            units_of_work: Arc::new(database.clone()),
            templates: Arc::new(PgMessageTemplates),
            senders: Arc::new(PgMessageSenders),
            brand: Arc::new(PgMessageBrand),
            domains: Arc::new(PgSenderDomains),
            clock: Arc::new(SystemClock),
        },
        senders_allowed,
    )
}

/// What `tenant message-template` was asked to do.
#[derive(Debug)]
pub(crate) enum TemplateChange {
    /// Print the version.
    Read,
    /// Save a version, or with a folder, write its preview there.
    Write {
        subject: String,
        body: std::path::PathBuf,
        preview: Option<std::path::PathBuf>,
        public_url: String,
    },
    /// Remove the tenant's version.
    Remove,
}

fn unreadable(what: &Path, error: &std::io::Error) -> DomainError {
    DomainError::invalid(
        "notification.template_invalid",
        format!("the file {} could not be read: {error}", what.display()),
    )
}

fn unwritable(what: &Path, error: &std::io::Error) -> DomainError {
    DomainError::internal(
        "notification.preview_unwritable",
        format!("the preview could not be written in {}", what.display()),
    )
    .with_detail(error.to_string())
}

/// Reads, saves, previews or removes a version of a template.
pub(crate) async fn template(
    service: &MessageService,
    tenant: &TenantContext,
    slug: &str,
    template: &str,
    language: &str,
    change: TemplateChange,
    caller: Caller,
) -> Result<String, DomainError> {
    match change {
        TemplateChange::Read => {
            let read = service.read(tenant, template, language).await?;
            Ok(format!(
                "{} {} {}\n{}\n\n{}",
                read.template.key(),
                read.language,
                read.source.as_str(),
                read.subject,
                read.body.trim_end_matches('\n'),
            ))
        }
        TemplateChange::Write {
            subject,
            body,
            preview,
            public_url,
        } => {
            let text = std::fs::read_to_string(&body).map_err(|error| unreadable(&body, &error))?;
            if let Some(folder) = preview {
                let base = LinkBase::installation(&public_url, slug);
                let written = service
                    .preview(
                        tenant,
                        PreviewRequest {
                            template,
                            language,
                            subject: &subject,
                            body: &text,
                            base: &base,
                            keep_for: None,
                        },
                    )
                    .await?;
                std::fs::create_dir_all(&folder).map_err(|error| unwritable(&folder, &error))?;
                for (name, contents) in [
                    ("subject.txt", &written.subject),
                    ("message.html", &written.html),
                    ("message.txt", &written.text),
                ] {
                    let file = folder.join(name);
                    std::fs::write(&file, contents).map_err(|error| unwritable(&file, &error))?;
                }
                return Ok(format!(
                    "{template} {} previewed in {}",
                    normalized(language),
                    folder.display()
                ));
            }
            let saved = service
                .save(tenant, template, language, &subject, &text, caller)
                .await?;
            Ok(format!("{} {} saved", saved.template.key(), saved.language))
        }
        TemplateChange::Remove => {
            service.remove(tenant, template, language, caller).await?;
            Ok(format!("{template} {} removed", normalized(language)))
        }
    }
}

/// The language as Hodor writes it, or as given when it is no tag.
fn normalized(language: &str) -> String {
    hodor_notification::api::LanguageTag::parse(language)
        .map_or_else(|_| language.to_owned(), |tag| tag.to_string())
}

/// What `tenant message-sender` was asked to do.
#[derive(Debug)]
pub(crate) enum SenderChange {
    /// Print the sender.
    Read,
    /// Set it.
    Set {
        display_name: String,
        address: String,
    },
    /// Remove it.
    Remove,
}

/// `<slug> message-sender <display name> <address> <in use or why not>`.
fn sender_line(slug: &str, read: &SenderRead) -> String {
    let use_of = match read.not_in_use {
        None => "in use",
        Some(NotInUse::DomainNotVerified) => "not in use: domain not verified",
        Some(NotInUse::NotAllowed) => "not in use: not allowed",
    };
    format!(
        "{slug} message-sender {} {} {use_of}",
        read.sender.display_name, read.sender.address
    )
}

/// Reads, sets or removes the tenant's sender.
pub(crate) async fn sender(
    service: &MessageService,
    tenant: &TenantContext,
    slug: &str,
    change: SenderChange,
    caller: Caller,
) -> Result<String, DomainError> {
    match change {
        SenderChange::Read => match service.sender(tenant).await {
            Ok(read) => Ok(sender_line(slug, &read)),
            Err(error) if error.code() == "notification.sender_not_found" => {
                Ok(format!("{slug} message-sender none"))
            }
            Err(error) => Err(error),
        },
        SenderChange::Set {
            display_name,
            address,
        } => {
            let read = service
                .set_sender(tenant, &display_name, &address, caller)
                .await?;
            Ok(sender_line(slug, &read))
        }
        SenderChange::Remove => {
            service.remove_sender(tenant, caller).await?;
            Ok(format!("{slug} message-sender none"))
        }
    }
}
