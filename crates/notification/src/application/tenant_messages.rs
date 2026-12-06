//! The use cases of a tenant's messages: its versions of the templates,
//! their preview, and its sender.
//!
//! See `docs/architecture/contexts/notification.md`, "A tenant's
//! messages", and Decision 0132.

use crate::application::ports::{MessageBrand, MessageSenders, MessageTemplates, SenderDomains};
use crate::domain::event::NotificationEvent;
use crate::domain::language::{LanguageTag, MOST_LANGUAGES, TemplateSource};
use crate::domain::links::LinkBase;
use crate::domain::template::Template;
use crate::domain::template_language::parse;
use crate::domain::tenant_messages::{
    MessagePreview, MessageSender, NotInUse, PREVIEW_LIFETIME, PreviewId, TemplateVersion,
};
use crate::domain::writing::{Layout, Palette, write};
use hodor_kernel::{
    Actor, Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, Timestamp,
    UnitOfWork, UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::Duration;

/// A template as an administrator lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateSummary {
    /// The template.
    pub template: Template,
    /// The languages of the tenant's versions, in order of tag.
    pub languages: Vec<LanguageTag>,
}

/// A version as an administrator reads it: the tenant's, or Hodor's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRead {
    /// The template.
    pub template: Template,
    /// The language.
    pub language: LanguageTag,
    /// Whose it is.
    pub source: TemplateSource,
    /// The subject, in the template language.
    pub subject: String,
    /// The body, in the template language.
    pub body: String,
    /// When the tenant saved it; `None` for Hodor's own.
    pub changed_at: Option<Timestamp>,
}

/// A version written with sample values.
#[derive(Clone, PartialEq, Eq)]
pub struct Preview {
    /// The subject.
    pub subject: String,
    /// The text alternative.
    pub text: String,
    /// The HTML.
    pub html: String,
    /// The preview kept for the console, when it asked for one.
    pub kept: Option<PreviewId>,
}

impl std::fmt::Debug for Preview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Preview")
            .field("subject", &self.subject)
            .field("kept", &self.kept)
            .finish_non_exhaustive()
    }
}

/// The tenant's sender, and whether messages go from it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderRead {
    /// The sender.
    pub sender: MessageSender,
    /// Why it is not used now, or `None` while it is.
    pub not_in_use: Option<NotInUse>,
}

impl SenderRead {
    /// Whether messages go from it now.
    #[must_use]
    pub const fn in_use(&self) -> bool {
        self.not_in_use.is_none()
    }
}

/// The ports of a tenant's messages.
#[derive(Clone)]
pub struct MessagePorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The tenant's versions and the console's previews.
    pub templates: Arc<dyn MessageTemplates>,
    /// The tenant's sender.
    pub senders: Arc<dyn MessageSenders>,
    /// The tenant's name, default language and theme.
    pub brand: Arc<dyn MessageBrand>,
    /// Whether the tenant holds a domain.
    pub domains: Arc<dyn SenderDomains>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for MessagePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessagePorts").finish_non_exhaustive()
    }
}

/// The use cases of a tenant's messages.
#[derive(Clone, Debug)]
pub struct MessageService {
    ports: MessagePorts,
    senders_allowed: bool,
}

fn template_not_found() -> DomainError {
    DomainError::not_found(
        "notification.template_not_found",
        "the tenant has no version of this template in this language, and Hodor has none",
    )
}

fn sender_not_found() -> DomainError {
    DomainError::not_found(
        "notification.sender_not_found",
        "the tenant names no sender",
    )
}

impl MessageService {
    /// Wires the use cases to their ports. `senders_allowed` is
    /// `HODOR_MAIL_TENANT_SENDERS`.
    #[must_use]
    pub const fn new(ports: MessagePorts, senders_allowed: bool) -> Self {
        Self {
            ports,
            senders_allowed,
        }
    }

    /// Every template of email, with the languages of the tenant's versions.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(&self, context: &TenantContext) -> Result<Vec<TemplateSummary>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(context).await?;
        let written = self.ports.templates.written(uow.as_mut()).await?;
        Ok(Template::written_by_tenants()
            .map(|template| {
                let mut languages: Vec<LanguageTag> = written
                    .iter()
                    .filter(|(of, _)| *of == template)
                    .map(|(_, language)| language.clone())
                    .collect();
                languages.sort();
                TemplateSummary {
                    template,
                    languages,
                }
            })
            .collect())
    }

    /// The tenant's version of a template in a language, or Hodor's own in
    /// exactly that language.
    ///
    /// # Errors
    ///
    /// `notification.unknown_template`, `notification.language_invalid`,
    /// and `notification.template_not_found` when neither exists.
    pub async fn read(
        &self,
        context: &TenantContext,
        template: &str,
        language: &str,
    ) -> Result<VersionRead, DomainError> {
        let template = Template::named(template)?;
        let language = LanguageTag::parse(language)?;
        let mut uow = self.ports.units_of_work.begin(context).await?;
        if let Some(version) = self
            .ports
            .templates
            .find(uow.as_mut(), template, &language)
            .await?
        {
            return Ok(read_of(version));
        }
        let (subject, body) = template
            .built_in(&language)
            .ok_or_else(template_not_found)?;
        Ok(VersionRead {
            template,
            language,
            source: TemplateSource::BuiltIn,
            subject: subject.to_owned(),
            body: body.to_owned(),
            changed_at: None,
        })
    }

    /// Saves the tenant's version, replacing the one before, and records
    /// `notification.template_changed`.
    ///
    /// # Errors
    ///
    /// `notification.unknown_template`, `notification.language_invalid`,
    /// a rule of the template language or of the template's variables, and
    /// `notification.too_many_languages` for an eleventh language.
    pub async fn save(
        &self,
        context: &TenantContext,
        template: &str,
        language: &str,
        subject: &str,
        body: &str,
        caller: Caller,
    ) -> Result<VersionRead, DomainError> {
        let template = Template::named(template)?;
        let language = LanguageTag::parse(language)?;
        let version = TemplateVersion::write(
            template,
            language.clone(),
            subject,
            body,
            caller.actor,
            self.ports.clock.now(),
        )?;
        let mut uow = self.ports.units_of_work.begin(context).await?;
        let written = self.ports.templates.written(uow.as_mut()).await?;
        let mut languages: Vec<&LanguageTag> = written.iter().map(|(_, tag)| tag).collect();
        languages.sort();
        languages.dedup();
        if !languages.contains(&&language) && languages.len() >= MOST_LANGUAGES {
            return Err(DomainError::conflict(
                "notification.too_many_languages",
                format!(
                    "the tenant writes in {MOST_LANGUAGES} languages already; remove the versions \
                     of one before writing in another"
                ),
            ));
        }
        self.ports.templates.put(uow.as_mut(), &version).await?;
        record(
            uow.as_mut(),
            self.ports.clock.as_ref(),
            caller,
            &NotificationEvent::TemplateChanged {
                template: template.key(),
                language: language.to_string(),
                subject: version.subject.clone(),
                body: version.body.clone(),
            },
        )?;
        uow.commit().await?;
        Ok(read_of(version))
    }

    /// Removes the tenant's version, and records
    /// `notification.template_removed`.
    ///
    /// # Errors
    ///
    /// `notification.unknown_template`, `notification.language_invalid`,
    /// and `notification.template_not_found` when the tenant has none.
    pub async fn remove(
        &self,
        context: &TenantContext,
        template: &str,
        language: &str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let template = Template::named(template)?;
        let language = LanguageTag::parse(language)?;
        let mut uow = self.ports.units_of_work.begin(context).await?;
        if !self
            .ports
            .templates
            .remove(uow.as_mut(), template, &language)
            .await?
        {
            return Err(template_not_found());
        }
        record(
            uow.as_mut(),
            self.ports.clock.as_ref(),
            caller,
            &NotificationEvent::TemplateRemoved {
                template: template.key(),
                language: language.to_string(),
            },
        )?;
        uow.commit().await
    }

    /// Writes a version that is not saved with sample values. Records
    /// nothing. With `keep_for`, keeps the HTML five minutes for that
    /// person, as the console asks.
    ///
    /// # Errors
    ///
    /// Every reason [`Self::save`] refuses for, but the count of languages.
    pub async fn preview(
        &self,
        context: &TenantContext,
        request: PreviewRequest<'_>,
    ) -> Result<Preview, DomainError> {
        let template = Template::named(request.template)?;
        let language = LanguageTag::parse(request.language)?;
        let parsed = parse(request.subject, request.body)?;
        template.check(&parsed)?;
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(context).await?;
        let brand = self.ports.brand.brand(uow.as_mut()).await?;
        let values = sample_values(template, &brand.name, request.base, now);
        let written = write(
            &parsed,
            &values,
            Layout {
                language: &language,
                tenant_name: &brand.name,
                palette: brand.palette.unwrap_or(Palette::HODOR),
            },
        )?;
        let kept = match request.keep_for {
            Some(asked_by) => {
                let preview = MessagePreview {
                    id: PreviewId::generate(),
                    asked_by,
                    html: written.html.clone(),
                    expires_at: now + PREVIEW_LIFETIME,
                };
                self.ports
                    .templates
                    .keep_preview(uow.as_mut(), &preview)
                    .await?;
                uow.commit().await?;
                Some(preview.id)
            }
            None => None,
        };
        Ok(Preview {
            subject: written.subject,
            text: written.text,
            html: written.html,
            kept,
        })
    }

    /// The HTML of a preview kept for `asked_by`, while it lasts.
    ///
    /// # Errors
    ///
    /// `notification.preview_not_found` for a preview of another person,
    /// another tenant, or one that expired.
    pub async fn read_preview(
        &self,
        context: &TenantContext,
        id: PreviewId,
        asked_by: Actor,
    ) -> Result<String, DomainError> {
        let mut uow = self.ports.units_of_work.begin(context).await?;
        self.ports
            .templates
            .find_preview(uow.as_mut(), id, self.ports.clock.now())
            .await?
            .filter(|preview| preview.asked_by == asked_by)
            .map(|preview| preview.html)
            .ok_or_else(|| {
                DomainError::not_found(
                    "notification.preview_not_found",
                    "there is no such preview, or it expired",
                )
            })
    }

    /// The tenant's sender, and whether it is used now.
    ///
    /// # Errors
    ///
    /// `notification.sender_not_found` when the tenant names none.
    pub async fn sender(&self, context: &TenantContext) -> Result<SenderRead, DomainError> {
        let mut uow = self.ports.units_of_work.begin(context).await?;
        let sender = self
            .ports
            .senders
            .find(uow.as_mut())
            .await?
            .ok_or_else(sender_not_found)?;
        self.read_sender(uow.as_mut(), sender).await
    }

    /// Sets the tenant's sender, on a domain it holds, and records
    /// `notification.sender_changed`.
    ///
    /// # Errors
    ///
    /// `notification.tenant_senders_not_allowed` while the installation
    /// does not allow them, `notification.sender_invalid`, and
    /// `notification.sender_domain_not_verified` for a domain the tenant
    /// does not hold, whoever holds it.
    pub async fn set_sender(
        &self,
        context: &TenantContext,
        display_name: &str,
        address: &str,
        caller: Caller,
    ) -> Result<SenderRead, DomainError> {
        if !self.senders_allowed {
            return Err(DomainError::conflict(
                "notification.tenant_senders_not_allowed",
                "this installation does not let tenants send from their own address",
            ));
        }
        let sender =
            MessageSender::new(display_name, address, caller.actor, self.ports.clock.now())?;
        let mut uow = self.ports.units_of_work.begin(context).await?;
        if !self
            .ports
            .domains
            .holds(uow.as_mut(), sender.domain())
            .await?
        {
            return Err(DomainError::invalid(
                "notification.sender_domain_not_verified",
                format!(
                    "{} is not a domain the tenant holds verified; verify it first",
                    sender.domain()
                ),
            ));
        }
        self.ports.senders.put(uow.as_mut(), &sender).await?;
        record(
            uow.as_mut(),
            self.ports.clock.as_ref(),
            caller,
            &NotificationEvent::SenderChanged {
                display_name: sender.display_name.clone(),
                address: sender.address.clone(),
            },
        )?;
        uow.commit().await?;
        Ok(SenderRead {
            sender,
            not_in_use: None,
        })
    }

    /// Removes the tenant's sender, and records
    /// `notification.sender_removed`.
    ///
    /// # Errors
    ///
    /// `notification.sender_not_found` when the tenant names none.
    pub async fn remove_sender(
        &self,
        context: &TenantContext,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.ports.units_of_work.begin(context).await?;
        if !self.ports.senders.remove(uow.as_mut()).await? {
            return Err(sender_not_found());
        }
        record(
            uow.as_mut(),
            self.ports.clock.as_ref(),
            caller,
            &NotificationEvent::SenderRemoved {},
        )?;
        uow.commit().await
    }

    async fn read_sender(
        &self,
        uow: &mut dyn UnitOfWork,
        sender: MessageSender,
    ) -> Result<SenderRead, DomainError> {
        let not_in_use = if !self.senders_allowed {
            Some(NotInUse::NotAllowed)
        } else if !self.ports.domains.holds(uow, sender.domain()).await? {
            Some(NotInUse::DomainNotVerified)
        } else {
            None
        };
        Ok(SenderRead { sender, not_in_use })
    }
}

/// What a preview is asked with.
#[derive(Debug, Clone, Copy)]
pub struct PreviewRequest<'a> {
    /// The template's name.
    pub template: &'a str,
    /// The language's tag.
    pub language: &'a str,
    /// The subject, not saved.
    pub subject: &'a str,
    /// The body, not saved.
    pub body: &'a str,
    /// Where the sample link starts: the address the person is at.
    pub base: &'a LinkBase,
    /// The person to keep the HTML for, as the console asks.
    pub keep_for: Option<Actor>,
}

fn read_of(version: TemplateVersion) -> VersionRead {
    VersionRead {
        template: version.template,
        language: version.language,
        source: TemplateSource::Tenant,
        subject: version.subject,
        body: version.body,
        changed_at: Some(version.changed_at),
    }
}

/// The sample values of a preview: the tenant's name, an application and
/// an organization named `Example`, the moments one hour from now, the
/// code `123456`, a link whose token is `preview`, and a sample alert.
fn sample_values(
    template: Template,
    tenant_name: &str,
    base: &LinkBase,
    now: Timestamp,
) -> BTreeMap<String, String> {
    let moment = written_moment(now + Duration::hours(1));
    template
        .variables()
        .iter()
        .map(|name| {
            let value = match *name {
                "tenant_name" => tenant_name.to_owned(),
                "application_name" | "organization_name" => "Example".to_owned(),
                "link" => base.account_page(template.account_page(), Some("preview")),
                "code" => "123456".to_owned(),
                "alert" => "a sample alert".to_owned(),
                "severity" => "medium".to_owned(),
                "alert_id" => "00000000-0000-0000-0000-000000000000".to_owned(),
                // expires_at, due_at, occurred_at.
                _ => moment.clone(),
            };
            ((*name).to_owned(), value)
        })
        .collect()
}

/// A moment as messages write it, the same in every language:
/// `2026-11-21 14:00 UTC`.
fn written_moment(moment: Timestamp) -> String {
    let moment = moment.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        moment.year(),
        u8::from(moment.month()),
        moment.day(),
        moment.hour(),
        moment.minute()
    )
}

fn record(
    uow: &mut dyn UnitOfWork,
    clock: &dyn Clock,
    caller: Caller,
    event: &NotificationEvent,
) -> Result<(), DomainError> {
    let metadata = EventMetadata::new(
        uow.tenant().tenant_id(),
        caller.actor,
        caller.correlation_id,
        clock,
    );
    uow.record_event(EventEnvelope::new(metadata, event)?);
    Ok(())
}
