//! PostgreSQL storage of a tenant's messages: its versions of the
//! templates, the previews the console shows, its sender, and what a
//! message reads of the tenant's brand and domains.
//!
//! See `docs/architecture/contexts/notification.md`, "A tenant's
//! messages" and "Storage", and Decision 0132.

use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, Timestamp, UnitOfWork};
use hodor_notification::api::{
    LanguageTag, MessageBrand, MessageBrandRead, MessagePreview, MessageSender, MessageSenders,
    MessageTemplates, Palette, PreviewId, Rgb, SenderDomains, Template, TemplateVersion,
};
use hodor_tenant::api::{Branding, Color};
use sqlx::types::{Json, Uuid};

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "notification.stored_data_invalid",
        "a tenant's message could not be loaded",
    )
    .with_detail(what.to_owned())
}

type VersionRow = (String, String, String, String, Json<Actor>, Timestamp);

fn to_version(row: VersionRow) -> Result<TemplateVersion, DomainError> {
    let (template, language, subject, body, changed_by, changed_at) = row;
    Ok(TemplateVersion {
        template: Template::from_key(&template).map_err(|_| corrupted("unknown template"))?,
        language: LanguageTag::parse(&language).map_err(|_| corrupted("invalid language"))?,
        subject,
        body,
        changed_by: changed_by.0,
        changed_at,
    })
}

/// [`MessageTemplates`] on `notification.message_template` and
/// `notification.message_preview`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgMessageTemplates;

#[async_trait::async_trait]
impl MessageTemplates for PgMessageTemplates {
    async fn written(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<(Template, LanguageTag)>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT template, language FROM notification.message_template
             WHERE tenant_id = $1
             ORDER BY template, language",
        )
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter()
            .map(|(template, language)| {
                Ok((
                    Template::from_key(&template).map_err(|_| corrupted("unknown template"))?,
                    LanguageTag::parse(&language).map_err(|_| corrupted("invalid language"))?,
                ))
            })
            .collect()
    }

    async fn versions_of(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
    ) -> Result<Vec<TemplateVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<VersionRow> = sqlx::query_as(
            "SELECT template, language, subject, body, changed_by, changed_at
             FROM notification.message_template
             WHERE tenant_id = $1 AND template = $2
             ORDER BY language",
        )
        .bind(tenant.as_uuid())
        .bind(template.key())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_version).collect()
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<Option<TemplateVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<VersionRow> = sqlx::query_as(
            "SELECT template, language, subject, body, changed_by, changed_at
             FROM notification.message_template
             WHERE tenant_id = $1 AND template = $2 AND language = $3",
        )
        .bind(tenant.as_uuid())
        .bind(template.key())
        .bind(language.as_str())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_version).transpose()
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &TemplateVersion,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO notification.message_template
                 (tenant_id, template, language, subject, body, changed_by, changed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, template, language) DO UPDATE SET
                 subject = EXCLUDED.subject, body = EXCLUDED.body,
                 changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at",
        )
        .bind(tenant.as_uuid())
        .bind(version.template.key())
        .bind(version.language.as_str())
        .bind(&version.subject)
        .bind(&version.body)
        .bind(Json(&version.changed_by))
        .bind(version.changed_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM notification.message_template
             WHERE tenant_id = $1 AND template = $2 AND language = $3",
        )
        .bind(tenant.as_uuid())
        .bind(template.key())
        .bind(language.as_str())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected() > 0)
    }

    async fn keep_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        preview: &MessagePreview,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO notification.message_preview (tenant_id, id, asked_by, html, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant.as_uuid())
        .bind(preview.id.as_uuid())
        .bind(Json(&preview.asked_by))
        .bind(&preview.html)
        .bind(preview.expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn find_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PreviewId,
        now: Timestamp,
    ) -> Result<Option<MessagePreview>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<(Uuid, Json<Actor>, String, Timestamp)> = sqlx::query_as(
            "SELECT id, asked_by, html, expires_at FROM notification.message_preview
             WHERE tenant_id = $1 AND id = $2 AND expires_at > $3",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(row.map(|(id, asked_by, html, expires_at)| MessagePreview {
            id: PreviewId::from_uuid(id),
            asked_by: asked_by.0,
            html,
            expires_at,
        }))
    }
}

/// [`MessageSenders`] on `notification.message_sender`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgMessageSenders;

#[async_trait::async_trait]
impl MessageSenders for PgMessageSenders {
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<MessageSender>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<(String, String, Json<Actor>, Timestamp)> = sqlx::query_as(
            "SELECT display_name, address, changed_by, changed_at
             FROM notification.message_sender WHERE tenant_id = $1",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(row.map(
            |(display_name, address, changed_by, changed_at)| MessageSender {
                display_name,
                address,
                changed_by: changed_by.0,
                changed_at,
            },
        ))
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        sender: &MessageSender,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO notification.message_sender
                 (tenant_id, display_name, address, changed_by, changed_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id) DO UPDATE SET
                 display_name = EXCLUDED.display_name, address = EXCLUDED.address,
                 changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at",
        )
        .bind(tenant.as_uuid())
        .bind(&sender.display_name)
        .bind(&sender.address)
        .bind(Json(&sender.changed_by))
        .bind(sender.changed_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn remove(&self, uow: &mut dyn UnitOfWork) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query("DELETE FROM notification.message_sender WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .execute(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected() > 0)
    }
}

/// [`MessageBrand`] on the tenant's row: its name, and the default
/// language and the light appearance of the theme of its brand.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgMessageBrand;

fn rgb(color: Color) -> Rgb {
    Rgb(color.bytes())
}

#[async_trait::async_trait]
impl MessageBrand for PgMessageBrand {
    async fn brand(&self, uow: &mut dyn UnitOfWork) -> Result<MessageBrandRead, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<(String, Option<Json<Branding>>)> = sqlx::query_as(
            "SELECT display_name, settings -> 'branding' FROM tenant.tenant
             WHERE tenant_id = $1 AND id = $1",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let Some((name, branding)) = row else {
            return Ok(MessageBrandRead {
                name: String::new(),
                default_language: None,
                palette: None,
            });
        };
        let branding = branding.map(|branding| branding.0).unwrap_or_default();
        Ok(MessageBrandRead {
            name,
            default_language: LanguageTag::parse(branding.default_language.as_str()).ok(),
            palette: branding.theme.map(|theme| Palette {
                accent: rgb(theme.light.accent),
                text_on_accent: rgb(theme.light.text_on_accent),
                accent_text: rgb(theme.light.accent_text),
            }),
        })
    }
}

/// [`SenderDomains`] on `platform.verified_domain`, which the tenant
/// context's trigger keeps: the domains the tenant holds `verified` or
/// `failing`, read under the tenant of the unit of work alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSenderDomains;

#[async_trait::async_trait]
impl SenderDomains for PgSenderDomains {
    async fn holds(&self, uow: &mut dyn UnitOfWork, domain: &str) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (held,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (
                 SELECT 1 FROM platform.verified_domain WHERE name = $1 AND tenant_id = $2
             )",
        )
        .bind(domain)
        .bind(tenant.as_uuid())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(held)
    }
}
