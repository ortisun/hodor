//! What happens to tenants, as other contexts hear about it.

use crate::domain::branding::{Language, Theme};
use crate::domain::limits::{Bound, LimitedEndpoint};
use crate::domain::settings::TenantSettings;
use hodor_kernel::{Actor, DomainEvent, OrganizationId, TenantId, Timestamp};
use serde::Serialize;
use std::collections::BTreeMap;

/// An event of the tenant context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TenantEvent {
    /// A tenant was created.
    Created {
        /// The new tenant.
        tenant_id: TenantId,
        /// Its slug.
        slug: String,
        /// Its display name.
        display_name: String,
    },
    /// Provisioning finished and the tenant serves requests.
    Activated {
        /// The tenant.
        tenant_id: TenantId,
    },
    /// The tenant was suspended.
    Suspended {
        /// The tenant.
        tenant_id: TenantId,
        /// Why it was suspended.
        reason: String,
    },
    /// The tenant returned to active.
    Reactivated {
        /// The tenant.
        tenant_id: TenantId,
    },
    /// Deletion was scheduled.
    DeletionScheduled {
        /// The tenant.
        tenant_id: TenantId,
        /// The moment after which its data may be purged.
        #[serde(with = "time::serde::rfc3339")]
        deletion_date: Timestamp,
    },
    /// A scheduled deletion was cancelled.
    DeletionCancelled {
        /// The tenant.
        tenant_id: TenantId,
    },
    /// The tenant was marked deleted by the purge. Recorded in the system
    /// tenant's audit log, not the tenant's own.
    Deleted {
        /// The tenant.
        tenant_id: TenantId,
        /// Its slug, which is never given again.
        slug: String,
        /// Who scheduled the deletion.
        deletion_requested_by: Actor,
    },
    /// The purge of a deleted tenant finished. Recorded in the system
    /// tenant's audit log.
    Purged {
        /// The tenant.
        tenant_id: TenantId,
        /// Its slug.
        slug: String,
        /// The rows removed, in every table.
        rows: u64,
        /// The SHA-256 of the signed report, in lowercase hexadecimal.
        report_sha256: String,
    },
    /// The tenant's settings were replaced.
    SettingsChanged {
        /// The tenant.
        tenant_id: TenantId,
        /// The new settings.
        settings: TenantSettings,
    },
    /// The brand was replaced: its name, default language, messages and
    /// theme.
    BrandingChanged {
        /// The tenant.
        tenant_id: TenantId,
        /// The tenant's name.
        name: String,
        /// The language the pages fall back to.
        default_language: Language,
        /// The message on the sign-in page, by language.
        sign_in_message: BTreeMap<Language, String>,
        /// The theme, or none for Hodor's colors.
        theme: Option<Theme>,
    },
    /// A logo was set, replacing the one before.
    LogoChanged {
        /// The organization whose logo it is, or none for the tenant's own.
        organization_id: Option<OrganizationId>,
        /// The SHA-256 of the PNG Hodor wrote, in lowercase hexadecimal.
        sha256: String,
        /// Its width, in pixels.
        width: u32,
        /// Its height, in pixels.
        height: u32,
    },
    /// A logo was removed.
    LogoRemoved {
        /// The organization whose logo it was, or none for the tenant's
        /// own.
        organization_id: Option<OrganizationId>,
        /// The SHA-256 of the logo removed.
        sha256: String,
    },
    /// A bound of a limited endpoint refused a request for the first time
    /// in its window. Never carries the address.
    RequestLimitReached {
        /// The limited endpoint.
        endpoint: LimitedEndpoint,
        /// Which of its bounds.
        bound: Bound,
        /// The bound in force, in requests a minute.
        per_minute: u32,
        /// When the window started.
        #[serde(with = "time::serde::rfc3339")]
        window_started_at: Timestamp,
        /// For a bound per client, the client's identifier as the request
        /// named it, before it proved anything.
        #[serde(skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
    },
}

impl DomainEvent for TenantEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Created { .. } => "tenant.created",
            Self::Activated { .. } => "tenant.activated",
            Self::Suspended { .. } => "tenant.suspended",
            Self::Reactivated { .. } => "tenant.reactivated",
            Self::DeletionScheduled { .. } => "tenant.deletion_scheduled",
            Self::DeletionCancelled { .. } => "tenant.deletion_cancelled",
            Self::Deleted { .. } => "tenant.deleted",
            Self::Purged { .. } => "tenant.purged",
            Self::SettingsChanged { .. } => "tenant.settings_changed",
            Self::RequestLimitReached { .. } => "tenant.request_limit_reached",
            Self::BrandingChanged { .. } => "tenant.branding_changed",
            Self::LogoChanged { .. } => "tenant.logo_changed",
            Self::LogoRemoved { .. } => "tenant.logo_removed",
        }
    }
}
