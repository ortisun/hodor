//! What happens to tenants, as other contexts hear about it.

use crate::domain::limits::{Bound, LimitedEndpoint};
use crate::domain::settings::TenantSettings;
use hodor_kernel::{Actor, DomainEvent, TenantId, Timestamp};
use serde::Serialize;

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
        }
    }
}
