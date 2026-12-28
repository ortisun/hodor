//! The message by email to the person a backchannel authentication request
//! names, answered by the identity, tenant and notification contexts: the
//! OAuth context depends on none of them.
//!
//! See `docs/architecture/contexts/oauth.md`, "Telling the person", and
//! Decision 0100.

use hodor_identity::api::{IdentifierKind, IdentityService};
use hodor_kernel::{DomainError, ErrorKind, Timestamp, UnitOfWork};
use hodor_notification::api::{EnqueueMessage, Locale, Notifier, Template};
use hodor_oauth::api::{BackchannelNotice, BackchannelNotices};
use hodor_tenant::api::{HostService, TenantService};
use std::collections::BTreeMap;

/// [`BackchannelNotices`] over the identity, tenant and notification
/// services.
#[derive(Clone)]
pub(crate) struct ServerBackchannelNotices {
    /// The people, for their verified primary address and language.
    pub(crate) identity: IdentityService,
    /// The tenant, for its name and slug.
    pub(crate) tenants: TenantService,
    /// Queues the message.
    pub(crate) notifier: Notifier,
    /// The address people reach this installation at, without a path.
    pub(crate) public_url: String,
    /// The tenants' hosts: no browser asked for the message, so it links
    /// to the tenant's host when it has one.
    pub(crate) hosts: HostService,
}

impl std::fmt::Debug for ServerBackchannelNotices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerBackchannelNotices")
            .finish_non_exhaustive()
    }
}

/// A moment written the same in every language, as every message writes
/// it: `2026-11-21 14:00 UTC`.
fn written(moment: Timestamp) -> String {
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

#[async_trait::async_trait]
impl BackchannelNotices for ServerBackchannelNotices {
    async fn request_arrived(
        &self,
        uow: &mut dyn UnitOfWork,
        notice: &BackchannelNotice,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().clone();
        let person = match self.identity.get(&tenant, notice.user_id).await {
            Ok(person) => person,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        // Only to the person's own verified primary address: never to an
        // address a hint named.
        let Some(address) = person
            .primary_identifier(IdentifierKind::Email)
            .filter(|identifier| identifier.is_verified())
        else {
            return Ok(());
        };
        let found = self.tenants.get(&tenant).await?;
        let settings = found.snapshot();
        let base = match self.hosts.get(&tenant).await?.issuer {
            Some(host) => host,
            None => format!("{}/tenants/{}", self.public_url, settings.slug),
        };
        let variables: BTreeMap<String, String> = [
            ("link".to_owned(), format!("{base}/account")),
            ("tenant_name".to_owned(), settings.display_name.clone()),
            ("application_name".to_owned(), notice.application.clone()),
            ("expires_at".to_owned(), written(notice.expires_at)),
        ]
        .into_iter()
        .collect();
        let locale = person
            .snapshot()
            .profile
            .locale
            .as_deref()
            .and_then(|tag| Locale::parse(tag.trim()).ok())
            .unwrap_or_else(Locale::english);
        self.notifier
            .enqueue(
                uow,
                EnqueueMessage {
                    recipient: address.value.display().to_owned(),
                    template: Template::BackchannelAuthenticationRequest,
                    locale,
                    variables,
                    expires_at: notice.expires_at,
                },
            )
            .await?;
        Ok(())
    }
}
