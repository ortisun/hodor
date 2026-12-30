//! Cleanup jobs: removing rows that nothing can use any more.
//!
//! Like the outbox, a job finds its work across tenants through a
//! connection as a member of `hodor_platform`, and does the work inside
//! each tenant as the application role. See
//! `docs/architecture/multi-tenancy.md`, "Cross-tenant operations".

use crate::database::Database;
use crate::federation::PgPendingAuthorizationStore;
use crate::oauth_access_token::PgAccessTokenRecordStore;
use crate::uow::PgUnitOfWork;
use hodor_federation::api::PendingAuthorizationStore as _;
use hodor_kernel::{DomainError, TenantContext, TenantId, Timestamp, UnitOfWork as _, UserId};
use hodor_oauth::api::AccessTokenRecordStore as _;
use sqlx::PgPool;
use sqlx::types::Uuid;

/// The most tenants one pass looks at.
const TENANTS_PER_PASS: i64 = 100;

/// What one pass of a cleanup job removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// Tenants that had something to remove.
    pub tenants: u64,
    /// Rows removed.
    pub removed: u64,
}

/// Removes pending authorizations that expired: sign-ins that left for a
/// provider and never came back.
#[derive(Debug, Clone)]
pub struct PendingAuthorizationCleanup {
    platform: PgPool,
    database: Database,
}

impl PendingAuthorizationCleanup {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the tenants that have expired pending authorizations.
    /// They are removed through `database`, as the application role, in
    /// each tenant.
    #[must_use]
    pub const fn new(platform: PgPool, database: Database) -> Self {
        Self { platform, database }
    }

    /// Removes, in each tenant that has some, up to `batch` pending
    /// authorizations that had expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn run(&self, now: Timestamp, batch: u32) -> Result<CleanupReport, DomainError> {
        let tenants: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT DISTINCT tenant_id FROM federation.pending_authorization
             WHERE expires_at <= $1
             LIMIT $2",
        )
        .bind(now)
        .bind(TENANTS_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|error| crate::uow::database_error(&error))?;

        let mut report = CleanupReport::default();
        for (tenant_id,) in tenants {
            // The tenant comes from a stored row, not from any request:
            // the worker's job loader is one of the places allowed to
            // establish a tenant context.
            let tenant = TenantContext::assume(TenantId::from_uuid(tenant_id));
            let transaction = self
                .database
                .begin(&tenant)
                .await
                .map_err(|error| crate::uow::database_error(&error))?;
            let mut unit = PgUnitOfWork::new(transaction, tenant.clone());
            let removed = PgPendingAuthorizationStore
                .remove_expired(&mut unit, now, batch)
                .await?;
            Box::new(unit).commit().await?;
            report.tenants += 1;
            report.removed += removed;
        }
        Ok(report)
    }
}

/// Removes the records of access tokens that expired from the register: a
/// token past its `exp` is refused whatever its record says, so the record
/// has nothing left to tell.
#[derive(Debug, Clone)]
pub struct AccessTokenCleanup {
    platform: PgPool,
    database: Database,
}

impl AccessTokenCleanup {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the tenants that have expired records. They are removed
    /// through `database`, as the application role, in each tenant.
    #[must_use]
    pub const fn new(platform: PgPool, database: Database) -> Self {
        Self { platform, database }
    }

    /// Removes, in each tenant that has some, up to `batch` records of
    /// access tokens that had expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn run(&self, now: Timestamp, batch: u32) -> Result<CleanupReport, DomainError> {
        let tenants: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT DISTINCT tenant_id FROM oauth.access_token
             WHERE expires_at <= $1
             LIMIT $2",
        )
        .bind(now)
        .bind(TENANTS_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|error| crate::uow::database_error(&error))?;

        let mut report = CleanupReport::default();
        for (tenant_id,) in tenants {
            // The tenant comes from a stored row, not from any request, as
            // for the pending authorizations above.
            let tenant = TenantContext::assume(TenantId::from_uuid(tenant_id));
            let transaction = self
                .database
                .begin(&tenant)
                .await
                .map_err(|error| crate::uow::database_error(&error))?;
            let mut unit = PgUnitOfWork::new(transaction, tenant.clone());
            let removed = PgAccessTokenRecordStore
                .remove_expired(&mut unit, now, batch)
                .await?;
            Box::new(unit).commit().await?;
            report.tenants += 1;
            report.removed += removed;
        }
        Ok(report)
    }
}

/// The kinds of row [`ExpiredRowCleanup`] removes once they stopped being
/// useful and their retention has passed. `docs/operations/deployment.md`,
/// under "Cleanup", says what each is and why removing it changes no
/// answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiredKind {
    /// Sessions that were ended or expired, idle or absolute.
    Sessions,
    /// Sign-ins in progress that expired.
    SignIns,
    /// Records of report-only whose run ended.
    FlowReports,
    /// Sign-in outcomes kept independently of active sessions.
    SignInHistory,
    /// Forgotten after the last sign-in on a browser.
    KnownDevices,
    /// Links that waited at a sign-in for the person to prove their
    /// account, expired.
    PendingLinks,
    /// Registration and recovery links that were used, replaced or expired.
    VerificationTokens,
    /// Codes and links to sign in by email that expired.
    EmailSignIns,
    /// Codes by text message, to sign in or to verify a phone number,
    /// that expired.
    TextMessageCodes,
    /// Messages that were sent, failed or expired.
    Messages,
    /// The previews of a message the console showed, once expired.
    MessagePreviews,
    /// Security key and passkey registrations never finished.
    WebauthnRegistrations,
    /// Authorization requests kept while a person signed in.
    AuthorizationRequests,
    /// Authorization codes that expired.
    AuthorizationCodes,
    /// Grants that were revoked, with their codes, families and records.
    RevokedGrants,
    /// Refresh token families that expired or were revoked.
    RefreshTokenFamilies,
    /// Remembered `jti` of client assertions that expired.
    ClientAssertions,
    /// Remembered `jti` of the assertions of the JWT bearer grant that
    /// expired.
    JwtBearerAssertions,
    /// Consents withdrawn or expired. Their history stays.
    Consents,
    /// Access tokens of the administration interface that expired or were
    /// revoked.
    AdministrationAccessTokens,
    /// Webhook deliveries that were delivered or set aside.
    WebhookDeliveries,
    /// API keys of service accounts and agents that expired or were
    /// revoked.
    ApiKeys,
    /// Logout deliveries that were delivered or set aside.
    LogoutDeliveries,
    /// The frames kept for a signed-out page, once expired.
    FrontChannelLogouts,
    /// The DPoP proofs remembered, once they can no longer be accepted.
    DpopProofs,
    /// Backchannel authentication requests that expired, whatever their
    /// state.
    BackchannelAuthenticationRequests,
    /// Device authorization requests that expired, whatever their state.
    DeviceAuthorizations,
    /// The counters of limits on requests whose window ended.
    RequestCounters,
    /// The idempotency keys of the administration interface past their
    /// day.
    IdempotencyKeys,
    /// The locks of resources past their time, whose server stopped
    /// before giving them back.
    ResourceLocks,
}

/// The query that finds tenants with rows to remove (`$1` the moment
/// before which a row may go, `$2` how many tenants), and the one that
/// removes a batch in one tenant (`$1` that moment, `$2` the tenant, `$3`
/// the batch). Both are written whole, from literals, never assembled at
/// run time.
macro_rules! expired_rows {
    ($table:literal, $condition:literal) => {
        (
            concat!(
                "SELECT DISTINCT tenant_id FROM ",
                $table,
                " WHERE ",
                $condition,
                " LIMIT $2"
            ),
            concat!(
                "WITH chosen AS (SELECT ctid AS place FROM ",
                $table,
                " WHERE tenant_id = $2 AND ",
                $condition,
                " LIMIT $3 FOR UPDATE SKIP LOCKED) DELETE FROM ",
                $table,
                " WHERE tenant_id = $2 AND ctid IN (SELECT place FROM chosen)"
            ),
        )
    };
}

/// The moment before which a session that ended may go: `now` (the
/// parameter named) less the tenant's own retention when it set one, read
/// from its row, and otherwise `$1`, the installation's.
macro_rules! session_moment {
    ($now:literal) => {
        concat!(
            "COALESCE(",
            $now,
            "::timestamptz - make_interval(days => (",
            "SELECT (t.settings -> 'retention' ->> 'sessions_days')::integer ",
            "FROM tenant.tenant AS t WHERE t.id = s.tenant_id)), $1::timestamptz)"
        )
    };
}

/// When a session stopped being useful, against a moment.
macro_rules! session_ended_before {
    ($now:literal) => {
        concat!(
            "(s.revoked_at <= ",
            session_moment!($now),
            " OR s.absolute_expires_at <= ",
            session_moment!($now),
            " OR s.last_activity_at + s.idle_timeout_seconds * interval '1 second' <= ",
            session_moment!($now),
            ")"
        )
    };
}

/// The queries of [`ExpiredKind::Sessions`], which take one more parameter
/// than the others, the moment of the pass, from which a tenant's own
/// retention is counted: `$3` in the find, which has no batch, and `$4` in
/// the removal. The parameters are otherwise those of [`expired_rows!`].
const SESSIONS: (&str, &str) = (
    concat!(
        "SELECT DISTINCT s.tenant_id FROM session.session AS s WHERE ",
        session_ended_before!("$3"),
        " LIMIT $2"
    ),
    concat!(
        "WITH chosen AS (SELECT s.ctid AS place FROM session.session AS s ",
        "WHERE s.tenant_id = $2 AND ",
        session_ended_before!("$4"),
        " LIMIT $3 FOR UPDATE OF s SKIP LOCKED) DELETE FROM session.session ",
        "WHERE tenant_id = $2 AND ctid IN (SELECT place FROM chosen)"
    ),
);

macro_rules! history_moment {
    ($now:literal) => {
        concat!(
            "COALESCE(",
            $now,
            "::timestamptz - make_interval(days => (",
            "SELECT (t.settings -> 'retention' ->> 'sign_in_history_days')::integer ",
            "FROM tenant.tenant AS t WHERE t.id = s.tenant_id)), $1::timestamptz)"
        )
    };
}

const SIGN_IN_HISTORY: (&str, &str) = (
    concat!(
        "SELECT DISTINCT s.tenant_id FROM session.sign_in_history AS s WHERE ",
        "s.recorded_at <= ",
        history_moment!("$3"),
        " LIMIT $2"
    ),
    concat!(
        "WITH chosen AS (SELECT s.ctid AS place FROM session.sign_in_history AS s ",
        "WHERE s.tenant_id = $2 AND ",
        "s.recorded_at <= ",
        history_moment!("$4"),
        " LIMIT $3 FOR UPDATE OF s SKIP LOCKED) DELETE FROM session.sign_in_history ",
        "WHERE tenant_id = $2 AND ctid IN (SELECT place FROM chosen)"
    ),
);

impl ExpiredKind {
    /// Every kind, in the order the worker starts their jobs.
    pub const ALL: [Self; 30] = [
        Self::Sessions,
        Self::SignIns,
        Self::FlowReports,
        Self::SignInHistory,
        Self::KnownDevices,
        Self::PendingLinks,
        Self::VerificationTokens,
        Self::EmailSignIns,
        Self::TextMessageCodes,
        Self::Messages,
        Self::MessagePreviews,
        Self::WebauthnRegistrations,
        Self::AuthorizationRequests,
        Self::AuthorizationCodes,
        Self::RevokedGrants,
        Self::RefreshTokenFamilies,
        Self::ClientAssertions,
        Self::JwtBearerAssertions,
        Self::Consents,
        Self::AdministrationAccessTokens,
        Self::WebhookDeliveries,
        Self::ApiKeys,
        Self::LogoutDeliveries,
        Self::FrontChannelLogouts,
        Self::DpopProofs,
        Self::BackchannelAuthenticationRequests,
        Self::DeviceAuthorizations,
        Self::RequestCounters,
        Self::IdempotencyKeys,
        Self::ResourceLocks,
    ];

    /// The kind's name, in settings, metrics and logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sessions => "sessions",
            Self::SignIns => "sign_ins",
            Self::FlowReports => "flow_reports",
            Self::SignInHistory => "sign_in_history",
            Self::KnownDevices => "known_devices",
            Self::PendingLinks => "pending_links",
            Self::VerificationTokens => "verification_tokens",
            Self::EmailSignIns => "email_sign_ins",
            Self::TextMessageCodes => "text_message_codes",
            Self::Messages => "messages",
            Self::MessagePreviews => "message_previews",
            Self::WebauthnRegistrations => "webauthn_registrations",
            Self::AuthorizationRequests => "authorization_requests",
            Self::AuthorizationCodes => "authorization_codes",
            Self::RevokedGrants => "revoked_grants",
            Self::RefreshTokenFamilies => "refresh_token_families",
            Self::ClientAssertions => "client_assertions",
            Self::JwtBearerAssertions => "jwt_bearer_assertions",
            Self::Consents => "consents",
            Self::AdministrationAccessTokens => "administration_access_tokens",
            Self::WebhookDeliveries => "webhook_deliveries",
            Self::ApiKeys => "api_keys",
            Self::LogoutDeliveries => "logout_deliveries",
            Self::FrontChannelLogouts => "frontchannel_logouts",
            Self::DpopProofs => "dpop_proofs",
            Self::BackchannelAuthenticationRequests => "backchannel_authentication_requests",
            Self::DeviceAuthorizations => "device_authorizations",
            Self::RequestCounters => "request_counters",
            Self::IdempotencyKeys => "idempotency_keys",
            Self::ResourceLocks => "resource_locks",
        }
    }

    /// How many days a row is kept after it stopped being useful, unless
    /// the operator says otherwise.
    #[must_use]
    pub const fn default_retention_days(self) -> u32 {
        match self {
            Self::PendingLinks
            | Self::WebauthnRegistrations
            | Self::AuthorizationRequests
            | Self::ClientAssertions
            | Self::JwtBearerAssertions
            | Self::MessagePreviews
            | Self::FrontChannelLogouts
            | Self::DpopProofs
            | Self::RequestCounters
            | Self::IdempotencyKeys
            | Self::ResourceLocks => 0,
            Self::SignIns
            | Self::EmailSignIns
            | Self::TextMessageCodes
            | Self::AuthorizationCodes
            | Self::BackchannelAuthenticationRequests
            | Self::DeviceAuthorizations => 1,
            Self::SignInHistory | Self::KnownDevices => 90,
            Self::Sessions | Self::VerificationTokens => 7,
            Self::Messages
            | Self::RevokedGrants
            | Self::RefreshTokenFamilies
            | Self::FlowReports
            | Self::Consents
            | Self::AdministrationAccessTokens
            | Self::WebhookDeliveries
            | Self::ApiKeys
            | Self::LogoutDeliveries => 30,
        }
    }

    const fn queries(self) -> (&'static str, &'static str) {
        match self {
            // `$1` is the moment of the installation's retention; a tenant
            // that set its own retention of ended sessions has the moment
            // of its own, `now` (`$4`) less its days, read from its row.
            Self::Sessions => SESSIONS,
            Self::SignInHistory => SIGN_IN_HISTORY,
            Self::KnownDevices => expired_rows!("session.known_device", "last_seen <= $1"),
            Self::SignIns => expired_rows!("authentication.transaction", "expires_at <= $1"),
            // A run ends when its row says, while it is the tenant's
            // latest; an earlier run ended before the latest started.
            Self::FlowReports => expired_rows!(
                "authentication.flow_report",
                "EXISTS (SELECT 1 FROM authentication.flow AS f \
                 WHERE f.tenant_id = flow_report.tenant_id AND CASE \
                 WHEN f.report_only_version = flow_report.report_only_version \
                 AND f.report_only_started_at = flow_report.report_only_started_at \
                 THEN f.report_only_until <= $1 ELSE f.report_only_started_at <= $1 END)"
            ),
            Self::PendingLinks => expired_rows!("federation.pending_link", "expires_at <= $1"),
            // A used one expires ten minutes after it was made at the
            // latest, so its expiry says when it stopped being useful.
            Self::EmailSignIns => {
                expired_rows!("authentication.email_sign_in", "expires_at <= $1")
            }
            Self::TextMessageCodes => {
                expired_rows!("authentication.text_message_code", "expires_at <= $1")
            }
            Self::VerificationTokens => expired_rows!(
                "authentication.verification_token",
                "(used_at <= $1 OR replaced_at <= $1 OR expires_at <= $1)"
            ),
            Self::Messages => expired_rows!(
                "notification.message",
                "status <> 'pending' AND COALESCE(sent_at, expires_at) <= $1"
            ),
            Self::MessagePreviews => {
                expired_rows!("notification.message_preview", "expires_at <= $1")
            }
            Self::WebauthnRegistrations => {
                expired_rows!("credential.webauthn_registration", "expires_at <= $1")
            }
            Self::AuthorizationRequests => {
                expired_rows!("oauth.authorization_request", "expires_at <= $1")
            }
            Self::AuthorizationCodes => {
                expired_rows!("oauth.authorization_code", "expires_at <= $1")
            }
            Self::RevokedGrants => expired_rows!(
                "oauth.authorization_grant",
                "status = 'revoked' AND revoked_at <= $1"
            ),
            Self::RefreshTokenFamilies => expired_rows!(
                "oauth.refresh_token_family",
                "(expires_at <= $1 OR (status = 'revoked' AND revoked_at <= $1))"
            ),
            Self::ClientAssertions => expired_rows!("oauth.client_assertion", "expires_at <= $1"),
            Self::JwtBearerAssertions => {
                expired_rows!("oauth.jwt_bearer_assertion", "expires_at <= $1")
            }
            Self::Consents => {
                expired_rows!("oauth.consent", "(withdrawn_at <= $1 OR expires_at <= $1)")
            }
            Self::AdministrationAccessTokens => expired_rows!(
                "credential.access_token",
                "(expires_at <= $1 OR revoked_at <= $1)"
            ),
            Self::WebhookDeliveries => expired_rows!(
                "webhooks.delivery",
                "status <> 'pending' AND finished_at <= $1"
            ),
            Self::ApiKeys => expired_rows!(
                "credential.api_key",
                "(expires_at <= $1 OR revoked_at <= $1)"
            ),
            Self::LogoutDeliveries => expired_rows!(
                "oauth.logout_delivery",
                "status <> 'pending' AND finished_at <= $1"
            ),
            Self::FrontChannelLogouts => {
                expired_rows!("oauth.frontchannel_logout", "expires_at <= $1")
            }
            Self::DpopProofs => expired_rows!("oauth.dpop_proof", "expires_at <= $1"),
            Self::BackchannelAuthenticationRequests => expired_rows!(
                "oauth.backchannel_authentication_request",
                "expires_at <= $1"
            ),
            Self::DeviceAuthorizations => {
                expired_rows!("oauth.device_authorization", "expires_at <= $1")
            }
            Self::RequestCounters => {
                expired_rows!("tenant.request_counter", "window_end <= $1")
            }
            Self::IdempotencyKeys => {
                expired_rows!("tenant.idempotency_key", "expires_at <= $1")
            }
            Self::ResourceLocks => {
                expired_rows!("tenant.resource_lock", "expires_at <= $1")
            }
        }
    }
}

impl std::fmt::Display for ExpiredKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.name())
    }
}

impl std::str::FromStr for ExpiredKind {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name() == name)
            .ok_or_else(|| format!("`{name}` is not a kind of row the cleanup removes"))
    }
}

/// Removes the rows of one [`ExpiredKind`] that stopped being useful more
/// than its retention ago.
#[derive(Debug, Clone)]
pub struct ExpiredRowCleanup {
    kind: ExpiredKind,
    retention: time::Duration,
    platform: PgPool,
    database: Database,
}

impl ExpiredRowCleanup {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the tenants that have rows to remove. They are removed
    /// through `database`, as the application role, in each tenant.
    #[must_use]
    pub fn new(
        kind: ExpiredKind,
        retention_days: u32,
        platform: PgPool,
        database: Database,
    ) -> Self {
        Self {
            kind,
            retention: time::Duration::days(i64::from(retention_days)),
            platform,
            database,
        }
    }

    /// The kind of row this job removes.
    #[must_use]
    pub const fn kind(&self) -> ExpiredKind {
        self.kind
    }

    /// Removes, in each tenant that has some, up to `batch` rows that
    /// stopped being useful before `now` less the retention.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn run(&self, now: Timestamp, batch: u32) -> Result<CleanupReport, DomainError> {
        let before = now - self.retention;
        let tenant_retention = matches!(
            self.kind,
            ExpiredKind::Sessions | ExpiredKind::SignInHistory
        );
        let (find, remove) = self.kind.queries();
        let mut finding = sqlx::query_as(find).bind(before).bind(TENANTS_PER_PASS);
        if tenant_retention {
            finding = finding.bind(now);
        }
        let tenants: Vec<(Uuid,)> = finding
            .fetch_all(&self.platform)
            .await
            .map_err(|error| crate::uow::database_error(&error))?;

        let mut report = CleanupReport::default();
        for (tenant_id,) in tenants {
            // The tenant comes from a stored row, not from any request, as
            // for the pending authorizations above.
            let tenant = TenantContext::assume(TenantId::from_uuid(tenant_id));
            let mut transaction = self
                .database
                .begin(&tenant)
                .await
                .map_err(|error| crate::uow::database_error(&error))?;
            let mut removing = sqlx::query(remove)
                .bind(before)
                .bind(tenant_id)
                .bind(i64::from(batch));
            if tenant_retention {
                removing = removing.bind(now);
            }
            let removed = removing
                .execute(transaction.connection())
                .await
                .map_err(|error| crate::uow::database_error(&error))?
                .rows_affected();
            transaction
                .commit()
                .await
                .map_err(|error| crate::uow::database_error(&error))?;
            report.tenants += 1;
            report.removed += removed;
        }
        Ok(report)
    }
}

/// Finds the persons whose deletion, which they asked for, is due: see
/// `docs/architecture/contexts/identity.md`, "Deletion asked by the
/// person". The identity context removes each, after reading again in the
/// tenant's unit of work that the deletion is still due.
#[derive(Debug, Clone)]
pub struct DueAccountDeletions {
    platform: PgPool,
}

impl DueAccountDeletions {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the persons, never to change them.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self { platform }
    }

    /// The persons whose deletion was due at `now`, at most `batch` in each
    /// tenant, the longest due first, for at most 100 tenants.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn due(
        &self,
        now: Timestamp,
        batch: u32,
    ) -> Result<Vec<(TenantContext, Vec<UserId>)>, DomainError> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"SELECT tenant_id, id FROM (
                   SELECT tenant_id, id, deletion_due_at,
                          row_number() OVER (
                              PARTITION BY tenant_id ORDER BY deletion_due_at, id
                          ) AS place,
                          dense_rank() OVER (ORDER BY tenant_id) AS tenant_place
                   FROM identity."user"
                   WHERE deletion_due_at <= $1
               ) AS due
               WHERE place <= $2 AND tenant_place <= $3
               ORDER BY tenant_id, deletion_due_at, id"#,
        )
        .bind(now)
        .bind(i64::from(batch))
        .bind(TENANTS_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|error| crate::uow::database_error(&error))?;

        let mut due: Vec<(TenantContext, Vec<UserId>)> = Vec::new();
        for (tenant_id, user_id) in rows {
            let tenant = TenantId::from_uuid(tenant_id);
            let user = UserId::from_uuid(user_id);
            match due.last_mut() {
                Some((context, users)) if context.tenant_id() == tenant => users.push(user),
                // The tenant comes from a stored row, not from any request:
                // the worker's job loader is one of the places allowed to
                // establish a tenant context.
                _ => due.push((TenantContext::assume(tenant), vec![user])),
            }
        }
        Ok(due)
    }
}
