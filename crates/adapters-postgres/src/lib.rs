//! PostgreSQL adapter.
//!
//! Tenant data is reached only through a [`TenantTransaction`], which binds
//! the transaction to one tenant so that the row-level security policies
//! created by `platform.enable_tenant_rls` apply. Queries still filter by
//! `tenant_id` explicitly; row-level security is the second line of defence.

mod access_list;
mod api_key;
mod attribute;
mod audit;
mod audit_streams;
mod authentication;
mod authentication_flow;
mod authorization;
mod break_glass;
mod certificate_authority;
mod cleanup;
mod credential;
mod database;
mod decision_log;
mod erasure;
mod federation;
mod group;
mod identity;
mod interface_guards;
mod intermediates;
mod invitation;
mod key_rotation;
mod keys;
mod listing;
mod migrate;
mod notification;
mod oauth;
mod oauth_access_token;
mod oauth_authorization;
mod oauth_authorization_details;
mod oauth_backchannel_authentication;
mod oauth_backchannel_notification;
mod oauth_claim_mapper;
mod oauth_client_certificate_authority;
mod oauth_consent;
mod oauth_device_authorization;
mod oauth_dpop;
mod oauth_frontchannel;
mod oauth_jwt_bearer;
mod oauth_logout;
mod oauth_pairwise;
mod oauth_refresh;
mod oauth_registration;
mod oauth_software_statement;
mod oauth_token;
mod organization;
mod outbox;
mod policy_bundles;
mod policy_lifecycle;
mod posture;
mod provisioning;
mod request_limit;
mod resealing;
mod routing;
mod session;
mod support_grant;
mod tenant;
mod tenant_domain;
mod tenant_host;
mod tenant_logo;
mod tenant_messages;
mod tenant_purge;
#[cfg(feature = "testing")]
pub mod testing;
mod trust_domain;
mod uow;
mod webhooks;

pub use access_list::PgAccessListStore;
pub use api_key::PgApiKeyStore;
pub use attribute::PgAttributeSchemaRepository;
pub use audit::{AuditChainHeads, AuditRetention, PgAuditLog, RetentionReport};
pub use audit_streams::{
    PgAlertMailbox, PgAlertSettingsStore, PgAuditStreamStore, PgDueAuditStreams, PgStreamRecords,
};
pub use authentication::{
    PgAttemptStore, PgEmailSignInStore, PgTextMessageCodeStore, PgTransactionStore,
    PgVerificationTokenStore,
};
pub use authentication_flow::{PgFlowAdministrators, PgFlowApplications, PgFlowStore};
pub use authorization::{PgEngineBindingStore, PgNativeRoleStore, PgRoleAssignmentStore};
pub use break_glass::PgBreakGlassAccountStore;
pub use certificate_authority::PgAuthorityStore;
pub use cleanup::{
    AccessTokenCleanup, CleanupReport, DueAccountDeletions, ExpiredKind, ExpiredRowCleanup,
    PendingAuthorizationCleanup,
};
pub use credential::{
    PgAccessTokenStore, PgHotpStore, PgPasswordStore, PgRecoveryCodeStore, PgTotpStore,
    PgWebAuthnStore,
};
pub use database::{Database, TenantTransaction, connect_pool, ping_pool};
pub use decision_log::{
    DAYS_PREPARED_AHEAD, DecisionLogMaintenance, DecisionLogMaintenanceReport, PgDecisionLogStore,
};
pub use erasure::{ERASED_TABLES, KEPT_TABLES, PgPersonalDataEraser};
pub use federation::{
    PgLinkStore, PgMappedMembershipStore, PgPendingAuthorizationStore, PgPendingLinkStore,
    PgProviderStore, ProviderLifecycleWork,
};
pub use group::{PgGroupPolicy, PgGroupRepository};
pub use identity::{PgUserRepository, PgWorkloadRepository};
pub use interface_guards::{PgIdempotencyStore, PgResourceLocks};
pub use intermediates::PgIntermediateStore;
pub use invitation::PgInvitationRepository;
pub use key_rotation::{KeyRotationJob, RotationPass};
pub use keys::{PgKeyStore, PgSealingStateStore};
pub use migrate::migrate;
pub use notification::{PgMessageQueue, PgPendingMessages};
pub use oauth::{PgApplicationStore, PgClientStore, PgResourceServerStore};
pub use oauth_access_token::PgAccessTokenRecordStore;
pub use oauth_authorization::{
    PgAuthorizationCodeStore, PgAuthorizationRequestStore, PgGrantStore,
};
pub use oauth_authorization_details::PgAuthorizationDetailsTypeStore;
pub use oauth_backchannel_authentication::PgBackchannelRequestStore;
pub use oauth_backchannel_notification::{
    PgBackchannelNotificationStore, PgDueBackchannelNotifications,
};
pub use oauth_claim_mapper::PgClaimMapperStore;
pub use oauth_client_certificate_authority::PgClientCertificateAuthorityStore;
pub use oauth_consent::PgConsentStore;
pub use oauth_device_authorization::PgDeviceAuthorizationStore;
pub use oauth_dpop::PgDpopProofStore;
pub use oauth_frontchannel::PgFrontChannelLogoutStore;
pub use oauth_jwt_bearer::{PgAssertionIssuerStore, PgJwtBearerAssertionStore};
pub use oauth_logout::{PgDueLogoutDeliveries, PgLogoutDeliveryStore, PgSessionClients};
pub use oauth_pairwise::PgPairwiseSecretStore;
pub use oauth_refresh::PgRefreshTokenStore;
pub use oauth_registration::{PgClientRegistrationStore, PgInitialAccessTokenStore};
pub use oauth_software_statement::PgSoftwareStatementIssuerStore;
pub use oauth_token::PgClientAssertionStore;
pub use organization::PgOrganizationRepository;
pub use outbox::{DispatchReport, OutboxDispatcher};
pub use policy_bundles::{
    PgBundleStore, PgInstanceStatusStore, PgInstanceStore, PgUploadedDecisionStore,
};
pub use policy_lifecycle::{
    PgPolicyVersionStore, PgPublicationStore, PgSimulationStore, PolicyCheckJob, PolicyCheckPass,
};
pub use posture::PgPostureStore;
pub use provisioning::{
    PgDeprovisioningPolicy, PgProvisionedGroupRepository, PgProvisionedUserRepository,
};
pub use request_limit::PgRequestLimiter;
pub use resealing::{ResealReport, SEALED_COLUMNS, SealedColumn, reseal_tenant};
pub use routing::{PgRoutingRuleStore, PgVerifiedDomains};
pub use session::{PgAdministratorSessionStore, PgSessionStore};
pub use sqlx::migrate::MigrateError;
pub use sqlx::{Error, PgPool};
pub use support_grant::PgSupportGrantStore;
pub use tenant::{PgTenantDirectory, PgTenantRepository};
pub use tenant_domain::{PgDomainHolders, PgDomainStore, PgDueDomainChecks};
pub use tenant_host::{PgHostDirectory, PgHostStore};
pub use tenant_logo::PgLogoStore;
pub use tenant_messages::{PgMessageBrand, PgMessageSenders, PgMessageTemplates, PgSenderDomains};
pub use tenant_purge::{
    KeyReportSigner, PgTenantPurgeStore, PurgePass, TENANTS_PER_PASS, TenantPurgeJob,
    children_first, tenant_tables_in_purge_order,
};
pub use trust_domain::{PgDueRefreshes, PgTrustDomainStore};
pub use uow::{PgUnitOfWork, connection};
pub use webhooks::{PgDeliveryStore, PgDueDeliveries, PgEndpointStore};
