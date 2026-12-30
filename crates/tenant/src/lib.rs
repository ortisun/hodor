//! The tenant context.
//!
//! Owns tenants, the hard isolation boundary of Hodor: which tenants exist,
//! whether a tenant may serve requests, and which policies apply inside it.
//!
//! The specification is `docs/architecture/contexts/tenant.md`; this crate
//! follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::ports::{
        DirectoryEntry, ReportSigner, TenantDirectory, TenantPurgeStore, TenantRepository,
    };
    pub use crate::application::service::{CreateTenant, TenantService};
    pub use crate::domain::event::TenantEvent;
    pub use crate::domain::settings::{
        ACR_MULTI_FACTOR, ACR_SINGLE_FACTOR, AdministratorSessionPolicy, AssuranceLevel,
        AssuranceLevels, AssuranceRequirement, AuthenticationPolicy,
        BackchannelAuthenticationPolicy, BreachedUnreachable, COUNTRY_CALLING_CODES,
        Deprovisioning, DpopPolicy, EmailSignInPolicy, GroupPolicy, LockoutPolicy, MAX_COUNTRIES,
        PasswordPolicy, ProvisioningPolicy, PushedRequestPolicy, RegistrationPolicy,
        RetentionPolicy, SecondFactorPolicy, SessionLimitPolicy, SessionManagementPolicy,
        SessionPolicy, TenantSettings, TextMessagePolicy, WhenReached, country_calling_code,
    };
    pub use crate::domain::slug::Slug;

    /// Support grants: `docs/architecture/contexts/tenant.md`, "Support
    /// grants".
    pub use crate::application::ports::SupportGrantStore;
    pub use crate::application::support::{
        LISTED_SUPPORT_GRANTS, SupportGrantService, SupportRead,
    };
    pub use crate::domain::support::{
        EndedBy, FEWEST_SUPPORT_MINUTES, LONGEST_REQUESTER, LONGEST_SUPPORT_REASON,
        MOST_SUPPORT_MINUTES, MOST_SUPPORT_PERMISSIONS, Refusal, RequestedBy,
        SUPPORT_ANSWER_WINDOW, SupportGrant, SupportGrantEvent, SupportGrantId,
        SupportGrantSnapshot, SupportGrantState, SupportGrantStatus, SupportRequest,
        not_in_force as support_grant_not_in_force, scope_invalid as support_grant_scope_invalid,
        support_grant_not_found,
    };
    pub use crate::domain::tenant::{Tenant, TenantSnapshot, TenantStatus};

    /// The security posture: `docs/architecture/contexts/tenant.md`, "The
    /// security posture".
    pub use crate::application::ports::PostureStore;
    pub use crate::application::posture::PostureService;
    pub use crate::domain::posture::{
        AcceptFinding, CheckCount, ENDED_ACCEPTANCE_KEPT, FEWEST_ACCEPTANCE_DAYS,
        LONGEST_ACCEPTANCE_REASON, LONGEST_FINDING_OBJECT, MOST_ACCEPTANCE_DAYS, MOST_ACCEPTANCES,
        PostureAcceptance, PostureAcceptanceId, PostureAcceptanceSnapshot, PostureCheck,
        PostureDay, PostureEvent, PostureSeverity, PostureSummary, TREND_DAYS,
        posture_acceptance_not_found, posture_score,
    };

    /// A tenant's brand: `docs/architecture/contexts/tenant.md`, "The
    /// brand".
    pub use crate::application::branding::{BrandingRead, BrandingService, TenantDescription};
    pub use crate::application::ports::LogoStore;
    pub use crate::domain::branding::{
        Branding, CONTROL_CONTRAST, Color, DARK_BACKGROUNDS, LIGHT_BACKGROUNDS,
        LONGEST_SIGN_IN_MESSAGE, Language, TEXT_CONTRAST, Theme, ThemeColors, contrast,
    };
    pub use crate::domain::logo::{
        LARGEST_LOGO_BYTES, LONGEST_LOGO_SIDE, Logo, LogoId, LogoImage, LogoOwner, LogoSummary,
        is_logo_name, logo_not_found, logo_too_large,
    };

    /// Verified domains: `docs/architecture/contexts/tenant.md`,
    /// "Verified domains".
    pub use crate::application::domains::{
        CHECK_SKIPPED, DomainCheckLease, DomainChecker, DomainPorts, DomainService, LookupFailures,
    };
    pub use crate::application::ports::{
        DomainHolders, DomainResolver, DomainStore, DueDomainChecks,
    };
    pub use crate::domain::domains::{
        CHECK_INTERVAL, CheckOutcome, DomainName, DomainStatus, GRACE, LONGEST_DOMAIN_NAME,
        LOOKUP_TIME_LIMIT, MOST_DOMAINS, RECORD_LABEL, RECORD_VALUE_PREFIX, RETRY_INTERVAL,
        TOKEN_BYTES, TOKEN_LENGTH, TenantDomain, TenantDomainEvent, TenantDomainId,
        TenantDomainSnapshot, TxtAnswer, VerificationToken, domain_already_claimed, domain_changed,
        domain_name_invalid, domain_not_found, domain_taken, too_many_domains,
    };

    /// A tenant's host: `docs/architecture/contexts/tenant.md`, "A
    /// tenant's host".
    pub use crate::application::host::{HostPorts, HostRead, HostService};
    pub use crate::application::ports::{HostDirectory, HostStore, ListedHost};
    pub use crate::domain::host::{
        HTTPS_PORT, HostOffer, HostRemoval, TenantHost, TenantHostEvent, TenantHostId,
        TenantHostSnapshot, host_changed, host_domain_not_verified, host_not_found, host_reserved,
        hosts_not_offered, origin_of,
    };

    /// Deleting a tenant: `docs/architecture/contexts/tenant.md`,
    /// "Deletion and the purge".
    pub use crate::application::purge::{
        CheckedReport, PASSES_PER_RUN, PurgeOutcome, PurgePorts, PurgeRun, TenantPurgeService,
    };
    pub use crate::domain::purge::{
        AuditChain, AuditChainEnd, PurgeReport, REPORT_ALGORITHM, REPORT_TYPE, SignedReport,
        TableRows, TenantPurge, compact as compact_report, hex,
        signing_input as report_signing_input,
    };
    pub use hodor_kernel::Caller;

    /// The guards of the administration interface:
    /// `docs/architecture/contexts/tenant.md`, "Guards of the
    /// administration interface".
    pub use crate::application::guards::{
        Claim, ClaimId, IdempotencyStore, InterfaceGuardPorts, InterfaceGuards, KeptAnswer, Lock,
        LockHolderId, NewClaim, ResourceLocks, StoredClaim, StoredKey,
    };
    /// Limits on requests: `docs/architecture/contexts/tenant.md`,
    /// "Limits on requests".
    pub use crate::application::limits::{
        Admission, Counted, Counter, LimitedRequest, RequestLimiter, RequestLimits,
    };
    pub use crate::domain::guards::{
        Fingerprint, IDEMPOTENCY_ANSWER_PURPOSE, IDEMPOTENCY_CLAIM_LIFETIME,
        IDEMPOTENCY_KEY_LIFETIME, IdempotencyKey, LONGEST_IDEMPOTENCY_KEY, RESOURCE_LOCK_LIFETIME,
        names, tag_of,
    };
    pub use crate::domain::limits::{
        Bound, LONGEST_COUNTED_CLIENT_ID, LimitedEndpoint, MOST_PER_MINUTE, RequestLimit,
        RequestLimitCeilings, RequestLimitPolicy, WINDOW_SECONDS, Window, counted_address,
    };
}
