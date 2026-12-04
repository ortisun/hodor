//! The export of a person's data on in-memory stores, for the test worlds
//! that do not test the export itself: every installation exports, so
//! every state has one.

use hodor_audit::api::AuditService;
use hodor_audit::testing::InMemoryAuditLog;
use hodor_authentication::api::FactorService;
use hodor_identity::api::{GroupService, IdentityService, OrganizationService};
use hodor_identity::testing::{
    FixedGroupPolicy, InMemoryGroups, InMemoryInvitations, InMemoryOrganizations, InMemoryUsers,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_protocol_http::PersonalData;
use hodor_session::api::SessionService;
use std::sync::Arc;

/// An export over `identity`, `factors` and `sessions`, with groups,
/// organizations and an audit log of its own, and no consents or links.
pub(crate) fn personal_data(
    units_of_work: &InMemoryUnitOfWorkFactory,
    clock: &Arc<FixedClock>,
    identity: &IdentityService,
    factors: &FactorService,
    sessions: &SessionService,
) -> PersonalData {
    let units = || Arc::new(units_of_work.clone());
    let users = Arc::new(InMemoryUsers::default());
    PersonalData {
        identity: identity.clone(),
        groups: GroupService::new(
            units(),
            Arc::new(InMemoryGroups::default()),
            users.clone(),
            Arc::new(FixedGroupPolicy(5)),
            clock.clone(),
        ),
        organizations: OrganizationService::new(
            units(),
            Arc::new(InMemoryOrganizations::default()),
            Arc::new(InMemoryInvitations::default()),
            users,
            clock.clone(),
        ),
        factors: factors.clone(),
        sessions: sessions.clone(),
        consents: None,
        federation: None,
        audit: AuditService::new(
            units(),
            Arc::new(InMemoryAuditLog::default()),
            Arc::new(FakeDigest),
            clock.clone(),
        ),
        clock: clock.clone(),
    }
}
