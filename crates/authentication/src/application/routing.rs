//! Asking the routing rules, at every way in that reads an address or
//! finds a person. See `docs/architecture/contexts/authentication.md`,
//! "Routing", and `docs/architecture/contexts/federation.md`, "How the
//! server holds the route".

use crate::application::ports::{RoutingQuestion, SignInRouting};
use hodor_identity::api::{IdentifierKind, User};
use hodor_kernel::{DomainError, TenantContext};
use std::sync::Arc;

/// The routing rules a use case asks, if this installation routes at all.
pub(crate) type Routing = Option<Arc<dyn SignInRouting>>;

/// Whether Hodor's own ways are allowed for `question`. Without routing,
/// as in an installation that offers no provider, they always are.
pub(crate) async fn own_ways_allowed(
    routing: &Routing,
    tenant: &TenantContext,
    question: RoutingQuestion<'_>,
) -> Result<bool, DomainError> {
    match routing {
        Some(routing) => routing.own_ways_allowed(tenant, question).await,
        None => Ok(true),
    }
}

/// The person's own primary email address, whose domain the routing rules
/// read whatever the person typed: a username or a passkey does not go
/// around a rule of the person's domain.
pub(crate) fn own_address(user: &User) -> Option<String> {
    user.primary_identifier(IdentifierKind::Email)
        .map(|identifier| identifier.value.normalized().to_owned())
}
