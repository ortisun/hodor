//! A link waiting at a sign-in for the person to prove the account it is
//! for. See `docs/architecture/contexts/federation.md`, "Linking at a
//! sign-in", and Decision 0127.

use crate::domain::link::Subject;
use crate::domain::provider::ProviderId;
use hodor_authentication::api::TransactionId;
use hodor_kernel::{Timestamp, UserId};
use time::Duration;

/// How long a pending link waits for its sign-in to complete.
pub const PENDING_LINK_LIFETIME: Duration = Duration::minutes(10);

/// What Hodor remembers when an identity arrives whose address an account
/// of the tenant has: the identity, and the account the person is to
/// prove. It belongs to one sign-in, and is taken once, when that sign-in
/// completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLink {
    /// The sign-in it belongs to.
    pub transaction_id: TransactionId,
    /// The provider of the identity.
    pub provider_id: ProviderId,
    /// The provider's subject for the person.
    pub subject: Subject,
    /// The account whose address the provider vouched for.
    pub user_id: UserId,
    /// When it can no longer be made.
    pub expires_at: Timestamp,
}

/// How the account of a pending link was proved, from the methods the
/// sign-in satisfied: its password, a passkey, or a provider already
/// linked to it. `None` when none of them was: a code or a link by email
/// proves the mailbox, which the provider vouched for already.
#[must_use]
pub fn proof_of_account(methods: &[String]) -> Option<&'static str> {
    let used = |method: &str| methods.iter().any(|satisfied| satisfied == method);
    if used("password") {
        Some("password")
    } else if used("passkey") {
        Some("passkey")
    } else if used("external") {
        Some("another_provider")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::proof_of_account;

    fn methods(names: &[&str]) -> Vec<String> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    #[test]
    fn the_account_is_proved_by_its_own_way_in() {
        assert_eq!(proof_of_account(&methods(&["password"])), Some("password"));
        assert_eq!(
            proof_of_account(&methods(&["password", "totp"])),
            Some("password")
        );
        assert_eq!(proof_of_account(&methods(&["passkey"])), Some("passkey"));
        assert_eq!(
            proof_of_account(&methods(&["external", "webauthn"])),
            Some("another_provider")
        );
    }

    #[test]
    fn a_code_or_a_link_by_email_proves_nothing() {
        for proved in [
            &["email_code"][..],
            &["email_link"],
            &["email_code", "totp"],
            &["totp"],
            &[],
        ] {
            assert_eq!(proof_of_account(&methods(proved)), None, "{proved:?}");
        }
    }
}
