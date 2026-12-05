//! What the federation context's list is read by: the tenant's identity
//! providers. See `docs/api/admin-conventions.md`, "The fields of each
//! list".
//!
//! The functions here say how a provider matches a filter, and its value
//! of a field it is sorted by, for a store that holds its providers in
//! memory; the one on PostgreSQL says the same in its query.

use crate::domain::provider::IdentityProvider;
use hodor_kernel::list::{FieldKind, FieldValue, Filter, ListField, ListShape};

/// The kinds of a provider, as a filter takes them.
pub const PROVIDER_KINDS: &[&str] = &[
    "openid_connect",
    "github",
    "apple",
    "microsoft",
    "facebook",
    "linkedin",
    "ldap",
    "saml",
];

/// The statuses of a provider, as a filter takes them.
pub const PROVIDER_STATUSES: &[&str] = &["enabled", "disabled"];

/// The tenant's identity providers.
pub static PROVIDERS: ListShape = ListShape {
    name: "identity providers",
    fields: &[
        ListField::filter("kind", FieldKind::Choice(PROVIDER_KINDS)),
        ListField::filter("status", FieldKind::Choice(PROVIDER_STATUSES)),
        ListField::sort("display_name", FieldKind::Text),
        ListField::sort("alias", FieldKind::Text),
        ListField::sort("created_at", FieldKind::Time),
        ListField::sort("updated_at", FieldKind::Time),
    ],
    search: "the display name or the alias",
};

/// A provider's value of a field the providers are sorted by.
#[must_use]
pub fn provider_value(provider: &IdentityProvider, field: &str) -> FieldValue {
    let snapshot = provider.snapshot();
    match field {
        "display_name" => FieldValue::text(&snapshot.settings.display_name),
        "alias" => FieldValue::text(snapshot.alias.as_str()),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether a provider matches a filter of the providers.
#[must_use]
pub fn provider_matches(provider: &IdentityProvider, filter: &Filter) -> bool {
    let snapshot = provider.snapshot();
    let word = match filter.field {
        "kind" => snapshot.kind.as_str(),
        "status" => snapshot.status.as_str(),
        _ => return false,
    };
    filter.value == FieldValue::Text(word.to_owned())
}

/// Whether the display name or the alias of a provider starts with a
/// search, in lowercase.
#[must_use]
pub fn provider_named(provider: &IdentityProvider, search: &str) -> bool {
    let snapshot = provider.snapshot();
    snapshot
        .settings
        .display_name
        .to_lowercase()
        .starts_with(search)
        || snapshot.alias.as_str().to_lowercase().starts_with(search)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::provider::{ProviderKind, ProviderStatus};

    #[test]
    fn the_words_a_filter_takes_are_the_words_of_the_domain() {
        for kind in [
            ProviderKind::OpenIdConnect,
            ProviderKind::GitHub,
            ProviderKind::Apple,
            ProviderKind::Microsoft,
            ProviderKind::Facebook,
            ProviderKind::LinkedIn,
            ProviderKind::Ldap,
            ProviderKind::Saml,
        ] {
            assert!(PROVIDER_KINDS.contains(&kind.as_str()));
        }
        for status in [ProviderStatus::Enabled, ProviderStatus::Disabled] {
            assert!(PROVIDER_STATUSES.contains(&status.as_str()));
        }
    }
}
