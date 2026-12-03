//! What the identity context's lists are read by: the users, the groups,
//! the organizations, the service accounts and the agents of a tenant.
//! See `docs/api/admin-conventions.md`, "The fields of each list".
//!
//! The functions here say how an item matches a filter or a search, and
//! its value of a field it is sorted by, for a repository that holds its
//! items in memory; the one on PostgreSQL says the same in its query.

use crate::domain::group::Group;
use crate::domain::identifier::IdentifierKind;
use crate::domain::organization::Organization;
use crate::domain::user::User;
use crate::domain::workload::WorkloadStatus;
use hodor_kernel::list::{FieldKind, FieldValue, Filter, ListField, ListShape};

/// The statuses of a user, as a filter takes them.
pub const USER_STATUSES: &[&str] = &["pending", "active", "suspended", "deactivated", "deleted"];

/// The kinds of a user, as a filter takes them.
pub const USER_KINDS: &[&str] = &["human", "service_account", "agent"];

/// The statuses of a workload, as a filter takes them.
pub const WORKLOAD_STATUSES: &[&str] = &["active", "disabled"];

/// The tenant's users.
pub static USERS: ListShape = ListShape {
    name: "users",
    fields: &[
        ListField::filter("status", FieldKind::Choice(USER_STATUSES)),
        ListField::filter("kind", FieldKind::Choice(USER_KINDS)),
        ListField::filter("email", FieldKind::Text),
        ListField::filter("username", FieldKind::Text),
        ListField::sort("created_at", FieldKind::Time),
        ListField::sort("updated_at", FieldKind::Time),
        ListField::sort("display_name", FieldKind::Text),
    ],
    search: "the display name, an email address or a username",
};

/// The tenant's groups.
pub static GROUPS: ListShape = ListShape {
    name: "groups",
    fields: NAMED,
    search: "the name",
};

/// The tenant's organizations.
pub static ORGANIZATIONS: ListShape = ListShape {
    name: "organizations",
    fields: NAMED,
    search: "the name",
};

const NAMED: &[ListField] = &[
    ListField::both("name", FieldKind::Text),
    ListField::sort("created_at", FieldKind::Time),
    ListField::sort("updated_at", FieldKind::Time),
];

const WORKLOADS: &[ListField] = &[
    ListField::filter("status", FieldKind::Choice(WORKLOAD_STATUSES)),
    ListField::sort("name", FieldKind::Text),
    ListField::sort("created_at", FieldKind::Time),
    ListField::sort("updated_at", FieldKind::Time),
];

/// The tenant's service accounts that are not deleted.
pub static SERVICE_ACCOUNTS: ListShape = ListShape {
    name: "service accounts",
    fields: WORKLOADS,
    search: "the name",
};

/// The tenant's agents that are not deleted.
pub static AGENTS: ListShape = ListShape {
    name: "agents",
    fields: WORKLOADS,
    search: "the name",
};

fn display_name(user: &User) -> &str {
    user.snapshot()
        .profile
        .display_name
        .as_deref()
        .unwrap_or_default()
}

fn has_identifier(user: &User, kind: IdentifierKind, value: &FieldValue) -> bool {
    user.identifiers().iter().any(|identifier| {
        identifier.value.kind() == kind && *value == FieldValue::text(identifier.value.normalized())
    })
}

/// A user's value of a field the users are sorted by; a workload's too,
/// its name being its display name.
#[must_use]
pub fn user_value(user: &User, field: &str) -> FieldValue {
    let snapshot = user.snapshot();
    match field {
        "display_name" | "name" => FieldValue::text(display_name(user)),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether a user matches a filter of the users.
#[must_use]
pub fn user_matches(user: &User, filter: &Filter) -> bool {
    match filter.field {
        "status" => filter.value == FieldValue::Text(user.status().as_str().to_owned()),
        "kind" => filter.value == FieldValue::Text(user.kind().as_str().to_owned()),
        "email" => has_identifier(user, IdentifierKind::Email, &filter.value),
        "username" => has_identifier(user, IdentifierKind::Username, &filter.value),
        _ => false,
    }
}

/// Whether the display name, an email address or a username of a user
/// starts with a search, in lowercase.
#[must_use]
pub fn user_named(user: &User, search: &str) -> bool {
    display_name(user).to_lowercase().starts_with(search)
        || user.identifiers().iter().any(|identifier| {
            identifier
                .value
                .normalized()
                .to_lowercase()
                .starts_with(search)
        })
}

/// Whether a workload matches a filter of a list of workloads.
#[must_use]
pub fn workload_matches(user: &User, filter: &Filter) -> bool {
    let status = WorkloadStatus::of(user.status()).unwrap_or(WorkloadStatus::Disabled);
    filter.field == "status" && filter.value == FieldValue::Text(status.as_str().to_owned())
}

/// Whether the name of a workload starts with a search, in lowercase.
#[must_use]
pub fn workload_named(user: &User, search: &str) -> bool {
    display_name(user).to_lowercase().starts_with(search)
}

/// A group's value of a field the groups are sorted by.
#[must_use]
pub fn group_value(group: &Group, field: &str) -> FieldValue {
    let snapshot = group.snapshot();
    match field {
        "name" => FieldValue::text(group.name().as_str()),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether a group matches a filter, or a search, of its name.
#[must_use]
pub fn group_matches(group: &Group, filter: &Filter) -> bool {
    filter.field == "name" && filter.value == FieldValue::text(group.name().as_str())
}

/// An organization's value of a field the organizations are sorted by.
#[must_use]
pub fn organization_value(organization: &Organization, field: &str) -> FieldValue {
    let snapshot = organization.snapshot();
    match field {
        "name" => FieldValue::text(organization.name().as_str()),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether an organization matches a filter of its name.
#[must_use]
pub fn organization_matches(organization: &Organization, filter: &Filter) -> bool {
    filter.field == "name" && filter.value == FieldValue::text(organization.name().as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::{UserKind, UserStatus};

    #[test]
    fn the_words_a_filter_takes_are_the_words_of_the_domain() {
        for status in [
            UserStatus::Pending,
            UserStatus::Active,
            UserStatus::Suspended,
            UserStatus::Deactivated,
            UserStatus::Deleted,
        ] {
            assert!(USER_STATUSES.contains(&status.as_str()));
        }
        for kind in [UserKind::Human, UserKind::ServiceAccount, UserKind::Agent] {
            assert!(USER_KINDS.contains(&kind.as_str()));
        }
        for status in [WorkloadStatus::Active, WorkloadStatus::Disabled] {
            assert!(WORKLOAD_STATUSES.contains(&status.as_str()));
        }
        assert_eq!(USER_STATUSES.len(), 5);
        assert_eq!(WORKLOAD_STATUSES.len(), 2);
    }

    #[test]
    fn every_list_is_sorted_by_when_its_items_were_made() {
        for shape in [&USERS, &GROUPS, &ORGANIZATIONS, &SERVICE_ACCOUNTS, &AGENTS] {
            assert!(
                shape.field("created_at").is_some_and(|field| field.sort),
                "{}",
                shape.name
            );
        }
    }
}
