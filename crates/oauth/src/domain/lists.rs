//! What the OAuth context's lists are read by: the tenant's applications
//! and an application's clients. See `docs/api/admin-conventions.md`,
//! "The fields of each list".
//!
//! The functions here say how an item matches a filter, and its value of
//! a field it is sorted by, for a repository that holds its items in
//! memory; the one on PostgreSQL says the same in its query.

use crate::domain::application::Application;
use crate::domain::client::Client;
use hodor_kernel::list::{FieldKind, FieldValue, Filter, ListField, ListShape};

/// The statuses of an application or a client, as a filter takes them.
pub const STATUSES: &[&str] = &["enabled", "disabled"];

/// The types of a client, as a filter takes them.
pub const CLIENT_TYPES: &[&str] = &["confidential", "public"];

/// The methods a client proves who it is with, as a filter takes them.
pub const AUTHENTICATION_METHODS: &[&str] = &[
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "spiffe_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
    "spiffe_x509",
    "linkerd_identity",
    "none",
];

/// The tenant's applications.
pub static APPLICATIONS: ListShape = ListShape {
    name: "applications",
    fields: &[
        ListField::filter("status", FieldKind::Choice(STATUSES)),
        ListField::filter("first_party", FieldKind::Boolean),
        ListField::sort("name", FieldKind::Text),
        ListField::sort("created_at", FieldKind::Time),
        ListField::sort("updated_at", FieldKind::Time),
    ],
    search: "the name",
};

/// The clients of an application.
pub static CLIENTS: ListShape = ListShape {
    name: "clients",
    fields: &[
        ListField::filter("status", FieldKind::Choice(STATUSES)),
        ListField::filter("type", FieldKind::Choice(CLIENT_TYPES)),
        ListField::filter(
            "authentication_method",
            FieldKind::Choice(AUTHENTICATION_METHODS),
        ),
        ListField::sort("name", FieldKind::Text),
        ListField::sort("created_at", FieldKind::Time),
        ListField::sort("updated_at", FieldKind::Time),
    ],
    search: "the name",
};

fn word(value: &str) -> FieldValue {
    FieldValue::Text(value.to_owned())
}

/// An application's value of a field the applications are sorted by.
#[must_use]
pub fn application_value(application: &Application, field: &str) -> FieldValue {
    let snapshot = application.snapshot();
    match field {
        "name" => FieldValue::text(&snapshot.settings.name),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether an application matches a filter of the applications.
#[must_use]
pub fn application_matches(application: &Application, filter: &Filter) -> bool {
    let snapshot = application.snapshot();
    match filter.field {
        "status" => filter.value == word(snapshot.status.as_str()),
        "first_party" => filter.value == FieldValue::Boolean(snapshot.settings.first_party),
        _ => false,
    }
}

/// Whether the name of an application starts with a search, in lowercase.
#[must_use]
pub fn application_named(application: &Application, search: &str) -> bool {
    application
        .snapshot()
        .settings
        .name
        .to_lowercase()
        .starts_with(search)
}

/// A client's value of a field the clients are sorted by.
#[must_use]
pub fn client_value(client: &Client, field: &str) -> FieldValue {
    let snapshot = client.snapshot();
    match field {
        "name" => FieldValue::text(&snapshot.settings.name),
        "updated_at" => FieldValue::time(snapshot.updated_at),
        _ => FieldValue::time(snapshot.created_at),
    }
}

/// Whether a client matches a filter of the clients.
#[must_use]
pub fn client_matches(client: &Client, filter: &Filter) -> bool {
    let snapshot = client.snapshot();
    match filter.field {
        "status" => filter.value == word(snapshot.status.as_str()),
        "type" => filter.value == word(snapshot.client_type.as_str()),
        "authentication_method" => {
            filter.value == word(snapshot.settings.authentication_method.as_str())
        }
        _ => false,
    }
}

/// Whether the name of a client starts with a search, in lowercase.
#[must_use]
pub fn client_named(client: &Client, search: &str) -> bool {
    client
        .snapshot()
        .settings
        .name
        .to_lowercase()
        .starts_with(search)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::application::Status;
    use crate::domain::client::{AuthenticationMethod, ClientType};

    #[test]
    fn the_words_a_filter_takes_are_the_words_of_the_domain() {
        for status in [Status::Enabled, Status::Disabled] {
            assert!(STATUSES.contains(&status.as_str()));
        }
        for client_type in [ClientType::Confidential, ClientType::Public] {
            assert!(CLIENT_TYPES.contains(&client_type.as_str()));
        }
        for name in AUTHENTICATION_METHODS {
            let method = AuthenticationMethod::parse(name).expect(name);
            assert_eq!(method.as_str(), *name);
        }
    }
}
