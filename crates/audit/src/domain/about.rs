//! The audit records about a person, as the export of the person's data
//! writes them: nothing of another person. See
//! `docs/architecture/contexts/audit.md`, "Records about a person".

use crate::domain::record::AuditRecord;
use hodor_kernel::{Actor, Timestamp, UserId};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

/// The most records about a person an export holds.
pub const MOST_RECORDS_ABOUT_A_PERSON: usize = 10_000;

/// The audit records about a person, newest first, and whether there are
/// older ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordsAbout {
    /// The records, newest first, at most
    /// [`MOST_RECORDS_ABOUT_A_PERSON`].
    pub records: Vec<AuditRecord>,
    /// Whether older records about the person were left out.
    pub more: bool,
}

impl RecordsAbout {
    /// Every identifier of a user the records may name besides the
    /// person: the actors and every value in the details, at any depth,
    /// that reads as one. The identity context says which are users.
    #[must_use]
    pub fn candidates(&self, person: UserId) -> Vec<UserId> {
        let mut found = BTreeSet::new();
        for record in &self.records {
            if let Actor::User(actor) = record.actor {
                found.insert(actor);
            }
            identifiers_in(&record.details, &mut found);
        }
        found.remove(&person);
        found.into_iter().collect()
    }
}

/// One record about a person, as the export writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAboutPerson {
    /// The record's position in the tenant's chain.
    pub sequence: u64,
    /// The event's type.
    pub action: String,
    /// When it happened.
    pub occurred_at: Timestamp,
    /// `person`, `another_user`, `client:<id>`, `system` or `anonymous`.
    pub actor: String,
    /// The client it concerns, as recorded.
    pub client: Option<String>,
    /// The address of the request, only when the person caused it.
    pub address: Option<IpAddr>,
    /// The details, unless they name another user.
    pub details: Option<Value>,
    /// Whether the details were left out because they name another user.
    pub names_another_user: bool,
}

/// Writes `record` for the export of `person`'s data, where `others` are
/// the users of the tenant, other than the person, among the identifiers
/// the records name.
#[must_use]
pub fn about_person(
    record: &AuditRecord,
    person: UserId,
    others: &HashSet<UserId>,
) -> RecordAboutPerson {
    let caused = record.actor == Actor::User(person);
    let actor = match record.actor {
        Actor::User(user) if user == person => "person".to_owned(),
        Actor::User(_) => "another_user".to_owned(),
        Actor::Client(client) => format!("client:{client}"),
        Actor::System => "system".to_owned(),
        Actor::Anonymous => "anonymous".to_owned(),
    };
    let mut named = BTreeSet::new();
    identifiers_in(&record.details, &mut named);
    let names_another_user = named
        .iter()
        .any(|user| *user != person && others.contains(user));
    RecordAboutPerson {
        sequence: record.sequence,
        action: record.action.clone(),
        occurred_at: record.occurred_at,
        actor,
        client: record.client(),
        address: if caused { record.address } else { None },
        details: (!names_another_user).then(|| record.details.clone()),
        names_another_user,
    }
}

/// Every text in `value`, at any depth, that reads as an identifier.
fn identifiers_in(value: &Value, found: &mut BTreeSet<UserId>) {
    match value {
        Value::String(text) => {
            if let Ok(id) = text.parse::<UserId>() {
                found.insert(id);
            }
        }
        Value::Array(items) => {
            for item in items {
                identifiers_in(item, found);
            }
        }
        Value::Object(fields) => {
            for item in fields.values() {
                identifiers_in(item, found);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::{CorrelationId, EventId};
    use serde_json::json;

    fn record(actor: Actor, details: Value) -> AuditRecord {
        AuditRecord {
            sequence: 7,
            event_id: EventId::generate(),
            action: "identity.user_suspended".to_owned(),
            occurred_at: Timestamp::UNIX_EPOCH,
            recorded_at: Timestamp::UNIX_EPOCH,
            actor,
            correlation_id: CorrelationId::generate(),
            address: Some("203.0.113.7".parse().expect("an address")),
            details,
            previous_hash: [0; 32],
            hash: [1; 32],
        }
    }

    #[test]
    fn what_the_person_caused_keeps_its_address_and_details() {
        let ana = UserId::generate();
        let written = about_person(
            &record(Actor::User(ana), json!({ "user_id": ana.to_string() })),
            ana,
            &HashSet::new(),
        );
        assert_eq!(written.actor, "person");
        assert_eq!(written.address, Some("203.0.113.7".parse().expect("ip")));
        assert_eq!(written.details, Some(json!({ "user_id": ana.to_string() })));
        assert!(!written.names_another_user);
    }

    #[test]
    fn another_user_who_acted_is_never_named_nor_their_address() {
        let (ana, admin) = (UserId::generate(), UserId::generate());
        let written = about_person(
            &record(
                Actor::User(admin),
                json!({ "user_id": ana.to_string(), "reason": "on leave" }),
            ),
            ana,
            &HashSet::from([admin]),
        );
        assert_eq!(written.actor, "another_user");
        assert_eq!(written.address, None);
        assert_eq!(
            written.details,
            Some(json!({ "user_id": ana.to_string(), "reason": "on leave" }))
        );
    }

    #[test]
    fn details_that_name_another_user_at_any_depth_are_left_out() {
        let (ana, bia) = (UserId::generate(), UserId::generate());
        for details in [
            json!({ "user_id": ana.to_string(), "member_id": bia.to_string() }),
            json!({ "user_id": ana.to_string(), "owners": [bia.to_string()] }),
            json!({ "change": { "from": { "user": bia.to_string() } } }),
        ] {
            let written = about_person(
                &record(Actor::System, details.clone()),
                ana,
                &HashSet::from([bia]),
            );
            assert_eq!(written.details, None, "{details}");
            assert!(written.names_another_user);
            assert_eq!(written.actor, "system");
        }
    }

    #[test]
    fn an_identifier_that_is_not_a_user_leaves_the_details() {
        let ana = UserId::generate();
        let session = UserId::generate();
        let written = about_person(
            &record(
                Actor::Anonymous,
                json!({ "user_id": ana.to_string(), "session_id": session.to_string() }),
            ),
            ana,
            &HashSet::new(),
        );
        assert!(written.details.is_some());
        assert_eq!(written.actor, "anonymous");
        assert_eq!(written.address, None);
    }

    #[test]
    fn the_candidates_are_every_identifier_but_the_persons() {
        let (ana, admin, bia) = (UserId::generate(), UserId::generate(), UserId::generate());
        let about = RecordsAbout {
            records: vec![
                record(Actor::User(admin), json!({ "user_id": ana.to_string() })),
                record(Actor::User(ana), json!({ "x": [{ "y": bia.to_string() }] })),
            ],
            more: false,
        };
        let candidates: BTreeSet<UserId> = about.candidates(ana).into_iter().collect();
        assert_eq!(candidates, BTreeSet::from([admin, bia]));
    }
}
