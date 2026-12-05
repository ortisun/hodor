//! A search of a tenant's audit records: its filters, its order and where
//! it continues.
//!
//! The grammar is that of the lists of the administration interface
//! (Decision 0109), with the audit log's own fields; see
//! `docs/api/admin-api.md`, "The audit log", and
//! `docs/architecture/contexts/audit.md`, "Searching".

use crate::domain::record::AuditRecord;
use hodor_kernel::list::LONGEST_FILTER_VALUE;
use hodor_kernel::{Actor, ClientActorId, DomainError, PageRequest, Timestamp, UserId};
use std::net::IpAddr;
use time::format_description::well_known::Rfc3339;

/// The filters the audit log takes, as they are written in a query.
pub const FILTERS: [&str; 7] = [
    "actor", "action", "target", "client", "address", "since", "until",
];

/// Which event types a search keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionFilter {
    /// One event type, such as `identity.user_suspended`.
    Exact(String),
    /// Every event type of a context, such as `identity`, written
    /// `identity.*`.
    Context(String),
}

impl ActionFilter {
    /// Whether an action is kept.
    #[must_use]
    pub fn matches(&self, action: &str) -> bool {
        match self {
            Self::Exact(exact) => action == exact,
            Self::Context(context) => action
                .strip_prefix(context.as_str())
                .is_some_and(|rest| rest.starts_with('.')),
        }
    }
}

/// An address or a network: an address with the number of its leading
/// bits that must match. The bits past them are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    bits: u8,
}

fn masked(address: IpAddr, bits: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

impl Network {
    /// Reads `203.0.113.7`, `203.0.113.0/24`, `2001:db8::1` or
    /// `2001:db8::/32`. Bits past the prefix are dropped.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => {
                let address: IpAddr = address.parse().ok()?;
                if bits.is_empty() || !bits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                (address, bits.parse::<u8>().ok()?)
            }
            None => {
                let address: IpAddr = text.parse().ok()?;
                let bits = if address.is_ipv4() { 32 } else { 128 };
                (address, bits)
            }
        };
        let widest = if address.is_ipv4() { 32 } else { 128 };
        (bits <= widest).then(|| Self {
            address: masked(address, bits),
            bits,
        })
    }

    /// Whether an address is in the network.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        address.is_ipv4() == self.address.is_ipv4() && masked(address, self.bits) == self.address
    }
}

impl std::fmt::Display for Network {
    /// Written as PostgreSQL reads an `inet`: `203.0.113.0/24`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.bits)
    }
}

/// Reads an actor as the hash writes it: `user:<identifier>`,
/// `client:<identifier>`, `system` or `anonymous`.
#[must_use]
pub fn parse_actor(text: &str) -> Option<Actor> {
    match text {
        "system" => Some(Actor::System),
        "anonymous" => Some(Actor::Anonymous),
        _ => match text.split_once(':')? {
            ("user", id) => id.parse::<UserId>().ok().map(Actor::User),
            ("client", id) => id.parse::<ClientActorId>().ok().map(Actor::Client),
            _ => None,
        },
    }
}

/// A search of a tenant's audit records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQuery {
    /// Only records of this actor.
    pub actor: Option<Actor>,
    /// Only records of these event types.
    pub action: Option<ActionFilter>,
    /// Only records whose details name this identifier.
    pub target: Option<String>,
    /// Only records of this client.
    pub client: Option<String>,
    /// Only records from this address or network.
    pub address: Option<Network>,
    /// Only records that occurred at or after this moment.
    pub since: Option<Timestamp>,
    /// Only records that occurred before this moment.
    pub until: Option<Timestamp>,
    /// Newest first instead of oldest first.
    pub newest_first: bool,
    /// Only administrative changes: records of a person or a workload
    /// that a sign-in, a token or a person's own account did not write.
    /// Not a filter of the query string; the security posture asks it.
    pub administrative: bool,
    /// Continue past this sequence, in the order asked.
    pub after: Option<u64>,
    /// How many records a page holds.
    pub limit: u32,
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self {
            actor: None,
            action: None,
            target: None,
            client: None,
            address: None,
            since: None,
            until: None,
            newest_first: false,
            administrative: false,
            after: None,
            limit: PageRequest::DEFAULT_LIMIT,
        }
    }
}

fn query_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("request.query_invalid", message).with_detail(format!(
        "the audit log takes filter[{}], sort=sequence or -sequence, limit and cursor",
        FILTERS.join("], filter[")
    ))
}

fn cursor_invalid() -> DomainError {
    DomainError::invalid("request.cursor_invalid", "the cursor is not valid")
}

fn time(value: &str) -> Result<Timestamp, DomainError> {
    Timestamp::parse(value, &Rfc3339)
        .map_err(|_| query_invalid("a time is written in RFC 3339, such as 2026-11-20T00:00:00Z"))
}

impl AuditQuery {
    /// Reads a search from the decoded parameters of a query. Parameters
    /// that are not the audit log's are left alone, except `search` and a
    /// filter it does not have, which are refused.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `request.query_invalid` for a filter or an
    /// order the audit log does not have, a value it cannot hold, a field
    /// filtered twice, `search`, or a limit outside 1 to 200; and with
    /// `request.cursor_invalid` for a cursor of the other order or that is
    /// not a cursor.
    pub fn read<'a>(
        parameters: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, DomainError> {
        let mut query = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        let mut cursor = None;
        for (name, value) in parameters {
            if name == "search" {
                return Err(query_invalid("the audit log has no names to search"));
            }
            if name == "sort" {
                query.newest_first = match value {
                    "sequence" => false,
                    "-sequence" => true,
                    _ => return Err(query_invalid("the audit log is sorted by sequence alone")),
                };
                continue;
            }
            if name == "limit" {
                query.limit = value
                    .parse::<u32>()
                    .ok()
                    .filter(|limit| (1..=PageRequest::MAX_LIMIT).contains(limit))
                    .ok_or_else(|| query_invalid("limit must be a number from 1 to 200"))?;
                continue;
            }
            if name == "cursor" {
                cursor = Some(value);
                continue;
            }
            let Some(field) = name
                .strip_prefix("filter[")
                .and_then(|rest| rest.strip_suffix(']'))
            else {
                continue;
            };
            let Some(field) = FILTERS.into_iter().find(|known| *known == field) else {
                return Err(query_invalid("the audit log has no such filter"));
            };
            if seen.contains(&field) {
                return Err(query_invalid("a field is filtered once"));
            }
            seen.push(field);
            if value.is_empty() || value.chars().count() > LONGEST_FILTER_VALUE {
                return Err(query_invalid(
                    "a filter takes a value of 1 to 320 characters",
                ));
            }
            match field {
                "actor" => {
                    query.actor = Some(parse_actor(value).ok_or_else(|| {
                        query_invalid(
                            "an actor is user:<identifier>, client:<identifier>, system or anonymous",
                        )
                    })?);
                }
                "action" => {
                    query.action = Some(match value.strip_suffix(".*") {
                        Some(context) if !context.is_empty() && !context.contains('*') => {
                            ActionFilter::Context(context.to_owned())
                        }
                        _ if !value.contains('*') => ActionFilter::Exact(value.to_owned()),
                        _ => {
                            return Err(query_invalid(
                                "an action is an event type, or a context followed by .*",
                            ));
                        }
                    });
                }
                "target" => query.target = Some(value.to_owned()),
                "client" => query.client = Some(value.to_owned()),
                "address" => {
                    query.address = Some(Network::parse(value).ok_or_else(|| {
                        query_invalid(
                            "an address is an address or a network, such as 203.0.113.0/24",
                        )
                    })?);
                }
                "since" => query.since = Some(time(value)?),
                _ => query.until = Some(time(value)?),
            }
        }
        if let Some(cursor) = cursor {
            let digits = if query.newest_first {
                cursor.strip_prefix('-').ok_or_else(cursor_invalid)?
            } else {
                cursor
            };
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(cursor_invalid());
            }
            query.after = Some(digits.parse().map_err(|_| cursor_invalid())?);
        }
        Ok(query)
    }

    /// Whether a record is kept by the filters. The order and the cursor
    /// are not filters.
    #[must_use]
    pub fn matches(&self, record: &AuditRecord) -> bool {
        self.actor.is_none_or(|actor| record.actor == actor)
            && self
                .action
                .as_ref()
                .is_none_or(|action| action.matches(&record.action))
            && self
                .target
                .as_ref()
                .is_none_or(|target| record.targets().contains(target))
            && self
                .client
                .as_ref()
                .is_none_or(|client| record.client().as_ref() == Some(client))
            && self.address.is_none_or(|network| {
                record
                    .address
                    .is_some_and(|address| network.contains(address))
            })
            && self.since.is_none_or(|since| record.occurred_at >= since)
            && self.until.is_none_or(|until| record.occurred_at < until)
            && (!self.administrative || crate::domain::signal::is_administrative(record))
    }

    /// Whether a record lies past the cursor, in the order asked.
    #[must_use]
    pub fn is_past_cursor(&self, sequence: u64) -> bool {
        self.after.is_none_or(|after| {
            if self.newest_first {
                sequence < after
            } else {
                sequence > after
            }
        })
    }

    /// The cursor that continues after a record, in the order asked.
    #[must_use]
    pub fn cursor_after(&self, sequence: u64) -> String {
        if self.newest_first {
            format!("-{sequence}")
        } else {
            sequence.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::record::ChainHead;
    use hodor_kernel::random::testing::FakeDigest;
    use hodor_kernel::{CorrelationId, EventEnvelope, EventId, EventMetadata, TenantId};
    use serde_json::json;

    fn read(query: &[(&str, &str)]) -> Result<AuditQuery, DomainError> {
        AuditQuery::read(query.iter().copied())
    }

    fn code(query: &[(&str, &str)]) -> String {
        read(query).expect_err("refused").code().to_owned()
    }

    fn record(
        action: &str,
        actor: Actor,
        address: Option<&str>,
        details: serde_json::Value,
    ) -> AuditRecord {
        let event = EventEnvelope {
            metadata: EventMetadata {
                event_id: EventId::generate(),
                tenant_id: TenantId::generate(),
                occurred_at: Timestamp::UNIX_EPOCH + time::Duration::days(10),
                actor,
                correlation_id: CorrelationId::generate(),
                address: address.map(|address| address.parse().expect("address")),
            },
            event_type: action.to_owned(),
            payload: details,
        };
        AuditRecord::next(
            TenantId::generate(),
            &ChainHead::EMPTY,
            &event,
            Timestamp::UNIX_EPOCH,
            &FakeDigest,
        )
    }

    #[test]
    fn every_filter_is_read() {
        let user = UserId::generate();
        let query = read(&[
            ("filter[actor]", &format!("user:{user}")),
            ("filter[action]", "identity.*"),
            ("filter[target]", "u-1"),
            ("filter[client]", "billing"),
            ("filter[address]", "203.0.113.77/24"),
            ("filter[since]", "2026-11-01T00:00:00Z"),
            ("filter[until]", "2026-11-02T00:00:00+01:00"),
            ("sort", "-sequence"),
            ("limit", "20"),
            ("cursor", "-42"),
            ("unrelated", "left alone"),
        ])
        .expect("read");
        assert_eq!(query.actor, Some(Actor::User(user)));
        assert_eq!(
            query.action,
            Some(ActionFilter::Context("identity".to_owned()))
        );
        assert_eq!(query.target.as_deref(), Some("u-1"));
        assert_eq!(query.client.as_deref(), Some("billing"));
        assert_eq!(
            query.address.map(|network| network.to_string()).as_deref(),
            Some("203.0.113.0/24")
        );
        assert!(query.since.is_some() && query.until.is_some());
        assert!(query.newest_first);
        assert_eq!((query.limit, query.after), (20, Some(42)));
        assert_eq!(read(&[]).expect("read"), AuditQuery::default());
    }

    #[test]
    fn what_the_audit_log_does_not_take_is_refused() {
        for query in [
            &[("filter[status]", "x")][..],
            &[("search", "ana")],
            &[("filter[actor]", "user:nobody")],
            &[("filter[actor]", "robot")],
            &[("filter[action]", "identity.*.x")],
            &[("filter[action]", ".*")],
            &[("filter[address]", "203.0.113.0/33")],
            &[("filter[address]", "somewhere")],
            &[("filter[since]", "yesterday")],
            &[("filter[target]", "")],
            &[("filter[client]", "a"), ("filter[client]", "b")],
            &[("sort", "occurred_at")],
            &[("limit", "0")],
            &[("limit", "201")],
        ] {
            assert_eq!(code(query), "request.query_invalid", "{query:?}");
        }
        assert!(
            read(&[("filter[status]", "x")])
                .expect_err("refused")
                .detail()
                .is_some_and(|detail| detail.contains("filter[address]"))
        );
        for query in [
            &[("cursor", "-4")][..],
            &[("cursor", "x")],
            &[("sort", "-sequence"), ("cursor", "4")],
            &[("cursor", "")],
        ] {
            assert_eq!(code(query), "request.cursor_invalid", "{query:?}");
        }
    }

    #[test]
    fn a_network_holds_its_addresses_and_no_others() {
        let network = Network::parse("2001:db8::/32").expect("network");
        assert!(network.contains("2001:db8:1::5".parse().expect("address")));
        assert!(!network.contains("2001:db9::5".parse().expect("address")));
        assert!(!network.contains("32.1.13.184".parse().expect("address")));
        let one = Network::parse("198.51.100.7").expect("address");
        assert_eq!(one.to_string(), "198.51.100.7/32");
        assert!(one.contains("198.51.100.7".parse().expect("address")));
        assert!(!one.contains("198.51.100.8".parse().expect("address")));
        assert!(
            Network::parse("0.0.0.0/0")
                .expect("all")
                .contains("192.0.2.1".parse().expect("address"))
        );
        assert!(Network::parse("198.51.100.7/").is_none());
        assert!(Network::parse("198.51.100.7/+8").is_none());
    }

    #[test]
    fn each_filter_keeps_what_it_names() {
        let ana = UserId::generate();
        let one = record(
            "identity.user_suspended",
            Actor::User(ana),
            Some("203.0.113.7"),
            json!({ "user_id": "u-1", "client_id": "billing" }),
        );
        let all = AuditQuery::default();
        assert!(all.matches(&one));
        let with = |query: &[(&str, &str)]| read(query).expect("read").matches(&one);
        assert!(with(&[("filter[actor]", &format!("user:{ana}"))]));
        assert!(!with(&[("filter[actor]", "system")]));
        assert!(with(&[("filter[action]", "identity.*")]));
        assert!(with(&[("filter[action]", "identity.user_suspended")]));
        assert!(!with(&[("filter[action]", "identity.user")]));
        assert!(!with(&[("filter[action]", "identit.*")]));
        assert!(with(&[("filter[target]", "u-1")]));
        assert!(with(&[("filter[target]", "billing")]));
        assert!(!with(&[("filter[target]", "u-2")]));
        assert!(with(&[("filter[client]", "billing")]));
        assert!(!with(&[("filter[client]", "u-1")]));
        assert!(with(&[("filter[address]", "203.0.113.0/24")]));
        assert!(!with(&[("filter[address]", "203.0.114.0/24")]));
        assert!(with(&[("filter[since]", "1970-01-11T00:00:00Z")]));
        assert!(!with(&[("filter[until]", "1970-01-11T00:00:00Z")]));
        assert!(with(&[("filter[until]", "1970-01-11T00:00:00.000001Z")]));
        assert!(!with(&[
            ("filter[actor]", &format!("user:{ana}")),
            ("filter[action]", "session.*"),
        ]));
        let nowhere = record("tenant.created", Actor::System, None, json!({}));
        assert!(
            !read(&[("filter[address]", "0.0.0.0/0")])
                .expect("read")
                .matches(&nowhere)
        );
    }

    #[test]
    fn a_cursor_continues_in_the_order_it_was_made_in() {
        let oldest_first = read(&[("cursor", "5")]).expect("read");
        assert!(oldest_first.is_past_cursor(6) && !oldest_first.is_past_cursor(5));
        assert_eq!(oldest_first.cursor_after(9), "9");
        let newest_first = read(&[("sort", "-sequence"), ("cursor", "-5")]).expect("read");
        assert!(newest_first.is_past_cursor(4) && !newest_first.is_past_cursor(5));
        assert_eq!(newest_first.cursor_after(9), "-9");
        assert!(AuditQuery::default().is_past_cursor(1));
    }
}
