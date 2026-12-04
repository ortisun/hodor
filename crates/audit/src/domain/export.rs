//! The files the audit log leaves the database in: an export, a run of a
//! chain as NDJSON, and the hashes kept outside, one line per chain head.
//!
//! Both are specified in `docs/architecture/contexts/audit.md`, "Exporting"
//! and "Hashes kept outside". An export holds every field the hashes
//! cover, so it is verified on any machine without the database.

use crate::domain::record::{AuditRecord, ChainBreak, ChainHead, Verification, Verifier};
use hodor_kernel::{Actor, CorrelationId, Digest, DomainError, EventId, TenantId, Timestamp};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use time::format_description::well_known::Rfc3339;

/// The name of the format, on the first line of every export.
pub const EXPORT_FORMAT: &str = "hodor.audit.v1";

/// The most records one export holds.
pub const EXPORT_LIMIT: u32 = 100_000;

/// Writes bytes in lowercase hexadecimal.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}

/// Reads 32 bytes written in hexadecimal.
#[must_use]
pub fn hash_from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut hash = [0_u8; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(hash)
}

fn moment(timestamp: Timestamp) -> String {
    timestamp.format(&Rfc3339).unwrap_or_default()
}

fn head_value(head: ChainHead) -> Value {
    json!({ "sequence": head.sequence, "hash": hex(&head.hash) })
}

/// What an export starts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportStart {
    /// The tenant, whose identifier every hash covers.
    pub tenant_id: TenantId,
    /// The tenant's slug, for a reader.
    pub slug: String,
    /// When the export was made.
    pub exported_at: Timestamp,
    /// The record the run follows: the one before its first, the anchor of
    /// the last cut, or the empty head.
    pub after: ChainHead,
}

/// The first line of an export.
#[must_use]
pub fn start_line(start: &ExportStart) -> String {
    json!({
        "export": EXPORT_FORMAT,
        "tenant_id": start.tenant_id.to_string(),
        "tenant": start.slug,
        "exported_at": moment(start.exported_at),
        "after": head_value(start.after),
    })
    .to_string()
}

/// The line of one record: every field its hash covers, and its hash.
#[must_use]
pub fn record_line(record: &AuditRecord) -> String {
    json!({
        "sequence": record.sequence,
        "event_id": record.event_id.to_string(),
        "action": record.action,
        "occurred_at": moment(record.occurred_at),
        "recorded_at": moment(record.recorded_at),
        "actor": record.actor,
        "correlation_id": record.correlation_id.to_string(),
        "client": record.client(),
        "address": record.address.map(|address| address.to_string()),
        "details": record.details,
        "previous_hash": hex(&record.previous_hash),
        "hash": hex(&record.hash),
    })
    .to_string()
}

/// The last line of an export: how many records, the last one's sequence
/// and hash, and where the next part starts when the run asked for was
/// longer than one export holds.
#[must_use]
pub fn end_line(records: u64, last: ChainHead, next: Option<u64>) -> String {
    json!({
        "end": true,
        "records": records,
        "last": head_value(last),
        "next": next,
    })
    .to_string()
}

fn malformed(line: usize, what: &str) -> DomainError {
    DomainError::invalid("audit.export_unreadable", "the export cannot be read")
        .with_detail(format!("line {line}: {what}"))
}

fn text<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    line: usize,
) -> Result<&'a str, DomainError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(line, &format!("`{field}` is missing or not text")))
}

fn number(object: &Map<String, Value>, field: &str, line: usize) -> Result<u64, DomainError> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed(line, &format!("`{field}` is missing or not a number")))
}

fn hash_field(
    object: &Map<String, Value>,
    field: &str,
    line: usize,
) -> Result<[u8; 32], DomainError> {
    hash_from_hex(text(object, field, line)?)
        .ok_or_else(|| malformed(line, &format!("`{field}` is not 32 bytes in hexadecimal")))
}

fn head_field(
    object: &Map<String, Value>,
    field: &str,
    line: usize,
) -> Result<ChainHead, DomainError> {
    let head = object
        .get(field)
        .and_then(Value::as_object)
        .ok_or_else(|| malformed(line, &format!("`{field}` is missing")))?;
    Ok(ChainHead {
        sequence: number(head, "sequence", line)?,
        hash: hash_field(head, "hash", line)?,
    })
}

fn time_field(
    object: &Map<String, Value>,
    field: &str,
    line: usize,
) -> Result<Timestamp, DomainError> {
    Timestamp::parse(text(object, field, line)?, &Rfc3339)
        .map_err(|_| malformed(line, &format!("`{field}` is not an RFC 3339 time")))
}

fn record_from(object: &Map<String, Value>, line: usize) -> Result<AuditRecord, DomainError> {
    let actor: Actor = object
        .get("actor")
        .cloned()
        .and_then(|actor| serde_json::from_value(actor).ok())
        .ok_or_else(|| malformed(line, "`actor` is not an actor"))?;
    let address = match object.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(address)) => Some(
            address
                .parse::<IpAddr>()
                .map_err(|_| malformed(line, "`address` is not an address"))?,
        ),
        Some(_) => return Err(malformed(line, "`address` is not an address")),
    };
    Ok(AuditRecord {
        sequence: number(object, "sequence", line)?,
        event_id: text(object, "event_id", line)?
            .parse::<EventId>()
            .map_err(|_| malformed(line, "`event_id` is not an identifier"))?,
        action: text(object, "action", line)?.to_owned(),
        occurred_at: time_field(object, "occurred_at", line)?,
        recorded_at: time_field(object, "recorded_at", line)?,
        actor,
        correlation_id: text(object, "correlation_id", line)?
            .parse::<CorrelationId>()
            .map_err(|_| malformed(line, "`correlation_id` is not an identifier"))?,
        address,
        details: object
            .get("details")
            .cloned()
            .ok_or_else(|| malformed(line, "`details` is missing"))?,
        previous_hash: hash_field(object, "previous_hash", line)?,
        hash: hash_field(object, "hash", line)?,
    })
}

/// What checking an export found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportVerification {
    /// The tenant's slug, as the export names it.
    pub slug: String,
    /// The tenant's identifier, as the export names it.
    pub tenant_id: TenantId,
    /// The check of its records.
    pub verification: Verification,
}

/// Checks an export without the database: every record gives its hash and
/// follows the one before it, from the run's start; the last line agrees
/// with the last record; and the records agree with the hashes kept
/// outside, when given.
///
/// # Errors
///
/// Returns `Invalid` with `audit.export_unreadable` when a line is not
/// what the format says. A broken chain is not an error: it is the answer.
pub fn verify_export(
    contents: &str,
    kept: &[KeptHash],
    digest: &dyn Digest,
) -> Result<ExportVerification, DomainError> {
    let mut lines = contents
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|value| value.as_object().cloned())
                .map(|object| (index + 1, object))
                .ok_or_else(|| malformed(index + 1, "not a JSON object"))
        });
    let (line, first) = lines
        .next()
        .ok_or_else(|| malformed(1, "the export is empty"))??;
    if first.get("export").and_then(Value::as_str) != Some(EXPORT_FORMAT) {
        return Err(malformed(line, "the first line does not name the format"));
    }
    let tenant_id = text(&first, "tenant_id", line)?
        .parse::<TenantId>()
        .map_err(|_| malformed(line, "`tenant_id` is not an identifier"))?;
    let slug = text(&first, "tenant", line)?.to_owned();
    let after = head_field(&first, "after", line)?;
    let kept = kept
        .iter()
        .filter(|kept| kept.tenant_id == tenant_id)
        .map(|kept| (kept.head.sequence, kept.head.hash))
        .collect::<BTreeMap<_, _>>();

    let mut verifier = Verifier::after(tenant_id, digest, after).with_kept(kept);
    let mut counted = 0_u64;
    let mut end = None;
    for item in lines {
        let (line, object) = item?;
        if end.is_some() {
            return Err(malformed(line, "a line follows the last line"));
        }
        if object.get("end").and_then(Value::as_bool) == Some(true) {
            end = Some((
                number(&object, "records", line)?,
                head_field(&object, "last", line)?,
            ));
            continue;
        }
        verifier.check(&record_from(&object, line)?);
        counted += 1;
    }
    let verification = match end {
        _ if verifier.is_broken() => verifier.finish_run(),
        Some((records, last)) if records == counted && last == verifier.last() => {
            verifier.finish_run()
        }
        _ => {
            let at = verifier.checked() + 1;
            verifier.finish_broken(at, ChainBreak::ExportIncomplete)
        }
    };
    Ok(ExportVerification {
        slug,
        tenant_id,
        verification,
    })
}

/// One line of the hashes kept outside: a tenant's chain head at a moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptHash {
    /// The tenant.
    pub tenant_id: TenantId,
    /// Its slug, for a reader.
    pub slug: String,
    /// The head of its chain.
    pub head: ChainHead,
    /// When the line was written.
    pub written_at: Timestamp,
}

impl KeptHash {
    /// The line, without its end of line.
    #[must_use]
    pub fn line(&self) -> String {
        json!({
            "tenant_id": self.tenant_id.to_string(),
            "tenant": self.slug,
            "sequence": self.head.sequence,
            "hash": hex(&self.head.hash),
            "written_at": moment(self.written_at),
        })
        .to_string()
    }

    /// Reads a file of kept hashes, every tenant's.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `audit.kept_hashes_unreadable` naming the
    /// first line that is not one.
    pub fn read_all(contents: &str) -> Result<Vec<Self>, DomainError> {
        contents
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(index, line)| {
                let unreadable = || {
                    DomainError::invalid(
                        "audit.kept_hashes_unreadable",
                        "the file of hashes kept outside cannot be read",
                    )
                    .with_detail(format!("line {}", index + 1))
                };
                let object = serde_json::from_str::<Value>(line)
                    .ok()
                    .and_then(|value| value.as_object().cloned())
                    .ok_or_else(unreadable)?;
                Ok(Self {
                    tenant_id: text(&object, "tenant_id", index + 1)
                        .ok()
                        .and_then(|id| id.parse().ok())
                        .ok_or_else(unreadable)?,
                    slug: text(&object, "tenant", index + 1)
                        .map_err(|_| unreadable())?
                        .to_owned(),
                    head: ChainHead {
                        sequence: number(&object, "sequence", index + 1)
                            .map_err(|_| unreadable())?,
                        hash: hash_field(&object, "hash", index + 1).map_err(|_| unreadable())?,
                    },
                    written_at: time_field(&object, "written_at", index + 1)
                        .map_err(|_| unreadable())?,
                })
            })
            .collect()
    }

    /// The kept hashes of one tenant, by sequence.
    #[must_use]
    pub fn of_tenant(kept: &[Self], tenant: TenantId) -> BTreeMap<u64, [u8; 32]> {
        kept.iter()
            .filter(|kept| kept.tenant_id == tenant)
            .map(|kept| (kept.head.sequence, kept.head.hash))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::random::testing::FakeDigest;
    use hodor_kernel::{EventEnvelope, EventMetadata, UserId};
    use time::Duration;

    fn chain(tenant: TenantId, length: u64) -> Vec<AuditRecord> {
        let mut head = ChainHead::EMPTY;
        (0..length)
            .map(|index| {
                let event = EventEnvelope {
                    metadata: EventMetadata {
                        event_id: EventId::generate(),
                        tenant_id: tenant,
                        occurred_at: Timestamp::UNIX_EPOCH + Duration::nanoseconds(1_234_567_891),
                        actor: if index % 2 == 0 {
                            Actor::User(UserId::generate())
                        } else {
                            Actor::Anonymous
                        },
                        correlation_id: CorrelationId::generate(),
                        address: (index % 3 == 0).then(|| "2001:db8::42".parse().expect("address")),
                    },
                    event_type: "test.happened".to_owned(),
                    payload: json!({
                        "index": index,
                        "user_id": "u",
                        "note": "line one\nline \"two\" é",
                        "ratio": 0.25,
                        "list": [3, 1, 2],
                    }),
                };
                let record = AuditRecord::next(
                    tenant,
                    &head,
                    &event,
                    Timestamp::UNIX_EPOCH + Duration::hours(1) + Duration::nanoseconds(5_000),
                    &FakeDigest,
                );
                head = record.as_head();
                record
            })
            .collect()
    }

    fn export(tenant: TenantId, after: ChainHead, records: &[AuditRecord]) -> String {
        let mut lines = vec![start_line(&ExportStart {
            tenant_id: tenant,
            slug: "acme".to_owned(),
            exported_at: Timestamp::UNIX_EPOCH,
            after,
        })];
        lines.extend(records.iter().map(record_line));
        let last = records.last().map_or(after, AuditRecord::as_head);
        lines.push(end_line(records.len() as u64, last, None));
        lines.join("\n") + "\n"
    }

    #[test]
    fn hexadecimal_goes_both_ways() {
        let hash: [u8; 32] = std::array::from_fn(|index| u8::try_from(index * 7).unwrap_or(0));
        assert_eq!(hash_from_hex(&hex(&hash)), Some(hash));
        assert_eq!(hex(&[0x0a, 0xff]), "0aff");
        assert!(hash_from_hex("zz").is_none());
        assert!(hash_from_hex(&"g".repeat(64)).is_none());
    }

    #[test]
    fn an_export_verifies_on_its_own_and_reads_back_every_record() {
        let tenant = TenantId::generate();
        let records = chain(tenant, 7);
        let whole = export(tenant, ChainHead::EMPTY, &records);
        let found = verify_export(&whole, &[], &FakeDigest).expect("readable");
        assert_eq!(found.slug, "acme");
        assert_eq!(found.tenant_id, tenant);
        assert!(found.verification.is_intact(), "{found:?}");
        assert_eq!(found.verification.records(), 7);

        // A run in the middle, after the record before it.
        let part = export(tenant, records[2].as_head(), &records[3..5]);
        let found = verify_export(&part, &[], &FakeDigest).expect("readable");
        assert!(found.verification.is_intact());
        assert_eq!((found.verification.start, found.verification.last), (3, 5));

        // An empty chain.
        let empty = export(tenant, ChainHead::EMPTY, &[]);
        assert!(
            verify_export(&empty, &[], &FakeDigest)
                .expect("readable")
                .verification
                .is_intact()
        );
    }

    #[test]
    fn a_changed_removed_or_cut_export_is_found() {
        let tenant = TenantId::generate();
        let records = chain(tenant, 5);
        let whole = export(tenant, ChainHead::EMPTY, &records);
        let lines: Vec<&str> = whole.lines().collect();

        let changed = whole.replace("\"index\":2", "\"index\":20");
        assert_eq!(
            verify_export(&changed, &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((3, ChainBreak::ContentsChanged))
        );
        let changed_address = whole.replacen("2001:db8::42", "2001:db8::43", 1);
        assert_eq!(
            verify_export(&changed_address, &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((1, ChainBreak::ContentsChanged))
        );

        let mut without_third = lines.clone();
        without_third.remove(3);
        assert_eq!(
            verify_export(&without_third.join("\n"), &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((4, ChainBreak::SequenceOutOfOrder))
        );

        // Cut short: the last records and the end line gone, or the end
        // line kept and records before it gone.
        let short = lines[..4].join("\n");
        assert_eq!(
            verify_export(&short, &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((4, ChainBreak::ExportIncomplete))
        );
        let mut without_last = lines.clone();
        without_last.remove(5);
        assert_eq!(
            verify_export(&without_last.join("\n"), &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((5, ChainBreak::ExportIncomplete))
        );

        // Another tenant's identifier in the first line: no hash fits.
        let elsewhere = whole.replace(&tenant.to_string(), &TenantId::generate().to_string());
        assert_eq!(
            verify_export(&elsewhere, &[], &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((1, ChainBreak::ContentsChanged))
        );
    }

    #[test]
    fn an_export_is_checked_against_the_hashes_kept_outside() {
        let tenant = TenantId::generate();
        let records = chain(tenant, 4);
        let kept = vec![
            KeptHash {
                tenant_id: tenant,
                slug: "acme".to_owned(),
                head: records[1].as_head(),
                written_at: Timestamp::UNIX_EPOCH,
            },
            KeptHash {
                tenant_id: TenantId::generate(),
                slug: "other".to_owned(),
                head: ChainHead {
                    sequence: 3,
                    hash: [9; 32],
                },
                written_at: Timestamp::UNIX_EPOCH,
            },
        ];
        let file: String = kept.iter().map(|kept| kept.line() + "\n").collect();
        let read = KeptHash::read_all(&file).expect("readable");
        assert_eq!(read, kept);
        assert_eq!(KeptHash::of_tenant(&read, tenant).len(), 1);

        let whole = export(tenant, ChainHead::EMPTY, &records);
        let found = verify_export(&whole, &read, &FakeDigest).expect("readable");
        assert!(found.verification.is_intact());
        assert_eq!(found.verification.kept_agreed, 1);

        let mut rewritten = read.clone();
        rewritten[0].head.hash[0] ^= 1;
        assert_eq!(
            verify_export(&whole, &rewritten, &FakeDigest)
                .expect("readable")
                .verification
                .broken,
            Some((2, ChainBreak::DiffersFromKeptHash))
        );
    }

    #[test]
    fn what_is_not_an_export_is_refused_with_its_line() {
        for (contents, line) in [
            ("", "line 1"),
            ("not json\n", "line 1"),
            ("{\"export\":\"something else\"}\n", "line 1"),
        ] {
            let error = verify_export(contents, &[], &FakeDigest).expect_err("unreadable");
            assert_eq!(error.code(), "audit.export_unreadable");
            assert!(
                error
                    .detail()
                    .is_some_and(|detail| detail.starts_with(line)),
                "{error:?}"
            );
        }
        let tenant = TenantId::generate();
        let records = chain(tenant, 1);
        let broken =
            export(tenant, ChainHead::EMPTY, &records).replace("\"hash\":\"", "\"hash\":\"x");
        let error = verify_export(&broken, &[], &FakeDigest).expect_err("unreadable");
        assert!(
            error
                .detail()
                .is_some_and(|detail| detail.starts_with("line 1")),
            "{error:?}"
        );
        assert_eq!(
            KeptHash::read_all("{}\n").expect_err("unreadable").code(),
            "audit.kept_hashes_unreadable"
        );
    }
}
