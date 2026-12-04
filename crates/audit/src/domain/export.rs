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

/// The refusal of a file that is not an export, saying why after
/// `the export cannot be read: `. The reason names lines and fields, never
/// a value, so it is shown to whoever runs the check and may be logged.
#[must_use]
pub fn export_unreadable(why: &str) -> DomainError {
    DomainError::invalid(
        "audit.export_unreadable",
        format!("the export cannot be read: {why}"),
    )
    .with_detail(why.to_owned())
}

/// The refusal of a file of hashes kept outside that does not read, saying
/// why after `the file of hashes kept outside cannot be read: `. Like an
/// export's, the reason names lines and fields, never a value.
#[must_use]
pub fn kept_hashes_unreadable(why: &str) -> DomainError {
    DomainError::invalid(
        "audit.kept_hashes_unreadable",
        format!("the file of hashes kept outside cannot be read: {why}"),
    )
    .with_detail(why.to_owned())
}

/// Why a line does not read, such as `line 3 lacks the field hash`: the
/// helpers below say it, and each file's reader gives it its own code.
type Why = String;

fn malformed(line: usize, what: &str) -> Why {
    format!("line {line} {what}")
}

/// A line that is not blank, read as a JSON object.
fn object_of(index: usize, line: &str) -> Result<(usize, Map<String, Value>), Why> {
    match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(object)) => Ok((index + 1, object)),
        Ok(_) => Err(malformed(index + 1, "is not a JSON object")),
        Err(_) => Err(malformed(index + 1, "is not JSON")),
    }
}

/// A field of the wrong kind; `shown` is its name as the message gives it.
fn wrong(line: usize, shown: &str, what: &str) -> Why {
    malformed(line, &format!("has a field {shown} that is not {what}"))
}

/// A field the format requires; `shown` is its name as the message gives it.
fn required<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    shown: &str,
    line: usize,
) -> Result<&'a Value, Why> {
    object
        .get(field)
        .ok_or_else(|| malformed(line, &format!("lacks the field {shown}")))
}

fn text<'a>(object: &'a Map<String, Value>, field: &str, line: usize) -> Result<&'a str, Why> {
    text_shown(object, field, field, line)
}

fn text_shown<'a>(
    object: &'a Map<String, Value>,
    field: &str,
    shown: &str,
    line: usize,
) -> Result<&'a str, Why> {
    required(object, field, shown, line)?
        .as_str()
        .ok_or_else(|| wrong(line, shown, "text"))
}

fn number(object: &Map<String, Value>, field: &str, line: usize) -> Result<u64, Why> {
    number_shown(object, field, field, line)
}

fn number_shown(
    object: &Map<String, Value>,
    field: &str,
    shown: &str,
    line: usize,
) -> Result<u64, Why> {
    required(object, field, shown, line)?
        .as_u64()
        .ok_or_else(|| wrong(line, shown, "a whole number"))
}

fn hash_field(object: &Map<String, Value>, field: &str, line: usize) -> Result<[u8; 32], Why> {
    hash_shown(object, field, field, line)
}

fn hash_shown(
    object: &Map<String, Value>,
    field: &str,
    shown: &str,
    line: usize,
) -> Result<[u8; 32], Why> {
    hash_from_hex(text_shown(object, field, shown, line)?)
        .ok_or_else(|| wrong(line, shown, "32 bytes in hexadecimal"))
}

fn head_field(object: &Map<String, Value>, field: &str, line: usize) -> Result<ChainHead, Why> {
    let head = required(object, field, field, line)?
        .as_object()
        .ok_or_else(|| wrong(line, field, "an object"))?;
    Ok(ChainHead {
        sequence: number_shown(head, "sequence", &format!("{field}.sequence"), line)?,
        hash: hash_shown(head, "hash", &format!("{field}.hash"), line)?,
    })
}

fn time_field(object: &Map<String, Value>, field: &str, line: usize) -> Result<Timestamp, Why> {
    Timestamp::parse(text(object, field, line)?, &Rfc3339)
        .map_err(|_| wrong(line, field, "an RFC 3339 time"))
}

fn record_from(object: &Map<String, Value>, line: usize) -> Result<AuditRecord, Why> {
    let actor: Actor = serde_json::from_value(required(object, "actor", "actor", line)?.clone())
        .map_err(|_| wrong(line, "actor", "an actor"))?;
    let address = match object.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(address)) => Some(
            address
                .parse::<IpAddr>()
                .map_err(|_| wrong(line, "address", "an address"))?,
        ),
        Some(_) => return Err(wrong(line, "address", "an address")),
    };
    Ok(AuditRecord {
        sequence: number(object, "sequence", line)?,
        event_id: text(object, "event_id", line)?
            .parse::<EventId>()
            .map_err(|_| wrong(line, "event_id", "an identifier"))?,
        action: text(object, "action", line)?.to_owned(),
        occurred_at: time_field(object, "occurred_at", line)?,
        recorded_at: time_field(object, "recorded_at", line)?,
        actor,
        correlation_id: text(object, "correlation_id", line)?
            .parse::<CorrelationId>()
            .map_err(|_| wrong(line, "correlation_id", "an identifier"))?,
        address,
        details: required(object, "details", "details", line)?.clone(),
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
/// Returns `Invalid` with `audit.export_unreadable`, its message saying
/// why, when the file is empty or a line is not what the format says. A
/// broken chain is not an error: it is the answer.
pub fn verify_export(
    contents: &str,
    kept: &[KeptHash],
    digest: &dyn Digest,
) -> Result<ExportVerification, DomainError> {
    read_export(contents, kept, digest).map_err(|why| export_unreadable(&why))
}

fn read_export(
    contents: &str,
    kept: &[KeptHash],
    digest: &dyn Digest,
) -> Result<ExportVerification, Why> {
    let mut lines = contents
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| object_of(index, line));
    let (line, first) = lines
        .next()
        .ok_or_else(|| "the file is empty".to_owned())??;
    if first.get("export").and_then(Value::as_str) != Some(EXPORT_FORMAT) {
        return Err(malformed(
            line,
            &format!("does not name the format {EXPORT_FORMAT}"),
        ));
    }
    let tenant_id = text(&first, "tenant_id", line)?
        .parse::<TenantId>()
        .map_err(|_| wrong(line, "tenant_id", "an identifier"))?;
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
            return Err(malformed(line, "follows the last line"));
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
    /// Returns `Invalid` with `audit.kept_hashes_unreadable`, its message
    /// saying why, at the first line that is not one. A file with no line
    /// holds no hashes and is not refused.
    pub fn read_all(contents: &str) -> Result<Vec<Self>, DomainError> {
        contents
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(index, line)| Self::read_line(index, line))
            .collect::<Result<_, Why>>()
            .map_err(|why| kept_hashes_unreadable(&why))
    }

    fn read_line(index: usize, line: &str) -> Result<Self, Why> {
        let (line, object) = object_of(index, line)?;
        Ok(Self {
            tenant_id: text(&object, "tenant_id", line)?
                .parse()
                .map_err(|_| wrong(line, "tenant_id", "an identifier"))?,
            slug: text(&object, "tenant", line)?.to_owned(),
            head: ChainHead {
                sequence: number(&object, "sequence", line)?,
                hash: hash_field(&object, "hash", line)?,
            },
            written_at: time_field(&object, "written_at", line)?,
        })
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

    const CANNOT: &str = "the export cannot be read: ";

    /// The message of a refusal of `contents`, with its code checked.
    fn refusal(contents: &str) -> String {
        let error = verify_export(contents, &[], &FakeDigest).expect_err("unreadable");
        assert_eq!(error.code(), "audit.export_unreadable");
        error.message().to_owned()
    }

    /// An export of one record, its record line changed by `change`.
    fn with_record(change: impl FnOnce(&mut Map<String, Value>)) -> String {
        let tenant = TenantId::generate();
        let whole = export(tenant, ChainHead::EMPTY, &chain(tenant, 1));
        let mut lines: Vec<String> = whole.lines().map(str::to_owned).collect();
        let mut record: Map<String, Value> = serde_json::from_str(&lines[1]).expect("a record");
        change(&mut record);
        lines[1] = Value::Object(record).to_string();
        lines.join("\n") + "\n"
    }

    #[test]
    fn a_file_that_is_not_an_export_is_refused_saying_why() {
        for (contents, why) in [
            ("", "the file is empty"),
            ("\n  \n", "the file is empty"),
            ("not json\n", "line 1 is not JSON"),
            ("\n\n{\"export\":\n", "line 3 is not JSON"),
            ("[1, 2]\n", "line 1 is not a JSON object"),
            (
                "{\"export\":\"something else\"}\n",
                "line 1 does not name the format hodor.audit.v1",
            ),
            (
                "{\"export\":\"hodor.audit.v1\"}\n",
                "line 1 lacks the field tenant_id",
            ),
            (
                "{\"export\":\"hodor.audit.v1\",\"tenant_id\":7}\n",
                "line 1 has a field tenant_id that is not text",
            ),
        ] {
            assert_eq!(refusal(contents), format!("{CANNOT}{why}"), "{contents:?}");
        }
    }

    #[test]
    fn a_line_that_lacks_a_field_or_has_one_of_the_wrong_kind_is_named() {
        let lacks = with_record(|record| {
            record.remove("event_id");
        });
        assert_eq!(
            refusal(&lacks),
            format!("{CANNOT}line 2 lacks the field event_id")
        );
        let sequence = with_record(|record| {
            record.insert("sequence".to_owned(), json!("one"));
        });
        assert_eq!(
            refusal(&sequence),
            format!("{CANNOT}line 2 has a field sequence that is not a whole number")
        );
        let hash = with_record(|record| {
            record.insert("hash".to_owned(), json!("abc"));
        });
        assert_eq!(
            refusal(&hash),
            format!("{CANNOT}line 2 has a field hash that is not 32 bytes in hexadecimal")
        );

        // A field inside another is named with it.
        let tenant = TenantId::generate();
        let whole = export(tenant, ChainHead::EMPTY, &chain(tenant, 1));
        let after = whole.replacen(&format!("\"hash\":\"{}\"", hex(&[0; 32])), "\"hash\":1", 1);
        assert_eq!(
            refusal(&after),
            format!("{CANNOT}line 1 has a field after.hash that is not text")
        );

        let added = whole + "{}\n";
        assert_eq!(
            refusal(&added),
            format!("{CANNOT}line 4 follows the last line")
        );
    }

    #[test]
    fn a_refusal_holds_no_value_of_the_export() {
        let secret = "a reason nobody else may read";
        let refused = with_record(|record| {
            record.insert("details".to_owned(), json!({ "reason": secret }));
            record.insert("address".to_owned(), json!(secret));
        });
        let error = verify_export(&refused, &[], &FakeDigest).expect_err("unreadable");
        assert_eq!(
            error.message(),
            format!("{CANNOT}line 2 has a field address that is not an address")
        );
        assert!(!format!("{error:?}").contains(secret), "{error:?}");
    }

    const KEPT_CANNOT: &str = "the file of hashes kept outside cannot be read: ";

    /// The message of a refusal of a file of kept hashes, its code checked.
    fn kept_refusal(contents: &str) -> String {
        let error = KeptHash::read_all(contents).expect_err("unreadable");
        assert_eq!(error.code(), "audit.kept_hashes_unreadable");
        error.message().to_owned()
    }

    /// A file of two kept hashes, the second's line changed by `change`.
    fn kept_with(change: impl FnOnce(&mut Map<String, Value>)) -> String {
        let kept = KeptHash {
            tenant_id: TenantId::generate(),
            slug: "acme".to_owned(),
            head: ChainHead {
                sequence: 7,
                hash: [7; 32],
            },
            written_at: Timestamp::UNIX_EPOCH,
        };
        let mut second: Map<String, Value> = serde_json::from_str(&kept.line()).expect("a line");
        change(&mut second);
        format!("{}\n{}\n", kept.line(), Value::Object(second))
    }

    #[test]
    fn a_file_of_kept_hashes_that_does_not_read_is_refused_saying_why() {
        assert_eq!(KeptHash::read_all("\n \n").expect("no hashes"), vec![]);
        for (contents, why) in [
            ("not json\n".to_owned(), "line 1 is not JSON"),
            ("\n[1]\n".to_owned(), "line 2 is not a JSON object"),
            (
                kept_with(|line| {
                    line.remove("written_at");
                }),
                "line 2 lacks the field written_at",
            ),
            (
                kept_with(|line| {
                    line.insert("sequence".to_owned(), json!(-1));
                }),
                "line 2 has a field sequence that is not a whole number",
            ),
            (
                kept_with(|line| {
                    line.insert("tenant_id".to_owned(), json!("acme"));
                }),
                "line 2 has a field tenant_id that is not an identifier",
            ),
        ] {
            assert_eq!(
                kept_refusal(&contents),
                format!("{KEPT_CANNOT}{why}"),
                "{contents:?}"
            );
        }
    }

    #[test]
    fn a_refusal_of_kept_hashes_holds_no_value_of_the_file() {
        let secret = "a hash nobody else may read";
        let contents = kept_with(|line| {
            line.insert("hash".to_owned(), json!(secret));
        });
        let error = KeptHash::read_all(&contents).expect_err("unreadable");
        assert_eq!(
            error.message(),
            format!("{KEPT_CANNOT}line 2 has a field hash that is not 32 bytes in hexadecimal")
        );
        assert!(!format!("{error:?}").contains(secret), "{error:?}");
    }
}
