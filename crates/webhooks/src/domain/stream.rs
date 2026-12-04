//! Audit streams: a tenant's audit log sent, in the order of its chain, to
//! a security event management system, and what each attempt does to the
//! stream's place.
//!
//! See `docs/architecture/contexts/webhooks.md`, "Audit streams", and
//! Decision 0121.

use crate::domain::delivery::{MAX_ERROR_LENGTH, RetryPolicy};
use crate::domain::endpoint::{check_description, is_plain_url};
use crate::domain::event::WebhookEvent;
use crate::domain::secret::Rotating;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_kernel::{DomainError, SealedSecret, TenantId, Timestamp};

hodor_kernel::define_id!(
    /// Identifies an audit stream.
    AuditStreamId
);

hodor_kernel::define_id!(
    /// Identifies one secret of an audit stream.
    AuditStreamSecretId
);

/// The most streams a tenant may have.
pub const MAX_AUDIT_STREAMS: u32 = 5;

/// The longest address of a stream, in characters.
pub const MAX_STREAM_ADDRESS_LENGTH: usize = 1000;

/// The longest certificate authority of a stream, in characters.
pub const MAX_CERTIFICATE_AUTHORITY_LENGTH: usize = 16_384;

/// The most certificates a stream's certificate authority holds.
pub const MAX_CERTIFICATE_AUTHORITY_CERTIFICATES: usize = 4;

/// The largest body of one request of a `json_lines` stream, in bytes.
pub const MAX_STREAM_BODY_BYTES: usize = 1_048_576;

/// The format a stream sends in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamFormat {
    /// RFC 5424 messages framed by octet counting, over TLS.
    Syslog,
    /// One HTTPS `POST` of JSON lines for each batch, signed as webhooks
    /// are.
    JsonLines,
}

impl StreamFormat {
    /// Every format.
    pub const ALL: [Self; 2] = [Self::Syslog, Self::JsonLines];

    /// The name it is stored and shown under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syslog => "syslog",
            Self::JsonLines => "json_lines",
        }
    }

    /// Reads a format by its name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.as_str() == name)
    }
}

/// Whether a stream's receiver takes what it is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamStatus {
    /// Its last attempt was delivered, or it has not failed as many times
    /// in a row as it may.
    Delivering,
    /// Its attempts failed as many times in a row as they may; it is tried
    /// every hour.
    Failing,
}

impl StreamStatus {
    /// Every status.
    pub const ALL: [Self; 2] = [Self::Delivering, Self::Failing];

    /// The name it is stored and shown under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivering => "delivering",
            Self::Failing => "failing",
        }
    }

    /// Reads a status by its name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == name)
    }
}

/// One record of the audit log, as a stream sends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRecord {
    /// Its place in the tenant's chain.
    pub sequence: u64,
    /// When its event occurred.
    pub occurred_at: Timestamp,
    /// The record as one line of JSON: the fields an export writes, with
    /// the tenant's identifier first.
    pub line: String,
}

/// Everything about a stream, for storage and for reading. Its secrets are
/// kept apart, sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditStreamSnapshot {
    /// The stream's identifier.
    pub id: AuditStreamId,
    /// What it sends in.
    pub format: StreamFormat,
    /// Where it sends: `host:port` for syslog, an address for JSON lines.
    pub address: String,
    /// What the administrator wrote about it.
    pub description: Option<String>,
    /// For syslog, the only roots its receiver's certificate is checked
    /// against, in PEM.
    pub certificate_authority: Option<String>,
    /// Whether its receiver takes what it is sent.
    pub status: StreamStatus,
    /// The sequence of the last record delivered.
    pub place: u64,
    /// Failed attempts in a row since the last delivery.
    pub attempts: u32,
    /// When it is due.
    pub next_attempt_at: Timestamp,
    /// While a worker sends a batch, until when.
    pub leased_until: Option<Timestamp>,
    /// Why the last attempt failed.
    pub last_error: Option<String>,
    /// When it last became failing; set exactly while it is.
    pub failing_since: Option<Timestamp>,
    /// When it last delivered.
    pub last_delivered_at: Option<Timestamp>,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it last changed.
    pub updated_at: Timestamp,
    /// Incremented on every stored change.
    pub version: u32,
}

/// An audit stream of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditStream {
    state: AuditStreamSnapshot,
}

fn address_invalid() -> DomainError {
    DomainError::invalid(
        "webhooks.audit_stream_address_invalid",
        "a syslog stream's address is host:port, the port from 1 to 65535; a stream of JSON \
         lines has an HTTPS address of at most 1000 characters, without a name and password or \
         a fragment",
    )
}

fn certificate_authority_invalid() -> DomainError {
    DomainError::invalid(
        "webhooks.audit_stream_certificate_authority_invalid",
        "a certificate authority is given to a syslog stream only, as 1 to 4 certificates in \
         PEM of at most 16384 characters",
    )
}

/// Whether `address` is `host:port`: a name of letters, digits, hyphens
/// and dots, or an address written as numbers, an IPv6 one in brackets,
/// and a port from 1 to 65535.
fn is_host_and_port(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let port_valid = !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port
            .parse::<u32>()
            .is_ok_and(|port| (1..=65_535).contains(&port));
    let host_valid = if let Some(inside) = host.strip_prefix('[') {
        inside
            .strip_suffix(']')
            .is_some_and(|inside| inside.parse::<std::net::Ipv6Addr>().is_ok())
    } else {
        (1..=253).contains(&host.len())
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
            && !host.starts_with(['.', '-'])
            && !host.ends_with('-')
            && !host.contains("..")
    };
    port_valid && host_valid
}

/// Checks the shape of a certificate authority: 1 to 4 blocks of
/// `CERTIFICATE` in PEM, whose bodies are Base64, and nothing else but
/// white space. Whether each is a certificate is for the syslog sender to
/// say.
fn check_certificate_authority(pem: &str) -> Result<(), DomainError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if pem.chars().count() > MAX_CERTIFICATE_AUTHORITY_LENGTH {
        return Err(certificate_authority_invalid());
    }
    let mut rest = pem.trim();
    let mut certificates = 0;
    while !rest.is_empty() {
        let after = rest
            .strip_prefix(BEGIN)
            .ok_or_else(certificate_authority_invalid)?;
        let (body, next) = after
            .split_once(END)
            .ok_or_else(certificate_authority_invalid)?;
        let joined: String = body.split_whitespace().collect();
        if joined.is_empty() || STANDARD.decode(joined.as_bytes()).is_err() {
            return Err(certificate_authority_invalid());
        }
        certificates += 1;
        rest = next.trim_start();
    }
    if (1..=MAX_CERTIFICATE_AUTHORITY_CERTIFICATES).contains(&certificates) {
        Ok(())
    } else {
        Err(certificate_authority_invalid())
    }
}

/// Keeps the first characters of a reason, as many as are kept.
fn kept_reason(reason: &str) -> String {
    reason.chars().take(MAX_ERROR_LENGTH).collect()
}

impl AuditStream {
    /// A new stream, as an administrator makes it, placed after `place`:
    /// the chain head of its tenant now.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_format_unknown`,
    /// `webhooks.audit_stream_address_invalid`,
    /// `webhooks.audit_stream_certificate_authority_invalid` or
    /// `webhooks.description_invalid`.
    pub fn create(
        format: &str,
        address: &str,
        description: Option<String>,
        certificate_authority: Option<String>,
        place: u64,
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        let format = StreamFormat::from_name(format).ok_or_else(|| {
            DomainError::invalid(
                "webhooks.audit_stream_format_unknown",
                "a stream's format is syslog or json_lines",
            )
        })?;
        let address = address.trim();
        let shaped = address.chars().count() <= MAX_STREAM_ADDRESS_LENGTH
            && match format {
                StreamFormat::Syslog => is_host_and_port(address),
                StreamFormat::JsonLines => is_plain_url(address),
            };
        if !shaped {
            return Err(address_invalid());
        }
        let certificate_authority = certificate_authority.filter(|pem| !pem.trim().is_empty());
        if let Some(pem) = &certificate_authority {
            if format != StreamFormat::Syslog {
                return Err(certificate_authority_invalid());
            }
            check_certificate_authority(pem)?;
        }
        let description = check_description(description)?;
        Ok(Self {
            state: AuditStreamSnapshot {
                id: AuditStreamId::generate(),
                format,
                address: address.to_owned(),
                description,
                certificate_authority,
                status: StreamStatus::Delivering,
                place,
                attempts: 0,
                next_attempt_at: now,
                leased_until: None,
                last_error: None,
                failing_since: None,
                last_delivered_at: None,
                created_at: now,
                updated_at: now,
                version: 0,
            },
        })
    }

    /// Rebuilds a stream from storage.
    #[must_use]
    pub const fn from_snapshot(state: AuditStreamSnapshot) -> Self {
        Self { state }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &AuditStreamSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> AuditStreamId {
        self.state.id
    }

    /// What it sends in.
    #[must_use]
    pub const fn format(&self) -> StreamFormat {
        self.state.format
    }

    /// Where it sends.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.state.address
    }

    /// The sequence of the last record delivered.
    #[must_use]
    pub const fn place(&self) -> u64 {
        self.state.place
    }

    /// Places a stream not stored yet after `head`, its tenant's chain
    /// head when it is stored.
    pub(crate) const fn start_after(&mut self, head: u64) {
        self.state.place = head;
    }

    /// Whether it may be leased at `now`: due, and not leased past it.
    #[must_use]
    pub fn is_due(&self, now: Timestamp) -> bool {
        self.state.next_attempt_at <= now && self.state.leased_until.is_none_or(|end| end <= now)
    }

    /// Leases it to a worker until `until`.
    pub fn lease(&mut self, until: Timestamp) {
        self.state.leased_until = Some(until);
    }

    /// Gives the lease back without an attempt: nothing was there to send.
    pub fn release(&mut self) {
        self.state.leased_until = None;
    }

    /// Whether it is still as it was leased: at the same place, after the
    /// same failed attempts. Otherwise another worker recorded an attempt
    /// since, or someone asked for one at once, and this attempt changes
    /// nothing.
    #[must_use]
    pub fn is_as_leased(&self, place: u64, attempts: u32) -> bool {
        self.state.place == place && self.state.attempts == attempts
    }

    /// Records that the receiver took the records up to `last`, at `now`.
    /// Answers the event of its recovery when it was failing.
    pub fn record_delivered(&mut self, now: Timestamp, last: u64) -> Option<WebhookEvent> {
        let state = &mut self.state;
        state.place = state.place.max(last);
        state.attempts = 0;
        state.next_attempt_at = now;
        state.leased_until = None;
        state.last_error = None;
        state.last_delivered_at = Some(now);
        state.updated_at = now;
        if state.status == StreamStatus::Failing {
            state.status = StreamStatus::Delivering;
            state.failing_since = None;
            return Some(WebhookEvent::AuditStreamRecovered {
                audit_stream_id: state.id,
                place: state.place,
            });
        }
        None
    }

    /// Records a failed attempt at `now`, and when the next one is due.
    /// Answers the event of its failing when this attempt was the last one
    /// in a row it may fail before it is failing; a failing stream is
    /// tried every hour.
    pub fn record_failure(
        &mut self,
        now: Timestamp,
        reason: &str,
        retry: &RetryPolicy,
    ) -> Option<WebhookEvent> {
        let state = &mut self.state;
        state.attempts = state.attempts.saturating_add(1);
        state.leased_until = None;
        state.last_error = Some(kept_reason(reason));
        state.updated_at = now;
        let mut failing = None;
        if state.status == StreamStatus::Delivering && state.attempts >= retry.max_attempts() {
            state.status = StreamStatus::Failing;
            state.failing_since = Some(now);
            failing = Some(WebhookEvent::AuditStreamFailing {
                audit_stream_id: state.id,
                attempts: state.attempts,
                place: state.place,
            });
        }
        let wait = if state.status == StreamStatus::Failing {
            RetryPolicy::LONGEST_WAIT
        } else {
            retry.wait_after(state.attempts)
        };
        state.next_attempt_at = now + wait;
        failing
    }

    /// Makes it due at `now`, whatever its status. Its failed attempts in
    /// a row are kept: a failing stream stays failing until a batch is
    /// delivered.
    pub fn retry_now(&mut self, now: Timestamp) -> WebhookEvent {
        self.state.next_attempt_at = now;
        self.state.updated_at = now;
        WebhookEvent::AuditStreamRetryRequested {
            audit_stream_id: self.state.id,
        }
    }
}

/// One secret of a `json_lines` stream, sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditStreamSecret {
    /// Its identifier.
    pub id: AuditStreamSecretId,
    /// The stream it signs for.
    pub audit_stream_id: AuditStreamId,
    /// The secret's bytes, sealed for the purpose of signing secrets.
    pub sealed: SealedSecret,
    /// When it was made.
    pub created_at: Timestamp,
    /// `None` while it is the current secret; the end of its overlap once
    /// another replaced it.
    pub expires_at: Option<Timestamp>,
}

impl AuditStreamSecret {
    /// Whether it signs at `now`.
    #[must_use]
    pub fn is_in_force(&self, now: Timestamp) -> bool {
        Rotating::is_in_force(self, now)
    }
}

impl Rotating for AuditStreamSecret {
    type Id = AuditStreamSecretId;
    fn id(&self) -> AuditStreamSecretId {
        self.id
    }
    fn created_at(&self) -> Timestamp {
        self.created_at
    }
    fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }
}

/// The identifier of the structured data element of a syslog message,
/// `name@<private enterprise number>` as RFC 5424 asks of an element not
/// registered with the Internet Assigned Numbers Authority. 32473 is the number RFC 5612 keeps for
/// documentation: it stands until Hodor has a number of its own.
pub const SYSLOG_STRUCTURED_DATA_ID: &str = "hodor@32473";

/// One record as a syslog message of RFC 5424, of facility "log audit" and
/// severity "informational", framed by octet counting as RFC 5425 says.
/// Its time is when the record's event occurred, in UTC to the
/// microsecond; its structured data names the tenant and the record's
/// sequence, by which a receiver drops a record it already has.
#[must_use]
pub fn syslog_frame(tenant: TenantId, record: &StreamRecord) -> Vec<u8> {
    let at = record.occurred_at.to_offset(time::UtcOffset::UTC);
    let time = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.microsecond()
    );
    // A tenant identifier and a number need no escaping in a value.
    let message = format!(
        "<110>1 {time} - hodor - audit [{SYSLOG_STRUCTURED_DATA_ID} tenant_id=\"{tenant}\" \
         sequence=\"{}\"] \u{feff}{}",
        record.sequence, record.line
    );
    format!("{} {message}", message.len()).into_bytes()
}

/// The records that go in one batch of a `json_lines` stream: from the
/// first, as many as fit in [`MAX_STREAM_BODY_BYTES`], and at least one.
#[must_use]
pub fn json_lines_batch(records: &[StreamRecord]) -> &[StreamRecord] {
    let mut size = 0;
    let mut taken = 0;
    for record in records {
        size += record.line.len() + 1;
        if taken > 0 && size > MAX_STREAM_BODY_BYTES {
            break;
        }
        taken += 1;
    }
    &records[..taken]
}

/// The body of a batch of `json_lines`: one record a line.
#[must_use]
pub fn json_lines_body(records: &[StreamRecord]) -> String {
    let mut body = String::new();
    for record in records {
        body.push_str(&record.line);
        body.push('\n');
    }
    body
}

/// The `webhook-id` of a batch: the stream, and the first and last
/// sequence it carries, the same in every attempt of the same records.
#[must_use]
pub fn batch_id(stream: AuditStreamId, records: &[StreamRecord]) -> String {
    let first = records.first().map_or(0, |record| record.sequence);
    let last = records.last().map_or(0, |record| record.sequence);
    format!("{stream}.{first}.{last}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn syslog(address: &str) -> Result<AuditStream, DomainError> {
        AuditStream::create("syslog", address, None, None, 42, NOW)
    }

    fn certificate() -> String {
        "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\nAAAA\n-----END CERTIFICATE-----\n"
            .to_owned()
    }

    #[test]
    fn a_new_stream_starts_after_the_place_it_was_given_delivering_and_due() {
        let stream = AuditStream::create(
            "json_lines",
            " https://siem.example.com/hodor ",
            Some(" Our system ".to_owned()),
            None,
            42,
            NOW,
        )
        .expect("valid");
        let state = stream.snapshot();
        assert_eq!(state.format, StreamFormat::JsonLines);
        assert_eq!(state.address, "https://siem.example.com/hodor");
        assert_eq!(state.description.as_deref(), Some("Our system"));
        assert_eq!(state.place, 42);
        assert_eq!(state.status, StreamStatus::Delivering);
        assert!(stream.is_due(NOW));
    }

    #[test]
    fn a_syslog_address_is_host_and_port() {
        for address in [
            "siem.example.com:6514",
            "203.0.113.7:514",
            "[2001:db8::1]:6514",
            "localhost:1",
            "a:65535",
        ] {
            assert!(syslog(address).is_ok(), "{address}");
        }
        for address in [
            "siem.example.com",
            "siem.example.com:",
            "siem.example.com:0",
            "siem.example.com:65536",
            ":6514",
            "https://siem.example.com:6514",
            "siem example.com:6514",
            "user@siem.example.com:6514",
            "[2001:db8::1:6514",
            "-siem.example.com:6514",
            "siem..example.com:6514",
        ] {
            let error = syslog(address).expect_err(address);
            assert_eq!(error.code(), "webhooks.audit_stream_address_invalid");
        }
    }

    #[test]
    fn a_json_lines_address_follows_the_rules_of_an_endpoints() {
        for address in [
            "siem.example.com:443",
            "https://user:password@siem.example.com/",
            "https://siem.example.com/#fragment",
            "ftp://siem.example.com/",
        ] {
            let error =
                AuditStream::create("json_lines", address, None, None, 0, NOW).expect_err(address);
            assert_eq!(error.code(), "webhooks.audit_stream_address_invalid");
        }
    }

    #[test]
    fn a_format_is_syslog_or_json_lines() {
        let error = AuditStream::create("cef", "siem.example.com:6514", None, None, 0, NOW)
            .expect_err("refused");
        assert_eq!(error.code(), "webhooks.audit_stream_format_unknown");
    }

    #[test]
    fn a_certificate_authority_is_one_to_four_certificates_in_pem_for_syslog_only() {
        let one = certificate();
        let four = one.repeat(4);
        for pem in [one.clone(), four, format!("\n\n{one}\n")] {
            let stream =
                AuditStream::create("syslog", "siem.example.com:6514", None, Some(pem), 0, NOW)
                    .expect("valid");
            assert!(stream.snapshot().certificate_authority.is_some());
        }
        let blank = AuditStream::create(
            "syslog",
            "siem.example.com:6514",
            None,
            Some("  ".to_owned()),
            0,
            NOW,
        )
        .expect("valid");
        assert_eq!(blank.snapshot().certificate_authority, None);
        for pem in [
            one.repeat(5),
            "not a certificate".to_owned(),
            "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----".to_owned(),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_owned(),
            format!("{one}trailing"),
            "-----BEGIN CERTIFICATE-----\nAAAA".to_owned(),
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
                "A".repeat(16_400)
            ),
        ] {
            let error =
                AuditStream::create("syslog", "siem.example.com:6514", None, Some(pem), 0, NOW)
                    .expect_err("refused");
            assert_eq!(
                error.code(),
                "webhooks.audit_stream_certificate_authority_invalid"
            );
        }
        let error = AuditStream::create(
            "json_lines",
            "https://siem.example.com/",
            None,
            Some(one),
            0,
            NOW,
        )
        .expect_err("refused");
        assert_eq!(
            error.code(),
            "webhooks.audit_stream_certificate_authority_invalid"
        );
    }

    #[test]
    fn a_delivery_moves_the_place_and_makes_the_stream_due_at_once() {
        let mut stream = syslog("siem.example.com:6514").expect("valid");
        stream.lease(NOW + Duration::minutes(1));
        assert!(!stream.is_due(NOW));
        let later = NOW + Duration::seconds(5);
        assert_eq!(stream.record_delivered(later, 142), None);
        let state = stream.snapshot();
        assert_eq!(state.place, 142);
        assert_eq!(state.leased_until, None);
        assert_eq!(state.last_delivered_at, Some(later));
        assert!(stream.is_due(later));
    }

    #[test]
    fn failures_wait_longer_each_time_and_the_eighth_in_a_row_makes_the_stream_failing() {
        let retry = RetryPolicy::DEFAULT;
        let mut stream = syslog("siem.example.com:6514").expect("valid");
        let mut now = NOW;
        for attempt in 1..=7_u32 {
            assert!(stream.is_as_leased(42, attempt - 1));
            assert_eq!(stream.record_failure(now, "refused", &retry), None);
            let state = stream.snapshot();
            assert_eq!(state.status, StreamStatus::Delivering);
            assert_eq!(state.next_attempt_at, now + retry.wait_after(attempt));
            now = state.next_attempt_at;
        }
        let failing = stream.record_failure(now, "refused", &retry);
        assert_eq!(
            failing,
            Some(WebhookEvent::AuditStreamFailing {
                audit_stream_id: stream.id(),
                attempts: 8,
                place: 42,
            })
        );
        let state = stream.snapshot();
        assert_eq!(state.status, StreamStatus::Failing);
        assert_eq!(state.failing_since, Some(now));
        assert_eq!(state.next_attempt_at, now + Duration::hours(1));
        assert_eq!(state.place, 42, "nothing is skipped");

        // A failing stream is tried every hour, and says it once.
        let later = state.next_attempt_at;
        assert_eq!(stream.record_failure(later, "still refused", &retry), None);
        assert_eq!(
            stream.snapshot().next_attempt_at,
            later + Duration::hours(1)
        );
        assert_eq!(
            stream.snapshot().last_error.as_deref(),
            Some("still refused")
        );

        // It recovers when a batch is delivered.
        let recovered = stream.record_delivered(later, 50);
        assert_eq!(
            recovered,
            Some(WebhookEvent::AuditStreamRecovered {
                audit_stream_id: stream.id(),
                place: 50,
            })
        );
        let state = stream.snapshot();
        assert_eq!(state.status, StreamStatus::Delivering);
        assert_eq!((state.attempts, state.failing_since), (0, None));
        assert_eq!(state.last_error, None);
    }

    #[test]
    fn asking_for_an_attempt_at_once_keeps_the_attempts_in_a_row() {
        let retry = RetryPolicy::new(1, Duration::seconds(30)).expect("policy");
        let mut stream = syslog("siem.example.com:6514").expect("valid");
        assert!(stream.record_failure(NOW, "down", &retry).is_some());
        let event = stream.retry_now(NOW + Duration::seconds(1));
        assert_eq!(
            event,
            WebhookEvent::AuditStreamRetryRequested {
                audit_stream_id: stream.id()
            }
        );
        assert!(stream.is_due(NOW + Duration::seconds(1)));
        assert_eq!(stream.snapshot().status, StreamStatus::Failing);
        assert_eq!(stream.snapshot().attempts, 1);
    }

    #[test]
    fn a_long_reason_is_cut() {
        let mut stream = syslog("siem.example.com:6514").expect("valid");
        stream.record_failure(NOW, &"x".repeat(900), &RetryPolicy::DEFAULT);
        assert_eq!(
            stream
                .snapshot()
                .last_error
                .as_ref()
                .map(|reason| reason.chars().count()),
            Some(MAX_ERROR_LENGTH)
        );
    }

    fn record(sequence: u64, line: &str) -> StreamRecord {
        StreamRecord {
            sequence,
            occurred_at: NOW + Duration::microseconds(482_913),
            line: line.to_owned(),
        }
    }

    #[test]
    fn a_syslog_message_is_framed_by_its_length_in_octets() {
        let tenant = TenantId::generate();
        let frame = syslog_frame(tenant, &record(7, r#"{"tenant_id":"t","sequence":7}"#));
        let text = String::from_utf8(frame).expect("UTF-8");
        let (length, message) = text.split_once(' ').expect("framed");
        assert_eq!(length.parse::<usize>().expect("a length"), message.len());
        assert_eq!(
            message,
            format!(
                "<110>1 1970-01-01T00:00:00.482913Z - hodor - audit \
                 [hodor@32473 tenant_id=\"{tenant}\" sequence=\"7\"] \u{feff}\
                 {{\"tenant_id\":\"t\",\"sequence\":7}}"
            )
        );
    }

    #[test]
    fn a_batch_of_json_lines_stops_before_a_mebibyte_and_carries_its_sequences() {
        let big = "x".repeat(600_000);
        let records = [record(1, &big), record(2, &big), record(3, "{}")];
        assert_eq!(json_lines_batch(&records).len(), 1);
        let huge = "x".repeat(2_000_000);
        assert_eq!(json_lines_batch(&[record(9, &huge)]).len(), 1);
        let small = [record(4, "{\"a\":1}"), record(5, "{\"b\":2}")];
        assert_eq!(json_lines_batch(&small).len(), 2);
        assert_eq!(json_lines_body(&small), "{\"a\":1}\n{\"b\":2}\n");
        let stream = AuditStreamId::generate();
        assert_eq!(batch_id(stream, &small), format!("{stream}.4.5"));
    }
}
