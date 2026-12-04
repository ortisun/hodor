# hodor-webhooks domain

## Overview

Pure rules of the webhooks context: which event types are published, what
an endpoint, a secret and a delivery are, what is sent and signed, which
events raise an alert, and what an audit stream is and sends. No input or
output.

## Interface

- `catalog.rs`: `CATALOG` (45 event types, the last `webhooks.alert_raised`),
  `is_published`, `EventType`.
- `endpoint.rs`: `EndpointId`, `Endpoint` (`register`, `replace_subscriptions`,
  `is_subscribed_to`), `EndpointSnapshot`, `event_types`, `MAX_ENDPOINTS`
  (20), `MAX_URL_LENGTH` (1000), `MAX_DESCRIPTION_LENGTH` (200).
- `secret.rs`: `SigningSecretId`, `SigningSecret` (`is_in_force`),
  `SIGNING_SECRET_PURPOSE` (`webhooks.signing_secret`), `SECRET_BYTES` (32),
  `SECRET_PREFIX` (`whsec_`), `DEFAULT_OVERLAP_HOURS` (24),
  `MAX_OVERLAP_HOURS` (168); crate-private `written`, `overlap`, and
  `rotation` over the trait `Rotating`, which endpoint and stream secrets
  implement.
- `delivery.rs`: `DeliveryId`, `DeliveryStatus` (`pending`, `delivered`,
  `set_aside`), `RetryPolicy` (`DEFAULT`: 8 attempts from 30 seconds,
  `LONGEST_WAIT` one hour, `wait_after`), `Delivery` (`make`, `is_due`,
  `is_leased`, `lease`, `is_as_leased`, `record_success`,
  `record_failure`, `redeliver`), `MAX_PAYLOAD_BYTES` (65536),
  `MAX_ERROR_LENGTH` (500).
- `event.rs`: `WebhookEvent` and its fourteen `webhooks.*` types;
  `AlertSource`, the event an alert names.
- `alert.rs`: `Alert` (five, each with `name`, `severity`, `event_type`,
  `sentence`, `raised_by(event_type)`, `raised(event)`), `AlertSeverity`
  (`high`, `medium`), `AlertSettings` (`security_contacts`, `turned_off`,
  `is_on`, `replace`), `MAX_SECURITY_CONTACTS` (10),
  `SECURITY_CONTACT_LENGTH` (3 to 254), `ALERT_EMAIL_LIFETIME` (24 hours).
- `stream.rs`: `AuditStreamId`, `AuditStream` (`create`, `is_due`, `lease`,
  `is_as_leased`, `record_delivered`, `record_failure`, `retry_now`),
  `StreamFormat` (`syslog`, `json_lines`), `StreamStatus` (`delivering`,
  `failing`), `AuditStreamSecret`, `StreamRecord`; `syslog_frame` (RFC 5424
  with octet counting, the tenant and the sequence in the structured data
  element `SYSLOG_STRUCTURED_DATA_ID`, `hodor@32473`), `json_lines_batch` (at most
  `MAX_STREAM_BODY_BYTES`, 1 mebibyte), `json_lines_body`, `batch_id`
  (`{stream}.{first}.{last}`); `MAX_AUDIT_STREAMS` (5).
- `signature.rs`: `envelope` (the body of version 1), `signed_content`
  (`id.timestamp.body`), `signature_header` (`v1,` and Base64, separated by
  spaces).

## Invariants

- An address is `http://` or `https://` with a host, printable, without a
  name and password or a fragment; whether it may be called is the
  destination check's to say.
- Waits double from the first, at most an hour; the attempt numbered
  `max_attempts` sets a delivery aside.
- A body larger than `MAX_PAYLOAD_BYTES` is set aside at once, emptied, and
  cannot be delivered again.
- Events carry identifiers and event types, never an address or a secret.

## Verification

- Run: `cargo test -p hodor-webhooks --lib`
