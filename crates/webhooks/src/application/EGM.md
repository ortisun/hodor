# hodor-webhooks application

## Overview

The ports and the use cases of the webhooks context, over the domain
module. Every port method that touches a tenant's data takes a
`UnitOfWork` bound to that tenant; `DueDeliveries` and `DueAuditStreams`
are the ports that are not.

## Interface

- `ports.rs`: `EndpointStore` (`insert`, `get`, `lock`, `list`, `count`,
  `update`, `remove`, `subscribed_to`, `add_secret`, `secrets`,
  `end_secret`, `remove_ended_secrets`), `DeliveryStore` (`insert`, `get`,
  `take`, `lock`, `leased`, `update`, `list`) with `DeliveryQuery`,
  `DueDeliveries` (`due(now, limit)`), `HmacSha256` (`mac(key, message)`),
  `AlertSettingsStore` (`get`, `lock`, `save`), `AlertMailbox`
  (`enqueue(recipients, AlertNotice)`), `AuditStreamStore` (`insert`,
  `get`, `lock`, `take`, `list`, `count`, `update`, `remove`, `add_secret`,
  `secrets`, `end_secret`, `remove_ended_secrets`), `DueAuditStreams`
  (`due(now, limit)`), `StreamRecords` (`head`, `after(place, limit)`),
  `SyslogSender` (`check(address, certificate_authority)`, `send(address,
  certificate_authority, frames, time_limit)`).
- `alerts.rs`: `AlertService::new(units_of_work, store, clock)` with
  `settings` and `replace(tenant, security_contacts, turned_off, caller)`;
  `AlertRaiser`, an `EventHandler` named `alerts` that handles the five
  event types that raise an alert.
- `streams.rs`: `AuditStreamService::new(AuditStreamPorts)` with `create`,
  `list`, `failing`, `get`, `remove`, `rotate_secret` and `retry`;
  `AuditStreamSender::new(StreamSenderPorts, StreamSettings)` with
  `lease_due(limit)` and `send(lease)`; `StreamSettings` (retry policy,
  time limit, batch size of at most `MAX_BATCH_SIZE` 1000).
- `service.rs`: `WebhookService::new(units_of_work, endpoints, deliveries,
  secrets, destinations, random, clock)` with `register`, `get`, `list`,
  `replace_subscriptions`, `rotate_secret`, `remove`, `deliveries`,
  `redeliver`, `event_types`.
- `fan_out.rs`: `WebhookFanOut`, an `EventHandler` named `webhooks` that
  handles the types of the catalog.
- `delivery.rs`: `WebhookSender::new(SenderPorts, DeliverySettings)` with
  `lease_due(limit)` and `send(lease)`; `DeliverySettings` (retry policy,
  time limit, in flight per endpoint, `LEASE_MARGIN` of 60 seconds).

## Invariants

- `register` checks the address syntax, then `DestinationCheck`, before
  anything is stored; `http.url_invalid`, `http.destination_forbidden` and
  `http.unreachable` become `webhooks.endpoint_address_invalid`,
  `webhooks.endpoint_address_forbidden` and
  `webhooks.endpoint_address_unresolvable`. `count` is taken under a lock
  per tenant before the twentieth endpoint is passed.
- `rotate_secret` locks the endpoint, gives the replaced secret the overlap
  and ends any older one at once (`domain::secret::rotation`).
- `WebhookFanOut::handle` refuses an event whose tenant is not the unit of
  work's (`webhooks.tenant_mismatch`) and makes at most one delivery per
  endpoint and event.
- `WebhookSender::lease_due` locks the endpoint, then takes the delivery
  skipping one another worker holds, counts the endpoint's leases and
  commits before anything is sent; `send` records only if the delivery is
  still as leased (`Delivery::is_as_leased`), otherwise it answers
  `Skipped`. A secret that does not open fails the attempt.
- `AlertRaiser::handle` refuses an event of another tenant
  (`webhooks.tenant_mismatch`), raises nothing for an alert turned off,
  records `webhooks.alert_raised` as the system and enqueues one email per
  security contact, in the dispatcher's transaction.
- `AuditStreamService::create` checks the address through `SyslogSender`
  or `DestinationCheck` (`webhooks.audit_stream_address_invalid`,
  `_forbidden`, `_unresolvable`), refuses a sixth stream under a lock per
  tenant, and starts the stream at the chain head. A stream of JSON lines
  needs a secret box (`webhooks.not_configured`).
- `AuditStreamSender` leases a stream skipping one another worker holds,
  reads the records after its place, and commits before anything is sent;
  it records only if the stream is still as leased, moves the place past
  what was delivered, and after `max_attempts` failures marks the stream
  failing (`webhooks.audit_stream_failing`), trying it every hour.

## Side Effects

- Records `webhooks.endpoint_registered`, `webhooks.subscriptions_changed`,
  `webhooks.secret_rotated`, `webhooks.endpoint_removed`,
  `webhooks.redelivery_requested`, `webhooks.delivery_set_aside`,
  `webhooks.alert_settings_changed`, `webhooks.alert_raised`,
  `webhooks.audit_stream_created`, `webhooks.audit_stream_secret_rotated`,
  `webhooks.audit_stream_removed`, `webhooks.audit_stream_retry_requested`,
  `webhooks.audit_stream_failing` and `webhooks.audit_stream_recovered`.
- Enqueues the emails of alerts through `AlertMailbox`; writes syslog
  frames through `SyslogSender` and posts JSON lines through `HttpClient`.
- Sends `POST` requests with `webhook-id`, `webhook-timestamp` and
  `webhook-signature` through `HttpClient`, each with the time limit of an
  attempt.

## Verification

- Run: `cargo test -p hodor-webhooks --test service --test alerts_and_streams`
