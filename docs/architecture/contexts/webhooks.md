# The webhooks context

The `webhooks` context tells other systems and people what happened in a tenant, three ways:

- **Webhooks.** A tenant registers **endpoints**, addresses of its own systems, and **subscribes** each one to the types of event it wants. When such an event happens, Hodor sends it to the endpoint, signed, and keeps trying for a while if the endpoint does not take it. A delivery that keeps failing is **set aside**, and an administrator can ask for it to be **delivered again**.
- **[Alerts](#alerts).** Five kinds of administrative activity, such as a role given or a break-glass account used, raise an alert, which goes to the endpoints subscribed to alerts and by email to the tenant's **security contacts**.
- **[Audit streams](#audit-streams).** A tenant's audit log is sent, in its order, to a security event management system, as syslog over TLS or as JSON lines over HTTPS. A stream whose receiver fails holds its place and sends everything it held when the receiver recovers.

The context is a base context: it depends on the kernel and on nothing else. Like the audit log, it hears the events of every other context from the outbox, and no context knows it exists ([Decision 0032](../../decisions/0032-webhooks.md)). What it needs of the audit log, the notification queue and syslog's transport are [ports](#ports) ([Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)).

This page specifies Issue-96, Issue-97 for [the command-line tool](#command-line-tool), and Issue-172 for alerts and streams. The admin console manages endpoints from [its webhooks screens](../admin-console.md#screens); its screens for alerts and streams come with Issue-175.

## How an event reaches an endpoint

![The fan-out, between any context, the outbox, hodor-worker and the table webhooks.delivery: a context writes an event to the outbox in the same transaction as the change; the worker takes the next event and, in one transaction, writes one delivery per endpoint subscribed to its type and marks the event dispatched](../../images/diagrams/webhook-fan-out.svg)

![The delivery, between hodor-worker, the table webhooks.delivery and the tenant's endpoint: the worker leases a delivery that is due and sends it with POST, signed, through the guarded outbound client; when the endpoint answers 2xx the delivery is delivered; after any other answer, no answer, or an address that may not be called, it is tried again after a longer wait, or set aside after the last attempt](../../images/diagrams/webhook-delivery.svg)

There are two steps, and they are apart on purpose.

1. **Fan-out.** The outbox dispatcher hands every event to the webhooks handler, as it hands it to the audit handler. The handler finds the tenant's endpoints subscribed to the event's type and writes one delivery for each, with the body that will be sent. It writes nothing outside the database, so it runs inside the dispatcher's transaction: an event leads to its deliveries exactly once.
2. **Delivery.** A separate loop of the worker sends the deliveries that are due. Talking to an endpoint can take seconds, so it never happens inside a transaction, and one slow endpoint never holds up the events of the others.

Rules of the fan-out:

- **A tenant only ever receives its own events.** The handler runs in the event's tenant, and reads only that tenant's endpoints, under row-level security. A delivery belongs to the tenant of its endpoint, which is the tenant of its event.
- **Only the types of [the catalog](#which-events-are-published) are published.** An event of any other type, the context's own events among them, leads to no delivery.
- **An endpoint receives an event only if it was subscribed to the event's type when the event happened.** An event is dispatched a little after it happened, sometimes after an endpoint was registered or given the type, so each subscription keeps the moment it began, `since`, and the handler skips an endpoint whose subscription began after the event. Replacing an endpoint's event types keeps the moment of the types it already had; a type added is subscribed from the moment of the change.
- **The same event never makes two deliveries to one endpoint.** A delivery is unique per endpoint and event.

## Which events are published

The events of the catalog below, and no other. The catalog is a list of fixed names in the context; an event type that is not in it cannot be subscribed to. A type is in it because something outside Hodor may need to react to it, and because its event carries identifiers, kinds and states, never a secret: what every context already promises of its events ([the audit context](audit.md#no-secrets-by-construction)).

| Context | Event types |
|---|---|
| Identity | `identity.user_created`, `identity.user_activated`, `identity.user_suspended`, `identity.user_reactivated`, `identity.user_deactivated`, `identity.user_restored`, `identity.user_deleted`, `identity.profile_changed`, `identity.identifier_added`, `identity.identifier_verified`, `identity.identifier_removed`, `identity.primary_identifier_changed` |
| Groups and organizations | `identity.group_created`, `identity.group_changed`, `identity.group_deleted`, `identity.group_member_added`, `identity.group_member_removed`, `identity.organization_created`, `identity.organization_changed`, `identity.organization_deleted`, `identity.organization_member_added`, `identity.organization_member_changed`, `identity.organization_member_removed`, `identity.invitation_accepted` |
| Sessions | `session.started`, `session.raised`, `session.revoked` |
| Sign-ins | `authentication.succeeded`, `authentication.failed`, `authentication.locked_out`, `authentication.registration_completed`, `authentication.password_reset` |
| Credentials | `credential.password_changed`, `credential.totp_enrolled`, `credential.totp_removed`, `credential.webauthn_registered`, `credential.webauthn_removed`, `credential.recovery_codes_generated` |
| External identities | `federation.identity_linked`, `federation.identity_unlinked` |
| Applications | `oauth.consent_given`, `oauth.consent_withdrawn`, `oauth.grant_revoked`, `oauth.backchannel_authentication_requested` |
| Alerts | `webhooks.alert_raised` ([alerts](#alerts)) |

`oauth.backchannel_authentication_requested` is there for a tenant's [authentication device service](oauth.md#through-an-authentication-device-service), which learns from it that a client asked for a person's sign-in and asks the person on their telephone. It names the request, the client and the person by identifier and when the request expires, never the hint the client named the person with, the binding message or `auth_req_id` (Issue-155).

Not in the catalog: the changes administrators make to configuration (identity providers, applications, keys, roles, policies, webhooks), which the audit log records and the five [alerts](#alerts) report; events about tokens being issued and refreshed, which are many and say little; and the events of this context but `webhooks.alert_raised`, so that a webhook never announces a change to webhooks.

### What is sent

The body is JSON, one object, at most 64 kibibytes:

```json
{
  "id": "0193f2c4-7d1e-7a3b-9c55-2f0e8a1b4c6d",
  "type": "identity.user_created",
  "timestamp": "2026-11-24T14:03:07.512Z",
  "tenant_id": "0193a0b1-0c2d-7e3f-8a4b-5c6d7e8f9a0b",
  "actor": { "kind": "user", "id": "0193a0b1-1111-7e3f-8a4b-5c6d7e8f9a0b" },
  "data": { "user_id": "0193f2c4-7d1e-7a3b-9c55-000000000001", "kind": "human", "status": "active" }
}
```

| Field | Meaning |
|---|---|
| `id` | The event's identifier. The same in every attempt and in a delivery asked for again, and the same as the `webhook-id` header: a receiver uses it to recognize an event it already handled |
| `type` | The event's type, from the catalog |
| `timestamp` | When the event happened, not when it was sent |
| `tenant_id` | The tenant it happened in: always the tenant that registered the endpoint |
| `actor` | Who caused it: `{ "kind": "user", "id": … }`, `{ "kind": "system" }` or `{ "kind": "anonymous" }` |
| `data` | The event's own fields, exactly as the outbox holds them. Each event type's fields are described on its context's page |

The body is written once, when the delivery is made, and every attempt sends the same bytes. It is the envelope of version 1: fields may be added to it, never removed or renamed, and a change that cannot keep that is a new version ([the plugin architecture](../plugins.md#compatibility) counts the envelope among the surfaces that must stay compatible).

Personal data is what the event already carries, and nothing more: identifiers of people, never an email address, a name or anything typed at a sign-in. The one free text in the catalog is the reason an administrator gives when suspending a user, written by that tenant's own administrator. An event whose body would pass 64 kibibytes is not sent: its delivery is set aside at once, with that reason.

### How it is signed

Hodor follows [Standard Webhooks](https://www.standardwebhooks.com/), so that a receiver can check a delivery with a library of its choice. Every request carries:

| Header | Value |
|---|---|
| `content-type` | `application/json` |
| `webhook-id` | The event's identifier |
| `webhook-timestamp` | When this attempt was signed, in whole seconds since 1970 |
| `webhook-signature` | `v1,` and the Base64 of the HMAC-SHA256 of `{webhook-id}.{webhook-timestamp}.{body}`, keyed with the endpoint's secret. During a rotation, two such values separated by a space, one for each secret in force |

A receiver recomputes the signature with its secret and compares it with every value of the header, in constant time; it also refuses a timestamp too far from its own clock, usually five minutes, which is what keeps a captured request from being replayed later. A test checks Hodor's signature with the `standardwebhooks` library, an implementation that shares no code with Hodor's.

## Endpoints

| Field | Meaning |
|---|---|
| Identifier | An `EndpointId` |
| Address | Where deliveries are sent: an HTTPS address, at most 1000 characters |
| Description | Optional, at most 200 characters, no control characters |
| Subscriptions | The event types it receives, each once, all from the catalog. An endpoint with none receives nothing |
| Created at, updated at | |
| Version | Incremented on every change, for optimistic locking |

Rules:

- **A tenant has at most 20 endpoints.** The twenty-first is refused with `webhooks.too_many_endpoints`.
- **The address is checked when the endpoint is registered**, through the `DestinationCheck` port, which the guarded outbound client implements with the rules of [outbound HTTP](../../security/outbound-http.md): HTTPS only, no name and password, and every address the name resolves to now must be public. An address written as numbers is checked as it is. An address that may not be called is refused with `webhooks.endpoint_address_forbidden`, one that is not HTTPS or cannot be read with `webhooks.endpoint_address_invalid`, a name that resolves to nothing with `webhooks.endpoint_address_unresolvable`. The message never repeats what the name resolved to.
- **The address is checked again at every delivery**, since a name can resolve to something else later. An attempt to an address that may not be called fails like an attempt the endpoint did not answer, with `http.destination_forbidden` recorded, and nothing is connected to.
- **The address cannot be changed.** An endpoint that moves is registered again and the old one removed, which also gives it a new secret.
- **Removing an endpoint removes its subscriptions, its secrets and its deliveries**, delivered, pending or set aside.
- **The addresses of the development exception** (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) are accepted over plain HTTP, at registration and at delivery, exactly as the guarded client accepts them. Nowhere real has any.

### The secret

Each endpoint has a signing secret: 32 random bytes, given to people as `whsec_` followed by their Base64, the form Standard Webhooks libraries read.

- **It is shown once**: in the answer to registering the endpoint, and in the answer to rotating its secret. It is never shown again, and no operation reads it back.
- **It is kept sealed** with the [secret box](../../security/secrets-at-rest.md), purpose `webhooks.signing_secret`, because signing needs the secret itself, not a hash of it. Only the worker opens it, to sign.
- **Rotating gives a new secret, and the previous one keeps signing for an overlap**: 24 hours by default, from 0 to 168 hours, as asked. During the overlap every request carries both signatures, so the receiver can change its secret at any moment of that time. When the overlap ends, only the new secret signs.
- **At most two secrets are in force.** Rotating again during an overlap ends the oldest one at once; the one being replaced gets the new overlap.
- Without `HODOR_SECRET_KEYS` the installation cannot seal a secret: the server does not offer the operations of this context, and the worker delivers nothing.

## Deliveries

| Field | Meaning |
|---|---|
| Identifier | A `DeliveryId` |
| Endpoint | Where it goes |
| Event | The event's identifier and type |
| Body | What is sent, written once |
| Status | `pending`, `delivered` or `set_aside` |
| Attempts | How many times sending was tried |
| Next attempt | When it is due |
| Leased until | While a worker is sending it, the moment its lease ends |
| Last response status | The status of the last answer, if there was one |
| Last error | Why the last attempt failed, for administrators |
| Created at, finished at | When it was made, and when it was delivered or set aside |

![The statuses of a delivery: an event of a subscribed type makes it Pending; a failed attempt keeps it Pending, to be tried again later; the endpoint answering 2xx makes it Delivered, which ends it; the last attempt failing makes it Set aside; delivering it again on request makes it Pending again](../../images/diagrams/webhook-delivery-states.svg)

Rules:

- **Delivered means the endpoint answered with a status from 200 to 299.** Any other status is a failed attempt, a redirect among them: redirects are not followed, since a public address could send Hodor to a private one.
- **An attempt has 10 seconds**, from connecting to the end of the answer, and the answer may be at most 64 kibibytes; Hodor reads nothing of it but its status. A longer answer is a failed attempt, so an endpoint should answer with an empty body.
- **Waits grow.** After the first failed attempt the next waits 30 seconds, and each wait is twice the one before, up to one hour: 30 seconds, 1, 2, 4, 8, 16 and 32 minutes.
- **A delivery is set aside after its eighth failed attempt**, with the event `webhooks.delivery_set_aside`. It stays set aside until someone asks for it again or the cleanup removes it.
- **Delivering again on request** puts a set-aside delivery back to pending, due at once, with no attempts, and records `webhooks.redelivery_requested`. Only a set-aside delivery can be asked for again; anything else is refused with `webhooks.delivery_not_set_aside`. It is sent with the same body and the same `webhook-id`, signed anew.
- **A delivery is at least once.** If the worker stops after the endpoint took a delivery and before that was recorded, the delivery is sent again when its lease ends. Receivers recognize a repeat by `webhook-id`.
- **Deliveries are not in order.** Each is tried on its own schedule, so a delivery that failed can arrive after a later one. The body's `timestamp` says when each event happened.

### Leases, and one slow endpoint

The worker never holds a transaction open while it talks to an endpoint. It takes a delivery in two short transactions around the request:

1. **Lease.** In the delivery's tenant, it locks the delivery if it is pending, due, and not leased by another worker, and locks its endpoint while it counts the endpoint's deliveries leased now. If there are as many as the endpoint may have in flight, 4 by default, the delivery is left for later. Otherwise it is leased until the time limit of an attempt plus one minute, and the transaction commits.
2. **Send**, outside any transaction.
3. **Record.** In the delivery's tenant again, it records what happened, only if the delivery is still the one it leased: pending, with the same number of attempts. Otherwise another worker already did, and nothing is written.

A worker sends many deliveries at once, 32 by default, each on its own. An endpoint that never answers therefore occupies at most its 4 leases for 10 seconds at a time, while the deliveries of every other endpoint keep flowing. A worker that stops in the middle of a request loses nothing: the lease runs out and the delivery is taken again.

### Bounds

| What | Bound |
|---|---|
| Endpoints of a tenant | 20 |
| Subscriptions of an endpoint | The types of the catalog, each once |
| An endpoint's address and description | 1000 and 200 characters |
| Secrets in force for an endpoint | 2, the overlap at most 168 hours |
| The body of a delivery | 64 kibibytes |
| Attempts of a delivery | 8, from 1 to 20 with `HODOR_WEBHOOK_MAX_ATTEMPTS` |
| Waits between attempts | From 30 seconds, doubling, up to 1 hour |
| The time an attempt may take | 10 seconds, from 1 to 30 with `HODOR_WEBHOOK_TIME_LIMIT_SECONDS` |
| The answer of an endpoint | 64 kibibytes, of which only the status is read |
| Redirects | None followed |
| Deliveries in flight to one endpoint | 4, from 1 to 32 with `HODOR_WEBHOOK_IN_FLIGHT_PER_ENDPOINT` |
| Deliveries in flight from one worker | 32, from 1 to 256 with `HODOR_WEBHOOK_CONCURRENCY` |
| How long a finished delivery is kept | 30 days after it was delivered or set aside, by [the cleanup](../../operations/deployment.md#cleanup) (`webhook_deliveries`) |
| Security contacts of a tenant | 10, each 3 to 254 characters |
| Emails of one alert | One for each security contact; unsent after 24 hours, dropped |
| Audit streams of a tenant | 5 |
| Records sent at a time by a stream | 100, from 1 to 1000 with `HODOR_AUDIT_STREAM_BATCH_SIZE`; a `json_lines` body at most 1 mebibyte |
| A stream's certificate authority | 1 to 4 certificates, 16 kibibytes |
| Attempts of a stream before it is failing | 8, from 1 to 20 with `HODOR_AUDIT_STREAM_MAX_ATTEMPTS`; then every hour, without end |
| The time an attempt of a stream may take | 10 seconds, from 1 to 30 with `HODOR_AUDIT_STREAM_TIME_LIMIT_SECONDS` |
| Streams in flight from one worker | 8 |

## Alerts

An **alert** says that someone did something to a tenant that its security team should know at once. Five kinds of administrative activity raise one, each from one event type ([Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)):

| Alert | Severity | Raised by | What it means |
|---|---|---|---|
| `administrator_role_given` | `high` | `authorization.role_assigned` | A [role of the administration interface](authorization.md#roles) was given to a person or a workload |
| `key_revoked` | `high` | `keys.version_revoked` | A version of one of the tenant's [keys](keys.md) was revoked |
| `policy_published` | `medium` | `authorization.policy_bundle_published` | A bundle for Open Policy Agent was published, by a version of [the policy lifecycle](authorization.md#the-policy-lifecycle), a rollback, or as it is |
| `break_glass_account_used` | `high` | `identity.break_glass_account_used` | A [break-glass account](../admin-console.md#break-glass-accounts) signed in, stepped up, or was given a token by `hodor-cli admin bootstrap` |
| `posture_worsened` | `medium` | `tenant.posture_worsened` | A check of the [security posture](tenant.md#the-posture-getting-worse) started failing |

The list is fixed. A name and a severity never change once released, since receivers filter on them.

### How an alert reaches people

![How an alert reaches people, inside Hodor and outside: a context writes an event to the outbox with its change; hodor-worker hands it to the alerts handler, which writes the alert as an event and an email for each security contact; the mail server takes the emails to the security contacts; the alert, an event of its own, is fanned out to the endpoints subscribed to it](../../images/diagrams/security-alert-flow.svg)

1. A context stores a change and its event in the outbox, in one transaction: a role given, for example.
2. `hodor-worker` hands the event to its handlers. The alerts handler, `alerts`, finds that the event raises an alert, and that the tenant has not turned that alert off.
3. In the same transaction, it records `webhooks.alert_raised` in the outbox, and enqueues one email for each of the tenant's security contacts in the [notification queue](notification.md).
4. The worker sends the emails through the mail server, to the security contacts.
5. When `webhooks.alert_raised` is dispatched in turn, the [fan-out](#how-an-event-reaches-an-endpoint) makes one delivery for each endpoint subscribed to it, and the audit log records it, which carries it to the tenant's [streams](#audit-streams).

Rules:

- **An alert is raised once per event.** The dispatcher runs every handler of an event in one transaction, with the update that marks the event dispatched. If anything fails, everything the handlers did is rolled back and the event is tried again, so an event raises its alert exactly once, writes each email once, and the fan-out makes one delivery per endpoint.
- **An alert raised is in the tenant's audit log**, as `webhooks.alert_raised`, whoever receives it.
- **A tenant without security contacts or subscribed endpoints still raises its alerts**: they are in the audit log, and in its streams.
- **An event of another tenant never raises an alert here.** The handler runs in the event's tenant, and reads only that tenant's choices, under row-level security.

### What an alert holds

`webhooks.alert_raised` carries:

| Field | Meaning |
|---|---|
| `alert` | The alert's name, from the table above |
| `severity` | `high` or `medium` |
| `source` | The event that raised it: its `event_id`, `type`, `occurred_at` and `actor`, written as an audit record writes an actor |
| `data` | The source event's own fields, exactly as the outbox holds them |

A webhook receives it in [the envelope of version 1](#what-is-sent), like any event:

```json
{
  "id": "0193f3b1-…",
  "type": "webhooks.alert_raised",
  "timestamp": "2026-12-04T14:03:08.120Z",
  "tenant_id": "0193a0b1-…",
  "actor": { "kind": "system" },
  "data": {
    "alert": "break_glass_account_used",
    "severity": "high",
    "source": {
      "event_id": "0193f3b0-…",
      "type": "identity.break_glass_account_used",
      "occurred_at": "2026-12-04T14:03:07.512Z",
      "actor": { "kind": "user", "id": "0193a0b1-1111-…" }
    },
    "data": { "user_id": "0193a0b1-1111-…", "how": "sign_in", "session_id": "0193f3af-…" }
  }
}
```

The alert's `id` is the identifier of the alert's own event; `data.source.event_id` names the event in the audit log that raised it. The source's data holds what every event holds, identifiers and kinds, never a secret ([the audit context](audit.md#no-secrets-by-construction)).

### The email

Each security contact receives one message of the template [`security_alert`](notification.md#templates), in English:

```text
Subject: Security alert for Acme: a break-glass account was used

Hello,

Hodor raised a security alert in Acme: a break-glass account was used.

Severity: high
When: 2026-12-04 14:03 UTC
Alert: 0193f3b1-…

Open the audit log of the console to see who and how. You receive this
message because this address is a security contact of Acme.
```

The email names the alert and nothing of its data: no person, no session, no reason an administrator typed. An email leaves the tenant's control and cannot be called back; the console and the audit log tell the rest to whoever may read them. It expires after 24 hours unsent.

### The tenant's choices

| Field | Meaning |
|---|---|
| Security contacts | 0 to 10 email addresses, each 3 to 254 characters, with one `@` and no space or control character; each at most once. Not people of the tenant: a team's shared mailbox is the usual one |
| Alerts turned off | Any of the five; the others are on |
| Updated at, version | For optimistic locking |

- **A new tenant has no contacts and every alert on.** Its alerts are in its audit log and go to its endpoints subscribed to `webhooks.alert_raised` from the first day, and by email once it names its contacts.
- **An alert added to Hodor later is on**, since a tenant names what it turns off, not what it keeps.
- **Changing them replaces both**, and needs a [recent sign-in](../admin-console.md#recent-authentication) through the console, as an action of level 2: removing a contact or turning an alert off silences it. The change is recorded as `webhooks.alert_settings_changed`, with how many contacts there are and which alerts are off, never an address.

## Audit streams

An **audit stream** sends a tenant's [audit log](audit.md) to one receiver of the tenant's, a security event management system, in the order of its chain ([Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)).

![The delivery of an audit stream, between hodor-worker, the table webhooks.audit_stream, the audit log and the receiver: the worker leases a stream with records after its place; reads up to 100 records after it from the audit log; sends them to the receiver as syslog over TLS or JSON lines over HTTPS; when the receiver takes them, the stream's place moves to the last record sent; otherwise the stream waits longer before it sends again from the same record, and is failing after the eighth failed attempt in a row](../../images/diagrams/audit-stream-delivery.svg)

1. The worker leases a stream that is due and whose tenant has records after the stream's place.
2. It reads up to 100 records after the place, in the stream's tenant, from the audit log.
3. It sends them to the receiver, in order, as the stream's format says.
4. When the receiver took them, the stream's place moves to the last record sent, and the stream is due again at once.
5. Otherwise the batch is sent again from its first record, perhaps with more records after it, after a longer wait; after the eighth failed attempt in a row, the stream is `failing`.

### Formats

| Format | Address | What is sent |
|---|---|---|
| `syslog` | `host:port`, such as `siem.example.com:6514`; the host a name or an IP address, the port from 1 to 65535 | One message of [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) for each record, framed by octet counting as [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) says, over TLS. The receiver's certificate is checked against the operating system's roots, or, when the stream has one, only against its certificate authority |
| `json_lines` | An HTTPS address, at most 1000 characters | One `POST` for each batch, of type `application/x-ndjson`, one record a line, signed as [webhooks are](#how-it-is-signed) |

Each record is written as one line of JSON: the fields an [export](audit.md#exporting) writes for a record, with the tenant's identifier first, so that a receiver can recompute every hash and see the chain unbroken:

```json
{"tenant_id":"0193f0a1-…","sequence":4211,"event_id":"0193f1c2-…","action":"identity.user_suspended","occurred_at":"2026-12-04T14:03:11.482913Z","recorded_at":"2026-12-04T14:03:11.731002Z","actor":{"kind":"user","id":"0193f1c2-…"},"correlation_id":"0193f1d0-…","client":null,"address":"203.0.113.7","details":{"user_id":"0193f1c4-…","reason":"left the company"},"previous_hash":"5d1c…","hash":"c07e…"}
```

A syslog message carries that line as its message, after the byte order mark RFC 5424 asks for UTF-8, and the tenant and the sequence again in its structured data, where a receiver reads them without reading the message:

```text
<110>1 2026-12-04T14:03:11.482913Z - hodor - audit [hodor@32473 tenant_id="0193f0a1-…" sequence="4211"] ﻿{"tenant_id":"0193f0a1-…","sequence":4211,…}
```

| Part | Value |
|---|---|
| Priority | `110`: the facility "log audit", 13, and the severity "informational", 6 |
| Version | `1` |
| Time | When the record's event occurred, in UTC to the microsecond |
| Host name | `-`: the receiver knows where it came from, and the line names the tenant |
| Application | `hodor` |
| Process | `-` |
| Message identifier | `audit` |
| Structured data | One element, `hodor@32473`, with the parameters `tenant_id`, the tenant's identifier, and `sequence`, the record's place in the tenant's chain. RFC 5424 names an element of its own as `name@<private enterprise number>`; 32473 is the number [RFC 5612](https://www.rfc-editor.org/rfc/rfc5612) keeps for documentation, and gives way to Hodor's own number once the Internet Assigned Numbers Authority assigns it |
| Message | The byte order mark and the record's line |

A `json_lines` batch carries the headers of a webhook: `webhook-id` is `<stream id>.<first sequence>.<last sequence>`, the same in every attempt of the same records; `webhook-timestamp` and `webhook-signature` are as [for webhooks](#how-it-is-signed), with the stream's secret. A body is at most 1 mebibyte: a batch stops at the record that would pass it.

**A receiver drops duplicates by `tenant_id` and `sequence`, never by `webhook-id`.** A batch sent again starts at the same record but may carry more records after it, so its `webhook-id` changes while some of its records are ones the receiver already has. Every record carries its tenant and its sequence, in the line in both formats and in the structured data of a syslog message; a record whose `tenant_id` and `sequence` the receiver already stored is the same record, and is dropped.

### Order, retries and the stream's place

- **A stream holds its place**: the sequence of the last record it delivered. A new stream's place is the chain head when it was made, so it sends what is recorded after; what came before is an [export](audit.md#exporting).
- **One worker at a time.** A stream is leased while a batch is sent, for the time limit of an attempt and one minute, so batches never pass each other. A worker that stops in the middle leaves the stream to another when the lease ends.
- **A batch is delivered** when the receiver answers `json_lines` with a status from 200 to 299, or when every syslog message was written and the TLS connection closed cleanly. Redirects are not followed. To close a syslog connection, the worker sends the notice that ends TLS and then reads what the receiver still sends, such as the session tickets of TLS 1.3, until the receiver closes its side, for at most five seconds within the attempt's time limit. A connection closed while some of what the receiver sent is unread is reset by the worker's machine, and a reset can throw away messages the receiver had not yet read: the demonstration of Milestone 22 lost the last messages of a batch that way. The place then moves to the last record of the batch, and the next batch is due at once.
- **A failed batch is sent again from its first record**, perhaps with more records after it, after waits that grow as a webhook's: 30 seconds, doubled after each failed attempt, up to one hour. Delivery is at least once: a receiver recognizes a record it already has by `tenant_id` and `sequence`, not by `webhook-id`, which changes when the batch sent again carries more records.
- **A stream fails after its eighth failed attempt in a row**: its status becomes `failing`, `webhooks.audit_stream_failing` is recorded once, and the security posture's check [`audit_stream_failing`](../../api/admin-api.md#the-findings), of severity `high`, finds it, which raises the alert [`posture_worsened`](#alerts) when the posture is next computed.
- **A failing stream is the dead letter of a stream.** Nothing is dropped or skipped: the records it holds are in the audit log, and it keeps being tried every hour, the longest wait, or at once when an administrator asks. When an attempt succeeds, the stream is `delivering` again, `webhooks.audit_stream_recovered` is recorded, and it sends every record it held, in order.
- **Retention is the one way a stream misses records.** A tenant's [retention](audit.md#retention-and-the-anchor) removes nothing younger than 30 days. A stream that fails longer than the tenant keeps its records goes on, once it recovers, from the first record kept; the receiver sees the gap in the sequences.
- **A tenant's stream holds nothing of another.** Records are read in the stream's tenant, under row-level security, and each line names the tenant.

### Streams

| Field | Meaning |
|---|---|
| Identifier | An `AuditStreamId` |
| Format | `syslog` or `json_lines` |
| Address | Where it sends, as its format says |
| Description | Optional, at most 200 characters, no control characters |
| Certificate authority | `syslog` only, optional: 1 to 4 certificates in PEM, at most 16 kibibytes, the only roots its receiver's certificate is checked against |
| Status | `delivering` or `failing` |
| Place | The sequence of the last record delivered |
| Attempts | Failed attempts in a row since the last delivery |
| Next attempt, leased until | When it is due, and while a worker sends it, until when |
| Last error | Why the last attempt failed, for administrators, at most 500 characters |
| Failing since, last delivered at | When it last became failing, and when it last delivered |
| Secrets | `json_lines` only: the current secret, and the previous one during an overlap |
| Created at, updated at, version | |

Rules:

- **A tenant has at most 5 streams.** The sixth is refused with `webhooks.too_many_audit_streams`.
- **The address is checked when the stream is made, and at every attempt**, by the rules of [outbound HTTP](../../security/outbound-http.md) for both formats: a `json_lines` address must be HTTPS, a name must resolve now to public addresses only, an address written as numbers must be public. A refused address is `webhooks.audit_stream_address_invalid`, `webhooks.audit_stream_address_forbidden` or `webhooks.audit_stream_address_unresolvable`, as for endpoints. An attempt to an address that may not be called fails, and nothing is connected to. The hosts of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` skip the check, and a `json_lines` stream to one may use plain HTTP; a syslog stream always uses TLS.
- **A certificate authority that does not read** as one to four certificates in PEM is refused with `webhooks.audit_stream_certificate_authority_invalid`, and one given to a `json_lines` stream with the same code: the guarded client checks HTTPS against the operating system's roots only.
- **Neither the address nor the format changes.** A stream that moves is made again, from the chain head, and the old one removed.
- **The secret of a `json_lines` stream** is 32 random bytes, `whsec_` and their Base64, shown once when the stream is made and once at each rotation, sealed for `webhooks.signing_secret`, as an endpoint's. Rotating keeps the previous one signing for an overlap of 24 hours unless asked, 0 to 168, and every request of the overlap carries both signatures. A `syslog` stream has none: TLS proves the receiver, and the receiver trusts the connection.
- **Making, removing and rotating the secret of a stream need a [recent sign-in](../admin-console.md#recent-authentication)** through the console, as actions of level 2: a stream copies the audit log out of Hodor, and removing one silences it. Asking for an attempt at once does not.
- **Asking for an attempt at once** makes the stream due now, whatever its status, and records `webhooks.audit_stream_retry_requested`. Its attempts in a row are kept: a failing stream stays failing until a batch is delivered.

## Operations

| Use case | What it does |
|---|---|
| Register an endpoint | Checks the address and the subscriptions, makes and seals a secret, stores both, and answers the endpoint with the secret, once |
| List and read endpoints | A page at a time, without any secret |
| Replace the subscriptions | Replaces the event types of an endpoint |
| Rotate the secret | Makes a new secret and gives the current one an overlap; answers the new secret, once |
| Remove an endpoint | With its subscriptions, secrets and deliveries |
| List deliveries | A page at a time, newest first, of one endpoint or of all, of one status or of all; without the body |
| Deliver again | Puts a set-aside delivery back to pending |
| Fan out an event | The outbox handler: one delivery per subscribed endpoint, inside the dispatcher's transaction |
| Deliver what is due | The worker's loop: lease, sign, send, record |
| Read and replace the alert settings (`AlertService`) | The security contacts and the alerts turned off; replacing them records `webhooks.alert_settings_changed` |
| Raise alerts (`AlertRaiser`) | The outbox handler `alerts`: for an event that raises an alert the tenant has on, records `webhooks.alert_raised` and enqueues an email for each security contact, inside the dispatcher's transaction |
| Make an audit stream (`AuditStreamService`) | Checks the format, the address and the certificate authority, makes and seals a secret for `json_lines`, places it at the chain head, and answers it with the secret, once |
| List, read and remove audit streams | Without any secret; removing takes its secrets with it |
| Rotate a stream's secret | As for an endpoint; `json_lines` only |
| Ask for an attempt at once | Makes a stream due now |
| Send what streams hold (`AuditStreamSender`) | The worker's loop: lease a stream with records after its place, read up to a batch of them, send them, record the place or the failure |

The administration interface offers the first seven, and alerts and streams; see [webhooks](../../api/admin-api.md#webhooks), [alerts](../../api/admin-api.md#alerts) and [audit streams](../../api/admin-api.md#audit-streams). They need the permissions `webhooks:read` and `webhooks:write`, and the auditor holds `webhooks:read`. The admin console offers the operations on endpoints and deliveries, and the command-line tool offers them all.

### Command-line tool

What an administrator does through the administration interface, an operator can do with `hodor-cli webhook`, against the database, naming the tenant by its slug. Each command prints one line per thing it made or found, and acts as the system in the audit log.

| Command | Does |
|---|---|
| `hodor-cli webhook event-types` | Prints the catalog, one event type a line |
| `hodor-cli webhook add --tenant <slug> --url <address> --event <type> [--event <type> ...] [--description <text>]` | Registers an endpoint, and prints `created <id> <address>` and then `secret <whsec_…>`, once |
| `hodor-cli webhook list --tenant <slug>` | Prints `<id> <address> <event type>,<event type>…` for every endpoint, oldest first |
| `hodor-cli webhook subscribe --tenant <slug> --id <id> --event <type> [--event <type> ...]` | Replaces the event types an endpoint receives, and prints `subscribed <id> <event type>,<event type>…` |
| `hodor-cli webhook rotate-secret --tenant <slug> --id <id> [--overlap-hours <hours>]` | Rotates an endpoint's secret, the previous one signing for 24 hours unless given, and prints `secret <whsec_…>`, once, and `previous-until <time>` |
| `hodor-cli webhook remove --tenant <slug> --id <id>` | Removes an endpoint with its secrets and deliveries, and prints `removed <id>` |
| `hodor-cli webhook deliveries --tenant <slug> [--endpoint <id>] [--status pending\|delivered\|set_aside]` | Prints `<delivery id> <status> <attempts> <event type> <event id>` for the latest 100 deliveries, newest first |
| `hodor-cli webhook redeliver --tenant <slug> --delivery <id>` | Delivers a set-aside delivery again, and prints `pending <delivery id>` |
| `hodor-cli webhook alerts --tenant <slug>` | Prints `contact <address>` for each security contact, then `<alert> <severity> on\|off` for each alert |
| `hodor-cli webhook set-alerts --tenant <slug> [--contact <address> ...] [--off <alert> ...]` | Replaces the security contacts and the alerts turned off, and prints what `alerts` prints |
| `hodor-cli webhook streams --tenant <slug>` | Prints `<id> <format> <status> <place> <attempts>` for every audit stream, oldest first |
| `hodor-cli webhook add-stream --tenant <slug> --format syslog\|json_lines --address <address> [--certificate-authority <file>] [--description <text>]` | Makes an audit stream, and prints `created <id> <format> <place>` and, for `json_lines`, `secret <whsec_…>`, once |
| `hodor-cli webhook rotate-stream-secret --tenant <slug> --id <id> [--overlap-hours <hours>]` | Rotates a `json_lines` stream's secret, and prints `secret <whsec_…>`, once, and `previous-until <time>` |
| `hodor-cli webhook retry-stream --tenant <slug> --id <id>` | Makes a stream due at once, and prints `due <id>` |
| `hodor-cli webhook remove-stream --tenant <slug> --id <id>` | Removes a stream, and prints `removed <id>` |

`add`, `rotate-secret`, `add-stream` of `json_lines` and `rotate-stream-secret` need `HODOR_SECRET_KEYS`, as the server has them, to seal the secret; the other commands do not. `add` and `add-stream` check the address as the server does, with the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` when it is set. A refusal is the same as through the administration interface, with the same code, and the command exits with a status that is not zero.

### Events

These go to the audit log. None of them is in the catalog but `webhooks.alert_raised`, so a webhook never announces a change to webhooks.

| Event type | When | Fields |
|---|---|---|
| `webhooks.endpoint_registered` | An endpoint was registered | `endpoint_id`, `event_types` |
| `webhooks.subscriptions_changed` | Its subscriptions were replaced | `endpoint_id`, `event_types` |
| `webhooks.secret_rotated` | Its secret was rotated | `endpoint_id`, `previous_expires_at` |
| `webhooks.endpoint_removed` | It was removed | `endpoint_id` |
| `webhooks.delivery_set_aside` | A delivery was set aside | `delivery_id`, `endpoint_id`, `event_id`, `attempts` |
| `webhooks.redelivery_requested` | A set-aside delivery was asked for again | `delivery_id`, `endpoint_id`, `event_id` |
| `webhooks.alert_settings_changed` | The security contacts or the alerts turned off were replaced | `contacts`, how many; `turned_off`, the alerts |
| `webhooks.alert_raised` | An event raised an [alert](#what-an-alert-holds) | `alert`, `severity`, `source`, `data` |
| `webhooks.audit_stream_created` | An audit stream was made | `audit_stream_id`, `format`, `place` |
| `webhooks.audit_stream_removed` | It was removed | `audit_stream_id` |
| `webhooks.audit_stream_secret_rotated` | Its secret was rotated | `audit_stream_id`, `previous_expires_at` |
| `webhooks.audit_stream_retry_requested` | An attempt at once was asked for | `audit_stream_id` |
| `webhooks.audit_stream_failing` | Its eighth attempt in a row failed | `audit_stream_id`, `attempts`, `place` |
| `webhooks.audit_stream_recovered` | A failing stream delivered again | `audit_stream_id`, `place` |

No event carries an address, an email address or a secret: an address can hold a token of the receiver's in its query.

### Ports

| Port | Purpose |
|---|---|
| `EndpointStore` | Store a tenant's endpoints with their subscriptions and sealed secrets; find the endpoints subscribed to a type at the moment an event happened; lock an endpoint while its leases are counted |
| `DeliveryStore` | Store a tenant's deliveries, unique per endpoint and event; take one for a lease, skipping one another worker holds; count an endpoint's leased deliveries; record what an attempt did if the delivery is still as it was leased |
| `DueDeliveries` | Find the deliveries that are due, across tenants. The one port not bound to a tenant; only the worker is given it |
| `HmacSha256` | The HMAC-SHA256 of a message under a key, implemented by `hodor-adapters-crypto` |
| `DestinationCheck` (kernel) | Whether an address could be called now, without calling it; implemented by the guarded client of `hodor-adapters-http` |
| `HttpClient` (kernel) | Send a request; the guarded client again |
| `SecretBox` (kernel) | Seal and open the signing secrets |
| `AlertSettingsStore` | Store and read a tenant's security contacts and the alerts it turned off, with optimistic locking |
| `AlertMailbox` | Enqueue the email of an alert to a tenant's security contacts, inside the unit of work of the handler; implemented on the [notification queue](notification.md) by `hodor-adapters-postgres` |
| `AuditStreamStore` | Store, read, list, lock and remove a tenant's streams with their sealed secrets; take one for a lease, skipping one another worker holds |
| `DueAuditStreams` | Find the streams that are due and whose tenant has records after their place, across tenants. Only the worker is given it |
| `StreamRecords` | Read the chain head of the tenant, and up to a number of its audit records after a sequence, each as the line a stream sends; implemented on the audit log by `hodor-adapters-postgres` |
| `SyslogSender` | Check an address of a syslog receiver now, and write messages to it over TLS within a time limit; implemented by `hodor-adapters-http` with the rules of the guarded client |

## Storage

Seven tables of the schema `webhooks`, each under row-level security with `tenant_id` first in its primary key, and foreign keys that hold the tenant.

### `webhooks.endpoint`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `url` | `text` | 1 to 1000 characters |
| `description` | `text` | At most 200 characters |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | |

### `webhooks.subscription`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `endpoint_id`, `event_type` | `uuid`, `uuid`, `text` | Primary key; removed with the endpoint. Indexed by tenant and type, for the fan-out |
| `since` | `timestamptz` | When the endpoint began to receive this type: when it was registered with it, or when it was given it. Kept when the endpoint's types are replaced and this one stays (migration 0077) |

### `webhooks.signing_secret`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `endpoint_id` | `uuid` | Removed with the endpoint |
| `sealed_secret` | `bytea` | Sealed for `webhooks.signing_secret`; listed among [the columns of sealed secrets](../../security/secrets-at-rest.md#sealing-everything-again) |
| `created_at` | `timestamptz` | |
| `expires_at` | `timestamptz` | `NULL` for the current secret; the end of the overlap for the previous one |

### `webhooks.delivery`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `endpoint_id` | `uuid` | Removed with the endpoint |
| `event_id`, `event_type` | `uuid`, `text` | Unique with the endpoint |
| `payload` | `text` | The body, at most 65536 bytes |
| `status` | `text` | `pending`, `delivered`, `set_aside` |
| `attempts` | `integer` | |
| `next_attempt_at`, `leased_until` | `timestamptz` | |
| `last_response_status` | `integer` | |
| `last_error` | `text` | At most 500 characters |
| `created_at`, `finished_at` | `timestamptz` | `finished_at` is set exactly when the delivery is not pending |

A partial index on `next_attempt_at` of the pending deliveries serves the worker's search across tenants, through its platform connection; each delivery is then leased and recorded inside its tenant, as outbox events and messages are.

### `webhooks.alert_settings`

One row per tenant that changed its choices; a tenant without one has no contacts and every alert on (migration 0173).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | Primary key |
| `security_contacts` | `text[]` | 0 to 10 addresses |
| `turned_off` | `text[]` | Names of alerts, each at most once |
| `updated_at` | `timestamptz` | |
| `version` | `integer` | |

### `webhooks.audit_stream`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `format` | `text` | `syslog`, `json_lines` |
| `address` | `text` | 1 to 1000 characters |
| `description` | `text` | At most 200 characters |
| `certificate_authority` | `text` | `syslog` only; at most 16384 characters |
| `status` | `text` | `delivering`, `failing` |
| `place` | `bigint` | The sequence of the last record delivered; 0 or more |
| `attempts` | `integer` | Failed attempts in a row |
| `next_attempt_at`, `leased_until` | `timestamptz` | |
| `last_error` | `text` | At most 500 characters |
| `failing_since`, `last_delivered_at` | `timestamptz` | `failing_since` is set exactly when the stream is failing |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | |

An index on `next_attempt_at` serves the worker's search across tenants, which also reads each tenant's chain head through its platform connection (migration 0174).

### `webhooks.audit_stream_secret`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `audit_stream_id` | `uuid` | Removed with the stream |
| `sealed_secret` | `bytea` | Sealed for `webhooks.signing_secret`; listed among [the columns of sealed secrets](../../security/secrets-at-rest.md#sealing-everything-again) |
| `created_at` | `timestamptz` | |
| `expires_at` | `timestamptz` | `NULL` for the current secret; the end of the overlap for the previous one |

## Configuration

Settings of `hodor-worker`; see [local setup](../../development/local-setup.md#hodor-worker) for every setting of the worker.

| Setting | Default | Meaning |
|---|---|---|
| `HODOR_SECRET_KEYS` | — | The same root keys as the server's. Without them nothing is delivered and deliveries wait |
| `HODOR_WEBHOOK_MAX_ATTEMPTS` | 8 | Attempts before a delivery is set aside, 1 to 20 |
| `HODOR_WEBHOOK_FIRST_RETRY_MS` | 30000 | The wait after the first failed attempt, in milliseconds; each next wait is twice as long, up to one hour |
| `HODOR_WEBHOOK_TIME_LIMIT_SECONDS` | 10 | The longest an attempt may take, 1 to 30 |
| `HODOR_WEBHOOK_IN_FLIGHT_PER_ENDPOINT` | 4 | Deliveries leased at once to one endpoint, across every worker, 1 to 32 |
| `HODOR_WEBHOOK_CONCURRENCY` | 32 | Deliveries one worker sends at once, 1 to 256 |
| `HODOR_WEBHOOK_POLL_INTERVAL_MS` | 1000 | The pause when nothing is due |
| `HODOR_AUDIT_STREAM_MAX_ATTEMPTS` | 8 | Failed attempts in a row before a stream is failing, 1 to 20 |
| `HODOR_AUDIT_STREAM_FIRST_RETRY_MS` | 30000 | The wait after a stream's first failed attempt, in milliseconds; each next wait is twice as long, up to one hour |
| `HODOR_AUDIT_STREAM_TIME_LIMIT_SECONDS` | 10 | The longest an attempt of a stream may take, 1 to 30 |
| `HODOR_AUDIT_STREAM_BATCH_SIZE` | 100 | Records a stream sends at a time, 1 to 1000 |
| `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | — | The development exception of the guarded client, as for the server, for webhooks and streams of both formats. Never set anywhere real |

Streams are sent by the same worker, with `HODOR_SECRET_KEYS`, and wait without them. Their loop pauses `HODOR_WEBHOOK_POLL_INTERVAL_MS` when nothing is due. Alerts need no key: the handler runs in every worker's dispatcher.

### Metrics

| Metric | Meaning |
|---|---|
| `hodor.webhooks.attempts` | Attempts, by `outcome`: `delivered`, `retrying`, `set_aside` or `skipped` |
| `hodor.webhooks.passes` | Passes of the delivery loop, by `outcome`: `ok` or `error` |
| `hodor.audit_streams.attempts` | Attempts of streams, by `outcome`: `delivered`, `retrying`, `failing` or `skipped` |
| `hodor.audit_streams.passes` | Passes of the streams' loop, by `outcome`: `ok` or `error` |

## Not built yet

| Item | Planned in |
|---|---|
| Turning an endpoint off without removing it, and turning it off by itself after it keeps failing | Not scheduled |
| A test request sent on demand (`POST /webhooks/{id}:test` in [the outline](../../api/api-spec.md)) | Not scheduled |
| Every event type in the catalog; subscribing to every type at once | When a receiver needs them |
| The console's screens for alerts and audit streams | Issue-175 |
| An alert's email in the language of each contact | Not scheduled |
| Detections over the audit stream, each an alert through these channels | Issue-219 |
| Syslog over UDP, or plain TCP | Not planned: the audit log never crosses a network in the clear |
| Mutual TLS or a client certificate towards endpoints | Not scheduled |
