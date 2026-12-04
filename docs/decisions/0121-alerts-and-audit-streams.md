# Decision 0121: Five alerts on administrative activity go to the tenant's webhooks and its security contacts once per event; the audit log streams in order to a security event management system, as syslog over TLS or JSON lines over HTTPS, and a stream that fails holds its place instead of dropping records

Status: Proposed. It builds Issue-172 of [Milestone 22](../product/epics.md#milestone-22-the-console-protects-itself), the third part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Two requirements were left for this issue:

- **Requirement-Console-11**: alerts on administrative activity, naming administrator role grants, key revocations, policy publications and posture regressions. [Decision 0117](0117-break-glass-accounts-and-support-grants.md) added a fifth: the use of a break-glass account, which it records as `identity.break_glass_account_used` and leaves to this issue to alert on, by webhook and by email to the tenant's security contacts.
- **The rest of Requirement-Audit-04**: delivery of the audit log to a security event management system, with retries and a dead letter. The epics name the formats: syslog (RFC 5424) over TLS, and JSON lines over HTTPS. [Decision 0116](0116-the-security-posture-completed.md) left the posture's check of a failing delivery to this issue, and said where an alert on the posture getting worse can come from: the score of each day, which holds the checks that failed.

Hodor already sends a tenant's events to its systems: [the webhooks context](../architecture/contexts/webhooks.md) fans each event out from the outbox into deliveries, signs them as Standard Webhooks says, retries with growing waits and sets aside a delivery that keeps failing ([Decision 0032](0032-webhooks.md)). It sends email through the queue of [the notification context](../architecture/contexts/notification.md). Building this issue raised these questions:

- **Where alerts and streams live.** Every context but the audit log and the webhooks is unaware of who hears its events, and both of those are base contexts that may depend on nothing but the kernel. An alert needs the tenant's choices and an email; a stream reads the audit log and talks to a receiver outside.
- **What raises an alert, and how it arrives once.** A role given, a key revoked, a policy published and a break-glass account used are events in the outbox. A posture getting worse is not an event at all: the posture is computed when asked, and once an hour.
- **Who the security contacts are.** Nothing in Hodor names them yet.
- **What a stream sends, in which order, and what "dead letter" means for it.** The audit log is a chain in order; its records are meant to be read in order. A webhook's dead letter, a delivery set aside while the next ones go on, would leave a hole in a stream that a receiver cannot see.
- **How syslog over TLS goes out.** The guarded outbound client speaks HTTP only, and its rules on addresses must hold for any connection a tenant chooses the destination of.

## Decision

### Where they live

- **Alerts and streams are the webhooks context's.** The context becomes the one that tells other systems and people what happened in a tenant: by webhook, by alert and by stream, which is [Epic 23](../product/epics.md), "Webhooks and security event management system". It keeps its signing, its secrets, its retry policy, its check of addresses and its pattern of leases, and the streams and alerts reuse them rather than building a second set.
- **What it needs from other contexts are ports**, as the kernel's `HttpClient` already is: `StreamRecords` reads a tenant's audit records after a sequence, `AlertMailbox` enqueues an email to the tenant's security contacts, and `SyslogSender` writes messages to a receiver over TLS. `hodor-adapters-postgres` implements the first two on the audit log and the notification queue, inside the same unit of work; `hodor-adapters-http` implements the third, with the rules of the guarded client. No context learns that alerts or streams exist.

### Alerts

- **Five alerts, each raised by one event type**, a fixed list of the context like its catalog:

  | Alert | Severity | Raised by |
  |---|---|---|
  | `administrator_role_given` | `high` | `authorization.role_assigned`: a role of the administration interface given to a person or a workload |
  | `key_revoked` | `high` | `keys.version_revoked`: a version of one of the tenant's keys revoked |
  | `policy_published` | `medium` | `authorization.policy_bundle_published`: a bundle for Open Policy Agent published, by a version of the policy lifecycle or as it is |
  | `break_glass_account_used` | `high` | `identity.break_glass_account_used` ([Decision 0117](0117-break-glass-accounts-and-support-grants.md)) |
  | `posture_worsened` | `medium` | `tenant.posture_worsened`, below |

  A publication of a policy version writes both `authorization.policy_version_published` and `authorization.policy_bundle_published`; the alert hears the second only, which every publication and rollback writes once.
- **An alert is raised by an outbox handler of the context, `alerts`, inside the transaction in which the dispatcher marks the source event dispatched.** It records `webhooks.alert_raised`, with the alert, its severity, the source event's identifier, type, moment and actor, and the source event's data as the outbox holds it; and it enqueues one email for each security contact. If anything fails, the dispatcher rolls back everything the handlers did and tries the event again, so **an alert is raised once per event**: never zero times, never twice.
- **`webhooks.alert_raised` is the one event of the context in the catalog of webhooks.** An endpoint subscribed to it receives every alert through the fan-out it already has, signed, retried and set aside as every delivery is, once per endpoint. The audit log records it too, so a stream carries every alert to the security event management system.
- **The email names the alert and nothing more**: the tenant's name, what happened in one sentence, the severity, when, and the alert's identifier, through the new template `security_alert` of the notification context. It carries no identifier of a person and nothing the source event holds: an email leaves the tenant's control, and the console and the audit log say the rest to whoever may read them.
- **The tenant's security contacts are 0 to 10 email addresses** kept by this context with the tenant's choices of alerts. They are not people of the tenant: a shared mailbox of a security team is the usual contact. A tenant may turn any alert off; a new tenant has no contacts and every alert on, so its webhooks receive alerts from the first day and its contacts once it names them.
- **Changing the contacts or turning an alert off needs `webhooks:write` and a recent sign-in through the console**, as an action of level 2, since it silences alerts. It is recorded as `webhooks.alert_settings_changed`, with the number of contacts and the alerts turned off, never the addresses.

### The posture getting worse

- **The posture records `tenant.posture_worsened` when it keeps a day's score with a check failing that the latest score kept did not have.** The latest score is the day's own row when there is one, or the most recent day before. The event carries the day, the score and the previous one, and the checks that now fail. A tenant's first score ever records nothing: there is nothing it got worse than.
- **Computing and comparing take a lock of the tenant's posture**, so that two servers that compute at once raise one event: the second compares with what the first kept.
- **A check failing again is a new event.** A check that stops failing, or whose findings are all accepted, and then fails again, raises the alert again; an acceptance that ends is such a case, and is meant to be.
- **The server's hourly pass computes every active tenant whose posture was not computed in the last hour**, not only those without a score for the day, so a posture that gets worse at night is noticed within the hour even after someone looked at it in the morning. A score lower without a new failing check cannot happen: the score is a function of the failing checks.

### Streams

- **A stream sends a tenant's audit log, in the order of its chain, to one receiver**, from the record after the chain head at the moment the stream was made. Earlier records are an [export](../architecture/contexts/audit.md#exporting).
- **Two formats.** `syslog`: one RFC 5424 message per record, framed by octet counting as RFC 5425 says, over TLS to `host:port`, the receiver's certificate checked against the operating system's roots, or only against the certificate authority given with the stream. `json_lines`: one HTTPS `POST` of a batch of records as JSON lines, signed as webhooks are, with a secret of the stream shown once. In both, a record is written as the export writes it, with the tenant's identifier added, so the receiver can verify the chain from what it received. A syslog message also carries the tenant and the sequence in its structured data, the element `hodor@32473`: RFC 5424 names an element of its own by a private enterprise number, and 32473, the number RFC 5612 keeps for documentation, stands until the Internet Assigned Numbers Authority assigns Hodor its own.
- **A stream sends up to 100 records at a time**, leased by one worker at a time, so batches never pass each other. A batch is delivered when the receiver answers `2xx`, for `json_lines`, or when every message was written and the TLS connection closed cleanly, for `syslog`. The stream then holds its place, the sequence of the last record delivered, and goes on.
- **A failed batch is sent again from its first record**, after waits that grow as a webhook's do: 30 seconds, doubled, up to one hour. Delivery is therefore at least once, and in order: a receiver recognizes a repeat by the tenant and the sequence.
- **The dead letter of a stream is its place.** After the eighth failed attempt in a row the stream is `failing`: the context records `webhooks.audit_stream_failing`, the posture's fifteenth check, `audit_stream_failing`, of severity `high`, finds it, and the posture getting worse raises its alert. Nothing is dropped and nothing is skipped: the records wait in the audit log, which keeps them, and the stream is tried again every hour, or at once when an administrator asks. **When the receiver takes a batch again, the stream is `delivering`, records `webhooks.audit_stream_recovered`, and sends every record it held, in order.**
- **Retention is the one way a stream can miss records.** A tenant's retention never removes records younger than 30 days. A stream failing longer than the retention lets the cut remove records it has not sent; it then goes on from the first record kept, and the gap shows in the sequences the receiver gets.
- **A tenant has at most 5 streams.** The address is checked when the stream is made and at every attempt, by the rules of [outbound HTTP](../security/outbound-http.md) for both formats: a name that resolves to an address that is not public is refused, and the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` applies as it does to webhooks. A syslog connection is always TLS.
- **Making, removing and rotating the secret of a stream need `webhooks:write` and a recent sign-in through the console**: a stream copies the audit log out of Hodor, and removing one silences it. Asking for an attempt at once needs the permission only.
- **The worker sends streams only with `HODOR_SECRET_KEYS`**, as it sends webhooks: the secrets of `json_lines` streams are sealed with the tenant's keys.

## Consequences

- An administrator who gives a role, revokes a key, publishes a policy or signs in with a break-glass account is seen by the tenant's security contacts within the worker's delay, by everyone who listens to the tenant's webhooks, and by the security event management system through the stream.
- An alert is as reliable as the outbox: no alert is lost while the worker is stopped, and none comes twice. An email can still come twice if the worker stops after the mail server took it, as every email can.
- An alert on the posture getting worse comes when the posture is next computed: at once when someone reads it, and within the hour otherwise. Each active tenant's posture is computed about once an hour by the servers, which costs what Decision 0116 counts for one computation, every hour.
- A receiver that is down for a day gets the day's records, in order, when it comes back; in between the tenant sees the high finding on its posture and, through the alert, by email.
- A stream holds what it has not sent in the audit log itself, so a failing stream costs nothing more to keep than the log does.
- The console's screens for alerts and streams come with Issue-175, which gives every operation of the interface a form. Until then they are reached through the administration interface and `hodor-cli webhook`.

## Alternatives considered

- **A context of its own for alerts**: a sixth base context that would need the same signing, retry, addresses and outbox handlers as the webhooks context, which Epic 23 already names as one.
- **Alerts read from the audit log by a job**: an alert would come only when the job runs, and once per event would need a cursor of its own; the outbox handler already sees every event once, in a transaction.
- **An alert as a webhook only**: the epics ask for email to the security contacts, and a tenant that has not built a receiver yet still has a mailbox.
- **The source event's data in the email**: identifiers of people and free text written by administrators would leave the tenant in a message nobody can call back.
- **A stream that sets a failing batch aside and goes on**, as a webhook does: the receiver would get the records after a hole, out of order when the batch is delivered again, and a chain whose order is the point would arrive broken.
- **Dropping records past a bound**: a stream to a security event management system exists for the day something went wrong, which is often the day its receiver did too.
- **Syslog over plain TCP or UDP**: the audit log would cross networks readable and forgeable by anyone on the way.
- **Alerting when the score falls**: the score falls only when a check starts failing, and a check that fails while another is fixed would raise nothing.
