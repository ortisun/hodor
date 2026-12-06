# Notification application layer

## Overview

The use cases of the notification context and the ports they need.
`Notifier` is what other contexts use to queue a message inside their own
unit of work; `DeliveryService` is what the worker runs to deliver due
messages; `MessageService` is what the interfaces use to manage a tenant's
versions of the templates, the console's previews and its sender
(Decision 0132). The modules are `pub(crate)` in `mod.rs` and reach other
crates through `crate::api`.

## Interface

### Ports (`ports.rs`)

| Trait | Method | Signature | Documented contract |
| --- | --- | --- | --- |
| `MessageQueue` | `insert` | `(&self, uow: &mut dyn UnitOfWork, message: &Message) -> Result<(), DomainError>` | Stores a new message in the unit of work's tenant. |
| `MessageQueue` | `take` | `(&self, uow, id: MessageId) -> Result<Option<Message>, DomainError>` | Takes a pending message for delivery; nobody else can take it until the unit of work ends. Finds nothing if absent, no longer pending, or taken by someone else. |
| `MessageQueue` | `update` | `(&self, uow, message: &Message) -> Result<(), DomainError>` | Stores what delivery did; `NotFound` if the tenant has no such message. |
| `PendingMessages` | `due` | `(&self, now: Timestamp, limit: u32) -> Result<Vec<(TenantId, MessageId)>, DomainError>` | Up to `limit` pending messages due at `now`, longest waiting first, across tenants. Only the worker is given it. |
| `EmailSender` | `send` | `(&self, email: &Email) -> Result<(), DomainError>` | Success means the mail server accepted it. An `Invalid` error means it can never be sent; any other error means try again later. |
| `MessageTemplates` | `written`, `versions_of`, `find`, `put`, `remove` | `written(uow) -> Vec<(Template, LanguageTag)>`; `versions_of(uow, template) -> Vec<TemplateVersion>`; `find(uow, template, &LanguageTag) -> Option<TemplateVersion>`; `put(uow, &TemplateVersion)`; `remove(uow, template, &LanguageTag) -> bool` | The tenant's versions, one per template and language; `put` replaces. |
| `MessageTemplates` | `keep_preview`, `find_preview` | `keep_preview(uow, &MessagePreview)`; `find_preview(uow, PreviewId, now) -> Option<MessagePreview>` | A preview of the console, found only in its tenant and before it expires. |
| `MessageSenders` | `find`, `put`, `remove` | `find(uow) -> Option<MessageSender>`; `put(uow, &MessageSender)`; `remove(uow) -> bool` | The tenant's one sender. |
| `MessageBrand` | `brand` | `(&self, uow) -> Result<MessageBrandRead, DomainError>` | `MessageBrandRead { name, default_language: Option<LanguageTag>, palette: Option<Palette> }`, answered by the tenant context. |
| `SenderDomains` | `holds` | `(&self, uow, domain: &str) -> Result<bool, DomainError>` | Whether the tenant holds the domain `verified` or `failing`; another tenant's is answered as nobody's. |

All are `#[async_trait]` and `Send + Sync`. Implementations elsewhere:
`PgMessageQueue` and `PgPendingMessages` in
`crates/adapters-postgres/src/notification.rs`, `PgMessageTemplates`,
`PgMessageSenders`, `PgMessageBrand` and `PgSenderDomains` in
`crates/adapters-postgres/src/tenant_messages.rs`, `SmtpSender` in
`crates/adapters-smtp/src/lib.rs`; in-memory versions in
[the test-support module](../EGM.md).

### Service (`service.rs`)

- `EnqueueMessage { recipient: String, template: Template, locale: Locale, variables: BTreeMap<String, String>, expires_at: Timestamp }`;
  its `Debug` leaves the variables out.
- `Notifier::new(queue: Arc<dyn MessageQueue>, clock: Arc<dyn Clock>)` and
  `Notifier::enqueue(&self, uow: &mut dyn UnitOfWork, command: EnqueueMessage) -> Result<MessageId, DomainError>`.
- `DeliveryService::new(units_of_work: Arc<dyn UnitOfWorkFactory>, queue: Arc<dyn MessageQueue>, pending: Arc<dyn PendingMessages>, sender: Arc<dyn EmailSender>, clock: Arc<dyn Clock>)`
  and `DeliveryService::deliver_pending(&self, limit: u32) -> Result<DeliveryReport, DomainError>`.
- `TenantMessagePorts { templates, senders, brand, domains, senders_allowed }`
  and `DeliveryService::with_tenant_messages(ports) -> Self`: without it,
  messages are written with Hodor's own versions and Hodor's colors, the
  tenant named by the `tenant_name` variable, from the installation's
  address.
- `DeliveryReport { sent, retrying, failed, expired, skipped: usize }` with
  `handled()` = `sent + retrying + failed + expired`.

### Tenant messages (`tenant_messages.rs`)

- `MessagePorts { units_of_work, templates, senders, brand, domains, clock }`
  and `MessageService::new(ports, senders_allowed)`, `senders_allowed`
  being `HODOR_MAIL_TENANT_SENDERS`.
- `list(ctx) -> Vec<TemplateSummary { template, languages }>`.
- `read(ctx, template, language) -> VersionRead { template, language, source, subject, body, changed_at }`:
  the tenant's version, or Hodor's own in exactly that tag
  (`notification.template_not_found` when neither).
- `save(ctx, template, language, subject, body, caller)`: records
  `notification.template_changed`; an eleventh language is `Conflict`
  `notification.too_many_languages`.
- `remove(ctx, template, language, caller)`: records
  `notification.template_removed`; `notification.template_not_found`.
- `preview(ctx, PreviewRequest { template, language, subject, body, base, keep_for }) -> Preview { subject, text, html, kept }`:
  written with sample values (the tenant's name, the link of the
  template's page of the account with the token `preview`, `123456`, a
  moment one hour away, a sample alert of severity `medium`); saves and
  records nothing; with `keep_for`, keeps the HTML for that actor for five
  minutes.
- `read_preview(ctx, PreviewId, actor) -> String`:
  `notification.preview_not_found` for another person's, another tenant's
  or an expired one.
- `sender(ctx) -> SenderRead { sender, not_in_use }` with `in_use()`;
  `notification.sender_not_found`.
- `set_sender(ctx, display_name, address, caller)`: `Conflict`
  `notification.tenant_senders_not_allowed` first, then
  `notification.sender_invalid`, then `notification.sender_domain_not_verified`;
  records `notification.sender_changed`.
- `remove_sender(ctx, caller)`: records `notification.sender_removed`.

Kernel items used (`hodor_kernel`): `Caller`, `Clock`, `DomainError`,
`ErrorKind`, `EventEnvelope`, `EventMetadata`, `TenantContext`, `TenantId`,
`Timestamp`, `UnitOfWork`, `UnitOfWorkFactory`.

## Invariants

- `Notifier::enqueue` validates through `Message::enqueue`, inserts into the
  caller's unit of work and does not commit: the message exists only if the
  caller's change is committed (`service.rs:Notifier::enqueue`).
- `deliver_pending` builds each tenant context with
  `TenantContext::assume(tenant_id)` from the stored message, not from a
  request (`service.rs:DeliveryService::deliver_pending`).
- Each message is delivered in its own unit of work: begin, `take`, decide,
  `update`, record the event if any, commit. A message `take` does not return
  counts as `skipped` (`service.rs:DeliveryService::deliver_one`).
- Decision order (`service.rs:DeliveryService::deliver_one`):
  1. expired at `now` gives `Message::expire` (counted `expired`);
  2. a writing error gives `fail_for_good` (counted `failed`);
  3. sender success gives `mark_sent` (counted `sent`);
  4. a sender error of kind `ErrorKind::Invalid` gives `fail_for_good`
     (counted `failed`);
  5. any other sender error gives `record_failure`, counted `failed` if it
     was the last attempt, otherwise `retrying` with no event.
- The version is chosen at delivery with `choose`: the message's language,
  the tenant's default and English, the tenant's version before Hodor's own
  in each. A tenant's version that cannot be written is logged with
  `tracing::warn!` and replaced by Hodor's own in the same language
  (`service.rs:write_message`).
- The tenant's sender is used only while `senders_allowed` and the tenant
  holds its domain; otherwise the installation's address
  (`service.rs:usable_sender`). `mark_sent` records which of each in
  `notification.message_sent`.
- A refused or unreachable mail server is not an error of
  `deliver_pending`; only storage errors are returned.
- Stored error text is `"{code}: {detail}"` or the code alone
  (`service.rs:describe`).
- Delivery events carry the metadata of `Caller::system()`
  (`service.rs:DeliveryService::record`).

## Side Effects

- Reads the injected `Clock`.
- Writes messages through `MessageQueue`; reads due work through
  `PendingMessages`; sends email through `EmailSender`; reads and writes a
  tenant's versions, previews and sender through `MessageTemplates` and
  `MessageSenders`; reads the brand and the held domains.
- Writes a `tracing` warning when a tenant's version gives way to Hodor's
  own.
- Records `NotificationEvent` envelopes with `UnitOfWork::record_event` and
  commits once per delivered message.

## Verification

- Run: `cargo test -p hodor-notification`
