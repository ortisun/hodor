# hodor-notification source

## Overview

The notification context sends messages to people: email, written as HTML
with a text alternative, and text messages with a code. Other contexts say
what to tell whom; this context writes the message in the person's
language, an email in the tenant's own version of the template when it has
one, and gets it delivered, an email from the tenant's sender when it may.
A message is queued in the
transaction of the change that causes it and delivered later by the worker
(`lib.rs` crate documentation). The specification it follows is
`docs/architecture/contexts/notification.md`.

`lib.rs` keeps `application` and `domain` private and exposes the public
surface through `pub mod api`.

## Interface

- `api` re-exports:
  - Ports: `MessageQueue`, `PendingMessages`, `EmailSender`,
    `TextMessageSender` (`provider()`, `twilio` or `http`, and
    `send(text)`; implemented by `crates/adapters-sms`), `MessageTemplates`,
    `MessageSenders`, `MessageBrand`, `MessageBrandRead`, `SenderDomains`.
  - Service: `Notifier`, `EnqueueMessage`, `DeliveryService`,
    `DeliveryReport`, `TextMessageCounts` (texts sent, failed and expired
    in one pass, for the metric `hodor.notification.text_messages`),
    `TenantMessagePorts`, `MessageService`, `MessagePorts`, `Preview`,
    `PreviewRequest`, `SenderRead`, `TemplateSummary`, `VersionRead`.
    `DeliveryService::new` delivers emails; `with_text_messages(sender)`
    adds a gateway, and `for_text_messages_only(...)` makes one with a
    gateway and no mail server, which leaves each email for another worker
    a minute later (`delivers_email()` tells which, and
    `text_message_provider()` names the gateway). Without a gateway a text
    waits, untried, until it expires with its code.
    `with_tenant_messages(ports)` writes each email with the tenant's
    version, brand and sender.
  - Event: `NotificationEvent`.
  - Domain: `Message`, `MessageId`, `MessageSnapshot`, `MessageStatus`,
    `Locale`, `MAX_ATTEMPTS`, `SenderUsed`, `SentWith`, `Template`
    (`written_by_tenants()`, the sixteen of email), `Email`, `FromAddress`,
    `Channel` (`email` or `text_message`, the channel of a template),
    `TextMessage` (`message_id`, `to` in E.164, `body`; its `Debug` leaves
    out the number and the body), `LinkBase`, `LanguageTag`,
    `MOST_LANGUAGES`, `TemplateSource`, `choose`, `LONGEST_SUBJECT`,
    `LONGEST_BODY`, `MOST_LINKS`, `LONGEST_LOCAL_PART`,
    `LONGEST_SENDER_NAME`, `MessagePreview`, `MessageSender`, `NotInUse`,
    `PREVIEW_LIFETIME`, `PreviewId`, `TemplateVersion`, `check_version`,
    `Palette`, `Rgb`, `Written`.
- `testing` (public test-support module, compiled only under
  `#[cfg(any(test, feature = "testing"))]`; the `testing` feature enables
  `hodor-kernel/testing`):
  - `InMemoryMessages`: implements `MessageQueue` and `PendingMessages` over
    a shared `Arc<Mutex<BTreeMap<(TenantId, MessageId), Message>>>`;
    `of_tenant(TenantId) -> Vec<Message>`.
  - `RecordingSender`: an `EmailSender` that keeps accepted emails
    (`sent()`) and can be told to refuse everything (`refuse(bool)`).
  - `RecordingTextSender`: a `TextMessageSender` (provider `http`) that
    keeps accepted texts (`sent()`) and can be told to refuse everything
    (`refuse(bool)`).
  - `verification_message(recipient, at) -> Message`: a valid
    `EmailVerification` message in `pt-BR`.
  - `text_message(number, at) -> Message`: a valid `SignInCodeText`
    message in English, living five minutes.
  - `Ports<'a> { units_of_work, queue, pending }` and
    `run_contract(ports: Ports<'_>)`: the rules every message queue must
    obey; it panics on a broken rule.
  - `tenant_messages`: `InMemoryTenantMessages`, which implements
    `MessageTemplates` and `MessageSenders` (`previews_kept()`);
    `FixedBrand`, a `MessageBrand` named "Example" unless `set` for a
    tenant; `HeldDomains`, a `SenderDomains` with `hold` and `release`;
    `version(template, language, subject)`; and
    `Stores<'a> { units_of_work, templates, senders }` with
    `run_contract(stores)`: versions and senders round trip and are
    replaced, are listed in order, are out of another tenant's reach, a
    preview is found only in its tenant and until it expires, and a tenant
    has one sender.
- Subdirectories:
  - [application](./application/EGM.md): the ports, `Notifier`,
    `DeliveryService` and `MessageService`.
  - [domain](./domain/EGM.md): `Message` lifecycle and retries, `Template`
    and the template language, the writing of HTML and text, a tenant's
    versions, sender and previews, `LinkBase` and `NotificationEvent`. Among the templates is
    `second_factor_added`, which tells a person that a second factor was
    put in use for their account and names nothing of the factor,
    `account_deletion_requested`, which tells a person when the deletion
    they asked for is carried out and that signing in keeps the account,
    and `security_alert`, which tells a tenant's security contacts that an
    alert was raised and names nothing of what its event carries. The
    emails `phone_number_added` and `phone_number_removed` tell a person a
    phone number was added to their account or taken by another account.
    The text message templates `sign_in_code_text` and
    `phone_verification_text` carry `code`, `tenant_name` and `host`, and
    end with the line `@<host> #<code>`; the tenant name is cut to 30
    characters so the text fits one message. A text message goes to a
    phone number in E.164 (`notification.invalid_recipient` otherwise), and
    `NotificationEvent::MessageSent` names its `channel`.

## Invariants

- Other crates may use only what `api` re-exports (`lib.rs`).
- The queue contract (`testing.rs:run_contract`) requires that a stored
  message is taken back unchanged; another tenant cannot take or update it
  (`notification.message_not_found`); messages that are sent, expired or
  failed for good can no longer be taken and are never due; `due` works
  across tenants, oldest first, respects `limit`, and leaves out a message
  whose next try is not yet due. A stored text message comes back with its
  channel.
- `RecordingSender::send` fails with `Invalid`
  `notification.recipient_refused` for recipients ending in
  `@unaddressable.example`, and with an internal
  `notification.delivery_failed` error while refusing.
- `RecordingTextSender::send` fails with `Invalid`
  `notification.text_message_refused` for numbers ending in `0000`, and
  with an `Unavailable` `notification.text_message_not_accepted` error
  while refusing.

## Side Effects

- None at the crate root. The `testing` module mutates in-process memory
  only (mutex-guarded maps and an atomic flag).

## Verification

- Run: `cargo test -p hodor-notification`
