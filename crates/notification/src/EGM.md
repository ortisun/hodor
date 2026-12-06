# hodor-notification source

## Overview

The notification context sends messages to people: email, and text messages
with a code. Other
contexts say what to tell whom; this context writes the message in the
person's language and gets it delivered. A message is queued in the
transaction of the change that causes it and delivered later by the worker
(`lib.rs` crate documentation). The specification it follows is
`docs/architecture/contexts/notification.md`.

`lib.rs` keeps `application` and `domain` private and exposes the public
surface through `pub mod api`.

## Interface

- `api` re-exports:
  - Ports: `MessageQueue`, `PendingMessages`, `EmailSender`,
    `TextMessageSender` (`provider()`, `twilio` or `http`, and
    `send(text)`; implemented by `crates/adapters-sms`).
  - Service: `Notifier`, `EnqueueMessage`, `DeliveryService`,
    `DeliveryReport`, `TextMessageCounts` (texts sent, failed and expired
    in one pass, for the metric `hodor.notification.text_messages`).
    `DeliveryService::new` delivers emails; `with_text_messages(sender)`
    adds a gateway, and `for_text_messages_only(...)` makes one with a
    gateway and no mail server, which leaves each email for another worker
    a minute later (`delivers_email()` tells which, and
    `text_message_provider()` names the gateway). Without a gateway a text
    waits, untried, until it expires with its code.
  - Event: `NotificationEvent`.
  - Domain: `Message`, `MessageId`, `MessageSnapshot`, `MessageStatus`,
    `Locale`, `MAX_ATTEMPTS`, `Template`, `Email`, `Channel` (`email` or
    `text_message`, the channel of a template), and `TextMessage`
    (`message_id`, `to` in E.164, `body`; its `Debug` leaves out the number
    and the body).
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
- Subdirectories:
  - [application](./application/EGM.md): the three ports, `Notifier` and
    `DeliveryService`.
  - [domain](./domain/EGM.md): `Message` lifecycle and retries, `Template`
    rendering and `NotificationEvent`. Among the templates is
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
