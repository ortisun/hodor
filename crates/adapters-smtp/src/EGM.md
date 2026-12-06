# hodor-adapters-smtp source

## Overview

The mail adapter. It hands the notification context's messages to a mail server over SMTP, using `lettre`. The single source file is `lib.rs`. It implements a port of the notification context, not a kernel port.

## Interface

- `impl EmailSender for SmtpSender` (`lib.rs:117`, under `#[async_trait::async_trait]`) implements `hodor_notification::api::EmailSender`, a port of the notification context in `crates/notification`. Its one method is `send(&self, email: &Email) -> Result<(), DomainError>` (`lib.rs:SmtpSender::send`).
- `SmtpSender::new(url: &Secret<String>, from: &str) -> Result<Self, ConfigurationError>` builds the transport from the server address with `AsyncSmtpTransport::<Tokio1Executor>::from_url`, sets a 30-second timeout, and parses `from` into a mailbox (`lib.rs:SmtpSender::new`).
- `AutoSubmitted` is the header `Auto-Submitted: auto-generated`, which marks a message no person wrote, so that automatic replies are not sent to it (`lib.rs:AutoSubmitted`).
- `ConfigurationError` has the variants `InvalidServerAddress` and `InvalidSenderAddress`, with fixed messages from `Display` (`lib.rs:ConfigurationError`).
- The `Debug` output of `SmtpSender` shows only the sender address. It leaves out the transport, which holds the password (`lib.rs:SmtpSender`).

## Invariants

- The code does not choose the transport security itself: the whole address goes to `lettre`'s `from_url`. The documentation describes the schemes: `smtps` encrypts from the start, `smtp` with `?tls=required` encrypts after connecting, and plain `smtp` is for development only. This crate does not reject plain `smtp` (`lib.rs:SmtpSender::new`).
- `ConfigurationError` variants carry no data, so errors never contain the server address or the password (`lib.rs:ConfigurationError`).
- Every message goes to one recipient with `email.subject`, the header `Auto-Submitted: auto-generated`, and a `multipart/alternative` body built by `MultiPart::alternative_plain_html(email.body, email.html)`: the text part first, then the HTML part, so that a mail client shows the last one it can (`lib.rs:SmtpSender::send`).
- A message is sent from the tenant's sender, `Mailbox::new(Some(display_name), address)`, when `email.from` names one, and otherwise from the mailbox set at construction. `lettre` takes the envelope's sender from the From mailbox, so a tenant's address is also the envelope's sender (`lib.rs:SmtpSender::send`).
- A recipient that does not parse as a mailbox gives `notification.recipient_refused` (`Invalid`), and a tenant's sender address that does not parse gives `notification.sender_refused` (`Invalid`); the code comments say retrying would not help. A message that cannot be built, or a transport failure, gives `notification.delivery_failed` (`Internal`), with the cause in `detail` (`lib.rs:SmtpSender::send`, `lib.rs:failed`).

## Side Effects

- `SmtpSender::new` opens no connection; the server is first contacted when a message is sent (`lib.rs:SmtpSender::new`).
- `SmtpSender::send` connects to the mail server and delivers the message through `AsyncTransport::send`, within the 30-second timeout (`lib.rs:SmtpSender::send`, `lib.rs:TIMEOUT`).

## Verification

- Run: `cargo test -p hodor-adapters-smtp`
