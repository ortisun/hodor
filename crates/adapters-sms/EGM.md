# hodor-adapters-sms

## Overview

The text message adapter crate (package `hodor-adapters-sms`). Its manifest describes it as handing "the notification context's text messages to a gateway, Twilio or a relay of the operator's" (`Cargo.toml` `description`).

It implements the notification context port `hodor_notification::api::TextMessageSender`, from `crates/notification`, twice: `impl TextMessageSender for TwilioSender` (`src/twilio.rs`) and `impl TextMessageSender for RelaySender` (`src/relay.rs`). It opens no connection itself: both speak through the kernel port `hodor_kernel::HttpClient`, which the worker answers with the guarded outbound client of `crates/adapters-http`. It also reads the worker's settings of the gateway (`src/settings.rs`). The specification is `docs/architecture/contexts/notification.md`, "The gateway", and Decision 0134.

## Subdirectories & Boundaries

- `src`: [./src/EGM.md](./src/EGM.md) - `TwilioSender`, `RelaySender`, `GatewaySettings` with `TwilioSettings`, `TwilioOrigin` and `RelaySettings`, `SettingsError`, `text_message_sender` and `DEFAULT_TWILIO_URL`. Its side effect is an HTTP request to the gateway when a text is sent.
- `tests`: integration tests against a gateway the test runs on this machine, never the real Twilio (not documented here).

## Workspace Dependencies

From `Cargo.toml`:

- Hodor crates: `hodor-kernel`, `hodor-notification`.
- Runtime: `async-trait`, `base64`, `form_urlencoded`, `serde_json`.
- Development only: `reqwest` (the outbound port answered by a plain client in the tests), `tokio`.

## Verification

- Run: `cargo test -p hodor-adapters-sms`
