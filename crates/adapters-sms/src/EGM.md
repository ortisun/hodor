# hodor-adapters-sms source

## Overview

The text message adapter. It hands the notification context's text messages to the gateway the operator chose for the installation: Twilio's Programmable Messaging, or a relay of the operator's that speaks to any provider. `lib.rs` holds the three errors the senders answer; `twilio.rs` and `relay.rs` hold one sender each; `settings.rs` reads the worker's settings and chooses the sender. It implements a port of the notification context, not a kernel port.

## Interface

- `impl TextMessageSender for TwilioSender` (`twilio.rs`): `provider()` is `twilio`; `send` posts `{url}/2010-04-01/Accounts/{account}/Messages.json`, a form with `To`, `Body`, and `From` or `MessagingServiceSid`, with HTTP basic authentication of the API key and its secret. `TwilioSender::new(&TwilioSettings, Arc<dyn HttpClient>)`.
- `impl TextMessageSender for RelaySender` (`relay.rs`): `provider()` is `http`; `send` posts JSON `{"message_id", "to", "from", "body"}` to the relay's address, `from` only when a sender is set, with `Authorization: Bearer {token}`. `RelaySender::new(&RelaySettings, Arc<dyn HttpClient>)`.
- `GatewaySettings::from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<GatewaySettings, SettingsError>` reads `HODOR_SMS_PROVIDER` (`twilio`, `http` or unset), `HODOR_SMS_FROM`, `HODOR_SMS_TWILIO_ACCOUNT`, `HODOR_SMS_TWILIO_KEY`, `HODOR_SMS_TWILIO_SECRET`, `HODOR_SMS_TWILIO_MESSAGING_SERVICE`, `HODOR_SMS_TWILIO_URL` (`DEFAULT_TWILIO_URL`, `https://api.twilio.com`, when unset), `HODOR_SMS_HTTP_URL` and `HODOR_SMS_HTTP_TOKEN`. An empty value counts as unset. `GatewaySettings::provider()` answers `twilio`, `http` or `None`.
- `text_message_sender(&GatewaySettings, Arc<dyn HttpClient>) -> Option<Arc<dyn TextMessageSender>>` answers the sender of the chosen gateway, or `None` when no provider is set.
- `SettingsError` names the setting at fault (`setting()`), and its `Display` says what it must be.

## Invariants

- Twilio's errors `21211`, `21408`, `21610` and `21614` in a `400` answer are refused for good: `notification.text_message_refused`, of the kind `Invalid`, with the detail `twilio {code}`. The relay's `422` is the same, with the detail `relay 422` (`lib.rs:refused`).
- Every other answer is tried again: `notification.text_message_not_accepted`, of the kind `Unavailable`, with the status and Twilio's code in the detail, never Twilio's message, which may repeat the number. Hodor's credentials refused are tried again too (`lib.rs:not_accepted`).
- An error of the outbound client, a time-out, a connection that fails or an address it refuses, is tried again: `notification.text_message_gateway_unreachable`, of the kind `Unavailable`, with the client's code as the detail, which never repeats the address (`lib.rs:unreachable`).
- The key's secret and the relay's token are held in `Secret`, and the `Debug` output of the settings and the senders leaves them out. No error holds the number or the body.
- Twilio's identifiers are checked before they go in the path: the account starts with `AC`, the key with `SK`, a messaging service with `MG`, each followed by letters and digits only. A messaging service is used instead of `HODOR_SMS_FROM` when both are set. `HODOR_SMS_FROM` is a number in E.164 or a name of at most 11 letters, digits and spaces. Addresses start with `https://` or `http://`; the outbound client lets plain HTTP reach only a development host.

## Side Effects

- Constructors open no connection. `send` makes one HTTP request through the outbound port, within the client's time limit.

## Verification

- Run: `cargo test -p hodor-adapters-sms`
