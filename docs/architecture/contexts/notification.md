# The notification context

The `notification` context sends messages to people: email, and text messages to phones. Other contexts say what to tell whom; this context turns that into a message in the person's language and gets it delivered.

It decides nothing about why a message is sent. The authentication context decides that a person must verify an email address; this context sends the message that lets them.

This page specifies the part built in Milestone 1, email with built-in templates, and [text messages](#text-messages), built in Milestone 26 (Issue-190, [Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)). Templates a tenant can change, and messages in HTML, are Issue-188's.

## How a message gets sent

A message is not sent by the code that asks for it. It is put in a queue, and a worker delivers it.

![How a message gets sent, between a context such as authentication, the message queue, hodor-worker and the mail server: the context enqueues the message in the same transaction as its own change; the worker takes the next pending message, renders the template in the recipient's language and sends it to the mail server; when the server accepts it, the worker marks it sent and erases its contents; when the server refuses it or cannot be reached, the worker records the failure and tries again later](../../images/diagrams/notification-delivery.svg)

Why a queue:

- **A change and its message stand or fall together.** A person who registers either has an account and a verification message on its way, or has neither. There is never an account whose message was lost because the mail server was down at that moment.
- **A slow or broken mail server does not slow or break the request** that caused the message.
- **Delivery is retried** without the person having to ask again.

## What a message is

| Field | Meaning |
|---|---|
| Identifier | A `MessageId` |
| Channel | `email`, or `text_message` for [a text message](#text-messages) (Issue-190) |
| Recipient | The email address to send to, or for a text message the phone number in E.164 |
| Template | Which message this is; see [templates](#templates) |
| Locale | The language to write it in |
| Variables | The values the template needs, such as a link |
| Status | `pending`, `sent`, `failed` or `expired` |
| Attempts | How many times delivery was tried |
| Next attempt | When to try again |
| Expires at | After this moment the message is no longer worth sending |

![The statuses of a message: enqueued, it is Pending; a failed delivery that will be retried keeps it Pending; the mail server accepting it makes it Sent; delivery failing too many times makes it Failed; not being delivered before it expired makes it Expired; Sent, Failed and Expired end it](../../images/diagrams/notification-message-states.svg)

Rules:

- A message is delivered inside one transaction of its tenant, which holds the message locked while the mail server is spoken to. The mail adapter gives up after 30 seconds, so the lock is never held for long.
- Delivery is tried up to 8 times. After a failure the next try waits twice as long as the one before, starting at 30 seconds, up to 30 minutes.
- A message that can never be delivered fails at once, without being tried again: one that cannot be written because a variable is missing, or one whose recipient the mail adapter cannot address.
- A refusal by the mail server is always tried again, even when the server calls it permanent. A server that refuses everything because it is set up wrongly says the same thing as one that refuses a single recipient, and losing every message during such a mistake is worse than trying a hopeless one a few more times.
- A message that expires before it is delivered is dropped. A link that no longer works is worse than no message.
- "Sent" means the mail server accepted the message. Whether it reaches an inbox is beyond what Hodor can know.
- A message may, rarely, be sent twice: if the worker stops after the mail server accepted it and before that was recorded. Messages are written so that receiving one twice is harmless.

### What is kept, and for how long

A message waiting to be sent contains what will be sent, including any link or code in it. A verification or recovery link is as good as the token inside it, and a code to sign in as good as the code, so a waiting message is sensitive.

- The variables are erased the moment the message is sent, fails for good or expires. What remains is the record that a message of a given kind was sent to a recipient.
- A message never outlives the link or the code it carries: it expires when they do.
- Until then the variables are in the database as they will be sent. This is the one place where something equivalent to a token is stored in a readable form, for at most the life of the link. The alternative, sending within the request and losing the message when the mail server is down, was judged worse.

Events about messages carry the message's identifier, its template and its status. They never carry the recipient or the variables.

## Templates

A template is a subject and a body, in plain text, with named placeholders. Templates are built into Hodor in this version, in English and in Brazilian Portuguese.

| Template | Sent when | Variables |
|---|---|---|
| `email_verification` | A person must prove control of an email address | `link`, `tenant_name`, `expires_at` |
| `already_registered` | Someone tried to register with an address that already has an account | `tenant_name` |
| `password_recovery` | A person asked to choose a new password | `link`, `tenant_name`, `expires_at` |
| `password_changed` | A password was changed | `tenant_name` |
| `second_factor_added` | A second factor was put in use for the account: an authenticator application, a security key or a passkey ([adding a factor](authentication.md#adding-a-factor)) | `tenant_name` |
| `email_change_verification` | A person, or an administrator for them, asked to make this address the account's ([changing an email address](authentication.md#changing-an-email-address)) | `link`, `tenant_name`, `expires_at` |
| `email_in_use` | A person asked to move their account to this address, which another account has | `tenant_name` |
| `email_changed` | The account's address was replaced; sent to the previous address | `tenant_name` |
| `organization_invitation` | A person is invited to join an organization | `link`, `tenant_name`, `organization_name`, `expires_at` |
| `sign_in_code` | A person asked for a code to sign in with | `code`, `tenant_name`, `expires_at` |
| `sign_in_link` | A person asked for a link to sign in with | `link`, `tenant_name`, `expires_at` |
| `backchannel_authentication_request` | An application asked, through the backchannel, for the person's approval of a sign-in, in a tenant that sends these messages ([telling the person](oauth.md#telling-the-person)) | `link`, `tenant_name`, `application_name`, `expires_at` |
| `account_deletion_requested` | A person asked for their account's deletion ([asking for one's account's deletion](authentication.md#asking-for-ones-accounts-deletion)): when it will be done, and that signing in before then keeps the account | `tenant_name`, `due_at` |
| `security_alert` | An [alert](webhooks.md#alerts) was raised; sent to each of the tenant's security contacts, in English | `tenant_name`, `alert`, the alert's sentence; `severity`; `occurred_at`; `alert_id` |
| `phone_number_added` | A phone number was verified and added to the account ([adding a phone number](authentication.md#adding-a-phone-number)); it names the tenant and nothing of the number. Issue-190 | `tenant_name` |
| `phone_number_removed` | The account's phone number was taken by another account of the tenant that verified it. Issue-190 | `tenant_name` |
| `new_device_sign_in` | A sign-in completed from a device the person had not signed in on, in a tenant whose [sign-in risk policy](tenant.md#sign-in-risk-policy) asks for it ([telling the person](authentication.md#telling-the-person)): when, the device and the place, and what to do if it was not them. Never the address. Issue-192 | `tenant_name`, `occurred_at`, `device`, `place`, `link` |
| `impossible_travel_sign_in` | A sign-in completed from a place too far from the person's previous one for the time between them, in a tenant whose policy asks for it: the same, and that a network such as a virtual private network can explain it. Issue-192 | `tenant_name`, `occurred_at`, `device`, `place`, `link` |

Rules:

- **Language.** The message is written in the requested locale if there is a template for it; otherwise in the same language without the region, so `pt-PT` falls back to `pt-BR`'s language; otherwise in English.
- **Every placeholder must be given.** A message with a missing variable is not sent; it fails at once, since trying again would not help.
- **Plain text only.** No HTML, no images, no tracking of any kind.
- **Values are inserted as they are.** In plain text there is nothing to escape, but a value that contains a line break is refused, so that a variable can never add lines of its own to a message.
- **Moments are written the same in every language.** `expires_at` is a date and time such as `2026-11-21 14:00 UTC`, so that the context asking for a message needs to know nothing about languages.
- **No secrets in subjects.** Subjects are shown in notifications and lists.

## Text messages

A text message is a message of the queue like an email, with the channel `text_message` and a phone number as its recipient. It is put in the queue in the transaction of the change that asks for it, delivered by the worker, its variables erased once it is sent, fails or expires, by the rules above. What differs:

| Aspect | For a text message |
|---|---|
| Who asks for one | Only [the authentication context](authentication.md#codes-by-text-message), for a code to sign in or to verify a number. Nothing else is texted: no alert, no notice, no link |
| Its life | The life of its code, five minutes. A text not delivered by then is dropped as expired |
| Retries | Up to 8 tries, the first again after 30 seconds and each next one twice as late, within those five minutes |
| How it is sent | Through the port `TextMessageSender`, to the installation's gateway |
| What is sent | The rendered body alone, at most 160 characters of the GSM alphabet where the language allows, or 70 otherwise. No subject, no link |

### Templates of text messages

| Template | Sent when | Variables |
|---|---|---|
| `sign_in_code_text` | A person asked for a code by text message, to sign in or as a second factor | `code`, `tenant_name`, `host` |
| `phone_verification_text` | A person asked to add this number to their account | `code`, `tenant_name`, `host` |

In English, `sign_in_code_text` reads:

```text
123456 is your code for Acme. It expires in 5 minutes. Never share it.

@id.example.com #123456
```

The last line is the form of an origin-bound one-time code: a browser that reads the text offers the code only on a page of `host`, never on a page that copies them. `host` is the host the request that asked for the code reached: the [tenant's own host](tenant.md#a-tenants-host) when the person is on it, otherwise the host of the installation's address, without a port in either case. The tenant's name is cut to 30 characters, so that the text fits one message. `phone_verification_text` says the code adds the number to the person's account at the tenant. Both are written in English and in Brazilian Portuguese, in the person's language or the one their page asked for.

### The gateway

![Where text messages go: hodor-worker hands each text to the one gateway the operator chose, Twilio's Programmable Messaging, a relay of the operator's that reaches any provider, or, in the development stack, the development receiver of text messages, which sends nothing; Twilio and the relay deliver it to the person's phone](../../images/diagrams/notification-text-message-gateways.svg)

The port `TextMessageSender` hands a rendered text to a gateway, with the message's identifier, as `EmailSender` hands an email to a mail server. Its adapters live in the crate `adapters-sms` and speak through the [guarded outbound client](../../security/outbound-http.md), within the installation's time limit, 10 seconds by default. The operator chooses one for the installation, on the worker:

| Adapter | `HODOR_SMS_PROVIDER` | How a text is sent | Refused for good, never tried again |
|---|---|---|---|
| Twilio | `twilio` | `POST {HODOR_SMS_TWILIO_URL}/2010-04-01/Accounts/{account}/Messages.json`, a form with `To`, `Body`, and `From` or `MessagingServiceSid`, authenticated with an API key of the account and its secret. `201` means Twilio accepted it | `400` with Twilio's error for a number that cannot receive it: `21211`, not a valid number; `21408`, a region the account may not send to; `21610`, the person replied STOP; `21614`, not a mobile number |
| A relay of the operator's | `http` | `POST {HODOR_SMS_HTTP_URL}` with `Authorization: Bearer {HODOR_SMS_HTTP_TOKEN}` and a JSON body, `{"message_id": "…", "to": "+5511912345678", "from": "Acme", "body": "…"}`, `from` only when `HODOR_SMS_FROM` is set. Any `2xx` means the relay accepted it; the relay speaks to whichever provider the operator has a contract with | `422` |
| None | unset | Nothing is sent. The texts wait in the queue and expire with their codes | — |

Any other answer, a time-out or a connection that fails is tried again, a refusal of Hodor's credentials included: as for the mail server, a gateway set up wrongly refuses everything, and dropping every text at once would be worse. A refusal for good marks the message failed at once, and its error, the gateway's code, is kept for operators, never the number or the body.

The development stack has a [development receiver of text messages](../../development/local-setup.md#the-development-receiver-of-text-messages) that answers as Twilio does and as a relay does, sends nothing, and shows what it was given, so that the demonstrations read the codes.

### Metrics

| Metric | Kind | Labels |
|---|---|---|
| `hodor.notification.text_messages` | Counter | `outcome`: `sent`, `failed` or `expired`; `provider`: `twilio` or `http` |

No tenant, number or template is a label. Every text costs money; a sudden rise of `sent` is what an operator watches for ([Threat-General-37](../../security/threat-model.md#general-stride)).

## Operations

| Use case | What it does |
|---|---|
| Enqueue | Puts a message in the queue, inside the caller's unit of work. Checks that the template's variables are all given |
| Deliver pending | Takes a batch of pending messages, across tenants, and tries to deliver each |

### Events

| Event type | When |
|---|---|
| `notification.message_sent` | The mail server, or the text message gateway, accepted a message; carries the channel |
| `notification.message_failed` | A message failed for good or expired |

### Ports

| Port | Purpose |
|---|---|
| `MessageQueue` | Store a message of a tenant; take one for delivery so that no other worker takes it; store what delivery did to it |
| `PendingMessages` | Find the messages that are due, across tenants. The one port of this context that is not bound to a tenant; only the worker is given it |
| `EmailSender` | Hand a rendered message to a mail server. An error of the kind "invalid" means the message can never be sent; any other error means: try again |
| `TextMessageSender` | Hand a rendered text to the installation's text message gateway, with the same two kinds of error. Issue-190 |

`EmailSender` is implemented by the `adapters-smtp` crate. Any number of workers can deliver at once: a message being delivered is locked, and other workers skip it.

## Storage

### `notification.message`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `channel` | `text` | `email` or `text_message`; `email` for every message before migration 0199 |
| `recipient` | `text` | An email address, or for a text message a phone number in E.164 |
| `template` | `text` | |
| `locale` | `text` | |
| `variables` | `jsonb` | Emptied once the message is no longer pending |
| `status` | `text` | `pending`, `sent`, `failed`, `expired` |
| `attempts` | `integer` | |
| `next_attempt_at` | `timestamptz` | |
| `expires_at` | `timestamptz` | |
| `last_error` | `text` | What the mail server or the gateway said, for operators |
| `created_at`, `sent_at` | `timestamptz` | |

A tenant table under row-level security. The worker finds pending messages with its cross-tenant connection and delivers each one inside its tenant, exactly as it does for outbox events.

## Configuration

| Setting | Meaning |
|---|---|
| `HODOR_SMTP_URL` | Where to send mail, for example `smtps://user:password@mail.example.com:465`. Without it the worker delivers no email, and emails wait: untouched when it has no gateway either, looked at again every minute when it sends texts |
| `HODOR_MAIL_FROM` | The address messages are sent from, for example `Hodor <no-reply@example.com>` |

The text message gateway is set on the worker too, Issue-190:

| Setting | Meaning |
|---|---|
| `HODOR_SMS_PROVIDER` | `twilio` or `http`. Unset: no text message is sent, and the codes wait and expire |
| `HODOR_SMS_FROM` | The sender: a number in E.164, or a name of letters and digits where the countries texted allow one. Required for `twilio` unless `HODOR_SMS_TWILIO_MESSAGING_SERVICE` is set |
| `HODOR_SMS_TWILIO_ACCOUNT`, `HODOR_SMS_TWILIO_KEY`, `HODOR_SMS_TWILIO_SECRET` | The Twilio account's identifier, which Twilio calls its Account SID and starts with `AC`, and an API key of it, starting with `SK`, with its secret |
| `HODOR_SMS_TWILIO_MESSAGING_SERVICE` | A messaging service of the account, starting with `MG`, used instead of `HODOR_SMS_FROM` |
| `HODOR_SMS_TWILIO_URL` | Twilio's address, `https://api.twilio.com` unless set; the development stack points it at its receiver |
| `HODOR_SMS_HTTP_URL`, `HODOR_SMS_HTTP_TOKEN` | The HTTPS address of the operator's relay, and the bearer token Hodor presents to it |

The worker does not start when the provider is set and a setting it needs is not. Every setting is listed with the worker's others in [local setup](../../development/local-setup.md#hodor-worker).

One sender address serves the whole installation in this version. Both settings belong to `hodor-worker`; see [local setup](../../development/local-setup.md#hodor-worker) for every setting of the worker.

The development stack includes a mail server that accepts every message and delivers none, so that what Hodor sends can be read without sending anything to anyone.

## Not built yet

| Item | Planned in |
|---|---|
| Templates a tenant can change, and a sender address per tenant | Phase 4 |
| Messages in HTML | Phase 4 |
| Amazon Simple Notification Service and Vonage as adapters of their own | Not scheduled: the relay adapter reaches them ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)) |
| Noticing that a number no longer receives texts, from the gateway's delivery reports | Not scheduled |
| Noticing that an address bounces | Not scheduled |
| Removing old message records | Later in Phase 1 |
