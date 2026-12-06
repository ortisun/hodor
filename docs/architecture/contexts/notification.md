# The notification context

The `notification` context sends messages to people: email, and text messages to phones. Other contexts say what to tell whom; this context turns that into a message in the person's language and gets it delivered.

It decides nothing about why a message is sent. The authentication context decides that a person must verify an email address; this context sends the message that lets them.

Built today: email in plain text, written with Hodor's built-in templates and sent from the installation's one address, and [text messages](#text-messages), built in Milestone 26 (Issue-190, [Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)). [A tenant's messages](#a-tenants-messages), its own templates per language, HTML with a text alternative and a sender on its own domain, are specified for Issue-188 and not built yet ([Decision 0132](../../decisions/0132-a-tenants-messages.md)).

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

A template is a subject and a body, in plain text, with named placeholders. Templates are built into Hodor, in English and in Brazilian Portuguese. A tenant's own versions of them, and the HTML every message gains, are [a tenant's messages](#a-tenants-messages), not built yet.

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

Rules:

- **Language.** The message is written in the requested locale if there is a template for it; otherwise in the same language without the region, so `pt-PT` falls back to `pt-BR`'s language; otherwise in English. With a tenant's messages, the tenant's versions and its default language come into this order ([choosing the version](#choosing-the-version)).
- **Every placeholder must be given.** A message with a missing variable is not sent; it fails at once, since trying again would not help.
- **Plain text only.** No HTML, no images, no tracking of any kind. With a tenant's messages, every message gains HTML that Hodor writes, still without images or tracking ([the HTML and the text alternative](#the-html-and-the-text-alternative)).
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

## A tenant's messages

> [!NOTE]
> Specified for Issue-188 and not built yet ([Decision 0132](../../decisions/0132-a-tenants-messages.md)). Until it is, every tenant sends Hodor's built-in templates, in plain text, from `HODOR_MAIL_FROM`, as the sections above say.

A tenant writes its own version of any of the [templates](#templates), in any language, and may send its messages from an address on a domain it [verified](tenant.md#verified-domains). Hodor writes every message, the tenant's and its own, as HTML with a text alternative, from a template written in a small part of Markdown. How an administrator does it is [write a tenant's messages](../../guide/tenants/write-a-tenants-messages.md).

![How a tenant's message is written and sent: Acme's administrator previews and saves a version of a template and the tenant's sender at the administration interface, which keeps them with Acme's templates, sender and messages; hodor-worker reads a message with the version chosen for its language and the sender, and hands it to the installation's mail relay outside Hodor, which delivers it to the person's mail server; the person's mail server reads Acme's DNS records to check the message](../../images/diagrams/notification-tenant-messages.svg)

1. The administrator previews a version of a template: Hodor reads it, refuses what breaks a rule, and answers the subject, the HTML and the text written with sample values.
2. The administrator saves the version, and names the tenant's sender. Hodor checks the version again, and that the sender's domain is one the tenant holds verified.
3. Hodor keeps the version and the sender with the tenant's data, and records the change in the tenant's audit log.
4. When a message is due, `hodor-worker` reads it, chooses the version for its language, and reads the tenant's sender and brand, all in the tenant's unit of work.
5. The worker writes the message as HTML with its text alternative and hands it to the installation's mail relay, from the tenant's address while its domain is verified, otherwise from `HODOR_MAIL_FROM`.
6. The relay signs the message for the tenant's domain and delivers it to the person's mail server.
7. The person's mail server reads the records the tenant published at its domain, and checks the message against them.

### Versions per template and language

A **version** is a tenant's subject and body for one template in one language. A tenant has at most one version for each template and language, and writes in at most 10 languages.

| Field | Rule |
|---|---|
| Template | One of the fourteen [templates](#templates) of email, by its name, such as `email_verification`. The [templates of text messages](#templates-of-text-messages) keep Hodor's own texts |
| Language | A language of two or three lowercase letters, optionally a hyphen and a region of two uppercase letters: `en`, `pt-BR`, `es`, `fr-CA`. Written in this form when saved, so `pt-br` is kept as `pt-BR` |
| Subject | One line of text with [placeholders](#the-template-language), 1 to 200 characters |
| Body | The [template language](#the-template-language), 1 to 10,000 characters |

A version is replaced whole and removed on its own. Removing it sends that template in that language as Hodor writes it again.

### What each template sees

A template may name only the variables of its message, listed with [the templates](#templates). It must use the one its message exists for, where the table says so.

| Template | Must use |
|---|---|
| `email_verification`, `password_recovery`, `email_change_verification`, `sign_in_link`, `organization_invitation`, `backchannel_authentication_request` | `link` |
| `sign_in_code` | `code` |
| `account_deletion_requested` | `due_at` |
| `security_alert` | `alert` |
| `already_registered`, `password_changed`, `second_factor_added`, `email_in_use`, `email_changed` | Nothing more than the text |

- A placeholder of any other name is refused with `notification.template_variable_unknown`, which names it.
- A version without the variable its template must use is refused with `notification.template_variable_required`, which names it.
- `link` is allowed only as the destination of a link. Neither `link` nor `code` is allowed in a subject, which mail clients show in notifications and lists.

### The template language

A subject is text with placeholders. A body is written in a small part of [CommonMark](https://spec.commonmark.org/), with placeholders:

| Written | Becomes in the HTML | Becomes in the text |
|---|---|---|
| Lines of text, separated from the next paragraph by an empty line | A paragraph, each line ending in a line break, `<br>` | The paragraph, its lines as written |
| `# Words`, `## Words` | A heading of the first or second level | The words, on a line of their own |
| `*words*`, `**words**` | Emphasis, strong emphasis | The words |
| Lines that start with `- `, or with `1. ` | A bulleted or numbered list, one level | The same lines |
| `[Words]({{link}})` | A link to the message's link, in `accent_text` | The words, then the address on a line of its own |
| A paragraph that holds only `[Words]({{link}})` | A button: the words in `text_on_accent` on `accent` | The words, then the address on a line of its own |
| `{{name}}`, spaces allowed inside the braces | The value, escaped as HTML | The value, as it is |

Anything else is refused when saved with `notification.template_invalid`, whose detail names the line and what was found:

- HTML of any kind, an element or a comment;
- an image;
- a link whose destination is not `{{link}}`, an address between angle brackets, or a link reference definition;
- code, indented, fenced or between backquotes;
- a block quote, a table, a thematic break, a heading of the third level or more, or a list inside a list;
- more than 5 links;
- a control character other than a line break;
- text holding `://`, `www.` or `mailto:`, which mail clients turn into links.

There are no conditions, loops, filters, includes or expressions: a template reads nothing but the values of its message.

**Values are put in after the template is read.** The subject and the body are parsed with their placeholders as they are, then each value takes its placeholder's place, as text. A value is never read as Markdown or HTML: an application registered as `**[Pay](https://example.net)**` is shown as those characters, escaped in the HTML.

### The HTML and the text alternative

Hodor writes both forms from the parsed template, for a tenant's version and for its own alike:

- **The HTML** is Hodor's layout: one column at most 600 pixels wide on a white background, the tenant's name at the top and again at the end, and the body between. The colors are those of the light appearance of the tenant's [theme](tenant.md#the-theme), already checked against white for level AA, or Hodor's own when it has none. Every style is written by Hodor in `style` attributes from colors it formats itself. There is no image, no style sheet, font or frame from anywhere, no script, no form and nothing that reports a message opened; the only address is the message's link.
- **The text alternative** is the template written as plain text, as the table above says. Hodor's own templates read in it as they do today.
- **The message** is `multipart/alternative`, the text first and the HTML second, both UTF-8, with the header `Auto-Submitted: auto-generated`.

### Choosing the version

The version is chosen when the message is delivered, not when it is asked for, so a version saved in between is the one sent. The worker tries the message's language, then the tenant's [default language](tenant.md#the-brand), then English. For each of them in turn:

1. The tenant's version in exactly that tag.
2. The tenant's version in the same language with another region or none: the one without a region first, then by tag.
3. Hodor's own in that language, which exists in English and Brazilian Portuguese.

The first found is used. A person who asked for `pt-PT` reads the tenant's `pt-BR`, then Hodor's `pt-BR`, before the tenant's English.

**A tenant's version never stops a message.** A version that cannot be written at delivery, because a rule of a later version of Hodor refuses what was saved before, is replaced by Hodor's own in the same language, and the worker logs it at the level `warn` with the tenant and the template. `notification.message_sent` says which was used.

### The preview

A preview writes a subject and a body that are not saved, with sample values, and answers the subject, the HTML and the text. It is refused for every reason saving is.

| Variable | Sample value |
|---|---|
| `tenant_name` | The tenant's name |
| `application_name`, `organization_name` | `Example` |
| `link` | The address of the page of the tenant's account the template's link opens, with the token `preview`, such as `https://login.example.com/t/acme/account/complete-registration#token=preview` |
| `code` | `123456` |
| `expires_at`, `due_at`, `occurred_at` | One hour from now, written as messages write moments |
| `alert`, `severity`, `alert_id` | A sample alert of severity `medium` |

**The console saves only what it previewed.** Its **Save** is enabled once the subject and the body on the screen were previewed as they are. The administration interface and `hodor-cli` do not require a preview.

**The console shows the HTML in a frame of its own.** Its preview is kept for five minutes, for the person who asked, in [`notification.message_preview`](#notificationmessage_preview), and served at `GET /t/{slug}/console/api/message-previews/{preview_id}` as `text/html` with:

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox` |
| `X-Content-Type-Options` | `nosniff` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Cache-Control` | `no-store` |
| `X-Frame-Options` | `SAMEORIGIN`, for browsers that do not read `frame-ancestors`; every other answer of Hodor says `DENY` |

The console shows it in an `iframe` whose `sandbox` attribute is empty, and the console's `index.html` adds `frame-src 'self'` to [its policy](../hosted-pages.md#content-security-policy). Inline style is allowed in that answer alone, which runs no script and has an origin of its own. A preview of another person or another tenant is answered `404`.

### The sender

A tenant may name one **sender**, the address its messages come from:

| Field | Rule |
|---|---|
| Display name | 1 to 100 characters, without control characters and without a space at either end |
| Address | A local part of 1 to 64 characters of the dot-atom form, in ASCII, then `@` and one of the tenant's verified domains, exactly. A verified `example.com` covers `no-reply@example.com`, not `no-reply@mail.example.com`, which is verified apart |

- **Setting it** needs the domain held `verified` or `failing` by the tenant, otherwise `notification.sender_domain_not_verified`, the same whether another tenant holds the domain or nobody does; and `HODOR_MAIL_TENANT_SENDERS` set to `on`, otherwise `notification.tenant_senders_not_allowed`.
- **Using it** is decided at every delivery: the worker uses the sender while `HODOR_MAIL_TENANT_SENDERS` is `on` and the tenant still holds its domain `verified` or `failing`. Otherwise the message goes from `HODOR_MAIL_FROM`. A domain lost, released or held by another tenant never stops a message, and never lets one go from that domain. The sender is kept, and is used again once the domain is verified again.
- **Without a sender**, a tenant's messages come from `HODOR_MAIL_FROM` as it is, its display name included: the installation's address never carries a tenant's name.
- **The envelope sender** is the sender's address, and messages have no `Reply-To`: bounces and replies go to the tenant's address.

### What the relay and the domain need

Hodor does not sign messages. The installation's relay, `HODOR_SMTP_URL`, sends them, and a mail server that receives a message from a tenant's address checks it against the tenant's domain:

| Who | What |
|---|---|
| The operator | Sets `HODOR_MAIL_TENANT_SENDERS=on` on the server and the worker, and adds each tenant's domain to the relay as a domain it sends for. A relay that has not been told of a domain refuses its messages, and a refused message is tried again for hours before it fails |
| The tenant | Publishes at its domain what the relay gives it: the relay in the domain's Sender Policy Framework (SPF) record, the relay's DomainKeys Identified Mail (DKIM) keys under `<selector>._domainkey.<domain>`, so that the relay signs for the domain, and a policy of Domain-based Message Authentication, Reporting and Conformance (DMARC) at `_dmarc.<domain>` |

Hodor reads none of these records. The [guide](../../guide/tenants/write-a-tenants-messages.md#what-the-operator-and-the-domain-need) gives examples of each record.

### Limits

| Limit | Value |
|---|---|
| Languages a tenant writes in | 10 |
| Versions | One per template and language, so at most 140 |
| Subject | 1 to 200 characters, before values are put in |
| Body | 1 to 10,000 characters, before values are put in |
| Links in a body | 5 |
| A value | 2,000 characters, as today |
| A preview kept for the console | Five minutes |
| Senders | One per tenant |

### Rights and events

Reading the versions and the sender needs `messages:read`, which the tenant auditor holds; changing them and previewing a version need `messages:write` ([the administration interface](../../api/admin-api.md#messages)).

| Event type | When | Carries |
|---|---|---|
| `notification.template_changed` | A version was saved | The template, the language, the subject and the body |
| `notification.template_removed` | A version was removed | The template and the language |
| `notification.sender_changed` | The sender was set or replaced | The display name and the address |
| `notification.sender_removed` | The sender was removed | — |

A preview records nothing: it changes nothing.

### Command-line tool

| Command | What it does | Prints |
|---|---|---|
| `hodor-cli tenant message-template --slug <slug> --template <name> --language <tag>` | Prints the version: the tenant's, or Hodor's own when the tenant has none | `<template> <language> <tenant\|built_in>`, then the subject, an empty line and the body |
| `hodor-cli tenant message-template --slug <slug> --template <name> --language <tag> --subject <text> --body <file> [--preview <folder>]` | Saves a version, as Hodor itself; with `--preview`, saves nothing and writes `subject.txt`, `message.html` and `message.txt` in the folder | `<template> <language> saved`, or `<template> <language> previewed in <folder>` |
| `hodor-cli tenant message-template --slug <slug> --template <name> --language <tag> --remove` | Removes a version | `<template> <language> removed` |
| `hodor-cli tenant message-sender --slug <slug> [--display-name <name> --address <address> \| --remove]` | Sets or removes the sender; with neither, prints it | `<slug> message-sender <display name> <address> <in use\|not in use: domain not verified\|not in use: not allowed>`, or `<slug> message-sender none` |

They need `HODOR_DATABASE_URL`, like the tenant commands, and `HODOR_MAIL_TENANT_SENDERS` for the sender.

## Operations

| Use case | What it does |
|---|---|
| Enqueue | Puts a message in the queue, inside the caller's unit of work. Checks that the template's variables are all given |
| Deliver pending | Takes a batch of pending messages, across tenants, and tries to deliver each. With a tenant's messages, it chooses each message's version and sender at delivery |
| Read, save and remove a version | A tenant's [version](#versions-per-template-and-language) of a template in a language, checked against [the template language](#the-template-language) when saved. Issue-188, not built yet |
| Preview a version | Writes a version that is not saved with sample values, and answers the subject, the HTML and the text. Issue-188, not built yet |
| Set and remove the sender | The tenant's [sender](#the-sender), on a domain it holds verified. Issue-188, not built yet |

### Events

| Event type | When |
|---|---|
| `notification.message_sent` | The mail server, or the text message gateway, accepted a message; carries the channel. With a tenant's messages an email also carries `language`, the tag of the version used, `template_source`, `tenant` or `built_in`, and `sender`, `tenant` or `installation` |
| `notification.message_failed` | A message failed for good or expired |
| `notification.template_changed`, `notification.template_removed`, `notification.sender_changed`, `notification.sender_removed` | A tenant's version or sender changed ([rights and events](#rights-and-events)). Issue-188, not built yet |

### Ports

| Port | Purpose |
|---|---|
| `MessageQueue` | Store a message of a tenant; take one for delivery so that no other worker takes it; store what delivery did to it |
| `PendingMessages` | Find the messages that are due, across tenants. The one port of this context that is not bound to a tenant; only the worker is given it |
| `EmailSender` | Hand a rendered message to a mail server. An error of the kind "invalid" means the message can never be sent; any other error means: try again. With a tenant's messages, the message it is handed carries its sender, its text and its HTML |
| `TextMessageSender` | Hand a rendered text to the installation's text message gateway, with the same two kinds of error. Issue-190 |
| `MessageTemplates` | Store, read and remove a tenant's versions, and keep the previews of the console for five minutes. Issue-188, not built yet |
| `MessageSenders` | Store, read and remove a tenant's sender. Issue-188, not built yet |
| `MessageBrand` | Read the tenant's name, default language and theme, answered by the tenant context. Issue-188, not built yet |
| `SenderDomains` | Say whether the tenant holds a domain `verified` or `failing`, answered by the tenant context from `platform.verified_domain`. Issue-188, not built yet |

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

### `notification.message_template`

A tenant's [versions](#versions-per-template-and-language), under row-level security (migration 0194). Issue-188, not built yet.

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | With `template` and `language`, the primary key |
| `template` | `text` | The template's name, such as `email_verification` |
| `language` | `text` | The tag, such as `pt-BR` |
| `subject` | `text` | 1 to 200 characters |
| `body` | `text` | 1 to 10,000 characters |
| `changed_by` | `jsonb` | An actor, as an audit record writes it |
| `changed_at` | `timestamptz` | |

### `notification.message_preview`

The previews the console shows, under row-level security (migration 0194). Issue-188, not built yet.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `asked_by` | `jsonb` | The actor who asked; only they read it |
| `html` | `text` | The HTML Hodor wrote |
| `expires_at` | `timestamptz` | Five minutes after it was made; removed by the cleanup kind `message_previews` |

### `notification.message_sender`

A tenant's [sender](#the-sender), at most one row, under row-level security (migration 0195). Issue-188, not built yet.

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | Primary key |
| `display_name` | `text` | 1 to 100 characters |
| `address` | `text` | Its domain, after the `@`, is checked against the tenant's verified domains when saved and at each delivery |
| `changed_by` | `jsonb` | An actor, as an audit record writes it |
| `changed_at` | `timestamptz` | |

## Configuration

| Setting | Meaning |
|---|---|
| `HODOR_SMTP_URL` | Where to send mail, for example `smtps://user:password@mail.example.com:465`. Without it the worker delivers no email, and emails wait: untouched when it has no gateway either, looked at again every minute when it sends texts |
| `HODOR_MAIL_FROM` | The address messages are sent from, for example `Hodor <no-reply@example.com>` |
| `HODOR_MAIL_TENANT_SENDERS` | `on` lets tenants send from [their own address](#the-sender); `off`, the default, refuses a sender and uses none. Read by the server and the worker. Issue-188, not built yet |

One sender address serves the whole installation until a tenant's own sender is built. `HODOR_SMTP_URL` and `HODOR_MAIL_FROM` belong to `hodor-worker`; see [local setup](../../development/local-setup.md#hodor-worker) for every setting of the worker.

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

The development stack includes a mail server that accepts every message and delivers none, so that what Hodor sends can be read without sending anything to anyone.

## Not built yet

| Item | Planned in |
|---|---|
| [A tenant's messages](#a-tenants-messages): its versions of the templates per language, HTML with a text alternative for every message, the preview, and a sender on its verified domain | Issue-188 ([Decision 0132](../../decisions/0132-a-tenants-messages.md)) |
| Images in a message, the tenant's logo included | Not scheduled ([Decision 0132](../../decisions/0132-a-tenants-messages.md)) |
| A mail relay per tenant, and Hodor signing messages itself | Not planned: the installation's relay sends and signs ([Decision 0132](../../decisions/0132-a-tenants-messages.md)) |
| Amazon Simple Notification Service and Vonage as adapters of their own | Not scheduled: the relay adapter reaches them ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)) |
| Noticing that a number no longer receives texts, from the gateway's delivery reports | Not scheduled |
| Noticing that an address bounces | Not scheduled |
| Removing old message records | Later in Phase 1 |
