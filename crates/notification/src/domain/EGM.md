# Notification domain

## Overview

The message aggregate (what is to be sent to whom, and what became of it),
the built-in templates, the template language a tenant writes its own
versions in, how a message is written as HTML and text in the recipient's
language, what a tenant keeps of its messages (versions, sender, previews),
where a message's link points, and the events other contexts hear about
(Decision 0132). The domain is pure; time is passed
in. All modules are `pub(crate)` in `mod.rs`; the types below are re-exported
through `crate::api`.

## Interface

### `message.rs`

- `MessageId`: identifier defined with `hodor_kernel::define_id!`.
- `MAX_ATTEMPTS: u32 = 8`.
- `Locale`: `parse(&str)`, `english()` (`"en"`), `as_str()`.
- `MessageStatus { Pending, Sent, Failed, Expired }` with `as_str()` and
  `from_stored(&str)`.
- `MessageSnapshot`: `id`, `recipient`, `template`, `locale`, `variables`,
  `status`, `attempts`, `next_attempt_at`, `expires_at`, `last_error`,
  `created_at`, `sent_at`. Its `Debug` leaves out recipient and variables.
- `SenderUsed { Tenant, Installation }` with `as_str()` (`tenant`,
  `installation`), and `SentWith { language, source, sender }`: how a
  message was written and sent.
- `Message`: `enqueue(recipient, template, locale, variables, expires_at, now) -> Result<Message, DomainError>`,
  `from_snapshot`, `id`, `snapshot`, `is_pending`, `is_expired_at(now)`,
  `write(subject, body, layout) -> Result<Written, DomainError>` (parses the
  version, checks it against the template's variables and writes it),
  `language() -> Option<LanguageTag>` (the tag of the locale asked in),
  `mark_sent(now, &SentWith) -> Result<NotificationEvent, DomainError>`,
  `expire() -> Result<NotificationEvent, DomainError>`,
  `record_failure(now, error) -> Result<Option<NotificationEvent>, DomainError>`,
  `fail_for_good(error) -> Result<NotificationEvent, DomainError>`.

### `template.rs`

- `Template { EmailVerification, AlreadyRegistered, PasswordRecovery, PasswordChanged, OrganizationInvitation, SignInCode, SignInLink, BackchannelAuthenticationRequest, EmailChangeVerification, EmailInUse, EmailChanged, SecondFactorAdded, AccountDeletionRequested, SecurityAlert }`
  with `ALL`, `key()`, `from_key(&str)` (`Invalid`), `named(&str)`
  (`NotFound` `notification.unknown_template`, for a name an administrator
  gives), `variables()`, `required()` (the variable a version must use:
  `link` for the six templates with a link, `code`, `due_at`, `alert`, or
  none), `check(&ParsedTemplate)` (`notification.template_variable_unknown`,
  `notification.template_variable_required`), `built_in_languages()`
  (`en`, `pt-BR`), `built_in(&LanguageTag) -> Option<(subject, body)>`
  (Hodor's own, written in the template language with `{{name}}`
  placeholders and its links as buttons), and, in `links.rs`,
  `account_page()`.

| Template | `key()` | Variables |
| --- | --- | --- |
| `EmailVerification` | `email_verification` | `link`, `tenant_name`, `expires_at` |
| `AlreadyRegistered` | `already_registered` | `tenant_name` |
| `PasswordRecovery` | `password_recovery` | `link`, `tenant_name`, `expires_at` |
| `PasswordChanged` | `password_changed` | `tenant_name` |
| `OrganizationInvitation` | `organization_invitation` | `link`, `tenant_name`, `organization_name`, `expires_at` |
| `SignInCode` | `sign_in_code` | `code`, `tenant_name`, `expires_at` |
| `SignInLink` | `sign_in_link` | `link`, `tenant_name`, `expires_at` |
| `BackchannelAuthenticationRequest` | `backchannel_authentication_request` | `link`, `tenant_name`, `application_name`, `expires_at` |
| `EmailChangeVerification` | `email_change_verification` | `link`, `tenant_name`, `expires_at` |
| `EmailInUse` | `email_in_use` | `tenant_name` |
| `EmailChanged` | `email_changed` | `tenant_name` |
| `SecondFactorAdded` | `second_factor_added` | `tenant_name` |
| `AccountDeletionRequested` | `account_deletion_requested` | `tenant_name`, `due_at` |
| `SecurityAlert` | `security_alert` | `tenant_name`, `alert`, `severity`, `occurred_at`, `alert_id` |

### `email.rs`

- `FromAddress { display_name, address }` and
  `Email { recipient, from: Option<FromAddress>, subject, body, html }`:
  `body` is the text alternative, `from` the tenant's sender or none for
  the installation's address. Its `Debug` shows only the subject.

### `language.rs`

- `MOST_LANGUAGES = 10`.
- `LanguageTag`: `parse(&str)` (two or three letters, optionally `-` and a
  region of two letters, written `pt-BR`; else `notification.language_invalid`),
  `english()`, `as_str()`, `language()`, `has_region()`,
  `of_locale(&str)` (a loose locale such as `pt_br`); serialized as a
  string.
- `TemplateSource { Tenant, BuiltIn }` with `as_str()` (`tenant`,
  `built_in`).
- `choose(asked, default, tenant, built_in) -> Option<(LanguageTag, TemplateSource)>`:
  for the message's language, the tenant's default and English in turn,
  the tenant's version in exactly that tag, then in the same language
  without a region and then by tag, then Hodor's own.

### `template_language.rs`

- `LONGEST_SUBJECT = 200`, `LONGEST_BODY = 10_000`, `MOST_LINKS = 5`.
- `Inline { Text, Placeholder, Emphasis, Strong, Link, LineBreak }`,
  `Block { Paragraph, Button, Heading, Bullets, Numbered }`,
  `ParsedTemplate { subject, body }` with `placeholders()`.
- `pub(crate) fn parse(subject, body)`: the small part of CommonMark a
  version is written in; refuses with `notification.template_invalid`,
  naming the line, HTML, character references, images, code, quotes,
  tables, thematic breaks, setext headings, headings of level three or
  more, nested lists, references, links to anything but `{{link}}`, text
  holding `://`, `www.` or `mailto:`, control characters, more than five
  links, and an empty or too long subject or body.

### `writing.rs`

- `Rgb([u8; 3])` (written `#rrggbb`), `Palette { accent, text_on_accent, accent_text }`
  with `Palette::HODOR`, `Layout { language, tenant_name, palette }`,
  `Written { subject, text, html }`.
- `pub(crate) fn write(parsed, values, layout)`: the text alternative and
  Hodor's HTML layout, one column of 600 pixels on white with the tenant's
  name at the top and the end, inline styles only, every value escaped; a
  button in `accent` and `text_on_accent`, a link in `accent_text`.
  `notification.missing_variable` for a value not given,
  `notification.invalid_variable` for a link that is not an `http` or
  `https` address.

### `tenant_messages.rs`

- `PreviewId`; `PREVIEW_LIFETIME` (five minutes), `LONGEST_SENDER_NAME`
  (100), `LONGEST_LOCAL_PART` (64).
- `TemplateVersion { template, language, subject, body, changed_by, changed_at }`
  with `write(...)`, which checks it, and `check(template, subject, body)`.
- `MessageSender { display_name, address, changed_by, changed_at }` with
  `new(...)` (`notification.sender_invalid`) and `domain()`.
- `NotInUse { DomainNotVerified, NotAllowed }` with `as_str()`.
- `MessagePreview { id, asked_by, html, expires_at }`; its `Debug` leaves
  out the HTML.

### `links.rs`

- `LinkBase`: `installation(public_url, slug)` (`{public_url}/tenants/{slug}`),
  `at(address)` (the base a request reached, the installation's or a
  tenant's host's), `as_str()`, `account_page(page, token)`
  (`/account[/page][#token=…]`), and `Template::account_page()`. It writes
  the sample links of a preview, which start where the administrator is, as
  Decision 0131 starts a message's links where the person was; the links
  of real messages are written by the contexts that ask for them.

### `event.rs`

`NotificationEvent` (`Serialize`, untagged) implements
`hodor_kernel::DomainEvent`:

| Variant | Fields | `event_type()` |
| --- | --- | --- |
| `MessageSent` | `message_id`, `template: &'static str`, `language`, `template_source` (`tenant` or `built_in`), `sender` (`tenant` or `installation`) | `notification.message_sent` |
| `MessageFailed` | `message_id`, `template`, `status` (`failed` or `expired`) | `notification.message_failed` |
| `TemplateChanged` | `template`, `language`, `subject`, `body` | `notification.template_changed` |
| `TemplateRemoved` | `template`, `language` | `notification.template_removed` |
| `SenderChanged` | `display_name`, `address` | `notification.sender_changed` |
| `SenderRemoved` | none | `notification.sender_removed` |

Events of messages never carry the recipient or the variables (`event.rs` module
documentation).

## Invariants

- `Message::enqueue` requires a recipient of at most 254 bytes, with no
  control, whitespace, `<`, `>`, `,` or `;` characters and exactly one `@`
  with non-empty sides (`notification.invalid_recipient`); exactly the
  template's variables (`notification.missing_variable`,
  `notification.unknown_variable`); each value non-empty, at most 2,000 bytes
  and free of control characters (`notification.invalid_variable`); and
  `expires_at > now` (`notification.already_expired`)
  (`message.rs:check_recipient`, `check_variables`, `Message::enqueue`).
- A new message is `Pending`, with zero attempts and `next_attempt_at = now`.
- `Locale::parse` accepts 1 to 35 ASCII letters, digits or hyphens
  (`notification.invalid_locale`).
- Every transition requires `Pending`, else `Conflict`
  `notification.not_pending` (`message.rs:Message::require_pending`). Leaving
  `Pending` clears the variables (`message.rs:Message::finish`).
- `mark_sent` adds one attempt, sets `sent_at` and clears `last_error`;
  `fail_for_good` and `expire` do not add an attempt.
- `record_failure` adds one attempt and keeps at most 500 bytes of the error;
  at `MAX_ATTEMPTS` (8) the message becomes `Failed` and the event is
  returned, otherwise `next_attempt_at = now + delay`, where the delay is
  30 seconds doubled per earlier failure, capped at 30 minutes
  (`message.rs:Message::record_failure`, `retry_delay`).
- A message is expired when `now >= expires_at` (`Message::is_expired_at`).
- A template is parsed before its values are put in, and each value goes
  in as text, escaped in the HTML, so a value never adds a tag, a link or
  a placeholder (`writing.rs`; a property test holds it).
- `link` and `code` never in a subject, and `{{link}}` only as a link's
  destination (`notification.template_variable_required`).
- A sender's address is a dot-atom local part of at most 64 characters,
  `@`, and a domain of at least two labels, written in lowercase.
- `Template::from_key` and `MessageStatus::from_stored` return `Invalid`
  (`notification.unknown_template`, `notification.unknown_status`) for an
  unknown name.

## Side Effects

- None. `Message::enqueue` calls `MessageId::generate` for the identifier.

## Verification

- Run: `cargo test -p hodor-notification`
