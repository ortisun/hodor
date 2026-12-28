# Decision 0132: A tenant writes its messages per template and language in a small part of Markdown with placeholders, from which Hodor writes the HTML and its text alternative; a link goes only where Hodor's own value points; a preview shows a message before it is saved; and a tenant sends from an address on a domain it verified, once the operator allows it, falling back to Hodor's templates and address

Status: Accepted (by the project owner's coordinator on 2026-12-05: only the console asks for a preview before saving; previewing needs `messages:write`; no logo in messages, no check of the domain's SPF, DKIM and DMARC records, no Reply-To and no fallback to the installation's address when the relay refuses a tenant's sender, in this issue). It builds Issue-188 of [Milestone 25](../product/epics.md#milestone-25-tenants-of-their-own), the second part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the verified domains of [Decision 0123](0123-verified-domains.md) and the brand of [Decision 0129](0129-a-tenants-brand.md).

## Context

Requirement-Notification-01 asks for email with templates per tenant and language. Until now every tenant sends the same fourteen messages, Hodor's built-in templates in English and Brazilian Portuguese, in plain text, from the one address of the installation, `HODOR_MAIL_FROM` ([the notification context](../architecture/contexts/notification.md#templates)). A tenant that brands its pages ([Decision 0129](0129-a-tenants-brand.md)) still sends its people messages that name it only by its display name and come from an address that is not its own.

The epics ask for templates per tenant and language, HTML with a text alternative, previewed before they are saved, and a sender address per tenant on a verified domain, with what the installation's mail relay needs written down. Their acceptance: a template that refers to a value it may not see is refused; a link in a message is always Hodor's; a sender on a domain not verified is refused.

A message is not a page. It is read in a mail client Hodor does not control, long after it was sent, and the person who reads it decides from it whether to follow a link that is as good as a password. Building templates raised these questions:

- **What a tenant may write.** HTML written by a tenant could carry a script, a form, an image from its own site that tells it when each message is opened, or a link that looks like the verification link and goes elsewhere. A sanitizer of HTML is a parser of a language that keeps growing, and its failures reach every person of the tenant.
- **What a template may read.** A template language with logic, loops, filters or access to an object can read more than its message needs: another variable, a setting, a secret.
- **Where values go.** The name of an application and of an organization are written by administrators and, for a client that registered itself, by anyone ([Threat-OpenID-70](../security/threat-model.md#openid-certification-profiles)). Put into HTML or Markdown before it is read, such a value becomes markup or a link.
- **How a preview is shown safely.** The console's Content Security Policy allows no inline style, and HTML for mail clients is written with inline style.
- **Whose address a message comes from.** A tenant that could name any sender would send as another tenant, as the installation or as a bank, from the installation's relay and with its reputation.
- **What happens when it breaks.** A verification, a recovery or a sign-in code that is not sent locks a person out. A template that fails, or a sender whose domain was lost, must not stop the message.

## Decision

### Templates per tenant and language

- **A tenant may write its own version of each of the templates of email**, sixteen since Issue-190 added the two about a phone number, in any language; a text message keeps Hodor's own words. It writes one version per template and language. A version is a subject and a body. What it does not write is sent as Hodor writes it.
- **A language is a tag** of a language of two or three lowercase letters, optionally followed by a hyphen and a region of two uppercase letters: `en`, `pt-BR`, `es`, `fr-CA`. It is written in this form when saved. A tenant writes in at most 10 languages.
- **Which version a message is written with** is chosen when it is delivered, from the message's language, then the tenant's default language ([the brand](0129-a-tenants-brand.md#the-message-the-name-and-the-language)), then English. For each of these languages in turn: the tenant's version in exactly that tag; then the tenant's version in the same language with another region or none, the one without a region first, then by tag; then Hodor's own in that language, which exists in English and Brazilian Portuguese. The first found is used. A person who asked for `pt-PT` reads the tenant's `pt-BR` before Hodor's, and Hodor's `pt-BR` before the tenant's English: the language matters more than whose words they are.
- **Hodor's own templates are written in the same language** as a tenant's, and every message, a tenant's or Hodor's, is sent as HTML with its text alternative. The text alternative of Hodor's own is the plain text sent today.

### The template language: a small part of Markdown, with placeholders

- **A subject is one line of text** with placeholders, 1 to 200 characters.
- **A body is written in a small part of CommonMark**, 1 to 10,000 characters: paragraphs; headings of the first and second level, `#` and `##`; emphasis, `*words*`, and strong emphasis, `**words**`; one level of bulleted or numbered list; and links whose destination is the message's link, `[Confirm your address]({{link}})`. A paragraph that holds only a link is drawn as a button. At most 5 links.
- **Everything else is refused when it is saved**, naming its line: HTML of any kind, an image, a link to anything but `{{link}}`, an address between angle brackets, a link reference definition, code, a block quote, a table, a thematic break, a heading of the third level or more, a list inside a list, a control character other than a line break, and text that holds `://`, `www.` or `mailto:`, which mail clients turn into links.
- **A placeholder is `{{name}}`**, with spaces allowed inside the braces. It names one of the variables of the template's message ([what each template sees](../architecture/contexts/notification.md#what-each-template-sees)), and nothing else: there are no conditions, loops, filters, includes or expressions, so a template can read nothing but the values of its message.
- **A template that refers to a value it may not see is refused**, with `notification.template_variable_unknown` naming it. A template that leaves out the variable its message exists for is refused with `notification.template_variable_required`: `link` in a message that carries one, `code` in `sign_in_code`, `due_at` in `account_deletion_requested` and `alert` in `security_alert`. `link` is allowed only as the destination of a link, and neither `link` nor `code` in a subject.

### Hodor writes the HTML and the text, and inserts values after reading the template

- **The template is read first, then filled.** The subject and the body are parsed with their placeholders as they are; each value is put where its placeholder was, as text. A value is never read as Markdown or HTML: an application named `**[Pay](https://example.net)**` is shown as those characters.
- **The HTML is Hodor's.** From the parsed body Hodor writes a document of its own layout: one column at most 600 pixels wide on a white background, the tenant's name at the top, the body, the tenant's name again at the end. Every value and every word of the tenant is escaped as HTML. The colors are the light appearance of the tenant's [theme](0129-a-tenants-brand.md#the-theme-is-colors-and-hodor-writes-the-style-sheet), `accent` and `text_on_accent` for a button and `accent_text` for a link, already checked against white for level AA, or Hodor's own. The style is written by Hodor in `style` attributes, from colors it formats itself.
- **No remote content, no script, no tracking.** The HTML holds no image, no style sheet, font or frame from anywhere, no script, no form, and nothing that tells anyone that a message was opened. Its only addresses are the message's link.
- **The text alternative is written from the same parse**: headings and paragraphs as lines, emphasis dropped, lists as `-` and `1.`, a link as its words followed by its address on a line of its own. Values are inserted as they are, and a value with a line break is refused, as today.
- **A message is sent as `multipart/alternative`**, the text first and the HTML second, both UTF-8, with `Auto-Submitted: auto-generated`.

### A link is always Hodor's

The destination of every link in a message is the value of `link`, which the context that asked for the message wrote from the installation's address: the tenant's words can name no address, and text that a mail client would turn into one is refused. With the size limits above, a message stays well below the size at which common mail clients cut it.

### Previewed before it is saved

- **A preview** is asked with a subject and a body that are not saved, and is answered with the subject, the HTML and the text, written with sample values: the tenant's name, an application and an organization named `Example`, the moments one hour from now, the code `123456` and a link to the tenant's account page whose token is `preview`. It is refused for every reason saving is.
- **The console shows the preview before it saves.** Its **Save** is enabled only once the subject and the body on the screen were previewed as they are. The administration interface and `hodor-cli` offer the same preview and do not require it.
- **The console shows the HTML in a frame of its own.** The preview is kept for five minutes, for the person who asked, in `notification.message_preview`, and served at `GET /console/api/message-previews/{preview_id}` as `text/html` with the policy `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox`, `nosniff`, `Cache-Control: no-store` and `Cross-Origin-Resource-Policy: same-origin`. The console shows it in an `iframe` with an empty `sandbox` attribute, and its own policy gains `frame-src 'self'`. Inline style is allowed in that answer alone, which runs no script and has an origin of its own. The cleanup removes previews when they expire, as the kind `message_previews`.

### The sender

- **A tenant may name one sender**: a display name of 1 to 100 characters without control characters, and an address whose local part is 1 to 64 characters of the dot-atom form, in ASCII, and whose domain is one of the tenant's [verified domains](0123-verified-domains.md), exactly: a verified `example.com` covers `no-reply@example.com`, not `no-reply@mail.example.com`, which is verified apart.
- **A sender on a domain the tenant does not hold verified is refused** with `notification.sender_domain_not_verified`, the same whether another tenant holds it or nobody does.
- **The operator allows it.** `HODOR_MAIL_TENANT_SENDERS`, `off` unless set to `on`, on the server and the worker. While it is `off`, a sender is refused with `notification.tenant_senders_not_allowed`, and a sender kept from before is not used. An installation's relay that may not send for its tenants' domains would refuse every message, and a refused message is tried for hours before it fails ([what a message is](../architecture/contexts/notification.md#what-a-message-is)).
- **It is checked again at every delivery.** The worker uses the tenant's sender only while `HODOR_MAIL_TENANT_SENDERS` is `on` and the tenant holds its domain `verified` or `failing`. Otherwise the message goes from `HODOR_MAIL_FROM`, as it does without a sender: a domain lost, released or taken by another tenant never stops a message, and never lets one go from that domain.
- **Without a sender of its own, a tenant's messages come from `HODOR_MAIL_FROM` as it is**, its display name included. Putting the tenant's name before the installation's address would let any tenant speak under the installation's domain.
- **The envelope sender is the sender's address**, and Hodor does not sign messages. The operator's relay signs them with DomainKeys Identified Mail (DKIM) for the tenant's domain, and the tenant publishes what the relay asks: the relay in its Sender Policy Framework (SPF) record, the relay's keys under `_domainkey`, and a policy of Domain-based Message Authentication, Reporting and Conformance (DMARC) at `_dmarc`. The guide [write a tenant's messages](../guide/tenants/write-a-tenants-messages.md#what-the-operator-and-the-domain-need) writes it down. Hodor checks none of these records.
- **No `Reply-To`**: a reply goes to the sender's address.

### What a delivery falls back to

- **A tenant's template that cannot be written** at delivery, because a rule of a later version refuses what was saved before, is replaced by Hodor's own in the same language, and the worker logs it with the tenant and the template. A tenant's template never stops a message.
- `notification.message_sent` says which was used: `template_source`, `tenant` or `built_in`; `language`, the tag of the version used; and `sender`, `tenant` or `installation`. It never carries the recipient or a value, as before.

### Rights, surfaces and events

- Two new permissions: `messages:read`, which the tenant auditor holds, and `messages:write`, which a preview needs too: it is a step of writing.
- The administration interface: `GET /message-templates`, every template with its variables and the languages written; `GET`, `PUT` and `DELETE /message-templates/{template}/{language}`; `POST /message-templates/{template}/{language}:preview`; `GET`, `PUT` and `DELETE /message-sender`. Reading a version the tenant did not write answers Hodor's own, marked `built_in`, so that an administrator starts from what is sent.
- `hodor-cli tenant message-template` reads, writes, previews and removes a version; `hodor-cli tenant message-sender` reads, sets and removes the sender.
- The console's screen **Messages**: each template with its languages, an editor of the subject and the body beside the preview, and the sender in a card.
- Events, in the tenant's audit log: `notification.template_changed`, with the template, the language, the subject and the body; `notification.template_removed`, with the template and the language; `notification.sender_changed`, with the display name and the address; `notification.sender_removed`. A preview records nothing: it changes nothing.

### Storage

- `notification.message_template` and `notification.message_preview` (migration 0194), and `notification.message_sender` (migration 0195), tenant tables under row-level security.

## Consequences

- Nothing a tenant writes reaches a mail client as markup: Hodor writes every tag and every style, and the words and values are escaped. A mail client that runs scripts or loads images learns nothing from a tenant's message that it would not from Hodor's.
- A tenant can change every word of a message, its order and its emphasis, but not its layout, its fonts or where its link goes. A tenant that wants a newsletter's design uses a product made for newsletters.
- Every message of every tenant becomes HTML with a text alternative, Hodor's own included. A person whose mail client shows only text reads what they read today.
- A message's language falls back to the tenant's default language before English, where it fell back to English alone.
- A tenant's own address needs three parties: the tenant proves the domain, the operator allows tenant senders and sets the relay up for the domain, and the tenant publishes the relay's records. Until all three are done, messages keep coming from the installation's address, or are refused by the relay and tried again; the guide says how to tell which.
- The display name of a sender is what the tenant says, as its brand is: a tenant on a shared installation can call its sender "Example Bank". The address is on a domain it proved. This is written as a residual risk of the threat model, beside the brand's.
- The worker reads, at each delivery, the tenant's version, its brand and its sender, in the tenant's unit of work: three small reads more for each message.
- One more table under the cleanup, and one answer of the console with a policy of its own.

## Alternatives considered

- **HTML written by the tenant, through a sanitizer that keeps a list of allowed elements and attributes.** Set aside: it is the most familiar, and the riskiest. A sanitizer is a parser of HTML and CSS whose every failure is a script, a tracking image or a false link in every person's mailbox; a link's destination would have to be checked inside markup; and the text alternative would be a second template to keep in step with the first. Markdown is written by administrators without training, and Hodor writes both forms from it.
- **A template engine with logic**, such as Handlebars, Liquid or MiniJinja in a sandbox. Set aside: conditions and filters need a sandbox whose limits are the engine's, not Hodor's, and a message needs none of them.
- **Values inserted before the template is read.** Set aside: a value would become markup or a link. Reading first and filling after is the rule that makes the name of a registered client harmless.
- **Images, the tenant's logo included.** Set aside for now: an image at an address is a tracking pixel, and an attached image is a part of the message more to write and test. The logo is already a PNG Hodor wrote ([Decision 0129](0129-a-tenants-brand.md#the-logo-is-a-png-that-hodor-writes-again)); attaching it is a later change under the same rules.
- **The preview shown inline in the console**, from the answer of the preview. Set aside: the console's policy refuses inline style, and allowing it for the console would weaken the policy of every screen to show one frame.
- **A sender at any address, checked by the relay alone.** Set aside: the relay of an installation may send for every domain it was set up for, another tenant's included. The verified domain is the proof Hodor already has.
- **Hodor signing messages with DKIM itself**, with a key per tenant in the keys context. Set aside for now: every relay of transactional mail signs for the domains it sends for, and a key of Hodor's would add a key set to rotate and publish per tenant for what the relay already does.
- **A relay per tenant**, with its own address and credentials. Set aside: one installation's relay is what `HODOR_SMTP_URL` is, and a tenant's relay credentials would be one more secret per tenant. A tenant's own relay is not in Milestone 25.
- **Using the tenant's name before the installation's address** when it has no sender. Set aside: the installation's domain would speak for every tenant's name.
- **Choosing the version when the message is enqueued.** Set aside: rendering is the worker's, at delivery, and a template saved after a message was asked for and before it was sent is the one an administrator expects.
