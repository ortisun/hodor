# Write a tenant's messages

A tenant can write its own words for every message Hodor sends its people, the verification of an address, a password recovery, a code to sign in and the others, in each language its people read, and send them from an address on its own domain. Hodor writes every message as HTML with a plain text alternative, in the tenant's colors, and checks that nothing in a template can carry a script, an image or a link of its own ([a tenant's messages](../../architecture/contexts/notification.md#a-tenants-messages), [Decision 0132](../../decisions/0132-a-tenants-messages.md)).

> [!NOTE]
> Specified for Issue-188 and not built yet. Until it is, every tenant sends Hodor's built-in messages in plain text from the installation's address, and the requests on this page answer `404`.

![How a tenant's message is written and sent: Acme's administrator previews and saves a version of a template and the tenant's sender at the administration interface, which keeps them with Acme's templates, sender and messages; hodor-worker reads a message with the version chosen for its language and the sender, and hands it to the installation's mail relay outside Hodor, which delivers it to the person's mail server; the person's mail server reads Acme's DNS records to check the message](../../images/diagrams/notification-tenant-messages.svg)

1. You preview your version of a template. Hodor answers the subject, the HTML and the text, written with sample values.
2. You save the version, and name your sender. Hodor checks the version again, and that the sender's domain is one your tenant verified.
3. Hodor keeps both with your tenant's data.
4. When a message is due, the worker chooses the version for the person's language and reads your sender.
5. The worker hands the message to the installation's mail relay, from your address.
6. The relay signs the message for your domain and delivers it.
7. The person's mail server checks the message against the records your domain publishes.

## Before you begin

- A token whose role holds `messages:write` in your tenant, such as `tenant_administrator`; to read, `messages:read`, which `tenant_auditor` holds too.
- For your own address: a [verified domain](verify-a-domain.md), and an operator who allows tenant senders and set the relay up for your domain ([what the operator and the domain need](#what-the-operator-and-the-domain-need)).
- Your [brand](brand-a-tenant.md), if you want your name and colors in the messages: they come from it.

## To read what is sent today

```bash
curl -s http://localhost:8080/t/acme/api/v1/admin/message-templates/email_verification/en \
  -H "Authorization: Bearer <the token>"
```

The answer is your version, or Hodor's own when you have none, marked `"source": "built_in"`. Start from it. `GET /message-templates` lists every template, the variables each may use, the one each must use, and the languages written.

## To write a version

A version is a subject and a body for one template in one language. Write the body in a file, here `verification.pt-BR.md`:

```markdown
Olá,

Alguém, esperamos que você, criou uma conta em **{{tenant_name}}** com este endereço.

[Confirmar o endereço]({{link}})

O link funciona uma única vez e deixa de funcionar em {{expires_at}}.

Se não foi você, ignore esta mensagem.
```

Preview it first:

```bash
curl -s -X POST \
  "http://localhost:8080/t/acme/api/v1/admin/message-templates/email_verification/pt-BR:preview" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile body verification.pt-BR.md \
        '{subject: "Confirme seu endereço em {{tenant_name}}", body: $body}')"
```

The answer holds `subject`, `text` and `html`, written with sample values: your tenant's name, a link with the token `preview`, and moments one hour from now. Nothing is saved. Then save it with the same body, `PUT` in place of `POST` and without `:preview`. The answer is the version, `"source": "tenant"`, and the change is in your audit log as `notification.template_changed`.

From the command line, as Hodor itself:

```bash
hodor-cli tenant message-template --slug acme --template email_verification --language pt-BR \
  --subject 'Confirme seu endereço em {{tenant_name}}' --body verification.pt-BR.md --preview ./preview
hodor-cli tenant message-template --slug acme --template email_verification --language pt-BR \
  --subject 'Confirme seu endereço em {{tenant_name}}' --body verification.pt-BR.md
```

The first writes `subject.txt`, `message.html` and `message.txt` in `./preview` and saves nothing; open `message.html` in a browser. The second prints `email_verification pt-BR saved`.

In the console, **Messages** lists the templates. Open one in a language, write, choose **Preview**, read the subject, the HTML and the text beside the editor, then **Save**: it is enabled only once what is on the screen was previewed as it is.

To go back to Hodor's words, `DELETE` the version, `hodor-cli tenant message-template … --remove`, or **Remove** in the console.

### What a template may hold

| Write | To get |
|---|---|
| An empty line between paragraphs | Paragraphs |
| `# Words` or `## Words` | A heading |
| `*words*`, `**words**` | Emphasis, strong emphasis |
| `- item`, or `1. item`, one line each | A list, one level |
| `[Words]({{link}})` | A link to the message's link; alone in its paragraph, a button in your accent color |
| `{{tenant_name}}`, and the other variables of the template | The value |

Nothing else: no HTML, no image, no link to any other address, no code, table or quote, and no text with `://`, `www.` or `mailto:`, which mail clients would turn into links. A message's link always goes to Hodor. The full rules, and the variables of each template, are in [the template language](../../architecture/contexts/notification.md#the-template-language) and [what each template sees](../../architecture/contexts/notification.md#what-each-template-sees).

### Which language a person reads

A message is written in the person's language. Hodor tries, in order, the person's language, your [default language](brand-a-tenant.md), then English, and for each one your version in that exact language, then your version in the same language with another region, then Hodor's own, which exists in English and Brazilian Portuguese. So a person who reads `pt-PT` gets your `pt-BR` version first, and Hodor's `pt-BR` before your English. You may write in up to 10 languages, such as `es` or `fr-CA`, even ones the pages do not show.

## To send from your own address

```bash
curl -s -X PUT http://localhost:8080/t/acme/api/v1/admin/message-sender \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{ "display_name": "Acme", "address": "no-reply@acme.example" }'
```

```json
{
  "display_name": "Acme",
  "address": "no-reply@acme.example",
  "domain": "acme.example",
  "in_use": true,
  "not_in_use_because": null,
  "changed_at": "2026-12-06T10:00:00Z"
}
```

The domain after `@` must be one your tenant holds verified, exactly: a verified `acme.example` covers `no-reply@acme.example`, and `mail.acme.example` is verified apart. From the command line, `hodor-cli tenant message-sender --slug acme --display-name Acme --address no-reply@acme.example`; in the console, the sender's card on **Messages**.

`in_use` says whether messages go from it now. They go from the installation's address instead while your domain is not verified, `"not_in_use_because": "domain_not_verified"`, or while the installation does not allow tenant senders, `"not_allowed"`. Nothing is lost either way: messages keep going out, from the installation's address.

## What the operator and the domain need

Hodor hands your messages to the installation's mail relay, which sends them. A mail server that receives a message from `no-reply@acme.example` checks it against `acme.example`, so three things must be true.

1. **The operator allows tenant senders**: `HODOR_MAIL_TENANT_SENDERS=on` on the server and the worker.
2. **The relay sends for your domain.** The operator adds `acme.example` to the relay, or to the account `HODOR_SMTP_URL` signs in with, as a domain it sends for. A relay that does not know the domain refuses the messages, and the worker tries each again for hours before it gives up.
3. **Your domain publishes the relay's records.** The relay gives you their values:

| Record | Name | Value, for example | What it does |
|---|---|---|---|
| Sender Policy Framework (SPF) | `acme.example`, `TXT` | `v=spf1 include:<the relay's domain> -all` | Says the relay may send for `acme.example`. Hodor's envelope sender is your address, so this check is made against your domain |
| DomainKeys Identified Mail (DKIM) | `<selector>._domainkey.acme.example`, `TXT` or `CNAME` | What the relay gives, such as `v=DKIM1; k=rsa; p=MIIB…` | Publishes the key the relay signs your messages with. Hodor does not sign them |
| Domain-based Message Authentication, Reporting and Conformance (DMARC) | `_dmarc.acme.example`, `TXT` | `v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@acme.example` | Tells receiving servers what to do with a message from your domain that fails both checks, and where to send reports |

Start the policy of DMARC at `p=none` while you read its reports, then raise it to `p=quarantine` or `p=reject`. Hodor reads none of these records: send yourself a message, such as a recovery, and look at its headers for `spf=pass`, `dkim=pass` and `dmarc=pass`.

## Security

- **Nothing you write runs or loads.** Hodor writes the HTML; your words and every value are put in as text. There are no images, no style sheets, no scripts and nothing that reports a message opened.
- **Links go to Hodor.** The only link is the message's own, which Hodor writes.
- **Your address needs your domain.** A sender on a domain your tenant does not hold verified is refused, and stops being used the moment the domain is lost.
- **A broken version never stops a message.** A version Hodor cannot write when the message is due is replaced by Hodor's own in the same language.
- **Every change is recorded**: `notification.template_changed`, `notification.template_removed`, `notification.sender_changed` and `notification.sender_removed`, with who made it. The threat model's entries are Threat-Tenancy-28 to 27 and Threat-General-35 and 36 ([the threat model](../../security/threat-model.md#multi-tenancy)).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `422` `notification.template_invalid` | Something outside the template language: HTML, an image, a link to an address, code, a table, a deeper heading or list, or text with `://`, `www.` or `mailto:`. The detail names the line | Remove it, or write it as words |
| `422` `notification.template_variable_unknown` | A placeholder this template does not have, such as `{{code}}` in `email_verification` | Use only the variables `GET /message-templates` lists for the template |
| `422` `notification.template_variable_required` | The version leaves out the variable its message exists for, puts `{{link}}` outside a link, or puts `link` or `code` in the subject | Add `[Words]({{link}})` or `{{code}}` to the body |
| `422` `notification.language_invalid`, `409` `notification.too_many_languages` | A language not written like `es` or `pt-BR`, or an eleventh language | Write the tag as shown; remove a language's versions before adding another |
| `422` `notification.sender_domain_not_verified` | The domain after `@` is not one your tenant holds verified | [Verify the domain](verify-a-domain.md), or a subdomain apart, first |
| `409` `notification.tenant_senders_not_allowed` | The installation does not let tenants send from their own address | Ask the operator to set `HODOR_MAIL_TENANT_SENDERS=on` |
| Messages still come from the installation's address | `in_use` is `false`: the domain lost its verification, or the operator turned tenant senders off | Read `not_in_use_because` in `GET /message-sender` |
| Messages stopped arriving after the sender was set | The relay refuses your domain, or receiving servers reject messages that fail DMARC | Ask the operator for the relay's answer, kept as the message's last error; check the three records above |
| A person reads Hodor's words, not yours | No version of yours in the person's language, the same language, your default language or English comes first; or yours could not be written at delivery | Write a version in their language; `notification.message_sent` says `template_source` |

## Related

- [The notification context: a tenant's messages](../../architecture/contexts/notification.md#a-tenants-messages)
- [The administration interface: messages](../../api/admin-api.md#messages)
- [Verify a domain](verify-a-domain.md)
- [Brand a tenant](brand-a-tenant.md)
- [Decision 0132](../../decisions/0132-a-tenants-messages.md)
