# The patterns of AWS pages, written for Hodor's site

AWS guides are easy to read because every page follows a small number of patterns, always
the same way. These are the ones Hodor's pages use, with the Markdown that the site (MkDocs
with the Material theme, `site/mkdocs.yml`) renders for each.

## A page opens with what it is about

The first paragraph says, in two to four sentences, what the page covers and what the reader
will be able to do after it. No history, no "this page describes". An overview page then lists
its topics:

```markdown
# Applications and clients

An application is something people or programs use that asks Hodor who someone is or what
they may do. Each application has one or more clients, the identities it presents to Hodor's
endpoints. This guide shows how to register them, choose how they prove who they are, and
keep their secrets and keys current.

**Topics**

- [How applications and clients work](how-it-works.md)
- [Concepts](concepts.md)
- [Getting started: register a web application](getting-started.md)
- [Choosing how a client proves who it is](choose-client-authentication.md)
- [Security of applications and clients](security.md)
- [Quotas and limits](quotas.md)
- [Troubleshooting](troubleshooting.md)
```

## "What is" pages: features and use cases

After the opening paragraph:

1. `## Features of <capability>`: a definition list or bullets, each a feature in bold, one
   sentence on what it gives the reader, a link to the page that explains it.
2. `## Common uses`: three to six situations a reader recognises, each one sentence.
3. `## How to start`: one link to getting started, one to how it works.
4. `## Related capabilities`: links to the guides it is used with.

## "How it works" pages: one diagram, numbered steps

```markdown
## Signing a person in

![<what the diagram shows, naming every element>](../../images/diagrams/<name>.svg)

1. The person opens the application in a browser.
2. The application sends the person to Hodor's authorization endpoint with a PKCE challenge.
3. ...
```

The numbered list repeats every number of the diagram in order, one sentence each, the
subject named. After the list, details a reader needs to reason about the flow: what is
kept, for how long, what fails and how it is answered.

A long process is several sections, each with its own diagram and list, not one diagram with
twenty steps.

## Concepts pages: terms with exact meanings

A diagram of how the main terms relate (a tenant holds applications, an application holds
clients, …), then one `###` heading per term in the order a reader needs them, each with:

- one sentence that defines it,
- what it holds or does, and its limits,
- a link to the task pages that work with it and to its reference.

Terms used in the definitions are linked to their own heading. The glossary
(`docs/README.md` or the reference) links here; it does not repeat the definitions.

## Prerequisites

A task or getting-started page lists what must be true before the first step:

```markdown
## Before you begin

- A tenant, and an administrator of it ([create a tenant](../tenants/create-a-tenant.md)).
- `hodor-cli` 0.5.0 or later on a machine that reaches the database.
```

## Procedures: numbered, one action per step, each way under its own heading

Pages of `docs/` are read on GitHub as well as on the site, and GitHub does not draw the
theme's tabs. Where an AWS guide puts each way of doing a task in a tab, a page gives each
way (the administration console, the command line, the administration interface) its own
`####` heading, in that order, with the same steps:

````markdown
### To rotate a client's secret

#### With the administration console

1. Open **Applications**, then the application, then the client.
2. Choose **Rotate secret**.
3. Copy the secret now: it is shown once.

#### With hodor-cli

```bash
hodor-cli client rotate-secret --tenant acme --id <client-id> --keep-previous-days 7
```

```text
client_secret: hodor_cs_...
```

#### With the administration interface

```bash
curl -X POST https://<host>/admin/v1/tenants/acme/clients/<client-id>/secrets \
  -H "Authorization: Bearer <token>" -d '{"keep_previous_days": 7}'
```
````

Steps are orders ("Choose", "Run", "Copy"). Each step is one action. A step that has a result
the reader must check shows it. Interface labels are in bold, exactly as the console shows
them. Placeholders are `<in-angle-brackets>` and named after what goes there. Leave out a
heading for a way that does not exist yet, and say which issue builds it.

## Callouts

Use GitHub's alerts: GitHub draws them, and the site draws them as the theme's callouts
(the `github-callouts` extension). Sparingly, with the AWS meanings:

| Kind | Markdown | When |
|---|---|---|
| Note | `> [!NOTE]` | Something the reader should know that is not a step |
| Tip | `> [!TIP]` | A better way, a shortcut |
| Important | `> [!IMPORTANT]` | Something that, if missed, makes the task fail |
| Warning | `> [!WARNING]` | Something that loses data, locks people out or weakens security |

```markdown
> [!IMPORTANT]
> The secret is shown once. Hodor keeps only its hash.
```

At most two callouts in a row; a page full of them is a page whose text should say more.

## Examples

Examples are complete and real: a request with every header, the answer Hodor gives, the
commands with their output. JSON is formatted, secrets are shown as `hodor_cs_...`. An
example that cannot run as written is not an example.

## Tables

Settings, limits, errors and events are tables with a header row. Each row: the name in
code, its meaning, its default, whether it can be changed, and where.

## Troubleshooting pages

One `###` heading per symptom, written as the reader sees it ("The token endpoint answers
`invalid_client`"), then **Cause** and **Solution** paragraphs, or a table of
symptom, cause, solution when the entries are short.

## Quotas pages

A table: the limit, its default, its unit and period, whether an administrator or the
operator can change it, and how. Then how Hodor answers when a limit is reached.

## Security pages

Sections in this order, each linking to the threat model's entries:

1. Data protection (what is encrypted, hashed, never stored).
2. Who can do what (roles and permissions of the administration interface).
3. Logging and audit (the audit events of the capability).
4. Isolation between tenants.
5. What an administrator should do (a checklist).

## Related links

A page ends, before its history if it has one, with `## Related` listing the pages a reader
goes to next: the concepts, the reference, the decision records behind it.

## Words

Plain words, short sentences, present tense, active voice, a named subject. No "simply",
"just", "easily", "powerful", "seamless". One word for one thing across all pages: a
**tenant**, an **application**, a **client**, a **person** (not "user" when a human is meant,
"user" for the record), an **administrator**, an **operator**.
