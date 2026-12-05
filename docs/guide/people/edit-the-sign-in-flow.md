# Edit the sign-in flow

Change how the people of a tenant sign in: which steps they are asked, when a second factor is asked, which second factors they may choose among, and which other ways in they are offered. You write a version of the tenant's flow, check it, try it on people you name and on the tenant's real sign-ins without changing any, then publish it, and roll back if you must.

> [!NOTE]
> Specified for Issue-191 of Milestone 26, not built yet ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md)). Until it is built, every tenant runs the built-in flow, and the commands, routes and screens below do not exist.

## Before you begin

- An administrator whose role holds `flows:write`, which `tenant_administrator` holds; `flows:read` only, which the tenant auditor holds, to read the flow and its versions.
- For the administration interface, an access token of the administration interface ([the first administrator](../../api/admin-api.md#the-first-administrator)). A `POST` takes an `Idempotency-Key`; replacing a draft, publishing, rolling back and report-only **require** `If-Match` with the tag of the read ([the conventions](../../api/admin-conventions.md#changing-what-someone-else-changed)).
- For `hodor-cli`, a machine that reaches the tenant's database, with `HODOR_SECRET_KEYS` and the providers' settings as the server has them.
- What a flow is made of: steps, requirements, conditions, alternatives and substitutes, in [flows](../../architecture/contexts/authentication.md#flows).

## How editing works

![How an administrator edits a tenant's sign-in flow, between the administrator, the admin console, the administration interface and the tenant's flow versions and people with their factors](../../images/diagrams/authentication-flow-editing.svg)

1. You write a version in the console's editor: its steps, their conditions, its alternatives.
2. The console sends it to the administration interface as a draft.
3. The interface keeps the draft with the tenant's flow versions; its report, every error and warning, is worked out whenever it is asked for.
4. You ask for a simulation against a person and a context.
5. The console sends the cases to the interface.
6. The interface reads the person's means and groups, and answers what the version and the flow in force would each decide. Nothing is kept or sent.
7. You publish the version, with the tenant's slug typed after a sign-in of the last five minutes.
8. The console sends the publication with the tag of the flow it showed and the digest of the draft.
9. The interface checks every rule again, and that at least one administrator, you among them, could sign in under the version with the means you have now.
10. The interface makes the version final and in force, and records the publication. Sign-ins that start from then on run it; those already running finish on theirs.

A draft can be changed until it first runs, in report-only or in force; from then on it is final, and a change is a new version drafted from it.

![The states of a version: a Draft, changed under its tag or removed; Final once it is put in report-only; Final and in force once published; Final again when another version is published](../../images/diagrams/authentication-flow-version-states.svg)

## To draft a version

Start from the built-in flow, or from a version you have. This version asks a second factor only outside the office, lets the person choose a security key or the code of their application, and offers a passkey and a code by email instead of the password:

```json
{
  "description": "A second factor outside the office, and a choice of it",
  "minimum_assurance": "single_factor",
  "steps": [
    { "authenticator": "identifier", "requirement": "required" },
    { "authenticator": "password", "requirement": "required" },
    { "key": "second_factor", "choice": ["webauthn", "totp"], "requirement": "conditional",
      "condition": { "all": [ { "fact": "stronger_assurance_needed" },
                              { "not": { "address_in": ["203.0.113.0/24"] } } ] },
      "substitutes": ["recovery_code"] },
    { "authenticator": "enrollment", "requirement": "conditional",
      "condition": { "fact": "assurance_not_reached" } }
  ],
  "alternatives": [ { "authenticator": "passkey" }, { "authenticator": "email_code" } ]
}
```

Write the condition of a choice as `stronger_assurance_needed`, as above, rather than `multi_factor_not_reached`: then, when an application asks for a phishing-resistant sign-in of a person who proved a code earlier, the choice is still performed and offers the security key alone.

> [!IMPORTANT]
> The tenant's [second factor policy](set-the-policies-for-people.md) still applies whatever the flow says. Under a policy that requires a second factor, a person the office's addresses let through without one is not signed in: keep the `enrollment` step, or turn the policy off and rely on the flow.

#### With the administration console

1. Under **Access**, choose **Sign-in flow**.
2. Choose **Draft from the built-in flow**, or open a version and choose **Draft from this version**.
3. Fill in the **Description** and choose the **Minimum assurance**.
4. Under **Steps**, choose **Add a step** and pick **A choice of second factors**; name it `second_factor` and tick **Security key** and **Authenticator application**.
5. Set its **Requirement** to **Conditional**, then build the condition: **All of**, the fact **A stronger assurance is needed**, and **Not**, **The address is in** with `203.0.113.0/24`.
6. Add **Recovery code** under **Substitutes**, and move the step above **Enrollment** with **Move up**.
7. Under **Alternatives**, keep **Passkey** and **Code by email**, and remove the others.
8. Choose **Save the draft**. Each problem of the report appears on its step's card.

#### With hodor-cli

```bash
hodor-cli flow built-in --tenant acme > flow.json
# edit flow.json
hodor-cli flow draft --tenant acme --file flow.json
```

```text
5	draft	valid	0 errors	1 warning
warning	-	administrators_locked_out	2 administrators could not sign in under this version
```

`hodor-cli flow change --tenant acme --version 5 --file flow.json` replaces the draft; `hodor-cli flow get --tenant acme --version 5` prints it with its report.

#### With the administration interface

```bash
curl -s -X POST https://<host>/t/acme/api/v1/admin/flow/versions \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" -d "{\"document\": $(cat flow.json)}"
```

The answer is `201` with the version, `"state": "draft"`, and its tag in `ETag`. `GET /flow/versions/5/report` answers its report. To change it, send `PUT /flow/versions/5` with the whole document and `If-Match: "<the tag>"`.

## To read the report

A version is checked against the installation and the tenant as they are when you ask. Errors stop it from being published or put in report-only; warnings do not.

| Code | What to do |
|---|---|
| `not_offered` | The step names a method the installation does not offer, or that the tenant turned off. Turn it on, such as [email sign-in](set-the-policies-for-people.md), or remove the step |
| `duplicate_authenticator` | An authenticator appears twice. Keep it once: in a step, an alternative or a choice |
| `never_performed` | No sign-in can reach the step. Look at its condition: `multi_factor_not_reached` after steps that are multi-factor by themselves never holds |
| `minimum_not_reached` | The required steps, or an alternative, do not reach the minimum assurance. Lower the minimum, or require more |
| `choice_invalid`, `condition_invalid`, `too_large` | The message names what to change |
| `administrators_locked_out` (warning) | These administrators could not sign in under the version with what they have now. Have them add what it asks, such as a security key, before you publish |

Every code is in [checking a version](../../architecture/contexts/authentication.md#checking-a-version).

## To simulate a version

A simulation answers what the version and the flow in force would decide for a person in a context, and changes nothing: no sign-in starts, no code is sent, no attempt is counted. Naming a real person is recorded in the audit log.

```json
{
  "cases": [
    { "person": { "user_id": "0193f1c2-…" },
      "context": { "address": "198.51.100.7", "acr_values": "urn:hodor:acr:mfa" } },
    { "person": { "means": ["password", "totp", "webauthn"], "groups": [] },
      "context": { "address": "203.0.113.20" } }
  ]
}
```

#### With the administration console

1. On the version's page, choose **Simulate**.
2. For each case, choose a **Person** by name, or **Describe a person** by the means they have; then the **Application**, the **Address**, the **Levels asked for** and whether it is a **Step-up**.
3. Choose **Simulate**. Each case shows **This version** and **In force** side by side: the steps performed and passed over, and why; the options of a choice; whether the sign-in completes, and at which level.

#### With hodor-cli

```bash
hodor-cli flow simulate --tenant acme --version 5 --cases cases.json
```

```text
0	differs	this version: password webauthn → completes urn:hodor:acr:mfa	in force: password → completes urn:hodor:acr:single-factor
1	same	this version: password → completes urn:hodor:acr:single-factor	in force: password → completes urn:hodor:acr:single-factor
```

#### With the administration interface

```bash
curl -s -X POST https://<host>/t/acme/api/v1/admin/flow/versions/5/simulations \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" -d @cases.json
```

The answer is `200` with one result a case, as [simulating](../../api/admin-api.md#simulating) shows.

## To run a version in report-only

Report-only runs a version beside the flow in force on the tenant's real sign-ins for 1 to 30 days, and records what it would have asked of each person who signed in, next to what they were asked. It never changes a sign-in. Starting it makes the version final.

![How report-only records what a version would have decided, between the person's browser, the sign-in engine, the administration interface and the tenant's flow versions and report-only records](../../images/diagrams/authentication-flow-report-only.svg)

1. A person starts a sign-in.
2. The engine reads the version in force, and starts the sign-in on it.
3. The person answers the steps of the version in force, and only those.
4. The sign-in completes or fails, and the browser gets its answer.
5. Only then does the engine work out what the version in report-only would have asked, and record it.
6. You ask for the records and their summary.
7. The administration interface reads them from the tenant's records.

#### With the administration console

1. On the version's page, choose **Run in report-only**.
2. Choose the number of **Days**, 7 unless changed, and confirm the dialog.
3. On the **Sign-in flow** screen, read the summary: how many sign-ins the version would have treated the **Same**, asked **More**, asked **Less**, asked **Otherwise**, or **Could not complete**. Filter the records by comparison or application to see whom.
4. Choose **End report-only** to stop before its days are over.

#### With hodor-cli

```bash
hodor-cli flow report-only start --tenant acme --version 5 --days 7
hodor-cli flow report-only results --tenant acme --comparison cannot_complete
```

```text
version 5 beside version 4	same 1610	asks_more 190	asks_less 24	asks_otherwise 6	cannot_complete 2
2026-12-05T10:14:52Z	0193f1d9-…	0193f3a0-…	asked password	would ask password webauthn	cannot_complete
```

#### With the administration interface

Read `GET /flow` and keep its `ETag`, then:

```bash
curl -s -X PUT https://<host>/t/acme/api/v1/admin/flow/report-only \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag of the flow>"' -d '{"version": 5, "days": 7}'
```

`GET /flow/report-only/results?filter[comparison]=cannot_complete` answers the records with the summary. `DELETE /flow/report-only`, with the same `If-Match`, ends it.

> [!TIP]
> A person counted under `cannot_complete` would not have been signed in: usually someone who lacks a factor the version asks. Ask them to add one before you publish.

## To publish a version

Publishing checks every rule again, and that at least one administrator who can edit the flow, you among them, could sign in under the version. Every sign-in that starts from then on runs it.

#### With the administration console

1. On the version's page, choose **Publish**.
2. Read the warnings and the administrators who could not sign in.
3. Type the tenant's slug and choose **Publish**. If you signed in more than five minutes ago, the console asks you to prove who you are first.

#### With hodor-cli

```bash
hodor-cli flow publish --tenant acme --version 5
```

```text
in force	5	previous 4	2026-12-05T18:02:40Z
```

#### With the administration interface

```bash
curl -s -X POST "https://<host>/t/acme/api/v1/admin/flow/versions/5:publish" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag of the flow>"' -H "Idempotency-Key: $(uuidgen)" \
  -d '{"digest": "<the digest of version 5 as read>"}'
```

> [!WARNING]
> A version can ask for something many people do not have yet. Run it in report-only first and read who would not complete it.

## To roll back

A rollback puts back the version in force before the current one, or an earlier one you name, or the built-in flow. It is recorded as a publication.

#### With the administration console

1. On the **Sign-in flow** screen, choose **Roll back**. The dialog names the version that will be in force again; choose another, or **Built-in flow**, if you need.
2. Type the tenant's slug and confirm.

#### With hodor-cli

```bash
hodor-cli flow rollback --tenant acme
hodor-cli flow rollback --tenant acme --version built-in
```

The second form needs no sign-in and no administrator who could sign in: it is how an operator brings a tenant back when nobody can sign in to its console. With `hodor-cli admin bootstrap`, an operator also gets an access token without signing in.

#### With the administration interface

```bash
curl -s -X POST "https://<host>/t/acme/api/v1/admin/flow:rollback" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag of the flow>"' -H "Idempotency-Key: $(uuidgen)" -d '{}'
```

## What changes

A draft, a report and a simulation change nothing a person sees. Report-only records what a version would decide and changes no sign-in. Publishing and rolling back change the flow of every sign-in that starts afterwards; sign-ins already running finish on their version. The audit log records `authentication.flow_version_drafted`, `authentication.flow_version_changed`, `authentication.flow_version_removed`, `authentication.flow_simulated` when a real person was named, `authentication.flow_report_only_started` and `authentication.flow_report_only_ended`, and `authentication.flow_published`, with whether it was a rollback. No event carries the document.

## Related

- [Editing a tenant's flow](../../architecture/contexts/authentication.md#editing-a-tenants-flow): versions, checks, simulation, report-only and the check against locking out
- [Choosing among second factors](../../architecture/contexts/authentication.md#choosing-among-second-factors)
- [The sign-in flow in the administration interface](../../api/admin-api.md#the-sign-in-flow)
- [The flow editor](../../architecture/admin-console.md#the-flow-editor) of the console
- [Set the tenant's policies for people](set-the-policies-for-people.md)
- [Decision 0135](../../decisions/0135-editing-sign-in-flows.md)
