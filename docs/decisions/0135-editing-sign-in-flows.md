# Decision 0135: A tenant edits its one sign-in flow as numbered versions, a draft changed under its tag and frozen once it runs; a version is checked by every rule before it is published, simulated against a person and a context without anything happening, and run in report-only beside the flow in force; publishing never leaves the tenant without an administrator who can sign in, and a rollback publishes the version before

Status: Accepted (by the project owner's coordinator on 2026-12-05: the built-in flow keeps the security key first and offers no choice; no flow made only of alternatives in this issue; a method a tenant turns off while its flow uses it becomes a finding of the security posture; the lockout check asks for one administrator besides the publisher; simulating a real person needs `flows:write` and is audited; at most 500 versions a tenant). It specifies Issue-191 of [Milestone 26](../product/epics.md#milestone-26-adaptive-authentication), Requirement-Authentication-06 and Requirement-Authentication-11, the third part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)). It builds on [Decision 0013](0013-auth-flow-as-data.md), which made every sign-in the execution of a flow stored as data, and on [Decision 0039](0039-enrolling-during-a-sign-in.md), whose enrollment step any flow may keep.

## Context

Every sign-in already runs through one engine that interprets a flow ([the authentication context](../architecture/contexts/authentication.md#flows)). What does not exist is a way for a tenant to change it:

- **There is one flow, the installation's.** The server builds it in code when it starts (`apps/hodor-server/src/main.rs`): `identifier` and `password`, required; `webauthn`, conditional on a stronger assurance being needed, with `recovery_code` as its substitute; `totp`, conditional on multi-factor not being reached, only when the installation can keep secrets; `enrollment`, conditional on the assurance not being reached; and the alternatives `passkey`, `email_code`, `email_link` and, when providers exist, `external`. Every tenant runs it. It lives in memory and nowhere in the database.
- **A transaction names its flow** by `flow_name` and `flow_version`, `sign-in` and `1` for every one, so that a running sign-in finishes on the version it started with. Nothing ever needed a second version.
- **The engine validates a flow** (`FlowEngine::validate`) and stops at the first broken rule. The rules are those of [what makes a flow valid](../architecture/contexts/authentication.md#what-makes-a-flow-valid): steps that identify come first and are required, steps that are not required come after every required one and prove a factor, the required steps reach the minimum assurance, an alternative identifies and proves at once, a substitute stands only for a step that is not required.
- **Conditions are a closed set** of three facts, all about the assurance reached so far: `assurance_not_reached`, `multi_factor_not_reached` and `stronger_assurance_needed`. Decision 0013 named others it would accept later: the client, the requested `acr`, the person's attributes, risk.
- **What the sign-in must reach** is checked at completion, apart from the flow: the highest of the flow's minimum, the tenant's [second factor policy](../architecture/contexts/tenant.md#authentication-policy) and the level an application asked for with `acr_values`. A [step-up](../architecture/contexts/authentication.md#step-up) starts at the first required step whose method the session does not carry, and is not started when what it demands cannot be reached with the means the person has.
- **The console's own step-up**, before an action of level 2 and above, runs through the same flow ([recent authentication](../architecture/admin-console.md#recent-authentication)), and a tenant may require that an [administrator session](../architecture/admin-console.md#administrator-sessions) start only on a phishing-resistant sign-in.
- **A person with both a security key and an authenticator application** is asked for the key, which comes first, and cannot choose the code instead ([not built yet](../architecture/contexts/authentication.md#not-built-yet)).

Issue-191 asks for the interface that edits flows: versions, validation, simulation against a person and a context, a report-only mode that records what a draft would have decided on live sign-ins, publication and rollback, a choice among several second factors at one step, and form-based editing in the console. Its acceptance: a flow that cannot end, or that could sign someone in without a first factor, cannot be published; report-only never changes a sign-in; a rollback restores the version before. The visual canvas of Issue-220 comes later and must be a client of the same interface, publishing nothing it would refuse. Issue-192 adds risk signals as conditions of flows and needs a place to put them.

What had to be decided: how many flows a tenant has and how a sign-in finds its own; what a version is and when it may change; what makes a version invalid beyond today's rules; what a simulation takes and answers, and how it guarantees that nothing happens; what report-only records and how it guarantees it changes no sign-in; how a tenant is kept from locking out the people who could repair its flow; and what the console, the administration interface and `hodor-cli` offer.

## Decision

### One flow a tenant, which every sign-in of the tenant runs

- **A tenant has one sign-in flow.** Every sign-in, step-up and console step-up of the tenant runs it. What differs between applications is written as a [condition](#conditions-read-the-sign-in-and-the-person) on the sign-in's application, not as a second flow.
- **Until a tenant publishes a version, the built-in flow is in force**: the installation's, as the server builds it today. `GET /flow/built-in` shows it as a document, so that a tenant starts from it.
- **The version in force is read when a sign-in starts**, from one row of the tenant, on every server: a publication applies to the sign-ins that start after it. A running sign-in finishes on the version it started with: the transaction names it, `built-in` or `tenant` and the number (migration 0200 renames the `sign-in` of rows written before to `built-in`). A version's document never changes once it can run, so servers keep documents in memory by tenant and number.

### The document of a version

A version is a JSON document: its description, its minimum assurance, its steps in order and its alternatives.

```json
{
  "description": "A second factor outside the office, and a choice of it",
  "minimum_assurance": "single_factor",
  "steps": [
    { "authenticator": "identifier", "requirement": "required" },
    { "authenticator": "password", "requirement": "required" },
    { "key": "second_factor", "choice": ["webauthn", "totp"],
      "requirement": "conditional",
      "condition": { "all": [ { "fact": "stronger_assurance_needed" },
                              { "not": { "address_in": ["203.0.113.0/24"] } } ] },
      "substitutes": ["recovery_code"] },
    { "authenticator": "enrollment", "requirement": "conditional",
      "condition": { "fact": "assurance_not_reached" } }
  ],
  "alternatives": [ { "authenticator": "passkey" }, { "authenticator": "email_code" } ]
}
```

- **A step is keyed by its authenticator's kind**, so that the interaction interface, its routes `/interaction/sign-in/steps/{kind}` and the pages work unchanged for any flow. **An authenticator appears at most once** in a flow: as a step, an alternative or an option of one choice. Substitutes are the exception: `recovery_code` may stand for several steps.
- **A choice is a step whose `choice` lists two to five authenticators**, under a key the tenant names, 1 to 32 characters of lowercase letters, digits and `_`, which is no authenticator's kind. It is never required. Each option proves a factor and establishes nobody. The step is performed when its condition holds and the person has the means for at least one option. **The options offered** are those the person has the means for and with which the sign-in can still reach what it must reach, counting the methods satisfied and carried and those of the later steps the person has the means for: the rule by which a step-up decides it can be reached. The person answers one of them, submitted under its own kind as a substitute is; the method recorded is the option's; a rejection of any option is a rejection of the step; the person may change option until the step is satisfied, and a challenge asked for one option is replaced by a challenge asked for another. The answers of the interaction interface carry `options` for a choice, and the sign-in page offers them in the flow's order.
- **The built-in flow is unchanged.** A person with a security key is still asked for it; a tenant that wants the choice writes it.

### Conditions read the sign-in and the person

A condition is still a closed expression, not a language (Decision 0013). To the three facts about assurance it adds what Issue-191 can read, and the combinations Issue-192's demonstration needs (a second factor only from a new device **or** a new country):

| Condition | Holds when |
|---|---|
| `{ "fact": "assurance_not_reached" }`, `"multi_factor_not_reached"`, `"stronger_assurance_needed"` | As today |
| `{ "fact": "step_up" }` | The sign-in is a step-up |
| `{ "application_in": ["<application identifier>", …] }` | The sign-in's application is one of these, 1 to 20 of the tenant's |
| `{ "address_in": ["<range>", …] }` | The address the sign-in came from, [as the server reads it](../api/api-spec.md#the-client-address), is in one of these ranges written as CIDR, 1 to 20 |
| `{ "member_of": ["<group identifier>", …] }` | The person is a member of one of these groups, 1 to 20 of the tenant's, directly or through a group inside it |
| `{ "all": [ … ] }`, `{ "any": [ … ] }`, `{ "not": … }` | All of them, any of them, not it |

A condition is read when the sign-in reaches its step, from what is known then, as today. It is written only on a conditional step, and every conditional step has one. Issue-192 adds its signals to the same table.

### Versions: drafts, final versions, publications

- **Versions are numbered** 1, 2, 3… within the tenant, never reused. A version is a `draft` or `final`.
- **A draft is changed only under its tag.** `PUT /flow/versions/{number}` replaces its document and **requires** `If-Match` with the tag of its read: two administrators editing the same draft never overwrite each other ([the conventions](../api/admin-conventions.md#changing-what-someone-else-changed)). A draft may be removed. A tenant holds at most 20 drafts.
- **A version becomes final, for good, the first time it runs**: when it is published or put in report-only. A final version is never changed or removed; editing it means drafting a new version from it (`{"from": 3}`, or `{"from": "built-in"}`). A tenant holds at most 500 versions.
- **The flow in force is one resource**, `GET /flow`, with its tag: the version in force, or `built-in`, the version in report-only, and the latest publication. **Publishing, rolling back and starting or stopping report-only require `If-Match` with the tag of `/flow`**, so that nobody publishes over a publication they did not see. Publishing also names the digest of the draft it read, `{"digest": "…"}`, refused with `authentication.flow_version_changed` when the draft changed since.
- **Every publication is recorded**, in order: the version, the one before it, who published it, when, and whether it was a rollback. That record is the history.
- **A rollback publishes the version in force before the current publication**, or an earlier one the request names, `built-in` included, as a new publication marked as a rollback. It is checked like a publication, except a rollback to the built-in flow, which is always allowed: it is the floor every recovery comes back to.

### What makes a version invalid

A version is checked whenever its **report** is asked for, `GET /flow/versions/{number}/report`, and again when it is published or put in report-only, against the installation and the tenant as they are at that moment. The report lists every problem found, not the first only, each with a code, the step it concerns and a message, as an error or a warning. It is a read of its own, so that the tag of a draft changes only when the draft does. A version with an error cannot be published or put in report-only.

| Error | When |
|---|---|
| Today's rules | Every rule of [what makes a flow valid](../architecture/contexts/authentication.md#what-makes-a-flow-valid), each with its own code |
| `duplicate_authenticator` | An authenticator appears twice, as steps, alternatives or options |
| `not_offered` | A step, an option, a substitute or an alternative names an authenticator this installation does not offer, such as `totp` without `HODOR_SECRET_KEYS` or `external` without an identity provider, or one the tenant has not turned on: `email_code` or `email_link` while the [email sign-in policy](../architecture/contexts/tenant.md#email-sign-in-policy) has it off, `external` while the tenant has no enabled provider |
| `choice_invalid` | A choice is required, has fewer than two or more than five options, or an option establishes who is signing in or proves nothing |
| `condition_invalid` | A conditional step without a condition, a condition on a step that is not conditional, a fact or a member that is not in the table, an application or a group the tenant does not have, a range that is not CIDR |
| `never_performed` | A step that no sign-in can reach: its condition is false whatever the facts are. The facts are taken as free, except that `multi_factor_not_reached` is false when the required steps and every alternative are multi-factor by themselves, and the three facts about assurance are false when they are all phishing-resistant |
| `too_large` | A limit of the table below is passed, the limit named |

**Loops cannot be written.** A flow is an ordered list, read forwards: a step is performed or passed over, and the sign-in moves to the next one. There is no edge to draw back to an earlier step, so a version has no loop for the validator to find, and the canvas of Issue-220 draws the same list. **A flow cannot end without authenticating**: the required steps, and each alternative alone, establish who is signing in and reach the minimum assurance, which is at least one factor; and whatever the flow says, completion still checks what the sign-in must reach.

| Limit | Value |
|---|---|
| Steps | 1 to 12 |
| Alternatives | 0 to 8 |
| Options of a choice | 2 to 5 |
| Substitutes of a step | 0 to 3 |
| A condition | At most 8 facts and 3 levels of `all`, `any` and `not`, so that checking whether it can hold looks at 256 combinations at most |
| Entries of `application_in`, `address_in`, `member_of` | 1 to 20 |
| The description | At most 500 characters |
| The document | At most 32 kibibytes |

| Warning | When |
|---|---|
| `always_performed` | A condition true whatever the facts are: the step might as well be optional |
| `administrators_locked_out` | Administrators who could not sign in under the version, named; see [below](#administrators-are-never-locked-out) |
| `method_not_in_flow` | The tenant turned a method on, a code or a link by email, which the version does not offer |

### Simulation: what the version would decide, and nothing happens

`POST /flow/versions/{number}/simulations` takes 1 to 20 cases and answers at once. Each case is a person and a context:

- **The person**: a user of the tenant by identifier, whose means are read as they are now (a password, an authenticator application in use, security keys, passkeys, recovery codes, identities linked to an enabled provider, groups); or a person described by their means and groups alone, with no account.
- **The context**: the application, the address, the levels asked for in `acr_values`, `max_age`, whether it is a step-up and the methods the session carries, and the alternative the person uses, if any.

For each case, and for the version and the flow in force side by side, the answer gives each step in order, performed or passed over and why (`condition_false`, `no_means`, `carried`, `not_offered`), the options a choice offers, the alternatives offered, whether the sign-in could complete, with which methods, at which assurance and under which `acr`, or why it could not (`assurance_not_reachable`, `may_not_sign_in`), and whether the two differ. It assumes the person answers rightly each step they are asked, and chooses the first option offered.

A simulation **changes nothing and sends nothing**. It runs the engine's own decisions without its authenticators: no transaction is stored, no challenge made, no code or link sent, no attempt counted, no session touched, and the route stores nothing but its [idempotency answer](../api/admin-conventions.md#repeating-a-request-safely). Reading a real person's means is recorded once a request, as `authentication.flow_simulated`, with the people named.

### Report-only: what a version would have decided, beside what the flow in force did

- **One version at a time** is in report-only, for 1 to 30 days, 7 by default. Starting it makes the version final. It ends when it is stopped, when its days are over, when the version is published, or after 100,000 records.
- **For every sign-in and step-up of the tenant that ends**, completed or failed at completion, the server works out after the fact what the version in report-only would have asked of the same person in the same context, with the means they had: the same decisions a simulation makes. It records, beside what the flow in force asked: the version in force and the one in report-only, the sign-in, the person, the application, whether it was a step-up, the methods asked, the steps the version would have asked, whether the person could have completed it, and a comparison: `same`, `asks_more`, `asks_less`, `asks_otherwise` or `cannot_complete`.
- **Report-only never changes a sign-in.** The record is made after the sign-in's own unit of work has committed and its answer is decided, in a unit of work of its own; it performs no step, makes no challenge, sends nothing, counts no attempt, and writes nothing to the transaction or the session. It is given 100 milliseconds; a failure or an evaluation that takes longer is counted in a metric and logged without anything about the person, and the record is not made. Nothing it does can refuse, delay beyond that bound, or complete a sign-in.
- **The records** are read a page at a time with a summary by comparison and by application, `GET /flow/report-only/results`. They are kept 30 days after the run ended and removed by the worker's cleanup; erasing a person removes theirs. They hold no address, identifier typed, code or secret.

### Administrators are never locked out

Two guards, one in the interface and one outside it:

- **A check before every publication and rollback.** An **administrator**, here, is an active person who holds, directly or through a group, a role of the namespace `hodor:admin` that gives `flows:write`: someone who could repair the flow. The check simulates, for each of them, a sign-in to the console with their means as they are now: no application, from an address in none of the version's ranges, and what must be reached the highest of the version's minimum, the tenant's second factor policy and the [administrator session policy](../architecture/contexts/tenant.md#administrator-session-policy). A publication is refused with `authentication.flow_would_lock_out` unless at least one administrator could sign in and, when a person publishes, that person is one of them. Every administrator who could not is named in the report, as the warning `administrators_locked_out`. A person who could set up a second factor at the enrollment step counts as one who could sign in, unless the session must be phishing-resistant, which an enrollment never is. The check reads at most 500 administrators.
- **A way back that needs no sign-in.** `hodor-cli flow rollback --tenant <slug> --version built-in` works against the database, as `hodor-cli admin bootstrap` does, and the token `admin bootstrap` gives reaches the administration interface without signing in. An operator therefore always brings a tenant back to the built-in flow, whatever was published.
- **Nothing falls back by itself at run time.** A sign-in never runs another flow because the one in force refused someone: a fallback that an attacker could set off would be a way around every step. A step of the version in force whose authenticator the installation no longer offers is treated as one the person has no means for, an alternative as one not offered, and completion still checks what the sign-in must reach.

### Rights, surfaces and events

- **Permissions**: `flows:read`, which the tenant auditor holds, to read the flow, its versions, their reports, the publications and the records of report-only; `flows:write` to draft, change, remove, simulate, publish, roll back and run report-only.
- **The administration interface**: `GET /flow`, `GET /flow/built-in`, `GET /flow/authenticators` (the authenticators this installation offers, which the tenant has turned on, what each establishes and proves, where each may be used, and the facts of conditions), `GET /flow/publications`, `GET` and `POST /flow/versions`, `GET`, `PUT` and `DELETE /flow/versions/{number}`, `GET /flow/versions/{number}/report`, `POST /flow/versions/{number}/simulations`, `POST /flow/versions/{number}:publish`, `POST /flow:rollback`, `PUT` and `DELETE /flow/report-only`, `GET /flow/report-only/results`.
- **The console**: a screen of the flow in force with its history and report-only, and a form-based editor of a version: one card per step and alternative, moved up and down with buttons, conditions built from the table above with applications and groups chosen by name, the report beside each step, simulation and report-only from the version's page. Publishing is an action of level 3, the tenant's slug typed, with the warnings and the administrators who could not sign in shown first; rolling back is of level 2; both need a sign-in of the last five minutes. Drafting, changing and simulating are of level 0, report-only of level 1.
- **`hodor-cli flow`**: `show`, `built-in`, `versions`, `get`, `draft`, `change`, `remove`, `simulate`, `report-only start|stop|results`, `publish` and `rollback`, through the context, with the same checks. The command line publishes as the system: the check then asks that at least one administrator could sign in.
- **Events**: `authentication.flow_version_drafted`, `authentication.flow_version_changed`, `authentication.flow_version_removed`, `authentication.flow_published` (with the version before, whether it was a rollback and how many administrators could not sign in), `authentication.flow_report_only_started`, `authentication.flow_report_only_ended` (with why) and `authentication.flow_simulated`. Each carries the version's number and digest, never its document.
- **Storage**: `authentication.flow`, `authentication.flow_version` and `authentication.flow_publication` (migration 0200), `authentication.flow_report` (migration 0201), tenant tables under row-level security.

## Consequences

- A tenant changes how its people sign in without an operator, and sees what a change would do before it does it: on people it names, and on its real sign-ins for days, without any of them noticing.
- The console's step-up runs the tenant's flow as well, so the check that keeps administrators able to sign in also keeps them able to step up.
- A tenant whose administrators all lack what a new version asks cannot publish it until one of them adds it. That is the price of never being locked out; the report names who lacks it.
- A version that was valid can stop being valid when the tenant turns a method off or the installation loses its secret keys. It keeps running, the step passed over or the alternative not offered, and its report says what is wrong. The second factor policy and completion's check keep holding.
- Report-only costs one evaluation per sign-in that ends, after the answer is decided, and one row; a busy tenant fills its 100,000 rows sooner and ends the run.
- Flows written by tenants run through the same engine and the same completion as the built-in one: no new path signs anyone in.
- The canvas of Issue-220 is a client of these routes: it edits the same document and publishes nothing the interface would refuse.

## Alternatives considered

- **Several flows a tenant, one per application.** A sign-in without an application, at the account pages or the console, would still need a flow of its own, the check against locking out would run on each, and a person signing in to two applications could be asked two different things in one session. Set aside: a condition on the application says the same with one flow.
- **A graph of steps with edges, as a canvas draws it.** Set aside: loops and unreachable steps become the validator's whole work, and a step-up's starting point, the first required step whose method is not carried, is no longer defined. An ordered list with conditions, alternatives and choices says what a sign-in needs.
- **Immutable versions only, as policy versions are.** Every save would make a version, and a draft edited by two administrators would split in two. Set aside for a draft changed under its tag, frozen once it runs.
- **Free step keys.** Set aside: the interaction interface, its routes and the pages are keyed by the kind of authenticator; free keys would make each tenant's pages read a key they cannot know.
- **A choice that may be required**, a password or a security key as the first factor. Set aside for now: a step-up decides where to start by the required steps whose method is carried, which a choice makes ambiguous; a tenant gets the same with an alternative.
- **Falling back to the built-in flow when the flow in force fails someone.** Set aside: anyone able to make a sign-in fail would be offered the other flow.
- **Running report-only in the worker** from the audit log. Set aside: the worker would not know the context of the sign-in or the means the person had at that moment, and the evaluation would read later facts.
- **Refusing a publication whenever any administrator could not sign in.** Set aside: an administrator who has not yet set up a security key would keep a tenant from requiring one. They are named instead, and at least one who can repair the flow must be able to sign in.
- **A general language for conditions**, such as the expressions of the authorization engine. Set aside, as Decision 0013 set it aside: whether a condition can hold, and so whether a step can be reached, must be decidable.
