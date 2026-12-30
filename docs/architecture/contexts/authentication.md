# The authentication context

The `authentication` context decides whether someone has proved who they are. It runs a sign-in from the first screen to the moment a session starts, and it is the only place that decides a sign-in succeeded.

It owns no users, credentials or sessions. It asks the `identity` context who a login identifier belongs to, asks the `credential` context whether a secret is right, and asks the `session` context to start a session. What it owns is the procedure: which steps, in which order, with which protections.

This page specifies signing in with a login identifier and a password (Milestone 1), with an external identity (Milestone 2), the steps a flow may require only sometimes, which carry the second factors of Milestone 4, signing in with a passkey alone, signing in with a code or a link sent by email, enrolling a second factor during a sign-in (Milestone 9), choosing a new password at a sign-in that proved a temporary one, changing one's own password and email address (Milestone 21), and the HOTP step, codes by text message and a person's phone number (Milestone 26, Issue-190, [Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)). It also specifies how a tenant edits its flow (Milestone 26, Issue-191): versions, their checks, simulation, report-only, publication and rollback, and a choice among second factors at one step. The same mechanism carries every later method.

## Flows

A sign-in is the execution of a **flow**: an ordered list of steps, stored as data and interpreted by one engine. There is no hand-written sign-in procedure anywhere; the built-in flow and every flow a tenant writes run through the same code ([Decision 0013](../../decisions/0013-auth-flow-as-data.md)).

A tenant has one flow, which every sign-in, step-up and console step-up of the tenant runs. Until the tenant publishes a version of its own, the [built-in flow](#the-built-in-flow) is in force; how a tenant writes, checks, tries and publishes versions is [editing a tenant's flow](#editing-a-tenants-flow) ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md)).

| Part of a flow | Meaning |
|---|---|
| Name and version | Which flow this is: `built-in`, or `tenant` and the number of one of the tenant's versions. A version never changes once it can run; a running sign-in finishes on the version it started with |
| Steps | An ordered list. Each step names the authenticator that performs it, or a [choice](#choosing-among-second-factors) of several, and how it is required |
| Alternatives | Steps that, satisfied at the very start, take the place of every required step: see [alternatives](#alternatives) |
| Minimum assurance | How strongly the user must have proved their identity for the flow to complete |

### Steps and authenticators

An **authenticator** performs one step. It receives what the person submitted and answers whether the step is satisfied.

| Authenticator | What it does | Establishes | Built in |
|---|---|---|---|
| `identifier` | Takes what the person typed as their login identifier and remembers who, if anyone, it belongs to | Who is trying to sign in | Milestone 1 |
| `password` | Checks the password of the person named by the identifier step | One factor: something the person knows | Milestone 1 |
| An external identity provider, a directory | Takes what came back from somewhere else that knows the person, checks it, and answers who the person is | Who is signing in and one factor, in a single step | Milestone 2, in the federation context |
| `totp` | Checks a code of the candidate's [authenticator application](credential.md#authenticator-applications). The person has the means for it when they have an application in use | One factor: something the person has | Milestone 4 |
| `webauthn` | Checks the answer of a security key or a platform authenticator to a challenge, with the [credential context](credential.md#checking-a-credential). The person has the means when they registered at least one credential | One factor: something the person has, and one that resists phishing | Milestone 4 |
| `hotp` | Checks a code of the candidate's [HOTP token](credential.md#hotp-tokens), or two codes in a row that resynchronize it. The person has the means when they have a token in use | One factor: something the person has | Issue-190 |
| `text_message` | Sends a code by text message to the candidate's [phone number](#adding-a-phone-number) and checks the code they type. The person has the means when they have a phone number, the tenant [uses text messages as a second factor](tenant.md#text-message-policy), and the sign-in has not used a code by text message already | One factor: something the person has. It never resists phishing ([why](#codes-by-text-message)) | Issue-190 |
| `recovery_code` | Checks one of the candidate's [recovery codes](credential.md#recovery-codes). Used only as a [substitute](#substitutes) for a second factor | One factor: something the person has, written down | Milestone 4 |
| `passkey` | Checks the answer of a [passkey](credential.md#passkeys) to a challenge that names no credential, and answers who the person is from the credential that answered. Used as an alternative | Who is signing in, and two factors in one step: something the person has, unlocked by something they know or are. It resists phishing | Milestone 4 |
| `email_code` | Sends a code to the email address the person gives, and checks the code they type; answers who the person is from the address. Used as an alternative | Who is signing in and one factor, the mailbox, counted as something the person knows ([why](#signing-in-with-a-code-or-a-link-by-email)) | Milestone 9 |
| `email_link` | Sends a link to the email address the person gives; the link, opened in the browser that asked for it, signs the person in. Used as an alternative | The same as `email_code` | Milestone 9 |
| `text_message_code` | Sends a code by text message to the phone number the person gives, and checks the code they type; answers who the person is from the number. Used as an alternative | Who is signing in and one factor, counted as something the person knows, as a code by email is ([why](#codes-by-text-message)) | Issue-190 |
| `enrollment` | Puts a new second factor in use for the candidate, who has none: an authenticator application, a security key or a passkey, through the same use cases as [their own pages](#adding-a-factor). Used as the last step of a flow, [under the tenant's policy](#enrolling-a-second-factor-during-a-sign-in) | One factor: something the person has, from now on. It never resists phishing | Milestone 9 |
| Others | — | — | Later issues |

Each step has a requirement:

| Requirement | Meaning |
|---|---|
| Required | The step must be satisfied for the flow to continue |
| Optional | The step is performed when the person has the means for it, such as an authenticator application they enrolled, and passed over when they do not |
| Conditional | The step is performed when its condition holds at the moment the sign-in reaches it, and passed over when it does not. A conditional step whose condition holds is also passed over when the person has no means for it |

A step that is performed is satisfied in the same way whatever its requirement: it must be satisfied for the flow to continue, and a rejection counts like any other.

Conditions are a small closed set, not a language ([Decision 0013](../../decisions/0013-auth-flow-as-data.md)). The built-in flow uses the first three; a flow a tenant writes may use them all, and combine them ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md), Issue-191):

| Condition | As a flow's document writes it | Holds when |
|---|---|---|
| Assurance not reached | `{ "fact": "assurance_not_reached" }` | The methods satisfied so far do not reach the assurance the sign-in must reach (see [what a sign-in must reach](#what-a-sign-in-must-reach)) |
| Multi-factor not reached | `{ "fact": "multi_factor_not_reached" }` | The methods satisfied so far are not yet multi-factor. A further factor adds nothing to a sign-in that already is |
| Stronger assurance needed | `{ "fact": "stronger_assurance_needed" }` | The methods satisfied so far are not yet multi-factor, or do not reach the assurance the sign-in must reach. This is the condition of a step that can make a sign-in phishing-resistant: it is asked for whenever a second factor is, and also when an application asked for more than multi-factor |
| New browser | `{ "fact": "new_device" }` | No matching browser cookie for this account and host |
| Trusted browser | `{ "fact": "trusted_device" }` | Matching browser with explicit, unexpired trust |
| New network | `{ "fact": "new_address" }` | No recent successful sign-in from the same IPv4 /24 or IPv6 /64 |
| New country | `{ "fact": "new_country" }` | A known country absent from the person's recent sign-ins |
| Impossible travel | `{ "fact": "impossible_travel" }` | At least 500 km from the last completed sign-in and more than 1,000 km/h, using coordinates rounded to whole degrees |
| Unknown location | `{ "fact": "place_unknown" }` | No address, no lookup result, or no local geolocation database |
| A step-up | `{ "fact": "step_up" }` | The sign-in is a [step-up](#step-up) |
| The application | `{ "application_in": ["<application identifier>", …] }` | The sign-in's application, the one whose pending authorization request the browser held when it started, is one of these, 1 to 20 of the tenant's. A sign-in without an application matches none |
| The address | `{ "address_in": ["<range>", …] }` | The address the sign-in came from, [as the server reads it](../../api/api-spec.md#the-client-address), is in one of these ranges, written as CIDR, 1 to 20 |
| A group | `{ "member_of": ["<group identifier>", …] }` | The person is a member of one of these groups, 1 to 20 of the tenant's, directly or through a group inside it, read when the step is reached |
| All, any, not | `{ "all": [ … ] }`, `{ "any": [ … ] }`, `{ "not": … }` | Every condition listed holds, at least one holds, the condition does not hold. At most 8 facts and 3 levels in one condition |

Rules for the steps that are not required:

| Rule | Why |
|---|---|
| A person never declines a step that is performed. There is no way to skip it from the pages or the interaction interface | Whoever holds a stolen password would decline the second factor |
| Whether a step is passed over is decided by the server, when the sign-in reaches the step, from what is known then | The browser never decides what is asked |
| Every step that is not required comes after every required step | A step that may be passed over happens once the person is identified and has proved a first factor, so asking whether they have the means for it reveals nothing to someone who has not |
| Whether the person has the means for a step is asked of the step's authenticator. An authenticator that has nothing to enroll, such as the password, always has the means | Only the authenticator knows what the person enrolled |

Risk signals, a new address, a new device and impossible travel, and a trusted device, are added to the same set by Issue-192.

### What a sign-in must reach

A sign-in must reach an **assurance**. There are three, each stronger than the one before:

| Assurance | Reached when the satisfied methods |
|---|---|
| Single factor | Prove one kind of factor |
| Multi-factor | Prove two kinds of factor |
| Phishing-resistant | Prove two kinds of factor, and one of the steps resists phishing: a key held by the person answered a challenge bound to this tenant's address. The `webauthn` step and the `passkey` alternative resist phishing; a password, a code of an application or of an HOTP token, a recovery code, a code or a link by email and a code by text message do not, since whoever tricked the person into typing them, or into handing them over, can use them too |

Two factors of the same kind, such as two passwords, are still one. One step may prove two kinds at once: a passkey is something the person has, and the authenticator verified something they know or are before it answered. Hodor cannot tell a PIN from a fingerprint, and counts the verification as the second kind either way. A passkey alone is therefore phishing-resistant, and so are a password and a security key together.

| Source | Assurance it requires |
|---|---|
| The flow's minimum assurance | Whatever the flow says; single factor for the built-in flow |
| The tenant's [second factor policy](tenant.md#authentication-policy), when it requires a second factor | Multi-factor |
| An application's request, for a [step-up](#step-up) | The requirement of the level it asked for |

The highest of them is what the sign-in must reach. It is checked when the sign-in completes, whatever steps were performed or passed over: a sign-in whose satisfied methods do not reach it fails, and no session starts. With the policy on, no sign-in completes with one factor, including a sign-in through an alternative.

Which assurance a list of methods amounts to is asked of this context by the others: the OAuth context names the `acr` of a token from it ([assurance levels](tenant.md#assurance-levels)), so there is one table of methods and factors, here.

The tenant's policy is read again on every step and at completion, so a change to it applies to sign-ins already in progress.

### Substitutes

A step that is not required may list **substitutes**: authenticators that satisfy the step in its place. This is how a person who lost their phone signs in with a recovery code where the code of their authenticator application is asked for.

| Rule | Why |
|---|---|
| Whether the step is performed is decided by the step's own authenticator, as for any step. A substitute only offers another way to satisfy a step that is performed | The step exists for what the person enrolled; a substitute does not make the server ask for more than that |
| A substitute is submitted under its own key, which is the kind of its authenticator, while the sign-in waits for the step it stands in for | The pages show the step, and offer the substitute as another way through it |
| What a satisfied substitute records is its own method, not the step's | The session, the audit log and later the `amr` claim say that a recovery code was used, not a code of the application |
| A rejected substitute counts as a rejection of the step, and the sign-in still waits for the step | The same tolerance applies whichever way is tried |
| A substitute stands only for a step that is not required, proves a factor, and does not establish who is signing in | It replaces a second factor, never the identifier or the first factor, and the flow's minimum assurance is reached by the required steps alone |
| A substitute's key is no step's and no alternative's key. The same substitute may stand for several steps | Recovery codes stand for every second factor, one step at a time |

### Alternatives

A flow may also list **alternatives**: steps that, satisfied at the very start of a sign-in, take the place of all its required steps. The optional and conditional steps after them still apply. This is how a person signs in with an external identity instead of an identifier and a password, and how a second factor can still be asked of them.

| Rule | Why |
|---|---|
| An alternative is performed by an authenticator that establishes who is signing in **and** proves it, in one step | There is no earlier step to have named the person, and none after it to prove anything |
| An alternative is accepted only while no step of the flow has been satisfied | The required steps are satisfied by themselves or by one alternative, never by part of each. A person who typed an identifier and then wants an external identity starts a new sign-in |
| A rejected alternative counts as a rejection of the sign-in, like a rejected step | The same tolerance applies whichever way is tried |
| After a rejected alternative the sign-in is waiting for the step it was waiting for before | The alternative was a way around the steps, not one of them; the person is back where they were |
| An authenticator answers only in the way its kind allows: a step never answers as an alternative, an alternative never as a step | An authenticator that breaks this is a defect, and the sign-in does not advance |

What a person submits to an alternative is a set of named values that only its authenticator understands, every one of them treated as a secret: the code an identity provider sent back, a password for a directory.

### Choosing among second factors

> [!NOTE]
> Built in Issue-191 ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md)). The built-in flow has no choice: a person with a security key is asked for it.

A step of a flow a tenant writes may be a **choice**: instead of one authenticator, it lists two to five, its **options**, and the person answers the one they prefer. This is how a person with both a security key and an authenticator application uses the code when the key is not at hand. The options are the second factors: `webauthn`, `totp`, `hotp` and `text_message`.

```json
{ "key": "second_factor", "choice": ["webauthn", "totp"], "requirement": "conditional",
  "condition": { "fact": "stronger_assurance_needed" }, "substitutes": ["recovery_code"] }
```

| Rule | Why |
|---|---|
| A choice is never required, and each option proves a factor and establishes nobody | A choice stands for a second factor. A step-up starts at the first required step whose method is not carried, which a choice among first factors would make ambiguous |
| The step is performed when its condition holds and the person has the means for at least one option | As for any step that is not required |
| The options **offered** are those the person has the means for and with which the sign-in can still reach what it must reach: the methods satisfied and carried, the option's, and those of the later steps the person has the means for. They are offered in the flow's order | Under a step-up that asks for a phishing-resistant sign-in, a code is not offered, since it cannot get there; the person is not asked for something that cannot help |
| The step is keyed by a name the tenant gives it; an option is submitted, and its challenge asked for, under its own kind, as a [substitute](#substitutes) is, while the sign-in waits for the step and offers it | The interaction interface and the pages keep one route and one form per kind of authenticator |
| The person may change option until the step is satisfied. Asking for the challenge of one option replaces a challenge asked for another | Choosing is not answering; a key that does not answer leaves the code to try |
| A rejected option is a rejection of the step, counted like any other | The same tolerance applies whichever option is tried |
| What a satisfied option records is its own method | The session, the audit log and the `amr` of a token say what was used |

The answers of [the interaction interface](../../api/interaction-api.md#what-a-sign-in-response-looks-like) name the step and carry `options`, the kinds offered; the sign-in page offers them. A recovery code stands for the whole step, whichever options it has.

### Steps that need a challenge

Some authenticators can check an answer only to a question they asked: a WebAuthn authenticator signs a challenge Hodor chose. Such a step takes two requests.

1. **Asking for the challenge.** The current step's authenticator makes a challenge and the options the browser needs. The challenge is kept in the transaction; asking again replaces it. Asking may carry named values that only the authenticator understands, like the input of an alternative: the [email alternatives](#signing-in-with-a-code-or-a-link-by-email) read the address to send to from them.
2. **Submitting.** The answer is checked against the challenge kept in the transaction.

An authenticator may also keep nothing in the transaction, when what it asked for lives elsewhere under rules of its own: a code or a link sent by email is [kept apart](#what-is-kept), so that a mistyped code does not spend it. The enrollment step keeps, instead of a challenge, which enrollment it [began](#enrolling-a-second-factor-during-a-sign-in), for the same reason. Asking an authenticator that keeps nothing in the transaction for its challenge leaves the transaction as it was, and it is not stored again: such a request is never refused because another request of the same sign-in stored the transaction meanwhile. The rules below are those of a challenge kept in the transaction; the rule on what may be asked for, and when, holds for every challenge.

| Rule | Why |
|---|---|
| A challenge is asked for only for the current step, or for an alternative while no step has been satisfied | Like any input, a question for another step is refused |
| A challenge is used once. Submitting the step removes it from the transaction, whether the answer is accepted or rejected | An answer that was seen once cannot be sent again |
| A challenge belongs to one transaction, so to one browser and one tenant | It is stored with the transaction, under its binding |
| Submitting with no challenge asked for is a rejection, counted like any other | There is nothing the answer can be checked against |

What a person submits to such a step is a set of named values, like the input of an alternative: only the step's authenticator understands them.

### The built-in flow

The built-in flow is the one in force for a tenant that has published no version of its own, and the one a tenant always comes back to by [rolling back](#versions-of-a-flow) to `built-in`. The server builds it from what the installation offers, so it shows the steps below only where the installation has their authenticators. `GET /flow/built-in` of [the administration interface](../../api/admin-api.md#the-sign-in-flow) answers it as a document, to start a version from.

| Step | Authenticator | Requirement |
|---|---|---|
| 1 | `identifier` | Required |
| 2 | `password` | Required |
| 3 | `webauthn` | Conditional: stronger assurance needed, with the substitute `recovery_code` |
| 4 | `totp` | Conditional: multi-factor not reached, with the substitute `recovery_code` |
| 5 | `hotp` | Conditional: multi-factor not reached, with the substitute `recovery_code`. Issue-190 |
| 6 | `text_message` | Conditional: multi-factor not reached, with the substitute `recovery_code`. Issue-190 |
| 7 | `enrollment` | Conditional: assurance not reached |

| Alternative | Authenticator |
|---|---|
| `passkey` | `passkey` |
| `email_code`, when the tenant [turned it on](tenant.md#email-sign-in-policy) | `email_code` |
| `email_link`, when the tenant turned it on | `email_link` |
| `text_message_code`, when the tenant [turned it on](tenant.md#text-message-policy). Issue-190 | `text_message_code` |
| `external`, when the installation has identity providers | The federation context's |

Minimum assurance: single factor.

A person who registered a security key is always asked for it after the password, and a person who put an authenticator application in use for a code, whether or not the tenant requires a second factor: they chose a second factor, and a stolen password alone must not let anyone in. A person with both is asked for the first one only: once the key has answered, the sign-in is multi-factor and phishing-resistant, and the code would add nothing. In a [step-up](#step-up) that asks for a phishing-resistant sign-in, a person who proved a code earlier is asked for their key, and never for the code again. A person without one signs in with the password, unless the tenant requires a second factor, in which case they [set one up](#enrolling-a-second-factor-during-a-sign-in) at the last step, and the sign-in completes with it.

A person who has an HOTP token, or a phone number in a tenant that uses text messages as a second factor, and neither a security key nor an authenticator application, is asked for the token's code, or for a code by text message, after the password, in that order: the steps are tried from the strongest, and a person with a key or an application is never asked for a text message. A person cannot choose another of their factors at a step yet (Issue-191).

A person who signs in with a passkey is asked for nothing more: the passkey alone is multi-factor, so the third and fourth steps are passed over, and it satisfies a tenant's policy that requires a second factor. A person who signs in through an identity provider, or with a code or a link by email, has one factor, and is asked for their second factor after it, or, under the policy, sets one up.

The fourth step needs a place to keep secrets. An installation without `HODOR_SECRET_KEYS` runs the flow without it, and nobody there can have an authenticator application.

A person asked for their security key or for the code of their application can give one of their recovery codes instead. Without a security key, an application, an HOTP token or a phone number used as a second factor the third to sixth steps are passed over, so recovery codes alone never let anyone in and are never asked for. Recovery codes need no place to keep secrets: they stand in for the security key in an installation without `HODOR_SECRET_KEYS` too.

### The passkey alternative

| Rule | Why |
|---|---|
| A passkey is accepted only at the very start of a sign-in, like every alternative | A person who typed an identifier goes on with the steps |
| Its challenge is asked for before anything else, and names no credential | Nobody is identified yet, so there is no list to give; any passkey the browser holds may answer |
| The person it signs in is the user the answering credential belongs to, found in the tenant of the sign-in only | A passkey of another tenant is unknown here, and its answer is a rejection |
| Every answer, right or wrong, is counted against the address it comes from, before it is checked, with the tenant's lockout rules: the address's limit, [ten times the identifier's](#protection-against-guessing) | There is no identifier to count against. Guessing a signature is hopeless, but each answer costs a lookup and a check |
| A user who may not sign in is rejected like a wrong answer | The answer tells nothing about the account |
| The method recorded is `passkey` | The `amr` of a token will say a key held by the person was used, the person was verified, and that this is multi-factor: `pop`, `user` and `mfa` of RFC 8176, once tokens carry it (Issue-69) |

### Signing in with a code or a link by email

Two alternatives prove who the person is through their mailbox, as registration and password recovery do: `email_code`, a code the person types, and `email_link`, a link they open. Each is offered only when the tenant [turns it on](tenant.md#email-sign-in-policy); both are off for a new tenant.

![Signing in with a code or a link by email, between the person, the browser that asked, Hodor and the person's mailbox: the person types an address and asks for a code or a link; the browser asks Hodor within its sign-in; Hodor accepts whoever the address belongs to and sends the code or the link to the mailbox if the address is someone's; with a code, the person types it and the browser sends it within its sign-in; with a link, the person opens it in the same browser and the browser sends the token from the link within its sign-in; Hodor answers completed, or the next step](../../images/diagrams/authentication-email-sign-in.svg)

**Asking.** While the sign-in waits for its first step, the person gives an email address and asks for a code or for a link. Asking is [asking for the challenge](#steps-that-need-a-challenge) of the alternative, with the address among its values.

| The address | What is kept | Message sent |
|---|---|---|
| Is a login identifier of a person who may sign in | A code or a link for this sign-in, in place of anything sent for it before, belonging to the person | `sign_in_code`, with the code, or `sign_in_link`, with the link, in the person's language |
| Anything else: no account, a person who may not sign in, something that is not an address | The same, belonging to nobody, so that nothing it is presented with is ever accepted | None |

**Using it.** The person types the code, or opens the link, which presents its token. Either is submitted to the alternative within the same sign-in.

| Rule | Why |
|---|---|
| The answer to asking is the same whatever the address: accepted. The same rows are written in every case; only the message differs, and it goes to the mailbox | Asking must not tell whether an address belongs to someone |
| A code or a link belongs to the sign-in that asked for it, and is good only within it. A sign-in is continued only by the browser that holds its secret | A link opened in another browser finds no sign-in there, or another one, and signs nothing in. Someone who asks for a link with another person's address is never signed in by that person opening it |
| Asking is accepted only while no step of the sign-in has been satisfied, like every alternative, and only when the tenant turned the method on. Asking for a method that is off is refused, `authentication.method_not_offered`, and so is submitting to it | A person who typed an identifier goes on with the password; a tenant decides how its people sign in |
| Asking again, for a code or for a link, replaces what was sent before. Only the newest is good | The person who asked twice uses the message that came last |
| Asking keeps nothing in the sign-in. It is never refused because another request of the same sign-in changed it at the same moment, such as the sign-in page's request for the passkey challenge as the step opens | One request, one message. A request refused after its message was sent, and sent again, would leave in the mailbox a code that no longer works, above the one that does |
| A code or a link lives ten minutes, and never longer than the sign-in it was asked for | A message read later than that is no use to anyone |
| Asking is limited like asking for a recovery link: counted against the address asked about and the address the request comes from, with the tenant's [lockout policy](tenant.md#lockout-policy), in counts of its own | Nobody fills a mailbox with messages, and asking never locks anyone out of signing in |
| Each code or link presented is counted when it is admitted, before it is looked at, against the address asked about, as the [identifier step](#protection-against-guessing) counts what is typed, and against the address of the request, with the tenant's lockout rules: the counts of the password | Six digits are guessed by repetition; the lockout stops that. A lockout reached with codes also stops the password for that identifier, and the other way round |
| An accepted code or link clears the identifier's count, as a right password does | The person proved who they are |
| A code or a link is used once. Of any number of requests presenting it at the same moment, one signs in. A request that finds the right one just used by another is answered as a change made by another request (`authentication.transaction_modified_concurrently`), and stores nothing | One message, one sign-in; and the loser must not overwrite the sign-in the winner is completing |
| A rejection looks the same whatever the reason: a wrong code, a code used, expired or replaced, a code sent to nobody, a token for a code or a code for a link, nothing asked for, something that is not six digits | Nothing in the answer helps someone guessing |
| A rejected code is not spent: the person may type it again. Five rejections end the sign-in, as for every step | A typo does not mean another message; guesses stay bounded |
| A person who may no longer sign in when the code is presented is rejected like a wrong code | The answer tells nothing about the account |
| The method recorded is `email_code` or `email_link` | The session, the audit log and the `amr` of a token say how the person signed in |

**What it proves.** That the person reads the mailbox, whose owner signed in to it in a way Hodor did not see. Hodor counts this as it counts an identity provider: one factor, of the kind of something the person knows ([Decision 0036](../../decisions/0036-codes-and-links-by-email.md)). The steps of the flow that are not required apply after it as after any alternative: a person who registered a security key or has an authenticator application in use is asked for it, and a tenant that requires a second factor is satisfied once they gave it. Neither alternative resists phishing.

#### What is kept

| | The code | The link |
|---|---|---|
| What it is | Six digits, each chosen uniformly | `{public address}/tenants/{slug}/account/sign-in-link#token={token}`, the token 32 random bytes written as 64 hexadecimal characters, in the fragment, which a browser never sends to a server |
| What is stored | The SHA-256 of the code | The SHA-256 of the token |

What was sent is stored with the identifier of its sign-in, the method, a digest of the address asked about, made as the identifier step makes it, the person it signs in, or nobody, and when it was made, expires and was used. Storing it and putting its message in the [message queue](notification.md) happen in one transaction.

A six-digit code is easy to work out from its hash. What keeps it is that it is good only within its sign-in, which is continued only with the browser's secret, of which the database holds a hash of 256 bits of randomness, and only for ten minutes. The message waiting in the queue holds the code or the link readable until it is sent or expires, [as it does for a recovery link](notification.md#what-is-kept-and-for-how-long).

The page the link opens is described in [the hosted pages](../hosted-pages.md#signing-in-with-a-code-or-a-link-by-email).

### Codes by text message

A tenant may send a code by text message to a person's [phone number](identity.md#phone-numbers), in two uses, each turned on by its [text message policy](tenant.md#text-message-policy) and both off for a new tenant:

| Use | What the person does | What it proves |
|---|---|---|
| **As a second factor**, the step `text_message` | After the password, or after another first factor, asks for a code to their number and types it | Something the person has. With a first factor, multi-factor |
| **To sign in**, the alternative `text_message_code` | At the very start of a sign-in, types their number, asks for a code and types it, in place of the identifier and the password | Who the person is and one factor, counted as something the person knows, as a code by email is |

![Sending a code by text message, between the person, their browser, Hodor's server, its message queue and its worker, the text message gateway and the person's phone; the numbered steps are listed under the picture](../../images/diagrams/authentication-text-message-code.svg)

1. The browser asks Hodor's server for a code, within its sign-in: with the number the person typed, for the alternative, or with nothing, for the step, which sends to the person's own number.
2. The server keeps the hash of a new code and puts the text in the message queue, in one transaction. When the number belongs to nobody who may sign in, it keeps a row that belongs to nobody and queues nothing.
3. The worker takes the text from the queue.
4. The worker hands it to the installation's [text message gateway](notification.md#text-messages).
5. The gateway delivers it to the person's phone.
6. The person types the code into the browser.
7. The browser sends the code to the server, within the same sign-in, and the server answers: completed, the next step, or a rejection that leaves the code good for another try.

**What a text message proves, and what it does not.** A code by text message proves that someone received a text sent to the number: the person, or whoever moved the number to a SIM card of their own, had the operator forward it, read the signalling of the network or runs malware on the phone. [NIST Special Publication 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html) calls it a "restricted" authenticator for this reason. It also resists phishing no better than a password does: a page that relays what the person types relays the code. Hodor therefore:

- **never counts it as phishing-resistant**: a sign-in whose only factor that the person holds is a text message reaches multi-factor at most, and never a level whose requirement is `phishing_resistant`, which is how a tenant marks a level high ([assurance levels](tenant.md#assurance-levels));
- **keeps it off until the tenant turns it on**, and lets a tenant use it to sign in without letting it count as a second factor, or the other way round;
- **asks the stronger factors first**: a person who has a security key, an authenticator application or an HOTP token is asked for it, never for a text message;
- **counts one phone once**: the `text_message` step is passed over in a sign-in that satisfied, or carries, `text_message_code`. Two codes to the same phone prove one thing, so a person whose only second factor is their phone never reaches multi-factor by text messages alone;
- **warns the person** when they add a number, on [the security page](../hosted-pages.md#a-persons-own-factors), and offers the stronger factors.

**As the first factor.** The alternative counts as something the person knows, as [Decision 0036](../../decisions/0036-codes-and-links-by-email.md) counts a code by email: after it, a security key, an application or an HOTP token makes the sign-in multi-factor, and a tenant that requires a second factor is satisfied once the person gave theirs. A person whose only second factor is their phone cannot satisfy such a tenant through the alternative, since the step that would send a second code is passed over; the sign-in fails at completion, and they sign in with their password.

#### Asking for a code

| Rule | Why |
|---|---|
| The alternative is asked for only while no step of the sign-in has been satisfied, the step only while the sign-in waits for it, and each only when the tenant turned its use on. Asking for a use that is off is refused, `authentication.method_not_offered`, and so is submitting to it | As for every alternative and every challenge |
| For the alternative, the answer to asking is the same whatever the number: accepted. A row is written in every case; the text is queued only when the number is the verified phone number of a person who may sign in | Asking must not tell whether a number belongs to someone |
| A number that is not in E.164, or whose country the tenant did not list, is refused, `identity.phone_number_invalid` or `identity.phone_number_country_not_allowed`, and nothing is written or counted | Both depend only on what was typed and on the tenant's policy, not on any account |
| For the step, the answer names the last two digits of the number the code went to, `number_hint` | The person, who proved a first factor, sees which phone to look at |
| Asking again replaces what was sent before. Only the newest code is good | As for a code by email |
| Asking keeps nothing in the sign-in, and is not refused because another request of the same sign-in changed it at the same moment | One request, one text |
| Routing rules that keep a domain to its provider refuse the alternative as they refuse a code by email, by the person the number finds | A number is one more way in to the same person |

#### Using a code

The rules are those of [a code by email](#signing-in-with-a-code-or-a-link-by-email), with a life of five minutes:

| Rule | Why |
|---|---|
| A code lives five minutes, and never longer than the sign-in it was asked for | A text read later is no use; NIST asks for at most ten minutes |
| Each code presented is counted when it is admitted, before it is looked at, with the tenant's lockout rules: for the alternative against a digest of the number asked about, made as the identifier step makes a digest, so that a lockout reached with codes also stops the password typed with the number; for the step against the person's key, as every second factor; and against the address of the request | Six digits are guessed by repetition |
| An accepted code clears the count it was counted by | The person proved what was asked |
| A code is used once. Of any number of requests presenting it at the same moment, one is accepted; a request that finds it just used is answered `authentication.transaction_modified_concurrently` and stores nothing | One text, one sign-in |
| A rejection looks the same whatever the reason: a wrong code, a code used, expired or replaced, a code sent to nobody, nothing asked for, something that is not six digits | Nothing in the answer helps someone guessing |
| A rejected code is not spent: the person may type it again. Five rejections end the sign-in | A typo does not cost another text |
| The method recorded is `text_message` or `text_message_code`; both are `sms` in the `amr` of a token | RFC 8176 names a confirmation by text message `sms` |

#### Limits

Every text costs the operator money and reaches a phone whatever its owner wants, so asking is limited three ways, each counted for every asking, whoever the number belongs to, so that a limit reached tells nothing:

| Counted against | Limit | Kept in |
|---|---|---|
| The number asked about, by its digest | The tenant's [lockout policy](tenant.md#lockout-policy), 5 in 15 minutes by default, in counts of its own: asking never locks anyone out of signing in | `authentication.attempt_counter`, `text_message_number` |
| The address of the request | Ten times that | `authentication.attempt_counter`, `text_message_address` |
| The tenant, and the address again, a minute | 60 for the tenant and 10 for an address unless the operator or the tenant lowers them: the limited endpoint [`text_message`](tenant.md#limited-endpoints-and-their-ceilings) | `tenant.request_counter` |

A limit reached is answered `429`, `authentication.too_many_attempts`, with `Retry-After`, and nothing is sent.

#### What is kept

What was sent is stored in `authentication.text_message_code`: the purpose, `sign_in`, `second_factor` or `phone_verification`; the sign-in it belongs to, or the person whose number is being verified; a digest of the number; for a verification only, the number itself; the SHA-256 of the code; the person it signs in, or nobody; when it was made, expires and was used. Storing it and putting the text in the [message queue](notification.md) happen in one transaction. As for a code by email, the six digits are easy to work out from the hash, and are good only within their sign-in, for five minutes; the text waiting in the queue holds the code readable until it is sent or expires.

### The HOTP step

The `hotp` step follows the rules of [the authenticator application step](#the-authenticator-application-step): the code is checked only once the attempt is admitted, against the identifier's and the address's counts; an accepted code clears the identifier's count; a rejection looks the same whatever the reason; five rejections end the sign-in; a recovery code stands in for it.

What it adds is **resynchronization**: the step accepts, instead of one code, two codes in a row, `code` and `next_code`, which the credential context [searches over the next thousand counters](credential.md#resynchronizing). The pages offer it when a code is rejected: "my token's codes are not accepted". Two codes count as one attempt. A token that drifted past the look-ahead window is brought back by the person at the sign-in where they found it, without an administrator.

### The authenticator application step

| Rule | Why |
|---|---|
| The code is checked only once an attempt has been admitted, with the same counts and lockouts as the password, against the identifier typed and the address | Six digits are guessed by repetition; the lockout stops that. A lockout reached on the code also stops the password, and the other way round |
| An accepted code clears the identifier's count, as a right password does | The person proved both factors |
| A rejected code looks the same whatever the reason: a wrong code, a code already used, something that is not six digits | Nothing in the answer helps someone guessing |
| Five rejections end the sign-in, as for every step | Whoever holds the password starts again, and their attempts keep counting towards the lockout |

The recovery code substitute follows the same rules: it is checked only once the attempt is admitted, against the same counts; an accepted code clears the identifier's count; a wrong code, a used code, a code of an earlier set and something that is not a code are rejected alike.

### Enrolling a second factor during a sign-in

Under a tenant that [requires a second factor](tenant.md#authentication-policy), a person who has none sets one up during the sign-in, after the first factor, and the sign-in completes with it ([Decision 0039](../../decisions/0039-enrolling-during-a-sign-in.md)). It is the last step of the built-in flow, `enrollment`.

![Enrolling a second factor during a sign-in, between the person, the browser and Hodor: the person proves the first factor and the browser sends the password; Hodor answers pending, with the enrollment step; the person chooses an authenticator application, a security key or a passkey and the browser begins with that kind; Hodor answers with the secret and its address for a QR code, or the options for the key; the person types the code the application shows or uses the key, and the browser finishes; Hodor answers completed, with the recovery codes, once](../../images/diagrams/authentication-enrollment-during-sign-in.svg)

**When it is offered.** The step is performed when all of these hold as the sign-in reaches it, and passed over otherwise:

| Condition | Why |
|---|---|
| The methods satisfied so far do not reach what the sign-in must reach | With the policy off, a password is enough and nobody is asked to enroll; with it on, a password alone is not |
| The sign-in is not a [step-up](#step-up) | A step-up carries a factor proved earlier, and a browser left signed in must not let someone bind a factor of their own |
| A factor was proved in this sign-in: the password, an identity provider, a code or a link by email, or a code by text message | Enrolling comes only after the first factor. Being the last step, after every required one, it is never reached before |
| The person has no [second factor](#what-a-second-factor-is): no authenticator application or HOTP token in use, no security key, no passkey, and no phone number while the tenant uses text messages as a second factor | A person who has one is asked for it by the steps before; once it is given the sign-in is multi-factor and the step is passed over |
| The installation offers something to enroll | A security key and a passkey always; an authenticator application only where the installation can keep secrets |

**Beginning.** The person chooses what to set up, and the page asks for [the step's challenge](#steps-that-need-a-challenge) with the kind among its values: `authenticator_application`, `security_key` or `passkey`. The same use cases as [the security page](#adding-a-factor) begin it: a secret for an application, shown once as a QR code and as text, with the tenant's name as the issuer and the person's primary login identifier as the account; or a pending registration of a security key or a passkey, with the options for the browser. The transaction keeps the kind and the identifier of what it began, in place of anything it began before.

**Finishing.** The person types the code their application shows, or their key answers, and the page submits the step. The enrollment the transaction keeps is finished: the application is put in use, or the key registered, exactly as from the security page.

| Rule | Why |
|---|---|
| Beginning is accepted only while the sign-in waits for the step, so only after the first factor | Like any challenge, a question for another step is refused |
| Finishing finishes only the enrollment this sign-in began. An application whose enrollment was begun again since, on the security page or in another sign-in, is refused as if none waited; a key's registration is the one whose identifier the transaction keeps, never one the browser names | What was begun in another sign-in, another browser or another tenant cannot be finished here |
| Beginning and finishing check again that the person has no second factor, and are refused when they have one by then, `authentication.enrollment_not_needed`. Nothing is begun or put in use, and the sign-in is unchanged | Another sign-in, or an operator, may have given the person a factor meanwhile; they start again and are asked for it |
| A wrong code, an enrollment that waited too long, nothing begun, an answer for another kind, a registration that fails [its checks](credential.md#registering-a-credential), and a person who may no longer sign in are one rejection, alike. Five rejections end the sign-in | As for every step |
| A rejected code keeps the enrollment, and the person types the code again. A rejected registration is used up, and the page begins again | The credential context keeps an application waiting after a wrong code, and uses up a registration whatever its answer |
| The code is not counted with the [lockout](#protection-against-guessing) | It is computed from a secret this browser was just given; guessing it gains nothing |
| There is no way past the step but finishing it. The person can only abandon the sign-in | Whoever holds a stolen password would decline it |
| Recovery codes are made when the factor is put in use and the person has no unused one, as from the security page, and are in the answer that satisfies the step, the one that completes the sign-in. They are shown once | Without them, losing the new factor would lock the person out |

**What it proves.** The method recorded is `enrollment`, whatever was enrolled. It counts as something the person has, so a password and an enrollment are multi-factor and satisfy the policy. It never resists phishing, even for a key: the factor was bound by whoever held the first factor, and a registration checks no signature. Nor does it prove that the person, rather than someone who has their password, enrolled it: that is trust on first use, the price of letting a person who never enrolled sign in under the policy ([Decision 0039](../../decisions/0039-enrolling-during-a-sign-in.md)). Every later sign-in asks for the factor.

**What an abandoned enrollment leaves.** Nothing that signs anyone in. The sign-in waits at the step until it expires, ten minutes after it started, or is ended. The secret of an application waits, sealed, in the credential context; it is never used to check a code at sign-in, cannot be confirmed after ten minutes, and is replaced by the next enrollment. A registration of a key lives five minutes, and the worker's cleanup removes it.

The pages are described in [the hosted pages](../hosted-pages.md#enrolling-a-second-factor-during-a-sign-in).

### Choosing a new password at a sign-in

A person whose password is [temporary](credential.md#temporary-passwords), given by an administrator, chooses a new one during the sign-in that proves it, before any session starts ([Decision 0111](../../decisions/0111-managing-people.md)). It is not a step of the flow: it comes after every step, as a last thing the sign-in waits for, `new_password`.

1. The password step proves the temporary password. The credential context says the password must be changed, and the transaction keeps that the sign-in **needs a new password**.
2. The sign-in goes on through its other steps as any sign-in does: a second factor the person has, or the enrollment of one under the tenant's policy.
3. When every step is satisfied, the sign-in does not complete. It waits for `new_password`.
4. The person chooses a new password. It is checked by the tenant's [password policy](tenant.md#password-policy), the list of breached passwords and the person's history, in which the temporary password is the current one. A password that is not acceptable is refused with the credential context's code, and the sign-in still waits: nothing is counted as a rejection.
5. The password is set without the mark, and the sign-in completes as [any sign-in completes](#completing-a-sign-in): the person is loaded again, the assurance checked, and the session started.

| Rule | Why |
|---|---|
| The new password is chosen after every step, second factors included | Whoever holds a stolen temporary password without the person's second factor cannot change the person's password and lock them out |
| There is no way past `new_password` but choosing one. The person can only abandon the sign-in, and the next one with the temporary password asks again | No session starts on a password someone else knows |
| Only a sign-in that proved the password with the password step asks. A sign-in with a passkey, a code or a link by email or an identity provider does not, and the mark stays until the password is used or changed | The temporary password was not used; the person who signs in another way may still change it on the account page |
| Submitting any step while the sign-in waits for `new_password`, or a new password while it waits for a step, is `authentication.unexpected_step` | The sign-in advances through what it waits for only |
| Choosing records `credential.password_set`, without the mark, and `authentication.temporary_password_replaced`, then `authentication.succeeded` | The audit log shows that the person, not the administrator, chose the password in use |
| A step-up that proves a temporary password asks for a new one too | The same rule wherever the password is proved |

The pages are described in [the hosted pages](../hosted-pages.md#choosing-a-new-password-at-a-sign-in).

### Routing

A tenant's [routing rules](federation.md#routing-and-home-realm-discovery) may say that some people sign in only through their organization's provider: Hodor's own ways, a password, a passkey, a code or a link by email, are not allowed for them. This context asks the route through its port `SignInRouting`, which the federation context answers, at every way in that reads an address or finds a person, as [how the server holds the route](federation.md#how-the-server-holds-the-route) lists: the identifier step, the password and the passkey, a code or a link by email, registration and recovery asked for, and the sign-in at their end. The flow is not changed: a refused identifier leaves the sign-in where it was, and a refused password or passkey is a rejection like any other. Without the port, as in an installation that offers no provider, nothing is routed.

### What makes a flow valid

A flow is checked before it can be used. It is valid when:

- it has at least one step, and no step key appears twice;
- every step names an authenticator the engine knows, or is a [choice](#choosing-among-second-factors), never required, of two to five that each prove a factor and establish nobody;
- no authenticator appears twice, as a step, an alternative or an option; only a substitute may stand for several steps;
- a step that establishes who is signing in comes before every step that proves it;
- the factors established by its required steps reach its minimum assurance;
- every step that establishes who is signing in is required;
- every step that is not required comes after every required step, and proves a factor;
- every alternative has a key no step or other alternative has, names an authenticator the engine knows that both establishes who is signing in and proves it, and reaches the minimum assurance by itself;
- every substitute stands for a step that is not required, names an authenticator the engine knows that proves a factor and does not establish who is signing in, and has a key no step and no alternative has;
- every conditional step has a [condition](#steps-and-authenticators), and only a conditional step has one.

An invalid flow is rejected as a whole. The engine never runs one. A version a tenant writes is held to further rules, about what the installation and the tenant offer, steps no sign-in can reach and its size, listed in [checking a version](#checking-a-version).

## Editing a tenant's flow

> [!NOTE]
> Built in Issue-191 of Milestone 26 ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md)). The visual canvas over the same interface is Issue-220.

A tenant changes how its people sign in by writing a **version** of its flow, checking it, trying it, and publishing it. Every version is a JSON document; the [administration interface](../../api/admin-api.md#the-sign-in-flow), the [admin console](../admin-console.md#the-flow-editor) and `hodor-cli flow` all edit the same document. How an administrator does it, step by step, is [edit the sign-in flow](../../guide/people/edit-the-sign-in-flow.md).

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

| Member | Meaning |
|---|---|
| `description` | What the version is for, at most 500 characters. Shown in the history |
| `minimum_assurance` | `single_factor`, `multi_factor` or `phishing_resistant`: what every sign-in must reach, whatever else asks less |
| `steps` | In order. A step names its `authenticator`, which is also its key, or is a `choice` under the `key` the tenant gives it; its `requirement`, `required`, `optional` or `conditional`; its `condition` when conditional; and its `substitutes` |
| `alternatives` | Each names its `authenticator`, which is also its key |

A step is keyed by its authenticator's kind, so the [interaction interface](../../api/interaction-api.md#signing-in) and the pages work unchanged for any flow; `GET /flow/authenticators` lists the kinds this installation offers, which the tenant has turned on, what each establishes and proves, and where each may be used.

![How an administrator edits a tenant's sign-in flow, between the administrator, the admin console, the administration interface and the tenant's flow versions and people with their factors: a draft is written in the console and kept with its report; a simulation reads the person's means and answers what the version and the flow in force would decide; a publication is checked against every rule and against locking every administrator out, then made final and in force](../../images/diagrams/authentication-flow-editing.svg)

1. The administrator writes a version in the console's editor: its steps, their conditions, its alternatives.
2. The console sends it to the administration interface as a draft.
3. The interface keeps the draft with the tenant's flow versions, and answers it; its report, every error and warning, is worked out whenever the console asks for it.
4. The administrator asks for a simulation against a person and a context.
5. The console sends the cases to the interface.
6. The interface reads the person's means and groups, and answers what the version and the flow in force would each decide. It keeps nothing and sends nothing.
7. The administrator publishes the version, with the tenant's slug typed after a sign-in of the last five minutes.
8. The console sends the publication with the tag of the flow it showed and the digest of the draft.
9. The interface checks every rule again, and that at least one administrator, the person publishing among them, could sign in under the version with the means they have now.
10. The interface makes the version final and in force, and records the publication. The sign-ins that start from then on run it; those already running finish on theirs.

`hodor-cli flow` does the same through the context, against the database, without the console or the interface.

### Versions of a flow

![The states of a version of a tenant's flow: draft makes a Draft; a Draft is changed under its tag, or removed; starting report-only makes it Final; publishing makes it Final and in force; a Final version is published or rolled back to and becomes in force; another version published makes the one in force Final again](../../images/diagrams/authentication-flow-version-states.svg)

| Rule | Why |
|---|---|
| Versions are numbered 1, 2, 3… within the tenant, never reused | A transaction, a publication and an audit record name a version by its number for good |
| A **draft** is changed only with `If-Match` and the tag of its read, which the change requires. It may be removed. A tenant holds at most 20 drafts | Two administrators editing one draft never overwrite each other ([changing what someone else changed](../../api/admin-conventions.md#changing-what-someone-else-changed)) |
| A version becomes **final**, for good, the first time it runs: when it is published or put in report-only. A final version is never changed or removed. A tenant holds at most 500 versions | What ran is what the history shows. Editing a final version drafts a new one from it, `{"from": 3}`, as the built-in flow is drafted from with `{"from": "built-in"}` |
| **The flow** is one resource with its own tag: the version in force, or `built-in`, the version in report-only, and the latest publication. Publishing, rolling back, and starting or stopping report-only require `If-Match` with that tag | Nobody publishes over a publication they did not see |
| Publishing names the digest of the draft it read; a draft changed since is refused with `authentication.flow_version_changed` | Nobody publishes a draft someone else changed under them |
| Every publication is recorded, in order: the version, the one before, who published it, when, and whether it was a rollback. That record is the history | The tenant can always tell what ran when |
| A **rollback** publishes the version in force before the current publication, or an earlier one it names, `built-in` included, as a new publication marked as a rollback. It is [checked](#administrators-are-never-locked-out) like a publication, except a rollback to `built-in`, which is always allowed | The version before is restored; the built-in flow is the floor every recovery comes back to |
| The version in force is read when a sign-in starts, from one row of the tenant. A version's document is kept in memory by each server, by tenant and number, since it never changes | A publication applies to every server's next sign-in, at the cost of one read |
| A step of the version in force whose authenticator the installation no longer offers, or the tenant turned off, is treated as one the person has no means for, and such an alternative as one not offered, never listed; an answer brought back from a provider after the tenant disabled its last one is still checked by the [federation context](federation.md), which rejects the sign-in step and records why; the [security posture](../../api/admin-api.md#the-security-posture) reports it, `flow_method_turned_off`. A sign-in never falls back to another flow by itself | A change of the installation does not stop a tenant signing in, completion still checks [what the sign-in must reach](#what-a-sign-in-must-reach), and nobody can set a fallback off to get around a step |

### Checking a version

A version is checked whenever its **report** is asked for, and again when it is published or put in report-only, against the installation and the tenant as they are at that moment. The report lists every problem found, not the first one only. Each problem has a code, the step or alternative it concerns, a message, and whether it is an error or a warning. A version with an error cannot be published or put in report-only.

| Error | When |
|---|---|
| `no_step`, `duplicate_key`, `unknown_authenticator`, `proof_before_identification`, `identification_not_required`, `not_identified`, `required_after_optional`, `proves_nothing`, `minimum_not_reached`, `alternative_invalid`, `substitute_invalid` | A rule of [what makes a flow valid](#what-makes-a-flow-valid), one code each |
| `duplicate_authenticator` | An authenticator appears twice, as steps, alternatives or options |
| `not_offered` | A step, an option, a substitute or an alternative names an authenticator this installation does not offer, such as `totp` without `HODOR_SECRET_KEYS` or `external` without identity providers, or one the tenant has not turned on: `email_code` or `email_link` while the [email sign-in policy](tenant.md#email-sign-in-policy) has it off, `text_message` or `text_message_code` while the [text message policy](tenant.md#text-message-policy) has it off, `external` while the tenant has no enabled provider |
| `choice_invalid` | A choice that is required, that has fewer than two or more than five options, or whose option establishes who is signing in or proves nothing |
| `condition_invalid` | A conditional step without a condition, a condition on a step that is not conditional, a fact or a member that is not in [the table](#steps-and-authenticators), an application or a group the tenant does not have, a range that is not CIDR |
| `never_performed` | No sign-in can reach the step: its condition is false whatever the facts are. The facts are taken as free, each true or false, except that `multi_factor_not_reached` is false when the required steps and every alternative are multi-factor by themselves, and the three facts about assurance are false when they are all phishing-resistant. Two ranges or two groups are taken as independent, so the check finds what the logic alone makes impossible |
| `too_large` | A limit of the table below is passed; the message names it |

| Warning | When |
|---|---|
| `always_performed` | A condition true whatever the facts are: the step might as well be optional |
| `administrators_locked_out` | Administrators who could not sign in under the version, each named; see [below](#administrators-are-never-locked-out) |
| `method_not_in_flow` | The tenant turned on a code or a link by email, which the version does not offer |

| Limit | Value |
|---|---|
| Steps | 1 to 12 |
| Alternatives | 0 to 8 |
| Options of a choice | 2 to 5 |
| Substitutes of a step | 0 to 3 |
| A condition | At most 8 facts and 3 levels of `all`, `any` and `not`, so that checking whether it can hold looks at 256 combinations at most |
| Entries of `application_in`, `address_in` and `member_of` | 1 to 20 |
| The description | At most 500 characters |
| The document | At most 32 kibibytes |
| Drafts, versions | 20 drafts and 500 versions a tenant |

**A flow cannot loop.** It is an ordered list, read forwards: each step is performed or passed over, and the sign-in moves to the next. Nothing points back to an earlier step, so no version has a loop to find. **A flow cannot end without authenticating**: its required steps, and each alternative alone, establish who is signing in and reach the minimum assurance, which is at least one factor; and whatever the flow says, [completion](#completing-a-sign-in) checks what the sign-in must reach.

### Sign-in signals

After the first proof, the engine takes a snapshot of the person's signals. A sign-in reads up to 100 completed sign-ins from the same tenant and person in the preceding 90 days, subject to earlier cleanup. Refusals and step-ups never establish a familiar address. Migration 0206 stores the snapshot with the transaction. Subsequent steps and report-only evaluation read that snapshot. The successful authentication event includes the facts. The built-in flow grants no assurance for a known place or network.

The separate [browser cookie](../../api/interaction-api.md#recognized-browsers) supplies `new_device` and `trusted_device`. A recognized browser can be untrusted. A missing, expired or mismatched cookie makes the browser new. If a browser loses trust while a proof is pending, completion fails and the person must start again. Recognition and trust never count as a factor. Implement `RiskSignalSource` to supply another source at composition time. Keep device trust bound to the session store, which rechecks it before completion.

Without a [local database](../../operations/deployment.md#approximate-sign-in-location), `place_unknown` holds and the country and travel conditions are false. Choose the effect explicitly in the flow. For example, use a conditional second factor with `{"all":[{"fact":"new_address"},{"fact":"multi_factor_not_reached"}]}` to ask for more proof when the new network is the only reason to ask.

### Simulating a version

A **simulation** says what a version, and the flow in force beside it, would decide for a person in a context, without anything happening. `POST /flow/versions/{number}/simulations` takes 1 to 20 cases and answers at once.

| Part of a case | What it is |
|---|---|
| The person | A user of the tenant by identifier, whose means are read as they are now: whether they have a password, an authenticator application in use, an HOTP token in use, a verified phone number, security keys, passkeys, recovery codes, identities linked to an enabled provider, and their groups. Or a person described by their means and groups alone, who has no account |
| The context | The application, the address, the levels asked for in `acr_values`, `max_age`, whether it is a step-up and the methods the session carries, and the alternative the person uses, if any |

For each case, for the version and for the flow in force, the answer gives:

- each step in order, `performed` or `passed_over`, and why it was passed over: `condition_false`, `no_means`, `carried` in a step-up, or `not_offered`;
- for a choice, the options offered;
- the alternatives offered;
- whether the sign-in could complete, with which methods, at which assurance and under which `acr` of the tenant, or why it could not: `assurance_not_reachable` or `may_not_sign_in`;
- whether the version and the flow in force differ.

It assumes the person answers rightly every step they are asked, and chooses the first option offered.

| Rule | Why |
|---|---|
| A simulation runs the engine's own decisions, the conditions, the means, the reachable assurance, without its authenticators: no transaction is stored, no challenge made, no code or link sent, no attempt counted, no session touched | It changes nothing and sends nothing; trying a flow on a real person never reaches that person |
| A draft can be simulated as it is, errors included; its report says what would stop it being published | An administrator tries a version while writing it |
| Naming a real person is recorded, once a request, as `authentication.flow_simulated`, with the people named | Their means are read; the audit log shows who looked |

### Report-only

**Report-only** runs a version beside the flow in force on the tenant's real sign-ins, and records what it would have decided, without deciding anything.

![How report-only records what a version would have decided beside what the flow in force did, between the person's browser, the sign-in engine, the administration interface, and the tenant's flow versions and report-only records](../../images/diagrams/authentication-flow-report-only.svg)

1. A person starts a sign-in.
2. The engine reads the version in force, and starts the sign-in on it.
3. The person answers the steps of the version in force, and only those.
4. The sign-in completes or fails, in its own unit of work, and the browser gets its answer.
5. Only then does the engine work out what the version in report-only would have asked of the same person in the same context, with the means they had, and record it beside what was asked.
6. The administrator asks for the records and their summary.
7. The administration interface reads them from the tenant's records.

| Rule | Why |
|---|---|
| One version at a time is in report-only, for 1 to 30 days, 7 by default. Starting it makes the version final. It ends when it is stopped, when its days are over, when the version is published, or after 100,000 records | What was recorded is what one version would have done |
| Every sign-in and step-up of the tenant that completes, or fails at completion, is recorded. One abandoned, expired or ended by rejections is not | What matters is what the version would have asked of people who got to the end |
| The record holds the version in force and the version in report-only, the sign-in, the person, the application, whether it was a step-up, the methods asked, the steps the version would have asked, whether the person could have completed it, and a comparison: `same`, `asks_more`, `asks_less`, `asks_otherwise` or `cannot_complete` | Beside each other, what was done and what would have been |
| It holds no address, identifier typed, code or secret | It says what was asked, not what was answered |
| The record is made after the sign-in's own unit of work has committed and its answer is decided, in a unit of work of its own. It performs no step, makes no challenge, sends nothing, counts no attempt, and writes nothing to the transaction or the session | **Report-only never changes a sign-in** |
| It is given 100 milliseconds. A failure, or an evaluation that takes longer, is counted in the metric `hodor.authentication.flow_report.skipped` and logged without anything about the person, and the record is not made | A slow or failing record neither delays nor refuses anyone |
| The records are read a page at a time, filtered by comparison and application, with a summary of the counts. They are kept 30 days after the run ended, then removed by the worker's cleanup; erasing a person removes theirs | A tenant reads what it needs and does not keep it for ever |

### Administrators are never locked out

A version that nobody able to repair the flow could sign in under would leave the tenant without a way back through its own pages. Two guards prevent it.

**A check before every publication and rollback.** An **administrator**, here, is an active person who holds, directly or through a group, a role of the namespace `hodor:admin` that gives `flows:write`. For each of them, at most 500, the check simulates a sign-in to the console with their means as they are now: no application, from an address in none of the version's ranges, and what must be reached the highest of the version's minimum, the tenant's [second factor policy](tenant.md#authentication-policy) and its [administrator session policy](tenant.md#administrator-session-policy). Routing rules apply as for an address no rule's network holds.

| Rule | Why |
|---|---|
| A publication, or a rollback to anything but `built-in`, is refused with `authentication.flow_would_lock_out` unless at least one administrator could sign in | Someone must be able to repair the flow |
| When a person publishes, through the console or with an access token, they must be one of those who could sign in | Whoever publishes is not cut off by what they publish |
| Every administrator who could not is named in the report, as the warning `administrators_locked_out`, and shown before the console publishes | A tenant requiring security keys while some administrators have none is not stopped; it is told who must add one |
| A person who could set up a second factor at the enrollment step counts as one who could sign in, unless the session must be phishing-resistant | They will set it up at their next sign-in; an enrollment never resists phishing |
| The console's step-up runs the same flow | An administrator who can sign in can also prove who they are again before an action |

**A way back that needs no sign-in.** `hodor-cli flow rollback --tenant <slug> --version built-in` works against the database, as `hodor-cli admin bootstrap` does, and the token `admin bootstrap` prints reaches the administration interface without any sign-in. An operator therefore always brings a tenant back to the built-in flow, whatever was published.

### Who may edit a flow, and from where

Reading the flow, its versions, their reports, the publications and the records of report-only needs `flows:read`, which the tenant auditor holds. Every change, simulating included, needs `flows:write` ([the permissions](authorization.md#permissions)). Through the console, publishing is an action of level 3 and rolling back of level 2, both after a sign-in of the last five minutes ([the dangerous action ladder](../admin-console.md#the-dangerous-action-ladder)).

| Command | What it does |
|---|---|
| `hodor-cli flow show --tenant <slug>` | Prints the version in force, or `built-in`, the version in report-only with its end, and the latest publications |
| `hodor-cli flow built-in --tenant <slug>` | Prints the built-in flow of this installation as a document |
| `hodor-cli flow versions --tenant <slug>` | Prints each version: its number, state, whether it is in force or in report-only, who drafted it and when it last changed |
| `hodor-cli flow get --tenant <slug> --version <number>` | Prints a version's document and its report |
| `hodor-cli flow draft --tenant <slug> (--file <document> \| --from <number\|built-in>)` | Drafts a version and prints its number and report |
| `hodor-cli flow change --tenant <slug> --version <number> --file <document>` | Replaces a draft's document |
| `hodor-cli flow remove --tenant <slug> --version <number>` | Removes a draft |
| `hodor-cli flow simulate --tenant <slug> --version <number> --cases <file>` | Prints, for each case, the decisions of the version and of the flow in force |
| `hodor-cli flow report-only start --tenant <slug> --version <number> [--days <1 to 30>]` | Puts a version in report-only |
| `hodor-cli flow report-only stop --tenant <slug>` | Ends report-only |
| `hodor-cli flow report-only results --tenant <slug> [--comparison <comparison>] [--application <identifier>]` | Prints the summary, then each record |
| `hodor-cli flow publish --tenant <slug> --version <number>` | Publishes a version, after every check |
| `hodor-cli flow rollback --tenant <slug> [--version <number\|built-in>]` | Publishes the version in force before, or the one named |

The commands need `HODOR_DATABASE_URL`, and `HODOR_SECRET_KEYS` and the providers' settings as the server has them, so that they check a version against what the server offers. They send no tags: they act as the system, and the check against locking out then asks that at least one administrator could sign in. A refusal has the code the interface would give, and the command exits with a status that is not zero.

## A sign-in in progress

Each execution of a flow is a **transaction**: the server-side record of how far one sign-in has got. The browser holds only a reference to it.

| Field | Meaning |
|---|---|
| Identifier | Refers to the transaction |
| Binding | The hash of a secret given only to the browser that started the sign-in. Every later operation must present the secret; without it the transaction is treated as if it did not exist |
| Flow name and version | What is being executed: `built-in`, or `tenant` and the number of the version in force when the sign-in started |
| Current step | The next step to be satisfied. Steps passed over are behind it |
| Candidate | Who is trying to sign in, once the identifier step has run. Empty when the identifier belongs to nobody, which the person signing in must not be able to tell |
| Identifier key | A digest of the normalized identifier typed, used to count attempts. The identifier itself is not kept |
| Satisfied methods | Which methods have been satisfied so far in this transaction. They are passed on to the session, which is where the `amr` of a token comes from |
| Carried methods | For a [step-up](#step-up) only: the methods the session proved earlier that still count. Together with the satisfied methods they make the assurance of the sign-in |
| Demanded assurance | For a step-up only: what the application asked for. Empty for every other sign-in |
| Session raised | For a step-up only: the session the sign-in raises instead of starting one |
| Challenge | The challenge the current step asked for, if it needs one. Empty again once the step is submitted |
| Enrollment begun | The kind and the identifier of the [enrollment](#enrolling-a-second-factor-during-a-sign-in) this sign-in began, if any. Kept when the step is rejected, empty again once it is satisfied |
| Needs a new password | Whether the password step proved a [temporary password](#choosing-a-new-password-at-a-sign-in), so that the sign-in waits for `new_password` once its steps are satisfied |
| Rejections | How many times a step was rejected in this transaction |
| Expires at | Ten minutes after the start |
| Client | The address and browser description, passed on to the session |
| Application | The application of the client whose pending authorization request the browser held when the sign-in started, or none. Read by the [routing rules](federation.md#which-rule-decides) |

![The states of a sign-in in progress: start makes it In progress; a satisfied step with more steps remaining, or a rejected step with attempts remaining, keeps it In progress; the last step satisfied makes it Completed; too many rejections make it Failed; ten minutes passed make it Expired; Completed, Failed and Expired end it](../../images/diagrams/authentication-sign-in-states.svg)

Rules:

- A transaction advances only through its current step. Input for any other step is refused.
- When a step is satisfied, the steps after it that are to be passed over are passed over at once, so the current step is always one that is performed.
- A rejected step does not advance the transaction. After five rejections the transaction fails and a new one must be started.
- A transaction expires ten minutes after it starts, whatever its progress.
- A transaction completes exactly once. Completion is what starts the session; if two requests try to complete the same transaction, one wins and the other is refused.
- A completed, failed or expired transaction accepts nothing.
- A transaction can be continued only by whoever holds its secret. The secret has 256 bits of randomness, is returned once when the sign-in starts, and is stored only as its SHA-256 hash. How it reaches the browser is described in [the interaction interface](../../api/interaction-api.md#how-a-sign-in-is-tied-to-one-browser).

## What the person signing in can and cannot learn

A sign-in form is the most probed surface of the system. The rules below hold for every flow.

- **The identifier step always succeeds.** Whether the identifier belongs to a user, to a user who may not sign in, or to nobody, the answer is the same and the flow moves on to the password step.
- **A rejected password looks the same in every case**: wrong password, no such user, a user without a password, or a user who is suspended, pending or closed. The answer is one generic rejection, and the same amount of hashing work is done ([credential context](credential.md#checking-a-password-without-revealing-anything)).
- **A user who may not sign in is never told why at this stage.** The password is still checked, and the answer is the generic rejection even when the password is right.
- **Being limited is not a secret.** "Too many attempts, try again later" may be shown, because the limit applies to an identifier whether or not it belongs to anyone.
- **Routing tells nothing about accounts.** When the tenant's [routing rules](federation.md#routing-and-home-realm-discovery) refuse Hodor's own ways for a domain, the identifier step is refused for every address of the domain alike, and a person of the domain who reached the password by typing a username is rejected as a wrong password is ([what discovery tells](federation.md#what-discovery-tells)).

## Protection against guessing

Failed password attempts are counted, per tenant, against two things: the identifier that was typed and the address the attempt came from.

| Count | Limit | Effect when reached |
|---|---|---|
| Failures for one identifier within the tenant's window | The tenant's [lockout policy](tenant.md#lockout-policy): 5 failures in 15 minutes by default | The identifier is locked out |
| Failures from one address within the same window | Ten times the identifier limit | The address is locked out |

- **Lockouts grow.** The first lasts the policy's first lockout duration, one minute by default. Each further lockout of the same identifier doubles it, up to the policy's longest duration, one hour by default.
- **A lockout is on the identifier, not on the account.** It applies equally to an identifier that belongs to nobody, so it reveals nothing, and an attacker cannot use it to learn which accounts exist.
- **While locked out, no password is checked.** The attempt is refused with "too many attempts" and the time to wait. Not checking is the point: guesses made during a lockout teach the attacker nothing.
- **A successful sign-in clears the identifier's count and its lockout history.**
- **Counting is by a digest of the normalized identifier.** The identifier itself is not stored with the counts.
- **After an alternative, counting is by the person.** A sign-in through an identity provider or a passkey types no identifier; neither does one by email, whose code or link is counted against the address asked about, nor one by text message, whose code is counted against the number asked about. When it goes on to a second factor, a code of an authenticator application, of an HOTP token or by text message, or a recovery code, those attempts are counted against a key made from the person's identifier in Hodor, with the same limits; without one, a second factor after an alternative could never be accepted.
- **An attempt is counted when it is admitted, before the password is checked**, and the identifier's count is cleared if the attempt succeeds. Counting first is what makes the limit exact: when many attempts arrive at the same moment, only as many as the limit reach the password check. The price is that an attempt cut short by an outage still counts.
- **The same sign-in submitted many times at once** counts once per submission until one of them succeeds. If more arrive together than the limit allows, the surplus is answered with "too many attempts"; one submission completes the sign-in, exactly one session starts, and the success clears the count, so nothing remains locked.
- **Addresses keep their count after a success.** Signing in to one's own account does not buy an address more guesses.

A lockout can be used to keep a real user out by failing on purpose. That is the cost of this protection; the short, growing durations limit it, and stronger answers such as recognizing the user's own device belong to Phase 4.

## Completing a sign-in

When the last step is satisfied:

1. The candidate is loaded again and must be allowed to sign in. This is the last check, made at the moment of completion. Only an Active person is: a [service account or an agent](identity.md#service-accounts-and-agents) is refused here even if a step was somehow satisfied for it, as it is by the password step, the passkey alternative, an external identity, a step-up and password recovery, which all ask the same rule.
   A sign-in that [needs a new password](#choosing-a-new-password-at-a-sign-in) reaches this point only once the person chose one.
2. The satisfied methods must reach [what the sign-in must reach](#what-a-sign-in-must-reach), with the tenant's policy as it is now. If they do not, the sign-in fails as in step 1: `authentication.failed` is recorded and no session starts.
3. The transaction is marked completed. Only one request can do this.
   Then the port `SignInCompletion` is told that the sign-in completed, as whom and with which methods: the federation context makes there the [link that waited](federation.md#linking-at-a-sign-in) for this sign-in, when the person proved the account it was for ([Decision 0127](../../decisions/0127-linking-with-proof-of-control.md)). If it fails with an error, no session starts and the person signs in again.
4. A session is started for the user, with the methods that were satisfied, the assurance they amount to, the tenant's session timeouts and the client details. A [step-up](#step-up) raises its session instead.
5. When the user is a [break-glass account](identity.md#break-glass-accounts), the use is recorded, `sign_in` for a new session and `step_up` for a raised one ([Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)). If it cannot be recorded, the sign-in fails with the error and the token is never returned: the use of a break-glass account is never silent.
6. When the person [asked for their account's deletion](identity.md#deletion-asked-by-the-person) and it is still due, it is cancelled: the identity context clears it and records `identity.deletion_cancelled`, with the person as the actor ([Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)).
7. `authentication.succeeded` is recorded, in the same unit of work as the cancellation.

The session token is returned to the caller, which hands it to the browser. Nothing else about the session leaves the server.

Marking the transaction completed and starting the session are two separate writes. If the second fails, the transaction is already spent and the person signs in again; the failure can never leave a session without a completed sign-in behind it.

### Events

| Event type | When |
|---|---|
| `authentication.succeeded` | A sign-in completed; carries the user, the session and the methods |
| `authentication.failed` | A step was rejected; carries the step and, when known, the user. Never the identifier typed or anything about the password |
| `authentication.locked_out` | An identifier or an address reached its limit; carries which kind and until when |
| `authentication.registration_completed` | A person finished registering; carries the user |
| `authentication.recovery_requested` | A recovery link was sent; carries the user. Not recorded when the address belongs to nobody |
| `authentication.email_sign_in_sent` | A code or a link to sign in was sent; carries the user and the method, `email_code` or `email_link`. Not recorded when the address belongs to nobody |
| `authentication.text_message_sent` | A code by text message was queued; carries the user and the purpose, `sign_in`, `second_factor` or `phone_verification`. Not recorded when the number belongs to nobody. Issue-190 |
| `authentication.second_factor_enrolled` | A person put a second factor in use during a sign-in; carries the user and the kind, `authenticator_application`, `security_key` or `passkey`. The credential context records its own events of the same change |
| `authentication.password_reset` | A person chose a new password with a recovery link; carries the user |
| `authentication.temporary_password_replaced` | A person chose a new password in place of a temporary one, during a sign-in; carries the user |
| `authentication.temporary_password_given` | An administrator gave a person a temporary password; carries the user. The actor is the administrator |
| `authentication.password_changed` | A person changed their own password on the account page; carries the user |
| `authentication.email_change_requested` | A link to change a person's address was sent; carries the user. The actor is the person or the administrator who asked. Not recorded when the person asked for an address another person has |
| `authentication.email_changed` | A person followed the link, and their address was replaced; carries the user |
| `authentication.flow_version_drafted` | A version of the tenant's flow was drafted; carries its number, its digest and what it was drafted from. The actor is the administrator, or the system for `hodor-cli` (Issue-191) |
| `authentication.flow_version_changed` | A draft's document was replaced; carries its number and its new digest |
| `authentication.flow_version_removed` | A draft was removed; carries its number |
| `authentication.flow_published` | A version, or `built-in`, was put in force; carries it, its digest, the version before, whether it was a rollback, and how many administrators could not sign in under it |
| `authentication.flow_report_only_started` | A version was put in report-only; carries its number and when it ends |
| `authentication.flow_report_only_ended` | Report-only ended; carries the version, how many records it made, and why: `stopped`, `expired`, `published` or `full` |
| `authentication.flow_simulated` | A version was simulated against people of the tenant; carries its number, how many cases, and the people named as its targets. Not recorded for cases that name no one |

No event carries an email address, a phone number, a token, a code or a link. No event of a flow carries its document: its digest names it.

## Step-up

A person who is signed in can be asked to prove more without signing in again from the start: a **step-up**. An application asks for it with `acr_values` or `max_age` ([the OAuth context](oauth.md#assurance-and-step-up)); the step-up asks only for what the session lacks, and then **raises** the session: the same session, with the new methods, a stronger assurance and a new token.

A step-up is a transaction like any other, through the same flow and the same engine, started in a state a sign-in could have reached by itself:

| Part of the transaction | At the start of a step-up |
|---|---|
| Candidate | The person the session belongs to. Nobody else can be signed in by it |
| Identifier key | The digest of the person's primary login identifier, made as the identifier step makes it, so that what they get wrong is counted together with what is typed for them |
| Carried methods | The methods of the session that still count: all of them, or, when the request gave `max_age`, those proven within it |
| Current step | The first required step whose method is not carried. The identifier step needs no method and is never asked again. When a carried method came from an alternative, such as an identity provider or a passkey, every required step is satisfied, as the alternative itself satisfied them |
| Demanded assurance | The requirement of the level the application asked for, or nothing when it asked only for a fresh sign-in |
| Session raised | The session |

From there the steps that are not required are performed or passed over by their conditions as in any sign-in, with what the sign-in must reach raised to the demanded assurance. A person with a password session who is asked for a multi-factor sign-in is asked for their security key or their code, and nothing else; asked for a phishing-resistant one, for their security key.

| Rule | Why |
|---|---|
| A step-up is started by the authorization endpoint, by the approval of a backchannel request, or by the console interface when an administrator must prove who they are again ([Decision 0115](../../decisions/0115-administrators-sessions.md)), always for the session the browser holds, never by the person choosing what it carries or demands | The browser cannot ask for a step-up of a session it does not hold, nor choose what is carried |
| An alternative is never accepted in a step-up: it is accepted only while no step of the flow has been satisfied | The person is already identified. A person who wants to sign in as someone else signs in again (`prompt=login`) |
| A step-up whose demanded assurance the person cannot reach is not started. It can be reached when the carried methods together with the methods of every remaining step the person has the means for amount to it | A person with no security key is not asked for a code that cannot help; the application is told at once (`unmet_authentication_requirements`) |
| A step-up whose carried methods already reach what it must reach is not started either | There would be nothing to ask |
| The completion of a step-up raises the session it was started for, only if that session is still active and still the person's | A session ended meanwhile is not brought back |
| Raising gives the session a new token, as [the session context](session.md#lifecycle) does whenever what a session may do increases | A token captured before the step-up does not ride along |
| `authentication.succeeded` is recorded for a step-up like for any sign-in, with the methods proven in it | The audit log shows each time the person proved something |

## Registration and password recovery

Two things a person does without being signed in, both proved through their mailbox: creating an account, and choosing a new password after forgetting the old one. Both follow the same shape: ask, receive a link by email, finish with the link.

![Registration and password recovery, between the person, Hodor and the person's mailbox: the person asks, giving an email address; Hodor gives the same answer whoever the address belongs to, and sends a message with a link to the mailbox if there is one to send; the person reads the message, then finishes, giving the token from the link and a password; Hodor answers done](../../images/diagrams/authentication-mailbox-proof.svg)

### The rule both follow: only the mailbox decides

- **The answer to "ask" never depends on the address.** Whether the address has an account, has none, or is not even well formed, the response is the same. What differs is the message that arrives in the mailbox, which only its owner reads.
- **The password is chosen at the end, by whoever holds the link**, never at the start. Someone who types another person's address when asking gains nothing: no account exists yet, no password was set, and the link goes to the owner.
- **A token works once.** Of any number of requests that present it at the same moment, one succeeds.
- **Asking again makes earlier links stop working.** Only the newest link for an address is good.

### Verification tokens

A verification token is what a link carries. It is 32 random bytes written as 64 hexadecimal characters, made and stored exactly like a [session token](session.md): Hodor keeps only its SHA-256, so a copy of the database yields no usable link.

| Purpose | Lives for | Belongs to |
|---|---|---|
| `registration` | 24 hours | An email address that has no account yet |
| `password_recovery` | 1 hour | A user |
| `email_change` | 24 hours | A user, and the new address the link was sent to |

A token is good while it is unused, unexpired and not replaced by a newer one of the same purpose for the same address or user.

The link in the message has the form `{public address}/tenants/{slug}/account/{page}#token={token}`, where the page is `complete-registration`, `reset-password` or `confirm-email`. The token is in the fragment, the part after `#`, which a browser never sends to a server and never includes in a `Referer` header: it does not reach access logs. The page reads it and sends it in the body of the request that finishes. The pages are described in [the hosted pages](../hosted-pages.md).

The public address is the installation's `HODOR_PUBLIC_URL` setting.

### Registration

Registration creates an account for a person. It is offered only when the tenant's [registration policy](tenant.md#registration-policy) is open; otherwise asking is refused, and saying so reveals nothing about anyone.

**Asking.** The person gives an email address and, optionally, the language they read.

| The address | What happens | Message sent |
|---|---|---|
| Has no account | A `registration` token is made for it | `email_verification`, with the link |
| Has an account | Nothing changes | `already_registered`, with no link |
| Is not a well-formed address | Nothing | None |

No user is created at this point. An address that is never confirmed leaves nothing behind but an expired token.

**Finishing.** The person presents the token and chooses a password, and may give a display name.

1. The token is looked up. An unknown, used, replaced or expired token is refused, all four in the same way.
2. The password is checked against the tenant's [password policy](tenant.md#password-policy). A password that is not acceptable is refused and the token stays good, so the person can choose another.
3. The token is used up. Only one request gets past this point.
4. The user is created, already active, with the address as a verified login identifier, and the password is set.

If the address acquired an account between asking and finishing, step 4 is refused and the token is spent. The person is told the link no longer works.

If setting the password fails after the user was created, which happens only when the server is too busy to hash it, the account exists without a password. The person is told to try later, and gets in by recovering the password: the address is already verified.

Finishing then [signs the person in](#signed-in-at-the-end), through what their sign-in still asks.

### Password recovery

**Asking.** The person gives an email address.

| The address | What happens | Message sent |
|---|---|---|
| Belongs to a user who may sign in | A `password_recovery` token is made for the user | `password_recovery`, with the link, in the user's language |
| Anything else | Nothing | None |

**Finishing.** The person presents the token and chooses a new password.

1. The token is looked up; refused as above if it is not good.
2. The user is loaded and must still be allowed to sign in.
3. The password is checked against the tenant's policy, including the user's own names and their previous passwords. A password that is not acceptable is refused and the token stays good.
4. The token is used up. Only one request gets past this point.
5. The password is set.
6. Every session of the user is ended. Whoever had access with the old password loses it.
7. The address the link was sent to is marked verified, since the person just proved they read it; the count of failed attempts for it is cleared, so that the person is not kept out by a lockout their own forgetting caused.
8. `password_changed` is sent to the address, so that the owner hears of a change they did not make.
9. The person is [signed in](#signed-in-at-the-end), through what their sign-in still asks: their second factor, when they have one.

### Signed in at the end

Finishing a registration or a recovery starts a sign-in for the person, with the password just set proven, as a [step-up](#step-up) starts one with the methods it carries (Issue-176, [Decision 0119](../../decisions/0119-the-account-pages-completed.md)):

| Part of the transaction | At the start |
|---|---|
| Candidate | The person the token was for, loaded again: only one who may sign in |
| Identifier key | The digest of the address the token was sent to, as the identifier step makes it |
| Carried methods | `password`, proven now |
| Current step | The first step of the tenant's flow whose method is not carried: the identifier and password steps are satisfied, and the second factor, or the [enrollment step](#enrolling-a-second-factor-during-a-sign-in) under a policy that requires one, is asked as at any sign-in |
| Session raised | None: a new session starts |

| Outcome | What happens |
|---|---|
| Every step is satisfied | The sign-in [completes](#completing-a-sign-in) at once, and the answer carries the session token |
| A step remains | The sign-in is kept, as any sign-in in progress, and the answer carries its identifier and secret, for the browser's sign-in cookie, and the step |
| The person cannot reach what the sign-in must reach, or may no longer sign in | No sign-in is started; the person signs in as before |

| Rule | Why |
|---|---|
| The second factor is still asked | Recovery proves the mailbox and the password, nothing of a security key: anyone who reads the person's mailbox must not pass their second factor (Threat-Identity-07) |
| Recovery ends every session first, then starts the new one | Whoever had access with the old password loses it; the person who recovered keeps theirs |
| An alternative is never offered in it | The person is already identified, as in a step-up |
| `authentication.succeeded` is recorded when it completes, as for any sign-in | The audit log shows each sign-in |

### Limits

Asking is limited in the same way as password attempts, with the tenant's [lockout policy](tenant.md#lockout-policy): by the address asked about and by the address the request comes from. This keeps anyone from filling a mailbox with messages. The counts are kept apart from those of sign-in, so asking for recovery never locks a person out of signing in. Being limited is answered with "too many attempts" and reveals nothing, since the limit applies to any address. Finishing clears the count for the address, as a successful sign-in does: a person who asked several times and then finished starts again from nothing.

Finishing is not limited. A token cannot be guessed, and no password is hashed unless the token is good.

### What is stored together

Making a token and putting its message in the [message queue](notification.md) happen in one transaction: there is never a token nobody was told about, nor a message whose link was never good.

Finishing spans several contexts, each of which commits on its own. The order above is chosen so that a failure part-way never leaves a hole: once the token is used up, anything that fails afterwards costs the person a new request, never a second use of the token or an account without a password that anyone can reach.

## A person's address and password

A signed-in person changes their own email address and password on [the account page](../hosted-pages.md#a-persons-account), through [the interaction interface](../../api/interaction-api.md#a-persons-address-and-password); an administrator changes a person's address and gives a temporary password through [the administration interface](../../api/admin-api.md#a-users-life). `AccountService` holds these use cases, beside registration and recovery ([Decision 0111](../../decisions/0111-managing-people.md)).

### Changing an email address

A new address is proved through its mailbox before it is used, as registration proves one; until then it is not a login identifier ([changing a person's email address](identity.md#changing-a-persons-email-address)).

**Asking, by the person.** The person gives the new address on the account page.

| Rule | Why |
|---|---|
| Asking needs a [recent sign-in](#proving-oneself-again), within five minutes, or is refused with `authentication.recent_sign_in_required` before anything is read | Someone who finds a browser left signed in must not move the account to an address of their own |
| Asking is limited like asking for a recovery link, by the new address and by the address of the request, with the tenant's lockout policy, in counts of its own | Nobody fills a mailbox with messages |
| An address that is not well formed is refused with `identity.email_invalid`; the person's own primary address with `identity.identifier_duplicate` | Both are what the person typed, and say nothing about anyone else |
| Otherwise the answer is the same whether the address is free or another person's | Asking must not tell whether an address has an account |

| The new address | What happens | Message sent |
|---|---|---|
| Has no account in the tenant | An `email_change` token is made for the person and the address, in place of any earlier one of the person | `email_change_verification`, with the link, to the new address, in the person's language |
| Is another person's | Nothing changes | `email_in_use`, with no link, to that address |

**Asking, by an administrator.** The same, without a recent sign-in and without the limit, which an administrator's requests do not need; an address another person has is refused with `identity.identifier_taken`, since the administrator may see the tenant's people, and one the person has already with `identity.identifier_duplicate`. The person must be a person who is not Deleted.

**Finishing.** Whoever holds the link presents its token, signed in or not: the link may be opened on another device.

1. The token is looked up. An unknown, used, replaced or expired token is refused, all four in the same way, `authentication.verification_token_invalid`.
2. The person is loaded; one who is Deleted is refused in the same way.
3. The token is used up. Only one request gets past this point.
4. The identity context replaces the address: the new one added verified and made primary, the previous primary address removed. An address another person took while the link waited is refused in the same way, and the token is spent.
5. `email_changed` is sent to the previous address, so that its owner hears of a change they did not make.

The new address's count of failed attempts is not touched, and no session ends: the person who followed the link proved they read the new mailbox, and nothing else changed.

### Adding a phone number

A person adds a phone number on [the security page](../hosted-pages.md#a-persons-own-factors), in a tenant whose [text message policy](tenant.md#text-message-policy) turned phone numbers on. The number becomes a [login identifier](identity.md#phone-numbers) only once the code texted to it is typed back: before that, it finds nobody and receives nothing else.

![The life of a phone number on an account: asking sends a code and the number waits; the code typed back makes it a verified login identifier; five wrong codes or five minutes end the wait; a verified number is removed by the person or an administrator, or moved to another person of the tenant who verifies it](../../images/diagrams/identity-phone-number-states.svg)

**Asking.** The person gives the number, from a [recent sign-in](#proving-oneself-again).

| Rule | Why |
|---|---|
| A number not in E.164, or of a country the tenant did not list, is refused, `identity.phone_number_invalid` or `identity.phone_number_country_not_allowed`; the person's own number, `identity.identifier_duplicate` | Each says only what the person typed |
| Otherwise the answer is the same whether the number is free or another person's, and the code goes to the number either way | Asking must not tell whether a number has an account |
| Asking is limited as asking for a code to sign in is: [by the number, by the address and by the tenant](#limits) | Nobody fills a stranger's phone, or the tenant's bill |
| A new asking replaces the code waiting, for the same or another number | One number waits at a time |

**Confirming.** The person types the code within five minutes. Confirming finishes what asking began, and needs no recent sign-in.

1. The code is checked against the one waiting for this person. A wrong code is answered `authentication.phone_verification_code_wrong`; five wrong codes, or five minutes, end the wait, `authentication.phone_verification_not_found`, and the person asks again.
2. When another person of the tenant holds the number, it is taken from them: the identity context removes it, recording `identity.identifier_removed` with the reason `claimed_by_another`, and `phone_number_removed` is sent to their primary address. The one who typed the code is the one who receives the number's texts now; operators give numbers again.
3. The identity context gives the person the number, verified and primary of its kind, in place of the one they had, recording `identity.identifier_added` and `identity.identifier_verified`.
4. `phone_number_added` is sent to the person's primary address, so that a number added by someone holding their session does not go unnoticed (Threat-Identity-06).
5. When the tenant uses text messages as a second factor and the number is the person's first second factor, recovery codes are made and returned once, as for [any first factor](#adding-a-factor).

**Removing.** The person removes their number from a recent sign-in, or an administrator removes it. Under a tenant that requires a second factor, the person's removal of a number that is their [last second factor](#the-last-second-factor) is refused. Removing a number the person does not have is `identity.phone_number_not_found`.

### Changing one's own password

The person gives their current password and a new one.

1. The attempt is counted, before the current password is looked at, against the person, by the key their [step-ups](#step-up) are counted by, and against the address of the request, with the tenant's lockout rules: the counts of the password at sign-in. While a lockout is in force the answer is `authentication.too_many_attempts`.
2. The credential context checks the current password, `credential.current_password_wrong` when it is wrong, and the new one by the tenant's policy and the list of breached passwords; the new one is stored without the mark of a temporary password.
3. The count is cleared, as a right password at sign-in clears it.
4. Every other session of the person ends, with the reason `password_changed`. The session that asked stays.
5. `password_changed` is sent to the person's primary address.

No recent sign-in is needed: the current password is the proof.

### A temporary password given by an administrator

An administrator gives a person a [temporary password](credential.md#temporary-passwords), for a person who cannot use recovery, such as one whose address is wrong or whose mail does not arrive.

1. The person must be a person who is not Deleted.
2. The password is set, marked temporary, by the tenant's policy and the list of breached passwords: an administrator cannot give a weak or a breached one either.
3. Every session of the person ends, with the reason `password_given`.
4. `password_changed` is sent to the person's primary address, if they have one.
5. `authentication.temporary_password_given` is recorded with the administrator as the actor, beside `credential.password_set` with `must_change`.

At the person's next sign-in with it, they [choose a new one](#choosing-a-new-password-at-a-sign-in) before any session starts.

### Asking for one's account's deletion

The person asks on [the data page](../hosted-pages.md#a-persons-data), from a session of the last five minutes ([proving oneself again](#proving-oneself-again)), and confirms by typing `delete` ([Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)).

1. The tenant's [account deletion grace](tenant.md#retention-policy) is read.
2. The identity context [marks the deletion due](identity.md#deletion-asked-by-the-person) at now plus the grace, records `identity.deletion_requested`, and ends every session of the person, the one that asked included, and revokes every grant, with the reason `deletion_requested`, in one unit of work.
3. `account_deletion_requested` is sent to the person's primary address, in their language, with the moment the deletion is due.

A [sign-in the person completes](#completing-a-sign-in) before the moment cancels it.

## Invitations to an organization

An administrator invites a person to an organization by their email address ([invitations](identity.md#invitations)). The person accepts with the link that arrives in their mailbox, and becomes a member.

![Accepting an invitation to an organization, between the administrator, Hodor, the person and the person's mailbox: the administrator invites ana@example.com to Acme; Hodor sends organization_invitation, with the link, to the mailbox; the person reads it and asks Hodor to describe the invitation, giving the token; Hodor answers Acme, and whether the address has an account; when it has none, the person accepts giving the token and a password, and receives the account and the membership; when it has one, the person signs in as that account, accepts giving the token, and receives the membership](../../images/diagrams/authentication-organization-invitation.svg)

### Inviting

The secret of an invitation is made like a [verification token](#verification-tokens): 32 random bytes, written as 64 hexadecimal characters, of which Hodor keeps only the SHA-256. The invitation and the message `organization_invitation` are stored in one transaction. The link has the form `{public address}/tenants/{slug}/account/accept-invitation#token={token}`.

The message names the organization and the tenant, so that the person knows what they are asked to join. Whether the address has an account changes nothing at this point: the same message goes in both cases.

### Accepting

**Describing.** Whoever holds the link can ask what it is for, before deciding: the organization's name, the address it was sent to, and whether that address has an account in the tenant. The link went to that mailbox, so its holder learns nothing they could not learn by trying to register.

**When the address has no account**, accepting creates one:

1. The invitation is looked up by the hash of the token. An unknown, accepted, withdrawn or expired invitation is refused, all four in the same way.
2. The password is checked against the tenant's [password policy](tenant.md#password-policy). A password that is not acceptable is refused, and the invitation stays good.
3. In one transaction, the user is created, already active, with the address as a verified login identifier; the invitation is used up; and the membership is made with the invitation's units. Only one request gets past this point, and a request that loses leaves no account behind.
4. The password is set. If the server is too busy to hash it, the account exists without a password; the person gets in by recovering it, since the address is already verified.

If the address acquired an account between describing and accepting, step 3 is refused and the person is told to sign in and accept again. The tenant's registration policy does not apply: an administrator chose to let this person in.

**When the address has an account**, the person signs in as that account first, and accepts while signed in. The session's user must have the invited address among their login identifiers; another signed-in person is refused, and the invitation stays good. Accepting marks the address verified, since the person just proved they read it.

Accepting does not sign the person in. A person who accepted by creating an account signs in next, with the password they chose.

### Limits

Accepting is not limited, as finishing a registration is not: the token cannot be guessed. Inviting is done by administrators, whose requests are limited by the administration interface.

## A person's own factors

A signed-in person manages their second factors themselves: an authenticator application, security keys and passkeys, and their recovery codes. `FactorService` holds these use cases; it asks the [credential context](credential.md) to do each thing and decides the rules that span several kinds of factor. The person reaches it through [their own pages](../hosted-pages.md#a-persons-own-factors) and [the interaction interface](../../api/interaction-api.md#managing-ones-factors); an administrator reaches part of it through [the administration interface](../../api/admin-api.md#a-users-factors).

### What a second factor is

A **second factor** is an authenticator application in use, an HOTP token in use, a WebAuthn credential, a security key or a passkey, or a verified phone number while the tenant [uses text messages as a second factor](tenant.md#text-message-policy) (Issue-190). Recovery codes are not a factor: they stand in for one, once each. A phone number stops counting when the tenant turns that use off, and a person under a policy that requires a second factor whose only factor it was is then asked to [set one up](#enrolling-a-second-factor-during-a-sign-in) at their next sign-in.

### Proving oneself again

Every change to a person's factors must come soon after they proved who they are. Someone who finds a browser left signed in must not be able to add their own key to the account, nor take away the owner's.

- **A change needs a recent sign-in**: the session's sign-in time, the moment the person last [proved who they are](session.md#what-a-session-is), at most **five minutes** before the change begins. Nothing new is stored for this: the session already records when it was signed in to.
- **A change that takes two requests needs it at its beginning only.** Confirming an authenticator application and finishing a WebAuthn registration finish what was begun with a recent sign-in, and what was begun lives ten and five minutes.
- **A change without a recent sign-in is refused**, `authentication.recent_sign_in_required`, before anything is read or changed.
- **Proving oneself again is a whole sign-in.** The pages send the person to the sign-in page, which asks for every step their factors call for, as any sign-in does, and brings them back. The browser then holds a new session whose sign-in time is now. Looking at one's factors needs no recent sign-in.

Five minutes is enough to make one change after signing in, and short enough that a browser left alone is soon of no use for this. It is the time a pending WebAuthn registration lives.

### Adding a factor

- **An authenticator application** is enrolled in two requests, [as the credential context describes](credential.md#enrolling): the secret is shown once, as a QR code and as text, with the tenant's name as the issuer and the person's primary login identifier as the account, and the person confirms with a code. An installation that cannot keep secrets (`HODOR_SECRET_KEYS`) offers no authenticator application.
- **A security key or a passkey** is registered in two requests, [as the credential context describes](credential.md#registering-a-credential), with a name the person chooses.
- **An HOTP token** is enrolled in two requests, [as the credential context describes](credential.md#enrolling-a-token): the secret is shown once with its `otpauth://hotp/` address, and the person confirms with a code. The person resynchronizes it from the same page with two codes in a row. An installation that cannot keep secrets offers none (Issue-190).
- **A phone number** is [added with a code texted to it](#adding-a-phone-number) (Issue-190).
- **The person is told by email.** When an authenticator application or an HOTP token is confirmed, or a security key or a passkey registered, here or at [the enrollment step](#enrolling-a-second-factor-during-a-sign-in), the message `second_factor_added` goes to the person's primary address, in their language, put in the queue right after the change, as `password_changed` is after a recovery. It names the tenant and nothing of the factor; whoever did not add it knows someone holds their account (Threat-Identity-06). A person without an address gets none, and an operator's `hodor-cli totp enroll` sends none.
- **Recovery codes come with the first factor.** When adding a factor leaves the person with a second factor and no unused recovery code, a set is generated and returned with the answer, once. A person who already had codes keeps them.
- **The same use cases run during a sign-in**, for a person whose tenant requires a second factor and who has none: [enrolling during a sign-in](#enrolling-a-second-factor-during-a-sign-in) needs no recent sign-in, since it comes right after the first factor of the sign-in it belongs to.

### Changing and removing a factor

- A security key or a passkey can be renamed and removed. The authenticator application can be removed; replacing it is enrolling a new one, which takes the old one's place once confirmed.
- **A new set of recovery codes** can be generated on request, in place of the old one, and is shown once. A person without a second factor cannot generate one: the codes would stand in for nothing (`authentication.second_factor_missing`).

### The last second factor

- **Under a policy that requires a second factor**, the [tenant's](tenant.md#authentication-policy) `second_factor`, removing a person's last second factor is refused, `authentication.last_second_factor`: without it they could not sign in. They add another first and remove the old one after.
- **When the last second factor goes**, with the policy off, the person's recovery codes go with it: they would stand in for nothing, and a set left over would be mistaken for a way in. Adding a factor later makes a new set.
- Two removals of different factors at the same moment are not serialized against each other: each sees the other factor still there. Under the policy this can leave a person with no second factor; their next sign-in then asks them to [set one up](#enrolling-a-second-factor-during-a-sign-in) after the password, as for a person who never had one. It lets nobody in without the password.

### What an administrator may do

An administrator sees which factors a person has and removes them, the HOTP token and the phone number included, for a person who lost their phone or their key ([the administration interface](../../api/admin-api.md#a-users-factors), the console's person screen). An administrator cannot add a factor for someone, see a secret, or generate recovery codes for them.

- **The policy does not hold an administrator back.** An administrator may remove a person's last second factor: that is what helping someone who lost it means. Under a policy that requires one, the person then [sets up a new one](#enrolling-a-second-factor-during-a-sign-in) at their next sign-in, after the first factor; an operator can also enroll an authenticator application for them with `hodor-cli totp enroll`. The recovery codes go with the last factor, as above.
- **Removing a factor ends no session.** A factor that is gone cannot be used again; whether the sessions made with it should end is a separate decision, which the administrator makes by ending them.
- What an administrator removes is recorded with the administrator as the actor.

Every change, by the person or by an administrator, is recorded through the events of [the credential context](credential.md#events), which carry the user and never a secret, a code or a name.

## Operations

| Use case | What it does |
|---|---|
| Start sign-in | Creates a transaction for the tenant's flow, with the application it is made for when there is one, and returns its identifier, its secret and the first step |
| Start step-up | For a session and the assurance an application asked for: creates a [step-up](#step-up) transaction, or answers that the assurance cannot be reached, or that the session already reaches it |
| Assurance of methods | Says which assurance a list of methods amounts to, for the OAuth context |
| Submit step | Runs the current step's authenticator with what was submitted. Returns the next step, a rejection, or completion with a session token |
| Describe sign-in | Returns the current step of a transaction, so that a page can be shown again after a reload |
| Challenge for a step | Asks the current step's authenticator, or an alternative's while no step has been satisfied, for a challenge, with the values the person gave; keeps it in the transaction when it is kept there, and returns the options for the browser. For the email alternatives, sends the code or the link; for the text message alternative and step, queues the code by text message; for the enrollment step, begins the enrollment of the kind asked for and keeps which one in the transaction |
| Kinds to enroll | What a person may set up at the enrollment step in this installation: an authenticator application where it can keep secrets, a security key and a passkey |
| Offered alternatives | The alternatives a sign-in of the tenant may take at its start, for the pages to offer |
| Begin WebAuthn registration | For a signed-in person: asks the credential context for a pending registration, naming the person by their primary login identifier and display name |
| Finish WebAuthn registration | For a signed-in person: hands what the authenticator answered to the credential context, and generates recovery codes with the first second factor |
| List factors | A person's authenticator application, security keys and passkeys, how many unused recovery codes they have, and whether their tenant requires a second factor |
| Begin and confirm authenticator application enrollment | For a signed-in person: enrolls an application in their name, and generates recovery codes with the first second factor |
| Begin and confirm HOTP enrollment, resynchronize, remove | The same for an HOTP token; resynchronizing with two codes in a row. Issue-190 |
| Ask to add a phone number, confirm it, remove it | For a signed-in person: [adding a phone number](#adding-a-phone-number); removing also for an administrator. Issue-190 |
| Rename and remove a WebAuthn credential | For a signed-in person, or an administrator for removing; refuses removing the last second factor under the policy, for the person only |
| Remove the authenticator application | The same |
| Generate recovery codes | For a signed-in person with a second factor: a new set in place of the old one |
| Remove recovery codes | For an administrator |
| Cancel sign-in | Ends a transaction |
| Request registration | Sends a registration link, or a note that the address already has an account |
| Complete registration | Uses a registration token: creates the user, sets the password and [signs the person in](#signed-in-at-the-end) |
| Request recovery | Sends a recovery link if the address belongs to a user who may sign in |
| Reset password | Uses a recovery token: sets the password, ends the user's sessions and [signs the person in](#signed-in-at-the-end) |
| Choose a new password | For a sign-in waiting for `new_password`: sets the password without the mark and completes the sign-in |
| Request an email change | For the signed-in person, or for an administrator: sends a link to the new address, or a note that it has an account |
| Confirm an email change | Uses an `email_change` token: replaces the person's address and tells the previous one |
| Change own password | For the signed-in person: checks the current password, sets the new one, ends the person's other sessions |
| Give a temporary password | For an administrator: sets a password marked temporary and ends the person's sessions |
| Ask for one's deletion | For the signed-in person: [marks their deletion due](#asking-for-ones-accounts-deletion) after the tenant's grace, ends what they hold and tells them by email |
| Read the flow | The version in force, or `built-in`, the version in report-only, the latest publication and the history ([editing a tenant's flow](#editing-a-tenants-flow), Issue-191) |
| Draft, change and remove a version | For an administrator: keeps a draft, replaces a draft's document under its tag, removes a draft |
| Check a version | Answers a version's report against the installation and the tenant as they are |
| Simulate a version | Answers what a version and the flow in force would decide for each case, and keeps nothing |
| Publish a version, roll back | Checks every rule and that an administrator could sign in, makes the version final and in force, and records the publication |
| Start and stop report-only | Makes a version final and runs it beside the flow in force, or ends it |
| Record what report-only would decide | After a sign-in ends, records what the version in report-only would have asked |
| Read the records of report-only | A page at a time, with their summary |

### Ports

| Port | Purpose |
|---|---|
| `TransactionStore` | Store and load transactions; complete one exactly once |
| `AttemptStore` | Keep the counts and lockouts for identifiers and addresses |
| `VerificationTokenStore` | Store tokens; replace the earlier ones of an address or user; find a good one; use one up exactly once |
| `EmailSignInStore` | Keep what was sent for a sign-in by email, in place of what was sent for it before; load it; use it up exactly once |
| `TextMessageCodeStore` | Keep a code by text message for a sign-in, or for a person verifying a number, in place of the one before; load it; count a wrong code of a verification; use it up exactly once. Issue-190 |
| `Authenticator` | Perform one step, say whether the person has the means for it, and make a challenge when the step needs one. The built-in ones live in this context; other contexts and plugins add theirs |
| `SignInRouting` | Whether Hodor's own ways are allowed for an address, or for none, in a sign-in of an application from an address. Answered by the federation context's [routing rules](federation.md#routing-and-home-realm-discovery) |
| `SignInCompletion` | Told when a sign-in completes, with the person and the methods satisfied, before the session starts. Answered by the federation context, which makes the [link that waited](federation.md#linking-at-a-sign-in) for the sign-in |
| `FlowStore` | Keep a tenant's flow, its versions and its publications; load the version in force; change a draft only at the version read; publish only at the flow's version read (Issue-191) |
| `FlowReportStore` | Keep the records of report-only, read them a page at a time with their summary, and remove those of runs ended 30 days before (Issue-191) |
| `Administrators` | The active people who hold a role of `hodor:admin` that gives `flows:write`, directly or through a group. Answered by the authorization context, for [the check against locking out](#administrators-are-never-locked-out) (Issue-191) |

This context calls the `identity`, `credential`, `session`, `tenant` and `notification` contexts through their public interfaces. A condition on a group asks the identity context whether the person is a member; a simulation asks the credential context and the federation context what means a person has. An authenticator may say that a tenant does not offer it; the email alternatives do so when the tenant has not turned them on, and the text message alternative when the tenant has not turned it on. The text message codes are counted against the limited endpoint `text_message` through the tenant context's `RequestLimits`.

## Storage

### `authentication.transaction`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `flow_name`, `flow_version` | `text`, `integer` | |
| `current_step` | `integer` | Position in the flow |
| `identified` | `boolean` | Whether the identifier step has run |
| `candidate_user_id` | `uuid` | Null until the identifier step, and when the identifier belongs to nobody |
| `identifier_key` | `bytea` | SHA-256 of the normalized identifier typed, or, after an alternative identified the person, the key their attempts are counted by |
| `satisfied_methods` | `text[]` | |
| `carried_methods` | `text[]` | Empty unless the transaction is a step-up |
| `demanded_assurance` | `text` | Null unless the transaction is a step-up that an application asked an assurance of |
| `raised_session_id` | `uuid` | Null unless the transaction is a step-up. The session of the session context; not a database foreign key |
| `challenge` | `bytea` | Null unless the current step asked for one |
| `enrollment_kind` | `text` | `authenticator_application`, `security_key` or `passkey`; null unless the sign-in began an enrollment that is not finished |
| `new_password_required` | `boolean` | Whether the sign-in waits for `new_password` once its steps are satisfied (migration 0155) |
| `enrollment_id` | `uuid` | The enrollment of the application, or the registration of the key, in the credential context; not a database foreign key. Null exactly when `enrollment_kind` is |
| `flow_name` | `text` | `built-in` or `tenant`. Migrations 0200 and 0208 rename the old `sign-in` flow to `built-in` (Issue-191) |
| `rejections` | `integer` | |
| `status` | `text` | `in_progress`, `completed`, `failed`, `cancelled` |
| `started_at`, `expires_at` | `timestamptz` | |
| `client_address`, `client_description` | `text` | |
| `application_id` | `uuid` | The application of the sign-in, for the [routing rules](federation.md#which-rule-decides); null when there is none. An application of the OAuth context; not a database foreign key. Added by migration 0182 |
| `binding` | `bytea` | SHA-256 of the secret held by the browser |
| `version` | `integer` | A stale update is rejected, which is what makes completion happen once |

### `authentication.attempt_counter`

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | |
| `subject_kind` | `text` | `identifier` or `address` |
| `subject_key` | `bytea` | SHA-256 of the normalized identifier or of the address |
| `failures` | `integer` | Failures in the current window |
| `window_started_at` | `timestamptz` | |
| `lockouts` | `integer` | Lockouts so far, which sets the next duration |
| `locked_until` | `timestamptz` | Null when not locked out |

Primary key: `tenant_id`, `subject_kind`, `subject_key`.

### `authentication.verification_token`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `purpose` | `text` | `registration`, `password_recovery` or `email_change` (migration 0154) |
| `token_hash` | `bytea` | SHA-256 of the token; unique within the tenant |
| `email` | `text` | The normalized address the link was sent to |
| `user_id` | `uuid` | The user, for `password_recovery` and `email_change`; null for `registration` |
| `locale` | `text` | The language asked for, used for later messages |
| `created_at`, `expires_at` | `timestamptz` | |
| `used_at` | `timestamptz` | Null until the token is used up |
| `replaced_at` | `timestamptz` | Null until a newer token takes its place |

### `authentication.email_sign_in`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `transaction_id` | `uuid` | Primary key: one row per sign-in, replaced when the person asks again. The transaction is not a database foreign key |
| `method` | `text` | `email_code` or `email_link` |
| `secret_hash` | `bytea` | SHA-256 of the code or of the link's token |
| `identifier_key` | `bytea` | SHA-256 of the normalized address asked about, as the identifier step makes it; what attempts are counted by |
| `user_id` | `uuid` | The person it signs in; null when the address belongs to nobody who may sign in |
| `created_at`, `expires_at` | `timestamptz` | |
| `used_at` | `timestamptz` | Null until it is used |

### `authentication.text_message_code`

Added by migration 0199, Issue-190.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `purpose` | `text` | `sign_in`, `second_factor` or `phone_verification` |
| `transaction_id` | `uuid` | The sign-in, for `sign_in` and `second_factor`; unique within the tenant, so one row per sign-in, replaced when the person asks again. Null for `phone_verification`. Not a database foreign key |
| `number_key` | `bytea` | SHA-256 of the normalized number, as the identifier step makes a digest; what attempts are counted by |
| `phone_number` | `text` | The number being verified, for `phone_verification` only; null otherwise |
| `user_id` | `uuid` | The person it signs in or verifies a number for; null when the number belongs to nobody who may sign in. Unique within the tenant for `phone_verification` |
| `code_hash` | `bytea` | SHA-256 of the code |
| `rejections` | `smallint` | Wrong codes of a verification; five end it |
| `created_at`, `expires_at` | `timestamptz` | Five minutes apart |
| `used_at` | `timestamptz` | Null until it is used |

`attempt_counter` takes two more kinds of subject, `text_message_number` and `text_message_address`. Erasing a person removes their rows of `text_message_code`.

### `authentication.flow`, `authentication.flow_version` and `authentication.flow_publication`

Migration 0200, Issue-191. It also renames the flow of earlier transactions from `sign-in` to `built-in`. Forced row-level security can hide those transactions from the schema owner. Migration 0208 repeats the update for any remaining `sign-in` rows across tenants. Within one transaction the owner lifts the force setting for that table, updates the rows and restores the setting. Tenant policies stay enabled throughout.

| Table | Columns | Notes |
|---|---|---|
| `flow` | `tenant_id` (primary key), `in_force_version` (`integer`, null for `built-in`), `report_only_version` (`integer`, null when none), `report_only_started_at`, `report_only_until` (when the run ends, or ended when it was stopped, published or full), `report_only_records` (`integer`, counted apart from `version`, so that a record never refuses a change of the flow), `report_only_ended` (`stopped`, `expired`, `published`, `full` or null), `next_version` (`integer`), `changed_at`, `version` | One row a tenant, made with its first draft. A stale update is refused, which makes two publications at once impossible |
| `flow_version` | `tenant_id`, `number` (primary key together), `state` (`draft`, `final`), `document` (`jsonb`), `digest` (`bytea`, SHA-256 of the document written in a fixed order), `drafted_from` (`text`: a number, `built-in` or null), `drafted_by`, `drafted_at`, `changed_at`, `final_at`, `version` | A row in `final` is never updated or removed: a trigger refuses it |
| `flow_publication` | `tenant_id`, `sequence` (primary key together), `version` (`integer`, null for `built-in`), `previous_version`, `rollback` (`boolean`), `published_by` (null for `hodor-cli`), `published_at` | Written once, never changed: the history |

### `authentication.flow_report`

Migration 0201, Issue-191.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `report_only_version`, `report_only_started_at` | `integer`, `timestamptz` | Which run the record belongs to |
| `in_force_version` | `integer` | Null for `built-in` |
| `transaction_id` | `uuid` | The sign-in; not a database foreign key |
| `user_id`, `application_id` | `uuid` | The person, and the application or null |
| `step_up` | `boolean` | |
| `ended` | `text` | `completed` or `failed` |
| `asked`, `would_ask` | `text[]` | The methods asked; the steps the version in report-only would have asked |
| `would_complete` | `boolean` | |
| `comparison` | `text` | `same`, `asks_more`, `asks_less`, `asks_otherwise` or `cannot_complete` |
| `recorded_at` | `timestamptz` | |

All of these are tenant tables under row-level security. The worker removes the rows of `email_sign_in` a day after they expired, those of `text_message_code` likewise, the cleanup kind `text_message_codes`, and those of `flow_report` 30 days after their run ended, the cleanup kind `flow_reports`: a run that is no longer the tenant's latest is taken to have ended when the latest started ([cleanup](../../operations/deployment.md#cleanup)); erasing a person removes their rows of `flow_report`. The versions and publications keep only the identifier of who drafted or published them, as the audit log does.

## Not built yet

| Item | Planned in |
|---|---|
| The visual canvas over the same interface | Issue-220 |
| An HOTP token or a phone number at the enrollment step during a sign-in. Today they are added on the security page only | Not scheduled |
| A code by a voice call | Not planned ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)) |
| Enrolling a second factor during a sign-in for a person whose tenant does not require one, or in a step-up an application asked for. Today it is offered only under the policy, in a sign-in that proved its first factor | Not planned |
| Serializing two enrollments of one person finishing at the same moment in two sign-ins. Today both factors may be put in use | Not planned |
| Offering a choice between several second factors in the built-in flow. A person with both a security key and an authenticator application is asked for the key, which comes first; a tenant that wants the choice writes a [choice](#choosing-among-second-factors) in its own flow | Not planned |
| Serializing two removals of a person's factors at the same moment, so that the policy holds even then | When a person's factors share one store |
| Ending the session a browser held when it signs in again to prove the person again. Today the earlier session stays until it expires or the person ends it from their list of sessions | With the account console |
| A reason in `authentication.failed` that tells a missing second factor, or a step-up that did not reach what was asked, from a rejected step | With the audit views of Phase 5 |
| Further authenticators, risk signals, recognizing a user's own device | Issue-190 and Issue-192 |
| Signing in the browser that asked from a link opened on another device, such as a phone. Today a link signs in only the browser that asked for it, opened there | Not planned |
| Marking an address verified when a code or a link sent to it is used, as password recovery does | Not planned |
| Adding a second email address to an account, beside the primary one. Today an address is changed, replacing the primary one | Not scheduled |
| A temporary password that expires on its own, or one Hodor makes and shows once | Not scheduled |
| Removing old transactions, counters and verification tokens | Later in Phase 1 |
