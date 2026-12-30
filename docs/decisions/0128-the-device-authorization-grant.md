# Decision 0128: The device authorization grant is a grant of a client, public or confidential; a person types a user code of eight consonants on a hosted page, signed in, and confirms the application it names; the device polls the token endpoint as a backchannel client does, and the codes live ten minutes

Status: Accepted (requested by the project owner's coordinator on 2026-12-05). It builds Issue-195 of [Milestone 27](../product/epics.md#milestone-27-devices-assertions-and-detailed-requests), the last part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the limits on requests of [Decision 0105](0105-limits-on-requests.md).

## Context

Requirement-OAuth-15 asks for the device authorization grant of [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628): a device without a keyboard, a television or a command-line tool, asks Hodor for a pair of codes, shows the person a short **user code** and an address, and polls the token endpoint with the long **device code** while the person, on their phone or computer, opens the address, signs in, types the user code and approves. The epics name what Issue-195 holds: the device endpoint, user codes of eight letters without look-alikes, the page where a person types the code on the hosted pages, polling with `authorization_pending`, `slow_down`, `access_denied` and `expired_token`, discovery, and the grant per client. Its acceptance: a user code is used once, bound to its tenant and limited per address; a device code of one client is refused to another; tokens are given once.

RFC 8628 leaves several choices to the server:

- **Which clients**, since a device is often a public client that cannot keep a secret.
- **The user code**: its alphabet, its length and how a typed code is read.
- **The verification page**: where it is, whether the person signs in before or after typing, and what stops a person approving a code an attacker sent them.
- **How long the codes live, and how often the device may poll.**
- **How guessing is bounded.**
- **Whether a tenant turns the grant on**, as it turns backchannel authentication on, or each client has it or not.

Hodor already polls for backchannel authentication ([Decision 0095](0095-backchannel-authentication-as-built-first.md)); a second way to poll would be a second set of rules to get wrong.

## Decision

### A grant of a client

- **The grant is `urn:ietf:params:oauth:grant-type:device_code`**, given to a client as any grant is, through the administration interface, the command-line tool or the console. A client without it is answered `unauthorized_client` at the device authorization endpoint and at the token endpoint.
- **A public client may have it**, and so may a confidential one: a device that cannot keep a secret names itself with `client_id` alone (RFC 8628, section 3.1), and the codes it is given are bound to it.
- **Not a client with a principal**, which is a workload's credential and names no person; **not a client held to a security profile**, whose grants the FAPI profiles list without this one; **not at the registration endpoint** for now: a client that registers itself cannot ask for it, and the policy cannot allow it.
- **`refresh_token` may come with it**, as it comes with `authorization_code` and the backchannel grant: the tokens name a person.
- **No switch of the tenant.** The grant is offered wherever a client has it, so discovery always names the endpoint and the grant. Backchannel authentication has a policy because it reaches a person unasked; here the person comes to Hodor themself.

### The device authorization endpoint

- **`POST /tenants/{slug}/oauth2/device-authorization`**, a form, the client proving who it is as at the token endpoint. `scope` is required and checked as at the authorization endpoint, against the client's allowed scopes and the tenant's resource servers; `resource` names up to ten. `openid` is not required: a device may want an access token only, and gets an ID token when it asks for `openid`.
- **The answer** is RFC 8628's: `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` and `interval`.
- **The device code** is 32 random bytes as base64url, as an `auth_req_id` is; Hodor keeps only its SHA-256.
- **The endpoint is a limited endpoint of its own**, `device_authorization`, counted per address, client and tenant before any work, with the bounds of the backchannel authentication endpoint: 6,000, 600 and 120 a minute.

### The user code

- **Eight letters of twenty consonants, `BCDFGHJKLMNPQRSTVWXZ`**, the alphabet RFC 8628 gives as an example (section 6.1): no vowel, so no word is spelled, and no letter that looks like a digit, `O` and `I` among them, or like another letter. That is 20⁸, about 2.6 × 10¹⁰ codes, or 34 bits.
- **Shown as two groups of four**, `WDJB-MJHT`. **Read in any case, without the hyphen or spaces**; anything else that is not eight letters of the alphabet is no code and is looked up nowhere.
- **Kept as the SHA-256 of its eight capital letters**, unique in the tenant: a code drawn twice is drawn again, up to three times.
- **Used once.** A code is found only while its request is pending and has not expired; once the person approves or denies, it names nothing.

### The page where the person types it

- **A page of the hosted pages, `/tenants/{slug}/account/device`**, which is the `verification_uri`; `verification_uri_complete` is the same address with `?user_code=…`, which fills the field in and approves nothing.
- **The person signs in first.** A browser without a session goes to the sign-in page and comes back to the device page, the code it carried kept for that tab only. An approval is the sign-in of that session, as on the account page for backchannel authentication: its methods, the time of the latest, and the tenant's strongest level they reach. Nothing asks for a level: a device request has no `acr_values`.
- **Typing the code shows what it is for, and asks again.** The page names the application, the scopes it asks for, worded as the consent page words them, and whether it asks for access while the person is not there, and says to go on only if the code is the one their own device shows. Only "Allow" or "Deny", pressed on that page, answers the request. This is RFC 8628's answer to a code an attacker started and sent to the person (section 5.4).
- **The approval is the person's consent to those scopes for that request only**, as a backchannel approval is: no consent is recorded for a later request.
- **Typing a code is limited per address.** Both the look-up and the answer are the limited endpoint `device_verification`, 20 a minute per address and 6,000 per tenant, with no bound per client: a person types a code, never a client. An address that guesses reaches 20 codes a minute among 2.6 × 10¹⁰.
- **One answer for every code that is not waiting**: unknown, expired, answered, redeemed and another tenant's alike, `oauth.user_code_unknown`.

### Polling

- **The device polls the token endpoint** with the grant, `device_code` and its own `client_id`, proving who it is as for any grant, and is answered as a backchannel poll is: `invalid_grant` for an unknown code, another client's, another tenant's or one already redeemed, alike; `expired_token` past its life; `slow_down` for a poll of a pending request before the interval, which grows by 5 seconds up to 60; `authorization_pending`; `access_denied` once the person denied; and the tokens once, the row locked from the poll to the answer.
- **The domain shares nothing with backchannel authentication but its numbers and its answers.** Its request is an aggregate of its own, `DeviceAuthorization`, since its person is unknown until the answer, and its user code has no counterpart.

### Lifetimes and numbers

- **The codes live 600 seconds**, the most RFC 8628's examples use, and **the device waits 5 seconds** between polls, RFC 8628's default. Both are fixed: no tenant setting yet.
- **The cleanup removes a request a day after it expired**, as it removes a backchannel request.

### Discovery and conformance

- Discovery names `device_authorization_endpoint` and the grant in `grant_types_supported` (RFC 8628, section 4), and the endpoint among the aliases for mutual TLS when the operator gives one.
- **The OpenID conformance suite has no plan for the device authorization grant** at `release-v5.3.5`, which the stack runs: none of its plans names RFC 8628, and no profile certifies it. Hodor's own tests, and the demonstration of the grant, stand in.

## Consequences

- A television or a command-line tool signs a person in with a code typed on their phone, polling the token endpoint by the same rules as a backchannel client.
- A public client can now be given tokens without a redirect address: the codes are its only proof, so they are bound to it, short-lived and used once, and the person must confirm the application by name.
- Two limited endpoints are added to the tenant's request limits, and to the console's form of them; the counters' table takes their names (migration 0187).
- A person's erasure removes the device requests they answered.

## Alternatives considered

- **Digits for the user code**, easier to type on a phone's keypad. Nine digits are 30 bits and spell nothing, but RFC 8628 notes that letters carry more per character; eight consonants are as short to read out and stronger.
- **Typing the code before signing in**, then signing in. The look-up would then be open to anyone, signed in or not; signing in first means every guess comes from an account, counted per address.
- **Approving from `verification_uri_complete` alone**, without a press on the page. It is one tap shorter, and it is exactly what makes the attack of section 5.4 work.
- **A tenant policy that turns the grant on, with its own lifetime and interval**, as for backchannel authentication. Nothing asks for it yet; a client without the grant is refused, which is the switch that matters.
- **One request table for backchannel and device requests.** Their columns differ more than they agree: a device request has no person until it is answered and no hint, binding message or delivery mode.
