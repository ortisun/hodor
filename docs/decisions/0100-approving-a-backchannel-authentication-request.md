# Decision 0100: A backchannel authentication request is approved on the account page after a sign-in that reaches its level, or by the tenant's authentication device service within a bound the tenant sets; the email and the webhook never carry the hint, and requests are limited per client and person

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds the part of [Decision 0054](0054-backchannel-authentication.md) that [Decision 0095](0095-backchannel-authentication-as-built-first.md) left to Issue-155.

## Context

[Decision 0095](0095-backchannel-authentication-as-built-first.md) built the backchannel authentication endpoint and poll mode, with a request's states and transitions in the domain and the use case `BackchannelAnswers`, which approves, denies and lists, and which only the tests called. Issue-155 reaches the person and records their answer, as [Decision 0054](0054-backchannel-authentication.md) says: on Hodor's account page, by email when the tenant turns it on, and through the tenant's own authentication device service, which learns of a request from the webhook `oauth.backchannel_authentication_requested` and reports the answer through the administration interface. Building it raised questions that neither decision answers:

- **How the account page demands a sign-in.** The authorization endpoint steps a session up and keeps the request while the person signs in ([assurance and step-up](../architecture/contexts/oauth.md#assurance-and-step-up)). The account page holds no request in the browser: the request waits in its table, for anyone signed in as its person.
- **Which level.** Decision 0054 asks for "what the request asks" and "at least the tenant's level for backchannel authentication, multi-factor by default"; neither is a setting yet, and a tenant names its levels as it likes.
- **What an authentication device service reports.** The service reaches the person outside Hodor. It has no session of Hodor, and Hodor cannot tell which methods it used; a grant and its tokens name a session and methods.
- **Who may be a service.** Decision 0054 says "a client holding a permission of its own", and that the assurance it claims is bounded by the tenant, without saying the bound.
- **What the email says.** The binding message is written by the client's operator, and a registered client chooses its own name.
- **The limits.** Decision 0054 limits requests per client and person, without numbers.
- **The conformance stack's helper.** The suite gives it `auth_req_id`, which Hodor never keeps and never lets an operation name.

## Decision

### The level an approval reaches

- **An approval must reach the stronger of two requirements**: the request's, the weakest level of the tenant its `acr_values` name, read as the authorization endpoint reads them, none when it names none; and the tenant's **approval assurance**, a new setting of its [backchannel authentication policy](../architecture/contexts/tenant.md#backchannel-authentication-policy), `multi_factor` unless the tenant chooses `single_factor` or `phishing_resistant`. The setting names a requirement, not a level's name, so that renaming a level never weakens it.
- **The domain refuses an approval below it**, whoever approves: `BackchannelRequest::approve` takes the requirement demanded and the assurance the approving sign-in reached, and refuses with `oauth.backchannel_assurance_unmet` when the second is below the first, before anything changes. The account page and the administration interface reach the same check.

### On the account page

- **The account page lists the requests waiting for the person** signed in: the application, the scopes, worded as the consent page words them, the binding message and when each expires; with "Approve" and "Deny".
- **Approving with a session that is not enough starts a step-up** of the session, demanding the requirement, through the authentication context, as the authorization endpoint does; every method of the session counts, since a backchannel request has no `max_age`. The page goes to `/account/sign-in?continue=account`, which shows the step-up's step, and the person comes back to the account page, where the request still waits, and approves again. Nothing is kept in the browser: the request stays in its table, and the second approval is checked as the first. A person who cannot reach the requirement with the factors they have is told so, and can only deny.
- **The approving sign-in** is the session's: its identifier, the time of its latest method, its methods and the strongest level of the tenant they reach, as a code carries them.

### Through an authentication device service

- **A permission of its own**, `backchannel-authentication:answer`, held by the tenant administrator and by a fourth built-in role, `authentication_device_service`, which holds nothing else (migration 0142). A service is a service account given that role, calling with an API key of that one scope, as `certificate_signer` signs.
- **Three operations** of the administration interface, each needing that permission: the requests waiting for a person, `GET /users/{user_id}/backchannel-authentication-requests`; approving, `POST /backchannel-authentication-requests/{request_id}:approve`; and denying, `…:deny`. The service names the person the request names, and the assurance it vouches for, `single_factor`, `multi_factor` or `phishing_resistant`.
- **The tenant bounds what a service may vouch for** with a third setting of the policy, the **device service assurance**, none unless the tenant sets one: while it is none, no service may approve, and a service may deny always. An approval that claims more than the bound is refused with `oauth.backchannel_assurance_not_allowed`; one whose claim is below the requirement, with `oauth.backchannel_assurance_unmet`.
- **The approving sign-in of a service** has no session of Hodor and no method Hodor saw. It is recorded with a new session identifier that names no session, the time of the approval, no method, and the strongest level of the tenant the claimed assurance reaches. Its tokens therefore carry no `amr`, a `sid` no session of Hodor holds, and an `acr`; a refresh token without `offline_access`, which lasts as long as its session, stops at once, and back-channel logout never tells the client.
- **Who answered is recorded**: a request's new column `answered_through`, `account_page` or `device_service` (migration 0143), and the same member `through` in `oauth.backchannel_authentication_approved` and `…_denied`, whose actor is the person or the service account.

### Telling the person

- **The webhook**: `oauth.backchannel_authentication_requested` joins [the catalog](../architecture/contexts/webhooks.md#which-events-are-published). Its event already names the request, the client, the person by identifier and the expiry, never the hint, the binding message or `auth_req_id`.
- **The email**, a fourth setting of the policy, off unless the tenant turns it on: when a request arrives, a message `backchannel_authentication_request` to the person's primary email address, if it is verified, in the person's language, with the tenant's name, the application's name, when the request expires and a link to the account page. It carries no credential, and neither the hint, the binding message nor `auth_req_id`: the person signs in on the account page and reads the binding message there. The message is enqueued in the unit of work that stores the request, so a request and its message stand or fall together, and it expires with the request.
- **The binding message stays out of the email** because the client's operator writes it: a message the tenant's own address sends, holding words a client chose, would be a way to phish the tenant's people. Decision 0054 named it in the email; this decision takes it out.

### Limits per client and person

- **At most 5 requests of one client may wait for one person, and at most 20 for one person in all.** A request beyond either is refused with `access_denied`, once the person is found, before it is stored; it sends no message and no event. A waiting request is one that is pending and has not expired, so a person who answers or lets requests expire is asked again. The numbers are fixed, not settings.
- **What the limits bound**: the requests on a person's account page and the messages in their mailbox, to 5 per client and 20 in all for the life of a request, ten minutes at most.

### The conformance stack's helper

- **The helper answers through the operations above, and nothing else.** Given `auth_req_id` and `allow` or `deny` by the suite, it lists the requests waiting for the stack's person through the administration interface with its own API key of `authentication_device_service`, takes the newest of the suite's client, and approves or denies it by its identifier. It never finds a request by `auth_req_id`, which no operation takes. The plan that uses it, and the stack's setup of the service account, its key and the policy, are Issue-158.

## Consequences

- A person approves a backchannel request only after a sign-in that reaches both the request's level and the tenant's, on the account page or through the tenant's service, and the check is one, in the domain.
- A tenant that wants a notification on a telephone builds its service on the webhook and the three operations; it trusts that service for what it vouches, which it bounds, and nothing lets a service vouch until the tenant sets the bound.
- Tokens of an approval through a service last without a session only with `offline_access`; a client that needs refresh tokens asks for it.
- A tenant that turns the email on sends at most 20 messages to one person in a request's life.
- The tests of Issue-154 that approved through the use case now give the domain the assurance reached; the integration tests approve through the account page's routes and the operations.

## Alternatives considered

- **Keeping the request in the browser during the step-up, as the authorization endpoint does.** The person would come back to the request already approved. Set aside: the request is not the browser's, a second request of the same person would need a second cookie, and approving again after the step-up is one press, checked whole.
- **A level of the tenant by name, `urn:hodor:acr:mfa`, as the setting.** What a client names. Set aside: a tenant renames its levels, and a renamed or removed level would leave the setting naming nothing.
- **Letting a service report methods, as `amr` values.** Truer to what it did. Set aside: Hodor cannot check them, and they would read as methods Hodor saw; an assurance bounded by the tenant says what the tenant agreed to trust.
- **Starting a session of Hodor for a service's approval.** Its tokens would last as a session's do. Set aside: a session belongs to a browser that holds its token, and one nobody holds would show in the person's sessions as a sign-in that never happened in a browser.
- **Limits as settings of the tenant.** Set aside until a tenant needs others: the numbers bound flooding, and a tenant cannot make them looser than a person's mailbox can bear.
- **An operation that finds a request by `auth_req_id`, for the helper.** Simpler for the stack. Set aside: the identifier only the client holds would become something an operation reads, and no real service ever sees it.
