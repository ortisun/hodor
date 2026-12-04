# Decision 0101: Ping and push are sent by the worker once the person answers, with the notification token and the `auth_req_id` kept sealed until then; push issues its tokens anew at each attempt; a client that refuses a notification is not asked again

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds the ping and push modes of [Decision 0054](0054-backchannel-authentication.md) on what [Decision 0095](0095-backchannel-authentication-as-built-first.md) built.

## Context

[Decision 0054](0054-backchannel-authentication.md) offers the three modes of [OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html) ("the specification" here). In **ping** mode Hodor tells the client, at its `backchannel_client_notification_endpoint`, that a request was answered, with the client's `client_notification_token` as a bearer token, and the client then asks the token endpoint. In **push** mode Hodor sends the tokens themselves to that address. Decision 0054 says that the worker sends both, through the guarded outbound client, with the retries of a logout token ([Decision 0037](0037-back-channel-logout.md)), and that push is only for a client held to no security profile. [Decision 0095](0095-backchannel-authentication-as-built-first.md) built poll mode first. Issue-156 builds the other two, which raises questions neither decision answers:

- **The `auth_req_id` is kept as a hash only.** Both a ping and a push carry it, and the worker must write it into the body long after the endpoint answered.
- **The `client_notification_token`** is a bearer credential the client gives with each request (section 7.1), which the worker must present when it calls. A hash cannot be presented.
- **When a notification is made, and how the answer of Issue-155 reaches it.** Issue-155, built at the same time, adds the account page and the operation through which a person's answer arrives; the notification must follow every answer, wherever it comes from.
- **Where push tokens are issued, and what a retry sends.** A logout token is signed anew at each attempt. Tokens are issued once, under a grant, and a refresh token cannot be shown twice.
- **Which failures are retried.** A logout delivery tries again after any answer but a success. A notification carries the client's own bearer token, and the OpenID conformance suite's FAPI-CIBA plan has a test whose notification endpoint answers `401` and which expects the provider not to try again.
- **A request that expires.** A notification that arrives after its request expired tells a ping client of tokens the token endpoint will refuse with `expired_token`.
- **Which clients may push.** Decision 0054 says a client of no profile. A client whose tokens are bound to its certificate or to a DPoP key makes no request of its own when its tokens are pushed, so there is nothing to bind them to.

## Decision

### Kept sealed until the notification ends

- **For a request of a ping or push client, the endpoint seals the `client_notification_token` and the `auth_req_id`** with the kernel's `SecretBox`, under the tenant's data key ([secrets at rest](../security/secrets-at-rest.md)), with the purposes `oauth.backchannel_notification_token` and `oauth.backchannel_auth_req_id`, in the request's row. The SHA-256 of the `auth_req_id` still finds the request at the token endpoint; the sealed copy is opened only by the worker, to write the notification.
- **Both are erased** once the notification is delivered or set aside, and go with the row when the cleanup removes the request. A request of a poll client holds neither.
- **The request keeps its mode**, the client's at the time the endpoint accepted it, so that a client changed while a request waits is notified as it asked when it made that request.
- **`client_notification_token` is required** of a ping or push client, `invalid_request` otherwise, and is checked as the specification writes it: at most 1024 characters, in the syntax of a bearer token of [RFC 6750, section 2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1). A poll client's is not read. It is never logged and is carried by no event.

### Made when the person answers, by the outbox

- **An outbox handler, `BackchannelNotificationFanOut`, makes one notification** when it reads `oauth.backchannel_authentication_approved` or `oauth.backchannel_authentication_denied`, in the dispatcher's transaction, for a request of a ping or push client, unique per request. The events are recorded by the use case `BackchannelAnswers` in the transaction that answers the request.
- **So Issue-155 calls nothing new.** Its account page and its operation answer through `BackchannelAnswers`, as the tests do, and every answer they record is notified. The handler reads only the request's identifier and the client from the event, and everything else from the request in its tenant.

### Sent by the worker, as a logout token is

- **The same loop and the same rules** as [back-channel logout](../architecture/contexts/oauth.md#deliveries-and-retries): a short transaction leases a due notification, the request is made with none open, another records it; at most 4 notifications in flight to one client and 16 from one worker; waits from 30 seconds, doubling up to an hour; at most 8 attempts; 10 seconds an attempt; 64 kibibytes of an answer, of which only the status is read; no redirect followed. They are set by the same settings, `HODOR_BACKCHANNEL_LOGOUT_*`, and use the same guarded outbound client with the same development exception.
- **The address is the client's at each attempt.** A client that lost its address or its mode, or was disabled, is not called: the notification is set aside.
- **Only while the request lives.** A notification whose request has expired is set aside without a request: a ping would lead to `expired_token`, and push sends no tokens for an expired request.
- **What is tried again.** No answer, an answer of `500` to `599`, `408` and `429`. Any other answer that is not `200` to `299`, a redirect or `400` to `499`, sets the notification aside at once: the client refused it, and the same bearer token and body would be refused again. This is where notifications differ from logout tokens.

### Push issues its tokens at each attempt

- **The worker issues them**, through the token service it now builds as the server does, with the same code that answers a poll: the grant is made at the attempt, in the transaction that locks the request and marks it redeemed. The access token, the refresh token for a client allowed one, and the ID token are those of a poll, and the ID token also carries `urn:openid:params:jwt:claim:auth_req_id`, and `urn:openid:params:jwt:claim:rt_hash` with a refresh token, besides `at_hash` (section 10.3.1).
- **Tokens that did not reach the client are revoked.** An attempt that fails revokes the grant its tokens were issued under, so that they are no longer in force wherever Hodor checks them. An attempt that finds the request redeemed under a grant of an earlier attempt that was never recorded, because a worker stopped, revokes that grant before it issues anew. A notification set aside revokes the grant of its last attempt. Each attempt therefore carries tokens of its own, as each logout token is signed anew.
- **A denial, or a person who may no longer sign in,** is pushed as the specification's error payload (section 12): `{"error": "access_denied", "error_description": …, "auth_req_id": …}`.
- **A push client may not poll**: the token endpoint answers it `unauthorized_client` (section 10.1). A ping client polls as a poll client does, before or after its notification.

### Which clients may push

- **A client held to a security profile may not have the push mode.** It is a rule of each profile of its own, `oauth.client_security_profile_unkept` naming it, checked before the rule of grants, so that it holds for FAPI-CIBA (Issue-157), which allows the grant with poll and ping.
- **A client whose access tokens are bound**, to its certificate or to DPoP, may not have the push mode either: `oauth.client_backchannel_authentication_invalid`. Its tokens are bound to what it presents at the token endpoint, and a pushed token is issued without the client's request.

### The notification endpoint

- **`backchannel_client_notification_endpoint`** is required for a ping or push client and allowed for no other. It is checked as a back-channel logout address is: one absolute HTTPS address of at most 2000 characters, checked when it is set through the `DestinationCheck` port, so that a name that resolves to a private network is refused, and again by the guarded client at every attempt.

## Consequences

- A client of no profile can be told of an answer instead of polling, or be sent its tokens, and the FAPI-CIBA plan's ping tests can run once Issue-157 builds the profile and Issue-158 the plan.
- Two secrets are kept, sealed, where Decision 0095 kept none, for minutes: the client's bearer token and the identifier of its request, both erased when the notification ends.
- The worker issues tokens, as the server does: it is built with the person's standing, memberships and claims, read from the identity and session contexts as the server reads them.
- A client whose notification endpoint refuses a notification by mistake is not asked again; a ping client still gets its tokens by polling.
- A request that expires unanswered is not notified: a ping client learns it at its next poll; a push client has nothing to poll and is not told. This is listed as not built.

## Alternatives considered

- **An `auth_req_id` derived from the request's identifier with a key of the tenant**, so that nothing is kept. Set aside: it changes what Decision 0095 stores and checks, and a key that must stay the same for a request's life is a key to rotate with care; sealing reuses what every other secret uses.
- **Issuing push tokens at the approval, in the server, and keeping them sealed until they are sent.** No token service in the worker. Set aside: issued tokens would wait in storage, their life running, and a failed attempt would resend the same tokens to a client that may have refused them.
- **Push tokens issued once, without retries.** Simpler. Set aside: a client briefly unreachable would lose a person's approval, while each attempt's tokens can be revoked when they do not arrive.
- **Retrying every failed answer, as for a logout token.** One rule for both. Set aside: a notification's bearer token is the client's own, a client that refuses it will refuse it again, and the conformance suite expects no retry after `401`.
- **Telling a client when its request expires.** The specification allows a push error `expired_token`. Left for later: it needs a search of the requests that expire unanswered, where every other notification follows an answer.
