# Limit how many sessions a person holds at once

Set the most sessions each person of a tenant may hold at once, and choose what happens when they sign in once more: their oldest session ends, or the new sign-in is refused. Do it when a licence counts people by the devices they use, or when a shared account should not be signed in everywhere at the same time. This page also says what people see of their devices, places and sign-ins.

> [!NOTE]
> Specified for Issue-193 ([Decision 0138](../../decisions/0138-session-limits-and-devices.md)), not built yet. The commands and requests below are what Issue-193 builds.

![How a new session is admitted under the tenant's limit: the browser signing in sends the last step of its sign-in to hodor-server, which writes to session.session and session.sign_in in PostgreSQL and to the outbox, then answers the browser; hodor-worker takes the event from the outbox and tells the applications of the ended session; the browser of the oldest session, at its next request, is told why it was signed out](../../images/diagrams/session-limit-admission.svg)

1. A person finishes signing in, in a browser.
2. Hodor counts the person's active sessions under a lock of the person, after ending the session this browser held, and starts the new session, ending the oldest first, or refuses it.
3. Each session ended is written to the outbox, in the same transaction.
4. The browser is answered: signed in, or refused because the person is signed in on too many devices.
5. The worker takes each ended session from the outbox.
6. The worker tells each application signed in with the ended session, through its back-channel logout address.
7. The browser of the ended session, at its next request, is told that the person signed in on another device.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds, for the console and the administration interface, with a sign-in of the last five minutes in the console; or `hodor-cli` on a machine that reaches the tenant's database.
- Decide what happens past the limit:

| Choice | What happens when a person signs in once more | Choose it when |
|---|---|---|
| End the oldest (`end_oldest`) | The session the person started first ends, and its applications are told | People move between devices and should never be locked out |
| Refuse the new one (`refuse_new`) | The sign-in is refused after its last step, and no session starts | The sessions already in use must win, and people can sign out where they no longer need to be |

> [!WARNING]
> Under `refuse_new`, a person who left sessions open on a device they no longer have cannot sign in until those sessions end. You end them for the person on their page in the console, or they wait for the session policy's idle timeout. A break-glass account is never refused: its oldest session ends instead.

## To limit the sessions of a tenant's people

#### With the administration console

1. Under **Settings**, choose **Tenant settings**, then **Change** on the **Session limit** card.
2. Turn on **Limit sessions**, and set **Most sessions at once**, from 1 to 100.
3. Choose **End the oldest session** or **Refuse the new sign-in**. The form says what each does before its button.
4. Type the tenant's slug and choose **Save session limit**.

#### With hodor-cli

```bash
hodor-cli tenant session-limit --slug acme --maximum 3 --when-reached end-oldest
```

```text
acme session-limit maximum 3 when-reached end-oldest
```

`--maximum none` removes the limit.

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/t/acme/api/v1/admin/session-limit \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag read>"' \
  -d '{"maximum": 3, "when_reached": "end_oldest"}'
```

```json
{ "maximum": 3, "when_reached": "end_oldest" }
```

`"maximum": null` removes the limit ([the session limit](../../api/admin-api.md#the-session-limit)).

## What counts as a session

- A session counts while it is active: not ended, not idle past the [session policy's](set-the-policies-for-people.md#to-set-how-long-sessions-last) idle timeout, and not past its absolute timeout.
- Each browser a person signs in with holds one session. Signing in again in the same browser ends the session it held before, so it never counts twice.
- Proving oneself again for an application that asks for more, a step-up, starts no session.
- Sessions at the tenant's own host and at the installation's address count together. Another tenant's sessions never count.
- Changing the limit ends no session. A lower maximum applies at each person's next sign-in.

## What people see

| Situation | What the person sees |
|---|---|
| Refused | "You are signed in on too many devices. Acme lets you be signed in on at most 3 at once. Sign out on one of them, or wait for one to end, then sign in again." An application that waits gets no answer; the person signs in again later |
| Their oldest session ended, in the browser that signed in | On the account page, "You were signed in on too many devices: your oldest session was ended." |
| Their oldest session ended, in its own browser | At the next visit, "You were signed out here because your account signed in on another device, and Acme limits how many devices you can be signed in on at once." |

On **Your sessions and their applications** each session shows its device, such as "Firefox on Linux", its address, its approximate place by region and country, "near São Paulo, Brazil", and "Trusted device" when the person trusts its device (Issue-192); **Recent sign-ins** lists their latest 100 sign-ins with the same facts and what happened. The place appears only when the operator gives Hodor a geolocation database (Issue-192), and is never finer than a region, such as a state or a province: Hodor never keeps a city.

## What changes

- Changing the policy is recorded as `tenant.settings_changed`, with you as the actor, or the system for `hodor-cli`.
- A session the limit ends is recorded as `session.revoked` with the reason `session_limit`; a session ended because its browser signed in again, with `signed_in_again`. Each names the session that replaced it, and the applications of the ended session receive a logout token through their back-channel logout address.
- A refused sign-in is recorded as `session.refused_by_limit`, with the person and the maximum.
- Each sign-in, step-up and refusal is a line of the person's history, which you read on the person's page in the console, under **Sign-in history**, or with `GET /users/{user_id}/sign-ins`. Lines are kept 90 days unless the tenant's [retention](../../api/admin-api.md#retention) says otherwise.

## Related

- [Concurrent sessions](../../architecture/contexts/session.md#concurrent-sessions), in the session context
- [The session limit](../../api/admin-api.md#the-session-limit), in the administration interface
- [Manage your own account](manage-your-own-account.md), what people do on their sessions page
- [Decision 0138](../../decisions/0138-session-limits-and-devices.md)
- [Security of people's accounts](security.md)
