# Use risk signals and trusted devices

Ask more of a sign-in only when it looks unusual: from a browser the person never signed in on, from a country they never signed in from, or from a place too far from their last sign-in for the time between them. Let people trust their own browser so that the tenant's flow asks less of it. Do it when people complain of codes at every sign-in, and you would rather ask them where the risk is.

> [!NOTE]
> Specified for Issue-192 of Milestone 26 ([Decision 0137](../../decisions/0137-risk-signals-and-trusted-devices.md)); not built yet. Signals are read by the conditions of the tenant's own sign-in flow, which Issue-191 lets a tenant write (Decision 0135).

![How a sign-in's risk signals are worked out and used, between the browser and Hodor's sign-in engine, the person's devices and known networks, the geolocation database the operator gave, the audit log and the message queue](../../images/diagrams/authentication-risk-signals.svg)

1. The browser starts a sign-in with its device cookie, and the person proves a first factor, such as their password.
2. Hodor reads what the browser's device is to the person: new, known or trusted.
3. It reads the networks and countries the person signed in from, and their latest place.
4. It places the address with the operator's geolocation database, and works out the signals.
5. The person answers what the flow asks, which the signals decide: a second factor from a new device, nothing more from a trusted one.
6. At completion, the device and the network join the person's history, and the audit log records the signals that held.
7. When the tenant asks for it, the person is told by email of a sign-in from a new device or with impossible travel.

## Before you begin

- **For countries and travel, the operator gives a geolocation database**: a file in the MaxMind DB format, such as GeoLite2 City, named by `HODOR_GEOLOCATION_DATABASE` on the servers ([the geolocation database](../../operations/deployment.md#the-geolocation-database)). Without one, a new device and a new address still work; a new country and impossible travel never hold. The tenant's policy says whether the installation has one. On the development stack, a small database places `192.0.2.0/24` in São Paulo, `198.51.100.0/24` in Lisbon and `203.0.113.0/24` in Tokyo.
- **Know what each signal means** ([the signals](../../architecture/contexts/authentication.md#the-signals)):

  | Signal | Holds when |
  |---|---|
  | `new_device` | The browser was never signed in on by this person, within the tenant's history |
  | `trusted_device` | The person trusts this browser, and the tenant lets them |
  | `new_address` | The address's network, its `/24` or `/64`, was never signed in from by this person |
  | `new_country` | The country was never signed in from by this person |
  | `impossible_travel` | The person would have gone faster than 1,000 kilometres an hour, over at least 500 kilometres, since their last sign-in |
  | `place_unknown` | The address could not be placed |

- The permission `users:write` for the policy and `flows:write` for the flow, which the role `tenant_administrator` holds, with a sign-in of the last five minutes in the console; or `hodor-cli` on a machine that reaches the tenant's database.

> [!IMPORTANT]
> A signal never refuses a sign-in, and a trusted device never counts as a factor. Under a tenant that requires a second factor, every sign-in still proves one, trusted device or not: trust only lets a flow pass over what it would otherwise ask beyond the policy.

## To set the tenant's sign-in risk policy

| Setting | Default | What it does |
|---|---|---|
| History | 90 days | How long networks, places and devices are remembered after a person's last sign-in from them |
| Trusted devices | Off | Whether people may trust their browser |
| Trusted device days | 30 | How long a trust lasts, 1 to 90 days |
| A notice of a new device | Off | Whether people are told by email of a sign-in from a browser they never signed in on |
| A notice of impossible travel | On | Whether people are told by email of a sign-in with impossible travel |

#### With the administration console

1. Under **Settings**, choose **Tenant settings**, then **Change** on the **Sign-in risk** card. The card says whether the installation has a geolocation database.
2. Set **History**, turn on **Trusted devices** and set their **days**, and choose the **notices**. The form says, before its button, what trusting a device lets a flow pass over.
3. Type the tenant's slug and choose **Save**.

#### With hodor-cli

```bash
hodor-cli tenant sign-in-risk --slug acme --trusted-devices on --trusted-device-days 30 --notify-new-device on
```

```text
acme sign-in-risk history-days 90 trusted-devices on trusted-device-days 30 notify-new-device on notify-impossible-travel on
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/t/acme/api/v1/admin/sign-in-risk \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -H 'If-Match: <the ETag of the read>' \
  -d '{"history_days": 90, "trusted_devices": true, "trusted_device_days": 30, "notify_new_device": true, "notify_impossible_travel": true}'
```

```json
{ "history_days": 90, "trusted_devices": true, "trusted_device_days": 30, "notify_new_device": true,
  "notify_impossible_travel": true,
  "geolocation": { "available": true, "kind": "city", "built_at": "2026-12-01T00:00:00Z" } }
```

> [!WARNING]
> Turning **Trusted devices** off ends the trust of every device of the tenant at once: everyone is asked again what the flow asks of a browser that is not trusted.

## To ask a second factor only from a new device or a new country

Signals do nothing until the tenant's flow reads them. Draft a version of the flow whose second factor step is conditional on them, as editing the sign-in flow describes (Issue-191):

```json
{ "key": "second_factor", "choice": ["webauthn", "totp"], "requirement": "conditional",
  "condition": { "any": [
    { "fact": "assurance_not_reached" },
    { "all": [ { "fact": "stronger_assurance_needed" },
               { "not": { "fact": "trusted_device" } },
               { "any": [ { "fact": "new_device" }, { "fact": "new_country" },
                          { "fact": "impossible_travel" }, { "fact": "place_unknown" } ] } ] } ] },
  "substitutes": ["recovery_code"] }
```

Read it as: ask the second factor whenever the sign-in must reach more than it has, as under a policy that requires one; otherwise ask it of a browser that is not trusted and is new, in a new country, after impossible travel, or from a place unknown. `assurance_not_reached` first keeps a tenant that requires a second factor from passing it over: the version's report warns `trusted_device_below_requirement` when a condition would.

1. **Check** the version: its report lists `geolocation_unavailable` when the installation has no database, and `trusted_devices_off` when the tenant has trusted devices off.
2. **Simulate** it with signals given, `"signals": { "new_device": true }` in a case's context, beside the flow in force: a simulation reads no device and no history of the person.
3. **Run it in report-only** for a few days, to read how many sign-ins it would have asked the second factor of.
4. **Publish** it.

## How a person trusts their browser

The person does it, on the browser itself; an administrator cannot.

1. They sign in with both factors. When the tenant lets people trust devices, the sign-in page asks "Trust this browser for 30 days?".
2. They choose **Trust this browser**, on a computer that is theirs alone. Later, from **Devices** on their account page, `/account/devices`, they can trust this browser too, after signing in with both factors.
3. Their next sign-ins on this browser are on a trusted device until the days are over, and the flow above asks no second factor of them.

On the same page they see every browser they signed in on, with its last sign-in and its place, and **Forget** any of them; the next sign-in there is a new device.

## To forget a person's devices

For a person who lost a laptop, or does not recognize a browser:

- In the console, on the person's page, under **Devices**, choose **Forget** beside one, or **Forget every device** and type their address.
- Through the administration interface, `DELETE /users/{user_id}/devices/{device_id}` or `DELETE /users/{user_id}/devices`, with `sessions:revoke`.
- With `hodor-cli device forget --tenant acme --user ana@example.com --all`, or `--device <identifier>` from `hodor-cli device list --tenant acme --user ana@example.com`.

Forgetting a device ends its trust at once, and ends none of its sessions: end those on the person's sessions. A person's trust also ends by itself when their password is reset or replaced by a temporary one, or when you remove one of their second factors.

## What changes

- `authentication.succeeded` carries `signals`, the names of those that held, and `country`; search the audit log for `impossible_travel` to find those sign-ins.
- `session.device_trusted` records each trust, and `session.device_forgotten` each device forgotten or trust ended early, with why.
- People are told by email, `new_device_sign_in` or `impossible_travel_sign_in`, of the sign-ins the policy names, never for their first sign-in and at most once an hour of each kind.
- A person's export holds `devices` and `known_networks`; removing them erases both.

## Related

- [Risk signals](../../architecture/contexts/authentication.md#risk-signals), the specification, with what is kept
- [Devices and trusted devices](../../architecture/contexts/session.md#devices)
- [The sign-in risk policy](../../architecture/contexts/tenant.md#sign-in-risk-policy)
- [The threat model](../../security/threat-model.md#general-stride), Threat-General-43 to 45 and Threat-Identity-14 and 15
- [Set the tenant's policies for people](set-the-policies-for-people.md)
