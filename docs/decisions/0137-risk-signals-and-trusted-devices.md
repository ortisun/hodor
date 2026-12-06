# Decision 0137: A sign-in's risk signals, a new address, a new country, a new device and impossible travel, are facts its flow's conditions read and never refusals of their own; places come from a geolocation database the operator gives in the MaxMind DB format, kept as a country, a region and whole degrees; a device is a random identifier in a long-lived cookie, never a fingerprint, which a person trusts after a sign-in of two factors, sees and removes, and whose trust passes a step over without ever counting as a factor

Status: Accepted (by the project owner's coordinator on 2026-12-06: a trusted device is a fact a flow reads, never a factor; this decision owns the device cookie, `session.device` and `session.session.device_id`, and Decision 0138 refers to them; a place is the country and the region, never the city; the notice of impossible travel on by default and that of a new device off; the thresholds fixed; the development stack's geolocation database written by a script of the repository from the documentation's address ranges). It specifies Issue-192 of [Milestone 26](../product/epics.md#milestone-26-adaptive-authentication), Requirement-Authentication-08 and Requirement-Authentication-09, the third part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)). It adds facts to the conditions of a tenant's sign-in flow as Decision 0135, editing sign-in flows (Issue-191), defines them, and builds on [Decision 0013](0013-auth-flow-as-data.md), which named risk among the conditions it would accept later. Its device is the one Issue-193 shows on each session (Decision 0138).

## Context

What a sign-in knows about where it comes from, today:

- **The address** the request came from, [as the server reads it](../api/api-spec.md#the-client-address): the connection's, or the one a trusted proxy forwarded. The authorization endpoint and the interaction interface put it, with the browser's `User-Agent`, in the `ClientInfo` a transaction carries (`crates/protocol-http/src/authorize.rs`, `client_of`); the session keeps both, the description cut to 256 characters, for [the person's own review](../architecture/contexts/session.md#a-persons-own-sessions). The audit log keeps the address of each request for the tenant's retention.
- **The address the request reached**: the installation's, with `/t/{slug}`, or the tenant's [own host](../architecture/contexts/tenant.md#a-tenants-host) ([Decision 0131](0131-a-tenants-own-host.md)), which decides whether a cookie is `__Secure-` with `Path=/t/{slug}` or `__Host-` with `Path=/`.
- **Nothing about the browser beyond its description.** The session page reads the description into words, "Firefox on Linux"; nothing else of a device is kept, and no cookie outlives a session but the browser state of session management.
- **Nothing about places.** No part of Hodor turns an address into a country.
- **A flow's conditions** read the assurance reached, whether the sign-in is a step-up, its application, its address against ranges, and the person's groups (Decision 0135). That decision said Issue-192 adds its signals to the same table.

Issue-192 asks for three signals, a new address, a new device and impossible travel, from a geolocation database the operator gives; for signals as conditions of flows and in the audit log; for trusted devices, with a cookie bound to the person and an expiry, listed and removed on the account page; and for an extension point for other sources. Its acceptance: a signal never blocks by itself unless the flow says so; a trusted device's cookie of one person or tenant is worth nothing to another; removing a device ends its trust at once. The milestone's demonstration asks a second factor only from a new device or a new country, trusts a device, and finds impossible travel in the audit log.

What had to be decided: exactly what each signal means and when it is worked out; which database, in which format, loaded how, and what happens without one; what is kept of a place, of an address and of a device, for how long, and how it is erased; how a browser is recognized without fingerprinting it; how a person trusts a device, and what trust may and may not do; how a person is told; and what the interfaces offer.

## Decision

### The signals are facts, worked out once a sign-in

- **Six facts join the conditions of a flow**, written as Decision 0135 writes the others, `{ "fact": "<name>" }`:

  | Fact | Holds when |
  |---|---|
  | `new_device` | The browser presented no device of this tenant, or one on which this person has not completed a sign-in within the tenant's history |
  | `trusted_device` | The browser presented a device this person trusts, its trust not ended, while the tenant's policy has trusted devices on |
  | `new_address` | The address's network, the `/24` of an IPv4 address or the `/64` of an IPv6 one, is not among the networks this person completed a sign-in from within the history |
  | `new_country` | The address is placed in a country this person has not completed a sign-in from within the history |
  | `impossible_travel` | Going from the place of this person's latest completed sign-in to this one, in the time between them, would mean more than 1,000 kilometres an hour over at least 500 kilometres |
  | `place_unknown` | The address could not be placed: the installation has no geolocation database, the address is not in it, or it is private, reserved or loopback |

- **A signal decides nothing by itself.** It is a fact a condition reads, never a refusal: a sign-in with every signal holding goes on exactly as its flow says. The built-in flow reads none, so a tenant that writes no condition with a signal sees no change but the records.
- **Worked out once, when the person is known and has proved a first factor**: when the last required step or an alternative is satisfied, and for a step-up when it starts. They are kept on the transaction, so every later step, completion, the audit record and report-only read the same values. Nothing is worked out for someone who has not proved a first factor, so signals tell an attacker who lacks the password nothing.
- **A signal that cannot be worked out does not hold**, and `place_unknown` says so for the three that need a place; a tenant that wants to ask more when a place is unknown writes `{ "any": [ { "fact": "new_country" }, { "fact": "place_unknown" } ] }`.
- **The history is of completed sign-ins only.** A sign-in that fails changes nothing a later sign-in reads, so failing on purpose cannot make an address, a country or a device known.
- **A person's first sign-in**, with no history, finds the device, the address and the country new and no travel.

### A trusted device is a fact, never a factor

- **Trust passes a step over; it proves nothing.** A sign-in's methods, its assurance, its `amr` and its `acr` are those of the steps performed. A step passed over because the device is trusted is a step the sign-in did not need: when the tenant's second factor policy, the flow's minimum or an application asks for multi-factor, completion still requires it.
- **The check of a version warns** with `trusted_device_below_requirement` when a step that proves a factor can be passed over on a trusted device while `assurance_not_reached` holds: under a tenant that requires a second factor, that sign-in would fail at completion. The guide shows the condition to write instead.

### The geolocation database

- **The operator gives it**, a file in the MaxMind DB format (`.mmdb`): GeoLite2 City or GeoIP2 City of MaxMind, or IP to City Lite of DB-IP, or the country editions of either. Hodor ships none: each has a licence of its own that the operator accepts, and a database is out of date within weeks. `HODOR_GEOLOCATION_DATABASE` names the file, on the server.
- **Read by Hodor itself**, with the `maxminddb` crate, in a new crate `adapters-geolocation`, the whole file in memory. Nothing is asked of any service: an address never leaves Hodor to be placed.
- **Loaded when the server starts**, and checked: a file that is set and cannot be read, is not in the format, is larger than 512 mebibytes, or holds neither countries nor cities stops the server, as a setting that is wrong does.
- **Reloaded while it runs**: every ten minutes the server looks at the file's size and modification time; when they changed, it reads the new file whole, checks it as at start, and puts it in place of the old one at once. A new file that fails the check is logged and the old one kept.
- **Without one**, `new_address` and the device's facts work, `new_country` and `impossible_travel` never hold and `place_unknown` always does. The check of a version warns `geolocation_unavailable` when a condition reads one of those three.
- **A country edition** gives a country and no coordinates: `new_country` works and `impossible_travel` never holds.

### What is kept, and for how long

- **Never a precise location.** Of a place, Hodor keeps the country's two-letter code of ISO 3166-1, the name of the first subdivision as the database gives it in English, such as "São Paulo", and the latitude and longitude rounded to whole degrees, which is what the distance needs and no more. The city, the postal code, the accuracy radius and the precise coordinates are never read into anything kept.
- **Of an address, its network.** The history keeps the `/24` or `/64`, never the address; the address of a request stays where it already is, in the session and the audit log.
- **The history is the tenant's to size**: networks, countries and devices are remembered 90 days after a person's last sign-in from them, 1 to 365 as the tenant sets, and the worker removes the rest. At most 100 networks and 50 devices a person; past that the least recently used is forgotten first, a trusted device last.
- **Everything is personal data**: the networks, the places, the devices and their descriptions are about a person. They are in [the person's export](../architecture/contexts/identity.md#the-export) and erased with them. A device no person is known on any more is removed by the cleanup.

### Devices

- **A device is one browser at one address of one tenant**, recognized by a cookie that holds a random identifier and a secret of 256 bits, `__Secure-hodor_device` with `Path=/t/{slug}`, or `__Host-hodor_device` with `Path=/` on the tenant's host: `HttpOnly`, `Secure`, `SameSite=Lax`, 400 days, the most a browser keeps a cookie. Hodor keeps the secret's SHA-256 only, with the device's identifier, its host and the description of the browser that first presented it.
- **Never a fingerprint.** Nothing about the browser is measured, hashed or compared: not its fonts, screen, canvas, plug-ins, languages or headers. A browser whose cookie was cleared is a new device, and that is the price.
- **Given at a completed sign-in.** The answer of a completed sign-in sets the cookie when the browser presented none, or one that is unknown, of another tenant or whose secret is wrong. Nothing is made for a sign-in that does not complete.
- **The device a session started on** is recorded on the session, `device_id`. It is the same identifier Issue-193 shows on each session, so a person sees on the sessions page which device each session is on, and on the devices page which sessions a device holds (Decision 0138).
- **A device is shared by whoever signs in on it**; what it means to each person is kept apart, per person: when they first and last signed in on it, its latest place, and their trust. A device known to one person is new to another, and one person's trust is worth nothing to another.

### Trusting a device

- **Only the person, on the device itself**, at the end of a sign-in or from the devices page: `PUT /interaction/devices/current/trust`. It needs the session's CSRF token, the device's cookie, a session started on that device, and methods proven in the last five minutes that reach multi-factor. Someone who holds only a password, or a session cookie copied to another browser, cannot trust their own device.
- **Offered by the sign-in page**: a completed sign-in that may trust its device answers `trust_device: "offered"`, and the page asks "Trust this browser for 30 days?" before it goes on.
- **For as long as the tenant says**, 30 days by default, 1 to 90, from the moment it was given; never extended by use. At most 10 trusted devices a person; trusting another ends the trust of the one used longest ago.
- **Ends at once** when the person or an administrator forgets the device, when its time is over, when the person's password is reset by recovery or replaced by a temporary one, when an administrator removes one of their second factors, when they are suspended, deactivated or removed, and for every device of the tenant when the tenant turns trusted devices off. Trust is read at every sign-in from one row, so an ended trust is ended for the next sign-in on every server.
- **The person sees and forgets devices** on a page of their own, `/account/devices`: each with its description in words, its host, when they first and last signed in on it, its latest place by country and region, and its trust with its end. Forgetting needs no recent sign-in: it only asks more of the next sign-in.

### Telling the person

- **A message by email** when a sign-in completes from a new device, `new_device_sign_in`, or with impossible travel, `impossible_travel_sign_in`, to the person's primary verified address: when, the device in words, the place by country and region, and a link to the devices page with what to do if it was not them. Never the address, the network or the coordinates.
- **Each is a switch of the tenant's policy**: impossible travel on by default, a new device off by default, since it is told for every new browser.
- **Not for a person's first sign-in**, which has no history, and at most one message of each kind a person an hour; the signals stay in the audit log either way.

### Signals in the flow and the audit log

- **Conditions** read the six facts with the others, inside `all`, `any` and `not`, under the limits of Decision 0135. The check of a version takes them as free, except that `new_device` and `trusted_device` never hold together, and `place_unknown` excludes `new_country` and `impossible_travel`. It warns `trusted_devices_off` for a condition that reads `trusted_device` while the tenant has trusted devices off.
- **A simulation's context** takes the signals as given, `"signals": { "new_device": true }`, each false unless given: a simulation reads no device and no history. **Report-only** reads the signals of the real sign-in from its transaction.
- **`authentication.succeeded` and `authentication.failed` at completion** carry `signals`, the names of those that held, and `country`, the code of the place, when one was worked out: the audit log shows impossible travel where the sign-in is.
- **Events of devices**: `session.device_trusted`, with the device, the person and the end; `session.device_forgotten`, with the device, the person and why: `person`, `administrator`, `password_reset`, `factor_removed`, `account_ended`, `limit` or `policy_off`. The end of a trust's time records nothing, as expiry does not.

### Other sources of signals

- **A port of the authentication context, `RiskSignalSource`**, of which the network history, the place and the device are the first three implementations. A source has a name, declares the signals it gives, and answers for a person, an address, a device and the browser's description within 100 milliseconds; an answer late, failed or missing holds no signal and is logged.
- **Conditions name a source's signal** as `{ "signal": "<source>.<name>" }`. This issue builds none: such a condition is refused with `condition_invalid` until [Issue-227](../product/epics.md#milestone-33-plugins) binds plugins to the port.

### Surfaces

- **The tenant's policy**, `GET` and `PUT /sign-in-risk` under `users:read` and `users:write`: `history_days`, `trusted_devices`, `trusted_device_days`, `notify_new_device` and `notify_impossible_travel`. Its read also says whether the installation has a geolocation database, of which kind and built when, which `PUT` does not take. `hodor-cli tenant sign-in-risk`. In the console, a card of the tenant's settings, of level 2.
- **A person's devices**, for an administrator: `GET /users/{user_id}/devices` under `sessions:read`; `DELETE /users/{user_id}/devices/{device_id}` and `DELETE /users/{user_id}/devices` under `sessions:revoke`, which forget one device or every device of the person. `hodor-cli device list` and `device forget`. In the console, a card of the person's page. An administrator never trusts a device.
- **The person's**: `GET /interaction/devices`, `PUT /interaction/devices/current/trust`, `DELETE /interaction/devices/{device_id}` and `DELETE /interaction/devices`, which forgets every device but this one; the page `/account/devices`; the question at the end of a sign-in.
- **The operator's**: `HODOR_GEOLOCATION_DATABASE` on the server; `hodor-cli geolocation check --file <path> [--address <address>]`, which checks a file as the server would and shows what Hodor would keep of an address; the gauge `hodor.geolocation.database_age_days` and the counter `hodor.geolocation.reloads`, by outcome.
- **Storage**: migration 0204 adds `session.device`, `session.known_device`, and `device_id` to `session.session`; migration 0205 adds `authentication.known_network` and the signals and the device of `authentication.transaction`. Tenant tables under row-level security.

## Consequences

- A tenant asks a second factor only where a sign-in looks unusual, which people feel as fewer codes, and writes it as a condition it can simulate and run in report-only first.
- Every completed sign-in writes the person's network and device: two short upserts in its unit of work, and two reads, by index, when the signals are worked out.
- An operator who wants places downloads a database, accepts its licence, mounts the file and replaces it as it is updated; MaxMind's own `geoipupdate` replacing the file is enough, since the server reloads by itself.
- A tenant that requires a second factor gains nothing from trusted devices, by design: trust never stands for a factor. A tenant that wants fewer codes under that policy uses longer sessions or passkeys.
- A person who clears their cookies, or uses a private window, is on a new device each time. A flow that asks more of a new device asks it of them.
- A device recognized by a cookie can be copied with the cookie. The copy is worth what the flow lets trust pass over, never a factor, and still needs the password.
- Places are coarse by construction: a city is never known, and two sign-ins less than 500 kilometres apart are never impossible travel. A sign-in through a virtual private network is placed where the network leaves it.
- The extension point exists before any plugin can use it, so the plugins of Issue-227 add sources without changing conditions or records.

## Alternatives considered

- **A trusted device counted as a factor**, something the person has, so that a password on a trusted device reaches multi-factor. What other products offer as "remember this device", and what a tenant that requires a second factor would want. Set aside: the `acr` would say multi-factor for a sign-in that proved one factor now, a copied cookie would be a second factor, and an application asking for multi-factor would get a password. It can be added later as a kind of method of its own, explicit per tenant, without changing what is stored.
- **Fingerprinting the browser** to recognize a device without a cookie. Set aside: it identifies people across what they did not choose to link, it is personal data collected without the person's act, its stable parts are what an attacker copies first, and the requirement says a bound cookie.
- **One cookie a person**, rather than one a browser. Set aside: a browser used by two people would hold two, and the device of a session would depend on who signed in last; a device with a record per person keeps each person's trust apart with one cookie.
- **Asking a service for the place of an address.** Set aside: every sign-in's address would leave Hodor, a slow service would slow every sign-in, and it would be one more processor of personal data for the tenant to declare.
- **Keeping the city, or coordinates to a tenth of a degree.** Distances would be truer, and the history would say where a person lives. Whole degrees err by less than 80 kilometres a place, which the 500 kilometres of impossible travel absorb.
- **Refusing a sign-in on impossible travel by default.** Set aside: travel through a network that leaves elsewhere is ordinary, and a refusal that an attacker's sign-in can set off against the person, by signing in first from far away, is a way to lock them out. The flow decides; the notice tells the person.
- **Replacing the device's secret at every sign-in**, so that a copied cookie stops working at the owner's next sign-in. Set aside: two tabs signing in at once would make the device new in one of them, and the copy would still work until then. The secret is replaced when the device is trusted, so that a cookie copied before trust carries none.
- **Reloading the database on a signal or a call of the operations listener.** Set aside for watching the file: it needs nothing of the operator but replacing the file, which is what the update tools already do.
