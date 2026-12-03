# Decision 0102: DPoP, security profiles and encryption are finished in the console and at the endpoints that read a hint; open registration stops while a tenant holds a client of a profile; Redis as the record of proofs is Issue-236's

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It finishes what [Decision 0086](0086-dpop-as-built-first.md), [Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md), [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) and [Decision 0096](0096-json-web-encryption-as-built.md) left for later.

## Context

Issues 144, 145 and 152 were built in parts. What each left, as its row of [progress](../product/progress.md) and the decisions above say:

- **Issue-144, DPoP.** Redis as the record of proofs, and the admin console's form for `dpop_bound_access_tokens` ([Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md)).
- **Issue-145, security profiles.** A profile chosen from the console or at the registration endpoint, and a tenant's default profile ([Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md)). Besides, [Decision 0049](0049-dynamic-client-registration.md) refuses open registration in a tenant that holds a client of a security profile, and the OAuth context plans that refusal for 0.6.0, with security profiles. Nothing refuses it yet.
- **Issue-152, encryption.** An `id_token_hint` encrypted to the tenant, and choosing a client's encryption from the console ([Decision 0096](0096-json-web-encryption-as-built.md)).

Two plans of the epics meet these. Issue-236 ([Milestone 35](../product/epics.md#milestone-35-keys-held-elsewhere-and-high-availability)) builds Redis as one optional adapter, for the counters of limits, the registers of DPoP proofs and of client assertions, and the caches of providers, with PostgreSQL used whenever Redis is missing or fails. Issue-174 ([Milestone 23](../product/epics.md#milestone-23-the-consoles-completed)) gives the console every setting of a client.

Two more things are sometimes taken for missing parts of DPoP. Neither is:

- **Normalizing a proof's `htu`.** RFC 9449, section 4.3, suggests normalizing the address before comparing it. [Decision 0086](0086-dpop-as-built-first.md) compares it exactly, after removing its query and fragment, with the address Hodor builds from `HODOR_PUBLIC_URL`, because a client builds `htu` from the address discovery gives it.
- **Proofs at `hodor-ext-authz`.** [Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md) has it deny a token bound to a key, because it sees the application's address only as the proxy describes it and would need a record of proofs shared by its replicas.

## Decision

### Redis waits for Issue-236

- **The record of proofs stays in PostgreSQL**, in `oauth.dpop_proof`, which every server of an installation shares. A proof replayed at another server is refused there as at the first. Nothing is weaker without Redis; Redis would take load off PostgreSQL, which is what Issue-236 is for.
- **Issue-144 is done without it.** Redis becomes one of the registers Issue-236 adds, beside the register of client assertions, with PostgreSQL used whenever it is missing or fails.

### The console sets a client's DPoP binding, security profile and encryption

The client's form gains these settings now, ahead of the rest of Issue-174, so that the three issues can be used from the console:

| Setting | For | Choices |
|---|---|---|
| Tokens bound to a key by DPoP, `dpop_bound_access_tokens` | Every client | On or off |
| Pushed requests required, `require_pushed_authorization_requests` | A client of the authorization code | On or off. The FAPI 2.0 Security Profile needs it, so a client can be held to it from the console alone |
| Security profile, `security_profile` | A confidential client | None, `fapi2_security`, `fapi2_message_signing` ([Decision 0098](0098-the-fapi-2-0-message-signing-profile.md)), `fapi1_advanced` or `fapi_ciba` ([Decision 0104](0104-fapi-ciba-as-a-profile-of-a-client.md)) |
| Encrypted ID tokens, UserInfo answers, signed authorization answers and signed introspection answers, each its `_alg` and `_enc` | A confidential client | None, or one of the five key management algorithms with one of the four content encryption algorithms, `A128CBC-HS256` first |
| Encrypted request objects, `request_object_encryption_alg` and `_enc` | A confidential client | None, or `RSA-OAEP-256` or `ECDH-ES` with one of the four |

- **The form does not decide the rules.** It offers what can be chosen and sends it; the server checks every rule of a client and of its profile, and the console says each refusal in words: `oauth.client_security_profile_unkept` with the rule its detail names, and `oauth.client_encryption_key_required` for a client that has no key to encrypt to yet.
- **The client's page shows them**, beside the binding to a certificate it already shows.
- **Every other setting waits for Issue-174**, as before: algorithms of signatures but that of introspection, request objects and their addresses, response types, the key set address, and the rest.

### A security profile is never chosen at the registration endpoint

[Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) holds: a client that registers itself is never held to a profile. No member of OpenID Connect Registration or RFC 7591 names one, and holding a client to a profile is an administrator's choice. It waits for the registration of FAPI ecosystems, which [Milestone 15](../product/epics.md#explicitly-not-in-milestone-15) left out. A tenant's default profile waits for a tenant that asks for it, as Decision 0092 says.

### Open registration stops while a tenant holds a client of a profile

A tenant that holds a client of a security profile serves something worth the profile. Anyone may make a client in a tenant that allows open registration, and a client made that way could ask its people for consent beside the tenant's own clients. [Decision 0049](0049-dynamic-client-registration.md) refuses the two together. Three checks keep them apart:

- **At the registration endpoint.** A registration that only open registration would allow, without an initial access token or a software statement, is refused while the tenant holds any client of a profile, as in a tenant that does not allow open registration: `401` with `oauth.initial_access_token_required`. Tokens and statements still allow registrations.
- **When the registration settings are set.** Settings that turn registration on with the way `open` are refused with `oauth.client_registration_ways_invalid` while the tenant holds a client of a profile, and the detail says why. Settings with registration off may keep `open` among their ways: it allows nothing while registration is off.
- **When a client is held to a profile.** A client is not made or changed to be held to a profile while the tenant's registration is on and allows `open`: `oauth.client_security_profile_unkept`, whose detail names the rule *Open registration*.

The first check is the one that matters; the other two tell an administrator at once rather than leave open registration on in name only. Two administrators who make the two changes at the same moment both succeed, and the registration endpoint still refuses open registration.

### An `id_token_hint` may be encrypted to the tenant

OpenID Connect Core, section 3.1.2.1, and OpenID Connect RP-Initiated Logout let a client whose ID tokens come encrypted send its hint encrypted to the provider: the signed ID token inside, re-encrypted to one of the provider's keys.

- **Wherever a hint is read**: the end-session endpoint, the authorization endpoint, inside a request object and in a pushed request, and the backchannel authentication endpoint.
- **A hint of five parts is decrypted** with the tenant's encryption keys, as an [encrypted request object](../architecture/contexts/oauth.md#encrypted-request-objects) is, by `KeyService::decrypt`: the version its `kid` names, or the active and retiring versions of its algorithm. An encrypted hint is at most 32 kibibytes.
- **What it holds is the hint.** The signed ID token inside is checked as a hint sent in the clear is: the tenant's published keys, its issuer, its client, its expiry not read. A hint that does not decrypt, or holds anything else, is refused as a hint that does not read, with the same code at each endpoint; nothing in the answer says whether it was the encryption or the token.
- **Nothing else changes.** A hint sent in the clear is read as before, and a client need not register anything to send one encrypted.

## Consequences

- Issues 144, 145 and 152 are done. Issue-147 and Issue-153, the plans of the conformance suite, are what is left of Milestones 17 and 18, Issue-150 being done.
- An administrator can make a client of either profile, bind its tokens by DPoP and ask for its answers encrypted, from the console. Setting a signing algorithm, a request object address or response types other than `code` still needs the administration interface or `hodor-cli` until Issue-174.
- A tenant that serves a client of a profile no longer takes open registrations, even if its settings said so before this change. An administrator who set both before finds open registration refused and the settings still showing `open`; the next change of the settings must drop it.
- The end-session, authorization and backchannel authentication endpoints may now decrypt. A request that carries an encrypted hint costs one decryption with the tenant's key; one that carries a hint of three parts costs nothing more than before.

## Alternatives considered

- **Building a Redis adapter for the record of proofs now.** Set aside: Hodor has no Redis client, setting or health check yet, and Issue-236 builds them once for every register and cache. Building one for proofs alone would be done again there, and PostgreSQL already holds the record across servers.
- **Leaving the console's fields to Issue-174.** Set aside: the rows of Issues 144 and 152 name them, and a profile is hard to use if only the administration interface can choose it.
- **Turning open registration off when a client is held to a profile.** One check fewer. Set aside: a change to a client would change the tenant's settings without the administrator asking.
- **Refusing only at the registration endpoint.** Set aside: an administrator would see `open` in the settings and not learn why registrations fail.
- **Reading `cty` of an encrypted hint.** Set aside: what is inside is checked as an ID token whatever the header says, and a missing `cty` refuses nothing a client could mean.
