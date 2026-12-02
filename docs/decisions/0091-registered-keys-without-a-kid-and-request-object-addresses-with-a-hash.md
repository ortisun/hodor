# Decision 0091: What the Dynamic plan's clients register: a key without a `kid`, a request object address with a fragment, and no request object algorithm

Status: Accepted

## Context

The first runs of the conformance suite's Dynamic plan against Hodor, for [Issue-137](../product/epics.md#milestone-15-clients-that-register-themselves), found four things that Hodor refused and that the specifications allow.

The plan registers each client with `private_key_jwt` and one RSA key in `jwks`, with `alg` and `use` but no `kid`. A `kid` is optional in a JSON Web Key (RFC 7517, section 4.5). Hodor refused the key with `invalid_client_metadata`, because a client's key is kept by its `kid`: an administrator names each key, and the database keeps the keys of a client by that name. A key the client publishes at its `jwks_uri` may already go without a `kid` ([Decision 0079](0079-keys-at-a-client-s-address-kept-in-memory.md)), since Hodor does not store it. Every test of the plan but those that register no keys stopped at the registration.

The plan's tests of request objects at an address register `request_uris` with a fragment. Hodor refused any fragment in a registered address. The suite makes the fragment at random when it registers the address, before the object it will serve exists: it is not the SHA-256 of the content. OpenID Connect Core, section 6.2, says that a client whose content may change should put the SHA-256 of the content after `#`, and that a fragment that changes tells the provider its cached content for that address is no longer valid. It asks nothing of the provider beyond that. Hodor checked the hash, so the suite's own fragment was refused when the request named it ([request objects at a client's address](../architecture/contexts/oauth.md#request-objects-at-a-clients-address)).

The plan's tests of unsigned request objects, `oidcc-request-uri-unsigned` and `oidcc-ensure-request-object-with-redirect-uri`, register no `request_object_signing_alg`. OpenID Connect Registration, section 2, says that when the member is left out, "any algorithm supported by the OP and the RP MAY be used", and Hodor's discovery names `none` among the algorithms it accepts. Hodor accepted an unsigned object only from a client that chose `none` ([Decision 0045](0045-request-objects-and-pushed-requests.md)), and refused it from a client that chose nothing.

## Decision

### A key without a `kid` is kept by its thumbprint

A key of a registration's `jwks` without a `kid` is checked like any other key. It is kept under its JSON Web Key thumbprint as its name: the SHA-256 of its required members, written in order without spaces, in base64url (RFC 7638). The key itself is kept as it was given, without a `kid`. It is read back from the database under the name it was stored by, so the thumbprint is not lost between a registration and the client's next request. The answer of the registration and of a read gives the key back unchanged. The same key sent again in a change has the same thumbprint, so the change keeps it.

A signature whose header names no `kid` is checked with the client's one key that fits its algorithm, as it already was. A signature that names a `kid` is checked only with the key of that name, so a client that sent no `kid` signs with none. Two keys of one registration that fit the same algorithm and name no `kid` can still be registered, but nothing signed by either can then be told apart, and is refused, as before.

An administrator's key still needs a `kid`. An administrator names what they add, and the console and the administration interface address each key by it.

### A request object address is kept without its fragment, and the fragment is never read

A request object address in a registration is kept without what follows `#`. It is then checked as before: an HTTPS address with a host and a path, within the policy's hosts. An administrator's address still may not have a fragment, as the administration interface has always refused one.

A request that names an address with a fragment is fetched without it, as before, and the fragment is not compared with anything. The fragment exists to tell a provider that keeps what it fetched that the content changed, and Hodor keeps nothing: every request fetches the address again. What the content is worth comes from its signature, when the client signs it, and from the checks of every request, which apply to it in full.

### A client that chose no request object algorithm may send an unsigned object

A client that chose no `request_object_signing_alg` may sign its request objects with `ES256`, `RS256` or `PS256`, as before, or send them unsigned, with `alg` `none`. A client that chose one of the three is still never sent an unsigned object, and a client that chose `none` is still sent only unsigned objects. This replaces the rule of Decision 0045 that only a client that chose `none` may send an unsigned object. An unsigned object protects nothing: anyone who can send a browser to Hodor could have written it, and every check of a request applies to what it holds, exactly as to a request without one. A client held to a [security profile](0052-security-profiles.md) will still be refused unsigned objects when profiles are built.

## Consequences

- The second run found that the database gave a key kept by its thumbprint back without a name, and Hodor refused it as stored data it could not read, at every later request of the client. A stored key is now read with the name it was stored by, and a stored key whose `kid` differs from that name is still refused.
- Every test of the Dynamic plan reaches its registration, and the plan's tests of request objects at an address run.
- The administration interface lists a registered client's kid-less key by its thumbprint, a name the client never chose. An administrator can remove it by that name.
- A registration's answer lists its request object addresses without the fragments the client sent.
- A request object address whose content changed is not refused for a fragment that no longer matches it. A client that relied on Hodor to notice the change signs its objects; the signature is what says who wrote them.
- A client that registers without naming a request object algorithm, or that an administrator made without one, may send unsigned request objects. Such a request is worth no more and no less than the same request without an object.

## Alternatives considered

- **Let a kept key have no name**, as a published key has. The database keeps a client's keys by name, and every page and command of the administrator addresses a key by it.
- **Refuse a key without a `kid`, as before.** The plan, and any client written to RFC 7517, could not register with keys.
- **Check the fragment as the hash of the content.** OpenID Connect asks the provider for no such check. The suite, and any client that uses the fragment as Core section 6.2 describes, as a version, could not use request objects at an address.
- **Keep refusing unsigned objects from a client that chose no algorithm.** OpenID Connect Registration lets such a client use any algorithm the provider offers, `none` among them. Hodor would have to stop offering `none` in discovery, which the clients that chose it rely on.
