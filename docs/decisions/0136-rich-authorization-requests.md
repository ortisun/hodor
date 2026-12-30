# Decision 0136: Types of `authorization_details` belong to a resource server and are checked by Hodor's own reading of a closed profile of JSON Schema 2020-12; a person is asked for every detail, worded by the administrator, with the client's values shown only as values; details are kept on the grant, carried in the access token filtered by audience, and narrowed but never widened

Status: Accepted (by the project owner's coordinator on 2026-12-05: details refused with `client_credentials`; a request with details always asks the person, who allows or denies it whole; one rule of narrowing for every type; pushed or signed requests recommended, not required; a type's identifier any printable ASCII without spaces; a removed type dropped from later refreshes and exchanges; introspection of a refresh token gives the client its details). It specifies Issue-197 of [Milestone 27](../product/epics.md#milestone-27-devices-assertions-and-detailed-requests), the last part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), before it is built.

## Context

Requirement-OAuth-18 asks for rich authorization requests, [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396). A scope says "read invoices"; it cannot say "pay 45 euros to Merchant A from this account, once". RFC 9396 adds the parameter `authorization_details`, a JSON array of objects, each with a `type` that decides which other members it may hold. The authorization server shows the details to the person, keeps what they agreed to with the grant, and hands it to resource servers in the access token or at introspection. The epics name what Issue-197 holds: types registered per resource server with a JSON Schema; the parameter at the authorization, pushed request, token and token exchange endpoints; on the consent page; in access tokens and introspection; narrowed, never widened, at a refresh. Its acceptance: a detail of a type the resource server did not register is refused; a refresh cannot widen; the consent page shows each detail.

RFC 9396 leaves most choices to the server:

- **How a type is defined.** Section 11.3 suggests JSON Schema, and section 5 requires refusing an unknown type, an unknown member, a member of the wrong type, a wrong value and a missing member. JSON Schema has several drafts, keywords that only annotate, keywords that fetch other documents by address, and regular expressions whose cost depends on the engine.
- **Who may ask for which type**, and where the parameter is read: section 3 names authorization, device and backchannel requests; section 6 the token request.
- **How details are shown to a person** (section 11.1). The client writes the details, so whatever the page shows of them is the client's text on Hodor's page.
- **How "less" is decided.** Section 6.1 says no general comparison exists: it depends on the type.
- **What goes into the access token and introspection** (section 9), and **whether details are enriched** at consent (section 7.1).

Hodor already shows only the administrator's words on the consent page, never a client's ([what the page shows](../architecture/contexts/oauth.md#what-the-page-shows)), and narrows scopes at a refresh ([Threat-OAuth-11](../security/threat-model.md#oauth-2x)). The new parameter must keep both.

## Decision

### Types belong to resource servers

- **A type is registered on one resource server**, by an administrator, with an identifier, a schema and the words the consent page uses. The identifier is what `type` holds: 1 to 255 printable ASCII characters without spaces, as RFC 9396 recommends (section 2.1), compared byte for byte. **It is unique in the tenant**, so a detail names exactly one resource server, and it never changes, since tokens name it.
- **At most 20 types a resource server, and 200 a tenant.**
- **A client asks only for the types an administrator allowed it**, its `authorization_details_types`, at most 20, as it asks only for its allowed scopes. A detail of a type the client was not allowed is refused as an unknown type would be.
- **Changing a type** replaces its schema and its words; the identifier stays. Requests are checked against the type as it is when they arrive; what a person already agreed to stays as agreed.
- **Removing a type** removes it from every client's list in the same transaction. Requests that name it are refused from then on; tokens already issued keep it; a later refresh or exchange leaves out details of a type the tenant no longer has.

### Hodor's own reading of a closed profile of JSON Schema 2020-12

- **The draft is 2020-12.** `$schema`, when given, must be `https://json-schema.org/draft/2020-12/schema`.
- **Only these keywords are read:** `type`, `enum`, `const`; `properties`, `required`, `additionalProperties`; `items`, `minItems`, `maxItems`, `uniqueItems`; `minLength`, `maxLength`, `pattern`, `format`; `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`; `$defs` and `$ref`. `title`, `description`, `examples` and `$comment` are accepted and ignored. **Any other keyword is refused** when the schema is saved, naming it, rather than ignored as JSON Schema would ignore an unknown one: an administrator never believes a rule holds that Hodor does not check. Refused among others: `$id`, `$anchor`, `$dynamicRef`, `$vocabulary`, `allOf`, `anyOf`, `oneOf`, `not`, `if`, `patternProperties`, `unevaluatedProperties`, `dependentRequired`, `prefixItems` and `contains`.
- **Every object is closed.** `additionalProperties` may only be `false`, and an object is checked as if it said so: RFC 9396 refuses an unknown member (section 5). The top-level `type` member is Hodor's: it is always allowed, must equal the type's identifier, and a schema may not define it.
- **`$ref` names only `#/$defs/<name>`** of the same schema, resolved when the schema is saved, with no cycle. Nothing is ever fetched: no address, no file, no other schema.
- **`format`** is checked, not only noted, and is one of `uri` (an absolute URI), `date` and `date-time` (RFC 3339). Any other format is refused when the schema is saved.
- **`pattern` is read by the `regex` crate**, whose matching takes time linear in the text: a pattern it cannot compile, one with a lookaround or a back-reference among them, is refused when the schema is saved. A pattern is at most 200 characters and its compiled program at most 256 kibibytes. As in JSON Schema, a pattern is not anchored: the administrator writes `^` and `$`.
- **Bounds of a schema:** at most 16 kibibytes as JSON, nested schemas at most 16 deep, `$ref` followed, at most 32 entries in `$defs` and 200 properties in all.
- **The checker is Hodor's own code**, in the OAuth context's domain, pure computation over `serde_json` values, with `regex` its only new dependency. It answers the first failure as the index of the detail, a JSON pointer to the member and a reason, never the value.

### Where `authorization_details` is read

- **In a form or a query**, the parameter is a string holding a JSON array; **in a request object** or a signed backchannel request, a JSON array (RFC 9101 keeps parameters as claims), a string there being refused. It is given at most once.
- **Read at:** the authorization endpoint, a request object, a request object at the client's address and a pushed request included; the pushed request endpoint; the device authorization endpoint; the backchannel authentication endpoint; the token endpoint with `authorization_code`, `refresh_token` and token exchange.
- **Refused** with `client_credentials`, where no person agrees to anything, and likewise with the JWT bearer grant ([Decision 0133](0133-the-jwt-bearer-grant.md)), whose issuer cannot speak for a person's agreement; at a poll of the device or backchannel grant, whose tokens carry what the person answered; and with a response type that returns an access token through the browser.
- **Bounds of a request:** the parameter is at most 8 kibibytes of JSON, holds 1 to 10 details, each an object, nested at most 10 deep, with no member name given twice in one object, so that Hodor, the client and the resource server cannot read one detail two ways. Every string is free of control characters and of Unicode's formatting characters, the marks that reverse the direction of text or join characters unseen among them.
- **Every failure** of the parameter is `invalid_authorization_details` (RFC 9396, section 5): malformed, too large, an unknown type, a type the client may not ask for, or a detail its schema refuses.
- **Scopes and details are independent** (section 3.1). `scope` may be left out when details are given, but for a request that needs `openid`. The resource servers of the request are those of its scopes and resources, as before, together with the resource server of each detail's type: they become the audiences of its tokens.

### Asking the person

- **A request with details always asks the person**, a first-party application's included, and a consent that stands never covers it: details describe one transaction, such as one payment. `prompt=none` is answered `consent_required`. The device page and the account page's backchannel requests show them the same way; the authentication device service reads them in the request it lists.
- **The person allows or denies the whole request**, as for scopes: no single detail is chosen apart.
- **The words are the administrator's.** For each detail the page shows the type's name and a summary written by the administrator in each language of the pages, English required and Brazilian Portuguese optional, in the person's language and otherwise in English, with the resource server's name. A summary of at most 300 characters holds up to 10 placeholders, `{/instructedAmount/amount}`, each a JSON pointer to a member the schema bounds to at most 100 characters: a string with `maxLength` of 100 or less, an `enum`, a `const`, a number, an integer or a boolean, or an array of those, shown joined. A placeholder pointing elsewhere is refused when the type is saved.
- **The client's values are shown only as values.** The interaction interface answers a summary as a list of parts, text and values, so the page never parses a string; each value is put in the page as text, in a style of its own set apart from the page's words. Under the summary, folded, the page lists every member the client sent, by its path, as text. A value the client chose can therefore never read as Hodor's sentence: it appears where the administrator placed it, bounded, free of formatting characters, marked as the application's.
- **What was agreed is kept on the grant**, in full, and **in the consent history**, in full, with the answer; the consent that stands records scopes and audiences only, as before. A person's erasure removes both.

### Tokens, introspection and the token response

- **The access token carries `authorization_details`**, the details whose type belongs to a resource server among its audiences, as RFC 9396 recommends (section 9.1). A token whose audiences were narrowed carries only the details of those resource servers. The ID token and UserInfo never carry them. `authorization_details` becomes a name a claim mapper may not use.
- **The token response carries `authorization_details`**, those of the access token, whenever there are any (section 7), from a code, a refresh, an exchange, and a poll of the device and backchannel grants.
- **Introspection answers `authorization_details`** of an active access token: all of them to the client it was issued to; to a resource server, only those of its own types (section 9.2). For a refresh token, those of its grant, to the client. A signed introspection answer carries the same.
- **No enrichment.** Hodor adds nothing to a detail at consent (section 7.1).

### Narrowing, never widening

- **One rule decides "less", whatever the type**: a requested detail is covered by an agreed one of the same type with the same member names, every scalar equal (strings byte for byte, as section 12 asks, numbers by value), every object covered member by member, and every array's elements each equal to an element of the agreed array, an empty array covered only by an empty one. Removing a whole detail, or values from an array, narrows; dropping a member never does, since for some types a missing member means "any".
- **At a code's redemption and at a refresh**, `authorization_details`, when given, must be covered detail by detail by the grant's; the access token then carries exactly those. Otherwise `invalid_authorization_details`. Without it, the token carries every detail of the grant for its audiences. The refresh token family keeps the grant's details, so a later refresh can ask for all of them again, as for scopes. A retry within the window must ask for the same details.
- **At token exchange**, the new token may carry the subject token's details whose type belongs to the resource server of the audience asked and is allowed to the agent's client; `authorization_details` in the exchange request must be covered by those.

### Discovery

- `authorization_details_types_supported` names every type of the tenant, ordered by identifier, and is left out when the tenant has none (RFC 9396, section 10).
- The client metadata `authorization_details_types` is refused at the registration endpoint with `invalid_client_metadata`: a client that registers itself cannot ask for a type, as it cannot ask for the device grant.

### Storage, events and surfaces

- **Migration 0202** adds `oauth.authorization_details_type`, a tenant table under row-level security referencing its resource server with the tenant, unique on the tenant and the identifier, and `oauth.client.authorization_details_types`. **Migration 0203** adds `authorization_details` to the pending authorization requests, the grants, the consent history, the device requests and the backchannel requests, and the details a refresh token family's last move asked for, for the retry window.
- **Events:** `oauth.authorization_details_type_created`, `_changed` and `_removed`, with the resource server, the type and the SHA-256 of the schema. The events of consent, of approvals and of issued and exchanged tokens carry the types of their details, never the values: a value may be an account number, and `oauth.consent_given` is offered to webhooks.
- **The administration interface** registers, reads, changes and removes types under their resource server with `applications:read` and `applications:write`, and checks a sample detail against a type, answering its errors or its summary in each language; a client's `authorization_details_types` is one more setting. **`hodor-cli resource-server`** gains `details-types`, `add-details-type`, `change-details-type`, `remove-details-type` and `check-details-type`, and `hodor-cli client add` the option `--authorization-details-type`. **The console** shows the types on the page of a resource server, with a form and a check of a sample, and the allowed types on the client's form.

## Consequences

- A client asks for exactly one payment, one file or one tool, and the person reads it in their own language, in words the tenant wrote, before agreeing; the resource server reads what was agreed in the token.
- A request with details always asks the person, even of a first-party application, and a client that wants a first-party sign-in without a question uses scopes.
- Hodor checks a smaller language than JSON Schema: an administrator with a schema that uses `oneOf` or `patternProperties` writes it otherwise, or splits it into two types. What Hodor reads it checks; nothing it reads is ignored.
- Hodor's code reads untrusted JSON against an administrator's schema with bounded work: no address is fetched, no expression backtracks, and every size is bounded before the schema runs.
- Access tokens grow by at most the size of their details, 8 kibibytes.
- The consent history now holds values a person agreed to, such as an account number, and is erased with the person.

## Alternatives considered

- **The `jsonschema` crate**, which reads every keyword of 2020-12. It ignores unknown keywords, as JSON Schema says, so a typing error in a schema checks nothing; it resolves `$ref` by address unless built without that, and uses a backtracking engine for `pattern` by default; and its whole vocabulary, `unevaluatedProperties` and `$dynamicRef` among it, is far more than a type of RFC 9396 needs and harder to bound. `boon` was set aside for the same reasons. Hodor writes its own narrow profile, as it does for SAML ([Decision 0019](0019-saml-signature-verification.md)).
- **Remembering details in the consent that stands**, as scopes are remembered. A payment agreed once would then be agreed again without the person; a type that should be remembered can be a scope.
- **Letting the person allow some details and deny others** (section 3). It needs a page and a grant that differ from the request, and a client that must read the token response to learn what it got; a person who disagrees denies, and the client asks again.
- **Showing the client's JSON on the consent page.** It shows everything, in a form no person reads, and lets the client write sentences on Hodor's page.
- **Comparison per type**, through code the administrator provides, which section 6.1 describes. It needs code of the tenant's in Hodor; plugins (Milestone 33) may bring it. The one rule above refuses some narrowing a type would allow, never a widening.
- **Accepting details with `client_credentials`**, bounded by the client's allowed types. No person agrees, so any value the schema allows would be granted by the client to itself; that waits for a type that says it may be granted without a person.
- **Requiring pushed or signed requests for details**, which section 12 recommends when their integrity matters. The person sees the details before agreeing and the client reads them in the token response; a client or a tenant that wants integrity requires pushed requests, as it can already.
