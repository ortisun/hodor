# The conventions of the administration interface

Every operation of the [administration interface](admin-api.md) follows the same rules for three things: telling which version of a resource a change is meant for, repeating a request without doing it twice, and reading a list. The [console interface](console-interface.md) serves the same operations and follows the same rules. This page says what a caller sends and receives, and, at the end, how the rules are built, for whoever adds an operation.

The reasons are in [Decision 0109](../decisions/0109-the-conventions-of-the-administration-interface.md). The general conventions of the JSON interfaces, such as errors and pagination, are in [the API specification](api-spec.md#conventions-for-the-json-apis).

| Header | Sent by | On | What it does |
|---|---|---|---|
| `ETag` | Hodor | The read of one resource, and every successful change of it | Names the version of the resource the answer shows |
| `If-None-Match` | The caller | The read of one resource | Answered `304` without a body when the version is still the one named |
| `If-Match` | The caller | A change of a resource | The change is made only if the resource is still at the version named; `412` otherwise |
| `Idempotency-Key` | The caller | Every `POST` | A repeat of the request with the same key is answered the first answer, and nothing is done twice |
| `Idempotent-Replayed` | Hodor | The answer to a repeat | `true`: this is the kept answer of an earlier request |

## Versions of a resource

### What a tag is

A **tag** names one version of a resource. It is the SHA-256 of the body the read of the resource answers, written as an entity tag of HTTP: a quotation mark, the digest in base64url without padding, a quotation mark.

```
ETag: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"
```

The tag changes when what the read shows changes, and only then, whoever made the change: an administrator through this interface, a SCIM client, the person on their account page, the worker or `hodor-cli`. A field the read computes at the moment of reading, such as the state of a key version, changes the tag when its value changes. A tag is never stored; it is computed again from each read.

These reads answer `ETag`, and so does every successful change of what they read:

| Resource | Read |
|---|---|
| A user | `GET /users/{user_id}` |
| An identity provider | `GET /identity-providers/{provider_id}` |
| A key set | `GET /keys/{key_set}` |
| A trust domain | `GET /trust-domains/{trust_domain_id}` |
| The certificate authority, and one of its intermediates | `GET /certificate-authority`, `GET /certificate-authority/intermediates/{intermediate_id}` |
| An application | `GET /applications/{application_id}` |
| A client, with its secrets and keys | `GET /clients/{client_id}` |
| A claim mapper | `GET /clients/{client_id}/claim-mappers/{claim_mapper_id}` |
| Client registration, an initial access token, an issuer of software statements | `GET /client-registration`, `GET /client-registration/initial-access-tokens/{token_id}`, `GET /client-registration/software-statement-issuers/{issuer_id}` |
| An authority for client certificates | `GET /client-certificate-authorities/{authority_id}` |
| A resource server, one of its roles, its binding | `GET /resource-servers/{resource_server_id}`, `GET /resource-servers/{resource_server_id}/roles/{role}`, `GET /resource-servers/{resource_server_id}/binding` |
| An entry of an access control list | `GET /access-entries/{entry_id}` |
| A policy version | `GET /policy-versions/{number}` |
| A group, an organization | `GET /groups/{group_id}`, `GET /organizations/{organization_id}` |
| A service account, an agent | `GET /service-accounts/{service_account_id}`, `GET /agents/{agent_id}` |
| A webhook endpoint, with its subscriptions | `GET /webhook-endpoints/{endpoint_id}` |
| Each of the tenant's settings | `GET /scim-deprovisioning`, `GET /breached-passwords`, `GET /email-sign-in`, `GET /pushed-authorization-requests`, `GET /dpop`, `GET /session-management`, `GET /backchannel-authentication`, `GET /request-limits`, `GET /assurance-levels`, `GET /decision-log` |

A page of a list is not a version of anything and carries no tag.

### Reading again without the body

A read with `If-None-Match` and the tag of the version the caller holds is answered `304 Not Modified`, with the `ETag` and without a body, when the resource is still at that version. `*` matches any version. Several tags may be given, separated by commas.

### Changing what someone else changed

A change sent with `If-Match` and the tag of the version the caller read is made only if the resource is still at that version:

1. The caller reads the resource and keeps its `ETag`.
2. The caller sends the change with `If-Match` and that tag.
3. Hodor locks the resource, reads it, and compares its tag with the ones given. `*` matches any version.
4. If the resource changed since the caller read it, the answer is `412`, with the current `ETag`, and nothing is changed. The caller reads the resource again, shows the person what changed, and sends the change again with the new tag.
5. Otherwise Hodor makes the change, and its answer carries the resource's new `ETag`, except when the change removed the resource.

```
PATCH /t/acme/api/v1/admin/clients/0193f1c2-…
If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"

{ "name": "Shop" }
```

| Situation | Status | Code |
|---|---|---|
| The resource changed since the tag was read | `412`, with the current `ETag` | `request.precondition_failed` |
| The change requires `If-Match`, and none was sent | `428` | `request.precondition_required` |
| Another change of the same resource through the interface took more than 5 seconds to finish | `409` | `request.change_in_progress` |
| The resource does not exist | `404`, the operation's own answer | The operation's own code |

#### Which changes take `If-Match`

Every change of a resource in the table above takes `If-Match`, and its successful answer carries the new `ETag`. A change of an entry that has no read of its own takes the tag of the resource whose read shows it:

| Change | The tag of |
|---|---|
| `POST /users/{user_id}:suspend`, `PUT /users/{user_id}/claims` | The user |
| `PATCH /identity-providers/{provider_id}`, `PUT /identity-providers/{provider_id}/client-secret`, `POST /identity-providers/{provider_id}:disable`, `POST /identity-providers/{provider_id}:enable` | The provider |
| `POST /keys/{key_set}:rotate`, `POST /keys/{key_set}/versions/{version_id}:revoke` | The key set |
| `PUT /trust-domains/{trust_domain_id}`, `DELETE /trust-domains/{trust_domain_id}` | The trust domain |
| `POST /certificate-authority:install`, `DELETE /certificate-authority` | The certificate authority |
| `POST /certificate-authority/intermediates/{intermediate_id}:withdraw` | The intermediate |
| `PATCH /applications/{application_id}`, `POST /applications/{application_id}:disable`, `POST /applications/{application_id}:enable` | The application |
| `PATCH /clients/{client_id}`, `POST /clients/{client_id}:disable`, `POST /clients/{client_id}:enable`, `POST /clients/{client_id}/secrets`, `DELETE /clients/{client_id}/secrets/{secret_id}`, `POST /clients/{client_id}/keys`, `DELETE /clients/{client_id}/keys/{key_id}` | The client |
| `PUT` and `DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}` | The claim mapper |
| `PUT /client-registration` | Client registration. **Required** |
| `DELETE /client-registration/initial-access-tokens/{token_id}` | The initial access token |
| `DELETE /client-registration/software-statement-issuers/{issuer_id}` | The issuer |
| `DELETE /client-certificate-authorities/{authority_id}` | The authority |
| `PATCH /resource-servers/{resource_server_id}` | The resource server |
| `PUT` and `DELETE /resource-servers/{resource_server_id}/roles/{role}` | The role |
| `PUT` and `DELETE /resource-servers/{resource_server_id}/binding` | The binding |
| `DELETE /access-entries/{entry_id}` | The entry |
| `POST /policy-versions/{number}:validate`, `POST /policy-versions/{number}:test` | The policy version |
| `PATCH` and `DELETE /groups/{group_id}` | The group |
| `PATCH` and `DELETE /organizations/{organization_id}` | The organization |
| `PATCH`, `DELETE`, `:disable` and `:enable` of `/service-accounts/{service_account_id}` and `/agents/{agent_id}` | The service account or the agent |
| `DELETE /webhook-endpoints/{endpoint_id}`, `PUT /webhook-endpoints/{endpoint_id}/subscriptions`, `POST /webhook-endpoints/{endpoint_id}:rotate-secret` | The endpoint |
| `PUT /assurance-levels`, `PUT /request-limits` | The setting. **Required** |
| `PUT` of every other setting: `/scim-deprovisioning`, `/breached-passwords`, `/email-sign-in`, `/pushed-authorization-requests`, `/dpop`, `/session-management`, `/backchannel-authentication`, `/decision-log` | The setting |

**Required** means a change without `If-Match` is refused with `428`. These three documents hold a list of entries and are replaced whole, so a caller builds the new one from what it read; without a tag, it would silently remove an entry another administrator added in between. Every other change is made without `If-Match` when none is sent, as before.

A `PUT` that makes a role or a binding that does not exist yet has no version to match: it is answered as the operation answers, without `If-Match` being compared.

These changes add or remove an entry that no read of one resource shows, and take no `If-Match`: ending a session; removing a person's factor or withdrawing their consent; answering a backchannel authentication request; declaring or removing a permission; giving or taking away a role; adding or taking out a member of a group; the units, members and invitations of an organization; delivering a webhook again; and the API keys of service accounts and agents. Each is only ever added or removed whole.

#### One change at a time

Every change of a resource through the interface, with `If-Match` or without, takes a lock of that resource for as long as it lasts, at most 30 seconds, shared by every server of the installation. A second change of the same resource waits for the first to finish, up to 5 seconds, then compares its own tag with the version the first left. Two administrators who read the same version and send their changes at the same moment are therefore never both accepted: the second is answered `412`.

The lock covers changes through this interface and the console. A change made at the same moment another way, by SCIM, by the person on the account pages, by the worker or by `hodor-cli`, does not wait for it; the contexts' own versions still refuse the second of two such changes of one aggregate with `409` and the context's code, such as `identity.user_modified_concurrently`.

## Repeating a request safely

A program that sends a `POST` and loses the answer, to a timeout or a dropped connection, cannot tell whether the request was made. With `Idempotency-Key`, it sends the same request again with the same key, and Hodor answers what it answered the first time, making nothing twice.

```
POST /t/acme/api/v1/admin/users
Idempotency-Key: 6f1c2d4e-9a87-4b1e-8f2a-3c9d0e5b7a10

{ "email": "ana@example.com" }
```

- **Every `POST` takes it**: every creation, and every action such as `:suspend`, `:rotate` or `:redeliver`. A `POST` without it is made as before.
- **A key** is 1 to 255 visible ASCII characters; a UUID is a good choice. Anything else is refused with `422` and `request.idempotency_key_invalid`.
- **A key belongs to its tenant and its caller**: the person or workload the token, key or session belongs to. The same key sent by another caller, or in another tenant, is another key.
- **A key is kept for 24 hours** from its first request. After that it is forgotten, and a request with it is a new request.
- **The request is the method, the path and the body**, compared by their SHA-256. A request with the same key and the same request is a repeat. Headers are not part of it, and the body is compared as bytes: a program repeats the request it sent, byte for byte.

| Situation | Answer |
|---|---|
| The first request with a key | Made as without a key. A successful answer is kept with the key |
| A repeat, after the first was answered with success | The kept answer, its status, `Location` and body, with `Idempotent-Replayed: true`. Nothing is made |
| A repeat, after the first was refused or failed | Made again, as a first request: nothing was made the first time, so nothing is kept |
| A repeat while the first is still being answered | `409`, `request.idempotency_key_in_progress`. Send it again a moment later |
| The same key with another request | `422`, `request.idempotency_key_reused`. Nothing is made |
| A repeat in an installation without keys to seal answers with | `409`, `request.idempotency_answer_not_kept`. Nothing is made twice; read the resource to see what the first request made |

The kept answer may show a secret once, as the creation of a client, a webhook endpoint or an API key does. It is kept sealed under the tenant's data key ([secrets at rest](../security/secrets-at-rest.md)), shown again only to the caller who made it, and removed with the key after its day. A first request that is still claimed after 60 seconds, because its server stopped while answering it, can be claimed again.

## The order of the checks

A request is checked in this order, so that a request that is refused learns nothing about what it asked for:

1. The token, the key or the session, and the permission, as [who may call it](admin-api.md#who-may-call-it) says.
2. `Idempotency-Key`: a repeat is answered here.
3. `If-Match` and `If-None-Match`.
4. The operation's own checks: the path, the query and the body.

## Lists

Not built yet. Filtering, sorting and searching the lists of users, groups, organizations, clients, applications, workloads and providers with one grammar, `filter[<field>]`, `search` and `sort`, are the second part of Issue-163. Until then, every list is read a page at a time in its own order, as [the API specification](api-spec.md#conventions-for-the-json-apis) says.

## The command-line tool

`hodor-cli` changes the database through the contexts directly, not through this interface. It sends no tags and no keys, and its changes do not take the lock of a resource: a change it makes between an administrator's read and change is seen by that administrator as a `412`.

## How the conventions are built

This part is for whoever adds an operation to the interface, as Issues 164, 165 and 166 do.

One layer, `crates/protocol-http/src/admin/conventions.rs`, wraps every route of the administration interface and of the console interface. It works from three tables in `crates/protocol-http/src/admin.rs`:

| Table | Holds | Used for |
|---|---|---|
| `ADMIN_OPERATIONS` | Every operation, its method, its path as the OpenAPI document writes it, and its permission | Authorization, and finding the operation of a request |
| `ADMIN_CONDITIONAL_CHANGES` | Every change of a resource, with the path of the read of that resource and whether `If-Match` is required | Tags, `If-Match`, `If-None-Match` and the lock |
| `ADMIN_CHANGES_WITHOUT_A_READ` | Every other change, with the reason it has no version | Saying, for each change, why it takes no `If-Match` |

For each request the layer finds the operation, checks the token or session and the permission once, and hands the caller to the handler through a task-local value, so that the handler's own call to `authorize` answers at once. Then:

- **A `POST` with `Idempotency-Key`** is claimed through the use case `InterfaceGuards` of the [tenant context](../architecture/contexts/tenant.md#guards-of-the-administration-interface), and its successful answer kept there.
- **A change in `ADMIN_CONDITIONAL_CHANGES`** locks the resource through `InterfaceGuards`, reads it by sending a `GET` of the read's path through the same routes, compares the tag, runs the handler, reads the resource again for its new tag, and unlocks it.
- **A read in `ADMIN_CONDITIONAL_CHANGES`** gets its tag from its own body, and answers `304` when `If-None-Match` names it.

To add an operation:

1. Write it in the [administration interface](admin-api.md) and in the OpenAPI document.
2. Add it to `ADMIN_OPERATIONS`.
3. If it is a change, add it to `ADMIN_CONDITIONAL_CHANGES` with the read of the resource it changes, or to `ADMIN_CHANGES_WITHOUT_A_READ` with the reason. A `POST` takes `Idempotency-Key` without a line anywhere.
4. In the OpenAPI document, give it the parameters and answers its line says: `#/components/parameters/IfMatch` or `IfMatchRequired`, with the answers `412` and, when required, `428`; `IdempotencyKey` on a `POST`, with `409` and `422`; and on the read, `IfNoneMatch` with `304`, and `ETag` on its `200`.

The tests of `crates/protocol-http/tests/admin.rs` fail when a change is in neither table, when a read in the table has no route, or when the document and the tables differ.
