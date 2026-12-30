# The administration interface

The administration interface is how the people who run a tenant, and the programs they write, manage it: its users, their sessions, its audit log, its identity providers and its keys. It is the first part of the Admin API outlined in the [API specification](api-spec.md#admin-api); this page specifies what is built.

All paths are relative to the tenant: `https://{host}/tenants/{slug}/api/v1/administration`. Requests and responses are JSON and follow the [conventions for the JSON APIs](api-spec.md#conventions-for-the-json-apis). Errors are problem documents.

Every operation follows [the conventions of the interface](admin-conventions.md): the read of a resource answers its version in `ETag`, a change sent with `If-Match` is made only on that version and refused with `412` otherwise, and every `POST` takes an `Idempotency-Key` that makes a repeat answer the first answer. `PUT /assurance-levels`, `PUT /request-limits` and `PUT /client-registration` require `If-Match`, and so do the changes of [the sign-in flow](#the-sign-in-flow) that replace a draft or change what is in force. The lists of users, groups, organizations, applications, clients, service accounts, agents and identity providers are [filtered, searched and sorted](admin-conventions.md#lists) with `filter[<field>]`, `search` and `sort`, and read a page at a time.

The same interface is described for programs in an OpenAPI document, served at `GET /api/v1/administration/openapi.json` without authentication. The document and this page must say the same thing; a test checks that every route the server answers is in the document and that every route in the document is answered.

## Who may call it

Send a personal [access token](../architecture/contexts/credential.md#access-tokens) or a workload access token in `Authorization: Bearer …`. The caller must be active in this tenant and have the permission required by the route.

For a service account or agent, register the resource server `urn:hodor:administration` with the required permission names as scopes. Bind the client to the principal and [its SPIFFE ID](../operations/service-mesh.md#moving-existing-workloads-to-spiffe). Use the client credentials grant with that resource and the required scopes. Each operation checks both the token's scope and the workload's role. OAuth tokens issued to people, applications alone or agents acting on behalf of people are refused. For signing intermediates, use the dedicated audience `urn:hodor:certificate-authority` and scope `certificate-authority:sign`.

Invalid credentials return `401 admin.not_authenticated` with `WWW-Authenticate: Bearer`. Insufficient permission or scope returns `403 admin.forbidden`.

The check comes before anything else. A request that is refused learns nothing about what it asked for: not whether a user exists, not whether a body was valid.

A platform administrator, a person of the system tenant, is known nowhere else: their token is unknown in any other tenant. They read a tenant only through a [support grant](#reading-through-a-support-grant) the tenant approved, by naming it in the header `Hodor-Support-Grant`, and the request is then checked as that section says.

There are no cookies on this interface, so there is nothing for another site to forge and no CSRF token. The [admin console](../architecture/admin-console.md) reaches the same routes through the [console interface](console-interface.md), which recognizes a person by their session.

### The first administrator

Nobody can be given a role through this interface yet, so the first administrator of a tenant is made from outside it, by someone who can run commands against the installation:

```
hodor-cli admin bootstrap --tenant acme --email ana@example.com
```

The command:

1. Finds the user with that address in the tenant, or creates one, active and without a password.
2. Gives the user the `tenant_administrator` role, if they do not hold it already.
3. Issues an access token for the user and prints it, once.

```
user 0193f1c2-… ana@example.com
role tenant_administrator
token hodor_at_3f9c…
expires 2026-11-21T15:03:11Z
```

The token lives for one hour unless `--token-minutes` says otherwise, from 1 to 43200, which is 30 days. It works in its own tenant and in no other.

The command can be run again, for the same person or another: each run issues a new token and leaves earlier ones as they are. It is also the way back in when every administrator has lost access. Whoever can run it can already read and change the database, so it grants nothing they did not have; what it does is recorded in the audit log like everything else, with Hodor itself as the actor.

It needs `HODOR_DATABASE_URL`, like the tenant commands.

## Routes

| Method and path | Permission | Purpose |
|---|---|---|
| `POST /users` | `users:write` | Create a user |
| `GET /users` | `users:read` | List users, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `GET /users/{user_id}` | `users:read` | Read one user |
| `POST /users/{user_id}:suspend` | `users:write` | Suspend a user |
| `PATCH /users/{user_id}` | `users:write` | Change a person's display name, locale or username |
| `DELETE /users/{user_id}` | `users:write` | Remove a person: erase them from every context and end their sessions and grants |
| `GET /users/{user_id}/export` | `users:export` | Export everything Hodor keeps about a person, on their request |
| `POST /users/{user_id}:reactivate` | `users:write` | Let a suspended or deactivated person sign in again |
| `POST /users/{user_id}:change-email` | `users:write` | Send a link to a new address, which replaces the person's once followed |
| `PUT /users/{user_id}/password` | `credentials:write` | Give a person a temporary password, which they replace at their next sign-in |
| `PUT /users/{user_id}/claims` | `users:write` | Replace a person's standard claims |
| `PUT /users/{user_id}/attributes` | `users:write` | Replace a person's custom attributes |
| `GET /users/{user_id}/break-glass` | `users:read` | Read a person's mark as a [break-glass account](#break-glass-accounts) |
| `PUT /users/{user_id}/break-glass` | `users:write` | Mark a person as a break-glass account, or mark them again after a use |
| `DELETE /users/{user_id}/break-glass` | `users:write` | Take the mark away |
| `GET /break-glass-accounts` | `users:read` | List the tenant's break-glass accounts, with their uses since they were marked |
| `GET /custom-attributes` | `users:read` | List the tenant's custom attributes, its schema, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `GET /custom-attributes/{name}` | `users:read` | Read one custom attribute |
| `PUT /custom-attributes/{name}` | `users:write` | Add a custom attribute to the schema, or replace it |
| `DELETE /custom-attributes/{name}` | `users:write` | Remove a custom attribute, with every person's value of it |
| `GET /users/{user_id}/devices` | `sessions:read` | List recognized browsers |
| `GET /users/{user_id}/sign-ins` | `sessions:read` | Read the latest 100 sign-in decisions for a person |
| `GET /users/{user_id}/sessions` | `sessions:read` | List a user's active sessions |
| `GET /users/{user_id}/factors` | `credentials:read` | List a user's second factors and how many recovery codes are left |
| `DELETE /users/{user_id}/factors/authenticator-application` | `credentials:write` | Remove a user's authenticator application |
| `DELETE /users/{user_id}/factors/keys/{key_id}` | `credentials:write` | Remove one of a user's security keys or passkeys |
| `DELETE /users/{user_id}/factors/recovery-codes` | `credentials:write` | Remove a user's recovery codes |
| `DELETE /users/{user_id}/factors/hotp` | `credentials:write` | Remove a user's HOTP token. Issue-190 |
| `DELETE /users/{user_id}/phone-number` | `users:write` | Remove a user's phone number. Issue-190 |
| `DELETE /users/{user_id}/devices/{device_id}` | `sessions:revoke` | Remove recognition and trust |
| `DELETE /sessions/{session_id}` | `sessions:revoke` | End a session |
| `GET /users/{user_id}/consents` | `users:read` | List the consents a user gave that stand |
| `DELETE /users/{user_id}/consents/{client_id}` | `users:write` | Withdraw a user's consent for a client |
| `GET /audit-records` | `audit:read` | Search the audit log |
| `GET /audit-records/export` | `audit:read` | Export a run of the audit log as NDJSON |
| `GET /audit-chain` | `audit:read` | Read the chain head and the latest anchor of the audit log |
| `GET /posture` | `audit:read` | Read the tenant's security posture: its score, its checks and its trend |
| `GET /posture/findings` | `audit:read` | Read the findings of the tenant's security posture, with their acceptances |
| `GET /posture/signals` | `audit:read` | Count the posture's live signals of the last 24 hours |
| `GET /posture/changes` | `audit:read` | Read the latest administrative changes |
| `GET /posture/acceptances` | `audit:read` | List the acceptances of findings as known risks |
| `POST /posture/acceptances` | `posture:write` | Accept a finding as a known risk, with a reason, for 1 to 90 days |
| `DELETE /posture/acceptances/{acceptance_id}` | `posture:write` | Withdraw an acceptance |
| `GET /identity-providers` | `identity-providers:read` | List the tenant's identity providers, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /identity-providers` | `identity-providers:write` | Add an identity provider |
| `GET /identity-providers/{provider_id}` | `identity-providers:read` | Read one identity provider |
| `PATCH /identity-providers/{provider_id}` | `identity-providers:write` | Change an identity provider's settings |
| `PUT /identity-providers/{provider_id}/client-secret` | `identity-providers:write` | Replace its client secret |
| `POST /identity-providers/{provider_id}:disable` | `identity-providers:write` | Stop it from signing people in |
| `POST /identity-providers/{provider_id}:enable` | `identity-providers:write` | Let it sign people in again |
| `GET /routing-rules` | `identity-providers:read` | List the tenant's [routing rules](#routing-rules), in the order they are tried |
| `POST /routing-rules` | `identity-providers:write` | Add a routing rule |
| `GET /routing-rules/{rule_id}` | `identity-providers:read` | Read one routing rule |
| `PUT /routing-rules/{rule_id}` | `identity-providers:write` | Replace a routing rule |
| `DELETE /routing-rules/{rule_id}` | `identity-providers:write` | Remove a routing rule |
| `GET /keys/{key_set}` | `keys:read` | List the versions of a key set: `sig`, `enc` or `data` |
| `POST /keys/{key_set}:rotate` | `keys:write` | Activate a new signing or encryption version at once |
| `POST /keys/{key_set}/versions/{version_id}:revoke` | `keys:write` | Revoke a version, with a reason |
| `GET /trust-domains` | `keys:read` | List the tenant's trust domains, with their bundles |
| `POST /trust-domains` | `keys:write` | Add a trust domain: its bundle, its bundle endpoint, or the mesh |
| `GET /trust-domains/{trust_domain_id}` | `keys:read` | Read one trust domain |
| `PUT /trust-domains/{trust_domain_id}` | `keys:write` | Replace its source and bundle |
| `DELETE /trust-domains/{trust_domain_id}` | `keys:write` | Remove it |
| `GET /certificate-authority` | `certificate-authority:read` | Read the tenant's certificate authority. Routed only when the installation turns the authority on |
| `POST /certificate-authority` | `certificate-authority:write` | Create it: a root, or an intermediate awaiting its certificate |
| `POST /certificate-authority:install` | `certificate-authority:write` | Install an intermediate's certificate, signed by the tenant's own root |
| `DELETE /certificate-authority` | `certificate-authority:write` | Remove it, with the trust domains it added |
| `POST /certificate-authority/intermediates` | `certificate-authority:sign` | Sign an intermediate of a mesh from its certificate signing request |
| `GET /certificate-authority/intermediates` | `certificate-authority:read` | List the intermediates the authority signed |
| `GET /certificate-authority/intermediates/{intermediate_id}` | `certificate-authority:read` | Read one |
| `POST /certificate-authority/intermediates/{intermediate_id}:withdraw` | `certificate-authority:write` | Withdraw it, with every intermediate of the same key: Hodor stops trusting it at once |
| `GET /applications` | `applications:read` | List the tenant's applications, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /applications` | `applications:write` | Register an application |
| `GET /applications/{application_id}` | `applications:read` | Read one application |
| `PATCH /applications/{application_id}` | `applications:write` | Change its name or whether it is first party |
| `POST /applications/{application_id}:disable` | `applications:write` | Stop its clients from getting tokens |
| `POST /applications/{application_id}:enable` | `applications:write` | Let its clients get tokens again |
| `GET /applications/{application_id}/clients` | `applications:read` | List an application's clients, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /applications/{application_id}/clients` | `applications:write` | Create a client of an application |
| `GET /clients/{client_id}` | `applications:read` | Read one client |
| `PATCH /clients/{client_id}` | `applications:write` | Change a client's settings |
| `POST /clients/{client_id}:disable` | `applications:write` | Stop a client from getting tokens |
| `POST /clients/{client_id}:enable` | `applications:write` | Let a client get tokens again |
| `POST /clients/{client_id}/secrets` | `applications:write` | Give a client a new secret |
| `DELETE /clients/{client_id}/secrets/{secret_id}` | `applications:write` | End one of its secrets at once |
| `POST /clients/{client_id}/keys` | `applications:write` | Add a public key for `private_key_jwt`, `self_signed_tls_client_auth` or `tls_client_auth` |
| `DELETE /clients/{client_id}/keys/{key_id}` | `applications:write` | Remove one of its keys |
| `GET /clients/{client_id}/claim-mappers` | `applications:read` | List a client's claim mappers |
| `POST /clients/{client_id}/claim-mappers` | `applications:write` | Add a claim mapper to a client |
| `GET /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:read` | Read one claim mapper |
| `PUT /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:write` | Replace a claim mapper |
| `DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:write` | Delete a claim mapper |
| `GET /client-registration` | `applications:read` | Read whether clients may register themselves, and under which settings and policy |
| `PUT /client-registration` | `applications:write` | Turn client registration on or off, and replace its settings and policy |
| `GET /client-registration/initial-access-tokens` | `applications:read` | List the tenant's initial access tokens, never the tokens themselves |
| `POST /client-registration/initial-access-tokens` | `applications:write` | Make an initial access token, shown once |
| `GET /client-registration/initial-access-tokens/{token_id}` | `applications:read` | Read one initial access token |
| `DELETE /client-registration/initial-access-tokens/{token_id}` | `applications:write` | Revoke an initial access token at once |
| `GET /client-registration/software-statement-issuers` | `applications:read` | List the issuers of software statements the tenant trusts |
| `POST /client-registration/software-statement-issuers` | `applications:write` | Name an issuer of software statements, with its keys or its key set address |
| `GET /client-registration/software-statement-issuers/{issuer_id}` | `applications:read` | Read one issuer of software statements |
| `DELETE /client-registration/software-statement-issuers/{issuer_id}` | `applications:write` | Remove an issuer: its statements are refused from then on |
| `GET /client-certificate-authorities` | `applications:read` | List the tenant's authorities for client certificates |
| `POST /client-certificate-authorities` | `applications:write` | Add an authority for client certificates |
| `GET /client-certificate-authorities/{authority_id}` | `applications:read` | Read one authority for client certificates |
| `DELETE /client-certificate-authorities/{authority_id}` | `applications:write` | Remove an authority for client certificates |
| `GET /assertion-issuers` | `applications:read` | List the issuers of assertions the tenant trusts for the JWT bearer grant |
| `POST /assertion-issuers` | `applications:write` | Name an issuer of assertions, with its keys or key set address, its clients, its scopes and its subject rule |
| `GET /assertion-issuers/{issuer_id}` | `applications:read` | Read one issuer of assertions |
| `PUT /assertion-issuers/{issuer_id}` | `applications:write` | Replace everything of an issuer of assertions but its issuer |
| `DELETE /assertion-issuers/{issuer_id}` | `applications:write` | Remove an issuer of assertions: its assertions are refused, and its tokens stop being in force, at once |
| `GET /resource-servers` | `applications:read` | List the tenant's resource servers |
| `POST /resource-servers` | `applications:write` | Register the resource server of an application |
| `GET /resource-servers/{resource_server_id}` | `applications:read` | Read one resource server |
| `PATCH /resource-servers/{resource_server_id}` | `applications:write` | Change its name or its scopes |
| `GET /resource-servers/{resource_server_id}/authorization-details-types` | `applications:read` | List the resource server's [types of authorization details](#authorization-details-types) |
| `POST /resource-servers/{resource_server_id}/authorization-details-types` | `applications:write` | Register a type, with its schema and its words for the consent page |
| `GET /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:read` | Read one type |
| `PUT /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:write` | Replace its schema and its words |
| `DELETE /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:write` | Remove it, and remove it from every client's allowed types |
| `POST /resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check` | `applications:read` | Check a sample detail against it, changing nothing |
| `GET /scim-deprovisioning` | `users:read` | Read the tenant's SCIM deprovisioning policy |
| `PUT /scim-deprovisioning` | `users:write` | Set it |
| `GET /password-policy` | `users:read` | Read the tenant's password policy: lengths and history |
| `PUT /password-policy` | `users:write` | Set it |
| `GET /session-limit` | `users:read` | Read the per-person concurrent session limit |
| `PUT /session-limit` | `users:write` | Change the concurrent session limit |
| `GET /session-policy` | `users:read` | Read how long the tenant's sessions last |
| `PUT /session-policy` | `users:write` | Set it |
| `GET /second-factor-policy` | `users:read` | Read whether every sign-in to the tenant must prove a second factor |
| `PUT /second-factor-policy` | `users:write` | Set it |
| `GET /registration-policy` | `users:read` | Read whether anyone may register |
| `PUT /registration-policy` | `users:write` | Set it |
| `GET /administrator-sessions` | `users:read` | Read how long administrators' sessions of the console last without activity, and whether administrators must sign in with a security key or a passkey |
| `PUT /administrator-sessions` | `users:write` | Set it |
| `GET /domains` | `domains:read` | List the tenant's [domains](#domains), ordered by name |
| `POST /domains` | `domains:write` | Claim a domain, and be given the record that proves it |
| `GET /domains/{domain_id}` | `domains:read` | Read one domain |
| `POST /domains/{domain_id}:verify` | `domains:write` | Look the domain's record up now |
| `DELETE /domains/{domain_id}` | `domains:write` | Release a domain, and the host on it |
| `GET /host` | `domains:read` | Read the tenant's [host](#the-host), where it is answered under an issuer of its own |
| `PUT /host` | `domains:write` | Make one of the tenant's verified domains its host, or replace the host |
| `DELETE /host` | `domains:write` | Remove the host |
| `GET /support-grants` | `support-grants:read` | List the [support grants](#support-grants) asked of the tenant, newest first |
| `GET /support-grants/{grant_id}` | `support-grants:read` | Read one |
| `POST /support-grants/{grant_id}:approve` | `support-grants:write` | Approve a grant that waits for an answer |
| `POST /support-grants/{grant_id}:deny` | `support-grants:write` | Deny it |
| `POST /support-grants/{grant_id}:end` | `support-grants:write` | End a grant at once, approved or waiting |
| `GET /breached-passwords` | `users:read` | Read whether new passwords found in breach lists are refused, and what happens when the list cannot be read |
| `PUT /breached-passwords` | `users:write` | Set it |
| `GET /email-sign-in` | `users:read` | Read whether people of the tenant may sign in with a code or a link by email |
| `PUT /email-sign-in` | `users:write` | Set it |
| `GET /text-messages` | `users:read` | Read whether people of the tenant may add a phone number, sign in with a code by text message, and use one as a second factor, and the countries. Issue-190 |
| `PUT /text-messages` | `users:write` | Set it. Issue-190 |
| `GET /flow` | `flows:read` | Read the tenant's [sign-in flow](#the-sign-in-flow): the version in force, the one in report-only, the latest publication. Issue-191, like every route of the flow |
| `GET /flow/built-in` | `flows:read` | Read the installation's built-in flow as a document |
| `GET /flow/authenticators` | `flows:read` | List the authenticators a flow of the tenant may name, and the facts of conditions |
| `GET /flow/publications` | `flows:read` | List the publications, newest first: the history |
| `GET /flow/versions` | `flows:read` | List the versions, newest first |
| `POST /flow/versions` | `flows:write` | Draft a version, from a document or from another version |
| `GET /flow/versions/{number}` | `flows:read` | Read a version |
| `GET /flow/versions/{number}/report` | `flows:read` | Check a version, against the installation and the tenant as they are now |
| `PUT /flow/versions/{number}` | `flows:write` | Replace a draft's document |
| `DELETE /flow/versions/{number}` | `flows:write` | Remove a draft |
| `POST /flow/versions/{number}/simulations` | `flows:write` | Simulate a version, beside the flow in force, against people and contexts |
| `POST /flow/versions/{number}:publish` | `flows:write` | Put a version in force |
| `POST /flow:rollback` | `flows:write` | Put the version in force before back in force, or an earlier one |
| `PUT /flow/report-only` | `flows:write` | Put a version in report-only |
| `DELETE /flow/report-only` | `flows:write` | End report-only |
| `GET /flow/report-only/results` | `flows:read` | Read what the version in report-only would have decided, with a summary |
| `GET /pushed-authorization-requests` | `applications:read` | Read how long a pushed authorization request lives and whether every client must push its requests |
| `PUT /pushed-authorization-requests` | `applications:write` | Set it |
| `GET /dpop` | `applications:read` | Read whether every DPoP proof sent to the tenant must carry a nonce |
| `PUT /dpop` | `applications:write` | Set it |
| `GET /session-management` | `applications:read` | Read whether the tenant offers session management to its clients' pages |
| `PUT /session-management` | `applications:write` | Set it |
| `GET /backchannel-authentication` | `applications:read` | Read whether the tenant offers client-initiated backchannel authentication, and its bounds |
| `PUT /backchannel-authentication` | `applications:write` | Set it |
| `GET /request-limits` | `applications:read` | Read the tenant's own bounds on requests and every bound in force, with the installation's ceiling |
| `PUT /request-limits` | `applications:write` | Replace the tenant's own bounds on requests |
| `GET /retention` | `audit:read` | Read how long the tenant keeps its audit records, its ended sessions and an account whose person asked for its deletion |
| `PUT /retention` | `audit:write` | Replace how long the tenant keeps its audit records, its ended sessions and an account whose person asked for its deletion |
| `GET /branding` | `branding:read` | Read the tenant's [brand](#the-brand): its name, default language, message on the sign-in page, theme and logo |
| `PUT /branding` | `branding:write` | Replace its name, default language, message on the sign-in page and theme |
| `PUT /branding/logo` | `branding:write` | Set the tenant's logo, from a PNG file |
| `DELETE /branding/logo` | `branding:write` | Remove it |
| `GET /message-templates` | `messages:read` | List the [message templates](#messages), each with its variables and the languages written. |
| `GET /message-templates/{template}/{language}` | `messages:read` | Read the tenant's version of a template in a language, or Hodor's own. |
| `PUT /message-templates/{template}/{language}` | `messages:write` | Save the tenant's version. |
| `DELETE /message-templates/{template}/{language}` | `messages:write` | Remove it, going back to Hodor's own. |
| `POST /message-templates/{template}/{language}:preview` | `messages:write` | Write a version that is not saved with sample values: its subject, HTML and text. |
| `GET /message-sender` | `messages:read` | Read the tenant's sender, and whether it is in use. |
| `PUT /message-sender` | `messages:write` | Set it, on a domain the tenant holds verified. |
| `DELETE /message-sender` | `messages:write` | Remove it. |
| `GET /users/{user_id}/backchannel-authentication-requests` | `backchannel-authentication:answer` | List the backchannel authentication requests waiting for a person |
| `POST /backchannel-authentication-requests/{request_id}:approve` | `backchannel-authentication:answer` | Approve one on the person's behalf, vouching for an assurance |
| `POST /backchannel-authentication-requests/{request_id}:deny` | `backchannel-authentication:answer` | Deny one on the person's behalf |
| `GET /assurance-levels` | `assurance-levels:read` | Read the tenant's assurance levels |
| `PUT /assurance-levels` | `assurance-levels:write` | Replace the tenant's assurance levels |
| `GET /decision-log` | `decisions:read` | Read the settings of the record of decisions |
| `PUT /decision-log` | `decision-log:write` | Replace the settings of the record of decisions |
| `GET /decisions` | `decisions:read` | List recorded decisions, newest first |
| `GET /resource-servers/{resource_server_id}/permissions` | `roles:read` | List the permissions of a resource server |
| `PUT /resource-servers/{resource_server_id}/permissions/{permission}` | `roles:write` | Declare a permission, or describe it again |
| `DELETE /resource-servers/{resource_server_id}/permissions/{permission}` | `roles:write` | Remove a permission, and remove it from every role |
| `GET /roles` | `roles:read` | List the tenant's roles |
| `GET /resource-servers/{resource_server_id}/roles/{role}` | `roles:read` | Read one role |
| `PUT /resource-servers/{resource_server_id}/roles/{role}` | `roles:write` | Define a role, or replace it |
| `DELETE /resource-servers/{resource_server_id}/roles/{role}` | `roles:write` | Remove a role that no other role includes |
| `GET /users/{user_id}/role-assignments` | `roles:read` | List the roles a user holds |
| `GET /clients/{client_id}/role-assignments` | `roles:read` | List the roles a client holds |
| `GET /groups/{group_id}/role-assignments` | `roles:read` | List the roles a group holds |
| `POST /role-assignments` | `roles:write` | Give a role to a user or a client |
| `POST /role-assignments:revoke` | `roles:write` | Take a role away |
| `GET /resource-servers/{resource_server_id}/access-entries` | `access-entries:read` | List the entries of a resource server's access control lists, oldest first |
| `POST /resource-servers/{resource_server_id}/access-entries` | `access-entries:write` | Grant a principal a permission on one resource |
| `GET /access-entries/{entry_id}` | `access-entries:read` | Read one entry |
| `DELETE /access-entries/{entry_id}` | `access-entries:write` | Remove an entry |
| `GET /bindings` | `bindings:read` | List which engine answers for each resource server |
| `GET /resource-servers/{resource_server_id}/binding` | `bindings:read` | Read a resource server's binding |
| `PUT /resource-servers/{resource_server_id}/binding` | `bindings:write` | Bind a resource server to an engine, or change the binding |
| `DELETE /resource-servers/{resource_server_id}/binding` | `bindings:write` | Remove the binding: everything is denied afterwards |
| `GET /policy-versions` | `policies:read` | List the latest policy versions |
| `POST /policy-versions` | `policies:write` | Draft a policy version |
| `GET /policy-versions/{number}` | `policies:read` | Read a version with its files and report |
| `POST /policy-versions/{number}:validate` | `policies:write` | Ask for a draft to be checked |
| `POST /policy-versions/{number}:test` | `policies:write` | Ask for a checked version's tests to be run |
| `POST /policy-versions/{number}/simulations` | `policies:write` | Ask for a version to be simulated on given inputs |
| `GET /policy-simulations/{simulation_id}` | `policies:read` | Read a simulation and its answers |
| `GET /policy-status` | `policies:read` | Read what is published and what each instance runs |
| `GET /groups` | `groups:read` | List the tenant's groups, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /groups` | `groups:write` | Create a group |
| `GET /groups/{group_id}` | `groups:read` | Read one group |
| `PATCH /groups/{group_id}` | `groups:write` | Change its name or description |
| `DELETE /groups/{group_id}` | `groups:write` | Delete it, with every membership it is part of |
| `GET /groups/{group_id}/members` | `groups:read` | List its direct members, users first |
| `POST /groups/{group_id}/members` | `groups:write` | Add a user or a group |
| `POST /groups/{group_id}/members:remove` | `groups:write` | Take a user or a group out |
| `GET /users/{user_id}/groups` | `groups:read` | List the groups a user is in, directly or through others |
| `GET /organizations` | `organizations:read` | List the tenant's organizations, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /organizations` | `organizations:write` | Create an organization |
| `GET /organizations/{organization_id}` | `organizations:read` | Read one organization |
| `PATCH /organizations/{organization_id}` | `organizations:write` | Change its name or description |
| `DELETE /organizations/{organization_id}` | `organizations:write` | Delete it, with its units, members, invitations and logo |
| `PUT /organizations/{organization_id}/logo` | `organizations:write` | Set the organization's [logo](#the-brand), from a PNG file |
| `DELETE /organizations/{organization_id}/logo` | `organizations:write` | Remove it |
| `GET /organizations/{organization_id}/units` | `organizations:read` | List its units, each with its parent |
| `POST /organizations/{organization_id}/units` | `organizations:write` | Create a unit |
| `PUT /organizations/{organization_id}/units/{unit_id}` | `organizations:write` | Rename a unit, change its kind, or move it |
| `DELETE /organizations/{organization_id}/units/{unit_id}` | `organizations:write` | Delete a unit with no unit below it |
| `GET /organizations/{organization_id}/members` | `organizations:read` | List its members with their units |
| `PUT /organizations/{organization_id}/members/{user_id}` | `organizations:write` | Make a user a member, or replace the units of a member |
| `DELETE /organizations/{organization_id}/members/{user_id}` | `organizations:write` | Take a user out |
| `GET /organizations/{organization_id}/invitations` | `organizations:read` | List its pending invitations |
| `POST /organizations/{organization_id}/invitations` | `organizations:write` | Invite an email address |
| `DELETE /organizations/{organization_id}/invitations/{invitation_id}` | `organizations:write` | Withdraw a pending invitation |
| `GET /users/{user_id}/organizations` | `organizations:read` | List the organizations a user is in, with their units |
| `GET /service-accounts` | `workloads:read` | List the tenant's service accounts, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /service-accounts` | `workloads:write` | Create a service account |
| `GET /service-accounts/{service_account_id}` | `workloads:read` | Read one service account |
| `PATCH /service-accounts/{service_account_id}` | `workloads:write` | Rename it, or replace its owners |
| `POST /service-accounts/{service_account_id}:disable` | `workloads:write` | Disable it: its clients get no tokens and its tokens stop at once |
| `POST /service-accounts/{service_account_id}:enable` | `workloads:write` | Enable it again |
| `DELETE /service-accounts/{service_account_id}` | `workloads:write` | Delete it |
| `GET /agents` | `workloads:read` | List the tenant's agents, [filtered, searched and sorted](admin-conventions.md#the-fields-of-each-list) |
| `POST /agents` | `workloads:write` | Create an agent |
| `GET /agents/{agent_id}` | `workloads:read` | Read one agent |
| `PATCH /agents/{agent_id}` | `workloads:write` | Rename it, or replace its owners |
| `POST /agents/{agent_id}:disable` | `workloads:write` | Disable it: its clients get no tokens and its tokens stop at once |
| `POST /agents/{agent_id}:enable` | `workloads:write` | Enable it again |
| `DELETE /agents/{agent_id}` | `workloads:write` | Delete it |
| `GET /webhook-event-types` | `webhooks:read` | List the event types an endpoint can be subscribed to |
| `GET /webhook-endpoints` | `webhooks:read` | List the tenant's webhook endpoints |
| `POST /webhook-endpoints` | `webhooks:write` | Register an endpoint, and see its secret once |
| `GET /webhook-endpoints/{endpoint_id}` | `webhooks:read` | Read one endpoint |
| `DELETE /webhook-endpoints/{endpoint_id}` | `webhooks:write` | Remove it, with its secrets and deliveries |
| `PUT /webhook-endpoints/{endpoint_id}/subscriptions` | `webhooks:write` | Replace the event types it receives |
| `POST /webhook-endpoints/{endpoint_id}:rotate-secret` | `webhooks:write` | Give it a new secret, seen once; the previous one keeps signing for an overlap |
| `GET /webhook-deliveries` | `webhooks:read` | List deliveries, newest first, of one endpoint or all, of one status or all |
| `POST /webhook-deliveries/{delivery_id}:redeliver` | `webhooks:write` | Deliver a set-aside delivery again |
| `GET /alerts` | `webhooks:read` | Read the tenant's security contacts and which [alerts](#alerts) are on |
| `PUT /alerts` | `webhooks:write` | Replace the security contacts and the alerts turned off |
| `GET /audit-streams` | `webhooks:read` | List the tenant's [audit streams](#audit-streams) |
| `POST /audit-streams` | `webhooks:write` | Make a stream of the audit log to a security event management system, and see its secret once |
| `GET /audit-streams/{audit_stream_id}` | `webhooks:read` | Read one stream, with its place and status |
| `DELETE /audit-streams/{audit_stream_id}` | `webhooks:write` | Remove it, with its secrets |
| `POST /audit-streams/{audit_stream_id}:retry` | `webhooks:write` | Make it due at once |
| `POST /audit-streams/{audit_stream_id}:rotate-secret` | `webhooks:write` | Give a `json_lines` stream a new secret, seen once; the previous one keeps signing for an overlap |
| `GET /service-accounts/{service_account_id}/api-keys` | `workloads:read` | List the service account's API keys, never the keys themselves |
| `POST /service-accounts/{service_account_id}/api-keys` | `workloads:write` | Retired. Returns `422 credential.workload_spiffe_required` |
| `POST /service-accounts/{service_account_id}/api-keys/{api_key_id}:rotate` | `workloads:write` | Retired. Returns `422 credential.workload_spiffe_required` |
| `DELETE /service-accounts/{service_account_id}/api-keys/{api_key_id}` | `workloads:write` | Revoke a key at once |
| `GET /agents/{agent_id}/api-keys` | `workloads:read` | List the agent's API keys, never the keys themselves |
| `POST /agents/{agent_id}/api-keys` | `workloads:write` | Retired. Returns `422 credential.workload_spiffe_required` |
| `POST /agents/{agent_id}/api-keys/{api_key_id}:rotate` | `workloads:write` | Retired. Returns `422 credential.workload_spiffe_required` |
| `DELETE /agents/{agent_id}/api-keys/{api_key_id}` | `workloads:write` | Revoke a key at once |
| `DELETE /tenants/{slug}` | `tenants:write` | Schedule another tenant's deletion. Routed only in the system tenant |
| `GET /tenants/{slug}/purge-report` | `tenants:read` | Read the signed report of a deleted tenant's purge. Routed only in the system tenant |
| `POST /tenants/{slug}/support-grants` | `support-grants:write` | Ask another tenant for a [support grant](#asking-for-a-support-grant). Routed only in the system tenant |
| `GET /tenants/{slug}/support-grants` | `support-grants:read` | List the grants asked of another tenant, newest first. Routed only in the system tenant |
| `GET /tenants/{slug}/support-grants/{grant_id}` | `support-grants:read` | Read one. Routed only in the system tenant |
| `POST /tenants/{slug}/support-grants/{grant_id}:withdraw` | `support-grants:write` | Withdraw a request, or end a grant in force. Routed only in the system tenant |

### A user

```json
{
  "id": "0193f1c2-…",
  "kind": "human",
  "status": "active",
  "status_reason": null,
  "display_name": "Ana Silva",
  "locale": "pt-BR",
  "identifiers": [
    { "id": "0193f1c3-…", "kind": "email", "value": "ana@example.com", "verified": true, "primary": true }
  ],
  "claims": {
    "given_name": "Ana",
    "family_name": "Silva",
    "zoneinfo": "America/Sao_Paulo",
    "phone_number": "+5511912345678",
    "phone_number_verified": false,
    "address": { "locality": "São Paulo", "country": "BR" }
  },
  "attributes": { "department": "Sales", "badge_number": 4512 },
  "deletion_due_at": null,
  "created_at": "2026-11-20T14:03:11Z",
  "updated_at": "2026-11-20T14:03:11Z"
}
```

`identifiers` may also hold the person's [phone number](../architecture/contexts/identity.md#phone-numbers): `{ "kind": "phone", "value": "+5511912345678", "verified": true, "primary": true }`, always verified, which only the person adds and which no `POST` or `PATCH` of this interface takes.

`claims` holds the person's [standard claims](../architecture/contexts/identity.md#standard-claims) that have a value, and `phone_number_verified` always; `address` only the parts there are. `attributes` holds the person's [custom attributes](../architecture/contexts/identity.md#custom-attributes) that have a value, each as its type writes it. A service account or an agent has `{}` for both. `deletion_due_at` is when a [deletion the person asked for](../architecture/contexts/identity.md#deletion-asked-by-the-person) will be carried out, `null` when none waits; a sign-in of the person clears it.

### Creating a user

`POST /users` with:

```json
{ "email": "ana@example.com", "username": "ana.silva", "display_name": "Ana Silva", "locale": "pt-BR" }
```

`username`, `display_name` and `locale` are optional. A username is a second login identifier, primary of its kind, with the [rules of usernames](../architecture/contexts/identity.md#normalization), and what UserInfo answers as `preferred_username`. The answer is `201` with the user.

The user is created active, with the address not yet verified and without a password. The person chooses a password by [recovering it](interaction-api.md#registering-and-recovering-a-password), which also verifies the address, or an administrator [gives a temporary one](#giving-a-temporary-password), which the person replaces at their first sign-in. An administrator never knows the password a person uses.

An address or a username that already has an account is refused with `409` and `identity.identifier_taken`. This interface may say so: its caller is allowed to see the tenant's users.

### A user's standard claims

`PUT /users/{user_id}/claims` replaces the person's [standard claims](../architecture/contexts/identity.md#standard-claims) with those of the body, written as an answer writes `claims`:

```json
{
  "given_name": "Ana",
  "family_name": "Silva",
  "birthdate": "1990-04-12",
  "phone_number": "+55 11 91234-5678",
  "phone_number_verified": true,
  "address": { "street_address": "Rua Augusta, 100", "locality": "São Paulo", "postal_code": "01304-000", "country": "BR" }
}
```

Every member is optional, and one left out, `null` or empty removes the claim; `phone_number_verified` is false unless given. A member that is not a claim is refused with `422` and `request.body_invalid`, as everywhere in this interface. The answer is `200` with the user, the number written as it is kept, `+5511912345678`.

| Situation | Status | Code |
|---|---|---|
| A claim breaks its rule; the message names the claim, never the value | `422` | `identity.claim_invalid` |
| The user is a service account or an agent | `422` | `identity.workload_claims_refused` |
| The user is marked Deleted | `409` | `identity.invalid_transition` |
| No such user | `404` | `identity.user_not_found` |
| Someone else changed the user at the same moment | `409` | `identity.user_modified_concurrently` |

The audit log records `identity.profile_changed`, with the user and never a value.

### A user's custom attributes

`PUT /users/{user_id}/attributes` replaces the person's [custom attributes](../architecture/contexts/identity.md#custom-attributes) with those of the body, written as an answer writes `attributes`:

```json
{ "department": "Sales", "badge_number": 4512, "contractor": false, "start_date": "2026-03-02" }
```

Each value is in its type's own JSON form: a text or a date a string, an integer a number, a boolean `true` or `false`. One left out, `null` or an empty text is removed. Every attribute may be set here, whoever the schema lets edit it. The answer is `200` with the user. It takes the user's tag in `If-Match`.

| Situation | Status | Code |
|---|---|---|
| A value breaks its attribute, or is not of its type; the message names the attribute, never the value | `422` | `identity.attribute_invalid` |
| A name the schema does not have | `422` | `identity.attribute_unknown` |
| A required attribute is left without a value | `422` | `identity.attribute_required` |
| The user is a service account or an agent | `422` | `identity.workload_attributes_refused` |
| The user is marked Deleted | `409` | `identity.invalid_transition` |
| No such user | `404` | `identity.user_not_found` |
| Someone else changed the user at the same moment | `409` | `identity.user_modified_concurrently` |

The audit log records `identity.attributes_changed`, with the user and never a name or a value.

### Custom attributes

The tenant's schema: the attributes it defines for its people, specified in [custom attributes](../architecture/contexts/identity.md#the-schema).

```json
{
  "name": "department",
  "display_name": "Department",
  "type": "text",
  "max_length": 100,
  "allowed_values": ["Sales", "Support", "Engineering"],
  "minimum": null,
  "maximum": null,
  "required": true,
  "editable_by": "administrators",
  "scim_attribute": "department",
  "created_at": "2026-12-03T14:03:11Z",
  "updated_at": "2026-12-03T14:03:11Z"
}
```

`PUT /custom-attributes/{name}` takes the whole definition but its name, and adds it to the schema or replaces it:

```json
{ "type": "integer", "display_name": "Badge number", "minimum": 1, "maximum": 99999, "editable_by": "person" }
```

`type` is required, and is `text`, `integer`, `boolean` or `date`. `display_name` is the name unless given; `max_length` is 200 for a `text` unless given; `allowed_values`, `minimum`, `maximum` and `scim_attribute` are absent unless given, and are refused for a type that does not take them; `required` is `false` and `editable_by` `administrators` unless given. The answer is `201` with the attribute when it is new, `200` when it replaced one. Replacing one takes its tag in `If-Match`; adding one has no version to match.

`DELETE /custom-attributes/{name}` removes the attribute and every person's value of it, and answers `204`.

`GET /custom-attributes` answers a page of the schema, in the order it was made unless `sort` says otherwise, with [the list's filters](admin-conventions.md#the-fields-of-each-list): `type`, `editable_by` and `required`. A tenant has at most 50.

| Situation | Status | Code |
|---|---|---|
| A name, display name, bound or SCIM attribute that breaks its rule, or a bound the type does not take | `422` | `identity.attribute_definition_invalid` |
| A name Hodor resolves of a subject itself: `status`, `kind`, `groups`, `organizations` | `422` | `identity.attribute_name_reserved` |
| A replacement that gives another type | `409` | `identity.attribute_type_fixed` |
| A bound narrowed below a value some person holds; the message says the attribute and how many people | `409` | `identity.attribute_values_out_of_bounds` |
| Another attribute names the same SCIM attribute | `409` | `identity.attribute_scim_attribute_taken` |
| The tenant already has 50 | `409` | `identity.too_many_attributes` |
| No such attribute | `404` | `identity.attribute_not_found` |
| Someone else changed the attribute at the same moment | `409` | `identity.attribute_modified_concurrently` |

The audit log records `identity.attribute_defined`, `identity.attribute_changed` and `identity.attribute_removed`, with the name.

### Listing users

`GET /users?limit=50&cursor=…` answers with users in the order they were created, oldest first:

```json
{ "items": [ … ], "next_cursor": "0193f1c2-…" }
```

`limit` is 50 unless given, and at most 200. `next_cursor` is absent on the last page; otherwise it is passed back as `cursor` to get the next one. A cursor that is not one this interface gave out is refused with `422`.

### A user's life

An administrator suspends, reactivates and removes a person ([the identity context](../architecture/contexts/identity.md#removing-and-suspending-a-person), [Decision 0111](../decisions/0111-managing-people.md)). Each change takes `If-Match` with the user's tag, and is in the audit log with the administrator as the actor.

**Suspending.** `POST /users/{user_id}:suspend` with `{ "reason": "left the company" }` answers `200` with the user. A suspended person cannot sign in, and, in the same change, every session of theirs ends and every grant is revoked, with the refresh tokens and access tokens issued from it. A reason is required, `422` and `identity.suspension_reason_missing` without one. Suspending a user who is not active is refused with `409` and `identity.invalid_transition`.

**Reactivating.** `POST /users/{user_id}:reactivate`, without a body, answers `200` with the user, now active. It lets a Suspended person sign in again, or restores a Deactivated one, such as a person a SCIM client deactivated. Nothing comes back: the sessions and grants the suspension ended stay ended, and the person signs in again.

| Situation | Status | Code |
|---|---|---|
| The user is Pending, Active or Deleted | `409` | `identity.invalid_transition` |
| A Deactivated person has no login identifier left | `422` | `identity.identifier_required` |
| No such user | `404` | `identity.user_not_found` |

**Removing.** `DELETE /users/{user_id}` answers `204`. The person is deactivated if they were not, and marked Deleted at once: their login identifiers, display name, locale, standard claims and custom attributes are erased, they leave every group and organization, what every other context keeps of them is [erased](../architecture/contexts/identity.md#erasure), from their password and factors to their sessions, consents, links and the messages sent to them, and only their identifier remains, so that the audit log and other references stay readable. It is how an administrator carries out a person's request to be deleted, at once, whether or not the person [asked on their account page](../architecture/contexts/identity.md#deletion-asked-by-the-person) and waits for the tenant's grace. In the same change every session of theirs ends and every grant is revoked: their refresh tokens are refused at once, their access tokens are no longer in force for introspection and UserInfo, and their tokens of this interface are refused. A removal cannot be undone; suspend a person who may come back. Removing a person who is already Deleted answers `204` and changes nothing.

| Situation | Status | Code |
|---|---|---|
| The user is a service account or an agent, which is deleted by [its own operation](#service-accounts-and-agents) | `422` | `identity.workload_removal_refused` |
| No such user | `404` | `identity.user_not_found` |

The audit log records `identity.user_deactivated` and `identity.user_deleted`, the groups and organizations left, and the session and OAuth contexts' events of what ended, each with the administrator as the actor.

### Exporting a person's data

`GET /users/{user_id}/export` answers everything Hodor keeps about the person, for an administrator answering the person's request ([a person's data](../architecture/contexts/identity.md#a-persons-data), [Decision 0122](../decisions/0122-a-persons-data-exported-and-erased.md)). The answer is the document the person downloads from their own account page, [the export](../api/interaction-api.md#the-persons-data) in the format `hodor.personal_data.v1`: `200`, `Content-Type: application/json`, `Content-Disposition: attachment; filename="hodor-<tenant>-<user_id>.json"` and `Cache-Control: no-store`.

It needs `users:export`, which the tenant administrator holds and the auditor does not: the export holds the person's sessions, factors and audit records, which `users:read` does not reach. Through the console it also needs a sign-in of the last five minutes, as exporting the audit log does. Each export is recorded as `identity.personal_data_exported`, with the person's identifier and the administrator as the actor.

The export holds nothing of another person: of an audit record caused by another user, such as the administrator who suspended the person, it keeps neither the user's identifier nor their address, and of a record whose details name another user, it keeps no details. A person who is Deleted is exported as what remains of them: their identifier, status and the audit records about them.

| Situation | Status | Code |
|---|---|---|
| No such user | `404` | `identity.user_not_found` |

### Changing a person

`PATCH /users/{user_id}` changes a person's display name, locale and username:

```json
{ "display_name": "Ana Souza", "locale": "en", "username": "ana.souza" }
```

Each member is optional, and one left out stays as it was. `null` removes the display name, the locale or the username. A username given replaces the person's username, or adds one when they have none; it is a login identifier with the [rules of usernames](../architecture/contexts/identity.md#normalization), and what UserInfo answers as `preferred_username`. The email address is changed by [its own operation](#changing-a-persons-email-address), which proves it first. The answer is `200` with the user, and its new `ETag`.

| Situation | Status | Code |
|---|---|---|
| A display name of more than 200 characters, or a locale that is not a language tag | `422` | `identity.display_name_invalid`, `identity.locale_invalid` |
| A username that breaks its rules | `422` | `identity.username_invalid` |
| Another user of the tenant has the username | `409` | `identity.identifier_taken` |
| Removing the username of a person who has no other login identifier | `409` | `identity.last_identifier` |
| A username for a service account or an agent | `422` | `identity.workload_identifier_refused` |
| The user is marked Deleted | `409` | `identity.invalid_transition` |
| No such user | `404` | `identity.user_not_found` |

The audit log records `identity.profile_changed` for the name and the locale, and `identity.identifier_added` and `identity.identifier_removed` for the username, with the user and never a value.

### Changing a person's email address

`POST /users/{user_id}:change-email` with the new address:

```json
{ "email": "ana.souza@example.com" }
```

answers `202`:

```json
{ "email": "ana.souza@example.com", "expires_at": "2026-12-04T10:00:00Z" }
```

A link is sent to the new address, in the person's language, and nothing else changes yet: the new address is [not a login identifier](../architecture/contexts/identity.md#changing-a-persons-email-address) until the person follows the link, within 24 hours. Following it makes the new address the person's verified primary address in place of the previous one, which is told. A newer request replaces the earlier link. The user's tag does not change until the link is followed, so this operation takes no `If-Match`.

| Situation | Status | Code |
|---|---|---|
| Not an email address | `422` | `identity.email_invalid` |
| Another user of the tenant has the address | `409` | `identity.identifier_taken` |
| It is the person's address already | `409` | `identity.identifier_duplicate` |
| The user is a service account or an agent | `422` | `identity.workload_identifier_refused` |
| The user is marked Deleted | `409` | `identity.invalid_transition` |
| No such user | `404` | `identity.user_not_found` |

The audit log records `authentication.email_change_requested` with the administrator as the actor, and, when the person follows the link, `authentication.email_changed` and the identity context's events of the new and the previous address, with the person as the actor. Neither address is in any event.

### Giving a temporary password

`PUT /users/{user_id}/password` gives a person a [temporary password](../architecture/contexts/credential.md#temporary-passwords), for a person who cannot recover their password by email:

```json
{ "password": "correct horse battery staple" }
```

answers `204`. The password is checked as any new password is, by the tenant's [password policy](../architecture/contexts/tenant.md#password-policy), the list of breached passwords and the person's history, and stored marked temporary. Every session of the person ends, and a message tells them, at their primary address, that their password was changed. At their next sign-in with it, after their second factor if they have one, they [choose a new password](../architecture/contexts/authentication.md#choosing-a-new-password-at-a-sign-in) before any session starts. There is no way to give a password that is not temporary. The password is never in an answer, an event or a log; no read shows it, so this operation takes no `If-Match`.

| Situation | Status | Code |
|---|---|---|
| The password breaks the policy | `422` | `credential.password_too_short`, `credential.password_too_long`, `credential.password_is_own_name`, `credential.password_reused` |
| The password is in the list of breached passwords | `422` | `credential.password_breached` |
| The list could not be read and the tenant refuses then | `503` | `credential.breach_check_unavailable` |
| The user is a service account or an agent | `422` | `authentication.workload_password_refused` |
| The user is marked Deleted | `409` | `identity.invalid_transition` |
| No such user | `404` | `identity.user_not_found` |
| The server is too busy to hash it | `503`, with `Retry-After` when known | `credential.hashing_overloaded` |

The audit log records `credential.password_set`, with `must_change`, and `authentication.temporary_password_given`, with the administrator as the actor.

### Sessions

`GET /users/{user_id}/devices` lists [recognized browsers](interaction-api.md#recognized-browsers). The administration interface always sets `current` to false. `DELETE /users/{user_id}/devices/{device_id}` removes recognition and trust and returns `204`. A device outside the named account returns `404`. End any active session separately. Only the person can mark their current browser as trusted.

`GET /users/{user_id}/sign-ins` returns the latest 100 sign-in decisions for that person in this tenant. The response contains `items` with the same fields as the [account history](interaction-api.md#sign-in-history). A person outside this tenant receives the same response as an unknown identifier.

`GET /users/{user_id}/sessions` answers with the user's active sessions, newest first, as [a person sees their own](interaction-api.md#listing-sessions) but without `current`:

```json
{ "items": [ { "session_id": "…", "started_at": "…", "last_activity_at": "…", "expires_at": "…", "address": "…", "description": "…", "host": null } ] }
```

`host` is the tenant's [own host](#the-host) the session was made at, or `null` for the installation's address.

`DELETE /sessions/{session_id}` ends a session: `204`. A session that does not exist is `404` with `session.not_found`; ending one that has already ended changes nothing and answers `204`.

### A user's factors

`GET /users/{user_id}/factors` answers with what [the person sees of their own](interaction-api.md#listing-them), without `recent_sign_in_until`:

```json
{
  "authenticator_application": { "in_use": true },
  "hotp": { "in_use": false },
  "phone_number": { "hint": "••78", "second_factor": true },
  "keys": [ { "id": "0193f1d1-…", "name": "Blue key", "passkey": false, "created_at": "…", "last_used_at": null } ],
  "recovery_codes": { "remaining": 8 },
  "second_factor_required": true
}
```

It never holds a secret, a public key or a code. An administrator removes a factor for a person who lost it:

- `DELETE /users/{user_id}/factors/authenticator-application`: `204`, or `404` with `credential.totp_not_found` when none is in use;
- `DELETE /users/{user_id}/factors/keys/{key_id}`: `204`, or `404` with `credential.webauthn_credential_not_found`;
- `DELETE /users/{user_id}/factors/recovery-codes`: `204`, or `404` with `credential.recovery_codes_not_found` when the user has none;
- `DELETE /users/{user_id}/factors/hotp`: `204`, or `404` with `credential.hotp_not_found` when none is in use (Issue-190);
- `DELETE /users/{user_id}/phone-number`: `204`, or `404` with `identity.phone_number_not_found` when the user has none. The number stops being a login identifier and a second factor; `identity.identifier_removed` is recorded with the reason `removed` and the administrator as the actor (Issue-190).

`hotp` and `phone_number` are as [the person sees them](interaction-api.md#listing-them). An administrator removes a phone number but never adds one, nor sets one as verified: only the person, by typing back the code texted to it, makes a number a way in ([Decision 0134](../decisions/0134-hotp-text-messages-and-phone-numbers.md)).

The tenant's second factor policy does not refuse an administrator's removal, and removing a factor ends none of the user's sessions; [the authentication context](../architecture/contexts/authentication.md#what-an-administrator-may-do) says why. When the last second factor goes, the user's recovery codes go with it. A user that does not exist is `404` with `identity.user_not_found`. Each removal is in the audit log with the administrator as the actor.

### Consents

`GET /users/{user_id}/consents` answers with the consents the user gave that stand and have not expired, as [a person sees their own](interaction-api.md#the-persons-consents):

```json
{ "items": [ { "client_id": "…", "application": "Billing", "scopes": ["openid", "invoices:read"], "given_at": "…", "expires_at": "…" } ] }
```

`DELETE /users/{user_id}/consents/{client_id}` withdraws it: `204`, and every active grant of the user for that client is revoked ([withdrawing a consent](../architecture/contexts/oauth.md#withdrawing-a-consent)). A user who does not exist, or a consent the user does not have or that was withdrawn already, is `404`: `identity.user_not_found` or `oauth.consent_not_found`. The audit log records it as withdrawn by an administrator.

### The audit log

`GET /audit-records` answers the tenant's [audit records](../architecture/contexts/audit.md) in the order of the chain, oldest first unless asked otherwise, narrowed by [filters](../architecture/contexts/audit.md#searching):

```
GET /tenants/acme/api/v1/administration/audit-records?filter[actor]=user:0193f1c2-…&filter[action]=identity.*&filter[since]=2026-11-01T00:00:00Z&sort=-sequence&limit=50
```

```json
{
  "items": [
    {
      "sequence": 42,
      "action": "identity.user_suspended",
      "occurred_at": "2026-11-20T14:03:11.482913Z",
      "recorded_at": "2026-11-20T14:03:11.731002Z",
      "actor": { "kind": "user", "id": "0193f1c2-…" },
      "correlation_id": "0193f1d0-…",
      "client": null,
      "address": "203.0.113.7",
      "details": { "user_id": "0193f1c4-…", "reason": "left the company" },
      "previous_hash": "9a41…",
      "hash": "c07e…"
    }
  ],
  "next_cursor": "-42"
}
```

The query follows [the grammar of lists](admin-conventions.md#lists), with the audit log's own fields:

| Parameter | What it does |
|---|---|
| `filter[actor]` | `user:<identifier>`, `client:<identifier>`, `system` or `anonymous` |
| `filter[action]` | An event type, such as `identity.user_suspended`, or every event type of a context, such as `identity.*` |
| `filter[target]` | An identifier the record's details name, in any field whose name ends in `_id`, such as a user's or a session's |
| `filter[client]` | A client's `client_id` |
| `filter[address]` | An address, such as `203.0.113.7`, or a network, such as `203.0.113.0/24` or `2001:db8::/32` |
| `filter[since]`, `filter[until]` | RFC 3339 times: records that occurred at or after `since`, and before `until` |
| `sort` | `sequence`, oldest first, the default, or `-sequence`, newest first |
| `limit`, `cursor` | 1 to 200 records a page, 50 by default, and the `next_cursor` of the page before |

Several filters keep the records that match each. The audit log has no names, so it takes no `search`. The cursor is the sequence of the last record of the page, with `-` before it when the order is newest first; a cursor of one order sent with the other is refused. The filters are not in the cursor: send the same ones with each page.

`client` is the client the record is about or that acted, and `address` the address the request came from; either is `null` when the event knew none, as for everything the worker and `hodor-cli` do and for records written before Milestone 21. Hashes are written in hexadecimal, so that a reader can check the chain for themselves.

| Situation | Status | Code |
|---|---|---|
| A filter or an order the audit log does not have, a value it cannot hold (an actor not written as above, an address or a network that does not read, a time that is not RFC 3339), a field filtered twice, `search`, or a limit outside 1 to 200 | `422` | `request.query_invalid` |
| A cursor of the other order, or that is not a cursor | `422` | `request.cursor_invalid` |

A search runs under row-level security in the tenant's unit of work: no filter and no cursor reaches another tenant's record.

#### Exporting the audit log

`GET /audit-records/export?from=<sequence>&to=<sequence>` answers a run of the chain without gaps as NDJSON (`Content-Type: application/x-ndjson`), in [the format of an export](../architecture/contexts/audit.md#exporting): a first line naming the tenant and what the run follows, one line per record, and a last line with the count and the last hash. `from` defaults to the first record kept and `to` to the last; both are kept within the chain. At most 100,000 records are answered; when the run asked for is longer, the last line's `next` says where the next part starts. The answer is `Content-Disposition: attachment` with a file name such as `audit-acme-100-4210.ndjson`.

It takes no filter: an export is a run of the chain, so that it verifies, and a search leaves records out. A `from` or `to` that is not a whole number, or a `from` after `to`, is `422` with `request.query_invalid`. A tenant with no record answers the first and last lines alone. Every export is recorded as `audit.exported`, with the caller as the actor, the run's first and last sequence and how many records it holds ([exporting](../architecture/contexts/audit.md#exporting)); an export whose record cannot be written is answered `500` and nothing else.

`hodor-cli audit verify --file <export>` checks it without the database ([verifying](../architecture/contexts/audit.md#verifying)).

#### The chain head and its anchor

`GET /audit-chain` answers the end of the tenant's chain and the anchor of the last cut of [retention](../architecture/contexts/audit.md#retention-and-the-anchor), `null` when the chain was never cut:

```json
{
  "head": { "sequence": 4210, "hash": "9a41…" },
  "anchor": { "sequence": 99, "hash": "5d1c…", "removed": 99, "cut_at": "2026-12-01T03:00:00Z" }
}
```

What an administrator does through this interface is itself recorded: the actor of those records is the token's user, and their address the administrator's.

### The security posture

The tenant's [security posture](../design/control-plane.md#security-posture) is computed by the server when it is asked: seventeen checks, each finding one kind of case, a score from 0 to 100, and its trend over 30 days ([Decision 0116](../decisions/0116-the-security-posture-completed.md)). Reading it needs `audit:read`; accepting a finding as a known risk needs `posture:write`.

| Route | Answers |
|---|---|
| `GET /posture` | The score, the counts of findings, each check and the trend |
| `GET /posture/findings` | Every finding, with its acceptance when it has one |
| `GET /posture/signals` | The live signals of the last 24 hours, hour by hour |
| `GET /posture/changes` | The latest administrative changes of the audit log |
| `GET /posture/acceptances` | The acceptances in force and those that ended in the last 90 days |
| `POST /posture/acceptances` | Accept a finding as a known risk |
| `DELETE /posture/acceptances/{acceptance_id}` | Withdraw an acceptance |

#### The score

`GET /posture` answers:

```json
{
  "score": 70,
  "computed_at": "2026-12-04T10:15:02Z",
  "findings": { "high": 1, "medium": 2, "low": 0, "accepted": 1 },
  "checks": [
    { "check": "administrator_without_phishing_resistant_factor", "severity": "high", "findings": 1, "accepted": 0 },
    { "check": "break_glass_account_used", "severity": "high", "findings": 0, "accepted": 0 }
  ],
  "trend": [
    { "day": "2026-11-05", "score": 60 },
    { "day": "2026-12-04", "score": 70 }
  ]
}
```

- `score` is 100 less the points of each failing check, a check that has at least one finding not accepted: 20 for `high`, 10 for `medium` and 5 for `low`, never below 0. A check counts once, whatever the number of its findings.
- `findings` counts the findings not accepted by severity, and the accepted ones apart.
- `checks` lists every check the server runs, in the order of the table below, with its number of findings not accepted and of accepted ones.
- `trend` is the score of each of the 30 days before today that has one, oldest first, then today's, the one answered. A day's score is its last computation: every `GET /posture` keeps today's, and the server computes, once an hour, the posture of every active tenant whose posture was not computed in the last hour. A check failing that did not in the latest score kept records `tenant.posture_worsened`, which raises the [alert](#alerts) `posture_worsened`. Days are UTC dates.

#### The findings

`GET /posture/findings` answers `{ "items": [ … ] }`, every finding, with no pages. Each finding is:

```json
{
  "check": "client_marked_for_browser_access_tokens",
  "severity": "medium",
  "summary": "The client may receive access tokens through the browser, where they can leak through its history, its logs and the other scripts of its page",
  "object": {
    "type": "client",
    "id": "0193f1d0-…",
    "application_id": "0193f1c2-…",
    "name": "Billing single-page application"
  },
  "detail": { "scopes": ["invoices:read"] },
  "set_by": { "kind": "user", "id": "0193f0aa-…" },
  "since": "2026-11-27T10:12:00Z",
  "accepted": null
}
```

`object` names what the finding is about: its `type`, one of `user`, `client`, `key`, `identity_provider`, `resource_server`, `audit_stream`, `domain`, `flow_version` and `tenant`, its `id`, and a `name` to show, or `null`; a client also has its `application_id`. `set_by` is who set what the finding reports, written as the actor of an audit record is, or `null` when nothing keeps it. `since` is when the finding started to hold, or `null` when nothing keeps it. `accepted` is `null`, or the [acceptance](#accepting-a-finding) in force:

```json
{
  "id": "0193f3aa-…",
  "reason": "The billing page is retired in January; its client goes with it",
  "accepted_by": { "kind": "user", "id": "0193f0aa-…" },
  "accepted_at": "2026-12-04T10:20:00Z",
  "expires_at": "2026-12-11T10:20:00Z"
}
```

The findings come by severity, `high` first, then in the order of the checks, then the oldest first. The checks:

| Check | Severity | One finding for each | `object`, `detail`, `set_by` and `since` |
|---|---|---|---|
| `administrator_without_phishing_resistant_factor` | `high` | Person who holds a role in the tenant, may sign in, and has no security key or passkey ([Decision 0115](../decisions/0115-administrators-sessions.md)), whether or not the tenant requires one of its [administrators](#administrators-sessions) | `{ "type": "user", "id": "…", "name": "ana@example.com" }`, named by their primary address or username; `{ "roles": ["tenant_administrator"] }`; `null`; and since when they hold a role |
| `break_glass_account_used` | `high` | [Break-glass account](#break-glass-accounts) used since it was marked ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md)) | The person; `{ "uses": 2, "last_used_at": "…" }`; who marked it; and its first use since |
| `fewer_than_two_break_glass_accounts` | `high` | The tenant, when it marks fewer than two break-glass accounts | `{ "type": "tenant", "id": "…", "name": "acme" }`; `{ "accounts": 1 }`; `null`; `null` |
| `binding_fails_open` | `high` | Resource server whose [binding](#bindings) lets at least one action be allowed when its engine fails | `{ "type": "resource_server", "id": "…", "name": "https://api.example.com" }`; `{ "actions": ["read"] }`; `null`; and when the binding was last changed |
| `audit_stream_failing` | `high` | [Audit stream](#audit-streams) whose eighth attempt in a row failed, and that has not delivered since ([Decision 0121](../decisions/0121-alerts-and-audit-streams.md)) | `{ "type": "audit_stream", "id": "…", "name": "Our security event management system" }`, named by its description, or its format; `{ "format": "syslog", "attempts": 9, "place": 4210, "last_error": "…" }`; `null`; and since it is failing |
| `client_marked_for_browser_access_tokens` | `medium` | Client [marked for access tokens through the browser](../architecture/contexts/oauth.md#the-mark-for-access-tokens-through-the-browser), disabled or not | The client with its application; the scopes of its mark; who set the mark, an administrator, or Hodor itself for the command-line tool; and since when |
| `administrator_role_unused` | `medium` | Person who may sign in, has held a role for more than 30 days and has not used it in the last 30: no administrator session started in the console and no administrative change in the audit log. Never a break-glass account | The person; `{ "roles": […], "last_used_at": "…" }`, `last_used_at` `null` when no use is in the audit log; `null`; and 30 days after the later of the role and the last use |
| `signing_key_past_rotation` | `medium` | Active version of the tenant's signing key set still active more than a day after its rotation date, the date it became active plus the installation's rotation period | `{ "type": "key", "id": "…", "name": "ES256" }`; `{ "key_set": "sig", "activated_at": "…", "rotation_due_at": "…" }`; `null`; and the day after its rotation date |
| `retired_signing_key_still_published` | `medium` | Replaced version of the signing key set still published more than a day after its overlap ended | The version; `{ "key_set": "sig", "retire_after": "…" }`; `null`; and the day after its overlap ended |
| `client_weakened_setting` | `medium` | Client with at least one weakened setting: a confidential client of the authorization code grant that does not require PKCE (`require_pkce_off`), or a client of the refresh token grant whose refresh tokens live more than 90 days (`refresh_token_lifetime`) | The client with its application; `{ "settings": ["require_pkce_off"] }`; `null`; `null` |
| `registration_without_pkce` | `medium` | The tenant, when [client registration](#client-registration) is on and its policy has `confidential_clients_without_pkce` ([Decision 0089](../decisions/0089-confidential-clients-registered-without-pkce.md)) | The tenant; `{}`; `null`; `null` |
| `identity_provider_trusts_email` | `medium` | [Identity provider](#identity-providers) set to take every address it gives as vouched for, `trusts_email`, enabled or not | `{ "type": "identity_provider", "id": "…", "name": "corporate" }`, named by its alias; `{ "creates_users": true }`; `null`; `null` |
| `domain_verification_failing` | `medium` | [Domain](#domains) whose record DNS says is missing or does not match, `failing`; `verified` and whose lookups fail, `outcome` `lookup_failed`; or that lost its verification and was neither verified again nor released ([Decision 0123](../decisions/0123-verified-domains.md)) | `{ "type": "domain", "id": "…", "name": "example.com" }`; `{ "status": "failing", "outcome": "record_missing", "lost_at": null }`; `null`; and since when its checks fail, or its lookups |
| `flow_method_turned_off` | `medium` | The version of the [sign-in flow](#the-sign-in-flow) in force, when a step, an option, a substitute or an alternative names a method the tenant turned off: a code or a link by email while the [email sign-in policy](#the-tenants-policies-for-people) has it off, a code by text message, as a step or an alternative, while the [text message policy](#text-messages) has it off, or `external` while the tenant has no enabled identity provider. Its sign-ins pass such a step over as one the person has no means for, and never offer such an alternative ([Decision 0135](../decisions/0135-editing-sign-in-flows.md)) | `{ "type": "flow_version", "id": "4", "name": "version 4" }`; `{ "methods": ["email_code"] }`; `null`; `null` |
| `password_policy_below_baseline` | `medium` | The tenant, when its [password policy](#the-tenants-policies-for-people) lets a password be shorter than 12 characters (`min_length`) or accepts passwords found in breach lists (`reject_breached`) | The tenant; `{ "settings": ["min_length"] }`; `null`; `null` |
| `client_secret_expiring` | `low` | Client whose last secret in force expires within 14 days | The client with its application; `{ "secret_id": "…", "expires_at": "…" }`; `null`; and 14 days before it expires |
| `session_lifetime_above_baseline` | `low` | The tenant, when its [session policy](#the-tenants-policies-for-people) lets a session stay idle more than 30 minutes (`idle_timeout`) or live more than 12 hours (`absolute_timeout`) | The tenant; `{ "settings": ["absolute_timeout"] }`; `null`; `null` |

An administrative change is a record of the audit log whose actor is a person or a workload and which is not one of those a sign-in, a token or a person's own account writes: the records of the authentication and session contexts, the issuing, rotation and revocation of codes and tokens, consents given or refused, the changes a person makes to their own password and factors, the use of a break-glass account or a support grant, and the limits reached by requests ([the list](../architecture/contexts/audit.md#administrative-changes)).

Nothing of a finding is stored: a finding is there while what it names holds, and not in the next answer once it stops holding. The baseline the tenant's settings are compared with is a new tenant's defaults ([the tenant context](../architecture/contexts/tenant.md#settings)). The design's check of an identity provider that links accounts by email has nothing to find, since Hodor never does ([federation](../architecture/contexts/federation.md)); a failing delivery to a security event management system is `audit_stream_failing`.

#### Accepting a finding

An **acceptance** says that the tenant knows of a finding and accepts its risk, for a reason and until a date. An accepted finding stays in `GET /posture/findings` with its acceptance, and does not count in the score; when the acceptance ends, it counts again.

`POST /posture/acceptances` takes:

```json
{
  "check": "client_marked_for_browser_access_tokens",
  "object_id": "0193f1d0-…",
  "reason": "The billing page is retired in January; its client goes with it",
  "days": 7
}
```

and answers `201` with the acceptance:

```json
{
  "id": "0193f3aa-…",
  "check": "client_marked_for_browser_access_tokens",
  "object_id": "0193f1d0-…",
  "reason": "The billing page is retired in January; its client goes with it",
  "accepted_by": { "kind": "user", "id": "0193f0aa-…" },
  "accepted_at": "2026-12-04T10:20:00Z",
  "expires_at": "2026-12-11T10:20:00Z",
  "in_force": true
}
```

- The finding must be in the posture now: a check and an object identifier that name no finding are `404` with `tenant.posture_finding_not_found`.
- `reason` is 1 to 500 characters once trimmed, and `days` 1 to 90, otherwise `422` with `tenant.posture_acceptance_invalid`.
- A finding has one acceptance at most: accepting it again replaces the one it had, with a new identifier.
- A tenant keeps at most 500 acceptances; past that, `422` with `tenant.posture_acceptances_too_many`. An acceptance that ended is kept, shown with `in_force` `false`, until the finding is accepted again, the acceptance withdrawn, or 90 days have passed since it ended.
- Giving one is recorded as `tenant.posture_finding_accepted`, with the check, the object, the reason and when it ends.

`GET /posture/acceptances` answers `{ "items": [ … ] }`, those in force and those that ended in the last 90 days, the newest first, with no pages. `DELETE /posture/acceptances/{acceptance_id}` withdraws one and answers `204`; the finding counts again at once. An unknown identifier is `404` with `tenant.posture_acceptance_not_found`. Withdrawing is recorded as `tenant.posture_acceptance_withdrawn`.

Through the console interface, accepting a finding needs a [recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in): an acceptance hides a risk from the score.

#### Live signals and recent changes

`GET /posture/signals` answers the counts of the last 24 whole hours and the current one, hour by hour, oldest first:

```json
{
  "from": "2026-12-03T10:00:00Z",
  "until": "2026-12-04T10:15:02Z",
  "signals": [
    { "signal": "sign_ins_succeeded", "total": 412, "hours": [12, 9, 4, …] },
    { "signal": "sign_ins_failed", "total": 23, "hours": [1, 0, 0, …] }
  ]
}
```

| Signal | Counts |
|---|---|
| `sign_ins_succeeded` | Sign-ins completed, `authentication.succeeded` |
| `sign_ins_failed` | Sign-ins refused, `authentication.failed` |
| `lockouts` | Identifiers or addresses locked out, `authentication.locked_out` |
| `step_ups` | Sessions raised by a step-up, `session.raised` |
| `refresh_token_reuse` | Refresh token families revoked because a token was used twice, `oauth.refresh_token_family_revoked` with the reason `refresh_token_reused` |
| `authorization_denials` | Decisions that denied, in [the record of decisions](#the-record-of-decisions), which keeps every denial unless its mode is `off` |

`hours` holds 25 counts: the hour that started 24 hours before the current one, through the current one so far. `total` is their sum.

`GET /posture/changes` answers `{ "items": [ … ] }`: the latest 20 administrative changes of the audit log, the newest first, each written as [`GET /audit-records`](#the-audit-log) writes a record, so that it can be opened there.

### Identity providers

The rules behind these operations are in [the federation context](../architecture/contexts/federation.md#identity-providers).

An identity provider:

```json
{
  "id": "0193f1c2-…",
  "alias": "google",
  "kind": "openid_connect",
  "display_name": "Google",
  "issuer": "https://accounts.google.com",
  "client_id": "1234.apps.googleusercontent.com",
  "scopes": ["openid", "email", "profile"],
  "creates_users": true,
  "trusts_email": false,
  "custom_attributes": { "department": "dept" },
  "automatic_linking_domains": [],
  "precedence": { "given_name": "provider", "custom_attributes.department": "provider" },
  "group_mappings": [
    { "claim": "groups", "value": "finance-staff", "group_id": "0193f2a8-…" }
  ],
  "on_disable": "keep",
  "policy_run": null,
  "status": "enabled",
  "callback_address": "https://auth.example.com/tenants/acme/account/providers/google/callback",
  "created_at": "2026-11-21T14:03:11Z",
  "updated_at": "2026-11-21T14:03:11Z"
}
```

`callback_address` is the address to register at the provider as the place it sends people back to. It is `null` for a directory, which nobody leaves for. Once the tenant has a [host](#the-host), the provider also has `host_callback_address`, the same address on the host, `https://login.example.com/account/providers/google/callback`, which a sign-in on the host sends the provider; register both, or the host's alone when people sign in only there. It is `null` while the tenant has no host, and for a directory and a SAML provider, whose metadata names an assertion consumer at each address ([a provider's addresses on a tenant's host](../architecture/contexts/federation.md#a-providers-addresses-on-a-tenants-host)).

A provider of the kind `ldap`, a [directory](../architecture/contexts/federation.md#signing-in-through-a-directory), also has `directory`; every other kind has it `null`:

```json
"directory": {
  "base": "ou=people,dc=example,dc=com",
  "filter": "(uid={identifier})",
  "subject_attribute": "entryUUID",
  "email_attribute": "mail",
  "name_attribute": "cn",
  "claim_attributes": { "given_name": "givenName", "family_name": "sn", "phone_number": "telephoneNumber" }
}
```

For a directory, `issuer` is its address (`ldaps://host`), `client_id` is the name Hodor binds with to search, and `client_secret` is that name's password.

A provider of the kind `saml`, a [SAML identity provider](../architecture/contexts/federation.md#signing-in-through-a-saml-identity-provider), also has `saml`, and `metadata_address`; every other kind has them `null`:

```json
"saml": {
  "single_sign_on_address": "https://login.example.com/sso/saml",
  "certificate": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----",
  "email_attribute": "email",
  "name_attribute": "name",
  "claim_attributes": { "given_name": "firstName", "family_name": "lastName" }
},
"metadata_address": "https://auth.example.com/tenants/acme/interaction/sign-in/providers/corp/saml/metadata"
```

For a SAML provider, `issuer` is the identity provider's entity identifier, `client_id` is empty and there is no client secret. `metadata_address` is what to give the identity provider: Hodor's entity identifier and where responses are posted. `callback_address` is `null`.

A provider of the kind `apple`, [Sign in with Apple](../architecture/contexts/federation.md#signing-in-with-apple), also has `apple`; every other kind has it `null`:

```json
"apple": { "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" }
```

For Apple, `issuer` is `https://appleid.apple.com`, `client_id` the Services ID, and `client_secret` the private key Apple gave, the `.p8` file in PEM, which is [handed to the key provider](../architecture/contexts/federation.md#apples-private-key) and never answered. `callback_address` is the provider's form post address, `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/form-post`, the return address to register at Apple. [Add Sign in with Apple](../guide/identity-providers/add-sign-in-with-apple.md) has the steps.

A provider of the kind `microsoft`, [Microsoft accounts of any organization](../architecture/contexts/federation.md#microsoft-accounts-of-any-organization), also has `microsoft`; every other kind has it `null`:

```json
"microsoft": { "allowed_tenants": ["72f988bf-86f1-41af-91ab-2d7cd011db47"], "any_tenant": false }
```

`allowed_tenants` are the Microsoft tenants whose people may sign in, answered sorted; `any_tenant` is `true`, with no tenant listed, for a provider that lets in any organization. Its `issuer` ends in `/organizations/v2.0` or `/common/v2.0`. [Add Microsoft accounts](../guide/identity-providers/add-microsoft-accounts.md) has the steps.

A provider of the kind `facebook`, [Signing in with Facebook](../architecture/contexts/federation.md#signing-in-with-facebook), has no settings of its own. Its `issuer` is `https://www.facebook.com`, `client_id` the App ID and `client_secret` the App Secret; its scopes are `public_profile` and `email` unless given. Its `creates_users` and `trusts_email` are always `false`: Facebook vouches for no address. Each of its `custom_attributes` names a field of the Graph interface's user. [Add Facebook](../guide/identity-providers/add-facebook.md) has the steps.

A provider of the kind `linkedin`, [Signing in with LinkedIn](../architecture/contexts/federation.md#signing-in-with-linkedin), has no settings of its own either. Its `issuer` is `https://www.linkedin.com/oauth`, and its `trusts_email` always `false`. [Add LinkedIn](../guide/identity-providers/add-linkedin.md) has the steps. GitLab is a provider of the kind `openid_connect`: [Add GitLab](../guide/identity-providers/add-gitlab.md).

**The client secret is never part of an answer.** It is given when a provider is added and when the secret is replaced, and after that no operation returns it.

`POST /identity-providers` with:

```json
{
  "alias": "google",
  "display_name": "Google",
  "issuer": "https://accounts.google.com",
  "client_id": "1234.apps.googleusercontent.com",
  "client_secret": "…",
  "scopes": ["openid", "email", "profile"],
  "creates_users": true
}
```

`kind` is `openid_connect` unless given; the others are `github`, for which `issuer` may be left out, `ldap`, which needs `directory` with at least `base` and `filter`, `saml`, which needs `saml` with at least `single_sign_on_address` and `certificate` and takes neither `client_id` nor `client_secret`, `apple`, which needs `apple` with `team_id` and `key_id` and the private key as `client_secret`, and for which `issuer` may be left out, `microsoft`, which needs `microsoft` with `allowed_tenants` or `any_tenant`, and whose `issuer` is `https://login.microsoftonline.com/organizations/v2.0` unless given, `facebook`, for which `issuer` may be left out and `creates_users` is `false` unless given, and `linkedin`, for which `issuer` may be left out. A Facebook provider given `creates_users` or `trusts_email` as `true`, or any `automatic_linking_domains`, is refused with `422` and `federation.facebook_invalid`, a LinkedIn provider given `trusts_email` as `true` or any `automatic_linking_domains` with `422` and `federation.linkedin_invalid`. Settings of a kind given for another kind are refused with `422`. The attribute names are `entryUUID`, `mail` and `cn` for a directory, `email` and `name` for a SAML provider, unless given. `claim_attributes` names which attribute gives which [standard claim](../architecture/contexts/federation.md#claim-attributes) of a person the provider creates, and is `{}` unless given; a `PATCH` that gives it replaces it whole. `custom_attributes`, of a provider of any kind, names which claim or attribute of the provider gives which of the tenant's [custom attributes](../architecture/contexts/federation.md#custom-attributes-from-a-provider), and is `{}` unless given; a `PATCH` that gives it replaces it whole, and one that breaks its rules is refused with `422` and `federation.custom_attributes_invalid`. A certificate that cannot be used is refused with `422` and `federation.saml_invalid`; the problem's `detail` names the reason, such as `key_too_short`. A directory whose host and port are not on the installation's list is refused with `403` and `federation.directory_not_allowed`. `scopes`, `creates_users`, `trusts_email` and `automatic_linking_domains` are optional. The answer is `201` with the provider, enabled.

To receive [encrypted SAML elements](../architecture/contexts/federation.md#saml-encryption), give the identity provider the active RSA encryption key and algorithms from Hodor's service provider metadata. The provider's `saml.certificate` still identifies its signing key.

Set `saml.single_logout_address` to the identity provider's HTTPS HTTP-Redirect logout endpoint, without a query or fragment, to enable [browser logout](../architecture/contexts/federation.md#saml-single-logout). Omitting it on PATCH preserves the setting. Sending an empty string disables it. Only sign-ins with an explicit NameID format and a session index can participate in logout.

For a SAML provider, add up to three independent signing certificates to `saml.additional_certificates` during a rotation. The required `certificate` and all additional pins must contain distinct public keys. Use PEM or bare base64, at most 16 KiB per certificate. Each entry authorizes that key directly. Keep the list empty outside rollover. To finish the change, send the new `certificate` and `"additional_certificates": []` together in one PATCH. Omitting the list preserves it.

`trusts_email` is a statement about the provider that is easy to get wrong; read [what it means](../architecture/contexts/federation.md#when-a-provider-does-not-say-whether-it-vouches) before setting it.

`automatic_linking_domains`, of a provider of any kind, names the domains for which the provider links an identity to an existing account of the same address by itself, without asking the person to prove the account: at most 20 domain names, each once, lowercased and written without a final dot. It is `[]` unless given, and a `PATCH` that gives it replaces it whole. A domain links only while the tenant holds it [verified](#domains), and only into an account whose address is verified and that holds no link of a provider not trusted for that domain ([automatic linking](../architecture/contexts/federation.md#automatic-linking), [Decision 0127](../decisions/0127-linking-with-proof-of-control.md)). A name that breaks its rule, a name given twice, more than 20, or any for a Microsoft provider that lets in any organization is refused with `422` and `federation.automatic_linking_invalid`. Every answer that holds a provider holds `automatic_linking_domains`.

`precedence`, `group_mappings` and `on_disable` say what the provider does after the first sign-in and when it is disabled ([Decision 0130](../decisions/0130-providers-lifecycle-and-what-they-say.md)). Each is optional when a provider is added, and a `PATCH` that gives one replaces it whole:

| Field | What it is | Unless given | Refused with `422` and |
|---|---|---|---|
| `precedence` | An object from a field of the person to `provider`, `person` or `once`: whether a later sign-in [brings it up to date](../architecture/contexts/federation.md#keeping-a-person-up-to-date). The fields are `name`, `locale`, the standard claims by their names, `address` whole, and `custom_attributes.<name>` for each of the provider's custom attributes, as far as the provider's kind gives them | `{}`: every field `once` | `federation.precedence_invalid`, naming the field: one its kind cannot give, a custom attribute it does not give, another value, or any for Apple |
| `group_mappings` | At most 50 objects of `claim`, the provider's name of a claim or attribute, `value`, 1 to 1024 characters compared exactly, and `group_id`, a group of the tenant: a person whose claim holds the value is a member of the group ([groups from a provider](../architecture/contexts/federation.md#groups-from-a-provider)). For `openid_connect`, `microsoft` that lists its organizations, `ldap` and `saml` only | `[]` | `federation.group_mappings_invalid`, naming the mapping by its place and the rule: a broken claim name or value, a group the tenant does not have, the same mapping twice, more than 50, or a kind that cannot map groups |
| `on_disable` | The [disable policy](../architecture/contexts/federation.md#disabling-a-provider): `keep`, `end_sessions` or `unlink` | `keep` | `federation.disable_policy_invalid` |

**Giving `group_mappings` needs `groups:write`** beside `identity-providers:write`: a mapping gives the people of a provider groups, and with them whatever the groups hold. A `POST` or a `PATCH` that gives the field without it is refused with `403` and `admin.forbidden`, and changes nothing. The tenant administrator holds both.

`policy_run` is read only: `null`, or while a disable policy is being applied, `{ "policy": "unlink", "started_at": "2026-12-06T09:00:00Z", "people": 300 }`, how many people it has reached.

`PATCH /identity-providers/{provider_id}` takes any of `display_name`, `issuer`, `client_id`, `scopes`, `creates_users`, `trusts_email`, `automatic_linking_domains`, `custom_attributes`, `precedence`, `group_mappings`, `on_disable`, for a directory `directory` with any of its fields, for a SAML provider `saml` with any of its fields, such as a new `certificate` when the identity provider changes its keys, for Apple `apple` with `team_id`, and for Microsoft `microsoft`, replaced whole; what is left out stays as it is. Apple's `key_id` changes only with its key. Neither the alias nor the kind can be changed: the alias is part of the callback address, and another kind is another provider. The answer is `200` with the provider.

`PUT /identity-providers/{provider_id}/client-secret` with `{ "client_secret": "…" }` answers `204`. A SAML provider has no secret: `422` with `federation.client_secret_invalid`. For Apple it takes the new key and its identifier together, `{ "client_secret": "<the .p8 file>", "key_id": "NEWKEY7890" }`, and `key_id` is refused, `422` with `federation.apple_invalid`, for any other kind and when missing for Apple.

`POST /identity-providers/{provider_id}:disable` takes an optional body, `{ "policy": "end_sessions" }`, the [disable policy](../architecture/contexts/federation.md#disabling-a-provider) of this time, and answers `200` with the provider. Without a body, or without `policy`, the provider's `on_disable` applies. A disabled provider is not offered on the sign-in page and signs nobody in from that answer on; the people it let in keep their accounts.

| Policy | What `hodor-worker` then does to each person linked to the provider, 100 at a time |
|---|---|
| `keep` | Nothing: they keep their sessions, their grants, their links and the groups it gave |
| `end_sessions` | Ends every session of theirs and revokes every grant, with the refresh tokens and access tokens issued from them |
| `unlink` | As `end_sessions`, then removes their links to the provider and takes away the groups it gave |

While it works, the provider's `policy_run` says how far it is. Disabling a disabled provider again with `end_sessions` or `unlink` starts that policy's run, and with `keep` changes nothing. A policy other than the three is refused with `422` and `federation.disable_policy_invalid`. Through the console, disabling needs a [recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in), as before.

`POST /identity-providers/{provider_id}:enable` takes no body and answers `200` with the provider. It stops a run in progress: what was ended stays ended, and what was unlinked stays unlinked.

`GET /identity-providers` answers `{ "items": [ … ] }`, ordered by alias. A tenant has at most 20, so the list has no pages.

| Situation | Status | Code |
|---|---|---|
| A value breaks its rule | `422` | The federation context's code, such as `federation.issuer_invalid` |
| The alias is taken | `409` | `federation.alias_taken` |
| The tenant already has 20 providers | `409` | `federation.too_many_providers` |
| No such provider in this tenant | `404` | `federation.provider_not_found` |
| Someone else changed the provider at the same moment | `409` | `federation.provider_modified_concurrently` |
| `group_mappings` given by a caller without `groups:write` | `403` | `admin.forbidden` |
| The server has no keys to keep secrets with (`HODOR_SECRET_KEYS`) | `503` | `federation.not_configured` |

### Routing rules

The rules that send each person to the right way in, by the domain of their address, the application and the network, specified in [routing and home realm discovery](../architecture/contexts/federation.md#routing-and-home-realm-discovery) ([Decision 0125](../decisions/0125-routing-and-home-realm-discovery.md)). They are read and changed with the providers' permissions. A routing rule:

```json
{
  "id": "0193f7a1-…",
  "name": "Example's people",
  "priority": 100,
  "application_id": null,
  "domains": ["example.com"],
  "networks": [],
  "providers": ["corporate"],
  "own_ways": false,
  "created_at": "2026-12-04T18:00:00Z",
  "updated_at": "2026-12-04T18:00:00Z"
}
```

| Field | Meaning |
|---|---|
| `priority` | 1 to 1000. Among the rules of one application, and among the tenant's, the lowest is tried first, then the oldest |
| `application_id` | The application whose sign-ins the rule applies to, or `null` for every sign-in of the tenant. The rules of the sign-in's application are tried before the tenant's |
| `domains` | The domains of the addresses it routes. A domain routes only while the tenant holds it [verified](#domains); one claimed and not proved routes nothing |
| `networks` | The ranges of addresses, as CIDR, the sign-ins it applies to come from |
| `providers` | The aliases of the providers the sign-in page offers, in order. A disabled one is left out of the route |
| `own_ways` | Whether a person it routes may sign in with a password, a passkey, or a code or a link by email. When `false`, the server refuses them all, whatever the page shows |

`POST /routing-rules` takes `name` and any of the other fields but `id` and the times; what is left out is `100`, `null`, `[]` and `false`. It answers `201` with the rule, recorded as `federation.routing_rule_created`. `PUT /routing-rules/{rule_id}` takes the same body and replaces the whole rule, what is left out included; it answers `200` with the rule, recorded as `federation.routing_rule_changed`. `DELETE /routing-rules/{rule_id}` answers `204`, recorded as `federation.routing_rule_removed`. `GET /routing-rules` answers `{ "items": [ … ] }`, at most 50, ordered by priority, then oldest first; the list has no pages.

A rule takes effect at the next request of a sign-in: a page already open asks for the route again when the person types their address.

| Situation | Status | Code |
|---|---|---|
| A field breaks its rule, the rule offers no provider and not Hodor's own ways, or it names a provider the tenant does not have | `422` | `federation.routing_rule_invalid`, the problem's `detail` naming the field or the alias |
| A fifty-first rule | `409` | `federation.too_many_routing_rules` |
| No such rule in this tenant | `404` | `federation.routing_rule_not_found` |
| Someone else changed the rule at the same moment | `409` | `federation.routing_rule_modified_concurrently` |

### Keys

The rules behind these operations are in [the keys context](../architecture/contexts/keys.md). Keys rotate by themselves on a schedule; these routes are for looking at them and for an operator who will not wait.

A key version:

```json
{
  "id": "0193f1c2-…",
  "key_use": "sig",
  "algorithm": "ES256",
  "state": "active",
  "provider": "local",
  "created_at": "2026-11-21T14:03:11Z",
  "activated_at": "2026-11-21T14:03:11Z",
  "retiring_at": null,
  "retire_after": null,
  "retired_at": null,
  "revoked_at": null,
  "revocation_reason": null
}
```

The `id` is the key identifier, `kid`, of the version in [the published key set](../architecture/contexts/keys.md#the-published-key-set). **Nothing of the key itself is part of an answer**, not even the public key: that is what the published key set is for.

`GET /keys/{key_set}` answers `{ "items": [ … ] }`, newest first, for `sig`, `enc` or `data`. Revoked and retired versions are listed too: they are kept so that every signature can be traced to its key.

`POST /keys/sig:rotate` takes an optional body, `{ "algorithm": "ES256" }`, ES256 unless given, RS256, PS256 or EdDSA otherwise. `POST /keys/enc:rotate` takes the same body with `RSA-OAEP-256`, the algorithm unless given, or `ECDH-ES` ([encryption keys](../architecture/contexts/keys.md#encryption-keys)). A pending version of that algorithm is activated, or a new one made and activated. The version it replaces starts retiring with the installation's overlap; a replaced encryption version leaves the published key set at once and still decrypts until then. The answer is `200` with the activated version. Only the signing and encryption key sets rotate this way: `data` is refused with `422` and `keys.rotation_not_offered`.

`POST /keys/{key_set}/versions/{version_id}:revoke` with `{ "reason": "…" }`, 1 to 200 characters, answers `200` with the version, revoked. A signing version leaves the published key set at once. Revoking a revoked version changes nothing. To replace a key that is no longer trusted, rotate first and revoke the version that was replaced: revoking the active version first leaves the tenant signing nothing until the next pass of the rotation job.

| Situation | Status | Code |
|---|---|---|
| A key set other than `sig`, `enc` or `data` | `404` | `keys.key_set_not_found` |
| No such version in this key set | `404` | `keys.version_not_found` |
| An algorithm that is not ES256, RS256, PS256 or EdDSA for `sig`, RSA-OAEP-256 or ECDH-ES for `enc` | `422` | `keys.algorithm_unsuitable` |
| A reason that is empty or too long | `422` | `keys.reason_invalid` |
| Two activations at the same moment | `409` | `keys.activation_conflict` |
| The server has no keys to keep secrets with (`HODOR_SECRET_KEYS`) | `503` | `keys.not_configured` |

### Trust domains

The SPIFFE trust domains a tenant trusts, specified in [the keys context](../architecture/contexts/keys.md#trust-domains). A trust domain is answered as:

```json
{
  "id": "0193f3a0-…",
  "name": "prod.example.com",
  "source": "bundle_endpoint",
  "bundle_endpoint_url": "https://spire.example.com/bundle",
  "bundle": {
    "spiffe_sequence": 12,
    "spiffe_refresh_hint": 300,
    "keys": [
      { "use": "x509-svid", "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "x5c": ["MIIB…"] },
      { "use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": "…", "x": "…", "y": "…" }
    ]
  },
  "bundle_changed_at": "…",
  "refresh": {
    "fetched_at": "…",
    "next_at": "…",
    "failing_since": null,
    "last_error": null
  },
  "created_at": "…",
  "updated_at": "…"
}
```

`bundle_endpoint_url` and `refresh` are present only for the source `bundle_endpoint`; `bundle` and `bundle_changed_at` are absent for `mesh`. A trust domain the tenant's [certificate authority](#the-certificate-authority) added has the source `authority` and the authority's bundle; it cannot be replaced, only removed. The bundle is the one in force, as Hodor keeps it: only the elements it kept, with their members in order. `refresh.failing_since` and `refresh.last_error` say, while fetching fails, since when and the code of the last reason; the bundle in force is then still the last one that read.

`POST /trust-domains` takes the name and one source:

```json
{ "name": "prod.example.com", "source": "uploaded", "bundle": { "keys": [ … ] } }
{ "name": "prod.example.com", "source": "bundle_endpoint", "bundle_endpoint_url": "https://spire.example.com/bundle" }
{ "name": "cluster.local", "source": "mesh" }
```

and answers `201` with the trust domain. A bundle endpoint is fetched before anything is stored. `PUT /trust-domains/{trust_domain_id}` takes the same body without `name`, which cannot change, and answers `200` with the trust domain; a refusal leaves it as it was. `DELETE` answers `204`. `GET /trust-domains` answers a page of `{ "items": [ … ], "next_cursor": … }` in the order of their identifiers.

| Situation | Status | Code |
|---|---|---|
| No trust domain of that identifier | `404` | `keys.trust_domain_not_found` |
| A name the tenant has already | `409` | `keys.trust_domain_name_taken` |
| A fifty-first trust domain | `409` | `keys.too_many_trust_domains` |
| The trust domain changed while it was being changed | `409` | `keys.trust_domain_changed` |
| Replacing a trust domain of source `authority` | `409` | `keys.trust_domain_of_authority` |
| A name that breaks its rule, or a source that is not one of the three or comes without what it needs | `422` | `keys.trust_domain_name_invalid`, `keys.trust_domain_source_invalid` |
| A bundle that does not read | `422` | `keys.trust_bundle_invalid` |
| A bundle endpoint that is not an HTTPS address of at most 1000 characters | `422` | `keys.bundle_endpoint_invalid` |
| A bundle endpoint that leads somewhere that may not be called, or resolves to nothing | `422` | `keys.bundle_endpoint_forbidden`, `keys.bundle_endpoint_unresolvable` |
| A bundle endpoint that did not answer a bundle: no answer in 10 seconds, a status other than 2xx, a redirect, or more than 64 kibibytes | `422` | `keys.bundle_endpoint_unreachable` |

### The certificate authority

The tenant's certificate authority, specified in [the keys context](../architecture/contexts/keys.md#the-certificate-authority-of-a-tenant). These four operations, and the four of [its intermediates](#intermediates), are routed only when the installation sets `HODOR_CERTIFICATE_AUTHORITY` to `on` or `development`; otherwise they answer `404` as any path the interface does not have, and `GET /openapi.json` does not name them. The authority is answered as:

```json
{
  "id": "0193f3a0-…",
  "kind": "root",
  "state": "active",
  "trust_domains": ["prod.example.com", "edge.example.com"],
  "common_name": "Hodor certificate authority",
  "lifetime_days": 1826,
  "intermediate_lifetime_days": 30,
  "for_development": false,
  "uri_constraints": true,
  "additional_dns_names": [],
  "key": { "id": "0193f3a0-…", "provider": "openbao", "algorithm": "ES256" },
  "name_constraints": {
    "permitted_uris": ["prod.example.com", "edge.example.com"],
    "permitted_dns_names": ["prod.example.com", "edge.example.com"],
    "excluded_ip_ranges": ["0.0.0.0/0", "::/0"]
  },
  "certificate": "-----BEGIN CERTIFICATE-----\n…",
  "serial_number": "5f0c…",
  "not_before": "…",
  "not_after": "…",
  "certificate_sha256": "9a1e…",
  "chain": [],
  "bundle_endpoint": "https://id.example.com/tenants/acme/certificate-authority/bundle",
  "created_at": "…",
  "activated_at": "…",
  "updated_at": "…"
}
```

`lifetime_days` is present for a root only. An intermediate awaiting its certificate has `"state": "awaiting_certificate"`, a `certificate_signing_request` in PEM, and no `certificate`, `serial_number`, `not_before`, `not_after`, `certificate_sha256`, `bundle_endpoint` or `activated_at`. The key is named by its identifier and its provider; nothing of it is ever answered.

`POST /certificate-authority` takes:

```json
{ "kind": "root", "trust_domains": ["prod.example.com", "edge.example.com"], "common_name": "Example meshes", "lifetime_days": 1826, "intermediate_lifetime_days": 30 }
{ "kind": "intermediate", "trust_domains": ["prod.example.com"] }
{ "kind": "root", "trust_domains": ["east.example.com", "west.example.com"], "uri_constraints": false, "additional_dns_names": ["istio-system.svc"] }
```

`common_name`, `lifetime_days` (a root's only), `intermediate_lifetime_days`, `uri_constraints` and `additional_dns_names` may be left out. `uri_constraints` is `true` unless given: `false` writes the name constraints without URIs, and the answer's `name_constraints.permitted_uris` is empty. Leave URIs unconstrained when a Linkerd mesh of the tenant must accept the SPIFFE identities of its other meshes: Linkerd's proxy refuses every URI under an authority that constrains URIs. `additional_dns_names`, none unless given, are at most ten DNS names its name constraints permit after its trust domains, in its certificate and in every intermediate it signs: give `istio-system.svc` for an Istio mesh, whose istiod serves under the mesh's intermediate by names under it ([Decision 0076](../decisions/0076-names-an-authority-leaves-to-its-meshes.md)). It answers `201` with the authority: a root is active at once, and its trust domains are added to the tenant's with the source `authority`; an intermediate answers its certificate signing request, for the tenant's root to sign.

`POST /certificate-authority:install` takes the certificate the tenant's root signed, in PEM, and the certificates above it if wished, nearest first:

```json
{ "certificate": "-----BEGIN CERTIFICATE-----\n…", "chain": ["-----BEGIN CERTIFICATE-----\n…"] }
```

and answers `200` with the authority, now active, whose trust domains are added to the tenant's. `DELETE /certificate-authority` answers `204`.

| Situation | Status | Code |
|---|---|---|
| The tenant has no authority | `404` | `keys.authority_not_found` |
| The tenant has an authority already | `409` | `keys.authority_exists` |
| The key provider does not sign inside itself, on an installation not set to `development` | `409` | `keys.authority_provider_unsuitable` |
| A trust domain the tenant already has from another source | `409` | `keys.authority_trust_domain_taken` |
| Its trust domains would make the tenant's more than fifty | `409` | `keys.too_many_trust_domains` |
| Installing a certificate on an authority that is not awaiting one | `409` | `keys.authority_not_awaiting_certificate` |
| The authority changed while it was being changed | `409` | `keys.authority_changed` |
| A kind other than `root` and `intermediate`, a lifetime out of its bounds, a common name of no characters or more than 64, a `lifetime_days` for an intermediate; more than ten additional DNS names, one that is not a DNS name, given twice or a trust domain | `422` | `keys.authority_request_invalid` |
| No trust domain, more than ten, the same twice, or one that is not a DNS name | `422` | `keys.authority_trust_domain_invalid` |
| A certificate or a chain that does not read, or a certificate that does not hold the authority's key, is not an authority, is not valid now, or whose name constraints are missing, reach past the authority's trust domains, or constrain URIs for an authority that leaves them unconstrained | `422` | `keys.authority_certificate_unsuitable` |
| Adding through `POST /trust-domains` a trust domain of source `authority` | `422` | `keys.trust_domain_source_invalid` |
| Replacing through `PUT /trust-domains/{trust_domain_id}` a trust domain of source `authority` | `409` | `keys.trust_domain_of_authority` |

For `keys.authority_request_invalid`, `keys.authority_trust_domain_invalid` and `keys.authority_certificate_unsuitable`, the problem's `detail` names the reason, such as the trust domain that is not a DNS name or `it does not hold the authority's key`: it is about what the caller sent. Every other refusal's `detail` is its message, as everywhere in this interface.

### Intermediates

The intermediates the tenant's certificate authority signs for its meshes, specified in [signing intermediates](../architecture/contexts/keys.md#signing-intermediates). Like the authority's own, these four operations are routed only when the installation turns the authority on. An intermediate is answered as:

```json
{
  "id": "0193f3b1-…",
  "authority_id": "0193f3a0-…",
  "state": "active",
  "serial_number": "41c2…",
  "subject": "CN=identity.linkerd.cluster.local",
  "uris": [],
  "dns_names": ["identity.linkerd.cluster.local"],
  "name_constraints": {
    "permitted_dns_names": ["cluster.local"],
    "excluded_dns_names": [],
    "excluded_ip_ranges": ["0.0.0.0/0", "::/0"]
  },
  "not_before": "…",
  "not_after": "…",
  "certificate": "-----BEGIN CERTIFICATE-----\n…",
  "chain": ["-----BEGIN CERTIFICATE-----\n…"],
  "certificate_sha256": "7be0…",
  "public_key_sha256": "c41f…",
  "request_sha256": "0d9a…",
  "signed_at": "…",
  "withdrawn_at": null,
  "withdrawal_reason": null
}
```

`chain` is what is above the intermediate, nearest first: the authority's certificate, then, for an intermediate authority, the certificates above it as the administrator gave them. `state` is `active` or `withdrawn`; a withdrawn one has `withdrawn_at` and `withdrawal_reason`.

`POST /certificate-authority/intermediates` signs one. It takes the mesh's certificate signing request in PEM and, if wished, a lifetime in days, which is the authority's bound on intermediates unless given:

```json
{ "certificate_signing_request": "-----BEGIN CERTIFICATE REQUEST-----\n…", "lifetime_days": 2 }
```

and answers `201` with the intermediate. It needs `certificate-authority:sign`, which the tenant administrator holds, and so does the built-in role `certificate_signer`, which holds nothing else: the role of a workload whose SPIFFE client requests the scope `certificate-authority:sign` ([who may sign](../architecture/contexts/keys.md#who-may-sign)).

This operation alone also takes, as its bearer, an access token of the tenant's token endpoint issued to a client acting as a service account, for the audience `urn:hodor:certificate-authority` and with the scope `certificate-authority:sign`, which is how [`hodor-cert-manager-issuer`](../operations/hodor-cert-manager-issuer.md) signs:

```
Authorization: Bearer eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCIs…
```

Such a token that is not good, not for that audience, or not of a service account's client is answered `401` `admin.not_authenticated`; one without the scope, or whose service account does not hold `certificate-authority:sign` through its roles, `403` `admin.forbidden`. A bound token must come with its certificate. Every other operation refuses it with `401`.

`GET /certificate-authority/intermediates` answers `{ "items": [ … ], "next_cursor": … }`, the intermediates of the tenant's authority, newest first, a page at a time as users are. `GET /certificate-authority/intermediates/{intermediate_id}` answers one.

`POST /certificate-authority/intermediates/{intermediate_id}:withdraw` takes `{ "reason": "the cluster was rebuilt" }`, 1 to 200 characters, and answers `200` with the intermediate, withdrawn, with every other intermediate of the same key. Hodor refuses its workloads from the next request on ([withdrawing an intermediate](../architecture/contexts/keys.md#withdrawing-an-intermediate)).

| Situation | Status | Code |
|---|---|---|
| The tenant has no authority, or no intermediate of that identifier | `404` | `keys.authority_not_found`, `keys.intermediate_not_found` |
| The authority awaits its certificate | `409` | `keys.authority_not_active` |
| A request for a key that was withdrawn | `409` | `keys.intermediate_key_withdrawn` |
| Withdrawing an intermediate already withdrawn | `409` | `keys.intermediate_withdrawn` |
| The intermediate or the authority changed while it was being changed | `409` | `keys.intermediate_changed`, `keys.authority_changed` |
| A request that does not read, is larger than 16 kibibytes, whose signature does not check with its own key, or whose subject is empty | `422` | `keys.intermediate_request_invalid` |
| A request that does not ask for an authority | `422` | `keys.intermediate_not_an_authority` |
| A request that asks for a path length above zero | `422` | `keys.intermediate_path_length_invalid` |
| A name outside the authority's trust domains, a name of another kind than a URI or a DNS name, or more than 20 | `422` | `keys.intermediate_name_outside_trust_domains` |
| Name constraints that permit a DNS name outside the trust domains or a subtree of another kind, or more than 20 | `422` | `keys.intermediate_constraints_widened` |
| Name constraints on URIs, or excluding a subtree of another kind than DNS names and addresses | `422` | `keys.intermediate_constraints_unsupported` |
| A key that is not ECDSA on P-256 or P-384 nor RSA of 3072 to 8192 bits, or is the authority's own | `422` | `keys.intermediate_key_unsuitable` |
| A lifetime of less than a day, longer than the authority's bound, or ending after the authority's own certificate | `422` | `keys.intermediate_lifetime_invalid` |
| A reason of no characters or more than 200 | `422` | `keys.intermediate_reason_invalid` |

The problem's `detail` names the reason, such as the name that is outside the trust domains or the size of the key, for every refusal of the `keys.intermediate_` codes, which are about what the caller sent; a refusal of another code is answered with its message, as everywhere in this interface.

### Applications, clients and resource servers

The rules behind these operations are in [the OAuth context](../architecture/contexts/oauth.md): what an application is, [what a client may be](../architecture/contexts/oauth.md#what-a-client-may-be), [redirect addresses](../architecture/contexts/oauth.md#redirect-addresses), [secrets](../architecture/contexts/oauth.md#secrets), [keys](../architecture/contexts/oauth.md#keys) and [resource servers](../architecture/contexts/oauth.md#resource-servers). This interface translates them and adds none of its own.

An application:

```json
{
  "id": "0193f1c2-…",
  "name": "Billing",
  "first_party": true,
  "status": "enabled",
  "created_at": "2026-11-22T14:03:11Z",
  "updated_at": "2026-11-22T14:03:11Z"
}
```

`POST /applications` with `{ "name": "Billing", "first_party": true }` answers `201` with the application, enabled. `first_party` is required: whether a person is asked for consent follows from it, so it is never assumed. Until consent exists, only the clients of a first-party application are answered by the authorization endpoint ([the OAuth context](../architecture/contexts/oauth.md#checking-the-request)).

`PATCH /applications/{application_id}` takes `name`, `first_party` or both; what is left out stays as it is. `POST /applications/{application_id}:disable` and `:enable` take no body and answer `200` with the application. `GET /applications` answers `{ "items": [ … ] }`, oldest first; a tenant has at most 100, so the list has no pages.

A client:

```json
{
  "id": "0193f1d0-…",
  "application_id": "0193f1c2-…",
  "name": "Billing web site",
  "type": "confidential",
  "authentication_method": "client_secret_basic",
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "redirect_uris": ["https://billing.example.com/callback"],
  "post_logout_redirect_uris": ["https://billing.example.com/signed-out"],
  "allowed_scopes": ["openid", "email", "invoices:read"],
  "require_pkce": true,
  "id_token_signed_response_alg": "ES256",
  "userinfo_signed_response_alg": null,
  "authorization_signed_response_alg": "ES256",
  "introspection_signed_response_alg": "ES256",
  "request_object_signing_alg": null,
  "id_token_encrypted_response_alg": null,
  "id_token_encrypted_response_enc": null,
  "userinfo_encrypted_response_alg": null,
  "userinfo_encrypted_response_enc": null,
  "request_object_encryption_alg": null,
  "request_object_encryption_enc": null,
  "require_pushed_authorization_requests": false,
  "request_uris": ["https://billing.example.com/requests/"],
  "backchannel_logout_uri": "https://billing.example.com/backchannel-logout",
  "backchannel_logout_session_required": false,
  "frontchannel_logout_uri": "https://billing.example.com/frontchannel-logout",
  "frontchannel_logout_session_required": false,
  "allowed_origins": [],
  "subject_type": "public",
  "sector_identifier_uri": null,
  "jwks_uri": null,
  "default_max_age": null,
  "default_acr_values": [],
  "require_auth_time": false,
  "principal": null,
  "exchange_rules": [],
  "spiffe_id": null,
  "linkerd_identity": null,
  "tls_client_auth_subject_dn": null,
  "tls_client_auth_san_dns": null,
  "tls_client_auth_san_uri": null,
  "tls_client_auth_san_ip": null,
  "tls_client_auth_san_email": null,
  "tls_client_certificate_bound_access_tokens": false,
  "dpop_bound_access_tokens": false,
  "backchannel_token_delivery_mode": null,
  "backchannel_client_notification_endpoint": null,
  "backchannel_authentication_request_signing_alg": null,
  "security_profile": null,
  "application_type": null,
  "client_uri": null,
  "logo_uri": null,
  "policy_uri": null,
  "tos_uri": null,
  "initiate_login_uri": null,
  "registered": false,
  "browser_access_tokens": null,
  "token_policy": {
    "access_token_seconds": 300,
    "id_token_seconds": 300,
    "refresh_token_seconds": 2592000,
    "refresh_idle_seconds": 604800
  },
  "secrets": [
    { "id": "0193f1d1-…", "created_at": "2026-11-22T14:03:11Z", "expires_at": "2027-11-22T14:03:11Z" }
  ],
  "keys": [],
  "status": "enabled",
  "created_at": "2026-11-22T14:03:11Z",
  "updated_at": "2026-11-22T14:03:11Z"
}
```

`id` is the `client_id` the client sends. `secrets` lists the secrets that exist, by identifier and expiry, never the secret or its hash. `keys` lists the public keys Hodor keeps, each as `{ "kid": "…", "jwk": { … }, "added_at": "…" }`, the `kid` of a key a client registered without one being its JSON Web Key thumbprint ([Decision 0091](../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)). `jwks_uri` is the address where a confidential client publishes its keys itself, or `null`; a client with one has no `keys`, and what its address answers is never shown. `spiffe_id` is the SPIFFE identifier of a client using `spiffe_jwt` or `spiffe_x509`, or using `tls_client_auth` bound to one, and `linkerd_identity` the Linkerd identity of a client using `linkerd_identity`, or using `tls_client_auth` bound to one; each is `null` for any other. `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip` and `tls_client_auth_san_email`, the members of RFC 8705, hold the [subject value](../architecture/contexts/oauth.md#the-certificate-of-a-client-of-mutual-tls) of a client using `tls_client_auth` that is not a workload's: at most one of them is not `null`. `tls_client_certificate_bound_access_tokens` says whether the client's access tokens are bound to a certificate. `registered` says whether the client registered itself at [the registration endpoint](../architecture/contexts/oauth.md#the-registration-endpoint); such a client is never first party. `application_type`, `web` or `native`, and the [addresses a person is shown](../architecture/contexts/oauth.md#addresses-a-person-is-shown), `client_uri`, `logo_uri`, `policy_uri` and `tos_uri`, and its [login initiation address](../architecture/contexts/oauth.md#the-login-initiation-address), `initiate_login_uri`, are what a registration named, and `null` for a client made here: this interface shows them and does not set them, and a change made here keeps them. A registered client's registration access token is never shown, not even as a hash.

`POST /applications/{application_id}/clients` with:

```json
{
  "name": "Billing web site",
  "type": "confidential",
  "grant_types": ["authorization_code", "refresh_token"],
  "redirect_uris": ["https://billing.example.com/callback"],
  "allowed_scopes": ["openid", "email", "invoices:read"]
}
```

`name`, `type` and `grant_types` are required. `authentication_method` defaults to `spiffe_jwt` when a principal is given, `client_secret_basic` for other confidential clients and `none` for a public one unless given; `response_types`, what the authorization endpoint may answer the client with ([response types of a client](../architecture/contexts/oauth.md#response-types-of-a-client)), is `["code"]` for a client with `authorization_code` and empty for one without it unless given: any of `code`, `id_token`, `code id_token` and `none`, the words of a type in any order, at least one with `authorization_code` and none without it, otherwise `oauth.client_response_types_invalid`; `token`, `id_token token`, `code token` and `code id_token token`, the types that return an access token, are allowed only beside `browser_access_tokens`, otherwise the same code; `browser_access_tokens`, `null` unless given, is the [mark for access tokens through the browser](../architecture/contexts/oauth.md#the-mark-for-access-tokens-through-the-browser), given as `{ "scopes": ["invoices:read"] }` with the scopes the access token through the browser may carry beyond `openid`, `profile`, `email`, `address` and `phone`, at most 50, never `offline_access`, only for a client with `authorization_code` and never with `tls_client_certificate_bound_access_tokens` or `dpop_bound_access_tokens`, otherwise `oauth.client_browser_access_tokens_invalid`; `dpop_bound_access_tokens`, `false` unless given, makes every token request of the client come with a [DPoP](../architecture/contexts/oauth.md#dpop) proof; the answer writes it as `{ "scopes": […], "marked_by": { "kind": "user", "id": "…" }, "marked_at": "…" }`, who set it being the administrator who called and when, and the client is a finding of [the security posture](#the-security-posture) for as long as it is marked; `security_profile`, `null` unless given, holds the client to a [security profile](../architecture/contexts/oauth.md#security-profiles), `fapi2_security` for the FAPI 2.0 Security Profile, `fapi2_message_signing` for [FAPI 2.0 Message Signing](../architecture/contexts/oauth.md#fapi-20-message-signing) or `fapi1_advanced` for [FAPI 1.0 Advanced](../architecture/contexts/oauth.md#fapi-10-advanced) or `fapi_ciba` for [FAPI-CIBA](../architecture/contexts/oauth.md#fapi-ciba), another value being refused with `oauth.client_security_profile_invalid`, and a client that would break one of its rules with `oauth.client_security_profile_unkept`, whose detail names the rule, as is a client held to a profile while the tenant's [client registration](#client-registration) is on and allows `open` ([no open registration beside a profile](../architecture/contexts/oauth.md#security-profiles)); `redirect_uris`, `post_logout_redirect_uris` and `allowed_scopes` are empty, `require_pkce` is `true`, `id_token_signed_response_alg` is `ES256` (or `RS256`, `PS256` or `EdDSA`; how its [ID tokens](../architecture/contexts/oauth.md#the-id-token) are signed; another value, `none` among them, is refused with `oauth.client_id_token_algorithm_invalid`), `userinfo_signed_response_alg` is `null` (or `ES256`, `RS256`, `PS256` or `EdDSA`; with `null` UserInfo answers the client in JSON, with an algorithm in a JSON Web Token signed with it, [signed UserInfo answers](../architecture/contexts/oauth.md#signed-userinfo-answers); another value, `none` among them, is refused with `oauth.client_userinfo_algorithm_invalid`), `authorization_signed_response_alg` is `ES256` (or `RS256`, `PS256` or `EdDSA`; how the authorization endpoint's [signed answers](../architecture/contexts/oauth.md#signed-answers) to the client are signed when a request asks for a mode of JARM; another value, `none` among them, is refused with `oauth.client_authorization_algorithm_invalid`), `introspection_signed_response_alg` is `ES256` (or `RS256`, `PS256` or `EdDSA`; how its [signed introspection answers](../architecture/contexts/oauth.md#signed-introspection-answers) are signed when it asks for one; another value, `none` among them, is refused with `oauth.client_introspection_algorithm_invalid`), `request_object_signing_alg` is `null` (or `ES256`, `RS256`, `PS256` or `none`; how it signs its [request objects](../architecture/contexts/oauth.md#request-objects): `null` accepts an object signed with any of the three by one of its keys, one of them only that one, and `none` only unsigned objects; another value is refused with `oauth.client_request_object_algorithm_invalid`), `id_token_encrypted_response_alg`, `userinfo_encrypted_response_alg`, `authorization_encrypted_response_alg` and `introspection_encrypted_response_alg` are `null` (or `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW` or `ECDH-ES+A256KW`, with `id_token_encrypted_response_enc`, `userinfo_encrypted_response_enc`, `authorization_encrypted_response_enc` and `introspection_encrypted_response_enc` `A128CBC-HS256` unless given, `A256CBC-HS512`, `A128GCM` or `A256GCM`: its ID tokens, UserInfo answers, [signed authorization answers](../architecture/contexts/oauth.md#signed-answers) and [signed introspection answers](../architecture/contexts/oauth.md#signed-introspection-answers) [encrypted](../architecture/contexts/oauth.md#encrypted-answers) to a key of its own, which it must have among its `keys`, fitting the algorithm, or at its `jwks_uri`, otherwise `oauth.client_encryption_key_required`), `request_object_encryption_alg` is `null` (or `RSA-OAEP-256` or `ECDH-ES`, with `request_object_encryption_enc` as the other two: its request objects are then refused unless [encrypted to the tenant](../architecture/contexts/oauth.md#encrypted-request-objects) with them); another name, or an `_enc` without its `_alg`, is refused with `oauth.client_encryption_invalid`, whose detail names the member, and a public client asking for any is refused the same; `require_pushed_authorization_requests` is `false` (`true` has every request of the client [pushed](../architecture/contexts/oauth.md#pushed-authorization-requests) first, and refuses any other), `request_uris` is empty, `backchannel_logout_uri` is `null` and `backchannel_logout_session_required` `false`, `frontchannel_logout_uri` is `null` and `frontchannel_logout_session_required` `false`, and `token_policy` is the default of the OAuth context unless given, and `token_policy` may give any of its four fields. `principal`, the identifier of a service account or an agent, binds the client to it ([clients that act as a workload](../architecture/contexts/oauth.md#clients-that-act-as-a-workload)); it is `null` unless given, and a client with one has `client_credentials` and, for an agent, may have `urn:ietf:params:oauth:grant-type:token-exchange` besides. `exchange_rules`, a list of `{ "subject_audience": "…", "audience": "…" }`, is the [token exchange](../architecture/contexts/oauth.md#token-exchange) policy of an agent's client with that grant, and is empty otherwise. Every client with a principal requires one exact `spiffe_id` with `spiffe_jwt`, `spiffe_x509` or `tls_client_auth`. Wildcards and DNS-only Linkerd identities are refused. Another client in this tenant can use the same ID only for the same principal. A client using `tls_client_auth` without a principal uses one of `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip` and `tls_client_auth_san_email`, each `null` unless given, which makes it a client of the tenant's [authorities for client certificates](#authorities-for-client-certificates) with no principal needed; it is refused with `oauth.client_spiffe_id_invalid` with neither, and with `oauth.client_certificate_subject_invalid` for a value that breaks [its member's rule](../architecture/contexts/oauth.md#the-certificate-of-a-client-of-mutual-tls), for two members, or for a member with an identity or with another method. A client using `self_signed_tls_client_auth` has none of them: its certificate holds one of its keys, given as for `private_key_jwt`. These methods are for a confidential client, which then has no secret. `tls_client_certificate_bound_access_tokens`, `false` unless given, is the client metadata of RFC 8705: `true` asks for every access token of the client to be bound to the certificate the proxy in front of Hodor forwards with its request, and for a public client its refresh tokens too ([certificate-bound access tokens](../architecture/contexts/oauth.md#certificate-bound-access-tokens)); such a client is then refused a token when its request comes with no certificate. It is refused with `linkerd_identity`, whose proxy forwards no certificate, with `oauth.client_certificate_bound_access_tokens_invalid`. `backchannel_logout_uri` is where Hodor sends a logout token when a session the client signed a person in with ends ([back-channel logout](../architecture/contexts/oauth.md#back-channel-logout)): an HTTPS address, only for a client with `authorization_code`, and checked when it is given as [a webhook endpoint's address](../architecture/contexts/oauth.md#the-back-channel-logout-address) is: one that leads to a private network is refused with `oauth.client_backchannel_logout_uri_forbidden`, a name that resolves to nothing with `oauth.client_backchannel_logout_uri_unresolvable`, and one that is not HTTPS or cannot be read with `oauth.client_backchannel_logout_uri_invalid`. `backchannel_logout_session_required` may be `true` only with an address; Hodor puts `sid` in every logout token whatever it says. `frontchannel_logout_uri` is the address Hodor's signed-out page loads in a hidden frame, with `iss` and `sid`, when a session the client signed a person in with ends in the person's browser ([front-channel logout](../architecture/contexts/oauth.md#front-channel-logout)): only for a client with `authorization_code`, checked as [a redirect address](../architecture/contexts/oauth.md#the-front-channel-logout-address) is, HTTPS or plain HTTP to `127.0.0.1` or `[::1]`, and on the scheme, host and port of one of the client's redirect addresses; otherwise it is refused with `oauth.client_frontchannel_logout_uri_invalid`. Hodor never calls it, so it is not resolved. `frontchannel_logout_session_required` records that the client needs `iss` and `sid` in the frame's address, which every frame carries; `true` needs an address. A session ended by an administrator has no browser to load frames in: such a client is told only through back-channel logout. `allowed_origins`, empty unless given, at most 10, are the origins a program running in a browser calls the token endpoint, the revocation endpoint and UserInfo from ([calls from a browser on another origin](../architecture/contexts/oauth.md#calls-from-a-browser-on-another-origin)): each `https://` and a host, with a port or without one, or `http://127.0.0.1` or `http://[::1]` with a port or without one, and nothing after it, no path, not even `/`, no query, no fragment and no `*`; each is kept as a browser writes it, the scheme and host in lower case and the scheme's own port left out, and repeats are removed; otherwise `oauth.client_allowed_origin_invalid`, whose detail names the rule ([allowed origins](../architecture/contexts/oauth.md#allowed-origins)). `request_uris`, at most 10 and only for a client with `authorization_code`, are where the client keeps [request objects](../architecture/contexts/oauth.md#request-objects-at-a-clients-address) that Hodor fetches when a request names one of them, or an address that starts with one ([request object addresses](../architecture/contexts/oauth.md#request-object-addresses)): each an HTTPS address with a path, at least `/`, without a fragment, otherwise `oauth.client_request_uri_invalid`, and checked when it is given as a back-channel logout address is: one that leads to a private network is refused with `oauth.client_request_uri_forbidden`, a name that resolves to nothing with `oauth.client_request_uri_unresolvable`. `subject_type` is `public` unless given, or `pairwise`, only for a client with `authorization_code`, otherwise `oauth.client_subject_type_invalid`: a pairwise client knows each person by an identifier of its sector alone, in its ID tokens, access tokens, UserInfo, introspection and logout tokens ([pairwise subject identifiers](../architecture/contexts/oauth.md#pairwise-subject-identifiers)). Its sector is the host of `sector_identifier_uri` when it has one, or the one host of its redirect addresses; with redirect addresses of several hosts, or a private-use scheme, it needs `sector_identifier_uri`, otherwise `oauth.client_sector_identifier_uri_required`. `sector_identifier_uri`, `null` unless given and only for a pairwise client, is an HTTPS address that Hodor fetches when it is set, which must answer a JSON array holding every redirect address of the client ([the sector identifier address](../architecture/contexts/oauth.md#the-sector-identifier-address)): one that leads to a private network is refused with `oauth.client_sector_identifier_uri_forbidden`, a name that resolves to nothing with `oauth.client_sector_identifier_uri_unresolvable`, one that does not answer in time, answers another status or too much with `oauth.client_sector_identifier_uri_unreachable`, an answer that is not a JSON array of strings with `oauth.client_sector_identifier_uri_document_invalid`, a redirect address missing from it with `oauth.client_sector_identifier_uri_mismatch`, and an address that is not HTTPS or cannot be read with `oauth.client_sector_identifier_uri_invalid`. `jwks_uri`, `null` unless given and only for a confidential client, is the address where the client publishes its keys as a JSON Web Key Set, in place of keys added one by one ([keys at the client's address](../architecture/contexts/oauth.md#keys-at-the-clients-address)): Hodor fetches it when it checks an assertion or a request object of the client, or encrypts an answer to it, keeps what it answered for an hour at most, and fetches it again for a `kid` it does not know at most once a minute. It is checked when it is given and nothing is fetched then: one that leads to a private network is refused with `oauth.client_jwks_uri_forbidden`, a name that resolves to nothing with `oauth.client_jwks_uri_unresolvable`, and one that is not HTTPS, cannot be read, or is given to a public client with `oauth.client_jwks_uri_invalid`; a client that uses neither `private_key_jwt` nor `self_signed_tls_client_auth` reads only the keys of `use` `enc` there. `default_max_age`, `default_acr_values` and `require_auth_time` are the client's [defaults for a sign-in](../architecture/contexts/oauth.md#defaults-for-a-sign-in), its metadata of the same names in OpenID Connect Registration, only for a client with `authorization_code`: `default_max_age`, `null` unless given, is the `max_age` in seconds, 0 to 31 536 000, of a request that names none, otherwise `oauth.client_default_max_age_invalid`; `default_acr_values`, empty unless given, is the `acr_values` of a request that names none, at most 10 names of 1 to 128 printable characters without spaces and at most 255 characters together, otherwise `oauth.client_default_acr_values_invalid`; `require_auth_time`, `false` unless given, records that the client needs `auth_time` in its ID tokens, which every ID token has, and `true` on a client without `authorization_code` is `oauth.client_require_auth_time_invalid`. `backchannel_token_delivery_mode` is the client's [backchannel token delivery mode](../architecture/contexts/oauth.md#which-clients), `poll` for a client with the grant `urn:openid:params:grant-type:ciba` and `null` for one without it unless given; `ping` and `push` are the others, `push` never for a client with `tls_client_certificate_bound_access_tokens` or `dpop_bound_access_tokens`, nor for one held to a security profile (`oauth.client_security_profile_unkept`), and only a confidential client without a principal has the grant. `backchannel_client_notification_endpoint`, required with `ping` and `push` and refused otherwise, is where Hodor [notifies the client or sends it its tokens](../architecture/contexts/oauth.md#ping-and-push): an HTTPS address, checked when it is given as a back-channel logout address is: one that leads to a private network is refused with `oauth.client_backchannel_notification_endpoint_forbidden`, a name that resolves to nothing with `oauth.client_backchannel_notification_endpoint_unresolvable`, and one that is not HTTPS or cannot be read with `oauth.client_backchannel_notification_endpoint_invalid`. `backchannel_authentication_request_signing_alg`, `null` unless given, is `ES256`, `RS256` or `PS256`, the algorithm every [backchannel authentication request](../architecture/contexts/oauth.md#signed-requests) of the client is signed with, only with the grant. A mode, a notification endpoint or an algorithm that breaks these rules, `none` among the algorithms, is refused with `oauth.client_backchannel_authentication_invalid`. The grant `urn:ietf:params:oauth:grant-type:device_code`, the [device authorization grant](../architecture/contexts/oauth.md#which-clients-may-poll), is for a public or confidential client without a principal and without a security profile, with `refresh_token` beside it or not; a client that has it needs no redirect address. The grant `urn:ietf:params:oauth:grant-type:jwt-bearer`, the [JWT bearer grant](../architecture/contexts/oauth.md#which-clients-may-present-an-assertion), is for a confidential client without a principal and without a security profile, never with `refresh_token`, otherwise `oauth.client_grants_invalid`; the client presents only the assertions of the [issuers of assertions](#issuers-of-assertions) that list it. `secret_lifetime_days`, from 1 to 730, is how long the first secret lives; 365 unless given. The answer is `201` with the client. **A client with a secret method also has `client_secret` in this answer, once**: the secret itself, which no other answer holds and which Hodor cannot show again.

`PATCH /clients/{client_id}` takes any of `name`, `authentication_method`, `grant_types`, `response_types`, `redirect_uris`, `post_logout_redirect_uris`, `allowed_scopes`, `require_pkce`, `id_token_signed_response_alg`, `userinfo_signed_response_alg`, which `null` removes, `authorization_signed_response_alg`, `introspection_signed_response_alg`, `request_object_signing_alg`, which `null` removes, `id_token_encrypted_response_alg`, `id_token_encrypted_response_enc`, `userinfo_encrypted_response_alg`, `userinfo_encrypted_response_enc`, `request_object_encryption_alg`, `request_object_encryption_enc`, `authorization_encrypted_response_alg`, `authorization_encrypted_response_enc`, `introspection_encrypted_response_alg` and `introspection_encrypted_response_enc`, which `null` removes, an `_alg` removed taking its `_enc` with it, `require_pushed_authorization_requests`, `request_uris`, which replaces the list, `backchannel_logout_uri`, which `null` removes, `backchannel_logout_session_required`, `frontchannel_logout_uri`, which `null` removes, `frontchannel_logout_session_required`, `allowed_origins`, which replaces the list, `subject_type`, `sector_identifier_uri`, which `null` removes, `jwks_uri`, which `null` removes, `default_max_age`, which `null` removes, `default_acr_values`, which replaces the list, `require_auth_time`, `token_policy` (with any of its fields), `principal`, which `null` removes, and `exchange_rules`, which replaces the list, and `spiffe_id` and `linkerd_identity`, which `null` removes, and the five subject members, which `null` removes, and `tls_client_certificate_bound_access_tokens`, and `dpop_bound_access_tokens`, and `security_profile`, which `null` removes, and `browser_access_tokens`, which `null` removes and which keeps who set it and when as long as its scopes are the same, and `backchannel_token_delivery_mode`, `backchannel_client_notification_endpoint` and `backchannel_authentication_request_signing_alg`, which `null` removes; what is left out stays as it is, except that giving one identity removes the other, and giving one subject member removes the others, and the result is checked against every rule at once. Only a request object address the client did not have is checked again. The sector identifier address is fetched again when the change gives the client a new address, new redirect addresses or the pairwise subject type while it has one. **Changing `subject_type`, `sector_identifier_uri` or the host of the redirect addresses of a pairwise client changes the identifier by which it knows every person from then on.** The type and the application never change. Moving away from a secret method drops the client's secrets, and moving to a secret or to `none` from `private_key_jwt`, `self_signed_tls_client_auth` or `tls_client_auth` drops its keys but those of `use` `enc`, and its `jwks_uri` unless the client asks for encrypted answers, and moving away from `tls_client_auth` drops its subject member, and moving away from `spiffe_jwt` needs `spiffe_id` set to a method that does not take the client's `spiffe_id` or `linkerd_identity` drops it. Unless the change names `response_types`, taking `authorization_code` away drops them, and giving it to a client that has none gives it `["code"]`; and removing `browser_access_tokens` drops the types that return an access token, leaving `["code"]` if none other remains. Unless the change names `browser_access_tokens`, taking `authorization_code` away removes it. Unless the change names them, taking the backchannel authentication grant away drops the backchannel token delivery mode, notification endpoint and signing algorithm, and giving it to a client that has no mode gives it `poll`; a change to `poll` that does not name the notification endpoint drops it. Only a notification endpoint the client did not have is checked again. The answer is `200` with the client.

A client also has `authorization_details_types`, empty unless given: the [types of authorization details](#authorization-details-types) it may ask for, at most 20, each the `type` of a type of the tenant, given on `POST` and replaced whole by `PATCH`; otherwise `oauth.client_authorization_details_types_invalid`. A client that [registered itself](#client-registration) is given none, with the same code.

`POST /clients/{client_id}/secrets` with `{ "lifetime_days": 365, "keep_previous_days": 7 }` makes a new secret. Both fields are optional: the new secret lives 365 days and the newest previous one keeps working 7 more days unless given; `keep_previous_days` is 0 to 30, and 0 ends it at once. Every older secret ends at once. The answer is `201` with `{ "id": "…", "client_secret": "hodor_cs_…", "created_at": "…", "expires_at": "…" }`, once. A client without a secret method is refused with `422` and `oauth.client_secret_not_allowed`.

`DELETE /clients/{client_id}/secrets/{secret_id}` ends one secret at once and answers `204`.

`POST /clients/{client_id}/keys` with `{ "jwk": { "kty": "EC", "crv": "P-256", "kid": "2026-11", "x": "…", "y": "…" } }` adds a public key of any use to a client using `private_key_jwt`, `self_signed_tls_client_auth` or `tls_client_auth`, whose keys only check what it signs ([Decision 0103](../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)), or a key of `"use": "enc"` to any confidential client ([keys](../architecture/contexts/oauth.md#keys)), and answers `201` with the client. A key with a private part is refused with `422` and `oauth.client_key_invalid`, and nothing is kept. A client with a `jwks_uri` is refused a key with `422` and `oauth.client_keys_at_address`, and a `jwks_uri` given to a client that has keys is refused with `409` and `oauth.client_jwks_uri_with_keys`: a client's keys are in one place, never both, as RFC 7591 says of `jwks` and `jwks_uri`, so its keys are removed first. `DELETE /clients/{client_id}/keys/{key_id}` removes the key with that `kid`, written in the path with percent-encoding where it needs it, and answers `204`.

`POST /clients/{client_id}:disable` and `:enable` take no body and answer `200` with the client. `GET /applications/{application_id}/clients` answers `{ "items": [ … ] }`, oldest first; an application has at most 20.

A resource server:

```json
{
  "id": "0193f1e0-…",
  "application_id": "0193f1c2-…",
  "audience": "https://api.billing.example.com",
  "name": "Billing interface",
  "scopes": [
    { "name": "invoices:read", "description": "Read your invoices" }
  ],
  "created_at": "2026-11-22T14:03:11Z",
  "updated_at": "2026-11-22T14:03:11Z"
}
```

`POST /resource-servers` with `application_id`, `audience`, `name` and `scopes` answers `201` with it. `PATCH /resource-servers/{resource_server_id}` takes `name`, `scopes` or both; `scopes` replaces the whole list. The audience never changes, since tokens already issued name it. `GET /resource-servers` answers `{ "items": [ … ] }`, oldest first.

| Situation | Status | Code |
|---|---|---|
| A value breaks its rule | `422` | The OAuth context's code, such as `oauth.client_redirect_uri_invalid` or `oauth.client_authentication_method_invalid`; a key for a public client, or one whose `use` is not `enc` for a client that uses none of `private_key_jwt`, `self_signed_tls_client_auth` and `tls_client_auth`, is `oauth.client_key_not_allowed`; an encryption algorithm Hodor does not offer, or an `_enc` without its `_alg`, is `oauth.client_encryption_invalid`; a client asking for encrypted answers without a key that fits or a `jwks_uri` is `oauth.client_encryption_key_required`, also when the change removes that key; a principal that is not a service account or an agent of the tenant, or a deleted one, or not an agent with the token exchange grant, or not a service account with `spiffe_jwt`, `tls_client_auth`, `spiffe_x509` or `linkerd_identity`, is `oauth.client_principal_invalid`; a SPIFFE identifier that breaks its rules, or one given with a method that does not take it or missing with one that needs it, and a client using `tls_client_auth` with both identities or neither, is `oauth.client_spiffe_id_invalid`; a Linkerd identity that does not read, given with a method that does not take it or missing with `linkerd_identity`, is `oauth.client_linkerd_identity_invalid`; exchange rules that break their rules are `oauth.client_exchange_rules_invalid`; and one given with another grant than `client_credentials` is `oauth.client_grants_invalid` |
| The tenant already has 100 applications, or the application 20 clients | `409` | `oauth.too_many_applications`, `oauth.too_many_clients` |
| The audience is taken, or the application already has a resource server | `409` | `oauth.audience_taken`, `oauth.application_has_resource_server` |
| A `kid` the client already has, or a sixth key | `409` | `oauth.client_key_taken`, `oauth.client_too_many_keys` |
| A SPIFFE identifier or a Linkerd identity a client of the tenant acting as another principal is bound to | `409` | `oauth.client_spiffe_id_taken`, `oauth.client_linkerd_identity_taken` |
| No such application, client, secret, key or resource server in this tenant | `404` | `oauth.application_not_found`, `oauth.client_not_found`, `oauth.client_secret_not_found`, `oauth.client_key_not_found`, `oauth.resource_server_not_found` |
| Someone else changed it at the same moment | `409` | `oauth.application_modified_concurrently`, `oauth.client_modified_concurrently`, `oauth.resource_server_modified_concurrently` |

What an administrator does here is in the audit log, through [the events of the OAuth context](../architecture/contexts/oauth.md#events), which never carry a secret or its hash.

### Authorization details types

The types a detail of `authorization_details` may have at a resource server, for [rich authorization requests](../architecture/contexts/oauth.md#rich-authorization-requests) ([Decision 0136](../decisions/0136-rich-authorization-requests.md)). Reading needs `applications:read`, which the tenant auditor holds, and changing needs `applications:write`. A type:

```json
{
  "id": "0193f8a0-…",
  "resource_server_id": "0193f1e0-…",
  "type": "payment_initiation",
  "display": {
    "en": {
      "name": "Payment",
      "summary": "Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}"
    },
    "pt-BR": {
      "name": "Pagamento",
      "summary": "Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}"
    }
  },
  "schema": {
    "type": "object",
    "required": ["instructedAmount", "creditorName"],
    "properties": {
      "instructedAmount": {
        "type": "object",
        "required": ["currency", "amount"],
        "properties": {
          "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
          "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
        }
      },
      "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 }
    }
  },
  "created_at": "2026-12-06T10:00:00Z",
  "updated_at": "2026-12-06T10:00:00Z"
}
```

- `type` is what a detail's `type` holds: 1 to 255 printable ASCII characters without spaces, unique in the tenant, never changed.
- `display` gives, for `en` and optionally `pt-BR`, the `name`, 1 to 100 characters, and the `summary`, 1 to 300 characters with up to 10 placeholders, each a JSON pointer between braces to a member the schema bounds to 100 characters ([types of authorization details](../architecture/contexts/oauth.md#types-of-authorization-details)).
- `schema` is a JSON Schema of [Hodor's profile of draft 2020-12](../architecture/contexts/oauth.md#the-schema-of-a-type), at most 16 kibibytes: every object closed, `$ref` only within the schema, nothing fetched, and any keyword outside the profile refused.

`POST /resource-servers/{resource_server_id}/authorization-details-types` takes `type`, `display` and `schema`, and answers `201` with the type, recorded as `oauth.authorization_details_type_created`. `PUT …/{type_id}` takes `display` and `schema`, both required, replaces them, and answers `200`, recorded as `oauth.authorization_details_type_changed`; requests are checked against the new schema from then on, and what people already agreed to stays. `DELETE …/{type_id}` answers `204`, removes the type from the `authorization_details_types` of every client, and is recorded as `oauth.authorization_details_type_removed`. `GET` of the list answers `{ "items": [ … ] }`, ordered by `type`.

`POST …/{type_id}:check` takes `{ "detail": { "type": "payment_initiation", … } }`, checks the detail as a request would, its size, its strings and its schema, but not whether a client may ask for the type, and answers `200` with what the consent page would show, the summary as parts in each language of the type:

```json
{
  "valid": true,
  "summaries": {
    "en": [
      { "text": "Pay " },
      { "value": "45.00" },
      { "text": " " },
      { "value": "EUR" },
      { "text": " to " },
      { "value": "Merchant A" }
    ]
  }
}
```

or the first failure, with the place it is at and never the value:

```json
{ "valid": false, "error": { "pointer": "/instructedAmount/currency", "reason": "does not match the pattern" } }
```

| Situation | Status | Code |
|---|---|---|
| A `type` that breaks its rule | `422` | `oauth.authorization_details_type_invalid` |
| A schema that is not JSON Schema as the profile reads it, or that is too large or too deep; the detail names the place by a JSON pointer | `422` | `oauth.authorization_details_schema_invalid` |
| A keyword outside the profile, such as `oneOf`, or a remote `$ref`; the detail names it | `422` | `oauth.authorization_details_schema_unsupported` |
| A name or a summary too long, without English, with a control character, or a placeholder to a member the schema does not bound to 100 characters | `422` | `oauth.authorization_details_display_invalid` |
| A `type` the tenant already has | `409` | `oauth.authorization_details_type_taken` |
| A twenty-first type of the resource server, or a two hundred and first of the tenant | `409` | `oauth.too_many_authorization_details_types` |
| No such resource server or type in this tenant | `404` | `oauth.resource_server_not_found`, `oauth.authorization_details_type_not_found` |
| Someone else changed it at the same moment | `409` | `oauth.authorization_details_type_modified_concurrently` |

### Claim mappers

A claim mapper adds one claim to the tokens of one client. What it may read, the names it may not use and the bound on what a client's mappers add to a token are in [claim mappers](../architecture/contexts/oauth.md#claim-mappers), which this interface translates.

```json
{
  "id": "0193f1f0-…",
  "client_id": "0193f1d0-…",
  "claim": "finance_member",
  "targets": ["id_token", "access_token"],
  "scope": null,
  "source": { "kind": "group_member", "group_id": "0193f0a0-…" },
  "created_at": "2026-11-25T14:03:11Z",
  "updated_at": "2026-11-25T14:03:11Z"
}
```

`source` is one of:

| `kind` | Other members |
|---|---|
| `attribute` | `attribute`: `display_name`, `username`, `email`, `email_verified`, `locale`, or a standard claim of the person: `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number`, `phone_number_verified` or `address` |
| `custom_attribute` | `attribute`: the name of one of the tenant's [custom attributes](../architecture/contexts/identity.md#custom-attributes) |
| `groups` | None |
| `group_member` | `group_id`: a group of the tenant |
| `organization` | `attribute`: `id` or `name` |
| `constant` | `value`: any JSON value but `null`, at most 1024 bytes |

`POST /clients/{client_id}/claim-mappers` with `claim`, `targets`, `source` and, optionally, `scope` answers `201` with the mapper. `PUT /clients/{client_id}/claim-mappers/{claim_mapper_id}` takes the same body and replaces the mapper; the result is checked against every rule again, with the client's other mappers. `GET /clients/{client_id}/claim-mappers` answers `{ "items": [ … ] }`, by claim name; a client has at most 20. `DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}` answers `204`.

| Situation | Status | Code |
|---|---|---|
| A value breaks its rule, a name is reserved, or a group is not one of the tenant's | `422` | `oauth.claim_mapper_name_invalid`, `oauth.claim_mapper_name_reserved`, `oauth.claim_mapper_targets_invalid`, `oauth.claim_mapper_source_invalid`, `oauth.claim_mapper_scope_not_allowed`, `oauth.claim_mapper_group_unknown` |
| The mappers of the client would add more than 4096 bytes to one target in the worst case | `422` | `oauth.claim_mapper_token_too_large` |
| Another mapper of the client has the claim, or the client has 20 | `409` | `oauth.claim_mapper_name_taken`, `oauth.claim_mappers_too_many` |
| No such client or mapper in this tenant, or a mapper of another client | `404` | `oauth.client_not_found`, `oauth.claim_mapper_not_found` |
| Someone else changed the mapper at the same moment | `409` | `oauth.claim_mapper_modified_concurrently` |

### Authorities for client certificates

The certificates of the authorities whose certificates may authenticate the tenant's clients of `tls_client_auth` with a subject value: [authorities for client certificates](../architecture/contexts/oauth.md#authorities-for-client-certificates) in the OAuth context, which this interface translates. They need `applications:read` to read and `applications:write` to change.

```json
{
  "id": "0193f1e4-…",
  "name": "Example Corp issuing authority",
  "subject": "CN=Example Corp Issuing CA,O=Example Corp,C=GB",
  "issuer": "CN=Example Corp Root CA,O=Example Corp,C=GB",
  "not_before": "2026-01-01T00:00:00Z",
  "not_after": "2031-01-01T00:00:00Z",
  "fingerprint": "5f1c…",
  "certificate": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n",
  "added_at": "2026-12-02T14:03:11Z"
}
```

`POST /client-certificate-authorities` with `{ "name": "Example Corp issuing authority", "certificate": "-----BEGIN CERTIFICATE-----…" }` adds one and answers `201` with it; `certificate` is the PEM of one certificate, or its DER encoding in base64. `GET /client-certificate-authorities` answers `{ "items": [ … ] }`, oldest first; a tenant has at most 20, so the list has no pages. `GET /client-certificate-authorities/{authority_id}` answers one, and `DELETE /client-certificate-authorities/{authority_id}` removes it and answers `204`; from the next request, no certificate it issued authenticates a client.

| Situation | Status | Code |
|---|---|---|
| The certificate does not read as one certificate, is larger than 16 kibibytes, is not an authority, or is outside its validity; the name is empty or longer than 200 characters | `422` | `oauth.client_certificate_authority_invalid` |
| The tenant has this certificate already, or has 20 | `409` | `oauth.client_certificate_authority_taken`, `oauth.client_certificate_authority_too_many` |
| No such authority in this tenant | `404` | `oauth.client_certificate_authority_not_found` |

### Client registration

Whether clients may register themselves in the tenant, and what they may become: [client registration](../architecture/contexts/oauth.md#client-registration) in the OAuth context, which this interface translates. The registration endpoint, where clients register, is [the OAuth context's](../architecture/contexts/oauth.md#the-registration-endpoint).

The settings, as `GET /client-registration` answers them, here with their defaults and registration on:

```json
{
  "enabled": true,
  "application_id": "0193f1c2-…",
  "ways": ["initial_access_token"],
  "max_clients": 100,
  "policy": {
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scopes": ["openid", "profile", "email"],
    "token_endpoint_auth_methods": ["client_secret_basic", "private_key_jwt"],
    "subject_types": ["public"],
    "hosts": null,
    "confidential_clients_without_pkce": false
  },
  "updated_at": "2026-11-25T14:03:11Z"
}
```

`ways` holds one or more of `initial_access_token`, `software_statement` and `open`. `policy.response_types` names any of `code`, `id_token`, `code id_token` and `none`; a type that returns an access token is refused with `oauth.client_registration_policy_invalid`, as a registered client is never [marked for access tokens through the browser](../architecture/contexts/oauth.md#the-mark-for-access-tokens-through-the-browser). `hosts` is `null` for any host, or a list of 1 to 50 hosts that every address of a registration must name. `confidential_clients_without_pkce`, `false` unless given, lets a confidential client that registers itself go without PKCE, and a public client never ([Decision 0089](../decisions/0089-confidential-clients-registered-without-pkce.md)); it is for a tenant that runs the conformance suite's Dynamic plan, and no tenant that serves people needs it. A tenant that never set them answers the defaults, with `enabled` `false`, `application_id` and `updated_at` `null`.

`PUT /client-registration` takes the same document without `updated_at` and replaces the settings as a whole. Settings that turn registration on with `open` among `ways`, in a tenant that holds a client of a [security profile](../architecture/contexts/oauth.md#security-profiles), are refused with `oauth.client_registration_ways_invalid`: open registration would be refused at the registration endpoint anyway. `enabled` is required; `application_id` is required while `enabled` is `true`, and may be `null` otherwise; any other member left out, and any member of `policy` left out, takes its default. The answer is `200` with the settings as they are now. Turning registration off with `{ "enabled": false }` keeps nothing of the policy that was set: an administrator who means to turn it on again later sends the settings with `enabled` `false` instead.

An initial access token, as every answer writes it:

```json
{
  "id": "0193f3a0-…",
  "name": "Partner portal team",
  "hint": "…7c1e",
  "status": "active",
  "max_registrations": 1,
  "registrations": 0,
  "created_at": "2026-11-25T14:03:11Z",
  "expires_at": "2026-12-02T14:03:11Z",
  "last_used_at": null,
  "revoked_at": null
}
```

`status` is `active`, `expired`, `used_up` or `revoked`. `hint` is the last four characters of the token. `POST /client-registration/initial-access-tokens` takes `{ "name": "…", "lifetime_hours": 168, "max_registrations": 1 }`; `lifetime_hours`, 1 to 2160, is 168 unless given, and `max_registrations`, 1 to 1000, is 1. The answer is `201` with the token and, **once**, `initial_access_token`: the token itself, `hodor_iat_…`, which no other answer holds and which Hodor cannot show again. `GET /client-registration/initial-access-tokens` answers `{ "items": [ … ] }`, newest first; a tenant holds at most 100 active tokens, and the list holds every token not yet removed. `DELETE /client-registration/initial-access-tokens/{token_id}` revokes it and answers `204`.

An issuer of [software statements](../architecture/contexts/oauth.md#software-statements) the tenant trusts, as every answer writes it:

```json
{
  "id": "0193f4b2-…",
  "issuer": "https://directory.ecosystem.example",
  "name": "Ecosystem directory",
  "keys": [],
  "jwks_uri": "https://directory.ecosystem.example/jwks",
  "created_at": "2026-12-02T10:15:00Z"
}
```

`keys` holds the issuer's public keys as JSON Web Keys, empty when it has a `jwks_uri`, which is `null` otherwise. `POST /client-registration/software-statement-issuers` takes `{ "issuer": "…", "name": "…", "keys": [ … ] }` or `{ "issuer": "…", "name": "…", "jwks_uri": "…" }`, never both, and answers `201` with the issuer. `GET /client-registration/software-statement-issuers` answers `{ "items": [ … ] }`, newest first; `GET` and `DELETE /client-registration/software-statement-issuers/{issuer_id}` read one and remove it, `DELETE` answering `204`. An issuer is never changed: one whose keys change is removed and named again, or given a `jwks_uri`. Issuers may be named while registration is off; they are read only while it allows `software_statement`.

| Situation | Status | Code |
|---|---|---|
| The application is missing while registration is on, not one of the tenant's, or first party | `422` | `oauth.client_registration_application_invalid` |
| No way while registration is on, most clients outside 1 to 1000, or a limit of the policy that breaks its rule | `422` | `oauth.client_registration_ways_invalid`, `oauth.client_registration_most_clients_invalid`, `oauth.client_registration_policy_invalid` |
| A token's name, lifetime or registrations break their rule | `422` | `oauth.initial_access_token_name_invalid`, `oauth.initial_access_token_lifetime_invalid`, `oauth.initial_access_token_registrations_invalid` |
| A token is made while registration is off, or does not allow tokens, or the tenant already holds 100 active ones | `409` | `oauth.client_registration_off`, `oauth.initial_access_tokens_not_allowed`, `oauth.too_many_initial_access_tokens` |
| Someone else changed the settings at the same moment | `409` | `oauth.client_registration_modified_concurrently` |
| No such token in this tenant | `404` | `oauth.initial_access_token_not_found` |
| An issuer, a name, or keys and a key set address that break their rule | `422` | `oauth.software_statement_issuer_invalid`, `oauth.client_key_invalid`, `oauth.client_jwks_uri_invalid`, `oauth.client_jwks_uri_forbidden`, `oauth.client_jwks_uri_unresolvable` |
| An issuer the tenant already names, or a twenty-first | `409` | `oauth.software_statement_issuer_taken`, `oauth.too_many_software_statement_issuers` |
| No such issuer in this tenant | `404` | `oauth.software_statement_issuer_not_found` |
| A body that is not that document, or a value of a list that is not a word Hodor knows | `422` | `request.body_invalid`, `oauth.client_registration_policy_invalid` |

What an administrator does here is in the audit log, through the events `oauth.client_registration_changed`, `oauth.initial_access_token_issued`, `oauth.initial_access_token_revoked`, `oauth.software_statement_issuer_added` and `oauth.software_statement_issuer_removed`, which never carry a token or its hash.

### Issuers of assertions

> [!NOTE]
> Why it is built this way is [Decision 0133](../decisions/0133-the-jwt-bearer-grant.md).

The issuers whose assertions the tenant's clients may trade for access tokens with [the JWT bearer grant](../architecture/contexts/oauth.md#the-jwt-bearer-grant): [the issuers of assertions a tenant trusts](../architecture/contexts/oauth.md#the-issuers-of-assertions-a-tenant-trusts) in the OAuth context, which this interface translates. They need `applications:read` to read and `applications:write` to change; through the console, naming and changing one needs [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in), since an issuer speaks for the tenant's people.

An issuer of assertions, as every answer writes it:

```json
{
  "id": "0193f6a2-…",
  "issuer": "https://tokens.partner.example",
  "name": "Partner token service",
  "keys": [],
  "jwks_uri": "https://tokens.partner.example/jwks",
  "algorithms": ["ES256"],
  "client_ids": ["0193f1d0-…"],
  "scopes": ["invoices:read"],
  "max_lifetime_seconds": 300,
  "subject_rule": { "kind": "user_id" },
  "created_at": "2026-12-05T10:15:00Z",
  "updated_at": "2026-12-05T10:15:00Z"
}
```

| Member | Rule |
|---|---|
| `issuer` | The text an assertion's `iss` must hold, exactly: 1 to 2000 characters without control characters, never the tenant's own issuer. Required when it is named, and never changed |
| `name` | 1 to 100 characters, for administrators. Required |
| `keys`, `jwks_uri` | 1 to 5 public JSON Web Keys, or an HTTPS key set address, never both: `keys` is empty when the issuer has a `jwks_uri`, which is `null` otherwise |
| `algorithms` | 1 to 3 of `ES256`, `RS256` and `PS256`; all three unless given. Each key fits one of them |
| `client_ids` | 1 to 20 confidential clients of the tenant without a principal, which may present its assertions. Required |
| `scopes` | 1 to 50 scopes, none of OpenID Connect's: the most its tokens may carry. Required |
| `max_lifetime_seconds` | How long one of its assertions may live, from `iat` to `exp`: 60 to 3600; 300 unless given |
| `subject_rule` | Required. Use `{ "kind": "user_id" }` for a person's tenant identifier or `{ "kind": "linked_identity", "identity_provider_id": "…" }` for a person's subject at the provider. Workloads authenticate with SPIFFE. |

`POST /assertion-issuers` takes the document without `id`, `created_at` and `updated_at`, and answers `201` with the issuer. `GET /assertion-issuers` answers `{ "items": [ … ] }`, newest first; a tenant names at most 20, so the list has no pages. `GET /assertion-issuers/{issuer_id}` answers one, with its `ETag`. `PUT /assertion-issuers/{issuer_id}` takes the same document without `id`, `issuer`, `created_at` and `updated_at`, replaces everything else as a whole, takes `If-Match`, and answers `200` with the issuer as it is now; a member left out takes its default, or is refused when it is required. `DELETE /assertion-issuers/{issuer_id}` removes it and answers `204`: from the next request its assertions are refused, and every access token issued for one of them stops being in force.

| Situation | Status | Code |
|---|---|---|
| An issuer, a name, algorithms, scopes, a most lifetime that break their rule, the tenant's own issuer, keys that fit none of the algorithms, or keys and a `jwks_uri` both or neither | `422` | `oauth.assertion_issuer_invalid`, whose detail says the rule |
| A key, or a `jwks_uri`, that breaks its rule | `422` | `oauth.client_key_invalid`, `oauth.client_jwks_uri_invalid`, `oauth.client_jwks_uri_forbidden`, `oauth.client_jwks_uri_unresolvable` |
| A client that is not one of the tenant's, is public, or has a principal | `422` | `oauth.assertion_issuer_client_invalid` |
| A subject rule of another kind, an identity provider that is not the tenant's, or a binding that breaks its rule or names no service account or agent of the tenant | `422` | `oauth.assertion_issuer_subject_invalid`, whose detail says the rule |
| An issuer the tenant already names, or a twenty-first | `409` | `oauth.assertion_issuer_taken`, `oauth.too_many_assertion_issuers` |
| No such issuer in this tenant | `404` | `oauth.assertion_issuer_not_found` |
| Someone else changed it since it was read | `412` | `request.precondition_failed` |
| A body that is not that document | `422` | `request.body_invalid` |

What an administrator does here is in the audit log, through `oauth.assertion_issuer_added`, `oauth.assertion_issuer_changed` and `oauth.assertion_issuer_removed`. Each token the grant issues is recorded as `oauth.jwt_bearer_token_issued`, with the client as the actor.

### Assurance levels

The levels an application names in `acr_values`, and which every token names in `acr` ([the tenant context](../architecture/contexts/tenant.md#assurance-levels)):

```json
{
  "levels": [
    { "acr": "urn:hodor:acr:single-factor", "requirement": "single_factor" },
    { "acr": "urn:hodor:acr:mfa", "requirement": "multi_factor" },
    { "acr": "urn:example:phishing-resistant", "requirement": "phishing_resistant" }
  ]
}
```

`GET /assurance-levels` answers the levels in force, weakest first. `PUT /assurance-levels` takes the same document and replaces them all; the answer is `200` with the levels as they are now, weakest first. A change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`.

| Situation | Status | Code |
|---|---|---|
| No level, more than three, a name that is empty, longer than 255 characters or holds a space or a character outside printable ASCII, or two levels with the same name or the same requirement | `422` | `tenant.settings_invalid` |
| A requirement other than `single_factor`, `multi_factor` and `phishing_resistant`, or a body that is not that document | `422` | `request.body_invalid` |

### SCIM deprovisioning

The tenant's [SCIM deprovisioning policy](../architecture/contexts/tenant.md#scim-deprovisioning-policy): what a SCIM client's `DELETE` or `active: false` does to a person.

```json
{ "deprovisioning": "deactivate" }
```

`GET /scim-deprovisioning` answers the policy in force, `deactivate` when none was set. `PUT /scim-deprovisioning` takes the same document and answers it as it is now; a change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`. Any value other than `deactivate` and `delete`, or another body, is `422` with `request.body_invalid`.

### Email sign-in

The tenant's [email sign-in policy](../architecture/contexts/tenant.md#email-sign-in-policy): whether people may sign in with a code, or with a link, sent to their address.

```json
{ "code": true, "link": false }
```

`GET /email-sign-in` answers the policy in force, both `false` when none was set. `PUT /email-sign-in` takes the same document, both fields required, and answers it as it is now; a change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`. Another body is `422` with `request.body_invalid`.

### Text messages

The tenant's [text message policy](../architecture/contexts/tenant.md#text-message-policy): whether people may add a phone number, sign in with a code texted to it, and use it as a second factor, and the country calling codes a number may have.

```json
{ "phone_numbers": true, "sign_in": false, "second_factor": true, "countries": ["55", "351"] }
```

`GET /text-messages` answers the policy in force, every switch `false` and `countries` empty when none was set. `PUT /text-messages` takes the same document, every field required, and answers it as it is now; a change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`.

| Situation | Status | Code |
|---|---|---|
| `sign_in` or `second_factor` on while `phone_numbers` is off; `phone_numbers` on with no country; more than 50 countries, one given twice, or one that is not a country calling code | `422` | `tenant.settings_invalid` |
| Another body | `422` | `request.body_invalid` |

### The sign-in flow

The tenant's one sign-in flow, which every sign-in, step-up and console step-up of the tenant runs, specified in [editing a tenant's flow](../architecture/contexts/authentication.md#editing-a-tenants-flow); how an administrator uses these routes is [edit the sign-in flow](../guide/people/edit-the-sign-in-flow.md). Reading needs `flows:read`, which the tenant auditor holds; every other route needs `flows:write`.

`GET /flow` answers what is in force, with the tag that publishing, rolling back and report-only require:

```json
{
  "in_force": 4,
  "report_only": { "version": 5, "started_at": "2026-12-05T09:00:00Z", "until": "2026-12-12T09:00:00Z" },
  "latest_publication": { "sequence": 3, "version": 4, "previous_version": 2, "rollback": false,
                          "published_by": "0193f1c2-…", "published_at": "2026-12-04T17:20:00Z" }
}
```

`in_force` is `"built-in"` while the tenant has published nothing, or after a rollback to it; `report_only` and `latest_publication` are `null` when there is none. It carries no count of the records of report-only, so that its tag changes only when what is in force or in report-only does, and not with every sign-in; the count is the summary of [the records](#report-only). `GET /flow/publications` answers every publication in that shape, newest first, `limit` and `cursor` as for [the lists](admin-conventions.md#lists), without filters. `GET /flow/built-in` answers the built-in flow as a document, and `GET /flow/authenticators` what a document may name:

```json
{
  "authenticators": [
    { "kind": "password", "identifies": false, "proves": "knowledge", "resists_phishing": false,
      "used_as": ["step", "option"], "offered": true },
    { "kind": "email_code", "identifies": true, "proves": "knowledge", "resists_phishing": false,
      "used_as": ["alternative"], "offered": false, "why_not": "turned_off_by_the_tenant" }
  ],
  "facts": ["assurance_not_reached", "multi_factor_not_reached", "stronger_assurance_needed", "step_up", "new_device", "trusted_device", "new_address", "new_country", "impossible_travel", "place_unknown"],
  "members": ["application_in", "address_in", "member_of", "all", "any", "not"]
}
```

#### Versions

A version, as `GET /flow/versions/{number}` answers it with its tag:

```json
{
  "number": 5,
  "state": "draft",
  "in_force": false,
  "in_report_only": false,
  "digest": "9c1e…4b07",
  "drafted_from": 4,
  "drafted_by": "0193f1c2-…",
  "drafted_at": "2026-12-05T08:40:00Z",
  "changed_at": "2026-12-05T08:52:00Z",
  "document": { "description": "…", "minimum_assurance": "single_factor", "steps": [ … ], "alternatives": [ … ] }
}
```

The document is the one [the authentication context](../architecture/contexts/authentication.md#editing-a-tenants-flow) specifies. `GET /flow/versions` answers the versions without their document, newest first, a page at a time. `GET /flow/versions/{number}/report` checks the version at the moment it is asked, against the installation and the tenant as they are then, and answers its [report](../architecture/contexts/authentication.md#checking-a-version); it carries no tag, since it is not a version of anything:

```json
{
  "number": 5,
  "digest": "9c1e…4b07",
  "valid": true,
  "problems": [
    { "severity": "warning", "code": "administrators_locked_out", "step": null,
      "message": "2 administrators could not sign in under this version", "people": ["0193f1d4-…", "0193f1d9-…"] }
  ]
}
```

- `POST /flow/versions` takes a document, `{ "document": { … } }`, or what to start from, `{ "from": 4 }` or `{ "from": "built-in" }`, and answers `201` with the version, a draft, recorded as `authentication.flow_version_drafted`. A draft is kept even when its report has errors.
- `PUT /flow/versions/{number}` takes `{ "document": { … } }` and replaces a draft's document. It **requires** `If-Match` with the version's tag, and is recorded as `authentication.flow_version_changed`.
- `DELETE /flow/versions/{number}` removes a draft, with `If-Match` when sent, answers `204`, and is recorded as `authentication.flow_version_removed`.

#### Simulating

`POST /flow/versions/{number}/simulations` takes 1 to 20 cases and answers `200` at once, keeping nothing and sending nothing:

```json
{
  "cases": [
    { "person": { "user_id": "0193f1c2-…" },
      "context": { "application_id": "0193f3a0-…", "address": "198.51.100.7",
                   "acr_values": "urn:hodor:acr:mfa", "step_up": false } },
    { "person": { "means": ["password", "totp", "webauthn"], "groups": [] },
      "context": { "address": "203.0.113.20" } }
  ]
}
```

Simulation accepts `context.signals`, for example `{"new_address":true,"place_unknown":true}`. Omitted signals are false. Simulations use the supplied facts without reading the person's live history. See [sign-in signals](../architecture/contexts/authentication.md#sign-in-signals).

A person is a user of the tenant by `user_id`, or `means` and `groups` with no account: the means are `password`, `totp`, `hotp`, `text_message` (a verified phone number, which a code by text message also needs), `webauthn`, `passkey`, `recovery_code` and `external`. A context may hold `application_id`, `address`, `acr_values`, `max_age`, `step_up`, `carried`, the methods a step-up's session carries, and `alternative`, the one the person uses. What is left out is no application, no address, no level, not a step-up, and the steps rather than an alternative.

```json
{
  "results": [
    { "case": 0,
      "version": { "steps": [ { "key": "identifier", "decision": "performed" },
                              { "key": "password", "decision": "performed" },
                              { "key": "second_factor", "decision": "performed", "options": ["webauthn", "totp"] },
                              { "key": "enrollment", "decision": "passed_over", "because": "condition_false" } ],
                   "alternatives": ["passkey"],
                   "outcome": "completes", "methods": ["password", "webauthn"],
                   "assurance": "phishing_resistant", "acr": "urn:hodor:acr:mfa" },
      "in_force": { "…": "the same shape" },
      "differs": true }
  ]
}
```

`outcome` is `completes` or `cannot_complete`, with `because` `assurance_not_reachable` or `may_not_sign_in`; a step passed over says `because` `condition_false`, `no_means`, `carried` or `not_offered`. Naming a user is recorded as `authentication.flow_simulated`.

#### Publishing and rolling back

- `POST /flow/versions/{number}:publish` takes `{ "digest": "<the digest read>" }` and **requires** `If-Match` with the tag of `GET /flow`. It answers `200` with the flow as it is now, and is recorded as `authentication.flow_published`. The version becomes final and in force for every sign-in that starts after it.
- `POST /flow:rollback` takes `{}`, to put back the version in force before the current publication, or `{ "version": 2 }` or `{ "version": "built-in" }`, and **requires** `If-Match` with the tag of `GET /flow`. It answers `200` with the flow, recorded as `authentication.flow_published` with `rollback` true.

Both run [the check against locking out](../architecture/contexts/authentication.md#administrators-are-never-locked-out), except a rollback to `built-in`.

#### Report-only

- `PUT /flow/report-only` takes `{ "version": 5, "days": 7 }`, `days` 1 to 30 and 7 when left out, and **requires** `If-Match` with the tag of `GET /flow`. It answers `200` with the flow, recorded as `authentication.flow_report_only_started`; the version becomes final.
- `DELETE /flow/report-only` ends it, with the same `If-Match` required, answers `204`, and is recorded as `authentication.flow_report_only_ended` with `stopped`.
- `GET /flow/report-only/results` answers the records of the run in report-only, or of the latest run while they are kept, newest first, a page at a time with `limit` and `cursor`, filtered by `filter[comparison]` and `filter[application_id]`, with the summary of the whole run:

```json
{
  "version": 5,
  "in_force": 4,
  "summary": { "same": 1610, "asks_more": 190, "asks_less": 24, "asks_otherwise": 6, "cannot_complete": 2 },
  "items": [
    { "recorded_at": "2026-12-05T10:02:11Z", "transaction_id": "0193f5…", "user_id": "0193f1d4-…",
      "application_id": "0193f3a0-…", "step_up": false, "ended": "completed",
      "asked": ["password"], "would_ask": ["password", "webauthn"], "would_complete": true,
      "comparison": "asks_more" }
  ],
  "next_cursor": "…"
}
```

| Situation | Status | Code |
|---|---|---|
| A document that breaks a rule of its shape: a member missing or unknown, a requirement, a fact or an assurance that is not one of the words | `422` | `request.body_invalid` |
| A document larger than 32 kibibytes | `413` | `request.body_too_large` |
| Publishing, or putting in report-only, a version whose report has an error. The problem's `errors` lists them | `422` | `authentication.flow_invalid` |
| Changing or removing a version that is final | `409` | `authentication.flow_version_final` |
| Publishing a draft whose digest is not the one given | `409` | `authentication.flow_version_changed` |
| Publishing or rolling back to a version under which no administrator, or not the person publishing, could sign in. The problem names who could not | `422` | `authentication.flow_would_lock_out` |
| A twenty-first draft, or a five hundred and first version | `409` | `authentication.too_many_flow_versions` |
| Starting report-only while a version is in it; ending it when none is | `409` | `authentication.flow_report_only_running`, `authentication.flow_report_only_not_running` |
| Rolling back when nothing was in force before, or to a version that was never in force | `409` | `authentication.flow_nothing_to_roll_back` |
| A simulation with no case or more than 20, a user or an application of another tenant or of none, an address that is not one, a level the tenant does not have | `422` | `authentication.flow_simulation_invalid` |
| No such version in this tenant | `404` | `authentication.flow_version_not_found` |
| The flow changed since its tag was read, or the draft since its tag was read | `412` | `request.precondition_failed` |

### The tenant's policies for people

Four of the tenant's settings that apply to its people are documents of their own, each read with its tag and replaced whole: `PUT` takes the same document, every member required, answers it as it is now, and is recorded as `tenant.settings_changed` with the administrator as the actor. A document that breaks a rule of [the tenant's settings](../architecture/contexts/tenant.md#settings) is `422` with `tenant.settings_invalid`, its message naming the rule; another body is `422` with `request.body_invalid`.

| Document | What it holds | Default | Applies to |
|---|---|---|---|
| `/password-policy` | `{ "min_length": 12, "max_length": 128, "history_depth": 5 }`: the fewest and most characters of a password, 8 to 128 and the minimum to 1024, and how many previous passwords cannot be used again, 0 to 24. Breached passwords are under [their own document](#breached-passwords) | 12, 128, 5 | Passwords given after it |
| `/session-limit` | `{ "maximum": null, "when_reached": "end_oldest" }`. Use an integer from 1 to 100 or null for unlimited. Choose `end_oldest` or `refuse_new`. Changes apply at the next sign-in. See [concurrent sessions](../architecture/contexts/session.md#concurrent-sessions). |
| `/session-policy` | `{ "idle_timeout_seconds": 1800, "absolute_timeout_seconds": 43200 }`: seconds of inactivity after which a session ends, from 60 to the absolute timeout, and seconds after which it ends whatever happens, up to 30 days | 30 minutes, 12 hours | Sessions that start after it |
| `/second-factor-policy` | `{ "second_factor": "required" }` or `"not_required"`: whether every sign-in must prove a second factor | `not_required` | Every sign-in, those in progress included |
| `/registration-policy` | `{ "registration": "open" }` or `"closed"`: whether anyone may register | `closed` | Requests that arrive after it |

### Administrators' sessions

The tenant's [administrator session policy](../architecture/contexts/tenant.md#administrator-session-policy): how long an [administrator session](../architecture/admin-console.md#administrator-sessions) of the console lasts without activity, and whether administrators must sign in with a security key or a passkey ([Decision 0115](../decisions/0115-administrators-sessions.md)).

```json
{ "idle_minutes": 15, "phishing_resistant_required": false }
```

| Member | Meaning | Default |
|---|---|---|
| `idle_minutes` | Minutes without a request of the console after which an administrator session ends, from 5 to 15. Its 12 hours are fixed | 15 |
| `phishing_resistant_required` | Whether an administrator session starts only on a session whose assurance is phishing-resistant: an administrator signs in with a security key or a passkey, or adds one before using the console | `false` |

`GET /administrator-sessions` answers the policy in force, with its tag. `PUT /administrator-sessions` takes the same document, both members required, and answers it as it is now; it applies from the next request of the console, to administrator sessions already in force too, and is recorded as `tenant.settings_changed`. An `idle_minutes` outside 5 to 15 is `422` with `tenant.settings_invalid`; another body is `422` with `request.body_invalid`. Through the console, changing it needs [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

### Break-glass accounts

A tenant marks the persons it keeps for the day every other way in has failed, its [break-glass accounts](../architecture/admin-console.md#break-glass-accounts), and every use of one is then recorded and reported ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md)). `PUT /users/{user_id}/break-glass` marks a person, with the reason the tenant keeps the account:

```json
{ "reason": "Sealed in the safe of the security office; for when the identity provider is down" }
```

It answers the mark, `200`:

```json
{
  "user_id": "0193f1c2-…",
  "name": "emergency-1@example.com",
  "reason": "Sealed in the safe of the security office; for when the identity provider is down",
  "marked_at": "2026-12-04T10:00:00Z",
  "marked_by": { "kind": "user", "id": "0193f0aa-…" },
  "uses": 0,
  "first_used_at": null,
  "last_used_at": null
}
```

`name` is the person's primary address, or their username, or `null`. `uses` counts the sign-ins, step-ups and access tokens of `hodor-cli admin bootstrap` of the account since it was marked, and `first_used_at` and `last_used_at` say when; each use is recorded as `identity.break_glass_account_used`, and while `uses` is above zero [the posture](#the-security-posture) reports the account with the check `break_glass_account_used`. Marking an account that is already marked marks it again, with the reason given: its count goes back to zero and the finding ends. That is what a tenant does after a use, once it has changed the account's credentials and sealed them again.

`GET /users/{user_id}/break-glass` reads the mark, with its tag; `DELETE /users/{user_id}/break-glass` takes it away and answers `204`. `GET /break-glass-accounts` answers `{ "items": [ … ] }`, every mark of the tenant, oldest first, with no pages. Marking is recorded as `identity.break_glass_account_marked`, with the reason, and taking it away as `identity.break_glass_account_unmarked`. Through the console, the three changes need [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| No person of the tenant has the identifier | `404` | `identity.user_not_found` |
| The person is not marked, on a read or a removal | `404` | `identity.break_glass_account_not_found` |
| The user is a service account or an agent | `422` | `identity.break_glass_account_not_a_person` |
| The reason is empty or longer than 500 characters | `422` | `identity.break_glass_reason_invalid` |
| The tenant already marks ten persons | `409` | `identity.break_glass_accounts_too_many` |

### Support grants

A platform administrator reads a tenant's data only through a [support grant](../architecture/admin-console.md#support-grants) the tenant approved: for a reason, a time and permissions that only read ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md)). The grant is a resource of the tenant it reaches, which sees every one asked of it, answers it and ends it.

```json
{
  "id": "0193f3a0-…",
  "state": "active",
  "requested_by": { "id": "0193a0f1-…", "name": "support@hodor.example" },
  "reason": "Ticket 4512: ana@example.com cannot sign in since Tuesday",
  "scope": ["audit:read", "users:read"],
  "minutes": 60,
  "requested_at": "2026-12-04T10:00:00Z",
  "answered_by": { "kind": "user", "id": "0193f0aa-…" },
  "answered_at": "2026-12-04T10:05:00Z",
  "expires_at": "2026-12-04T11:05:00Z",
  "ended_by": null,
  "ended_at": null
}
```

| Member | Meaning |
|---|---|
| `state` | `requested`, waiting for an answer; `active`, approved and in force; `denied`; `ended`, by the tenant or the platform; or `expired`, its time passed |
| `requested_by` | The platform administrator who asked, by their identifier in the system tenant and their primary address there when they asked. Only they may read through it |
| `reason`, `scope`, `minutes` | What was asked: why, which permissions, and for how long once approved |
| `answered_by`, `answered_at` | Who approved or denied it, and when; `null` until then |
| `expires_at` | When a request expires unanswered, 24 hours after it was asked, or when an approved grant ends, `minutes` after its approval; `null` once denied or ended |
| `ended_by`, `ended_at` | Who ended it, written as the actor of an audit record, and when; `null` unless it was ended |

`GET /support-grants` answers `{ "items": [ … ] }`, the 100 grants asked most recently, newest first; older ones are in the audit log. `GET /support-grants/{grant_id}` reads one, with its tag. `POST /support-grants/{grant_id}:approve` approves a grant whose state is `requested`, as it was asked: it is in force from now for its minutes. `:deny` refuses it, and `:end` ends a grant that is `requested` or `active` at once; the next read through it is refused. Each answers the grant as it is now, and is recorded in the tenant's audit log as `tenant.support_grant_approved`, `tenant.support_grant_denied` and `tenant.support_grant_ended`. Through the console, approving needs [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| The tenant has no grant with the identifier | `404` | `tenant.support_grant_not_found` |
| Approving or denying a grant that is not `requested`, or ending one that is neither `requested` nor `active` | `409` | `tenant.support_grant_invalid_transition` |

#### Asking for a support grant

From the system tenant, a platform administrator who holds `support-grants:write` asks another tenant for a grant, `POST /tenants/{slug}/support-grants`:

```json
{
  "reason": "Ticket 4512: ana@example.com cannot sign in since Tuesday",
  "scope": ["users:read", "audit:read"],
  "minutes": 60
}
```

| Member | Rule |
|---|---|
| `reason` | 1 to 1000 characters, what the tenant reads before answering |
| `scope` | 1 to 22 permissions, each one the tenant auditor role holds but `tenants:read` and `support-grants:read`: `users:read`, `sessions:read`, `audit:read`, `identity-providers:read`, `keys:read`, `applications:read`, `assurance-levels:read`, `credentials:read`, `decisions:read`, `roles:read`, `bindings:read`, `policies:read`, `groups:read`, `organizations:read`, `workloads:read`, `webhooks:read`, `access-entries:read`, `certificate-authority:read`, `domains:read`, `branding:read` and `flows:read`. Answered sorted, each once |
| `minutes` | 15 to 480: how long the grant lasts once approved |

The answer is `201` with the grant, `requested`; the grant is written in the tenant, and `tenant.support_grant_requested` recorded in the tenant's audit log, with the platform administrator as the actor, by their identifier in the system tenant. `GET /tenants/{slug}/support-grants` and `GET /tenants/{slug}/support-grants/{grant_id}` read the grants asked of the tenant as the tenant reads them. `POST /tenants/{slug}/support-grants/{grant_id}:withdraw` ends a grant that is `requested` or `active`, recorded as `tenant.support_grant_ended`. These routes are served only under `/tenants/system/api/v1/administration`, as [the deletion of a tenant](#tenants) is.

| Situation | Status | Code |
|---|---|---|
| No tenant has the slug | `404` | `tenant.not_found` |
| The slug is `system` | `409` | `tenant.system_tenant_protected` |
| The tenant is not active | `409` | `tenant.not_active` |
| A reason, a scope or a number of minutes that breaks its rule | `422` | `tenant.support_grant_reason_invalid`, `tenant.support_grant_scope_invalid`, `tenant.support_grant_minutes_invalid` |
| The tenant has no grant with the identifier | `404` | `tenant.support_grant_not_found` |
| Withdrawing a grant that is neither `requested` nor `active` | `409` | `tenant.support_grant_invalid_transition` |

#### Reading through a support grant

The platform administrator reads at the tenant's own address and paths, with their access token of the system tenant and the grant's identifier:

```
GET /tenants/acme/api/v1/administration/users/0193f1c2-…
Authorization: Bearer hodor_at_9e41…
Hodor-Support-Grant: 0193f3a0-…
```

With `Hodor-Support-Grant`, a request is answered only if all of these hold, checked in this order:

1. **The token is good in the system tenant**, which the server finds in its directory and never takes from the request: well formed, known there, not expired, not revoked, and its person may sign in. An API key is never good here.
2. **Its person may use grants**: they hold `support-grants:write` in the system tenant.
3. **The grant is in force here**: the tenant of the path has a grant with that identifier, asked by this same person, whose state is `active`.
4. **The operation is one the grant allows**: a `GET`, whose permission is in the grant's scope, and which is not one of [the operations that need a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in), such as exporting the audit log.

| Failing | Status | Code |
|---|---|---|
| 1 | `401`, with `WWW-Authenticate: Bearer` | `admin.not_authenticated` |
| 2 or 4 | `403` | `admin.forbidden` |
| 3 | `403` | `admin.support_grant_not_in_force`, the same whether the grant does not exist in this tenant, is another person's, waits for an answer, or was denied, ended or expired |

A request that passes is recorded in the tenant's audit log as `tenant.support_grant_used`, with the grant, the operation and the path, before it is answered; if the record cannot be written, the request is answered `500` with `admin.support_read_not_recorded` and nothing is read. The answer is the one the tenant's own administrator would get.

### Breached passwords

The tenant's [password policy](../architecture/contexts/tenant.md#password-policy) on [passwords found in breach lists](../architecture/contexts/credential.md#passwords-found-in-breach-lists): whether a new password found in the list is refused, and, when the list cannot be read, whether a new password is refused or allowed.

```json
{ "reject": true, "when_unreachable": "allow" }
```

`GET /breached-passwords` answers the policy in force, `true` and `allow` when none was set. `PUT /breached-passwords` takes the same document, both fields required, and answers it as it is now; a change applies to passwords given after it, and is recorded as `tenant.settings_changed`. `when_unreachable` is `allow` or `refuse`; another value, or another body, is `422` with `request.body_invalid`.

### Pushed authorization requests

The tenant's [pushed authorization request policy](../architecture/contexts/tenant.md#pushed-authorization-request-policy): how long a request a client [pushes](../architecture/contexts/oauth.md#pushed-authorization-requests) waits for its browser, in seconds, and whether every client of the tenant must push its requests.

```json
{ "lifetime_seconds": 60, "required": false }
```

`GET /pushed-authorization-requests` answers the policy in force, `60` and `false` when none was set. `PUT /pushed-authorization-requests` takes the same document, both fields required, and answers it as it is now; a change applies to requests pushed or sent after it, and is recorded as `tenant.settings_changed`. A life outside 10 to 600 seconds is `422` with `tenant.settings_invalid`; another body is `422` with `request.body_invalid`.

### DPoP

The tenant's [DPoP policy](../architecture/contexts/tenant.md#dpop-policy): whether every [DPoP](../architecture/contexts/oauth.md#dpop) proof sent to the tenant must carry a [nonce](../architecture/contexts/oauth.md#dpop) Hodor gave.

```json
{ "nonces_required": false }
```

`GET /dpop` answers the policy in force, `false` when none was set. `PUT /dpop` takes the same document, the field required, and answers it as it is now; a change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`. Another body is `422` with `request.body_invalid`.

### Session management

The tenant's [session management policy](../architecture/contexts/tenant.md#session-management-policy): whether it offers [session management](../architecture/contexts/oauth.md#session-management), `session_state` and the `check_session_iframe`, to its clients' pages.

```json
{ "enabled": false }
```

`GET /session-management` answers the policy in force, `false` when none was set. `PUT /session-management` takes the same document, the field required, and answers it as it is now; a change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`. Another body is `422` with `request.body_invalid`.

### Backchannel authentication

The tenant's [backchannel authentication policy](../architecture/contexts/tenant.md#backchannel-authentication-policy): whether the tenant offers [client-initiated backchannel authentication](../architecture/contexts/oauth.md#client-initiated-backchannel-authentication), how long a request lives at most, in seconds, how long a client waits between two polls, in seconds, the least an approval must reach, whether the person is sent a message by email, and the most an authentication device service may vouch for, `null` for none.

```json
{
  "enabled": false,
  "lifetime_seconds": 120,
  "interval_seconds": 5,
  "approval_assurance": "multi_factor",
  "email": false,
  "device_service_assurance": null
}
```

`GET /backchannel-authentication` answers the policy in force, off, `120`, `5`, `multi_factor`, `false` and `null` when none was set. `PUT /backchannel-authentication` takes the same document, `enabled`, `lifetime_seconds` and `interval_seconds` required and the three others taking the values above when left out, and answers it as it is now; a change applies to requests that arrive after it and to approvals given after it, and is recorded as `tenant.settings_changed`. A life outside 10 to 600 seconds, or an interval outside 5 to 60, is `422` with `tenant.settings_invalid`; an assurance other than `single_factor`, `multi_factor` and `phishing_resistant`, or another body, is `422` with `request.body_invalid`. Both need the permissions of clients, `applications:read` and `applications:write`.

### Request limits

The tenant's [request limit policy](../architecture/contexts/tenant.md#request-limit-policy): its own bounds on the requests of its [limited endpoints](../architecture/contexts/tenant.md#limited-endpoints-and-their-ceilings), each a count of requests a minute for one limited endpoint and one bound, `tenant`, `client` or `address`. The bound in force is the lower of the tenant's and the installation's ceiling.

```json
{
  "limits": [
    { "endpoint": "token", "bound": "address", "per_minute": 100 }
  ],
  "in_force": [
    { "endpoint": "token", "bound": "tenant", "per_minute": 30000, "ceiling": 30000 },
    { "endpoint": "token", "bound": "client", "per_minute": 3000, "ceiling": 3000 },
    { "endpoint": "token", "bound": "address", "per_minute": 100, "ceiling": 600 }
  ]
}
```

`GET /request-limits` answers the tenant's own bounds, `limits`, empty when none was set, and `in_force`, every bound of every limited endpoint in the order of [the table of limited endpoints](../architecture/contexts/tenant.md#limited-endpoints-and-their-ceilings), tenant, client then address, with the count in force and the installation's ceiling (shortened above to the token endpoint). `PUT /request-limits` takes `limits`, required, and replaces the tenant's own bounds with it; `in_force`, when sent back, is not read. It answers as `GET` does. A change applies to requests that arrive after it, and is recorded as `tenant.settings_changed`. A tenant's bound above the ceiling is kept, and the ceiling is in force while it is lower.

| Situation | Status | Code |
|---|---|---|
| A count outside 1 to 1,000,000, a bound the endpoint does not have (`client` for `authorization_api`, `interaction`, `identity_provider`, `device_verification` and `text_message`), or one endpoint and bound given twice | `422` | `tenant.settings_invalid` |
| An endpoint or a bound that is not one of the names, or another body | `422` | `request.body_invalid` |

### Retention

The tenant's [retention policy](../architecture/contexts/tenant.md#retention-policy): how long it keeps its audit records and its ended sessions.

```json
{ "audit_records_days": 365, "sessions_days": null, "account_deletion_grace_days": 14 }
```

The optional `sign_in_history_days` sets the retention of sign-in history independently of session expiry. Send 1 to 3650 days, omit it to preserve the setting, or send `null` to use the installation default of 90 days. The response omits this field when the tenant follows the installation.

`GET /retention` answers the policy in force: `audit_records_days`, `null` when records are kept forever, the default; `sessions_days`, `null` when the installation's retention of `sessions` applies, the default; and `account_deletion_grace_days`, how many days an account is kept after its person [asked for its deletion](../architecture/contexts/identity.md#deletion-asked-by-the-person), 14 by default. `PUT /retention` takes the same document, the first two fields required and `account_deletion_grace_days` optional, kept as it is when left out, and answers it as it is now. A change is recorded as `tenant.settings_changed`. The worker applies it at its next pass: the oldest audit records are removed from the start of the chain, with [an anchor](../architecture/contexts/audit.md#retention-and-the-anchor) recorded where it cuts, and ended sessions past it are removed by the cleanup of `sessions`.

| Situation | Status | Code |
|---|---|---|
| `audit_records_days` outside 30 to 3650, `sessions_days` outside 0 to 3650, `sign_in_history_days` outside 1 to 3650, or `account_deletion_grace_days` outside 0 to 30 | `422` | `tenant.settings_invalid` |
| Another body | `422` | `request.body_invalid` |

The record of decisions keeps its own retention, 1 to 400 days, in [the settings of the record of decisions](#the-record-of-decisions).

### Backchannel authentication requests

What the tenant's [authentication device service](../architecture/contexts/oauth.md#through-an-authentication-device-service) calls to report a person's answer to a backchannel authentication request, the webhook `oauth.backchannel_authentication_requested` having told it of the request. Each operation needs `backchannel-authentication:answer`, which the tenant administrator holds, and so does the built-in role `authentication_device_service`, which holds nothing else: the role of the service account whose SPIFFE client requests the scope `backchannel-authentication:answer` ([Decision 0100](../decisions/0100-approving-a-backchannel-authentication-request.md)). A request is answered as:

```json
{
  "id": "0193f3a1-…",
  "client_id": "0193f1d0-…",
  "application": "Call centre",
  "user_id": "0193f1c2-…",
  "scopes": ["openid", "profile"],
  "binding_message": "Call 4471",
  "acr_values": null,
  "authorization_details": null,
  "status": "pending",
  "expires_at": "2026-12-03T14:05:00Z"
}
```

`application` is the client's application's name, or a registered client's own name. `binding_message` and `acr_values` are `null` when the request has none; so is `authorization_details` (Issue-197), otherwise the details as the client sent them and as [the consent page reads them](interaction-api.md#what-the-request-asks-for), for the service to show the person in its own application. `status` is `pending`, `approved` or `denied`. Nothing answers the hint the client named the person with or `auth_req_id`, which Hodor does not keep.

`GET /users/{user_id}/backchannel-authentication-requests` answers `{ "items": [ … ] }`: the requests waiting for the person, pending and not expired, newest first. A user who is not of the tenant has none.

`POST /backchannel-authentication-requests/{request_id}:approve` takes `{ "user_id": "0193f1c2-…", "assurance": "multi_factor" }`, both required: the person the request names, and the assurance the service vouches the person reached, `single_factor`, `multi_factor` or `phishing_resistant`. It must be no more than the tenant's device service assurance, and at least the [level of the approval](../architecture/contexts/oauth.md#the-level-of-an-approval). The answer is `200` with the request, approved; the client's next poll gets the tokens. `POST /backchannel-authentication-requests/{request_id}:deny` takes `{ "user_id": "0193f1c2-…" }` and answers `200` with the request, denied; denying is allowed whatever the tenant's bound.

| Situation | Status | Code |
|---|---|---|
| A request that is not pending, has expired, names another person, is of another tenant or does not exist, alike | `409` | `oauth.backchannel_request_not_waiting` |
| An approval while the tenant lets no service vouch, or that claims more than it lets | `422` | `oauth.backchannel_assurance_not_allowed` |
| An approval that claims less than the level of the approval | `422` | `oauth.backchannel_assurance_unmet` |
| A body that is not that document, or an assurance that is not one of the three | `422` | `request.body_invalid` |

Each answer is recorded as `oauth.backchannel_authentication_approved` or `…_denied` with `through` `device_service`, the service account as the actor.

### The record of decisions

The settings of [the record of decisions](../architecture/contexts/authorization.md#the-record-of-decisions):

```json
{
  "mode": "sampled",
  "allow_sample_percent": 10,
  "masks": ["subject.attributes.email", "resource.attributes.*"],
  "retention_days": 30
}
```

`GET /decision-log` answers the settings in force, the defaults when none were set. `PUT /decision-log` replaces them all and answers them as they are now. `allow_sample_percent` is given with `sampled` and only then. A change applies to decisions made after it, and is recorded as `authorization.decision_log_changed`.

| Situation | Status | Code |
|---|---|---|
| A share outside 1 to 99, a share without `sampled` or `sampled` without one, more than 32 masks, a mask that is not one of the paths the record accepts, or a retention outside 1 to 400 days | `422` | `authorization.decision_log_invalid` |
| A mode other than `full`, `sampled`, `deny_only` and `off`, or a body that is not that document | `422` | `request.body_invalid` |

`GET /decisions?from=…&to=…&effect=deny&namespace=…&subject_kind=user&subject_id=…&limit=50&cursor=…` answers the tenant's records newest first. Every filter is optional; `from` and `to` are RFC 3339 times, `from` included and `to` excluded. The cursor continues after the last record of the page.

```json
{
  "items": [
    {
      "decision_id": "0193f2a0-…",
      "namespace": "https://api.example.com",
      "subject": { "kind": "user", "id": "0193f1c4-…" },
      "action": "read",
      "resource": { "type": "document", "id": "42" },
      "effect": "deny",
      "reason": "no_matching_role",
      "engine": "native",
      "policy_version": "7",
      "decided_at": "2026-11-23T03:10:11.482913Z",
      "duration_microseconds": 412,
      "input": { "subject": { "attributes": { "status": "active" } }, "resource": { "attributes": {} } },
      "masked": ["subject.attributes.email"]
    }
  ],
  "next_cursor": "…"
}
```

A filter that cannot be read is answered `422` with `request.query_invalid`.

### Roles and their permissions

Specified in [native role-based access control](../architecture/contexts/authorization.md#native-role-based-access-control). A resource server is named in the path by its identifier; its audience is the namespace of its permissions and roles. `hodor:admin` cannot be reached through these routes: Hodor's own roles are built in.

`PUT /resource-servers/{resource_server_id}/permissions/{permission}` takes `{ "description": "Read a document" }` and answers the permission. `{permission}` is `resource:action`, such as `document:read`.

`PUT /resource-servers/{resource_server_id}/roles/{role}` takes the whole role and answers it:

```json
{
  "description": "Edits documents during office hours",
  "permissions": [
    { "name": "document:read" },
    { "name": "document:write", "condition": "context.time.matches('T(0[89]|1[0-7]):')" }
  ],
  "includes": [{ "namespace": "https://api.example.com", "name": "reader" }]
}
```

An included role of the same resource server makes a hierarchy, one of another a composite. A condition is checked when the role is saved: one that does not compile answers `authorization.condition_invalid`, one that is too costly `authorization.condition_too_costly`, both `422` with the permission in the detail.

`POST /role-assignments` gives a role; `POST /role-assignments:revoke` takes the same body without the times and takes it away:

```json
{
  "principal": { "kind": "client", "id": "0193f1c4-…" },
  "role": { "namespace": "https://api.example.com", "name": "editor" },
  "application_id": "0193f0aa-…",
  "valid_from": "2026-12-01T00:00:00Z",
  "valid_until": "2027-01-01T00:00:00Z"
}
```

`principal.kind` is `user`, `client` or `group`. In place of `application_id`, `organization_id` scopes the assignment to an organization; giving both is refused with `authorization.scope_invalid`. Without either the role applies to the whole tenant. `GET /groups/{group_id}/role-assignments` lists the roles a group holds, under `roles:read`. Revoking a role that was not held answers `404` with `authorization.assignment_not_found`.

| Situation | Status | Code |
|---|---|---|
| No resource server of that identifier | `404` | `oauth.resource_server_not_found` |
| A permission or role name that is not one | `422` | `authorization.permission_invalid`, `authorization.role_name_invalid` |
| A role that includes a role leading back to it | `422` | `authorization.role_cycle` |
| A role that holds a permission its resource server does not declare | `422` | `authorization.permission_not_declared` |
| Removing a role another role includes | `409` | `authorization.role_in_use` |
| Giving a role that does not exist | `422` | `authorization.role_not_found` |

### Access control lists

Specified in [access control lists](../architecture/contexts/authorization.md#access-control-lists). The resource server is named in the path by its identifier; its audience is the namespace of the entry. An entry is answered as:

```json
{
  "id": "0193f3a1-…",
  "namespace": "https://api.example.com",
  "permission": "document:read",
  "resource_kind": "document",
  "resource_id": "d-42",
  "principal": { "kind": "group", "id": "0193f2a0-…" },
  "granted_at": "2026-11-24T14:03:11Z"
}
```

`POST /resource-servers/{resource_server_id}/access-entries` takes `{ "permission": "document:read", "resource_id": "d-42", "principal": { "kind": "group", "id": "0193f2a0-…" } }` and answers `201` with the new entry. When the principal already has that permission on that resource, it answers `200` with the entry that exists, and nothing changes. `principal.kind` is `user`, `client` or `group`; a service account or an agent is a `user`. The principal must be of the tenant, as for [a role assignment](#roles-and-their-permissions).

`GET /resource-servers/{resource_server_id}/access-entries` answers `{ "items": [ … ], "next_cursor": … }`, oldest first, a page at a time with `limit` and `cursor`. The query may also hold `resource_kind`, `resource_id`, and `principal_kind` with `principal_id`, each narrowing the list. `DELETE /access-entries/{entry_id}` answers `204`.

| Situation | Status | Code |
|---|---|---|
| No resource server of that identifier | `404` | `oauth.resource_server_not_found` |
| No entry of that identifier in the tenant | `404` | `authorization.access_entry_not_found` |
| A principal that is not of the tenant | `404` | `identity.user_not_found`, `oauth.client_not_found`, `identity.group_not_found` |
| A permission that is not one, or that the resource server does not declare | `422` | `authorization.permission_invalid`, `authorization.permission_not_declared` |
| A resource identifier that is empty, longer than 255 characters or holds a control character | `422` | `authorization.resource_invalid` |
| A principal kind that is not one of the three | `422` | `authorization.principal_kind_invalid` |
| A query whose principal has a kind without an identifier, or the other way round, or a cursor this interface did not give | `422` | `request.query_invalid` |

What an administrator does here is in the audit log, through [the events of access control lists](../architecture/contexts/authorization.md#events-of-access-control-lists).

### Bindings

`PUT /resource-servers/{resource_server_id}/binding` takes and answers [a binding](../architecture/contexts/authorization.md#bindings):

```json
{
  "engine": "native",
  "time_limit_milliseconds": 200,
  "sensitive": false,
  "fail_open_actions": [],
  "trust_asserted": false
}
```

The engine is `native` or `open_policy_agent`. An action that fails open is allowed when the engine fails, and is recorded each time: the console asks for it to be confirmed. An unknown engine answers `422` with `authorization.unknown_engine`.

### Policies for Open Policy Agent

Specified in [the policy lifecycle](../architecture/contexts/authorization.md#the-policy-lifecycle). Versions written through these routes are the tenant's own, and run only in an instance of the tenant's own.

`POST /policy-versions` takes the files of a version, each with its path in the tenant's tree and its text:

```json
{ "files": [{ "path": "resource_servers/r…/policy.rego", "contents": "package hodor.tenants.t….resource_servers.r…\n…" }] }
```

`:validate` and `:test` answer at once with the version waiting; the worker checks it, and the version's `state` and `report` say how it went. `POST /policy-versions/{number}/simulations` takes `{ "resource_server_id": "…", "inputs": [ … ] }`, at most 100 inputs, and answers the simulation waiting; `GET /policy-simulations/{simulation_id}` answers its results once the worker has run it.

**Publishing and rolling back are not routes.** A published bundle is signed with the installation's bundle signing key, which only `hodor-cli policy publish` and `hodor-cli policy rollback` hold: the server never holds it ([the bundles](../architecture/contexts/authorization.md#bundles), [Decision 0118](../decisions/0118-the-console-catalog-of-operations.md)). `GET /policy-status` shows what was published and, per instance that should run it, whether it does.

Registering and disabling Open Policy Agent instances is likewise the operator's, with `hodor-cli policy-agent instance`: an instance may serve every tenant.

### Groups

Specified in [groups](../architecture/contexts/identity.md#groups). A group is answered as:

```json
{ "id": "0193f2a0-…", "name": "finance", "description": "Who pays the bills", "created_at": "…", "updated_at": "…" }
```

`POST /groups` and `PATCH /groups/{group_id}` take `{ "name": "…", "description": "…" }`; `PATCH` replaces both, and a missing description removes it. A member is named as `{ "kind": "user", "id": "…" }` or `{ "kind": "group", "id": "…" }`, in the body of `POST /groups/{group_id}/members` and `POST /groups/{group_id}/members:remove`, and in the list of members. `GET /users/{user_id}/groups` answers `{ "items": [{ "id": "…", "direct": true }] }`, where `direct` says the user is a member of that group and not only through another.

| Situation | Status | Code |
|---|---|---|
| No group of that identifier | `404` | `identity.group_not_found` |
| A member that is not a user or a group of the tenant, or a Deleted user | `404` | `identity.user_not_found`, `identity.group_not_found` |
| A name another group has | `409` | `identity.group_name_taken` |
| A group that would be inside itself, or deeper than the tenant allows | `409` | `identity.group_cycle`, `identity.group_nesting_too_deep` |
| A name or a description that breaks a rule | `422` | `identity.group_name_invalid`, `identity.group_description_invalid` |

### Organizations

Specified in [organizations](../architecture/contexts/identity.md#organizations). An organization is answered as a group is; the read of one organization also carries its `logo`, `null` or as [the brand's](#the-brand). A unit:

```json
{ "id": "0193f2b1-…", "parent_id": null, "name": "Engineering", "kind": "department", "created_at": "…", "updated_at": "…" }
```

`POST /organizations/{organization_id}/units` takes `{ "parent_id": null, "name": "…", "kind": "unit" }`, and `PUT /organizations/{organization_id}/units/{unit_id}` the same, replacing all three: a new `parent_id` moves the unit and what is below it.

`PUT /organizations/{organization_id}/members/{user_id}` takes `{ "unit_ids": ["…"] }`. It makes the user a member with those units, or replaces the units of a member, and answers the membership: `{ "user_id": "…", "unit_ids": ["…"], "added_at": "…" }`.

`POST /organizations/{organization_id}/invitations` takes `{ "email": "ana@example.com", "unit_ids": [], "locale": "pt-BR" }`, sends the message, and answers `202` with nothing in it: the link is in the message only. `GET` on the same path lists pending invitations as `{ "id": "…", "email": "…", "unit_ids": [], "created_at": "…", "expires_at": "…" }`. The address is shown to an administrator, who typed it.

| Situation | Status | Code |
|---|---|---|
| No organization, unit or member of that identifier | `404` | `identity.organization_not_found`, `identity.unit_not_found`, `identity.membership_not_found` |
| No pending invitation of that identifier | `404` | `identity.invitation_invalid` |
| A user that is not one of the tenant, or a Deleted user | `404` | `identity.user_not_found` |
| A name another organization, or a unit with the same parent, has | `409` | `identity.organization_name_taken`, `identity.unit_name_taken` |
| A unit put under itself, or past ten levels | `409` | `identity.unit_cycle`, `identity.unit_tree_too_deep` |
| A unit with units below it | `409` | `identity.unit_not_empty` |
| A name, a description, a kind or an address that breaks a rule | `422` | `identity.organization_name_invalid`, `identity.group_description_invalid`, `identity.unit_kind_invalid`, `identity.email_invalid` |

### Service accounts and agents

Specified in [service accounts and agents](../architecture/contexts/identity.md#service-accounts-and-agents). Both are answered alike, each under its own path; an identifier of the other kind, of a person or of a deleted workload is `404` there. A service account:

```json
{
  "id": "0193f2c0-…",
  "kind": "service_account",
  "name": "Nightly billing export",
  "status": "active",
  "owners": ["0193f1c2-…"],
  "created_at": "2026-11-24T14:03:11Z",
  "updated_at": "2026-11-24T14:03:11Z"
}
```

`status` is `active` or `disabled`. `owners` are the identifiers of the people responsible for it, in the order they became owners.

`POST /service-accounts` and `POST /agents` take `{ "name": "Nightly billing export", "owners": ["0193f1c2-…"] }`, both required, and answer `201` with it, active. `PATCH` takes `name`, `owners` or both; `owners` replaces the whole list. `:disable` and `:enable` take no body and answer `200` with it. `DELETE` answers `204`. `GET /service-accounts` and `GET /agents` answer `{ "items": [ … ], "next_cursor": … }`, oldest first, a page at a time as users are.

A workload holds roles and is in groups as a user is: `GET /users/{user_id}/role-assignments`, `POST /role-assignments` with `{ "principal": { "kind": "user", "id": "…" } }`, and `POST /groups/{group_id}/members` name it by its identifier. Its credentials are clients of an application, created with `principal` ([applications, clients and resource servers](#applications-clients-and-resource-servers)).

| Situation | Status | Code |
|---|---|---|
| No workload of that kind and identifier, or a deleted one | `404` | `identity.workload_not_found` |
| An owner that is not a user of the tenant, or a Deleted one | `404` | `identity.user_not_found` |
| An owner that is not a person | `422` | `identity.workload_owner_invalid` |
| No owner, or more than 10 | `422` | `identity.workload_owner_required`, `identity.too_many_workload_owners` |
| A name that is empty or longer than 200 characters | `422` | `identity.display_name_invalid` |
| Someone else changed it at the same moment | `409` | `identity.user_modified_concurrently` |

What an administrator does here is in the audit log, through [the events of the identity context](../architecture/contexts/identity.md#events), and the tokens that disabling or deleting revoked through `oauth.access_token_revoked`.
### Webhooks

Specified in [the webhooks context](../architecture/contexts/webhooks.md). An endpoint is answered as:

```json
{
  "id": "0193f2c4-…",
  "url": "https://hooks.example.com/hodor",
  "description": "Our directory",
  "event_types": ["identity.user_created", "session.revoked"],
  "secrets": [{ "created_at": "…", "expires_at": null }, { "created_at": "…", "expires_at": "…" }],
  "created_at": "…",
  "updated_at": "…"
}
```

`secrets` says which secrets sign now, newest first, and until when; never the secrets themselves. `POST /webhook-endpoints` takes `{ "url": "…", "description": "…", "event_types": ["…"] }` and answers `201` with `{ "endpoint": { … }, "secret": "whsec_…" }`. `POST /webhook-endpoints/{endpoint_id}:rotate-secret` takes `{ "overlap_hours": 24 }`, or no body for the default of 24, and answers the same shape with the new secret. These two answers are the only places a secret is ever shown, and they carry `Cache-Control: no-store`. `PUT /webhook-endpoints/{endpoint_id}/subscriptions` takes `{ "event_types": ["…"] }` and answers the endpoint. `GET /webhook-event-types` answers `{ "items": ["identity.user_created", …] }`, the catalog.

`GET /webhook-deliveries` takes `endpoint_id` and `status` (`pending`, `delivered` or `set_aside`) in its query, besides `limit` and `cursor`. A delivery is answered without its body:

```json
{
  "id": "0193f2d0-…",
  "endpoint_id": "0193f2c4-…",
  "event_id": "0193f2cf-…",
  "event_type": "session.started",
  "status": "set_aside",
  "attempts": 8,
  "next_attempt_at": null,
  "last_response_status": 503,
  "last_error": "the endpoint answered 503",
  "created_at": "…",
  "finished_at": "…"
}
```

`next_attempt_at` is set only while a delivery is pending. `POST /webhook-deliveries/{delivery_id}:redeliver` puts a set-aside delivery back to pending, due at once, and answers it.

| Situation | Status | Code |
|---|---|---|
| No endpoint or delivery of that identifier | `404` | `webhooks.endpoint_not_found`, `webhooks.delivery_not_found` |
| A twenty-first endpoint | `409` | `webhooks.too_many_endpoints` |
| Delivering again a delivery that is not set aside | `409` | `webhooks.delivery_not_set_aside` |
| The endpoint changed while it was being changed | `409` | `webhooks.endpoint_changed` |
| An address that is not HTTPS, cannot be read, or is too long | `422` | `webhooks.endpoint_address_invalid` |
| An address that leads somewhere that may not be called, or resolves to nothing | `422` | `webhooks.endpoint_address_forbidden`, `webhooks.endpoint_address_unresolvable` |
| An event type that is not in the catalog, or a description or an overlap that breaks its rule | `422` | `webhooks.event_type_unknown`, `webhooks.description_invalid`, `webhooks.overlap_invalid` |
| A status in the query that is not one of the three, or an endpoint that is not an identifier | `422` | `request.query_invalid` |
| The installation has no keys to seal secrets with | `503` | `webhooks.not_configured` |

#### API keys

List and revoke historical keys here. Issuance and rotation are retired, and a key cannot authenticate a workload. [Migrate to SPIFFE](../operations/service-mesh.md#moving-existing-workloads-to-spiffe) before requesting new tokens.

### SAML clients

Each application can have up to 20 SAML service providers. An administrator registers each entity once per tenant. SAML clients have no OAuth client secret or grant types.

| Operation | Permission | Result |
|---|---|---|
| `GET /applications/{application_id}/saml-clients` | `applications:read` | The application's registrations in `items` |
| `POST /applications/{application_id}/saml-clients` | `applications:write` | `201` with the registration and its new `id` |
| `PATCH /applications/{application_id}/saml-clients/{client_id}` | `applications:write` | `204` after replacing the signing certificates |
| `DELETE /applications/{application_id}/saml-clients/{client_id}` | `applications:write` | `204` after removal |

To register by hand, post an entity identifier and the exact HTTPS address that accepts SAML responses over HTTP-POST.

```json
{
  "entity_id": "urn:example:payroll",
  "assertion_consumer_service": "https://payroll.example.org/saml/acs"
}
```

To import, replace the entity and consumer fields with `metadata_xml` with the contents of a trusted service provider metadata document. Hodor reads one entity with a single SAML 2.0 service provider descriptor. If several HTTP-POST consumers are present, mark exactly one default. Only the selected address is registered. If the descriptor declares signed authentication requests, supply `signing_certificates` separately. Hodor ignores certificates embedded in the descriptor. Sign-on requires an enabled application and an active tenant session. Third-party applications require consent for every sign-on. Obtain the metadata over an authenticated channel and check the entity and destination. Import does not establish trust in a metadata signature or fetch remote URLs.

Both methods accept the following settings. Existing clients keep their previous sign-on behavior after migration 0214.

- `encryption_certificate` enables [encrypted assertions](../architecture/contexts/federation.md#saml-encryption). Give one RSA certificate in PEM or bare base64 DER, at least 2048 bits and at most 16 KiB of input. Supply it separately even with metadata import. Only the public key is pinned. An invalid certificate returns `422` with `oauth.saml_encryption_invalid`. A registration without this field keeps the signed plaintext profile. Changing request signing certificates leaves the encryption key unchanged.
- `single_logout_service` enables [browser logout](../architecture/contexts/federation.md#saml-single-logout) for this registration. Supply an exact HTTPS HTTP-Redirect endpoint without a query or fragment and at least one signing certificate. Give the address explicitly even when importing metadata. Omit it to leave logout disabled.
- `signing_certificates` defaults to `[]` for unsigned requests. Supply one to four distinct signing keys as PEM or bare base64 X.509 certificates, each up to 16 KiB, to require signed requests. A signed request without a matching pin is refused.

- `email_name_id` defaults to `false`. Enable it only when a service provider needs an email identifier. The request must explicitly select the email format and the person must have a verified primary email.
- `attributes` defaults to `{}`. Map up to 20 SAML attribute names to [claim mapper](#claim-mappers) sources. A session has no organization context, so organization sources are refused. Names follow the scope syntax. The sum of names and maximum source sizes must fit in 16 KiB. Missing values are omitted, arrays produce multiple values and structured values use JSON text. Mapping an email attribute is separate from selecting an email NameID. Include its verification flag if the recipient needs it.

```json
{
  "entity_id": "urn:example:books",
  "assertion_consumer_service": "https://books.example.org/acs",
  "email_name_id": true,
  "attributes": {
    "displayName": {"kind": "attribute", "attribute": "display_name"},
    "team": {"kind": "custom_attribute", "attribute": "team"}
  }
}
```

To rotate a client's keys, PATCH the registration with `previous_signing_certificates` containing the exact current list, in order, and `signing_certificates` containing the replacement. First include both keys, switch the application to the new key, then keep only the new key. A stale list or missing registration returns `409`. The replacement cannot be empty. An existing unsigned registration can opt in by giving `[]` as the previous list. The client ID, subject mapping and replay records survive rotation. The audit event is `oauth.saml_signing_keys_changed`.

Mixed input, invalid addresses and ambiguous metadata return `422`. A duplicate entity in this tenant or a full application returns `409`. A missing application or registration returns `404`. Removing and registering again gives a new client ID. These changes are audited.

### Alerts

Specified in [alerts](../architecture/contexts/webhooks.md#alerts) ([Decision 0121](../decisions/0121-alerts-and-audit-streams.md)). Five kinds of administrative activity raise an alert, which is recorded as `webhooks.alert_raised`, delivered to the endpoints subscribed to that type, and sent by email to the tenant's security contacts. `GET /alerts` answers the tenant's choices and the list of alerts, with its `ETag`:

```json
{
  "security_contacts": ["security@acme.example"],
  "alerts": [
    { "alert": "administrator_role_given", "severity": "high", "event_type": "authorization.role_assigned", "on": true },
    { "alert": "key_revoked", "severity": "high", "event_type": "keys.version_revoked", "on": true },
    { "alert": "policy_published", "severity": "medium", "event_type": "authorization.policy_bundle_published", "on": false },
    { "alert": "break_glass_account_used", "severity": "high", "event_type": "identity.break_glass_account_used", "on": true },
    { "alert": "posture_worsened", "severity": "medium", "event_type": "tenant.posture_worsened", "on": true }
  ],
  "updated_at": "2026-12-04T10:00:00Z"
}
```

`updated_at` is `null` until the tenant first changes them. `PUT /alerts` takes `{ "security_contacts": ["…"], "turned_off": ["policy_published"] }`, replaces both, and answers as `GET /alerts`; an `If-Match` with the tag of `GET /alerts` is checked when given. Through the console it needs a [recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| More than 10 contacts, an address that breaks its rule or comes twice | `422` | `webhooks.security_contacts_invalid` |
| An alert that is not one of the five, or named twice | `422` | `webhooks.alert_unknown` |
| They changed since the tag given | `412` | `request.precondition_failed` |

### Audit streams

Specified in [audit streams](../architecture/contexts/webhooks.md#audit-streams) ([Decision 0121](../decisions/0121-alerts-and-audit-streams.md)). A stream sends the tenant's audit log, in order, to a security event management system. It is answered as:

```json
{
  "id": "0193f4a0-…",
  "format": "syslog",
  "address": "siem.acme.example:6514",
  "description": "Our security event management system",
  "certificate_authority": "-----BEGIN CERTIFICATE-----\n…",
  "status": "failing",
  "place": 4210,
  "attempts": 9,
  "next_attempt_at": "2026-12-04T11:00:00Z",
  "last_error": "http.unreachable: the address did not answer",
  "failing_since": "2026-12-04T09:47:12Z",
  "last_delivered_at": "2026-12-04T09:30:02Z",
  "secrets": [],
  "created_at": "…",
  "updated_at": "…"
}
```

`place` is the sequence of the last record delivered. Delivery is at least once: a receiver drops a record it already has by the `tenant_id` and `sequence` every record carries, not by the `webhook-id` of a batch, which changes when a batch sent again carries more records ([the formats](../architecture/contexts/webhooks.md#audit-streams)). `secrets` says, for a `json_lines` stream, which secrets sign now, newest first, and until when, as for an endpoint; never the secrets themselves. `certificate_authority` is `null` unless a `syslog` stream was given one.

| Route | Does |
|---|---|
| `GET /audit-streams` | Every stream of the tenant, oldest first, `{ "items": [ … ] }`, with no pages |
| `POST /audit-streams` | Makes a stream from `{ "format": "syslog", "address": "…", "description": "…", "certificate_authority": "…" }`, placed at the chain head, and answers `201` with `{ "audit_stream": { … }, "secret": "whsec_…" }`; `secret` is `null` for `syslog` |
| `GET /audit-streams/{audit_stream_id}` | One stream |
| `DELETE /audit-streams/{audit_stream_id}` | Removes it with its secrets, `204` |
| `POST /audit-streams/{audit_stream_id}:retry` | Makes it due at once, whatever its status, and answers it |
| `POST /audit-streams/{audit_stream_id}:rotate-secret` | Takes `{ "overlap_hours": 24 }`, or no body, and answers `{ "audit_stream": { … }, "secret": "whsec_…" }`; `json_lines` only |

The two answers with a secret are the only places it is ever shown, and they carry `Cache-Control: no-store`. Through the console, making, removing and rotating need a [recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| No stream of that identifier | `404` | `webhooks.audit_stream_not_found` |
| A sixth stream | `409` | `webhooks.too_many_audit_streams` |
| Rotating the secret of a `syslog` stream | `409` | `webhooks.audit_stream_without_secret` |
| A format that is not one of the two, an address that breaks its format's rule, or a description or an overlap that breaks its rule | `422` | `webhooks.audit_stream_format_unknown`, `webhooks.audit_stream_address_invalid`, `webhooks.description_invalid`, `webhooks.overlap_invalid` |
| An address that leads somewhere that may not be called, or resolves to nothing | `422` | `webhooks.audit_stream_address_forbidden`, `webhooks.audit_stream_address_unresolvable` |
| A certificate authority that is not 1 to 4 certificates in PEM, or one given to a `json_lines` stream | `422` | `webhooks.audit_stream_certificate_authority_invalid` |
| The installation has no keys to seal secrets with, for a `json_lines` stream | `503` | `webhooks.not_configured` |

### The brand

How the tenant's [hosted pages](../architecture/hosted-pages.md#the-tenants-brand) show it, specified in [the tenant context](../architecture/contexts/tenant.md#the-brand) ([Decision 0129](../decisions/0129-a-tenants-brand.md)). Reading it needs `branding:read`, which the tenant auditor holds; changing it needs `branding:write`. `GET /branding` answers:

```json
{
  "name": "Acme",
  "default_language": "en",
  "sign_in_message": { "en": "Use your Acme account.", "pt-BR": "Use a sua conta da Acme." },
  "theme": {
    "light": { "accent": "#0b5cad", "text_on_accent": "#ffffff", "accent_text": "#0b5cad" },
    "dark": { "accent": "#4d9be6", "text_on_accent": "#0f1114", "accent_text": "#8cc0f2" }
  },
  "logo": {
    "sha256": "4b1c…e09a",
    "width": 256,
    "height": 64,
    "address": "/tenants/acme/branding/logos/4b1c…e09a.png",
    "changed_at": "2026-12-05T10:00:00Z"
  }
}
```

- `theme` is `null` while the tenant uses Hodor's colors, and `logo` while it has none.
- `PUT /branding` takes `name`, `default_language`, `sign_in_message` and `theme`, every member required, `theme` as `null` to go back to Hodor's colors and `sign_in_message` as `{}` to show none; it answers the brand as it is now, and is recorded as `tenant.branding_changed`. The logo is not part of it.
- `PUT /branding/logo` takes the PNG file itself as its body, `Content-Type: image/png`, at most 262,144 bytes, and answers `200` with `logo` as above: Hodor decoded it and wrote it again, so its `sha256` is that of what Hodor wrote, not of the file sent. It replaces any logo before, and is recorded as `tenant.logo_changed`. `DELETE /branding/logo` answers `204`, and is recorded as `tenant.logo_removed`.
- `PUT /organizations/{organization_id}/logo` and `DELETE /organizations/{organization_id}/logo` do the same for an organization, under `organizations:write`; `GET /organizations/{organization_id}` shows its `logo` in the same shape, or `null`. The consent page of a sign-in for the organization shows it.

| Situation | Status | Code |
|---|---|---|
| A name that is empty or longer than 100 characters | `422` | `tenant.display_name_invalid` |
| A default language other than `en` and `pt-BR`; a message in another language, empty, longer than 300 characters, or with a control character | `422` | `tenant.branding_invalid` |
| A color not written `#rrggbb`, or a theme that lacks a color or names one more | `422` | `tenant.theme_invalid` |
| A pair of the theme's colors below level AA. The message names the appearance, the two colors and their contrast | `422` | `tenant.theme_contrast_too_low` |
| A logo that is not a PNG, does not decode whole, or is wider or higher than 1024 pixels. The message says which | `422` | `tenant.logo_invalid` |
| A logo larger than 262,144 bytes | `413` | `request.body_too_large`; `tenant.logo_too_large` when it reached Hodor another way, through `hodor-cli` |
| No logo to remove | `404` | `tenant.logo_not_found` |
| No organization of that identifier | `404` | `identity.organization_not_found` |

### Messages

A tenant's versions of the message templates and its sender, specified in [the notification context](../architecture/contexts/notification.md#a-tenants-messages). Reading them needs `messages:read`, which the tenant auditor holds; changing and previewing them need `messages:write`. `{template}` is a template's name, such as `email_verification`, and `{language}` a tag, such as `pt-BR`.

`GET /message-templates` answers every template, with the variables it may use, the one it must use, and the languages of the tenant's versions and of Hodor's own:

```json
{
  "items": [
    {
      "template": "email_verification",
      "variables": ["link", "tenant_name", "expires_at"],
      "required": ["link"],
      "languages": ["pt-BR"],
      "built_in_languages": ["en", "pt-BR"]
    }
  ]
}
```

`GET /message-templates/{template}/{language}` answers the tenant's version, or Hodor's own in that language when the tenant has none, so that an administrator starts from what is sent:

```json
{
  "template": "email_verification",
  "language": "pt-BR",
  "source": "tenant",
  "subject": "Confirme seu endereço em {{tenant_name}}",
  "body": "Olá,\n\nPara confirmar que este endereço é seu:\n\n[Confirmar o endereço]({{link}})\n\nO link deixa de funcionar em {{expires_at}}.\n",
  "changed_at": "2026-12-06T10:00:00Z"
}
```

- `source` is `tenant` or `built_in`; `changed_at` is `null` for Hodor's own. A language in which neither exists answers `404`.
- `PUT /message-templates/{template}/{language}` takes `subject` and `body`, both required, checks them as [the template language](../architecture/contexts/notification.md#the-template-language) says, and answers the version as above. It replaces the version before, and is recorded as `notification.template_changed`.
- `DELETE /message-templates/{template}/{language}` removes the tenant's version, answers `204`, and is recorded as `notification.template_removed`: the template is sent in that language as Hodor writes it.
- `POST /message-templates/{template}/{language}:preview` takes `subject` and `body` as `PUT` does, saves nothing, records nothing, and answers what would be sent, written with [sample values](../architecture/contexts/notification.md#the-preview):

```json
{
  "subject": "Confirme seu endereço em Acme",
  "text": "Olá,\n\nPara confirmar que este endereço é seu:\n\nConfirmar o endereço\nhttps://login.example.com/tenants/acme/account/complete-registration#token=preview\n\nO link deixa de funcionar em 2026-12-06 11:00 UTC.\n",
  "html": "<!DOCTYPE html><html lang=\"pt-BR\">…</html>"
}
```

The console's own preview also answers `html_address`, where [the console](console-interface.md) shows the HTML in a frame for five minutes.

`GET /message-sender` answers the tenant's sender:

```json
{
  "display_name": "Acme",
  "address": "no-reply@acme.example",
  "domain": "acme.example",
  "in_use": true,
  "not_in_use_because": null,
  "changed_at": "2026-12-06T10:00:00Z"
}
```

- `in_use` says whether the worker sends from it now. When it is `false`, `not_in_use_because` is `domain_not_verified`, when the tenant no longer holds the domain verified, or `not_allowed`, when `HODOR_MAIL_TENANT_SENDERS` is not `on`; messages then come from the installation's address.
- `PUT /message-sender` takes `display_name` and `address`, both required, answers the sender, and is recorded as `notification.sender_changed`. `DELETE /message-sender` answers `204`, and is recorded as `notification.sender_removed`.

| Situation | Status | Code |
|---|---|---|
| No template of that name | `404` | `notification.unknown_template` |
| No version of the tenant, nor of Hodor, in that language; or no version of the tenant to remove | `404` | `notification.template_not_found` |
| No sender, when reading or removing it | `404` | `notification.sender_not_found` |
| A language that is not a tag of the form `en` or `pt-BR` | `422` | `notification.language_invalid` |
| An eleventh language | `409` | `notification.too_many_languages` |
| A subject or a body that is empty, too long, or breaks the template language. The detail names the line and what was found | `422` | `notification.template_invalid` |
| A placeholder of a variable the template does not have. The detail names it | `422` | `notification.template_variable_unknown` |
| A version without the variable its template must use, `link` outside a link's destination, or `link` or `code` in the subject. The detail names it | `422` | `notification.template_variable_required` |
| A display name or an address that breaks its rule | `422` | `notification.sender_invalid` |
| An address on a domain the tenant does not hold verified | `422` | `notification.sender_domain_not_verified` |
| The installation does not let tenants send from their own address | `409` | `notification.tenant_senders_not_allowed` |

### Domains

The domains a tenant claims and proves with a DNS `TXT` record, specified in [the tenant context](../architecture/contexts/tenant.md#verified-domains) ([Decision 0123](../decisions/0123-verified-domains.md)). Reading them needs `domains:read`, which the tenant auditor holds; claiming, verifying and releasing need `domains:write`. A domain is answered as:

```json
{
  "id": "0193f4b0-…",
  "name": "example.com",
  "status": "verified",
  "record": {
    "type": "TXT",
    "name": "_hodor-challenge.example.com",
    "value": "hodor-domain-verification=Xq3v…"
  },
  "claimed_by": { "kind": "user", "id": "0193f0aa-…" },
  "claimed_at": "2026-12-04T10:00:00Z",
  "verified_at": "2026-12-04T10:20:00Z",
  "last_check": { "at": "2026-12-04T10:20:00Z", "outcome": "found" },
  "failing_since": null,
  "lookup_failing_since": null,
  "lost_at": null,
  "next_check_at": "2026-12-05T10:20:00Z"
}
```

- `status` is `unverified`, `verified` or `failing` ([the states of a domain](../architecture/contexts/tenant.md#the-states-of-a-domain)). A `failing` domain is still verified for routing and a host; the first check that finds the record missing or not matching 72 hours or more after `failing_since` makes it `unverified`, with `lost_at` set. A lookup that failed never unverifies a domain.
- `record` is what to publish at the domain's DNS provider. Its value is the same for as long as the domain is claimed.
- `last_check` is `null` before the first check, then when it was made and its `outcome`: `found`, `record_missing` (the name has no `TXT` record), `record_mismatch` (it has some, none of which holds the value) or `lookup_failed` (the resolver did not answer within 10 seconds, or answered with an error, such as a server failure or a refusal).
- `lookup_failing_since` is when the lookups of a `verified` or `failing` domain started failing, or `null`: the domain keeps its state, and is checked every hour, until DNS answers again.
- `next_check_at` is when the worker checks it next, or `null` while it is `unverified`.

`POST /domains` takes `{ "name": "example.com" }` and answers `201` with the domain, `unverified`, recorded as `tenant.domain_claimed`. `GET /domains` answers `{ "items": [ … ] }`, every domain of the tenant, at most 50, ordered by name. `POST /domains/{domain_id}:verify` takes no body, looks the record up now through the installation's resolver, and answers `200` with the domain as the check left it: `verified` when the record was found, and otherwise as it was, with `last_check` saying what was found. A domain that is `verified` or `failing` is checked the same way, as the worker checks it. `DELETE /domains/{domain_id}` releases the domain in any state, answers `204`, and is recorded as `tenant.domain_released`: routing and a host on it stop at once, and another tenant can hold its name. A [host](#the-host) on it is removed first, recorded as `tenant.host_removed` with the reason `domain_released`. Through the console, releasing needs [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| No domain of that identifier in the tenant | `404` | `tenant.domain_not_found` |
| A name the tenant has claimed already | `409` | `tenant.domain_already_claimed` |
| A name another tenant holds, when claiming or verifying | `409` | `tenant.domain_taken` |
| A fifty-first domain | `409` | `tenant.too_many_domains` |
| The domain changed while it was being checked or released | `409` | `tenant.domain_changed` |
| A name that is not a domain name Hodor takes ([names of domains](../architecture/contexts/tenant.md#names-of-domains)) | `422` | `tenant.domain_name_invalid` |

### The host

The tenant's own host: one of its verified domains, on which Hodor answers every address of the tenant without `/tenants/{slug}`, under the issuer `https://{host}`, while the installation's address goes on answering it as before. Specified in [the tenant context](../architecture/contexts/tenant.md#a-tenants-host) ([Decision 0131](../decisions/0131-a-tenants-own-host.md)). Reading the host needs `domains:read`, which the tenant auditor holds; making and removing it need `domains:write`. `GET /host` answers:

```json
{
  "host": {
    "id": "0193f6c2-…",
    "name": "login.example.com",
    "domain_id": "0193f4b0-…",
    "issuer": "https://login.example.com",
    "discovery": "https://login.example.com/.well-known/openid-configuration",
    "made_by": { "kind": "user", "id": "0193f0aa-…" },
    "made_at": "2026-12-06T10:00:00Z"
  },
  "target": "tenants.hodor.example.net"
}
```

- `host` is `null` while the tenant has none.
- `target` is the name to point the host at with a DNS `CNAME` record, `HODOR_TENANT_HOST_TARGET` of the installation, or `null` when the installation offers no hosts.
- `issuer` is the tenant's issuer on the host, with `:{port}` when the operator's web server answers hosts at another port than 443. The issuer at the installation's address, `{HODOR_PUBLIC_URL}/tenants/{slug}`, does not change.

`PUT /host` takes `{ "domain_id": "0193f4b0-…" }`, a domain of the tenant that is `verified`, and answers `200` with the host as above. It is recorded as `tenant.host_set`. When the tenant has a host already, it is replaced: the old name stops being answered at once, and the event names it. `DELETE /host` answers `204`, and is recorded as `tenant.host_removed` with the reason `removed`. Both change the tenant's issuer for every application that uses the host, so through the console both need [a recent sign-in](console-interface.md#operations-that-need-a-recent-sign-in). Releasing the domain removes the host too, and so does the domain losing its verification after its grace.

| Situation | Status | Code |
|---|---|---|
| The installation offers no hosts: `HODOR_TENANT_HOST_TARGET` is unset | `409` | `tenant.hosts_not_offered` |
| No domain of that identifier in the tenant | `404` | `tenant.domain_not_found` |
| A domain that is `unverified` or `failing` | `409` | `tenant.host_domain_not_verified` |
| The system tenant | `409` | `tenant.system_tenant_protected` |
| The name of the installation's address, of its address for mutual TLS, or of the target | `409` | `tenant.host_reserved` |
| No host to remove | `404` | `tenant.host_not_found` |
| The host changed while it was being made or removed | `409` | `tenant.host_changed` |

### Tenants

The platform's administrators, the administrators of the system tenant, delete other tenants and read what their deletion removed ([deletion and the purge](../architecture/contexts/tenant.md#deletion-and-the-purge), [Decision 0110](../decisions/0110-deleting-a-tenant.md)). These routes are served only under `/tenants/system/api/v1/administration`. In any other tenant a request is checked like any other, its token first and then its permission, and a request that passes both is answered `404` like a path that does not exist.

`DELETE /tenants/{slug}?grace_days=30` schedules the deletion of the tenant with that slug. `grace_days`, from 1 to 3650, is the time before the tenant is purged, 30 when it is left out. The tenant stops serving requests at once, and the answer is `202`:

```json
{
  "tenant_id": "0193b2c4-8c1e-7d2a-9f4e-2b6a1c3d5e7f",
  "slug": "acme",
  "status": "pending_deletion",
  "deletion_date": "2027-01-02T09:30:00Z"
}
```

The deletion is recorded as `tenant.deletion_scheduled` in the tenant's audit log, with the platform administrator as the actor, and the tenant keeps who asked until it is purged. `hodor-cli tenant cancel-deletion` cancels it before the deletion date.

`GET /tenants/{slug}/purge-report` answers the record of the tenant's purge once it has finished:

```json
{
  "tenant_id": "0193b2c4-8c1e-7d2a-9f4e-2b6a1c3d5e7f",
  "slug": "acme",
  "report": {
    "tenant_id": "0193b2c4-8c1e-7d2a-9f4e-2b6a1c3d5e7f",
    "slug": "acme",
    "deletion_requested_by": { "kind": "user", "id": "0193a0f1-2b3c-7d4e-8f90-1a2b3c4d5e6f" },
    "deleted_at": "2027-01-02T09:31:12Z",
    "purge_started_at": "2027-01-02T09:31:12Z",
    "purge_finished_at": "2027-01-02T09:31:40Z",
    "tables": [
      { "table": "identity.user", "rows": 1204 },
      { "table": "audit.record", "rows": 58211 }
    ],
    "rows": 61872,
    "audit_chain": { "records": 58211, "last_hash": "9f2c…" },
    "keys_held_elsewhere": []
  },
  "signed_report": "eyJhbGciOiJFUzI1NiIsImtpZCI6Ii4uLiIsInR5cCI6Imhv…"
}
```

`report` is what `signed_report` signs, shortened above to two tables; [the report](../architecture/contexts/tenant.md#the-report) gives every member. `signed_report` is a JSON Web Signature in compact form, made with the system tenant's ES256 key that its `kid` names: it is checked with the system tenant's key set, `/tenants/system/.well-known/jwks.json`, or with `hodor-cli tenant purge-report`.

| Situation | Status | Code |
|---|---|---|
| No tenant has the slug | `404` | `tenant.not_found` |
| The slug is `system` | `409` | `tenant.system_tenant_protected` |
| The tenant is neither active nor suspended | `409` | `tenant.invalid_transition` |
| `grace_days` is not a whole number from 1 to 3650 | `422` | `tenant.deletion_grace_too_short`, `tenant.deletion_grace_too_long`, or `request.query_invalid` when it is not a number |
| The tenant is not deleted, or its purge has not finished | `404` | `tenant.purge_report_not_found` |

## Not built yet

| Item | Planned in |
|---|---|
| Everything else in the [outline of the Admin API](api-spec.md#admin-api) | The phase of each area |
| OAuth access tokens with scopes, in place of the access token of this version | Phase 2 |
| Limits on requests to this interface | With the limits of the endpoints that remain |
