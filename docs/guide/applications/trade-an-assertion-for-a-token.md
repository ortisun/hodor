# Trade an assertion for an access token

Some systems already know who someone is and can say so in a signed JSON Web Token: a partner's token service, a system of your own that holds your people's accounts, or a platform of continuous integration that gives each job a token of its identity. With the JWT bearer grant ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523#section-2.1)), a client of the tenant trades such a token, an **assertion**, for an access token of Hodor for the person or the workload it names, without a browser and without anyone signing in. This page is for the administrator who decides which issuers the tenant trusts, and the developer of the client that presents their assertions.

> [!NOTE]
> Specified for Issue-196 of [Milestone 27](../../product/epics.md#milestone-27-devices-assertions-and-detailed-requests), not built yet: until it is, the token endpoint answers the grant `unsupported_grant_type`, and the routes and commands below do not exist. Why it is built this way is [Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md).

## Before you begin

- A confidential client of the tenant ([register a client](register-a-client.md)), without a principal and not held to a security profile, and the permission `applications:write`, or `hodor-cli` on a machine that reaches the tenant's database.
- The resource servers that define the scopes the tokens will carry, and those scopes allowed to the client.
- From the issuer: the exact `iss` its assertions hold, and its public keys or the HTTPS address where it publishes them. The issuer must accept to write the tenant's issuer, such as `https://id.example.com/t/acme`, as the assertions' `aud`.
- How the issuer names who its assertions are about: Hodor's user identifiers, the person's subject at an identity provider the tenant already has, or subjects of its own for workloads.

## How it works

![How a client trades an assertion for an access token, in four lanes, the trusted issuer, the client, Hodor's token endpoint and the issuer's key set address: the client gets a signed assertion from the trusted issuer and posts it to the token endpoint while proving who it is; the token endpoint checks the client and the issuer, fetches the key set from the issuer's key set address when it keeps none, checks the algorithm, the signature, the audience and the times, remembers the assertion's identifier, maps the subject by the issuer's rule and checks the scopes, and answers an access token without a refresh token](../../images/diagrams/oauth-jwt-bearer-grant.svg)

1. The client asks the issuer for an assertion.
2. The issuer answers an assertion it signed, about a person or a workload, for the tenant.
3. The client posts it to the token endpoint and proves who it is.
4. Hodor checks that the client has the grant, that the tenant trusts the issuer, and that the issuer lists the client.
5. When needed, Hodor fetches the issuer's key set address.
6. The address answers the issuer's keys.
7. Hodor checks the signature, the audience and how long the assertion lives.
8. Hodor remembers the assertion, so that it is never accepted again.
9. Hodor finds the person or the workload by the issuer's subject rule, and the scopes the token may carry.
10. Hodor answers an access token, and no refresh token.

The rules behind each step are in [the JWT bearer grant](../../architecture/contexts/oauth.md#the-jwt-bearer-grant).

## To choose the subject rule

An issuer has one subject rule, which says who its `sub` may name. Choose the narrowest that fits:

| Rule | Choose it when the issuer's `sub` is | It can name |
|---|---|---|
| `workload_bindings` | Its own subject for a program, such as `repo:acme/billing:ref:refs/heads/main` for a job of a continuous integration service | Only the service accounts and agents you bind, one subject each |
| `linked_identity` | The person's subject at an identity provider the tenant already has, for example because the issuer is that provider's token service | The people linked to that provider, while it is enabled |
| `user_id` | Hodor's user identifier of the person, which a system of yours keeps | Any person of the tenant who may sign in |

> [!IMPORTANT]
> An issuer under `user_id` can get tokens for any person of the tenant, with the scopes you allow it. Give it only the clients and scopes it needs, and remove it the moment its key may have leaked: its tokens stop at once.

An email address or a username is never a subject: they can pass from one person to another.

## To name an issuer of assertions

The console does not manage issuers of assertions yet.

#### With hodor-cli

```bash
hodor-cli assertion-issuer add --tenant acme --issuer https://ci.example.com --name "Continuous integration" --jwks-uri https://ci.example.com/.well-known/jwks --algorithm RS256 --client 0193f1d0-5b7e-7a21-9c3d-4e8f1a2b3c4d --scope deployments:write --most-lifetime-seconds 600 --subject-rule workload_bindings --binding 'repo:acme/billing:ref:refs/heads/main=0193f2e4-8a1b-7c3d-9e5f-6a7b8c9d0e1f'
```

```
issuer 0193f6a2-1c2d-7e3f-8a4b-5c6d7e8f9a0b
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/t/acme/api/v1/admin/assertion-issuers -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"issuer": "https://ci.example.com", "name": "Continuous integration", "jwks_uri": "https://ci.example.com/.well-known/jwks", "algorithms": ["RS256"], "client_ids": ["0193f1d0-5b7e-7a21-9c3d-4e8f1a2b3c4d"], "scopes": ["deployments:write"], "max_lifetime_seconds": 600, "subject_rule": {"kind": "workload_bindings", "bindings": [{"subject": "repo:acme/billing:ref:refs/heads/main", "workload_id": "0193f2e4-8a1b-7c3d-9e5f-6a7b8c9d0e1f"}]}}'
```

The answer is `201` with the issuer, as [the administration interface](../../api/admin-api.md#issuers-of-assertions) writes it. To change it later, read it, then send the whole document again with `PUT` and the `ETag` you read in `If-Match`; its issuer never changes.

## To give the client the grant

Give the client `urn:ietf:params:oauth:grant-type:jwt-bearer` among its grants, as any grant ([configure a client](configure-a-client.md)):

```bash
curl -s -X PATCH http://localhost:8080/t/acme/api/v1/admin/clients/0193f1d0-5b7e-7a21-9c3d-4e8f1a2b3c4d -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"grant_types": ["client_credentials", "urn:ietf:params:oauth:grant-type:jwt-bearer"]}'
```

A public client, a client with a principal, a client held to a security profile and a client that registered itself cannot have it, and `refresh_token` never comes with it.

## To trade an assertion

1. **Get an assertion from the issuer.** It must hold:

   | Claim | Value |
   |---|---|
   | `iss` | The issuer, exactly as the tenant names it |
   | `sub` | Who it is about, as the subject rule reads it |
   | `aud` | One value: the tenant's issuer, or its token endpoint `{issuer}/oauth2/token` |
   | `iat`, `exp` | When it was issued and when it expires, no further apart than the issuer's most lifetime |
   | `jti` | A value the issuer never uses twice |
   | `client_id` | Optional: your client's identifier, so that no other client can use it |
   | `scope` | Optional: the most the token may carry, separated by spaces |

   For example, the claims of an assertion of a continuous integration service:

   ```json
   {
     "iss": "https://ci.example.com",
     "sub": "repo:acme/billing:ref:refs/heads/main",
     "aud": "http://localhost:8080/t/acme",
     "iat": 1796385600,
     "exp": 1796385900,
     "jti": "7c1e9a2b-4f3d-4c8e-9b0a-1d2e3f4a5b6c"
   }
   ```

2. **Post it to the token endpoint**, proving who your client is as it always does, here with its secret:

   ```bash
   curl -s -X POST http://localhost:8080/t/acme/oauth2/token -u '0193f1d0-5b7e-7a21-9c3d-4e8f1a2b3c4d:<the secret>' -d grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer -d assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6ImNpLTIwMjYifQ.eyJpc3Mi….c2lnbmF0dXJl -d scope=deployments:write
   ```

   ```json
   {
     "access_token": "eyJ…",
     "token_type": "Bearer",
     "expires_in": 300,
     "scope": "deployments:write"
   }
   ```

3. **Use the token** for the workload or the person the assertion names. When it expires, send a new assertion: there is no refresh token, and an assertion is accepted once.

## What changes

The token's `sub` is the person, or the workload with `principal_kind`, and its `client_id` your client. Each token is recorded as `oauth.jwt_bearer_token_issued`, with your client as the actor and the issuer named; an assertion sent twice, or whose subject names nobody who may act, is recorded as `oauth.jwt_bearer_assertion_refused`. Naming, changing and removing an issuer are recorded as `oauth.assertion_issuer_added`, `_changed` and `_removed`.

## Limits

| What | Limit |
|---|---|
| Issuers of assertions | 20 a tenant; 5 keys, 20 clients, 50 scopes and 100 bindings each |
| An assertion | 16 kibibytes; its life from `iat` to `exp` the issuer's most lifetime, 60 to 3600 seconds, 300 unless set |
| Fetching an issuer's key set address | Kept an hour; fetched again for a key Hodor lacks at most once a minute |
| Requests | The token endpoint's [limits on requests](../../architecture/contexts/tenant.md#limits-on-requests) (`token`) |

## Troubleshooting

Every refused assertion is answered `invalid_grant` with the same description; the reason is in Hodor's log, and for a replay or a subject in the audit log.

| Symptom | Cause | Fix |
|---|---|---|
| `unauthorized_client` | The client does not have the grant | Give it `urn:ietf:params:oauth:grant-type:jwt-bearer` |
| `invalid_client` | The client did not prove who it is | Authenticate the client as for any grant: the grant never lets a client stay anonymous |
| `invalid_grant` at every assertion | The tenant does not name the issuer, the `iss` differs by a character, the issuer does not list the client, or `aud` is not the tenant's issuer or token endpoint | Compare `iss` and `aud` with the issuer as the tenant names it and with the discovery document's `issuer`; add the client to the issuer |
| `invalid_grant` after the issuer rotated its key | Hodor kept the old key set, and fetched it less than a minute ago | Wait a minute and try a new assertion; an issuer given its keys rather than an address needs them changed |
| `invalid_grant` for a good assertion sent again | It was accepted, or refused, once already | Ask the issuer for a new assertion, with a new `jti`, for each token |
| `invalid_grant` for an assertion that lives too long | `exp` minus `iat` is more than the issuer's most lifetime, or `iat` is missing | Ask the issuer for shorter assertions, or raise the most lifetime, an hour at most |
| `invalid_grant` while the signature and the times are right | The subject rule maps `sub` to nobody: an unknown identifier, a subject without a binding or a link, a disabled provider, or a person or workload who may not act | Check the audit log's `oauth.jwt_bearer_assertion_refused` and its reason |
| `invalid_scope` | A scope the client is not allowed, the issuer does not list, no resource server defines, or the assertion's `scope` leaves out | Ask for fewer scopes, or allow them where they are missing |

## Security

- **Only issuers the tenant names, with their own keys and algorithms**: no key is read from the assertion, and a key set address is fetched only through the guarded outbound client ([Threat-OAuth-20](../../security/threat-model.md#oauth-2x)).
- **An assertion is short-lived and used once**, and only a client the issuer lists can present it ([Threat-OAuth-21](../../security/threat-model.md#oauth-2x)).
- **It is good in this tenant only**: one audience, the tenant's, and issuers and remembered assertions kept per tenant ([Threat-OAuth-22](../../security/threat-model.md#oauth-2x)).
- **An issuer speaks only for whom its rule allows**, with no more than its scopes, and never gives an ID token or a refresh token; removing it stops its tokens at once ([Threat-OAuth-23](../../security/threat-model.md#oauth-2x)).

## Related topics

- [The JWT bearer grant](../../architecture/contexts/oauth.md#the-jwt-bearer-grant), the full rules
- [The administration interface: issuers of assertions](../../api/admin-api.md#issuers-of-assertions)
- [Decision 0133](../../decisions/0133-the-jwt-bearer-grant.md)
- [Service accounts and agents](../../architecture/contexts/identity.md#service-accounts-and-agents)
