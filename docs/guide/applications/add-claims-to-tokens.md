# Add claims to a client's tokens

A claim mapper adds one claim to the tokens of one client: a value Hodor knows of the person, their groups, the organization they signed in for, or a constant. Add one when an application needs a claim that the standard scopes do not give it, such as whether the person belongs to the finance group.

## Before you begin

- A client, and its `client_id` ([register a client](register-a-client.md)).
- For a mapper of a group, the group's identifier, which its page in the console shows. For a mapper of a custom attribute, the attribute's name.
- The permission `applications:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.

## What a mapper holds

| Setting | Rule |
|---|---|
| Claim | The name of the claim: 1 to 128 printable characters without a space, a double quote or a backslash. Never a claim Hodor sets, such as `sub`, `email` or `groups` ([names a mapper may not use](../../architecture/contexts/oauth.md#names-a-mapper-may-not-use)), and once among the client's mappers |
| Tokens | One or more of the ID token, the access token and the UserInfo answer |
| Scope | Optional: the claim is added only when the token holds this scope, which the client may ask for |
| Source | Where the value comes from; see below |

| Source | The value |
|---|---|
| An attribute of the person | Their display name, username, email address, whether it is verified, their language, or one of the standard claims of OpenID Connect, such as `given_name` or `phone_number`. Left out when the person has none |
| A custom attribute of the person | Their value of one of the tenant's [custom attributes](../../architecture/contexts/identity.md#custom-attributes), by name |
| The person's groups | The identifiers of every group the person is in, directly or through another group |
| Whether the person is in a group | `true` or `false`, for one group of the tenant |
| The organization of the sign-in | Its identifier or its name. Left out when the sign-in named none |
| A constant | Any JSON value but `null`, at most 1024 bytes |

A client has at most 20 mappers, and what they add to one token is at most 4096 bytes in the worst case: Hodor refuses a mapper that could make a token larger, so that no token is ever cut ([the bound on a token](../../architecture/contexts/oauth.md#the-bound-on-a-token)).

## To add a claim mapper

#### With the administration console

1. Under **Access**, choose **Applications**, then the application, then the client.
2. Under **Claim mappers**, choose **Add claim mapper**.
3. Type the **Claim name**.
4. Under **Tokens it goes in**, select **ID token**, **Access token**, **UserInfo**, or several.
5. Optionally, choose **Only when the token holds the scope**, among the scopes the client may ask for.
6. Choose **Where the value comes from**, then what that source asks for:
    - **An attribute of the person**: the **Attribute**.
    - **A custom attribute of the person**: the **Name of the custom attribute**.
    - **The person's groups**: nothing more.
    - **Whether the person is in a group**: the **Group identifier**.
    - **The organization of the sign-in**: **Its identifier** or **Its name**.
    - **A constant**: the **Value, as JSON**, such as `"gold"`, `42` or `["a", "b"]`.
7. Choose **Save the claim mapper**. The claim is in the tokens issued from then on.

#### With hodor-cli

```bash
hodor-cli client mapper add --tenant acme --client 01a23b99-41e9-748f-b300-29b770d3a878 --claim finance_member --target id_token --target access_token --source group_member --group 01a23b80-1c4f-7b7e-9d0a-5f3e2c1b4a69
```

```text
mapper 01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3
```

`--source` is `attribute`, `custom_attribute`, `groups`, `group_member`, `organization` or `constant`. `--attribute` names the attribute of `attribute` and `custom_attribute`, and `id` or `name` for `organization`; `--group` the group of `group_member`; `--value` the JSON of `constant`; `--scope` the scope the token must hold.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878/claim-mappers -H "Authorization: Bearer <the token>" -H "Idempotency-Key: $(uuidgen)" -H 'Content-Type: application/json' -d '{"claim": "finance_member", "targets": ["id_token", "access_token"], "source": {"kind": "group_member", "group_id": "01a23b80-1c4f-7b7e-9d0a-5f3e2c1b4a69"}}' | python3 -m json.tool
```

```json
{
    "id": "01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3",
    "client_id": "01a23b99-41e9-748f-b300-29b770d3a878",
    "claim": "finance_member",
    "targets": [
        "id_token",
        "access_token"
    ],
    "scope": null,
    "source": {
        "kind": "group_member",
        "group_id": "01a23b80-1c4f-7b7e-9d0a-5f3e2c1b4a69"
    },
    "created_at": "2026-12-04T10:12:40.118204Z",
    "updated_at": "2026-12-04T10:12:40.118204Z"
}
```

The answer is `201`. The other sources are written `{"kind": "attribute", "attribute": "email"}`, `{"kind": "custom_attribute", "attribute": "cost_center"}`, `{"kind": "groups"}`, `{"kind": "organization", "attribute": "name"}` and `{"kind": "constant", "value": "gold"}`.

## To change a claim mapper

A change replaces the whole mapper, and is checked against every rule again, with the client's other mappers.

#### With the administration console

1. On the client's page, under **Claim mappers**, choose **Change** beside the mapper. The form reads the mapper as it is now.
2. Change what you need, as when adding one.
3. Choose **Save the claim mapper**.

#### With the administration interface

Read the mapper and keep its `ETag`, then send the whole mapper with `If-Match`:

```bash
curl -si http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878/claim-mappers/01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3 -H "Authorization: Bearer <the token>" | grep -i '^etag'
```

```text
etag: "W2a8bXv0Rr6sZQ1yN4kcHjT3pLm7uF0eDq9oAiGx5Ys"
```

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878/claim-mappers/01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3 -H "Authorization: Bearer <the token>" -H 'If-Match: "W2a8bXv0Rr6sZQ1yN4kcHjT3pLm7uF0eDq9oAiGx5Ys"' -H 'Content-Type: application/json' -d '{"claim": "finance_member", "targets": ["access_token"], "scope": "payments", "source": {"kind": "group_member", "group_id": "01a23b80-1c4f-7b7e-9d0a-5f3e2c1b4a69"}}' | python3 -c 'import json, sys; mapper = json.load(sys.stdin); print(mapper["targets"], mapper["scope"])'
```

```text
['access_token'] payments
```

When the mapper changed after you read it, the answer is `412` with `request.precondition_failed`, and nothing is changed: read it again and send your change with the new tag.

`hodor-cli` does not change a mapper: remove it and add it again.

## To remove a claim mapper

#### With the administration console

1. On the client's page, under **Claim mappers**, choose **Remove** beside the mapper.
2. Choose **Remove claim mapper**. Tokens issued from then on do not carry the claim.

#### With hodor-cli

```bash
hodor-cli client mapper remove --tenant acme --client 01a23b99-41e9-748f-b300-29b770d3a878 --id 01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3
```

```text
removed 01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3
```

`hodor-cli client mapper list --tenant acme --client <client-id>` lists the client's mappers by claim, with their identifiers.

#### With the administration interface

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878/claim-mappers/01a23ba4-6c2e-7d31-8f05-91b0e4d7a2c3 -H "Authorization: Bearer <the token>" -H 'If-Match: "W2a8bXv0Rr6sZQ1yN4kcHjT3pLm7uF0eDq9oAiGx5Ys"'
```

```text
204
```

## When a mapper is refused

| Refusal | Code |
|---|---|
| A name that breaks its rule, or one Hodor sets | `oauth.claim_mapper_name_invalid`, `oauth.claim_mapper_name_reserved` |
| No token, or a scope the client may not ask for | `oauth.claim_mapper_targets_invalid`, `oauth.claim_mapper_scope_not_allowed` |
| A source that breaks its rule, or a group that is not the tenant's | `oauth.claim_mapper_source_invalid`, `oauth.claim_mapper_group_unknown` |
| The client's mappers could add more than 4096 bytes to one token | `oauth.claim_mapper_token_too_large`, which names the token and the sum |
| Another mapper of the client has the claim, or the client has 20 | `oauth.claim_mapper_name_taken`, `oauth.claim_mappers_too_many` |

## What changes

The tokens the client gets from then on carry the claim, read when each token is issued: a person taken out of a group loses it from their next token. Hodor records `oauth.claim_mapper_created`, `oauth.claim_mapper_changed` and `oauth.claim_mapper_deleted` in the tenant's audit log, never a constant's value.

## Related

- [Claim mappers](../../architecture/contexts/oauth.md#claim-mappers): every rule of a mapper and of its sources
- [Configure a client](configure-a-client.md)
- [Concepts: claims](concepts.md#claims)
- [The administration interface: claim mappers](../../api/admin-api.md#claim-mappers)
