# Rotate a client's secret

Rotating gives a confidential client a new secret while its previous one keeps working for a few days, so that the application changes over without stopping. Rotate before a secret expires, when someone who knew it leaves, and at once when it may have leaked.

## Before you begin

- A confidential client that proves who it is with a secret, `client_secret_basic` or `client_secret_post` ([register a client](register-a-client.md)). Any other client is refused with `oauth.client_secret_not_allowed`.
- Its `client_id`.
- The permission `applications:write` for the console and the administration interface, or `hodor-cli` on a machine that reaches the tenant's database.

## How a rotation works

- **The new secret works at once.** It lives 365 days unless you choose 1 to 730.
- **The newest previous secret keeps working** for 7 more days unless you choose 0 to 30; 0 ends it at once.
- **Every older secret stops at once.** A client therefore never has more than two secrets that work.
- **Ending one secret** stops it at once, whatever its expiry.

## To rotate a client's secret

#### With the administration console

1. Under **Access**, choose **Applications**, then the application, then the client.
2. Under **Secrets**, choose **Give a new secret**.
3. Type **New secret lives, in days**, 1 to 730; 365 unless you change it.
4. Type **Previous secret keeps working, in days**, 0 to 30; 7 unless you change it. 0 ends it at once.
5. Type the client's name to confirm, and choose **Give a new secret**. If you have not signed in during the last five minutes, the console asks you to prove who you are first.
6. Copy the secret from **Keep this secret now**. It is shown this once.

#### With hodor-cli

```bash
hodor-cli client rotate-secret --tenant acme --id 01a23b90-69da-722c-a168-2ef7f6f49692 --keep-previous-days 7
```

```text
secret hodor_cs_cb40a52affe05c67fd94aea328e49e2e1d4f37ce9a430bceab892df140022d2d
expires 2027-12-03T11:01:17.413196Z
```

`--lifetime-days` sets how long the new secret lives, 365 unless given, and `--keep-previous-days` how long the previous one keeps working, 7 unless given.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b90-69da-722c-a168-2ef7f6f49692/secrets -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"lifetime_days": 365, "keep_previous_days": 7}' | python3 -m json.tool
```

```json
{
    "id": "01a23b90-eee0-7773-9707-bd23e4ca704c",
    "client_secret": "hodor_cs_af47bb70e25b6dd1116bcdf2dbbe323d4fc496ca31a7bc6f397601da99474a40",
    "created_at": "2026-12-03T11:01:23.807643Z",
    "expires_at": "2027-12-03T11:01:23.807643Z"
}
```

Both members of the body are optional.

> [!IMPORTANT]
> The new secret is shown once, in this answer. Hodor keeps only its hash.

## To finish the change-over

1. Put the new secret into the application's configuration, and restart it if it reads its configuration once.
2. Check that the application still gets tokens, for example by signing in to it.
3. End the previous secret, unless you let it run out by itself.

The client's secrets, by identifier and expiry, never the secret itself:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b90-69da-722c-a168-2ef7f6f49692 -H "Authorization: Bearer <the token>" | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["secrets"], indent=4))'
```

```json
[
    {
        "id": "01a23b90-d5f6-71da-85ce-46b375221788",
        "created_at": "2026-12-03T11:01:17.413196Z",
        "expires_at": "2026-12-10T11:01:23.807643Z"
    },
    {
        "id": "01a23b90-eee0-7773-9707-bd23e4ca704c",
        "created_at": "2026-12-03T11:01:23.807643Z",
        "expires_at": "2027-12-03T11:01:23.807643Z"
    }
]
```

The previous secret now expires seven days after the rotation. To end it at once, in the console choose **End secret** beside it and type the client's name; or:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b90-69da-722c-a168-2ef7f6f49692/secrets/01a23b90-d5f6-71da-85ce-46b375221788 -H "Authorization: Bearer <the token>"
```

```text
204
```

> [!WARNING]
> Ending a secret stops at once whatever still uses it: every request with it is answered `invalid_client`. When a secret may have leaked, rotate with `--keep-previous-days 0`, or `"keep_previous_days": 0`, which ends the previous one in the same step.

## What changes

The application proves who it is with the new secret; a request with a secret that stopped is answered `invalid_client`, status `401`. Hodor records `oauth.client_secret_issued` for the new secret and `oauth.client_secret_revoked` for each secret it ends, with the secret's identifier and expiry, never the secret or its hash.

## Related

- [Concepts: client authentication methods](concepts.md#client-authentication-methods)
- [Secrets](../../architecture/contexts/oauth.md#secrets): how a secret is made, kept and checked
- [Security of applications](security.md)
