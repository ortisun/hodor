# Search the audit log

Find the records of one person, one client, one address or one kind of event, over a span of time. Search when you investigate what happened, or check what an administrator did.

## Before you begin

- An administrator of the tenant with the permission `audit:read`, which the roles `tenant_administrator` and `tenant_auditor` hold, and an access token of the administration interface. On the development stack, step 4 of the [quick-start](../../operations/quick-start.md) prints one.
- What you look for: an identifier of a user or a client, an address, an event type. Event types are listed on the page of each context, such as [the events of the identity context](../../architecture/contexts/identity.md#events).

## To search the audit log

#### With the administration console

The console lists the audit log a page at a time and shows one record whole with its hashes. Its filters come with the console's screens of Milestone 23 (Issue-174); until then, search with the administration interface.

#### With the administration interface

Ask for the records of one actor and one context, newest first:

```bash
curl -s -G http://localhost:8080/t/acme/api/v1/admin/audit-records \
  -H "Authorization: Bearer <the token>" \
  --data-urlencode "filter[actor]=user:0193f1c2-7d1e-7c55-a4f2-5be0a3c1d9e4" \
  --data-urlencode "filter[action]=identity.*" \
  --data-urlencode "sort=-sequence" \
  --data-urlencode "limit=20"
```

```json
{
  "items": [
    {
      "sequence": 42,
      "action": "identity.user_suspended",
      "occurred_at": "2026-11-20T14:03:11.482913Z",
      "recorded_at": "2026-11-20T14:03:11.731002Z",
      "actor": { "kind": "user", "id": "0193f1c2-7d1e-7c55-a4f2-5be0a3c1d9e4" },
      "correlation_id": "0193f1d0-0a51-7e2b-9b0e-29c8f1d1a6b3",
      "client": null,
      "address": "203.0.113.7",
      "details": { "user_id": "0193f1c4-2e10-7f3a-8e55-6b1f4d0e9a72", "reason": "left the company" },
      "previous_hash": "9a41…",
      "hash": "c07e…"
    }
  ],
  "next_cursor": "-42"
}
```

Other searches:

| To find | Send |
|---|---|
| Everything done to one person | `filter[target]=<the user's identifier>` |
| What one client asked for | `filter[client]=<its client_id>` |
| What came from one network | `filter[address]=203.0.113.0/24` |
| Every failed sign-in of a day | `filter[action]=authentication.failed`, `filter[since]=2026-11-20T00:00:00Z`, `filter[until]=2026-11-21T00:00:00Z` |
| What Hodor did on its own | `filter[actor]=system` |

To read the next page, send the same filters with `cursor` set to `next_cursor`. When `next_cursor` is missing, there is nothing more.

## What changes

Nothing: a search reads. It never shows a record of another tenant, whatever the filters or the cursor say.

## Related

- [The audit log in the administration interface](../../api/admin-api.md#the-audit-log): every filter and every refusal
- [Searching](../../architecture/contexts/audit.md#searching)
- [Troubleshooting](troubleshooting.md)
