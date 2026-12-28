# Answer a request about a person's data

A person may ask the tenant for everything it keeps about them, and for their account to be deleted. People do both themselves on their account pages; this page is for the administrator who answers a request that reached the tenant another way, such as by email to its privacy office ([a person's data](../../architecture/contexts/identity.md#a-persons-data), [Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)).

## Before you begin

- Make sure the request comes from the person: Hodor cannot tell who wrote to you.
- To export: a token or a console session with the permission `users:export`, which the role `tenant_administrator` holds and `tenant_auditor` does not. Through the console, a sign-in of the last five minutes.
- To delete: the permission `users:write`. Through the console, a sign-in of the last five minutes.

## To export a person's data

With the administration interface:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  -o ana-data.json \
  http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a/export
```

In the console, open the person's page and choose **Download the person's data**.

The file is the one the person downloads from their account page, in the format `hodor.personal_data.v1`: their profile, claims, attributes and identifiers, groups and organizations, factors without any secret, sessions, agreements, linked identities, and the latest 10,000 audit records about them. Of a record caused by you or another administrator, it keeps neither who nor the address; of a record that names another person, it keeps no details. `audit_records.more` is `true` when there are older records: [search the audit log](../audit/search-the-audit-log.md) with the person as the target to read them, and leave out what names others before you send them.

The export is recorded as `identity.personal_data_exported`, with you as the actor. Send the file to the person through a channel the tenant trusts: it says a great deal about them.

## To delete a person at their request

Remove them, as [manage a person](manage-a-person.md#to-remove-a-person) says: `DELETE /users/{user_id}`, or **Remove** on the person's page. It is done at once and cannot be undone.

Removing erases what every part of Hodor keeps of the person: their identifiers, names and attributes; their password, factors and recovery codes; their sessions; their agreements and the history of them; their linked identities; codes, links and messages sent to them; what SCIM set of them; and the record of decisions about them. What stays names them by their identifier only: the person's row with status Deleted, revoked grants, the roles given to the identifier, and the audit log.

A person who asked on their own page has `deletion_due_at` on their read: Hodor deletes them then, unless they sign in. Removing them sooner is allowed.

## To set how long Hodor waits

When a person asks on their own page, Hodor waits the tenant's **account deletion grace**, 14 days unless you change it, so that the person can change their mind by signing in. In the console, under **Settings**, **Tenant settings**, choose **Change** on the **Retention** card and type the **Days an account is kept after its deletion is asked**. With the administration interface:

```bash
curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"audit_records_days": 365, "sessions_days": null, "account_deletion_grace_days": 7}' \
  http://localhost:8080/tenants/acme/api/v1/administration/retention
```

or `hodor-cli tenant retention --slug acme --account-deletion-grace 7`. From 0 to 30 days; with 0, the worker deletes the account at its next pass.

## What the audit log keeps

Audit records are never changed, so a deleted person's records stay: they name the person by an identifier that no longer points at anyone, and keep the addresses the person's own requests came from. [The retention of the audit log](../audit/keep-records-for-a-time.md) removes them with the record. If your rules say you may not keep those addresses past a time, set the retention to that time, from 30 days.

What Hodor cannot erase is outside it: the tokens and records of the applications the person used, exports of the audit log you made, your logs and backups, and the hashes of the audit log kept outside the database. Deal with them as your rules say.

## Related

- [Manage a person](manage-a-person.md)
- [Manage your own account](manage-your-own-account.md#to-download-your-data), which the person follows
- [Security of people's accounts](security.md)
- [The administration interface](../../api/admin-api.md#exporting-a-persons-data)
