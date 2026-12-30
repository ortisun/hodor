# Withdraw a person's consent

A person who consented to an application keeps that consent until it expires or is withdrawn. Withdraw it for them when they ask, or when an application must no longer act for them: every active grant of the person for that client is revoked, and the application asks again at their next sign-in.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds, and `users:read` to see the consents.
- A person withdraws their own on their account pages; this page is for an administrator.

## To withdraw a consent

#### With the administration console

1. Under **Directory**, choose **Users**, then the person.
2. Under **Consents**, find the application, its scopes, and when the consent was given and expires.
3. Choose **Withdraw**, then **Withdraw consent** in the dialog.

#### With the administration interface

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/users/<the person's identifier>/consents -H "Authorization: Bearer <the token>"
curl -s -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/users/<the person's identifier>/consents/<the client's identifier> \
  -H "Authorization: Bearer <the token>"
```

The answer is `204`. A consent the person does not have, or that was already withdrawn, is `404` with `oauth.consent_not_found`.

## What changes

The person's refresh tokens for that client are refused at once, and its access tokens are no longer in force for introspection and UserInfo. The audit log records `oauth.consent_withdrawn` with `by` `administrator`, and `oauth.grant_revoked` for each grant, with you as the actor.

## Related

- [Withdrawing a consent](../../architecture/contexts/oauth.md#withdrawing-a-consent), in the OAuth context
- [Consents](../../api/admin-api.md#consents) in the administration interface
