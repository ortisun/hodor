# Change an email address

A person's email address is changed by the person on their profile page, or by an administrator for them. Either way the new address is proved first: a link goes to it, and the address becomes the account's only when the person follows the link.

## Before you begin

- For the person: be signed in, and have signed in within the last five minutes; the page asks you to sign in again otherwise.
- For an administrator: the permission `users:write`, and in the console a sign-in of the last five minutes; through the administration interface, the person's identifier and a token.
- The new address must be one no other person of the tenant has.

## To change your own address

1. Open your profile page, `/tenants/<tenant>/account/profile`.
2. Under **Email address**, choose **Change address**, type the new address and send it.
3. Open the message that arrives at the new address and follow its link within 24 hours.
4. The page that opens says the address is now your account's. Sign in with it from now on.

The message reaches the new address only if it can be used. Until you follow the link, your previous address keeps working, and the new one does not.

## To change a person's address for them

#### With the administration console

1. Under **Directory**, choose **Users**, then the person.
2. Choose **Change email address** and type the new address.
3. Type the person's current address to confirm, and choose **Send the link**. The page says until when the link works.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a:change-email \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"email": "ana.souza@example.com"}'
```

```json
{ "email": "ana.souza@example.com", "expires_at": "2026-12-04T10:00:00Z" }
```

Tell the person to follow the link in the message. An address another person has is refused with `409` and `identity.identifier_taken`.

## What changes

When the link is followed, the new address is the person's primary address, verified, and the previous one is removed from the account and told by a message that the address was changed. The audit log records `authentication.email_change_requested` when the link is sent, and `authentication.email_changed` with `identity.identifier_added`, `identity.identifier_verified`, `identity.primary_identifier_changed` and `identity.identifier_removed` when it is followed. No event carries an address.

## Related

- [Changing a person's email address](../../architecture/contexts/identity.md#changing-a-persons-email-address)
- [Changing one's email address](../../api/interaction-api.md#changing-ones-email-address) in the interaction interface
- [Troubleshooting](troubleshooting.md)
