# Give a temporary password

When a person cannot recover their password by email, because their mail does not arrive or their address is wrong, an administrator gives them a temporary password. At their next sign-in the person chooses their own before they are signed in.

## Before you begin

- The permission `credentials:write`, which the role `tenant_administrator` holds; in the console, a sign-in of the last five minutes. Through the administration interface, the person's identifier and a token.
- A way to give the password to the person that you trust, such as a telephone call to a number you already know.
- A password the tenant's [password policy](set-the-policies-for-people.md) accepts and that is not in a list of breached passwords.

## To give a temporary password

#### With the administration console

1. Under **Directory**, choose **Users**, then the person.
2. Choose **Give a temporary password**.
3. Type the password twice, and the person's address to confirm.
4. Choose **Give the password**. The console forgets the password as the dialog closes: no screen shows it again.

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a/password \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"password": "plum orbit tundra seventy"}'
```

The answer is `204`. Every session of the person has ended, and a message tells them, at their address, that their password was changed.

## What the person does

1. They sign in with their address or username and the temporary password.
2. If they have a second factor, they give it.
3. The page says the password was given by an administrator and asks for their own. They choose one the policy accepts; the temporary one is refused.
4. They are signed in, with the password they chose.

The temporary password works until the person replaces it this way or on their security page. A sign-in with a passkey or a code by email does not ask for a new password, since it does not use the old one.

## What changes

The audit log records `authentication.temporary_password_given` and `credential.password_set` with `must_change`, with you as the actor; then, when the person chooses theirs, `credential.password_set`, `authentication.temporary_password_replaced` and `authentication.succeeded`, with the system as the actor of the sign-in.

## Related

- [Temporary passwords](../../architecture/contexts/credential.md#temporary-passwords)
- [Choosing a new password at a sign-in](../../architecture/contexts/authentication.md#choosing-a-new-password-at-a-sign-in)
- [Security of people's accounts](security.md)
