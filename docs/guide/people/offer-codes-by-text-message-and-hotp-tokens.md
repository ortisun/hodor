# Offer codes by text message and HOTP tokens

Let the people of a tenant add a phone number to their account, sign in with a code texted to it or use it as a second factor, and use a hardware token that shows a new code each time its button is pressed. Do it for people who have no smartphone for an authenticator application and no security key, and only for them where you can: a text message is the weakest factor Hodor offers.

> [!NOTE]
> Specified for Issue-190 and not built yet ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)). The commands, routes and screens below are what Issue-190 builds; none of them answers today.

![How a code by text message reaches a person: the server stores the code and puts the text in the queue; the worker hands it to the operator's gateway, Twilio or a relay; the gateway texts the phone; the person types the code back on the sign-in page](../../images/diagrams/authentication-text-message-code.svg)

## Before you begin

- **The operator sets a gateway on the worker.** `HODOR_SMS_PROVIDER` is `twilio`, with an account, an API key and a sender, or `http`, the address and token of a relay of the operator's that speaks to another provider ([the gateway](../../architecture/contexts/notification.md#the-gateway)). Without one, nothing is sent: codes wait and expire. On the development stack, the [development receiver of text messages](../../development/local-setup.md#the-development-receiver-of-text-messages) takes every text and sends none.
- **Decide which countries your people's numbers are from.** A number of a country you do not list is refused before anything is sent, which is what keeps fraud that pumps texts to numbers of expensive countries off the tenant's bill.
- The permission `users:write`, which the role `tenant_administrator` holds, for the console and the administration interface, with a sign-in of the last five minutes in the console; or `hodor-cli` on a machine that reaches the tenant's database.

> [!IMPORTANT]
> Whoever takes over a person's number, by moving it to a SIM card of their own or having it forwarded, receives the codes sent to it. A code by text message never reaches a level that requires a phishing-resistant factor, and NIST calls it a restricted authenticator: offer it beside a security key or an authenticator application, not instead of them.

## To turn on text messages for a tenant

There are three switches, all off for a new tenant, and a list of countries ([the text message policy](../../architecture/contexts/tenant.md#text-message-policy)):

| Switch | What it lets people do |
|---|---|
| Phone numbers | Add a number on the security page, verified by a code, and be found by it at the identifier step |
| A code to sign in | Sign in with a code texted to their number, in place of their identifier and password |
| A code as a second factor | Receive a code after their password, and count their number as a second factor |

#### With the administration console

1. Under **Settings**, choose **Tenant settings**, then **Change** on the **Text messages** card.
2. Turn on **Phone numbers**, and add each **Country calling code**, such as `55` for Brazil or `351` for Portugal.
3. Turn on **A code to sign in**, **A code as a second factor**, or both. The form says what each lets in before its button.
4. Type the tenant's slug and choose **Save**.

#### With hodor-cli

```bash
hodor-cli tenant text-messages --slug acme --phone-numbers on --second-factor on --country 55 --country 351
```

```text
acme text-messages phone-numbers on sign-in off second-factor on countries 55,351
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/t/acme/api/v1/admin/text-messages \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -H 'If-Match: <the ETag of the read>' \
  -d '{"phone_numbers": true, "sign_in": false, "second_factor": true, "countries": ["55", "351"]}'
```

```json
{ "phone_numbers": true, "sign_in": false, "second_factor": true, "countries": ["55", "351"] }
```

A use turned on while phone numbers are off, or phone numbers on with no country, is refused with `422` and `tenant.settings_invalid`.

> [!IMPORTANT]
> Turning **A code as a second factor** off while the tenant requires a second factor sends everyone whose only second factor is their phone to set up another at their next sign-in, trusting whoever holds their password at that moment. Ask them to add an authenticator application or a security key first.

## How a person adds a phone number

The person does it; an administrator cannot ([why](../../architecture/contexts/identity.md#phone-numbers)).

1. On **Security**, `/account/security` of the tenant's pages, they choose **Add a phone number**. The page warns them that a text message is the weakest second factor and offers a stronger one.
2. They type their number, with its country code, such as `+55 11 91234-5678`. A code is texted to it.
3. They type the code within five minutes. The number becomes a login identifier and, when the tenant uses text messages as a second factor, a second factor. They receive an email, `phone_number_added`.

When the number was another person's of the tenant, it moves to the one who just typed the code: operators give numbers again. The other person is told by email.

## To give a person an HOTP token

A person can set up an application that counts presses on **Security**, as for an authenticator application. A hardware token, whose secret its maker gave you, is imported by an operator:

```bash
hodor-cli hotp import --tenant acme --user ana@example.com --secret-file token-4512.txt --digits 6
```

```text
hotp 0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a in-use digits 6 counter 0
```

The file holds the token's secret, in Base32 or hexadecimal; delete it once the token is imported. The secret is never an argument of the command, so it stays out of the shell's history. When the token is the person's first second factor, the command prints their new recovery codes once: give them to the person with the token.

A token pressed too many times away from Hodor stops being accepted. The person then chooses "my token's codes are not accepted" at the sign-in step and types two codes in a row; Hodor finds them within the next thousand presses and goes on from there ([resynchronizing](../../architecture/contexts/credential.md#resynchronizing)).

## To remove a person's number or token

For a person who lost their phone or their token:

- In the console, on the person's page, choose **Remove the phone number** or **Remove the HOTP token**, and type their address.
- Through the administration interface, `DELETE /users/{user_id}/phone-number` or `DELETE /users/{user_id}/factors/hotp`, with `users:write` or `credentials:write`.
- With `hodor-cli hotp remove --tenant acme --user ana@example.com` for a token.

The person adds a new number themselves, which the old holder of a lost phone can no longer receive codes on once it is removed.

## What changes

- A person's read, `GET /users/{user_id}`, holds an identifier of kind `phone`, verified; their factors show `hotp` and `phone_number`.
- The audit log records `tenant.settings_changed` for the policy, `identity.identifier_added` and `identity.identifier_verified` for a number, `identity.identifier_removed` when it is removed or moves, `authentication.text_message_sent` for every code texted to a person, and `credential.hotp_enrolled`, `credential.hotp_resynchronized` and `credential.hotp_removed` for a token. No event carries a number or a code.
- The `amr` of a sign-in with a code by text message holds `sms`, and with an HOTP token `otp`.
- The metric `hodor.notification.text_messages`, by outcome and provider, counts the texts the worker sent: each costs the operator money.

## Related

- [Codes by text message](../../architecture/contexts/authentication.md#codes-by-text-message), the specification, with their limits
- [HOTP tokens](../../architecture/contexts/credential.md#hotp-tokens)
- [Phone numbers](../../architecture/contexts/identity.md#phone-numbers)
- [The threat model](../../security/threat-model.md#people-and-their-attributes), Threat-Identity-11 to 13
- [Set the tenant's policies for people](set-the-policies-for-people.md)
