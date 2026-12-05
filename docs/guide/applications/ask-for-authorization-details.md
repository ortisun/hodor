# Ask for exactly what an application needs

A scope says "make payments"; an application that is about to make one payment of 45 euros to one merchant can ask for exactly that with rich authorization requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)). The application sends `authorization_details`, a JSON array of details; the person reads each detail on the consent page, in words the tenant's administrator wrote, before allowing it; and the resource server reads what was allowed in the access token. This page is for the administrator who registers the types of details an interface accepts, and for the developer of the application that asks for them.

> [!NOTE]
> Rich authorization requests are specified and not built yet: Issue-197 of Milestone 27 builds them ([progress](../../product/progress.md#milestone-27--devices-assertions-and-detailed-requests)). The commands and answers on this page are what Hodor will do once it is built.

## Before you begin

- A resource server for your interface ([register a client](register-a-client.md)), and the permission `applications:write`, or `hodor-cli` on a machine that reaches the tenant's database.
- The client of the application that will ask, with the authorization code grant.
- What a detail of your interface holds, written as a JSON Schema that keeps to [Hodor's profile of draft 2020-12](../../architecture/contexts/oauth.md#the-schema-of-a-type).

## How it works

![How a client asks for a payment with rich authorization requests: the administrator registers the type on the resource server; the client pushes its request with authorization_details to Hodor's pushed request endpoint, which checks each detail against its type; the person's browser opens the consent page, which shows the details in the administrator's words; the client redeems the code at the token endpoint and gets an access token carrying the details; the resource server reads them from the token or at introspection](../../images/diagrams/oauth-rich-authorization-requests.svg)

1. An administrator registers the type `payment_initiation` on the payments interface's resource server, with its schema, its name and its summary in each language.
2. The application pushes its request to the pushed request endpoint, with `authorization_details` holding one payment.
3. Hodor checks the detail against its type.
4. The application sends the person's browser to the authorization endpoint, which sends it on to the consent page.
5. The consent page shows the payment in the administrator's words, and the person allows it.
6. The application redeems the code at the token endpoint.
7. Hodor answers an access token whose `authorization_details` hold the payment, and the same details in the answer.
8. The application calls the payments interface with the access token.
9. The interface reads the details from the token, or asks the introspection endpoint.

The rules behind each step are in [rich authorization requests](../../architecture/contexts/oauth.md#rich-authorization-requests).

## To register a type of authorization details

A type belongs to one resource server. Its **type** is what every detail of it holds in `type`; choose one that is easy to copy, in ASCII, and unique in the tenant. Its **summary** is the sentence the consent page shows, with placeholders, such as `{/creditorName}`, that the page fills with the detail's values. A placeholder may only name a member whose values the schema bounds to 100 characters: give strings a `maxLength`.

Write the schema to a file, `payment.schema.json`:

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["actions", "instructedAmount", "creditorName"],
  "properties": {
    "actions": { "type": "array", "minItems": 1, "items": { "enum": ["initiate", "status", "cancel"] } },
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
}
```

Every object is closed: a member the schema does not name is refused, whether or not it says `"additionalProperties": false`. Do not define `type` at the top: Hodor checks it.

#### With the administration console

1. Under **Access**, choose **Authorization**, then the resource server.
2. Under **Types of authorization details**, choose **Register a type**.
3. Type the **Type**, `payment_initiation`.
4. Type the **Name** and the **Summary** in English, and, if you want, in Brazilian Portuguese.
5. Paste the schema into **Schema**.
6. Choose **Save type**. A refusal names the place in the schema or the summary that breaks a rule.

#### With hodor-cli

```bash
hodor-cli resource-server add-details-type --tenant acme --resource-server 0193f1e0-5b2a-7c11-9e3d-4a8f2c6b1d70 --type payment_initiation --schema payment.schema.json --name 'en=Payment' --name 'pt-BR=Pagamento' --summary 'en=Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}' --summary 'pt-BR=Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}'
```

```text
0193f8a0-2c4d-7e51-8a90-3b6d5f1c2e84
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/t/acme/api/v1/admin/resource-servers/0193f1e0-5b2a-7c11-9e3d-4a8f2c6b1d70/authorization-details-types -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d @- <<'EOF'
{
  "type": "payment_initiation",
  "display": {
    "en": { "name": "Payment", "summary": "Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}" },
    "pt-BR": { "name": "Pagamento", "summary": "Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}" }
  },
  "schema": <the content of payment.schema.json>
}
EOF
```

The answer is `201` with the type; the reference is [authorization details types](../../api/admin-api.md#authorization-details-types).

> [!IMPORTANT]
> Hodor reads only the keywords of its profile and refuses any other, such as `oneOf`, `anyOf` or `patternProperties`, rather than ignoring it. A `$ref` names only `#/$defs/<name>` of the same schema: nothing is ever fetched.

## To check a detail against the type

Before an application sends real requests, check a sample detail. Nothing is stored.

```bash
hodor-cli resource-server check-details-type --tenant acme --id 0193f8a0-2c4d-7e51-8a90-3b6d5f1c2e84 --detail sample.json
```

```text
valid
en: Pay "45.00" "EUR" to "Merchant A"
pt-BR: Pagar "45.00" "EUR" a "Merchant A"
```

A detail the schema refuses prints the first failure by its place, such as `/instructedAmount/currency: does not match the pattern`, and the command exits with 1. Through the administration interface the same check is `POST …/authorization-details-types/{type_id}:check`.

## To let a client ask for the type

A client asks only for the types an administrator allowed it.

#### With the administration console

1. Under **Access**, choose **Applications**, then the application, then the client.
2. Under **Authorization details types it may ask for**, choose `payment_initiation`.
3. Choose **Save client**.

#### With hodor-cli

When you create the client, give `--authorization-details-type payment_initiation`, once per type, to `hodor-cli client add`.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/t/acme/api/v1/admin/clients/0193f1d0-8e2b-7a44-b1c9-6d0f3e5a2b17 -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"authorization_details_types": ["payment_initiation"]}'
```

## To ask for authorization details from an application

1. **Push the request** with `authorization_details`, a JSON array written as a string in the form. Push it rather than putting it in the browser's address: a request through the browser can be changed on its way, and a long one may not fit.

   ```bash
   curl -s -X POST http://localhost:8080/t/acme/oauth2/par -u '0193f1d0-8e2b-7a44-b1c9-6d0f3e5a2b17:<the client secret>' -d response_type=code -d redirect_uri=https://shop.example.com/callback -d code_challenge=K2-ltc83acc4h0c9w6ESC_rEMTJ3bwc-uCHaoeK1t8U -d code_challenge_method=S256 -d state=af0ifjsldkj -d scope=openid --data-urlencode 'authorization_details=[{"type":"payment_initiation","actions":["initiate","status"],"instructedAmount":{"currency":"EUR","amount":"45.00"},"creditorName":"Merchant A"}]'
   ```

   ```json
   {
     "request_uri": "urn:ietf:params:oauth:request_uri:2YotnFZFEjr1zCsicMWpAA2YotnFZFEjr1zCsicMWpA",
     "expires_in": 60
   }
   ```

   A detail Hodor refuses is answered `400` with `invalid_authorization_details`, whose `error_description` names the detail and the place.

2. **Send the browser** to the authorization endpoint with `client_id` and `request_uri`. The person signs in if they must, then reads the payment on the consent page and chooses **Allow**. A request with details always asks the person, even for a first-party application.
3. **Redeem the code** at the token endpoint as usual. The answer carries the details the token holds:

   ```json
   {
     "access_token": "eyJ…",
     "token_type": "Bearer",
     "expires_in": 300,
     "scope": "openid",
     "id_token": "eyJ…",
     "authorization_details": [
       {
         "type": "payment_initiation",
         "actions": ["initiate", "status"],
         "instructedAmount": { "currency": "EUR", "amount": "45.00" },
         "creditorName": "Merchant A"
       }
     ]
   }
   ```

   Compare them with what you asked for before you act on the token.

4. **Ask for less, when you need less.** At a refresh, or when you redeem the code, `authorization_details` may ask for details the grant covers: the same type and members, equal values, and arrays with fewer values, such as `"actions": ["status"]`. Leaving a member out is not asking for less, and is refused.

## What the person sees

The consent page names the application, then shows each detail as a card: the type's name, "Payment", the resource server's name, and the summary in the person's language, such as Pay 45.00 EUR to Merchant A, with the application's three values quoted and set apart from the page's words. Under it, folded, **What the application sent** lists every member by its place. The person allows or denies the whole request.

The device page and the account page's sign-ins waiting show details the same way, when a device or a backchannel request carries them.

## What the resource server reads

The access token carries the claim `authorization_details`, with the details whose type belongs to a resource server among its audiences. A resource server that introspects gets `authorization_details` in the answer, with only the details of its own types. Read the details as your type defines them, and refuse a call they do not allow: Hodor checked that they match the schema and that the person allowed them, not what your interface does with them.

## Limits

| What | Limit |
|---|---|
| Types of a resource server | 20 |
| Types of a tenant | 200 |
| Types a client may ask for | 20 |
| A schema | 16 kibibytes, 16 levels, 200 properties, 32 entries in `$defs` |
| A `pattern` | 200 characters |
| A name, a summary | 100 and 300 characters; 10 placeholders |
| `authorization_details` in a request | 8 kibibytes, 10 details, 10 levels |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Saving a type is refused with `oauth.authorization_details_schema_unsupported` | The schema uses a keyword outside Hodor's profile, named in the detail | Write the rule with the profile's keywords, or make two types |
| Saving a type is refused with `oauth.authorization_details_display_invalid` | A placeholder names a member the schema does not define, or one without a bound of 100 characters | Give the member a `maxLength` of 100 or less, an `enum`, or name another member |
| `invalid_authorization_details` naming a type | The tenant has no such type, or the client may not ask for it | Register the type, and allow it to the client |
| `invalid_authorization_details` naming a member | The detail breaks its schema: a member the schema does not name, a wrong value or a missing one | Check the detail against the type, and correct it |
| `invalid_authorization_details` at a refresh | The refresh asks for more than the person allowed, or leaves a member out | Ask for the details of the grant, with fewer values in their arrays at most |
| `consent_required` with `prompt=none` | A request with details always asks the person | Send the request without `prompt=none` |

## Security

- **The page's words are the administrator's.** The application's values appear only where a placeholder puts them and in the folded list, quoted, bounded and never as markup; a value with a control character or a character that reverses the direction of text is refused ([Threat-OAuth-25](../../security/threat-model.md#oauth-2x)).
- **Details are narrowed, never widened**, at a refresh, a code's redemption and a token exchange, and a token carries only the details of its audiences ([Threat-OAuth-26](../../security/threat-model.md#oauth-2x)).
- **Schemas cannot be turned against Hodor**: no address is fetched, patterns match in linear time, and every size is bounded ([Threat-OAuth-24](../../security/threat-model.md#oauth-2x)).
- **Details may hold personal data**, such as an account number. Hodor keeps them on the grant and in the person's consent history, erased with the person, and no event or log carries their values.

## Related topics

- [Rich authorization requests](../../architecture/contexts/oauth.md#rich-authorization-requests), the full rules
- [Authorization details types](../../api/admin-api.md#authorization-details-types), in the administration interface
- [Decision 0136](../../decisions/0136-rich-authorization-requests.md)
- [Pushed authorization requests](../../architecture/contexts/oauth.md#pushed-authorization-requests)
