# Getting started: register a web application and sign a person in

At the end of this page, a web application is registered in the tenant `acme` with a confidential client, a person has signed in to it through Hodor, and you hold the person's ID token and access token and have read who they are. It takes about ten minutes on the development stack, and every command is run as written.

You play the application yourself, with `curl`: nothing needs to listen at its redirect address, since you copy the code from the browser's address bar.

## Before you begin

- The development stack is running, the tenant `acme` exists and a person has registered in it with a password: steps 1 to 3 of the [quick-start](../../operations/quick-start.md).
- A browser: Chromium, Chrome, Edge or Firefox. Safari refuses the session cookie over plain HTTP.
- `curl`, `openssl` and Python 3 on your machine.
- A shell opened at the root of the checkout, where every command below runs.

The development stack's passwords and keys are written in the repository. Nothing on this page belongs anywhere real.

## Step 1: Register the application

`hodor-cli` runs in the stack, as one more container. Give the long command a short name for this shell:

```bash
hodor_cli() { docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server "$@"; }
```

Register an application named Notes. `--first-party` says it belongs to whoever runs the tenant, so the person is not asked for consent:

```bash
hodor_cli application add --tenant acme --name "Notes" --first-party
```

```text
application 01a23b90-5ad7-77a2-b036-82ab0758b34a Notes
```

Keep its identifier, the second word, for the next step:

```bash
APPLICATION=01a23b90-5ad7-77a2-b036-82ab0758b34a
```

## Step 2: Create a client

Create a confidential client of Notes, allowed the authorization code grant and refresh tokens, with one redirect address on your own machine and the scopes `openid` and `email`:

```bash
hodor_cli client add --tenant acme --application "$APPLICATION" --name "Notes web site" --type confidential --grant authorization_code --grant refresh_token --redirect-uri http://127.0.0.1:3000/callback --scope openid --scope email
```

```text
client 01a23b90-69da-722c-a168-2ef7f6f49692
secret hodor_cs_864798fb191802bfbcad7ed22616d0931d0511807362e525d94682fbe181e151
expires 2027-12-03T11:00:49.754832132Z
```

> [!IMPORTANT]
> The secret is shown once. Hodor keeps only its hash and cannot show it again.

Keep both:

```bash
CLIENT_ID=01a23b90-69da-722c-a168-2ef7f6f49692
CLIENT_SECRET=hodor_cs_864798fb191802bfbcad7ed22616d0931d0511807362e525d94682fbe181e151
```

The client authenticates with `client_secret_basic`, the default for a confidential client, and must use PKCE, which is on unless turned off. A redirect address over plain HTTP is accepted only to a loopback address written as an address, such as `127.0.0.1`; the [redirect address](concepts.md#redirect-address) rules say why.

## Step 3: Send the person to sign in

Make a PKCE code verifier, a random value, and its code challenge, the base64url of its SHA-256:

```bash
VERIFIER=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
```

Print the address of the authorization request:

```bash
echo "http://localhost:8080/tenants/acme/oauth2/authorize?response_type=code&client_id=$CLIENT_ID&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback&scope=openid%20email&state=af0ifjsldkj&nonce=n-0S6_WzA2Mj&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

Then:

1. Open the address it prints in the browser.
2. Sign in with the email address and password you registered in the quick-start. If the browser is still signed in to `acme`, Hodor does not ask again and goes on to the next step at once.
3. The browser is sent to `http://127.0.0.1:3000/callback?code=…&state=af0ifjsldkj&iss=http%3A%2F%2Flocalhost%3A8080%2Ftenants%2Facme`. Nothing listens there, so the browser says it cannot connect: that is expected.
4. Copy the value of `code` from the address bar, up to the `&`.

```bash
CODE=<the code from the address bar>
```

> [!IMPORTANT]
> The code lives 60 seconds and is redeemed once. If step 4 answers `invalid_grant`, open the address of step 3 again for a new code.

## Step 4: Redeem the code for tokens

Send the code, the redirect address and the verifier to the token endpoint, with the client's identifier and secret in the `Authorization: Basic` header:

```bash
curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=authorization_code -d "code=$CODE" --data-urlencode redirect_uri=http://127.0.0.1:3000/callback -d "code_verifier=$VERIFIER" http://localhost:8080/tenants/acme/oauth2/token | tee tokens.json | python3 -m json.tool
```

```json
{
    "access_token": "eyJhbGciOiJFUzI1NiIsImtpZCI6…",
    "token_type": "Bearer",
    "expires_in": 300,
    "scope": "openid email",
    "refresh_token": "bKP8u0egU7Tv3HOmQd3_lRwtiwbM7eeFuTGBmuHUwl8",
    "id_token": "eyJhbGciOiJFUzI1NiIsImtpZCI6…"
}
```

The access token lives 300 seconds, five minutes. The refresh token comes because the client is allowed the `refresh_token` grant.

## Check that it works

Read who signed in at UserInfo, with the access token:

```bash
ACCESS_TOKEN=$(python3 -c 'import json; print(json.load(open("tokens.json"))["access_token"])')
curl -s http://localhost:8080/tenants/acme/oauth2/userinfo -H "Authorization: Bearer $ACCESS_TOKEN"
```

```json
{"email":"ana@example.com","email_verified":true,"sub":"01a23b90-8fc0-7370-8ee1-8214dfbbfbfe"}
```

Read the claims of the ID token, its middle part:

```bash
python3 -c 'import base64, json; part = json.load(open("tokens.json"))["id_token"].split(".")[1]; print(json.dumps(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))), indent=2))'
```

```json
{
  "acr": "urn:hodor:acr:single-factor",
  "amr": [
    "pwd"
  ],
  "at_hash": "fXq6h9wZ_pvAoIIu9CkguA",
  "aud": "01a23b90-69da-722c-a168-2ef7f6f49692",
  "auth_time": 1796295667,
  "exp": 1796295967,
  "iat": 1796295667,
  "iss": "http://localhost:8080/tenants/acme",
  "nonce": "n-0S6_WzA2Mj",
  "sid": "01a23b90-af55-75fa-8e73-5b9a4ad797a4",
  "sub": "01a23b90-8fc0-7370-8ee1-8214dfbbfbfe"
}
```

`aud` is your client, `nonce` is the one you sent, `sub` is the same person UserInfo named, and `amr` and `acr` say the person signed in with a password alone. This decodes the token without checking its signature: a real application checks it with the keys at `http://localhost:8080/tenants/acme/oauth2/jwks` before it trusts anything in it.

## Clean up

A client and an application are disabled, not removed. Disable both, and delete the file of tokens:

```bash
hodor_cli client disable --tenant acme --id "$CLIENT_ID"
```

```text
client 01a23b90-69da-722c-a168-2ef7f6f49692 disabled
```

```bash
hodor_cli application disable --tenant acme --id "$APPLICATION"
```

```text
application 01a23b90-5ad7-77a2-b036-82ab0758b34a disabled
```

```bash
rm tokens.json
```

To remove everything, stop the stack and delete its data, as [the quick-start](../../operations/quick-start.md#stop) says.

## Next steps

- [How applications work](how-it-works.md), to understand each step you just ran.
- [Register a client](register-a-client.md) from the administration console or the administration interface, and for a single-page or mobile application.
- [Rotate a client's secret](rotate-a-client-secret.md).
- [Troubleshooting](troubleshooting.md), if a step did not answer as shown.
