# The certification deployment

This page is the runbook of `deploy/certification/`, which Issue-142 built: a public deployment of Hodor, the tenants, clients and person each plan of the OpenID Foundation's hosted suite needs, the configuration to paste into the suite, and, once the plans have run, the clients disabled and the keys revoked before the logs are published. [How certification is obtained](certification.md) says what the Foundation asks and who does what; [Decision 0051](../decisions/0051-conformance-runs-and-certification.md) says when. This page says how.

**Nothing real goes into this deployment.** Its tenants, clients, person and keys exist for the run and are retired before the logs are published, as the Foundation advises: "The full supplied log files will be published as part of a successful certification and these may contain client credentials, private keys" ([submission rules](https://openid.net/certification/fapi_op_submission/)). Use a host, a name and secrets made for it, and reset the host afterwards.

## What it is made of

| File | What it is |
|---|---|
| `deploy/certification/compose.yaml` | An override of the [installation with Docker](install-with-docker.md): the same database, server and worker, under the project name `hodor-certification`, with the web server of the profile `https` reading `Caddyfile`, and a mail server that delivers nothing |
| `deploy/certification/Caddyfile` | The web server's settings: the certificate, the versions of TLS and the cipher suites ([the web server](#the-web-server)) |
| `deploy/certification/.env.example` | The settings to copy to `.env` and fill in |
| `deploy/conformance/fapi-resource.mjs` | The protected resource of the two FAPI 2.0 profiles of client credentials bound to a certificate, run by `compose.yaml` under the profile `fapi` ([the resource server of client credentials](#the-resource-server-of-client-credentials)) |
| `deploy/certification/plans.json` | The plans of 0.5.0, the variants of each, the tenants and clients they need, the features each needs and what discovery names for each ([the features of each plan](#the-features-of-each-plan)) |
| `deploy/certification/certification.mjs` | The script: `make` makes everything, checks that it works, and prints the configuration of every plan; `retire` disables, revokes and suspends everything it made, and checks that nothing still works |
| `deploy/certification/test/` | Its test, against a stand-in for `hodor-cli` and for Hodor ([how it is tested](#how-it-is-tested)) |

The script needs Node.js 24 and nothing else: no package to install. It runs `hodor-cli` through `docker compose run`, the way an operator of the installation does, and reaches Hodor and the mail server over HTTP from the host it runs on.

## What the owner needs first

- **A host reachable from the internet**, with Docker and Docker Compose 2.20 or newer. Two processor cores and 4 gibibytes of memory are enough: the suite runs one test at a time.
- **A name for it**, such as `hodor-certification.example.org`, whose address record points at the host. It becomes the start of every issuer, `https://<name>/tenants/certification`, and is named in the Certification of Conformance as the deployment. Choose it before the first run: a certification is of one deployment, and a different endpoint is a different deployment ([the frequently asked questions](https://openid.net/certification/what-is-self-certification-faq/)).
- **Ports 80 and 443 open to the internet.** Port 80 answers the certificate authority's challenge, and is redirected to port 443 otherwise; port 443 is where the hosted suite, and the owner's browser, reach Hodor. If a firewall stands in front, it must let in the hosted suite's address for outbound calls, which the Foundation publishes on its testing pages.
- **The Hodor image of the version to certify**, such as `ghcr.io/ortisun/hodor:0.5.0`. The version string of the declaration is this version.
- **An account on the hosted suite**, `https://www.certification.openid.net`, which the owner signs in to with Google or GitLab.

## The web server

Hodor does not end TLS; the web server in front of it does, and the suite checks what it negotiates ([Decision 0052](../decisions/0052-security-profiles.md#what-the-web-server-in-front-must-do)). `Caddyfile` sets Caddy so that every profile Hodor will be certified for, those of 0.5.0 and of 0.6.0, finds what it asks:

- **A certificate from Let's Encrypt** for the name in `HODOR_PUBLIC_URL`, obtained and renewed by Caddy. The suite refuses a certificate it cannot verify, so a certificate of one's own making will not do.
- **An RSA key**, because the cipher suites FAPI 1.0 Advanced names for TLS 1.2 are those of RSA.
- **TLS 1.2 and 1.3 only.** On TLS 1.2, only `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`: the two of the four suites FAPI 1.0 Advanced allows that Caddy offers, and two that RFC 9325 recommends for FAPI 2.0. TLS 1.3 chooses its own suites, all of them allowed.
- **The address of each client forwarded** in `X-Forwarded-For`, replacing any the client sent, as the installation expects ([the address of each client](install-with-docker.md#the-address-of-each-client)).
- **No client certificate is asked for at `HODOR_PUBLIC_URL`**, and `Client-Cert` and `Client-Cert-Chain` are removed from every request there. The profiles of 0.5.0 never present one, and a browser asked for one may show the person a choice of certificates.
- **A second name for the FAPI profiles**, which present client certificates. `Caddyfile` holds its site, commented out: for a FAPI profile, point a second name at the host, set it in `.env` as `HODOR_MTLS_PUBLIC_URL`, add `HODOR_CLIENT_IDENTITY_HEADER=client-cert`, and uncomment the site. Caddy then asks for a certificate there without checking it, and forwards it in `Client-Cert`; Hodor checks it, and names its endpoints at that name in discovery as `mtls_endpoint_aliases` ([the endpoints for mutual TLS](../architecture/contexts/oauth.md#the-endpoints-for-mutual-tls)). The FAPI plans and what they need of the tenants are Issue-147's.

## The resource server of client credentials

Two profiles of the FAPI 2.0 Security Profile, client credentials with `private_key_jwt` or mutual TLS and tokens bound to the certificate, call a protected resource with a request that has no body, which no resource of Hodor takes. The resource is part of the harness, not of what is certified, and Hodor has no endpoint for it ([Decision 0114](../decisions/0114-the-protected-resource-of-the-fapi-client-credentials-plans.md)). The deployment runs the conformance stack's resource server, `deploy/conformance/fapi-resource.mjs`, as the service `fapi-resource` of `compose.yaml`, under the Compose profile `fapi`:

- **Where the hosted suite reaches it**: `https://<second name>/fapi-resource/accounts`, the plan's `resourceUrl`. The second name's site of `Caddyfile` sends that path to the service with the certificate the suite presented in `Client-Cert`, and every other path to Hodor; it is commented out with the rest of the site.
- **What it checks**: the token of `Authorization: Bearer`, introspected at the tenant's introspection endpoint inside the deployment, `http://server:8080/tenants/<tenant>/oauth2/introspect`, by a confidential client of the application whose resource server the token is for; then that the token's `cnf.x5t#S256` is the SHA-256 of the certificate presented. It answers `200` with the token's client and scope, and `401` otherwise, as [the conformance stack's](conformance.md#the-resource-server-of-client-credentials) does.
- **What `.env` gives it**: `FAPI_RESOURCE_INTROSPECTION_URL`, the tenant's introspection endpoint inside the deployment, and `FAPI_RESOURCE_CLIENT_ID` and `FAPI_RESOURCE_CLIENT_SECRET`, the introspecting client's, which the owner makes with the FAPI tenant and its resource server, until `certification.mjs` makes them. `COMPOSE_PROFILES=fapi` starts it.
- **What it is not**: a resource of Hodor's. It stops with the deployment. Its client is retired with the FAPI clients once `certification.mjs` makes them; until then the owner disables it through the administration interface after the last plan, as `retire` would.

## Limits on requests

The hosted suite sends every request of a plan from one or a few addresses of its own, and a plan's tests follow one another within seconds: the dynamic registration plan can register more clients in a minute than the default ceiling of 30 registrations per address allows ([limits on requests](../architecture/contexts/tenant.md#limited-endpoints-and-their-ceilings)). A test answered `429` fails. So `.env.example` sets `HODOR_REQUEST_LIMITS`, which the installation passes to the server, raising every ceiling per address and per client to 100,000 requests a minute, as the [conformance stack](conformance.md#how-it-runs) does, and keeping the defaults per tenant. The deployment serves the certification alone, for the hours its plans take, and nothing real.

## Starting the deployment

On the host, in a checkout of the repository at the tag of the version to certify:

1. Copy the settings and fill them in. Every secret in it is new, made for this deployment alone.

    ```bash
    cp deploy/certification/.env.example deploy/certification/.env
    ```

    `.env.example` says how to make each value: the image, `HODOR_PUBLIC_URL` with the name above, a password for each database role, and `HODOR_SECRET_KEYS`.

2. Start it.

    ```bash
    docker compose --env-file deploy/certification/.env \
      -f deploy/install/docker/compose.yaml -f deploy/certification/compose.yaml \
      up --detach --wait
    ```

    The two files are read together: the paths in the second are written from the folder of the first, as Compose reads them. The project is `hodor-certification`, so that it never shares containers or volumes with an installation on the same host.

3. Check that the internet sees it: from another machine, `https://<name>/tenants/system/.well-known/openid-configuration` answers with Hodor's JSON, behind a certificate the browser trusts.

The mail server, Mailpit, catches every message Hodor sends and delivers none. Its interface is published on `127.0.0.1:8025` of the host alone; the script reads the link that lets it set the person's password from there.

## Making what the plans need

```bash
node deploy/certification/certification.mjs make
```

The script reads `deploy/certification/.env` for `HODOR_PUBLIC_URL`, checks that Hodor answers there, and makes, through `hodor-cli`, everything every plan of 0.5.0 needs ([the features of each plan](#the-features-of-each-plan)):

- **The tenant `certification`**, with an application of its own, first party, so that consent is not asked, for the plans whose clients are registered by hand: Basic, Config, Implicit, Hybrid, the three Form Post plans and the logout plans.
- **Its clients**, each confidential, without PKCE, as the Basic plan of 2014 needs, reading unsigned request objects, with the grants `authorization_code` and `refresh_token`, the scopes `openid`, `profile`, `email`, `address`, `phone` and `offline_access`, the suite's redirect address `https://www.certification.openid.net/test/a/<alias>/callback` and its address after logout `…/post_logout_redirect`, and every response type that is built; a client with a type that returns an access token is [marked](../architecture/contexts/oauth.md#the-mark-for-access-tokens-through-the-browser) for it with `--browser-access-tokens`, with no scope beyond those of OpenID Connect, and is therefore a finding of the tenant's security posture for as long as the deployment stands:
    - two that send their secret by `client_secret_basic` and one by `client_secret_post`, the three clients of the Basic plan, whose ID tokens are signed with `ES256`, `RS256` and `PS256`;
    - one for the RP-Initiated plan, with no logout address of its own;
    - one for the Back-Channel plan, with the suite's `…/backchannel_logout` as its back-channel logout address, `sid` required;
    - one for the Front-Channel plan, with `…/frontchannel_logout`.
- **The tenant `certification-session`**, for the Session plan alone, with [session management](../architecture/contexts/oauth.md#session-management) turned on by `hodor-cli tenant session-management --enabled on`: a tenant turns it on for all its clients, and the other plans need not see it.
- **The tenant `certification-dynamic`**, for the Dynamic and 3rd Party-Init plans, once the registration endpoint and managing a registration are built: client registration turned on, open, for an application of registered clients that is never first party, and only for addresses on the suite's host and on `example.org` and `openid.net`, the two hosts the Dynamic plan names in its registrations besides its own. It has no client of its own: the suite registers one at the start of each test, reads it back, and removes it at the end. Its policy allows `code`, `id_token` and `code id_token`, never a type that returns an access token, which needs an administrator's mark that a registered client never has ([Decision 0083](../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)); the Dynamic plan runs with `code`, and discovery names every type whatever the policy says. It lets the confidential clients the suite registers go without PKCE, since the Dynamic plan sends no code challenge; a public client still uses it ([Decision 0089](../decisions/0089-confidential-clients-registered-without-pkce.md)).
- **In each tenant, the person the owner signs in as**, `certification@example.com` unless `CERTIFICATION_PERSON_EMAIL` says otherwise, made by an administrator through the administration interface and given every standard claim, so that the tests of the scopes find each claim they want. The script chooses a long random password and sets it through recovery, reading the link from the mail server. The administrator is `certification-operator@example.com`, made by `hodor-cli admin bootstrap` with a token that lives ten minutes, used for this alone.

**What it checks before printing.** Each tenant's discovery document must name what its plans need of it, as `plans.json` says for each feature under `discovery`: `frontchannel_logout_supported` for the Front-Channel plan, `check_session_iframe` for the Session plan, `registration_endpoint` for the Dynamic and 3rd Party-Init plans. Each client it made must be accepted at the token endpoint: asked for a refresh token that does not exist, with its own secret, it must be told `invalid_grant`, never `invalid_client`. When a check does not hold, the script prints nothing on its standard output and ends in failure, naming the check; what it made stays in `state.json`, for `retire`.

**The alias.** The suite's addresses for a test contain an alias, which "should be unique to yourself" among everyone who uses the hosted suite ([OpenID Provider testing](https://openid.net/certification/connect_op_testing/)). The script makes one, `hodor-` and eight random hexadecimal digits, unless `CERTIFICATION_ALIAS` gives it, and registers every client with it. Every plan uses the same alias, so the plans are run one at a time.

**What it prints** on its standard output is one JSON document, and nothing else; what it is doing goes to the standard error:

```json
{
  "suite": "https://www.certification.openid.net",
  "alias": "hodor-3fa9c2d1",
  "version": "0.5.0",
  "person": { "email": "certification@example.com", "password": "…" },
  "plans": [
    {
      "profile": "Basic OP",
      "plan": "oidcc-basic-certification-test-plan",
      "variant": { "server_metadata": "discovery", "client_registration": "static_client" },
      "file": "01-basic.json",
      "configuration": {
        "alias": "hodor-3fa9c2d1",
        "description": "Hodor 0.5.0, Basic OP",
        "server": { "discoveryUrl": "https://<name>/tenants/certification/.well-known/openid-configuration" },
        "client": { "client_id": "…", "client_secret": "…" },
        "client2": { "client_id": "…", "client_secret": "…" },
        "client_secret_post": { "client_id": "…", "client_secret": "…" }
      }
    }
  ],
  "checks": [
    { "what": "discovery of certification-session names check_session_iframe", "held": true }
  ],
  "waiting": []
}
```

A plan whose clients the suite registers, the Dynamic and 3rd Party-Init plans, has no client in its configuration, only the name the suite gives the clients it registers, `client.client_name`, as `configuration` of its entry in `plans.json` says. `waiting` is empty: every plan of 0.5.0 is ready.

It also writes each plan's `configuration` alone to a file of `deploy/certification/output/`, named as `file` says, ready to paste, and what it made, with the secrets, to `deploy/certification/output/state.json`, which `retire` reads. That folder is ignored by git, readable by the owner alone, and is lost with the host: keep it until the deployment is retired.

The script refuses to run `make` twice on one deployment. To start again, retire, reset the deployment ([afterwards](#afterwards)) and run it anew.

| Setting | What it is | Unless given |
|---|---|---|
| `HODOR_PUBLIC_URL` | Hodor's address, as the deployment has it | Read from `deploy/certification/.env` |
| `CERTIFICATION_SUITE_URL` | The hosted suite | `https://www.certification.openid.net` |
| `CERTIFICATION_ALIAS` | The alias of every plan | `hodor-` and eight random hexadecimal digits |
| `CERTIFICATION_PERSON_EMAIL` | The person's address | `certification@example.com` |
| `CERTIFICATION_MAIL_URL` | The mail server's interface | `http://127.0.0.1:8025` |
| `CERTIFICATION_OUTPUT` | Where the files are written | `deploy/certification/output` |
| `CERTIFICATION_CLI` | The command that runs `hodor-cli`, as a JSON array | `docker compose run` of the service `cli`, with the two files above |
| `CERTIFICATION_ACCEPT_ANY_CERTIFICATE` | `1` to accept Hodor's certificate unchecked, for a stack of one's own making; never for the real deployment | Checked |

## The plans

The plans of 0.5.0, as [the target](conformance.md#the-target) names them, with what to choose on the hosted suite. A logout plan is run once for each response type Hodor supports, as the Foundation asks ([logout testing](https://openid.net/certification/connect_op_logout_testing/)); a Form Post plan once for each flow ([OpenID Provider testing](https://openid.net/certification/connect_op_testing/)).

| Profile | Plan | Variants to choose | Tenant and clients | Ready |
|---|---|---|---|---|
| Basic OP | `oidcc-basic-certification-test-plan` | `server_metadata=discovery`, `client_registration=static_client` | `certification`: the three of the Basic plan | Yes |
| Config OP | `oidcc-config-certification-test-plan` | Set by the plan | The same | Yes |
| Implicit OP | `oidcc-implicit-certification-test-plan` | As Basic; the plan runs each response type of its profile itself | The same | Yes |
| Hybrid OP | `oidcc-hybrid-certification-test-plan` | As Basic | The same | Yes |
| Form Post OP | `oidcc-formpost-basic-certification-test-plan` | As Basic | The same | Yes |
| Form Post OP | `oidcc-formpost-implicit-certification-test-plan`, `oidcc-formpost-hybrid-certification-test-plan` | As Basic | The same | Yes |
| RP-Initiated OP | `oidcc-rp-initiated-logout-certification-test-plan`, once per response type | `client_registration=static_client`, `response_type` | `certification`: the RP-Initiated client | Yes, for every response type |
| Back-Channel OP | `oidcc-backchannel-rp-initiated-logout-certification-test-plan`, once per response type | As RP-Initiated | `certification`: the Back-Channel client | Yes, for every response type |
| Front-Channel OP | `oidcc-frontchannel-rp-initiated-logout-certification-test-plan`, once per response type | As RP-Initiated | `certification`: the Front-Channel client | Yes, for every response type |
| Session OP | `oidcc-session-management-certification-test-plan`, once per response type | As RP-Initiated | `certification-session`: the Session client | Yes, for every response type |
| Dynamic OP | `oidcc-dynamic-certification-test-plan` | `response_type=code`; the plan sets the rest | `certification-dynamic`: the suite registers its own, named `Hodor Dynamic` | Yes |
| 3rd Party-Init OP | `oidcc-3rdparty-init-login-certification-test-plan` | `response_type=code`; the plan sets the rest | `certification-dynamic`: the suite registers its own, named `Hodor 3rd Party-Init` | Yes |

The response types are `code`, `id_token`, `code id_token`, `id_token token`, `code token` and `code id_token token`. The suite's plan of the Dynamic profile offers the response type in its menu and the Foundation's page names none; `code` is what continuous integration runs ([Decision 0051](../decisions/0051-conformance-runs-and-certification.md#what-runs-and-when)), and `plans.json` lists it alone until the Foundation is asked.

### The features of each plan

Every plan of 0.5.0 is ready since Issue-142: each feature it needs is built, and the job `Certification deployment against Hodor` fails if one is listed as waiting ([how it is tested](#how-it-is-tested)). The script never guesses: `plans.json` names each feature, whether it is built, and the issue and pull request that built it, and a plan, a response type, a client or a tenant that needs a feature not built is left out and listed under `waiting` with the reason. **The script is driven by `plans.json`, so turning a plan on is a change of one line there**: `"built": false` becomes `"built": true` for its feature, in the pull request that merges the feature, as the plans of 0.6.0 will be. A feature may also name `clientArguments`, given to every client that registers a response type needing it, `tenantCommands`, run for each tenant that needs it, and `discovery`, the members each such tenant's discovery document must name once it is made. The features, as `plans.json` names them:

| Feature | Built by | What it adds |
|---|---|---|
| `id-token-through-the-browser` | Issue-127, pull request 178. Built | `id_token` and `code id_token` on every client of `certification`; with Issue-128, the Implicit, Hybrid and two Form Post plans |
| `access-token-through-the-browser` | Issue-128. Built | `id_token token`, `code token` and `code id_token token`, and its `clientArguments`, `--browser-access-tokens`, the option of `hodor-cli client add` that marks a client for them |
| `front-channel-logout` | Issue-139, pull request 184. Built | The Front-Channel client and plan; discovery must name `frontchannel_logout_supported` |
| `session-management` | Issue-140. Built | The tenant `certification-session` and the Session plan, and its `tenantCommands`, `hodor-cli tenant session-management --slug {tenant} --enabled on`, which turns [session management](../architecture/contexts/tenant.md#session-management-policy) on for that tenant; discovery must then name `check_session_iframe` |
| `registration-endpoint` | Issue-133, pull request 179; built | The tenant `certification-dynamic` with registration on, made once a plan that uses it is ready: the 3rd Party-Init plan with Issue-134, the Dynamic plan with Issue-137. Its command turns registration on with `code`, `id_token` and `code id_token`: a registration policy never allows a type that returns an access token ([Decision 0083](../decisions/0083-the-mark-for-access-tokens-through-the-browser.md)); discovery must then name `registration_endpoint` |
| `registration-management` | Issue-134, pull request 192; built | The 3rd Party-Init plan, and with the others the Dynamic plan |
| `dynamic-plan` | Issue-137; built | The Dynamic plan. What it needs of a tenant beyond the endpoint is in the command of `certification-dynamic`: `--confidential-clients-without-pkce`, which lets the confidential clients the suite registers go without PKCE, as the plan sends no code challenge ([Decision 0089](../decisions/0089-confidential-clients-registered-without-pkce.md)); its `tenantCommands` are empty |

## Running the plans on the hosted suite

The suite drives the tests; the owner's browser is the browser. For each plan of `plans` in what the script printed:

1. Sign in to `https://www.certification.openid.net`, and choose **Create a new test plan**.
2. Choose the plan named in `plan`, and in each menu the value `variant` gives. A menu the entry does not name is set by the plan.
3. Open the tab of the configuration as JSON and replace its content with the plan's file of `deploy/certification/output/`, or with its `configuration`.
4. Create the plan, then run each test, one at a time. When a test sends the browser to Hodor, sign in as the person, with the address and password the script printed. A test that asks for another sign-in, such as `oidcc-prompt-login`, wants it done again.
5. When a test asks for a screenshot, of Hodor's error page or of its sign-in page asked for again, take one of the page the browser shows and upload it to the test. Look at every one: a test in review counts toward certification only once a person has looked.
6. During `oidcc-server-rotate-keys` of the Dynamic plan, when the test says so, rotate the tenant's signing key on the host:

    ```bash
    docker compose --env-file deploy/certification/.env \
      -f deploy/install/docker/compose.yaml -f deploy/certification/compose.yaml \
      run --rm -T cli keys rotate --tenant certification-dynamic --algorithm rs256
    ```

7. A plan is finished when every test ended passed, in review, with a warning or skipped, and none failed or unfinished: "You cannot certify with any FAILED or INTERRUPTED results" ([OpenID Provider testing](https://openid.net/certification/connect_op_testing/)). Run a failed test again once the cause is understood. [The expected results](conformance.md#expected-results) say which tests end otherwise than passed in continuous integration, and why.
8. Choose **Publish for certification** on the plan's page, and download the package the suite makes for it.

Keep the list of plans, their identifiers on the suite and their packages together: each goes into the submission, under the profile `profile` names.

## Retiring what was made

Once every plan has run and every package is downloaded, and before anything is submitted:

```bash
node deploy/certification/certification.mjs retire
```

It reads `deploy/certification/output/state.json` and, in each tenant it made:

1. disables every client it made, and every application, which stops the clients the suite registered itself;
2. runs what each tenant's `retireCommands` names, such as turning client registration off;
3. takes the role of tenant administrator from the administrator it made;
4. revokes every version of the tenant's signing keys and encryption keys, which leave the published key set at once, so that no token in the logs can be checked any more;
5. checks that each client it made is refused at the token endpoint, `invalid_client`, that no key the tenant published before is published still, and that the administrator's token is refused by the administration interface;
6. suspends the tenant, and checks that its discovery document is refused with `tenant.suspended`, which also refuses the person's sign-in and every other request to the tenant.

It prints what it did and each check, and ends in failure if a check did not hold. A refresh token, a secret or an access token from the logs then gets nothing anywhere in the deployment.

## Afterwards

What only people can do, in order:

1. **Fill in the Certification of Conformance** ([the form](https://openid.net/wordpress-content/uploads/2021/07/OpenID-Certification-of-Conformance.pdf)) for the batch: the implementer, the deployment, its address `https://<name>`, the version printed as `version`, each profile as the Foundation names it, and the suite's version, shown on the hosted suite. [The drafts for 0.5.0](certification-of-conformance.md) hold the fields of each profile, for the owner to complete and sign.
2. **Pay, or ask for the open-source fee waiver**, to get a payment code ([what it costs](certification.md#what-it-costs)). The waiver covers one batch of every OpenID Connect and logout profile a year: submit them all at once.
3. **Submit at `submissions.openid.net`**, with the packages attached ([how it is sent](certification.md#what-the-foundation-asks)).
4. **Sign the declaration** sent by DocuSign, "Declaration of Conformance signing", as a person who works for the implementer. Nothing is processed until it is signed.
5. **Take the deployment down**, or reset it, once the Foundation has what it needs:

    ```bash
    docker compose --env-file deploy/certification/.env \
      -f deploy/install/docker/compose.yaml -f deploy/certification/compose.yaml \
      down --volumes
    ```

    and delete `deploy/certification/.env` and `deploy/certification/output/`.

6. **Once the Foundation lists the certification**, link the listing from the [conformance page](conformance.md) and the changelog.

## How it is tested

`deploy/certification/test/certification.test.mjs` runs the script, `make` then `retire`, against a stand-in for `hodor-cli` and a stand-in for Hodor and its mail server, which share what was made: a client disabled is refused, a key revoked leaves the key set, a tenant suspended answers `tenant.suspended`. It checks that the output is one JSON document, that every plan of 0.5.0 is ready with a complete configuration, with the discovery address, the alias, each client the plan needs and the name of the clients the suite registers, that a plan that is not ready would be listed with what it waits for, that a feature turned on in a copy of `plans.json` moves its plans from waiting to ready, that `make` fails when a tenant's discovery lacks what its plans need or a client it made is refused, and that after `retire` nothing made still works, the administrator's token included. It runs with `node --test deploy/certification/test/certification.test.mjs`, in the job `Certification deployment` of continuous integration, which also checks that Compose reads the two files together and that Caddy reads `Caddyfile`.

The job `Certification deployment against Hodor` of `.github/workflows/conformance.yml` also runs the script against Hodor itself, from the image the conformance plans run against, whichever of their sets runs ([when each plan runs](conformance.md#when-each-plan-runs)): it starts Hodor, its worker and the mail server of the conformance stack without the suite, then runs `make`, whose own checks must hold, a check that no plan waits and that every plan has a configuration with a discovery address and each client the plan names, none for a plan whose clients the suite registers, and `retire`, whose checks must all hold. Any stack will do, given `CERTIFICATION_CLI`, `HODOR_PUBLIC_URL`, `CERTIFICATION_MAIL_URL` and `CERTIFICATION_ACCEPT_ANY_CERTIFICATE=1` for a stack with a certificate of its own making; the job's step is the example. Nothing there calls the hosted suite: its addresses are only registered with the clients.
