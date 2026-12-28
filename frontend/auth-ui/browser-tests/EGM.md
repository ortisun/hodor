# browser-tests

## Overview

Playwright tests that drive the hosted pages in Chromium against a running
Hodor stack: the server with the pages, the worker, the development mail
server, and the development identity provider, directory and SAML identity
provider. `../playwright.config.ts` points here (`testDir: "browser-tests"`)
and runs `stack.ts` first as `globalSetup`. `support.ts` gives every test a
watched page and the steps a person repeats.

## Interface

- `stack.ts` - where the stack is, each value read from an environment
  variable with a default:

  | Constant | Variable | Default |
  | --- | --- | --- |
  | `SERVER` | `HODOR_URL` | `http://localhost:8080` |
  | `MAIL` | `HODOR_MAIL_URL` | `http://localhost:8025` |
  | `TEXTS` | `HODOR_TEXT_MESSAGE_RECEIVER_URL` | `http://localhost:{HODOR_TEXT_MESSAGE_RECEIVER_PORT or 9800}`, the development receiver of text messages |
  | `TENANT` | `HODOR_TENANT` | `acme` |
  | `PROVIDER` | `HODOR_PROVIDER` | `development` |
  | `DIRECTORY` | `HODOR_DIRECTORY` | `directory` |
  | `SAML_PROVIDER` | `HODOR_SAML_PROVIDER` | `corp` |

- `stack.ts:checkTheStack()` (default export, the global setup) - fails the
  run unless `{SERVER}/tenants/{TENANT}/account/sign-in` and `{MAIL}/api/v1/info`
  answer 200, `GET {SERVER}/tenants/{TENANT}/interaction/sign-in/providers` lists
  the aliases `PROVIDER`, `DIRECTORY` and `SAML_PROVIDER`, and a `POST
  {SERVER}/tenants/{TENANT}/interaction/recovery` is not answered 429. Each error
  includes the `HELP` text: the `docker compose -f deploy/docker/compose.yaml`
  and `hodor-cli server tenant create` / `server provider add` commands that
  set the stack up.
- `support.ts`:
  - `test` - Playwright's `test` extended with an automatic `misbehavior`
    fixture: a Content Security Policy violation (reported through a
    `securitypolicyviolation` listener added by `addInitScript`), a
    `pageerror`, or a console error other than `Failed to load resource`
    fails the test.
  - `expectAccessible(page)` - waits for running animations to finish, then
    runs `AxeBuilder` with the tags `wcag2a`, `wcag2aa`, `wcag21a`,
    `wcag21aa`, `wcag22aa` and expects no violations.
  - `mailTo(address, count = 1): Promise<Mail>` - polls
    `{MAIL}/api/v1/search?query=to:"{address}"` for up to 20 seconds until
    `count` messages exist, reads `{MAIL}/api/v1/message/{ID}` of the
    `count`-th oldest, and returns `{ subject, text }`.
  - `messageTo(address, count = 1): Promise<Message>` - `mailTo`, and
    `link`, the path and `#token=` fragment of the first
    `https?://...#token=[0-9a-f]+` in the text; fails when there is none.
  - `registerSignedIn(page, address, password = PASSWORD, tenant =
    TENANT)` - registers through `register`, the message link and
    `complete-registration`, up to where finishing leads: the account page,
    signed in, or the sign-in page when the sign-in still asks for
    something, such as a second factor to set up. On the account page it
    waits for `accountTitle`, so that the page's own check of the session
    is over before a caller clears the cookies.
  - `register(page, address, password = PASSWORD, tenant = TENANT)` -
    `registerSignedIn`, then clears the context's cookies and opens the
    sign-in page, so that the person is signed out, for the tests that sign
    in themselves.
  - `signIn(page, identifier, password, tenant = TENANT)` - the identifier
    step and the password step of the sign-in page.
  - `newTenant(...settings)` - makes a tenant with open registration,
    `browser-` and eight characters of a UUID, with `hodor-cli tenant
    create`, then runs `hodor-cli tenant <command> --slug <slug> <rest>` for
    each `[command, ...rest]` of `settings`; returns the slug.
  - `signInThroughProvider(page, identity: Identity)` - leaves through
    `en.continueWith(PROVIDER_NAME)` and fills the development provider's
    page (`Subject`, `Email address`, "The provider vouches for this address",
    default vouched).
  - `operator(...arguments)` - runs `hodor-cli` in the stack through
    `docker compose run … server` from the root of the repository, honoring
    `COMPOSE_FILE` and `COMPOSE_PROJECT_NAME`, and returns what it printed.
    `operatorWith(environment, ...arguments)` does the same with variables
    of its own given to the command (`-e`), and `compose(...arguments)` runs
    any `docker compose` command from the root of the repository.
  - `fromBase32(text)` (RFC 4648, spaces ignored) and `phone(secret, steps
    = 0)` - the code an authenticator application shows, computed with
    `node:crypto` as RFC 6238 says, `steps` periods of thirty seconds from
    now.
  - `at(page, tenant = TENANT)` (path of a page of a tenant), `newAddress()`
    (`person-{uuid}@example.com`), `PASSWORD` (`browser-tests-{uuid}`, made for
    each run so that no list of breached passwords holds it), `PROVIDER_NAME`
    (`"Development provider"`), and re-exports `en`, `PROVIDER`, `TENANT`.
- Spec files (scenarios by `test(...)` title):
  - `profile.spec.ts` - in a tenant of its own (`newTenant()`), so that its
    sign-in is not counted against the shared tenant's requests from one
    address: a person gives their details on the profile page and they are
    kept (the telephone number kept in E.164 form and not vouched for, a
    birth date the server cannot keep marked on its field, what was kept
    there after a reload).
  - `pages.spec.ts` - a person registers, reads the message, is signed in
    by finishing, signs out, signs in and signs out; the link in a message
    works once; a wrong password and an
    unknown address are refused in the same words; a person who forgot the
    password chooses a new one, is signed in by finishing, and signs in
    again with the new one only; asking to recover says the same for an
    address nobody has; a person signs in and out with the keyboard alone (on
    the account page, the sessions link, the linked identities link, the
    profile link, the attributes link, the security link, the sign-out
    button, then the language and the appearance fields, and back with
    `Shift+Tab` to sign out); a page is sent with the policy that keeps everything else out (checks
    `default-src 'none'`, `script-src 'self'`, `require-trusted-types-for
    'script'` and that an injected script does not run); and, under
    `test.describe("in Portuguese")` with locale `pt-BR`, the pages and the
    message speak the language of the browser.
  - `providers.spec.ts` (the OpenID Connect development provider) - a person
    signs in through an identity provider and is created on the first visit;
    a provider does not open an account that already exists with the same
    address, the sign-in page asks the person to sign in to it
    (`linkWaiting`, a `status`, no alert), and once they do with its password
    in the same sign-in the provider is linked and later signs them straight
    in (Decision 0127); an address the provider does not vouch for creates nobody; a
    person who cancels at the provider is told so and can sign in another
    way; the code a provider sent does not stay in the address or work a
    second time; a person reaches the provider and comes back with the
    keyboard alone.
  - `directories.spec.ts` (the development directory, `"Company directory"`,
    person `dora` from `deploy/dev-directory/people.ldif`) - a person signs
    in through the directory without leaving the page; a wrong password at
    the directory is refused like any other.
  - `saml.spec.ts` (the development SAML identity provider, `"Development
    SAML provider"`) - a person signs in through a SAML identity provider and
    is the same person the next time; a person who cancels at the SAML
    identity provider is told it did not work.
  - `totp.spec.ts` - a person whose authenticator application an operator
    enrolled with `hodor-cli totp enroll` and `totp confirm` (run through
    `docker compose run … server`, honoring `COMPOSE_FILE` and
    `COMPOSE_PROJECT_NAME`) is asked for a code after the password, is
    refused with a wrong code, and signs in with the next one; the same with
    the keyboard alone. The codes are computed with `node:crypto` as RFC 6238
    says. With the recovery codes `totp confirm` prints, the person signs in
    with one of them, typed in lowercase with spaces, after a code that is
    not theirs is refused; the same code is refused the next time and
    `hodor-cli recovery-codes count` says nine are left; the switch to the
    recovery code form and back works with the keyboard alone. In a tenant
    of its own, whose counts of registrations and recoveries are its own, a recovery
    ends at the code of the application, never past it: after the new
    password, from the link of the second message, the sign-in page asks
    for the code, and the next code signs the person in.
  - `security.spec.ts` - people made through the development identity
    provider (`signInThroughProvider`), not by registering, since asking to
    register is limited by the one address all tests come from. On
    `/account/security`, reached from the account page's link: a person sets
    up an authenticator application, reading the key shown under the QR code
    and computing its code, keeps the recovery codes, is told by email that
    a second factor was added (subject "A second factor was added to your
    account"), and is asked for a code after the provider at the next
    sign-in; is offered a new sign-in by
    `?continue=security` while signed in, adds a passkey through a virtual
    platform authenticator, generates new codes, renames and removes the
    passkey, which takes the codes with it; and works the page with the
    keyboard alone.
  - `consent.spec.ts` - runs in a tenant of its own, made with
    `hodor-cli tenant create`, so that its sign-ins and registrations spend
    nothing of the limits per address of the tenant the other tests share.
    An operator registers a third-party application
    and a public client with `hodor-cli application add` and `client add`
    (through `docker compose run … server`, as in `totp.spec.ts`); the
    application's site is answered by the test (`page.route`). A signed-in
    person sent to the authorization endpoint is asked on the consent page,
    which passes the accessibility check, allows with the keyboard alone,
    and the application gets a code with its state; the next request gets a
    code at once; withdrawing the application on the account page makes it
    ask again. Before it asks, the history of agreements on the account
    page, opened from its folded summary, lists the withdrawal and then the
    agreement with its scopes, and passes the accessibility check. A person
    who denies sends the application `access_denied`, and the consent page
    then has nothing to answer. Its people are registered and signed in by
    finishing the registration.
  - `form-post.spec.ts` - each test in a tenant of its own (`newTenant()`)
    with a person registered and signed in there, and a first-party
    application with a public client registered by `hodor-cli application
    add --first-party` and `client add`; the application's address,
    `https://shop.example.test/callback`, is answered by the test
    (`page.route`). Asked with `response_mode=form_post` and a `state` that
    would break out of an attribute, Hodor answers with its page of
    `form_post` (status 200, a policy of `default-src 'none'` and a
    `script-src` by hash, `no-store`, `no-referrer`), which posts by
    itself, with no violation of its policy, exactly `code`, `state` as
    given and `iss`, as a form and without `Referer`. In a browser context
    without JavaScript (`javaScriptEnabled: false`, the signed-in context's
    `storageState`), the page shows "If you are not taken back to the
    application, continue.", and its `Continue` button, reached by `Tab` and pressed with `Enter`, posts the
    same three. A scope the client may not ask for is posted back as
    `invalid_scope` with the state.
  - `session-management.spec.ts` - a tenant of its own that turns session
    management on (`newTenant(["session-management", "--enabled", "on"])`),
    a person registered and signed in there, and a public client whose
    redirect address is `https://localhost:9443/callback`. The test answers
    that site and `https://localhost:9444` itself (`page.route`) with a page
    that frames the tenant's `check_session_iframe`: served over HTTPS, as
    `frame-ancestors https:` asks, and on `localhost`, so that the browser
    lets it frame a server on the same machine; both are granted
    `local-network-access`, as the browser takes a page the test answers for
    one of the public Internet. The test reads the redirect from the request
    the browser sends and opens it itself, in a tab of its own. The answer at the redirect
    address carries a code and a `session_state` of 64 hexadecimal digits,
    `.` and a salt; the iframe is answered with its policy and no
    `X-Frame-Options`. Asked by the client's page, it answers `unchanged`
    to that `session_state`, `changed` to one altered and `error` to a
    message of another shape; asked by the page of the other site, `error`;
    once the person signs out on the account page, `changed`.
  - `backchannel-authentication.spec.ts` - a tenant of its own that offers
    backchannel authentication and tells the person by email
    (`newTenant(["backchannel-authentication", "--enabled", "on", "--email",
    "on"])`), with its key rotated and a confidential client of the grant
    `urn:openid:params:grant-type:ciba` added by `hodor-cli`. A person
    registered and signed in there sets up an authenticator application; the
    client asks at `bc-authorize` with the person's address as
    `login_hint` and a binding message; the second message to the person
    tells that a second factor was added, and the third links to the account page and carries neither the binding message nor
    `auth_req_id`; the account page lists the request with its binding
    message and passes the accessibility check; "Approve" goes to
    `sign-in?continue=account` while the client's poll still answers
    `authorization_pending`; after the code, back on the account page,
    "Approve" approves, and the client's poll after its interval gets an
    ID token (Issue-155, Decision 0100).
  - `device-authorization.spec.ts` - a tenant of its own, with its key
    rotated and a public client of the grant
    `urn:ietf:params:oauth:grant-type:device_code` added by `hodor-cli`. The
    client asks at `device-authorization`; the user code is eight letters
    of the alphabet in two groups. The person, registered and signed out,
    opens `verification_uri_complete`, goes to `sign-in?continue=device`,
    signs in and comes back to the device page with the field filled in,
    while the client's poll still answers `authorization_pending`;
    "Continue" shows what the code is for with its warning, and passes the
    accessibility check; "Allow" approves, the client's poll after its
    interval gets an ID token, the next `invalid_grant`, and the code typed
    again matches no device waiting (Issue-195, Decision 0128).
  - `step-up.spec.ts` - an application of the tenant, registered with
    `hodor-cli application add --first-party` and `client add` after
    `keys rotate`, waits for the browser at a page of its own on
    `127.0.0.1`, served by the test on a free port. A person signed in
    through the development identity provider sets up an authenticator
    application; the application asks for `urn:hodor:acr:mfa`; the sign-in
    page asks for the code and nothing else, no identifier; the browser
    goes back with a code, and the tokens it is exchanged for say the
    multi-factor level, with `otp` and `mfa` in `amr`.
  - `email-sign-in.spec.ts` - each test in a tenant of its own
    (`newTenant(["email-sign-in", "--code", "on", "--link", "on"])`) with a
    person registered there. A person asks for a code from the first step,
    types the six digits of the second message to them (the field is
    focused, `one-time-code`, numeric) and is signed in with `email_code`;
    in a new sign-in the same code is rejected and the next one works. A
    person asks for a link, the link of the second message opened in
    another browser context says `en.signInLinkElsewhere` and signs nothing
    in, opened in the browser that asked signs in with `email_link`, and
    within a new sign-in is refused with `en.signInLinkRefused`.
  - `text-messages.spec.ts` (Issue-190) - each test in a tenant of its own
    (`newTenant(["text-messages", "--phone-numbers", "on", "--sign-in",
    "on", "--second-factor", "on", "--country", "55"])`) with a person
    registered and signed in there, on the security page; a new Brazilian
    number each time, never one ending in `0000`. The codes are read from
    `{TEXTS}/received?to=<number>`, waiting for the worker. A person adds a
    number (the warning shown, the field `tel`), confirms the texted code,
    keeps the recovery codes, and the card says the number counts as a
    second factor; signed out, "text me a code" from the identifier field
    signs them in with `text_message_code`. A person whose number is their
    second factor is asked after the password, nothing is texted until
    they ask, and the end of the number is shown. A number of a country the
    tenant does not list is refused next to the field. A person sets up an
    HOTP token from the secret under its QR code (codes computed with
    `node:crypto` as RFC 4226 says), signs in again with a code fifty
    presses ahead, which is rejected, and with the two codes after it
    resynchronizes the token and is signed in.
  - `enrollment.spec.ts` - each test in a tenant of its own that requires a
    second factor (`newTenant(["second-factor", "--policy", "required"])`),
    with a person registered there who has none. After the password the
    sign-in page says `en.enrollLead` and nobody is signed in yet; the
    person sets up an authenticator application from the key shown under
    its QR code, a mistyped code first, keeps the ten recovery codes and is
    signed in with `password` and `enrollment` at `multi_factor`; the next
    sign-in asks for the application's code. With a virtual security key, a
    person adds the key during the sign-in, keeps the codes, and the next
    sign-in asks for the key.
  - `account-pages.spec.ts` (Issue-176, Decision 0119) - the account
    pages completed:
    - In a tenant of its own (`newTenant()`), with two first-party
      applications with public clients, Shop and Payroll, added by
      `hodor-cli application add --first-party` and `client add`, whose
      site, `https://apps.example.test`, nobody answers: the test reads the
      code from the request the browser sends there and waits for the
      browser's error page, since a route does not see a redirect. A person registered with
      `registerSignedIn` signs in to both in one browser, and to Shop in a
      second context with the description of an Android telephone. The
      sessions page passes the accessibility check and lists two sessions,
      each a region: this browser's, with both applications, and the other,
      named "Chrome on Android", with Shop only. Signing Shop out of this
      browser's session keeps Payroll, the session and the other session's
      Shop. Ending the other session signs that browser out; this one stays
      signed in.
    - A person the provider created, with one link and no password, made
      through the provider rather than by registering, whose requests the
      shared tenant counts: unlinking their one link is refused with
      `en.lastWayIn` in an alert. Signed in a moment ago, they link a second
      identity of the development provider, with an address that is
      nobody's, and are told `en.noticeIdentityLinked`; linking it again is
      told `en.noticeIdentityAlreadyLinked`. With the cookies cleared, the
      second identity signs the same person in, who then unlinks one of
      the two. The link buttons are found by their exact names, since
      "Unlink" contains "Link".
    - A language and an appearance chosen in the fields at the end of the
      sign-in page (`pt-BR`, `dark`) change `lang` and `data-theme` on
      `html` at once, and are found again on the register page. Back to the
      device's appearance, `data-theme` is no longer `dark`.
  - `data.spec.ts` (Issue-177, Decision 0122) - a person's data:
    - In a tenant of its own (`newTenant()`), a person registered with
      `registerSignedIn` opens the data page from the account page, which
      says the grace of 14 days and passes the accessibility check. The
      download is saved as `hodor-<slug>-data.json` and holds the format
      `hodor.personal_data.v1`, the tenant and the person's one address.
      The button that deletes stays disabled until `delete` is typed;
      asking sends the message "Your account at Initech will be deleted",
      the second after the registration's, and signs the browser out. Signing in again keeps the account, which
      is shown by asking again and being answered, with a third message.
    - In a tenant whose grace is 0 (`tenant retention
      --account-deletion-grace 0`), the person asks, typing ` Delete `.
      Since a sign-in would cancel the deletion, the test reads the
      tenant's audit log with `hodor-cli audit export` every five seconds,
      for up to 150, until `identity.user_deleted` is there with the actor
      `system`: the worker's cleanup passes come a minute apart. Then
      signing in is refused with `en.rejected`.
  - `webauthn.spec.ts` (a virtual authenticator of Chromium, added through
    the DevTools protocol) - a person registers, signs in with a password,
    registers a key through the interaction interface from a page of
    Hodor's origin, signs out, and signs in again with the password and the
    key; the session's methods are `password` and `webauthn`. With a
    virtual platform authenticator that verifies the person, a person
    registers a passkey, signs out and signs in with it alone: once with
    "sign in with a passkey", with the browser made to offer no passkey in
    the field (the virtual authenticator takes such an offer at once), and
    once through the offer in the identifier field; the session's methods
    are `passkey`, multi-factor.
  - `routing.spec.ts` (Issue-182) - routing by the domain of an address, in
    a tenant of its own (`newTenant()`). Before the tests: the development
    provider is added to the tenant (`provider add`, its client secret in
    `HODOR_PROVIDER_CLIENT_SECRET`), a domain `routed-<8 hexadecimal
    digits>.example` is claimed (`tenant claim-domain`, whose `TXT` line
    gives the record), CoreDNS (`coredns/coredns:1.12.4`) is started with
    `docker` on the network of the stack's server serving that record, the
    domain is verified through it (`tenant verify-domain` with
    `HODOR_DNS_RESOLVERS` set to its address, asked up to ten times while it
    starts), and a rule sends the domain to the provider without Hodor's own
    ways (`routing add --domain --provider`). After them the container is
    removed and the domain released (`tenant release-domain`). With a
    pointer, an address of the domain lands at the provider's page, and,
    with the cookies cleared, another address is asked for its password;
    both pages pass the accessibility check. With the keyboard alone, the
    same both ways.
  - `branding.spec.ts` (Issue-187, Decision 0129) - each test in a tenant
    of its own (`newTenant()`) given a brand by `brandedTenant()`: `tenant
    branding` with the name `Acme Brand`, a message in English and in
    Brazilian Portuguese and a theme of `THEME`, and `tenant logo` with a
    PNG file of 96 by 32 pixels that `png()` writes; both run through
    `operatorWithFiles`, which mounts a temporary directory of the files at
    `/brand` of the `hodor-cli` container (`docker compose run -v`) and
    removes it after. The sign-in page shows `Organization: Acme Brand`,
    never the slug, in the tab's title too, the message, and the logo
    loaded from `/tenants/{slug}/branding/logos/{sha256}.png`; the theme is one
    `link` element to `/tenants/{slug}/branding/theme/…`, and the primary button
    has the theme's accent, light and then dark; in Brazilian Portuguese the
    message is the Brazilian Portuguese one. Closed with `tenant
    registration --policy closed`, the sign-in page has no link to
    register, and the registration page asks for nothing and links to the
    sign-in page. On the consent page of a request that names an
    organization (`organization create`, `organization member` with the
    person's `user_id` from `GET /interaction/session`, `tenant logo
    --organization`, and `organization=` in the authorization request),
    the page says `consentForOrganization("Acme Corporation")` beside the
    organization's loaded logo. Every page passes the accessibility check.

## Invariants

- The stack must be running before `npm run browser-tests`: the server at
  `HODOR_URL`, the development mail server at `HODOR_MAIL_URL`, and a tenant
  `HODOR_TENANT` with open registration that offers the three development
  providers (commands in `stack.ts:HELP`). Otherwise `checkTheStack` stops
  the run before any test. `totp.spec.ts`, `consent.spec.ts`,
  `form-post.spec.ts`, `session-management.spec.ts`, `step-up.spec.ts`, `email-sign-in.spec.ts`, `enrollment.spec.ts`, `account-pages.spec.ts`, `data.spec.ts` and `branding.spec.ts` also
  need `docker compose` on the machine that runs the
  tests, to run `hodor-cli` in the stack.
- A test reads the messages to an address by their number, `mailTo(address,
  n)` reading the `n`-th oldest. Registering sends one message, and so does
  each request for a code or a link, which the server never refuses after
  sending it (`docs/architecture/contexts/authentication.md`, "Signing in
  with a code or a link by email"): in `email-sign-in.spec.ts` the second
  message holds the first code or link, and the third the next one; in
  `totp.spec.ts` the second message holds the recovery link.
- Finishing a registration or a recovery signs the person in. A test that
  wants to sign in itself uses `register`, which forgets that session.
- Tests run one at a time (`workers: 1`, `fullyParallel: false`), because
  the server limits attempts by the address requests come from and every test
  comes from the same one (comment in `../playwright.config.ts`).
  `retries: 0`; `forbidOnly` when `CI` is set.
- The base address is `HODOR_URL` (default `http://localhost:8080`), the
  browser locale `en-US`, the only project `chromium` (Desktop Chrome).
- Every test fails on any page misbehavior unless it empties `misbehavior`
  itself, as the policy test does after provoking a violation.
- Labels and button names come from `../src/messages/en.ts` (`en`) and
  `../src/messages/pt-BR.ts` (`ptBR`), so the tests follow the catalogs.

## Side Effects

- Registers new people, signs in and out, and asks for recovery links on the
  tenant under test, which makes the server send mail to the development mail
  server. `checkTheStack` itself sends one recovery request for a
  `nobody-{time}@example.com` address on every run.
- Repeated runs can exhaust the tenant's request limit; `checkTheStack`
  reports the `Retry-After` wait when that happens.
- Playwright writes its HTML report (`reporter: html`, `open: "never"`) and
  traces kept on failure (`trace: "retain-on-failure"`); the folders
  `playwright-report` and `test-results` are listed in `../.gitignore`.

## Verification

- With the stack running (see Invariants), run from `frontend/auth-ui`:
  `npm run browser-tests` (`playwright test`). `npm run typecheck` and `npm
  run lint` also cover this directory (`../tsconfig.json` includes
  `browser-tests`).
