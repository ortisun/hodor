# src (hosted pages application)

## Overview

The React application behind Hodor's hosted pages. `main.tsx` reads the
tenant and the page from the address and renders `Pages`, which picks the
person's language and appearance and renders `App` inside the Hodor theme.
`App` shows the page the address names.
`client.ts` is the only code that knows the paths, headers and answer shapes
of the interaction interface (see `docs/api/interaction-api.md`, cited in
its header); the pages see plain values.

## Interface

- `main.tsx` (entry, loaded by `../index.html`) - imports the IBM Plex Sans
  font files, `@astryxdesign/core/reset.css`, `@astryxdesign/core/astryx.css`
  and `auth-ui.css`. When `#root` exists and
  `placeOf(location.pathname, location.hostname)` is not `null`, it reads `noticeOf`, `providerAnswerOf` and `tokenOf`, keeps
  the query string as it arrived, makes one `Client(place.base)`, reads
  the tenant's description with `brand.ts:describeTenant`, adds its theme's
  sheet with `brand.ts:loadTheme` and waits for it when there is one, then
  renders the root component `Pages` with them (Decision 0129).
- `main.tsx:Pages({ place, client, brand, notice, token, providerAnswer,
  search })` - the
  root component. It keeps the chosen language and appearance in React
  state, read first from local storage (`rememberedLanguage` among the
  locales of `LANGUAGES`, `rememberedAppearance`; `storage()` is `null` when
  the browser refuses local storage). It picks the language with
  `chooseMessages` from the chosen language, then
  `uiLocalesOf(search)`, then `navigator.languages`, falling back to
  `brand.defaultLanguage`, and sets
  `document.documentElement.lang` to it. It renders `<Theme
  theme={themes[defaultThemeSlug]} mode={modeOf(appearance)}>`, holding
  `BrandContext.Provider` (`parts/Brand.tsx`) with `brand`, holding
  `PreferencesContext.Provider` (`parts/Preferences.tsx`), holding `<App
  .../>` with `client`, `go`
  (`window.location.assign(pathOf(...))`), `leave`
  (`window.location.assign(url)`), and `continuesLogout` and
  `continuesSessions` from `signedOutContinuation(search)`. Choosing a
  language or an appearance changes the state and keeps it with
  `remember` under `LANGUAGE_KEY` or `MODE_KEY`.
- `App.tsx:App(AppProps)` - `AppProps` is `{ place, client, text, notice,
  token, go, leave, providerAnswer, signInAgain?, forApplication?,
  loginHint?, domainHint?, afterSignIn?, reauthenticate?, continuesLogout?,
  continuesSessions? }`;
  `signInAgain`, `loginHint`, `domainHint` and `afterSignIn` go to `SignInPage`,
  `forApplication` (from `continuesAuthorization`) to the registration
  `AskPage`, `continuesLogout` and `continuesSessions` (`false` unless
  given) to `SignedOutPage`;
  `main.tsx` sets `signInAgain`, `afterSignIn` and
  `reauthenticate` from `continuationOf(location.search)` and
  `signInAgainPath`: the profile, the linked identities and the data pages
  come back to themselves, any other page to the security page. A completed
  sign-in goes back to `security`, `profile`, `identities` or `data` when the continuation
  names one, otherwise to `account`. It renders `sign-in` as `SignInPage`,
  `register` / `recover` as `AskPage`, `complete-registration` /
  `reset-password` as `FinishPage`, `account` as `AccountPage`, `sign-out`
  as `SignOutPage`, `signed-out` as `SignedOutPage`, `sessions` as
  `SessionsPage` and `identities` as `IdentitiesPage` (each given `notice`;
  `IdentitiesPage` also `reauthenticate`), `data` as `DataPage` (given
  `reauthenticate`), `security` as
  `SecurityPage`, `profile` as
  `ProfilePage`, `attributes` as `AttributesPage`, `sign-in-link` as
  `SignInLinkPage` and `confirm-email` as `ConfirmEmailPage` (`main.tsx`
  reads the token and takes the fragment out of the address for both),
  `provider-callback` as `ComingBackPage`, and anything else as a "page not
  found" frame with a link to sign-in.
- `brand.ts` (Decision 0129):
  - `describeTenant(client): Promise<TenantDescription | null>` -
    `client.tenantDescription()`, or `null` when it fails: the pages then
    show the slug, Hodor's colors and the offer to register.
  - `loadTheme(href, into = document.head): Promise<void>` - appends a
    `link rel="stylesheet"` to `href` and settles when it loads or fails;
    never a `style` element.
- `address.ts`:
  - `PAGES` / `PageName` - `sign-in`, `register`, `complete-registration`,
    `recover`, `reset-password`, `consent`, `account`, `sign-out`,
    `security`, `profile`, `attributes`, `accept-invitation`, `sign-in-link`,
    `signed-out`, `confirm-email`, `sessions`, `identities`, `data`, `device`.
  - `continuesDevice(search)` - whether `?continue=device` asks a sign-in to
    go back to the device page (`main.tsx` gives `afterSignIn` `device`);
    `deviceSignInPath(base)` is `{base}/account/sign-in?continue=device`;
    `userCodeOf(search)` reads `?user_code=`, at most 64 letters, hyphens
    and spaces, which `main.tsx` gives the device page and takes out of the
    address.
  - `SignInAgainFor` - `"security" | "profile" | "identities" | "data"`, a page that
    asks the person to sign in again for a change and is come back to.
  - `continuationOf(search)` - `"authorization"`, `"security"`,
    `"profile"`, `"identities"`, `"data"`, `"account"` (a step-up started by
    approving a backchannel request on the account page) or `null`, from
    `?continue=`; `signInAgainPath(base, back = "security")` is
    `{base}/account/sign-in?continue={back}`, `back` being a
    `SignInAgainFor`; `main.tsx` gives the profile page `profile` and the
    linked identities page `identities` and the data page `data`.
  - `NOTICES` / `NoticeName` - `registered`, `password-changed`, `signed-out`,
    `provider-refused`, `provider-cancelled`, `application-signed-out`,
    `identity-linked`, `identity-already-linked`, `link-refused`.
  - `Place` - `{ tenant, base, page: PageName | "provider-callback" | null,
    provider? }`: `base` is what every path of the tenant starts with at
    this address, `/tenants/{tenant}` on the installation's, `""` on the
    tenant's own host, where `tenant` is the host's name until the brand is
    read (Decision 0131).
  - `placeOf(pathname, hostname = ""): Place | null` - understands
    `/tenants/{tenant}/account[/{page}]` and
    `/tenants/{tenant}/account/providers/{alias}/callback`, and the same paths
    without `/tenants/{tenant}` on a tenant's own host `hostname`; a tenant is
    `[a-z0-9][a-z0-9-]{1,62}`, a provider alias `[a-z0-9][a-z0-9-]{1,31}`.
  - `pathOf(base, page, notice?)` - `{base}/account` or
    `{base}/account/{page}`, with `?notice={notice}` when given.
  - `noticeOf(search)` - the `notice` query parameter if it is in `NOTICES`.
  - `continuesAuthorization(search)` - whether `continue=authorization`.
  - `signedOutContinuation(search)` - `"logout"`, `"sessions"` or `null`,
    from `?continue=`: where the signed-out page goes on to, other than the
    sign-in page. `logout` is the finish of an application's request to
    sign out; `sessions` is back to the sessions page after one application
    was signed out of this browser's session. It names one of Hodor's own
    places, never an address.
  - `continuesLogout(search)` - whether `signedOutContinuation` is
    `logout`.
  - `loginHintOf(search)` - `login_hint`, or `null` when missing, blank or
    longer than 255 characters.
  - `domainHintOf(search)` - `domain_hint` as a domain name: trimmed,
    lowercased, without a final dot, at most 253 characters, two labels or
    more of letters, digits and hyphens, the last not all digits; `null`
    when missing, longer than 255 characters or not such a name.
  - `uiLocalesOf(search)` - the tags of `ui_locales`, separated by spaces, in
    their order.
  - `tokenOf(hash)` - the `token` of the fragment if it matches
    `^[0-9a-f]{16,128}$`.
  - `ProviderAnswer` / `providerAnswerOf(search)` - `code`, `state`, `error`,
    `binding` (`"saml"`, `"form_post"` or `null`) and `receipt` from the query string.
  - `LINK_MARK` - `"link-"`, what the state of a link begun on the linked
    identities page starts with, so that the provider's one callback page
    tells it from a sign-in's.
- `client.ts`:
  - `Failure` - `code` (the problem document's `code`), `status` (`0` when
    unreachable), `requestId`, `retryAfterSeconds`, `detail` (the problem's
    English `detail`, which names what was wrong and never a typed value);
    getter `unreachable`.
  - Types `SignInStatus` (`pending | rejected | failed | completed`),
    `SignInAnswer` (`status`, `step`, `attemptsLeft`, `continueTo?`,
    `recoveryCodes?` when the answer holds a non-empty `recovery_codes`, and
    `link?`, a `WaitingLink` (`provider`, `displayName`), when a pending or
    rejected answer holds a whole `link`, and `options?`, the strings of
    `options` in their order, when a pending or rejected answer holds at
    least one: the step is then a choice and `step` is the name the tenant
    gave it, kept as given (Issue-191)),
    `EnrollmentKind` (`authenticator_application | security_key | passkey`), `OfferedProvider`
    (`alias`, `displayName`, `isDirectory` when `kind === "ldap"`), `Route`
    (`routed`, `providers`, `ownWays` unless `own_ways` is `false`, and
    `byAddress` only when `by_address` is `true`), `Session`
    (`userId`, `sessionId`, `signedInAt`, `expiresAt`).
  - The types of a request's authorization details (Issue-197):
    `AskedDetail` (`type`, `resourceServer`, `display` by language tag, each
    a `DetailDisplay` of `name` and `summary`, and `members`, each a JSON
    `pointer` and its `value`), `SummaryPart` (`text`, `value` or
    `missing`) and `DetailValue` (a string, number, boolean, `null` or a
    list of those). A detail without a type, a resource server or an
    English name is left out, and so is a part or a member that is not one
    of these.
  - The types of the account pages:
    - `ListedSession` - one of the person's sessions: `sessionId`,
      `current` (the session of this browser), `startedAt`,
      `lastActivityAt`, `address`, `description` (the browser's
      description when the session started) and `host` (the tenant's host
      it was started on, `null` at the installation's address, shown as
      "Signed in at {host}"), each `null` when unknown, and
      `applications`, a list of `SignedInApplication` (`clientId`,
      `application`). An entry without an identifier or a time is left out,
      and so is an application without a client or a name.
    - `ConsentHistoryEntry` - `clientId`, `application` (empty for a client
      removed since), `action` (`given`, `refused` or `withdrawn`), `by`
      (`person` or `administrator`), `scopes` and `at`. An entry with
      another action or author is left out.
    - `LinkedIdentity` - `id`, `provider`, `displayName` (the provider's
      alias when the server gives none), `linkedAt` and `lastUsedAt` (the
      link's time when the server gives none). `LinkableProvider` -
      `alias`, `displayName`. `Links` - `{ links, providers }`.
    - `ProviderProof` - `{ code }` or, for SAML, `{ receipt }`.
  - `CLAIM_FIELDS` / `ClaimField` - the seventeen fields of a person's
    standard claims the pages edit: `given_name`, `middle_name`,
    `family_name`, `nickname`, `gender`, `birthdate`, `zoneinfo`, `profile`,
    `picture`, `website`, `phone_number`, and the parts of the address as
    `address.formatted`, `address.street_address`, `address.locality`,
    `address.region`, `address.postal_code`, `address.country`.
  - `Profile` - `displayName`, `claims` (a text for every `ClaimField`, empty
    when the person has no value) and `phoneNumberVerified`.
  - `CustomAttribute` - one of the tenant's custom attributes: `name`,
    `displayName`, `type`, `maxLength`, `allowedValues`, `minimum`,
    `maximum`, `required`, `editable`, and `value` as text, empty when the
    person has none.
  - `Client(base, fetch?)` - base path `{base}/interaction`, `base` being
    the `Place`'s; methods
    and the requests they send:

    | Method | Request |
    | --- | --- |
    | `session()` | `GET /session` (401 gives `null`) |
    | `signOut()` | `DELETE /session` |
    | `signedOutFrames()` | `GET /signed-out` (answers the `frames` that are text starting with `http://` or `https://`; none when `frames` is not a list) |
    | `currentSignIn()` | `GET /sign-in` (404 gives `null`) |
    | `startSignIn()` | `POST /sign-in` |
    | `abandonSignIn()` | `DELETE /sign-in` |
    | `providers()` | `GET /sign-in/providers` |
    | `route()` | `GET /sign-in/route`: the route of the sign-in before an address is known |
    | `routeOf({ address } or { domain })` | `POST /sign-in/route`: the route of an address typed or of a domain hint |
    | `chooseProvider(alias)` | `POST /sign-in/providers/{alias}` |
    | `signInWithDirectory(alias, identifier, password)` | `POST /sign-in/providers/{alias}/password` |
    | `finishWithProvider(alias, state, { code } or { receipt })` | `POST /sign-in/providers/{alias}/callback` |
    | `submitIdentifier(identifier)` | `POST /sign-in/steps/identifier` |
    | `submitPassword(password)` | `POST /sign-in/steps/password` |
    | `submitNewPassword(password)` | `POST /sign-in/steps/new_password` |
    | `submitTotp(code)` | `POST /sign-in/steps/totp` |
    | `submitHotp(code, nextCode?)` | `POST /sign-in/steps/hotp` `{ code }`, or `{ code, next_code }` to resynchronize the token |
    | `askTextMessage()` | `POST /sign-in/steps/text_message/send` (answers the `number_hint`, `null` when there is none) |
    | `submitTextMessage(code)` | `POST /sign-in/steps/text_message` |
    | `askTextMessageCode(phoneNumber, locale)` | `POST /sign-in/steps/text_message_code/send` `{ phone_number, locale }` |
    | `submitTextMessageCode(code)` | `POST /sign-in/steps/text_message_code` |
    | `webAuthnOptions()` | `POST /sign-in/steps/webauthn/options` (answers `public_key`) |
    | `submitWebAuthn(answer)` | `POST /sign-in/steps/webauthn` |
    | `submitRecoveryCode(code)` | `POST /sign-in/steps/recovery_code` |
    | `consentQuestion()` | `GET /consent` (404 gives `null`; answers a `ConsentQuestion` of `AskedScope`s, with `registered`, the `SelfDescription` of a client that registered itself, each address kept only when it is HTTPS, and `organization`, a `ConsentOrganization` `{ name, logo }` or `null`, its logo kept only when it is an address of this tenant's branding, and `authorizationDetails`, the `AskedDetail`s of `authorization_details`, empty without) |
    | `tenantDescription()` | `GET /tenant` (Decision 0129; answers a `TenantDescription` `{ name, registrationOpen, defaultLanguage, signInMessage, logo, theme }`: `registrationOpen` unless `registration` is `closed`, only the non-empty string messages, and `logo` and `theme` only when they are paths under `/tenants/{tenant}/branding/` of letters, digits, `/`, `.`, `_` and `-`, without `//` or `..`; a missing or empty name is a `Failure`) |
    | `answerConsent("allow" or "deny")` | `POST /consent` (answers `continue`, refused unless it is an address of the tenant's authorization endpoint) |
    | `consents()` | `GET /consents` (answers `GivenConsent`s, each with `signInUri`, the address that starts a sign-in at the application, kept only when it is HTTPS) |
    | `withdrawConsent(clientId)` | `DELETE /consents/{clientId}` (404 is not an error) |
    | `backchannelRequests()` | `GET /backchannel-requests` (answers `BackchannelRequest`s: `id`, `application`, `scopes` as `AskedScope`s, `authorizationDetails`, `offlineAccess`, `bindingMessage`, `expiresAt`) |
    | `answerBackchannelRequest(id, "allow" or "deny")` | `POST /backchannel-requests/{id}` (answers `BackchannelAnswer`: `approved`, `denied`, or `step_up` with `continueTo`, refused unless it is `/tenants/{tenant}/account/sign-in?continue=account`) |
    | `lookUpDevice(userCode)` | `POST /device` `{ user_code }` (answers a `WaitingDevice`: `userCode` as the device shows it, `application`, `scopes` as `AskedScope`s, `authorizationDetails`, `offlineAccess`, `expiresAt`) |
    | `answerDevice(userCode, "allow" or "deny")` | `POST /device/answer` `{ user_code, decision }` (answers `approved` or `denied`) |
    | `profile()` | `GET /profile` (answers a `Profile`, with the read-only `email`, `null` when there is none) |
    | `saveProfile(displayName, claims)` | `PUT /profile` `{ display_name?, claims }` (answers the `Profile` kept) |
    | `attributes()` | `GET /attributes` (answers `CustomAttribute`s; an item without a name or of another type is left out) |
    | `saveAttributes(attributes)` | `PUT /attributes` `{ attributes }` with the editable ones only, each value of its type (`null` for an empty one, a whole number as a number, a boolean as `true` or `false`), the others left for the server to keep (answers the `CustomAttribute`s kept) |
    | `passkeyOptions()` | `POST /sign-in/steps/passkey/options` (answers `public_key`) |
    | `submitPasskey(answer)` | `POST /sign-in/steps/passkey` |
    | `alternatives()` | `GET /sign-in/alternatives` (answers the keys) |
    | `askByEmail("code" or "link", email, locale)` | `POST /sign-in/steps/email_code/send` or `/email_link/send` |
    | `submitEmailCode(code)` | `POST /sign-in/steps/email_code` |
    | `submitEmailLink(token)` | `POST /sign-in/steps/email_link` |
    | `enrollmentKinds()` | `GET /sign-in/steps/enrollment/kinds` (the known kinds listed, in their order) |
    | `beginApplicationEnrollment()` | `POST /sign-in/steps/enrollment/options` `{ "kind": "authenticator_application" }` (answers an `Enrollment`) |
    | `beginKeyEnrollment(passkey)` | `POST /sign-in/steps/enrollment/options` `{ "kind": "passkey" }` or `"security_key"` (answers `public_key`) |
    | `finishApplicationEnrollment(code)` | `POST /sign-in/steps/enrollment` `{ "code" }` |
    | `finishKeyEnrollment(registration, name)` | `POST /sign-in/steps/enrollment` with the registration and the name, left out when blank |
    | `askToRegister(email, locale)` | `POST /registration` |
    | `completeRegistration(token, password, displayName)` | `POST /registration/complete` (answers a `SignInAnswer`: finishing signs the person in through what their sign-in still asks) |
    | `askToRecover(email, locale)` | `POST /recovery` |
    | `resetPassword(token, password)` | `POST /recovery/complete` (answers a `SignInAnswer`: every session ends, and the person is signed in again through what their sign-in still asks) |
    | `sessions()` | `GET /sessions` (answers `ListedSession`s, newest first) |
    | `endSession(sessionId)` | `DELETE /sessions/{sessionId}`, another session than this browser's |
    | `endOtherSessions()` | `DELETE /sessions` (answers how many ended, `ended`, `0` when it is not a number) |
    | `signApplicationOut(sessionId, clientId)` | `DELETE /sessions/{sessionId}/applications/{clientId}`; the session stays |
    | `consentHistory()` | `GET /consents/history` (answers the latest `ConsentHistoryEntry`s, newest first, from `entries`) |
    | `links()` | `GET /links` (answers `Links`: the person's linked identities and the providers they may link) |
    | `beginLink(alias)` | `POST /links/{alias}` (answers `redirect`, the address at the provider, refused unless it starts with `http://` or `https://`) |
    | `finishLink(alias, state, proof)` | `POST /links/{alias}/callback` with the `ProviderProof` and `state` |
    | `unlink(id)` | `DELETE /links/{id}` |
    | `downloadData()` | `GET /data` with the `X-CSRF-Token` header, as a change carries it; answers the body's text as it came, refused unless it is a JSON object whose `export` starts with `hodor.personal_data.` |
    | `deletionGrace()` | `GET /deletion` (answers `grace_days`, refused unless an integer from 0 to 30) |
    | `requestDeletion(confirmation)` | `POST /deletion` `{ confirmation }` (answers `due_at`, refused unless a moment); forgets the token, since every session ended |
    | `changePassword(currentPassword, newPassword)` | `PUT /password` `{ current_password, new_password }` |
    | `askToChangeEmail(email, locale)` | `POST /email` |
    | `confirmEmail(token)` | `POST /email/confirm` (answers the account's address now) |
    | `factors()` | `GET /factors`; besides the application, the keys and the recovery codes, `hotp` (`{ inUse }`, `null` when the installation offers no HOTP), `phoneNumber` (`{ hint, secondFactor }` or `null`) and `phoneNumbersOffered` (the `phone_numbers` boolean, `null` when the server does not send it) |
    | `beginHotp()` | `POST /factors/hotp` (answers an `Enrollment`, `{ secret, uri }`) |
    | `confirmHotp(code)` | `POST /factors/hotp/confirmation` (answers the recovery codes of a first second factor, or none) |
    | `resynchronizeHotp(code, nextCode)` | `POST /factors/hotp/resynchronization` `{ code, next_code }` |
    | `removeHotp()` | `DELETE /factors/hotp` |
    | `askToAddPhoneNumber(phoneNumber, locale)` | `POST /phone-number` `{ phone_number, locale }` |
    | `confirmPhoneNumber(code)` | `POST /phone-number/confirmation` (answers an `AddedPhoneNumber`: `phoneNumber`, `secondFactor`, `recoveryCodes` or `null`) |
    | `removePhoneNumber()` | `DELETE /phone-number` |

- `webauthn.ts` - `toBase64url`, `fromBase64url`, `requestOptions(options)`
  (the interface's options as `navigator.credentials.get` takes them),
  `answerOf(credential)`, `webAuthnAvailable()`,
  `conditionalMediationAvailable()`, and
  `askAuthenticator(options, credentials?, { mediation?, signal? })`, which
  answers `null` when the authenticator gave no answer or the request was
  abandoned.
- `device.ts:deviceOf(description): Device` - the `browser` and the
  `system` a session's browser description names, each `null` when none
  is recognized; `null` gives both `null`. The first pattern that matches
  wins: Edge, Opera, Firefox, Chrome, Safari for the browser, and Windows,
  iOS, macOS, Android, ChromeOS, Linux for the system, so that an iPhone is
  not read as a Mac and Android is not read as Linux. It only helps a
  person recognize their devices; the page decides nothing by it.
- `preferences.ts` - what a browser remembers of the pages, for every
  tenant of the host:
  - `LANGUAGE_KEY` (`"hodor-pages-language"`) and `MODE_KEY`
    (`"hodor-pages-mode"`), the keys in local storage.
  - `Appearance` - `"device" | "light" | "dark"`; `Mode` - `"light" |
    "dark" | "system"`, what the design system is given.
  - `Remembered` - the `getItem` and `setItem` of `Storage`, so that a
    test can give its own.
  - `rememberedLanguage(storage, locales)` - the kept language when it is
    one of `locales`, otherwise `null`.
  - `rememberedAppearance(storage)` - the kept `light` or `dark`,
    otherwise `device`.
  - `remember(storage, key, value)` - keeps a choice.
  - `modeOf(appearance)` - `system` for `device`, otherwise the
    appearance itself.
- `astryx-themes.ts` (generated by `astryx theme`) - `themes` (`{ hodor }`),
  `ThemeSlug`, `defaultThemeSlug = "hodor"`; imports
  `./themes/hodor/hodor.js` and `./themes/hodor/hodor.css`.
- `auth-ui.css` - page layout only (`.auth-page`, `.auth-card`,
  `.auth-title`, `.auth-ways`, `.auth-hidden`, `.auth-divider`, and
  `.auth-fieldset`, a group of fields whose legend reads as a heading,
  without a frame), using theme tokens only, and `.signed-out-frame`, a
  frame of the signed-out page placed absolutely, of no size, without a
  border, hidden and taking no clicks (`pointer-events: none`). Also
  `.auth-sessions`, the list of sessions, one block each, without bullets;
  `.auth-history > summary`, the heading of the folded history of
  agreements; and `.auth-preferences`, the language and appearance fields
  at the end of every page, side by side where there is room, below a
  border.
- `testing.ts` (unit test support) - `json`, `problem` (a problem document
  with `type: urn:hodor:error:{code}` and `request_id: "request-1"`),
  `empty`, and `scripted(script)`, which returns a `Client` of tenant `acme`
  whose requests are answered in order from `script` and records each
  `Sent` request, including its `X-CSRF-Token`.
- `door.svg` - the icon `../index.html` links.
- Subdirectories:
  - [messages](./messages/EGM.md) - the English and Portuguese catalogs,
    `chooseMessages`, `describe`, `fieldProblem`.
  - [pages](./pages/EGM.md) - `SignInPage`, `AskPage`, `FinishPage`,
    `AccountPage`, `SessionsPage`, `IdentitiesPage`, `DataPage`, `ProfilePage`,
    `SignOutPage`, `SignedOutPage`, `ComingBackPage`, `PageProps`.
  - [parts](./parts/EGM.md) - `Frame`, `Form`, `Field`, `PasswordField`,
    `Submit`, `Action`, `Notice`, `Words`, `PageLink`, `Ways`,
    `PreferenceFields`, `PreferencesContext`.
  - [themes](./themes/EGM.md) - the Hodor theme source and its compiled
    files.

## Invariants

- The tenant comes from the address and from nothing else (`address.ts`
  header); `main.tsx` renders nothing at an address `placeOf` does not
  understand.
- The link token travels in the fragment (`#token=`), which a browser never
  sends to a server (`tokenOf`).
- `Client` keeps the server's `csrf_token` from any successful answer and
  sends it as `X-CSRF-Token` on every request other than `GET`. It forgets
  the token on `startSignIn`, `signOut`, `abandonSignIn`, and on a sign-in
  answer of `failed` or `completed`.
- Every request is sent with `Accept: application/json`, `credentials:
  "same-origin"`, `cache: "no-store"` and `redirect: "error"`. A network
  error becomes `Failure(null, 0)`; a non-success status becomes a `Failure`
  carrying `code`, `request_id` (or the `X-Request-Id` header), a positive
  `Retry-After` and `detail`.
- `chooseProvider` and `beginLink` accept only an `http://` or `https://`
  redirect address; anything else is a `Failure`. `endSession`,
  `signApplicationOut`, `finishLink` and `unlink` put each identifier in the
  path with `encodeURIComponent`. An answer with an unknown sign-in `status`,
  or a session missing a field, is also a `Failure`.
- `abandonSignIn` does not fail on a client-error status (a sign-in already
  gone); it does fail when unreachable or on a status of 500 or more.
- `completeRegistration` sends `display_name` only when the trimmed name is
  not empty. It and `resetPassword` read their answer as a sign-in answer,
  so they keep or forget the `csrf_token` as any sign-in answer does.
- A chosen language comes before an application's `ui_locales` and the
  browser's own languages. Until an appearance is chosen, the pages follow
  the device's, and its changes (`mode="system"`). A browser that refuses
  local storage keeps a choice for the page it was made on only
  (`preferences.ts`).
- `saveProfile` replaces the whole profile: it trims every field and sends
  only those not empty, so a field left empty removes the claim; it sends
  `address` as an object of its parts only when one part has a value,
  `display_name` only when not empty, and never `phone_number_verified`,
  which is the server's to say.
- What a provider sent back and any `notice` are taken out of the address
  with `history.replaceState` once read (`main.tsx`), so the code stays out
  of the browser history and a reload does not repeat the notice.

## Side Effects

- HTTP requests to `/tenants/{tenant}/interaction/...` on the page's own origin
  (`client.ts`), with the browser's cookies (`credentials: "same-origin"`).
- `main.tsx` writes `document.documentElement.lang`, rewrites the address
  with `history.replaceState`, and navigates with `window.location.assign`.
- `Pages` reads and writes the local storage keys `hodor-pages-language`
  and `hodor-pages-mode`. Nothing of them is sent to the server.

## Verification

- Run from `frontend/auth-ui`: `npm test` (Vitest with jsdom, files
  `src/**/*.test.{ts,tsx}`), `npm run typecheck`, `npm run lint`.
