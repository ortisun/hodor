# pages

## Overview

The hosted pages a person sees: sign-in, asking for a registration or
recovery link, finishing a registration or a password reset, the account
page, the sessions page, the linked identities page, the data page, the profile page where
a person gives their standard claims, the signed-out page that tells the person's applications they signed out, and
the page an identity provider sends the person back to. Each page
is a React component given `PageProps`. It talks to the server only through
the `Client` of `../client.ts`, moves between pages only through `go` and
`leave`, and builds its screens from [parts](../parts/EGM.md) and words from
[messages](../messages/EGM.md). `../App.tsx` chooses the page from the
address.

## Interface

- `shared.ts:PageProps` - `{ tenant, client: Client, text: Messages, go(page,
  notice?), leave(url), path(page) }`.
- `shared.ts:wordsFor(scope, text)` - what a scope lets an application do,
  in the person's language, for the consent page and the account page.
- `shared.ts:asFailure(thrown): Failure` - a thrown `Failure` as is, anything
  else as `new Failure(null, 500)`. `shared.ts:grouped(secret)` writes the
  key of an authenticator application in groups of four, for `SecurityPage`
  and `SignInPage`.
- `SignInLinkPage.tsx:SignInLinkPage({ ...PageProps, token })` - the page a
  link to sign in opens. Without a token it says `text.signInLinkRefused` and
  asks nothing. Otherwise `client.currentSignIn()`: `null` shows
  `text.signInLinkElsewhere` and sends nothing; else
  `client.submitEmailLink(token)`, `completed` goes to `continueTo` or
  `account`, `pending` to `sign-in`, anything else, `404`, `409` and `422`
  show `text.signInLinkRefused`; other failures are described.
- `SignInPage.tsx:SignInPage({ ...PageProps, notice, signInAgain?,
  loginHint?, domainHint? })` - the identifier field starts with `loginHint`.
  On mount calls `client.route()` (on a failure, `client.providers()` with
  Hodor's own ways) and `findOut`: `client.session()` (someone signed in
  means `go("account")`), then `client.currentSignIn()`, else
  `client.startSignIn()`. An answer with a `link` keeps that provider for
  the rest of the sign-in (`linking`, cleared when a sign-in starts again)
  and shows `text.linkWaiting(displayName)` as information above the step,
  in place of the "rejected" notice for that answer, with the identifier
  form in place of a directory's (Decision 0127). Routing (docs/architecture/hosted-pages.md,
  "Being sent to one's organization's provider"):
  - `following(route)` - `submit` (Hodor's own ways and no provider: the
    identifier goes on to the next step), `one` (one provider and no own
    ways: taken there at once, `text.takingYouTo(provider)` announced; a
    directory shows its form with the address filled in), `choice` (the
    providers under `text.organizationSignsYouInWith`, with
    `text.continueWithPassword` when own ways are allowed and "use another
    address") or `nothing` (`text.organizationSignInUnavailable`).
  - `hintedRoute` - once the sign-in is pending, `login_hint` is asked as an
    address when the route says `by_address` and the hint holds `@`,
    otherwise `domain_hint` as a domain; only a route to one provider
    without own ways is followed at once, anything else shows the form.
  - When the route says `by_address`, the address typed is asked with
    `client.routeOf({ address })` before the identifier is sent, and
    followed. When the server refuses the identifier step, a code or a link
    by email with `authentication.method_not_offered`, the route is asked
    again and followed, or `text.organizationOwnProvider` is shown.
  - Without own ways, the field is `text.emailLabel` with
    `autocomplete="email"`, and no passkey or email button is offered;
    with no own ways and no provider, no field is shown.
  It renders the form for the step the server names:
  - `identifier` - `client.submitIdentifier`, with
    `autocomplete="username webauthn"`; in a browser with WebAuthn, an
    `Action` `text.signInWithPasskey` that asks `client.passkeyOptions()`, then
    the authenticator, and sends the answer with `client.submitPasskey`
    (no answer shows `text.passkeyNoAnswer` and sends nothing); where
    `conditionalMediationAvailable()`, a conditional request that offers the
    browser's passkeys in the field, aborted when the step is left, the
    identifier is submitted or the button is pressed; plus one `Action` per
    offered provider (`text.continueWith(displayName)`). When
    `client.alternatives()` names `email_code` or `email_link`, an `Action`
    `text.emailMeACode` or `text.emailMeALink` asks
    `client.askByEmail(method, identifier, text.locale)` (nothing typed shows
    `text.typeAddressFirst` and sends nothing; the passkey offer is stopped
    first, and the request is sent once: asking keeps nothing in the
    sign-in, so the server never refuses it for the passkey request, and a
    second request would send a second message);
    then, while the step stays `identifier`, a code form
    (`text.emailCodeLabel`, `autocomplete="one-time-code"`) that calls
    `client.submitEmailCode`, or the notice `text.emailLinkSent`, each with a
    way to ask again and to use another address. A provider with
    `isDirectory` shows a username and password form here that calls
    `client.signInWithDirectory(alias, identifier, password)`; any other
    calls `client.chooseProvider(alias)` and passes the answer to `leave`.
    When `client.alternatives()` names `text_message_code`, an `Action`
    `text.textMeACode`: a value typed in the identifier field that starts
    with `+` is asked at once with
    `client.askTextMessageCode(number, text.locale)`; anything else shows a
    form of its own with one field (`text.phoneNumberLabel`, `type="tel"`,
    `autocomplete="tel"`). `identity.phone_number_invalid` and
    `identity.phone_number_country_not_allowed` are said next to that field
    (`phoneProblem`, `../messages/index.ts`). Then the same answer whatever
    the number, `text.textMessageCodeSent`, and a code field
    (`text.textMessageCodeLabel`, `autocomplete="one-time-code"`,
    `inputmode="numeric"`) sent with `client.submitTextMessageCode`; "send
    another code" appears `RESEND_AFTER_MS` (thirty seconds) after each text,
    and `text.useAnotherNumber` starts the sign-in again. A value starting
    with `+` sent as the identifier is not asked of the route first.
  - `password` - `client.submitPassword`, with a hidden read-only `username`
    input for password managers.
  - `totp` - `client.submitTotp`, one field (`text.totpLabel`, hint
    `text.totpHint`) with `autocomplete="one-time-code"` and
    `inputmode="numeric"`, "use a recovery code instead" and "use another
    address". "Use a recovery code instead" shows, in its place, one field
    (`text.recoveryCodeLabel`, hint `text.recoveryCodeHint`) with
    `autocomplete="off"`, no numeric keyboard and no capitals or corrections,
    sent with `client.submitRecoveryCode`, and "use the code of your
    application instead" to go back; a rejection keeps the recovery code
    form. "Start again" returns to the code of the application. After each
    switch the field shown takes the focus, in a task of its own once the
    press has been handled (`switches`, `codeField`): `autoFocus` alone
    leaves it on the button.
  - `hotp` - `client.submitHotp(code)`, the same field as `totp`
    (`text.hotpLabel`, hint `text.hotpHint`). Once a code was rejected,
    `text.hotpNotAccepted` shows two fields, `text.hotpFirstCodeLabel` and
    `text.hotpNextCodeLabel`, sent together with
    `client.submitHotp(code, nextCode)` so that the server resynchronizes the
    token; `text.hotpOneCode` goes back to one field. The recovery code form
    goes back with `text.useTokenCode`.
  - `text_message` - nothing is sent until the person presses
    `text.textMessageAsk` (lead `text.textMessageLead`); then
    `client.askTextMessage()`, `text.textMessageSentTo(ending)` with the
    digits of the `number_hint`, and a code field
    (`text.textMessageCodeLabel`, `autocomplete="one-time-code"`) sent with
    `client.submitTextMessage`; "send another code" after
    `RESEND_AFTER_MS`; the recovery code form goes back with
    `text.useTextMessageInstead`.
  - `webauthn` - a button that asks `client.webAuthnOptions()`, then the
    authenticator through `askAuthenticator`, and sends its answer with
    `client.submitWebAuthn`. When the authenticator gives no answer nothing
    is sent and `text.securityKeyNoAnswer` is shown; a browser without
    WebAuthn is told `text.securityKeyUnavailable`. It also offers "use a
    recovery code instead", the same recovery code form, with "use the
    security key instead" to go back.
  - A step that is a choice (Issue-191), whose answer has `options`, and
    whatever its name: with several options, `text.choiceLead` and one
    `Action` per option in their order (`optionLabel`:
    `text.choiceSecurityKey` for `webauthn`, `text.choiceApplicationCode`
    for `totp`, `text.choiceTokenCode` for `hotp`, `text.choiceTextMessage`
    for `text_message`, `text.choiceOther(kind)` for any other), with "use a
    recovery code instead" and "use another address". Choosing one sends
    nothing (`chosen`) and shows that kind's own form above, the `totp`,
    `hotp`, `text_message` or `webauthn` one, which submits and asks its
    challenge or its text at its own
    route, with `text.chooseAnotherWay` back to the options; with one
    option, its form is shown at once with no way back. An option the page
    has no form for shows `text.unknownStep` and the way back. The recovery
    code form stands for the whole step: from the options, its way back is
    `text.chooseAnotherWay`. A rejection, or a key that gives no answer,
    keeps the chosen option's form; the choice is forgotten when the step
    changes.
  - `enrollment` - `text.enrollLead`, then what `client.enrollmentKinds()`
    lists, read when the step is shown: an `Action` `text.setUpApplication`
    that calls `client.beginApplicationEnrollment()` and shows the `QrCode`
    of its `uri`, the secret `grouped`, one code field (`text.totpLabel`,
    `autocomplete="one-time-code"`) sent with
    `client.finishApplicationEnrollment`, `text.confirmAndSignIn` and
    `text.chooseAnotherWay` back to the choice (a rejection keeps the QR
    code); in a browser with WebAuthn, a key name field and `Action`s
    `text.addSecurityKey` and `text.addPasskey` that call
    `client.beginKeyEnrollment(passkey)`, `askToCreate`, and
    `client.finishKeyEnrollment(registration, name)` (no answer shows
    `text.keyNoAnswer` and sends nothing; a blank name is
    `text.defaultKeyName` or `text.defaultPasskeyName`); nothing offered shows
    `text.nothingToSetUp`; and "use another address". No way to go on without
    a factor.
  - An answer with `recoveryCodes` shows only them (`text.codesTitle`,
    `text.codesLead`), until `text.codesKept` is pressed; the answer then goes
    on as any other (`keeping`).
  - `new_password` - the person signed in with a temporary password:
    `text.newPasswordStepLead`, one `PasswordField` (`text.newPasswordLabel`,
    `autocomplete="new-password"`) sent with `client.submitNewPassword`,
    `text.chooseNewPassword`, and "start again". A password problem of
    `fieldProblem` is shown next to the field and the step stays.
  - Any other step without `options` - `text.unknownStep` and "start again".
  - Answer `completed` means `go("account")`; `failed` shows `signInEnded`;
    `rejected` shows `rejected` and `attemptsLeft`. "Start again" and "use
    another address" call `client.abandonSignIn()` and start a new sign-in.
  - It shows the notices `registered`, `password-changed`, `signed-out`
    (success) and `provider-refused`, `provider-cancelled` (danger), and links
    to `recover` and `register`.
  The brand (`useBrand()`, Decision 0129): under the heading, the tenant's
  `signInMessage` in `text.locale` as text when it wrote one; and the link
  `noAccountYet` / `register` only while `registrationOpen`, or without a
  description.
- `AskPage.tsx:AskPage({ ...PageProps, purpose, forApplication? })` - `purpose`
  `"registration" | "recovery"`. A registration page of a tenant whose
  description says it is closed (`useRegistrationOpen()`) asks for nothing:
  `registrationClosedTitle`, `registrationClosedLead` and a link
  `text.goToSignIn` (Decision 0129). Otherwise one email field that calls
  `client.askToRegister(email, text.locale)` or `client.askToRecover(email,
  text.locale)`, then shows `checkMailboxTitle` with "ask again" and a link
  back to sign-in. With `forApplication` (an application's `prompt=create`,
  Issue-125) a registration page also shows `registerForApplication`, and
  both its links to sign in carry `?continue=authorization`. When the server
  answers `authentication.method_not_offered` (the address is sent to its
  organization's provider), it shows `text.organizationOwnProvider` and a
  link `text.goToSignIn` to the sign-in page.
- `FinishPage.tsx:FinishPage({ ...PageProps, purpose, token })` - with no
  token, or after `authentication.verification_token_invalid`, shows
  `linkInvalidTitle` and a link to ask for a new one. Otherwise it shows a
  new-password field (and an optional display name for registration) and
  calls `client.completeRegistration(token, password, displayName)` or
  `client.resetPassword(token, password)`. Finishing signs the person in
  through what their sign-in still asks, and the page goes where the answer
  says: `completed` means `go("account")`, or `leave(continueTo)` when the
  answer has one; `pending`, such as a second factor to give, means
  `go("sign-in")` with no notice; anything else, when no sign-in could
  start, means `go("sign-in", "registered" | "password-changed")`. Field
  failures go through `fieldProblem` to the matching field.
- `AccountPage.tsx:AccountPage(PageProps)` - `client.session()`: none means
  `go("sign-in")`; else it shows `signedInSince` (the `signedInAt` time
  formatted with `Intl.DateTimeFormat` in `text.locale`); the sign-ins
  waiting for the person from `client.backchannelRequests()`, a section
  (`backchannelRequestsTitle`) shown only when one waits or one was just
  answered, each with the application, when it expires, the binding message
  (`backchannelBindingMessage`), the scopes worded by `wordsFor`, the
  authorization details as on the consent page (`Details`) and
  "Approve" and "Deny" `Action`s calling `client.answerBackchannelRequest`:
  `step_up` `leave`s to the sign-in page, which comes back here, where the
  request is approved again; `approved` and `denied` take it off the list
  and say so; `oauth.backchannel_request_not_waiting` takes it off and
  says `backchannelGone`, `oauth.backchannel_assurance_unreachable` says
  `backchannelUnreachable` (Issue-155, Decision 0100); the applications
  the person let in from `client.consents()`, each with a "withdraw" `Action`
  that calls `client.withdrawConsent(clientId)` and says so
  (`consentWithdrawn`), and, for one with a `signInUri`, a link
  (`signInAt`) that opens it in a new tab without a referrer to start a
  sign-in at the application (Issue-134); the history of the person's
  agreements from `client.consentHistory()`, read with the rest when the
  page opens and again after a withdrawal (the history shown stays when
  that second read fails), in the browser's own `<details>` of class
  `auth-history`, folded under the summary `consentHistoryTitle` and shown
  only when there is an entry: each entry says what happened
  (`historyGiven`, `historyRefused`, `historyWithdrawn`, or
  `historyWithdrawnByAdministrator` when the administrator withdrew it,
  with `historyRemovedApplication` for an application removed since),
  `historyWhen` and, when it has scopes, `historyScopes`; it is read only;
  links to the sessions page (`text.sessionsLink`), the linked identities
  page (`text.identitiesLink`), the
  profile page (`text.profileLink`), the attributes page (`text.attributesLink`), the security page and the data page (`text.dataLink`), in that order, and a sign-out `Action` that calls
  `client.signOut()`, then `client.signedOutFrames()` (a failure counts
  as none): with frames it `leave`s to `/tenants/{tenant}/account/signed-out`,
  whose frames tell the session's applications before it goes on to the
  sign-in page; without, it goes straight to `go("sign-in", "signed-out")`.
- `SessionsPage.tsx:SessionsPage({ ...PageProps, notice })` - the person's
  sessions. `client.session()` (none means `go("sign-in")`; asking also
  gives the token the changes need), then `client.sessions()`. It shows
  `sessionsLead`, then a list of class `auth-sessions` labelled
  `sessionsTitle`, one `section` per session labelled by its device. Each
  session shows its device, `text.deviceWords(browser, system)` from
  `deviceOf(description)` (`../device.ts`), as text, with `thisBrowser` for
  the current one; `sessionFrom(address)` when the address is known;
  `sessionStarted` and `sessionLastUsed`; and its applications, each with an
  `Action` `signOutOf(application)`, or `sessionNoApplications`. Another
  session than this browser's has an `Action` `endSession`, which calls
  `client.endSession(sessionId)`; this browser's session is ended by signing
  out, on the account page. When there is another session, an `Action`
  `endOtherSessions` calls `client.endOtherSessions()` and says
  `otherSessionsEnded(count)`. Signing an application out calls
  `client.signApplicationOut(sessionId, clientId)`. For this browser's
  session it then asks `client.signedOutFrames()` (a failure counts as
  none): with frames it `leave`s to
  `/tenants/{tenant}/account/signed-out?continue=sessions`, which loads them and
  comes back with the notice `application-signed-out`
  (`noticeApplicationSignedOut`); without, it says
  `applicationSignedOut(application)`. After each change the list is read
  again. `session.not_found` and `oauth.application_not_signed_in` (`GONE`)
  say `sessionGone` and read the list again; a 401 means `go("sign-in")`;
  any other failure is described. A link goes back to the account page.
- `IdentitiesPage.tsx:IdentitiesPage({ ...PageProps, notice,
  reauthenticate })` - the identities of other providers linked to the
  person's account. `client.session()` (none means `go("sign-in")`; asking
  also gives the token the changes need), then `client.links()`. It shows
  `identitiesLead`, then the links, each as
  `linkedIdentity(provider, linkedOn, lastUsed)` with an `Action`
  `unlinkProvider(provider)` that calls `client.unlink(id)` and says
  `identityUnlinked(provider)`, or `identitiesNone`; then one `Action`
  `linkProvider(provider)` per provider the person may link, which calls
  `client.beginLink(alias)` and `leave`s to the address it answers, or
  `identitiesNoProviders`. The notice the callback page sends back is said
  until something else is: `identity-linked` (success,
  `noticeIdentityLinked`), `identity-already-linked` and `link-refused`
  (danger). `authentication.recent_sign_in_required` shows
  `identitiesSignInAgainLead` and an `Action` that calls `reauthenticate`,
  which signs the person in again and comes back here;
  `federation.link_not_found` says `linkGone` and reads the list again;
  `federation.last_way_in` is described as `lastWayIn`; a 401 means
  `go("sign-in")`. A link goes back to the account page.
- `DataPage.tsx:DataPage({ ...PageProps, reauthenticate, save })` - what
  the person may do with their data. `client.session()` (none means
  `go("sign-in")`; asking also gives the token both actions need), then
  `client.deletionGrace()`. A `section` "Download your data"
  (`downloadLead`, an `Action` `downloadData`) calls `client.downloadData()`
  and passes the text it answers to `save("hodor-{tenant}-data.json",
  text)`, then says `dataDownloaded(file)`; `save` defaults to `saveFile`,
  which makes a `Blob` URL, clicks a link with `download` and revokes the
  URL, so the export is never put in the page. A `section` "Delete your
  account" says `deleteLead`, `deletionGrace(days)` and `deleteSignsOut`,
  with a form of one field (`deleteConfirmLabel`) whose `Submit`
  `deleteAccount` stays disabled until the field holds `delete`, trimmed,
  in any case; it sends `client.requestDeletion("delete")`. Once asked,
  the page shows only `deletionRequested(when)` (date and time in the
  person's language), `deletionMessageSent`, `deletionKeep` and an
  `Action` `signInToKeep` that calls `go("sign-in")`: every session has
  ended, this one included. `authentication.recent_sign_in_required`,
  checked before the status since it may come as 401 or 403, shows
  `dataSignInAgainLead` and an `Action` that calls `reauthenticate`
  (`continue=data`); `identity.deletion_not_confirmed` marks the field
  with `deletionNotConfirmed`; another 401 means `go("sign-in")`; anything
  else, `identity.invalid_transition` included, is described. A link goes
  back to the account page.
- `ProfilePage.tsx:ProfilePage({ ...PageProps, reauthenticate })` - the
  person's email address, display name and standard claims.
  `client.session()` (none means `go("sign-in")`), then `client.profile()`.
  First the address: `text.emailNow(email)` or `text.emailNone`, and an
  `Action` `text.changeEmail` that opens a form with one field
  (`text.newEmailLabel`, `type="email"`, `autocomplete="email"`) sent with
  `client.askToChangeEmail(email, text.locale)`; any answer it takes shows
  `text.emailChangeSent`, whatever the address, and the address shown stays.
  `authentication.recent_sign_in_required` shows `text.emailSignInAgainLead`
  and an `Action` that calls `reauthenticate`; `identity.email_invalid` and
  `identity.identifier_duplicate` are said next to the field. Then one form: the display name (`autocomplete="name"`),
  then the claims of `CLAIM_FIELDS` in five `fieldset`s with a `legend`
  (`GROUPS`: names, about the person, pages and picture, telephone, postal
  address), each field labelled `text.claimLabel(field)`, with the hint
  `text.claimHint(field)` where there is one and the `autocomplete` value of
  `AUTOCOMPLETE`; every field but the three names is `verbatim`. Below a
  telephone number it says `text.phoneVerified` or `text.phoneNotVerified`;
  the person never sets that. Saving calls
  `client.saveProfile(displayName, claims)`, shows what the server kept and
  `text.profileSaved`. `identity.claim_invalid` marks the field whose claim
  the problem's `detail` names in its first word (`refusedField`) with
  `text.claimInvalid(label)`; `identity.display_name_invalid` marks the
  display name; a 401 means `go("sign-in")`; any other failure is
  described. A link goes back to the account page. Nothing on the page is
  required.
- `AttributesPage.tsx:AttributesPage(PageProps)` - what the person's
  organization keeps about them: the tenant's custom attributes.
  `client.session()` (none means `go("sign-in")`), then
  `client.attributes()`. Those the person may not edit are a list of the
  display name and the value (`text.attributeNotSet` when none, yes or no
  for a boolean) with `text.attributeKeptByOrganization`; those they may
  are one form, each field by its type (`AttributeField`): a list to choose
  from, with an empty choice (`text.attributeNotSet`), for a text with
  allowed values and for a boolean (yes or no), so a boolean left empty is
  sent unset; a number field with the bounds as `min` and `max`; a date
  field; a text field otherwise. Each has a hint of the bounds
  (`hintOf`), `Required.` when it is required. Saving calls
  `client.saveAttributes(attributes)` and says `text.attributesSaved`.
  `identity.attribute_invalid`, `identity.attribute_required` and
  `identity.attribute_not_editable` mark the attribute the problem's
  `detail` names in its first word (`refusedAttribute`); a 401 means
  `go("sign-in")`; any other failure is described. With no attribute it
  says `text.attributesNone`. A link goes back to the account page.
- `ConsentPage.tsx:ConsentPage(PageProps)` - `client.session()`: none means
  `go("sign-in")`; then `client.consentQuestion()`: none is the "nothing to
  answer" frame with a link to the account page. Otherwise the heading
  names the application (`consentTitle`), one line per scope (OpenID
  Connect scopes worded by the page, a resource server's scope by its
  description and name, as text), `consentOffline` when offline access is
  asked, the request's authorization details under the scopes
  (`parts/Details.tsx:Details`; the list of scopes is left out when it is
  empty), and the two `Action`s "allow" (primary, first) and "deny". For a
  request that names an organization, `ForOrganization` comes first:
  `consentForOrganization(name)` as text, beside its logo
  (`auth-brand-logo`, `alt=""`) when it has one. For a
  client that registered itself, `SelfDescribed` comes next: its logo
  (`auth-consent-logo`, `alt=""`, `referrerPolicy="no-referrer"`),
  `consentSelfNamed`, and external links to its home page, privacy policy
  and terms of service, each when it named one.
  `client.answerConsent(decision)` answers where to go, given to `leave`;
  a 404 shows the "nothing to answer" frame.
- `DevicePage.tsx:DevicePage(DevicePageProps)` - the device page
  (Issue-195, Decision 0128), its words in `device-messages.ts`
  (`deviceEn`, `devicePtBR`, `deviceMessagesFor(text.locale)`), kept apart
  from the other pages' messages. `client.session()`: none means the
  `userCode` from the address is kept in `sessionStorage` under
  `KEPT_CODE_KEY`, for this tab alone, and `leave` goes to
  `/tenants/{tenant}/account/sign-in?continue=device`; signed in, the field
  "Code shown on your device" is filled with `userCode` or the kept code,
  which is then removed. "Continue" calls `client.lookUpDevice(code)` and
  shows `wantsToSignIn(application)`, the warning naming the code in a
  `Banner` of its own, the scopes worded as on the consent page,
  `consentOffline` when asked, the authorization details as on the
  consent page (`Details`), and the `Action`s "Allow" (primary) and
  "Deny"; `client.answerDevice(userCode, decision)` then shows `approved`
  or `denied` above an empty field. `oauth.user_code_unknown` is
  `codeUnknown`, the same whatever the reason, and from the answer goes
  back to the field; `request.too_many_requests` is `tooMany(seconds)`.
  Tested in `DevicePage.test.tsx`.
- `SignOutPage.tsx:SignOutPage(PageProps)` - the question an application's
  logout asks. `client.session()`: none means `leave` to
  `/tenants/{tenant}/oauth2/logout/finish` at once; else it shows
  `signOutQuestion(tenant)` with a primary `signOut` `Action` (calls
  `client.signOut()`, then `client.signedOutFrames()`: with frames `leave`
  to `/tenants/{tenant}/account/signed-out?continue=logout`, which goes on to the
  finish, and without `leave` to the finish at once; a 401 counts as signed out and `leave`s to the finish at once)
  and `staySignedIn` (`go("account")`). It never learns the return
  address: the server keeps it.
- `SignedOutPage.tsx:SignedOutPage({ ...PageProps, continuesLogout,
  continuesSessions?, waitMs? })` - where a person lands once they signed
  out in this browser, or once one application was signed out of this
  browser's session on the sessions page. It shows `signedOutTitle` and
  `signedOutTelling` (`applicationSignedOutTelling` with
  `continuesSessions`), announced, asks
  `client.signedOutFrames()` and loads each address in an `iframe` of class
  `signed-out-frame` (`title` `signedOutFrameTitle`, `sandbox="allow-scripts
  allow-same-origin"`, `referrerPolicy="no-referrer"`, `aria-hidden`,
  `tabIndex={-1}`). It goes on once, when every frame has loaded or
  `waitMs` has passed (`FRAMES_WAIT_MS`, 5000, unless a test says
  otherwise), and at once when there is no frame or the request fails:
  with `continuesLogout`, `leave` to `/tenants/{tenant}/oauth2/logout/finish`;
  with `continuesSessions`, `go("sessions", "application-signed-out")`;
  otherwise `go("sign-in", "signed-out")`. The addresses come from the
  server, never from the page's own address.
- `SecurityPage.tsx:SecurityPage({ ...PageProps, reauthenticate })` -
  `client.session()` (none means `go("sign-in")`), then `client.factors()`.
  Its last section changes the password, whether or not the sign-in is
  recent: two `PasswordField`s, `text.currentPasswordLabel`
  (`autocomplete="current-password"`) and `text.newPasswordLabel`
  (`"new-password"`), sent with `client.changePassword`; a wrong current
  password and a refused new one are said next to their fields; once
  changed, both are emptied and `text.passwordChangedHere` is shown.
  Changes are offered only while `recentSignInUntil` is in the future;
  otherwise a notice and a "sign in again" `Action` that calls
  `reauthenticate`. Views: the overview; setting up an application (`QrCode`
  of `uri`, the secret in groups of four, a code field); the recovery codes
  shown once, until "I have kept them"; a confirmation before removing the
  application, the HOTP token, the phone number or a key, or generating new
  codes; renaming a key in place. The HOTP card (`text.hotpHeading`) is
  shown when `factors.hotp` is not `null`: setting up or replacing a token
  (`client.beginHotp`, the `QrCode` of its `uri` labelled
  `text.hotpQrLabel`, the secret grouped, a code sent with
  `client.confirmHotp`), resynchronizing it with two codes in a row
  (`client.resynchronizeHotp`, then `text.hotpResynchronized`), and removing
  it (`client.removeHotp`). The phone number card (`text.phoneHeading`) is
  shown when the person has a number, when `factors.phoneNumbersOffered` is
  `true`, or when the server does not say (`null`) until a change is refused
  with `authentication.method_not_offered`. It shows the end of the number
  and whether it counts as a second factor; adding or replacing a number
  shows `text.phoneWarning` first, then one field (`type="tel"`,
  `autocomplete="tel"`) sent with `client.askToAddPhoneNumber(number,
  text.locale)`, then the code sent with `client.confirmPhoneNumber`; the
  recovery codes of a first second factor are shown once. A refused number
  is said next to its field; `authentication.phone_verification_not_found`
  asks for the number again. Removing calls `client.removePhoneNumber`.
  `authentication.recent_sign_in_required` from any change goes back to the
  overview with the sign-in-again notice. Adding a key goes through
  `askToCreate` (`webauthn.ts`) and `client.finishKey`.
- `ComingBackPage.tsx:ComingBackPage({ ...PageProps, provider, answer })` -
  from the `ProviderAnswer`: with `binding` `"saml"` or `"form_post"` it
  needs `state` and `receipt`, and with `"form_post"` an `error`, which
  Apple posts when the person cancelled, means
  `go("sign-in", "provider-cancelled")`; otherwise any `error`, or a
  missing `code` or `state`, means `go("sign-in", "provider-cancelled")`. It then calls
  `client.currentSignIn()` (a `null` answer means `provider-refused`) and
  `client.finishWithProvider(provider, state, { code } | { receipt })`;
  `completed` means `go("account")` (or `leave(continueTo)`), `pending`, a
  second factor asked next, `go("sign-in")` with no notice, `rejected` with
  a `link`, an account that has the address the provider vouched for,
  `go("sign-in")` with no notice too, anything else
  `go("sign-in", "provider-refused")`. A `state` that starts with
  `LINK_MARK` (`link-`) is a link begun on the linked identities page, not
  a sign-in (`finishLink`): `client.session()` first (none means
  `go("sign-in")`; asking gives the token, since a link is finished by the
  session that began it), then, with a `receipt` for SAML or a `code` and
  no `error` otherwise, `client.finishLink(provider, state, proof)`. It
  goes to `go("identities", notice)` with `identity-linked`;
  `identity-already-linked` for `federation.identity_already_linked`; and
  `link-refused` for a missing proof or any other client error but 401.
  Other failures are shown.
- `ConfirmEmailPage.tsx:ConfirmEmailPage({ ...PageProps, token })` - the
  page the link sent to a new address opens, signed in or not. Without a
  token it says `text.linkInvalid` and sends nothing; otherwise
  `client.confirmEmail(token)` at once: the address it answers is shown in
  `text.emailConfirmed(email)`; `404`, `409` and `422` say `text.linkInvalid`
  whatever the reason; other failures are described. A link goes to the
  account page.

## Invariants

- The pages decide nothing about authentication: `SignInPage` shows the form
  for the step the server names, and `ComingBackPage` only presents what
  arrived to the server (comments on both components).
- `SignInPage` error codes: `GONE` (`authentication.transaction_not_found`,
  `authentication.transaction_not_active`) starts a new sign-in and shows
  `signInExpired`; `OUT_OF_STEP` (`authentication.unexpected_step`,
  `authentication.transaction_modified_concurrently`,
  `request.csrf_token_invalid`) asks the server again where the sign-in
  stands; `authentication.enrollment_not_needed` starts a new sign-in and
  shows `text.enrollmentNotNeeded`. The typed password is cleared after every
  answer.
- `ComingBackPage` sends the person back to sign-in with `provider-refused`
  on statuses 404, 409 and 422, and shows the failure on any other. For a
  link, every refusal other than an identity linked already is said in the
  same words, `link-refused`.
- `DataPage` never shows the export: it goes from the answer to a file.
- `SessionsPage` never offers to end this browser's session, and
  `IdentitiesPage` decides nothing about the last way in: the server
  refuses with `federation.last_way_in`, and the page says so.
- `AskPage` shows the same "check your mailbox" answer whatever the address
  (comment on `AskPage`); an empty address sends nothing.
- `AccountPage` treats a 401 on sign-out as already signed out, and goes
  straight to `go("sign-in", "signed-out")`.
- Every action ignores a second click while `busy`. Effects ignore answers
  that arrive after the component is gone (the `current` flag).
- Failures are shown only through `describe` or `fieldProblem`, never as the
  server's text. `ProfilePage` reads only the first word of a `detail`, the
  name of the refused claim, to choose the field it marks; it never shows
  the detail.

## Side Effects

- Requests to the interaction interface through `Client` (see
  [src](../EGM.md) for the endpoints).
- Navigation of the whole browser through `go` and `leave`
  (`window.location.assign` in `../main.tsx`); `leave` goes to an identity
  provider's address, to the signed-out page, or to the finish of an
  application's logout.
- `SessionsPage` may sign an application out of a session, end another
  session, or end every other session. `IdentitiesPage` may link and unlink
  identities of other providers. `DataPage` downloads a file through the
  browser and may ask for the account's deletion, which ends every session
  of the person.
- `SignedOutPage` loads the front-channel logout addresses of applications
  in hidden, sandboxed frames.
- Through `Frame`, every page sets `document.title` and moves focus to its
  heading.

## Verification

- Run from `frontend/auth-ui`: `npm test` (Vitest with jsdom; includes
  `pages.test.tsx`, which drives the pages against the scripted client of
  `../testing.ts`, and `routing.test.tsx`, the sign-in page following the
  route, the hints and the refusals `authentication.method_not_offered` in
  both languages, `text-messages.test.tsx`, the HOTP step, codes by text
  message and the HOTP and phone number cards, and `choice.test.tsx`, a step
  that is a choice of second factors), `npm run typecheck`, `npm run lint`.
