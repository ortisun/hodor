# messages

## Overview

Everything the hosted pages say, in English and in Brazilian Portuguese, and
the choice of words for each failure a request can end in. The pages never
show the server's own `detail` text: they map a failure's `code` to their own
words (comment on `index.ts:describe`).

## Interface

- `en.ts:en` - the English catalog (`locale: "en"`). Most entries are
  strings, for example `signInTitle`, `identifierLabel`, `passwordLabel`,
  `registerTitle`, `emailLabel`, `sendLink`, `checkMailboxTitle`,
  `newPasswordLabel`, `createAccount`, `noticeRegistered`, `unreachable`,
  `somethingWentWrong`. Some are functions: `signingInAs(identifier)`,
  `attemptsLeft(count)`, `checkMailbox(email)`, `signedInSince(moment)`,
  `continueWith(provider)`, `takingYouTo(provider)`,
  `directoryIdentifierLabel(directory)`,
  `tryAgainInSeconds(seconds)`, `tryAgainInMinutes(minutes)`,
  `requestIdentifier(identifier)`. The profile page has `profileLink`,
  `profileTitle`, `profileLead`, the headings `profileNamesHeading`,
  `profileAboutHeading`, `profilePagesHeading`, `profilePhoneHeading` and
  `profileAddressHeading`, `profileSave`, `profileSaved`, `phoneVerified`,
  `phoneNotVerified`, and the functions `claimLabel(field)` (the label of a
  claim of `CLAIM_FIELDS`, the field's own name when unknown),
  `claimHint(field)` (how to write `birthdate`, `zoneinfo`, the three
  addresses and `phone_number`, `null` for the others) and
  `claimInvalid(label)`. The signed-out page has `signedOutTitle`,
  `signedOutTelling` and `signedOutFrameTitle`, the title of each of its
  frames.
  A step that is a choice of second factors (Issue-191): `choiceLead`,
  `choiceSecurityKey`, `choiceApplicationCode`, and `choiceOther(kind)`,
  which names a kind the pages have no words of their own for.
  Routing, the sentences of docs/architecture/hosted-pages.md:
  `takingYouTo(provider)`, `organizationSignsYouInWith`,
  `continueWithPassword`, `organizationSignInUnavailable` and
  `organizationOwnProvider`.
- `en.ts:en`, the groups of the account pages:
  - Preferences: `languageName` (the catalog's own name for its language,
    shown in the language field), `languageLabel`, `appearanceLabel`,
    `appearanceDevice`, `appearanceLight`, `appearanceDark`.
  - Account page: the links `sessionsLink` and `identitiesLink`; the
    history of agreements `consentHistoryTitle`, `historyRemovedApplication`
    and the functions `historyGiven(application)`,
    `historyRefused(application)`, `historyWithdrawn(application)`,
    `historyWithdrawnByAdministrator(application)`, `historyWhen(when)`,
    `historyScopes(scopes)`.
  - Sessions page: `sessionsTitle`, `sessionsLead`, `thisBrowser`,
    `sessionApplications`, `sessionNoApplications`, `endSession`,
    `endOtherSessions`, `sessionEnded`, `noticeApplicationSignedOut`,
    `applicationSignedOutTelling` (the signed-out page, when it comes back
    to the sessions page), `sessionGone`, and the functions
    `deviceWords(browser, system)` (either may be `null`; both `null` is an
    unknown device), `sessionFrom(address)`, `sessionStarted(when)`,
    `sessionLastUsed(when)`, `signOutOf(application)`,
    `otherSessionsEnded(count)`, `applicationSignedOut(application)`.
  - Linked identities page: `identitiesTitle`, `identitiesLead`,
    `identitiesNone`, `identitiesNoProviders`,
    `identitiesSignInAgainLead`, `noticeIdentityLinked`,
    `noticeIdentityAlreadyLinked`, `noticeLinkRefused`, `lastWayIn`,
    `linkGone`, and the functions
    `linkedIdentity(provider, linkedOn, lastUsed)`,
    `linkProvider(provider)`, `unlinkProvider(provider)`,
    `identityUnlinked(provider)`.
  - Data page: `dataLink` (on the account page), `dataTitle`,
    `downloadHeading`, `downloadLead`, `downloadData`, `deleteHeading`,
    `deleteLead`, `deleteSignsOut`, `deleteConfirmLabel`, `deleteAccount`,
    `deletionNotConfirmed`, `deletionNotHere`, `deletionMessageSent`,
    `deletionKeep`, `signInToKeep`, `dataSignInAgainLead`, and the functions
    `dataDownloaded(file)`, `deletionGrace(days)` (`0` is "within
    minutes"), `deletionRequested(when)`. The word to type is `delete` in
    every language.
  - HOTP tokens and text messages (docs/architecture/hosted-pages.md):
    the sign-in step `hotpLabel`, `hotpHint`, `hotpNotAccepted`,
    `hotpResynchronizeLead`, `hotpFirstCodeLabel`, `hotpNextCodeLabel`,
    `hotpOneCode`, `useTokenCode`; the text message step
    `textMessageLead`, `textMessageAsk`, `textMessageSentTo(ending)`,
    `textMessageCodeLabel`, `textMessageCodeHint`, `useTextMessageInstead`;
    signing in with a code by text `textMeACode`, `phoneNumberLabel`,
    `phoneNumberHint`, `textMessageCodeSent`, `useAnotherNumber`; the
    refusals `phoneNumberInvalid`, `phoneNumberCountryNotAllowed`,
    `phoneNumberSame`, `phoneNumberNotFound`, `phoneVerificationNotFound`,
    `phoneVerificationCodeWrong`, `hotpCodeWrong`, `hotpNotFound`,
    `hotpUnavailable`, `phoneNumbersNotOffered`; the security page
    `hotpHeading`, `hotpInUse`, `hotpNotInUse`, `setUpHotp`, `replaceHotp`,
    `resynchronizeHotp`, `removeHotp`, `hotpSetUpLead`, `hotpQrLabel`,
    `hotpResynchronized`, `theHotpToken`, `phoneHeading`, `phoneNone`,
    `phoneEnding(ending)`, `phoneCountsAsSecondFactor`, `phoneSignsInOnly`,
    `addPhoneNumber`, `replacePhoneNumber`, `removePhoneNumber`,
    `thePhoneNumber`, `phoneWarning`, `textCodeToNumber`, `phoneCodeSent`,
    `confirmPhoneNumber`.
- `en.ts:Messages` - `typeof en`, the shape every language must have.
- `pt-BR.ts:ptBR` - the Brazilian Portuguese catalog (`locale: "pt-BR"`),
  typed as `Messages`, with the same keys as `en`.
- `index.ts`:
  - `LANGUAGES` - `[en, ptBR]`. The language field at the end of every
    page offers them in this order.
  - `chooseMessages(preferred: readonly string[], fallback = "en"): Messages`
    - the first preferred language tag that matches a catalog's `locale`
    exactly (case ignored), or failing that by its primary subtag; the
    catalog of `fallback`, the tenant's default language, otherwise, and
    `en` when there is none.
  - `FieldProblem` - `{ field: "password" | "displayName" |
    "currentPassword" | "email"; message }`.
  - `fieldProblem(failure, text): FieldProblem | null` - maps
    `credential.password_too_short`, `credential.password_too_long`,
    `credential.password_is_own_name`, `credential.password_reused`,
    `credential.password_breached` to the
    password field, `identity.display_name_invalid` to the display name
    field, `credential.current_password_wrong` to the current password
    field, and `identity.email_invalid` and `identity.identifier_duplicate`
    to the email field; `null` for any other code.
  - `phoneProblem(failure, text): string | null` - the words said next to a
    phone number field: `identity.phone_number_invalid`,
    `identity.phone_number_country_not_allowed` and
    `identity.identifier_duplicate` (`phoneNumberSame`); `null` for any
    other code.
  - `describe(failure, text): string` - `unreachable` when the server could
    not be reached; `authentication.too_many_attempts` gives `tooManyAttempts`
    plus a wait (`tryAgainLater` without a `Retry-After`, seconds below 60,
    minutes otherwise, rounded up); `authentication.registration_closed`,
    `authentication.verification_token_invalid`,
    `credential.hashing_overloaded` and `credential.breach_check_unavailable`
    (`passwordNotChecked`) have their own words; so do `session.not_found`
    and `oauth.application_not_signed_in` (`sessionGone`),
    `federation.identity_already_linked` (`noticeIdentityAlreadyLinked`),
    `federation.link_refused` (`noticeLinkRefused`),
    `federation.last_way_in` (`lastWayIn`), `federation.link_not_found`
    (`linkGone`), `identity.deletion_not_confirmed`
    (`deletionNotConfirmed`) and `identity.invalid_transition`
    (`deletionNotHere`); so do the codes of HOTP tokens and phone numbers:
    `credential.hotp_enrollment_not_found` (`enrollmentExpired`),
    `credential.hotp_code_wrong`, `credential.hotp_not_found`,
    `credential.hotp_unavailable`, `identity.phone_number_invalid`,
    `identity.phone_number_country_not_allowed`,
    `identity.phone_number_not_found`,
    `authentication.phone_verification_not_found` and
    `authentication.phone_verification_code_wrong`; anything else is
    `somethingWentWrong`, followed by `requestIdentifier(requestId)` when the
    failure carries one.
  - Re-exports `type Messages`.

## Invariants

- `ptBR` is declared `: Messages`, so the type checker refuses a Portuguese
  catalog that lacks a key of `en` or gives one the wrong shape.
- `chooseMessages` always returns a catalog; the tenant's default language,
  then English, is the fallback.
- The server's `detail` is never shown; only `code`, `status`, `requestId` and
  `retryAfterSeconds` of `Failure` (`../client.ts`) decide the words. The
  profile page uses the first word of a `detail` only to know which field to
  mark (see [pages](../pages/EGM.md)).

## Side Effects

- None. Pure data and functions.

## Verification

- Run from `frontend/auth-ui`: `npm test` (Vitest, includes
  `messages.test.ts`) and `npm run typecheck`.
