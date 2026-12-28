// Everything the pages say, in English. `pt-BR.ts` has the same messages.

export const en = {
  locale: "en",
  organization: "Organization",
  loading: "One moment…",
  working: "Working…",

  signInTitle: "Sign in",
  identifierLabel: "Email address or username",
  passwordLabel: "Password",
  showPassword: "Show the password",
  continue: "Continue",
  signIn: "Sign in",
  signingInAs: (identifier: string) => `Signing in as ${identifier}`,
  useAnotherIdentifier: "Use another address",
  totpLabel: "Code from your authenticator application",
  totpHint: "Six digits. They change every thirty seconds.",
  useRecoveryCode: "Use a recovery code instead",
  recoveryCodeLabel: "Recovery code",
  recoveryCodeHint: "One of the codes you wrote down or printed. Each works once.",
  useAuthenticatorApplication: "Use the code of your application instead",
  useSecurityKeyInstead: "Use the security key instead",
  forgotPassword: "Forgot your password?",
  noAccountYet: "No account yet?",
  register: "Register",
  rejected: "That did not work. Check what you typed and try again.",
  attemptsLeft: (count: number) =>
    count === 1 ? "One more attempt is left." : `${count} more attempts are left.`,
  signInEnded: "This sign-in has ended.",
  startAgain: "Start again",
  signInExpired: "The sign-in took too long and was started again.",
  unknownStep: "This page cannot continue this sign-in.",
  securityKeyLead: "Use your security key, or the one built into this device, to finish signing in.",
  useSecurityKey: "Use the security key",
  securityKeyNoAnswer: "The security key did not answer. Try again.",
  securityKeyUnavailable: "This browser cannot use security keys. Sign in from another browser.",
  choiceLead: "Choose how to finish signing in.",
  choiceSecurityKey: "Use the security key",
  choiceApplicationCode: "Use the code of the application",
  choiceTokenCode: "Use a code of your token",
  choiceTextMessage: "Get a code by text message",
  /** An option this page has no words of its own for, named by its kind. */
  choiceOther: (kind: string) => `Use ${kind}`,
  signInWithPasskey: "Sign in with a passkey",
  passkeyNoAnswer: "The passkey did not answer. Try again, or type your email address or username.",
  emailMeACode: "Email me a code",
  emailMeALink: "Email me a link",
  typeAddressFirst: "Type your email address first.",
  emailCodeSent: (email: string) => `If ${email} has an account here, we sent it a code.`,
  emailCodeLabel: "Code from the message",
  emailCodeHint: "Six digits. The code works once, for ten minutes.",
  emailLinkSent: (email: string) =>
    `If ${email} has an account here, we sent it a link. Open it in this browser within ten minutes.`,
  sendAnotherCode: "Send another code",
  sendAnotherLink: "Send another link",
  signInLinkTitle: "Signing you in",
  signInLinkElsewhere:
    "This link works only in the browser where it was asked for, within ten minutes. Open it there, or sign in here.",
  signInLinkRefused: "That link did not work. It may have been used already, or have expired.",
  sessionLimitReached: "You have reached the session limit. Sign out on another device or contact your administrator.",
  methodNotOffered: "This way of signing in is not offered here.",
  enrollLead:
    "Your organization requires a second factor, and you have none yet. Set one up to finish signing in. Every later sign-in asks for it.",
  enrollKeysLead: "Or use a security key, or a passkey kept by this device or your phone.",
  confirmAndSignIn: "Confirm and sign in",
  chooseAnotherWay: "Choose another way",
  nothingToSetUp: "This browser cannot set up a second factor here. Sign in from another browser.",
  enrollmentNotNeeded: "You have a second factor now. Sign in again to use it.",

  registrationClosedTitle: "Registration is closed",
  registrationClosedLead: "This organization creates its accounts itself. An administrator can invite you.",
  registerTitle: "Create an account",
  registerLead: "Give your email address. A message will bring you a link to finish.",
  emailLabel: "Email address",
  sendLink: "Send the link",
  alreadyRegistered: "Already have an account?",
  registerForApplication:
    "An application sent you here. Once you have chosen your password and signed in, you go back to it.",
  checkMailboxTitle: "Check your mailbox",
  checkMailbox: (email: string) =>
    `If ${email} can be used, a message is on its way to it. Follow the link in the message to go on.`,
  checkMailboxHint: "No message after a few minutes? Look in the unwanted mail folder, or ask again.",
  askAgain: "Ask again",

  completeRegistrationTitle: "Choose your password",
  displayNameLabel: "Your name",
  optional: "optional",
  newPasswordLabel: "New password",
  newPasswordHint: "Use 12 characters or more. A phrase of several words works well.",
  createAccount: "Create the account",
  linkInvalidTitle: "This link cannot be used",
  linkInvalid: "The link was already used or has expired.",
  acceptInvitationTitle: (organization: string) => `Join ${organization}`,
  invitationFor: (email: string) => `This invitation was sent to ${email}.`,
  invitationNewAccount: "Choose a password to create your account and join.",
  createAccountAndJoin: "Create the account and join",
  join: "Join",
  invitationSignIn: (email: string) => `Sign in as ${email}, then open the link in the message again.`,
  invitationOtherAccount: (email: string) =>
    `You are signed in with another account. Sign out, sign in as ${email}, then open the link in the message again.`,
  invitationHasAccount: "Sign in to join: this address already has an account.",
  askForNewRegistrationLink: "Ask for a new link to register",
  askForNewRecoveryLink: "Ask for a new link",

  recoverTitle: "Recover your password",
  recoverLead: "Give the email address of your account. A message will bring you a link to choose a new password.",
  backToSignIn: "Back to sign in",

  resetPasswordTitle: "Choose a new password",
  changePassword: "Change the password",

  accountTitle: "You are signed in",
  signedInSince: (moment: string) => `Signed in since ${moment}.`,
  signOut: "Sign out",
  givenConsentsTitle: "Applications you let in",
  givenConsentsNone: "You have not let any application into your account.",
  givenConsent: (application: string, until: string) => `${application}, until ${until}`,
  withdrawConsent: (application: string) => `Withdraw ${application}`,
  signInAt: (application: string) => `Sign in at ${application}`,
  consentWithdrawn: (application: string) =>
    `${application} no longer has access. It will ask you again if it needs it.`,
  backchannelRequestsTitle: "Sign-ins waiting for you",
  backchannelRequest: (application: string, until: string) =>
    `${application} asks you to sign in there. You can answer until ${until}.`,
  backchannelBindingMessage: "It shows this message:",
  backchannelApprove: (application: string) => `Approve ${application}`,
  backchannelDeny: (application: string) => `Deny ${application}`,
  backchannelApproved: (application: string) => `You approved ${application}. You can go back to it.`,
  backchannelDenied: (application: string) => `You denied ${application}.`,
  backchannelUnreachable:
    "This request needs a stronger sign-in than your account can make. Add a second factor on the security page, or deny it.",
  backchannelGone: "This request was already answered or has expired.",

  consentTitle: (application: string) => `${application} wants to access your account`,
  consentForOrganization: (organization: string) => `For ${organization}`,
  consentLead: "If you allow it, it will be able to:",
  consentOffline: "Keep this access when you are not using it",
  consentScopeOpenid: "Know who you are",
  consentScopeProfile: "See your name, username and the other details of your profile",
  consentScopeEmail: "See your email address",
  consentScopeAddress: "See your postal address",
  consentScopePhone: "See your phone number",
  consentScopeGroups: "See the groups you are in",
  consentScopeOfResource: (description: string, resourceServer: string) =>
    resourceServer === "" ? description : `${description} (${resourceServer})`,
  consentAllow: "Allow",
  consentDeny: "Deny",
  detailServer: (resourceServer: string) => `Access to ${resourceServer}`,
  detailNotGiven: "not given",
  detailSent: "What the application sent",
  consentSelfNamed: "This application gave itself this name and picture. Nobody here has checked who runs it.",
  consentHomePage: "Its home page",
  consentPrivacyPolicy: "Its privacy policy",
  consentTerms: "Its terms of service",
  opensInNewTab: "(opens in a new tab)",
  consentNothingTitle: "Nothing to answer",
  consentNothing: "No application is waiting for your answer in this browser.",
  goToAccount: "Go to your account",

  signOutTitle: "Sign out?",
  signOutQuestion: (tenant: string) => `An application asked to sign you out of ${tenant}. Sign out here too?`,
  staySignedIn: "Stay signed in",
  signedOutTitle: "Signing you out",
  signedOutTelling: "Telling the applications you used that your session here has ended. This takes a few seconds at most.",
  signedOutFrameTitle: "Telling an application that you signed out",
  securityLink: "Password, second factors and recovery codes",
  profileLink: "Your name, addresses and telephone number",
  profileTitle: "Your details",
  profileLead:
    "Applications you let in may read these when you allow them to. Nothing here is required; leave out what you would rather not give.",
  profileNamesHeading: "Names",
  profileAboutHeading: "About you",
  profilePagesHeading: "Pages and picture",
  profilePhoneHeading: "Telephone",
  profileAddressHeading: "Postal address",
  claimLabel: (field: string): string => {
    switch (field) {
      case "given_name":
        return "Given name";
      case "middle_name":
        return "Middle name";
      case "family_name":
        return "Family name";
      case "nickname":
        return "Nickname";
      case "gender":
        return "Gender";
      case "birthdate":
        return "Birth date";
      case "zoneinfo":
        return "Time zone";
      case "profile":
        return "Your page elsewhere";
      case "picture":
        return "Address of your picture";
      case "website":
        return "Website";
      case "phone_number":
        return "Telephone number";
      case "address.formatted":
        return "The whole address, as on a letter";
      case "address.street_address":
        return "Street and number";
      case "address.locality":
        return "City";
      case "address.region":
        return "State or region";
      case "address.postal_code":
        return "Postal code";
      case "address.country":
        return "Country";
      default:
        return field;
    }
  },
  claimHint: (field: string): string | null => {
    switch (field) {
      case "birthdate":
        return "Written YYYY-MM-DD, such as 1990-04-12, or the year alone.";
      case "zoneinfo":
        return "As the time zone database names it, such as Europe/Lisbon or America/Sao_Paulo.";
      case "profile":
      case "picture":
      case "website":
        return "A whole address, starting with https://.";
      case "phone_number":
        return "With + and the country code, such as +55 11 91234 5678.";
      default:
        return null;
    }
  },
  claimInvalid: (label: string) => `${label}: this is not written in a way that can be kept.`,
  phoneVerified: "Your organization vouched for this number.",
  phoneNotVerified: "Nobody has vouched for this number yet.",
  profileSave: "Save",
  profileSaved: "Your details are saved.",
  attributesLink: "What your organization keeps about you",
  attributesTitle: "Your organization's records",
  attributesLead:
    "What your organization keeps about you beyond your profile. You may change some; your organization keeps the others.",
  attributesNone: "Your organization keeps nothing else about you.",
  attributeKeptByOrganization: "Your organization keeps this.",
  attributeNotSet: "Not set",
  attributeRequired: "Required.",
  attributeOneOf: (values: string) => `One of: ${values}.`,
  attributeAtMost: (characters: number) => `At most ${characters} characters.`,
  attributeBetween: (minimum: string, maximum: string) => `A whole number from ${minimum} to ${maximum}.`,
  attributeWholeNumber: "A whole number.",
  attributeYes: "Yes",
  attributeNo: "No",
  attributeInvalid: (label: string) => `${label}: this cannot be kept.`,
  attributeMissing: (label: string) => `${label}: this is required.`,
  attributesSave: "Save",
  attributesSaved: "Your records are saved.",
  securityTitle: "Password and second factors",
  backToAccount: "Back to your account",
  signInAgainLead: "To change these, sign in again first. Changes are allowed for five minutes after you sign in.",
  signInAgain: "Sign in again",
  applicationHeading: "Authenticator application",
  applicationInUse: "An authenticator application is set up.",
  applicationNotInUse: "No authenticator application is set up.",
  setUpApplication: "Set up an authenticator application",
  replaceApplication: "Set up a new one in its place",
  removeApplication: "Remove the authenticator application",
  setUpLead: "Scan this code with your authenticator application, or type the key below into it. Then type the code it shows.",
  qrLabel: "QR code to scan with your authenticator application",
  secretLabel: "Key to type by hand",
  confirmApplication: "Confirm",
  cancel: "Cancel",
  keysHeading: "Security keys and passkeys",
  noKeys: "No security key or passkey is added.",
  keyKindPasskey: "Passkey",
  keyKindSecurityKey: "Security key",
  keyAdded: (moment: string) => `Added ${moment}.`,
  keyLastUsed: (moment: string) => `Last used ${moment}.`,
  keyNeverUsed: "Not used yet.",
  keyNameLabel: "Name of the key",
  keyNameHint: "So that you can tell your keys apart.",
  defaultKeyName: "Security key",
  defaultPasskeyName: "Passkey",
  addSecurityKey: "Add a security key",
  addPasskey: "Add a passkey",
  keyNoAnswer: "The key did not answer, or it is added already. Try again.",
  renameKey: (name: string) => `Rename ${name}`,
  removeKey: (name: string) => `Remove ${name}`,
  save: "Save",
  recoveryHeading: "Recovery codes",
  recoveryRemaining: (count: number) =>
    count === 1 ? "One unused code is left." : `${count} unused codes are left.`,
  recoveryNone: "You have no recovery codes. They come with your first second factor.",
  generateCodes: "Generate new codes",
  generateCodesLead: "The codes you have now stop working.",
  codesTitle: "Your recovery codes",
  codesLead:
    "Write them down or print them, and keep them somewhere safe. Each works once, in place of your second factor. They are not shown again.",
  codesKept: "I have kept them",
  removeTitle: (what: string) => `Remove ${what}?`,
  removeLead: "You will no longer be able to use it to sign in.",
  removeLastLead: "It is your last second factor: your recovery codes go with it.",
  keepIt: "Keep it",
  theApplication: "the authenticator application",
  changed: "Done.",
  recentSignInRequired: "Sign in again to make this change.",
  lastSecondFactor: "This is your last second factor and your organization requires one. Add another first.",
  totpCodeWrong: "That is not the code the application shows.",
  enrollmentExpired: "Setting up took too long. Start again.",
  keyNameInvalid: "This name cannot be used.",

  noticeRegistered: "Your account is ready. Sign in to go on.",
  noticePasswordChanged: "Your password was changed. Sign in with the new one.",
  noticeSignedOut: "You signed out.",
  noticeProviderRefused: "That did not work. Try again, or sign in another way.",
  noticeProviderCancelled: "The sign-in was not finished at the provider.",

  or: "or",
  continueWith: (provider: string) => `Continue with ${provider}`,
  comingBackTitle: "Signing you in",
  directoryIdentifierLabel: (directory: string) => `Username at ${directory}`,
  otherWays: "Other ways to sign in",
  linkWaiting: (provider: string) =>
    `You already have an account with the address you use at ${provider}. Sign in to it to link ${provider}.`,
  takingYouTo: (provider: string) => `Taking you to ${provider}`,
  organizationSignsYouInWith: "Your organization signs you in with:",
  continueWithPassword: "Continue with a password",
  organizationSignInUnavailable: "Your organization's sign-in is not available right now. Ask your administrator.",
  organizationOwnProvider: "Your organization signs you in with its own provider",

  pageNotFoundTitle: "Page not found",
  pageNotFound: "There is nothing at this address.",
  goToSignIn: "Go to sign in",

  passwordTooShort: "This password is too short.",
  passwordTooLong: "This password is too long.",
  passwordIsOwnName: "Do not use your own name or address as the password.",
  passwordReused: "You have used this password before. Choose another one.",
  passwordBreached: "This password appears in a list of passwords leaked from other sites. Choose another one.",
  displayNameInvalid: "This name cannot be used.",
  tooManyAttempts: "Too many attempts.",
  tryAgainInSeconds: (seconds: number) =>
    seconds === 1 ? "Try again in a second." : `Try again in ${seconds} seconds.`,
  tryAgainInMinutes: (minutes: number) =>
    minutes === 1 ? "Try again in a minute." : `Try again in ${minutes} minutes.`,
  tryAgainLater: "Try again later.",
  registrationClosed: "This organization does not accept registrations.",
  serverBusy: "The server is busy. Try again in a moment.",
  passwordNotChecked: "The password could not be checked right now. Try again in a moment.",
  unreachable: "The server could not be reached. Check your connection and try again.",
  somethingWentWrong: "Something went wrong. Try again.",
  requestIdentifier: (identifier: string) => `If you report this, quote ${identifier}.`,

  newPasswordStepLead: "Your password was given to you by an administrator. Choose your own to go on.",
  chooseNewPassword: "Save the password and continue",
  passwordHeading: "Password",
  passwordLead: "Changing your password signs you out everywhere else.",
  currentPasswordLabel: "Current password",
  currentPasswordWrong: "This is not your current password.",
  passwordChangedHere: "Your password was changed, and you were signed out everywhere else.",
  emailHeading: "Email address",
  emailNow: (email: string) => `Your address is ${email}.`,
  emailNone: "Your account has no email address.",
  changeEmail: "Change the address",
  newEmailLabel: "New email address",
  sendEmailLink: "Send a link to the new address",
  emailChangeSent:
    "If this address can be used, a link is on its way to it. Your address stays as it is until you follow the link.",
  emailInvalid: "This is not an email address.",
  emailSame: "This is the address your account has already.",
  emailSignInAgainLead: "To change your address, sign in again first. Changes are allowed for five minutes after you sign in.",
  confirmEmailTitle: "Your new address",
  emailConfirmed: (email: string) => `${email} is now your account's address.`,

  languageName: "English",
  languageLabel: "Language",
  appearanceLabel: "Appearance",
  appearanceDevice: "Same as this device",
  appearanceLight: "Light",
  appearanceDark: "Dark",

  sessionsLink: "Your sessions and their applications",
  identitiesLink: "Identities you sign in with elsewhere",
  consentHistoryTitle: "History of your agreements",
  historyGiven: (application: string) => `You agreed to ${application}`,
  historyRefused: (application: string) => `You refused ${application}`,
  historyWithdrawn: (application: string) => `You withdrew ${application}`,
  historyWithdrawnByAdministrator: (application: string) => `An administrator withdrew ${application}`,
  historyRemovedApplication: "an application removed since",
  historyWhen: (when: string) => `On ${when}`,
  historyScopes: (scopes: string) => `About: ${scopes}`,

  knownBrowsers: "Recognized browsers",
  noBrowsers: "No recognized browsers.",
  browserHelp: "Only trust a private browser. Forgetting a browser removes trust and leaves sessions open.",
  browserTrustExpiry: "Trust expires",
  trustBrowser: "Trust this browser for 30 days",
  forgetBrowser: "Forget browser",
  browserProof: "Sign in again with multiple factors and trust this browser within five minutes.",
  recentSignIns: "Recent sign-ins",
  historySignedIn: "Signed in",
  historySteppedUp: "Additional verification",
  historyLimitReached: "Session limit reached",
  noRecentSignIns: "No recent sign-ins",
  sessionsTitle: "Your sessions",
  sessionsLead: "Where you are signed in, and the applications you signed in to with each. A session you do not recognize is one to end; then change your password.",
  thisBrowser: "This browser",
  deviceWords: (browser: string | null, system: string | null) => {
    if (browser !== null && system !== null) {
      return `${browser} on ${system}`;
    }
    if (browser !== null) {
      return browser;
    }
    return system !== null ? `A browser on ${system}` : "An unknown device";
  },
  sessionFrom: (address: string) => `From ${address}`,
  sessionAt: (host: string) => `Signed in at ${host}`,
  sessionStarted: (when: string) => `Started on ${when}`,
  sessionLastUsed: (when: string) => `Last used on ${when}`,
  sessionApplications: "Applications signed in with it",
  sessionNoApplications: "No application is signed in with this session.",
  signOutOf: (application: string) => `Sign out of ${application}`,
  endSession: "End this session",
  endOtherSessions: "End every other session",
  otherSessionsEnded: (count: number) =>
    count === 1 ? "One other session ended." : `${count} other sessions ended.`,
  sessionEnded: "The session ended.",
  applicationSignedOut: (application: string) =>
    `${application} was signed out. While your session lasts it may sign you in again without asking; to stop that too, end the session.`,
  noticeApplicationSignedOut:
    "The application was signed out. While your session lasts it may sign you in again without asking; to stop that too, end the session.",
  applicationSignedOutTelling: "Telling the application that you signed out of it. This takes a few seconds at most.",
  sessionGone: "That session, or that application in it, was no longer there. The list is up to date now.",

  identitiesTitle: "Identities you sign in with elsewhere",
  identitiesLead:
    "Link the identity you have at another provider to sign in through it. You prove it at the provider; an email address that matches yours never links anything.",
  identitiesNone: "No identity of another provider is linked to your account.",
  linkedIdentity: (provider: string, linkedOn: string, lastUsed: string) =>
    `${provider}, linked on ${linkedOn}, last used on ${lastUsed}`,
  linkProvider: (provider: string) => `Link ${provider}`,
  unlinkProvider: (provider: string) => `Unlink ${provider}`,
  identitiesNoProviders: "Your organization offers no provider to link.",
  identitiesSignInAgainLead:
    "To link or unlink an identity, sign in again first. Changes are allowed for five minutes after you sign in.",
  noticeIdentityLinked: "The identity is linked. You can sign in through it from now on.",
  noticeIdentityAlreadyLinked: "That identity is linked to an account already.",
  noticeLinkRefused: "Linking did not work. Try again.",
  identityUnlinked: (provider: string) => `The identity of ${provider} is unlinked.`,
  lastWayIn: "This is the last way to sign in to your account. Set a password or link another identity first.",
  linkGone: "That link is no longer there. The list is up to date now.",

  dataLink: "Your data, and deleting your account",
  dataTitle: "Your data",
  downloadHeading: "Download your data",
  downloadLead:
    "One file, in JSON, with everything kept about you here: your profile, addresses and attributes, groups, second factors without their secrets, sessions, agreements, linked identities, and the records of what was done to your account.",
  downloadData: "Download your data",
  dataDownloaded: (file: string) => `Your data is saved as ${file}.`,
  deleteHeading: "Delete your account",
  deleteLead:
    "Deleting your account removes your profile, addresses, attributes, password, second factors, linked identities, sessions and agreements. The record of what was done to your account is kept, and names you by an identifier only.",
  deletionGrace: (days: number) => {
    if (days === 0) {
      return "Your account is deleted within minutes.";
    }
    return days === 1
      ? "Your account is deleted in 1 day; signing in before then keeps it."
      : `Your account is deleted in ${days} days; signing in before then keeps it.`;
  },
  deleteSignsOut: "Asking signs you out everywhere, on this device too.",
  deleteConfirmLabel: "Type delete to confirm",
  deleteAccount: "Delete your account",
  deletionNotConfirmed: "Type delete to confirm.",
  deletionNotHere: "The account cannot be deleted from here; an administrator can.",
  deletionRequested: (when: string) => `Your account will be deleted on ${when}.`,
  deletionMessageSent: "A message saying so is on its way to your email address. You are signed out everywhere.",
  deletionKeep: "Signing in before then keeps your account.",
  signInToKeep: "Sign in to keep your account",
  dataSignInAgainLead:
    "To download your data or delete your account, sign in again first. Both are allowed for five minutes after you sign in.",
  hotpLabel: "Code from your HOTP token",
  hotpHint: "Six or eight digits. Press the button of your token for a new one.",
  hotpNotAccepted: "My token's codes are not accepted",
  hotpResynchronizeLead:
    "Press the button of your token twice, and type the two codes it shows, one after the other. This brings your token back in step.",
  hotpFirstCodeLabel: "A code",
  hotpNextCodeLabel: "The next code",
  hotpOneCode: "Type one code instead",
  useTokenCode: "Use a code of your token instead",
  textMessageLead: "We text a code to the phone number on your account.",
  textMessageAsk: "Text a code to my number",
  textMessageSentTo: (ending: string) =>
    ending === "" ? "We texted a code to your number." : `We texted a code to your number ending in ${ending}.`,
  textMessageCodeLabel: "Code from the text message",
  textMessageCodeHint: "Six digits. The code works once, for five minutes.",
  useTextMessageInstead: "Use a code by text message instead",
  textMeACode: "Text me a code",
  phoneNumberLabel: "Phone number",
  phoneNumberHint: "With the country code, starting with +, such as +55 11 91234 5678.",
  textMessageCodeSent: "If this number belongs to an account here, we texted it a code.",
  useAnotherNumber: "Use another number",
  phoneNumberInvalid: "This is not a phone number. Write it with its country code, starting with +.",
  phoneNumberCountryNotAllowed: "Numbers of this country cannot be used here.",
  phoneNumberSame: "This number is yours already.",
  phoneNumberNotFound: "You have no phone number.",
  phoneVerificationNotFound: "That code is no longer good. Ask for another.",
  phoneVerificationCodeWrong: "That is not the code we texted.",
  hotpHeading: "HOTP token",
  hotpInUse: "An HOTP token is set up.",
  hotpNotInUse: "No HOTP token is set up.",
  setUpHotp: "Set up an HOTP token",
  replaceHotp: "Set up a new token in its place",
  resynchronizeHotp: "Resynchronize the token",
  removeHotp: "Remove the HOTP token",
  hotpSetUpLead:
    "Scan this code with an application that counts presses, or load the key below into your token. Then type the first code it shows.",
  hotpQrLabel: "QR code to scan with an application that counts presses",
  hotpCodeWrong: "That is not a code the token shows.",
  hotpNotFound: "No HOTP token is in use.",
  hotpUnavailable: "This installation offers no HOTP token.",
  hotpResynchronized: "Your token is back in step.",
  theHotpToken: "the HOTP token",
  phoneHeading: "Phone number",
  phoneNone: "No phone number is added.",
  phoneEnding: (ending: string) => `Your number ending in ${ending} is added.`,
  phoneCountsAsSecondFactor: "It counts as a second factor.",
  phoneSignsInOnly: "It can receive codes to sign in. It does not count as a second factor here.",
  addPhoneNumber: "Add a phone number",
  replacePhoneNumber: "Use another number in its place",
  removePhoneNumber: "Remove the phone number",
  thePhoneNumber: "the phone number",
  phoneWarning:
    "A text message is the weakest second factor. Whoever takes over your number, through your phone company or with malware on your phone, receives its codes. A security key or an authenticator application is safer.",
  textCodeToNumber: "Text a code to this number",
  phoneCodeSent: "We texted a code to this number. Type it below within five minutes.",
  confirmPhoneNumber: "Add the number",
  phoneNumbersNotOffered: "Your organization does not use phone numbers.",
};

export type Messages = typeof en;
