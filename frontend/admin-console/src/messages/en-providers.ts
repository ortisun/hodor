// The copy of identity providers of every kind, of choosing members,
// owners and principals by name, and of rotating API keys and an
// endpoint's secret with an overlap, in English, spread into `en.ts` (Issue-175).

export const enProviders = {
  // Identity providers of every kind.
  providerKindNames: {
    openid_connect: "OpenID Connect",
    github: "GitHub",
    apple: "Apple",
    microsoft: "Microsoft",
    ldap: "Directory",
    saml: "SAML",
    facebook: "Facebook",
    linkedin: "LinkedIn",
  } as Record<string, string>,
  providerKindHints: {
    openid_connect: "A provider that signs people in with OpenID Connect, such as Google, Microsoft Entra ID or Okta.",
    github: "GitHub, or a GitHub Enterprise Server, through a GitHub application of yours.",
    apple: "Sign in with Apple, through a Services ID and a key of your Apple developer account.",
    microsoft:
      "Microsoft work and school accounts of the organizations you choose, or of any organization, and personal accounts if you want them.",
    ldap: "Your organization's directory, reached over LDAP: people type their username and password on Hodor's page.",
    saml: "An identity provider that signs people in with SAML 2.0, such as Active Directory Federation Services.",
    facebook:
      "Facebook Login, through an application of yours at Meta for Developers. It creates nobody: people link Facebook from their account page, then sign in with it.",
    linkedin: "Sign In with LinkedIn using OpenID Connect, through an application of yours at LinkedIn's Developer Portal.",
  } as Record<string, string>,
  providerKindLabel: "Kind of provider",
  githubIssuerLabel: "GitHub Enterprise Server address",
  githubIssuerHint: "Leave empty for github.com. For a GitHub Enterprise Server, its address, such as https://github.example.com.",
  githubClientIdHint: "The client identifier of your GitHub application.",
  githubScopesHint: "Separated by spaces: read:user user:email unless you change them.",
  appleServicesIdLabel: "Services ID",
  appleServicesIdHint: "The identifier of the Services ID you made at Apple, such as com.example.signin. It is the client identifier.",
  appleTeamIdLabel: "Team identifier",
  appleTeamIdHint: "10 uppercase letters and digits, shown in your Apple developer account.",
  appleKeyIdLabel: "Key identifier",
  appleKeyIdHint: "10 uppercase letters and digits, given with the key Apple made for Sign in with Apple.",
  appleKeyLabel: "Private key",
  appleKeyHint:
    "The .p8 file Apple let you download once. It is sent once, handed to the key provider, and never shown again, here or anywhere else.",
  appleKeySet: "Held by the key provider, and never shown",
  appleScopesHint: "Separated by spaces: name email unless you change them. Apple gives the name only the first time a person signs in.",
  replaceAppleKey: "Replace the key",
  replaceAppleKeyTitle: (name: string) => `Replace the key ${name} signs with at Apple`,
  replaceAppleKeyLead:
    "The key and its identifier change together. Sign-ins through this provider use the new key at once. The old one stops being used.",
  newAppleKeyLabel: "New private key",
  appleKeyReplaced: "Key replaced",
  microsoftClientIdHint: "The application's client identifier, from its registration in Microsoft Entra ID.",
  microsoftIssuerHint:
    "Leave empty for work and school accounts, https://login.microsoftonline.com/organizations/v2.0. https://login.microsoftonline.com/common/v2.0 lets personal accounts in too.",
  microsoftTenantsLabel: "Organizations let in",
  microsoftTenantsHint:
    "The tenant identifier of each organization at Microsoft, one a line, from 1 to 100, such as 72f988bf-86f1-41af-91ab-2d7cd011db47.",
  microsoftAnyTenantSwitch: "Let in any organization",
  microsoftAnyTenant: "Any organization",
  microsoftAnyTenantWarning:
    "Anyone can create an organization at Microsoft and sign in through this provider. The addresses it gives cannot be trusted, so taking them as verified is turned off.",
  facebookIssuerHint: "Leave empty: https://www.facebook.com.",
  facebookClientIdHint: "The App ID of your application at Meta for Developers. Its App Secret is the client secret.",
  facebookScopesHint: "Separated by spaces: public_profile email unless you change them.",
  facebookCreatesNobody:
    "Facebook does not say whether it checked an address, so this provider creates nobody and trusts no address. People link Facebook from their account page.",
  linkedinIssuerHint: "Leave empty: https://www.linkedin.com/oauth.",
  linkedinClientIdHint: "The Client ID of your application at LinkedIn's Developer Portal. Its Primary Client Secret is the client secret.",
  linkedinTrustsNoAddress: "Anybody registers any address at LinkedIn: only LinkedIn's own word vouches for one.",
  directoryAddressLabel: "Directory address",
  directoryAddressHint: "ldaps://host or ldaps://host:port, nothing after the host. Its host and port must be on the installation's list of directories.",
  directoryBindLabel: "Name Hodor binds with",
  directoryBindHint: "The distinguished name Hodor searches as, such as cn=hodor,ou=services,dc=example,dc=com.",
  directoryPasswordLabel: "Password of that name",
  directoryPasswordHint: "Kept encrypted, sent once, and never shown again, here or anywhere else.",
  directoryBaseHint: "Where people are searched for, such as ou=people,dc=example,dc=com.",
  directoryFilterHint: "How a person is found, with {identifier} once where what they type goes: (uid={identifier}), or (sAMAccountName={identifier}) for Active Directory.",
  subjectAttributeLabel: "Attribute that never changes for a person",
  subjectAttributeHint: "entryUUID unless you change it; objectGUID for Active Directory.",
  emailAttributeLabel: "Attribute of the email address",
  nameAttributeLabel: "Attribute of the name",
  directoryEmailAttributeHint: "mail unless you change it.",
  directoryNameAttributeHint: "cn unless you change it.",
  samlIssuerLabel: "Entity identifier of the identity provider",
  samlIssuerHint: "As its metadata gives it, such as http://www.okta.com/exk1abc. Compared exactly with every response.",
  singleSignOnLabel: "Single sign-on address",
  singleSignOnHint: "Where people are sent to sign in: the identity provider's single sign-on service for the redirect binding, over HTTPS.",
  samlCertificateLabel: "Signing certificate",
  samlCertificateHint: "The identity provider's signing certificate in PEM, from its metadata. Responses are checked with its key alone.",
  samlNewCertificateHint: "Paste a new certificate when the identity provider changes its keys; leave it as it is otherwise.",
  samlEmailAttributeHint: "email unless you change it.",
  samlNameAttributeHint: "name unless you change it.",
  metadataAddress: "Hodor's metadata",
  metadataAddressHint: "Give this address to the identity provider: it holds Hodor's entity identifier and where responses are posted.",
  trustsEmailSwitch: "Take every address it gives as verified",
  trustsEmailHint:
    "Only for a provider whose addresses your organization hands out and takes away, such as its own Entra ID or directory. Never for a provider where people type an address of their choice.",
  trustsEmailWarning: (name: string) =>
    `Anyone ${name} gives an address to can get a new account with that address, verified, without proving they hold it.`,
  claimAttributesTitle: "Standard claims of a new person",
  claimAttributesHint: "For each claim the provider should give a person it creates, the attribute that carries it.",
  customAttributesTitle: "Custom attributes of a new person",
  customAttributesHint: "For each of the tenant's custom attributes the provider should give a person it creates, the claim or attribute that carries it.",
  pairClaim: (row: number) => `Claim ${row}`,
  pairCustomAttribute: (row: number) => `Custom attribute ${row}`,
  pairFrom: (row: number) => `From the provider's attribute ${row}`,
  addPair: "Add one",
  removePair: (row: number) => `Remove line ${row}`,
  noPairs: "None.",
  directoryPasswordSet: "Set, and never shown",
  replaceDirectoryPassword: "Replace the password",
  replaceDirectoryPasswordTitle: (name: string) => `Replace the password Hodor binds to ${name} with`,
  replaceDirectoryPasswordLead: "Searches of the directory use the new password at once. The old one stops being used.",
  newDirectoryPasswordLabel: "New password",
  directoryPasswordReplaced: "Password replaced",

  // What a provider does after the first sign-in and when it is disabled (Issue-184).
  automaticLinkingTitle: "Automatic linking domains",
  automaticLinkingLabel: "Domains it links by itself",
  automaticLinkingHint:
    "One a line, at most 20. Naming a domain is this tenant's statement that the provider is authoritative for its addresses: a person signing in with an address of the domain is linked to the existing account of that address without proving the account.",
  automaticLinkingAbsent: {
    facebook: "Anybody registers any address at Facebook, so it links no account by itself: people link it from their account page.",
    linkedin: "Anybody registers any address at LinkedIn, so it links no account by itself: people link it from their account page.",
    microsoft_any:
      "Any organization at Microsoft gives its people any address, so a provider that lets in any organization links no account by itself.",
  } as Record<string, string>,
  noAutomaticLinking: "None: an existing account is linked only after its owner proves it.",
  linksNothingYet: "Links nothing yet",
  linksNothingYetHint: "A domain links only while this tenant holds it verified, under Domains.",
  precedenceTitle: "Keeping people up to date",
  precedenceLead: "For each field the provider gives, whether a later sign-in through it changes the person's value.",
  precedenceNames: {
    once: "Once",
    person: "The person wins",
    provider: "The provider wins",
  } as Record<string, string>,
  precedenceHint:
    "Once: set at the first sign-in, and never again. The person wins: set at a later sign-in only when the person has no value. The provider wins: replaced at every sign-in by what the provider gives, and removed when it gives none.",
  precedenceReplacesTheirs: "People change this field themselves: the provider replaces their change at their next sign-in.",
  precedenceAppleAbsent:
    "Apple gives the name only the first time a person signs in, so a later sign-in through it keeps nothing up to date.",
  precedenceName: "Name",
  precedenceCustomAttribute: (name: string) => `Custom attribute ${name}`,
  groupMappingsTitle: "Groups from the provider",
  groupMappingsHint:
    "Whoever the provider says holds the value gets the group, and everything given to the group: its roles, its access and what it puts in tokens. The value is compared exactly. At most 50.",
  groupMappingsAbsent: {
    github: "Every field GitHub gives is typed by the person, so it gives no group.",
    facebook: "Every field Facebook gives is typed by the person, so it gives no group.",
    linkedin: "Every field LinkedIn gives is typed by the person, so it gives no group.",
    apple: "Every field Apple gives is typed by the person, so it gives no group.",
    microsoft_any:
      "Any organization at Microsoft gives its people any value, so a provider that lets in any organization gives no group.",
  } as Record<string, string>,
  groupMappingsReadOnly: "Changing these needs the permission to change groups.",
  mappingClaimLabel: (row: number) => `Claim or attribute of mapping ${row}`,
  mappingValueLabel: (row: number) => `Exact value of mapping ${row}`,
  mappingGroupLabel: (row: number) => `Group of mapping ${row}`,
  removeMapping: (row: number) => `Remove mapping ${row}`,
  addMapping: "Add a mapping",
  mappingGives: "gives",
  onDisableTitle: "When the provider is disabled",
  disablePolicyLabel: "What happens to the people linked to it",
  disablePolicyNames: {
    keep: "Keep their sessions",
    end_sessions: "End their sessions",
    unlink: "Unlink them",
  } as Record<string, string>,
  disablePolicyHints: {
    keep: "The people linked to it stay signed in, and keep their links to it and the groups it gave.",
    end_sessions:
      "Every session of each person linked to it ends, whatever it was signed in with, and their applications' tokens are revoked. Their links stay: enabled again, it signs them in again.",
    unlink:
      "Their sessions end as above, and their links to it are removed with the groups it gave. Someone who had no other way in sets a password through recovery.",
  } as Record<string, string>,
  disableConsequenceSessions: "Sessions of the people linked to it",
  disableSessionsValues: { keep: "Kept", end_sessions: "Ended", unlink: "Ended" } as Record<string, string>,
  disableConsequenceLinks: "Their links to it and the groups it gave",
  disableLinksValues: { keep: "Kept", end_sessions: "Kept", unlink: "Removed" } as Record<string, string>,
  disableEndsYours: "If your own account is linked to this provider, your console session ends too.",
  policyRunBanner: (policy: string, since: string, people: number) =>
    `${policy}, since ${since}: ${people === 1 ? "1 person" : `${people} people`} reached so far.`,
  policyRunHint: "Refreshed every ten seconds.",
  precedenceRefused: (field: string) =>
    `The precedence of ${field} is refused: the provider does not give this field, or the choice is not one of the three.`,
  groupMappingRefused: (place: string) =>
    `Mapping ${place} is refused: its claim or value breaks its rule, its group is not one of this tenant's, the provider cannot give groups, or the mapping is given twice.`,

  // Choosing by name.
  memberChoiceLabel: "Person",
  groupMemberChoiceLabel: "Group",
  ownerChoiceLabel: "Add an owner",
  ownersChosen: "Owners",
  noOwnersChosen: "No owner yet: choose at least one.",
  removeOwner: (name: string) => `Remove ${name}`,
  principalUserLabel: "Person",
  principalGroupLabel: "Group",

  // Rotations.
  rotateKeepPreviousLabel: "Days the current key keeps working",
  rotateKeepPreviousHint: "0 to 30.",
  rotateApiKeyKeptFor: (days: number) =>
    days === 0 ? "Stops working at once" : days === 1 ? "Keeps working for one day" : `Keeps working for ${days} days`,
  rotateOverlapLabel: "Hours the current secret keeps signing",
  rotateOverlapHint: "0 to 168.",
  rotateEndpointSignsFor: (hours: number) =>
    hours === 0
      ? "Stops signing at once; a receiver that still checks with it refuses every delivery"
      : `Signs for ${hours === 1 ? "one hour" : `${hours} hours`} more; then a receiver that checks with it refuses every delivery`,
};

/** What the server's refusals of these forms mean, by code. */
export const enProvidersInvalid: Record<string, string> = {
  "federation.directory_not_allowed":
    "This directory's host and port are not on the installation's list of directories. Whoever runs the installation adds them to HODOR_DIRECTORY_HOSTS.",
  "federation.directory_invalid": "A setting of the directory breaks its rule.",
  "federation.saml_invalid": "The identity provider's settings cannot be used.",
  "federation.custom_attributes_invalid":
    "The custom attributes break their rules: at most 50, each of the tenant's attributes named once, each from a name of the provider.",
  "federation.kind_invalid": "Choose one of the kinds of provider.",
  "federation.apple_invalid": "Apple's team identifier and key identifier are each 10 uppercase letters and digits.",
  "federation.microsoft_invalid":
    "The organizations break their rule: 1 to 100 tenant identifiers or any organization, never both; any organization never with addresses taken as verified; and the issuer of organizations never with the tenant of personal accounts.",
  "federation.facebook_invalid":
    "A Facebook provider creates nobody and trusts no address, and each of its custom attributes names a field of Facebook's Graph interface.",
  "federation.linkedin_invalid": "A LinkedIn provider trusts no address LinkedIn does not vouch for.",
  "federation.automatic_linking_invalid":
    "The domains break their rule: at most 20 domain names, each once, and none for a Microsoft provider that lets in any organization.",
  "federation.precedence_invalid":
    "The precedence breaks its rule: each field one the provider gives, each Once, The person wins or The provider wins.",
  "federation.group_mappings_invalid":
    "The group mappings break their rules: at most 50, each a claim name, a value of 1 to 1024 characters and a group of this tenant, each once.",
  "federation.disable_policy_invalid": "Choose one of the three: keep their sessions, end them, or unlink them.",
  "credential.api_key_overlap_invalid": "The days the current key keeps working are from 0 to 30.",
  "webhooks.overlap_invalid": "The hours the current secret keeps signing are from 0 to 168.",
};
