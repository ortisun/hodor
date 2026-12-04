// The copy of identity providers of every kind, of choosing members,
// owners and principals by name, and of rotating API keys and an
// endpoint's secret with an overlap, in English, spread into `en.ts` (Issue-175).

export const enProviders = {
  // Identity providers of every kind.
  providerKindNames: {
    openid_connect: "OpenID Connect",
    github: "GitHub",
    ldap: "Directory",
    saml: "SAML",
  } as Record<string, string>,
  providerKindHints: {
    openid_connect: "A provider that signs people in with OpenID Connect, such as Google, Microsoft Entra ID or Okta.",
    github: "GitHub, or a GitHub Enterprise Server, through a GitHub application of yours.",
    ldap: "Your organization's directory, reached over LDAP: people type their username and password on Hodor's page.",
    saml: "An identity provider that signs people in with SAML 2.0, such as Active Directory Federation Services.",
  } as Record<string, string>,
  providerKindLabel: "Kind of provider",
  githubIssuerLabel: "GitHub Enterprise Server address",
  githubIssuerHint: "Leave empty for github.com. For a GitHub Enterprise Server, its address, such as https://github.example.com.",
  githubClientIdHint: "The client identifier of your GitHub application.",
  githubScopesHint: "Separated by spaces: read:user user:email unless you change them.",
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
  "credential.api_key_overlap_invalid": "The days the current key keeps working are from 0 to 30.",
  "webhooks.overlap_invalid": "The hours the current secret keeps signing are from 0 to 168.",
};
