// The copy of the screens of clients and applications in English, spread into `en.ts`.

export const enClients = {
  // The sections of a client's page
  changeSection: "Change",
  generalTitle: "General",
  signInTitle: "Sign-in",
  signaturesTitle: "Signatures and request objects",
  backchannelLogoutTitle: "Back-channel logout",
  backchannelAuthenticationTitle: "Backchannel authentication",
  tokenExchangeTitle: "Token exchange",
  claimMappersTitle: "Claim mappers",
  registrationTitle: "What its registration named",
  notSet: "Not set",
  secondsCount: (count: number) => (count === 1 ? "1 second" : `${count} seconds`),

  // Sign-in
  responseTypesLabel: "Response types",
  browserAccessTokensLabel: "Mark it for access tokens through the browser",
  browserAccessTokensHint:
    "A client marked so may get an access token through the browser, where anything that reads the browser's history can read it. It is a finding of the security posture for as long as it is marked.",
  browserAccessTokensScopesLabel: "Scopes of the access token through the browser",
  browserAccessTokensScopesHint: "Separated by spaces: the scopes it may carry beyond openid, profile, email, address and phone.",
  browserAccessTokensTitle: "Access tokens through the browser",
  browserAccessTokensMarked: (scopes: string) => (scopes === "" ? "Marked" : `Marked, with ${scopes}`),
  browserAccessTokensNotMarked: "Not marked",
  requirePkceLabel: "Requires a code challenge (PKCE)",
  subjectTypeLabel: "Subject type",
  subjectTypes: {
    public: "Public: the same identifier for every client",
    pairwise: "Pairwise: an identifier of its sector alone",
  } as Record<string, string>,
  sectorIdentifierUriLabel: "Sector identifier address",
  sectorIdentifierUriHint: "An HTTPS address that answers the list of the client's redirect addresses.",
  defaultMaxAgeLabel: "Default max_age, in seconds",
  defaultAcrValuesLabel: "Default acr_values",
  defaultAcrValuesHint: "Separated by spaces, in the order asked.",
  requireAuthTimeLabel: "Needs auth_time in its ID tokens",
  authTimeNeeded: "Always in its ID tokens",
  authTimeNotNeeded: "Only when asked",
  saveSignIn: "Save the sign-in settings",
  notAWholeNumber: "Type a whole number.",

  // Signatures and request objects
  idTokenAlgorithmLabel: "ID tokens signed with",
  userinfoAlgorithmLabel: "UserInfo answers",
  plainJson: "Plain JSON",
  authorizationAlgorithmLabel: "Signed authorization answers signed with",
  requestObjectAlgorithmLabel: "Request objects",
  anyOfItsKeys: "Signed with any of its keys",
  unsignedOnly: "Unsigned only",
  requestUrisLabel: "Request object addresses",
  requestUrisHint: "One per line, each an HTTPS address with a path.",
  jwksUriLabel: "Key set address",
  jwksUriHint: "Where the client publishes its keys itself. A client keeps its keys in one place: remove the keys added here first.",
  saveSignatures: "Save the signature settings",

  // Back-channel logout
  backchannelLogoutUriLabel: "Back-channel logout address",
  backchannelLogoutUriHint: "An HTTPS address. Leave it empty to remove it.",
  backchannelLogoutSessionRequiredLabel: "Requires sid in its logout tokens",
  sidRequired: "sid required",
  sidNotRequired: "sid not required",
  saveBackchannelLogout: "Save the back-channel logout",

  // Token lifetimes
  accessTokenSecondsLabel: "Access token, in seconds",
  idTokenSecondsLabel: "ID token, in seconds",
  refreshTokenSecondsLabel: "Refresh token at most, in seconds",
  refreshIdleSecondsLabel: "Refresh token unused, in seconds",
  consentSecondsLabel: "Consent, in seconds",
  consentLifetime: "Consent",
  saveTokenLifetimes: "Save the token lifetimes",

  // Backchannel authentication
  deliveryModeLabel: "How it gets its tokens",
  deliveryModes: { poll: "Poll", ping: "Ping", push: "Push" } as Record<string, string>,
  deliveryModeHints: {
    poll: "The client asks the token endpoint.",
    ping: "Hodor tells the client when the person answered, and the client asks.",
    push: "Hodor sends the tokens themselves.",
  } as Record<string, string>,
  notificationEndpointLabel: "Notification endpoint",
  notificationEndpointHint: "An HTTPS address, for Ping or Push.",
  backchannelSigningLabel: "Requests signed with",
  anyOfItsKeysShort: "Any of its keys",
  saveBackchannelAuthentication: "Save the backchannel authentication",

  // Token exchange
  exchangeRulesLabel: "Exchange rules",
  exchangeRulesHint:
    "One per line, written <subject audience> => <audience>: a token whose audience is the first may be exchanged for one of the second.",
  exchangeRulesInvalid: "Write each rule as <subject audience> => <audience>.",
  noExchangeRules: "No exchange rule: it exchanges nothing.",
  saveExchangeRules: "Save the exchange rules",

  // What a registration named
  applicationTypeLabel: "Application type",
  clientUriLabel: "Home page",
  logoUriLabel: "Logo",
  policyUriLabel: "Privacy policy",
  tosUriLabel: "Terms of service",
  initiateLoginUriLabel: "Login initiation address",

  // The general form
  firstSecretLifetimeLabel: "First secret lives, in days",
  secretLifetimeHint: "1 to 730.",
  subjectValueChoice: "A subject value",
  subjectMemberLabel: "Subject member",
  subjectMembers: {
    subject_dn: "Distinguished name",
    san_dns: "DNS name",
    san_uri: "URI",
    san_ip: "IP address",
    san_email: "Email address",
  } as Record<string, string>,
  subjectValueLabel: "Subject value",
  subjectValueHint:
    "The one value the client's certificate holds, checked against the tenant's authorities for client certificates.",
  principalOptionalHint:
    "Optional. The identifier of the service account or the agent the client acts as, copied from its page. Its tokens then name it.",

  // Secrets
  newSecretLifetimeLabel: "New secret lives, in days",
  keepPreviousLabel: "Previous secret keeps working, in days",
  keepPreviousHint: "0 to 30. 0 ends it at once.",

  // Claim mappers
  addClaimMapper: "Add claim mapper",
  changeClaimMapperTitle: (claim: string) => `Change the claim ${claim}`,
  noClaimMappers: "No claim mapper: its tokens carry only the claims Hodor sets.",
  claimNameLabel: "Claim name",
  claimTargetsLabel: "Tokens it goes in",
  claimTargets: { id_token: "ID token", access_token: "Access token", userinfo: "UserInfo" } as Record<string, string>,
  claimScopeLabel: "Only when the token holds the scope",
  anyScope: "Whatever scopes it holds",
  claimScopeShown: (scope: string) => `Only with the scope ${scope}`,
  claimSourceLabel: "Where the value comes from",
  claimSources: {
    attribute: "An attribute of the person",
    custom_attribute: "A custom attribute of the person",
    groups: "The person's groups",
    group_member: "Whether the person is in a group",
    organization: "The organization of the sign-in",
    constant: "A constant",
  } as Record<string, string>,
  claimAttributeLabel: "Attribute",
  customAttributeLabel: "Name of the custom attribute",
  organizationAttributes: { id: "Its identifier", name: "Its name" } as Record<string, string>,
  organizationAttributeLabel: "What of the organization",
  constantLabel: "Value, as JSON",
  constantHint: 'Any JSON value but null, such as "gold", 42 or ["a", "b"].',
  constantNotJson: "This is not JSON, or it is null. Type the value as JSON.",
  saveClaimMapper: "Save the claim mapper",
  claimMapperSaved: (claim: string) => `Claim ${claim} saved.`,
  removeClaimMapper: "Remove claim mapper",
  removeClaimMapperTitle: (claim: string) => `Remove the claim ${claim}`,
  removeClaimMapperLead: "Tokens issued from then on do not carry the claim.",
  claimMapperRemoved: (claim: string) => `Claim ${claim} removed.`,

  // The types of authorization details a client may ask for, in its form
  detailsTypesChoiceLabel: "Authorization details types it may ask for",
  detailsTypesChoiceHint: "Chosen among the tenant's types, which are registered on the page of a resource server.",
  noDetailsTypesToChoose: "The tenant has no type of authorization details yet. One is registered on the page of a resource server.",
  detailsTypesNotRead: "The tenant's types of authorization details could not be read: the client's stay as they are.",
  detailsTypeChoice: (name: string, resourceServer: string) => `${name} · ${resourceServer}`,
};

/** Why the server refused a value of these screens, by the code it answered. */
export const enClientsInvalid: Record<string, string> = {
  "oauth.claim_mapper_name_invalid":
    "The claim name must be printable characters without spaces, double quotes or backslashes, at most 128.",
  "oauth.claim_mapper_name_reserved": "Hodor sets this claim itself: choose another name.",
  "oauth.claim_mapper_name_taken": "The client already has a claim mapper of this name.",
  "oauth.claim_mapper_targets_invalid": "Choose at least one token it goes in.",
  "oauth.claim_mapper_scope_not_allowed": "Choose a scope the client may ask for.",
  "oauth.claim_mapper_source_invalid": "The source is not complete: choose what it asks for.",
  "oauth.claim_mapper_group_unknown": "No group of this tenant has this identifier.",
  "oauth.claim_mapper_token_too_large": "With this claim, the client's tokens would be too large.",
  "oauth.claim_mapper_not_found": "This claim mapper does not exist any more.",
  "oauth.claim_mappers_too_many": "This client already has the most claim mappers it may have.",
  "oauth.client_browser_access_tokens_invalid":
    "Only a client with the authorization code grant, whose tokens are bound to neither a certificate nor a key, may be marked, and never for offline_access.",
  "oauth.client_response_types_invalid":
    "Choose at least one response type; one that returns an access token needs the mark.",
  "oauth.client_exchange_rules_invalid":
    "Exchange rules are for an agent's client with the token exchange grant, each audience at most 255 characters.",
  "oauth.client_subject_type_invalid": "The subject type is public or pairwise.",
  "oauth.client_sector_identifier_uri_invalid": "The sector identifier address must be HTTPS, at most 2000 characters.",
  "oauth.client_sector_identifier_uri_required":
    "A pairwise client whose redirect addresses name several hosts needs a sector identifier address.",
  "oauth.client_sector_identifier_uri_mismatch":
    "The list the sector identifier address answers does not hold every redirect address of the client.",
  "oauth.client_sector_identifier_uri_document_invalid":
    "The sector identifier address did not answer a JSON list of addresses.",
  "oauth.client_sector_identifier_uri_unreachable": "The sector identifier address did not answer.",
  "oauth.client_sector_identifier_uri_forbidden": "The sector identifier address leads somewhere Hodor may not call.",
  "oauth.client_sector_identifier_uri_unresolvable": "The sector identifier address's name does not resolve.",
  "oauth.client_default_max_age_invalid": "The default max_age is a whole number of seconds, at most a year.",
  "oauth.client_default_acr_values_invalid": "Each acr value is at most 128 characters, without spaces.",
  "oauth.client_id_token_algorithm_invalid": "Choose ES256, RS256, PS256 or EdDSA.",
  "oauth.client_userinfo_algorithm_invalid": "Choose plain JSON, ES256, RS256, PS256 or EdDSA.",
  "oauth.client_authorization_algorithm_invalid": "Choose ES256, RS256, PS256 or EdDSA.",
  "oauth.client_request_object_algorithm_invalid": "Choose any of its keys, ES256, RS256, PS256 or unsigned only.",
  "oauth.client_request_uri_invalid": "Each request object address is HTTPS, with a path, at most 2000 characters.",
  "oauth.client_request_uri_forbidden": "A request object address leads somewhere Hodor may not call.",
  "oauth.client_request_uri_unresolvable": "A request object address's name does not resolve.",
  "oauth.client_jwks_uri_invalid": "The key set address must be HTTPS, of a confidential client, at most 2000 characters.",
  "oauth.client_jwks_uri_with_keys": "The client keeps keys here: remove them before giving a key set address.",
  "oauth.client_jwks_uri_forbidden": "The key set address leads somewhere Hodor may not call.",
  "oauth.client_jwks_uri_unresolvable": "The key set address's name does not resolve.",
  "oauth.client_backchannel_logout_uri_invalid": "The back-channel logout address must be HTTPS, without a fragment.",
  "oauth.client_backchannel_logout_uri_forbidden": "The back-channel logout address leads somewhere Hodor may not call.",
  "oauth.client_backchannel_logout_uri_unresolvable": "The back-channel logout address's name does not resolve.",
  "oauth.client_backchannel_authentication_invalid":
    "Choose how it gets its tokens; a client of a profile, or whose tokens are bound, cannot push.",
  "oauth.client_backchannel_notification_endpoint_invalid": "Ping and Push need an HTTPS notification endpoint.",
  "oauth.client_backchannel_notification_endpoint_forbidden": "The notification endpoint leads somewhere Hodor may not call.",
  "oauth.client_backchannel_notification_endpoint_unresolvable": "The notification endpoint's name does not resolve.",
  "oauth.client_certificate_subject_invalid": "Choose one subject member and type its value.",
  "oauth.client_secret_lifetime_invalid": "A secret lives 1 to 730 days, and the previous one keeps working 0 to 30.",
  "oauth.client_authorization_details_types_invalid":
    "Each type must be one of the tenant's, at most 20, and a client that registered itself may be given none.",
};
