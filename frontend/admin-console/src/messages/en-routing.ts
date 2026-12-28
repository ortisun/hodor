// The copy of the routing rules and domains screens in English, spread
// into `en.ts`. See docs/architecture/admin-console.md, "Screens".

/** What a routing rule matches and chooses, as its sentence says it: names, not identifiers. */
export interface RoutingSentenceParts {
  domains: readonly string[];
  /** The application's name, or its identifier when it cannot be read; `null` for every sign-in of the tenant. */
  application: string | null;
  networks: readonly string[];
  /** The providers' names, in the rule's order. */
  providers: readonly string[];
}

/** Items joined as a sentence lists them, the last with `last`. */
function joined(items: readonly string[], last: string): string {
  if (items.length <= 1) {
    return items.join("");
  }
  return `${items.slice(0, -1).join(", ")} ${last} ${items[items.length - 1] ?? ""}`;
}

export const enRouting = {
  // The routing rules
  routingRules: "Routing rules",
  routingRulesLead:
    "Which providers the sign-in page offers, and whether people may use Hodor's own ways, by the domain of their address, the application and the network. The first rule that matches decides: the rules of an application before the tenant's, each by priority.",
  addRoutingRule: "Add a rule",
  noRoutingRules: "No routing rule",
  noRoutingRulesHint: "Without a rule, the sign-in page offers every enabled provider, and Hodor's own ways.",
  columnPriority: "Priority",
  columnDomains: "Domains",
  columnNetworks: "Networks",
  columnProviders: "Providers",
  columnOwnWays: "Hodor's own ways",
  routingEverySignIn: "Every sign-in",
  routingAnyAddress: "Any address",
  routingAnyNetwork: "Any network",
  routingNoProvider: "None",
  routesNothing: "routes nothing",
  ownWaysAllowed: "Allowed",
  ownWaysRefused: "Not allowed",
  providerLeftOut: "disabled, left out",

  // One routing rule
  routingRuleTitle: "Routing rule",
  routingMatchesTitle: "What it matches",
  routingChoosesTitle: "What it chooses",
  priorityLabel: "Priority",
  routingApplicationLabel: "Application",
  routingDomainsLabel: "Domains",
  routingNetworksLabel: "Networks",
  routingProvidersLabel: "Providers",
  ownWaysLabel: "Hodor's own ways",
  domainNotClaimed: "Not claimed",
  changeRoutingRule: "Change the rule",
  changeRoutingRuleTitle: (rule: string) => `Change ${rule}`,
  removeRoutingRule: "Remove the rule",
  removeRoutingRuleTitle: (rule: string) => `Remove ${rule}`,
  removeRoutingRulePeople: "The people it routed",
  removeRoutingRulePeopleValue: "get the next rule that matches them, or the tenant's default, at their next sign-in",
  routingRuleAdded: (rule: string) => `${rule} is added.`,
  routingRuleChanged: (rule: string) => `${rule} is changed.`,
  routingRuleRemoved: (rule: string) => `${rule} is removed.`,
  routingRuleRefused: (detail: string) => `The rule is refused: ${detail}.`,
  /** Whom a rule sends where, in one sentence. */
  routingSends: ({ domains, application, networks, providers }: RoutingSentenceParts) => {
    const who = [
      domains.length > 0 ? `whose address is at ${joined(domains, "or")}` : null,
      application !== null ? `signing in to ${application}` : null,
      networks.length > 0 ? `coming from ${joined(networks, "or")}` : null,
    ].filter((part): part is string => part !== null);
    // A second criterion and those after it stand between commas.
    const people =
      who.length === 0 ? "Everyone who signs in is" : `People ${who.join(", ")}${who.length > 1 ? "," : ""} are`;
    return providers.length === 0
      ? `${people} offered no provider.`
      : `${people} sent to ${joined(providers, "or")}.`;
  },
  routingOwnWaysOff: "They can no longer sign in with a password, a passkey, or a code or a link by email.",
  routingOwnWaysOn: "They can also sign in with a password, a passkey, or a code or a link by email.",

  // The form of a routing rule
  addRoutingRuleTitle: "Add a routing rule",
  routingNameHint: "What administrators read, such as Example's people. 1 to 64 characters.",
  priorityHint: "1 to 1000. Lower is tried first; among equal priorities, the oldest rule.",
  routingApplicationHint:
    "A rule of one application applies only to its sign-ins, and is tried before the tenant's rules.",
  routingEverySignInOption: "Every sign-in of the tenant",
  routingApplicationIdLabel: "Application identifier",
  routingApplicationIdHint: "Leave it empty for every sign-in of the tenant.",
  routingDomainsHint:
    "One a line, such as example.com. An address of one of them matches once the tenant holds the domain verified. Leave it empty for any address.",
  routingNetworksHint: "One range a line, as CIDR, such as 203.0.113.0/24. Leave it empty for any network.",
  routingProvidersHint: (providers: string) =>
    `One alias a line, in the order the sign-in page offers them. The tenant's providers: ${providers}.`,
  routingProvidersHintNone: "One alias a line, in the order the sign-in page offers them.",
  ownWaysSwitch: "Allow Hodor's own ways",
  ownWaysHint: "A password, a passkey, and a code or a link by email. The server refuses them all when they are off.",
  saveRoutingRule: "Save the rule",

  // The domains
  domains: "Domains",
  domainsLead:
    "The domain names the tenant proves it controls with a DNS TXT record. A domain routes people to their organization's provider only while it is verified.",
  claimDomain: "Claim a domain",
  claimDomainTitle: "Claim a domain",
  claimDomainLead: "Its page then shows the record to publish at the domain's DNS provider.",
  domainNameHint: "Such as example.com. A domain covers its name alone, not its subdomains.",
  domainClaimed: (domain: string) => `${domain} is claimed. Publish its record, then verify it.`,
  noDomains: "No domain",
  noDomainsHint: "Claim a domain, publish the record its page shows, then verify it.",
  columnLastCheck: "Last check",
  columnNextCheck: "Next check",
  domainStatuses: { unverified: "Unverified", verified: "Verified", failing: "Failing" } as Record<string, string>,
  checkOutcomes: {
    found: "The record was found.",
    record_missing: "The name has no TXT record.",
    record_mismatch: "The name has TXT records, and none holds the value.",
    lookup_failed: "The lookup failed: DNS did not answer within 10 seconds, or answered with an error.",
  } as Record<string, string>,
  neverChecked: "Not checked yet",
  checkedAt: (when: string) => `Checked ${when}`,
  checkedOnlyWhenAsked: "Only when someone verifies it",

  // One domain
  domainTitle: "Domain",
  domainStateLeads: {
    unverified: "Claimed and not proved: it routes nothing until its record is found.",
    verified: "Verified: the routing rules that name it route the addresses of this domain.",
    failing:
      "Its record is no longer found. It still routes until 72 hours after it started failing, and is then lost unless the record is found again.",
  } as Record<string, string>,
  domainRecordTitle: "The record to publish",
  recordLead: "Publish this TXT record at the domain's DNS provider, then verify the domain.",
  recordTypeLabel: "Type",
  recordNameLabel: "Name",
  recordValueLabel: "Value",
  copyRecordName: "Copy the name",
  copyRecordValue: "Copy the value",
  domainStateTitle: "State",
  claimedAtLabel: "Claimed",
  verifiedAtLabel: "Verified",
  lastCheckLabel: "Last check",
  recordFailingSinceLabel: "Record not found since",
  lookupFailingSinceLabel: "Lookups failing since",
  lostAtLabel: "Lost its verification",
  nextCheckLabel: "Next check",
  domainRulesTitle: "Routing rules that name it",
  domainRulesNone: "No routing rule names this domain.",
  verifyDomain: "Verify now",
  domainVerified: (domain: string) => `${domain} is verified.`,
  domainCheckFound: (domain: string, found: string) => `${domain}: ${found}`,
  releaseDomain: "Release the domain",
  releaseDomainTitle: (domain: string) => `Release ${domain}`,
  releaseDomainRouting: "Routing on it",
  releaseDomainRoutingValue: "stops at once",
  releaseDomainOthers: "Another tenant",
  releaseDomainOthersValue: "can hold its name",
  domainReleased: (domain: string) => `${domain} is released.`,

  // The tenant's host
  hostTitle: "The tenant's host",
  hostLead:
    "One verified domain may be the tenant's host, where every address of the tenant is answered without /tenants/ and its slug, and the issuer is the host itself.",
  hostNone: "The tenant has no host. Make one from the page of a verified domain.",
  hostsNotOffered: "This installation offers no hosts of their own to tenants.",
  hostNameLabel: "Host",
  hostIssuerLabel: "Issuer",
  hostDiscoveryLabel: "Discovery",
  hostTargetLabel: "Point it at",
  hostTargetLead: (target: string) => `Give the host a CNAME record whose value is ${target}.`,
  copyIssuer: "Copy the issuer",
  copyTarget: "Copy the name to point at",
  hostMadeAtLabel: "Made",
  hostBadge: "Host",
  domainIsHostLabel: "The tenant's host",
  domainIsHost: "Yes",
  domainIsNotHost: "No",
  makeHost: "Make it the tenant's host",
  makeHostTitle: (domain: string) => `Make ${domain} the tenant's host`,
  makeHostIssuer: "A second issuer",
  makeHostIssuerValue: (issuer: string) => `${issuer}, beside the installation's address`,
  makeHostKeys: "Security keys and passkeys",
  makeHostKeysValue: "people register them again on the host",
  makeHostReplaces: "The current host",
  makeHostReplacesValue: (host: string) => `${host} stops answering at once`,
  hostMade: (host: string) => `${host} is the tenant's host.`,
  removeHost: "Remove the host",
  removeHostTitle: (host: string) => `Remove the host ${host}`,
  removeHostIssuer: "Its issuer",
  removeHostIssuerValue: "stops answering at once",
  removeHostSessions: "Sessions and tokens made there",
  removeHostSessionsValue: "are no longer accepted",
  hostRemoved: (host: string) => `${host} is no longer the tenant's host.`,
};

/** Why the server refused a value of the routing rules and domains screens, by the code it answered. */
export const enRoutingInvalid: Record<string, string> = {
  "federation.routing_rule_invalid":
    "The rule breaks a rule of its parts: a name of 1 to 64 characters, a priority of 1 to 1000, at most 20 domains and 20 networks, at most 10 of the tenant's providers, each once, and a provider or Hodor's own ways.",
  "federation.too_many_routing_rules": "The tenant has 50 routing rules, the most it may have. Remove one first.",
  "federation.routing_rule_not_found": "This routing rule no longer exists.",
  "federation.routing_rule_modified_concurrently":
    "Someone else changed this rule a moment ago. Open it again to see their change.",
  "tenant.domain_not_found": "The tenant no longer claims this domain.",
  "tenant.domain_already_claimed": "The tenant has claimed this domain already.",
  "tenant.domain_taken": "Another tenant holds this domain verified.",
  "tenant.too_many_domains": "The tenant has 50 domains, the most it may have. Release one first.",
  "tenant.domain_changed": "The domain changed while it was being checked or released. Look at it again.",
  "tenant.domain_name_invalid":
    "This is not a domain name Hodor takes: at least two labels of letters, digits and hyphens, at most 253 characters, an internationalized name in its xn-- form.",
  "tenant.hosts_not_offered": "This installation offers no hosts of their own to tenants.",
  "tenant.host_domain_not_verified": "A host is made only on a domain that is verified.",
  "tenant.host_reserved": "This name is the installation's own and cannot be a tenant's host.",
  "tenant.host_not_found": "The tenant has no host.",
  "tenant.host_changed": "The host changed a moment ago. Look at it again.",
};
