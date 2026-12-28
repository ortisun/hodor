// The screens of the console: for each address of `address.ts`, the
// permission a person needs to open it, the entry of the navigation it
// belongs to, and the component that shows it. A screen a person may not
// open is, to them, not there. See docs/architecture/admin-console.md,
// "How a screen is built".

import type { ReactNode } from "react";
import type { Screen } from "../address";
import type { Permission } from "../client";
import { AlertsScreen } from "./AlertsScreen";
import { ApplicationScreen } from "./ApplicationScreen";
import { ApplicationsScreen } from "./ApplicationsScreen";
import { AuditScreen } from "./AuditScreen";
import { AuditStreamScreen } from "./AuditStreamScreen";
import { AuditStreamsScreen } from "./AuditStreamsScreen";
import { AuthorizationScreen } from "./AuthorizationScreen";
import { BreakGlassAccountsScreen } from "./BreakGlassAccountsScreen";
import { CertificateAuthorityScreen } from "./CertificateAuthorityScreen";
import { ClientCertificateAuthoritiesScreen } from "./ClientCertificateAuthoritiesScreen";
import { ClientRegistrationScreen } from "./ClientRegistrationScreen";
import { ClientScreen } from "./ClientScreen";
import { CustomAttributesScreen } from "./CustomAttributesScreen";
import { DecisionsScreen } from "./DecisionsScreen";
import { DomainScreen } from "./DomainScreen";
import { DomainsScreen } from "./DomainsScreen";
import { FlowScreen } from "./FlowScreen";
import { FlowVersionScreen } from "./FlowVersionScreen";
import { GroupScreen } from "./GroupScreen";
import { GroupsScreen } from "./GroupsScreen";
import { KeysScreen } from "./KeysScreen";
import { MessagesScreen } from "./MessagesScreen";
import { OAuthSettingsScreen } from "./OAuthSettingsScreen";
import { OrganizationScreen } from "./OrganizationScreen";
import { OrganizationsScreen } from "./OrganizationsScreen";
import { PoliciesScreen } from "./PoliciesScreen";
import { PolicyVersionScreen } from "./PolicyVersionScreen";
import { PostureScreen } from "./PostureScreen";
import { ProviderScreen } from "./ProviderScreen";
import { ProvidersScreen } from "./ProvidersScreen";
import { ResourceServerScreen } from "./ResourceServerScreen";
import { RoutingRuleScreen } from "./RoutingRuleScreen";
import { RoutingRulesScreen } from "./RoutingRulesScreen";
import { SETTINGS_READS, SettingsScreen } from "./SettingsScreen";
import type { ScreenProps } from "./shared";
import { SupportGrantsScreen } from "./SupportGrantsScreen";
import { TrustDomainScreen } from "./TrustDomainScreen";
import { TrustDomainsScreen } from "./TrustDomainsScreen";
import { UserScreen } from "./UserScreen";
import { UsersScreen } from "./UsersScreen";
import { WebhookScreen } from "./WebhookScreen";
import { WebhooksScreen } from "./WebhooksScreen";
import { WorkloadScreen } from "./WorkloadScreen";
import { WorkloadsScreen } from "./WorkloadsScreen";

type Of<Name extends Screen["name"]> = Extract<Screen, { name: Name }>;

/** What opens a screen: one permission, or several of which any one does. */
export type Needs = Permission | readonly Permission[];

/** Whether permissions held open what a screen or an entry of the navigation needs. */
export function mayOpen(held: readonly string[], needs: Needs): boolean {
  return typeof needs === "string" ? held.includes(needs) : needs.some((permission) => held.includes(permission));
}

interface Registered<Name extends Screen["name"]> {
  /** What a person needs to open it; `null` for the start, which opens the first screen they may. */
  needs: Needs | null;
  /** The screen of the navigation it is selected under: a list for the page of one of its items. */
  under: Screen["name"];
  show: (screen: Of<Name>, props: ScreenProps) => ReactNode;
}

export const SCREENS: { [Name in Screen["name"]]: Registered<Name> } = {
  home: { needs: null, under: "home", show: () => null },
  posture: { needs: "audit:read", under: "posture", show: (_, props) => <PostureScreen {...props} /> },
  users: { needs: "users:read", under: "users", show: (_, props) => <UsersScreen {...props} /> },
  user: {
    needs: "users:read",
    under: "users",
    show: (screen, props) => <UserScreen key={screen.id} id={screen.id} {...props} />,
  },
  audit: { needs: "audit:read", under: "audit", show: (_, props) => <AuditScreen {...props} /> },
  auditRecord: {
    needs: "audit:read",
    under: "audit",
    show: (screen, props) => <AuditScreen key={screen.number} opened={screen.number} {...props} />,
  },
  providers: {
    needs: "identity-providers:read",
    under: "providers",
    show: (_, props) => <ProvidersScreen {...props} />,
  },
  provider: {
    needs: "identity-providers:read",
    under: "providers",
    show: (screen, props) => <ProviderScreen key={screen.id} id={screen.id} {...props} />,
  },
  applications: {
    needs: "applications:read",
    under: "applications",
    show: (_, props) => <ApplicationsScreen {...props} />,
  },
  application: {
    needs: "applications:read",
    under: "applications",
    show: (screen, props) => <ApplicationScreen key={screen.id} id={screen.id} {...props} />,
  },
  client: {
    needs: "applications:read",
    under: "applications",
    show: (screen, props) => <ClientScreen key={screen.id} id={screen.id} {...props} />,
  },
  oauthSettings: {
    needs: "applications:read",
    under: "oauthSettings",
    show: (_, props) => <OAuthSettingsScreen {...props} />,
  },
  clientRegistration: {
    needs: "applications:read",
    under: "clientRegistration",
    show: (_, props) => <ClientRegistrationScreen {...props} />,
  },
  authorization: {
    needs: "roles:read",
    under: "authorization",
    show: (_, props) => <AuthorizationScreen {...props} />,
  },
  resourceServer: {
    needs: "roles:read",
    under: "authorization",
    show: (screen, props) => <ResourceServerScreen key={screen.id} id={screen.id} {...props} />,
  },
  policies: { needs: "policies:read", under: "policies", show: (_, props) => <PoliciesScreen {...props} /> },
  policyVersion: {
    needs: "policies:read",
    under: "policies",
    show: (screen, props) => <PolicyVersionScreen key={screen.number} number={screen.number} {...props} />,
  },
  decisions: { needs: "decisions:read", under: "decisions", show: (_, props) => <DecisionsScreen {...props} /> },
  groups: { needs: "groups:read", under: "groups", show: (_, props) => <GroupsScreen {...props} /> },
  group: {
    needs: "groups:read",
    under: "groups",
    show: (screen, props) => <GroupScreen key={screen.id} id={screen.id} {...props} />,
  },
  organizations: {
    needs: "organizations:read",
    under: "organizations",
    show: (_, props) => <OrganizationsScreen {...props} />,
  },
  organization: {
    needs: "organizations:read",
    under: "organizations",
    show: (screen, props) => <OrganizationScreen key={screen.id} id={screen.id} {...props} />,
  },
  serviceAccounts: {
    needs: "workloads:read",
    under: "serviceAccounts",
    show: (_, props) => <WorkloadsScreen key="service_account" kind="service_account" {...props} />,
  },
  serviceAccount: {
    needs: "workloads:read",
    under: "serviceAccounts",
    show: (screen, props) => <WorkloadScreen key={screen.id} kind="service_account" id={screen.id} {...props} />,
  },
  agents: {
    needs: "workloads:read",
    under: "agents",
    show: (_, props) => <WorkloadsScreen key="agent" kind="agent" {...props} />,
  },
  agent: {
    needs: "workloads:read",
    under: "agents",
    show: (screen, props) => <WorkloadScreen key={screen.id} kind="agent" id={screen.id} {...props} />,
  },
  webhooks: { needs: "webhooks:read", under: "webhooks", show: (_, props) => <WebhooksScreen {...props} /> },
  webhook: {
    needs: "webhooks:read",
    under: "webhooks",
    show: (screen, props) => <WebhookScreen key={screen.id} id={screen.id} {...props} />,
  },
  alerts: { needs: "webhooks:read", under: "alerts", show: (_, props) => <AlertsScreen {...props} /> },
  auditStreams: { needs: "webhooks:read", under: "auditStreams", show: (_, props) => <AuditStreamsScreen {...props} /> },
  auditStream: {
    needs: "webhooks:read",
    under: "auditStreams",
    show: (screen, props) => <AuditStreamScreen key={screen.id} id={screen.id} {...props} />,
  },
  trustDomains: { needs: "keys:read", under: "trustDomains", show: (_, props) => <TrustDomainsScreen {...props} /> },
  trustDomain: {
    needs: "keys:read",
    under: "trustDomains",
    show: (screen, props) => <TrustDomainScreen key={screen.id} id={screen.id} {...props} />,
  },
  customAttributes: {
    needs: "users:read",
    under: "customAttributes",
    show: (_, props) => <CustomAttributesScreen {...props} />,
  },
  breakGlassAccounts: {
    needs: "users:read",
    under: "breakGlassAccounts",
    show: (_, props) => <BreakGlassAccountsScreen {...props} />,
  },
  clientCertificateAuthorities: {
    needs: "applications:read",
    under: "clientCertificateAuthorities",
    show: (_, props) => <ClientCertificateAuthoritiesScreen {...props} />,
  },
  keys: { needs: "keys:read", under: "keys", show: (_, props) => <KeysScreen {...props} /> },
  certificateAuthority: {
    // Listed by `/me` only when the installation turns the authority on.
    needs: "certificate-authority:read",
    under: "certificateAuthority",
    show: (_, props) => <CertificateAuthorityScreen {...props} />,
  },
  supportGrants: {
    needs: "support-grants:read",
    under: "supportGrants",
    show: (_, props) => <SupportGrantsScreen {...props} />,
  },
  // One card for each document of the tenant's settings the person may read (Decision 0120).
  settings: { needs: SETTINGS_READS, under: "settings", show: (_, props) => <SettingsScreen {...props} /> },
  routingRules: {
    needs: "identity-providers:read",
    under: "routingRules",
    show: (_, props) => <RoutingRulesScreen {...props} />,
  },
  routingRule: {
    needs: "identity-providers:read",
    under: "routingRules",
    show: (screen, props) => <RoutingRuleScreen key={screen.id} id={screen.id} {...props} />,
  },
  // Issue-191: the tenant's sign-in flow and its versions.
  flow: { needs: "flows:read", under: "flow", show: (_, props) => <FlowScreen {...props} /> },
  flowVersion: {
    needs: "flows:read",
    under: "flow",
    show: (screen, props) => <FlowVersionScreen key={screen.number} number={screen.number} {...props} />,
  },
  domains: { needs: "domains:read", under: "domains", show: (_, props) => <DomainsScreen {...props} /> },
  domain: {
    needs: "domains:read",
    under: "domains",
    show: (screen, props) => <DomainScreen key={screen.id} id={screen.id} {...props} />,
  },
  messages: { needs: "messages:read", under: "messages", show: (_, props) => <MessagesScreen {...props} /> },
};

/** What a screen needs; `null` for the start. */
export function needsOf(screen: Screen): Needs | null {
  return SCREENS[screen.name].needs;
}

/** The screen of the navigation a screen is selected under. */
export function underOf(screen: Screen): Screen["name"] {
  return SCREENS[screen.name].under;
}

/** Shows a screen. */
export function show(screen: Screen, props: ScreenProps): ReactNode {
  const registered = SCREENS[screen.name] as Registered<Screen["name"]>;
  return registered.show(screen as never, props);
}
