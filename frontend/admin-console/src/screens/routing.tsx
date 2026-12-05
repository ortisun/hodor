// What the screens of routing rules and domains share: what else the
// console may read beside a rule, the names it shows for identifiers and
// aliases, the state of a domain, and the sentence of a rule. See
// docs/architecture/admin-console.md, "Screens".

import { Badge } from "@astryxdesign/core/Badge";
import { HStack } from "@astryxdesign/core/HStack";
import { useEffect, useState } from "react";
import type { Application, Domain, Me, Permission, Provider, RoutingRule, RoutingRuleSettings } from "../client";
import { named, type Messages } from "../messages";

/**
 * What a screen reads only when the person may: `null` while it waits,
 * when they may not, or when the server did not answer. The screen shows
 * identifiers in place of names then.
 */
export function useIfAllowed<T>(me: Me, needs: Permission, load: () => Promise<T>): T | null {
  const allowed = me.permissions.includes(needs);
  const [found, setFound] = useState<T | null>(null);
  useEffect(() => {
    if (!allowed) {
      return undefined;
    }
    let current = true;
    load().then(
      (value) => {
        if (current) {
          setFound(value);
        }
      },
      () => undefined,
    );
    return () => {
      current = false;
    };
  }, [allowed, load]);
  return allowed ? found : null;
}

/** The rules in the order they are tried: the rules of applications first, then the tenant's, each as the server orders them. */
export function inOrderTried(rules: readonly RoutingRule[]): RoutingRule[] {
  return [...rules.filter((rule) => rule.applicationId !== null), ...rules.filter((rule) => rule.applicationId === null)];
}

/** The tenant's domains by name, or `null` when they cannot be read. */
export function domainsByName(domains: readonly Domain[] | null): Map<string, Domain> | null {
  return domains === null ? null : new Map(domains.map((domain) => [domain.name, domain]));
}

/** Whether a domain routes: the tenant holds it verified, `verified` or `failing`. */
export function routes(domain: Domain | undefined): boolean {
  return domain !== undefined && (domain.status === "verified" || domain.status === "failing");
}

/** The name of a provider, by its alias; the alias when the tenant has none of it, or the providers cannot be read. */
export function providerName(alias: string, providers: readonly Provider[] | null): string {
  return providers?.find((provider) => provider.alias === alias)?.displayName ?? alias;
}

/** The name of an application, by its identifier; the identifier when it cannot be read. */
export function applicationName(id: string, applications: readonly Application[] | null): string {
  return applications?.find((application) => application.id === id)?.name ?? id;
}

/** The state of a domain a rule names: its own state, or that it is not claimed. Says when it routes nothing. */
export function DomainState({ domain, text }: { domain: Domain | undefined; text: Messages }) {
  if (domain === undefined) {
    return (
      <HStack gap={1} wrap="wrap">
        <Badge variant="neutral" label={text.domainNotClaimed} />
        <Badge variant="warning" label={text.routesNothing} />
      </HStack>
    );
  }
  const variant = domain.status === "verified" ? "success" : domain.status === "failing" ? "warning" : "neutral";
  return (
    <HStack gap={1} wrap="wrap">
      <Badge variant={variant} label={named(text.domainStatuses, domain.status)} />
      {routes(domain) ? null : <Badge variant="warning" label={text.routesNothing} />}
    </HStack>
  );
}

/**
 * Whom a rule sends where, and, when Hodor's own ways are off, that those
 * people can no longer use them: the sentence of a rule's page and of its
 * form, before its button.
 */
export function sentenceOf(
  rule: RoutingRuleSettings,
  providers: readonly Provider[] | null,
  applications: readonly Application[] | null,
  text: Messages,
): string {
  const sends = text.routingSends({
    domains: rule.domains,
    application: rule.applicationId === null ? null : applicationName(rule.applicationId, applications),
    networks: rule.networks,
    providers: rule.providers.map((alias) => providerName(alias, providers)),
  });
  return `${sends} ${rule.ownWays ? text.routingOwnWaysOn : text.routingOwnWaysOff}`;
}
