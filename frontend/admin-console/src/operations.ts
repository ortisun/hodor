// What the console knows of the operations of the console interface
// besides its actions (`actions.ts`): the reads it makes, the read whose
// tag each change sends in `If-Match`, and every other operation of the
// interface with the issue that brings it to the console or why it is not
// a tenant console's. A test of the console holds these lists and the
// catalog to the OpenAPI document: every operation of the document is in
// exactly one of them. See docs/architecture/admin-console.md, "How a
// screen is built", and Decision 0118.

import { ACTIONS } from "./actions";

/** The reads the console makes, as "GET /path" written as the OpenAPI document writes them. */
export const READS = [
  "GET /users",
  "GET /users/{user_id}",
  "GET /users/{user_id}/sessions",
  "GET /users/{user_id}/factors",
  "GET /users/{user_id}/groups",
  "GET /users/{user_id}/organizations",
  "GET /users/{user_id}/role-assignments",
  "GET /users/{user_id}/export",
  "GET /audit-records",
  "GET /posture",
  "GET /posture/findings",
  "GET /posture/signals",
  "GET /posture/changes",
  "GET /posture/acceptances",
  "GET /identity-providers",
  "GET /identity-providers/{provider_id}",
  "GET /trust-domains",
  "GET /trust-domains/{trust_domain_id}",
  "GET /applications",
  "GET /applications/{application_id}",
  "GET /applications/{application_id}/clients",
  "GET /clients/{client_id}",
  "GET /clients/{client_id}/role-assignments",
  "GET /clients/{client_id}/claim-mappers",
  "GET /clients/{client_id}/claim-mappers/{claim_mapper_id}",
  "GET /resource-servers",
  "GET /resource-servers/{resource_server_id}",
  "GET /resource-servers/{resource_server_id}/permissions",
  "GET /resource-servers/{resource_server_id}/roles/{role}",
  "GET /resource-servers/{resource_server_id}/binding",
  "GET /resource-servers/{resource_server_id}/access-entries",
  "GET /access-entries/{entry_id}",
  "GET /pushed-authorization-requests",
  "GET /dpop",
  "GET /session-management",
  "GET /backchannel-authentication",
  "GET /client-registration",
  "GET /client-registration/initial-access-tokens",
  "GET /client-registration/initial-access-tokens/{token_id}",
  "GET /client-registration/software-statement-issuers",
  "GET /client-registration/software-statement-issuers/{issuer_id}",
  "GET /roles",
  "GET /bindings",
  "GET /policy-versions",
  "GET /policy-versions/{number}",
  "GET /policy-simulations/{simulation_id}",
  "GET /policy-status",
  "GET /decisions",
  "GET /decision-log",
  "GET /groups",
  "GET /groups/{group_id}",
  "GET /groups/{group_id}/members",
  "GET /groups/{group_id}/role-assignments",
  "GET /organizations",
  "GET /organizations/{organization_id}",
  "GET /organizations/{organization_id}/units",
  "GET /organizations/{organization_id}/members",
  "GET /organizations/{organization_id}/invitations",
  "GET /service-accounts",
  "GET /service-accounts/{service_account_id}",
  "GET /service-accounts/{service_account_id}/api-keys",
  "GET /agents",
  "GET /agents/{agent_id}",
  "GET /agents/{agent_id}/api-keys",
  "GET /webhook-event-types",
  "GET /webhook-endpoints",
  "GET /webhook-endpoints/{endpoint_id}",
  "GET /webhook-deliveries",
] as const;

/**
 * For each change of a resource that has a read of its own, that read:
 * the change sends `If-Match` with the tag the console holds for it. The
 * server's `ADMIN_CONDITIONAL_CHANGES` writes the same, and a test of the
 * server holds this table to it.
 */
export const READ_OF: Readonly<Record<string, string>> = {
  "PATCH /identity-providers/{provider_id}": "/identity-providers/{provider_id}",
  "PUT /identity-providers/{provider_id}/client-secret": "/identity-providers/{provider_id}",
  "POST /identity-providers/{provider_id}:disable": "/identity-providers/{provider_id}",
  "POST /identity-providers/{provider_id}:enable": "/identity-providers/{provider_id}",
  "POST /users/{user_id}:suspend": "/users/{user_id}",
  "PUT /trust-domains/{trust_domain_id}": "/trust-domains/{trust_domain_id}",
  "DELETE /trust-domains/{trust_domain_id}": "/trust-domains/{trust_domain_id}",
  "PATCH /applications/{application_id}": "/applications/{application_id}",
  "POST /applications/{application_id}:disable": "/applications/{application_id}",
  "POST /applications/{application_id}:enable": "/applications/{application_id}",
  "PATCH /clients/{client_id}": "/clients/{client_id}",
  "POST /clients/{client_id}:disable": "/clients/{client_id}",
  "POST /clients/{client_id}:enable": "/clients/{client_id}",
  "POST /clients/{client_id}/secrets": "/clients/{client_id}",
  "DELETE /clients/{client_id}/secrets/{secret_id}": "/clients/{client_id}",
  "POST /clients/{client_id}/keys": "/clients/{client_id}",
  "DELETE /clients/{client_id}/keys/{key_id}": "/clients/{client_id}",
  "PUT /clients/{client_id}/claim-mappers/{claim_mapper_id}": "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
  "DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}": "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
  "PUT /client-registration": "/client-registration",
  "DELETE /client-registration/initial-access-tokens/{token_id}": "/client-registration/initial-access-tokens/{token_id}",
  "DELETE /client-registration/software-statement-issuers/{issuer_id}":
    "/client-registration/software-statement-issuers/{issuer_id}",
  "PATCH /resource-servers/{resource_server_id}": "/resource-servers/{resource_server_id}",
  "PUT /pushed-authorization-requests": "/pushed-authorization-requests",
  "PUT /dpop": "/dpop",
  "PUT /session-management": "/session-management",
  "PUT /backchannel-authentication": "/backchannel-authentication",
  "PUT /decision-log": "/decision-log",
  "PUT /resource-servers/{resource_server_id}/roles/{role}": "/resource-servers/{resource_server_id}/roles/{role}",
  "DELETE /resource-servers/{resource_server_id}/roles/{role}": "/resource-servers/{resource_server_id}/roles/{role}",
  "DELETE /access-entries/{entry_id}": "/access-entries/{entry_id}",
  "PUT /resource-servers/{resource_server_id}/binding": "/resource-servers/{resource_server_id}/binding",
  "DELETE /resource-servers/{resource_server_id}/binding": "/resource-servers/{resource_server_id}/binding",
  "POST /policy-versions/{number}:validate": "/policy-versions/{number}",
  "POST /policy-versions/{number}:test": "/policy-versions/{number}",
  "PATCH /groups/{group_id}": "/groups/{group_id}",
  "DELETE /groups/{group_id}": "/groups/{group_id}",
  "PATCH /organizations/{organization_id}": "/organizations/{organization_id}",
  "DELETE /organizations/{organization_id}": "/organizations/{organization_id}",
  "PATCH /service-accounts/{service_account_id}": "/service-accounts/{service_account_id}",
  "DELETE /service-accounts/{service_account_id}": "/service-accounts/{service_account_id}",
  "POST /service-accounts/{service_account_id}:disable": "/service-accounts/{service_account_id}",
  "POST /service-accounts/{service_account_id}:enable": "/service-accounts/{service_account_id}",
  "PATCH /agents/{agent_id}": "/agents/{agent_id}",
  "DELETE /agents/{agent_id}": "/agents/{agent_id}",
  "POST /agents/{agent_id}:disable": "/agents/{agent_id}",
  "POST /agents/{agent_id}:enable": "/agents/{agent_id}",
  "DELETE /webhook-endpoints/{endpoint_id}": "/webhook-endpoints/{endpoint_id}",
  "PUT /webhook-endpoints/{endpoint_id}/subscriptions": "/webhook-endpoints/{endpoint_id}",
  "POST /webhook-endpoints/{endpoint_id}:rotate-secret": "/webhook-endpoints/{endpoint_id}",
};

const ISSUE_175 = "Issue-175: security, directory and tenant in the console";
const ISSUE_182 = "Issue-182: the domains screen comes with the routing rules that choose providers by verified domain";
const PLATFORM =
  "Not a tenant console's: an operation of the system tenant on another tenant; the platform's screens are not scheduled";
const DEVICE =
  "Not a tenant console's: the answer to a backchannel request, given for the person by the authentication device service the tenant trusts";

/** Every other operation of the interface, with the issue that brings it to the console or why it is not the console's. */
export const NOT_IN_THE_CONSOLE: Readonly<Record<string, string>> = {
  "PATCH /users/{user_id}": ISSUE_175,
  "DELETE /users/{user_id}": ISSUE_175,
  "POST /users/{user_id}:reactivate": ISSUE_175,
  "POST /users/{user_id}:change-email": ISSUE_175,
  "PUT /users/{user_id}/password": ISSUE_175,
  "PUT /users/{user_id}/claims": ISSUE_175,
  "PUT /users/{user_id}/attributes": ISSUE_175,
  "GET /custom-attributes": ISSUE_175,
  "GET /custom-attributes/{name}": ISSUE_175,
  "PUT /custom-attributes/{name}": ISSUE_175,
  "DELETE /custom-attributes/{name}": ISSUE_175,
  "GET /users/{user_id}/consents": ISSUE_175,
  "DELETE /users/{user_id}/consents/{client_id}": ISSUE_175,
  "GET /users/{user_id}/break-glass": ISSUE_175,
  "PUT /users/{user_id}/break-glass": ISSUE_175,
  "DELETE /users/{user_id}/break-glass": ISSUE_175,
  "GET /break-glass-accounts": ISSUE_175,
  "GET /audit-records/export": ISSUE_175,
  "GET /audit-chain": ISSUE_175,
  "GET /retention": ISSUE_175,
  "PUT /retention": ISSUE_175,
  "GET /keys/{key_set}": ISSUE_175,
  "POST /keys/{key_set}:rotate": ISSUE_175,
  "POST /keys/{key_set}/versions/{version_id}:revoke": ISSUE_175,
  "GET /password-policy": ISSUE_175,
  "PUT /password-policy": ISSUE_175,
  "GET /session-policy": ISSUE_175,
  "PUT /session-policy": ISSUE_175,
  "GET /second-factor-policy": ISSUE_175,
  "PUT /second-factor-policy": ISSUE_175,
  "GET /registration-policy": ISSUE_175,
  "PUT /registration-policy": ISSUE_175,
  "GET /administrator-sessions": ISSUE_175,
  "PUT /administrator-sessions": ISSUE_175,
  "GET /scim-deprovisioning": ISSUE_175,
  "PUT /scim-deprovisioning": ISSUE_175,
  "GET /breached-passwords": ISSUE_175,
  "PUT /breached-passwords": ISSUE_175,
  "GET /email-sign-in": ISSUE_175,
  "PUT /email-sign-in": ISSUE_175,
  "GET /request-limits": ISSUE_175,
  "PUT /request-limits": ISSUE_175,
  "GET /assurance-levels": ISSUE_175,
  "PUT /assurance-levels": ISSUE_175,
  "GET /certificate-authority": ISSUE_175,
  "POST /certificate-authority": ISSUE_175,
  "DELETE /certificate-authority": ISSUE_175,
  "POST /certificate-authority:install": ISSUE_175,
  "GET /certificate-authority/intermediates": ISSUE_175,
  "POST /certificate-authority/intermediates": ISSUE_175,
  "GET /certificate-authority/intermediates/{intermediate_id}": ISSUE_175,
  "POST /certificate-authority/intermediates/{intermediate_id}:withdraw": ISSUE_175,
  "GET /client-certificate-authorities": ISSUE_175,
  "POST /client-certificate-authorities": ISSUE_175,
  "GET /client-certificate-authorities/{authority_id}": ISSUE_175,
  "DELETE /client-certificate-authorities/{authority_id}": ISSUE_175,
  "GET /support-grants": ISSUE_175,
  "GET /support-grants/{grant_id}": ISSUE_175,
  "POST /support-grants/{grant_id}:approve": ISSUE_175,
  "POST /support-grants/{grant_id}:deny": ISSUE_175,
  "POST /support-grants/{grant_id}:end": ISSUE_175,
  "GET /alerts": ISSUE_175,
  "PUT /alerts": ISSUE_175,
  "GET /audit-streams": ISSUE_175,
  "POST /audit-streams": ISSUE_175,
  "GET /audit-streams/{audit_stream_id}": ISSUE_175,
  "DELETE /audit-streams/{audit_stream_id}": ISSUE_175,
  "POST /audit-streams/{audit_stream_id}:retry": ISSUE_175,
  "POST /audit-streams/{audit_stream_id}:rotate-secret": ISSUE_175,
  "GET /domains": ISSUE_182,
  "POST /domains": ISSUE_182,
  "GET /domains/{domain_id}": ISSUE_182,
  "DELETE /domains/{domain_id}": ISSUE_182,
  "POST /domains/{domain_id}:verify": ISSUE_182,
  "GET /users/{user_id}/backchannel-authentication-requests": DEVICE,
  "POST /backchannel-authentication-requests/{request_id}:approve": DEVICE,
  "POST /backchannel-authentication-requests/{request_id}:deny": DEVICE,
  "DELETE /tenants/{slug}": PLATFORM,
  "GET /tenants/{slug}/purge-report": PLATFORM,
  "POST /tenants/{slug}/support-grants": PLATFORM,
  "GET /tenants/{slug}/support-grants": PLATFORM,
  "GET /tenants/{slug}/support-grants/{grant_id}": PLATFORM,
  "POST /tenants/{slug}/support-grants/{grant_id}:withdraw": PLATFORM,
};

/** An operation the console sends: a change of the catalog or a read. */
export interface Operation {
  method: string;
  /** The path as the OpenAPI document writes it, with `{name}` for each part. */
  template: string;
  /** The read whose tag the change sends; `null` for a read, or a change without one. */
  read: string | null;
}

interface Matcher extends Operation {
  pattern: RegExp;
  /** How many characters of the template are not parameters: the more, the more specific. */
  fixed: number;
}

function matcher(operation: string): Matcher {
  const [method = "", template = ""] = operation.split(" ");
  const pattern = new RegExp(
    `^${template
      .split(/\{[a-z_]+\}/)
      .map((part) => part.replace(/[.*+?^$()|[\]\\]/g, "\\$&"))
      .join("([^/]+)")}$`,
  );
  return {
    method,
    template,
    read: READ_OF[operation] ?? null,
    pattern,
    fixed: template.replace(/\{[a-z_]+\}/g, "").length,
  };
}

/** Every operation the console may send, the most specific first. */
const KNOWN: readonly Matcher[] = [
  ...READS,
  ...Object.values(ACTIONS).flatMap((action) => action.operations),
]
  .map(matcher)
  .sort((one, other) => other.fixed - one.fixed);

/**
 * The operation of the catalog a request is, and the values of its
 * parameters by name; `null` when the catalog does not name it.
 */
export function operationOf(method: string, path: string): { operation: Operation; values: Record<string, string> } | null {
  const bare = path.split("?")[0] ?? path;
  for (const candidate of KNOWN) {
    if (candidate.method !== method) {
      continue;
    }
    const found = candidate.pattern.exec(bare);
    if (found === null) {
      continue;
    }
    const names = [...candidate.template.matchAll(/\{([a-z_]+)\}/g)].map((name) => name[1] ?? "");
    const values: Record<string, string> = {};
    names.forEach((name, index) => {
      values[name] = found[index + 1] ?? "";
    });
    return { operation: { method: candidate.method, template: candidate.template, read: candidate.read }, values };
  }
  return null;
}

/** A template with its parameters filled in, as they were written in the request. */
export function fill(template: string, values: Record<string, string>): string {
  return template.replace(/\{([a-z_]+)\}/g, (_, name: string) => values[name] ?? "");
}
