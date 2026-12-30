// What the console knows of the operations of the console interface
// besides its actions (`actions.ts`): the reads it makes, the read whose
// tag each change sends in `If-Match`, and every other operation of the
// interface with why it is not a tenant console's. A test of the console
// holds these lists and the catalog to the OpenAPI document: every
// operation of the document is in exactly one of them. See
// docs/architecture/admin-console.md, "How a screen is built", and
// Decisions 0118 and 0120.

import { ACTIONS } from "./actions";

/** The reads the console makes, as "GET /path" written as the OpenAPI document writes them. */
export const READS = [
  "GET /users",
  "GET /users/{user_id}",
  "GET /users/{user_id}/devices",
  "GET /users/{user_id}/sign-ins",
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
  "GET /resource-servers/{resource_server_id}/authorization-details-types",
  "GET /resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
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
  "GET /users/{user_id}/consents",
  "GET /users/{user_id}/break-glass",
  "GET /break-glass-accounts",
  "GET /custom-attributes",
  "GET /custom-attributes/{name}",
  "GET /audit-chain",
  "GET /retention",
  "GET /alerts",
  "GET /audit-streams",
  "GET /audit-streams/{audit_stream_id}",
  "GET /keys/{key_set}",
  "GET /password-policy",
  "GET /session-policy",
  "GET /session-limit",
  "GET /second-factor-policy",
  "GET /registration-policy",
  "GET /administrator-sessions",
  "GET /scim-deprovisioning",
  "GET /breached-passwords",
  "GET /email-sign-in",
  "GET /text-messages",
  "GET /request-limits",
  "GET /assurance-levels",
  "GET /certificate-authority",
  "GET /certificate-authority/intermediates",
  "GET /certificate-authority/intermediates/{intermediate_id}",
  "GET /client-certificate-authorities",
  "GET /client-certificate-authorities/{authority_id}",
  "GET /support-grants",
  "GET /support-grants/{grant_id}",
  "GET /routing-rules",
  "GET /routing-rules/{rule_id}",
  "GET /domains",
  "GET /domains/{domain_id}",
  "GET /host",
  "GET /branding",
  "GET /flow",
  "GET /flow/built-in",
  "GET /flow/authenticators",
  "GET /flow/publications",
  "GET /flow/versions",
  "GET /flow/versions/{number}",
  "GET /flow/versions/{number}/report",
  "GET /flow/report-only/results",
  "GET /message-templates",
  "GET /message-templates/{template}/{language}",
  "GET /message-sender",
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
  "PUT /resource-servers/{resource_server_id}/authorization-details-types/{type_id}":
    "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
  "DELETE /resource-servers/{resource_server_id}/authorization-details-types/{type_id}":
    "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
  "POST /resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check":
    "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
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
  "PATCH /users/{user_id}": "/users/{user_id}",
  "DELETE /users/{user_id}": "/users/{user_id}",
  "POST /users/{user_id}:reactivate": "/users/{user_id}",
  "PUT /users/{user_id}/claims": "/users/{user_id}",
  "PUT /users/{user_id}/attributes": "/users/{user_id}",
  "PUT /custom-attributes/{name}": "/custom-attributes/{name}",
  "DELETE /custom-attributes/{name}": "/custom-attributes/{name}",
  "PUT /users/{user_id}/break-glass": "/users/{user_id}/break-glass",
  "DELETE /users/{user_id}/break-glass": "/users/{user_id}/break-glass",
  "POST /support-grants/{grant_id}:approve": "/support-grants/{grant_id}",
  "POST /support-grants/{grant_id}:deny": "/support-grants/{grant_id}",
  "POST /support-grants/{grant_id}:end": "/support-grants/{grant_id}",
  "POST /keys/{key_set}:rotate": "/keys/{key_set}",
  "POST /keys/{key_set}/versions/{version_id}:revoke": "/keys/{key_set}",
  "POST /certificate-authority:install": "/certificate-authority",
  "DELETE /certificate-authority": "/certificate-authority",
  "POST /certificate-authority/intermediates/{intermediate_id}:withdraw":
    "/certificate-authority/intermediates/{intermediate_id}",
  "DELETE /client-certificate-authorities/{authority_id}": "/client-certificate-authorities/{authority_id}",
  "PUT /password-policy": "/password-policy",
  "PUT /session-policy": "/session-policy",
  "PUT /session-limit": "/session-limit",
  "PUT /second-factor-policy": "/second-factor-policy",
  "PUT /registration-policy": "/registration-policy",
  "PUT /administrator-sessions": "/administrator-sessions",
  "PUT /scim-deprovisioning": "/scim-deprovisioning",
  "PUT /breached-passwords": "/breached-passwords",
  "PUT /email-sign-in": "/email-sign-in",
  "PUT /text-messages": "/text-messages",
  "PUT /request-limits": "/request-limits",
  "PUT /assurance-levels": "/assurance-levels",
  "PUT /retention": "/retention",
  "PUT /alerts": "/alerts",
  "DELETE /audit-streams/{audit_stream_id}": "/audit-streams/{audit_stream_id}",
  "POST /audit-streams/{audit_stream_id}:retry": "/audit-streams/{audit_stream_id}",
  "POST /audit-streams/{audit_stream_id}:rotate-secret": "/audit-streams/{audit_stream_id}",
  "PUT /routing-rules/{rule_id}": "/routing-rules/{rule_id}",
  "DELETE /routing-rules/{rule_id}": "/routing-rules/{rule_id}",
  "POST /domains/{domain_id}:verify": "/domains/{domain_id}",
  "DELETE /domains/{domain_id}": "/domains/{domain_id}",
  "PUT /host": "/host",
  "DELETE /host": "/host",
  "PUT /branding": "/branding",
  "PUT /branding/logo": "/branding",
  "DELETE /branding/logo": "/branding",
  "PUT /organizations/{organization_id}/logo": "/organizations/{organization_id}",
  "DELETE /organizations/{organization_id}/logo": "/organizations/{organization_id}",
  "PUT /flow/versions/{number}": "/flow/versions/{number}",
  "DELETE /flow/versions/{number}": "/flow/versions/{number}",
  // Publishing, rolling back and report-only send the tag of the flow, not of a version.
  "POST /flow/versions/{number}:publish": "/flow",
  "POST /flow:rollback": "/flow",
  "PUT /flow/report-only": "/flow",
  "DELETE /flow/report-only": "/flow",
  "PUT /message-templates/{template}/{language}": "/message-templates/{template}/{language}",
  "DELETE /message-templates/{template}/{language}": "/message-templates/{template}/{language}",
  "PUT /message-sender": "/message-sender",
  "DELETE /message-sender": "/message-sender",
};

const PLATFORM =
  "Not a tenant console's: an operation of the system tenant on another tenant; the platform's screens are not scheduled";
const DEVICE =
  "Not a tenant console's: the answer to a backchannel request, given for the person by the authentication device service the tenant trusts";

const SAML_CLIENTS =
  "Issue-203: SAML client registration, signing certificate rotation and removal currently use the administration API";

const ASSERTION_ISSUERS =
  "Not a tenant console's: the issuers of assertions of the JWT bearer grant are named, changed and removed through the administration interface and hodor-cli assertion-issuer (Decision 0133)";

/** Every other operation of the interface, with why it is not a tenant console's (Decision 0120), or the later issue that brings it. */
export const NOT_IN_THE_CONSOLE: Readonly<Record<string, string>> = {
  "GET /applications/{application_id}/saml-clients": SAML_CLIENTS,
  "POST /applications/{application_id}/saml-clients": SAML_CLIENTS,
  "PATCH /applications/{application_id}/saml-clients/{client_id}": SAML_CLIENTS,
  "DELETE /applications/{application_id}/saml-clients/{client_id}": SAML_CLIENTS,
  "GET /assertion-issuers": ASSERTION_ISSUERS,
  "POST /assertion-issuers": ASSERTION_ISSUERS,
  "GET /assertion-issuers/{issuer_id}": ASSERTION_ISSUERS,
  "PUT /assertion-issuers/{issuer_id}": ASSERTION_ISSUERS,
  "DELETE /assertion-issuers/{issuer_id}": ASSERTION_ISSUERS,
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
