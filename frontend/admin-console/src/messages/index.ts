import { Failure } from "../client";
import { en, type Messages } from "./en";
import { ptBR } from "./pt-BR";

export type { Messages };

export const LANGUAGES: readonly Messages[] = [en, ptBR];

/**
 * The first of the browser's preferred languages that the console has.
 * Anything else falls back to English.
 */
export function chooseMessages(preferred: readonly string[]): Messages {
  for (const tag of preferred) {
    const wanted = tag.toLowerCase();
    const exact = LANGUAGES.find((language) => language.locale.toLowerCase() === wanted);
    if (exact) {
      return exact;
    }
    const primary = wanted.split("-")[0];
    const close = LANGUAGES.find((language) => language.locale.toLowerCase().split("-")[0] === primary);
    if (close) {
      return close;
    }
  }
  return en;
}

/**
 * The refusals whose `detail` names the reason in what the caller sent,
 * such as the trust domain that is not a DNS name or the rule a setting
 * breaks: the console says the refusal in words, then the reason.
 */
const NAMES_ITS_REASON = new Set([
  "keys.authority_request_invalid",
  "keys.authority_trust_domain_invalid",
  "keys.authority_certificate_unsuitable",
  "keys.intermediate_request_invalid",
  "keys.intermediate_not_an_authority",
  "keys.intermediate_path_length_invalid",
  "keys.intermediate_name_outside_trust_domains",
  "keys.intermediate_constraints_widened",
  "keys.intermediate_constraints_unsupported",
  "keys.intermediate_key_unsuitable",
  "keys.intermediate_lifetime_invalid",
  "federation.saml_invalid",
  "tenant.settings_invalid",
  "identity.claim_invalid",
  "identity.attribute_invalid",
  "identity.attribute_values_out_of_bounds",
  "tenant.theme_contrast_too_low",
  "tenant.theme_invalid",
  "tenant.branding_invalid",
  "tenant.logo_invalid",
  "oauth.authorization_details_type_invalid",
  "oauth.authorization_details_schema_invalid",
  "oauth.authorization_details_schema_unsupported",
  "oauth.authorization_details_display_invalid",
  "notification.template_invalid",
  "notification.template_variable_unknown",
  "notification.template_variable_required",
  "notification.sender_invalid",
]);

/** What to tell a person about a failure, in their language. */
export function describe(failure: Failure, text: Messages): string {
  if (failure.status === 0) {
    return text.unreachable;
  }
  switch (failure.code) {
    case "admin.forbidden":
      return text.forbidden;
    case "console.step_up_required":
    case "console.reauthentication_required":
      return text.stepUpNotDone;
    case "console.step_up_unreachable":
      return text.stepUpUnreachable;
    case "console.enrollment_required":
      return text.enrollmentTitle;
    case "identity.identifier_taken":
      return text.identifierTaken;
    case "identity.email_invalid":
      return text.emailInvalid;
    case "identity.user_not_found":
      return text.userNotFound;
    case "identity.invalid_transition":
      return text.notActive;
    case "federation.provider_not_found":
      return text.providerNotFound;
    case "federation.alias_taken":
      return text.aliasTaken;
    case "federation.too_many_providers":
      return text.tooManyProviders;
    case "federation.not_configured":
      return text.providersNotConfigured;
    case "federation.provider_modified_concurrently":
      return text.modifiedConcurrently;
    case "request.precondition_failed":
      return text.changedSinceOpened;
    case "request.change_in_progress":
      return text.changeInProgress;
    case "oauth.application_modified_concurrently":
    case "oauth.client_modified_concurrently":
    case "oauth.resource_server_modified_concurrently":
      return text.changedConcurrently;
    case "oauth.application_not_found":
      return text.applicationNotFound;
    case "oauth.client_not_found":
      return text.clientNotFound;
    case "oauth.too_many_applications":
      return text.tooManyApplications;
    case "oauth.too_many_clients":
      return text.tooManyClients;
    case "oauth.audience_taken":
      return text.audienceTaken;
    case "oauth.client_key_taken":
      return text.keyTaken;
    case "oauth.client_too_many_keys":
      return text.tooManyKeys;
    case "identity.group_not_found":
      return text.groupNotFound;
    case "identity.group_name_taken":
      return text.groupNameTaken;
    case "identity.group_cycle":
      return text.groupCycle;
    case "identity.group_nesting_too_deep":
      return text.groupNestingTooDeep;
    case "identity.group_modified_concurrently":
    case "identity.organization_modified_concurrently":
      return text.changedConcurrently;
    case "identity.organization_not_found":
      return text.organizationNotFound;
    case "identity.unit_not_found":
      return text.unitNotFound;
    case "identity.membership_not_found":
      return text.membershipNotFound;
    case "identity.invitation_invalid":
      return text.invitationInvalid;
    case "identity.organization_name_taken":
      return text.organizationNameTaken;
    case "identity.unit_name_taken":
      return text.unitNameTaken;
    case "identity.unit_cycle":
      return text.unitCycle;
    case "identity.unit_tree_too_deep":
      return text.unitTreeTooDeep;
    case "identity.unit_not_empty":
      return text.unitNotEmpty;
    case "identity.workload_not_found":
      return text.workloadNotFound;
    case "identity.user_modified_concurrently":
    case "webhooks.endpoint_changed":
      return text.changedConcurrently;
    case "credential.api_key_not_found":
      return text.apiKeyNotFound;
    case "credential.too_many_api_keys":
      return text.tooManyApiKeys;
    case "credential.api_key_not_rotatable":
      return text.apiKeyNotRotatable;
    case "webhooks.endpoint_not_found":
      return text.endpointNotFound;
    case "webhooks.delivery_not_found":
      return text.deliveryNotFound;
    case "webhooks.too_many_endpoints":
      return text.tooManyEndpoints;
    case "webhooks.delivery_not_set_aside":
      return text.deliveryNotSetAside;
    case "webhooks.not_configured":
      return text.webhooksNotConfigured;
    case "keys.trust_domain_not_found":
      return text.trustDomainNotFound;
    case "keys.trust_domain_name_taken":
      return text.trustDomainNameTaken;
    case "keys.too_many_trust_domains":
      return text.tooManyTrustDomains;
    case "keys.trust_domain_changed":
      return text.changedConcurrently;
    case "oauth.client_spiffe_id_taken":
      return text.spiffeIdTaken;
    case "oauth.client_linkerd_identity_taken":
      return text.linkerdIdentityTaken;
    case "tenant.posture_finding_not_found":
      return text.postureFindingNotFound;
    case "tenant.posture_acceptance_not_found":
      return text.postureAcceptanceNotFound;
    case "tenant.posture_acceptances_too_many":
      return text.postureAcceptancesTooMany;
    case "federation.routing_rule_invalid":
      // The server names the part or the alias; without it, the sentence of every rule of a part.
      return failure.detail === null
        ? (text.valueInvalid[failure.code] ?? text.somethingWrong)
        : text.routingRuleRefused(failure.detail);
    case "federation.precedence_invalid":
      // The server names the field; without it, the sentence of the whole precedence.
      return failure.detail === null
        ? (text.valueInvalid[failure.code] ?? text.somethingWrong)
        : text.precedenceRefused(failure.detail);
    case "federation.group_mappings_invalid":
      // The server names the mapping by its place from 1; without it, the sentence of every mapping.
      return failure.detail === null || !/^\d+$/.test(failure.detail)
        ? (text.valueInvalid[failure.code] ?? text.somethingWrong)
        : text.groupMappingRefused(failure.detail);
    case "oauth.client_security_profile_unkept":
      // The server names the rule; without it, the sentence that says one is broken.
      return failure.detail === null
        ? (text.valueInvalid[failure.code] ?? text.somethingWrong)
        : text.securityProfileUnkept(failure.detail);
    default:
      if (failure.code !== null && failure.detail !== null && NAMES_ITS_REASON.has(failure.code)) {
        return text.serverReason(text.valueInvalid[failure.code] ?? text.somethingWrong, failure.detail);
      }
      if (failure.code !== null && text.valueInvalid[failure.code] !== undefined) {
        return text.valueInvalid[failure.code] ?? text.somethingWrong;
      }
      return failure.requestId === null
        ? text.somethingWrong
        : `${text.somethingWrong} ${text.requestIdentifier(failure.requestId)}`;
  }
}

/** A moment, as a person of this language reads it. */
export function moment(written: string, text: Messages): string {
  const date = new Date(written);
  return Number.isNaN(date.getTime())
    ? written
    : new Intl.DateTimeFormat(text.locale, { dateStyle: "medium", timeStyle: "short" }).format(date);
}

/** The name of a status, a role or anything else the server names, or the name itself when unknown. */
export function named(names: Record<string, string>, name: string): string {
  return names[name] ?? name;
}

/** How long something lives, in the largest whole unit that fits. */
export function lifetime(seconds: number, text: Messages): string {
  if (seconds % 86400 === 0) {
    return text.days(seconds / 86400);
  }
  if (seconds % 3600 === 0) {
    return text.hours(seconds / 3600);
  }
  return text.minutes(Math.round(seconds / 60));
}
