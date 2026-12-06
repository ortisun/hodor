// The copy of the security posture screen in English, spread into `en.ts`.
// The posture's words for "Read again" are the policies' (`en-policies.ts`).

export const enPosture = {
  postureLead: "Whether the tenant is configured safely and whether anything is wrong right now, as the server computes it.",
  postureScoreTitle: "Score",
  postureScoreOf: (score: number) => `Score ${score} of 100`,
  postureOutOf: "of 100",
  postureComputed: (when: string) => `Computed ${when}`,
  postureTrend: "Over 30 days",
  postureTrendSummary: (first: number, day: string, last: number) => `${first} on ${day}, ${last} today`,
  postureTrendOnlyToday: (score: number) => `${score} today, the only day with a score so far`,
  postureCounts: "Findings that count in the score, by severity, and findings accepted",
  severities: { high: "High", medium: "Medium", low: "Low" } as Record<string, string>,
  findingsAccepted: "Accepted",
  findingsTitle: "Findings",
  noFindings: "No findings",
  noFindingsHint: "Every check passes. A finding appears here as soon as a check finds something.",
  postureChecks: {
    administrator_without_phishing_resistant_factor: "Administrator without a security key or a passkey",
    break_glass_account_used: "Break-glass account used",
    fewer_than_two_break_glass_accounts: "Fewer than two break-glass accounts",
    binding_fails_open: "Resource server allowed when its engine fails",
    client_marked_for_browser_access_tokens: "Client marked for access tokens through the browser",
    administrator_role_unused: "Administrator role unused for 30 days",
    signing_key_past_rotation: "Signing key past its rotation date",
    retired_signing_key_still_published: "Replaced signing key still published",
    client_weakened_setting: "Client with a weakened setting",
    registration_without_pkce: "Client registration lets confidential clients go without PKCE",
    identity_provider_trusts_email: "Identity provider taken at its word for every address",
    domain_verification_failing: "Verified domain whose record is no longer found or cannot be looked up",
    flow_method_turned_off: "Sign-in flow in force names a method the tenant turned off",
    password_policy_below_baseline: "Password policy below the baseline",
    client_secret_expiring: "Client secret expiring within 14 days",
    session_lifetime_above_baseline: "Session lifetimes above the baseline",
  } as Record<string, string>,
  postureFixes: {
    administrator_without_phishing_resistant_factor:
      "Have the person add a security key or a passkey on their account's security page, or take their role away.",
    break_glass_account_used:
      "Find out who used it, change its credentials, seal them again and mark the account again.",
    fewer_than_two_break_glass_accounts: "Mark two persons as break-glass accounts.",
    binding_fails_open:
      "Empty the actions that are allowed when the engine fails from the resource server's binding, or mark it sensitive.",
    client_marked_for_browser_access_tokens:
      "Remove the client's mark for access tokens through the browser once the application uses the code flow.",
    administrator_role_unused: "Take the role away from the person; give it back when they need it.",
    signing_key_past_rotation:
      "Check that the worker runs and rotates keys; rotate the signing key by hand meanwhile.",
    retired_signing_key_still_published:
      "Check that the worker runs and rotates keys; rotate the signing key by hand meanwhile.",
    client_weakened_setting:
      "Require PKCE for the client, or shorten its refresh token lifetime to 90 days or less.",
    registration_without_pkce:
      "Turn off confidential clients without PKCE in the client registration policy, unless the tenant runs the conformance suite.",
    identity_provider_trusts_email:
      "Stop taking every address the provider gives as vouched for, unless it vouches for every one.",
    domain_verification_failing:
      "Publish the domain's TXT record again and verify the domain, or release it if the tenant no longer uses it. If the lookup failed, ask the operator to check the resolver: the domain keeps its verification meanwhile.",
    flow_method_turned_off:
      "Turn the method on again, or publish a version of the sign-in flow without it.",
    password_policy_below_baseline:
      "Raise the minimum length to 12 and reject passwords found in breach lists.",
    client_secret_expiring: "Give the client a new secret and put it in the application before the old one expires.",
    session_lifetime_above_baseline: "Lower the session policy's idle limit to 30 minutes and its lifetime to 12 hours.",
  } as Record<string, string>,
  postureFixLabel: "What to do",
  postureObjects: {
    user: "Person",
    client: "Client",
    key: "Signing key",
    identity_provider: "Identity provider",
    resource_server: "Resource server",
    flow_version: "Version of the sign-in flow",
    tenant: "Tenant",
  } as Record<string, string>,
  findingSince: (when: string) => `Since ${when}`,
  findingSetBy: "Set by",
  findingAcceptedUntil: (when: string) => `Accepted until ${when}`,
  findingAcceptedBy: "Accepted by",
  acceptRisk: "Accept the risk",
  acceptRiskTitle: (check: string) => `Accept the risk: ${check}`,
  acceptReasonLabel: "Reason",
  acceptReasonHint: "Why the tenant accepts this risk, 1 to 500 characters. It is kept in the audit log.",
  acceptReasonTooLong: "The reason is at most 500 characters.",
  acceptDaysLabel: "Days",
  acceptDaysHint: "How long the acceptance lasts, 1 to 90 days.",
  acceptDaysInvalid: "Give a whole number of days from 1 to 90.",
  acceptConsequence: (period: string) =>
    `The finding stops counting in the score for ${period}, and counts again after. It stays listed, dimmed, with your reason.`,
  findingAccepted: "The finding is accepted as a known risk.",
  withdrawAcceptance: "Withdraw",
  withdrawAcceptanceTitle: (check: string) => `Withdraw the acceptance: ${check}`,
  withdrawAcceptanceLead: "The finding counts in the score again at once.",
  acceptanceWithdrawn: "The acceptance is withdrawn.",
  postureFindingNotFound: "This finding is no longer in the posture: what it named no longer holds.",
  postureAcceptanceNotFound: "This acceptance no longer exists.",
  postureAcceptancesTooMany: "This tenant already keeps 500 acceptances, the most it may.",
  signalsTitle: "Last 24 hours",
  signalsLead: "Hour by hour, the current hour last.",
  postureSignals: {
    sign_ins_succeeded: "Sign-ins that succeeded",
    sign_ins_failed: "Sign-ins that failed",
    lockouts: "Lockouts",
    step_ups: "Step-ups",
    refresh_token_reuse: "Refresh tokens used twice",
    authorization_denials: "Authorization denials",
  } as Record<string, string>,
  signalHours: (highest: number, current: number) =>
    `Hour by hour: at most ${highest} in one hour, ${current} in the current hour`,
  failureRate: (rate: string) => `${rate} of sign-ins failed`,
  changesTitle: "Recent administrative changes",
  noChanges: "No administrative change yet",
  noChangesHint: "Changes that people and workloads make appear here.",
  openRecord: "Open the record",
  recordNotFound: (sequence: string) => `The audit log no longer has record ${sequence}.`,
};

/** Why the server refused a value of the posture screen, by the code it answered. */
export const enPostureInvalid: Record<string, string> = {
  "tenant.posture_acceptance_invalid": "The reason is 1 to 500 characters, and the days 1 to 90.",
};
