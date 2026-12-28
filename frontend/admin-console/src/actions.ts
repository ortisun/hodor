// The action catalog: every action of the console that changes something,
// with its level on the dangerous action ladder, the permission it needs
// and the operations of the console interface it sends, as "METHOD /path"
// written as the OpenAPI document writes them. The level is decided here,
// once, and the confirmation an action gets follows from it
// (docs/design/design-system.md, section 6.2). The client sends no change
// that is not named here; a test of the console holds the catalog to the
// OpenAPI document, and a test of the server holds the operations of the
// actions of level 2 and above to its table of operations that need a
// sign-in of the last five minutes, and the others to the operations
// outside it (docs/architecture/admin-console.md, "How a screen is built",
// and Decision 0118).

import type { Permission } from "./client";

export type Level = 0 | 1 | 2 | 3 | 4;

export interface Action {
  level: Level;
  permission: Permission;
  /** The operations sent, as "METHOD /path". */
  operations: readonly string[];
}

export const ACTIONS = {
  /** A form is its own confirmation. */
  createUser: { level: 0, permission: "users:write", operations: ["POST /users"] },
  forgetBrowser: { level: 1, permission: "sessions:revoke", operations: ["DELETE /users/{user_id}/devices/{device_id}"] },
  /** One device signs in again. */
  endSession: { level: 1, permission: "sessions:revoke", operations: ["DELETE /sessions/{session_id}"] },
  /** A person can no longer sign in, and every session of theirs ends. */
  suspendUser: {
    level: 2,
    permission: "users:write",
    operations: [
      "POST /users/{user_id}:suspend",
    ],
  },
  /**
   * A person can no longer use the factor; their last one takes their
   * recovery codes with it, and under a policy that requires one they
   * cannot sign in until one is enrolled for them.
   */
  removeFactor: {
    level: 2,
    permission: "credentials:write",
    operations: [
      "DELETE /users/{user_id}/factors/authenticator-application",
      "DELETE /users/{user_id}/factors/hotp",
      "DELETE /users/{user_id}/factors/keys/{key_id}",
      "DELETE /users/{user_id}/factors/recovery-codes",
    ],
  },
  /**
   * The number is no longer a way in nor a second factor; only the person
   * adds one again, and when it was their last second factor the recovery
   * codes go too.
   */
  removePhoneNumber: {
    level: 2,
    permission: "users:write",
    operations: [
      "DELETE /users/{user_id}/phone-number",
    ],
  },
  /** People with an account at the provider can sign in, and may be created. */
  addProvider: { level: 1, permission: "identity-providers:write", operations: ["POST /identity-providers"] },
  /** Changes who the provider lets in, or whether they are created. */
  changeProvider: { level: 1, permission: "identity-providers:write", operations: ["PATCH /identity-providers/{provider_id}"] },
  /** Sign-ins use the new secret at once. */
  replaceClientSecret: { level: 1, permission: "identity-providers:write", operations: ["PUT /identity-providers/{provider_id}/client-secret"] },
  /** The provider is offered on the sign-in page again. */
  enableProvider: { level: 1, permission: "identity-providers:write", operations: ["POST /identity-providers/{provider_id}:enable"] },
  /** Nobody signs in through the provider until it is enabled again. */
  disableProvider: {
    level: 2,
    permission: "identity-providers:write",
    operations: [
      "POST /identity-providers/{provider_id}:disable",
    ],
  },
  /** A first-party application's people are not asked for consent. */
  addApplication: { level: 1, permission: "applications:write", operations: ["POST /applications"] },
  /** Changes its name, or whether people are asked for consent. */
  changeApplication: { level: 1, permission: "applications:write", operations: ["PATCH /applications/{application_id}"] },
  /** Its clients get tokens again. */
  enableApplication: { level: 1, permission: "applications:write", operations: ["POST /applications/{application_id}:enable"] },
  /** None of its clients gets a token until it is enabled again. */
  disableApplication: {
    level: 2,
    permission: "applications:write",
    operations: [
      "POST /applications/{application_id}:disable",
    ],
  },
  /** A client can ask for tokens; one with a secret gets it, shown once. */
  addClient: { level: 1, permission: "applications:write", operations: ["POST /applications/{application_id}/clients"] },
  /** Changes where people are sent back to, what it may ask for and how it proves itself. */
  changeClient: { level: 1, permission: "applications:write", operations: ["PATCH /clients/{client_id}"] },
  /** Registers or changes the interface that accepts its tokens. */
  changeResourceServer: { level: 1, permission: "applications:write", operations: ["POST /resource-servers", "PATCH /resource-servers/{resource_server_id}"] },
  /** Clients allowed the type may ask for details of it, checked against its schema. */
  registerDetailsType: {
    level: 1,
    permission: "applications:write",
    operations: ["POST /resource-servers/{resource_server_id}/authorization-details-types"],
  },
  /** Requests are checked against the new schema, and worded by the new words, from then on. */
  changeDetailsType: {
    level: 1,
    permission: "applications:write",
    operations: ["PUT /resource-servers/{resource_server_id}/authorization-details-types/{type_id}"],
  },
  /** Every client allowed the type loses it, and requests that name it are refused. */
  removeDetailsType: {
    level: 1,
    permission: "applications:write",
    operations: ["DELETE /resource-servers/{resource_server_id}/authorization-details-types/{type_id}"],
  },
  /** Changes nothing: says what the consent page would show of a sample detail. */
  checkDetailsType: {
    level: 0,
    permission: "applications:read",
    operations: ["POST /resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check"],
  },
  /** Every older secret but the newest stops at once. */
  rotateSecret: {
    level: 2,
    permission: "applications:write",
    operations: [
      "POST /clients/{client_id}/secrets",
    ],
  },
  /** Whatever still uses the secret stops getting tokens at once. */
  revokeSecret: {
    level: 2,
    permission: "applications:write",
    operations: [
      "DELETE /clients/{client_id}/secrets/{secret_id}",
    ],
  },
  /** Assertions signed with the key are accepted. */
  addKey: { level: 1, permission: "applications:write", operations: ["POST /clients/{client_id}/keys"] },
  /** Assertions signed with the key are refused from now on. */
  removeKey: { level: 1, permission: "applications:write", operations: ["DELETE /clients/{client_id}/keys/{key_id}"] },
  /** It gets tokens again. */
  enableClient: { level: 1, permission: "applications:write", operations: ["POST /clients/{client_id}:enable"] },
  /** It gets no token until it is enabled again. */
  disableClient: {
    level: 2,
    permission: "applications:write",
    operations: [
      "POST /clients/{client_id}:disable",
    ],
  },
  /** Changes what the role allows, and so what everyone holding it may do. */
  defineRole: { level: 1, permission: "roles:write", operations: ["PUT /resource-servers/{resource_server_id}/roles/{role}"] },
  /** What the role allowed them is denied from the next decision. */
  revokeRole: {
    level: 2,
    permission: "roles:write",
    operations: [
      "POST /role-assignments:revoke",
    ],
  },
  /** Every decision about the resource server is denied until it is bound again. */
  unbind: {
    level: 2,
    permission: "bindings:write",
    operations: [
      "DELETE /resource-servers/{resource_server_id}/binding",
    ],
  },
  /** A form is its own confirmation. */
  createGroup: { level: 0, permission: "groups:write", operations: ["POST /groups"] },
  /** Its name and description change; whatever was given to it stays given. */
  changeGroup: { level: 1, permission: "groups:write", operations: ["PATCH /groups/{group_id}"] },
  /** Every member is taken out of it, and it is taken out of every group it was in. */
  deleteGroup: { level: 2, permission: "groups:write", operations: ["DELETE /groups/{group_id}"] },
  /** The member is in the group, and so are the members of a group added. */
  addGroupMember: { level: 1, permission: "groups:write", operations: ["POST /groups/{group_id}/members"] },
  /** The member, and whoever is in the group through it, are no longer in it. */
  removeGroupMember: { level: 1, permission: "groups:write", operations: ["POST /groups/{group_id}/members:remove"] },
  /** A form is its own confirmation. */
  createOrganization: { level: 0, permission: "organizations:write", operations: ["POST /organizations"] },
  /** Its name and description change; whatever was given to it stays given. */
  changeOrganization: { level: 1, permission: "organizations:write", operations: ["PATCH /organizations/{organization_id}"] },
  /** Its units, members and pending invitations are deleted with it. */
  deleteOrganization: {
    level: 2,
    permission: "organizations:write",
    operations: [
      "DELETE /organizations/{organization_id}",
    ],
  },
  /** A form is its own confirmation. */
  createUnit: { level: 0, permission: "organizations:write", operations: ["POST /organizations/{organization_id}/units"] },
  /** Renames it, changes its kind, or moves it with every unit below it. */
  changeUnit: { level: 1, permission: "organizations:write", operations: ["PUT /organizations/{organization_id}/units/{unit_id}"] },
  /** Its members are taken out of it, and stay in the organization. */
  deleteUnit: {
    level: 2,
    permission: "organizations:write",
    operations: [
      "DELETE /organizations/{organization_id}/units/{unit_id}",
    ],
  },
  /** A user becomes a member with these units, or a member's units are replaced. */
  putOrganizationMember: { level: 1, permission: "organizations:write", operations: ["PUT /organizations/{organization_id}/members/{user_id}"] },
  /** The person is no longer a member, nor in any of its units. */
  removeOrganizationMember: { level: 1, permission: "organizations:write", operations: ["DELETE /organizations/{organization_id}/members/{user_id}"] },
  /** The consent page shows it beside the organization's name, from the next page a person opens. */
  setOrganizationLogo: { level: 1, permission: "organizations:write", operations: ["PUT /organizations/{organization_id}/logo"] },
  /** The consent page names the organization without a logo. */
  removeOrganizationLogo: { level: 1, permission: "organizations:write", operations: ["DELETE /organizations/{organization_id}/logo"] },
  /** A message with a link goes to the address; an earlier invitation to it stops working. */
  invite: { level: 1, permission: "organizations:write", operations: ["POST /organizations/{organization_id}/invitations"] },
  /** The link in the message stops working. */
  withdrawInvitation: { level: 1, permission: "organizations:write", operations: ["DELETE /organizations/{organization_id}/invitations/{invitation_id}"] },
  /** A form is its own confirmation. */
  createWorkload: { level: 0, permission: "workloads:write", operations: ["POST /service-accounts", "POST /agents"] },
  /** Its name and owners change; its clients, keys and roles stay as they are. */
  changeWorkload: { level: 1, permission: "workloads:write", operations: ["PATCH /service-accounts/{service_account_id}", "PATCH /agents/{agent_id}"] },
  /** Its clients get tokens and its keys work again. */
  enableWorkload: { level: 1, permission: "workloads:write", operations: ["POST /service-accounts/{service_account_id}:enable", "POST /agents/{agent_id}:enable"] },
  /** Its clients get no tokens, its tokens stop at once and its keys stop working. */
  disableWorkload: {
    level: 2,
    permission: "workloads:write",
    operations: [
      "POST /service-accounts/{service_account_id}:disable",
      "POST /agents/{agent_id}:disable",
    ],
  },
  /** Its tokens and keys are revoked, its name erased and its owners forgotten, for good. */
  deleteWorkload: {
    level: 2,
    permission: "workloads:write",
    operations: [
      "DELETE /service-accounts/{service_account_id}",
      "DELETE /agents/{agent_id}",
    ],
  },
  /** A key that acts as the workload, within its scopes; shown once. */
  createApiKey: { level: 1, permission: "workloads:write", operations: ["POST /service-accounts/{service_account_id}/api-keys", "POST /agents/{agent_id}/api-keys"] },
  /** A new key, shown once; the old one keeps working for seven days. */
  rotateApiKey: { level: 1, permission: "workloads:write", operations: ["POST /service-accounts/{service_account_id}/api-keys/{api_key_id}:rotate", "POST /agents/{agent_id}/api-keys/{api_key_id}:rotate"] },
  /** Whatever still uses the key is refused at once. */
  revokeApiKey: {
    level: 2,
    permission: "workloads:write",
    operations: [
      "DELETE /service-accounts/{service_account_id}/api-keys/{api_key_id}",
      "DELETE /agents/{agent_id}/api-keys/{api_key_id}",
    ],
  },
  /** Every event of the chosen types is sent to the address, signed with a secret shown once. */
  registerEndpoint: { level: 1, permission: "webhooks:write", operations: ["POST /webhook-endpoints"] },
  /** Only events that happen from now on are sent with the new choice. */
  changeSubscriptions: { level: 1, permission: "webhooks:write", operations: ["PUT /webhook-endpoints/{endpoint_id}/subscriptions"] },
  /** A new secret, shown once; the previous one signs for 24 hours more, then a receiver checking with it refuses everything. */
  rotateEndpointSecret: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "POST /webhook-endpoints/{endpoint_id}:rotate-secret",
    ],
  },
  /** Its secrets and every delivery, pending, delivered or set aside, go with it. */
  removeEndpoint: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "DELETE /webhook-endpoints/{endpoint_id}",
    ],
  },
  /** The endpoint receives the event again, with the same webhook-id. */
  redeliver: { level: 1, permission: "webhooks:write", operations: ["POST /webhook-deliveries/{delivery_id}:redeliver"] },
  /** Workloads of the trust domain are trusted, as its bundle or the mesh says, from the next request. */
  addTrustDomain: { level: 1, permission: "keys:write", operations: ["POST /trust-domains"] },
  /** The trust domain trusts what its new source says from the next request; a refusal keeps what it had. */
  replaceTrustDomain: { level: 1, permission: "keys:write", operations: ["PUT /trust-domains/{trust_domain_id}"] },
  /** Every workload of the trust domain is refused from the next request; its bundle goes with it. */
  removeTrustDomain: {
    level: 2,
    permission: "keys:write",
    operations: [
      "DELETE /trust-domains/{trust_domain_id}",
    ],
  },
  /** A claim is added to the client's tokens issued from then on. */
  addClaimMapper: { level: 1, permission: "applications:write", operations: ["POST /clients/{client_id}/claim-mappers"] },
  /** The claim of the client's tokens issued from then on changes. */
  changeClaimMapper: {
    level: 1,
    permission: "applications:write",
    operations: ["PUT /clients/{client_id}/claim-mappers/{claim_mapper_id}"],
  },
  /** Tokens issued from then on do not carry the claim. */
  removeClaimMapper: {
    level: 1,
    permission: "applications:write",
    operations: ["DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}"],
  },
  /** When pushing is no longer required, clients may send requests through the browser again. */
  changePushedRequests: {
    level: 2,
    permission: "applications:write",
    operations: [
      "PUT /pushed-authorization-requests",
    ],
  },
  /** When nonces are no longer required, a proof made earlier may be used until it expires. */
  changeDpop: {
    level: 2,
    permission: "applications:write",
    operations: [
      "PUT /dpop",
    ],
  },
  /** Clients' pages are given session_state and the check-session frame, or no longer. */
  changeSessionManagement: { level: 1, permission: "applications:write", operations: ["PUT /session-management"] },
  /** The life of a request, the interval and the least an approval must reach apply from then on. */
  changeBackchannelAuthentication: {
    level: 2,
    permission: "applications:write",
    operations: [
      "PUT /backchannel-authentication",
    ],
  },
  /** The ways and the policy apply to every registration from then on; open lets anyone register. */
  changeClientRegistration: {
    level: 2,
    permission: "applications:write",
    operations: [
      "PUT /client-registration",
    ],
  },
  /** A token that lets clients register, shown once. */
  makeInitialAccessToken: {
    level: 1,
    permission: "applications:write",
    operations: ["POST /client-registration/initial-access-tokens"],
  },
  /** No registration is allowed with it from then on; the clients it registered stay. */
  revokeInitialAccessToken: {
    level: 1,
    permission: "applications:write",
    operations: ["DELETE /client-registration/initial-access-tokens/{token_id}"],
  },
  /** Software statements its keys sign are trusted from then on. */
  addSoftwareStatementIssuer: {
    level: 1,
    permission: "applications:write",
    operations: ["POST /client-registration/software-statement-issuers"],
  },
  /** Its statements are refused from then on; clients registered with them stay. */
  removeSoftwareStatementIssuer: {
    level: 1,
    permission: "applications:write",
    operations: ["DELETE /client-registration/software-statement-issuers/{issuer_id}"],
  },
  /** A permission roles of the resource server may hold. */
  declarePermission: {
    level: 1,
    permission: "roles:write",
    operations: ["PUT /resource-servers/{resource_server_id}/permissions/{permission}"],
  },
  /** A role that holds it is refused it from the next decision. */
  removePermission: {
    level: 2,
    permission: "roles:write",
    operations: [
      "DELETE /resource-servers/{resource_server_id}/permissions/{permission}",
    ],
  },
  /** What it allowed everyone who holds it is denied from the next decision. */
  removeRole: {
    level: 2,
    permission: "roles:write",
    operations: [
      "DELETE /resource-servers/{resource_server_id}/roles/{role}",
    ],
  },
  /** Whoever holds it may do what it allows from the next decision; a role of hodor:admin makes an administrator. */
  giveRole: {
    level: 3,
    permission: "roles:write",
    operations: [
      "POST /role-assignments",
    ],
  },
  /** The engine that answers for the resource server, and what it allows when the engine fails. */
  bind: { level: 1, permission: "bindings:write", operations: ["PUT /resource-servers/{resource_server_id}/binding"] },
  /** A principal may do what a permission says to one resource. */
  grantAccess: {
    level: 1,
    permission: "access-entries:write",
    operations: ["POST /resource-servers/{resource_server_id}/access-entries"],
  },
  /** What the entry allowed is denied from the next decision, unless a role allows it. */
  removeAccessEntry: { level: 1, permission: "access-entries:write", operations: ["DELETE /access-entries/{entry_id}"] },
  /** A new version, a draft: nothing reaches a decision until it is published with hodor-cli. */
  draftPolicyVersion: { level: 0, permission: "policies:write", operations: ["POST /policy-versions"] },
  /** The worker checks the version, or runs its tests, on its next pass. */
  checkPolicyVersion: {
    level: 0,
    permission: "policies:write",
    operations: ["POST /policy-versions/{number}:validate", "POST /policy-versions/{number}:test"],
  },
  /** The worker evaluates the version against inputs, beside what is published. */
  simulatePolicyVersion: { level: 0, permission: "policies:write", operations: ["POST /policy-versions/{number}/simulations"] },
  /** Decisions made from then on are kept as the settings say; one not kept cannot be read later. */
  changeDecisionLog: {
    level: 2,
    permission: "decision-log:write",
    operations: [
      "PUT /decision-log",
    ],
  },
  /** The finding stops counting in the score until the acceptance ends, and counts again after. */
  acceptFinding: {
    level: 2,
    permission: "posture:write",
    operations: [
      "POST /posture/acceptances",
    ],
  },
  /** The finding counts in the score again at once. */
  withdrawAcceptance: {
    level: 1,
    permission: "posture:write",
    operations: ["DELETE /posture/acceptances/{acceptance_id}"],
  },
  /** Changes a person's display name, language or username. */
  changeUser: { level: 1, permission: "users:write", operations: ["PATCH /users/{user_id}"] },
  /** A link goes to the new address; nothing changes until the person follows it. */
  changeEmail: {
    level: 2,
    permission: "users:write",
    operations: [
      "POST /users/{user_id}:change-email",
    ],
  },
  /** Every session of the person ends, and they choose their own password at their next sign-in. */
  givePassword: {
    level: 2,
    permission: "credentials:write",
    operations: [
      "PUT /users/{user_id}/password",
    ],
  },
  /** The person may sign in again; what the suspension ended stays ended. */
  reactivateUser: { level: 1, permission: "users:write", operations: ["POST /users/{user_id}:reactivate"] },
  /** The person's identifiers, name and claims are erased, for good. */
  removeUser: {
    level: 2,
    permission: "users:write",
    operations: [
      "DELETE /users/{user_id}",
    ],
  },
  /** Replaces the person's standard claims. */
  changeClaims: { level: 1, permission: "users:write", operations: ["PUT /users/{user_id}/claims"] },
  /** Replaces the person's custom attributes. */
  changeAttributes: { level: 1, permission: "users:write", operations: ["PUT /users/{user_id}/attributes"] },
  /** Every active grant of the person for that client is revoked. */
  withdrawConsent: { level: 1, permission: "users:write", operations: ["DELETE /users/{user_id}/consents/{client_id}"] },
  /** Adds an attribute to the schema, or changes one. */
  defineAttribute: { level: 1, permission: "users:write", operations: ["PUT /custom-attributes/{name}"] },
  /** Every person's value of the attribute goes with it. */
  removeAttribute: {
    level: 2,
    permission: "users:write",
    operations: [
      "DELETE /custom-attributes/{name}",
    ],
  },
  /** Every use of the account is recorded and reported; marking again puts the count back to zero. */
  markBreakGlass: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /users/{user_id}/break-glass",
    ],
  },
  /** The next use of the account is no longer reported. */
  unmarkBreakGlass: {
    level: 2,
    permission: "users:write",
    operations: [
      "DELETE /users/{user_id}/break-glass",
    ],
  },
  /** A platform administrator reads the tenant, as asked, for the grant's minutes. */
  approveSupportGrant: {
    level: 2,
    permission: "support-grants:write",
    operations: [
      "POST /support-grants/{grant_id}:approve",
    ],
  },
  /** The grant is never in force. */
  denySupportGrant: { level: 1, permission: "support-grants:write", operations: ["POST /support-grants/{grant_id}:deny"] },
  /** The next read through the grant is refused. */
  endSupportGrant: { level: 1, permission: "support-grants:write", operations: ["POST /support-grants/{grant_id}:end"] },
  /**
   * A new key signs or decrypts from now on. Of level 3 by the design,
   * confirmed as level 2 until the step-up prefers a passkey (Decision 0120).
   */
  rotateKeySet: {
    level: 3,
    permission: "keys:write",
    operations: [
      "POST /keys/{key_set}:rotate",
    ],
  },
  /** A signing version leaves the published key set at once, and the tokens it signed stop verifying. */
  revokeKeyVersion: {
    level: 3,
    permission: "keys:write",
    operations: [
      "POST /keys/{key_set}/versions/{version_id}:revoke",
    ],
  },
  /** A root is in force at once and its trust domains become the tenant's; an intermediate waits for its certificate. */
  createCertificateAuthority: { level: 1, permission: "certificate-authority:write", operations: ["POST /certificate-authority"] },
  /** The intermediate authority is in force, and its trust domains become the tenant's. */
  installAuthorityCertificate: {
    level: 2,
    permission: "certificate-authority:write",
    operations: [
      "POST /certificate-authority:install",
    ],
  },
  /** Its trust domains go with it, and every workload its intermediates vouch for is refused. */
  removeCertificateAuthority: {
    level: 2,
    permission: "certificate-authority:write",
    operations: [
      "DELETE /certificate-authority",
    ],
  },
  /** A mesh's intermediate, signed by the tenant's authority. */
  signIntermediate: { level: 1, permission: "certificate-authority:sign", operations: ["POST /certificate-authority/intermediates"] },
  /** Every intermediate of the same key is withdrawn, and the workloads they vouch for are refused. */
  withdrawIntermediate: {
    level: 2,
    permission: "certificate-authority:write",
    operations: [
      "POST /certificate-authority/intermediates/{intermediate_id}:withdraw",
    ],
  },
  /** Every certificate it issued may authenticate a client whose subject value it holds. */
  addClientCertificateAuthority: { level: 1, permission: "applications:write", operations: ["POST /client-certificate-authorities"] },
  /** No certificate it issued authenticates a client from the next request. */
  removeClientCertificateAuthority: {
    level: 2,
    permission: "applications:write",
    operations: [
      "DELETE /client-certificate-authorities/{authority_id}",
    ],
  },
  /** Passwords given after it follow it. */
  changePasswordPolicy: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /password-policy",
    ],
  },
  /** Whether a new password found in breach lists is refused. */
  changeBreachedPasswords: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /breached-passwords",
    ],
  },
  changeSessionLimit: {
    level: 2,
    permission: "users:write",
    operations: ["PUT /session-limit"],
  },
  /** Sessions that start after it last as it says. */
  changeSessionPolicy: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /session-policy",
    ],
  },
  /** Every sign-in, those in progress included, proves a second factor or not. */
  changeSecondFactorPolicy: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /second-factor-policy",
    ],
  },
  /** Whether anyone may register. */
  changeRegistrationPolicy: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /registration-policy",
    ],
  },
  /** Whether people may sign in with a code or a link sent to their address. */
  changeEmailSignIn: { level: 1, permission: "users:write", operations: ["PUT /email-sign-in"] },
  /**
   * Whether people may add a phone number, sign in with a code texted to
   * it and use it as a second factor: a code texted signs in whoever holds
   * the phone, and every text is paid for.
   */
  changeTextMessages: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /text-messages",
    ],
  },
  /** Applies from the next request of the console, to administrators already working too. */
  changeAdministratorSessions: {
    level: 2,
    permission: "users:write",
    operations: [
      "PUT /administrator-sessions",
    ],
  },
  /** The levels applications name in `acr_values`, and which tokens name in `acr`. */
  changeAssuranceLevels: {
    level: 2,
    permission: "assurance-levels:write",
    operations: [
      "PUT /assurance-levels",
    ],
  },
  /** What a SCIM client's removal does to a person. */
  changeScimDeprovisioning: { level: 1, permission: "users:write", operations: ["PUT /scim-deprovisioning"] },
  /** The tenant's own bounds on its limited endpoints. */
  changeRequestLimits: { level: 1, permission: "applications:write", operations: ["PUT /request-limits"] },
  /** Records and sessions past it are removed at the worker's next pass, and cannot be read again. */
  changeRetention: {
    level: 2,
    permission: "audit:write",
    operations: [
      "PUT /retention",
    ],
  },
  /** The tenant's name, language, message on the sign-in page and colors, on the pages from the next one a person opens. */
  changeBranding: { level: 1, permission: "branding:write", operations: ["PUT /branding"] },
  /** The pages show it above the tenant's name, from the next page a person opens. */
  setLogo: { level: 1, permission: "branding:write", operations: ["PUT /branding/logo"] },
  /** The pages show the tenant's name without a logo. */
  removeLogo: { level: 1, permission: "branding:write", operations: ["DELETE /branding/logo"] },
  /**
   * Personal data leaves Hodor in a file. The one action that reads
   * (Decision 0120): the server asks a sign-in of the last five minutes.
   */
  exportAuditLog: {
    level: 2,
    permission: "audit:read",
    operations: [
      "GET /audit-records/export",
    ],
  },
  /** A contact removed receives no more alerts, and an alert turned off is no longer sent. */
  changeAlerts: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "PUT /alerts",
    ],
  },
  /** Every record written from now on leaves Hodor for the address; a secret of JSON lines is shown once. */
  makeAuditStream: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "POST /audit-streams",
    ],
  },
  /** The stream sends at once from its place, whatever its status. */
  retryAuditStream: { level: 1, permission: "webhooks:write", operations: ["POST /audit-streams/{audit_stream_id}:retry"] },
  /** A new secret, shown once; the previous one signs for the hours given, then a receiver checking with it refuses everything. */
  rotateAuditStreamSecret: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "POST /audit-streams/{audit_stream_id}:rotate-secret",
    ],
  },
  /** Records written after its place are no longer sent there; its secrets go with it. */
  removeAuditStream: {
    level: 2,
    permission: "webhooks:write",
    operations: [
      "DELETE /audit-streams/{audit_stream_id}",
    ],
  },
  /** The people it matches are sent where it says from their next sign-in; with Hodor's own ways off, they can no longer use them. */
  addRoutingRule: { level: 1, permission: "identity-providers:write", operations: ["POST /routing-rules"] },
  /** Replaces every part of the rule, with the same sentence as adding one. */
  replaceRoutingRule: { level: 1, permission: "identity-providers:write", operations: ["PUT /routing-rules/{rule_id}"] },
  /** The people it routed get the next rule that matches them, or the tenant's default, at their next sign-in. */
  removeRoutingRule: {
    level: 2,
    permission: "identity-providers:write",
    operations: [
      "DELETE /routing-rules/{rule_id}",
    ],
  },
  /** A claim blocks nobody: the domain's page then shows the record to publish. */
  claimDomain: { level: 0, permission: "domains:write", operations: ["POST /domains"] },
  /** Looks the record up now; what the check found is said in words. */
  verifyDomain: { level: 0, permission: "domains:write", operations: ["POST /domains/{domain_id}:verify"] },
  /** Routing on the domain stops at once, and another tenant can hold its name. */
  releaseDomain: {
    level: 3,
    permission: "domains:write",
    operations: [
      "DELETE /domains/{domain_id}",
    ],
  },
  /** A second issuer of the tenant, at the host; the host it replaces stops answering at once. */
  makeHost: {
    level: 3,
    permission: "domains:write",
    operations: [
      "PUT /host",
    ],
  },
  /** The host's issuer stops answering at once, and what was made there is no longer accepted. */
  removeHost: {
    level: 3,
    permission: "domains:write",
    operations: [
      "DELETE /host",
    ],
  },
  // Issue-191: the tenant's sign-in flow. Nothing reaches a sign-in until a version is published.
  /** A form or a button: a draft reaches no sign-in. */
  draftFlowVersion: { level: 0, permission: "flows:write", operations: ["POST /flow/versions"] },
  /** Saves a draft's whole document, with the tag of its read; it still reaches no sign-in. */
  changeFlowVersion: { level: 0, permission: "flows:write", operations: ["PUT /flow/versions/{number}"] },
  /** A draft reaches no sign-in: removing it changes none. */
  removeFlowVersion: { level: 0, permission: "flows:write", operations: ["DELETE /flow/versions/{number}"] },
  /** Changes nothing and sends nothing; naming a real person is recorded. */
  simulateFlowVersion: { level: 0, permission: "flows:write", operations: ["POST /flow/versions/{number}/simulations"] },
  /** Records what the version would decide beside every sign-in, for the days given; changes none; the version becomes final. */
  startFlowReportOnly: { level: 1, permission: "flows:write", operations: ["PUT /flow/report-only"] },
  /** Stops recording; what was recorded is kept 30 days. */
  endFlowReportOnly: { level: 1, permission: "flows:write", operations: ["DELETE /flow/report-only"] },
  /** Every sign-in that starts from then on runs the version. */
  publishFlowVersion: {
    level: 3,
    permission: "flows:write",
    operations: [
      "POST /flow/versions/{number}:publish",
    ],
  },
  /** The version named is in force again for every sign-in that starts from then on. */
  rollBackFlow: {
    level: 2,
    permission: "flows:write",
    operations: [
      "POST /flow:rollback",
    ],
  },
  /** Saves the tenant's words for a template in a language: the next message of it is written with them. */
  saveMessageTemplate: { level: 1, permission: "messages:write", operations: ["PUT /message-templates/{template}/{language}"] },
  /** The template is sent in that language as Hodor writes it. */
  removeMessageTemplate: { level: 1, permission: "messages:write", operations: ["DELETE /message-templates/{template}/{language}"] },
  /** Writes a version with sample values; nothing is saved. A step of writing, so it needs the same permission. */
  previewMessageTemplate: {
    level: 1,
    permission: "messages:write",
    operations: ["POST /message-templates/{template}/{language}:preview"],
  },
  /** The tenant's messages go from the address while its domain stays verified. */
  setMessageSender: { level: 1, permission: "messages:write", operations: ["PUT /message-sender"] },
  /** The tenant's messages go from the installation's address. */
  removeMessageSender: { level: 1, permission: "messages:write", operations: ["DELETE /message-sender"] },
} as const satisfies Record<string, Action>;

export type ActionName = keyof typeof ACTIONS;

/** Whether a person with these permissions may take an action. */
export function may(permissions: readonly string[], action: ActionName): boolean {
  return permissions.includes(ACTIONS[action].permission);
}
