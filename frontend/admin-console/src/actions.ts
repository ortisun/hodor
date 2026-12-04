// The action catalog: every action of the console that changes something,
// with its level on the dangerous action ladder and the permission it
// needs. The level is decided here, once, and the confirmation an action
// gets follows from it (docs/design/design-system.md, section 6.2). An
// action of level 2 and above names the operations of the console
// interface it sends: each needs a sign-in of the last five minutes, which
// the server checks, and a test of the server holds them to its table
// (docs/architecture/admin-console.md, "Recent authentication").

import type { Permission } from "./client";

export type Level = 0 | 1 | 2 | 3 | 4;

export interface Action {
  level: Level;
  permission: Permission;
  /** The operations sent, as "METHOD /path", for actions of level 2 and above. */
  operations?: readonly string[];
}

export const ACTIONS = {
  /** A form is its own confirmation. */
  createUser: { level: 0, permission: "users:write" },
  /** One device signs in again. */
  endSession: { level: 1, permission: "sessions:revoke" },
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
      "DELETE /users/{user_id}/factors/keys/{key_id}",
      "DELETE /users/{user_id}/factors/recovery-codes",
    ],
  },
  /** People with an account at the provider can sign in, and may be created. */
  addProvider: { level: 1, permission: "identity-providers:write" },
  /** Changes who the provider lets in, or whether they are created. */
  changeProvider: { level: 1, permission: "identity-providers:write" },
  /** Sign-ins use the new secret at once. */
  replaceClientSecret: { level: 1, permission: "identity-providers:write" },
  /** The provider is offered on the sign-in page again. */
  enableProvider: { level: 1, permission: "identity-providers:write" },
  /** Nobody signs in through the provider until it is enabled again. */
  disableProvider: {
    level: 2,
    permission: "identity-providers:write",
    operations: [
      "POST /identity-providers/{provider_id}:disable",
    ],
  },
  /** A first-party application's people are not asked for consent. */
  addApplication: { level: 1, permission: "applications:write" },
  /** Changes its name, or whether people are asked for consent. */
  changeApplication: { level: 1, permission: "applications:write" },
  /** Its clients get tokens again. */
  enableApplication: { level: 1, permission: "applications:write" },
  /** None of its clients gets a token until it is enabled again. */
  disableApplication: {
    level: 2,
    permission: "applications:write",
    operations: [
      "POST /applications/{application_id}:disable",
    ],
  },
  /** A client can ask for tokens; one with a secret gets it, shown once. */
  addClient: { level: 1, permission: "applications:write" },
  /** Changes where people are sent back to, what it may ask for and how it proves itself. */
  changeClient: { level: 1, permission: "applications:write" },
  /** Registers or changes the interface that accepts its tokens. */
  changeResourceServer: { level: 1, permission: "applications:write" },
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
  addKey: { level: 1, permission: "applications:write" },
  /** Assertions signed with the key are refused from now on. */
  removeKey: { level: 1, permission: "applications:write" },
  /** It gets tokens again. */
  enableClient: { level: 1, permission: "applications:write" },
  /** It gets no token until it is enabled again. */
  disableClient: {
    level: 2,
    permission: "applications:write",
    operations: [
      "POST /clients/{client_id}:disable",
    ],
  },
  /** Changes what the role allows, and so what everyone holding it may do. */
  defineRole: { level: 1, permission: "roles:write" },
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
  createGroup: { level: 0, permission: "groups:write" },
  /** Its name and description change; whatever was given to it stays given. */
  changeGroup: { level: 1, permission: "groups:write" },
  /** Every member is taken out of it, and it is taken out of every group it was in. */
  deleteGroup: { level: 2, permission: "groups:write", operations: ["DELETE /groups/{group_id}"] },
  /** The member is in the group, and so are the members of a group added. */
  addGroupMember: { level: 1, permission: "groups:write" },
  /** The member, and whoever is in the group through it, are no longer in it. */
  removeGroupMember: { level: 1, permission: "groups:write" },
  /** A form is its own confirmation. */
  createOrganization: { level: 0, permission: "organizations:write" },
  /** Its name and description change; whatever was given to it stays given. */
  changeOrganization: { level: 1, permission: "organizations:write" },
  /** Its units, members and pending invitations are deleted with it. */
  deleteOrganization: {
    level: 2,
    permission: "organizations:write",
    operations: [
      "DELETE /organizations/{organization_id}",
    ],
  },
  /** A form is its own confirmation. */
  createUnit: { level: 0, permission: "organizations:write" },
  /** Renames it, changes its kind, or moves it with every unit below it. */
  changeUnit: { level: 1, permission: "organizations:write" },
  /** Its members are taken out of it, and stay in the organization. */
  deleteUnit: {
    level: 2,
    permission: "organizations:write",
    operations: [
      "DELETE /organizations/{organization_id}/units/{unit_id}",
    ],
  },
  /** A user becomes a member with these units, or a member's units are replaced. */
  putOrganizationMember: { level: 1, permission: "organizations:write" },
  /** The person is no longer a member, nor in any of its units. */
  removeOrganizationMember: { level: 1, permission: "organizations:write" },
  /** A message with a link goes to the address; an earlier invitation to it stops working. */
  invite: { level: 1, permission: "organizations:write" },
  /** The link in the message stops working. */
  withdrawInvitation: { level: 1, permission: "organizations:write" },
  /** A form is its own confirmation. */
  createWorkload: { level: 0, permission: "workloads:write" },
  /** Its name and owners change; its clients, keys and roles stay as they are. */
  changeWorkload: { level: 1, permission: "workloads:write" },
  /** Its clients get tokens and its keys work again. */
  enableWorkload: { level: 1, permission: "workloads:write" },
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
  createApiKey: { level: 1, permission: "workloads:write" },
  /** A new key, shown once; the old one keeps working for seven days. */
  rotateApiKey: { level: 1, permission: "workloads:write" },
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
  registerEndpoint: { level: 1, permission: "webhooks:write" },
  /** Only events that happen from now on are sent with the new choice. */
  changeSubscriptions: { level: 1, permission: "webhooks:write" },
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
  redeliver: { level: 1, permission: "webhooks:write" },
  /** Workloads of the trust domain are trusted, as its bundle or the mesh says, from the next request. */
  addTrustDomain: { level: 1, permission: "keys:write" },
  /** The trust domain trusts what its new source says from the next request; a refusal keeps what it had. */
  replaceTrustDomain: { level: 1, permission: "keys:write" },
  /** Every workload of the trust domain is refused from the next request; its bundle goes with it. */
  removeTrustDomain: {
    level: 2,
    permission: "keys:write",
    operations: [
      "DELETE /trust-domains/{trust_domain_id}",
    ],
  },
} as const satisfies Record<string, Action>;

export type ActionName = keyof typeof ACTIONS;

/** Whether a person with these permissions may take an action. */
export function may(permissions: readonly string[], action: ActionName): boolean {
  return permissions.includes(ACTIONS[action].permission);
}
