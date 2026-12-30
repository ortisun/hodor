# Authorization

Authorization answers whether a subject may perform an action on a resource. An application can ask whether Ana may approve invoice 42, or whether the reporting service may read a document. Hodor evaluates the question for the application's resource server and records the result.

This guide is for tenant administrators and application teams that define and operate those rules.

## The authorization model

Every decision belongs to one resource server, identified by its audience. The request names four parts.

| Part | Example | Meaning |
|---|---|---|
| Subject | user Ana, client `billing-worker`, group `finance` | Who wants to act |
| Resource | invoice `42` | What is affected |
| Action | `approve` | What the subject wants to do |
| Context | amount, time, network or application | Facts available only for this request |

The resource server is bound to one engine.

- The native engine evaluates permissions, roles, conditions and access control list entries held in Hodor.
- The Open Policy Agent engine sends a structured input document to the configured instance and reads the `decision` rule from the published policy bundle.

An unavailable, timed-out, stale, undefined or malformed engine result is indeterminate. Applications and proxies should treat that result as a denial.

## Set up a resource server

1. Declare permissions such as `invoice:read` and `invoice:approve`.
2. Define roles that collect those permissions. Add a condition only when the decision needs attributes or request context.
3. Bind the resource server to the native engine or Open Policy Agent.
4. Give roles to users, groups or clients at the intended scope.
5. Add an access control list entry when one subject needs access to one resource.
6. Call the Authorization API with a credential scoped to `authz:evaluate`.
7. Review the decision record to confirm the engine, reason, matched policy and policy version.

Start with [define roles and permissions](define-roles-and-permissions.md), then [give a role](give-a-role.md).

## Task guides

- [Define roles and permissions](define-roles-and-permissions.md)
- [Give a role](give-a-role.md)
- [Grant access to one resource](grant-access-to-one-resource.md)
- [Draft and test an Open Policy Agent policy](draft-and-test-a-policy.md)
- [Read the record of decisions](read-the-record-of-decisions.md)

The complete request and answer contracts are in [the Authorization API](../../api/api-spec.md#authorization-api).

## Features of authorization

**Permissions owned by a resource server**
:   A permission has a stable `resource:action` name. Roles of that resource server may contain it.

**Role composition and conditions**
:   A role can include other roles and carry Common Expression Language conditions. Hodor checks cycles and invalid conditions before accepting the definition.

**Scoped assignments**
:   A role can apply to the tenant, one application or one organization. Assignments may also have a start and end time.

**Group membership**
:   A user inherits roles held by their groups. Nested membership is resolved by Hodor under the tenant's limits.

**Per-resource access**
:   An access control list entry grants one permission on one resource identifier to a user, client or group.

**Versioned Rego policies**
:   Hodor checks, tests and simulates a draft before publication. The command-line tool signs the bundle. Open Policy Agent pulls and verifies it before evaluation.

**Decision provenance**
:   An answer identifies the engine, policy version, reason and decision record. Explain access can also reveal matched policies or a simulation trace.

**Fail-closed integration**
:   `hodor-ext-authz` converts an Envoy authorization check into an Authorization API call. Every invalid token, missing mapping, indeterminate decision and dependency failure is denied.

## Native engine or Open Policy Agent

| Choose | Best fit | Operational requirement |
|---|---|---|
| Native engine | Roles, group access, resource lists and conditions over known attributes | Define permissions, roles and assignments in Hodor |
| Open Policy Agent | Organization-specific Rego, complex data relationships or policy managed as a versioned artifact | Run a protected OPA instance, publish signed bundles and monitor revision lag |

Use one engine per resource server. Bindings make the choice explicit and set the evaluation time limit.

## Operational checklist

- Use stable permission names because clients, roles and audit records refer to them.
- Keep roles understandable. Prefer several focused roles over a single role that mixes unrelated duties.
- Scope assignments narrowly and set validity windows for temporary access.
- Test denials, unavailable engines and timeouts along with allowed requests.
- Keep the decision log long enough for investigations while respecting the tenant's privacy requirements.
- Mask sensitive request fields before recording Open Policy Agent inputs.
- Monitor OPA bundle health and revision. Hodor rejects a stale revision after the allowed lag.

## What remains outside the console

Publishing and rolling back an Open Policy Agent policy version require `hodor-cli`. The signing key stays outside `hodor-server`, so the console shows the command for a tested version and does not publish it itself. See [Decision 0118](../../decisions/0118-the-console-catalog-of-operations.md).

## Related

- [Applications](../applications/README.md)
- [Authorization architecture](../../architecture/authorization.md)
- [Authorization context](../../architecture/contexts/authorization.md)
- [Roles and permissions in the administration interface](../../api/admin-api.md#roles-and-their-permissions)
- [Service-mesh integration](../../operations/service-mesh.md)
