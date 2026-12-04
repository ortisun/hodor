# Authorization

Authorization decides what a person, a service or an application may do in your own interfaces: whether Ana may approve invoice 42, whether the reporting service may read documents. You describe it in Hodor, for each of your resource servers, with permissions, roles and access control lists, or with a policy of your own for Open Policy Agent; your applications ask Hodor for a decision, and Hodor records what it decided. This guide is for the administrator who sets up what a tenant's resource servers allow.

**Topics**

- [Define roles and permissions](define-roles-and-permissions.md)
- [Give a role](give-a-role.md)
- [Grant access to one resource](grant-access-to-one-resource.md)
- [Draft and test a policy](draft-and-test-a-policy.md)
- [Read the record of decisions](read-the-record-of-decisions.md)

This guide has no "how it works" or concepts page of its own yet: what a permission, a role, an assignment, a binding and a policy version are, and how the engines decide, is specified in [the authorization context](../../architecture/contexts/authorization.md), which these pages link to.

## Features of authorization

**Permissions and roles for each resource server**
:   A resource server, the interface that accepts an application's tokens, declares its permissions, written `resource:action` such as `invoice:approve`, and roles that hold them, include other roles, and carry conditions in Common Expression Language. [Define roles and permissions](define-roles-and-permissions.md)

**Roles given to people, clients and groups**
:   A role is given to a user, a client or a group, for the whole tenant, one application or one organization, and optionally from and until a time. A role given to a group is held by everyone in it. [Give a role](give-a-role.md)

**Access to one resource**
:   An entry of an access control list lets a user, a client or a group do what one permission says to one resource, such as reading the document `d-42`, without a role. [Grant access to one resource](grant-access-to-one-resource.md)

**Two engines**
:   Each resource server is bound to the native engine, which answers from roles and access control lists, or to Open Policy Agent, which answers from a policy written in Rego; the binding also says how long the engine may take and which actions are allowed when it fails. [Bind a resource server to an engine](define-roles-and-permissions.md#to-bind-a-resource-server-to-an-engine)

**Policy versions, checked before they reach an instance**
:   A policy for Open Policy Agent is drafted as a version, checked and tested by Hodor's worker, simulated against requests you write, and only then published, as a signed bundle. [Draft and test a policy](draft-and-test-a-policy.md)

**A record of every decision**
:   Every decision an application asks for is recorded, with its input masked as the tenant says, and kept for the tenant's time. [Read the record of decisions](read-the-record-of-decisions.md)

**Three ways to manage it**
:   The administration console, the administration interface and `hodor-cli authorization` and `hodor-cli policy` manage all of it, except publishing a policy version, which only the command line does.

## Common uses

- Let accountants approve invoices up to a limit, and their managers above it, with a role and a condition.
- Give everyone in the group `finance` the role `reader` of the billing interface.
- Share one document with one group, without giving a role over every document.
- Decide with a policy of your own in Rego, tried against made-up requests before it answers real ones.
- Find out why someone was refused, from the record of decisions.

## What is not built yet

- Publishing and rolling back a policy version from the console are not planned: the key that signs bundles is never on the server, so only `hodor-cli policy publish` and `rollback` publish ([Decision 0118](../../decisions/0118-the-console-catalog-of-operations.md)). The console shows the command for a tested version.
- Asking for decisions is done by applications through the Authorization API, which [the authorization context](../../architecture/contexts/authorization.md#the-authorization-api) describes; its guide is to come.

## How to start

Read [the authorization context](../../architecture/contexts/authorization.md), then [define roles and permissions](define-roles-and-permissions.md) for a resource server and [give a role](give-a-role.md).

## Related

- [Applications](../applications/README.md): a resource server belongs to an application
- [The admin console](../../architecture/admin-console.md)
- [The administration interface: roles and their permissions](../../api/admin-api.md#roles-and-their-permissions)
