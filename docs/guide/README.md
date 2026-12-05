# What is Hodor

Hodor is an identity provider: one server that knows who people and programs are, lets them sign in, and tells applications who they are and what they may do. A company runs one installation and gives each customer, product or environment a tenant of its own, with its own people, applications, keys and audit log, and nothing shared with any other tenant. This guide is for the people who run a tenant and the developers who connect applications to it.

![The context of Hodor: on the left, who uses it (a person, a tenant administrator, a platform operator) and what asks it (applications, workloads and agents, SCIM clients); in the middle, Hodor, the identity provider, authorization server and policy decision point; on the right, what it calls (social and enterprise identity providers and directories, Open Policy Agent, key management services, email and text messages, webhooks and security event systems)](../images/diagrams/system-context.svg)

1. People use Hodor directly. A person registers, signs in and manages their account on the tenant's hosted pages. A tenant administrator configures the tenant from the administration console or the administration interface. A platform operator installs and runs Hodor.
2. Programs ask Hodor. Applications sign people in and get tokens through OAuth 2.0 and OpenID Connect, and ask for decisions through the Authorization API. Workloads and agents get tokens of their own. SCIM clients, such as a human resources system, create and remove people.
3. Hodor calls out. It sends people to other identity providers and directories when they sign in there, asks Open Policy Agent for decisions, keeps keys in a key management service when the operator chooses one, sends email, and delivers webhooks.

The [architecture overview](../architecture/overview.md#c4-level-1-context) names every protocol on these arrows.

**Topics**

- [How Hodor works](how-hodor-works.md)
- [Applications: signing people in with OAuth 2.0 and OpenID Connect](applications/README.md)
- [Authorization: roles, permissions, access control lists and policies](authorization/README.md)
- [Tenants](tenants/README.md)
- [People and their accounts](people/README.md)
- [Identity providers: Apple, Microsoft and the others](identity-providers/README.md)
- [The audit log: searched, kept and exported](audit/README.md)
- [Administration: protecting the console, break-glass accounts, support grants and the security posture](administration/README.md)
- [Keys and certificates: signing keys and the tenant's certificate authority](keys/README.md)

## Features of Hodor

**Tenants kept apart**
:   Every tenant has its own address, issuer, keys and data, and the database itself refuses to show one tenant's rows to another. [Multi-tenancy](../architecture/multi-tenancy.md)

**Sign-in on hosted pages**
:   People register and sign in with a password, a passkey, or a code or link sent by email, on pages Hodor serves for the tenant. [The authentication context](../architecture/contexts/authentication.md)

**Multi-factor authentication and step-up**
:   A tenant can require a second factor, and an application can ask for a stronger sign-in in the middle of a session. [What a sign-in must reach](../architecture/contexts/authentication.md#what-a-sign-in-must-reach)

**Sign-in through other identity providers**
:   People sign in through an OpenID Connect provider such as GitLab, GitHub, Apple, Microsoft accounts of any organization, Facebook, LinkedIn, a SAML identity provider or an LDAP directory, and become people of the tenant. [Identity providers](identity-providers/README.md)

**An OAuth 2.0 authorization server and OpenID Provider**
:   Applications sign people in, get tokens and read who the person is, with the authorization code grant and PKCE, refresh tokens, client credentials and token exchange. [Applications](applications/README.md)

**Authorization decisions**
:   Applications ask whether someone may do something, and get an answer from roles, permissions and access control lists, or from Open Policy Agent. [Authorization](authorization/README.md)

**Workloads and agents**
:   Services and artificial intelligence agents have identities of their own, with clients, API keys and roles, and can prove who they are with the identity their service mesh gives them. [Service accounts and agents](../architecture/contexts/identity.md#service-accounts-and-agents) and [service meshes](../operations/service-mesh.md)

**Groups, organizations and SCIM**
:   People are gathered in groups and in organizations of the tenant's customers, and a directory can create and remove them through SCIM. [Groups](../architecture/contexts/identity.md#groups) and [the provisioning context](../architecture/contexts/provisioning.md)

**Keys that rotate**
:   Each tenant signs its tokens with keys of its own, which rotate on a schedule and can be kept in OpenBao. [The keys context](../architecture/contexts/keys.md)

**Webhooks**
:   Other systems learn what happens in a tenant through signed webhooks that are retried when they fail. [The webhooks context](../architecture/contexts/webhooks.md)

**An audit log that shows tampering**
:   Every change and every sign-in is recorded with its address and client, chained with SHA-256 so that a changed record is found, searched, kept for the tenant's time and exported to be verified anywhere. [The audit log](audit/README.md)

**Three ways to administer**
:   The administration console in the browser, the administration interface for programs, and `hodor-cli` for operators. [The administration interface](../api/admin-api.md) and [the admin console](../architecture/admin-console.md)

## Common uses

- Sign people in to your web sites and mobile applications with one account, and know who they are in each.
- Give each of your customers a tenant of its own, with its own people and its own sign-in page.
- Let one of your services call another with a token it gets for itself.
- Let an agent act on behalf of a person, with a token that names both.
- Ask, from your application, whether a person may approve an invoice or read a document.
- Create and remove people from your human resources system or your directory.

## Guides by capability

Each capability has a guide of its own, shaped the same way: what it is, how it works, its concepts, getting started, one page per task, its security, its limits and its troubleshooting.

| Guide | What it covers | Status |
|---|---|---|
| [Applications](applications/README.md) | Applications that sign people in with OAuth 2.0 and OpenID Connect, and services that get tokens for themselves | Available |
| [Tenants](tenants/README.md) | Creating a tenant, its address and its settings, its domains, routing people to their organization's provider, its brand, and deleting it | In part: verifying a domain, routing people by their domain, branding a tenant, deleting a tenant |
| [People and their accounts](people/README.md) | Managing a person, changing an email address, temporary passwords and the tenant's policies for people, and [custom attributes](people/give-people-custom-attributes.md); registering and signing in to come | Available in part |
| [The audit log](audit/README.md) | Searching the audit log, keeping it for the tenant's time, exporting it and verifying it without the database | Available |
| OpenID Connect | ID tokens, UserInfo, discovery, logout and the claims of a person | Coming |
| Federation | Signing in through other identity providers and directories | Coming |
| Multi-factor authentication | Second factors, passkeys, assurance levels and step-up | Coming |
| [Authorization](authorization/README.md) | Roles and permissions, giving them, access control lists, policies for Open Policy Agent and the record of decisions | In part: managing them; asking for decisions through the Authorization API to come |
| Workloads and service meshes | Service accounts, agents, token exchange and service meshes | Coming |
| [Keys and certificates](keys/README.md) | Signing keys, trust domains and the certificate authority of a tenant | In part: rotating and revoking keys, and the certificate authority |
| Webhooks and events | Webhook endpoints, their deliveries and the events of a tenant | Coming |
| [Administration](administration/README.md) | The administration console, the administration interface and `hodor-cli` | In part: how the console protects itself, break-glass accounts, support grants and the security posture |

Until a guide exists, the page of its subject in the [documentation map](../README.md) specifies it.

## How to start

1. Start Hodor on your machine and sign a person in to a tenant with the [quick-start](../operations/quick-start.md).
2. Read [how Hodor works](how-hodor-works.md) for the ideas every guide uses.
3. Connect your first application with [getting started with applications](applications/getting-started.md).

## Related

- [The architecture overview](../architecture/overview.md)
- [Installing with Docker](../operations/install-with-docker.md) and [installing on Kubernetes](../operations/install-on-kubernetes.md)
- [Progress](../product/progress.md): what is built, and what is planned
