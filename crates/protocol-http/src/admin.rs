//! The administration interface: users, sessions, the audit log, identity
//! providers and keys of a tenant, for the people who run it.
//!
//! The same routes are served twice. The administration interface, for
//! programs, knows who is asking by an access token; the console
//! interface, for the admin console, by the person's session. The
//! handlers and the table of permissions are the same for both.
//!
//! Specified in `docs/api/admin-api.md` and `docs/api/console-interface.md`.
//! Applications, clients and resource servers are in [`applications`].
//! Every request is checked before
//! anything else: the access token, whether its user may sign in, and
//! whether the user holds a role with the permission the route needs. A
//! request that is refused learns nothing about what it asked for, which
//! is why bodies and queries are read only after the check.

use crate::address::RequestAddress;
use crate::claims::ClaimsBody;
use crate::interaction::{
    CSRF_HEADER, SESSION_COOKIE, SIGN_IN_COOKIE_SECONDS, cookie, csrf_token, refuse_other_origins,
    same, set_cookie, sign_in_cookie,
};
use crate::problem::Problem;
use crate::request::ClientAddress;
use crate::tenant::TenantSlug;
use axum::body::Bytes;
use axum::extract::{RawPathParams, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router, middleware};
use hodor_audit::api::AuditService;
use hodor_authentication::api::{
    AuthenticationService, FactorService, RECENT_SIGN_IN, StepUp, StepUpRequest, signed_in_recently,
};
use hodor_authorization::api::{AuthorizationService, DecisionLog, Permission};
use hodor_credential::api::{AccessTokenService, ApiKeyService, looks_like_api_key};
use hodor_federation::api::{
    AppleSettings, ChangeProvider, ClaimAttributes, CreateProvider, DirectorySettings,
    DisablePolicy, FederationService, GroupMapping, IdentityProvider, MicrosoftSettings,
    Precedences, ProviderId, ProviderKind, ProviderSettings, ProviderStatus, SamlSettings,
    callback_address, callback_address_under, form_post_address, form_post_address_under,
    precedences_from, saml_metadata_address,
};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, User, UserKind};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Cursor, Digest, DomainError, Page, PageRequest, Secret,
    TenantContext, UserId,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, KeyUse, KeyVersion, KeyVersionId, RotationPolicy};
use hodor_oauth::api::{ApplicationService, ClientId, ConsentActor, ConsentService};
use hodor_session::api::{
    AdministratorRequirement, AdministratorSession, AdministratorSessionService, Assurance,
    ClientInfo, Session, SessionId, SessionService,
};
use hodor_tenant::api::{
    AssuranceLevel, AssuranceLevels, AssuranceRequirement, BackchannelAuthenticationPolicy,
    BreachedUnreachable, Deprovisioning, DpopPolicy, EmailSignInPolicy, PasswordPolicy,
    PushedRequestPolicy, SessionManagementPolicy, TenantService, TextMessagePolicy,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

mod access_lists;
mod alerts;
mod applications;
mod assertion_issuers;
mod attributes;
mod audit;
mod audit_streams;
mod authorization;
mod authorization_details_types;
mod branding;
mod break_glass;
mod certificate_authority;
mod claim_mappers;
mod client_certificate_authorities;
mod client_registration;
mod conventions;
mod decisions;
mod domains;
mod factors;
mod flow;
mod groups;
mod host;
mod messages;
mod organizations;
mod people;
mod posture;
mod request_limits;
mod retention;
mod routing;
mod support_grants;
mod tenants;
mod trust_domains;
mod webhooks;
mod workloads;

pub use certificate_authority::CERTIFICATE_AUTHORITY_AUDIENCE;
pub use messages::PREVIEW_CONTENT_SECURITY_POLICY;
pub use posture::record_posture;

/// The OpenAPI document of the interface, as served at `/openapi.json`.
pub const ADMIN_OPENAPI: &str = include_str!("../openapi/admin-v1.json");

/// Every operation of the interface with the permission it needs: method,
/// path as written in the OpenAPI document, permission. A test holds this
/// table and the document together, and every handler looks its
/// permission up here.
pub const ADMIN_OPERATIONS: &[(&str, &str, Permission)] = &[
    ("POST", "/users", Permission::UsersWrite),
    ("GET", "/users", Permission::UsersRead),
    ("GET", "/users/{user_id}", Permission::UsersRead),
    ("PATCH", "/users/{user_id}", Permission::UsersWrite),
    ("DELETE", "/users/{user_id}", Permission::UsersWrite),
    ("POST", "/users/{user_id}:suspend", Permission::UsersWrite),
    (
        "POST",
        "/users/{user_id}:reactivate",
        Permission::UsersWrite,
    ),
    (
        "POST",
        "/users/{user_id}:change-email",
        Permission::UsersWrite,
    ),
    (
        "PUT",
        "/users/{user_id}/password",
        Permission::CredentialsWrite,
    ),
    ("PUT", "/users/{user_id}/claims", Permission::UsersWrite),
    ("PUT", "/users/{user_id}/attributes", Permission::UsersWrite),
    ("GET", "/custom-attributes", Permission::UsersRead),
    ("GET", "/custom-attributes/{name}", Permission::UsersRead),
    ("PUT", "/custom-attributes/{name}", Permission::UsersWrite),
    (
        "DELETE",
        "/custom-attributes/{name}",
        Permission::UsersWrite,
    ),
    ("GET", "/users/{user_id}/devices", Permission::SessionsRead),
    (
        "DELETE",
        "/users/{user_id}/devices/{device_id}",
        Permission::SessionsRevoke,
    ),
    ("GET", "/users/{user_id}/sign-ins", Permission::SessionsRead),
    ("GET", "/users/{user_id}/sessions", Permission::SessionsRead),
    ("GET", "/users/{user_id}/export", Permission::UsersExport),
    ("GET", "/users/{user_id}/consents", Permission::UsersRead),
    (
        "DELETE",
        "/users/{user_id}/consents/{client_id}",
        Permission::UsersWrite,
    ),
    (
        "GET",
        "/users/{user_id}/factors",
        Permission::CredentialsRead,
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/authenticator-application",
        Permission::CredentialsWrite,
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/hotp",
        Permission::CredentialsWrite,
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/keys/{key_id}",
        Permission::CredentialsWrite,
    ),
    (
        "DELETE",
        "/users/{user_id}/phone-number",
        Permission::UsersWrite,
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/recovery-codes",
        Permission::CredentialsWrite,
    ),
    (
        "DELETE",
        "/sessions/{session_id}",
        Permission::SessionsRevoke,
    ),
    ("GET", "/audit-records", Permission::AuditRead),
    ("GET", "/audit-records/export", Permission::AuditRead),
    ("GET", "/audit-chain", Permission::AuditRead),
    ("GET", "/retention", Permission::AuditRead),
    ("PUT", "/retention", Permission::AuditWrite),
    ("GET", "/posture", Permission::AuditRead),
    ("GET", "/posture/findings", Permission::AuditRead),
    ("GET", "/posture/signals", Permission::AuditRead),
    ("GET", "/posture/changes", Permission::AuditRead),
    ("GET", "/posture/acceptances", Permission::AuditRead),
    ("POST", "/posture/acceptances", Permission::PostureWrite),
    (
        "DELETE",
        "/posture/acceptances/{acceptance_id}",
        Permission::PostureWrite,
    ),
    (
        "GET",
        "/identity-providers",
        Permission::IdentityProvidersRead,
    ),
    (
        "POST",
        "/identity-providers",
        Permission::IdentityProvidersWrite,
    ),
    (
        "GET",
        "/identity-providers/{provider_id}",
        Permission::IdentityProvidersRead,
    ),
    (
        "PATCH",
        "/identity-providers/{provider_id}",
        Permission::IdentityProvidersWrite,
    ),
    (
        "PUT",
        "/identity-providers/{provider_id}/client-secret",
        Permission::IdentityProvidersWrite,
    ),
    (
        "POST",
        "/identity-providers/{provider_id}:disable",
        Permission::IdentityProvidersWrite,
    ),
    (
        "POST",
        "/identity-providers/{provider_id}:enable",
        Permission::IdentityProvidersWrite,
    ),
    ("GET", "/routing-rules", Permission::IdentityProvidersRead),
    ("POST", "/routing-rules", Permission::IdentityProvidersWrite),
    (
        "GET",
        "/routing-rules/{rule_id}",
        Permission::IdentityProvidersRead,
    ),
    (
        "PUT",
        "/routing-rules/{rule_id}",
        Permission::IdentityProvidersWrite,
    ),
    (
        "DELETE",
        "/routing-rules/{rule_id}",
        Permission::IdentityProvidersWrite,
    ),
    ("GET", "/keys/{key_set}", Permission::KeysRead),
    ("POST", "/keys/{key_set}:rotate", Permission::KeysWrite),
    (
        "POST",
        "/keys/{key_set}/versions/{version_id}:revoke",
        Permission::KeysWrite,
    ),
    ("GET", "/trust-domains", Permission::KeysRead),
    ("POST", "/trust-domains", Permission::KeysWrite),
    (
        "GET",
        "/trust-domains/{trust_domain_id}",
        Permission::KeysRead,
    ),
    (
        "PUT",
        "/trust-domains/{trust_domain_id}",
        Permission::KeysWrite,
    ),
    (
        "DELETE",
        "/trust-domains/{trust_domain_id}",
        Permission::KeysWrite,
    ),
    (
        "GET",
        "/certificate-authority",
        Permission::CertificateAuthorityRead,
    ),
    (
        "POST",
        "/certificate-authority",
        Permission::CertificateAuthorityWrite,
    ),
    (
        "POST",
        "/certificate-authority:install",
        Permission::CertificateAuthorityWrite,
    ),
    (
        "DELETE",
        "/certificate-authority",
        Permission::CertificateAuthorityWrite,
    ),
    (
        "POST",
        "/certificate-authority/intermediates",
        Permission::CertificateAuthoritySign,
    ),
    (
        "GET",
        "/certificate-authority/intermediates",
        Permission::CertificateAuthorityRead,
    ),
    (
        "GET",
        "/certificate-authority/intermediates/{intermediate_id}",
        Permission::CertificateAuthorityRead,
    ),
    (
        "POST",
        "/certificate-authority/intermediates/{intermediate_id}:withdraw",
        Permission::CertificateAuthorityWrite,
    ),
    ("GET", "/applications", Permission::ApplicationsRead),
    ("POST", "/applications", Permission::ApplicationsWrite),
    (
        "GET",
        "/applications/{application_id}",
        Permission::ApplicationsRead,
    ),
    (
        "PATCH",
        "/applications/{application_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/applications/{application_id}:disable",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/applications/{application_id}:enable",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/applications/{application_id}/clients",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/applications/{application_id}/clients",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/applications/{application_id}/saml-clients",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/applications/{application_id}/saml-clients",
        Permission::ApplicationsWrite,
    ),
    (
        "PATCH",
        "/applications/{application_id}/saml-clients/{client_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/applications/{application_id}/saml-clients/{client_id}",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/clients/{client_id}", Permission::ApplicationsRead),
    (
        "PATCH",
        "/clients/{client_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/clients/{client_id}:disable",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/clients/{client_id}:enable",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/clients/{client_id}/secrets",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/clients/{client_id}/secrets/{secret_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/clients/{client_id}/keys",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/clients/{client_id}/keys/{key_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/clients/{client_id}/claim-mappers",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/clients/{client_id}/claim-mappers",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        Permission::ApplicationsRead,
    ),
    (
        "PUT",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/client-registration", Permission::ApplicationsRead),
    ("PUT", "/client-registration", Permission::ApplicationsWrite),
    (
        "GET",
        "/client-registration/initial-access-tokens",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/client-registration/initial-access-tokens",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/client-registration/initial-access-tokens/{token_id}",
        Permission::ApplicationsRead,
    ),
    (
        "DELETE",
        "/client-registration/initial-access-tokens/{token_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/client-registration/software-statement-issuers",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/client-registration/software-statement-issuers",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/client-registration/software-statement-issuers/{issuer_id}",
        Permission::ApplicationsRead,
    ),
    (
        "DELETE",
        "/client-registration/software-statement-issuers/{issuer_id}",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/assertion-issuers", Permission::ApplicationsRead),
    ("POST", "/assertion-issuers", Permission::ApplicationsWrite),
    (
        "GET",
        "/assertion-issuers/{issuer_id}",
        Permission::ApplicationsRead,
    ),
    (
        "PUT",
        "/assertion-issuers/{issuer_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/assertion-issuers/{issuer_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/client-certificate-authorities",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/client-certificate-authorities",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/client-certificate-authorities/{authority_id}",
        Permission::ApplicationsRead,
    ),
    (
        "DELETE",
        "/client-certificate-authorities/{authority_id}",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/resource-servers", Permission::ApplicationsRead),
    ("POST", "/resource-servers", Permission::ApplicationsWrite),
    (
        "GET",
        "/resource-servers/{resource_server_id}",
        Permission::ApplicationsRead,
    ),
    (
        "PATCH",
        "/resource-servers/{resource_server_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/resource-servers/{resource_server_id}/authorization-details-types",
        Permission::ApplicationsRead,
    ),
    (
        "POST",
        "/resource-servers/{resource_server_id}/authorization-details-types",
        Permission::ApplicationsWrite,
    ),
    (
        "GET",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        Permission::ApplicationsRead,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        Permission::ApplicationsWrite,
    ),
    (
        "POST",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check",
        Permission::ApplicationsRead,
    ),
    ("GET", "/password-policy", Permission::UsersRead),
    ("PUT", "/password-policy", Permission::UsersWrite),
    ("GET", "/session-policy", Permission::UsersRead),
    ("GET", "/session-limit", Permission::UsersRead),
    ("PUT", "/session-policy", Permission::UsersWrite),
    ("PUT", "/session-limit", Permission::UsersWrite),
    ("GET", "/second-factor-policy", Permission::UsersRead),
    ("PUT", "/second-factor-policy", Permission::UsersWrite),
    ("GET", "/registration-policy", Permission::UsersRead),
    ("PUT", "/registration-policy", Permission::UsersWrite),
    ("GET", "/administrator-sessions", Permission::UsersRead),
    ("PUT", "/administrator-sessions", Permission::UsersWrite),
    ("GET", "/scim-deprovisioning", Permission::UsersRead),
    ("PUT", "/scim-deprovisioning", Permission::UsersWrite),
    ("GET", "/breached-passwords", Permission::UsersRead),
    ("PUT", "/breached-passwords", Permission::UsersWrite),
    ("GET", "/email-sign-in", Permission::UsersRead),
    ("PUT", "/email-sign-in", Permission::UsersWrite),
    ("GET", "/text-messages", Permission::UsersRead),
    ("PUT", "/text-messages", Permission::UsersWrite),
    (
        "GET",
        "/pushed-authorization-requests",
        Permission::ApplicationsRead,
    ),
    (
        "PUT",
        "/pushed-authorization-requests",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/dpop", Permission::ApplicationsRead),
    ("PUT", "/dpop", Permission::ApplicationsWrite),
    ("GET", "/session-management", Permission::ApplicationsRead),
    ("PUT", "/session-management", Permission::ApplicationsWrite),
    (
        "GET",
        "/backchannel-authentication",
        Permission::ApplicationsRead,
    ),
    (
        "PUT",
        "/backchannel-authentication",
        Permission::ApplicationsWrite,
    ),
    ("GET", "/request-limits", Permission::ApplicationsRead),
    ("PUT", "/request-limits", Permission::ApplicationsWrite),
    (
        "GET",
        "/users/{user_id}/backchannel-authentication-requests",
        Permission::BackchannelAuthenticationAnswer,
    ),
    (
        "POST",
        "/backchannel-authentication-requests/{request_id}:approve",
        Permission::BackchannelAuthenticationAnswer,
    ),
    (
        "POST",
        "/backchannel-authentication-requests/{request_id}:deny",
        Permission::BackchannelAuthenticationAnswer,
    ),
    ("GET", "/assurance-levels", Permission::AssuranceLevelsRead),
    ("PUT", "/assurance-levels", Permission::AssuranceLevelsWrite),
    ("GET", "/decision-log", Permission::DecisionsRead),
    ("PUT", "/decision-log", Permission::DecisionLogWrite),
    ("GET", "/decisions", Permission::DecisionsRead),
    (
        "GET",
        "/resource-servers/{resource_server_id}/permissions",
        Permission::RolesRead,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/permissions/{permission}",
        Permission::RolesWrite,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/permissions/{permission}",
        Permission::RolesWrite,
    ),
    ("GET", "/roles", Permission::RolesRead),
    (
        "GET",
        "/resource-servers/{resource_server_id}/roles/{role}",
        Permission::RolesRead,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/roles/{role}",
        Permission::RolesWrite,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/roles/{role}",
        Permission::RolesWrite,
    ),
    (
        "GET",
        "/users/{user_id}/role-assignments",
        Permission::RolesRead,
    ),
    (
        "GET",
        "/clients/{client_id}/role-assignments",
        Permission::RolesRead,
    ),
    (
        "GET",
        "/groups/{group_id}/role-assignments",
        Permission::RolesRead,
    ),
    ("POST", "/role-assignments", Permission::RolesWrite),
    ("POST", "/role-assignments:revoke", Permission::RolesWrite),
    (
        "GET",
        "/resource-servers/{resource_server_id}/access-entries",
        Permission::AccessEntriesRead,
    ),
    (
        "POST",
        "/resource-servers/{resource_server_id}/access-entries",
        Permission::AccessEntriesWrite,
    ),
    (
        "GET",
        "/access-entries/{entry_id}",
        Permission::AccessEntriesRead,
    ),
    (
        "DELETE",
        "/access-entries/{entry_id}",
        Permission::AccessEntriesWrite,
    ),
    ("GET", "/bindings", Permission::BindingsRead),
    (
        "GET",
        "/resource-servers/{resource_server_id}/binding",
        Permission::BindingsRead,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/binding",
        Permission::BindingsWrite,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/binding",
        Permission::BindingsWrite,
    ),
    ("GET", "/policy-versions", Permission::PoliciesRead),
    ("POST", "/policy-versions", Permission::PoliciesWrite),
    ("GET", "/policy-versions/{number}", Permission::PoliciesRead),
    (
        "POST",
        "/policy-versions/{number}:validate",
        Permission::PoliciesWrite,
    ),
    (
        "POST",
        "/policy-versions/{number}:test",
        Permission::PoliciesWrite,
    ),
    (
        "POST",
        "/policy-versions/{number}/simulations",
        Permission::PoliciesWrite,
    ),
    (
        "GET",
        "/policy-simulations/{simulation_id}",
        Permission::PoliciesRead,
    ),
    ("GET", "/policy-status", Permission::PoliciesRead),
    ("GET", "/groups", Permission::GroupsRead),
    ("POST", "/groups", Permission::GroupsWrite),
    ("GET", "/groups/{group_id}", Permission::GroupsRead),
    ("PATCH", "/groups/{group_id}", Permission::GroupsWrite),
    ("DELETE", "/groups/{group_id}", Permission::GroupsWrite),
    ("GET", "/groups/{group_id}/members", Permission::GroupsRead),
    (
        "POST",
        "/groups/{group_id}/members",
        Permission::GroupsWrite,
    ),
    (
        "POST",
        "/groups/{group_id}/members:remove",
        Permission::GroupsWrite,
    ),
    ("GET", "/users/{user_id}/groups", Permission::GroupsRead),
    ("GET", "/organizations", Permission::OrganizationsRead),
    ("POST", "/organizations", Permission::OrganizationsWrite),
    (
        "GET",
        "/organizations/{organization_id}",
        Permission::OrganizationsRead,
    ),
    (
        "PATCH",
        "/organizations/{organization_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "GET",
        "/organizations/{organization_id}/units",
        Permission::OrganizationsRead,
    ),
    (
        "POST",
        "/organizations/{organization_id}/units",
        Permission::OrganizationsWrite,
    ),
    (
        "PUT",
        "/organizations/{organization_id}/units/{unit_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/units/{unit_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "GET",
        "/organizations/{organization_id}/members",
        Permission::OrganizationsRead,
    ),
    (
        "PUT",
        "/organizations/{organization_id}/members/{user_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/members/{user_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "GET",
        "/organizations/{organization_id}/invitations",
        Permission::OrganizationsRead,
    ),
    (
        "POST",
        "/organizations/{organization_id}/invitations",
        Permission::OrganizationsWrite,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/invitations/{invitation_id}",
        Permission::OrganizationsWrite,
    ),
    (
        "GET",
        "/users/{user_id}/organizations",
        Permission::OrganizationsRead,
    ),
    ("GET", "/service-accounts", Permission::WorkloadsRead),
    ("POST", "/service-accounts", Permission::WorkloadsWrite),
    (
        "GET",
        "/service-accounts/{service_account_id}",
        Permission::WorkloadsRead,
    ),
    (
        "PATCH",
        "/service-accounts/{service_account_id}",
        Permission::WorkloadsWrite,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}:disable",
        Permission::WorkloadsWrite,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}:enable",
        Permission::WorkloadsWrite,
    ),
    (
        "DELETE",
        "/service-accounts/{service_account_id}",
        Permission::WorkloadsWrite,
    ),
    ("GET", "/agents", Permission::WorkloadsRead),
    ("POST", "/agents", Permission::WorkloadsWrite),
    ("GET", "/agents/{agent_id}", Permission::WorkloadsRead),
    ("PATCH", "/agents/{agent_id}", Permission::WorkloadsWrite),
    (
        "POST",
        "/agents/{agent_id}:disable",
        Permission::WorkloadsWrite,
    ),
    (
        "POST",
        "/agents/{agent_id}:enable",
        Permission::WorkloadsWrite,
    ),
    ("DELETE", "/agents/{agent_id}", Permission::WorkloadsWrite),
    ("GET", "/webhook-event-types", Permission::WebhooksRead),
    ("GET", "/webhook-endpoints", Permission::WebhooksRead),
    ("POST", "/webhook-endpoints", Permission::WebhooksWrite),
    (
        "GET",
        "/webhook-endpoints/{endpoint_id}",
        Permission::WebhooksRead,
    ),
    (
        "DELETE",
        "/webhook-endpoints/{endpoint_id}",
        Permission::WebhooksWrite,
    ),
    (
        "PUT",
        "/webhook-endpoints/{endpoint_id}/subscriptions",
        Permission::WebhooksWrite,
    ),
    (
        "POST",
        "/webhook-endpoints/{endpoint_id}:rotate-secret",
        Permission::WebhooksWrite,
    ),
    ("GET", "/webhook-deliveries", Permission::WebhooksRead),
    (
        "POST",
        "/webhook-deliveries/{delivery_id}:redeliver",
        Permission::WebhooksWrite,
    ),
    ("GET", "/alerts", Permission::WebhooksRead),
    ("PUT", "/alerts", Permission::WebhooksWrite),
    ("GET", "/audit-streams", Permission::WebhooksRead),
    ("POST", "/audit-streams", Permission::WebhooksWrite),
    (
        "GET",
        "/audit-streams/{audit_stream_id}",
        Permission::WebhooksRead,
    ),
    (
        "DELETE",
        "/audit-streams/{audit_stream_id}",
        Permission::WebhooksWrite,
    ),
    (
        "POST",
        "/audit-streams/{audit_stream_id}:retry",
        Permission::WebhooksWrite,
    ),
    (
        "POST",
        "/audit-streams/{audit_stream_id}:rotate-secret",
        Permission::WebhooksWrite,
    ),
    (
        "GET",
        "/service-accounts/{service_account_id}/api-keys",
        Permission::WorkloadsRead,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}/api-keys",
        Permission::WorkloadsWrite,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}/api-keys/{api_key_id}:rotate",
        Permission::WorkloadsWrite,
    ),
    (
        "DELETE",
        "/service-accounts/{service_account_id}/api-keys/{api_key_id}",
        Permission::WorkloadsWrite,
    ),
    (
        "GET",
        "/agents/{agent_id}/api-keys",
        Permission::WorkloadsRead,
    ),
    (
        "POST",
        "/agents/{agent_id}/api-keys",
        Permission::WorkloadsWrite,
    ),
    (
        "POST",
        "/agents/{agent_id}/api-keys/{api_key_id}:rotate",
        Permission::WorkloadsWrite,
    ),
    (
        "DELETE",
        "/agents/{agent_id}/api-keys/{api_key_id}",
        Permission::WorkloadsWrite,
    ),
    ("GET", "/users/{user_id}/break-glass", Permission::UsersRead),
    (
        "PUT",
        "/users/{user_id}/break-glass",
        Permission::UsersWrite,
    ),
    (
        "DELETE",
        "/users/{user_id}/break-glass",
        Permission::UsersWrite,
    ),
    ("GET", "/break-glass-accounts", Permission::UsersRead),
    ("GET", "/branding", Permission::BrandingRead),
    ("PUT", "/branding", Permission::BrandingWrite),
    ("PUT", "/branding/logo", Permission::BrandingWrite),
    ("DELETE", "/branding/logo", Permission::BrandingWrite),
    ("GET", "/message-templates", Permission::MessagesRead),
    (
        "GET",
        "/message-templates/{template}/{language}",
        Permission::MessagesRead,
    ),
    (
        "PUT",
        "/message-templates/{template}/{language}",
        Permission::MessagesWrite,
    ),
    (
        "DELETE",
        "/message-templates/{template}/{language}",
        Permission::MessagesWrite,
    ),
    (
        "POST",
        "/message-templates/{template}/{language}:preview",
        Permission::MessagesWrite,
    ),
    ("GET", "/message-sender", Permission::MessagesRead),
    ("PUT", "/message-sender", Permission::MessagesWrite),
    ("DELETE", "/message-sender", Permission::MessagesWrite),
    (
        "PUT",
        "/organizations/{organization_id}/logo",
        Permission::OrganizationsWrite,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/logo",
        Permission::OrganizationsWrite,
    ),
    ("GET", "/domains", Permission::DomainsRead),
    ("POST", "/domains", Permission::DomainsWrite),
    ("GET", "/domains/{domain_id}", Permission::DomainsRead),
    ("DELETE", "/domains/{domain_id}", Permission::DomainsWrite),
    ("GET", "/host", Permission::DomainsRead),
    ("PUT", "/host", Permission::DomainsWrite),
    ("DELETE", "/host", Permission::DomainsWrite),
    (
        "POST",
        "/domains/{domain_id}:verify",
        Permission::DomainsWrite,
    ),
    ("GET", "/flow", Permission::FlowsRead),
    ("GET", "/flow/built-in", Permission::FlowsRead),
    ("GET", "/flow/authenticators", Permission::FlowsRead),
    ("GET", "/flow/publications", Permission::FlowsRead),
    ("GET", "/flow/versions", Permission::FlowsRead),
    ("POST", "/flow/versions", Permission::FlowsWrite),
    ("GET", "/flow/versions/{number}", Permission::FlowsRead),
    ("PUT", "/flow/versions/{number}", Permission::FlowsWrite),
    ("DELETE", "/flow/versions/{number}", Permission::FlowsWrite),
    (
        "GET",
        "/flow/versions/{number}/report",
        Permission::FlowsRead,
    ),
    (
        "POST",
        "/flow/versions/{number}/simulations",
        Permission::FlowsWrite,
    ),
    (
        "POST",
        "/flow/versions/{number}:publish",
        Permission::FlowsWrite,
    ),
    ("POST", "/flow:rollback", Permission::FlowsWrite),
    ("PUT", "/flow/report-only", Permission::FlowsWrite),
    ("DELETE", "/flow/report-only", Permission::FlowsWrite),
    ("GET", "/flow/report-only/results", Permission::FlowsRead),
    ("GET", "/support-grants", Permission::SupportGrantsRead),
    (
        "GET",
        "/support-grants/{grant_id}",
        Permission::SupportGrantsRead,
    ),
    (
        "POST",
        "/support-grants/{grant_id}:approve",
        Permission::SupportGrantsWrite,
    ),
    (
        "POST",
        "/support-grants/{grant_id}:deny",
        Permission::SupportGrantsWrite,
    ),
    (
        "POST",
        "/support-grants/{grant_id}:end",
        Permission::SupportGrantsWrite,
    ),
    // Served only in the system tenant.
    ("DELETE", "/tenants/{slug}", Permission::TenantsWrite),
    (
        "GET",
        "/tenants/{slug}/purge-report",
        Permission::TenantsRead,
    ),
    (
        "POST",
        "/tenants/{slug}/support-grants",
        Permission::SupportGrantsWrite,
    ),
    (
        "GET",
        "/tenants/{slug}/support-grants",
        Permission::SupportGrantsRead,
    ),
    (
        "GET",
        "/tenants/{slug}/support-grants/{grant_id}",
        Permission::SupportGrantsRead,
    ),
    (
        "POST",
        "/tenants/{slug}/support-grants/{grant_id}:withdraw",
        Permission::SupportGrantsWrite,
    ),
];

/// Whether a change of a resource requires `If-Match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfMatch {
    /// Taken when sent; the change is made without it otherwise.
    Taken,
    /// Refused with `428` without it.
    Required,
}

/// Every change of a resource that has a read of its own: method, path
/// as written in the OpenAPI document, the path of the read of the
/// resource it changes, and whether `If-Match` is required. The layer of
/// [`conventions`] answers tags, `If-Match` and `If-None-Match` from it,
/// and a test holds it, [`ADMIN_CHANGES_WITHOUT_A_READ`] and the document
/// together. See `docs/api/admin-conventions.md`.
pub const ADMIN_CONDITIONAL_CHANGES: &[(&str, &str, &str, IfMatch)] = &[
    ("PUT", "/branding", "/branding", IfMatch::Taken),
    ("PUT", "/branding/logo", "/branding", IfMatch::Taken),
    ("DELETE", "/branding/logo", "/branding", IfMatch::Taken),
    (
        "PUT",
        "/message-templates/{template}/{language}",
        "/message-templates/{template}/{language}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/message-templates/{template}/{language}",
        "/message-templates/{template}/{language}",
        IfMatch::Taken,
    ),
    ("PUT", "/message-sender", "/message-sender", IfMatch::Taken),
    (
        "DELETE",
        "/message-sender",
        "/message-sender",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/organizations/{organization_id}/logo",
        "/organizations/{organization_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/logo",
        "/organizations/{organization_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/users/{user_id}",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/users/{user_id}",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/users/{user_id}:suspend",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/users/{user_id}:reactivate",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/users/{user_id}/claims",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/users/{user_id}/attributes",
        "/users/{user_id}",
        IfMatch::Taken,
    ),
    // A `PUT` that adds an attribute has no version to match.
    (
        "PUT",
        "/custom-attributes/{name}",
        "/custom-attributes/{name}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/custom-attributes/{name}",
        "/custom-attributes/{name}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/identity-providers/{provider_id}",
        "/identity-providers/{provider_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/identity-providers/{provider_id}/client-secret",
        "/identity-providers/{provider_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/identity-providers/{provider_id}:disable",
        "/identity-providers/{provider_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/identity-providers/{provider_id}:enable",
        "/identity-providers/{provider_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/routing-rules/{rule_id}",
        "/routing-rules/{rule_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/routing-rules/{rule_id}",
        "/routing-rules/{rule_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/keys/{key_set}:rotate",
        "/keys/{key_set}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/keys/{key_set}/versions/{version_id}:revoke",
        "/keys/{key_set}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/trust-domains/{trust_domain_id}",
        "/trust-domains/{trust_domain_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/trust-domains/{trust_domain_id}",
        "/trust-domains/{trust_domain_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/certificate-authority:install",
        "/certificate-authority",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/certificate-authority",
        "/certificate-authority",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/certificate-authority/intermediates/{intermediate_id}:withdraw",
        "/certificate-authority/intermediates/{intermediate_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/applications/{application_id}",
        "/applications/{application_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/applications/{application_id}:disable",
        "/applications/{application_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/applications/{application_id}:enable",
        "/applications/{application_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/clients/{client_id}",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/clients/{client_id}:disable",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/clients/{client_id}:enable",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/clients/{client_id}/secrets",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/clients/{client_id}/secrets/{secret_id}",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/clients/{client_id}/keys",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/clients/{client_id}/keys/{key_id}",
        "/clients/{client_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        "/clients/{client_id}/claim-mappers/{claim_mapper_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/client-registration",
        "/client-registration",
        IfMatch::Required,
    ),
    (
        "DELETE",
        "/client-registration/initial-access-tokens/{token_id}",
        "/client-registration/initial-access-tokens/{token_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/client-registration/software-statement-issuers/{issuer_id}",
        "/client-registration/software-statement-issuers/{issuer_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/client-certificate-authorities/{authority_id}",
        "/client-certificate-authorities/{authority_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/assertion-issuers/{issuer_id}",
        "/assertion-issuers/{issuer_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/assertion-issuers/{issuer_id}",
        "/assertion-issuers/{issuer_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/resource-servers/{resource_server_id}",
        "/resource-servers/{resource_server_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check",
        "/resource-servers/{resource_server_id}/authorization-details-types/{type_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/password-policy",
        "/password-policy",
        IfMatch::Taken,
    ),
    ("PUT", "/session-policy", "/session-policy", IfMatch::Taken),
    ("PUT", "/session-limit", "/session-limit", IfMatch::Taken),
    (
        "PUT",
        "/administrator-sessions",
        "/administrator-sessions",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/second-factor-policy",
        "/second-factor-policy",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/registration-policy",
        "/registration-policy",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/scim-deprovisioning",
        "/scim-deprovisioning",
        IfMatch::Taken,
    ),
    ("PUT", "/email-sign-in", "/email-sign-in", IfMatch::Taken),
    ("PUT", "/text-messages", "/text-messages", IfMatch::Taken),
    (
        "PUT",
        "/pushed-authorization-requests",
        "/pushed-authorization-requests",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/breached-passwords",
        "/breached-passwords",
        IfMatch::Taken,
    ),
    ("PUT", "/dpop", "/dpop", IfMatch::Taken),
    (
        "PUT",
        "/session-management",
        "/session-management",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/backchannel-authentication",
        "/backchannel-authentication",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/request-limits",
        "/request-limits",
        IfMatch::Required,
    ),
    (
        "PUT",
        "/assurance-levels",
        "/assurance-levels",
        IfMatch::Required,
    ),
    ("PUT", "/decision-log", "/decision-log", IfMatch::Taken),
    ("PUT", "/retention", "/retention", IfMatch::Taken),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/roles/{role}",
        "/resource-servers/{resource_server_id}/roles/{role}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/roles/{role}",
        "/resource-servers/{resource_server_id}/roles/{role}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/access-entries/{entry_id}",
        "/access-entries/{entry_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/binding",
        "/resource-servers/{resource_server_id}/binding",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/binding",
        "/resource-servers/{resource_server_id}/binding",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/policy-versions/{number}:validate",
        "/policy-versions/{number}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/policy-versions/{number}:test",
        "/policy-versions/{number}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/groups/{group_id}",
        "/groups/{group_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/groups/{group_id}",
        "/groups/{group_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/organizations/{organization_id}",
        "/organizations/{organization_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/organizations/{organization_id}",
        "/organizations/{organization_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/service-accounts/{service_account_id}",
        "/service-accounts/{service_account_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/service-accounts/{service_account_id}",
        "/service-accounts/{service_account_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}:disable",
        "/service-accounts/{service_account_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}:enable",
        "/service-accounts/{service_account_id}",
        IfMatch::Taken,
    ),
    (
        "PATCH",
        "/agents/{agent_id}",
        "/agents/{agent_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/agents/{agent_id}",
        "/agents/{agent_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/agents/{agent_id}:disable",
        "/agents/{agent_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/agents/{agent_id}:enable",
        "/agents/{agent_id}",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/webhook-endpoints/{endpoint_id}",
        "/webhook-endpoints/{endpoint_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/webhook-endpoints/{endpoint_id}/subscriptions",
        "/webhook-endpoints/{endpoint_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/webhook-endpoints/{endpoint_id}:rotate-secret",
        "/webhook-endpoints/{endpoint_id}",
        IfMatch::Taken,
    ),
    ("PUT", "/alerts", "/alerts", IfMatch::Taken),
    (
        "DELETE",
        "/audit-streams/{audit_stream_id}",
        "/audit-streams/{audit_stream_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/audit-streams/{audit_stream_id}:retry",
        "/audit-streams/{audit_stream_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/audit-streams/{audit_stream_id}:rotate-secret",
        "/audit-streams/{audit_stream_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/users/{user_id}/break-glass",
        "/users/{user_id}/break-glass",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/users/{user_id}/break-glass",
        "/users/{user_id}/break-glass",
        IfMatch::Taken,
    ),
    (
        "DELETE",
        "/domains/{domain_id}",
        "/domains/{domain_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/domains/{domain_id}:verify",
        "/domains/{domain_id}",
        IfMatch::Taken,
    ),
    (
        "PUT",
        "/flow/versions/{number}",
        "/flow/versions/{number}",
        IfMatch::Required,
    ),
    (
        "DELETE",
        "/flow/versions/{number}",
        "/flow/versions/{number}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/flow/versions/{number}:publish",
        "/flow",
        IfMatch::Required,
    ),
    ("POST", "/flow:rollback", "/flow", IfMatch::Required),
    ("PUT", "/flow/report-only", "/flow", IfMatch::Required),
    ("DELETE", "/flow/report-only", "/flow", IfMatch::Required),
    ("PUT", "/host", "/host", IfMatch::Taken),
    ("DELETE", "/host", "/host", IfMatch::Taken),
    (
        "POST",
        "/support-grants/{grant_id}:approve",
        "/support-grants/{grant_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/support-grants/{grant_id}:deny",
        "/support-grants/{grant_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/support-grants/{grant_id}:end",
        "/support-grants/{grant_id}",
        IfMatch::Taken,
    ),
    (
        "POST",
        "/tenants/{slug}/support-grants/{grant_id}:withdraw",
        "/tenants/{slug}/support-grants/{grant_id}",
        IfMatch::Taken,
    ),
];

/// Every other change, with the reason it takes no `If-Match`: a creation,
/// or an entry that no read of one resource shows. A `POST` among them
/// still takes `Idempotency-Key`.
pub const ADMIN_CHANGES_WITHOUT_A_READ: &[(&str, &str, &str)] = &[
    (
        "POST",
        "/users/{user_id}:change-email",
        "a link sent, which no read of one resource shows",
    ),
    (
        "PUT",
        "/users/{user_id}/password",
        "a password, which no read shows",
    ),
    (
        "DELETE",
        "/tenants/{slug}",
        "another tenant's deletion, which no read of one resource shows and its own state \
         refuses twice",
    ),
    (
        "DELETE",
        "/users/{user_id}/consents/{client_id}",
        "a consent no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/authenticator-application",
        "a factor no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/hotp",
        "a factor no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/keys/{key_id}",
        "a factor no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/phone-number",
        "a number no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/factors/recovery-codes",
        "a factor no read of one resource shows",
    ),
    (
        "DELETE",
        "/sessions/{session_id}",
        "a session no read of one resource shows",
    ),
    (
        "DELETE",
        "/users/{user_id}/devices/{device_id}",
        "a browser no read of one resource shows",
    ),
    ("POST", "/users", "a creation"),
    ("POST", "/identity-providers", "a creation"),
    ("POST", "/routing-rules", "a creation"),
    ("POST", "/trust-domains", "a creation"),
    ("POST", "/certificate-authority", "a creation"),
    ("POST", "/certificate-authority/intermediates", "a creation"),
    ("POST", "/applications", "a creation"),
    (
        "POST",
        "/applications/{application_id}/saml-clients",
        "a creation",
    ),
    (
        "PATCH",
        "/applications/{application_id}/saml-clients/{client_id}",
        "a conditional replacement requiring the previous signing pins",
    ),
    (
        "DELETE",
        "/applications/{application_id}/saml-clients/{client_id}",
        "a registration with no individual read",
    ),
    (
        "POST",
        "/applications/{application_id}/clients",
        "a creation",
    ),
    ("POST", "/clients/{client_id}/claim-mappers", "a creation"),
    (
        "POST",
        "/client-registration/initial-access-tokens",
        "a creation",
    ),
    (
        "POST",
        "/client-registration/software-statement-issuers",
        "a creation",
    ),
    ("POST", "/client-certificate-authorities", "a creation"),
    ("POST", "/assertion-issuers", "a creation"),
    ("POST", "/resource-servers", "a creation"),
    (
        "POST",
        "/resource-servers/{resource_server_id}/authorization-details-types",
        "a creation",
    ),
    (
        "POST",
        "/backchannel-authentication-requests/{request_id}:approve",
        "an answer to a request no read of one resource shows",
    ),
    (
        "POST",
        "/backchannel-authentication-requests/{request_id}:deny",
        "an answer to a request no read of one resource shows",
    ),
    (
        "PUT",
        "/resource-servers/{resource_server_id}/permissions/{permission}",
        "an entry of a list",
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/permissions/{permission}",
        "an entry of a list",
    ),
    ("POST", "/role-assignments", "an entry of a list"),
    ("POST", "/role-assignments:revoke", "an entry of a list"),
    (
        "POST",
        "/resource-servers/{resource_server_id}/access-entries",
        "a creation",
    ),
    ("POST", "/policy-versions", "a creation"),
    (
        "POST",
        "/policy-versions/{number}/simulations",
        "a creation",
    ),
    ("POST", "/groups", "a creation"),
    ("POST", "/groups/{group_id}/members", "an entry of a list"),
    (
        "POST",
        "/groups/{group_id}/members:remove",
        "an entry of a list",
    ),
    ("POST", "/organizations", "a creation"),
    (
        "POST",
        "/organizations/{organization_id}/units",
        "an entry of a list",
    ),
    (
        "PUT",
        "/organizations/{organization_id}/units/{unit_id}",
        "an entry of a list",
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/units/{unit_id}",
        "an entry of a list",
    ),
    (
        "PUT",
        "/organizations/{organization_id}/members/{user_id}",
        "an entry of a list",
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/members/{user_id}",
        "an entry of a list",
    ),
    (
        "POST",
        "/organizations/{organization_id}/invitations",
        "an entry of a list",
    ),
    (
        "DELETE",
        "/organizations/{organization_id}/invitations/{invitation_id}",
        "an entry of a list",
    ),
    ("POST", "/service-accounts", "a creation"),
    ("POST", "/agents", "a creation"),
    ("POST", "/webhook-endpoints", "a creation"),
    ("POST", "/audit-streams", "a creation"),
    (
        "POST",
        "/webhook-deliveries/{delivery_id}:redeliver",
        "a delivery no read of one resource shows",
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}/api-keys",
        "an entry of a list",
    ),
    (
        "DELETE",
        "/service-accounts/{service_account_id}/api-keys/{api_key_id}",
        "an entry of a list",
    ),
    (
        "POST",
        "/service-accounts/{service_account_id}/api-keys/{api_key_id}:rotate",
        "an entry of a list",
    ),
    ("POST", "/agents/{agent_id}/api-keys", "an entry of a list"),
    (
        "DELETE",
        "/agents/{agent_id}/api-keys/{api_key_id}",
        "an entry of a list",
    ),
    (
        "POST",
        "/agents/{agent_id}/api-keys/{api_key_id}:rotate",
        "an entry of a list",
    ),
    ("POST", "/domains", "a creation"),
    ("POST", "/flow/versions", "a creation"),
    (
        "POST",
        "/flow/versions/{number}/simulations",
        "an answer that keeps nothing",
    ),
    (
        "POST",
        "/message-templates/{template}/{language}:preview",
        "a preview, which changes nothing",
    ),
    ("POST", "/tenants/{slug}/support-grants", "a creation"),
    ("POST", "/posture/acceptances", "a creation"),
    (
        "DELETE",
        "/posture/acceptances/{acceptance_id}",
        "an entry of a list",
    ),
];

/// The operations that need a sign-in of the last five minutes through
/// the console interface (Requirement-Console-03): those of the actions of
/// level 2 and above of the console's catalog, and those the design ranks
/// at level 3 and above that the console does not offer yet. Written as
/// [`ADMIN_OPERATIONS`] writes them. A test holds the console's catalog to
/// this table. See `docs/api/console-interface.md`, "Operations that need
/// a recent sign-in", and Decision 0115.
pub const ADMIN_RECENT_AUTHENTICATION: &[(&str, &str)] = &[
    ("POST", "/users/{user_id}:suspend"),
    ("DELETE", "/users/{user_id}"),
    ("PUT", "/users/{user_id}/password"),
    ("POST", "/users/{user_id}:change-email"),
    (
        "DELETE",
        "/users/{user_id}/factors/authenticator-application",
    ),
    ("DELETE", "/users/{user_id}/factors/hotp"),
    ("DELETE", "/users/{user_id}/factors/keys/{key_id}"),
    ("DELETE", "/users/{user_id}/phone-number"),
    ("DELETE", "/users/{user_id}/factors/recovery-codes"),
    ("DELETE", "/custom-attributes/{name}"),
    ("PUT", "/users/{user_id}/break-glass"),
    ("DELETE", "/users/{user_id}/break-glass"),
    ("POST", "/support-grants/{grant_id}:approve"),
    ("DELETE", "/domains/{domain_id}"),
    ("POST", "/flow/versions/{number}:publish"),
    ("POST", "/flow:rollback"),
    ("PUT", "/host"),
    ("DELETE", "/host"),
    ("POST", "/identity-providers/{provider_id}:disable"),
    ("DELETE", "/routing-rules/{rule_id}"),
    ("POST", "/applications/{application_id}:disable"),
    ("POST", "/clients/{client_id}:disable"),
    ("POST", "/clients/{client_id}/secrets"),
    ("DELETE", "/clients/{client_id}/secrets/{secret_id}"),
    ("DELETE", "/client-certificate-authorities/{authority_id}"),
    ("POST", "/role-assignments"),
    ("POST", "/role-assignments:revoke"),
    ("DELETE", "/resource-servers/{resource_server_id}/binding"),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/roles/{role}",
    ),
    (
        "DELETE",
        "/resource-servers/{resource_server_id}/permissions/{permission}",
    ),
    ("PUT", "/client-registration"),
    ("PUT", "/pushed-authorization-requests"),
    ("PUT", "/dpop"),
    ("PUT", "/text-messages"),
    ("PUT", "/backchannel-authentication"),
    ("POST", "/assertion-issuers"),
    ("PUT", "/assertion-issuers/{issuer_id}"),
    ("PUT", "/decision-log"),
    ("DELETE", "/groups/{group_id}"),
    ("DELETE", "/organizations/{organization_id}"),
    ("DELETE", "/organizations/{organization_id}/units/{unit_id}"),
    ("POST", "/service-accounts/{service_account_id}:disable"),
    ("DELETE", "/service-accounts/{service_account_id}"),
    (
        "DELETE",
        "/service-accounts/{service_account_id}/api-keys/{api_key_id}",
    ),
    ("POST", "/agents/{agent_id}:disable"),
    ("DELETE", "/agents/{agent_id}"),
    ("DELETE", "/agents/{agent_id}/api-keys/{api_key_id}"),
    ("POST", "/webhook-endpoints/{endpoint_id}:rotate-secret"),
    ("DELETE", "/webhook-endpoints/{endpoint_id}"),
    ("PUT", "/alerts"),
    ("POST", "/audit-streams"),
    ("DELETE", "/audit-streams/{audit_stream_id}"),
    ("POST", "/audit-streams/{audit_stream_id}:rotate-secret"),
    ("DELETE", "/trust-domains/{trust_domain_id}"),
    ("POST", "/keys/{key_set}:rotate"),
    ("POST", "/keys/{key_set}/versions/{version_id}:revoke"),
    ("POST", "/certificate-authority:install"),
    ("DELETE", "/certificate-authority"),
    (
        "POST",
        "/certificate-authority/intermediates/{intermediate_id}:withdraw",
    ),
    ("PUT", "/password-policy"),
    ("PUT", "/session-policy"),
    ("PUT", "/session-limit"),
    ("PUT", "/second-factor-policy"),
    ("PUT", "/registration-policy"),
    ("PUT", "/breached-passwords"),
    ("PUT", "/assurance-levels"),
    ("PUT", "/administrator-sessions"),
    ("PUT", "/retention"),
    ("POST", "/posture/acceptances"),
    ("GET", "/audit-records/export"),
    ("GET", "/users/{user_id}/export"),
    ("DELETE", "/tenants/{slug}"),
];

/// What the administration handlers need.
#[derive(Clone)]
pub struct AdminState {
    /// Says which user an access token belongs to.
    pub tokens: AccessTokenService,
    /// Says whether a user may do something.
    pub authorization: AuthorizationService,
    /// The users.
    pub identity: IdentityService,
    /// The tenant's schema of custom attributes, and a person's values.
    pub attributes: hodor_identity::api::AttributeService,
    /// Their sessions.
    pub sessions: SessionService,
    /// The audit log.
    pub audit: AuditService,
    /// The identity providers. `None` when this installation has no keys
    /// to keep their secrets with.
    pub federation: Option<FederationService>,
    /// The tenants' keys. `None` when this installation has no keys to
    /// wrap them with.
    pub keys: Option<KeyService>,
    /// How long a replaced signing key stays when it is rotated by hand.
    pub key_rotation: RotationPolicy,
    /// The SPIFFE trust domains of the tenant and their bundles.
    pub trust_domains: hodor_keys::api::TrustDomainService,
    /// The tenant's certificate authority. `None` unless the installation
    /// turns the authority on: its operations are then not routed, not in
    /// the OpenAPI document, and its permissions not listed.
    pub authority: Option<hodor_keys::api::AuthorityService>,
    /// The applications, their clients and resource servers.
    pub applications: ApplicationService,
    /// The claim mappers of clients.
    pub claim_mappers: hodor_oauth::api::ClaimMapperService,
    /// Client registration: the tenant's settings and initial access
    /// tokens.
    pub client_registration: hodor_oauth::api::ClientRegistrationService,
    /// The tenant's authorities for client certificates.
    pub client_certificate_authorities: hodor_oauth::api::ClientCertificateAuthorityService,
    /// The issuers of assertions the tenant trusts for the JWT bearer
    /// grant.
    pub assertion_issuers: hodor_oauth::api::AssertionIssuerService,
    /// The tenant, for its assurance levels.
    pub tenants: TenantService,
    /// The users' second factors, which an administrator sees and removes.
    pub factors: FactorService,
    /// The consents people gave applications.
    pub consents: ConsentService,
    /// The record of decisions and its settings.
    pub decisions: DecisionLog,
    /// The tenant's permissions, roles and who holds them.
    pub roles: hodor_authorization::api::RoleService,
    /// The entries of the tenant's access control lists.
    pub access_lists: hodor_authorization::api::AccessListService,
    /// The bindings of resource servers to engines.
    pub evaluation: hodor_authorization::api::EvaluationService,
    /// The tenant's policy versions for Open Policy Agent. `None` when the
    /// installation does not run it.
    pub policies: Option<hodor_authorization_opa::api::PolicyService>,
    /// The address people reach this installation at, without a path.
    pub public_url: String,
    /// The tenant's groups.
    pub groups: hodor_identity::api::GroupService,
    /// The tenant's organizations, their units, members and invitations.
    pub organizations: hodor_identity::api::OrganizationService,
    /// Sending invitations to organizations.
    pub invitations: hodor_authentication::api::InvitationService,
    /// The tenant's service accounts and agents.
    pub workloads: hodor_identity::api::WorkloadService,
    /// The tenant's webhook endpoints and their deliveries. `None` when
    /// this installation has no keys to seal their secrets with.
    pub webhooks: Option<hodor_webhooks::api::WebhookService>,
    /// The tenant's choices of alerts: its security contacts and the
    /// alerts it turned off (Decision 0121).
    pub alerts: hodor_webhooks::api::AlertService,
    /// The tenant's audit streams to a security event management system
    /// (Decision 0121).
    pub audit_streams: hodor_webhooks::api::AuditStreamService,
    /// Verifies workload tokens against the audience of the requested API.
    pub workload_access: Option<hodor_oauth::api::ResourceAccessService>,
    /// Retired API keys remain available for inventory and revocation.
    pub api_keys: ApiKeyService,
    /// The answers to backchannel authentication requests, which the
    /// tenant's authentication device service reports.
    pub backchannel_answers: hodor_oauth::api::BackchannelAnswers,
    /// The installation's ceilings of limits on requests, which the
    /// tenant's own bounds apply below.
    pub request_limit_ceilings: hodor_tenant::api::RequestLimitCeilings,
    /// The idempotency keys and the locks of resources of the
    /// conventions of the interface.
    pub guards: hodor_tenant::api::InterfaceGuards,
    /// Deleting other tenants and reading their purge reports, from the
    /// system tenant.
    pub tenant_purge: hodor_tenant::api::TenantPurgeService,
    /// Changing a person's address through a link sent to it, and giving
    /// a temporary password.
    pub accounts: hodor_authentication::api::AccountService,
    /// The tenant's break-glass accounts.
    pub break_glass: hodor_identity::api::BreakGlassService,
    /// The support grants asked of the tenant, those the system tenant
    /// asks of others, and the reads through them.
    pub support_grants: hodor_tenant::api::SupportGrantService,
    /// The domains the tenant claims and proves.
    pub domains: hodor_tenant::api::DomainService,
    /// The tenant's own host, one of its verified domains (Decision 0131).
    pub hosts: hodor_tenant::api::HostService,
    /// The tenant's brand and the logos of the tenant and of its
    /// organizations (Decision 0129).
    pub branding: hodor_tenant::api::BrandingService,
    /// The tenant's versions of the message templates, their previews,
    /// and its sender (Decision 0132).
    pub messages: hodor_notification::api::MessageService,
    /// The routing rules, which choose the providers a sign-in is offered
    /// and whether Hodor's own ways are allowed.
    pub routing: hodor_federation::api::RoutingService,
    /// The acceptances of the findings of the security posture and the
    /// score of each day.
    pub posture: hodor_tenant::api::PostureService,
    /// The export of a person's data, which every installation makes.
    pub personal_data: crate::personal_data::PersonalData,
    /// The tenant's sign-in flow: its versions, publishing, rolling back
    /// and report-only (Decision 0135). `None` answers its routes with
    /// `404`.
    pub flows: Option<hodor_authentication::api::FlowService>,
}

/// What the console interface needs on top of the administration
/// interface: it recognizes a person by their session.
#[derive(Clone)]
pub struct ConsoleState {
    /// Everything the shared handlers need.
    pub administration: AdminState,
    /// For deriving the CSRF token from a session's token.
    pub digest: Arc<dyn Digest>,
    /// For telling how old a sign-in is.
    pub clock: Arc<dyn Clock>,
    /// The console's own record of an administrator's use of it, beside
    /// the person's session.
    pub administrators: AdministratorSessionService,
    /// Starting the step-up through which a person proves who they are
    /// again inside the console.
    pub authentication: AuthenticationService,
}

impl std::fmt::Debug for ConsoleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleState").finish_non_exhaustive()
    }
}

/// How the console interface knows who is asking.
#[derive(Clone)]
struct BySession {
    digest: Arc<dyn Digest>,
    clock: Arc<dyn Clock>,
    administrators: AdministratorSessionService,
    authentication: AuthenticationService,
}

/// The state of the handlers: the same for both interfaces, with the way
/// the console interface recognizes a person when it is the one mounted.
#[derive(Clone)]
struct Shared {
    administration: AdminState,
    by_session: Option<BySession>,
}

impl std::ops::Deref for Shared {
    type Target = AdminState;

    fn deref(&self) -> &AdminState {
        &self.administration
    }
}

impl std::fmt::Debug for AdminState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminState").finish_non_exhaustive()
    }
}

fn shared_routes() -> Router<Shared> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        // `POST /users/{user_id}:suspend` and the other actions arrive
        // here as well: the action is part of the last segment.
        .route(
            "/users/{user}",
            get(get_user)
                .post(user_action)
                .patch(people::change_user)
                .delete(people::remove_user),
        )
        .route("/users/{user}/claims", put(replace_user_claims))
        .route("/users/{user}/devices", get(list_user_devices))
        .route("/users/{user}/devices/{device}", delete(forget_user_device))
        .route("/users/{user}/sign-ins", get(list_user_sign_ins))
        .route("/users/{user}/sessions", get(list_user_sessions))
        .route("/users/{user}/export", get(people::export_user))
        .route("/users/{user}/consents", get(list_user_consents))
        .route(
            "/users/{user}/backchannel-authentication-requests",
            get(list_backchannel_requests),
        )
        .route(
            "/backchannel-authentication-requests/{request}",
            axum::routing::post(answer_backchannel_request),
        )
        .route(
            "/users/{user}/consents/{client}",
            delete(withdraw_user_consent),
        )
        .route("/sessions/{session}", delete(revoke_session))
        .route(
            "/identity-providers",
            get(list_providers).post(create_provider),
        )
        // The two actions arrive here as well, as part of the last segment.
        .route(
            "/identity-providers/{provider}",
            get(get_provider)
                .patch(change_provider)
                .post(provider_action),
        )
        .route(
            "/identity-providers/{provider}/client-secret",
            put(change_provider_secret),
        )
        // `POST /keys/{key_set}:rotate` arrives here as well, as part of
        // the last segment; so does `:revoke` on a version.
        .route(
            "/keys/{key_set}",
            get(list_key_versions).post(key_set_action),
        )
        .route(
            "/keys/{key_set}/versions/{version}",
            axum::routing::post(key_version_action),
        )
        .route(
            "/assurance-levels",
            get(read_assurance_levels).put(replace_assurance_levels),
        )
        .route(
            "/scim-deprovisioning",
            get(read_scim_deprovisioning).put(set_scim_deprovisioning),
        )
        .route(
            "/breached-passwords",
            get(read_breached_passwords).put(set_breached_passwords),
        )
        .route(
            "/email-sign-in",
            get(read_email_sign_in).put(set_email_sign_in),
        )
        .route(
            "/text-messages",
            get(read_text_messages).put(set_text_messages),
        )
        .route(
            "/pushed-authorization-requests",
            get(read_pushed_requests).put(set_pushed_requests),
        )
        .route("/dpop", get(read_dpop).put(set_dpop))
        .route(
            "/session-management",
            get(read_session_management).put(set_session_management),
        )
        .route(
            "/backchannel-authentication",
            get(read_backchannel_authentication).put(set_backchannel_authentication),
        )
        .merge(applications::routes())
        .merge(assertion_issuers::routes())
        .merge(authorization_details_types::routes())
        .merge(claim_mappers::routes())
        .merge(client_registration::routes())
        .merge(client_certificate_authorities::routes())
        .merge(factors::routes())
        .merge(decisions::routes())
        .merge(authorization::routes())
        .merge(access_lists::routes())
        .merge(groups::routes())
        .merge(attributes::routes())
        .merge(organizations::routes())
        .merge(people::routes())
        .merge(posture::routes())
        .merge(workloads::routes())
        .merge(webhooks::routes())
        .merge(alerts::routes())
        .merge(audit_streams::routes())
        .merge(trust_domains::routes())
        .merge(request_limits::routes())
        .merge(tenants::routes())
        .merge(audit::routes())
        .merge(retention::routes())
        .merge(break_glass::routes())
        .merge(support_grants::routes())
        .merge(domains::routes())
        .merge(host::routes())
        .merge(branding::routes())
        .merge(flow::routes())
        .merge(messages::routes())
        .merge(routing::routes())
}

/// One assurance level, as the interface writes it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceLevelBody {
    acr: String,
    requirement: AssuranceRequirement,
}

/// The tenant's assurance levels, weakest first.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceLevelsBody {
    levels: Vec<AssuranceLevelBody>,
}

impl From<&AssuranceLevels> for AssuranceLevelsBody {
    fn from(levels: &AssuranceLevels) -> Self {
        Self {
            levels: levels
                .levels()
                .into_iter()
                .map(|level| AssuranceLevelBody {
                    acr: level.acr.clone(),
                    requirement: level.requirement,
                })
                .collect(),
        }
    }
}

async fn read_assurance_levels(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/assurance-levels").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let levels = &found.snapshot().settings.authentication.assurance_levels;
            Ok(Json(AssuranceLevelsBody::from(levels)).into_response())
        }
        .await,
    )
}

async fn replace_assurance_levels(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/assurance-levels").await?;
            let asked: AssuranceLevelsBody = body(&bytes)?;
            let levels = AssuranceLevels::new(
                asked
                    .levels
                    .into_iter()
                    .map(|level| AssuranceLevel {
                        acr: level.acr,
                        requirement: level.requirement,
                    })
                    .collect(),
            )
            .map_err(failed)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.authentication.assurance_levels = levels;
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            let levels = &changed.snapshot().settings.authentication.assurance_levels;
            Ok(Json(AssuranceLevelsBody::from(levels)).into_response())
        }
        .await,
    )
}

/// The tenant's SCIM deprovisioning policy, as the interface writes it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScimDeprovisioningBody {
    deprovisioning: Deprovisioning,
}

async fn read_scim_deprovisioning(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/scim-deprovisioning").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(ScimDeprovisioningBody {
                deprovisioning: found.snapshot().settings.provisioning.deprovisioning,
            })
            .into_response())
        }
        .await,
    )
}

async fn set_scim_deprovisioning(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "PUT", "/scim-deprovisioning").await?;
            let asked: ScimDeprovisioningBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.provisioning.deprovisioning = asked.deprovisioning;
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(ScimDeprovisioningBody {
                deprovisioning: changed.snapshot().settings.provisioning.deprovisioning,
            })
            .into_response())
        }
        .await,
    )
}

/// The tenant's policy on breached passwords, as the interface writes it:
/// both fields, always (Decision 0107).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BreachedPasswordsBody {
    reject: bool,
    when_unreachable: BreachedUnreachable,
}

impl From<&PasswordPolicy> for BreachedPasswordsBody {
    fn from(policy: &PasswordPolicy) -> Self {
        Self {
            reject: policy.reject_breached,
            when_unreachable: policy.breached_unreachable,
        }
    }
}

async fn read_breached_passwords(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/breached-passwords").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(BreachedPasswordsBody::from(
                &found.snapshot().settings.password,
            ))
            .into_response())
        }
        .await,
    )
}

async fn set_breached_passwords(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/breached-passwords").await?;
            let asked: BreachedPasswordsBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.password.reject_breached = asked.reject;
            settings.password.breached_unreachable = asked.when_unreachable;
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(BreachedPasswordsBody::from(
                &changed.snapshot().settings.password,
            ))
            .into_response())
        }
        .await,
    )
}

/// The tenant's email sign-in policy, as the interface writes it: both
/// fields, always.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailSignInBody {
    code: bool,
    link: bool,
}

impl From<EmailSignInPolicy> for EmailSignInBody {
    fn from(policy: EmailSignInPolicy) -> Self {
        Self {
            code: policy.code,
            link: policy.link,
        }
    }
}

async fn read_email_sign_in(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/email-sign-in").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(EmailSignInBody::from(
                found.snapshot().settings.authentication.email_sign_in,
            ))
            .into_response())
        }
        .await,
    )
}

async fn set_email_sign_in(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/email-sign-in").await?;
            let asked: EmailSignInBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.authentication.email_sign_in = EmailSignInPolicy {
                code: asked.code,
                link: asked.link,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(EmailSignInBody::from(
                changed.snapshot().settings.authentication.email_sign_in,
            ))
            .into_response())
        }
        .await,
    )
}

/// The tenant's text message policy, as the interface writes it: every
/// field, always.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextMessagesBody {
    phone_numbers: bool,
    sign_in: bool,
    second_factor: bool,
    countries: Vec<String>,
}

impl From<TextMessagePolicy> for TextMessagesBody {
    fn from(policy: TextMessagePolicy) -> Self {
        Self {
            phone_numbers: policy.phone_numbers,
            sign_in: policy.sign_in,
            second_factor: policy.second_factor,
            countries: policy.countries,
        }
    }
}

async fn read_text_messages(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/text-messages").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(TextMessagesBody::from(
                found
                    .snapshot()
                    .settings
                    .authentication
                    .text_messages
                    .clone(),
            ))
            .into_response())
        }
        .await,
    )
}

async fn set_text_messages(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/text-messages").await?;
            let asked: TextMessagesBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.authentication.text_messages = TextMessagePolicy {
                phone_numbers: asked.phone_numbers,
                sign_in: asked.sign_in,
                second_factor: asked.second_factor,
                countries: asked.countries,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(TextMessagesBody::from(
                changed
                    .snapshot()
                    .settings
                    .authentication
                    .text_messages
                    .clone(),
            ))
            .into_response())
        }
        .await,
    )
}

/// The tenant's pushed authorization request policy, as the interface
/// writes it: both fields, always.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushedRequestsBody {
    lifetime_seconds: u16,
    required: bool,
}

impl From<PushedRequestPolicy> for PushedRequestsBody {
    fn from(policy: PushedRequestPolicy) -> Self {
        Self {
            lifetime_seconds: policy.lifetime_seconds,
            required: policy.required,
        }
    }
}

async fn read_pushed_requests(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/pushed-authorization-requests",
            )
            .await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(PushedRequestsBody::from(
                found.snapshot().settings.pushed_requests,
            ))
            .into_response())
        }
        .await,
    )
}

async fn set_pushed_requests(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "PUT",
                "/pushed-authorization-requests",
            )
            .await?;
            let asked: PushedRequestsBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.pushed_requests = PushedRequestPolicy {
                lifetime_seconds: asked.lifetime_seconds,
                required: asked.required,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(PushedRequestsBody::from(
                changed.snapshot().settings.pushed_requests,
            ))
            .into_response())
        }
        .await,
    )
}

/// The tenant's DPoP policy, as the interface writes it: the field, always.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DpopBody {
    nonces_required: bool,
}

async fn read_dpop(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/dpop").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(DpopBody {
                nonces_required: found.snapshot().settings.dpop.nonces_required,
            })
            .into_response())
        }
        .await,
    )
}

async fn set_dpop(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/dpop").await?;
            let asked: DpopBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.dpop = DpopPolicy {
                nonces_required: asked.nonces_required,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(DpopBody {
                nonces_required: changed.snapshot().settings.dpop.nonces_required,
            })
            .into_response())
        }
        .await,
    )
}

/// The tenant's session management policy, as the interface writes it: the
/// field, always.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionManagementBody {
    enabled: bool,
}

async fn read_session_management(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/session-management").await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(SessionManagementBody {
                enabled: found.snapshot().settings.session_management.enabled,
            })
            .into_response())
        }
        .await,
    )
}

async fn set_session_management(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/session-management").await?;
            let asked: SessionManagementBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.session_management = SessionManagementPolicy {
                enabled: asked.enabled,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(SessionManagementBody {
                enabled: changed.snapshot().settings.session_management.enabled,
            })
            .into_response())
        }
        .await,
    )
}

/// The tenant's backchannel authentication policy, as the interface writes
/// it: every field, always. The three of Issue-155 take their defaults when
/// a change leaves them out.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackchannelAuthenticationBody {
    enabled: bool,
    lifetime_seconds: u16,
    interval_seconds: u16,
    #[serde(default = "multi_factor")]
    approval_assurance: AssuranceRequirement,
    #[serde(default)]
    email: bool,
    #[serde(default)]
    device_service_assurance: Option<AssuranceRequirement>,
}

const fn multi_factor() -> AssuranceRequirement {
    AssuranceRequirement::MultiFactor
}

impl From<&BackchannelAuthenticationPolicy> for BackchannelAuthenticationBody {
    fn from(policy: &BackchannelAuthenticationPolicy) -> Self {
        Self {
            enabled: policy.enabled,
            lifetime_seconds: policy.lifetime_seconds,
            interval_seconds: policy.interval_seconds,
            approval_assurance: policy.approval_assurance,
            email: policy.email,
            device_service_assurance: policy.device_service_assurance,
        }
    }
}

async fn read_backchannel_authentication(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/backchannel-authentication",
            )
            .await?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            Ok(Json(BackchannelAuthenticationBody::from(
                &found.snapshot().settings.backchannel_authentication,
            ))
            .into_response())
        }
        .await,
    )
}

async fn set_backchannel_authentication(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "PUT",
                "/backchannel-authentication",
            )
            .await?;
            let asked: BackchannelAuthenticationBody = body(&bytes)?;
            let found = state.tenants.get(&tenant).await.map_err(failed)?;
            let mut settings = found.snapshot().settings.clone();
            settings.backchannel_authentication = BackchannelAuthenticationPolicy {
                enabled: asked.enabled,
                lifetime_seconds: asked.lifetime_seconds,
                interval_seconds: asked.interval_seconds,
                approval_assurance: asked.approval_assurance,
                email: asked.email,
                device_service_assurance: asked.device_service_assurance,
            };
            let changed = state
                .tenants
                .change_settings(&tenant, settings, caller)
                .await
                .map_err(failed)?;
            Ok(Json(BackchannelAuthenticationBody::from(
                &changed.snapshot().settings.backchannel_authentication,
            ))
            .into_response())
        }
        .await,
    )
}

/// The routes of the administration interface, to be mounted under a
/// tenant at `/api/v1/administration`.
pub fn admin_routes(state: AdminState) -> Router {
    let shared = Shared {
        administration: state,
        by_session: None,
    };
    with_conventions(with_authority(shared_routes(), &shared), &shared)
        .route("/openapi.json", get(openapi))
        .with_state(shared)
}

/// The routes, every one of them wrapped in the layer of
/// [the conventions](conventions), which reads resources through the same
/// routes without the layer.
fn with_conventions(routes: Router<Shared>, shared: &Shared) -> Router<Shared> {
    let guarded = conventions::Guarded {
        shared: shared.clone(),
        reader: routes.clone().with_state(shared.clone()),
    };
    routes.layer(middleware::from_fn_with_state(guarded, conventions::guard))
}

/// The routes of the console interface, to be mounted under a tenant at
/// `/console/api`: those of the administration interface, and `/me`.
pub fn console_routes(state: ConsoleState) -> Router {
    let shared = Shared {
        administration: state.administration,
        by_session: Some(BySession {
            digest: state.digest,
            clock: state.clock,
            administrators: state.administrators,
            authentication: state.authentication,
        }),
    };
    with_conventions(with_authority(shared_routes(), &shared), &shared)
        .route("/me", get(me))
        .route("/step-up", post(step_up))
        .route("/message-previews/{preview}", get(messages::read_preview))
        // Cookies are sent by the browser whoever asks, so a request that
        // changes something must come from this origin.
        .layer(middleware::from_fn(refuse_other_origins))
        .with_state(shared)
}

/// The operations of the certificate authority, routed only when the
/// installation turns it on.
fn with_authority(routes: Router<Shared>, state: &AdminState) -> Router<Shared> {
    if state.authority.is_some() {
        routes.merge(certificate_authority::routes())
    } else {
        routes
    }
}

/// Whether an operation or a permission belongs to the certificate
/// authority, which an installation that does not turn it on never
/// mentions.
fn of_the_authority(name: &str) -> bool {
    name.starts_with("/certificate-authority") || name.starts_with("certificate-authority:")
}

/// The OpenAPI document without the certificate authority: its operations
/// and the schemas only they use.
fn document_without_authority() -> &'static str {
    static DOCUMENT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DOCUMENT.get_or_init(|| {
        let Ok(mut document) = serde_json::from_str::<serde_json::Value>(ADMIN_OPENAPI) else {
            return ADMIN_OPENAPI.to_owned();
        };
        if let Some(paths) = document["paths"].as_object_mut() {
            paths.retain(|path, _| !of_the_authority(path));
        }
        if let Some(schemas) = document["components"]["schemas"].as_object_mut() {
            for schema in [
                "CertificateAuthority",
                "NewCertificateAuthority",
                "CertificateAuthorityCertificate",
                "Intermediate",
                "NewIntermediate",
                "IntermediateWithdrawal",
            ] {
                schemas.remove(schema);
            }
            // The permissions a support grant may hold name the authority's
            // too.
            if let Some(permissions) = schemas
                .get_mut("SupportGrantRequest")
                .and_then(|schema| schema["properties"]["scope"]["items"]["enum"].as_array_mut())
            {
                permissions.retain(|name| !name.as_str().is_some_and(of_the_authority));
            }
        }
        serde_json::to_string_pretty(&document).unwrap_or_else(|_| ADMIN_OPENAPI.to_owned())
    })
}

async fn openapi(State(state): State<Shared>) -> Response {
    let document = if state.authority.is_some() {
        ADMIN_OPENAPI
    } else {
        document_without_authority()
    };
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        document,
    )
        .into_response()
}

fn problem(status: StatusCode, code: &'static str, detail: &'static str) -> Box<Response> {
    Box::new(Problem::new(status, code, detail).into_response())
}

fn failed(error: DomainError) -> Box<Response> {
    Box::new(Problem::from(error).into_response())
}

/// One answer whatever the reason: no token, a malformed one, an unknown,
/// expired or revoked one, another tenant's, or one whose user may not
/// sign in.
fn not_authenticated() -> Box<Response> {
    let mut response = problem(
        StatusCode::UNAUTHORIZED,
        "admin.not_authenticated",
        "a valid access token is required",
    );
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn forbidden() -> Box<Response> {
    problem(
        StatusCode::FORBIDDEN,
        "admin.forbidden",
        "this access token's user may not do this",
    )
}

/// The token of a request, from `Authorization: Bearer <token>`.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Checks a request before anything else is done with it, and says who
/// makes it.
///
/// The permission is looked up by the operation's method and path, so that
/// what a route needs is written in one place. An operation that is not in
/// the table is refused.
async fn authorize(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> Result<Caller, Box<Response>> {
    // The layer of the conventions already checked this request.
    if let Some(caller) = conventions::authorized(method, path) {
        return Ok(caller);
    }
    authorize_for(state, tenant, headers, method != "GET", method, path, None).await
}

/// Checks a request as [`authorize`] does, with the permission of the
/// operation `method` and `path` name, whether or not it is the request
/// made: a read that `changes_something` is `false` for, such as the
/// console's read of a preview, can need the permission of a change.
async fn authorize_as(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    changes_something: bool,
    method: &str,
    path: &str,
) -> Result<Caller, Box<Response>> {
    authorize_for(
        state,
        tenant,
        headers,
        changes_something,
        method,
        path,
        None,
    )
    .await
}

/// Checks that the caller of an operation also holds `permission`, which
/// one of the fields it was given needs beside the operation's own, as
/// [`authorize`] checks the operation's.
async fn authorize_also(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    permission: Permission,
) -> Result<Caller, Box<Response>> {
    authorize_for(
        state,
        tenant,
        headers,
        method != "GET",
        method,
        path,
        Some(permission),
    )
    .await
}

/// [`authorize`], for the operation's own permission or for `permission`.
async fn authorize_for(
    state: &Shared,
    tenant: &TenantContext,
    headers: &HeaderMap,
    changes_something: bool,
    method: &str,
    path: &str,
    permission: Option<Permission>,
) -> Result<Caller, Box<Response>> {
    let (user_id, workload, signed_in_at) = match &state.by_session {
        None => {
            let (user_id, workload) = by_token(state, tenant, headers).await?;
            (user_id, workload, None)
        }
        Some(by_session) => {
            let person = by_session
                .recognize(state, tenant, headers, changes_something)
                .await?;
            match by_session.admit(state, tenant, &person).await? {
                ConsoleSession::Active { .. } => {}
                ConsoleSession::ReauthenticationRequired { phishing_resistant } => {
                    return Err(reauthentication_required(phishing_resistant));
                }
                ConsoleSession::EnrollmentRequired => return Err(enrollment_required()),
            }
            (
                person.session.user_id(),
                None,
                Some(person.session.snapshot().signed_in_at),
            )
        }
    };
    let permission = match permission {
        Some(permission) => permission,
        None => ADMIN_OPERATIONS
            .iter()
            .find(|(m, p, _)| *m == method && *p == path)
            .map(|(_, _, permission)| *permission)
            .ok_or_else(forbidden)?,
    };
    // A workload needs both the scope and its own role.
    if workload.is_some_and(|caller| !caller.has_scope(permission.as_str())) {
        return Err(forbidden());
    }
    let decision = state
        .authorization
        .check(tenant, user_id, permission)
        .await
        .map_err(failed)?;
    if !decision.is_allowed() {
        return Err(forbidden());
    }
    // Checked after the permission, so that a person who may not act
    // learns nothing more. The administration interface's tokens and keys
    // carry no sign-in, and are not asked.
    if let (Some(signed_in_at), Some(by_session)) = (signed_in_at, &state.by_session)
        && needs_recent_authentication(method, path)
        && !signed_in_recently(signed_in_at, by_session.clock.now())
    {
        return Err(step_up_required());
    }
    Ok(Caller {
        actor: Actor::User(user_id),
        correlation_id: CorrelationId::generate(),
    })
}

/// Whether an operation, as [`ADMIN_OPERATIONS`] writes it, is one of
/// [`ADMIN_RECENT_AUTHENTICATION`].
fn needs_recent_authentication(method: &str, path: &str) -> bool {
    ADMIN_RECENT_AUTHENTICATION
        .iter()
        .any(|(m, p)| *m == method && *p == path)
}

/// No administrator session is in force, and the person may prove who
/// they are again through a step-up.
fn reauthentication_required(phishing_resistant: bool) -> Box<Response> {
    let mut problem = Problem::new(
        StatusCode::UNAUTHORIZED,
        "console.reauthentication_required",
        "prove who you are again to go on using the console",
    );
    if phishing_resistant {
        problem = problem.with_member("assurance", Assurance::PhishingResistant.as_str());
    }
    Box::new(problem.into_response())
}

/// The tenant requires a security key or a passkey of administrators, and
/// the person has none.
fn enrollment_required() -> Box<Response> {
    problem(
        StatusCode::FORBIDDEN,
        "console.enrollment_required",
        "this tenant requires administrators to sign in with a security key or a passkey; add one first",
    )
}

/// The operation needs a sign-in of the last five minutes.
fn step_up_required() -> Box<Response> {
    Box::new(
        Problem::new(
            StatusCode::UNAUTHORIZED,
            "console.step_up_required",
            "this action needs a sign-in of the last five minutes",
        )
        .with_member("max_age", RECENT_SIGN_IN.whole_seconds())
        .into_response(),
    )
}

/// A personal administration token or a SPIFFE workload's access token
/// explicitly issued for the administration API. Never accept a token
/// issued for an application, a human grant or a delegated person here.
async fn by_token(
    state: &AdminState,
    tenant: &TenantContext,
    headers: &HeaderMap,
) -> Result<(UserId, Option<hodor_oauth::api::ResourceCaller>), Box<Response>> {
    let token = bearer(headers).ok_or_else(not_authenticated)?;
    if token.contains('.') {
        let access = state
            .workload_access
            .as_ref()
            .ok_or_else(not_authenticated)?;
        // Derive the expected issuer from the resolved tenant and host,
        // never from claims supplied by the caller.
        let issuer = if tenant.host().is_some() {
            state
                .hosts
                .get(tenant)
                .await
                .map_err(failed)?
                .issuer
                .ok_or_else(not_authenticated)?
        } else {
            let current = state.tenants.get(tenant).await.map_err(failed)?;
            RequestAddress::installation(current.snapshot().slug.as_str()).issuer(&state.public_url)
        };
        let caller = access
            .caller(
                tenant,
                &issuer,
                "urn:hodor:administration",
                Some(token),
                None,
            )
            .await
            .map_err(failed)?
            .map_err(|_| not_authenticated())?;
        if !matches!(
            caller.principal_kind.as_deref(),
            Some("service_account" | "agent")
        ) {
            return Err(not_authenticated());
        }
        let id = caller.subject.parse().map_err(|_| not_authenticated())?;
        return Ok((id, Some(caller)));
    }
    let token = state
        .tokens
        .authenticate(tenant, token)
        .await
        .map_err(failed)?
        .ok_or_else(not_authenticated)?;
    let user_id = token.user_id();
    match state.identity.get(tenant, user_id).await {
        Ok(user) if user.may_sign_in() => Ok((user_id, None)),
        Ok(_) => Err(not_authenticated()),
        Err(error) if error.code() == "identity.user_not_found" => Err(not_authenticated()),
        Err(error) => Err(failed(error)),
    }
}

/// One answer whatever the reason: no session, an unknown, expired or
/// ended one, or a user who may not sign in.
fn console_not_authenticated() -> Box<Response> {
    problem(
        StatusCode::UNAUTHORIZED,
        "console.not_authenticated",
        "sign in to use the console",
    )
}

/// A person the console interface recognized by their session.
struct Person {
    session: Session,
    user: User,
    csrf_token: String,
}

/// The administrator session of a person the console interface
/// recognized, as it stands after the request.
enum ConsoleSession {
    /// In force, under the tenant's policy as it is now.
    Active {
        administrator: AdministratorSession,
        idle: time::Duration,
    },
    /// None is in force: the person proves who they are again, with a
    /// security key or a passkey when `phishing_resistant`.
    ReauthenticationRequired { phishing_resistant: bool },
    /// The tenant requires a security key or a passkey of administrators,
    /// and the person has none.
    EnrollmentRequired,
}

impl BySession {
    /// Says who a request comes from, by its session cookie. A request
    /// that changes something must also carry the session's CSRF token.
    async fn recognize(
        &self,
        state: &AdminState,
        tenant: &TenantContext,
        headers: &HeaderMap,
        changes_something: bool,
    ) -> Result<Person, Box<Response>> {
        let token = cookie(headers, SESSION_COOKIE).ok_or_else(console_not_authenticated)?;
        let session = state
            .sessions
            .find_by_token(tenant, token)
            .await
            .map_err(failed)?
            .ok_or_else(console_not_authenticated)?;
        let user = match state.identity.get(tenant, session.user_id()).await {
            Ok(user) if user.may_sign_in() => user,
            Ok(_) => return Err(console_not_authenticated()),
            Err(error) if error.code() == "identity.user_not_found" => {
                return Err(console_not_authenticated());
            }
            Err(error) => return Err(failed(error)),
        };
        let csrf_token = csrf_token(self.digest.as_ref(), token);
        if changes_something {
            let presented = headers
                .get(CSRF_HEADER)
                .and_then(|value| value.to_str().ok());
            if !presented.is_some_and(|presented| same(presented, &csrf_token)) {
                return Err(problem(
                    StatusCode::FORBIDDEN,
                    "request.csrf_token_invalid",
                    "the request is missing its CSRF token, or the token is wrong",
                ));
            }
        }
        Ok(Person {
            session,
            user,
            csrf_token,
        })
    }

    /// Finds, extends or starts the administrator session of a person
    /// just recognized, under the tenant's administrator session policy
    /// as it is now. See `docs/architecture/admin-console.md`,
    /// "Administrator sessions".
    async fn admit(
        &self,
        state: &AdminState,
        tenant: &TenantContext,
        person: &Person,
    ) -> Result<ConsoleSession, Box<Response>> {
        let policy = state
            .tenants
            .get(tenant)
            .await
            .map_err(failed)?
            .snapshot()
            .settings
            .administrator_sessions;
        let phishing_resistant = policy.phishing_resistant_required;
        let requirement = AdministratorRequirement {
            idle: policy.idle_timeout(),
            assurance: if phishing_resistant {
                Assurance::PhishingResistant
            } else {
                Assurance::SingleFactor
            },
        };
        let caller = Caller {
            actor: Actor::User(person.user.id()),
            correlation_id: CorrelationId::generate(),
        };
        let admitted = self
            .administrators
            .admit(tenant, &person.session, requirement, caller)
            .await
            .map_err(failed)?;
        if let Some(administrator) = admitted {
            return Ok(ConsoleSession::Active {
                administrator,
                idle: requirement.idle,
            });
        }
        if phishing_resistant {
            let factors = state
                .factors
                .factors(tenant, person.user.id())
                .await
                .map_err(failed)?;
            if factors.keys.is_empty() {
                return Ok(ConsoleSession::EnrollmentRequired);
            }
        }
        Ok(ConsoleSession::ReauthenticationRequired { phishing_resistant })
    }
}

fn invalid_body() -> Box<Response> {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "request.body_invalid",
        "the body is not JSON of the expected shape",
    )
}

fn body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Box<Response>> {
    serde_json::from_slice(bytes).map_err(|_| invalid_body())
}

/// The `limit` and `cursor` of a query. Neither needs decoding: a limit is
/// a number, and the cursors this interface gives out are identifiers and
/// numbers.
/// Each list read with [the grammar of the lists](hodor_kernel::list),
/// by the path of its read, with the shape that says what it is read by.
/// A test holds the OpenAPI document to these shapes. See
/// `docs/api/admin-conventions.md`, "Lists".
pub static ADMIN_LISTS: &[(&str, &hodor_kernel::list::ListShape)] = &[
    ("/users", &hodor_identity::api::USERS),
    ("/groups", &hodor_identity::api::GROUPS),
    ("/organizations", &hodor_identity::api::ORGANIZATIONS),
    ("/applications", &hodor_oauth::api::APPLICATIONS),
    (
        "/applications/{application_id}/clients",
        &hodor_oauth::api::CLIENTS,
    ),
    ("/service-accounts", &hodor_identity::api::SERVICE_ACCOUNTS),
    ("/agents", &hodor_identity::api::AGENTS),
    ("/identity-providers", &hodor_federation::api::PROVIDERS),
    (
        "/custom-attributes",
        &hodor_identity::api::CUSTOM_ATTRIBUTES,
    ),
];

/// Reads the query of a list against its shape: `filter[<field>]`,
/// `search`, `sort`, `limit` and `cursor`, decoded from the address.
fn list_query(
    shape: &'static hodor_kernel::list::ListShape,
    query: Option<&str>,
) -> Result<hodor_kernel::list::ListQuery, Box<Response>> {
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    hodor_kernel::list::ListQuery::read(
        shape,
        pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    )
    .map_err(failed)
}

fn page_request(query: Option<&str>) -> Result<PageRequest, Box<Response>> {
    let invalid = || {
        problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.query_invalid",
            "limit must be a number from 1 to 200",
        )
    };
    let (mut limit, mut cursor) = (None, None);
    for (name, value) in query
        .unwrap_or_default()
        .split('&')
        .filter_map(|pair| pair.split_once('='))
    {
        match name {
            "limit" => {
                let asked: u32 = value.parse().map_err(|_| invalid())?;
                if !(1..=PageRequest::MAX_LIMIT).contains(&asked) {
                    return Err(invalid());
                }
                limit = Some(asked);
            }
            "cursor" => cursor = Some(Cursor::new(value)),
            _ => {}
        }
    }
    Ok(PageRequest::new(limit, cursor))
}

fn parameter<T: std::str::FromStr>(parameters: &RawPathParams, name: &str) -> Option<T> {
    parameters
        .iter()
        .find(|(key, _)| *key == name)
        .and_then(|(_, value)| value.parse().ok())
}

fn user_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "identity.user_not_found",
        "the user does not exist",
    ))
}

fn written(moment: time::OffsetDateTime) -> String {
    moment.format(&Rfc3339).unwrap_or_default()
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Serialize)]
struct IdentifierBody {
    id: String,
    kind: &'static str,
    value: String,
    verified: bool,
    primary: bool,
}

#[derive(Debug, Serialize)]
struct UserBody {
    id: String,
    kind: &'static str,
    status: &'static str,
    status_reason: Option<String>,
    deletion_due_at: Option<String>,
    display_name: Option<String>,
    locale: Option<String>,
    identifiers: Vec<IdentifierBody>,
    claims: ClaimsBody,
    attributes: hodor_identity::api::AttributeValues,
    created_at: String,
    updated_at: String,
}

impl From<&User> for UserBody {
    fn from(user: &User) -> Self {
        let state = user.snapshot();
        Self {
            id: state.id.to_string(),
            kind: state.kind.as_str(),
            status: state.status.as_str(),
            status_reason: state.status_reason.clone(),
            deletion_due_at: state.deletion_due_at.map(written),
            display_name: state.profile.display_name.clone(),
            locale: state.profile.locale.clone(),
            identifiers: state
                .identifiers
                .iter()
                .map(|identifier| IdentifierBody {
                    id: identifier.id.to_string(),
                    kind: identifier.value.kind().as_str(),
                    value: identifier.value.display().to_owned(),
                    verified: identifier.verified_at.is_some(),
                    primary: identifier.primary,
                })
                .collect(),
            claims: ClaimsBody::of(&state.claims, state.kind == UserKind::Human),
            attributes: state.attributes.clone(),
            created_at: written(state.created_at),
            updated_at: written(state.updated_at),
        }
    }
}

#[derive(Debug, Serialize)]
struct SessionBody {
    session_id: String,
    started_at: String,
    last_activity_at: String,
    expires_at: String,
    address: Option<String>,
    description: Option<String>,
    /// The tenant's host the session was made at, `None` for the
    /// installation's address.
    host: Option<String>,
    location: Option<hodor_session::api::Place>,
}

impl From<&Session> for SessionBody {
    fn from(session: &Session) -> Self {
        let state = session.snapshot();
        Self {
            session_id: state.id.to_string(),
            started_at: written(state.started_at),
            last_activity_at: written(state.last_activity_at),
            expires_at: written(session.expires_at()),
            address: state.client.address.clone(),
            description: state.client.description.clone(),
            host: state.host.clone(),
            location: state.location.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct PageBody<T> {
    items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

impl<T> From<Page<T>> for PageBody<T> {
    fn from(page: Page<T>) -> Self {
        Self {
            items: page.items,
            next_cursor: page.next_cursor.map(|cursor| cursor.as_str().to_owned()),
        }
    }
}

#[derive(Deserialize)]
struct NewUserBody {
    email: String,
    username: Option<String>,
    display_name: Option<String>,
    locale: Option<String>,
}

#[derive(Deserialize)]
struct SuspensionBody {
    reason: String,
}

#[derive(Debug, Serialize)]
struct MeBody {
    user: UserBody,
    roles: Vec<&'static str>,
    permissions: Vec<&'static str>,
    signed_in_at: String,
    console_session: ConsoleSessionBody,
    csrf_token: String,
}

/// The administrator session as `GET /me` writes it.
#[derive(Debug, Serialize)]
struct ConsoleSessionBody {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_timeout_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assurance: Option<&'static str>,
}

impl ConsoleSessionBody {
    fn of(console: &ConsoleSession, session: &Session) -> Self {
        let empty = |state| Self {
            state,
            started_at: None,
            until: None,
            idle_timeout_seconds: None,
            assurance: None,
        };
        match console {
            ConsoleSession::Active {
                administrator,
                idle,
            } => {
                let started = administrator.snapshot();
                Self {
                    state: "active",
                    started_at: Some(written(started.started_at)),
                    until: Some(written(
                        started
                            .absolute_expires_at
                            .min(session.snapshot().absolute_expires_at),
                    )),
                    idle_timeout_seconds: Some(idle.whole_seconds()),
                    assurance: None,
                }
            }
            ConsoleSession::ReauthenticationRequired { phishing_resistant } => Self {
                assurance: phishing_resistant.then_some(Assurance::PhishingResistant.as_str()),
                ..empty("reauthentication_required")
            },
            ConsoleSession::EnrollmentRequired => empty("enrollment_required"),
        }
    }
}

/// `GET /me`, on the console interface only: who the person is, what
/// they may do, and the state of their administrator session, which it
/// starts or extends as any request does. It needs a session and no
/// permission or administrator session, so that the console can tell a
/// person without a role that they have no access, and one whose console
/// session ended that they must prove who they are again.
async fn me(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let by_session = state.by_session.as_ref().ok_or_else(forbidden)?;
            let person = by_session
                .recognize(&state, &tenant, &headers, false)
                .await?;
            let console = by_session.admit(&state, &tenant, &person).await?;
            let roles = state
                .authorization
                .roles_of(&tenant, person.user.id())
                .await
                .map_err(failed)?;
            let permissions = Permission::ALL
                .into_iter()
                .filter(|permission| roles.iter().any(|role| role.allows(*permission)))
                .map(Permission::as_str)
                .filter(|name| state.authority.is_some() || !of_the_authority(name))
                .collect();
            Ok(Json(MeBody {
                user: UserBody::from(&person.user),
                roles: roles.iter().map(|role| role.as_str()).collect(),
                permissions,
                signed_in_at: written(person.session.snapshot().signed_in_at),
                console_session: ConsoleSessionBody::of(&console, &person.session),
                csrf_token: person.csrf_token,
            })
            .into_response())
        }
        .await,
    )
}

/// What `POST /step-up` answers: as the start of a sign-in.
#[derive(Debug, Serialize)]
struct StepUpBody {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
}

/// `POST /step-up`, on the console interface only: starts a step-up of
/// the session the browser holds, for the person to prove who they are
/// again inside the console. It carries none of the session's methods, and
/// demands the session's assurance, or a phishing-resistant one when the
/// tenant requires it of administrators. See
/// `docs/api/console-interface.md`, "Starting a step-up".
async fn step_up(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(here): Extension<RequestAddress>,
    address: Option<Extension<ClientAddress>>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let by_session = state.by_session.as_ref().ok_or_else(forbidden)?;
            let person = by_session
                .recognize(&state, &tenant, &headers, true)
                .await?;
            let required = state
                .tenants
                .get(&tenant)
                .await
                .map_err(failed)?
                .snapshot()
                .settings
                .administrator_sessions
                .phishing_resistant_required;
            let held = person.session.snapshot().assurance;
            let demanded = if required {
                held.max(Assurance::PhishingResistant)
            } else {
                held
            };
            let client = ClientInfo {
                address: address
                    .and_then(|Extension(ClientAddress(address))| address)
                    .map(|address| address.to_string()),
                description: headers
                    .get(header::USER_AGENT)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned),
            };
            let asked = StepUpRequest {
                session_id: person.session.id(),
                user_id: person.user.id(),
                carried: Vec::new(),
                demanded: Some(demanded),
            };
            match by_session
                .authentication
                .start_step_up(&tenant, client, asked)
                .await
                .map_err(failed)?
            {
                StepUp::Started(started) => {
                    let secret = started.secret.expose();
                    let mut response = Json(StepUpBody {
                        status: "pending",
                        step: Some(started.step),
                        csrf_token: Some(csrf_token(by_session.digest.as_ref(), secret)),
                    })
                    .into_response();
                    set_cookie(
                        &mut response,
                        &sign_in_cookie(
                            &here,
                            &format!("{}.{secret}", started.transaction_id),
                            SIGN_IN_COOKIE_SECONDS,
                        ),
                    );
                    Ok(response)
                }
                StepUp::NotNeeded => Ok(Json(StepUpBody {
                    status: "completed",
                    step: None,
                    csrf_token: None,
                })
                .into_response()),
                StepUp::Unreachable => Err(problem(
                    StatusCode::CONFLICT,
                    "console.step_up_unreachable",
                    "this account cannot prove who it is here: sign out and sign in again",
                )),
            }
        }
        .await,
    )
}

/// A backchannel authentication request as the authentication device
/// service reads it: never the hint or `auth_req_id`.
#[derive(Debug, Serialize)]
struct BackchannelRequestBody {
    id: String,
    client_id: String,
    application: String,
    user_id: String,
    scopes: Vec<String>,
    binding_message: Option<String>,
    acr_values: Option<String>,
    status: &'static str,
    expires_at: String,
}

fn backchannel_request_body(
    request: &hodor_oauth::api::BackchannelRequest,
    application: String,
) -> BackchannelRequestBody {
    let snapshot = request.snapshot();
    BackchannelRequestBody {
        id: snapshot.id.to_string(),
        client_id: snapshot.client_id.to_string(),
        application,
        user_id: snapshot.user_id.to_string(),
        scopes: snapshot.scopes.clone(),
        binding_message: snapshot.binding_message.clone(),
        acr_values: snapshot.acr_values.clone(),
        status: snapshot.status.as_str(),
        expires_at: written(snapshot.expires_at),
    }
}

/// `GET /users/{user_id}/backchannel-authentication-requests`: the requests
/// waiting for the person. A user who is not of the tenant has none.
async fn list_backchannel_requests(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/users/{user_id}/backchannel-authentication-requests",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let waiting = state
                .backchannel_answers
                .listed(&tenant, id)
                .await
                .map_err(failed)?;
            Ok(Json(PageBody {
                items: waiting
                    .into_iter()
                    .map(|waiting| backchannel_request_body(&waiting.request, waiting.application))
                    .collect(),
                next_cursor: None,
            })
            .into_response())
        }
        .await,
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackchannelApprovalBody {
    user_id: UserId,
    assurance: AssuranceRequirement,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackchannelDenialBody {
    user_id: UserId,
}

/// `POST /backchannel-authentication-requests/{request_id}:approve` and
/// `:deny`: the answer an authentication device service reports. The
/// action is part of the last segment of the path.
async fn answer_backchannel_request(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    use hodor_oauth::api::{
        AnswerChannel, BackchannelRequestId, Vouched, backchannel_request_not_waiting,
    };
    respond(
        async {
            let segment: String = parameter(&parameters, "request").unwrap_or_default();
            let (id, approving, operation) = if let Some(id) = segment.strip_suffix(":approve") {
                (
                    id,
                    true,
                    "/backchannel-authentication-requests/{request_id}:approve",
                )
            } else if let Some(id) = segment.strip_suffix(":deny") {
                (
                    id,
                    false,
                    "/backchannel-authentication-requests/{request_id}:deny",
                )
            } else {
                // Checked like the others before it is answered, so that
                // a caller without a token learns nothing about paths.
                authorize(
                    &state,
                    &tenant,
                    &headers,
                    "POST",
                    "/backchannel-authentication-requests/{request_id}:approve",
                )
                .await?;
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a backchannel authentication request",
                ));
            };
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            // An identifier that is not one names no request: answered as
            // one that is not waiting.
            let id: BackchannelRequestId = id
                .parse()
                .map_err(|_| failed(backchannel_request_not_waiting()))?;
            let answers = &state.backchannel_answers;
            if !approving {
                let denial: BackchannelDenialBody = body(&bytes)?;
                let shown = answers
                    .waiting_one(&tenant, denial.user_id, id)
                    .await
                    .map_err(failed)?
                    .ok_or_else(|| failed(backchannel_request_not_waiting()))?;
                let denied = answers
                    .deny(
                        &tenant,
                        id,
                        denial.user_id,
                        AnswerChannel::DeviceService,
                        caller,
                    )
                    .await
                    .map_err(failed)?;
                return Ok(
                    Json(backchannel_request_body(&denied, shown.application)).into_response()
                );
            }
            let approval: BackchannelApprovalBody = body(&bytes)?;
            let shown = answers
                .waiting_one(&tenant, approval.user_id, id)
                .await
                .map_err(failed)?
                .ok_or_else(|| failed(backchannel_request_not_waiting()))?;
            let settings = state
                .tenants
                .get(&tenant)
                .await
                .map_err(failed)?
                .snapshot()
                .settings
                .clone();
            let claimed = crate::authorize::assurance_for(approval.assurance);
            let demand = crate::backchannel_requests::approval_demand(&settings);
            let approved = answers
                .approve_vouched(
                    &tenant,
                    id,
                    Vouched {
                        user: approval.user_id,
                        claimed,
                        bound: crate::backchannel_requests::device_service_bound(
                            &settings.backchannel_authentication,
                        ),
                        acr: crate::backchannel_requests::acr_of(&settings, Some(claimed)),
                    },
                    &demand,
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(Json(backchannel_request_body(&approved, shown.application)).into_response())
        }
        .await,
    )
}

/// Turns the two-step shape of every handler, check and then act, into
/// one response.
fn respond(result: Result<Response, Box<Response>>) -> Response {
    result.unwrap_or_else(|response| *response)
}

async fn create_user(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/users").await?;
            let new: NewUserBody = body(&bytes)?;
            let mut identifiers = vec![(IdentifierKind::Email, new.email)];
            identifiers.extend(
                new.username
                    .map(|username| (IdentifierKind::Username, username)),
            );
            let command = CreateUser {
                kind: UserKind::Human,
                identifiers,
                profile: Profile {
                    display_name: new.display_name,
                    locale: new.locale,
                },
                // Created by an administrator, so already confirmed. The
                // address is verified when the person first recovers the
                // password, which is also how they get one.
                confirmed: true,
            };
            let user = state
                .identity
                .create(&tenant, command, caller)
                .await
                .map_err(failed)?;
            Ok((StatusCode::CREATED, Json(UserBody::from(&user))).into_response())
        }
        .await,
    )
}

async fn list_users(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/users").await?;
            let query = list_query(&hodor_identity::api::USERS, query.as_deref())?;
            let users = state.identity.find(&tenant, &query).await.map_err(failed)?;
            let body: PageBody<UserBody> = users.map(|user| UserBody::from(&user)).into();
            Ok(Json(body).into_response())
        }
        .await,
    )
}

async fn get_user(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/users/{user_id}").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let user = state.identity.get(&tenant, id).await.map_err(failed)?;
            Ok(Json(UserBody::from(&user)).into_response())
        }
        .await,
    )
}

/// `PUT /users/{user_id}/claims`: replaces a person's standard claims.
async fn replace_user_claims(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "PUT", "/users/{user_id}/claims").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let claims: ClaimsBody = body(&bytes)?;
            let user = state
                .identity
                .change_claims(&tenant, id, claims.into_claims(), caller)
                .await
                .map_err(failed)?;
            Ok(Json(UserBody::from(&user)).into_response())
        }
        .await,
    )
}

/// `POST /users/{user_id}:suspend`, `:reactivate` and `:change-email`.
/// The action is part of the last segment of the path.
async fn user_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let segment: String = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let (id, action) = segment.rsplit_once(':').unwrap_or((segment.as_str(), ""));
            let path = match action {
                "reactivate" => "/users/{user_id}:reactivate",
                "change-email" => "/users/{user_id}:change-email",
                _ => "/users/{user_id}:suspend",
            };
            // An action that does not exist is refused once the request is
            // known to come from someone who may act on users.
            let caller = authorize(&state, &tenant, &headers, "POST", path).await?;
            if !matches!(action, "suspend" | "reactivate" | "change-email") {
                return Err(people::no_such_action());
            }
            let id: UserId = id.parse().map_err(|_| user_not_found())?;
            match action {
                "reactivate" => return people::reactivate(&state, &tenant, id, caller).await,
                "change-email" => {
                    return people::change_email(&state, &tenant, id, &bytes, caller).await;
                }
                _ => {}
            }
            let suspension: SuspensionBody = body(&bytes)?;
            let user = state
                .identity
                .suspend(&tenant, id, &suspension.reason, caller)
                .await
                .map_err(failed)?;
            Ok(Json(UserBody::from(&user)).into_response())
        }
        .await,
    )
}

async fn list_user_devices(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/users/{user_id}/devices").await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            state.identity.get(&tenant, id).await.map_err(failed)?;
            let records = state.sessions.devices(&tenant, id).await.map_err(failed)?;
            Ok(Json(PageBody {
                items: records
                    .iter()
                    .map(|d| crate::personal_data::device_body(d, false))
                    .collect(),
                next_cursor: None,
            })
            .into_response())
        }
        .await,
    )
}

async fn forget_user_device(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "DELETE",
                "/users/{user_id}/devices/{device_id}",
            )
            .await?;
            let not_found = || {
                failed(DomainError::not_found(
                    "session.device_not_found",
                    "unknown device",
                ))
            };
            let user: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            let id = parameter(&parameters, "device").ok_or_else(not_found)?;
            state
                .sessions
                .forget_device(&tenant, user, id, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn list_user_sign_ins(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/users/{user_id}/sign-ins",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            state.identity.get(&tenant, id).await.map_err(failed)?;
            let records = state
                .sessions
                .sign_ins(&tenant, id, false)
                .await
                .map_err(failed)?;
            Ok(Json(PageBody {
                items: records
                    .into_iter()
                    .map(crate::personal_data::SignInBody::from)
                    .collect(),
                next_cursor: None,
            })
            .into_response())
        }
        .await,
    )
}

async fn list_user_sessions(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/users/{user_id}/sessions",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            // A user that does not exist has no sessions to list.
            state.identity.get(&tenant, id).await.map_err(failed)?;
            let sessions = state
                .sessions
                .list_for_user(&tenant, id)
                .await
                .map_err(failed)?;
            let body = PageBody {
                items: sessions.iter().map(SessionBody::from).collect(),
                next_cursor: None,
            };
            Ok(Json(body).into_response())
        }
        .await,
    )
}

#[derive(Debug, Serialize)]
struct ConsentBody {
    client_id: String,
    application: String,
    scopes: Vec<String>,
    given_at: String,
    expires_at: String,
}

async fn list_user_consents(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/users/{user_id}/consents",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            // A user that does not exist has no consents to list.
            state.identity.get(&tenant, id).await.map_err(failed)?;
            let consents = state.consents.list(&tenant, id).await.map_err(failed)?;
            let body = PageBody {
                items: consents
                    .into_iter()
                    .map(|listed| ConsentBody {
                        client_id: listed.consent.client_id.to_string(),
                        application: listed.application,
                        scopes: listed.consent.scopes,
                        given_at: written(listed.consent.given_at),
                        expires_at: written(listed.consent.expires_at),
                    })
                    .collect(),
                next_cursor: None,
            };
            Ok(Json(body).into_response())
        }
        .await,
    )
}

async fn withdraw_user_consent(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "DELETE",
                "/users/{user_id}/consents/{client_id}",
            )
            .await?;
            let id: UserId = parameter(&parameters, "user").ok_or_else(user_not_found)?;
            state.identity.get(&tenant, id).await.map_err(failed)?;
            let not_found = || {
                failed(DomainError::not_found(
                    "oauth.consent_not_found",
                    "there is no such consent",
                ))
            };
            let client: ClientId = parameter(&parameters, "client").ok_or_else(not_found)?;
            state
                .consents
                .withdraw(&tenant, id, client, ConsentActor::Administrator, caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

async fn revoke_session(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "DELETE",
                "/sessions/{session_id}",
            )
            .await?;
            let not_found = || {
                failed(DomainError::not_found(
                    "session.not_found",
                    "the session does not exist",
                ))
            };
            let id: SessionId = parameter(&parameters, "session").ok_or_else(not_found)?;
            state
                .sessions
                .revoke(&tenant, id, "revoked_by_administrator", caller)
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

#[derive(Debug, Serialize)]
struct ProviderBody {
    id: String,
    alias: String,
    kind: &'static str,
    display_name: String,
    issuer: String,
    client_id: String,
    scopes: Vec<String>,
    creates_users: bool,
    trusts_email: bool,
    automatic_linking_domains: Vec<String>,
    status: &'static str,
    callback_address: Option<String>,
    host_callback_address: Option<String>,
    directory: Option<DirectoryBody>,
    saml: Option<SamlBody>,
    metadata_address: Option<String>,
    apple: Option<AppleBody>,
    microsoft: Option<MicrosoftBody>,
    custom_attributes: hodor_federation::api::CustomAttributes,
    precedence: BTreeMap<String, &'static str>,
    group_mappings: Vec<GroupMapping>,
    on_disable: &'static str,
    policy_run: Option<PolicyRunBody>,
    created_at: String,
    updated_at: String,
}

/// The run of a disable policy being applied, as an administrator reads
/// it.
#[derive(Debug, Serialize)]
struct PolicyRunBody {
    policy: &'static str,
    started_at: String,
    people: u32,
}

/// What a provider's addresses are made of: the installation's address of
/// the tenant, and the origin of the tenant's host when it has one.
struct ProviderAddresses<'a> {
    public_url: &'a str,
    slug: &'a str,
    host: Option<String>,
}

/// The addresses of the tenant's providers, its host's read now.
async fn provider_addresses<'a>(
    state: &'a Shared,
    tenant: &TenantContext,
    slug: &'a str,
) -> Result<ProviderAddresses<'a>, Box<Response>> {
    let host = state.hosts.get(tenant).await.map_err(failed)?.issuer;
    Ok(ProviderAddresses {
        public_url: &state.public_url,
        slug,
        host,
    })
}

/// A provider as an administrator reads it. There is no field for the
/// client secret, so there is no way for one to be written out.
fn provider_body(provider: &IdentityProvider, addresses: &ProviderAddresses<'_>) -> ProviderBody {
    let (public_url, slug) = (addresses.public_url, addresses.slug);
    let state = provider.snapshot();
    ProviderBody {
        id: state.id.to_string(),
        alias: state.alias.as_str().to_owned(),
        kind: state.kind.as_str(),
        display_name: state.settings.display_name.clone(),
        issuer: state.settings.issuer.clone(),
        client_id: state.settings.client_id.clone(),
        scopes: state.settings.scopes.clone(),
        creates_users: state.settings.creates_users,
        trusts_email: state.settings.trusts_email,
        automatic_linking_domains: state.settings.automatic_linking_domains.clone(),
        custom_attributes: state.settings.custom_attributes.clone(),
        precedence: state
            .settings
            .precedence
            .iter()
            .map(|(field, precedence)| (field.clone(), precedence.as_str()))
            .collect(),
        group_mappings: state.settings.group_mappings.clone(),
        on_disable: state.settings.on_disable.as_str(),
        policy_run: state.policy_run.as_ref().map(|run| PolicyRunBody {
            policy: run.policy.as_str(),
            started_at: written(run.started_at),
            people: run.people,
        }),
        status: state.status.as_str(),
        // Nobody leaves for a directory, so nobody comes back from one. A
        // SAML provider is given Hodor's metadata instead. Apple posts its
        // answer to an address of its own.
        callback_address: match state.kind {
            ProviderKind::Ldap | ProviderKind::Saml => None,
            ProviderKind::Apple => Some(form_post_address(public_url, slug, state.alias.as_str())),
            _ => Some(callback_address(public_url, slug, state.alias.as_str())),
        },
        // The same, at the tenant's host: registered at the provider beside
        // the other, or alone when people sign in only there.
        host_callback_address: match (state.kind, &addresses.host) {
            (ProviderKind::Ldap | ProviderKind::Saml, _) | (_, None) => None,
            (ProviderKind::Apple, Some(origin)) => {
                Some(form_post_address_under(origin, state.alias.as_str()))
            }
            (_, Some(origin)) => Some(callback_address_under(origin, state.alias.as_str())),
        },
        directory: state
            .settings
            .directory
            .as_ref()
            .map(|directory| DirectoryBody {
                base: directory.base.clone(),
                filter: directory.filter.clone(),
                subject_attribute: directory.subject_attribute.clone(),
                email_attribute: directory.email_attribute.clone(),
                name_attribute: directory.name_attribute.clone(),
                claim_attributes: directory.claim_attributes.clone(),
            }),
        saml: state.settings.saml.as_ref().map(|saml| SamlBody {
            single_sign_on_address: saml.single_sign_on_address.clone(),
            certificate: saml.certificate.clone(),
            additional_certificates: saml.additional_certificates.clone(),
            single_logout_address: saml.single_logout_address.clone(),
            email_attribute: saml.email_attribute.clone(),
            name_attribute: saml.name_attribute.clone(),
            claim_attributes: saml.claim_attributes.clone(),
        }),
        metadata_address: (state.kind == ProviderKind::Saml)
            .then(|| saml_metadata_address(public_url, slug, state.alias.as_str())),
        apple: state.settings.apple.as_ref().map(|apple| AppleBody {
            team_id: apple.team_id.clone(),
            key_id: apple.key_id.clone(),
        }),
        microsoft: state
            .settings
            .microsoft
            .as_ref()
            .map(|microsoft| MicrosoftBody {
                allowed_tenants: microsoft.allowed_tenants.clone(),
                any_tenant: microsoft.any_tenant,
            }),
        created_at: written(state.created_at),
        updated_at: written(state.updated_at),
    }
}

/// What only a directory has, as an administrator reads and writes it.
#[derive(Debug, Serialize)]
struct DirectoryBody {
    base: String,
    filter: String,
    subject_attribute: String,
    email_attribute: String,
    name_attribute: String,
    claim_attributes: ClaimAttributes,
}

/// A directory's settings as given: what is left out is the usual, or,
/// in a change, what it was.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryInput {
    base: Option<String>,
    filter: Option<String>,
    subject_attribute: Option<String>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    claim_attributes: Option<ClaimAttributes>,
}

impl DirectoryInput {
    /// These settings laid over `on`.
    fn over(self, on: DirectorySettings) -> DirectorySettings {
        DirectorySettings {
            base: self.base.unwrap_or(on.base),
            filter: self.filter.unwrap_or(on.filter),
            subject_attribute: self.subject_attribute.unwrap_or(on.subject_attribute),
            email_attribute: self.email_attribute.unwrap_or(on.email_attribute),
            name_attribute: self.name_attribute.unwrap_or(on.name_attribute),
            claim_attributes: self.claim_attributes.unwrap_or(on.claim_attributes),
        }
    }
}

/// What only a SAML identity provider has, as an administrator reads it.
#[derive(Debug, Serialize)]
struct SamlBody {
    single_logout_address: Option<String>,
    single_sign_on_address: String,
    certificate: String,
    additional_certificates: Vec<String>,
    email_attribute: String,
    name_attribute: String,
    claim_attributes: ClaimAttributes,
}

/// A SAML identity provider's settings as given: what is left out is the
/// usual, or, in a change, what it was.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SamlInput {
    single_logout_address: Option<String>,
    single_sign_on_address: Option<String>,
    certificate: Option<String>,
    additional_certificates: Option<Vec<String>>,
    email_attribute: Option<String>,
    name_attribute: Option<String>,
    claim_attributes: Option<ClaimAttributes>,
}

impl SamlInput {
    /// These settings laid over `on`.
    fn over(self, on: SamlSettings) -> SamlSettings {
        SamlSettings {
            single_sign_on_address: self
                .single_sign_on_address
                .unwrap_or(on.single_sign_on_address),
            certificate: self.certificate.unwrap_or(on.certificate),
            single_logout_address: self
                .single_logout_address
                .or(on.single_logout_address)
                .filter(|s| !s.is_empty()),
            additional_certificates: self
                .additional_certificates
                .unwrap_or(on.additional_certificates),
            email_attribute: self.email_attribute.unwrap_or(on.email_attribute),
            name_attribute: self.name_attribute.unwrap_or(on.name_attribute),
            claim_attributes: self.claim_attributes.unwrap_or(on.claim_attributes),
        }
    }
}

/// What only Sign in with Apple has, as an administrator reads it. The
/// key itself is never written out.
#[derive(Debug, Serialize)]
struct AppleBody {
    team_id: String,
    key_id: String,
}

/// Sign in with Apple's settings as given to create a provider.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleInput {
    team_id: String,
    key_id: String,
}

/// A change of Apple's settings: the key identifier changes only with
/// the key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleChanges {
    team_id: Option<String>,
}

/// The Microsoft tenants a provider lets in, as an administrator reads
/// them.
#[derive(Debug, Serialize)]
struct MicrosoftBody {
    allowed_tenants: Vec<String>,
    any_tenant: bool,
}

/// The Microsoft tenants let in, as given: replaced whole in a change.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MicrosoftInput {
    #[serde(default)]
    allowed_tenants: Vec<String>,
    #[serde(default)]
    any_tenant: bool,
}

impl From<MicrosoftInput> for MicrosoftSettings {
    fn from(given: MicrosoftInput) -> Self {
        Self {
            allowed_tenants: given.allowed_tenants,
            any_tenant: given.any_tenant,
        }
    }
}

/// No `Debug`: this holds a client secret until it is sealed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProviderBody {
    alias: String,
    kind: Option<String>,
    display_name: String,
    issuer: Option<String>,
    /// None for a SAML provider.
    #[serde(default)]
    client_id: String,
    /// None for a SAML provider.
    #[serde(default)]
    client_secret: String,
    scopes: Option<Vec<String>>,
    creates_users: Option<bool>,
    trusts_email: Option<bool>,
    automatic_linking_domains: Option<Vec<String>>,
    directory: Option<DirectoryInput>,
    saml: Option<SamlInput>,
    apple: Option<AppleInput>,
    microsoft: Option<MicrosoftInput>,
    custom_attributes: Option<hodor_federation::api::CustomAttributes>,
    precedence: Option<BTreeMap<String, String>>,
    group_mappings: Option<Vec<GroupMapping>>,
    on_disable: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderChangesBody {
    display_name: Option<String>,
    issuer: Option<String>,
    client_id: Option<String>,
    scopes: Option<Vec<String>>,
    creates_users: Option<bool>,
    trusts_email: Option<bool>,
    automatic_linking_domains: Option<Vec<String>>,
    directory: Option<DirectoryInput>,
    saml: Option<SamlInput>,
    apple: Option<AppleChanges>,
    microsoft: Option<MicrosoftInput>,
    custom_attributes: Option<hodor_federation::api::CustomAttributes>,
    precedence: Option<BTreeMap<String, String>>,
    group_mappings: Option<Vec<GroupMapping>>,
    on_disable: Option<String>,
}

/// The optional body of `:disable`: the policy of this time.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableBody {
    policy: Option<String>,
}

/// A precedence as given, its names read.
fn precedence_given(
    given: Option<BTreeMap<String, String>>,
) -> Result<Option<Precedences>, Box<Response>> {
    given
        .map(|given| precedences_from(&given))
        .transpose()
        .map_err(failed)
}

/// A disable policy as given, its name read.
fn disable_policy_given(given: Option<&str>) -> Result<Option<DisablePolicy>, Box<Response>> {
    given.map(DisablePolicy::parse).transpose().map_err(failed)
}

/// No `Debug`: this holds a client secret until it is sealed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientSecretBody {
    client_secret: String,
    /// For Apple only: the identifier of the new key.
    key_id: Option<String>,
}

fn provider_not_found() -> Box<Response> {
    failed(DomainError::not_found(
        "federation.provider_not_found",
        "there is no such identity provider",
    ))
}

/// The federation use cases, or the answer of an installation that has
/// no keys to keep secrets with.
fn federation(state: &AdminState) -> Result<&FederationService, Box<Response>> {
    state.federation.as_ref().ok_or_else(|| {
        problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "federation.not_configured",
            "this installation is not set up to keep the secrets of identity providers",
        )
    })
}

async fn list_providers(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/identity-providers").await?;
            let query = list_query(&hodor_federation::api::PROVIDERS, query.as_deref())?;
            let found = federation(&state)?
                .find_providers(&tenant, &query)
                .await
                .map_err(failed)?;
            let addresses = provider_addresses(&state, &tenant, &slug).await?;
            let page = hodor_kernel::Page {
                items: found
                    .items
                    .iter()
                    .map(|provider| provider_body(provider, &addresses))
                    .collect(),
                next_cursor: found.next_cursor,
            };
            Ok(Json(PageBody::from(page)).into_response())
        }
        .await,
    )
}

async fn create_provider(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "POST", "/identity-providers").await?;
            let new: NewProviderBody = body(&bytes)?;
            // A mapping gives people groups, so it needs what giving a
            // group needs.
            if new.group_mappings.is_some() {
                authorize_also(
                    &state,
                    &tenant,
                    &headers,
                    "POST",
                    "/identity-providers",
                    Permission::GroupsWrite,
                )
                .await?;
            }
            let precedence = precedence_given(new.precedence)?.unwrap_or_default();
            let on_disable = disable_policy_given(new.on_disable.as_deref())?.unwrap_or_default();
            let kind = match new.kind.as_deref() {
                None | Some("openid_connect") => ProviderKind::OpenIdConnect,
                Some("github") => ProviderKind::GitHub,
                Some("ldap") => ProviderKind::Ldap,
                Some("saml") => ProviderKind::Saml,
                Some("apple") => ProviderKind::Apple,
                Some("microsoft") => ProviderKind::Microsoft,
                Some("facebook") => ProviderKind::Facebook,
                Some("linkedin") => ProviderKind::LinkedIn,
                Some(_) => {
                    return Err(failed(DomainError::invalid(
                        "federation.kind_invalid",
                        "an identity provider is of the kind `openid_connect`, `github`, `ldap`, `saml`, `apple`, `microsoft`, `facebook` or `linkedin`",
                    )));
                }
            };
            // Only a kind that has an issuer of its own may leave it out.
            let issuer = new
                .issuer
                .or_else(|| ProviderSettings::default_issuer_for(kind).map(str::to_owned))
                .unwrap_or_default();
            let command = CreateProvider {
                alias: new.alias,
                kind,
                settings: ProviderSettings {
                    // Given for a SAML provider, laid over the usual
                    // attribute names; for any other kind it is refused.
                    saml: new
                        .saml
                        .map(|given| given.over(SamlSettings::new("", ""))),
                    display_name: new.display_name,
                    issuer,
                    client_id: new.client_id,
                    scopes: new
                        .scopes
                        .unwrap_or_else(|| ProviderSettings::default_scopes_for(kind)),
                    creates_users: new
                        .creates_users
                        .unwrap_or(ProviderSettings::creates_users_by_default(kind)),
                    trusts_email: new.trusts_email.unwrap_or(false),
                    automatic_linking_domains: new.automatic_linking_domains.unwrap_or_default(),
                    // Given for a directory, laid over the usual names;
                    // for any other kind it is refused when given.
                    directory: new
                        .directory
                        .map(|given| given.over(DirectorySettings::new("", ""))),
                    // Given for its own kind; refused for any other.
                    apple: new.apple.map(|given| AppleSettings {
                        team_id: given.team_id,
                        key_id: given.key_id,
                    }),
                    microsoft: new.microsoft.map(MicrosoftSettings::from),
                    custom_attributes: new.custom_attributes.unwrap_or_default(),
                    precedence,
                    group_mappings: new.group_mappings.unwrap_or_default(),
                    on_disable,
                },
                client_secret: Secret::from(new.client_secret),
            };
            let provider = federation(&state)?
                .create_provider(&tenant, command, caller)
                .await
                .map_err(failed)?;
            let addresses = provider_addresses(&state, &tenant, &slug).await?;
            let body = provider_body(&provider, &addresses);
            Ok((StatusCode::CREATED, Json(body)).into_response())
        }
        .await,
    )
}

async fn get_provider(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let operation = "/identity-providers/{provider_id}";
            authorize(&state, &tenant, &headers, "GET", operation).await?;
            let id: ProviderId =
                parameter(&parameters, "provider").ok_or_else(provider_not_found)?;
            let provider = federation(&state)?
                .provider(&tenant, id)
                .await
                .map_err(failed)?;
            let addresses = provider_addresses(&state, &tenant, &slug).await?;
            Ok(Json(provider_body(&provider, &addresses)).into_response())
        }
        .await,
    )
}

async fn change_provider(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/identity-providers/{provider_id}";
            let caller = authorize(&state, &tenant, &headers, "PATCH", operation).await?;
            let id: ProviderId =
                parameter(&parameters, "provider").ok_or_else(provider_not_found)?;
            let changes: ProviderChangesBody = body(&bytes)?;
            if changes.group_mappings.is_some() {
                authorize_also(
                    &state,
                    &tenant,
                    &headers,
                    "PATCH",
                    operation,
                    Permission::GroupsWrite,
                )
                .await?;
            }
            let precedence = precedence_given(changes.precedence)?;
            let on_disable = disable_policy_given(changes.on_disable.as_deref())?;
            let federation = federation(&state)?;
            // What is left out stays as it is.
            let current = federation.provider(&tenant, id).await.map_err(failed)?;
            let now = current.snapshot().settings.clone();
            let settings = ProviderSettings {
                saml: match (changes.saml, now.saml) {
                    (Some(given), Some(was)) => Some(given.over(was)),
                    (Some(given), None) => Some(given.over(SamlSettings::new("", ""))),
                    (None, was) => was,
                },
                display_name: changes.display_name.unwrap_or(now.display_name),
                issuer: changes.issuer.unwrap_or(now.issuer),
                client_id: changes.client_id.unwrap_or(now.client_id),
                scopes: changes.scopes.unwrap_or(now.scopes),
                creates_users: changes.creates_users.unwrap_or(now.creates_users),
                trusts_email: changes.trusts_email.unwrap_or(now.trusts_email),
                // Given, the list replaces the one there was.
                automatic_linking_domains: changes
                    .automatic_linking_domains
                    .unwrap_or(now.automatic_linking_domains),
                directory: match (changes.directory, now.directory) {
                    (Some(given), Some(was)) => Some(given.over(was)),
                    (Some(given), None) => Some(given.over(DirectorySettings::new("", ""))),
                    (None, was) => was,
                },
                // Only the team changes here: the key identifier changes
                // with the key. Given for another kind, it is refused.
                apple: match (changes.apple, now.apple) {
                    (Some(given), Some(was)) => Some(AppleSettings {
                        team_id: given.team_id.unwrap_or(was.team_id),
                        key_id: was.key_id,
                    }),
                    (Some(given), None) => Some(AppleSettings {
                        team_id: given.team_id.unwrap_or_default(),
                        key_id: String::new(),
                    }),
                    (None, was) => was,
                },
                // Replaced whole when given.
                microsoft: changes
                    .microsoft
                    .map(MicrosoftSettings::from)
                    .or(now.microsoft),
                custom_attributes: changes.custom_attributes.unwrap_or(now.custom_attributes),
                // Each replaced whole when given.
                precedence: precedence.unwrap_or(now.precedence),
                group_mappings: changes.group_mappings.unwrap_or(now.group_mappings),
                on_disable: on_disable.unwrap_or(now.on_disable),
            };
            let provider = federation
                .change_provider(&tenant, ChangeProvider { id, settings }, caller)
                .await
                .map_err(failed)?;
            let addresses = provider_addresses(&state, &tenant, &slug).await?;
            Ok(Json(provider_body(&provider, &addresses)).into_response())
        }
        .await,
    )
}

async fn change_provider_secret(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/identity-providers/{provider_id}/client-secret";
            let caller = authorize(&state, &tenant, &headers, "PUT", operation).await?;
            let id: ProviderId =
                parameter(&parameters, "provider").ok_or_else(provider_not_found)?;
            let new: ClientSecretBody = body(&bytes)?;
            federation(&state)?
                .change_provider_secret_with_key(
                    &tenant,
                    id,
                    &Secret::from(new.client_secret),
                    new.key_id.as_deref(),
                    caller,
                )
                .await
                .map_err(failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// `POST /identity-providers/{provider_id}:disable` and `:enable`. The
/// action is part of the last segment of the path. Disabling takes an
/// optional body, the policy of this time.
async fn provider_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    Extension(TenantSlug(slug)): Extension<TenantSlug>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let segment: String =
                parameter(&parameters, "provider").ok_or_else(provider_not_found)?;
            let (id, status, operation) = if let Some(id) = segment.strip_suffix(":disable") {
                (
                    id,
                    ProviderStatus::Disabled,
                    "/identity-providers/{provider_id}:disable",
                )
            } else if let Some(id) = segment.strip_suffix(":enable") {
                (
                    id,
                    ProviderStatus::Enabled,
                    "/identity-providers/{provider_id}:enable",
                )
            } else {
                // Checked like the others before it is answered, so that
                // a caller without a token learns nothing about paths.
                authorize(
                    &state,
                    &tenant,
                    &headers,
                    "POST",
                    "/identity-providers/{provider_id}:disable",
                )
                .await?;
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on an identity provider",
                ));
            };
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let id: ProviderId = id.parse().map_err(|_| provider_not_found())?;
            let federation = federation(&state)?;
            let provider = match status {
                ProviderStatus::Disabled => {
                    let given: DisableBody = if bytes.is_empty() {
                        DisableBody::default()
                    } else {
                        body(&bytes)?
                    };
                    let policy = disable_policy_given(given.policy.as_deref())?;
                    federation
                        .disable_provider(&tenant, id, policy, caller)
                        .await
                }
                ProviderStatus::Enabled => federation.enable_provider(&tenant, id, caller).await,
            }
            .map_err(failed)?;
            let addresses = provider_addresses(&state, &tenant, &slug).await?;
            Ok(Json(provider_body(&provider, &addresses)).into_response())
        }
        .await,
    )
}

fn keys(state: &AdminState) -> Result<&KeyService, Box<Response>> {
    state.keys.as_ref().ok_or_else(|| {
        problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "keys.not_configured",
            "this installation is not set up to keep keys",
        )
    })
}

fn key_set_not_found() -> Box<Response> {
    problem(
        StatusCode::NOT_FOUND,
        "keys.key_set_not_found",
        "there is no such key set: it is sig, enc or data",
    )
}

fn key_version_not_found() -> Box<Response> {
    problem(
        StatusCode::NOT_FOUND,
        "keys.version_not_found",
        "the key version does not exist",
    )
}

/// The key set named by the path: `sig`, `enc` or `data`.
fn key_use(name: &str) -> Result<KeyUse, Box<Response>> {
    match name {
        "sig" => Ok(KeyUse::Signing),
        "enc" => Ok(KeyUse::Encryption),
        "data" => Ok(KeyUse::Data),
        _ => Err(key_set_not_found()),
    }
}

/// A key version, without anything of its key: the published key set is
/// where public keys are read.
#[derive(Debug, Serialize)]
struct KeyVersionBody {
    id: String,
    key_use: &'static str,
    algorithm: &'static str,
    state: &'static str,
    provider: String,
    created_at: String,
    activated_at: Option<String>,
    retiring_at: Option<String>,
    retire_after: Option<String>,
    retired_at: Option<String>,
    revoked_at: Option<String>,
    revocation_reason: Option<String>,
}

impl From<&KeyVersion> for KeyVersionBody {
    fn from(version: &KeyVersion) -> Self {
        let state = version.snapshot();
        Self {
            id: state.id.to_string(),
            key_use: version.key_use().as_str(),
            algorithm: state.algorithm.as_str(),
            state: state.state.as_str(),
            provider: state.provider.clone(),
            created_at: written(state.created_at),
            activated_at: state.activated_at.map(written),
            retiring_at: state.retiring_at.map(written),
            retire_after: state.retire_after.map(written),
            retired_at: state.retired_at.map(written),
            revoked_at: state.revoked_at.map(written),
            revocation_reason: state.revocation_reason.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct KeyVersionsBody {
    items: Vec<KeyVersionBody>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateBody {
    algorithm: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    reason: String,
}

async fn list_key_versions(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/keys/{key_set}").await?;
            let keys = keys(&state)?;
            let name: String = parameter(&parameters, "key_set").ok_or_else(key_set_not_found)?;
            let key_use = key_use(&name)?;
            let set = keys.key_set(&tenant, key_use).await.map_err(failed)?;
            let items = set.versions().iter().map(KeyVersionBody::from).collect();
            Ok(Json(KeyVersionsBody { items }).into_response())
        }
        .await,
    )
}

async fn key_set_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            // Checked before the action is read, so that a caller without a
            // token learns nothing about paths.
            let caller =
                authorize(&state, &tenant, &headers, "POST", "/keys/{key_set}:rotate").await?;
            let keys = keys(&state)?;
            let segment: String =
                parameter(&parameters, "key_set").ok_or_else(key_set_not_found)?;
            let Some(name) = segment.strip_suffix(":rotate") else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a key set",
                ));
            };
            let key_use = key_use(name)?;
            let (default, unsuitable) = match key_use {
                KeyUse::Signing => (
                    KeyAlgorithm::DEFAULT_SIGNING,
                    "the algorithm does not sign: ES256, RS256, PS256 or EdDSA",
                ),
                KeyUse::Encryption => (
                    KeyAlgorithm::RsaOaep256,
                    "the algorithm does not decrypt: RSA-OAEP-256 or ECDH-ES",
                ),
                KeyUse::Data => {
                    return Err(problem(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "keys.rotation_not_offered",
                        "only the signing and encryption key sets are rotated by hand",
                    ));
                }
            };
            let asked: RotateBody = if bytes.is_empty() {
                RotateBody::default()
            } else {
                body(&bytes)?
            };
            let algorithm = match asked.algorithm.as_deref() {
                None => default,
                Some(name) => KeyAlgorithm::from_name(name)
                    .filter(|algorithm| algorithm.key_use() == key_use)
                    .ok_or_else(|| {
                        problem(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "keys.algorithm_unsuitable",
                            unsuitable,
                        )
                    })?,
            };
            let version = keys
                .rotate_now(&tenant, algorithm, &state.key_rotation, caller)
                .await
                .map_err(failed)?;
            Ok(Json(KeyVersionBody::from(&version)).into_response())
        }
        .await,
    )
}

async fn key_version_action(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let operation = "/keys/{key_set}/versions/{version_id}:revoke";
            let caller = authorize(&state, &tenant, &headers, "POST", operation).await?;
            let keys = keys(&state)?;
            let name: String = parameter(&parameters, "key_set").ok_or_else(key_set_not_found)?;
            let key_use = key_use(&name)?;
            let segment: String =
                parameter(&parameters, "version").ok_or_else(key_version_not_found)?;
            let Some(id) = segment.strip_suffix(":revoke") else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a key version",
                ));
            };
            let id: KeyVersionId = id.parse().map_err(|_| key_version_not_found())?;
            let asked: RevokeBody = body(&bytes)?;
            // A version of another key set is not found in this one.
            let set = keys.key_set(&tenant, key_use).await.map_err(failed)?;
            if set.version(id).is_none() {
                return Err(key_version_not_found());
            }
            let version = keys
                .revoke(&tenant, id, &asked.reason, caller)
                .await
                .map_err(failed)?;
            Ok(Json(KeyVersionBody::from(&version)).into_response())
        }
        .await,
    )
}
