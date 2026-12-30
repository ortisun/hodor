//! HTTP layer of Hodor.
//!
//! This crate turns HTTP requests into calls on the contexts' use cases and
//! their results back into responses. It owns what is common to every
//! route: resolving the tenant from the URL, request identifiers, security
//! headers, limits, error documents and health endpoints.
//!
//! It never depends on an adapter. What it needs from the outside world
//! comes in through traits ([`TenantResolver`], [`ReadinessCheck`]) that the
//! composition root implements.

mod address;
mod admin;
mod authority_bundle;
mod authorization_api;
mod authorize;
mod backchannel_requests;
mod bearer;
mod branding;
mod check_session;
mod claims;
mod client_address;
mod client_documents;
mod consent;
mod cross_origin;
mod device;
mod form_post;
mod forwarded_identity;
mod health;
mod interaction;
mod invitations;
mod key_set;
mod logout;
mod mcp;
mod openid;
mod pages;
mod personal_data;
mod policy_agent;
mod problem;
mod registration;
mod request;
mod request_limits;
mod saml_idp;
mod saml_logout;
mod scim;
mod server;
mod signed_out;
mod tenant;
mod token;

pub use address::RequestAddress;
pub use admin::{
    ADMIN_CHANGES_WITHOUT_A_READ, ADMIN_CONDITIONAL_CHANGES, ADMIN_LISTS, ADMIN_OPENAPI,
    ADMIN_OPERATIONS, ADMIN_RECENT_AUTHENTICATION, AdminState, CERTIFICATE_AUTHORITY_AUDIENCE,
    ConsoleState, IfMatch, PREVIEW_CONTENT_SECURITY_POLICY, admin_routes, console_routes,
    record_posture,
};
pub use authority_bundle::authority_bundle_routes;
pub use authorization_api::{
    AUTHORIZATION_API_AUDIENCE, AUTHORIZATION_OPENAPI, AUTHORIZATION_OPERATIONS, ApiKeyAccess,
    AuthorizationApiState, EVALUATE_SCOPE, EXPLAIN_SCOPE, SIMULATE_SCOPE, authorization_api_routes,
};
pub use authorize::{AuthorizationState, authorization_routes};
pub use backchannel_requests::{BackchannelRequestsState, backchannel_request_routes};
pub use branding::{
    BRANDING_CACHE_CONTROL, BrandingState, LOGO_CONTENT_SECURITY_POLICY, branding_routes,
    logo_address, tenant_description_routes, theme_address,
};
pub use check_session::{BROWSER_STATE_COOKIE, CHECK_SESSION_CONTENT_SECURITY_POLICY};
pub use client_address::{
    AddressRange, ForwardedHeader, Ignored, InvalidGateway, InvalidRange, MAX_FORWARDED_HOPS,
    TrustedProxies, parse_gateways, parse_ranges,
};
pub use client_documents::ClientDocuments;
pub use consent::{ConsentState, consent_routes};
pub use cross_origin::{PREFLIGHT_MAX_AGE_SECONDS, with_cross_origin};
pub use device::{DeviceState, device_routes};
pub use forwarded_identity::IdentityHeader;
pub use health::{Health, ReadinessCheck, ops_router, tenant_host_routes};
pub use interaction::{InteractionState, browser_sessions, interaction_routes};
pub use invitations::{InvitationState, invitation_routes};
pub use key_set::key_set_routes;
pub use logout::{LogoutState, logout_routes};
pub use mcp::mcp_routes;
pub use openid::{DiscoveryState, UserInfoState, discovery_routes, userinfo_routes};
pub use pages::{
    CONSOLE_ASSETS_PATH, CONSOLE_CONTENT_SECURITY_POLICY, CONSOLE_PATHS, PAGE_ASSETS_PATH,
    PAGE_PATHS, PAGES_CONTENT_SECURITY_POLICY, PROVIDER_CALLBACK_PAGE, Pages,
};
pub use personal_data::PersonalData;
pub use policy_agent::policy_agent_routes;
pub use problem::Problem;
pub use registration::{RegistrationState, registration_routes};
pub use request::ClientAddress;
pub use request_limits::RequestLimiting;
pub use saml_idp::{SamlIdp, saml_idp_routes};
pub use saml_logout::SamlLogout;
pub use scim::{SCIM_AUDIENCE, SCIM_MEDIA_TYPE, SCIM_SCOPE, ScimState, scim_routes};
pub use server::{Limits, public_router, public_router_behind, public_router_limited, serve};
pub use signed_out::{FrontChannel, SIGNED_OUT_PAGE};
pub use tenant::{HostedTenant, ResolvedTenant, TenantResolver, TenantSlug, TenantStatus};
pub use token::{TokenState, token_routes};
