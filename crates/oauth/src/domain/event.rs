//! What the OAuth context tells the rest of the system. Events carry
//! identifiers, names and audiences; never a secret or its hash.

use crate::domain::application::{ApplicationId, SamlClientId};
use crate::domain::authorization::GrantId;
use crate::domain::authorization_details::AuthorizationDetailsTypeId;
use crate::domain::backchannel::LogoutDeliveryId;
use crate::domain::backchannel_authentication::BackchannelRequestId;
use crate::domain::backchannel_notification::BackchannelNotificationId;
use crate::domain::claim_mapper::ClaimMapperId;
use crate::domain::client::ClientId;
use crate::domain::client_certificate::ClientCertificateAuthorityId;
use crate::domain::device_authorization::DeviceAuthorizationId;
use crate::domain::initial_access_token::InitialAccessTokenId;
use crate::domain::jwt_bearer::{AssertionIssuerId, LinkedProviderId};
use crate::domain::refresh::RefreshFamilyId;
use crate::domain::resource_server::ResourceServerId;
use crate::domain::secret::ClientSecretId;
use crate::domain::software_statement::SoftwareStatementIssuerId;
use hodor_kernel::{DomainEvent, Timestamp, UserId};
use hodor_session::api::SessionId;
use serde::Serialize;

/// An event of the OAuth context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum OauthEvent {
    /// One browser decision on the release of an assertion.
    SamlConsentDecided {
        /// The registered client.
        client_id: SamlClientId,
        /// Whether the person approved this sign-on.
        approved: bool,
    },
    /// A fresh authentication request was accepted for signing.
    SamlRequestAccepted {
        /// The selected client.
        client_id: SamlClientId,
    },
    /// A SAML service provider was registered.
    SamlClientRegistered {
        /// Application that owns this registration.
        application_id: ApplicationId,
        /// SAML registration.
        client_id: SamlClientId,
    },
    /// The approved signing keys of a SAML service provider changed.
    SamlSigningKeysChanged {
        /// Owner of the registration.
        application_id: ApplicationId,
        /// Updated registration.
        client_id: SamlClientId,
    },
    /// A SAML service provider was removed.
    SamlClientRemoved {
        /// Application that owned this registration.
        application_id: ApplicationId,
        /// SAML registration.
        client_id: SamlClientId,
    },
    /// An application was registered.
    ApplicationCreated {
        /// The application.
        application_id: ApplicationId,
        /// Its name.
        name: String,
    },
    /// An application's settings changed.
    ApplicationChanged {
        /// The application.
        application_id: ApplicationId,
        /// Its name.
        name: String,
    },
    /// An application was enabled.
    ApplicationEnabled {
        /// The application.
        application_id: ApplicationId,
    },
    /// An application was disabled.
    ApplicationDisabled {
        /// The application.
        application_id: ApplicationId,
    },
    /// A client was created.
    ClientCreated {
        /// The client.
        client_id: ClientId,
        /// Its application.
        application_id: ApplicationId,
        /// `confidential` or `public`.
        client_type: &'static str,
        /// The service account or agent it acts as, if any.
        principal_id: Option<UserId>,
    },
    /// A client's settings changed.
    ClientChanged {
        /// The client.
        client_id: ClientId,
        /// Its application.
        application_id: ApplicationId,
        /// `confidential` or `public`.
        client_type: &'static str,
        /// The service account or agent it acts as, if any.
        principal_id: Option<UserId>,
    },
    /// A client was enabled.
    ClientEnabled {
        /// The client.
        client_id: ClientId,
    },
    /// A client was disabled.
    ClientDisabled {
        /// The client.
        client_id: ClientId,
    },
    /// A client was marked for access tokens through the browser, or the
    /// scopes of its mark changed.
    ClientBrowserAccessTokensMarked {
        /// The client.
        client_id: ClientId,
        /// Its application.
        application_id: ApplicationId,
        /// The scopes of the mark, beyond those of OpenID Connect.
        scopes: Vec<String>,
    },
    /// A client's mark for access tokens through the browser was removed.
    ClientBrowserAccessTokensUnmarked {
        /// The client.
        client_id: ClientId,
        /// Its application.
        application_id: ApplicationId,
    },
    /// A client got a new secret.
    ClientSecretIssued {
        /// The client.
        client_id: ClientId,
        /// The secret's identifier.
        secret_id: ClientSecretId,
        /// When it stops working.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// A secret of a client stopped working before it expired.
    ClientSecretRevoked {
        /// The client.
        client_id: ClientId,
        /// The secret's identifier.
        secret_id: ClientSecretId,
    },
    /// A client got a public key.
    ClientKeyAdded {
        /// The client.
        client_id: ClientId,
        /// The `kid` of the key.
        key_id: String,
    },
    /// A public key of a client was removed.
    ClientKeyRemoved {
        /// The client.
        client_id: ClientId,
        /// The `kid` of the key.
        key_id: String,
    },
    /// An authority for client certificates was added to the tenant.
    ClientCertificateAuthorityAdded {
        /// The authority.
        authority_id: ClientCertificateAuthorityId,
        /// Its name.
        name: String,
        /// The SHA-256 of its certificate, in lowercase hexadecimal.
        fingerprint: String,
    },
    /// An authority for client certificates was removed from the tenant.
    ClientCertificateAuthorityRemoved {
        /// The authority.
        authority_id: ClientCertificateAuthorityId,
        /// Its name.
        name: String,
        /// The SHA-256 of its certificate, in lowercase hexadecimal.
        fingerprint: String,
    },
    /// A resource server was registered.
    ResourceServerCreated {
        /// The resource server.
        resource_server_id: ResourceServerId,
        /// Its audience.
        audience: String,
    },
    /// A resource server's name or scopes changed.
    ResourceServerChanged {
        /// The resource server.
        resource_server_id: ResourceServerId,
        /// Its audience.
        audience: String,
    },
    /// A type of authorization details was registered on a resource
    /// server.
    AuthorizationDetailsTypeCreated {
        /// The resource server.
        resource_server_id: ResourceServerId,
        /// The type, by its identifier.
        authorization_details_type_id: AuthorizationDetailsTypeId,
        /// What a detail's `type` holds.
        #[serde(rename = "type")]
        type_name: String,
        /// The SHA-256 of its schema, in hexadecimal.
        schema_sha256: String,
    },
    /// A type of authorization details was given new words or a new
    /// schema.
    AuthorizationDetailsTypeChanged {
        /// The resource server.
        resource_server_id: ResourceServerId,
        /// The type, by its identifier.
        authorization_details_type_id: AuthorizationDetailsTypeId,
        /// What a detail's `type` holds.
        #[serde(rename = "type")]
        type_name: String,
        /// The SHA-256 of its schema, in hexadecimal.
        schema_sha256: String,
    },
    /// A type of authorization details was removed, and with it from the
    /// types every client may ask for.
    AuthorizationDetailsTypeRemoved {
        /// The resource server.
        resource_server_id: ResourceServerId,
        /// The type, by its identifier.
        authorization_details_type_id: AuthorizationDetailsTypeId,
        /// What a detail's `type` held.
        #[serde(rename = "type")]
        type_name: String,
    },
    /// An authorization code was issued. Never carries the code or its
    /// hash.
    AuthorizationCodeIssued {
        /// The client it was issued to.
        client_id: ClientId,
        /// The grant it was issued under.
        grant_id: GrantId,
        /// The person who signed in.
        user_id: UserId,
    },
    /// An ID token was issued through the browser, by the authorization
    /// endpoint. Never the token.
    IdTokenIssued {
        /// The client it was issued to.
        client_id: ClientId,
        /// The grant it was issued under.
        grant_id: GrantId,
        /// The person who signed in.
        user_id: UserId,
    },
    /// A grant was revoked, and everything issued from it with it.
    GrantRevoked {
        /// The grant.
        grant_id: GrantId,
        /// Its client.
        client_id: ClientId,
        /// Why, such as `code_reused`.
        reason: &'static str,
    },
    /// A person agreed to what a client asked for.
    ConsentGiven {
        /// The client.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// The scopes the consent now holds.
        scopes: Vec<String>,
        /// The types of the request's authorization details, when it had
        /// any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// A person refused what a client asked for.
    ConsentRefused {
        /// The client.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// The types of the request's authorization details, when it had
        /// any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// A consent was withdrawn, and the grants made under it revoked.
    ConsentWithdrawn {
        /// The client.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// `person` or `administrator`.
        by: &'static str,
    },
    /// A person signed an application out of one of their sessions: its
    /// grants made in the session were revoked, and it is to be told.
    ApplicationSignedOut {
        /// The client.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// The session it was signed out of.
        session_id: SessionId,
    },
    /// An access token was issued. Never carries the token.
    AccessTokenIssued {
        /// The client it was issued to.
        client_id: ClientId,
        /// The grant it was issued under.
        grant_id: GrantId,
        /// The person it speaks for.
        user_id: UserId,
        /// The token's `jti`.
        token_id: String,
        /// When it expires.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
        /// The types of the token's authorization details, when it has
        /// any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// An access token was issued through the browser, by the
    /// authorization endpoint, to a marked client. Never carries the token.
    BrowserAccessTokenIssued {
        /// The client it was issued to.
        client_id: ClientId,
        /// The grant it was issued under.
        grant_id: GrantId,
        /// The person it speaks for.
        user_id: UserId,
        /// The token's `jti`.
        token_id: String,
        /// When it expires.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// An access token was issued to a client for itself, with client
    /// credentials. Never carries the token.
    ClientAccessTokenIssued {
        /// The client.
        client_id: ClientId,
        /// The service account or agent the client acts as, if it is bound
        /// to one: the token's `sub`.
        principal_id: Option<UserId>,
        /// The token's `jti`.
        token_id: String,
        /// When it expires.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// A family of refresh tokens started with a code. Never carries a
    /// token or its hash.
    RefreshTokenFamilyStarted {
        /// The family.
        family_id: RefreshFamilyId,
        /// The grant it belongs to.
        grant_id: GrantId,
        /// The client.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// Whether it outlives its session.
        offline: bool,
    },
    /// A family of refresh tokens moved one generation.
    RefreshTokenRotated {
        /// The family.
        family_id: RefreshFamilyId,
        /// The client.
        client_id: ClientId,
        /// The generation it moved to.
        generation: i32,
    },
    /// A family of refresh tokens was revoked.
    RefreshTokenFamilyRevoked {
        /// The family.
        family_id: RefreshFamilyId,
        /// The grant it belongs to.
        grant_id: GrantId,
        /// The client.
        client_id: ClientId,
        /// Why: `refresh_token_reused`, `other_client` or
        /// `revoked_by_client`.
        reason: &'static str,
    },
    /// An agent exchanged a person's token for one it holds on the
    /// person's behalf. Never carries a token.
    TokenExchanged {
        /// The agent's client that asked.
        client_id: ClientId,
        /// The person the new token is about, its `sub`.
        subject_id: String,
        /// Every actor of the new token, the newest first.
        actors: Vec<String>,
        /// The audience the new token is for.
        audience: String,
        /// The new token's `jti`.
        token_id: String,
        /// When it expires.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
        /// The types of the new token's authorization details, when it
        /// has any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// A claim mapper was created.
    ClaimMapperCreated {
        /// The mapper.
        claim_mapper_id: ClaimMapperId,
        /// Its client.
        client_id: ClientId,
        /// The claim it writes.
        claim: String,
        /// The tokens it writes into.
        targets: Vec<&'static str>,
        /// The kind of its source; never a constant's value.
        source: &'static str,
    },
    /// A claim mapper was replaced.
    ClaimMapperChanged {
        /// The mapper.
        claim_mapper_id: ClaimMapperId,
        /// Its client.
        client_id: ClientId,
        /// The claim it writes.
        claim: String,
        /// The tokens it writes into.
        targets: Vec<&'static str>,
        /// The kind of its source; never a constant's value.
        source: &'static str,
    },
    /// A claim mapper was deleted.
    ClaimMapperDeleted {
        /// The mapper.
        claim_mapper_id: ClaimMapperId,
        /// Its client.
        client_id: ClientId,
        /// The claim it wrote.
        claim: String,
    },
    /// An access token was revoked. Never carries the token.
    AccessTokenRevoked {
        /// The client it was issued to.
        client_id: ClientId,
        /// The token's `jti`.
        token_id: String,
        /// Why: `revoked_by_client`, or `workload_disabled` or
        /// `workload_deleted` when its workload was.
        reason: &'static str,
    },
    /// The client registration settings of the tenant were replaced.
    ClientRegistrationChanged {
        /// Whether clients may register themselves.
        enabled: bool,
        /// The application registered clients belong to.
        application_id: Option<ApplicationId>,
        /// The ways a registration may be allowed.
        ways: Vec<&'static str>,
        /// How many clients the application of registered clients may hold.
        max_clients: u32,
        /// The registration policy, as the administration interface writes
        /// it.
        policy: serde_json::Value,
    },
    /// An initial access token was made. Never carries the token or its
    /// hash.
    InitialAccessTokenIssued {
        /// The token.
        token_id: InitialAccessTokenId,
        /// Its name.
        name: String,
        /// How many registrations it allows.
        max_registrations: u32,
        /// When it stops working.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// An initial access token was revoked.
    InitialAccessTokenRevoked {
        /// The token.
        token_id: InitialAccessTokenId,
    },
    /// An initial access token allowed a registration.
    InitialAccessTokenUsed {
        /// The token.
        token_id: InitialAccessTokenId,
        /// How many registrations it has allowed, this one included.
        registrations: u32,
    },
    /// A client registered itself at the registration endpoint. Never
    /// carries its secret or the address it registered from.
    ClientRegistered {
        /// The client.
        client_id: ClientId,
        /// Its application, the tenant's application of registered clients.
        application_id: ApplicationId,
        /// The way that allowed it: `initial_access_token`,
        /// `software_statement` or `open`.
        way: &'static str,
        /// The initial access token that allowed it, if one did.
        #[serde(skip_serializing_if = "Option::is_none")]
        token_id: Option<InitialAccessTokenId>,
        /// The issuer of the software statement it came with, if one was
        /// accepted. The statement itself is not kept.
        #[serde(skip_serializing_if = "Option::is_none")]
        issuer_id: Option<SoftwareStatementIssuerId>,
    },
    /// A tenant named an issuer of software statements it trusts.
    SoftwareStatementIssuerAdded {
        /// The issuer's identifier.
        issuer_id: SoftwareStatementIssuerId,
        /// The `iss` its statements hold.
        issuer: String,
        /// Its name.
        name: String,
        /// How many keys it was given; none when it has an address.
        keys: usize,
        /// Its key set address, if its keys are there.
        #[serde(skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<String>,
    },
    /// A tenant stopped trusting an issuer of software statements.
    SoftwareStatementIssuerRemoved {
        /// The issuer's identifier.
        issuer_id: SoftwareStatementIssuerId,
        /// The `iss` its statements held.
        issuer: String,
    },
    /// A registered client changed its registration with its registration
    /// access token, which was replaced. Never carries a token.
    RegisteredClientChanged {
        /// The client.
        client_id: ClientId,
        /// Its application.
        application_id: ApplicationId,
    },
    /// A registered client removed its registration, and was deleted with
    /// everything that named it.
    RegisteredClientRemoved {
        /// The client, which no longer exists.
        client_id: ClientId,
        /// The application it belonged to.
        application_id: ApplicationId,
    },
    /// A logout token was not delivered: every attempt failed, or its
    /// client could no longer be sent to. Never carries the address or the
    /// token.
    BackchannelLogoutSetAside {
        /// The delivery.
        delivery_id: LogoutDeliveryId,
        /// The client it was for.
        client_id: ClientId,
        /// The session that ended.
        session_id: SessionId,
        /// How many attempts were made.
        attempts: u32,
    },
    /// A client asked, through the backchannel, for a person's sign-in.
    /// Never carries the hint, the binding message or `auth_req_id`.
    BackchannelAuthenticationRequested {
        /// The request.
        request_id: BackchannelRequestId,
        /// The client that asked.
        client_id: ClientId,
        /// The person the hint named.
        user_id: UserId,
        /// When the request expires.
        expires_at: Timestamp,
    },
    /// The person approved a backchannel authentication request.
    BackchannelAuthenticationApproved {
        /// The request.
        request_id: BackchannelRequestId,
        /// The client that asked.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// Where the answer came from: `account_page` or `device_service`.
        through: &'static str,
        /// The types of the request's authorization details, when it had
        /// any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// The person denied a backchannel authentication request.
    BackchannelAuthenticationDenied {
        /// The request.
        request_id: BackchannelRequestId,
        /// The client that asked.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// Where the answer came from: `account_page` or `device_service`.
        through: &'static str,
    },
    /// A device asked for a device code and a user code. Never carries
    /// either.
    DeviceAuthorizationRequested {
        /// The request.
        request_id: DeviceAuthorizationId,
        /// The client that asked.
        client_id: ClientId,
        /// When the request expires.
        expires_at: Timestamp,
    },
    /// A person approved a device authorization request on the device
    /// page.
    DeviceAuthorizationApproved {
        /// The request.
        request_id: DeviceAuthorizationId,
        /// The client that asked.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
        /// The types of the request's authorization details, when it had
        /// any; never their values.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        authorization_details_types: Vec<String>,
    },
    /// A person denied a device authorization request on the device page.
    DeviceAuthorizationDenied {
        /// The request.
        request_id: DeviceAuthorizationId,
        /// The client that asked.
        client_id: ClientId,
        /// The person.
        user_id: UserId,
    },
    /// A notification of ping or push failed for the last time, was
    /// refused by its client, or could no longer be sent. Never carries the
    /// address, the notification token or `auth_req_id`.
    BackchannelNotificationSetAside {
        /// The notification.
        notification_id: BackchannelNotificationId,
        /// The request it was about.
        request_id: BackchannelRequestId,
        /// The client it was for.
        client_id: ClientId,
        /// How many attempts were made.
        attempts: u32,
    },
    /// A tenant named an issuer of assertions for the JWT bearer grant.
    AssertionIssuerAdded(DescribedAssertionIssuer),
    /// An issuer of assertions was changed.
    AssertionIssuerChanged(DescribedAssertionIssuer),
    /// A tenant stopped trusting an issuer of assertions: its tokens
    /// stopped being in force with it.
    AssertionIssuerRemoved {
        /// The issuer's identifier.
        issuer_id: AssertionIssuerId,
        /// The `iss` its assertions held.
        issuer: String,
    },
    /// An access token was issued for an assertion of the JWT bearer
    /// grant, the client its actor. Never carries the assertion or its
    /// `sub`.
    JwtBearerTokenIssued {
        /// The client that presented the assertion.
        client_id: ClientId,
        /// The issuer that signed it.
        issuer_id: AssertionIssuerId,
        /// The issuer's `iss`.
        issuer: String,
        /// The assertion's `jti`.
        assertion_jti: String,
        /// The person or the workload the token is for.
        subject_id: UserId,
        /// `person`, `service_account` or `agent`.
        subject_kind: &'static str,
        /// The token's scopes.
        scopes: Vec<String>,
        /// The token's audiences.
        audiences: Vec<String>,
        /// The token's `jti`.
        token_id: String,
        /// When the token expires.
        expires_at: Timestamp,
    },
    /// An assertion whose signature verified was refused: replayed, or its
    /// subject mapped to nobody, or to someone who may not act. Never
    /// carries its `sub`.
    JwtBearerAssertionRefused {
        /// The client that presented it.
        client_id: ClientId,
        /// The issuer that signed it.
        issuer_id: AssertionIssuerId,
        /// The issuer's `iss`.
        issuer: String,
        /// The assertion's `jti`.
        assertion_jti: String,
        /// `replayed`, `subject_unknown` or `subject_inactive`.
        reason: &'static str,
        /// The person or the workload found, when one was.
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_id: Option<UserId>,
        /// Its kind, when one was found.
        #[serde(skip_serializing_if = "Option::is_none")]
        subject_kind: Option<&'static str>,
    },
}

/// An issuer of assertions as its events describe it: never a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DescribedAssertionIssuer {
    /// Its identifier.
    pub issuer_id: AssertionIssuerId,
    /// The `iss` its assertions hold.
    pub issuer: String,
    /// Its name.
    pub name: String,
    /// How many keys it was given; none when it has an address.
    pub keys: usize,
    /// Its key set address, if its keys are there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Its algorithms.
    pub algorithms: Vec<&'static str>,
    /// The clients it lists.
    pub client_ids: Vec<String>,
    /// The scopes it may give.
    pub scopes: Vec<String>,
    /// The most lifetime of its assertions, in seconds.
    pub max_lifetime_seconds: i64,
    /// `user_id`, `linked_identity` or `workload_bindings`.
    pub subject_rule: &'static str,
    /// The identity provider of `linked_identity`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_provider_id: Option<LinkedProviderId>,
    /// How many bindings `workload_bindings` has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bindings: Option<usize>,
}

impl DomainEvent for OauthEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::SamlClientRegistered { .. } => "oauth.saml_client_registered",
            Self::SamlSigningKeysChanged { .. } => "oauth.saml_signing_keys_changed",
            Self::SamlClientRemoved { .. } => "oauth.saml_client_removed",
            Self::SamlConsentDecided { .. } => "oauth.saml_consent_decided",
            Self::SamlRequestAccepted { .. } => "oauth.saml_request_accepted",
            Self::ApplicationCreated { .. } => "oauth.application_created",
            Self::ApplicationChanged { .. } => "oauth.application_changed",
            Self::ApplicationEnabled { .. } => "oauth.application_enabled",
            Self::ApplicationDisabled { .. } => "oauth.application_disabled",
            Self::ClientCreated { .. } => "oauth.client_created",
            Self::ClientChanged { .. } => "oauth.client_changed",
            Self::ClientEnabled { .. } => "oauth.client_enabled",
            Self::ClientDisabled { .. } => "oauth.client_disabled",
            Self::ClientBrowserAccessTokensMarked { .. } => {
                "oauth.client_browser_access_tokens_marked"
            }
            Self::ClientBrowserAccessTokensUnmarked { .. } => {
                "oauth.client_browser_access_tokens_unmarked"
            }
            Self::ClientSecretIssued { .. } => "oauth.client_secret_issued",
            Self::ClientSecretRevoked { .. } => "oauth.client_secret_revoked",
            Self::ClientKeyAdded { .. } => "oauth.client_key_added",
            Self::ClientKeyRemoved { .. } => "oauth.client_key_removed",
            Self::ClientCertificateAuthorityAdded { .. } => {
                "oauth.client_certificate_authority_added"
            }
            Self::ClientCertificateAuthorityRemoved { .. } => {
                "oauth.client_certificate_authority_removed"
            }
            Self::ResourceServerCreated { .. } => "oauth.resource_server_created",
            Self::ResourceServerChanged { .. } => "oauth.resource_server_changed",
            Self::AuthorizationDetailsTypeCreated { .. } => {
                "oauth.authorization_details_type_created"
            }
            Self::AuthorizationDetailsTypeChanged { .. } => {
                "oauth.authorization_details_type_changed"
            }
            Self::AuthorizationDetailsTypeRemoved { .. } => {
                "oauth.authorization_details_type_removed"
            }
            Self::AuthorizationCodeIssued { .. } => "oauth.authorization_code_issued",
            Self::IdTokenIssued { .. } => "oauth.id_token_issued",
            Self::GrantRevoked { .. } => "oauth.grant_revoked",
            Self::ConsentGiven { .. } => "oauth.consent_given",
            Self::ConsentRefused { .. } => "oauth.consent_refused",
            Self::ConsentWithdrawn { .. } => "oauth.consent_withdrawn",
            Self::ApplicationSignedOut { .. } => "oauth.application_signed_out",
            Self::AccessTokenIssued { .. } => "oauth.access_token_issued",
            Self::BrowserAccessTokenIssued { .. } => "oauth.browser_access_token_issued",
            Self::ClientAccessTokenIssued { .. } => "oauth.client_access_token_issued",
            Self::RefreshTokenFamilyStarted { .. } => "oauth.refresh_token_family_started",
            Self::RefreshTokenRotated { .. } => "oauth.refresh_token_rotated",
            Self::RefreshTokenFamilyRevoked { .. } => "oauth.refresh_token_family_revoked",
            Self::ClaimMapperCreated { .. } => "oauth.claim_mapper_created",
            Self::ClaimMapperChanged { .. } => "oauth.claim_mapper_changed",
            Self::ClaimMapperDeleted { .. } => "oauth.claim_mapper_deleted",
            Self::AccessTokenRevoked { .. } => "oauth.access_token_revoked",
            Self::TokenExchanged { .. } => "oauth.token_exchanged",
            Self::BackchannelLogoutSetAside { .. } => "oauth.backchannel_logout_set_aside",
            Self::ClientRegistrationChanged { .. } => "oauth.client_registration_changed",
            Self::InitialAccessTokenIssued { .. } => "oauth.initial_access_token_issued",
            Self::InitialAccessTokenRevoked { .. } => "oauth.initial_access_token_revoked",
            Self::InitialAccessTokenUsed { .. } => "oauth.initial_access_token_used",
            Self::ClientRegistered { .. } => "oauth.client_registered",
            Self::RegisteredClientChanged { .. } => "oauth.registered_client_changed",
            Self::RegisteredClientRemoved { .. } => "oauth.registered_client_removed",
            Self::SoftwareStatementIssuerAdded { .. } => "oauth.software_statement_issuer_added",
            Self::SoftwareStatementIssuerRemoved { .. } => {
                "oauth.software_statement_issuer_removed"
            }
            Self::BackchannelAuthenticationRequested { .. } => {
                "oauth.backchannel_authentication_requested"
            }
            Self::BackchannelAuthenticationApproved { .. } => {
                "oauth.backchannel_authentication_approved"
            }
            Self::BackchannelAuthenticationDenied { .. } => {
                "oauth.backchannel_authentication_denied"
            }
            Self::BackchannelNotificationSetAside { .. } => {
                "oauth.backchannel_notification_set_aside"
            }
            Self::DeviceAuthorizationRequested { .. } => "oauth.device_authorization_requested",
            Self::DeviceAuthorizationApproved { .. } => "oauth.device_authorization_approved",
            Self::DeviceAuthorizationDenied { .. } => "oauth.device_authorization_denied",
            Self::AssertionIssuerAdded(_) => "oauth.assertion_issuer_added",
            Self::AssertionIssuerChanged(_) => "oauth.assertion_issuer_changed",
            Self::AssertionIssuerRemoved { .. } => "oauth.assertion_issuer_removed",
            Self::JwtBearerTokenIssued { .. } => "oauth.jwt_bearer_token_issued",
            Self::JwtBearerAssertionRefused { .. } => "oauth.jwt_bearer_assertion_refused",
        }
    }
}
