//! The use cases of the token endpoint: authenticating the client, and
//! exchanging a code, a refresh token or the client's own credentials for
//! tokens.

use crate::application::authorization::AuthorizationCodeService;
use crate::application::backchannel_authentication::BackchannelPorts;
use crate::application::claim_mapper::{ClaimMapping, MappedToken};
use crate::application::client_keys::{ClientKeySets, encrypted_to_client, keys_of};
use crate::application::dpop::{DpopProofs, PROOFS_NOT_CHECKED, ProofRequest};
use crate::application::pairwise::{PairwiseSubjects, session_for, subject_for};
use crate::application::ports::{
    AccessTokenRecordStore, ApplicationStore, AuthorizationDetailsTypeStore, CertificateCheck,
    ClientAssertionStore, ClientCertificateAuthorityStore, ClientStore, GrantStore,
    PersonMemberships, PersonStanding, RefreshTokenStore, ResourceServerStore,
};
use crate::domain::authorization::{
    AuthorizationCode, AuthorizationRequest, Grant, SignedInPerson, still_answerable,
};
use crate::domain::authorization::{CodePresentation, GrantStatus};
use crate::domain::authorization_details::{AuthorizationDetails, INVALID_AUTHORIZATION_DETAILS};
use crate::domain::backchannel_notification::{AUTH_REQ_ID_CLAIM, REFRESH_TOKEN_HASH_CLAIM};
use crate::domain::binding::{Binding, CONFIRMATION_CLAIM, CertificateThumbprint, Presented};
use crate::domain::browser_access::{browser_access_token_lifetime, browser_access_token_scopes};
use crate::domain::claim_mapper::{ClaimTarget, add_mapped_claims};
use crate::domain::claims_parameter::add_asked_claims;
use crate::domain::client::{
    AuthenticationMethod, Client, ClientId, ClientType, GrantType, TokenPolicy,
};
use crate::domain::dpop::KeyThumbprint;
use crate::domain::event::OauthEvent;
use crate::domain::forwarded::presented_thumbprint;
use crate::domain::introspection::AccessTokenRecord;
use crate::domain::openid::{
    IdTokenHashes, IdTokenNames, PersonClaims, SignInFacts, asks_for_openid, claims_of_scopes,
    id_token_claims, id_token_claims_for, id_token_header, left_half_hash,
};
use crate::domain::profile::SecurityProfile;
use crate::domain::refresh::{
    DEFAULT_RETRY_WINDOW, FAMILY_SECRET_PURPOSE, FamilySecret, LONGEST_RETRY_WINDOW,
    RefreshDecision, RefreshFamily, RefreshRefusal, RefreshTokenHash,
};
use crate::domain::resource_server::{GROUPS_SCOPE, OPENID_SCOPES};
use crate::domain::response::ResponseType;
use crate::domain::signed_response::{
    signed_answer_algorithm, signed_answer_claims, signed_answer_header,
};
use crate::domain::spiffe::{CheckedSvid, check_svid};
use crate::domain::token::{
    AssertionAudience, GrantRequest, PresentedClient, TokenError, TokenRequest, TokenSubject,
    access_token_header, assertion_issuer, check_assertion, claims_for, compact, signing_input,
};
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Digest, DomainError, EventEnvelope, EventMetadata,
    GroupId, OrganizationId, RandomSource, Secret, SecretBox, SignatureVerifier, TenantContext,
    UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, KeyVersionId, Signature, TrustDomainService};
use serde_json::{Map, Value};
use std::fmt;
use std::sync::Arc;
use time::Duration;

/// Signs `message` with the tenant's active key of `algorithm`. A tenant
/// that has none, because it was made a moment ago or has never signed
/// with the algorithm, gets its first one at once from the keys context,
/// as rotation would have given it. `None` only if even then there is no
/// key to sign with.
///
/// # Errors
///
/// Returns an error if storage fails or the key provider cannot sign.
pub(crate) async fn signed_with_active_key<F>(
    keys: &KeyService,
    tenant: &TenantContext,
    algorithm: KeyAlgorithm,
    message: F,
) -> Result<Option<(Vec<u8>, Signature)>, DomainError>
where
    F: Fn(KeyVersionId) -> Vec<u8> + Send + Sync,
{
    match keys.sign_naming_key(tenant, algorithm, &message).await {
        Ok(signed) => return Ok(Some(signed)),
        Err(error) if error.code() == "keys.no_active_version" => {}
        Err(error) => return Err(error),
    }
    keys.ensure_active(tenant, algorithm, Caller::system())
        .await?;
    match keys.sign_naming_key(tenant, algorithm, &message).await {
        Ok(signed) => Ok(Some(signed)),
        Err(error) if error.code() == "keys.no_active_version" => Ok(None),
        Err(error) => Err(error),
    }
}

/// The ports [`TokenService`] works through.
#[derive(Clone)]
pub struct TokenPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Stores applications.
    pub applications: Arc<dyn ApplicationStore>,
    /// Stores clients.
    pub clients: Arc<dyn ClientStore>,
    /// Stores resource servers, for client credentials.
    pub resource_servers: Arc<dyn ResourceServerStore>,
    /// Stores grants.
    pub grants: Arc<dyn GrantStore>,
    /// Remembers the assertions clients have used.
    pub assertions: Arc<dyn ClientAssertionStore>,
    /// Stores refresh token families.
    pub refresh_tokens: Arc<dyn RefreshTokenStore>,
    /// The register of access tokens: a record of each one issued.
    pub access_tokens: Arc<dyn AccessTokenRecordStore>,
    /// Whether a person's session and account still stand.
    pub standing: Arc<dyn PersonStanding>,
    /// The person's organizations and groups, for `org_id` and `groups`.
    pub memberships: Arc<dyn PersonMemberships>,
    /// The claims the client's mappers add.
    pub mapping: ClaimMapping,
    /// Seals the secrets of refresh token families.
    pub secrets: Arc<dyn SecretBox>,
    /// Redeems codes.
    pub codes: AuthorizationCodeService,
    /// Signs tokens with the tenant's keys.
    pub keys: KeyService,
    /// Checks the signatures of client assertions.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// SHA-256.
    pub digest: Arc<dyn Digest>,
    /// The random bytes of tokens and token identifiers.
    pub random: Arc<dyn RandomSource>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for TokenPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenPorts").finish_non_exhaustive()
    }
}

/// What the token endpoint answers with when it issues tokens.
pub struct IssuedTokens {
    /// The access token.
    pub access_token: Secret<String>,
    /// Always `Bearer`.
    pub token_type: &'static str,
    /// How many seconds the access token lives.
    pub expires_in: i64,
    /// The scopes, separated by spaces.
    pub scope: String,
    /// A refresh token, when one was issued.
    pub refresh_token: Option<Secret<String>>,
    /// The ID token, when the scopes hold `openid`.
    pub id_token: Option<Secret<String>>,
    /// What was issued, for a token exchange (RFC 8693, section 2.2.1).
    pub issued_token_type: Option<&'static str>,
    /// The access token's authorization details, which the response
    /// carries whenever it has any (RFC 9396, section 7).
    pub authorization_details: AuthorizationDetails,
}

impl fmt::Debug for IssuedTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedTokens")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// The access token the authorization endpoint answers a marked client
/// with, through the browser.
pub struct BrowserAccessToken {
    /// The token.
    pub access_token: Secret<String>,
    /// How many seconds it lives: five minutes at most.
    pub expires_in: i64,
    /// Its scopes, separated by spaces.
    pub scope: String,
}

impl fmt::Debug for BrowserAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserAccessToken")
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// Where a tenant's tokens come from: its issuer, and the address of its
/// token endpoint.
#[derive(Debug, Clone, Copy)]
pub struct Issuer<'a> {
    /// `{public address}/tenants/{slug}`.
    pub issuer: &'a str,
    /// `{issuer}/oauth2/token`.
    pub token_endpoint: &'a str,
}

/// An access token, signed.
pub(crate) struct SignedAccessToken {
    pub(crate) token: String,
    pub(crate) token_id: String,
    pub(crate) expires_at: hodor_kernel::Timestamp,
    pub(crate) lifetime: Duration,
}

/// The use cases of the token endpoint.
#[derive(Clone)]
pub struct TokenService {
    pub(crate) ports: TokenPorts,
    retry_window: Duration,
    pub(crate) pairwise: Option<PairwiseSubjects>,
    pub(crate) trust_domains: Option<TrustDomainService>,
    pub(crate) certificates: Option<Arc<dyn CertificateCheck>>,
    pub(crate) client_keys: Option<ClientKeySets>,
    pub(crate) dpop: Option<DpopProofs>,
    pub(crate) client_certificate_authorities: Option<Arc<dyn ClientCertificateAuthorityStore>>,
    pub(crate) endpoint_aliases: Option<EndpointAliases>,
    pub(crate) backchannel: Option<BackchannelPorts>,
    pub(crate) device:
        Option<Arc<dyn crate::application::device_authorization::DeviceAuthorizationStore>>,
    pub(crate) encryption: Option<Arc<dyn hodor_kernel::JsonWebEncryption>>,
    pub(crate) jwt_bearer: Option<crate::application::jwt_bearer::JwtBearerPorts>,
    pub(crate) details_types: Option<Arc<dyn AuthorizationDetailsTypeStore>>,
}

/// The second public address the web server in front asks for client
/// certificates at, and the first, whose endpoints it names again: see
/// `docs/architecture/contexts/oauth.md`, "The endpoints for mutual TLS".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointAliases {
    public: String,
    mutual_tls: String,
}

impl EndpointAliases {
    /// The aliases of addresses under `public` at `mutual_tls`, each a
    /// scheme, a host and a port without a path.
    #[must_use]
    pub fn new(public: &str, mutual_tls: &str) -> Self {
        Self {
            public: public.trim_end_matches('/').to_owned(),
            mutual_tls: mutual_tls.trim_end_matches('/').to_owned(),
        }
    }

    /// The address at the second public address of `address`, one under
    /// the first; `None` for any other.
    #[must_use]
    pub fn alias_of(&self, address: &str) -> Option<String> {
        address
            .strip_prefix(&self.public)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| format!("{}{rest}", self.mutual_tls))
    }
}

impl fmt::Debug for TokenService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenService")
            .field("retry_window", &self.retry_window)
            .finish_non_exhaustive()
    }
}

/// How many times a refresh looks its token up again after losing a race.
const REFRESH_ATTEMPTS: usize = 2;

fn refusal_error(refusal: RefreshRefusal) -> TokenError {
    match refusal {
        RefreshRefusal::ScopeNotGranted => {
            TokenError::invalid_scope("a scope is not one of the refresh token's")
        }
        RefreshRefusal::ResourceNotGranted => {
            TokenError::invalid_target("the resource is not one of the refresh token's")
        }
        RefreshRefusal::Revoked => TokenError::invalid_grant("the refresh token was revoked"),
        RefreshRefusal::Expired => TokenError::invalid_grant("the refresh token has expired"),
        RefreshRefusal::Idle => TokenError::invalid_grant("the refresh token was not used in time"),
        RefreshRefusal::OtherClient => {
            TokenError::invalid_grant("another client presented the refresh token")
        }
        RefreshRefusal::Reused => TokenError::invalid_grant("the refresh token was used before"),
    }
}

impl TokenService {
    /// Wires the use cases to their ports, with the default retry window.
    #[must_use]
    pub const fn new(ports: TokenPorts) -> Self {
        Self {
            ports,
            retry_window: DEFAULT_RETRY_WINDOW,
            pairwise: None,
            trust_domains: None,
            client_keys: None,
            certificates: None,
            dpop: None,
            client_certificate_authorities: None,
            endpoint_aliases: None,
            backchannel: None,
            device: None,
            encryption: None,
            jwt_bearer: None,
            details_types: None,
        }
    }

    /// Reads the tenant's types of authorization details from `types`, so
    /// that a token carries the details of its audiences' types. Without
    /// them, no token carries any.
    #[must_use]
    pub fn with_authorization_details_types(
        mut self,
        types: Arc<dyn AuthorizationDetailsTypeStore>,
    ) -> Self {
        self.details_types = Some(types);
        self
    }

    /// The `authorization_details` of a device or backchannel request,
    /// checked against the tenant's types and the client's; the resource
    /// server of each detail's type is added to `targets`. The types are
    /// read only when the request gives details.
    pub(crate) async fn requested_details<'a>(
        &self,
        tenant: &TenantContext,
        parameters: &crate::domain::authorization::AuthorizationParameters,
        client: &Client,
        servers: &'a [crate::domain::resource_server::ResourceServer],
        targets: &mut Vec<&'a crate::domain::resource_server::ResourceServer>,
    ) -> Result<Result<AuthorizationDetails, TokenError>, DomainError> {
        let types = match &self.details_types {
            Some(store)
                if parameters
                    .once(crate::domain::authorization_details::AUTHORIZATION_DETAILS)
                    .is_some() =>
            {
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                store.list(uow.as_mut()).await?
            }
            _ => Vec::new(),
        };
        Ok(crate::domain::authorization::requested_details(
            parameters,
            client,
            (servers, &types),
            targets,
        )
        .map_err(|failure| TokenError::invalid_authorization_details(&failure)))
    }

    /// The details of `details` an access token for `audiences` carries:
    /// those of a type of the tenant whose resource server is one of the
    /// audiences. Nothing is read for none.
    pub(crate) async fn details_for(
        &self,
        tenant: &TenantContext,
        details: &AuthorizationDetails,
        audiences: &[String],
    ) -> Result<AuthorizationDetails, DomainError> {
        let Some(store) = self.details_types.as_ref().filter(|_| !details.is_empty()) else {
            return Ok(AuthorizationDetails::none());
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let types = store.list(uow.as_mut()).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);
        Ok(details.for_audiences(&types, &servers, audiences))
    }

    /// Encrypts the ID tokens of a client that asks for them encrypted to
    /// a key of its own with `encryption`. Without it, such a client is
    /// answered `server_error`, never an ID token unencrypted.
    #[must_use]
    pub fn with_encryption(mut self, encryption: Arc<dyn hodor_kernel::JsonWebEncryption>) -> Self {
        self.encryption = Some(encryption);
        self
    }

    /// Checks the certificates trusted proxies forward for clients of
    /// `tls_client_auth` and `spiffe_x509` through `certificates`, against
    /// the bundles of the trust domains given to
    /// [`Self::with_trust_domains`]. Without both, every client of a
    /// forwarded identity is refused.
    #[must_use]
    pub fn with_certificate_check(mut self, certificates: Arc<dyn CertificateCheck>) -> Self {
        self.certificates = Some(certificates);
        self
    }

    /// Checks the JWT-SVIDs of clients using `spiffe_jwt`, and the
    /// identities trusted proxies forward, against the tenants' trust
    /// domains, found through `trust_domains`. Without it, every JWT-SVID
    /// and every forwarded identity is refused.
    #[must_use]
    pub fn with_trust_domains(mut self, trust_domains: TrustDomainService) -> Self {
        self.trust_domains = Some(trust_domains);
        self
    }

    /// Checks the certificates of clients of `tls_client_auth` with a
    /// subject value against the tenant's authorities in `authorities`.
    /// Without it, every such client is refused.
    #[must_use]
    pub fn with_client_certificate_authorities(
        mut self,
        authorities: Arc<dyn ClientCertificateAuthorityStore>,
    ) -> Self {
        self.client_certificate_authorities = Some(authorities);
        self
    }

    /// Accepts, as the audience of a client assertion, the token endpoint
    /// and the endpoint the assertion was sent to at the second public
    /// address of `aliases` too.
    #[must_use]
    pub fn with_endpoint_aliases(mut self, aliases: EndpointAliases) -> Self {
        self.endpoint_aliases = Some(aliases);
        self
    }

    /// Checks the assertions of a client with a key set address against
    /// the keys there, fetched and kept by `sets`. Without it, such a
    /// client has no keys, and its assertions are refused.
    #[must_use]
    pub fn with_client_key_sets(mut self, sets: ClientKeySets) -> Self {
        self.client_keys = Some(sets);
        self
    }

    /// Names people to pairwise clients through `pairwise`. Without it, a
    /// pairwise client is answered `server_error` rather than given a
    /// person's user identifier.
    #[must_use]
    pub fn with_pairwise_subjects(mut self, pairwise: PairwiseSubjects) -> Self {
        self.pairwise = Some(pairwise);
        self
    }

    /// Checks the DPoP proofs of token and pushed requests through
    /// `proofs`, binding what they give to the proof's key. Without it,
    /// every request with a proof is refused with `invalid_dpop_proof`.
    #[must_use]
    pub fn with_dpop_proofs(mut self, proofs: DpopProofs) -> Self {
        self.dpop = Some(proofs);
        self
    }

    /// The key a request's DPoP proof, made for `address` with `POST`,
    /// proves, once the proof passed and was remembered; `None` without a
    /// proof.
    pub(crate) async fn proved_key(
        &self,
        tenant: &TenantContext,
        proof: Option<&str>,
        address: &str,
    ) -> Result<Result<Option<KeyThumbprint>, TokenError>, DomainError> {
        let Some(proof) = proof else {
            return Ok(Ok(None));
        };
        let Some(proofs) = &self.dpop else {
            return Ok(Err(TokenError::invalid_dpop_proof(PROOFS_NOT_CHECKED)));
        };
        Ok(proofs
            .check(
                tenant,
                proof,
                ProofRequest {
                    method: "POST",
                    address,
                    access_token: None,
                },
            )
            .await?
            .map(Some)
            .map_err(TokenError::of_proof))
    }

    /// The nonce a request refused with `use_dpop_nonce` is answered
    /// with, in the `DPoP-Nonce` header: the current one, when `tenant`
    /// asks for nonces.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant's settings or its pairwise secret
    /// cannot be read.
    pub async fn dpop_nonce(&self, tenant: &TenantContext) -> Result<Option<String>, DomainError> {
        match &self.dpop {
            Some(proofs) => proofs.current_nonce(tenant).await,
            None => Ok(None),
        }
    }

    /// The same, with another retry window for refresh tokens.
    ///
    /// # Errors
    ///
    /// Returns `oauth.retry_window_invalid` unless it is 0 to 60 seconds.
    pub fn with_retry_window(mut self, window: Duration) -> Result<Self, DomainError> {
        if window.is_negative() || window > LONGEST_RETRY_WINDOW {
            return Err(DomainError::invalid(
                "oauth.retry_window_invalid",
                "the retry window of refresh tokens is 0 to 60 seconds",
            ));
        }
        self.retry_window = window;
        Ok(self)
    }

    /// Answers a request to the token endpoint.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage or of signing; the inner
    /// one is the refusal, to be answered as it says.
    pub async fn token(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        request: TokenRequest,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let client = match self
            .authenticate(tenant, issuer, issuer.token_endpoint, &request.client)
            .await?
        {
            Ok(client) => client,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The certificate the request came with, and the one the client's
        // tokens are bound to when it asks for bound tokens: then there
        // must be one, before anything is redeemed or used.
        let presented =
            presented_thumbprint(request.forwarded.as_ref(), self.ports.digest.as_ref());
        let certificate = if client.snapshot().settings.certificate_bound_access_tokens {
            let Some(presented) = presented else {
                return Ok(Err(TokenError::invalid_request(
                    "the client's tokens are bound to its certificate, and the request came \
                     with none",
                )));
            };
            Some(presented)
        } else {
            None
        };
        // The key of the request's proof, which binds whatever it is given,
        // and which a client that asks for DPoP-bound tokens must send.
        let key = match self
            .proved_key(tenant, request.proof.as_deref(), issuer.token_endpoint)
            .await?
        {
            Ok(key) => key,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if key.is_none() && client.snapshot().settings.dpop_bound_access_tokens {
            return Ok(Err(TokenError::invalid_request(
                "the client's tokens are bound to a key, and the request came with no proof",
            )));
        }
        let bound = Binding { certificate, key };
        let asked = request.authorization_details.as_ref();
        match request.grant {
            GrantRequest::AuthorizationCode {
                code,
                redirect_uri,
                verifier,
            } => {
                self.exchange_code(
                    tenant,
                    issuer,
                    &client,
                    &code,
                    &redirect_uri,
                    verifier.as_deref(),
                    (bound, asked),
                    correlation_id,
                )
                .await
            }
            GrantRequest::RefreshToken {
                refresh_token,
                scope,
                resource,
            } => {
                self.refresh(
                    tenant,
                    issuer,
                    &client,
                    &refresh_token,
                    (scope.as_deref(), resource.as_deref(), asked),
                    presented,
                    bound,
                    correlation_id,
                )
                .await
            }
            GrantRequest::ClientCredentials { scope, resource } => {
                self.client_credentials(
                    tenant,
                    issuer,
                    &client,
                    scope.as_deref(),
                    resource.as_deref(),
                    bound,
                    correlation_id,
                )
                .await
            }
            GrantRequest::Backchannel { auth_req_id } => {
                self.poll_backchannel(
                    tenant,
                    issuer,
                    &client,
                    auth_req_id.expose(),
                    bound,
                    correlation_id,
                )
                .await
            }
            GrantRequest::Device { device_code } => {
                self.poll_device(
                    tenant,
                    issuer,
                    &client,
                    device_code.expose(),
                    bound,
                    correlation_id,
                )
                .await
            }
            GrantRequest::JwtBearer {
                assertion,
                scope,
                resource,
            } => {
                self.jwt_bearer(
                    tenant,
                    issuer,
                    &client,
                    crate::application::jwt_bearer::Presented {
                        assertion: assertion.expose(),
                        scope: scope.as_deref(),
                        resource: resource.as_deref(),
                        bound,
                    },
                    correlation_id,
                )
                .await
            }
            GrantRequest::TokenExchange {
                subject_token,
                actor_token,
                audience,
                scope,
            } => {
                self.exchange(
                    tenant,
                    issuer,
                    &client,
                    crate::application::exchange::Exchange {
                        subject_token: subject_token.expose(),
                        actor_token: actor_token.expose(),
                        audience: &audience,
                        scope: scope.as_deref(),
                        authorization_details: asked,
                        presented: presented.as_ref(),
                        bound,
                    },
                    correlation_id,
                )
                .await
            }
        }
    }

    /// Finds the client a request names and checks that it proved who it
    /// is in the way it was registered with.
    pub(crate) async fn authenticate(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        endpoint: &str,
        presented: &PresentedClient,
    ) -> Result<Result<Client, TokenError>, DomainError> {
        let named = match presented {
            PresentedClient::Secret { client_id, .. }
            | PresentedClient::Public { client_id }
            | PresentedClient::Forwarded { client_id, .. } => Some(client_id.clone()),
            PresentedClient::Assertion {
                assertion,
                client_id,
            } => client_id.clone().or_else(|| assertion_issuer(assertion)),
            // Without `client_id`, the draft makes the SPIFFE identifier the
            // client identifier, and no client of Hodor has such an
            // identifier.
            PresentedClient::Svid { client_id, .. } => client_id.clone(),
        };
        let Some(client_id) = named.and_then(|text| text.parse::<ClientId>().ok()) else {
            return Ok(Err(TokenError::invalid_client("the client is unknown")));
        };
        let now = self.ports.clock.now();
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some(client) = self.ports.clients.get(uow.as_mut(), client_id).await? else {
            return Ok(Err(TokenError::invalid_client("the client is unknown")));
        };
        let application = self
            .ports
            .applications
            .get(uow.as_mut(), client.application_id())
            .await?;
        if !client.is_enabled() || !application.is_some_and(|application| application.is_enabled())
        {
            return Ok(Err(TokenError::invalid_client(
                "the client or its application is disabled",
            )));
        }
        let settings = &client.snapshot().settings;
        if settings.check_workload_binding().is_err() {
            return Ok(Err(TokenError::invalid_client(
                "the workload requires SPIFFE",
            )));
        }
        let registered = settings.authentication_method;
        if !presented.may_be(registered) {
            return Ok(Err(TokenError::invalid_client(
                "the client used another method than its own",
            )));
        }
        match presented {
            PresentedClient::Secret { secret, .. } => {
                if !client.accepts_secret(secret.expose(), self.ports.digest.as_ref(), now) {
                    return Ok(Err(TokenError::invalid_client("the secret is wrong")));
                }
            }
            PresentedClient::Public { .. } | PresentedClient::Forwarded { .. }
                if registered.uses_forwarded_identity() =>
            {
                // The trust domain is read in a unit of work of its own.
                drop(uow);
                if let Err(reason) = self
                    .check_forwarded(tenant, &client, presented.forwarded(), now)
                    .await?
                {
                    return Ok(Err(TokenError::invalid_client(reason)));
                }
            }
            PresentedClient::Public { .. } | PresentedClient::Forwarded { .. } => {
                // A public client proves nothing; PKCE holds it instead.
                debug_assert_eq!(registered, AuthenticationMethod::None);
            }
            PresentedClient::Assertion { assertion, .. } => {
                let aliases: Vec<String> = self
                    .endpoint_aliases
                    .iter()
                    .flat_map(|aliases| {
                        [
                            aliases.alias_of(issuer.token_endpoint),
                            aliases.alias_of(endpoint),
                        ]
                    })
                    .flatten()
                    .collect();
                let audience = AssertionAudience {
                    issuer: issuer.issuer,
                    token_endpoint: issuer.token_endpoint,
                    endpoint,
                    aliases: &aliases,
                };
                // Nothing is held in the database while a key set address
                // is fetched.
                let kept = if client.jwks_uri().is_some() {
                    drop(uow);
                    None
                } else {
                    Some(uow)
                };
                let keys =
                    keys_of(self.client_keys.as_ref(), tenant, &client, Some(assertion)).await;
                let checked = match check_assertion(
                    assertion,
                    &client,
                    &keys,
                    audience,
                    now,
                    self.ports.verifier.as_ref(),
                ) {
                    Ok(checked) => checked,
                    Err(reason) => return Ok(Err(TokenError::invalid_client(reason))),
                };
                let mut uow = match kept {
                    Some(uow) => uow,
                    None => self.ports.units_of_work.begin(tenant).await?,
                };
                let first = self
                    .ports
                    .assertions
                    .remember(
                        uow.as_mut(),
                        client.id(),
                        &checked.assertion_id,
                        checked.expires_at,
                    )
                    .await?;
                if !first {
                    return Ok(Err(TokenError::invalid_client(
                        "the assertion was used before",
                    )));
                }
                uow.commit().await?;
            }
            PresentedClient::Svid { svid, .. } => {
                // The trust domain is read in a unit of work of its own.
                drop(uow);
                let checked = match self.check_svid(tenant, issuer, &client, svid, now).await? {
                    Ok(checked) => checked,
                    Err(reason) => return Ok(Err(TokenError::invalid_client(reason))),
                };
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                let first = self
                    .ports
                    .assertions
                    .remember(uow.as_mut(), client.id(), &checked.mark, checked.expires_at)
                    .await?;
                if !first {
                    return Ok(Err(TokenError::invalid_client(
                        "the JWT-SVID was presented before",
                    )));
                }
                uow.commit().await?;
            }
        }
        // Once it has proved who it is: a client that no longer keeps its
        // security profile, saved under an older rule or changed in
        // storage, gets nothing.
        if let Some(rule) = client.profile_breach() {
            return Ok(Err(TokenError::unauthorized_client(rule)));
        }
        Ok(Ok(client))
    }

    /// Checks a JWT-SVID of `client` against the bundle of its SPIFFE
    /// identifier's trust domain in the tenant.
    async fn check_svid(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        svid: &str,
        now: hodor_kernel::Timestamp,
    ) -> Result<Result<CheckedSvid, &'static str>, DomainError> {
        let Some(spiffe_id) = &client.snapshot().settings.spiffe_id else {
            return Ok(Err("the client is bound to no SPIFFE identifier"));
        };
        let Some(trust_domains) = &self.trust_domains else {
            return Ok(Err("this server checks no JWT-SVID"));
        };
        let Some(domain) = trust_domains
            .find_by_name(tenant, spiffe_id.trust_domain())
            .await?
        else {
            return Ok(Err("the tenant does not trust the client's trust domain"));
        };
        let Some(bundle) = domain.bundle() else {
            return Ok(Err(
                "the client's trust domain is checked by the mesh and has no bundle",
            ));
        };
        Ok(check_svid(
            svid,
            spiffe_id,
            bundle,
            issuer.issuer,
            now,
            self.ports.verifier.as_ref(),
            self.ports.digest.as_ref(),
        ))
    }

    /// Signs an access token about `subject` for `client`, bound to the
    /// certificate and the key of `bound` if any, with the claims its
    /// mappers add.
    pub(crate) async fn sign(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        subject: &TokenSubject,
        bound: Binding,
        mapped: &Map<String, Value>,
    ) -> Result<Result<SignedAccessToken, TokenError>, DomainError> {
        let lifetime = client.snapshot().settings.token_policy.access_token;
        self.sign_living(tenant, issuer, client, subject, lifetime, bound, mapped)
            .await
    }

    /// Signs an access token about `subject` for `client`, living
    /// `lifetime`, bound to the certificate and the key of `bound` if any,
    /// with the
    /// claims its mappers add after Hodor's own.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the token; grouping them would only rename them"
    )]
    pub(crate) async fn sign_living(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        subject: &TokenSubject,
        lifetime: time::Duration,
        bound: Binding,
        mapped: &Map<String, Value>,
    ) -> Result<Result<SignedAccessToken, TokenError>, DomainError> {
        if lifetime > TokenPolicy::LONGEST_SIGNED_LIFETIME {
            // The token policy refuses such a lifetime; this is a last guard.
            return Ok(Err(TokenError::server_error(
                "the access token would outlive the rotation overlap",
            )));
        }
        let now = self.ports.clock.now();
        let mut claims = claims_for(
            issuer.issuer,
            subject,
            client.id(),
            lifetime,
            now,
            self.ports.random.as_ref(),
        );
        if let (Some(confirmation), Some(object)) =
            (bound.confirmation(), claims.claims.as_object_mut())
        {
            object.insert(CONFIRMATION_CLAIM.to_owned(), confirmation);
        }
        add_mapped_claims(&mut claims.claims, mapped);
        let algorithm = KeyAlgorithm::DEFAULT_SIGNING;
        let Some((message, signature)) = self
            .signed(tenant, algorithm, |key_id| {
                let header = access_token_header(algorithm.as_str(), &key_id.to_string());
                signing_input(&header, &claims.claims).into_bytes()
            })
            .await?
        else {
            return Ok(Err(TokenError::server_error(
                "the tenant has no active signing key",
            )));
        };
        Ok(Ok(SignedAccessToken {
            token: compact(&message, &signature.bytes),
            token_id: claims.token_id,
            expires_at: claims.expires_at,
            lifetime,
        }))
    }

    /// Signs the ID token for a redeemed `code`, issued with
    /// `access_token`, naming the person as `subject`, with the person's
    /// claims of `asked`, those the `claims` parameter asked for, and then
    /// those the client's mappers add, after Hodor's own.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the ID token; grouping them would only rename them"
    )]
    async fn sign_id_token(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        code: &crate::domain::authorization::AuthorizationCode,
        organization: Option<OrganizationId>,
        access_token: &str,
        subject: &str,
        asked: &[String],
        mapped: &Map<String, Value>,
        pushed: &Map<String, Value>,
    ) -> Result<Result<Secret<String>, TokenError>, DomainError> {
        let lifetime = client.snapshot().settings.token_policy.id_token;
        if lifetime > TokenPolicy::LONGEST_SIGNED_LIFETIME {
            return Ok(Err(TokenError::server_error(
                "the ID token would outlive the rotation overlap",
            )));
        }
        let session = session_for(self.pairwise.as_ref(), tenant, client, code.session_id).await?;
        let claims = id_token_claims(
            issuer.issuer,
            code,
            IdTokenNames {
                subject,
                session: &session,
            },
            organization,
            client.id(),
            lifetime,
            self.ports.clock.now(),
            access_token,
            client.snapshot().settings.id_token_algorithm,
            self.ports.digest.as_ref(),
        );
        self.finish_id_token(tenant, client, claims, code.user_id, asked, mapped, pushed)
            .await
    }

    /// Adds to `claims` the person's claims of `asked` and then those the
    /// client's mappers add, and signs them with the client's ID token
    /// algorithm; then, for a client that asks for it, encrypts the signed
    /// token to a key of the client's.
    #[expect(
        clippy::too_many_arguments,
        reason = "the claims of the mappers and those of a push are two parts of what is signed"
    )]
    async fn finish_id_token(
        &self,
        tenant: &TenantContext,
        client: &Client,
        mut claims: Value,
        user: UserId,
        asked: &[String],
        mapped: &Map<String, Value>,
        pushed: &Map<String, Value>,
    ) -> Result<Result<Secret<String>, TokenError>, DomainError> {
        if !asked.is_empty() {
            let person =
                PersonClaims::from_attributes(self.ports.mapping.person(tenant, user).await?);
            add_asked_claims(&mut claims, asked, &person, mapped);
        }
        add_mapped_claims(&mut claims, mapped);
        // What a push adds names the request: no mapper replaces it.
        if let Some(members) = claims.as_object_mut() {
            members.extend(pushed.clone());
        }
        let algorithm = client
            .snapshot()
            .settings
            .id_token_algorithm
            .key_algorithm();
        let signed = self
            .signed(tenant, algorithm, |key_id| {
                let header = id_token_header(algorithm.as_str(), &key_id.to_string());
                signing_input(&header, &claims).into_bytes()
            })
            .await?;
        let Some((message, signature)) = signed else {
            return Ok(Err(TokenError::server_error(
                "the tenant has no active signing key",
            )));
        };
        let token = compact(&message, &signature.bytes);
        let Some(choice) = client.snapshot().settings.id_token_encryption else {
            return Ok(Ok(Secret::from(token)));
        };
        Ok(encrypted_to_client(
            self.encryption.as_deref(),
            self.client_keys.as_ref(),
            tenant,
            client,
            choice,
            token.as_bytes(),
            Some("JWT"),
        )
        .await
        .map(Secret::from)
        .ok_or_else(|| {
            TokenError::server_error("the ID token cannot be encrypted to a key of the client")
        }))
    }

    /// Signs the access token that comes through the browser with the
    /// answer to `request`, a request for a type that returns one, made by
    /// `person` under `grant`, for a client still marked for it: the
    /// access token of a code, with the request's scopes but
    /// `offline_access`, living five minutes at most and never bound to a
    /// certificate. It is recorded in the register of access tokens with
    /// its grant, and with `oauth.browser_access_token_issued`. Specified
    /// in `docs/architecture/contexts/oauth.md`, "The access token through
    /// the browser".
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage or of signing; the inner
    /// one a refusal: `unauthorized_client` or `invalid_scope` when the
    /// client lost its mark, the type or a scope since the request was
    /// checked, `server_error` when the client is gone or nothing can
    /// sign.
    pub async fn browser_access_token(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        request: &AuthorizationRequest,
        grant: &Grant,
        person: &SignedInPerson,
        correlation_id: CorrelationId,
    ) -> Result<Result<BrowserAccessToken, TokenError>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let client = self
            .ports
            .clients
            .get(uow.as_mut(), grant.client_id)
            .await?;
        drop(uow);
        let Some(client) = client else {
            return Ok(Err(TokenError::server_error("the client is gone")));
        };
        if !request.response_type.returns_access_token() {
            return Ok(Err(TokenError::server_error(
                "the response type returns no access token",
            )));
        }
        if let Some(refused) = still_answerable(&client, request) {
            return Ok(Err(TokenError {
                error: refused.error,
                description: refused.description,
                reason: "the client's mark changed since the request was checked",
            }));
        }
        let scopes = browser_access_token_scopes(&grant.scopes);
        let lifetime =
            browser_access_token_lifetime(client.snapshot().settings.token_policy.access_token);
        let known_as = subject_for(self.pairwise.as_ref(), tenant, &client, person.user_id).await?;
        let subject = TokenSubject {
            subject: known_as,
            groups: self.groups_for(tenant, person.user_id, &scopes).await?,
            scopes,
            audiences: grant.audiences.clone(),
            signed_in_at: Some(person.signed_in_at),
            acr: person.acr.clone(),
            methods: person.methods.clone(),
            organization: grant.organization,
            principal_kind: None,
            act: None,
            amr: None,
            // A response type that returns an access token is never asked
            // with details.
            authorization_details: AuthorizationDetails::none(),
        };
        let mapped = self
            .ports
            .mapping
            .read(
                tenant,
                MappedToken {
                    client_id: client.id(),
                    user_id: person.user_id,
                    scopes: &subject.scopes,
                    organization: grant.organization,
                },
                &[ClaimTarget::AccessToken],
            )
            .await?
            .of(ClaimTarget::AccessToken);
        let token_endpoint = format!("{issuer}/oauth2/token");
        let signed = match self
            .sign_living(
                tenant,
                Issuer {
                    issuer,
                    token_endpoint: &token_endpoint,
                },
                &client,
                &subject,
                lifetime,
                Binding::NONE,
                &mapped,
            )
            .await?
        {
            Ok(signed) => signed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let caller = Caller {
            actor: Actor::User(person.user_id),
            correlation_id,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .access_tokens
            .record(
                uow.as_mut(),
                &AccessTokenRecord::issued(
                    signed.token_id.clone(),
                    client.id(),
                    Some(grant.id),
                    None,
                    signed.expires_at,
                ),
            )
            .await?;
        let event = OauthEvent::BrowserAccessTokenIssued {
            client_id: client.id(),
            grant_id: grant.id,
            user_id: person.user_id,
            token_id: signed.token_id.clone(),
            expires_at: signed.expires_at,
        };
        self.record(uow.as_mut(), tenant, caller, &event)?;
        uow.commit().await?;
        Ok(Ok(BrowserAccessToken {
            access_token: Secret::from(signed.token),
            expires_in: signed.lifetime.whole_seconds(),
            scope: subject.scopes.join(" "),
        }))
    }

    /// Signs the ID token that comes through the browser with the answer
    /// to `request`, a request for a type that returns one, made by
    /// `person` under `grant`: with `nonce`, `c_hash` of `code` when one
    /// comes with it, `at_hash` of `access_token` when one does, and
    /// `s_hash` of the request's `state`. With
    /// `id_token`, which issues no access token, it holds the person's
    /// claims of the request's scopes; with either, those `grant` gives the
    /// ID token through the `claims` parameter, then those the client's
    /// mappers add. Specified in `docs/architecture/contexts/oauth.md`,
    /// "The ID token through the browser".
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage or of signing; the inner
    /// one a refusal, `server_error` when the client is gone or nothing
    /// can sign.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the ID token; grouping them would only rename them"
    )]
    pub async fn browser_id_token(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        request: &AuthorizationRequest,
        grant: &Grant,
        person: &SignedInPerson,
        code: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<Result<Secret<String>, TokenError>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let client = self
            .ports
            .clients
            .get(uow.as_mut(), grant.client_id)
            .await?;
        drop(uow);
        let Some(client) = client else {
            return Ok(Err(TokenError::server_error("the client is gone")));
        };
        let lifetime = client.snapshot().settings.token_policy.id_token;
        if lifetime > TokenPolicy::LONGEST_SIGNED_LIFETIME {
            return Ok(Err(TokenError::server_error(
                "the ID token would outlive the rotation overlap",
            )));
        }
        let subject = subject_for(self.pairwise.as_ref(), tenant, &client, person.user_id).await?;
        let session =
            session_for(self.pairwise.as_ref(), tenant, &client, person.session_id).await?;
        let digest = self.ports.digest.as_ref();
        // The hashes are of the client's algorithm, as `at_hash` is.
        let algorithm = client.snapshot().settings.id_token_algorithm;
        let claims = id_token_claims_for(
            issuer,
            SignInFacts {
                signed_in_at: person.signed_in_at,
                nonce: request.nonce.as_deref(),
                acr: person.acr.as_deref(),
                methods: &person.methods,
            },
            IdTokenNames {
                subject: &subject,
                session: &session,
            },
            grant.organization,
            client.id(),
            lifetime,
            self.ports.clock.now(),
            &IdTokenHashes {
                at_hash: access_token.map(|token| left_half_hash(token, algorithm, digest)),
                c_hash: code.map(|code| left_half_hash(code, algorithm, digest)),
                s_hash: request
                    .state
                    .as_deref()
                    .map(|state| left_half_hash(state, algorithm, digest)),
            },
        );
        // No access token comes with `id_token`: the claims of its scopes
        // are in the ID token, there being no UserInfo to read them at.
        let mut asked = if request.response_type == ResponseType::IdToken {
            claims_of_scopes(&request.scopes)
        } else {
            Vec::new()
        };
        for name in &grant.claims.id_token {
            if !asked.contains(name) {
                asked.push(name.clone());
            }
        }
        let mapped = self
            .ports
            .mapping
            .read(
                tenant,
                MappedToken {
                    client_id: client.id(),
                    user_id: person.user_id,
                    scopes: &request.scopes,
                    organization: grant.organization,
                },
                &[ClaimTarget::IdToken],
            )
            .await?
            .of(ClaimTarget::IdToken);
        self.finish_id_token(
            tenant,
            &client,
            claims,
            person.user_id,
            &asked,
            &mapped,
            &Map::new(),
        )
        .await
    }

    /// Signs the answer of the authorization endpoint to `client_id`,
    /// `parameters` as they would go to its redirect address, as one JSON
    /// Web Token: the claims of the answer with `iss`, `aud` and `exp`,
    /// signed with the tenant's active key of the client's authorization
    /// response algorithm, read in `tenant`. Specified in
    /// `docs/architecture/contexts/oauth.md`, "Signed answers".
    ///
    /// For a client that chose `authorization_encrypted_response_alg`, the
    /// signed token is then encrypted to a key of the client's, `cty`
    /// `JWT`, as JARM says, and is the answer.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage or of signing; the inner
    /// one the reason, for Hodor's logs, that nothing may be sent: the
    /// client is gone, its security profile does not accept its algorithm,
    /// the tenant has no key to sign with, or no key of the client fits
    /// its encryption. An unsigned answer, or one only signed in place of
    /// encrypted, is never sent in its place.
    pub async fn signed_authorization_response(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        client_id: ClientId,
        parameters: &[(&str, &str)],
    ) -> Result<Result<String, &'static str>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let client = self.ports.clients.get(uow.as_mut(), client_id).await?;
        drop(uow);
        let Some(client) = client else {
            return Ok(Err("the client is gone"));
        };
        let algorithm = match signed_answer_algorithm(&client) {
            Ok(algorithm) => algorithm,
            Err(reason) => return Ok(Err(reason)),
        };
        let claims = signed_answer_claims(
            issuer,
            &client_id.to_string(),
            parameters,
            self.ports.clock.now(),
        );
        let signed = self
            .signed(tenant, algorithm.key_algorithm(), |key_id| {
                let header = signed_answer_header(algorithm, &key_id.to_string());
                signing_input(&header, &claims).into_bytes()
            })
            .await?;
        let Some((message, signature)) = signed else {
            return Ok(Err("the tenant has no key to sign the answer with"));
        };
        let token = compact(&message, &signature.bytes);
        let Some(choice) = client.snapshot().settings.authorization_encryption else {
            return Ok(Ok(token));
        };
        Ok(encrypted_to_client(
            self.encryption.as_deref(),
            self.client_keys.as_ref(),
            tenant,
            &client,
            choice,
            token.as_bytes(),
            Some("JWT"),
        )
        .await
        .ok_or("no key of the client fits the encryption of its answers"))
    }

    /// Signs `message` with the tenant's active key of `algorithm`, as
    /// [`signed_with_active_key`] does: the signing of JWT Secured
    /// Authorization Response Mode and of RFC 9701 alike.
    pub(crate) async fn signed<F>(
        &self,
        tenant: &TenantContext,
        algorithm: KeyAlgorithm,
        message: F,
    ) -> Result<Option<(Vec<u8>, Signature)>, DomainError>
    where
        F: Fn(KeyVersionId) -> Vec<u8> + Send + Sync,
    {
        signed_with_active_key(&self.ports.keys, tenant, algorithm, message).await
    }

    pub(crate) fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        caller: Caller,
        event: &OauthEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            tenant.tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the request; grouping them would only rename them"
    )]
    async fn exchange_code(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        code: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        (bound, asked): (Binding, Option<&AuthorizationDetails>),
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let settings = &client.snapshot().settings;
        if !settings.grant_types.contains(&GrantType::AuthorizationCode) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use the authorization code",
            )));
        }
        let anonymous = Caller {
            actor: Actor::Anonymous,
            correlation_id,
        };
        let redeemed = match self
            .ports
            .codes
            .redeem_code(
                tenant,
                code,
                CodePresentation {
                    client_id: client.id(),
                    redirect_uri: Some(redirect_uri),
                    verifier,
                    key: bound.key.as_ref(),
                },
                anonymous,
            )
            .await
        {
            Ok(redeemed) => redeemed.code,
            Err(error) if error.code() == "oauth.code_refused" => {
                return Ok(Err(TokenError::invalid_grant("the code was refused")));
            }
            Err(error) => return Err(error),
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let grant = self
            .ports
            .grants
            .get(uow.as_mut(), redeemed.grant_id)
            .await?;
        let Some(grant) = grant.filter(|grant| grant.status == GrantStatus::Active) else {
            return Ok(Err(TokenError::invalid_grant("the grant was revoked")));
        };
        drop(uow);
        self.issue_for_code(
            tenant,
            issuer,
            client,
            &redeemed,
            &grant,
            (bound, asked),
            correlation_id,
            None,
        )
        .await
    }

    /// Issues the tokens of `redeemed`, a code redeemed under `grant`, or
    /// what an approved backchannel authentication request stands for: an
    /// access token, an ID token when the scopes hold `openid`, and a
    /// refresh token for a client allowed one. The access token carries
    /// `asked`, the details the redemption asked for, each covered by one
    /// of the grant's, or else every detail of the grant.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of what is issued; grouping them would only rename them"
    )]
    pub(crate) async fn issue_for_code(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        redeemed: &AuthorizationCode,
        grant: &Grant,
        (bound, asked): (Binding, Option<&AuthorizationDetails>),
        correlation_id: CorrelationId,
        pushed: Option<&str>,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let settings = &client.snapshot().settings;
        let agreed = &grant.authorization_details;
        if asked.is_some_and(|asked| !asked.covered_by(agreed)) {
            return Ok(Err(not_agreed()));
        }
        let details = self
            .details_for(tenant, asked.unwrap_or(agreed), &redeemed.audiences)
            .await?;
        // The person as the client knows them: pairwise for a pairwise
        // client, in the access token as in the ID token.
        let known_as =
            subject_for(self.pairwise.as_ref(), tenant, client, redeemed.user_id).await?;
        let mut subject = TokenSubject::of_code(redeemed);
        subject.subject.clone_from(&known_as);
        subject.organization = grant.organization;
        subject.authorization_details = details.clone();
        subject.groups = self
            .groups_for(tenant, redeemed.user_id, &redeemed.scopes)
            .await?;
        let mapped = self
            .ports
            .mapping
            .read(
                tenant,
                MappedToken {
                    client_id: client.id(),
                    user_id: redeemed.user_id,
                    scopes: &redeemed.scopes,
                    organization: grant.organization,
                },
                &[ClaimTarget::AccessToken, ClaimTarget::IdToken],
            )
            .await?;
        let signed = match self
            .sign(
                tenant,
                issuer,
                client,
                &subject,
                bound,
                &mapped.of(ClaimTarget::AccessToken),
            )
            .await?
        {
            Ok(signed) => signed,
            Err(refusal) => return Ok(Err(refusal)),
        };

        // A refresh token comes with the code for a client allowed one.
        let family = if settings.grant_types.contains(&GrantType::RefreshToken) {
            let secret = FamilySecret::generate(self.ports.random.as_ref());
            let sealed = self
                .ports
                .secrets
                .seal(tenant, FAMILY_SECRET_PURPOSE, secret.as_secret())
                .await?;
            let (family, first) = RefreshFamily::start(
                redeemed,
                &settings.token_policy,
                sealed,
                self.ports.clock.now(),
                self.ports.random.as_ref(),
                self.ports.digest.as_ref(),
            );
            // A public client's refresh tokens are bound to its certificate
            // and its key too (RFC 8705, section 4, and RFC 9449, section
            // 5); a confidential client's are bound to its authentication
            // already. One held to a security profile that keeps its
            // refresh tokens, not rotated, has them bound to its certificate
            // as well, never to its DPoP key (Decisions 0092 and 0098).
            let family = if client.client_type() == ClientType::Public {
                family.bound_to(bound)
            } else if client
                .security_profile()
                .is_some_and(SecurityProfile::keeps_refresh_tokens)
            {
                family.bound_to(Binding {
                    certificate: bound.certificate,
                    key: None,
                })
            } else {
                family
            };
            Some((family, first))
        } else {
            None
        };

        // A pushed ID token names its request, and the refresh token that
        // comes with it (section 10.3.1 of the backchannel specification).
        let mut pushed_claims = Map::new();
        if let Some(auth_req_id) = pushed {
            pushed_claims.insert(AUTH_REQ_ID_CLAIM.to_owned(), Value::from(auth_req_id));
            if let Some((_, first)) = &family {
                pushed_claims.insert(
                    REFRESH_TOKEN_HASH_CLAIM.to_owned(),
                    Value::from(left_half_hash(
                        first.expose(),
                        settings.id_token_algorithm,
                        self.ports.digest.as_ref(),
                    )),
                );
            }
        }
        let id_token = if asks_for_openid(&redeemed.scopes) {
            match self
                .sign_id_token(
                    tenant,
                    issuer,
                    client,
                    redeemed,
                    grant.organization,
                    &signed.token,
                    &known_as,
                    &grant.claims.id_token,
                    &mapped.of(ClaimTarget::IdToken),
                    &pushed_claims,
                )
                .await?
            {
                Ok(id_token) => Some(id_token),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };

        let caller = Caller {
            actor: Actor::User(redeemed.user_id),
            correlation_id,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        if let Some((family, _)) = &family {
            self.ports
                .refresh_tokens
                .start(uow.as_mut(), family)
                .await?;
            self.record(uow.as_mut(), tenant, caller, &family.started_event())?;
        }
        self.ports
            .access_tokens
            .record(
                uow.as_mut(),
                &AccessTokenRecord::issued(
                    signed.token_id.clone(),
                    client.id(),
                    Some(redeemed.grant_id),
                    None,
                    signed.expires_at,
                ),
            )
            .await?;
        let event = OauthEvent::AccessTokenIssued {
            client_id: client.id(),
            grant_id: redeemed.grant_id,
            user_id: redeemed.user_id,
            token_id: signed.token_id.clone(),
            expires_at: signed.expires_at,
            authorization_details_types: details.types(),
        };
        self.record(uow.as_mut(), tenant, caller, &event)?;
        uow.commit().await?;

        Ok(Ok(IssuedTokens {
            access_token: Secret::from(signed.token),
            token_type: bound.token_type(),
            expires_in: signed.lifetime.whole_seconds(),
            scope: redeemed.scopes.join(" "),
            refresh_token: family.map(|(_, first)| first.into_secret()),
            id_token,
            issued_token_type: None,
            authorization_details: details,
        }))
    }

    /// Revokes `family` for `refusal`, and its grant when the refusal says
    /// so, in `uow`.
    async fn revoke_family(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: &TenantContext,
        family: &mut RefreshFamily,
        refusal: RefreshRefusal,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let now = self.ports.clock.now();
        if let Some(event) = family.revoke(refusal.as_str(), now) {
            self.ports.refresh_tokens.revoke(uow, family).await?;
            self.record(uow, tenant, caller, &event)?;
        }
        if refusal.revokes_the_grant()
            && let Some(mut grant) = self.ports.grants.get(uow, family.grant_id).await?
            && let Some(event) = grant.revoke(refusal.as_str(), now)
        {
            self.ports.grants.update(uow, &grant).await?;
            self.record(uow, tenant, caller, &event)?;
        }
        Ok(())
    }

    /// Finds the family of `hash` and decides the refresh. A refusal that
    /// revokes is stored before it is answered.
    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the request; grouping them would only rename them"
    )]
    async fn decide(
        &self,
        tenant: &TenantContext,
        hash: &RefreshTokenHash,
        client: ClientId,
        (scope, resource, details): (Option<&str>, Option<&str>, Option<&AuthorizationDetails>),
        presented: Presented<'_>,
        caller: Caller,
    ) -> Result<Result<(RefreshFamily, RefreshDecision), TokenError>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some((mut family, record)) = self.ports.refresh_tokens.find(uow.as_mut(), hash).await?
        else {
            return Ok(Err(TokenError::invalid_grant(
                "the refresh token is unknown",
            )));
        };
        // Before anything else, so that whoever holds the token without the
        // certificate or the key can neither use the family nor end it.
        if !family.accepts_certificate(presented.certificate) {
            return Ok(Err(TokenError::invalid_grant(
                "the refresh token is bound to a certificate the request did not come with",
            )));
        }
        if !family.accepts_key(presented.key) {
            return Ok(Err(TokenError::invalid_grant(
                "the refresh token is bound to a key the request proved nothing of",
            )));
        }
        let now = self.ports.clock.now();
        match family
            .decide(
                record.generation,
                client,
                scope,
                resource,
                now,
                self.retry_window,
            )
            .and_then(|decision| family.with_details(decision, details))
        {
            Ok(decision) => Ok(Ok((family, decision))),
            Err(refusal) => {
                if refusal.revokes_the_family() {
                    self.revoke_family(uow.as_mut(), tenant, &mut family, refusal, caller)
                        .await?;
                    uow.commit().await?;
                }
                Ok(Err(refusal_error(refusal)))
            }
        }
    }

    /// Whether the grant, the person, their membership of the grant's
    /// organization and, without offline access, the session of `family`
    /// still stand. Answers the grant when they do.
    async fn still_stands(
        &self,
        tenant: &TenantContext,
        family: &RefreshFamily,
    ) -> Result<Result<Grant, TokenError>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let grant = self.ports.grants.get(uow.as_mut(), family.grant_id).await?;
        drop(uow);
        let Some(grant) = grant.filter(|grant| grant.status == GrantStatus::Active) else {
            return Ok(Err(TokenError::invalid_grant("the grant was revoked")));
        };
        if !self
            .ports
            .standing
            .may_sign_in(tenant, family.user_id)
            .await?
        {
            return Ok(Err(TokenError::invalid_grant(
                "the person may no longer sign in",
            )));
        }
        if let Some(organization) = grant.organization
            && !self
                .ports
                .memberships
                .is_member(tenant, family.user_id, organization)
                .await?
        {
            return Ok(Err(TokenError::invalid_grant(
                "the person is no longer a member of the organization",
            )));
        }
        if !family.offline
            && !self
                .ports
                .standing
                .session_is_active(tenant, family.user_id, family.session_id)
                .await?
        {
            return Ok(Err(TokenError::invalid_grant(
                "the session the refresh token belongs to has ended",
            )));
        }
        Ok(Ok(grant))
    }

    /// The effective groups of `user` when `scopes` hold `groups`, read
    /// now, so that a person taken out of a group loses it from the next
    /// token.
    async fn groups_for(
        &self,
        tenant: &TenantContext,
        user: UserId,
        scopes: &[String],
    ) -> Result<Option<Vec<GroupId>>, DomainError> {
        if !scopes.iter().any(|scope| scope == GROUPS_SCOPE) {
            return Ok(None);
        }
        Ok(Some(
            self.ports
                .memberships
                .effective_groups(tenant, user)
                .await?,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the request; grouping them would only rename them"
    )]
    async fn refresh(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        presented: &Secret<String>,
        asking: (Option<&str>, Option<&str>, Option<&AuthorizationDetails>),
        certificate: Option<CertificateThumbprint>,
        bound: Binding,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        if !client
            .snapshot()
            .settings
            .grant_types
            .contains(&GrantType::RefreshToken)
        {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use refresh tokens",
            )));
        }
        let digest = self.ports.digest.as_ref();
        let Some(hash) = RefreshTokenHash::of_presented(presented.expose(), digest) else {
            return Ok(Err(TokenError::invalid_grant(
                "the refresh token is malformed",
            )));
        };
        let anonymous = Caller {
            actor: Actor::Anonymous,
            correlation_id,
        };
        for _ in 0..REFRESH_ATTEMPTS {
            let (mut family, decision) = match self
                .decide(
                    tenant,
                    &hash,
                    client.id(),
                    asking,
                    Presented {
                        certificate: certificate.as_ref(),
                        key: bound.key.as_ref(),
                    },
                    anonymous,
                )
                .await?
            {
                Ok(decided) => decided,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let grant = match self.still_stands(tenant, &family).await? {
                Ok(grant) => grant,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let organization = grant.organization;
            // The family's details are its grant's, all of them, so that a
            // later refresh can ask for any of them again.
            if asking
                .2
                .is_some_and(|asked| !asked.covered_by(&grant.authorization_details))
            {
                return Ok(Err(not_agreed()));
            }
            let secret = FamilySecret::from_opened(
                self.ports
                    .secrets
                    .open(tenant, FAMILY_SECRET_PURPOSE, &family.sealed_secret)
                    .await?,
            );
            let next = secret.next_after(presented.expose(), digest);
            let caller = Caller {
                actor: Actor::User(family.user_id),
                correlation_id,
            };
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            // A family of a client held to a security profile that keeps
            // refresh tokens is kept, bound or not, since the client
            // authenticates at every refresh: the refresh answers the
            // presented token again (Decisions 0092 and 0098).
            let kept = client
                .security_profile()
                .is_some_and(SecurityProfile::keeps_refresh_tokens);
            let asked = match decision {
                RefreshDecision::Move(asked) if kept => {
                    let touched = self
                        .ports
                        .refresh_tokens
                        .touch(
                            uow.as_mut(),
                            family.id,
                            family.generation,
                            self.ports.clock.now(),
                        )
                        .await?;
                    if !touched {
                        // The family moved or ended meanwhile: look again.
                        continue;
                    }
                    asked
                }
                RefreshDecision::Move(asked) => {
                    let moved = self
                        .ports
                        .refresh_tokens
                        .advance(
                            uow.as_mut(),
                            family.id,
                            family.generation,
                            &next.hash(digest),
                            &asked,
                            self.ports.clock.now(),
                        )
                        .await?;
                    if !moved {
                        // Another refresh with the same token moved the
                        // family first: look again, as a retry or reuse.
                        continue;
                    }
                    let event = OauthEvent::RefreshTokenRotated {
                        family_id: family.id,
                        client_id: family.client_id,
                        generation: family.generation + 1,
                    };
                    self.record(uow.as_mut(), tenant, caller, &event)?;
                    asked
                }
                RefreshDecision::Retry(asked) => {
                    if !family.is_newest(&next, digest) {
                        // The family moved again since: this is reuse.
                        self.revoke_family(
                            uow.as_mut(),
                            tenant,
                            &mut family,
                            RefreshRefusal::Reused,
                            anonymous,
                        )
                        .await?;
                        uow.commit().await?;
                        return Ok(Err(refusal_error(RefreshRefusal::Reused)));
                    }
                    asked
                }
            };
            let scopes = if asked.scopes.is_empty() {
                family.scopes.clone()
            } else {
                asked.scopes
            };
            let groups = self.groups_for(tenant, family.user_id, &scopes).await?;
            let audiences = asked
                .resource
                .map_or_else(|| family.audiences.clone(), |resource| vec![resource]);
            let details = self
                .details_for(
                    tenant,
                    asked
                        .authorization_details
                        .as_ref()
                        .unwrap_or(&grant.authorization_details),
                    &audiences,
                )
                .await?;
            let subject = TokenSubject {
                subject: subject_for(self.pairwise.as_ref(), tenant, client, family.user_id)
                    .await?,
                scopes,
                audiences,
                signed_in_at: Some(family.signed_in_at),
                acr: family.acr.clone(),
                methods: family.methods.clone(),
                organization,
                groups,
                principal_kind: None,
                act: None,
                amr: None,
                authorization_details: details,
            };
            // Read again at every refresh, as the groups are.
            let mapped = self
                .ports
                .mapping
                .read(
                    tenant,
                    MappedToken {
                        client_id: client.id(),
                        user_id: family.user_id,
                        scopes: &subject.scopes,
                        organization,
                    },
                    &[ClaimTarget::AccessToken],
                )
                .await?;
            let signed = match self
                .sign(
                    tenant,
                    issuer,
                    client,
                    &subject,
                    bound,
                    &mapped.of(ClaimTarget::AccessToken),
                )
                .await?
            {
                Ok(signed) => signed,
                Err(refusal) => return Ok(Err(refusal)),
            };
            self.ports
                .access_tokens
                .record(
                    uow.as_mut(),
                    &AccessTokenRecord::issued(
                        signed.token_id.clone(),
                        client.id(),
                        Some(family.grant_id),
                        Some(family.id),
                        signed.expires_at,
                    ),
                )
                .await?;
            let event = OauthEvent::AccessTokenIssued {
                client_id: client.id(),
                grant_id: family.grant_id,
                user_id: family.user_id,
                token_id: signed.token_id.clone(),
                expires_at: signed.expires_at,
                authorization_details_types: subject.authorization_details.types(),
            };
            self.record(uow.as_mut(), tenant, caller, &event)?;
            uow.commit().await?;
            return Ok(Ok(IssuedTokens {
                access_token: Secret::from(signed.token),
                token_type: bound.token_type(),
                expires_in: signed.lifetime.whole_seconds(),
                scope: subject.scopes.join(" "),
                refresh_token: Some(if kept {
                    presented.clone()
                } else {
                    next.into_secret()
                }),
                id_token: None,
                issued_token_type: None,
                authorization_details: subject.authorization_details,
            }));
        }
        // Lost the race every time: answered as if the token were reused,
        // without revoking, since nothing here shows a theft.
        Ok(Err(TokenError::invalid_grant(
            "the refresh token kept moving while it was used",
        )))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each is one part of the request; grouping them would only rename them"
    )]
    async fn client_credentials(
        &self,
        tenant: &TenantContext,
        issuer: Issuer<'_>,
        client: &Client,
        scope: Option<&str>,
        resource: Option<&str>,
        bound: Binding,
        correlation_id: CorrelationId,
    ) -> Result<Result<IssuedTokens, TokenError>, DomainError> {
        let settings = &client.snapshot().settings;
        if !settings.grant_types.contains(&GrantType::ClientCredentials) {
            return Ok(Err(TokenError::unauthorized_client(
                "the client may not use client credentials",
            )));
        }
        // A client that acts as a workload gets tokens only while the
        // workload may act. The kind is read once more, for the token.
        let principal = match client.principal() {
            None => None,
            Some(principal) => {
                let Some(kind) = self
                    .ports
                    .standing
                    .workload_that_may_act(tenant, principal)
                    .await?
                else {
                    return Ok(Err(TokenError::invalid_client(
                        "the client's service account or agent may not act",
                    )));
                };
                Some((principal, kind))
            }
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let servers = self.ports.resource_servers.list(uow.as_mut()).await?;
        drop(uow);

        let targets: Vec<_> = match resource {
            Some(resource) => match servers
                .iter()
                .find(|server| server.snapshot().audience.as_str() == resource)
            {
                Some(server) => vec![server],
                None => {
                    return Ok(Err(TokenError::invalid_target(
                        "the resource is not a resource server of this tenant",
                    )));
                }
            },
            None => servers.iter().collect(),
        };
        let allowed: Vec<&String> = settings
            .allowed_scopes
            .iter()
            .filter(|scope| !OPENID_SCOPES.contains(&scope.as_str()))
            .collect();
        let mut scopes: Vec<String> = Vec::new();
        match scope {
            Some(scope) => {
                for asked in scope.split(' ').filter(|asked| !asked.is_empty()) {
                    if OPENID_SCOPES.contains(&asked) || !allowed.iter().any(|a| *a == asked) {
                        return Ok(Err(TokenError::invalid_scope(
                            "a scope is not allowed to this client, or is about a person",
                        )));
                    }
                    if !targets.iter().any(|server| server.defines(asked)) {
                        return Ok(Err(TokenError::invalid_scope(
                            "a scope is defined by no resource server of the request",
                        )));
                    }
                    if !scopes.iter().any(|known| known == asked) {
                        scopes.push(asked.to_owned());
                    }
                }
            }
            None => {
                scopes = allowed
                    .iter()
                    .filter(|scope| targets.iter().any(|server| server.defines(scope)))
                    .map(|scope| (*scope).clone())
                    .collect();
            }
        }
        if scopes.is_empty() {
            return Ok(Err(TokenError::invalid_scope(
                "the client is allowed no scope of a resource server",
            )));
        }
        let audiences: Vec<String> = targets
            .iter()
            .filter(|server| scopes.iter().any(|scope| server.defines(scope)))
            .map(|server| server.snapshot().audience.as_str().to_owned())
            .collect();
        let subject = TokenSubject {
            subject: principal.map_or_else(
                || client.id().to_string(),
                |(principal, _)| principal.to_string(),
            ),
            scopes,
            audiences,
            signed_in_at: None,
            acr: None,
            methods: Vec::new(),
            organization: None,
            groups: None,
            principal_kind: principal.map(|(_, kind)| kind.to_owned()),
            act: None,
            amr: None,
            authorization_details: AuthorizationDetails::none(),
        };
        // Nobody signed in: no mapper applies.
        let signed = match self
            .sign(tenant, issuer, client, &subject, bound, &Map::new())
            .await?
        {
            Ok(signed) => signed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let caller = Caller {
            actor: Actor::Anonymous,
            correlation_id,
        };
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .access_tokens
            .record(
                uow.as_mut(),
                &AccessTokenRecord::issued(
                    signed.token_id.clone(),
                    client.id(),
                    None,
                    None,
                    signed.expires_at,
                )
                .for_principal(principal.map(|(principal, _)| principal)),
            )
            .await?;
        let event = OauthEvent::ClientAccessTokenIssued {
            client_id: client.id(),
            principal_id: principal.map(|(principal, _)| principal),
            token_id: signed.token_id.clone(),
            expires_at: signed.expires_at,
        };
        self.record(uow.as_mut(), tenant, caller, &event)?;
        uow.commit().await?;
        Ok(Ok(IssuedTokens {
            access_token: Secret::from(signed.token),
            token_type: bound.token_type(),
            expires_in: signed.lifetime.whole_seconds(),
            scope: subject.scopes.join(" "),
            refresh_token: None,
            id_token: None,
            issued_token_type: None,
            authorization_details: AuthorizationDetails::none(),
        }))
    }
}

/// The answer to details that ask for more than the person agreed to.
const fn not_agreed() -> TokenError {
    TokenError::refused(
        INVALID_AUTHORIZATION_DETAILS,
        "authorization_details asks for more than the person agreed to",
    )
}
