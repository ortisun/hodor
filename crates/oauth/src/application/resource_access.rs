//! Who calls one of Hodor's own resource servers, such as the
//! Authorization API, with an access token of the tenant.
//!
//! Specified in `docs/architecture/contexts/authorization.md`, "Who may
//! ask". The token is checked as UserInfo checks one, with the DPoP proof
//! of a token bound to a key (Decision 0090); what the caller may then do
//! is the resource server's to decide.

use crate::application::dpop::{DpopProofs, PROOFS_NOT_CHECKED, ProofRequest};
use crate::application::introspection::AccessTokenRegister;
use crate::application::service::ApplicationService;
use crate::application::userinfo::{DpopPresentation, published_keys};
use crate::domain::application::ApplicationId;
use crate::domain::binding::Presented;
use crate::domain::client::ClientId;
use crate::domain::dpop::ProofRefusal;
use crate::domain::forwarded::{ForwardedIdentity, presented_thumbprint};
use crate::domain::openid::{BearerRefusal, read_access_token};
use crate::domain::resource_server::ResourceServer;
use hodor_kernel::{Clock, Digest, DomainError, ErrorKind, SignatureVerifier, TenantContext};
use hodor_keys::api::KeyService;
use std::fmt;
use std::sync::Arc;

/// The ports [`ResourceAccessService`] works through.
#[derive(Clone)]
pub struct ResourceAccessPorts {
    /// Lists the tenant's published keys.
    pub keys: KeyService,
    /// Checks the access token's signature.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// Whether the token is still in force.
    pub register: AccessTokenRegister,
    /// Reads the token's client, its application and its resource server.
    pub applications: ApplicationService,
    /// SHA-256, for the thumbprint of a forwarded certificate.
    pub digest: Arc<dyn Digest>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for ResourceAccessPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceAccessPorts")
            .finish_non_exhaustive()
    }
}

/// The caller an access token names, once every check passed.
#[derive(Debug, Clone)]
pub struct ResourceCaller {
    /// The client the token was issued to.
    pub client_id: ClientId,
    /// The application that client belongs to.
    pub application_id: ApplicationId,
    /// The token's subject: a user's identifier, a pairwise one for a
    /// pairwise client, or the client's own.
    pub subject: String,
    /// The token's scopes.
    pub scopes: Vec<String>,
    /// The resource server of the client's application, if it has one.
    pub resource_server: Option<ResourceServer>,
    /// The token's `principal_kind`, `service_account` or `agent`, when
    /// its client acts as a workload: `subject` then names that workload.
    pub principal_kind: Option<String>,
}

impl ResourceCaller {
    /// Whether the token holds `scope`.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|given| given == scope)
    }
}

/// Checks the access tokens presented to one of Hodor's own resource
/// servers.
#[derive(Clone)]
pub struct ResourceAccessService {
    ports: ResourceAccessPorts,
    dpop: Option<DpopProofs>,
}

impl fmt::Debug for ResourceAccessService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceAccessService")
            .finish_non_exhaustive()
    }
}

impl ResourceAccessService {
    /// Wires the use case to its ports.
    #[must_use]
    pub const fn new(ports: ResourceAccessPorts) -> Self {
        Self { ports, dpop: None }
    }

    /// The same, checking the DPoP proof of a token presented as `DPoP`.
    /// Without it, every token presented as `DPoP` is refused.
    #[must_use]
    pub fn with_dpop_proofs(mut self, proofs: DpopProofs) -> Self {
        self.dpop = Some(proofs);
        self
    }

    /// The nonce a refusal of a proof for its nonce is answered with, in
    /// the `DPoP-Nonce` header: the current one, when `tenant` asks for
    /// nonces.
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

    /// The caller `token` names, if it is a token of the tenant whose
    /// issuer is `issuer`, for `audience`, presented with its certificate
    /// when it is bound to one, as a trusted proxy `forwarded` it, still in
    /// force, issued to an enabled client of an enabled application.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is why the
    /// token is refused. No scope is checked here.
    pub async fn caller(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        audience: &str,
        token: Option<&str>,
        forwarded: Option<&ForwardedIdentity>,
    ) -> Result<Result<ResourceCaller, BearerRefusal>, DomainError> {
        self.caller_presented(tenant, issuer, audience, token, None, forwarded)
            .await
    }

    /// The same for a token presented with the `DPoP` scheme when `dpop`
    /// is given: its proof is checked first, for the request's method and
    /// address and with `ath` the token's hash, and the token must then be
    /// bound to the proof's key. A token bound to a key is refused without
    /// one.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is why the
    /// token is refused. No scope is checked here.
    pub async fn caller_presented(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        audience: &str,
        token: Option<&str>,
        dpop: Option<DpopPresentation<'_>>,
        forwarded: Option<&ForwardedIdentity>,
    ) -> Result<Result<ResourceCaller, BearerRefusal>, DomainError> {
        use BearerRefusal::InvalidToken;
        let Some(token) = token else {
            return Ok(Err(BearerRefusal::Missing));
        };
        let key = match dpop {
            None => None,
            Some(presentation) => {
                let Some(proof) = presentation.proof else {
                    return Ok(Err(BearerRefusal::InvalidDpopProof(
                        "the token came as DPoP without a proof",
                    )));
                };
                let Some(proofs) = &self.dpop else {
                    return Ok(Err(BearerRefusal::InvalidDpopProof(PROOFS_NOT_CHECKED)));
                };
                match proofs
                    .check(
                        tenant,
                        proof,
                        ProofRequest {
                            method: presentation.method,
                            address: presentation.address,
                            access_token: Some(token),
                        },
                    )
                    .await?
                {
                    Ok(key) => Some(key),
                    Err(ProofRefusal::Invalid(reason)) => {
                        return Ok(Err(BearerRefusal::InvalidDpopProof(reason)));
                    }
                    Err(ProofRefusal::UseNonce) => return Ok(Err(BearerRefusal::UseDpopNonce)),
                }
            }
        };
        let keys = published_keys(&self.ports.keys, tenant).await?;
        let read = match read_access_token(
            token,
            issuer,
            &keys,
            self.ports.clock.now(),
            self.ports.verifier.as_ref(),
        ) {
            Ok(read) => read,
            Err(reason) => return Ok(Err(InvalidToken(reason))),
        };
        let certificate = presented_thumbprint(forwarded, self.ports.digest.as_ref());
        if let Err(reason) = read.check_presented(Presented {
            certificate: certificate.as_ref(),
            key: key.as_ref(),
        }) {
            return Ok(Err(InvalidToken(reason)));
        }
        if !read.audiences.iter().any(|given| given == audience) {
            return Ok(Err(InvalidToken(
                "the token is not for this resource server",
            )));
        }
        if !self
            .ports
            .register
            .in_force(tenant, &read.token_id, &read.client_id)
            .await?
        {
            return Ok(Err(InvalidToken("the token is not in force")));
        }
        let Ok(client_id) = read.client_id.parse::<ClientId>() else {
            return Ok(Err(InvalidToken("the token names no client of the tenant")));
        };
        // The client, its application and its resource server are read in
        // one transaction.
        let found = match self
            .ports
            .applications
            .client_with_application(tenant, client_id)
            .await
        {
            Ok(found) => found,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Err(InvalidToken("the client does not exist")));
            }
            Err(error) => return Err(error),
        };
        if !found.client.is_enabled() {
            return Ok(Err(InvalidToken("the client is disabled")));
        }
        let application_id = found.client.snapshot().application_id;
        let Some(application) = found.application else {
            return Ok(Err(InvalidToken("the application does not exist")));
        };
        if !application.is_enabled() {
            return Ok(Err(InvalidToken("the application is disabled")));
        }
        let resource_server = found.resource_server;
        Ok(Ok(ResourceCaller {
            client_id,
            application_id,
            subject: read.subject,
            scopes: read.scopes,
            resource_server,
            principal_kind: read.principal_kind,
        }))
    }
}
