//! Checking a DPoP proof, with a nonce in force in a tenant that asks for
//! one, and remembering it, so that each proof is used once: what the
//! token, pushed request and UserInfo endpoints and the resource access use
//! case share.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "DPoP", and
//! Decision 0090.

use crate::application::pairwise::PairwiseSubjects;
use crate::application::ports::{DpopNoncePolicy, DpopProofStore};
use crate::application::token::EndpointAliases;
use crate::domain::dpop::{KeyThumbprint, ProofExpectation, ProofRefusal, check_proof};
use hodor_kernel::{
    Clock, Digest, DomainError, SignatureVerifier, TenantContext, UnitOfWorkFactory,
};
use std::fmt;
use std::sync::Arc;

/// The ports [`DpopProofs`] works through.
#[derive(Clone)]
pub struct DpopProofPorts {
    /// Starts units of work, to remember a proof in its tenant.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Remembers the proofs that passed.
    pub proofs: Arc<dyn DpopProofStore>,
    /// Checks a proof's signature with the key in its header.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// SHA-256, for the key's thumbprint and `ath`.
    pub digest: Arc<dyn Digest>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for DpopProofPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopProofPorts").finish_non_exhaustive()
    }
}

/// What a request's proof must match.
#[derive(Debug, Clone, Copy)]
pub struct ProofRequest<'a> {
    /// The request's method.
    pub method: &'a str,
    /// The address of the endpoint, built from the public address.
    pub address: &'a str,
    /// At a resource, the access token presented with the proof.
    pub access_token: Option<&'a str>,
}

/// What nonces are made with: the tenant's DPoP policy, and the pairwise
/// secrets they are derived from when this server keeps secrets.
#[derive(Clone)]
pub struct DpopNonces {
    /// Whether a tenant asks for nonces.
    pub policy: Arc<dyn DpopNoncePolicy>,
    /// The tenants' pairwise secrets. Without them, a tenant that asks for
    /// nonces cannot be served, and its proofs are answered with an error.
    pub secrets: Option<PairwiseSubjects>,
}

impl fmt::Debug for DpopNonces {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopNonces").finish_non_exhaustive()
    }
}

/// Checks DPoP proofs and remembers those that pass.
#[derive(Clone)]
pub struct DpopProofs {
    ports: DpopProofPorts,
    nonces: Option<DpopNonces>,
    aliases: Option<EndpointAliases>,
}

impl fmt::Debug for DpopProofs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopProofs").finish_non_exhaustive()
    }
}

fn nonces_unavailable() -> DomainError {
    DomainError::internal(
        "oauth.dpop_nonces_unavailable",
        "the tenant asks for DPoP nonces, and this server keeps no secrets to make them with",
    )
}

impl DpopProofs {
    /// Wires the use case to its ports. Nonces are neither given nor read.
    #[must_use]
    pub const fn new(ports: DpopProofPorts) -> Self {
        Self {
            ports,
            nonces: None,
            aliases: None,
        }
    }

    /// The same, accepting a proof whose `htu` names the endpoint at the
    /// second public address, of the endpoints for mutual TLS.
    #[must_use]
    pub fn with_endpoint_aliases(mut self, aliases: EndpointAliases) -> Self {
        self.aliases = Some(aliases);
        self
    }

    /// The same, asking for nonces in a tenant whose policy says so.
    #[must_use]
    pub fn with_nonces(mut self, nonces: DpopNonces) -> Self {
        self.nonces = Some(nonces);
        self
    }

    /// The nonces in force in `tenant`, the current one first, when it
    /// asks for nonces.
    async fn nonces_in_force(
        &self,
        tenant: &TenantContext,
    ) -> Result<Option<[String; 2]>, DomainError> {
        let Some(nonces) = &self.nonces else {
            return Ok(None);
        };
        if !nonces.policy.nonces_required(tenant).await? {
            return Ok(None);
        }
        let secrets = nonces.secrets.as_ref().ok_or_else(nonces_unavailable)?;
        secrets
            .dpop_nonces(tenant, self.ports.clock.now())
            .await
            .map(Some)
    }

    /// The nonce a refused proof is answered with, in its `DPoP-Nonce`
    /// header: the current one, when `tenant` asks for nonces.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant's settings or its pairwise secret
    /// cannot be read.
    pub async fn current_nonce(
        &self,
        tenant: &TenantContext,
    ) -> Result<Option<String>, DomainError> {
        Ok(self
            .nonces_in_force(tenant)
            .await?
            .map(|[current, _]| current))
    }

    /// The thumbprint of the key of `proof`, once it passed every check
    /// for `request`, carried a nonce in force when `tenant` asks for one,
    /// and was remembered in `tenant` for the first time.
    ///
    /// The nonce is checked last, after the signature and every claim, and
    /// before the proof is remembered: a proof refused for its nonce does
    /// not use up its `jti`.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is why the
    /// proof is refused.
    pub async fn check(
        &self,
        tenant: &TenantContext,
        proof: &str,
        request: ProofRequest<'_>,
    ) -> Result<Result<KeyThumbprint, ProofRefusal>, DomainError> {
        let alias = self
            .aliases
            .as_ref()
            .and_then(|aliases| aliases.alias_of(request.address));
        let checked = match check_proof(
            proof,
            &ProofExpectation {
                method: request.method,
                address: request.address,
                alias: alias.as_deref(),
                access_token: request.access_token,
                now: self.ports.clock.now(),
            },
            self.ports.digest.as_ref(),
            self.ports.verifier.as_ref(),
        ) {
            Ok(checked) => checked,
            Err(reason) => return Ok(Err(ProofRefusal::Invalid(reason))),
        };
        if let Some(in_force) = self.nonces_in_force(tenant).await? {
            // A nonce is no secret: Hodor gives it to whoever sends a proof.
            let carried = checked
                .nonce
                .as_deref()
                .is_some_and(|nonce| in_force.iter().any(|good| good == nonce));
            if !carried {
                return Ok(Err(ProofRefusal::UseNonce));
            }
        }
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let first = self
            .ports
            .proofs
            .remember(
                uow.as_mut(),
                &checked.key,
                &checked.proof_id,
                checked.remember_until,
            )
            .await?;
        uow.commit().await?;
        if !first {
            return Ok(Err(ProofRefusal::Invalid("the proof was used before")));
        }
        Ok(Ok(checked.key))
    }
}

/// How a proof given to a use case without [`DpopProofs`] is answered:
/// refused, never ignored, so that a token is never issued unbound to a
/// client that sent a proof.
pub(crate) const PROOFS_NOT_CHECKED: &str = "this server checks no DPoP proofs";
