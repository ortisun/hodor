//! Checking a DPoP proof and remembering it, so that each proof is used
//! once: what the token, pushed request and UserInfo endpoints share.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "DPoP".

use crate::application::ports::DpopProofStore;
use crate::domain::dpop::{KeyThumbprint, ProofExpectation, check_proof};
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

/// Checks DPoP proofs and remembers those that pass.
#[derive(Clone)]
pub struct DpopProofs {
    ports: DpopProofPorts,
}

impl fmt::Debug for DpopProofs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopProofs").finish_non_exhaustive()
    }
}

impl DpopProofs {
    /// Wires the use case to its ports.
    #[must_use]
    pub const fn new(ports: DpopProofPorts) -> Self {
        Self { ports }
    }

    /// The thumbprint of the key of `proof`, once it passed every check
    /// for `request` and was remembered in `tenant` for the first time.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one is why the
    /// proof is refused, for Hodor's log.
    pub async fn check(
        &self,
        tenant: &TenantContext,
        proof: &str,
        request: ProofRequest<'_>,
    ) -> Result<Result<KeyThumbprint, &'static str>, DomainError> {
        let checked = match check_proof(
            proof,
            &ProofExpectation {
                method: request.method,
                address: request.address,
                access_token: request.access_token,
                now: self.ports.clock.now(),
            },
            self.ports.digest.as_ref(),
            self.ports.verifier.as_ref(),
        ) {
            Ok(checked) => checked,
            Err(reason) => return Ok(Err(reason)),
        };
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
            return Ok(Err("the proof was used before"));
        }
        Ok(Ok(checked.key))
    }
}

/// How a proof given to a use case without [`DpopProofs`] is answered:
/// refused, never ignored, so that a token is never issued unbound to a
/// client that sent a proof.
pub(crate) const PROOFS_NOT_CHECKED: &str = "this server checks no DPoP proofs";
