//! UserInfo: the claims of the person an access token was issued for, in
//! JSON or signed for the client, as the client chose.

use crate::application::claim_mapper::{ClaimMapping, MappedToken};
use crate::application::client_keys::{ClientKeySets, encrypted_to_client};
use crate::application::dpop::{DpopProofs, PROOFS_NOT_CHECKED, ProofRequest};
use crate::application::introspection::AccessTokenRegister;
use crate::application::ports::{ClientStore, PersonMemberships};
use crate::application::token::signed_with_active_key;
use crate::domain::binding::Presented;
use crate::domain::claim_mapper::{ClaimTarget, add_mapped_claims};
use crate::domain::client::{Client, ClientId, IdTokenAlgorithm};
use crate::domain::dpop::ProofRefusal;
use crate::domain::forwarded::{ForwardedIdentity, presented_thumbprint};
use crate::domain::openid::{
    BearerRefusal, PersonClaims, PublishedKey, check_presented_access_token,
    signed_userinfo_claims, userinfo_claims_with, userinfo_header,
};
use crate::domain::resource_server::GROUPS_SCOPE;
use crate::domain::token::{compact, signing_input};
use hodor_identity::api::{IdentifierKind, IdentityService};
use hodor_kernel::{
    Clock, Digest, DomainError, ErrorKind, JsonWebEncryption, SignatureVerifier, TenantContext,
    UnitOfWorkFactory,
};
use hodor_keys::api::KeyService;
use serde_json::Value;
use std::fmt;
use std::sync::Arc;

/// The tenant's published signing keys, as the checks of tokens it issued
/// need them.
///
/// # Errors
///
/// Returns an error if storage fails.
pub(crate) async fn published_keys(
    keys: &KeyService,
    tenant: &TenantContext,
) -> Result<Vec<PublishedKey>, DomainError> {
    Ok(keys
        .published_keys(tenant)
        .await?
        .iter()
        .filter_map(|version| {
            let algorithm = version.algorithm().signature()?;
            Some(PublishedKey {
                key_id: version.id().to_string(),
                algorithm,
                key: version.public_key()?.clone(),
            })
        })
        .collect())
}

/// What UserInfo answers a request whose token passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserInfoAnswer {
    /// The claims, as JSON: the answer of a client that chose no UserInfo
    /// algorithm.
    Json(Value),
    /// The claims as a compact JSON Web Signature, signed for a client
    /// that chose an algorithm, answered as `application/jwt`.
    Signed(String),
    /// The answer encrypted to a key of the client's, for a client that
    /// asked for it: the signed answer, or the claims as JSON when it chose
    /// no signing algorithm. Answered as `application/jwt`.
    Encrypted(String),
}

/// The ports [`UserInfoService`] works through.
#[derive(Clone)]
pub struct UserInfoPorts {
    /// Starts units of work, to read the token's client.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// Reads the token's client, for its UserInfo algorithm.
    pub clients: Arc<dyn ClientStore>,
    /// Lists the tenant's published keys, and signs a signed answer.
    pub keys: KeyService,
    /// Checks the access token's signature.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// Reads the person.
    pub identity: IdentityService,
    /// Whether the token is still in force.
    pub register: AccessTokenRegister,
    /// The person's groups, for the scope `groups`.
    pub memberships: Arc<dyn PersonMemberships>,
    /// The claims the mappers of the token's client add.
    pub mapping: ClaimMapping,
    /// SHA-256, for the thumbprint of a forwarded certificate.
    pub digest: Arc<dyn Digest>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for UserInfoPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserInfoPorts").finish_non_exhaustive()
    }
}

/// A token presented with the `DPoP` scheme: the proof that came with
/// it, and what the proof must have been made for.
#[derive(Debug, Clone, Copy)]
pub struct DpopPresentation<'a> {
    /// The proof of the `DPoP` header, if one came.
    pub proof: Option<&'a str>,
    /// The request's method.
    pub method: &'a str,
    /// The address the request reached, built from the public address.
    pub address: &'a str,
}

/// The use case of UserInfo.
#[derive(Clone)]
pub struct UserInfoService {
    ports: UserInfoPorts,
    dpop: Option<DpopProofs>,
    encryption: Option<Arc<dyn JsonWebEncryption>>,
    client_keys: Option<ClientKeySets>,
}

impl fmt::Debug for UserInfoService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserInfoService").finish_non_exhaustive()
    }
}

impl UserInfoService {
    /// Wires the use case to its ports.
    #[must_use]
    pub const fn new(ports: UserInfoPorts) -> Self {
        Self {
            ports,
            dpop: None,
            encryption: None,
            client_keys: None,
        }
    }

    /// Encrypts the answers of a client that asks for them encrypted to a
    /// key of its own with `encryption`, the keys of a client with a key
    /// set address fetched and kept by `sets`. Without it, such a client's
    /// answer fails, never given unencrypted.
    #[must_use]
    pub fn with_encryption(
        mut self,
        encryption: Arc<dyn JsonWebEncryption>,
        sets: Option<ClientKeySets>,
    ) -> Self {
        self.encryption = Some(encryption);
        self.client_keys = sets;
        self
    }

    /// Checks the DPoP proofs of tokens presented with the `DPoP` scheme
    /// through `proofs`. Without it, every such token is refused.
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

    /// The answer for the person `token` was issued for: the claims of its
    /// scopes, those its grant was asked for UserInfo through the `claims`
    /// parameter, and those of its client's mappers, in JSON, or signed with
    /// the client's UserInfo algorithm when it chose one. A token bound to a
    /// certificate must come with the one a trusted proxy `forwarded`,
    /// whichever the answer.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage, or of the key provider
    /// asked to sign; the inner one is why the token is refused.
    pub async fn answer(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        token: Option<&str>,
        forwarded: Option<&ForwardedIdentity>,
    ) -> Result<Result<UserInfoAnswer, BearerRefusal>, DomainError> {
        self.answer_presented(tenant, issuer, token, None, forwarded)
            .await
    }

    /// The same, for a token presented with the `DPoP` scheme when `dpop`
    /// is given: its proof is checked first, with `ath` the token's hash,
    /// and the token must be bound to the proof's key.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage, or of the key provider
    /// asked to sign; the inner one is why the token is refused.
    pub async fn answer_presented(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        token: Option<&str>,
        dpop: Option<DpopPresentation<'_>>,
        forwarded: Option<&ForwardedIdentity>,
    ) -> Result<Result<UserInfoAnswer, BearerRefusal>, DomainError> {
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
        let certificate = presented_thumbprint(forwarded, self.ports.digest.as_ref());
        let checked = match check_presented_access_token(
            token,
            issuer,
            &keys,
            self.ports.clock.now(),
            self.ports.verifier.as_ref(),
            Presented {
                certificate: certificate.as_ref(),
                key: key.as_ref(),
            },
        ) {
            Ok(checked) => checked,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The person is the one of the token's grant, never read from its
        // `sub`, which a pairwise client's token gives as a pairwise
        // identifier.
        let Some(grant) = self
            .ports
            .register
            .grant_in_force(tenant, &checked.token_id, &checked.client_id)
            .await?
        else {
            return Ok(Err(BearerRefusal::InvalidToken(
                "the token is not in force, or is about no person",
            )));
        };
        let person = grant.user_id;
        let user = match self.ports.identity.get(tenant, person).await {
            Ok(user) => user,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Err(BearerRefusal::InvalidToken(
                    "the person does not exist",
                )));
            }
            Err(error) => return Err(error),
        };
        // Only an active person: a service account or an agent has no
        // claims of a person to read.
        if !user.may_sign_in() {
            return Ok(Err(BearerRefusal::InvalidToken(
                "the user is not an active person",
            )));
        }
        let snapshot = user.snapshot();
        let groups = if checked.scopes.iter().any(|scope| scope == GROUPS_SCOPE) {
            self.ports
                .memberships
                .effective_groups(tenant, person)
                .await?
        } else {
            Vec::new()
        };
        let person = PersonClaims {
            name: snapshot.profile.display_name.clone(),
            preferred_username: user
                .primary_identifier(IdentifierKind::Username)
                .map(|identifier| identifier.value.display().to_owned()),
            locale: snapshot.profile.locale.clone(),
            updated_at: Some(snapshot.updated_at),
            email: user
                .primary_identifier(IdentifierKind::Email)
                .map(|identifier| {
                    (
                        identifier.value.display().to_owned(),
                        identifier.is_verified(),
                    )
                }),
            claims: snapshot.claims.clone(),
            groups,
        };
        // The claims of the scopes, and those the grant was asked for
        // UserInfo through `claims` that a consented scope covers.
        let mut claims = userinfo_claims_with(
            &checked.subject,
            &checked.scopes,
            &grant.claims.userinfo,
            &person,
        );
        let Ok(client_id) = checked.client_id.parse::<ClientId>() else {
            return Ok(Ok(UserInfoAnswer::Json(claims)));
        };
        let mapped = self
            .ports
            .mapping
            .read(
                tenant,
                MappedToken {
                    client_id,
                    user_id: user.id(),
                    scopes: &checked.scopes,
                    organization: checked.organization,
                },
                &[ClaimTarget::UserInfo],
            )
            .await?;
        add_mapped_claims(&mut claims, &mapped.of(ClaimTarget::UserInfo));
        // A client that no longer exists is answered in JSON.
        let Some(client) = self.client(tenant, client_id).await? else {
            return Ok(Ok(UserInfoAnswer::Json(claims)));
        };
        let settings = &client.snapshot().settings;
        let answer = match settings.userinfo_algorithm {
            None if settings.userinfo_encryption.is_none() => {
                return Ok(Ok(UserInfoAnswer::Json(claims)));
            }
            // Encrypted without a signature: the claims of a signed answer,
            // `iss` and `aud` among them, as JSON.
            None => (
                signed_userinfo_claims(claims, issuer, &checked.client_id).to_string(),
                None,
            ),
            Some(algorithm) => (
                self.signed(tenant, algorithm, issuer, &checked.client_id, claims)
                    .await?,
                Some("JWT"),
            ),
        };
        let Some(choice) = settings.userinfo_encryption else {
            return Ok(Ok(UserInfoAnswer::Signed(answer.0)));
        };
        let encrypted = encrypted_to_client(
            self.encryption.as_deref(),
            self.client_keys.as_ref(),
            tenant,
            &client,
            choice,
            answer.0.as_bytes(),
            answer.1,
        )
        .await;
        match encrypted {
            Some(encrypted) => Ok(Ok(UserInfoAnswer::Encrypted(encrypted))),
            // Never an unencrypted answer in place of an encrypted one.
            None => Err(DomainError::internal(
                "oauth.userinfo_not_encrypted",
                "the answer cannot be encrypted to a key of the client",
            )),
        }
    }

    /// `claims` signed with `algorithm` as a UserInfo answer to the client
    /// `audience` of the tenant whose issuer is `issuer`.
    async fn signed(
        &self,
        tenant: &TenantContext,
        algorithm: IdTokenAlgorithm,
        issuer: &str,
        audience: &str,
        claims: Value,
    ) -> Result<String, DomainError> {
        let claims = signed_userinfo_claims(claims, issuer, audience);
        let key_algorithm = algorithm.key_algorithm();
        let signed = signed_with_active_key(&self.ports.keys, tenant, key_algorithm, |key_id| {
            let header = userinfo_header(algorithm.as_str(), &key_id.to_string());
            signing_input(&header, &claims).into_bytes()
        })
        .await?;
        match signed {
            Some((message, signature)) => Ok(compact(&message, &signature.bytes)),
            // Never an unsigned answer in place of a signed one.
            None => Err(DomainError::internal(
                "oauth.userinfo_not_signed",
                "the tenant has no key to sign the answer with",
            )),
        }
    }

    /// The token's client, read in the token's tenant, if it still
    /// exists.
    async fn client(
        &self,
        tenant: &TenantContext,
        client_id: ClientId,
    ) -> Result<Option<Client>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.clients.get(uow.as_mut(), client_id).await
    }
}
