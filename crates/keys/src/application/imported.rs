//! Keys made elsewhere, handed to the key provider and used through it:
//! not key versions, never published and never rotated. Other contexts
//! reach them through the composition root.
//!
//! See `docs/architecture/contexts/keys.md`, "Importing a key".

use crate::application::ports::KeyProvider;
use crate::domain::key::{
    KeyAlgorithm, KeyMaterial, KeyState, KeyVersion, KeyVersionId, KeyVersionSnapshot,
    SignatureEncoding,
};
use base64::Engine as _;
use hodor_kernel::{DomainError, PublicKey, Secret, TenantContext, Timestamp};
use std::sync::Arc;

/// The label of the one PEM block an imported key is given in.
const PEM_LABEL: &str = "PRIVATE KEY";
/// The longest PEM document read: a key on P-256 takes about 250 bytes.
pub const MAX_IMPORTED_PEM_BYTES: usize = 4096;

/// What is kept of an imported key: the key provider's material and the
/// public key. The private key is not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedKey {
    /// The identifier it was imported under.
    pub id: KeyVersionId,
    /// The provider that holds it, such as `local` or `openbao`.
    pub provider: String,
    /// The key, as only that provider can use it.
    pub material: KeyMaterial,
    /// Its public key.
    pub public_key: PublicKey,
}

impl ImportedKey {
    /// The key as a provider is given it to sign: an ES256 version of the
    /// key's identifier, never stored as one.
    fn version(&self) -> KeyVersion {
        let moment = Timestamp::UNIX_EPOCH;
        KeyVersion::from_snapshot(KeyVersionSnapshot {
            id: self.id,
            algorithm: KeyAlgorithm::Es256,
            state: KeyState::Active,
            provider: self.provider.clone(),
            material: self.material.clone(),
            public_key: Some(self.public_key.clone()),
            created_at: moment,
            activated_at: Some(moment),
            retiring_at: None,
            retire_after: None,
            retired_at: None,
            revoked_at: None,
            revocation_reason: None,
        })
    }
}

/// Imports keys made elsewhere into the installation's key providers, and
/// signs with them.
#[derive(Clone)]
pub struct ImportedKeys {
    provider: Arc<dyn KeyProvider>,
}

impl std::fmt::Debug for ImportedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedKeys")
            .field("provider", &self.provider.name_for(KeyAlgorithm::Es256))
            .finish()
    }
}

impl ImportedKeys {
    /// Imports into, and signs with, `provider`: the installation's
    /// providers, which send an import to the one that makes signing keys.
    #[must_use]
    pub fn new(provider: Arc<dyn KeyProvider>) -> Self {
        Self { provider }
    }

    /// Imports a private key for ES256, given as one PEM block of the label
    /// `PRIVATE KEY` holding a PKCS#8 document on P-256, under a new
    /// identifier of `tenant`.
    ///
    /// # Errors
    ///
    /// Returns `keys.import_invalid` if the document is not such a key, and
    /// what the provider answers otherwise.
    pub async fn import_pem(
        &self,
        tenant: &TenantContext,
        pem: &Secret<String>,
    ) -> Result<ImportedKey, DomainError> {
        let document = pem_document(pem.expose())?;
        let id = KeyVersionId::generate();
        let generated = self
            .provider
            .import(tenant, id, KeyAlgorithm::Es256, &document)
            .await?;
        let public_key = generated
            .public_key
            .filter(|key| matches!(key, PublicKey::P256 { .. }))
            .ok_or_else(|| {
                DomainError::internal("keys.provider_failed", "a key could not be made")
                    .with_detail("the provider answered no P-256 public key for an imported key")
            })?;
        Ok(ImportedKey {
            id,
            provider: self.provider.name_for(KeyAlgorithm::Es256).to_owned(),
            material: generated.material,
            public_key,
        })
    }

    /// Signs `message` with `key`, in the JOSE encoding: 64 bytes, `r`
    /// then `s`.
    ///
    /// # Errors
    ///
    /// Returns `keys.unusable` if the key is not the provider's for this
    /// tenant, and `keys.provider_not_configured` if the provider it was
    /// imported into is not configured.
    pub async fn sign(
        &self,
        tenant: &TenantContext,
        key: &ImportedKey,
        message: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        self.provider
            .sign(tenant, &key.version(), message, SignatureEncoding::Jose)
            .await
    }
}

fn import_invalid(detail: &str) -> DomainError {
    DomainError::invalid(
        "keys.import_invalid",
        "the key to import is not a private key on P-256",
    )
    .with_detail(detail)
}

/// The DER inside one PEM block of the label `PRIVATE KEY`, and nothing
/// else around it but white space.
fn pem_document(pem: &str) -> Result<Secret<Vec<u8>>, DomainError> {
    if pem.len() > MAX_IMPORTED_PEM_BYTES {
        return Err(import_invalid("the document is too long"));
    }
    let begin = format!("-----BEGIN {PEM_LABEL}-----");
    let end = format!("-----END {PEM_LABEL}-----");
    let trimmed = pem.trim();
    let inner = trimmed
        .strip_prefix(begin.as_str())
        .and_then(|rest| rest.strip_suffix(end.as_str()))
        .ok_or_else(|| import_invalid("the document is not one PEM block of a private key"))?;
    let body: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if body.contains('-') {
        return Err(import_invalid(
            "the document is not one PEM block of a private key",
        ));
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| import_invalid("the PEM block is not base64"))?;
    if der.is_empty() {
        return Err(import_invalid("the PEM block is empty"));
    }
    Ok(Secret::new(der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeKeyProvider;
    use hodor_kernel::TenantId;

    fn tenant() -> TenantContext {
        TenantContext::assume(TenantId::generate())
    }

    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n";

    #[test]
    fn a_pem_block_of_a_private_key_is_read() {
        let der = pem_document(PEM).expect("read");
        assert_eq!(der.expose()[0], 0x30);
    }

    #[test]
    fn anything_else_is_refused() {
        for document in [
            "",
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg",
            "-----BEGIN EC PRIVATE KEY-----\nMIGH\n-----END EC PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nnot base64!\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----",
        ] {
            let error = pem_document(document).expect_err(document);
            assert_eq!(error.code(), "keys.import_invalid", "{document}");
        }
        let long = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            "A".repeat(MAX_IMPORTED_PEM_BYTES)
        );
        assert_eq!(
            pem_document(&long).expect_err("long").code(),
            "keys.import_invalid"
        );
    }

    #[tokio::test]
    async fn an_imported_key_signs_through_the_provider_it_went_to() {
        let keys = ImportedKeys::new(Arc::new(FakeKeyProvider));
        let tenant = tenant();
        let key = keys
            .import_pem(&tenant, &Secret::new(PEM.to_owned()))
            .await
            .expect("imported");
        assert_eq!(key.provider, "fake");
        let signature = keys.sign(&tenant, &key, b"m").await.expect("signed");
        assert!(signature.ends_with(b"m"));
        let elsewhere = self::tenant();
        let refused = keys
            .sign(&elsewhere, &key, b"m")
            .await
            .expect_err("refused");
        assert_eq!(refused.code(), "keys.unusable");
    }
}
