//! Apple's private key, held by the keys context's imported keys on the
//! local key provider, as the composition roots wire them.

use hodor_kernel::{DomainError, Secret, TenantContext};
use std::sync::Arc;

/// The keys context's imported keys on the local key provider, as the
/// composition roots wire them.
pub(crate) struct Held(hodor_keys::api::ImportedKeys);

impl Held {
    pub(crate) fn new() -> Self {
        use hodor_adapters_crypto::{LocalKeyProvider, OsRandom, SecretKeys};
        let root = SecretKeys::parse(&Secret::new(format!(
            "test:{}",
            SecretKeys::generate(&OsRandom).expose()
        )))
        .expect("keys");
        Self(hodor_keys::api::ImportedKeys::new(Arc::new(
            LocalKeyProvider::new(Arc::new(root)),
        )))
    }
}

#[async_trait::async_trait]
impl hodor_federation::api::HeldKeys for Held {
    async fn hold(
        &self,
        tenant: &TenantContext,
        private_key: &Secret<String>,
    ) -> Result<hodor_federation::api::HeldKey, DomainError> {
        let key = self.0.import_pem(tenant, private_key).await?;
        Ok(hodor_federation::api::HeldKey {
            id: hodor_federation::api::HeldKeyId::from_uuid(key.id.as_uuid()),
            provider: key.provider,
            material: key.material.as_bytes().to_vec(),
            public_key: key.public_key,
        })
    }

    async fn sign(
        &self,
        tenant: &TenantContext,
        key: &hodor_federation::api::HeldKey,
        message: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        let key = hodor_keys::api::ImportedKey {
            id: hodor_keys::api::KeyVersionId::from_uuid(key.id.as_uuid()),
            provider: key.provider.clone(),
            material: hodor_keys::api::KeyMaterial::from_stored(key.material.clone()),
            public_key: key.public_key.clone(),
        };
        self.0.sign(tenant, &key, message).await
    }
}
