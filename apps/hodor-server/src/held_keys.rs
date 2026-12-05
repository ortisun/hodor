//! Apple's private key, held by the keys context's imported keys over the
//! installation's key providers: the port `HeldKeys` of the federation
//! context, filled here, as Decision 0124 says.

use async_trait::async_trait;
use hodor_federation::api::{HeldKey, HeldKeyId, HeldKeys};
use hodor_kernel::{DomainError, Secret, TenantContext};
use hodor_keys::api::{ImportedKey, ImportedKeys, KeyMaterial, KeyVersionId};

/// [`HeldKeys`] on [`ImportedKeys`].
pub(crate) struct ServerHeldKeys(pub(crate) ImportedKeys);

#[async_trait]
impl HeldKeys for ServerHeldKeys {
    async fn hold(
        &self,
        tenant: &TenantContext,
        private_key: &Secret<String>,
    ) -> Result<HeldKey, DomainError> {
        let key = self.0.import_pem(tenant, private_key).await?;
        Ok(HeldKey {
            id: HeldKeyId::from_uuid(key.id.as_uuid()),
            provider: key.provider,
            material: key.material.as_bytes().to_vec(),
            public_key: key.public_key,
        })
    }

    async fn sign(
        &self,
        tenant: &TenantContext,
        key: &HeldKey,
        message: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
        let key = ImportedKey {
            id: KeyVersionId::from_uuid(key.id.as_uuid()),
            provider: key.provider.clone(),
            material: KeyMaterial::from_stored(key.material.clone()),
            public_key: key.public_key.clone(),
        };
        self.0.sign(tenant, &key, message).await
    }
}
