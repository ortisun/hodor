//! The proofs of DPoP remembered in memory, a way to make proofs in tests,
//! and the contract every record of proofs passes.

use super::fake_signature;
use super::lock;
use crate::api::{DpopProofStore, KeyThumbprint};
use crate::domain::key::verifying_key_of;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, SignatureAlgorithm, TenantContext, TenantId, Timestamp, UnitOfWork,
    UnitOfWorkFactory,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

/// The proofs of every tenant, by tenant, key and `jti`.
type ProofRows = BTreeMap<(TenantId, [u8; 32], String), Timestamp>;

/// Proofs remembered in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDpopProofs {
    rows: Arc<Mutex<ProofRows>>,
}

impl InMemoryDpopProofs {
    /// How many proofs are remembered, in every tenant.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.rows).len()
    }

    /// Whether no proof is remembered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait::async_trait]
impl DpopProofStore for InMemoryDpopProofs {
    async fn remember(
        &self,
        uow: &mut dyn UnitOfWork,
        key: &KeyThumbprint,
        proof_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        let row = (tenant, *key.as_bytes(), proof_id.to_owned());
        if rows.contains_key(&row) {
            return Ok(false);
        }
        rows.insert(row, expires_at);
        Ok(true)
    }
}

/// A key a test client proves with: a P-256 public key whose "signature"
/// is what [`crate::testing::FakeVerifier`] accepts.
#[derive(Debug, Clone)]
pub struct TestDpopKey {
    jwk: Value,
}

impl TestDpopKey {
    /// A key made from `seed`: two seeds, two keys.
    #[must_use]
    pub fn new(seed: u8) -> Self {
        Self {
            jwk: json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode([seed; 32]),
                "y": URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]),
            }),
        }
    }

    /// The key as a JSON Web Key.
    #[must_use]
    pub const fn jwk(&self) -> &Value {
        &self.jwk
    }

    /// Its thumbprint, as [`FakeDigest`] makes it.
    ///
    /// # Panics
    ///
    /// Never: the key has every member a thumbprint needs.
    #[must_use]
    pub fn thumbprint(&self) -> KeyThumbprint {
        let members: &Map<String, Value> = self.jwk.as_object().expect("an object");
        KeyThumbprint::of_key(members, &FakeDigest).expect("a thumbprint")
    }

    /// A proof for `method` at `address` made at `at`, with `jti`, and
    /// with `ath` for `access_token` when one is given.
    ///
    /// # Panics
    ///
    /// Never: the key is one [`verifying_key_of`] reads.
    #[must_use]
    pub fn proof(
        &self,
        method: &str,
        address: &str,
        at: Timestamp,
        jti: &str,
        access_token: Option<&str>,
    ) -> String {
        let mut claims = json!({
            "htm": method,
            "htu": address,
            "iat": at.unix_timestamp(),
            "jti": jti,
        });
        if let Some(token) = access_token {
            claims["ath"] = json!(crate::api::proof_access_token_hash(token, &FakeDigest));
        }
        self.signed(&claims)
    }

    /// `claims` as a proof signed by the key, whatever they say.
    ///
    /// # Panics
    ///
    /// Never: the key is one [`verifying_key_of`] reads.
    #[must_use]
    pub fn signed(&self, claims: &Value) -> String {
        let header = json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk });
        let encode =
            |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("JSON"));
        let input = format!("{}.{}", encode(&header), encode(claims));
        let key = verifying_key_of(&self.jwk.to_string(), SignatureAlgorithm::Es256)
            .expect("a P-256 key");
        let signature = fake_signature(SignatureAlgorithm::Es256, &key, input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

/// The ports of the record of proofs contract.
#[derive(Clone, Copy)]
pub struct DpopProofStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub proofs: &'a dyn DpopProofStore,
}

impl std::fmt::Debug for DpopProofStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopProofStorePorts")
            .finish_non_exhaustive()
    }
}

async fn remember(
    ports: DpopProofStorePorts<'_>,
    tenant: &TenantContext,
    key: &KeyThumbprint,
    jti: &str,
) -> bool {
    let expires = Timestamp::UNIX_EPOCH + Duration::days(20_000);
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let first = ports
        .proofs
        .remember(uow.as_mut(), key, jti, expires)
        .await
        .expect("remember");
    uow.commit().await.expect("commit");
    first
}

/// Runs every rule a record of proofs must obey. Each case uses tenants
/// of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_dpop_proof_contract(ports: DpopProofStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let key = KeyThumbprint::from_bytes([1; 32]);
    let other = KeyThumbprint::from_bytes([2; 32]);
    assert!(remember(ports, &tenant, &key, "first").await);
    assert!(
        !remember(ports, &tenant, &key, "first").await,
        "the same proof is remembered once"
    );
    assert!(
        remember(ports, &tenant, &other, "first").await,
        "the same jti of another key is another proof"
    );
    assert!(remember(ports, &tenant, &key, "second").await);
    // What one tenant remembered says nothing to another.
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(remember(ports, &elsewhere, &key, "first").await);
}
