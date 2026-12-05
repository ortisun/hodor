//! The local key provider, with real keys: the contract of every key
//! provider, then what is the local provider's own.

use hodor_adapters_crypto::testing::SigningKey;
use hodor_adapters_crypto::{
    AwsLcEncryption, AwsLcVerifier, LocalKeyProvider, OsRandom, SecretKeys,
};
use hodor_kernel::{
    PublicKey, SealedSecret, Secret, SignatureVerifier, TenantContext, TenantId, Timestamp,
};
use hodor_keys::api::{KeyAlgorithm, KeyProvider, KeyVersion, KeyVersionId, SignatureEncoding};
use hodor_keys::testing::{ProviderPorts, run_provider_contract};
use std::sync::Arc;

fn root(pairs: &[(&str, &Secret<String>)]) -> Arc<SecretKeys> {
    let setting: Vec<String> = pairs
        .iter()
        .map(|(identifier, key)| format!("{identifier}:{}", key.expose()))
        .collect();
    Arc::new(SecretKeys::parse(&Secret::new(setting.join(","))).expect("root keys"))
}

fn provider() -> (LocalKeyProvider, Arc<SecretKeys>) {
    let root = root(&[("root", &SecretKeys::generate(&OsRandom))]);
    (LocalKeyProvider::new(Arc::clone(&root)), root)
}

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

async fn make(
    provider: &LocalKeyProvider,
    tenant: &TenantContext,
    algorithm: KeyAlgorithm,
) -> KeyVersion {
    let id = KeyVersionId::generate();
    let generated = provider
        .generate(tenant, id, algorithm)
        .await
        .expect("generate");
    KeyVersion::create(
        id,
        algorithm,
        provider.name(),
        generated,
        Timestamp::UNIX_EPOCH,
    )
    .expect("a version")
    .0
}

fn purpose(version: &KeyVersion) -> String {
    let id: String = version
        .id()
        .to_string()
        .chars()
        .filter(|c| *c != '-')
        .collect();
    format!(
        "keys.{}.{id}",
        version
            .algorithm()
            .as_str()
            .to_ascii_lowercase()
            .replace('-', "_")
    )
}

#[tokio::test]
async fn the_local_provider_passes_the_contract_of_a_key_provider() {
    let (provider, _) = provider();
    let apple = SigningKey::p256();
    run_provider_contract(ProviderPorts {
        provider: &provider,
        verifier: &AwsLcVerifier,
        signing: &[
            KeyAlgorithm::Es256,
            KeyAlgorithm::Rs256,
            KeyAlgorithm::Ps256,
            KeyAlgorithm::EdDsa,
        ],
        data: true,
        encryption: Some(&AwsLcEncryption),
        import: Some((&Secret::new(apple.pkcs8()), &apple.public_key())),
    })
    .await;
}

#[tokio::test]
async fn keys_have_the_sizes_decision_0008_names() {
    let (provider, _) = provider();
    let tenant = tenant();
    let p256 = make(&provider, &tenant, KeyAlgorithm::Es256).await;
    let Some(PublicKey::P256 { x, y }) = p256.public_key() else {
        panic!("a P-256 key");
    };
    assert_eq!((x.len(), y.len()), (32, 32));
    let rsa = make(&provider, &tenant, KeyAlgorithm::Rs256).await;
    let Some(PublicKey::Rsa { modulus, exponent }) = rsa.public_key() else {
        panic!("an RSA key");
    };
    assert_eq!(modulus.len(), 256, "2048 bits");
    assert_eq!(exponent.as_slice(), [1, 0, 1]);
    let pss = make(&provider, &tenant, KeyAlgorithm::Ps256).await;
    assert_ne!(
        pss.public_key(),
        rsa.public_key(),
        "PS256 has an RSA key of its own"
    );
    let ed25519 = make(&provider, &tenant, KeyAlgorithm::EdDsa).await;
    let Some(PublicKey::Ed25519 { x }) = ed25519.public_key() else {
        panic!("an Ed25519 key");
    };
    assert_eq!(x.len(), 32);
    let data = make(&provider, &tenant, KeyAlgorithm::A256Gcm).await;
    assert!(data.public_key().is_none());
    // Two keys are never the same.
    let other = make(&provider, &tenant, KeyAlgorithm::Es256).await;
    assert_ne!(p256.public_key(), other.public_key());
}

#[tokio::test]
async fn the_material_holds_no_private_key_in_the_clear() {
    let (provider, root) = provider();
    let tenant = tenant();
    for algorithm in KeyAlgorithm::ALL {
        let version = make(&provider, &tenant, algorithm).await;
        // Opened here with the root keys only to compare: nothing in
        // Hodor opens material outside the provider.
        let key = root
            .open(
                &tenant,
                &purpose(&version),
                &SealedSecret::from_stored(version.material().as_bytes().to_vec()),
            )
            .expect("the root keys open it");
        let stored = version.material().as_bytes();
        let probe = &key.expose()[key.expose().len() - 16..];
        assert!(
            !stored.windows(probe.len()).any(|window| window == probe),
            "{} material shows its key",
            algorithm.as_str()
        );
        assert!(!format!("{version:?}").contains(&format!("{:?}", key.expose())));
    }
}

#[tokio::test]
async fn a_data_key_encrypts_and_decrypts_only_with_its_associated_data() {
    let (provider, _) = provider();
    let (tenant, elsewhere) = (tenant(), tenant());
    let data = make(&provider, &tenant, KeyAlgorithm::A256Gcm).await;
    let secret = Secret::new(b"the client secret of a provider".to_vec());

    let first = provider
        .encrypt(&tenant, &data, b"federation.client_secret", &secret)
        .await
        .expect("encrypt");
    let second = provider
        .encrypt(&tenant, &data, b"federation.client_secret", &secret)
        .await
        .expect("encrypt");
    assert_ne!(first, second, "a new nonce every time");
    assert_eq!(first.len(), 1 + 12 + secret.expose().len() + 16);
    assert!(
        !first
            .windows(secret.expose().len())
            .any(|window| window == secret.expose().as_slice())
    );
    let opened = provider
        .decrypt(&tenant, &data, b"federation.client_secret", &first)
        .await
        .expect("decrypt");
    assert_eq!(opened.expose(), secret.expose());

    assert!(
        provider
            .decrypt(&tenant, &data, b"ldap.bind_password", &first)
            .await
            .is_err()
    );
    assert!(
        provider
            .decrypt(&elsewhere, &data, b"federation.client_secret", &first)
            .await
            .is_err()
    );
    for position in 0..first.len() {
        let mut changed = first.clone();
        changed[position] ^= 0x80;
        let error = provider
            .decrypt(&tenant, &data, b"federation.client_secret", &changed)
            .await
            .expect_err("changed");
        assert_eq!(error.code(), "keys.unusable");
    }
    assert!(
        provider
            .decrypt(&tenant, &data, b"x", &[1, 2, 3])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn material_wrapped_under_an_old_root_key_is_used_after_a_new_one_is_put_first() {
    let old = SecretKeys::generate(&OsRandom);
    let new = SecretKeys::generate(&OsRandom);
    let before = LocalKeyProvider::new(root(&[("old", &old)]));
    let after = LocalKeyProvider::new(root(&[("new", &new), ("old", &old)]));
    let without_old = LocalKeyProvider::new(root(&[("new", &new)]));
    let tenant = tenant();

    let version = make(&before, &tenant, KeyAlgorithm::Es256).await;
    let signature = after
        .sign(&tenant, &version, b"m", SignatureEncoding::Jose)
        .await
        .expect("an old root key still unwraps");
    assert!(AwsLcVerifier.verify(
        hodor_kernel::SignatureAlgorithm::Es256,
        version.public_key().expect("public"),
        b"m",
        &signature
    ));
    assert!(
        without_old
            .sign(&tenant, &version, b"m", SignatureEncoding::Jose)
            .await
            .is_err()
    );
}

#[test]
fn the_provider_prints_no_key() {
    let (provider, _) = provider();
    assert_eq!(format!("{provider:?}"), "LocalKeyProvider { .. }");
}

// Decrypting what is sent to a tenant, with the local provider's keys.

struct Tenants {
    service: hodor_keys::api::KeyService,
}

fn tenants() -> Tenants {
    use hodor_kernel::clock::testing::FixedClock;
    use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
    let (provider, _) = provider();
    Tenants {
        service: hodor_keys::api::KeyService::new(
            Arc::new(InMemoryUnitOfWorkFactory::default()),
            Arc::new(hodor_keys::testing::InMemoryKeys::default()),
            Arc::new(provider),
            Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
        ),
    }
}

impl Tenants {
    async fn active(&self, tenant: &TenantContext, algorithm: KeyAlgorithm) -> KeyVersion {
        self.service
            .ensure_active(tenant, algorithm, hodor_kernel::Caller::system())
            .await
            .expect("an active key")
    }

    async fn decrypt(&self, tenant: &TenantContext, compact: &str) -> Result<Vec<u8>, String> {
        self.service
            .decrypt(tenant, &AwsLcEncryption, compact)
            .await
            .map(|plaintext| plaintext.expose().clone())
            .map_err(|error| error.code().to_owned())
    }
}

fn encrypt_to(
    version: &KeyVersion,
    key_id: bool,
    key_management: hodor_kernel::KeyManagement,
    plaintext: &[u8],
) -> String {
    use hodor_kernel::JsonWebEncryption as _;
    AwsLcEncryption
        .encrypt(
            plaintext,
            &hodor_kernel::RecipientKey {
                key_id: key_id.then(|| version.id().to_string()),
                key: version.public_key().expect("public").clone(),
            },
            key_management,
            hodor_kernel::ContentEncryption::A128CbcHs256,
            None,
        )
        .expect("encrypted")
}

#[tokio::test]
async fn a_tenant_decrypts_what_is_encrypted_to_its_keys_and_nothing_else() {
    use hodor_kernel::KeyManagement;
    let tenants = tenants();
    let (tenant, elsewhere) = (tenant(), self::tenant());
    let rsa = tenants.active(&tenant, KeyAlgorithm::RsaOaep256).await;
    let point = tenants.active(&tenant, KeyAlgorithm::EcdhEs).await;
    if let Some(PublicKey::Rsa { modulus, .. }) = rsa.public_key() {
        assert_eq!(modulus.len(), 384, "an RSA encryption key has 3072 bits");
    } else {
        panic!("an RSA key");
    }

    for (version, algorithm) in [
        (&rsa, KeyManagement::RsaOaep256),
        (&point, KeyManagement::EcdhEs),
    ] {
        for key_id in [true, false] {
            let compact = encrypt_to(version, key_id, algorithm, b"a request object");
            assert_eq!(
                tenants.decrypt(&tenant, &compact).await,
                Ok(b"a request object".to_vec()),
                "{algorithm:?}, with a kid: {key_id}"
            );
            assert_eq!(
                tenants.decrypt(&elsewhere, &compact).await,
                Err("keys.undecryptable".to_owned()),
                "another tenant decrypts nothing of this one's"
            );
        }
    }
    // The algorithms a tenant's keys never decrypt, even to its own keys.
    for (version, algorithm) in [
        (&rsa, KeyManagement::RsaOaep),
        (&point, KeyManagement::EcdhEsA128Kw),
        (&point, KeyManagement::EcdhEsA256Kw),
    ] {
        let compact = encrypt_to(version, true, algorithm, b"x");
        assert_eq!(
            tenants.decrypt(&tenant, &compact).await,
            Err("keys.undecryptable".to_owned()),
            "{algorithm:?}"
        );
    }
    assert_eq!(
        tenants
            .decrypt(&tenant, "not.an.encrypted.object.at all")
            .await,
        Err("keys.undecryptable".to_owned())
    );
}

#[tokio::test]
async fn a_replaced_key_decrypts_until_it_is_revoked() {
    use hodor_kernel::{Caller, KeyManagement};
    let tenants = tenants();
    let tenant = tenant();
    let first = tenants.active(&tenant, KeyAlgorithm::EcdhEs).await;
    let named = encrypt_to(&first, true, KeyManagement::EcdhEs, b"named");
    let unnamed = encrypt_to(&first, false, KeyManagement::EcdhEs, b"unnamed");
    let second = tenants
        .service
        .rotate_now(
            &tenant,
            KeyAlgorithm::EcdhEs,
            &hodor_keys::api::RotationPolicy::DEFAULT,
            Caller::system(),
        )
        .await
        .expect("rotated");
    assert_ne!(second.id(), first.id());
    assert_eq!(
        tenants.decrypt(&tenant, &named).await,
        Ok(b"named".to_vec())
    );
    assert_eq!(
        tenants.decrypt(&tenant, &unnamed).await,
        Ok(b"unnamed".to_vec()),
        "without a kid, the retiring key is tried after the active one"
    );
    let current = encrypt_to(&second, true, KeyManagement::EcdhEs, b"current");
    assert_eq!(
        tenants.decrypt(&tenant, &current).await,
        Ok(b"current".to_vec())
    );

    tenants
        .service
        .revoke(&tenant, first.id(), "leaked", Caller::system())
        .await
        .expect("revoked");
    for compact in [&named, &unnamed] {
        assert_eq!(
            tenants.decrypt(&tenant, compact).await,
            Err("keys.undecryptable".to_owned())
        );
    }
    assert_eq!(
        tenants.decrypt(&tenant, &current).await,
        Ok(b"current".to_vec())
    );
}
