//! DPoP nonces (Decision 0090): asked for only by a tenant whose policy
//! says so, derived from its pairwise secret and the five-minute window,
//! the current and the previous one accepted, checked after every other
//! check and before the proof is remembered, and never good in another
//! tenant.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "DPoP".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Clock as _, DomainError, TenantContext, TenantId, Timestamp};
use hodor_oauth::api::{
    DpopNoncePolicy, DpopNonces, DpopProofPorts, DpopProofs, ProofRefusal, ProofRequest,
};
use hodor_oauth::testing::{
    FakeVerifier, InMemoryDpopProofs, InMemoryPairwiseSecrets, TestDpopKey, pairwise_subjects,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use time::Duration;

const TOKEN_ENDPOINT: &str = "https://id.example.com/tenants/acme/oauth2/token";

/// The tenants that ask for nonces.
#[derive(Default)]
struct Asking(Mutex<BTreeSet<TenantId>>);

impl Asking {
    fn ask(&self, tenant: &TenantContext) {
        self.0
            .lock()
            .expect("not poisoned")
            .insert(tenant.tenant_id());
    }
}

#[async_trait::async_trait]
impl DpopNoncePolicy for Asking {
    async fn nonces_required(&self, tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(self
            .0
            .lock()
            .expect("not poisoned")
            .contains(&tenant.tenant_id()))
    }
}

struct World {
    proofs: DpopProofs,
    remembered: InMemoryDpopProofs,
    asking: Arc<Asking>,
    clock: Arc<FixedClock>,
    key: TestDpopKey,
}

fn world_with(secrets: bool) -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let remembered = InMemoryDpopProofs::default();
    let asking = Arc::new(Asking::default());
    // 2026-12-02 10:01:00, Coordinated Universal Time: a minute into a
    // window.
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::seconds(1_796_205_660),
    ));
    let proofs = DpopProofs::new(DpopProofPorts {
        units_of_work: Arc::new(units.clone()),
        proofs: Arc::new(remembered.clone()),
        verifier: Arc::new(FakeVerifier),
        digest: Arc::new(FakeDigest),
        clock: clock.clone(),
    })
    .with_nonces(DpopNonces {
        policy: asking.clone(),
        secrets: secrets.then(|| {
            pairwise_subjects(
                Arc::new(units.clone()),
                Arc::new(InMemoryPairwiseSecrets::default()),
            )
        }),
    });
    World {
        proofs,
        remembered,
        asking,
        clock,
        key: TestDpopKey::new(3),
    }
}

impl World {
    /// A proof made now, with `jti` and, when given, `nonce`.
    fn proof(&self, jti: &str, nonce: Option<&str>) -> String {
        let mut claims = json!({
            "htm": "POST",
            "htu": TOKEN_ENDPOINT,
            "iat": self.clock.now().unix_timestamp(),
            "jti": jti,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = Value::from(nonce);
        }
        self.key.signed(&claims)
    }

    async fn check(
        &self,
        tenant: &TenantContext,
        proof: &str,
    ) -> Result<hodor_oauth::api::KeyThumbprint, ProofRefusal> {
        self.proofs
            .check(
                tenant,
                proof,
                ProofRequest {
                    method: "POST",
                    address: TOKEN_ENDPOINT,
                    access_token: None,
                },
            )
            .await
            .expect("no storage failure")
    }

    async fn nonce(&self, tenant: &TenantContext) -> String {
        self.proofs
            .current_nonce(tenant)
            .await
            .expect("no storage failure")
            .expect("the tenant asks for nonces")
    }
}

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

#[tokio::test]
async fn a_tenant_that_does_not_ask_neither_gives_nor_reads_a_nonce() {
    let world = world_with(true);
    let acme = tenant();
    assert_eq!(world.proofs.current_nonce(&acme).await.expect("read"), None);
    assert_eq!(
        world.check(&acme, &world.proof("one", None)).await,
        Ok(world.key.thumbprint())
    );
    // Whatever nonce a proof carries is not read.
    assert!(
        world
            .check(&acme, &world.proof("two", Some("anything")))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_proof_without_the_nonce_is_refused_and_does_not_use_up_its_jti() {
    let world = world_with(true);
    let acme = tenant();
    world.asking.ask(&acme);
    let nonce = world.nonce(&acme).await;
    assert_eq!(nonce.len(), 43);
    assert_eq!(nonce, world.nonce(&acme).await, "the same within a window");

    for refused in [None, Some("not-a-nonce"), Some("")] {
        assert_eq!(
            world.check(&acme, &world.proof("one", refused)).await,
            Err(ProofRefusal::UseNonce),
            "{refused:?}"
        );
    }
    assert!(
        world.remembered.is_empty(),
        "no refused proof is remembered"
    );

    // The same jti, now with the nonce, passes, once.
    let proof = world.proof("one", Some(&nonce));
    assert_eq!(world.check(&acme, &proof).await, Ok(world.key.thumbprint()));
    assert_eq!(
        world.check(&acme, &proof).await,
        Err(ProofRefusal::Invalid("the proof was used before"))
    );
}

#[tokio::test]
async fn a_proof_that_fails_another_check_is_refused_for_it_not_for_its_nonce() {
    let world = world_with(true);
    let acme = tenant();
    world.asking.ask(&acme);
    let elsewhere = world.key.signed(&json!({
        "htm": "POST",
        "htu": "https://id.example.com/tenants/acme/oauth2/par",
        "iat": world.clock.now().unix_timestamp(),
        "jti": "one",
    }));
    assert!(matches!(
        world.check(&acme, &elsewhere).await,
        Err(ProofRefusal::Invalid(_))
    ));
}

#[tokio::test]
async fn the_nonce_of_the_previous_window_is_good_and_an_older_one_is_not() {
    let world = world_with(true);
    let acme = tenant();
    world.asking.ask(&acme);
    let first = world.nonce(&acme).await;

    world.clock.advance(Duration::minutes(5));
    let second = world.nonce(&acme).await;
    assert_ne!(first, second, "a new window, a new nonce");
    assert!(
        world
            .check(&acme, &world.proof("one", Some(&first)))
            .await
            .is_ok(),
        "the previous window's nonce is still good"
    );

    world.clock.advance(Duration::minutes(5));
    assert_eq!(
        world.check(&acme, &world.proof("two", Some(&first))).await,
        Err(ProofRefusal::UseNonce),
        "two windows old"
    );
    assert!(
        world
            .check(&acme, &world.proof("three", Some(&second)))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn one_tenant_s_nonce_means_nothing_at_another() {
    let world = world_with(true);
    let acme = tenant();
    let globex = tenant();
    world.asking.ask(&acme);
    world.asking.ask(&globex);
    let at_acme = world.nonce(&acme).await;
    let at_globex = world.nonce(&globex).await;
    assert_ne!(at_acme, at_globex);
    assert_eq!(
        world
            .check(&globex, &world.proof("one", Some(&at_acme)))
            .await,
        Err(ProofRefusal::UseNonce)
    );
    assert!(
        world
            .check(&globex, &world.proof("one", Some(&at_globex)))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_tenant_that_asks_is_never_served_without_the_secrets_to_make_nonces() {
    let world = world_with(false);
    let acme = tenant();
    world.asking.ask(&acme);
    let error = world
        .proofs
        .check(
            &acme,
            &world.proof("one", None),
            ProofRequest {
                method: "POST",
                address: TOKEN_ENDPOINT,
                access_token: None,
            },
        )
        .await
        .expect_err("an error, never a proof accepted without a nonce");
    assert_eq!(error.code(), "oauth.dpop_nonces_unavailable");
    assert!(world.remembered.is_empty());
    // A tenant that does not ask is served as before.
    assert!(
        world
            .check(&tenant(), &world.proof("two", None))
            .await
            .is_ok()
    );
}
