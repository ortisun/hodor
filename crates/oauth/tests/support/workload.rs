//! Short-lived workload credentials for the in-memory OAuth suites.
#[path = "authority.rs"]
mod authority;
use authority::CLUSTER;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{Caller, Clock, TenantContext, UnitOfWorkFactory, UserId};
use hodor_keys::api::{TrustDomainPorts, TrustDomainService, TrustSourceRequest};
use hodor_keys::testing::{FakeBundleEndpoints, InMemoryTrustDomains};
use hodor_oauth::api::{
    AuthenticationMethod, ClientId, ClientSettings, SPIFFE_ASSERTION_TYPE, SpiffeId,
};
use std::sync::Arc;

pub(crate) fn domains(
    units: Arc<dyn UnitOfWorkFactory>,
    clock: Arc<dyn Clock>,
) -> TrustDomainService {
    let endpoints = FakeBundleEndpoints::default();
    TrustDomainService::new(TrustDomainPorts {
        units_of_work: units,
        store: Arc::new(InMemoryTrustDomains::default()),
        destinations: Arc::new(endpoints.clone()),
        http: Arc::new(endpoints),
        digest: Arc::new(FakeDigest),
        clock,
    })
}

pub(crate) async fn trust(domains: &TrustDomainService, tenant: &TenantContext) {
    domains
        .add(
            tenant,
            "workloads.test",
            TrustSourceRequest::Uploaded {
                bundle: CLUSTER.bundle(),
            },
            Caller::system(),
        )
        .await
        .expect("install test trust domain");
}

#[derive(Clone)]
pub(crate) struct Workload {
    id: String,
    clock: Arc<dyn Clock>,
}

impl Workload {
    pub(crate) fn bind(
        settings: &mut ClientSettings,
        principal: UserId,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let id = format!("spiffe://workloads.test/service/{principal}");
        settings.principal = Some(principal);
        settings.authentication_method = AuthenticationMethod::SpiffeJwt;
        settings.spiffe_id = Some(SpiffeId::parse(&id).expect("SPIFFE ID"));
        Self { id, clock }
    }

    pub(crate) fn fields(&self, client: ClientId, issuer: &str) -> Vec<(String, String)> {
        let at = self.clock.now().unix_timestamp();
        let svid = CLUSTER.sign(&serde_json::json!({"sub": self.id,"aud":[issuer],"iat":at,"exp":at+300,"nonce":UserId::generate().to_string()}));
        vec![
            ("client_id".to_owned(), client.to_string()),
            (
                "client_assertion_type".to_owned(),
                SPIFFE_ASSERTION_TYPE.to_owned(),
            ),
            ("client_assertion".to_owned(), svid),
        ]
    }
}
