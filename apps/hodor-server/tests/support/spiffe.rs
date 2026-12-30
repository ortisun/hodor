//! A test issuer for workload fixtures. Every request gets a fresh SVID.
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_kernel::TenantContext;
use hodor_oauth::api::SPIFFE_ASSERTION_TYPE;
use std::sync::OnceLock;

/// An authority of a trust domain: a P-256 key made here, as SPIRE would
/// sign JWT-SVIDs with.
pub(crate) struct Authority {
    kid: String,
    pkcs8: Vec<u8>,
    public: Vec<u8>,
}

impl Authority {
    pub(crate) fn new(kid: &str) -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .expect("a key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("the key reads");
        Self {
            kid: kid.to_owned(),
            pkcs8: pkcs8.as_ref().to_vec(),
            public: pair.public_key().as_ref().to_vec(),
        }
    }

    /// The bundle of a trust domain whose JWT-SVIDs this authority signs.
    pub(crate) fn bundle(&self) -> Value {
        // An uncompressed point: 4, then x and y.
        let (x, y) = self.public[1..].split_at(32);
        json!({
            "spiffe_sequence": 1,
            "spiffe_refresh_hint": 300,
            "keys": [{
                "use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": self.kid,
                "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y),
            }],
        })
    }

    /// A JWT-SVID of `subject` for `audience`, living five minutes.
    pub(crate) fn svid(&self, subject: &str, audience: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        // Each JWT-SVID differs from the one before, as SPIRE's do.
        let mut nonce = [0_u8; 16];
        SystemRandom::new().fill(&mut nonce).expect("random bytes");
        let nonce = URL_SAFE_NO_PAD.encode(nonce);
        jsonwebtoken::encode(
            &header,
            &json!({
                "sub": subject, "aud": [audience], "iat": now, "exp": now + 300,
                "x-nonce": nonce,
            }),
            &EncodingKey::from_ec_der(&self.pkcs8),
        )
        .expect("a JWT-SVID")
    }
}

pub(crate) fn authority() -> &'static Authority {
    static AUTHORITY: OnceLock<Authority> = OnceLock::new();
    AUTHORITY.get_or_init(|| Authority::new("fixture"))
}

pub(crate) async fn trust(database: &TestDatabase, tenant: &TenantContext) {
    sqlx::query(
        "INSERT INTO keys.trust_domain
        (tenant_id, id, name, source, bundle, bundle_changed_at, created_at, updated_at)
        VALUES ($1, gen_random_uuid(), 'workloads.test', 'uploaded', $2, now(), now(), now())
        ON CONFLICT (tenant_id, name) DO NOTHING",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(authority().bundle().to_string())
    .execute(database.owner())
    .await
    .expect("trust the test issuer");
}

pub(crate) fn id(principal: impl std::fmt::Display) -> String {
    format!("spiffe://workloads.test/service/{principal}")
}

pub(crate) fn form(slug: &str, client: &str, id: &str, pairs: &[(&str, &str)]) -> String {
    let issuer = format!("http://localhost:8080/tenants/{slug}");
    form_for(&issuer, client, id, pairs)
}
pub(crate) fn form_for(issuer: &str, client: &str, id: &str, pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .append_pair("client_id", client)
        .append_pair("client_assertion_type", SPIFFE_ASSERTION_TYPE)
        .append_pair("client_assertion", &authority().svid(id, issuer))
        .finish()
}

/// Register a workload client and the resource server for administration.
pub(crate) async fn admin_token(
    base: &str,
    slug: &str,
    administrator: &str,
    account: &str,
    scope: &str,
) -> String {
    let http = reqwest::Client::new();
    let post = |path: String, body: Value| {
        let req = http
            .post(format!("{base}/tenants/{slug}/api/v1/administration{path}"))
            .bearer_auth(administrator)
            .json(&body);
        async move {
            let response = req.send().await.expect("response");
            let status = response.status();
            let value: Value = response.json().await.expect("JSON");
            assert!(status.is_success(), "{path} {status} {value}");
            value
        }
    };
    let app = post(
        "/applications".into(),
        json!({"name":"Administration","first_party":true}),
    )
    .await;
    let application = app["id"].as_str().expect("application");
    let audience = if scope == "certificate-authority:sign" {
        "urn:hodor:certificate-authority"
    } else {
        "urn:hodor:administration"
    };
    let scopes: Vec<_> = scope.split_whitespace().collect();
    let descriptions: Vec<_> = scopes
        .iter()
        .map(|name| json!({"name":name,"description":"Perform administrative task"}))
        .collect();
    post("/resource-servers".into(),json!({"application_id":application,"name":"Administration","audience":audience,"scopes":descriptions})).await;
    let id = id(account);
    let client = post(format!("/applications/{application}/clients"),json!({"name":"Device service","type":"confidential","grant_types":["client_credentials"],"principal":account,"spiffe_id":id,"allowed_scopes":scopes})).await;
    let body = form(
        slug,
        client["id"].as_str().expect("id"),
        &id,
        &[
            ("grant_type", "client_credentials"),
            ("resource", audience),
            ("scope", scope),
        ],
    );
    let token: Value = http
        .post(format!("{base}/tenants/{slug}/oauth2/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("request a workload token")
        .json()
        .await
        .expect("read token response");
    token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("token: {token}"))
        .to_owned()
}
