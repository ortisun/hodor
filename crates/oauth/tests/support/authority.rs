use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{PublicKey, SignatureAlgorithm};
use hodor_oauth::testing::fake_signature;
use serde_json::{Value, json};

/// A key of a trust domain's authority, for the test verifier: a P-256
/// point made from `seed`. Never a real key.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Authority {
    pub(crate) kid: &'static str,
    pub(crate) seed: u8,
}

impl Authority {
    fn public(self) -> PublicKey {
        PublicKey::P256 {
            x: vec![self.seed; 32],
            y: vec![self.seed.wrapping_add(1); 32],
        }
    }

    pub(crate) fn bundle(self) -> Vec<u8> {
        json!({ "spiffe_sequence": 1, "keys": [{
            "use": "jwt-svid", "kty": "EC", "crv": "P-256", "kid": self.kid,
            "x": URL_SAFE_NO_PAD.encode([self.seed; 32]),
            "y": URL_SAFE_NO_PAD.encode([self.seed.wrapping_add(1); 32]),
        }] })
        .to_string()
        .into_bytes()
    }

    /// A JWT-SVID with these claims, signed by this authority.
    pub(crate) fn sign(self, claims: &Value) -> String {
        let header = json!({ "alg": "ES256", "kid": self.kid, "typ": "JWT" });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = fake_signature(SignatureAlgorithm::Es256, &self.public(), input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

pub(crate) const CLUSTER: Authority = Authority {
    kid: "cluster-2026-11",
    seed: 21,
};
