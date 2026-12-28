//! The signed answers of the authorization endpoint, in the modes of JWT
//! Secured Authorization Response Mode for OAuth 2.0 (JARM): one JSON Web
//! Token that holds every parameter of the answer, an error included.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Signed answers",
//! and Decision 0093.

use crate::domain::client::{Client, IdTokenAlgorithm};
use hodor_kernel::Timestamp;
use serde_json::{Map, Value, json};
use time::Duration;

/// How long a signed answer lives: five minutes, within the ten JARM
/// recommends. The answer is read the moment the browser arrives.
pub const SIGNED_ANSWER_LIFETIME: Duration = Duration::minutes(5);

/// The parameter that carries the signed answer to the redirect address,
/// alone.
pub const SIGNED_ANSWER_PARAMETER: &str = "response";

/// The algorithm a signed answer to `client` is signed with: its
/// authorization response algorithm, when its security profile, if any,
/// accepts it.
///
/// # Errors
///
/// Returns the reason, for Hodor's logs, when the client's profile does
/// not accept its algorithm: such an answer is never sent.
pub fn signed_answer_algorithm(client: &Client) -> Result<IdTokenAlgorithm, &'static str> {
    let algorithm = client.snapshot().settings.authorization_algorithm;
    match client.security_profile() {
        Some(profile) if !profile.accepts_answer_signature(algorithm) => Err(
            "the client's security profile does not accept its authorization response algorithm",
        ),
        _ => Ok(algorithm),
    }
}

/// The header of a signed answer: `alg` and `kid`, and no `typ`, which
/// JARM does not name.
#[must_use]
pub(crate) fn signed_answer_header(algorithm: IdTokenAlgorithm, key_id: &str) -> Value {
    json!({"alg": algorithm.as_str(), "kid": key_id})
}

/// The claims of a signed answer to `client_id`, issued by `issuer` at
/// `now`: every parameter of the answer, each a string as it would be in
/// an address, then `iss`, `aud`, the client as a string, and `exp`,
/// [`SIGNED_ANSWER_LIFETIME`] after `now`. Those three are written last,
/// so a parameter of the same name never changes them; the answer's own
/// `iss` parameter is the issuer already.
#[must_use]
pub(crate) fn signed_answer_claims(
    issuer: &str,
    client_id: &str,
    parameters: &[(&str, &str)],
    now: Timestamp,
) -> Value {
    let mut claims = Map::new();
    for (name, value) in parameters {
        claims.insert((*name).to_owned(), json!(value));
    }
    claims.insert("iss".to_owned(), json!(issuer));
    claims.insert("aud".to_owned(), json!(client_id));
    claims.insert(
        "exp".to_owned(),
        json!((now + SIGNED_ANSWER_LIFETIME).unix_timestamp()),
    );
    Value::Object(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::application::ApplicationId;
    use crate::domain::client::{ClientSettings, ClientType, GrantType};
    use crate::domain::profile::SecurityProfile;
    use crate::domain::secret::ClientSecret;
    use hodor_kernel::random::testing::{CountingRandom, FakeDigest};

    fn client(algorithm: IdTokenAlgorithm) -> Client {
        let mut settings = ClientSettings::new(
            "Billing",
            ClientType::Confidential,
            vec![GrantType::AuthorizationCode],
            vec!["https://billing.example.com/callback".to_owned()],
        );
        settings.authorization_algorithm = algorithm;
        Client::create(
            ApplicationId::generate(),
            ClientType::Confidential,
            settings,
            ClientSecret::DEFAULT_LIFETIME,
            Timestamp::UNIX_EPOCH,
            &CountingRandom::default(),
            &FakeDigest,
        )
        .expect("valid")
        .0
    }

    #[test]
    fn the_claims_hold_every_parameter_and_name_the_issuer_the_client_and_five_minutes() {
        let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("a time");
        let claims = signed_answer_claims(
            "https://id.example.com/tenants/acme",
            "0193f1d0-0000-7000-8000-000000000000",
            &[
                ("code", "a code"),
                ("expires_in", "300"),
                ("state", "af0ifjsldkj & more"),
                ("iss", "https://id.example.com/tenants/acme"),
            ],
            now,
        );
        assert_eq!(
            claims,
            json!({
                "code": "a code",
                "expires_in": "300",
                "state": "af0ifjsldkj & more",
                "iss": "https://id.example.com/tenants/acme",
                "aud": "0193f1d0-0000-7000-8000-000000000000",
                "exp": 1_800_000_300,
            })
        );
    }

    #[test]
    fn a_parameter_never_changes_the_issuer_the_audience_or_the_expiry() {
        let now = Timestamp::from_unix_timestamp(1_800_000_000).expect("a time");
        let claims = signed_answer_claims(
            "https://id.example.com/tenants/acme",
            "the client",
            &[
                ("iss", "https://evil.example.com"),
                ("aud", "another client"),
                ("exp", "99999999999"),
            ],
            now,
        );
        assert_eq!(claims["iss"], "https://id.example.com/tenants/acme");
        assert_eq!(claims["aud"], "the client");
        assert_eq!(claims["exp"], 1_800_000_300);
    }

    #[test]
    fn an_error_is_signed_as_an_answer_is() {
        let claims = signed_answer_claims(
            "https://id.example.com/tenants/acme",
            "the client",
            &[
                ("error", "access_denied"),
                ("error_description", "the person refused"),
                ("state", "xyz"),
                ("iss", "https://id.example.com/tenants/acme"),
            ],
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(claims["error"], "access_denied");
        assert_eq!(claims["error_description"], "the person refused");
        assert_eq!(claims["state"], "xyz");
    }

    #[test]
    fn the_header_names_the_algorithm_and_the_key_and_no_type() {
        assert_eq!(
            signed_answer_header(IdTokenAlgorithm::Ps256, "key-1"),
            json!({"alg": "PS256", "kid": "key-1"})
        );
    }

    #[test]
    fn the_answer_is_signed_with_the_client_s_algorithm_unless_its_profile_refuses_it() {
        for algorithm in IdTokenAlgorithm::ALL {
            assert_eq!(signed_answer_algorithm(&client(algorithm)), Ok(algorithm));
        }
        // A client held to the FAPI 2.0 Security Profile, stored with an
        // algorithm the profile does not accept.
        let mut stored = client(IdTokenAlgorithm::Rs256).snapshot().clone();
        stored.settings.security_profile = Some(SecurityProfile::Fapi2Security);
        let held = Client::from_snapshot(stored.clone());
        assert!(signed_answer_algorithm(&held).is_err());
        stored.settings.authorization_algorithm = IdTokenAlgorithm::Ps256;
        assert_eq!(
            signed_answer_algorithm(&Client::from_snapshot(stored)),
            Ok(IdTokenAlgorithm::Ps256)
        );
    }
}
