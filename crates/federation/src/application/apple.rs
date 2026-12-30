//! What is Apple's own in Sign in with Apple: the client secret Hodor
//! signs for each exchange, the address Apple posts its answer to, and
//! the name Apple posts beside it.
//!
//! See `docs/architecture/contexts/federation.md`, "Signing in with
//! Apple".

use crate::application::ports::HeldKeys;
use crate::domain::provider::IdentityProvider;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{DomainError, Secret, TenantContext, Timestamp};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// How long a client secret is good for, in seconds.
const CLIENT_SECRET_SECONDS: i64 = 300;
/// The longest `user` field read, in bytes.
pub const MAX_POSTED_USER_BYTES: usize = 1024;
/// The longest part of a posted name kept, in characters.
const MAX_NAME_PART: usize = 100;

/// The address Apple posts its answer to: what is registered at Apple as
/// the return address. `public_url` is the address people reach this
/// installation at, without a path.
#[must_use]
pub fn form_post_address(public_url: &str, tenant_slug: &str, alias: &str) -> String {
    crate::application::address::form_post_address_under(
        &crate::application::address::installation_root(public_url, tenant_slug),
        alias,
    )
}

fn stored_data_invalid() -> DomainError {
    DomainError::internal(
        "federation.stored_data_invalid",
        "an Apple provider has no key or no Apple settings",
    )
}

/// The client secret of one exchange: a JWT of ES256, signed by the key
/// provider with the key it holds for the provider, valid five minutes.
/// Never kept.
///
/// # Errors
///
/// Returns `federation.stored_data_invalid` for a provider with no key,
/// and what the key provider answers if it cannot sign.
pub(crate) async fn client_secret(
    held: &dyn HeldKeys,
    tenant: &TenantContext,
    provider: &IdentityProvider,
    now: Timestamp,
) -> Result<Secret<String>, DomainError> {
    let snapshot = provider.snapshot();
    let (Some(apple), Some(key)) = (snapshot.settings.apple.as_ref(), snapshot.held_key.as_ref())
    else {
        return Err(stored_data_invalid());
    };
    let issued = now.unix_timestamp();
    let header = json!({ "alg": "ES256", "kid": apple.key_id });
    let claims = json!({
        "iss": apple.team_id,
        "sub": snapshot.settings.client_id,
        "aud": snapshot.settings.issuer,
        "iat": issued,
        "exp": issued + CLIENT_SECRET_SECONDS,
    });
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = held.sign(tenant, key, signed.as_bytes()).await?;
    if signature.len() != 64 {
        return Err(DomainError::internal(
            "federation.provider_unavailable",
            "the key provider answered no ES256 signature",
        ));
    }
    Ok(Secret::new(format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    )))
}

/// The name Apple posted beside its answer, in the `user` field, at the
/// person's first authorization: a suggestion only, since it is not
/// signed. Its `email` is never read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PostedName {
    /// `name.firstName`.
    pub given: Option<String>,
    /// `name.lastName`.
    pub family: Option<String>,
}

impl PostedName {
    /// Reads the `user` field: JSON of at most 1024 bytes, each part of
    /// the name text of at most 100 characters. Anything else is no name.
    pub(crate) fn read(user: Option<&str>) -> Self {
        let Some(user) = user.filter(|user| user.len() <= MAX_POSTED_USER_BYTES) else {
            return Self::default();
        };
        let Ok(user) = serde_json::from_str::<Value>(user) else {
            return Self::default();
        };
        let part = |name: &str| {
            user.get("name")
                .and_then(|value| value.get(name))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|part| {
                    !part.is_empty()
                        && part.chars().count() <= MAX_NAME_PART
                        && !part.chars().any(char::is_control)
                })
                .map(str::to_owned)
        };
        Self {
            given: part("firstName"),
            family: part("lastName"),
        }
    }

    /// The display name the two parts make, if there is either.
    pub(crate) fn display_name(&self) -> Option<String> {
        let parts: Vec<&str> = [self.given.as_deref(), self.family.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }

    /// The standard claims the two parts give, by the claim's name.
    pub(crate) fn claims(&self) -> BTreeMap<String, String> {
        [
            ("given_name", self.given.as_ref()),
            ("family_name", self.family.as_ref()),
        ]
        .into_iter()
        .filter_map(|(claim, value)| value.map(|value| (claim.to_owned(), value.clone())))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_read_from_the_posted_user_and_nothing_else_of_it() {
        let name = PostedName::read(Some(
            r#"{"name":{"firstName":" Ana ","lastName":"Silva"},"email":"someone@else.example"}"#,
        ));
        assert_eq!(name.given.as_deref(), Some("Ana"));
        assert_eq!(name.family.as_deref(), Some("Silva"));
        assert_eq!(name.display_name().as_deref(), Some("Ana Silva"));
        assert_eq!(name.claims().len(), 2);
    }

    #[test]
    fn anything_that_is_not_a_short_name_is_no_name() {
        let long = format!(
            r#"{{"name":{{"firstName":"{}"}}}}"#,
            "a".repeat(MAX_NAME_PART + 1)
        );
        let large = format!(
            r#"{{"name":{{"firstName":"Ana"}},"x":"{}"}}"#,
            "a".repeat(MAX_POSTED_USER_BYTES)
        );
        for user in [
            None,
            Some("not json"),
            Some(r#"{"name":"Ana"}"#),
            Some(r#"{"name":{"firstName":7,"lastName":["Silva"]}}"#),
            Some(r#"{"name":{"firstName":"a\u0000b"}}"#),
            Some(long.as_str()),
            Some(large.as_str()),
        ] {
            let name = PostedName::read(user);
            assert_eq!(name, PostedName::default(), "{user:?}");
            assert_eq!(name.display_name(), None);
        }
    }

    #[test]
    fn the_form_post_address_is_the_providers_own() {
        assert_eq!(
            form_post_address("https://auth.example.com/", "acme", "apple"),
            "https://auth.example.com/tenants/acme/interaction/sign-in/providers/apple/form-post"
        );
    }
}
