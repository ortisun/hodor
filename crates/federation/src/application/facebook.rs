//! Signing in with Facebook, which issues no ID token to a site.
//!
//! See `docs/architecture/contexts/federation.md`, "Signing in with
//! Facebook". Facebook's Graph interface is asked who the person is, with
//! an access token that is used for that and dropped. The person is known
//! by their application-scoped identifier, and their address is never
//! vouched for.

use crate::application::openid::{AuthorizationRequest, VerifiedIdentity};
use crate::application::ports::HmacSha256;
use crate::domain::link::Subject;
use crate::domain::provider::{FACEBOOK, IdentityProvider, custom_values_from, is_graph_field};
use hodor_identity::api::StandardClaims;
use hodor_kernel::{DomainError, ErrorKind, HttpClient, HttpRequest, RandomSource, Secret};
use serde_json::Value;
use std::sync::Arc;

/// The version of the Graph interface every address names. Hodor's, raised
/// in a release: Facebook answers a call to a version it no longer keeps
/// with the oldest one it does.
pub const FACEBOOK_GRAPH_VERSION: &str = "v27.0";

/// The fields of the person always asked for.
const FIELDS: [&str; 3] = ["id", "name", "email"];

fn unavailable(detail: impl Into<String>) -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "federation.provider_unavailable",
        "the identity provider cannot be used right now",
    )
    .with_detail(detail)
}

fn not_verified(detail: impl Into<String>) -> DomainError {
    DomainError::new(
        ErrorKind::Unauthenticated,
        "federation.identity_not_verified",
        "the identity provider did not establish who you are",
    )
    .with_detail(detail)
}

/// Where the Graph interface is for an issuer: Facebook's own for
/// Facebook, and the issuer itself for any other, which only a
/// development stack has.
fn graph_of(issuer: &str) -> String {
    let issuer = issuer.trim_end_matches('/');
    if issuer.eq_ignore_ascii_case(FACEBOOK) {
        "https://graph.facebook.com".to_owned()
    } else {
        issuer.to_owned()
    }
}

/// The kind of error in an answer of the Graph interface, as far as it is
/// a plain word, safe to write to a log.
fn error_word(answer: &Value) -> String {
    answer
        .get("error")
        .and_then(|error| error.get("type").or_else(|| error.get("code")))
        .map(|kind| match kind {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "no_reason_given".to_owned())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect()
}

/// Whether `id` is an application-scoped identifier: digits only, at most
/// 64.
fn is_scoped_identifier(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// Talks to Facebook.
#[derive(Clone)]
pub struct FacebookClient {
    http: Arc<dyn HttpClient>,
    random: Arc<dyn RandomSource>,
    hmac: Arc<dyn HmacSha256>,
}

impl std::fmt::Debug for FacebookClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FacebookClient").finish_non_exhaustive()
    }
}

impl FacebookClient {
    /// Wires the client to its ports.
    #[must_use]
    pub fn new(
        http: Arc<dyn HttpClient>,
        random: Arc<dyn RandomSource>,
        hmac: Arc<dyn HmacSha256>,
    ) -> Self {
        Self { http, random, hmac }
    }

    /// Prepares one authorization request: the address of the login
    /// dialog and the `state` made for it, which starts with `mark`, such
    /// as `link-` for a link begun from the account page. Facebook takes
    /// no nonce and no code challenge from a site.
    #[must_use]
    pub fn begin_marked(
        &self,
        provider: &IdentityProvider,
        redirect_uri: &str,
        mark: &str,
    ) -> AuthorizationRequest {
        let settings = &provider.snapshot().settings;
        let mut bytes = [0_u8; 32];
        self.random.fill(&mut bytes);
        let state: String = std::iter::once(mark.to_owned())
            .chain(bytes.iter().map(|byte| format!("{byte:02x}")))
            .collect();
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &settings.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &settings.scopes.join(","))
            .append_pair("state", &state)
            .finish();
        AuthorizationRequest {
            url: format!(
                "{}/{FACEBOOK_GRAPH_VERSION}/dialog/oauth?{query}",
                settings.issuer.trim_end_matches('/')
            ),
            state,
            nonce: String::new(),
            code_verifier: Secret::new(String::new()),
        }
    }

    /// Exchanges the code a person came back with and asks the Graph
    /// interface who they are.
    ///
    /// # Errors
    ///
    /// Returns `federation.identity_not_verified` if Facebook refuses the
    /// code or does not say who the person is, and
    /// `federation.provider_unavailable` if Facebook cannot be reached.
    pub async fn finish(
        &self,
        provider: &IdentityProvider,
        client_secret: &Secret<String>,
        redirect_uri: &str,
        code: &str,
    ) -> Result<VerifiedIdentity, DomainError> {
        let settings = &provider.snapshot().settings;
        let graph = format!("{}/{FACEBOOK_GRAPH_VERSION}", graph_of(&settings.issuer));

        // Posted as a form, so that the client secret is never part of an
        // address, as it would be in the `GET` Facebook's guide writes.
        let request = {
            let body = form_urlencoded::Serializer::new(String::new())
                .append_pair("client_id", &settings.client_id)
                .append_pair("client_secret", client_secret.expose())
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("code", code)
                .finish();
            HttpRequest::post(
                format!("{graph}/oauth/access_token"),
                "application/x-www-form-urlencoded",
                body.into_bytes(),
            )
            .header("accept", "application/json")
        };
        let response = self.http.send(request).await.map_err(|error| {
            unavailable(format!("the code could not be exchanged: {}", error.code()))
        })?;
        let answer: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if response.status != 200 {
            return Err(not_verified(format!(
                "Facebook refused the code with status {}: {}",
                response.status,
                error_word(&answer)
            )));
        }
        let token = answer
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(|token| Secret::new(token.to_owned()))
            .ok_or_else(|| not_verified("Facebook's answer carries no access token"))?;

        // The fields always asked for, and those the custom attributes
        // name, which the settings hold to the names of fields.
        let mut fields: Vec<&str> = FIELDS.to_vec();
        for field in settings.custom_attributes.values() {
            if is_graph_field(field) && !fields.contains(&field.as_str()) {
                fields.push(field);
            }
        }
        // The proof that the call is the application's: what Facebook
        // requires when the application turns on "Require App Secret".
        let proof: String = self
            .hmac
            .mac(client_secret.expose().as_bytes(), token.expose().as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("fields", &fields.join(","))
            .append_pair("appsecret_proof", &proof)
            .finish();
        let response = self
            .http
            .send(
                HttpRequest::get(format!("{graph}/me?{query}"))
                    .header("accept", "application/json")
                    .header("authorization", format!("Bearer {}", token.expose())),
            )
            .await
            .map_err(|error| {
                unavailable(format!(
                    "who the person is could not be asked: {}",
                    error.code()
                ))
            })?;
        let person: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if response.status != 200 {
            return Err(not_verified(format!(
                "Facebook answered who the person is with status {}: {}",
                response.status,
                error_word(&person)
            )));
        }

        // The application-scoped identifier: Facebook gives each
        // application its own identifier for a person.
        let subject = person
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| is_scoped_identifier(id))
            .and_then(|id| Subject::parse(id).ok())
            .ok_or_else(|| not_verified("Facebook did not say who the person is"))?;
        let name = person
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty() && name.chars().count() <= 200)
            .map(str::to_owned);
        // The address, if the person shared it. Never vouched for:
        // Facebook does not say that it checked it.
        let email = person
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|address| !address.is_empty() && address.len() <= 254)
            .map(str::to_owned);

        Ok(VerifiedIdentity {
            subject,
            email,
            email_verified: false,
            name,
            locale: None,
            claims: StandardClaims::default(),
            custom: custom_values_from(&settings.custom_attributes, |field| {
                person.get(field).cloned()
            }),
            // Facebook vouches for no group.
            groups: crate::domain::lifecycle::GroupClaims::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_graph_interface_is_found_from_the_issuer() {
        assert_eq!(
            graph_of("https://www.facebook.com"),
            "https://graph.facebook.com"
        );
        assert_eq!(
            graph_of("https://www.facebook.com/"),
            "https://graph.facebook.com"
        );
        assert_eq!(
            graph_of("http://provider:9400/facebook"),
            "http://provider:9400/facebook"
        );
        // A look-alike is somewhere else, never Facebook's interface.
        assert_eq!(
            graph_of("https://www.facebook.com.evil.example"),
            "https://www.facebook.com.evil.example"
        );
    }

    #[test]
    fn an_application_scoped_identifier_is_digits() {
        assert!(is_scoped_identifier("10158392012345678"));
        assert!(!is_scoped_identifier(""));
        assert!(!is_scoped_identifier("ana.silva"));
        assert!(!is_scoped_identifier("1015839201234567 "));
        assert!(!is_scoped_identifier(&"1".repeat(65)));
    }

    #[test]
    fn an_error_of_the_graph_interface_is_a_plain_word() {
        let answer = serde_json::json!({
            "error": { "message": "Invalid verification code format.", "type": "OAuthException", "code": 100 }
        });
        assert_eq!(error_word(&answer), "OAuthException");
        assert_eq!(
            error_word(&serde_json::json!({ "error": { "code": 190 } })),
            "190"
        );
        assert_eq!(error_word(&Value::Null), "no_reason_given");
    }
}
