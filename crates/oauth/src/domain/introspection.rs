//! Revocation and introspection: what a client presents there, the record
//! every access token has in the register, and what introspection answers.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Revocation,
//! introspection and metadata".

use crate::domain::authorization::GrantId;
use crate::domain::client::ClientId;
use crate::domain::jwt_bearer::AssertionIssuerId;
use crate::domain::openid::ReadAccessToken;
use crate::domain::refresh::RefreshFamilyId;
use crate::domain::token::{BasicCredentials, PresentedClient, TokenError, presented_client};
use hodor_kernel::{Secret, Timestamp, UserId};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fmt;

/// The reason a token revoked at the revocation endpoint carries.
pub const REVOKED_BY_CLIENT: &str = "revoked_by_client";

/// The media type of a signed introspection answer, which a caller names
/// in `Accept` to ask for one, and its `Content-Type` (RFC 9701, section
/// 4).
pub const SIGNED_INTROSPECTION_MEDIA_TYPE: &str = "application/token-introspection+jwt";

/// The `typ` of a signed introspection answer, which no other token Hodor
/// signs carries (RFC 9701, section 5).
pub const SIGNED_INTROSPECTION_TYPE: &str = "token-introspection+jwt";

/// Whether the `Accept` of an introspection request asks for a signed
/// answer: it names [`SIGNED_INTROSPECTION_MEDIA_TYPE`], in any case, with a
/// weight other than zero, whatever else it names. Without `Accept`, and
/// with any other, the answer is JSON. See
/// `docs/architecture/contexts/oauth.md`, "Signed introspection answers".
#[must_use]
pub fn asks_for_signed_answer(accept: Option<&str>) -> bool {
    let Some(accept) = accept else {
        return false;
    };
    accept.split(',').any(|range| {
        let mut parts = range.split(';');
        let media_type = parts.next().unwrap_or_default().trim();
        if !media_type.eq_ignore_ascii_case(SIGNED_INTROSPECTION_MEDIA_TYPE) {
            return false;
        }
        // A weight of zero says "not this one" (RFC 9110, section 12.4.2).
        !parts.any(|parameter| {
            let Some((name, value)) = parameter.split_once('=') else {
                return false;
            };
            name.trim().eq_ignore_ascii_case("q")
                && value
                    .trim()
                    .parse::<f64>()
                    .is_ok_and(|weight| weight <= 0.0)
        })
    })
}

/// The header of a signed introspection answer: `typ`, the algorithm and
/// the key version that signs.
#[must_use]
pub(crate) fn signed_introspection_header(algorithm: &str, key_id: &str) -> Value {
    json!({"typ": SIGNED_INTROSPECTION_TYPE, "alg": algorithm, "kid": key_id})
}

/// The claims of a signed introspection answer (RFC 9701, section 5): the
/// tenant's `issuer`, the caller's `client_id` as `aud`, `issued_at` as
/// `iat`, and the plain `answer`, whole, as `token_introspection`. No
/// `exp`, `sub` or `jti` at the top: the answer is about the moment `iat`
/// names, and a check of an access token or an ID token refuses it.
#[must_use]
pub fn signed_introspection_claims(
    answer: Value,
    issuer: &str,
    client_id: &str,
    issued_at: Timestamp,
) -> Value {
    json!({
        "iss": issuer,
        "aud": client_id,
        "iat": issued_at.unix_timestamp(),
        "token_introspection": answer,
    })
}

/// The kind of token a request says it is about. Only a hint: the other
/// kind is tried too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    /// `access_token`.
    AccessToken,
    /// `refresh_token`.
    RefreshToken,
}

impl TokenTypeHint {
    /// The hint `value` names, or `None` for any other value, which is
    /// ignored (RFC 7009, section 2.1).
    #[must_use]
    pub fn from_parameter(value: &str) -> Option<Self> {
        match value {
            "access_token" => Some(Self::AccessToken),
            "refresh_token" => Some(Self::RefreshToken),
            _ => None,
        }
    }
}

/// A request to the revocation or the introspection endpoint, read but not
/// yet checked against any client.
pub struct TokenQuery {
    /// How the client says who it is.
    pub client: PresentedClient,
    /// The token the request is about.
    pub token: Secret<String>,
    /// What kind of token the request says it is.
    pub hint: Option<TokenTypeHint>,
}

impl fmt::Debug for TokenQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenQuery")
            .field("client", &self.client)
            .field("hint", &self.hint)
            .finish_non_exhaustive()
    }
}

impl TokenQuery {
    /// Reads a request from its form and the credentials of its
    /// `Authorization: Basic` header.
    ///
    /// # Errors
    ///
    /// Returns the error to answer with: `invalid_request` for a malformed
    /// request, `invalid_client` for one that does not say who the client
    /// is.
    pub fn parse(
        basic: Option<BasicCredentials>,
        pairs: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, TokenError> {
        let mut form: Map<String, Value> = Map::new();
        let mut seen = BTreeSet::new();
        for (name, value) in pairs {
            if !seen.insert(name.clone()) {
                return Err(TokenError::invalid_request("a parameter is given twice"));
            }
            form.insert(name, Value::String(value));
        }
        let text = |name: &str| form.get(name).and_then(Value::as_str).map(str::to_owned);
        let client = presented_client(basic, &text)?;
        let token = text("token")
            .filter(|token| !token.is_empty())
            .ok_or(TokenError::invalid_request("token is missing"))?;
        Ok(Self {
            client,
            token: Secret::from(token),
            hint: text("token_type_hint")
                .as_deref()
                .and_then(TokenTypeHint::from_parameter),
        })
    }
}

/// The record of an access token in the register: what is kept of it, never
/// the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenRecord {
    /// Its `jti`.
    pub token_id: String,
    /// The client it was issued to.
    pub client_id: ClientId,
    /// The grant it was issued under; none for client credentials.
    pub grant_id: Option<GrantId>,
    /// The refresh token family it came from; none for a code or client
    /// credentials.
    pub family_id: Option<RefreshFamilyId>,
    /// The service account or agent it was issued for, for a client that
    /// acts as one, and the agent that holds a token made by exchange;
    /// none otherwise.
    pub principal_id: Option<UserId>,
    /// The `jti` of the token it was exchanged from; none unless it was
    /// made by exchange.
    pub parent_token_id: Option<String>,
    /// The issuer of the assertion it was issued for, by the JWT bearer
    /// grant: its principal is then a person or a workload, and the record
    /// goes with the issuer. None otherwise.
    pub assertion_issuer_id: Option<AssertionIssuerId>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// When it was revoked.
    pub revoked_at: Option<Timestamp>,
    /// Why, such as `revoked_by_client`.
    pub revocation_reason: Option<String>,
}

impl AccessTokenRecord {
    /// The record of a token just issued.
    #[must_use]
    pub const fn issued(
        token_id: String,
        client_id: ClientId,
        grant_id: Option<GrantId>,
        family_id: Option<RefreshFamilyId>,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            token_id,
            client_id,
            grant_id,
            family_id,
            principal_id: None,
            parent_token_id: None,
            assertion_issuer_id: None,
            expires_at,
            revoked_at: None,
            revocation_reason: None,
        }
    }

    /// The same record, for a token issued for `principal`.
    #[must_use]
    pub const fn for_principal(mut self, principal: Option<UserId>) -> Self {
        self.principal_id = principal;
        self
    }

    /// The same record, for a token issued for an assertion of `issuer`.
    #[must_use]
    pub const fn for_assertion_of(mut self, issuer: AssertionIssuerId) -> Self {
        self.assertion_issuer_id = Some(issuer);
        self
    }

    /// The same record, for a token exchanged from the token `parent`.
    #[must_use]
    pub fn exchanged_from(mut self, parent: &str) -> Self {
        self.parent_token_id = Some(parent.to_owned());
        self
    }
}

/// The answer to a token that is not active, or that the caller may not
/// learn about: never more than this.
#[must_use]
pub fn inactive() -> Value {
    json!({"active": false})
}

/// The answer about an active access token.
#[must_use]
pub fn active_access_token(issuer: &str, token: &ReadAccessToken) -> Value {
    let mut answer = json!({
        "active": true,
        "scope": token.scopes.join(" "),
        "client_id": token.client_id,
        "sub": token.subject,
        "aud": token.audience,
        "iss": issuer,
        "exp": token.expires_at.unix_timestamp(),
        "iat": token.issued_at,
        "token_type": "Bearer",
    });
    if let Some(kind) = &token.principal_kind {
        answer["principal_kind"] = json!(kind);
    }
    if let Some(act) = &token.act {
        answer["act"] = act.clone();
    }
    // For the resource server to compare with the certificate its caller
    // presented (RFC 8705, section 3.2).
    if let Some(confirmation) = &token.confirmation {
        answer["cnf"] = confirmation.clone();
    }
    // Those the caller may learn about, which the service kept.
    if let Some(details) = token.authorization_details.to_optional_value() {
        answer[crate::domain::authorization_details::AUTHORIZATION_DETAILS] = details;
    }
    answer
}

/// What an active refresh token is answered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRefreshToken<'a> {
    /// The scopes of its family.
    pub scopes: &'a [String],
    /// The client it was issued to.
    pub client_id: ClientId,
    /// The person.
    pub subject: String,
    /// When it stops being usable: the earlier of the end of its family's
    /// lifetime and of its idle time.
    pub expires_at: Timestamp,
    /// When it was issued.
    pub issued_at: Timestamp,
    /// The authorization details of its grant.
    pub authorization_details: &'a crate::domain::authorization_details::AuthorizationDetails,
}

/// The answer about an active refresh token.
#[must_use]
pub fn active_refresh_token(issuer: &str, token: &ActiveRefreshToken<'_>) -> Value {
    let mut answer = json!({
        "active": true,
        "scope": token.scopes.join(" "),
        "client_id": token.client_id.to_string(),
        "sub": token.subject,
        "aud": issuer,
        "iss": issuer,
        "exp": token.expires_at.unix_timestamp(),
        "iat": token.issued_at.unix_timestamp(),
        "token_type": "refresh_token",
    });
    if let Some(details) = token.authorization_details.to_optional_value() {
        answer[crate::domain::authorization_details::AUTHORIZATION_DETAILS] = details;
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_query_reads_the_token_the_hint_and_the_client() {
        let query = TokenQuery::parse(
            None,
            pairs(&[
                ("client_id", "c"),
                ("client_secret", "s"),
                ("token", "t"),
                ("token_type_hint", "refresh_token"),
            ]),
        )
        .expect("read");
        assert_eq!(query.token.expose(), "t");
        assert_eq!(query.hint, Some(TokenTypeHint::RefreshToken));
        assert!(matches!(query.client, PresentedClient::Secret { .. }));
    }

    #[test]
    fn an_unknown_hint_is_ignored() {
        let query = TokenQuery::parse(
            None,
            pairs(&[
                ("client_id", "c"),
                ("token", "t"),
                ("token_type_hint", "id_token"),
            ]),
        )
        .expect("read");
        assert_eq!(query.hint, None);
        assert!(matches!(query.client, PresentedClient::Public { .. }));
    }

    #[test]
    fn a_query_without_a_token_or_with_a_parameter_twice_is_malformed() {
        for form in [
            pairs(&[("client_id", "c")]),
            pairs(&[("client_id", "c"), ("token", "")]),
            pairs(&[("client_id", "c"), ("token", "a"), ("token", "b")]),
            pairs(&[
                ("client_id", "c"),
                ("client_secret", "s"),
                ("client_assertion", "x"),
            ]),
        ] {
            let error = TokenQuery::parse(None, form).expect_err("refused");
            assert_eq!(error.error, "invalid_request");
        }
        let error = TokenQuery::parse(None, pairs(&[("token", "t")])).expect_err("no client");
        assert_eq!(error.error, "invalid_client");
    }

    #[test]
    fn an_active_bound_token_is_answered_with_its_cnf() {
        use crate::domain::binding::CertificateThumbprint;
        let thumbprint = CertificateThumbprint::from_bytes([9; 32]);
        let mut token = ReadAccessToken {
            token_id: "token-1".to_owned(),
            client_id: "a-client".to_owned(),
            subject: "a-client".to_owned(),
            scopes: vec!["read".to_owned()],
            audience: json!("https://api.example.com"),
            audiences: vec!["https://api.example.com".to_owned()],
            issued_at: 1_700_000_000,
            expires_at: Timestamp::from_unix_timestamp(1_700_000_300).expect("a time"),
            principal_kind: None,
            act: None,
            auth_time: None,
            acr: None,
            amr: None,
            organization: None,
            confirmation: Some(thumbprint.confirmation()),
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
        };
        let answer = active_access_token("https://hodor.example.com/tenants/acme", &token);
        assert_eq!(answer["cnf"], json!({ "x5t#S256": thumbprint.as_x5t() }));
        token.confirmation = None;
        let answer = active_access_token("https://hodor.example.com/tenants/acme", &token);
        assert!(answer.get("cnf").is_none());
    }

    #[test]
    fn an_inactive_answer_says_nothing_else() {
        assert_eq!(inactive(), json!({"active": false}));
    }

    #[test]
    fn a_signed_answer_is_asked_for_by_its_media_type() {
        for accept in [
            "application/token-introspection+jwt",
            "Application/Token-Introspection+JWT",
            "application/json, application/token-introspection+jwt",
            "application/token-introspection+jwt;q=0.5, application/json",
            " application/token-introspection+jwt ; charset=utf-8",
            "application/token-introspection+jwt; q=not-a-number",
        ] {
            assert!(asks_for_signed_answer(Some(accept)), "{accept}");
        }
        for accept in [
            None,
            Some(""),
            Some("*/*"),
            Some("application/json"),
            Some("application/jwt"),
            Some("application/*"),
            Some("application/token-introspection+jwt;q=0"),
            Some("application/token-introspection+jwt; Q=0.000, application/json"),
            Some("application/token-introspection+jwtx"),
        ] {
            assert!(!asks_for_signed_answer(accept), "{accept:?}");
        }
    }

    #[test]
    fn a_signed_answer_holds_the_plain_one_whole_and_nothing_of_a_token_at_the_top() {
        let issued_at = Timestamp::from_unix_timestamp(1_700_000_000).expect("a time");
        let claims = signed_introspection_claims(
            inactive(),
            "https://hodor.example.com/tenants/acme",
            "a-client",
            issued_at,
        );
        assert_eq!(
            claims,
            json!({
                "iss": "https://hodor.example.com/tenants/acme",
                "aud": "a-client",
                "iat": 1_700_000_000,
                "token_introspection": {"active": false},
            })
        );
        let active = active_refresh_token(
            "https://hodor.example.com/tenants/acme",
            &ActiveRefreshToken {
                scopes: &["openid".to_owned()],
                client_id: ClientId::generate(),
                subject: "a-person".to_owned(),
                expires_at: Timestamp::from_unix_timestamp(1_700_000_600).expect("a time"),
                issued_at,
                authorization_details:
                    &crate::domain::authorization_details::AuthorizationDetails::none(),
            },
        );
        let claims = signed_introspection_claims(
            active.clone(),
            "https://hodor.example.com/tenants/acme",
            "a-client",
            issued_at,
        );
        assert_eq!(claims["token_introspection"], active);
        for member in ["exp", "sub", "jti", "active", "scope", "client_id"] {
            assert!(claims.get(member).is_none(), "{member}");
        }
    }

    #[test]
    fn a_signed_answer_says_its_type() {
        assert_eq!(
            signed_introspection_header("PS256", "key-1"),
            json!({"typ": "token-introspection+jwt", "alg": "PS256", "kid": "key-1"})
        );
    }
}
