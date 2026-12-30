//! The JWT bearer grant (RFC 7523, section 2.1): the issuers of
//! assertions a tenant trusts, who their `sub` may name, and how an
//! assertion is checked before a client gets an access token for it.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The JWT bearer
//! grant", and Decision 0133.

use crate::domain::client::ClientId;
use crate::domain::event::OauthEvent;
use crate::domain::key::{ClientKey, MAX_KEYS};
use crate::domain::key_set::check_jwks_uri;
use crate::domain::resource_server::OPENID_SCOPES;
use crate::domain::software_statement::{IssuerKeys, MAX_ISSUER_LENGTH};
use crate::domain::text;
use crate::domain::token::{CLOCK_ALLOWANCE, client_key_for, decode_json};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::{DomainError, SignatureAlgorithm, SignatureVerifier, Timestamp, UserId};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use time::Duration;

hodor_kernel::define_id!(
    /// Identifies an issuer of assertions a tenant trusts for the JWT
    /// bearer grant. Safe to show and to log.
    AssertionIssuerId
);

hodor_kernel::define_id!(
    /// An identity provider of the tenant, which the federation context
    /// keeps, named by the subject rule `linked_identity`. Safe to show
    /// and to log.
    LinkedProviderId
);

/// The most issuers of assertions a tenant names.
pub const MAX_ASSERTION_ISSUERS: usize = 20;
/// The most clients an issuer lists.
pub const MAX_ISSUER_CLIENTS: usize = 20;
/// The most scopes an issuer may give.
pub const MAX_ISSUER_SCOPES: usize = 50;
/// The most bindings of the subject rule `workload_bindings`.
pub const MAX_SUBJECT_BINDINGS: usize = 100;
/// The longest subject of a binding, and the longest `sub` and `jti` of
/// an assertion, in characters.
pub const MAX_ASSERTION_TEXT_LENGTH: usize = 255;
/// The largest assertion read: 16 kibibytes.
pub const MAX_JWT_BEARER_ASSERTION_BYTES: usize = 16 * 1024;
/// How long an issuer's assertions may live, from `iat` to `exp`, unless
/// the administrator says otherwise.
pub const DEFAULT_ASSERTION_LIFETIME: Duration = Duration::seconds(300);
/// The shortest most lifetime of an issuer's assertions.
pub const SHORTEST_ASSERTION_LIFETIME: Duration = Duration::seconds(60);
/// The longest most lifetime of an issuer's assertions.
pub const LONGEST_ASSERTION_LIFETIME: Duration = Duration::seconds(3600);

fn issuer_invalid(detail: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.assertion_issuer_invalid",
        "an issuer of assertions is the `iss` its assertions hold, 1 to 2000 characters without \
         control characters and never the tenant's own issuer, with a name, 1 to 5 public keys \
         or a key set address, 1 to 3 of `ES256`, `RS256` and `PS256`, 1 to 50 scopes and a \
         most lifetime of 60 to 3600 seconds",
    )
    .with_detail(detail)
}

/// The refusal of a client an issuer may not list.
#[must_use]
pub fn issuer_client_invalid(detail: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.assertion_issuer_client_invalid",
        "an issuer of assertions lists 1 to 20 confidential clients of the tenant without a \
         principal",
    )
    .with_detail(detail)
}

/// The refusal of a subject rule that breaks its rule.
#[must_use]
pub fn issuer_subject_invalid(detail: &'static str) -> DomainError {
    DomainError::invalid(
        "oauth.assertion_issuer_subject_invalid",
        "a subject rule is `user_id`, `linked_identity` with an identity provider of the \
         tenant, or `workload_bindings` with 1 to 100 bindings of a subject to a service account \
         or an agent of the tenant",
    )
    .with_detail(detail)
}

/// The refusal of an issuer the tenant already names.
#[must_use]
pub fn assertion_issuer_taken() -> DomainError {
    DomainError::conflict(
        "oauth.assertion_issuer_taken",
        "this tenant already trusts an issuer of assertions with this `iss`",
    )
}

/// The refusal of a twenty-first issuer.
#[must_use]
pub fn too_many_assertion_issuers() -> DomainError {
    DomainError::conflict(
        "oauth.too_many_assertion_issuers",
        "this tenant already trusts as many issuers of assertions as it may",
    )
}

/// The refusal of an issuer the tenant does not name.
#[must_use]
pub fn assertion_issuer_not_found() -> DomainError {
    DomainError::not_found(
        "oauth.assertion_issuer_not_found",
        "there is no such issuer of assertions",
    )
}

/// An algorithm an issuer signs its assertions with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AssertionAlgorithm {
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// RSA with PKCS#1 version 1.5 padding and SHA-256: the algorithm
    /// every server of RFC 7523 implements.
    Rs256,
    /// RSA with PSS padding and SHA-256.
    Ps256,
}

impl AssertionAlgorithm {
    /// Every algorithm, which an issuer accepts unless told otherwise.
    pub const ALL: [Self; 3] = [Self::Es256, Self::Rs256, Self::Ps256];

    /// The name JSON Web Signature gives it, which is also the stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
            Self::Ps256 => "PS256",
        }
    }

    /// The signature it checks.
    #[must_use]
    pub const fn signature(self) -> SignatureAlgorithm {
        match self {
            Self::Es256 => SignatureAlgorithm::Es256,
            Self::Rs256 => SignatureAlgorithm::Rs256,
            Self::Ps256 => SignatureAlgorithm::Ps256,
        }
    }

    /// Reads the name JSON Web Signature gives it.
    ///
    /// # Errors
    ///
    /// `oauth.assertion_issuer_invalid` for any other name, `none` and
    /// the shared-secret algorithms among them.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|algorithm| algorithm.as_str() == value)
            .ok_or_else(|| issuer_invalid("an algorithm is not `ES256`, `RS256` or `PS256`"))
    }
}

/// A subject an issuer's `sub` may hold, bound to a workload of the
/// tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectBinding {
    /// The subject, compared exactly.
    pub subject: String,
    /// The service account or agent it names.
    pub workload_id: UserId,
}

/// How an issuer's `sub` is mapped to a person or a workload of the
/// tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectRule {
    /// `sub` is a person's user identifier.
    UserId,
    /// `sub` is a person's subject at this identity provider of the
    /// tenant, found through the person's link.
    LinkedIdentity(LinkedProviderId),
    /// `sub` is one of these subjects, each naming a workload.
    WorkloadBindings(Vec<SubjectBinding>),
}

impl SubjectRule {
    /// Its name, which is also the stored name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UserId => "user_id",
            Self::LinkedIdentity(_) => "linked_identity",
            Self::WorkloadBindings(_) => "workload_bindings",
        }
    }

    /// The identity provider of `linked_identity`.
    #[must_use]
    pub const fn identity_provider(&self) -> Option<LinkedProviderId> {
        match self {
            Self::LinkedIdentity(provider) => Some(*provider),
            _ => None,
        }
    }

    /// The bindings of `workload_bindings`; none for another rule.
    #[must_use]
    pub fn bindings(&self) -> &[SubjectBinding] {
        match self {
            Self::WorkloadBindings(bindings) => bindings,
            _ => &[],
        }
    }
}

/// A binding as an administrator writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingForm {
    /// The subject.
    pub subject: String,
    /// The identifier of the service account or agent.
    pub workload_id: String,
}

/// A subject rule as an administrator writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectRuleForm {
    /// `user_id`, `linked_identity` or `workload_bindings`.
    pub kind: String,
    /// The identity provider of `linked_identity`.
    pub identity_provider_id: Option<String>,
    /// The bindings of `workload_bindings`.
    pub bindings: Option<Vec<BindingForm>>,
}

impl SubjectRuleForm {
    /// The rule, if it follows its rules; whether its provider and its
    /// workloads are the tenant's is for the use case to ask.
    ///
    /// # Errors
    ///
    /// `oauth.assertion_issuer_subject_invalid`, whose detail says which
    /// rule it broke.
    pub fn checked(&self) -> Result<SubjectRule, DomainError> {
        match self.kind.as_str() {
            "user_id" => {
                if self.identity_provider_id.is_some() || self.bindings.is_some() {
                    return Err(issuer_subject_invalid(
                        "the rule `user_id` names no identity provider and no binding",
                    ));
                }
                Ok(SubjectRule::UserId)
            }
            "linked_identity" => {
                if self.bindings.is_some() {
                    return Err(issuer_subject_invalid(
                        "the rule `linked_identity` has no binding",
                    ));
                }
                let provider = self
                    .identity_provider_id
                    .as_deref()
                    .and_then(|text| text.parse::<LinkedProviderId>().ok())
                    .ok_or_else(|| {
                        issuer_subject_invalid(
                            "the rule `linked_identity` names one identity provider by its \
                             identifier",
                        )
                    })?;
                Ok(SubjectRule::LinkedIdentity(provider))
            }
            "workload_bindings" => {
                if self.identity_provider_id.is_some() {
                    return Err(issuer_subject_invalid(
                        "the rule `workload_bindings` names no identity provider",
                    ));
                }
                let given = self.bindings.as_deref().unwrap_or_default();
                if given.is_empty() || given.len() > MAX_SUBJECT_BINDINGS {
                    return Err(issuer_subject_invalid(
                        "the rule `workload_bindings` has 1 to 100 bindings",
                    ));
                }
                let mut seen = BTreeSet::new();
                let mut bindings = Vec::with_capacity(given.len());
                for binding in given {
                    let length = binding.subject.chars().count();
                    if length == 0 || length > MAX_ASSERTION_TEXT_LENGTH {
                        return Err(issuer_subject_invalid(
                            "a binding's subject is 1 to 255 characters",
                        ));
                    }
                    if !seen.insert(binding.subject.clone()) {
                        return Err(issuer_subject_invalid("a binding's subject is given twice"));
                    }
                    let workload_id = binding.workload_id.parse::<UserId>().map_err(|_| {
                        issuer_subject_invalid(
                            "a binding names a service account or an agent by its identifier",
                        )
                    })?;
                    bindings.push(SubjectBinding {
                        subject: binding.subject.clone(),
                        workload_id,
                    });
                }
                // Kept in the order of their subjects, as they are read
                // back from storage.
                bindings.sort_by(|one, other| one.subject.cmp(&other.subject));
                Ok(SubjectRule::WorkloadBindings(bindings))
            }
            _ => Err(issuer_subject_invalid(
                "the rule is `user_id`, `linked_identity` or `workload_bindings`",
            )),
        }
    }
}

/// Everything of an issuer an administrator gives but its issuer, when it
/// is named or replaced as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionIssuerSettings {
    /// For administrators.
    pub name: String,
    /// Its public keys, each a JSON Web Key written as JSON. Empty when it
    /// has a key set address.
    pub keys: Vec<String>,
    /// Its key set address, in place of keys.
    pub jwks_uri: Option<String>,
    /// The algorithms its assertions are signed with; all three when not
    /// given.
    pub algorithms: Option<Vec<String>>,
    /// The clients that may present its assertions, by identifier.
    pub client_ids: Vec<String>,
    /// The most a token of its assertions may carry.
    pub scopes: Vec<String>,
    /// How long one of its assertions may live, in seconds; 300 when not
    /// given.
    pub max_lifetime_seconds: Option<i64>,
    /// How its `sub` is mapped.
    pub subject_rule: SubjectRuleForm,
}

/// The settings once checked by their own rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedIssuerSettings {
    /// Its name.
    pub name: String,
    /// Its keys, or where they are.
    pub keys: IssuerKeys,
    /// Its algorithms, each once.
    pub algorithms: Vec<AssertionAlgorithm>,
    /// Its clients, each once.
    pub client_ids: Vec<ClientId>,
    /// Its scopes, each once.
    pub scopes: Vec<String>,
    /// Its most lifetime, in seconds.
    pub max_lifetime_seconds: i64,
    /// Its subject rule.
    pub subject_rule: SubjectRule,
}

/// Checks the text an issuer is named by: never the tenant's own issuer.
fn checked_issuer(value: &str, tenant_issuer: &str) -> Result<String, DomainError> {
    if value.is_empty() {
        return Err(issuer_invalid("the issuer is empty"));
    }
    if value.chars().count() > MAX_ISSUER_LENGTH {
        return Err(issuer_invalid("the issuer is longer than 2000 characters"));
    }
    if value.chars().any(char::is_control) {
        return Err(issuer_invalid("the issuer holds a control character"));
    }
    if value == tenant_issuer {
        return Err(issuer_invalid("the issuer is the tenant's own issuer"));
    }
    Ok(value.to_owned())
}

impl AssertionIssuerSettings {
    /// The settings, if every one follows its own rule. Whether the
    /// clients, the identity provider and the workloads are the tenant's,
    /// and whether the key set address may be called, is for the use case
    /// to ask.
    ///
    /// # Errors
    ///
    /// `oauth.assertion_issuer_invalid`, `oauth.client_key_invalid`,
    /// `oauth.client_jwks_uri_invalid`, `oauth.assertion_issuer_client_invalid`
    /// or `oauth.assertion_issuer_subject_invalid`.
    pub fn checked(&self, now: Timestamp) -> Result<CheckedIssuerSettings, DomainError> {
        let name = text::name(&self.name, "oauth.assertion_issuer_invalid")
            .map_err(|_| issuer_invalid("the name is 1 to 100 characters"))?;
        let algorithms = match &self.algorithms {
            None => AssertionAlgorithm::ALL.to_vec(),
            Some(names) => {
                if names.is_empty() || names.len() > AssertionAlgorithm::ALL.len() {
                    return Err(issuer_invalid("an issuer has 1 to 3 algorithms"));
                }
                let mut algorithms = Vec::with_capacity(names.len());
                for name in names {
                    let algorithm = AssertionAlgorithm::parse(name)?;
                    if algorithms.contains(&algorithm) {
                        return Err(issuer_invalid("an algorithm is given twice"));
                    }
                    algorithms.push(algorithm);
                }
                algorithms
            }
        };
        let keys = match (self.keys.is_empty(), &self.jwks_uri) {
            (false, Some(_)) => {
                return Err(issuer_invalid(
                    "an issuer has keys or a key set address, never both",
                ));
            }
            (true, None) => {
                return Err(issuer_invalid("an issuer has keys or a key set address"));
            }
            (true, Some(address)) => {
                check_jwks_uri(address)?;
                IssuerKeys::Address(address.clone())
            }
            (false, None) => IssuerKeys::Kept(checked_keys(&self.keys, &algorithms, now)?),
        };
        if self.client_ids.is_empty() || self.client_ids.len() > MAX_ISSUER_CLIENTS {
            return Err(issuer_client_invalid("an issuer lists 1 to 20 clients"));
        }
        let mut client_ids = Vec::with_capacity(self.client_ids.len());
        for given in &self.client_ids {
            let client = given
                .parse::<ClientId>()
                .map_err(|_| issuer_client_invalid("a client is named by its identifier"))?;
            if client_ids.contains(&client) {
                return Err(issuer_client_invalid("a client is listed twice"));
            }
            client_ids.push(client);
        }
        // Kept in the order of their identifiers, as they are read back
        // from storage.
        client_ids.sort_unstable();
        if self.scopes.is_empty() || self.scopes.len() > MAX_ISSUER_SCOPES {
            return Err(issuer_invalid("an issuer gives 1 to 50 scopes"));
        }
        let mut scopes: Vec<String> = Vec::with_capacity(self.scopes.len());
        for scope in &self.scopes {
            if !text::is_scope(scope) {
                return Err(issuer_invalid("a scope is not written as OAuth writes one"));
            }
            if OPENID_SCOPES.contains(&scope.as_str()) {
                return Err(issuer_invalid(
                    "an issuer gives no scope of OpenID Connect: nobody signs in",
                ));
            }
            if scopes.contains(scope) {
                return Err(issuer_invalid("a scope is given twice"));
            }
            scopes.push(scope.clone());
        }
        let max_lifetime_seconds = self
            .max_lifetime_seconds
            .unwrap_or(DEFAULT_ASSERTION_LIFETIME.whole_seconds());
        if !(SHORTEST_ASSERTION_LIFETIME.whole_seconds()
            ..=LONGEST_ASSERTION_LIFETIME.whole_seconds())
            .contains(&max_lifetime_seconds)
        {
            return Err(issuer_invalid("the most lifetime is 60 to 3600 seconds"));
        }
        Ok(CheckedIssuerSettings {
            name,
            keys,
            algorithms,
            client_ids,
            scopes,
            max_lifetime_seconds,
            subject_rule: self.subject_rule.checked()?,
        })
    }
}

/// Reads the keys an administrator gives, each as a client's key is read,
/// each fitting at least one of the issuer's algorithms.
fn checked_keys(
    given: &[String],
    algorithms: &[AssertionAlgorithm],
    now: Timestamp,
) -> Result<Vec<ClientKey>, DomainError> {
    if given.len() > MAX_KEYS {
        return Err(issuer_invalid("an issuer has at most 5 keys"));
    }
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(given.len());
    for text in given {
        let key = ClientKey::parse(text, now)?;
        if !seen.insert(key.key_id.clone()) {
            return Err(issuer_invalid("two keys of the issuer have one `kid`"));
        }
        if !algorithms
            .iter()
            .any(|algorithm| key.verifying_key(algorithm.signature()).is_some())
        {
            return Err(issuer_invalid("a key fits none of the issuer's algorithms"));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// Everything stored about an issuer of assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionIssuerSnapshot {
    /// Its identifier.
    pub id: AssertionIssuerId,
    /// The `iss` its assertions hold, compared exactly.
    pub issuer: String,
    /// Its name.
    pub name: String,
    /// Its keys, or where they are.
    pub keys: IssuerKeys,
    /// The algorithms its assertions may be signed with.
    pub algorithms: Vec<AssertionAlgorithm>,
    /// The clients that may present its assertions.
    pub client_ids: Vec<ClientId>,
    /// The most a token of its assertions may carry.
    pub scopes: Vec<String>,
    /// How long one of its assertions may live, from `iat` to `exp`, in
    /// seconds.
    pub max_lifetime_seconds: i64,
    /// How its `sub` is mapped.
    pub subject_rule: SubjectRule,
    /// When it was named.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Timestamp,
}

/// An issuer of assertions a tenant trusts for the JWT bearer grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionIssuer {
    state: AssertionIssuerSnapshot,
}

impl AssertionIssuer {
    /// Names `issuer` with `settings`, checked by their rules, with the
    /// event that says so. `tenant_issuer` is the tenant's own issuer,
    /// which is never named. Whether the tenant names it already, or names
    /// 20, is for the use case to say, and whether its clients, provider
    /// and workloads are the tenant's.
    ///
    /// # Errors
    ///
    /// As [`AssertionIssuerSettings::checked`], and
    /// `oauth.assertion_issuer_invalid` for the issuer.
    pub fn create(
        issuer: &str,
        settings: &AssertionIssuerSettings,
        tenant_issuer: &str,
        now: Timestamp,
    ) -> Result<(Self, OauthEvent), DomainError> {
        let issuer = checked_issuer(issuer, tenant_issuer)?;
        let checked = settings.checked(now)?;
        let state = AssertionIssuerSnapshot {
            id: AssertionIssuerId::generate(),
            issuer,
            name: checked.name,
            keys: checked.keys,
            algorithms: checked.algorithms,
            client_ids: checked.client_ids,
            scopes: checked.scopes,
            max_lifetime_seconds: checked.max_lifetime_seconds,
            subject_rule: checked.subject_rule,
            created_at: now,
            updated_at: now,
        };
        let issuer = Self { state };
        let event = issuer.described(true);
        Ok((issuer, event))
    }

    /// The same issuer with everything but its issuer replaced by
    /// `settings`, with the event that says so.
    ///
    /// # Errors
    ///
    /// As [`AssertionIssuerSettings::checked`].
    pub fn replaced(
        &self,
        settings: &AssertionIssuerSettings,
        now: Timestamp,
    ) -> Result<(Self, OauthEvent), DomainError> {
        let checked = settings.checked(now)?;
        let state = AssertionIssuerSnapshot {
            id: self.state.id,
            issuer: self.state.issuer.clone(),
            name: checked.name,
            keys: checked.keys,
            algorithms: checked.algorithms,
            client_ids: checked.client_ids,
            scopes: checked.scopes,
            max_lifetime_seconds: checked.max_lifetime_seconds,
            subject_rule: checked.subject_rule,
            created_at: self.state.created_at,
            updated_at: now,
        };
        let issuer = Self { state };
        let event = issuer.described(false);
        Ok((issuer, event))
    }

    /// The event that describes it as it is, named or changed.
    fn described(&self, added: bool) -> OauthEvent {
        let state = &self.state;
        let described = crate::domain::event::DescribedAssertionIssuer {
            issuer_id: state.id,
            issuer: state.issuer.clone(),
            name: state.name.clone(),
            keys: match &state.keys {
                IssuerKeys::Kept(keys) => keys.len(),
                IssuerKeys::Address(_) => 0,
            },
            jwks_uri: self.jwks_uri().map(str::to_owned),
            algorithms: state.algorithms.iter().map(|a| a.as_str()).collect(),
            client_ids: state.client_ids.iter().map(ToString::to_string).collect(),
            scopes: state.scopes.clone(),
            max_lifetime_seconds: state.max_lifetime_seconds,
            subject_rule: state.subject_rule.as_str(),
            identity_provider_id: state.subject_rule.identity_provider(),
            bindings: match &state.subject_rule {
                SubjectRule::WorkloadBindings(bindings) => Some(bindings.len()),
                _ => None,
            },
        };
        if added {
            OauthEvent::AssertionIssuerAdded(described)
        } else {
            OauthEvent::AssertionIssuerChanged(described)
        }
    }

    /// Rebuilds an issuer from storage.
    #[must_use]
    pub const fn from_snapshot(state: AssertionIssuerSnapshot) -> Self {
        Self { state }
    }

    /// Everything stored about it.
    #[must_use]
    pub const fn snapshot(&self) -> &AssertionIssuerSnapshot {
        &self.state
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> AssertionIssuerId {
        self.state.id
    }

    /// The `iss` its assertions hold.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.state.issuer
    }

    /// Its key set address, if its keys are there.
    #[must_use]
    pub fn jwks_uri(&self) -> Option<&str> {
        match &self.state.keys {
            IssuerKeys::Address(address) => Some(address),
            IssuerKeys::Kept(_) => None,
        }
    }

    /// Whether `client` may present its assertions.
    #[must_use]
    pub fn lists(&self, client: ClientId) -> bool {
        self.state.client_ids.contains(&client)
    }

    /// The event of its removal.
    #[must_use]
    pub fn removed(&self) -> OauthEvent {
        OauthEvent::AssertionIssuerRemoved {
            issuer_id: self.id(),
            issuer: self.state.issuer.clone(),
        }
    }
}

/// An assertion read before anything of it is checked: its parts, and the
/// `iss` that says whose keys to check it with.
#[derive(Debug, Clone)]
pub struct ReadBearerAssertion<'a> {
    header_part: &'a str,
    claims_part: &'a str,
    signature: Vec<u8>,
    header: Map<String, Value>,
    claims: Map<String, Value>,
    /// The `iss` it claims, not yet to be believed.
    pub issuer: String,
}

/// Reads an assertion's shape, the second step of checking it: at most
/// 16 kibibytes, three base64url parts, a header and claims that are JSON
/// objects, and an `iss` that is text. Nothing it says is believed yet.
///
/// # Errors
///
/// Returns why it is refused, for Hodor's logs; the client is told
/// `invalid_grant` whatever the reason.
pub fn read_bearer_assertion(assertion: &str) -> Result<ReadBearerAssertion<'_>, &'static str> {
    if assertion.len() > MAX_JWT_BEARER_ASSERTION_BYTES {
        return Err("the assertion is larger than 16 kibibytes");
    }
    let mut split = assertion.split('.');
    let (Some(header_part), Some(claims_part), Some(signature_part), None) =
        (split.next(), split.next(), split.next(), split.next())
    else {
        return Err("the assertion is not three parts");
    };
    let header = decode_json(header_part).ok_or("the assertion's header is not a JSON object")?;
    let claims = decode_json(claims_part).ok_or("the assertion's claims are not a JSON object")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_part)
        .map_err(|_| "the assertion's signature is not base64url")?;
    let Some(Value::String(issuer)) = claims.get("iss") else {
        return Err("the assertion's `iss` is not text");
    };
    let issuer = issuer.clone();
    Ok(ReadBearerAssertion {
        header_part,
        claims_part,
        signature,
        header,
        claims,
        issuer,
    })
}

/// Who an assertion must be made for: the tenant's issuer, its token
/// endpoint, and the token endpoint at the address for mutual TLS when the
/// operator gives one.
#[derive(Debug, Clone, Copy)]
pub struct BearerAudience<'a> {
    /// The tenant's issuer.
    pub issuer: &'a str,
    /// `{issuer}/oauth2/token`.
    pub token_endpoint: &'a str,
    /// The token endpoint at the address for mutual TLS.
    pub mutual_tls_token_endpoint: Option<&'a str>,
}

/// An assertion whose every check passed, up to its subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedBearerAssertion {
    /// Its `jti`.
    pub assertion_id: String,
    /// Its `sub`, as the issuer writes it.
    pub subject: String,
    /// When it expires.
    pub expires_at: Timestamp,
    /// Its `scope`, the most the issuer authorized, when it has one.
    pub scope: Option<String>,
}

impl CheckedBearerAssertion {
    /// Until when its `jti` is remembered: until it can no longer be
    /// accepted, its `exp` and the time allowed for clocks.
    #[must_use]
    pub fn remembered_until(&self) -> Timestamp {
        self.expires_at + CLOCK_ALLOWANCE
    }
}

/// A whole number of seconds since 1970, if the claim is one.
fn moment(claims: &Map<String, Value>, name: &str) -> Result<Option<Timestamp>, &'static str> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_i64()
            .and_then(|seconds| Timestamp::from_unix_timestamp(seconds).ok())
            .map(Some)
            .ok_or("a time of the assertion is not a whole number of seconds"),
    }
}

/// A text claim of 1 to 255 characters.
fn short_text<'c>(claims: &'c Map<String, Value>, name: &str) -> Option<&'c str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty() && text.chars().count() <= MAX_ASSERTION_TEXT_LENGTH)
}

/// Checks steps 4 to 8 of an assertion of `issuer`, already read and
/// found to be the issuer's, presented by `client`, with `keys`, the
/// issuer's: those Hodor keeps, or those at its address. The header and
/// the signature come first: nothing the claims say is used before.
///
/// # Errors
///
/// Returns why it is refused, for Hodor's logs; the client is told
/// `invalid_grant` whatever the reason.
pub fn check_bearer_assertion(
    read: &ReadBearerAssertion<'_>,
    issuer: &AssertionIssuer,
    keys: &[ClientKey],
    audience: BearerAudience<'_>,
    client: ClientId,
    now: Timestamp,
    verifier: &dyn SignatureVerifier,
) -> Result<CheckedBearerAssertion, &'static str> {
    // 4. The header: the algorithm one of the issuer's, no critical
    // extension, and no access token taken for an assertion. No key is
    // read from it.
    let algorithm = read
        .header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(|name| {
            issuer
                .snapshot()
                .algorithms
                .iter()
                .copied()
                .find(|algorithm| algorithm.as_str() == name)
        })
        .ok_or("the assertion's algorithm is not one of the issuer's")?;
    if read.header.contains_key("crit") {
        return Err("the assertion's header holds `crit`");
    }
    if let Some(kind) = read.header.get("typ") {
        let kind = kind.as_str().map(str::to_ascii_lowercase);
        if matches!(kind.as_deref(), Some("at+jwt" | "application/at+jwt")) {
            return Err("the assertion is typed as an access token");
        }
    }
    // 5. The key and the signature, over the first two parts as they
    // arrived.
    let key = client_key_for(keys, &read.header, algorithm.signature())
        .map_err(|_| "no key of the issuer, or more than one, fits the assertion")?;
    let signed = format!("{}.{}", read.header_part, read.claims_part);
    if !verifier.verify(
        algorithm.signature(),
        &key,
        signed.as_bytes(),
        &read.signature,
    ) {
        return Err("the assertion's signature does not verify");
    }

    // Only now is anything the claims say used.
    let claims = &read.claims;
    // 6. One audience, the tenant's.
    let audience_given = match claims.get("aud") {
        Some(Value::String(one)) => Some(one.as_str()),
        Some(Value::Array(many)) => match many.as_slice() {
            [Value::String(one)] => Some(one.as_str()),
            _ => None,
        },
        _ => None,
    }
    .ok_or("the assertion's `aud` is not one value")?;
    if audience_given != audience.issuer
        && audience_given != audience.token_endpoint
        && Some(audience_given) != audience.mutual_tls_token_endpoint
    {
        return Err("the assertion is not for this tenant");
    }
    // 7. Its times.
    let expires_at = moment(claims, "exp")?.ok_or("the assertion has no `exp`")?;
    if expires_at + CLOCK_ALLOWANCE <= now {
        return Err("the assertion has expired");
    }
    let issued_at = moment(claims, "iat")?.ok_or("the assertion has no `iat`")?;
    if issued_at > now + CLOCK_ALLOWANCE {
        return Err("the assertion was issued in the future");
    }
    if expires_at - issued_at > Duration::seconds(issuer.snapshot().max_lifetime_seconds) {
        return Err("the assertion lives longer than the issuer's most lifetime");
    }
    if moment(claims, "nbf")?.is_some_and(|from| from > now + CLOCK_ALLOWANCE) {
        return Err("the assertion is not valid yet");
    }
    // 8. Its other claims.
    let assertion_id = short_text(claims, "jti").ok_or("the assertion has no usable `jti`")?;
    let subject = short_text(claims, "sub").ok_or("the assertion has no usable `sub`")?;
    if let Some(named) = claims.get("client_id")
        && named.as_str() != Some(client.to_string().as_str())
    {
        return Err("the assertion names another client");
    }
    let scope = match claims.get("scope") {
        None => None,
        Some(Value::String(scope)) => Some(scope.clone()),
        Some(_) => return Err("the assertion's `scope` is not text"),
    };
    Ok(CheckedBearerAssertion {
        assertion_id: assertion_id.to_owned(),
        subject: subject.to_owned(),
        expires_at,
        scope,
    })
}

/// Why an assertion whose signature verified was refused, as
/// `oauth.jwt_bearer_assertion_refused` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionRefusal {
    /// Its `jti` was seen before for the issuer in this tenant.
    Replayed,
    /// The issuer's rule maps its `sub` to nobody.
    SubjectUnknown,
    /// The person or workload it names may not act.
    SubjectInactive,
}

impl AssertionRefusal {
    /// The reason the event carries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replayed => "replayed",
            Self::SubjectUnknown => "subject_unknown",
            Self::SubjectInactive => "subject_inactive",
        }
    }

    /// The reason for Hodor's logs.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Replayed => "the assertion was used before",
            Self::SubjectUnknown => "the issuer's subject rule maps the assertion to nobody",
            Self::SubjectInactive => "the person or the workload the assertion names may not act",
        }
    }
}

#[cfg(test)]
mod tests;
