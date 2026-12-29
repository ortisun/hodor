//! Identity providers: who a tenant trusts to vouch for people.

use crate::domain::lifecycle::{
    DisablePolicy, GroupMapping, PolicyRun, Precedences, check_group_mappings, check_precedence,
};
use crate::domain::routing::RoutedDomain;
use hodor_identity::api::{ClaimField, StandardClaims, is_attribute_name};
use hodor_kernel::{DomainError, PublicKey, SealedSecret, Timestamp, UserId};
use serde_json::Value;
use std::collections::BTreeMap;

hodor_kernel::define_id!(
    /// Identifies an identity provider of a tenant.
    ProviderId
);

hodor_kernel::define_id!(
    /// Identifies a key the key provider holds for a provider, such as
    /// Apple's.
    HeldKeyId
);

/// The most identity providers a tenant may have.
pub(crate) const MAX_PROVIDERS: usize = 20;
const MAX_SCOPES: usize = 16;
/// Most domains a provider links accounts of by itself.
pub const MAX_AUTOMATIC_LINKING_DOMAINS: usize = 20;

/// The name of a provider in addresses. It never changes: it is part of
/// the address registered at the provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Alias(String);

impl Alias {
    /// Checks and wraps an alias: 2 to 32 lowercase letters, digits and
    /// hyphens, starting with a letter or digit.
    ///
    /// # Errors
    ///
    /// Returns `federation.alias_invalid`.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let bytes = value.as_bytes();
        let valid = (2..=32).contains(&bytes.len())
            && bytes[0].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(DomainError::invalid(
                "federation.alias_invalid",
                "an alias is 2 to 32 lowercase letters, digits and hyphens, starting with a letter or digit",
            ))
        }
    }

    /// The alias as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How Hodor talks to a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// An OpenID Connect provider.
    OpenIdConnect,
    /// GitHub, which issues no ID token and is asked through its own
    /// interface who a person is.
    GitHub,
    /// A directory reached over LDAP. Nobody leaves for it: Hodor asks
    /// it with what the person typed.
    Ldap,
    /// A SAML identity provider: Hodor is its service provider.
    Saml,
    /// Sign in with Apple: OpenID Connect, with a client secret Hodor
    /// signs and an answer posted by a form.
    Apple,
    /// Microsoft accounts of several organizations: OpenID Connect, with
    /// an issuer for each organization.
    Microsoft,
    /// Facebook Login, which issues no ID token to a site: its Graph
    /// interface is asked who a person is. It vouches for no address.
    Facebook,
    /// Sign In with LinkedIn using OpenID Connect, with LinkedIn's quirks:
    /// the secret in the body, no PKCE, and no nonce in the token.
    LinkedIn,
}

impl ProviderKind {
    /// The name used in storage, in events and in interfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenIdConnect => "openid_connect",
            Self::GitHub => "github",
            Self::Ldap => "ldap",
            Self::Saml => "saml",
            Self::Apple => "apple",
            Self::Microsoft => "microsoft",
            Self::Facebook => "facebook",
            Self::LinkedIn => "linkedin",
        }
    }

    /// Reads a stored kind.
    ///
    /// # Errors
    ///
    /// Returns an internal error for a name this version does not know.
    pub fn from_stored(value: &str) -> Result<Self, DomainError> {
        match value {
            "openid_connect" => Ok(Self::OpenIdConnect),
            "github" => Ok(Self::GitHub),
            "ldap" => Ok(Self::Ldap),
            "saml" => Ok(Self::Saml),
            "apple" => Ok(Self::Apple),
            "microsoft" => Ok(Self::Microsoft),
            "facebook" => Ok(Self::Facebook),
            "linkedin" => Ok(Self::LinkedIn),
            _ => Err(stored_data_invalid()),
        }
    }
}

/// Whether a provider signs people in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    /// Offered, and signs people in.
    Enabled,
    /// Not offered, and signs nobody in. Its links are kept.
    Disabled,
}

impl ProviderStatus {
    /// The name used in storage and in interfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }

    /// Reads a stored status.
    ///
    /// # Errors
    ///
    /// Returns an internal error for a name this version does not know.
    pub fn from_stored(value: &str) -> Result<Self, DomainError> {
        match value {
            "enabled" => Ok(Self::Enabled),
            "disabled" => Ok(Self::Disabled),
            _ => Err(stored_data_invalid()),
        }
    }
}

fn stored_data_invalid() -> DomainError {
    DomainError::internal(
        "federation.stored_data_invalid",
        "a stored identity provider could not be read",
    )
}

/// Which attribute gives which standard claim of a person a directory or a
/// SAML identity provider creates: a claim's name, such as `given_name` or
/// `address.locality`, to an attribute's name. See
/// `docs/architecture/contexts/federation.md`, "Claim attributes".
pub type ClaimAttributes = BTreeMap<String, String>;

/// Each claim `attributes` names, with its attribute, or the name that is
/// not a claim.
fn claim_fields(attributes: &ClaimAttributes) -> Result<Vec<(ClaimField, &str)>, &str> {
    attributes
        .iter()
        .map(|(claim, attribute)| {
            ClaimField::parse(claim)
                .map(|field| (field, attribute.as_str()))
                .ok_or(claim.as_str())
        })
        .collect()
}

/// The standard claims of what an identity provider said: each claim
/// named, read from the attribute's first value by `read`, as given. They
/// are checked, leniently, when the person is created. A telephone number
/// from them is never verified.
#[must_use]
pub fn claims_from(
    attributes: &ClaimAttributes,
    read: impl Fn(&str) -> Option<String>,
) -> StandardClaims {
    let mut claims = StandardClaims::default();
    for (field, attribute) in claim_fields(attributes).unwrap_or_default() {
        if let Some(value) = read(attribute) {
            claims.set(field, Some(value));
        }
    }
    claims
}

/// The longest value of a claim kept from what a provider said, in
/// characters: past it, no rule of a claim could hold.
pub const LONGEST_CLAIM_VALUE: usize = 1024;

/// Which of the provider's claims or attributes gives which of the
/// tenant's custom attributes to a person it creates: a custom attribute's
/// name to the provider's own name. See
/// `docs/architecture/contexts/federation.md`, "Custom attributes from a
/// provider".
pub type CustomAttributes = BTreeMap<String, String>;

/// The most custom attributes a provider gives, as many as a schema holds.
pub const MAX_CUSTOM_ATTRIBUTES: usize = 50;

/// The custom attributes of a provider of `kind`, checked: each name an
/// attribute's, each of the provider's names by the rule of its others.
fn check_custom_attributes(
    kind: ProviderKind,
    custom: &CustomAttributes,
) -> Result<(), DomainError> {
    let invalid = |message: &'static str| {
        DomainError::invalid("federation.custom_attributes_invalid", message)
    };
    if custom.len() > MAX_CUSTOM_ATTRIBUTES {
        return Err(invalid("a provider gives at most 50 custom attributes"));
    }
    if !custom.keys().all(|name| is_attribute_name(name)) {
        return Err(invalid(
            "a custom attribute's name is a lowercase letter, then at most 63 lowercase \
             letters, digits and underscores",
        ));
    }
    if kind == ProviderKind::Facebook && !custom.values().all(|field| is_graph_field(field)) {
        return Err(facebook_invalid(
            "a Facebook provider's custom attribute names a field of the Graph interface: a \
             lowercase letter, then at most 63 lowercase letters, digits and underscores",
        ));
    }
    for given in custom.values() {
        let named = if kind == ProviderKind::Ldap {
            is_directory_attribute(given)
        } else {
            (1..=255).contains(&given.chars().count())
                && !given.chars().any(|c| c.is_control() || c.is_whitespace())
        };
        if !named {
            return Err(invalid(if kind == ProviderKind::Ldap {
                "a directory's attribute name is a letter followed by letters, digits and \
                 hyphens"
            } else {
                "a provider's claim or attribute name is 1 to 255 characters without spaces"
            }));
        }
    }
    Ok(())
}

fn is_directory_attribute(attribute: &str) -> bool {
    let bytes = attribute.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// The custom attributes of what a provider said, by their names: each
/// read by `read` from the provider's name, as given. A string is kept
/// trimmed, unless it is empty or longer than [`LONGEST_CLAIM_VALUE`]; a
/// number or a boolean is kept; anything else is left out. The tenant's
/// schema checks them, leniently, when the person is created.
#[must_use]
pub fn custom_values_from(
    custom: &CustomAttributes,
    read: impl Fn(&str) -> Option<Value>,
) -> BTreeMap<String, Value> {
    custom
        .iter()
        .filter_map(|(name, given)| {
            let value = match read(given)? {
                Value::String(text) => {
                    let text = text.trim();
                    if text.is_empty() || text.chars().count() > LONGEST_CLAIM_VALUE {
                        return None;
                    }
                    Value::String(text.to_owned())
                }
                value @ (Value::Number(_) | Value::Bool(_)) => value,
                _ => return None,
            };
            Some((name.clone(), value))
        })
        .collect()
}

/// What only a directory has: where its people are and how one is found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectorySettings {
    /// Where people are searched for, such as `ou=people,dc=example,dc=com`.
    pub base: String,
    /// How a person is found, with `{identifier}` where what they typed
    /// goes, such as `(uid={identifier})`.
    pub filter: String,
    /// The attribute that never changes for a person.
    pub subject_attribute: String,
    /// The attribute holding the person's email address.
    pub email_attribute: String,
    /// The attribute holding the person's name.
    pub name_attribute: String,
    /// The attributes that give the standard claims of a person it
    /// creates.
    pub claim_attributes: ClaimAttributes,
}

/// Where what a person typed goes in a directory's filter.
pub(crate) const IDENTIFIER_PLACE: &str = "{identifier}";

impl DirectorySettings {
    /// The settings of a directory with the usual attribute names:
    /// `entryUUID`, `mail` and `cn`.
    #[must_use]
    pub fn new(base: &str, filter: &str) -> Self {
        Self {
            base: base.to_owned(),
            filter: filter.to_owned(),
            subject_attribute: "entryUUID".to_owned(),
            email_attribute: "mail".to_owned(),
            name_attribute: "cn".to_owned(),
            claim_attributes: ClaimAttributes::new(),
        }
    }

    fn checked(mut self) -> Result<Self, DomainError> {
        let invalid =
            |what: &'static str| DomainError::invalid("federation.directory_invalid", what);
        self.base = self.base.trim().to_owned();
        self.filter = self.filter.trim().to_owned();
        let plain = |text: &str, longest: usize| {
            !text.is_empty()
                && text.chars().count() <= longest
                && !text.chars().any(char::is_control)
        };
        if !plain(&self.base, 255) {
            return Err(invalid("a directory's base is 1 to 255 characters"));
        }
        let wrapped = self.filter.starts_with('(') && self.filter.ends_with(')');
        if !plain(&self.filter, 512)
            || !wrapped
            || self.filter.matches(IDENTIFIER_PLACE).count() != 1
        {
            return Err(invalid(
                "a directory's filter is in parentheses and contains `{identifier}` exactly once",
            ));
        }
        if let Err(claim) = claim_fields(&self.claim_attributes) {
            return Err(DomainError::invalid(
                "federation.directory_invalid",
                format!("`{claim}` is not a standard claim an attribute can give"),
            ));
        }
        for attribute in [
            &self.subject_attribute,
            &self.email_attribute,
            &self.name_attribute,
        ]
        .into_iter()
        .chain(self.claim_attributes.values())
        {
            if !is_directory_attribute(attribute) {
                return Err(invalid(
                    "an attribute name is a letter followed by letters, digits and hyphens",
                ));
            }
        }
        Ok(self)
    }
}

/// Read up to four independent signing pins. An empty set is allowed only
/// for clients accepting unsigned requests.
///
/// # Errors
/// Refuses malformed, duplicate or excessive pins.
pub fn signing_keys<'a>(
    certificates: impl IntoIterator<Item = &'a String>,
) -> Result<Vec<hodor_saml::IdentityProviderKey>, DomainError> {
    let mut keys = Vec::new();
    for certificate in certificates {
        if keys.len() >= 4 || certificate.len() > 16 * 1024 {
            return Err(DomainError::invalid(
                "federation.saml_invalid",
                "at most four signing certificates of up to 16 kibibytes each",
            ));
        }
        let key =
            hodor_saml::IdentityProviderKey::from_certificate(certificate).map_err(|error| {
                DomainError::invalid(
                    "federation.saml_invalid",
                    format!("the certificate cannot be used: {}", error.reason()),
                )
                .with_detail(error.reason())
            })?;
        if keys.contains(&key) {
            return Err(DomainError::invalid(
                "federation.saml_invalid",
                "signing keys must be distinct",
            ));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// What only a SAML identity provider has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlSettings {
    /// Where the person is sent with the request: the identity provider's
    /// single sign-on address for the HTTP-Redirect binding.
    pub single_sign_on_address: String,
    /// Optional HTTP-Redirect endpoint for this provider.
    pub single_logout_address: Option<String>,
    /// The identity provider's signing certificate, in PEM or as the
    /// base64 its metadata carries.
    pub certificate: String,
    /// Other explicitly trusted signing keys during certificate rotation.
    pub additional_certificates: Vec<String>,
    /// The attribute that carries the person's address.
    pub email_attribute: String,
    /// The attribute that carries the person's name.
    pub name_attribute: String,
    /// The attributes that give the standard claims of a person it
    /// creates.
    pub claim_attributes: ClaimAttributes,
}

impl SamlSettings {
    /// The settings of a SAML identity provider whose attributes are named
    /// `email` and `name`.
    #[must_use]
    pub fn new(single_sign_on_address: &str, certificate: &str) -> Self {
        Self {
            single_sign_on_address: single_sign_on_address.to_owned(),
            single_logout_address: None,
            certificate: certificate.to_owned(),
            additional_certificates: Vec::new(),
            email_attribute: "email".to_owned(),
            name_attribute: "name".to_owned(),
            claim_attributes: ClaimAttributes::new(),
        }
    }

    /// Read the configured signing pins in registration order.
    ///
    /// # Errors
    /// Refuses an invalid, repeated or excessive pin.
    pub fn keys(&self) -> Result<Vec<hodor_saml::IdentityProviderKey>, DomainError> {
        signing_keys(std::iter::once(&self.certificate).chain(&self.additional_certificates))
    }

    fn checked(mut self, development_hosts: &[String]) -> Result<Self, DomainError> {
        let invalid = |what: &'static str| DomainError::invalid("federation.saml_invalid", what);
        self.single_sign_on_address = self.single_sign_on_address.trim().to_owned();
        self.certificate = self.certificate.trim().to_owned();
        self.email_attribute = self.email_attribute.trim().to_owned();
        self.name_attribute = self.name_attribute.trim().to_owned();
        check_address(&self.single_sign_on_address, development_hosts).map_err(|_| {
            invalid("a single sign-on address is an HTTPS address without a fragment, at most 512 characters")
        })?;
        if let Some(address) = &self.single_logout_address
            && (address.contains('?')
                || !address.starts_with("https://")
                || check_address(address, &[]).is_err())
        {
            return Err(invalid(
                "the single logout address must be HTTPS without a query or fragment",
            ));
        }
        for certificate in &mut self.additional_certificates {
            *certificate = certificate.trim().to_owned();
        }
        self.keys()?;
        if let Err(claim) = claim_fields(&self.claim_attributes) {
            return Err(DomainError::invalid(
                "federation.saml_invalid",
                format!("`{claim}` is not a standard claim an attribute can give"),
            ));
        }
        for attribute in [&self.email_attribute, &self.name_attribute]
            .into_iter()
            .chain(self.claim_attributes.values())
        {
            let named = (1..=255).contains(&attribute.chars().count())
                && !attribute
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace());
            if !named {
                return Err(invalid(
                    "an attribute name is 1 to 255 characters without spaces",
                ));
            }
        }
        Ok(self)
    }
}

/// A SAML entity identifier: an absolute address or a `urn:` name, at most
/// 512 characters, without spaces. It names the identity provider and is
/// never fetched, so plain HTTP is allowed. Kept exactly as given.
fn check_entity_id(issuer: &str) -> Result<(), DomainError> {
    let absolute = issuer
        .strip_prefix("https://")
        .or_else(|| issuer.strip_prefix("http://"))
        .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        || issuer
            .strip_prefix("urn:")
            .is_some_and(|rest| !rest.is_empty());
    let plain = issuer.len() <= 512
        && issuer
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"' | b'<' | b'>'));
    if absolute && plain {
        Ok(())
    } else {
        Err(DomainError::invalid(
            "federation.issuer_invalid",
            "a SAML entity identifier is an absolute address or a `urn:` name, at most 512 characters",
        ))
    }
}

/// The host and port of a directory's address, as `host:port`, for
/// comparing with the installation's list. `None` if it is not an
/// address of a directory.
#[must_use]
pub fn directory_host(address: &str) -> Option<String> {
    let (rest, usual_port) = if let Some(rest) = address.strip_prefix("ldaps://") {
        (rest, 636)
    } else {
        (address.strip_prefix("ldap://")?, 389)
    };
    // Nothing after the host: no path, no query, no name and password.
    let plain = !rest.is_empty()
        && rest.len() <= 255
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    if !plain {
        return None;
    }
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port != 0)?),
        None => (rest, usual_port),
    };
    (!host.is_empty() && !host.contains(':'))
        .then(|| format!("{}:{port}", host.to_ascii_lowercase()))
}

/// What only Sign in with Apple has: the team and the key at Apple. The
/// key itself is held by the key provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleSettings {
    /// The identifier of the team at Apple.
    pub team_id: String,
    /// The identifier Apple gave the private key. Changed only with the
    /// key.
    pub key_id: String,
}

/// Whether `value` is an identifier Apple gives: 10 uppercase letters and
/// digits.
fn is_apple_identifier(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn apple_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("federation.apple_invalid", message)
}

impl AppleSettings {
    fn checked(self) -> Result<Self, DomainError> {
        if !is_apple_identifier(&self.team_id) || !is_apple_identifier(&self.key_id) {
            return Err(apple_invalid(
                "a team identifier and a key identifier are 10 uppercase letters and digits",
            ));
        }
        Ok(self)
    }
}

/// The Microsoft tenant of personal Microsoft accounts, which a provider of
/// `organizations` never lets in.
pub const PERSONAL_ACCOUNTS_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
/// The most Microsoft tenants a provider lists.
pub const MAX_ALLOWED_TENANTS: usize = 100;
/// Where a Microsoft issuer names its organization in the description.
pub(crate) const TENANT_PLACE: &str = "{tenantid}";
const ORGANIZATIONS: &str = "/organizations/v2.0";
const COMMON: &str = "/common/v2.0";

/// What only a provider of Microsoft accounts of several organizations
/// has: which organizations it lets in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicrosoftSettings {
    /// The Microsoft tenants whose people may sign in, lowercase and
    /// sorted. Empty when any tenant is let in.
    pub allowed_tenants: Vec<String>,
    /// Whether people of any organization may sign in.
    pub any_tenant: bool,
}

/// Whether `value` is a UUID written in lowercase, as Microsoft writes a
/// tenant's identifier.
#[must_use]
pub fn is_tenant_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
}

fn microsoft_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("federation.microsoft_invalid", message)
}

/// Whether a Microsoft issuer is of `organizations`, which never lets in
/// personal accounts.
#[must_use]
pub(crate) fn is_organizations_issuer(issuer: &str) -> bool {
    issuer.ends_with(ORGANIZATIONS)
}

/// The issuer a Microsoft provider's description names: the configured
/// one with `organizations` or `common` replaced by `{tenantid}`. `None`
/// for an issuer that ends in neither.
#[must_use]
pub(crate) fn microsoft_template(issuer: &str) -> Option<String> {
    [ORGANIZATIONS, COMMON].into_iter().find_map(|segment| {
        issuer
            .strip_suffix(segment)
            .map(|base| format!("{base}/{TENANT_PLACE}/v2.0"))
    })
}

impl MicrosoftSettings {
    /// Whether a token of the Microsoft tenant `tenant` is let in by this
    /// provider, of `issuer`.
    #[must_use]
    pub fn lets_in(&self, issuer: &str, tenant: &str) -> bool {
        if is_organizations_issuer(issuer) && tenant == PERSONAL_ACCOUNTS_TENANT {
            return false;
        }
        self.any_tenant || self.allowed_tenants.iter().any(|allowed| allowed == tenant)
    }

    fn checked(mut self, issuer: &str, trusts_email: bool) -> Result<Self, DomainError> {
        self.allowed_tenants = self
            .allowed_tenants
            .into_iter()
            .map(|tenant| tenant.trim().to_owned())
            .collect();
        self.allowed_tenants.sort();
        self.allowed_tenants.dedup();
        if !self
            .allowed_tenants
            .iter()
            .all(|tenant| is_tenant_identifier(tenant))
        {
            return Err(microsoft_invalid(
                "a Microsoft tenant is its identifier, a UUID in lowercase",
            ));
        }
        if self.allowed_tenants.is_empty() == !self.any_tenant {
            return Err(microsoft_invalid(
                "a Microsoft provider lists the tenants it lets in, or lets in any, never both and never neither",
            ));
        }
        if self.allowed_tenants.len() > MAX_ALLOWED_TENANTS {
            return Err(microsoft_invalid(
                "a Microsoft provider lists at most 100 tenants",
            ));
        }
        if is_organizations_issuer(issuer)
            && self
                .allowed_tenants
                .iter()
                .any(|tenant| tenant == PERSONAL_ACCOUNTS_TENANT)
        {
            return Err(microsoft_invalid(
                "a provider of work and school accounts never lets in the tenant of personal accounts",
            ));
        }
        if self.any_tenant && trusts_email {
            return Err(microsoft_invalid(
                "a Microsoft provider that lets in any organization cannot trust its addresses",
            ));
        }
        Ok(self)
    }
}

/// A key the key provider holds for a provider, such as Apple's: what
/// Hodor keeps of it. The private key is not in it.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldKey {
    /// The identifier it was handed to the key provider under.
    pub id: HeldKeyId,
    /// The key provider that holds it, such as `local` or `openbao`.
    pub provider: String,
    /// The key, as only that key provider can use it.
    pub material: Vec<u8>,
    /// Its public key.
    pub public_key: PublicKey,
}

impl std::fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKey")
            .field("id", &self.id)
            .field("provider", &self.provider)
            .field("material", &format_args!("{} bytes", self.material.len()))
            .finish_non_exhaustive()
    }
}

/// What an administrator decides about a provider, apart from its alias,
/// its kind and its secret. Checked as a whole: a provider never holds a
/// setting that breaks a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSettings {
    /// What a person reads on the sign-in page.
    pub display_name: String,
    /// The address that identifies the provider.
    pub issuer: String,
    /// Who Hodor is to the provider.
    pub client_id: String,
    /// What Hodor asks the provider for.
    pub scopes: Vec<String>,
    /// Whether a person nobody knows yet is created on first sign-in.
    pub creates_users: bool,
    /// Whether every address the provider gives is taken as vouched for,
    /// even when the provider does not say so.
    pub trusts_email: bool,
    /// The domains for which the provider links an identity to an
    /// existing account of the same address by itself, written as the
    /// names of verified domains are. See `docs/architecture/contexts/
    /// federation.md`, "Automatic linking".
    pub automatic_linking_domains: Vec<String>,
    /// What only a directory has. There for the kind `ldap` and for no
    /// other.
    pub directory: Option<DirectorySettings>,
    /// What only a SAML identity provider has. There for the kind `saml`
    /// and for no other.
    pub saml: Option<SamlSettings>,
    /// What only Sign in with Apple has. There for the kind `apple` and
    /// for no other.
    pub apple: Option<AppleSettings>,
    /// What only a provider of Microsoft accounts of several organizations
    /// has. There for the kind `microsoft` and for no other.
    pub microsoft: Option<MicrosoftSettings>,
    /// Which of the provider's claims or attributes gives which of the
    /// tenant's custom attributes, for a provider of any kind.
    pub custom_attributes: CustomAttributes,
    /// For each field of a person the provider gives, whether a later
    /// sign-in brings it up to date. See `docs/architecture/contexts/
    /// federation.md`, "Keeping a person up to date".
    pub precedence: Precedences,
    /// Which exact value of which claim makes a person a member of which
    /// group of the tenant. See "Groups from a provider".
    pub group_mappings: Vec<GroupMapping>,
    /// What happens to the people linked to it when it is disabled. See
    /// "Disabling a provider".
    pub on_disable: DisablePolicy,
}

/// The names of a provider's settings, as `federation.provider_changed`
/// names those that changed.
pub const SETTING_NAMES: [&str; 15] = [
    "display_name",
    "issuer",
    "client_id",
    "scopes",
    "creates_users",
    "trusts_email",
    "automatic_linking_domains",
    "directory",
    "saml",
    "apple",
    "microsoft",
    "custom_attributes",
    "precedence",
    "group_mappings",
    "on_disable",
];

impl ProviderSettings {
    /// The scopes asked of an OpenID Connect provider unless said
    /// otherwise.
    #[must_use]
    pub fn default_scopes() -> Vec<String> {
        Self::default_scopes_for(ProviderKind::OpenIdConnect)
    }

    /// The scopes asked of a provider of this kind unless said otherwise.
    #[must_use]
    pub fn default_scopes_for(kind: ProviderKind) -> Vec<String> {
        match kind {
            ProviderKind::OpenIdConnect | ProviderKind::Microsoft | ProviderKind::LinkedIn => {
                ["openid", "email", "profile"].map(str::to_owned).to_vec()
            }
            ProviderKind::GitHub => ["read:user", "user:email"].map(str::to_owned).to_vec(),
            ProviderKind::Facebook => ["public_profile", "email"].map(str::to_owned).to_vec(),
            ProviderKind::Apple => ["name", "email"].map(str::to_owned).to_vec(),
            ProviderKind::Ldap | ProviderKind::Saml => Vec::new(),
        }
    }

    /// The issuer of a provider of this kind when none is given, if the
    /// kind has one.
    #[must_use]
    pub const fn default_issuer_for(kind: ProviderKind) -> Option<&'static str> {
        match kind {
            ProviderKind::OpenIdConnect | ProviderKind::Ldap | ProviderKind::Saml => None,
            ProviderKind::GitHub => Some("https://github.com"),
            ProviderKind::Apple => Some("https://appleid.apple.com"),
            ProviderKind::Microsoft => Some("https://login.microsoftonline.com/organizations/v2.0"),
            ProviderKind::Facebook => Some(FACEBOOK),
            ProviderKind::LinkedIn => Some("https://www.linkedin.com/oauth"),
        }
    }

    /// Whether a provider of this kind creates a person nobody knows yet
    /// unless said otherwise: yes, but for Facebook, which vouches for no
    /// address and so creates nobody.
    #[must_use]
    pub const fn creates_users_by_default(kind: ProviderKind) -> bool {
        !matches!(kind, ProviderKind::Facebook)
    }

    /// Checks every setting against its rule and tidies what may be
    /// tidied: the display name is trimmed, repeated scopes are dropped.
    ///
    /// # Errors
    ///
    /// Returns the `Invalid` error of the first rule that is broken.
    pub fn checked(self) -> Result<Self, DomainError> {
        self.checked_for(ProviderKind::OpenIdConnect, &[])
    }

    /// As [`ProviderSettings::checked_for`], for an OpenID Connect
    /// provider.
    ///
    /// # Errors
    ///
    /// Returns the `Invalid` error of the first rule that is broken.
    pub fn checked_allowing(self, development_hosts: &[String]) -> Result<Self, DomainError> {
        self.checked_for(ProviderKind::OpenIdConnect, development_hosts)
    }

    /// Checks the settings of a provider of `kind`, which decides what the
    /// scopes must include. The issuer may be
    /// plain HTTP when its host and port are one of `development_hosts`,
    /// such as `provider:9000`. For a development stack on one machine;
    /// the list is empty anywhere real.
    ///
    /// # Errors
    ///
    /// Returns the `Invalid` error of the first rule that is broken.
    pub fn checked_for(
        mut self,
        kind: ProviderKind,
        development_hosts: &[String],
    ) -> Result<Self, DomainError> {
        self.display_name = self.display_name.trim().to_owned();
        let name_length = self.display_name.chars().count();
        if !(1..=64).contains(&name_length) || self.display_name.chars().any(char::is_control) {
            return Err(DomainError::invalid(
                "federation.display_name_invalid",
                "a display name is 1 to 64 characters",
            ));
        }
        let is_directory = kind == ProviderKind::Ldap;
        let is_saml = kind == ProviderKind::Saml;
        if is_saml {
            check_entity_id(&self.issuer)?;
        } else if is_directory {
            // A directory's address: over TLS, or in the clear at a
            // development host only.
            let reachable = directory_host(&self.issuer).is_some_and(|host| {
                self.issuer.starts_with("ldaps://")
                    || development_hosts
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
            });
            if !reachable {
                return Err(DomainError::invalid(
                    "federation.issuer_invalid",
                    "a directory's address is `ldaps://host` or `ldaps://host:port`",
                ));
            }
        } else {
            check_issuer(&self.issuer, development_hosts)?;
            if kind == ProviderKind::Microsoft && microsoft_template(&self.issuer).is_none() {
                return Err(microsoft_invalid(
                    "a Microsoft provider's issuer ends in `/organizations/v2.0` or `/common/v2.0`",
                ));
            }
        }
        let id_length = self.client_id.chars().count();
        // A SAML identity provider knows Hodor by an entity identifier
        // made from the alias, not by a client identifier.
        let lengths = if is_saml { 0..=0 } else { 1..=255 };
        if !lengths.contains(&id_length)
            || self
                .client_id
                .chars()
                // The name Hodor binds to a directory with may have spaces.
                .any(|c| c.is_control() || (c.is_whitespace() && !is_directory))
        {
            return Err(DomainError::invalid(
                "federation.client_id_invalid",
                "a client identifier is 1 to 255 characters without spaces",
            ));
        }
        let mut scopes: Vec<String> = Vec::new();
        for scope in self.scopes {
            // The characters a scope may have, from RFC 6749, section 3.3.
            let well_formed = !scope.is_empty()
                && scope.len() <= 128
                && scope
                    .bytes()
                    .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b));
            if !well_formed {
                return Err(scopes_invalid());
            }
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        // An OpenID Connect provider issues no ID token unless asked for
        // `openid`; other kinds have no scope that must be there.
        let needs_openid = matches!(
            kind,
            ProviderKind::OpenIdConnect | ProviderKind::Microsoft | ProviderKind::LinkedIn
        );
        // A directory and a SAML identity provider are asked for nothing
        // by scope; Apple for its two scopes or none; every other kind is
        // asked for something.
        let is_apple = kind == ProviderKind::Apple;
        let count_fits = if is_directory || is_saml {
            scopes.is_empty()
        } else {
            is_apple || !scopes.is_empty()
        };
        if !count_fits
            || scopes.len() > MAX_SCOPES
            || (needs_openid && !scopes.iter().any(|scope| scope == "openid"))
            || (is_apple
                && !scopes
                    .iter()
                    .all(|scope| scope == "name" || scope == "email"))
        {
            return Err(scopes_invalid());
        }
        self.scopes = scopes;
        // What only a directory has is there for a directory and for
        // nothing else.
        self.directory = match (is_directory, self.directory) {
            (true, Some(directory)) => Some(directory.checked()?),
            (false, None) => None,
            _ => {
                return Err(DomainError::invalid(
                    "federation.directory_invalid",
                    "a directory has a base and a filter, and no other kind of provider has",
                ));
            }
        };
        self.saml = match (is_saml, self.saml) {
            (true, Some(saml)) => Some(saml.checked(development_hosts)?),
            (false, None) => None,
            _ => {
                return Err(DomainError::invalid(
                    "federation.saml_invalid",
                    "a SAML provider has a single sign-on address and a certificate, and no other kind of provider has",
                ));
            }
        };
        self.apple = match (is_apple, self.apple) {
            (true, Some(apple)) => Some(apple.checked()?),
            (false, None) => None,
            _ => {
                return Err(apple_invalid(
                    "Sign in with Apple has a team identifier and a key identifier, and no other kind of provider has",
                ));
            }
        };
        let is_microsoft = kind == ProviderKind::Microsoft;
        self.microsoft = match (is_microsoft, self.microsoft) {
            (true, Some(microsoft)) => Some(microsoft.checked(&self.issuer, self.trusts_email)?),
            (false, None) => None,
            _ => {
                return Err(microsoft_invalid(
                    "a Microsoft provider says which tenants it lets in, and no other kind of provider does",
                ));
            }
        };
        // Facebook vouches for no address, and anybody registers any
        // address at Facebook and LinkedIn: no setting says otherwise, and
        // neither is authoritative for a domain to link by itself.
        if kind == ProviderKind::Facebook && (self.creates_users || self.trusts_email) {
            return Err(facebook_invalid(
                "a Facebook provider creates nobody and trusts no address: Facebook vouches for none",
            ));
        }
        if kind == ProviderKind::Facebook && !self.automatic_linking_domains.is_empty() {
            return Err(facebook_invalid(
                "a Facebook provider links nobody by itself: Facebook vouches for no address",
            ));
        }
        if kind == ProviderKind::LinkedIn && self.trusts_email {
            return Err(DomainError::invalid(
                "federation.linkedin_invalid",
                "a LinkedIn provider trusts no address LinkedIn does not vouch for",
            ));
        }
        if kind == ProviderKind::LinkedIn && !self.automatic_linking_domains.is_empty() {
            return Err(DomainError::invalid(
                "federation.linkedin_invalid",
                "a LinkedIn provider links nobody by itself: anybody registers any address there",
            ));
        }
        check_custom_attributes(kind, &self.custom_attributes)?;
        let lets_in_any_organization = self
            .microsoft
            .as_ref()
            .is_some_and(|microsoft| microsoft.any_tenant);
        self.automatic_linking_domains =
            checked_linking_domains(&self.automatic_linking_domains, lets_in_any_organization)?;
        let claim_attributes = self
            .directory
            .as_ref()
            .map(|directory| &directory.claim_attributes)
            .or_else(|| self.saml.as_ref().map(|saml| &saml.claim_attributes));
        check_precedence(
            kind,
            &self.precedence,
            claim_attributes,
            &self.custom_attributes,
        )?;
        check_group_mappings(
            kind,
            lets_in_any_organization,
            &self.group_mappings,
            is_directory_attribute,
        )?;
        Ok(self)
    }

    /// The names of the settings that differ between these and `other`,
    /// in the order of [`SETTING_NAMES`].
    #[must_use]
    pub fn differences(&self, other: &Self) -> Vec<&'static str> {
        let differs = [
            self.display_name != other.display_name,
            self.issuer != other.issuer,
            self.client_id != other.client_id,
            self.scopes != other.scopes,
            self.creates_users != other.creates_users,
            self.trusts_email != other.trusts_email,
            self.automatic_linking_domains != other.automatic_linking_domains,
            self.directory != other.directory,
            self.saml != other.saml,
            self.apple != other.apple,
            self.microsoft != other.microsoft,
            self.custom_attributes != other.custom_attributes,
            self.precedence != other.precedence,
            self.group_mappings != other.group_mappings,
            self.on_disable != other.on_disable,
        ];
        SETTING_NAMES
            .into_iter()
            .zip(differs)
            .filter_map(|(name, differs)| differs.then_some(name))
            .collect()
    }

    /// Whether this provider links the accounts of `domain`, written as
    /// verified domains are, by itself.
    #[must_use]
    pub fn links_automatically_for(&self, domain: &str) -> bool {
        self.automatic_linking_domains
            .iter()
            .any(|named| named == domain)
    }
}

fn automatic_linking_invalid(message: String) -> DomainError {
    DomainError::invalid("federation.automatic_linking_invalid", message)
}

/// The automatic linking domains as they are kept: each written as the
/// names of verified domains are, each once, at most 20, and none for a
/// Microsoft provider that lets in any organization, whose organizations
/// give their people any address.
fn checked_linking_domains(
    given: &[String],
    lets_in_any_organization: bool,
) -> Result<Vec<String>, DomainError> {
    if given.len() > MAX_AUTOMATIC_LINKING_DOMAINS {
        return Err(automatic_linking_invalid(
            "a provider names at most 20 automatic linking domains".to_owned(),
        ));
    }
    if lets_in_any_organization && !given.is_empty() {
        return Err(automatic_linking_invalid(
            "a Microsoft provider that lets in any organization links nobody by itself".to_owned(),
        ));
    }
    let mut domains: Vec<String> = Vec::with_capacity(given.len());
    for name in given {
        let Some(domain) = RoutedDomain::parse(name) else {
            return Err(automatic_linking_invalid(format!(
                "`{name}` is not a domain name as DNS writes it"
            )));
        };
        let domain = domain.as_str().to_owned();
        if domains.contains(&domain) {
            return Err(automatic_linking_invalid(format!(
                "`{domain}` is named twice"
            )));
        }
        domains.push(domain);
    }
    Ok(domains)
}

/// Facebook's issuer: where its login dialog is.
pub(crate) const FACEBOOK: &str = "https://www.facebook.com";

fn facebook_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("federation.facebook_invalid", message)
}

/// Whether `field` is the name of a field of the Graph interface's user,
/// such as `birthday`: a lowercase letter, then at most 63 lowercase
/// letters, digits and underscores.
#[must_use]
pub(crate) fn is_graph_field(field: &str) -> bool {
    let bytes = field.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn scopes_invalid() -> DomainError {
    DomainError::invalid(
        "federation.scopes_invalid",
        "scopes include `openid`, number at most 16 and contain no spaces",
    )
}

/// Whether `address` is plain HTTP to exactly one of the development
/// hosts, each written as `host:port`.
#[must_use]
pub(crate) fn is_development_address(address: &str, development_hosts: &[String]) -> bool {
    let Some(rest) = address.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // A port that is left out is the one plain HTTP uses.
    let named = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    development_hosts
        .iter()
        .any(|host| host.eq_ignore_ascii_case(&named))
}

/// An issuer is an HTTPS address with a host, without a name and
/// password, a query or a fragment. It is kept exactly as given, since it
/// is compared character by character with what the provider says. Plain
/// HTTP is accepted for a development host only.
fn check_issuer(issuer: &str, development_hosts: &[String]) -> Result<(), DomainError> {
    check_address(issuer, development_hosts)?;
    if issuer.contains('?') {
        return Err(issuer_invalid());
    }
    Ok(())
}

fn issuer_invalid() -> DomainError {
    DomainError::invalid(
        "federation.issuer_invalid",
        "an issuer is an HTTPS address without a query or a fragment, at most 512 characters",
    )
}

/// An HTTPS address with a host, without a name and password or a
/// fragment, at most 512 characters. Plain HTTP for a development host only.
fn check_address(issuer: &str, development_hosts: &[String]) -> Result<(), DomainError> {
    let invalid = issuer_invalid;
    let rest = match issuer.strip_prefix("https://") {
        Some(rest) => rest,
        None if is_development_address(issuer, development_hosts) => {
            issuer.strip_prefix("http://").ok_or_else(invalid)?
        }
        None => return Err(invalid()),
    };
    let host = rest.split('/').next().unwrap_or_default();
    let plain = issuer.len() <= 512
        && !host.is_empty()
        && !host.contains('@')
        && issuer
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\' | b'"' | b'<' | b'>'));
    if plain { Ok(()) } else { Err(invalid()) }
}

/// Everything about a provider, for storage and for reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSnapshot {
    /// The provider's identifier.
    pub id: ProviderId,
    /// Its name in addresses.
    pub alias: Alias,
    /// How Hodor talks to it.
    pub kind: ProviderKind,
    /// What an administrator decided about it.
    pub settings: ProviderSettings,
    /// The client secret, sealed. Empty for a SAML provider and for
    /// Apple, whose key is held by the key provider instead.
    pub client_secret: SealedSecret,
    /// Apple's private key, as the key provider holds it. There for the
    /// kind `apple` once it is given, and for no other.
    pub held_key: Option<HeldKey>,
    /// Whether it signs people in.
    pub status: ProviderStatus,
    /// The run of a disable policy in progress, while the provider is
    /// disabled and the worker applies it.
    pub policy_run: Option<PolicyRun>,
    /// When it was added.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Timestamp,
    /// Incremented on every stored change, for optimistic locking.
    pub version: u32,
}

/// An identity provider of a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityProvider {
    state: ProviderSnapshot,
}

impl IdentityProvider {
    /// A new provider, enabled. With `development_hosts`, the issuer may
    /// be plain HTTP at one of them; see
    /// [`ProviderSettings::checked_allowing`].
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error if a setting breaks its rule.
    pub fn create(
        alias: Alias,
        kind: ProviderKind,
        settings: ProviderSettings,
        client_secret: SealedSecret,
        development_hosts: &[String],
        now: Timestamp,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            state: ProviderSnapshot {
                id: ProviderId::generate(),
                alias,
                kind,
                settings: settings.checked_for(kind, development_hosts)?,
                client_secret,
                held_key: None,
                status: ProviderStatus::Enabled,
                policy_run: None,
                created_at: now,
                updated_at: now,
                version: 0,
            },
        })
    }

    /// Rebuilds a provider from stored state.
    #[must_use]
    pub const fn from_snapshot(state: ProviderSnapshot) -> Self {
        Self { state }
    }

    /// The provider's state, for storage and for reading.
    #[must_use]
    pub const fn snapshot(&self) -> &ProviderSnapshot {
        &self.state
    }

    /// The provider's identifier.
    #[must_use]
    pub const fn id(&self) -> ProviderId {
        self.state.id
    }

    /// The provider's name in addresses.
    #[must_use]
    pub const fn alias(&self) -> &Alias {
        &self.state.alias
    }

    /// Whether the provider signs people in.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.state.status == ProviderStatus::Enabled
    }

    /// Replaces the settings. Returns the names of those that changed,
    /// none when nothing did.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error if a setting breaks its rule; the
    /// provider is then unchanged.
    pub fn change(
        &mut self,
        settings: ProviderSettings,
        development_hosts: &[String],
        now: Timestamp,
    ) -> Result<Vec<&'static str>, DomainError> {
        let settings = settings.checked_for(self.state.kind, development_hosts)?;
        let key_of =
            |settings: &ProviderSettings| settings.apple.as_ref().map(|apple| apple.key_id.clone());
        if key_of(&settings) != key_of(&self.state.settings) {
            return Err(apple_invalid(
                "Apple's key identifier changes only with its key, by changing the secret",
            ));
        }
        let changed = settings.differences(&self.state.settings);
        if changed.is_empty() {
            return Ok(changed);
        }
        self.state.settings = settings;
        self.state.updated_at = now;
        Ok(changed)
    }

    /// Replaces the sealed client secret.
    pub fn change_secret(&mut self, client_secret: SealedSecret, now: Timestamp) {
        self.state.client_secret = client_secret;
        self.state.updated_at = now;
    }

    /// Holds Apple's key, handed to the key provider, and its identifier at
    /// Apple: both together, never one without the other.
    ///
    /// # Errors
    ///
    /// Returns `federation.apple_invalid` for a provider of another kind,
    /// or a key identifier that breaks its rule.
    pub fn hold_key(
        &mut self,
        key: HeldKey,
        key_id: &str,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let Some(apple) = self.state.settings.apple.as_ref() else {
            return Err(apple_invalid(
                "only Sign in with Apple is given a key with its identifier",
            ));
        };
        let apple = AppleSettings {
            team_id: apple.team_id.clone(),
            key_id: key_id.to_owned(),
        }
        .checked()?;
        self.state.settings.apple = Some(apple);
        self.state.held_key = Some(key);
        self.state.updated_at = now;
        Ok(())
    }

    /// Sets the status. Returns whether anything changed. Enabling stops
    /// a run of a policy in progress, as [`IdentityProvider::enable`] does.
    pub fn set_status(&mut self, status: ProviderStatus, now: Timestamp) -> bool {
        match status {
            ProviderStatus::Enabled => self.enable(now).is_some(),
            ProviderStatus::Disabled => self.disable(DisablePolicy::Keep, now),
        }
    }

    /// Disables the provider with `policy`, the policy of this time: a run
    /// starts for `end_sessions` and `unlink`. A disabled provider is
    /// disabled again only to start a run of another policy than the one
    /// in progress; `keep` then changes nothing. Returns whether anything
    /// changed.
    pub fn disable(&mut self, policy: DisablePolicy, now: Timestamp) -> bool {
        let was_enabled = self.state.status == ProviderStatus::Enabled;
        let starts_a_run =
            policy.runs() && self.state.policy_run.is_none_or(|run| run.policy != policy);
        if !was_enabled && !starts_a_run {
            return false;
        }
        self.state.status = ProviderStatus::Disabled;
        if starts_a_run {
            self.state.policy_run = Some(PolicyRun::start(policy, now));
        }
        self.state.updated_at = now;
        true
    }

    /// Enables the provider, and stops a run of a policy in progress.
    /// Returns `None` when it was enabled already, and otherwise the run
    /// it stopped, if any.
    pub fn enable(&mut self, now: Timestamp) -> Option<Option<PolicyRun>> {
        if self.state.status == ProviderStatus::Enabled {
            return None;
        }
        self.state.status = ProviderStatus::Enabled;
        self.state.updated_at = now;
        Some(self.state.policy_run.take())
    }

    /// Moves the run of the policy past `people`, the batch just done, by
    /// identifier, last of all `last`.
    pub fn advance_run(&mut self, last: UserId, people: u32) {
        if let Some(run) = self.state.policy_run.as_mut() {
            run.after = Some(last);
            run.people = run.people.saturating_add(people);
        }
    }

    /// Removes the run of the policy, once nobody is left, and answers it.
    pub fn finish_run(&mut self) -> Option<PolicyRun> {
        self.state.policy_run.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_provider_s_custom_attributes_keep_to_their_rules() {
        let named = |pairs: &[(&str, &str)]| -> CustomAttributes {
            pairs
                .iter()
                .map(|(name, given)| ((*name).to_owned(), (*given).to_owned()))
                .collect()
        };
        let check = |kind: ProviderKind, custom: CustomAttributes| {
            check_custom_attributes(kind, &custom).map_err(|error| error.code().to_owned())
        };
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                named(&[
                    ("department", "https://example.com/claims/dept"),
                    ("badge", "dept")
                ])
            ),
            Ok(())
        );
        let many: CustomAttributes = (0..=MAX_CUSTOM_ATTRIBUTES)
            .map(|index| (format!("a{index}"), "claim".to_owned()))
            .collect();
        for (kind, custom) in [
            (ProviderKind::OpenIdConnect, many),
            (
                ProviderKind::OpenIdConnect,
                named(&[("Department", "dept")]),
            ),
            (ProviderKind::GitHub, named(&[("department", "")])),
            (
                ProviderKind::Saml,
                named(&[("department", "department number")]),
            ),
            (
                ProviderKind::Ldap,
                named(&[("department", "https://example.com/x")]),
            ),
        ] {
            assert_eq!(
                check(kind, custom),
                Err("federation.custom_attributes_invalid".to_owned())
            );
        }
        assert_eq!(
            check(
                ProviderKind::Ldap,
                named(&[("department", "departmentNumber")])
            ),
            Ok(())
        );
    }

    #[test]
    fn what_a_provider_says_is_read_as_text_numbers_and_booleans_only() {
        let custom: CustomAttributes = [
            ("a", "text"),
            ("b", "number"),
            ("c", "flag"),
            ("d", "empty"),
            ("e", "list"),
            ("f", "object"),
            ("g", "missing"),
            ("h", "long"),
        ]
        .iter()
        .map(|(name, given)| ((*name).to_owned(), (*given).to_owned()))
        .collect();
        let said = json!({
            "text": "  Sales ",
            "number": 7,
            "flag": false,
            "empty": "  ",
            "list": ["Sales"],
            "object": {"name": "Sales"},
            "long": "x".repeat(LONGEST_CLAIM_VALUE + 1),
        });
        assert_eq!(
            json!(custom_values_from(&custom, |claim| said
                .get(claim)
                .cloned())),
            json!({"a": "Sales", "b": 7, "c": false})
        );
    }

    fn settings() -> ProviderSettings {
        ProviderSettings {
            display_name: "Example".to_owned(),
            issuer: "https://accounts.example.com".to_owned(),
            client_id: "hodor".to_owned(),
            scopes: ProviderSettings::default_scopes(),
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        }
    }

    fn apple_settings() -> ProviderSettings {
        ProviderSettings {
            issuer: "https://appleid.apple.com".to_owned(),
            client_id: "com.example.signin".to_owned(),
            scopes: ProviderSettings::default_scopes_for(ProviderKind::Apple),
            apple: Some(AppleSettings {
                team_id: "A1B2C3D4E5".to_owned(),
                key_id: "KEY1234567".to_owned(),
            }),
            ..settings()
        }
    }

    fn microsoft_settings(issuer: &str, allowed: &[&str], any_tenant: bool) -> ProviderSettings {
        ProviderSettings {
            issuer: issuer.to_owned(),
            microsoft: Some(MicrosoftSettings {
                allowed_tenants: allowed.iter().map(|&tenant| tenant.to_owned()).collect(),
                any_tenant,
            }),
            ..settings()
        }
    }

    const ORGANIZATIONS_ISSUER: &str = "https://login.microsoftonline.com/organizations/v2.0";
    const COMMON_ISSUER: &str = "https://login.microsoftonline.com/common/v2.0";
    const CONTOSO: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    const FABRIKAM: &str = "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4";

    fn code(result: Result<ProviderSettings, DomainError>) -> String {
        result.map_or_else(|error| error.code().to_owned(), |_| "ok".to_owned())
    }

    fn facebook_settings() -> ProviderSettings {
        ProviderSettings {
            issuer: ProviderSettings::default_issuer_for(ProviderKind::Facebook)
                .expect("Facebook's issuer")
                .to_owned(),
            client_id: "1234567890123456".to_owned(),
            scopes: ProviderSettings::default_scopes_for(ProviderKind::Facebook),
            creates_users: ProviderSettings::creates_users_by_default(ProviderKind::Facebook),
            ..settings()
        }
    }

    #[test]
    fn a_facebook_provider_creates_nobody_and_trusts_no_address() {
        assert_eq!(
            code(facebook_settings().checked_for(ProviderKind::Facebook, &[])),
            "ok"
        );
        assert_eq!(
            facebook_settings().scopes,
            ["public_profile", "email"],
            "Facebook's own names of permissions, without openid"
        );
        assert!(!ProviderSettings::creates_users_by_default(
            ProviderKind::Facebook
        ));
        assert!(ProviderSettings::creates_users_by_default(
            ProviderKind::LinkedIn
        ));
        let mut creating = facebook_settings();
        creating.creates_users = true;
        assert_eq!(
            code(creating.checked_for(ProviderKind::Facebook, &[])),
            "federation.facebook_invalid"
        );
        let mut trusting = facebook_settings();
        trusting.trusts_email = true;
        assert_eq!(
            code(trusting.checked_for(ProviderKind::Facebook, &[])),
            "federation.facebook_invalid"
        );
        let mut linking = facebook_settings();
        linking.automatic_linking_domains = vec!["example.com".to_owned()];
        assert_eq!(
            code(linking.checked_for(ProviderKind::Facebook, &[])),
            "federation.facebook_invalid",
            "no domain is Facebook's to vouch for"
        );
        let mut empty = facebook_settings();
        empty.scopes = Vec::new();
        assert_eq!(
            code(empty.checked_for(ProviderKind::Facebook, &[])),
            "federation.scopes_invalid"
        );
    }

    #[test]
    fn a_facebook_provider_names_fields_of_the_graph_interface_for_custom_attributes() {
        let named = |given: &str| {
            let mut settings = facebook_settings();
            settings.custom_attributes = [("birthday".to_owned(), given.to_owned())]
                .into_iter()
                .collect();
            code(settings.checked_for(ProviderKind::Facebook, &[]))
        };
        assert_eq!(named("birthday"), "ok");
        assert_eq!(named("age_range"), "ok");
        for wrong in ["Birthday", "1st", "a,b", "name{first}", &"x".repeat(65)] {
            assert_eq!(named(wrong), "federation.facebook_invalid", "{wrong}");
        }
    }

    #[test]
    fn a_linkedin_provider_asks_for_openid_and_trusts_no_address() {
        let linkedin = ProviderSettings {
            issuer: ProviderSettings::default_issuer_for(ProviderKind::LinkedIn)
                .expect("LinkedIn's issuer")
                .to_owned(),
            scopes: ProviderSettings::default_scopes_for(ProviderKind::LinkedIn),
            ..settings()
        };
        assert_eq!(linkedin.issuer, "https://www.linkedin.com/oauth");
        assert_eq!(
            code(linkedin.clone().checked_for(ProviderKind::LinkedIn, &[])),
            "ok"
        );
        let mut without_openid = linkedin.clone();
        without_openid.scopes = vec!["profile".to_owned(), "email".to_owned()];
        assert_eq!(
            code(without_openid.checked_for(ProviderKind::LinkedIn, &[])),
            "federation.scopes_invalid"
        );
        let mut linking = linkedin.clone();
        linking.automatic_linking_domains = vec!["example.com".to_owned()];
        assert_eq!(
            code(linking.checked_for(ProviderKind::LinkedIn, &[])),
            "federation.linkedin_invalid",
            "no domain is LinkedIn's to vouch for"
        );
        let mut trusting = linkedin;
        trusting.trusts_email = true;
        assert_eq!(
            code(trusting.checked_for(ProviderKind::LinkedIn, &[])),
            "federation.linkedin_invalid"
        );
    }

    #[test]
    fn every_kind_is_stored_by_its_own_name() {
        for kind in [
            ProviderKind::OpenIdConnect,
            ProviderKind::GitHub,
            ProviderKind::Ldap,
            ProviderKind::Saml,
            ProviderKind::Apple,
            ProviderKind::Microsoft,
            ProviderKind::Facebook,
            ProviderKind::LinkedIn,
        ] {
            assert_eq!(
                ProviderKind::from_stored(kind.as_str()).expect("a kind"),
                kind
            );
        }
        assert!(ProviderKind::from_stored("gitlab").is_err());
    }

    #[test]
    fn apples_settings_keep_to_their_rules() {
        let checked = apple_settings()
            .checked_for(ProviderKind::Apple, &[])
            .expect("valid");
        assert_eq!(checked.scopes, ["name", "email"]);
        let mut none = apple_settings();
        none.scopes = Vec::new();
        assert_eq!(code(none.checked_for(ProviderKind::Apple, &[])), "ok");

        let mut openid = apple_settings();
        openid.scopes = vec!["openid".to_owned(), "email".to_owned()];
        assert_eq!(
            code(openid.checked_for(ProviderKind::Apple, &[])),
            "federation.scopes_invalid"
        );
        for (team_id, key_id) in [
            ("a1b2c3d4e5", "KEY1234567"),
            ("A1B2C3D4E", "KEY1234567"),
            ("A1B2C3D4E5", "KEY-123456"),
            ("A1B2C3D4E5", ""),
        ] {
            let mut given = apple_settings();
            given.apple = Some(AppleSettings {
                team_id: team_id.to_owned(),
                key_id: key_id.to_owned(),
            });
            assert_eq!(
                code(given.checked_for(ProviderKind::Apple, &[])),
                "federation.apple_invalid",
                "{team_id} {key_id}"
            );
        }
        let mut missing = apple_settings();
        missing.apple = None;
        assert_eq!(
            code(missing.checked_for(ProviderKind::Apple, &[])),
            "federation.apple_invalid"
        );
        let mut elsewhere = settings();
        elsewhere.apple = apple_settings().apple;
        assert_eq!(
            code(elsewhere.checked_for(ProviderKind::OpenIdConnect, &[])),
            "federation.apple_invalid"
        );
    }

    #[test]
    fn apples_key_identifier_changes_only_with_its_key() {
        let mut provider = IdentityProvider::create(
            Alias::parse("apple").expect("alias"),
            ProviderKind::Apple,
            apple_settings(),
            SealedSecret::from_stored(vec![1]),
            &[],
            Timestamp::UNIX_EPOCH,
        )
        .expect("created");
        let mut other_key = apple_settings();
        other_key.apple = Some(AppleSettings {
            team_id: "A1B2C3D4E5".to_owned(),
            key_id: "NEWKEY7890".to_owned(),
        });
        let error = provider
            .change(other_key, &[], Timestamp::UNIX_EPOCH)
            .expect_err("refused");
        assert_eq!(error.code(), "federation.apple_invalid");
        let mut other_team = apple_settings();
        other_team.apple = Some(AppleSettings {
            team_id: "Z9Y8X7W6V5".to_owned(),
            key_id: "KEY1234567".to_owned(),
        });
        assert_eq!(
            provider
                .change(other_team, &[], Timestamp::UNIX_EPOCH)
                .expect("the team changes"),
            ["apple"]
        );
        let key = HeldKey {
            id: HeldKeyId::generate(),
            provider: "local".to_owned(),
            material: vec![1],
            public_key: PublicKey::P256 {
                x: vec![1; 32],
                y: vec![2; 32],
            },
        };
        provider
            .hold_key(key.clone(), "NEWKEY7890", Timestamp::UNIX_EPOCH)
            .expect("a new key with its identifier");
        assert_eq!(provider.snapshot().held_key.as_ref(), Some(&key));
        assert_eq!(
            provider
                .hold_key(key, "bad", Timestamp::UNIX_EPOCH)
                .expect_err("refused")
                .code(),
            "federation.apple_invalid"
        );
    }

    #[test]
    fn a_microsoft_provider_lists_its_tenants_or_lets_in_any() {
        let checked =
            microsoft_settings(ORGANIZATIONS_ISSUER, &[CONTOSO, FABRIKAM, CONTOSO], false)
                .checked_for(ProviderKind::Microsoft, &[])
                .expect("valid");
        assert_eq!(
            checked.microsoft.expect("settings").allowed_tenants,
            [FABRIKAM, CONTOSO],
            "sorted, once each"
        );
        assert_eq!(
            code(
                microsoft_settings(COMMON_ISSUER, &[], true)
                    .checked_for(ProviderKind::Microsoft, &[])
            ),
            "ok"
        );
        assert_eq!(
            code(
                microsoft_settings(COMMON_ISSUER, &[PERSONAL_ACCOUNTS_TENANT], false)
                    .checked_for(ProviderKind::Microsoft, &[])
            ),
            "ok",
            "personal accounts may be listed for `common`"
        );
        let many: Vec<String> = (0..=MAX_ALLOWED_TENANTS)
            .map(|index| format!("00000000-0000-0000-0000-{index:012x}"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for (issuer, allowed, any_tenant) in [
            (ORGANIZATIONS_ISSUER, &[][..], false),
            (ORGANIZATIONS_ISSUER, &[CONTOSO][..], true),
            (
                ORGANIZATIONS_ISSUER,
                &["72F988BF-86F1-41AF-91AB-2D7CD011DB47"][..],
                false,
            ),
            (
                ORGANIZATIONS_ISSUER,
                &["contoso.onmicrosoft.com"][..],
                false,
            ),
            (ORGANIZATIONS_ISSUER, &[PERSONAL_ACCOUNTS_TENANT][..], false),
            (ORGANIZATIONS_ISSUER, &many[..], false),
            (
                "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",
                &[CONTOSO][..],
                false,
            ),
            (
                "https://login.microsoftonline.com/consumers/v2.0",
                &[CONTOSO][..],
                false,
            ),
        ] {
            assert_eq!(
                code(
                    microsoft_settings(issuer, allowed, any_tenant)
                        .checked_for(ProviderKind::Microsoft, &[])
                ),
                "federation.microsoft_invalid",
                "{issuer} {allowed:?} {any_tenant}"
            );
        }
        let mut trusting = microsoft_settings(ORGANIZATIONS_ISSUER, &[], true);
        trusting.trusts_email = true;
        assert_eq!(
            code(trusting.checked_for(ProviderKind::Microsoft, &[])),
            "federation.microsoft_invalid",
            "an address of any organization is never trusted"
        );
        let mut trusting = microsoft_settings(ORGANIZATIONS_ISSUER, &[CONTOSO], false);
        trusting.trusts_email = true;
        assert_eq!(
            code(trusting.checked_for(ProviderKind::Microsoft, &[])),
            "ok"
        );
        let mut elsewhere = settings();
        elsewhere.microsoft = microsoft_settings(ORGANIZATIONS_ISSUER, &[CONTOSO], false).microsoft;
        assert_eq!(
            code(elsewhere.checked_for(ProviderKind::OpenIdConnect, &[])),
            "federation.microsoft_invalid"
        );
    }

    #[test]
    fn a_microsoft_provider_lets_in_its_tenants_and_never_personal_accounts_through_organizations()
    {
        let listed = MicrosoftSettings {
            allowed_tenants: vec![CONTOSO.to_owned()],
            any_tenant: false,
        };
        assert!(listed.lets_in(ORGANIZATIONS_ISSUER, CONTOSO));
        assert!(!listed.lets_in(ORGANIZATIONS_ISSUER, FABRIKAM));
        let any = MicrosoftSettings {
            allowed_tenants: Vec::new(),
            any_tenant: true,
        };
        assert!(any.lets_in(ORGANIZATIONS_ISSUER, FABRIKAM));
        assert!(!any.lets_in(ORGANIZATIONS_ISSUER, PERSONAL_ACCOUNTS_TENANT));
        assert!(any.lets_in(COMMON_ISSUER, PERSONAL_ACCOUNTS_TENANT));
        assert_eq!(
            microsoft_template(ORGANIZATIONS_ISSUER).as_deref(),
            Some("https://login.microsoftonline.com/{tenantid}/v2.0")
        );
        assert_eq!(
            microsoft_template(COMMON_ISSUER).as_deref(),
            Some("https://login.microsoftonline.com/{tenantid}/v2.0")
        );
        assert!(is_tenant_identifier(CONTOSO));
        assert!(!is_tenant_identifier("72f988bf86f141af91ab2d7cd011db47"));
    }

    #[test]
    fn aliases_are_checked_strictly() {
        for valid in ["go", "google", "entra-id", "9lives", &"a".repeat(32)] {
            assert!(Alias::parse(valid).is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "g",
            "-google",
            "Google",
            "goo gle",
            "goo_gle",
            "goo/gle",
            "é1",
            &"a".repeat(33),
        ] {
            let error = Alias::parse(invalid).expect_err(invalid);
            assert_eq!(error.code(), "federation.alias_invalid");
        }
    }

    #[test]
    fn automatic_linking_domains_are_domain_names_each_once_and_never_for_any_organization() {
        let with = |domains: &[&str]| ProviderSettings {
            automatic_linking_domains: domains.iter().map(|&name| name.to_owned()).collect(),
            ..settings()
        };
        let checked = with(&["Example.COM.", "staff.example.org"])
            .checked_for(ProviderKind::OpenIdConnect, &[])
            .expect("valid");
        assert_eq!(
            checked.automatic_linking_domains,
            ["example.com", "staff.example.org"],
            "written as verified domains are"
        );
        assert!(checked.links_automatically_for("example.com"));
        assert!(!checked.links_automatically_for("other.example.com"));
        assert!(
            !settings().links_automatically_for("example.com"),
            "none unless named"
        );

        for broken in [
            &["example.com", "EXAMPLE.com"][..],
            &["localhost"],
            &["not a domain"],
            &["ana@example.com"],
            &[""],
        ] {
            assert_eq!(
                code(with(broken).checked_for(ProviderKind::OpenIdConnect, &[])),
                "federation.automatic_linking_invalid",
                "{broken:?}"
            );
        }
        let many: Vec<String> = (0..=MAX_AUTOMATIC_LINKING_DOMAINS)
            .map(|index| format!("domain{index}.example.com"))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            code(with(&many).checked_for(ProviderKind::OpenIdConnect, &[])),
            "federation.automatic_linking_invalid"
        );
        assert_eq!(
            code(
                with(&many[..MAX_AUTOMATIC_LINKING_DOMAINS])
                    .checked_for(ProviderKind::OpenIdConnect, &[])
            ),
            "ok"
        );

        // Any organization at Microsoft gives its people any address.
        let mut any = microsoft_settings(COMMON_ISSUER, &[], true);
        any.automatic_linking_domains = vec!["example.com".to_owned()];
        assert_eq!(
            code(any.checked_for(ProviderKind::Microsoft, &[])),
            "federation.automatic_linking_invalid"
        );
        let mut one = microsoft_settings(ORGANIZATIONS_ISSUER, &[CONTOSO], false);
        one.automatic_linking_domains = vec!["example.com".to_owned()];
        assert_eq!(code(one.checked_for(ProviderKind::Microsoft, &[])), "ok");
    }

    #[test]
    fn settings_that_follow_the_rules_are_kept_and_tidied() {
        let mut given = settings();
        given.display_name = "  Example  ".to_owned();
        given.scopes = vec!["openid".into(), "email".into(), "openid".into()];
        let checked = given.checked().expect("valid");
        assert_eq!(checked.display_name, "Example");
        assert_eq!(checked.scopes, ["openid", "email"]);
    }

    #[test]
    fn every_setting_is_held_to_its_rule() {
        let broken = |change: fn(&mut ProviderSettings), code: &str| {
            let mut given = settings();
            change(&mut given);
            assert_eq!(given.checked().expect_err(code).code(), code);
        };
        broken(
            |s| s.display_name = "   ".into(),
            "federation.display_name_invalid",
        );
        broken(
            |s| s.display_name = "a".repeat(65),
            "federation.display_name_invalid",
        );
        broken(
            |s| s.display_name = "line\nbreak".into(),
            "federation.display_name_invalid",
        );
        broken(
            |s| s.client_id = String::new(),
            "federation.client_id_invalid",
        );
        broken(
            |s| s.client_id = "has space".into(),
            "federation.client_id_invalid",
        );
        broken(
            |s| s.client_id = "a".repeat(256),
            "federation.client_id_invalid",
        );
        broken(
            |s| s.scopes = vec!["email".into()],
            "federation.scopes_invalid",
        );
        broken(
            |s| s.scopes = vec!["openid".into(), "two words".into()],
            "federation.scopes_invalid",
        );
        broken(
            |s| s.scopes = vec!["openid".into(), String::new()],
            "federation.scopes_invalid",
        );
        broken(
            |s| {
                s.scopes = (0..17)
                    .map(|n| format!("openid{n}"))
                    .chain(["openid".to_owned()])
                    .collect()
            },
            "federation.scopes_invalid",
        );
        for issuer in [
            "",
            "http://accounts.example.com",
            "accounts.example.com",
            "https://",
            "https:///path",
            "https://user:password@example.com",
            "https://example.com?x=1",
            "https://example.com/#fragment",
            "https://example.com/with space",
            "https://example.com/\u{e9}",
            "javascript:alert(1)",
        ] {
            let mut given = settings();
            given.issuer = issuer.to_owned();
            assert_eq!(
                given.checked().expect_err(issuer).code(),
                "federation.issuer_invalid",
                "{issuer}"
            );
        }
        let mut long = settings();
        long.issuer = format!("https://example.com/{}", "a".repeat(500));
        assert!(long.checked().is_err());
    }

    #[test]
    fn a_plain_http_issuer_is_accepted_only_at_a_development_host() {
        let hosts = ["provider:9000".to_owned(), "localhost:80".to_owned()];
        let with = |issuer: &str, hosts: &[String]| {
            let mut given = settings();
            given.issuer = issuer.to_owned();
            given.checked_allowing(hosts)
        };
        for issuer in [
            "http://provider:9000",
            "http://provider:9000/realms/acme",
            "http://PROVIDER:9000",
            // A port that is left out is the one plain HTTP uses.
            "http://localhost",
            "http://localhost/path",
        ] {
            assert!(with(issuer, &hosts).is_ok(), "{issuer}");
        }
        for issuer in [
            // Another port, another host, a host that only starts the same.
            "http://provider:9001",
            "http://provider",
            "http://other:9000",
            "http://provider:9000.evil.example",
            "http://provider:9000@evil.example",
            "http://evil.example/provider:9000",
            "http://evil.example?provider:9000",
            "http://localhost:8080",
        ] {
            let error = with(issuer, &hosts).expect_err(issuer);
            assert_eq!(error.code(), "federation.issuer_invalid", "{issuer}");
        }
        // And nowhere at all when the list is empty, as it is anywhere real.
        assert!(with("http://provider:9000", &[]).is_err());
        assert!(with("https://accounts.example.com", &hosts).is_ok());
    }

    #[test]
    fn what_scopes_must_include_depends_on_the_kind() {
        let with = |scopes: &[&str], kind| {
            let mut given = settings();
            given.scopes = scopes.iter().map(|scope| (*scope).to_owned()).collect();
            given.checked_for(kind, &[])
        };
        assert!(with(&["read:user", "user:email"], ProviderKind::GitHub).is_ok());
        assert!(with(&["read:user", "user:email"], ProviderKind::OpenIdConnect).is_err());
        assert!(with(&[], ProviderKind::GitHub).is_err(), "no scopes at all");
        assert_eq!(
            ProviderSettings::default_scopes_for(ProviderKind::GitHub),
            ["read:user", "user:email"]
        );
        assert_eq!(
            ProviderSettings::default_issuer_for(ProviderKind::GitHub),
            Some("https://github.com")
        );
        assert_eq!(
            ProviderSettings::default_issuer_for(ProviderKind::OpenIdConnect),
            None
        );
        for kind in [ProviderKind::OpenIdConnect, ProviderKind::GitHub] {
            assert_eq!(
                ProviderKind::from_stored(kind.as_str()).expect("known"),
                kind
            );
        }
    }

    fn directory(
        issuer: &str,
        directory: DirectorySettings,
    ) -> Result<ProviderSettings, DomainError> {
        ProviderSettings {
            display_name: "Company".to_owned(),
            issuer: issuer.to_owned(),
            client_id: "cn=hodor,ou=services,dc=example,dc=com".to_owned(),
            scopes: Vec::new(),
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: Some(directory),
            saml: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        }
        .checked_for(ProviderKind::Ldap, &["ldap.dev:389".to_owned()])
    }

    #[test]
    fn a_directory_is_held_to_its_rules() {
        let good = DirectorySettings::new("ou=people,dc=example,dc=com", "(uid={identifier})");
        let checked = directory("ldaps://ldap.example.com", good.clone()).expect("valid");
        // A name to bind with may have spaces.
        assert!(checked.client_id.contains(','));
        assert!(directory("ldaps://ldap.example.com:3269", good.clone()).is_ok());
        // In the clear only at a development host.
        assert!(directory("ldap://ldap.dev:389", good.clone()).is_ok());
        assert!(directory("ldap://ldap.dev", good.clone()).is_ok());
        for issuer in [
            "ldap://ldap.example.com",
            "https://ldap.example.com",
            "ldaps://",
            "ldaps://ldap.example.com/dc=example",
            "ldaps://user:password@ldap.example.com",
            "ldaps://ldap.example.com:0",
            "ldaps://ldap.example.com:99999",
        ] {
            let error = directory(issuer, good.clone()).expect_err(issuer);
            assert_eq!(error.code(), "federation.issuer_invalid", "{issuer}");
        }
        let broken = |change: fn(&mut DirectorySettings)| -> String {
            let mut given = good.clone();
            change(&mut given);
            directory("ldaps://ldap.example.com", given)
                .expect_err("broken")
                .code()
                .to_owned()
        };
        for change in [
            (|d: &mut DirectorySettings| d.base = String::new()) as fn(&mut DirectorySettings),
            |d| d.filter = "uid={identifier}".to_owned(),
            |d| d.filter = "(uid=ana)".to_owned(),
            |d| d.filter = "(|(uid={identifier})(mail={identifier}))".to_owned(),
            |d| d.subject_attribute = "entry UUID".to_owned(),
            |d| d.email_attribute = "1mail".to_owned(),
            |d| d.name_attribute = String::new(),
            |d| {
                d.claim_attributes
                    .insert("shoe_size".to_owned(), "shoeSize".to_owned());
            },
            |d| {
                d.claim_attributes
                    .insert("given_name".to_owned(), "given name".to_owned());
            },
            |d| {
                d.claim_attributes
                    .insert("address".to_owned(), "postalAddress".to_owned());
            },
        ] {
            assert_eq!(broken(change), "federation.directory_invalid");
        }
        let mut named = good.clone();
        named
            .claim_attributes
            .insert("address.postal_code".to_owned(), "postalCode".to_owned());
        assert!(directory("ldaps://ldap.example.com", named).is_ok());
        // Scopes are for other kinds; a directory's settings are for a directory.
        let mut with_scopes = directory("ldaps://ldap.example.com", good.clone()).expect("valid");
        with_scopes.scopes = vec!["openid".to_owned()];
        assert!(with_scopes.checked_for(ProviderKind::Ldap, &[]).is_err());
        let mut not_a_directory = settings();
        not_a_directory.directory = Some(good);
        assert_eq!(
            not_a_directory
                .checked()
                .expect_err("not a directory")
                .code(),
            "federation.directory_invalid"
        );
    }

    fn saml_settings(issuer: &str, certificate: &str) -> Result<ProviderSettings, DomainError> {
        ProviderSettings {
            display_name: "Corp".to_owned(),
            issuer: issuer.to_owned(),
            client_id: String::new(),
            scopes: Vec::new(),
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            saml: Some(SamlSettings::new(
                "https://idp.example.com/sso",
                certificate,
            )),
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        }
        .checked_for(ProviderKind::Saml, &[])
    }

    #[test]
    fn a_saml_provider_is_held_to_its_rules() {
        let identity_provider = hodor_saml::testing::TestIdentityProvider::rsa("urn:corp");
        let certificate = identity_provider.certificate_pem();
        // An entity identifier names the provider and is never fetched.
        for issuer in [
            "https://sts.windows.net/8d6a2b6e/",
            "http://www.okta.com/exk1a2b3c4",
            "http://adfs.example.com/adfs/services/trust",
            "urn:example:idp",
        ] {
            assert_eq!(
                saml_settings(issuer, certificate).expect(issuer).issuer,
                issuer
            );
        }
        for issuer in [
            "",
            "urn:",
            "idp.example.com",
            "https://",
            "https://a b",
            "ftp://idp",
        ] {
            let error = saml_settings(issuer, certificate).expect_err(issuer);
            assert_eq!(error.code(), "federation.issuer_invalid", "{issuer}");
        }
        let error = saml_settings("urn:corp", "not a certificate").expect_err("certificate");
        assert_eq!(error.code(), "federation.saml_invalid");
        assert_eq!(error.detail(), Some("certificate_unreadable"));

        let broken = |change: fn(&mut ProviderSettings)| {
            let mut given = saml_settings("urn:corp", certificate).expect("valid");
            change(&mut given);
            given
                .checked_for(ProviderKind::Saml, &[])
                .expect_err("broken")
                .code()
                .to_owned()
        };
        assert_eq!(
            broken(|s| s.client_id = "hodor".to_owned()),
            "federation.client_id_invalid"
        );
        assert_eq!(
            broken(|s| s.scopes = vec!["openid".to_owned()]),
            "federation.scopes_invalid"
        );
        assert_eq!(broken(|s| s.saml = None), "federation.saml_invalid");
        assert_eq!(
            broken(|s| {
                if let Some(saml) = s.saml.as_mut() {
                    saml.claim_attributes
                        .insert("phone".to_owned(), "phone".to_owned());
                }
            }),
            "federation.saml_invalid"
        );
        for address in [
            "http://idp.example.com/sso",
            "https://idp.example.com/sso#x",
            "idp",
        ] {
            let mut given = saml_settings("urn:corp", certificate).expect("valid");
            if let Some(saml) = given.saml.as_mut() {
                address.clone_into(&mut saml.single_sign_on_address);
            }
            let error = given
                .checked_for(ProviderKind::Saml, &[])
                .expect_err(address);
            assert_eq!(error.code(), "federation.saml_invalid", "{address}");
        }
        // A query is kept: some identity providers name the application there.
        let mut with_query = saml_settings("urn:corp", certificate).expect("valid");
        if let Some(saml) = with_query.saml.as_mut() {
            saml.single_sign_on_address = "https://idp.example.com/sso?app=hodor".to_owned();
        }
        assert!(with_query.checked_for(ProviderKind::Saml, &[]).is_ok());
        // SAML settings belong to a SAML provider only.
        let mut not_saml = settings();
        not_saml.saml = saml_settings("urn:corp", certificate).expect("valid").saml;
        assert_eq!(
            not_saml.checked().expect_err("not SAML").code(),
            "federation.saml_invalid"
        );
    }

    #[test]
    fn a_directory_address_names_its_host_and_port() {
        assert_eq!(
            directory_host("ldaps://LDAP.Example.com").as_deref(),
            Some("ldap.example.com:636")
        );
        assert_eq!(
            directory_host("ldap://ldap.example.com").as_deref(),
            Some("ldap.example.com:389")
        );
        assert_eq!(
            directory_host("ldaps://10.0.0.5:3269").as_deref(),
            Some("10.0.0.5:3269")
        );
        for address in [
            "https://ldap.example.com",
            "ldaps://",
            "ldaps://host/path",
            "ldaps://a:b:c",
        ] {
            assert_eq!(directory_host(address), None, "{address}");
        }
    }

    #[test]
    fn an_issuer_is_kept_exactly_as_given() {
        for issuer in [
            "https://accounts.example.com",
            "https://accounts.example.com/",
            "https://login.example.com/tenant-1/v2.0",
            "https://EXAMPLE.com:8443/realms/acme",
        ] {
            let mut given = settings();
            given.issuer = issuer.to_owned();
            assert_eq!(given.checked().expect("valid").issuer, issuer);
        }
    }

    #[test]
    fn a_provider_says_whether_a_change_changed_anything() {
        let now = Timestamp::UNIX_EPOCH;
        let later = now + time::Duration::minutes(1);
        let sealed = SealedSecret::from_stored(vec![1, 2, 3]);
        let mut provider = IdentityProvider::create(
            Alias::parse("example").expect("alias"),
            ProviderKind::OpenIdConnect,
            settings(),
            sealed,
            &[],
            now,
        )
        .expect("provider");
        assert!(provider.is_enabled());

        assert!(
            provider
                .change(settings(), &[], later)
                .expect("same settings")
                .is_empty()
        );
        assert_eq!(provider.snapshot().updated_at, now);

        let mut renamed = settings();
        renamed.display_name = "Another name".to_owned();
        assert_eq!(
            provider.change(renamed, &[], later).expect("change"),
            ["display_name"]
        );
        assert_eq!(provider.snapshot().updated_at, later);

        let mut broken = settings();
        broken.issuer = "http://insecure.example.com".to_owned();
        assert!(provider.change(broken, &[], later).is_err());
        assert_eq!(provider.snapshot().settings.display_name, "Another name");

        assert!(provider.set_status(ProviderStatus::Disabled, later));
        assert!(!provider.set_status(ProviderStatus::Disabled, later));
        assert!(!provider.is_enabled());
    }

    #[test]
    fn disabling_starts_the_run_of_its_policy_and_enabling_stops_it() {
        let now = Timestamp::UNIX_EPOCH;
        let later = now + std::time::Duration::from_secs(60);
        let mut provider = IdentityProvider::create(
            Alias::parse("corporate").expect("alias"),
            ProviderKind::OpenIdConnect,
            settings(),
            SealedSecret::from_stored(vec![1]),
            &[],
            now,
        )
        .expect("provider");

        // Keep: disabled, and no run; again with keep, nothing.
        assert!(provider.disable(DisablePolicy::Keep, now));
        assert!(!provider.is_enabled());
        assert_eq!(provider.snapshot().policy_run, None);
        assert!(!provider.disable(DisablePolicy::Keep, later));

        // Disabled again with a stronger policy: its run starts.
        assert!(provider.disable(DisablePolicy::EndSessions, later));
        assert_eq!(
            provider.snapshot().policy_run,
            Some(PolicyRun::start(DisablePolicy::EndSessions, later))
        );
        // The policy of the run in progress, or keep, changes nothing.
        assert!(!provider.disable(DisablePolicy::EndSessions, later));
        assert!(!provider.disable(DisablePolicy::Keep, later));

        // The run moves past each batch; another policy replaces it from
        // its first person.
        let last = UserId::generate();
        provider.advance_run(last, 100);
        let run = provider.snapshot().policy_run.expect("a run");
        assert_eq!((run.after, run.people), (Some(last), 100));
        assert!(provider.disable(DisablePolicy::Unlink, later));
        let run = provider.snapshot().policy_run.expect("a run");
        assert_eq!(
            (run.policy, run.after, run.people),
            (DisablePolicy::Unlink, None, 0)
        );

        // Enabling stops it and answers how far it went.
        provider.advance_run(last, 3);
        let stopped = provider.enable(later).expect("it was disabled");
        assert_eq!(stopped.map(|run| run.people), Some(3));
        assert!(provider.is_enabled());
        assert_eq!(provider.snapshot().policy_run, None);
        assert_eq!(provider.enable(later), None);

        // A run finished is removed.
        assert!(provider.disable(DisablePolicy::Unlink, later));
        assert_eq!(
            provider.finish_run().map(|run| run.policy),
            Some(DisablePolicy::Unlink)
        );
        assert_eq!(provider.snapshot().policy_run, None);
        assert!(!provider.is_enabled());
    }

    #[test]
    fn the_settings_that_changed_are_named_and_the_lifecycle_s_are_checked_with_the_rest() {
        let mut changed = settings();
        changed.on_disable = DisablePolicy::Unlink;
        changed.custom_attributes = [("department".to_owned(), "dept".to_owned())].into();
        changed.precedence = [(
            "custom_attributes.department".to_owned(),
            crate::domain::lifecycle::Precedence::Provider,
        )]
        .into();
        assert_eq!(
            changed.differences(&settings()),
            ["custom_attributes", "precedence", "on_disable"]
        );
        assert!(changed.clone().checked().is_ok());

        // Removing the custom attribute leaves the precedence naming one
        // the provider does not give.
        let mut broken = changed;
        broken.custom_attributes.clear();
        assert_eq!(
            broken.checked().map_err(|error| error.code().to_owned()),
            Err("federation.precedence_invalid".to_owned())
        );

        let mut github = settings();
        github.group_mappings = vec![GroupMapping {
            claim: "company".to_owned(),
            value: "Example".to_owned(),
            group_id: hodor_kernel::GroupId::generate(),
        }];
        github.scopes = ProviderSettings::default_scopes_for(ProviderKind::GitHub);
        github.issuer = "https://github.com".to_owned();
        assert_eq!(
            github
                .checked_for(ProviderKind::GitHub, &[])
                .map_err(|error| error.code().to_owned()),
            Err("federation.group_mappings_invalid".to_owned())
        );
    }
}
