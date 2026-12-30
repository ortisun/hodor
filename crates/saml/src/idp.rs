//! A deliberately small Web Browser SSO profile for registered applications.
use crate::names::{
    ASSERTION, BEARER, ENVELOPED_SIGNATURE, EXCLUSIVE_CANONICALIZATION, HTTP_POST, METADATA,
    PROTOCOL, RSA_SHA256, SHA256, SIGNATURE, SUCCESS, TRANSIENT,
};
use crate::response::{compile_profile, is, is_plain_name};
use crate::text::{escape, instant};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};
use xml_sec::{
    XmlSecurity,
    api::Operation,
    provider::RustCryptoProvider,
    xmldsig::{
        SignContext, SignatureAlgorithm, SignatureTemplateSelection, SigningKey, SigningKeyError,
        SigningPublicKeyInfo,
    },
};

const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const LIMIT: usize = 32 * 1024;

/// The identifier requested by a service provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameIdFormat {
    /// Pairwise within the application, also the default.
    Persistent,
    /// Fresh for a single response.
    Transient,
    /// Requires explicit release of a verified address.
    Email,
}

impl NameIdFormat {
    /// The SAML format identifier.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Persistent => PERSISTENT,
            Self::Transient => TRANSIENT,
            Self::Email => EMAIL,
        }
    }
}

/// An unsigned request, still subject to tenant and destination checks.
#[derive(Debug)]
pub struct LoginRequest {
    /// Unique within the issuing service provider.
    pub id: String,
    /// Entity identifier to look up in the tenant.
    pub issuer: String,
    /// Must match the registered destination literally.
    pub consumer: String,
    /// Requested subject format.
    pub format: NameIdFormat,
    /// A passive request must never show a consent page.
    pub passive: bool,
}

/// Read the base64 value of SAMLRequest under strict bounds. Only Redirect
/// uses raw DEFLATE. Never take security requirements from unhandled fields.
#[must_use]
pub fn login_request(
    value: &str,
    redirect: bool,
    destination: &str,
    now: OffsetDateTime,
) -> Option<LoginRequest> {
    let doc = request_document(value, redirect)?;
    read_login(&doc, destination, now, false)
}

pub(crate) fn request_document(value: &str, redirect: bool) -> Option<xml_sec::XmlDocument> {
    if value.len() > LIMIT * 2 {
        return None;
    }
    let bytes = STANDARD.decode(value).ok()?;
    let bytes = if redirect {
        miniz_oxide::inflate::decompress_to_vec_with_limit(&bytes, LIMIT).ok()?
    } else {
        bytes
    };
    if bytes.len() > LIMIT {
        return None;
    }
    let provider = RustCryptoProvider;
    let policies = compile_profile(&provider).ok()?;
    let security = XmlSecurity::new(&policies, &provider).ok()?;
    let doc = security
        .parse_document(String::from_utf8(bytes).ok()?, Operation::Verify)
        .ok()?;
    Some(doc)
}

pub(crate) fn read_login(
    doc: &xml_sec::XmlDocument,
    destination: &str,
    now: OffsetDateTime,
    allow_signature: bool,
) -> Option<LoginRequest> {
    doc.with_view(|view| {
        let root = view.document().root_element();
        if !is(root, PROTOCOL, "AuthnRequest")
            || root.attribute("Version")? != "2.0"
            || root.attribute("Destination")? != destination
            || root
                .attribute("ProtocolBinding")
                .is_some_and(|b| b != HTTP_POST)
            || !matches!(root.attribute("ForceAuthn"), None | Some("false" | "0"))
            || !matches!(
                root.attribute("IsPassive"),
                None | Some("true" | "false" | "0" | "1")
            )
            || root.children().any(|node| {
                node.is_text() && node.text().is_some_and(|text| !text.trim().is_empty())
            })
            || root.attributes().any(|a| {
                a.namespace().is_some()
                    || !matches!(
                        a.name(),
                        "ID" | "Version"
                            | "IssueInstant"
                            | "Destination"
                            | "AssertionConsumerServiceURL"
                            | "ProtocolBinding"
                            | "ForceAuthn"
                            | "IsPassive"
                            | "ProviderName"
                    )
            })
            || view
                .document()
                .descendants()
                .any(|n| n.is_pi() || n.is_comment())
        {
            return None;
        }
        let id = root.attribute("ID")?;
        let at = OffsetDateTime::parse(root.attribute("IssueInstant")?, &Rfc3339).ok()?;
        if id.len() > 256
            || !is_plain_name(id)
            || at < now - Duration::minutes(5)
            || at > now + Duration::minutes(1)
        {
            return None;
        }
        let mut children = root.children().filter(xml_sec::Node::is_element);
        let issuer = children.next()?;
        if !is(issuer, ASSERTION, "Issuer")
            || issuer.children().any(|c| !c.is_text())
            || issuer.attributes().any(|a| {
                a.namespace().is_some()
                    || a.name() != "Format"
                    || a.value() != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
            })
        {
            return None;
        }
        let mut format = NameIdFormat::Persistent;
        let mut next = children.next();
        if allow_signature && next.is_some_and(|n| is(n, SIGNATURE, "Signature")) {
            next = children.next();
        }
        if let Some(policy) = next {
            if !is(policy, PROTOCOL, "NameIDPolicy")
                || policy.children().next().is_some()
                || children.next().is_some()
                || !matches!(
                    policy.attribute("AllowCreate"),
                    None | Some("true" | "1" | "false" | "0")
                )
                || policy.attributes().any(|a| {
                    a.namespace().is_some() || !matches!(a.name(), "Format" | "AllowCreate")
                })
            {
                return None;
            }
            format = match policy.attribute("Format") {
                Some(TRANSIENT) => NameIdFormat::Transient,
                Some(EMAIL) => NameIdFormat::Email,
                None
                | Some(PERSISTENT | "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified") => {
                    NameIdFormat::Persistent
                }
                _ => return None,
            };
        }
        Some(LoginRequest {
            id: id.to_owned(),
            issuer: issuer.text()?.to_owned(),
            consumer: root.attribute("AssertionConsumerServiceURL")?.to_owned(),
            format,
            passive: matches!(root.attribute("IsPassive"), Some("true" | "1")),
        })
    })
}

/// Public parameters of a tenant RSA signing key.
#[derive(Debug)]
pub struct RsaKey<'a> {
    /// Unsigned big-endian modulus.
    pub modulus: &'a [u8],
    /// Unsigned big-endian public exponent.
    pub exponent: &'a [u8],
}

/// The IdP's public information. Only RSA signing versions go here.
#[must_use]
pub fn identity_provider_metadata(entity: &str, sso: &str, keys: &[RsaKey<'_>]) -> String {
    let signing: String = keys
        .iter()
        .map(|key| {
            format!(
                concat!(
                    r#"<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue>"#,
                    "<ds:Modulus>{}</ds:Modulus><ds:Exponent>{}</ds:Exponent>",
                    "</ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo></md:KeyDescriptor>"
                ),
                STANDARD.encode(key.modulus),
                STANDARD.encode(key.exponent)
            )
        })
        .collect();
    format!(
        concat!(
            r#"<md:EntityDescriptor xmlns:md="{METADATA}" xmlns:ds="{SIGNATURE}" entityID="{entity}">"#,
            r#"<md:IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}" WantAuthnRequestsSigned="false">{signing}"#,
            r#"<md:SingleLogoutService Binding="{REDIRECT}" Location="{slo}"/>"#,
            r#"<md:NameIDFormat>{PERSISTENT}</md:NameIDFormat><md:NameIDFormat>{TRANSIENT}</md:NameIDFormat><md:NameIDFormat>{EMAIL}</md:NameIDFormat>"#,
            r#"<md:SingleSignOnService Binding="{REDIRECT}" Location="{sso}"/>"#,
            r#"<md:SingleSignOnService Binding="{HTTP_POST}" Location="{sso}"/></md:IDPSSODescriptor>"#,
            r#"</md:EntityDescriptor>"#
        ),
        HTTP_POST = HTTP_POST,
        METADATA = METADATA,
        EMAIL = EMAIL,
        PERSISTENT = PERSISTENT,
        PROTOCOL = PROTOCOL,
        REDIRECT = REDIRECT,
        SIGNATURE = SIGNATURE,
        TRANSIENT = TRANSIENT,
        signing = signing,
        entity = escape(entity),
        slo = escape(&format!("{}/slo", sso.trim_end_matches("/sso"))),
        sso = escape(sso)
    )
}

/// Inputs obtained from an authenticated tenant session and its registered client.
pub struct LoginResponse<'a> {
    /// Tenant metadata address.
    pub issuer: &'a str,
    /// Registered audience.
    pub audience: &'a str,
    /// Registered HTTP-POST consumer.
    pub recipient: &'a str,
    /// Absent for unsolicited responses initiated by the identity provider.
    pub request: Option<&'a LoginRequest>,
    /// Released attributes, ordered by name.
    pub attributes: &'a std::collections::BTreeMap<String, Vec<String>>,
    /// Subject in the approved format.
    pub subject: &'a str,
    /// Fresh XML identifiers.
    pub response_id: &'a str,
    /// Identifier unique to the signed assertion.
    pub assertion_id: &'a str,
    /// Sign-in time of the current session.
    pub authenticated: OffsetDateTime,
    /// Issuance time.
    pub now: OffsetDateTime,
    /// Absolute session expiry.
    pub expires: OffsetDateTime,
}

struct Remote<'a, F>(RsaKey<'a>, F);

impl<F: Fn(&[u8]) -> Option<Vec<u8>>> SigningKey for Remote<'_, F> {
    fn sign(&self, algorithm: SignatureAlgorithm, data: &[u8]) -> Result<Vec<u8>, SigningKeyError> {
        if algorithm != SignatureAlgorithm::RsaSha256 {
            return Err(SigningKeyError::SigningFailed);
        }
        (self.1)(data).ok_or(SigningKeyError::SigningFailed)
    }
    fn public_key_info(&self) -> Result<SigningPublicKeyInfo, SigningKeyError> {
        // The signer needs only the RSA components. No KeyInfo writer is installed.
        Ok(SigningPublicKeyInfo::Rsa {
            spki_der: vec![],
            modulus: self.0.modulus.to_vec(),
            exponent: self.0.exponent.to_vec(),
        })
    }
}

impl LoginResponse<'_> {
    /// Return a base64 response only if both XML signatures succeed.
    /// The callback signs canonical SignedInfo using the same tenant key.
    pub fn signed(
        &self,
        key: RsaKey<'_>,
        sign: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<String> {
        self.signed_for(key, sign, None)
    }

    /// Sign the assertion, optionally encrypt it for the registered recipient,
    /// then sign the response containing exactly what is sent.
    pub fn signed_for(
        &self,
        key: RsaKey<'_>,
        sign: impl Fn(&[u8]) -> Option<Vec<u8>>,
        recipient_key: Option<&crate::EncryptionKey>,
    ) -> Option<String> {
        let until = self.expires.min(self.now + Duration::minutes(2));
        // instant() writes whole UTC seconds. A later fractional expiry
        // can otherwise produce identical NotBefore and NotOnOrAfter.
        if until.unix_timestamp() <= self.now.unix_timestamp()
            || self
                .request
                .is_some_and(|r| r.consumer != self.recipient || r.issuer != self.audience)
        {
            return None;
        }
        let correlation = self.request.map_or_else(String::new, |r| {
            format!(r#" InResponseTo="{}""#, escape(&r.id))
        });
        let mut attributes = String::new();
        for (name, values) in self.attributes {
            if values.is_empty() {
                continue;
            }
            attributes.push_str(&format!(r#"<saml:Attribute Name="{}">"#, escape(name)));
            for value in values {
                attributes.push_str("<saml:AttributeValue>");
                attributes.push_str(&escape(value));
                attributes.push_str("</saml:AttributeValue>");
            }
            attributes.push_str("</saml:Attribute>");
        }
        if !attributes.is_empty() {
            attributes = format!("<saml:AttributeStatement>{attributes}</saml:AttributeStatement>");
        }
        let xml = format!(
            concat!(
                r#"<samlp:Response xmlns:samlp="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="{response_id}" Version="2.0" IssueInstant="{now}" Destination="{recipient}"{correlation}>"#,
                r#"<saml:Issuer>{issuer}</saml:Issuer>{response_signature}<samlp:Status>"#,
                r#"<samlp:StatusCode Value="{SUCCESS}"/></samlp:Status>"#,
                r#"<saml:Assertion{namespace} ID="{assertion_id}" Version="2.0" IssueInstant="{now}"><saml:Issuer>{issuer}"#,
                r#"</saml:Issuer>{assertion_signature}<saml:Subject><saml:NameID Format="{format}">{subject}</saml:NameID>"#,
                r#"<saml:SubjectConfirmation Method="{BEARER}">"#,
                r#"<saml:SubjectConfirmationData{correlation} Recipient="{recipient}" NotOnOrAfter="{until}"/>"#,
                r#"</saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{now}" NotOnOrAfter="{until}">"#,
                r#"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>"#,
                r#"</saml:Conditions><saml:AuthnStatement AuthnInstant="{authenticated}" SessionIndex="{assertion_id}"><saml:AuthnContext>"#,
                r#"<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef>"#,
                r#"</saml:AuthnContext></saml:AuthnStatement>{attributes}</saml:Assertion></samlp:Response>"#
            ),
            ASSERTION = ASSERTION,
            BEARER = BEARER,
            PROTOCOL = PROTOCOL,
            SUCCESS = SUCCESS,
            response_id = escape(self.response_id),
            namespace = if recipient_key.is_some() {
                format!(r#" xmlns:saml="{ASSERTION}""#)
            } else {
                String::new()
            },
            assertion_id = escape(self.assertion_id),
            response_signature = signature_template(self.response_id, RSA_SHA256, false),
            assertion_signature = signature_template(self.assertion_id, RSA_SHA256, false),
            now = instant(self.now),
            authenticated = instant(self.authenticated),
            until = instant(until),
            issuer = escape(self.issuer),
            recipient = escape(self.recipient),
            correlation = correlation,
            attributes = attributes,
            format = self
                .request
                .map_or(NameIdFormat::Persistent, |r| r.format)
                .uri(),
            subject = escape(self.subject),
            audience = escape(self.audience)
        );
        let signer = Remote(key, sign);
        let assertion = SignContext::new(&signer)
            .signature_template_selection(SignatureTemplateSelection::LastDescendant)
            .sign_template(&xml)
            .ok()?;
        let mut output = assertion.output;
        if let Some(recipient) = recipient_key {
            // Only the fixed template above is signed here. Its text and
            // attribute values have all been XML-escaped.
            let start = output.find("<saml:Assertion ")?;
            let end = output.find("</saml:Assertion>")? + "</saml:Assertion>".len();
            let encrypted = recipient.encrypt(output.get(start..end)?.as_bytes())?;
            output.replace_range(
                start..end,
                &format!("<saml:EncryptedAssertion>{encrypted}</saml:EncryptedAssertion>"),
            );
        }
        let response = SignContext::new(&signer)
            .signature_template_selection(SignatureTemplateSelection::FirstDescendant)
            .sign_template(&output)
            .ok()?;
        Some(STANDARD.encode(response.output))
    }
}

/// An empty enveloped signature of the element with this identifier.
#[must_use]
pub(crate) fn signature_template(id: &str, signature_algorithm: &str, key_info: bool) -> String {
    format!(
        concat!(
            r#"<ds:Signature xmlns:ds="{signature}"><ds:SignedInfo>"#,
            r#"<ds:CanonicalizationMethod Algorithm="{exclusive}"/>"#,
            r#"<ds:SignatureMethod Algorithm="{algorithm}"/>"#,
            r##"<ds:Reference URI="#{id}"><ds:Transforms>"##,
            r#"<ds:Transform Algorithm="{enveloped}"/>"#,
            r#"<ds:Transform Algorithm="{exclusive}"/>"#,
            r#"</ds:Transforms><ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/>"#,
            r#"</ds:Reference></ds:SignedInfo><ds:SignatureValue/>{key_info}</ds:Signature>"#
        ),
        signature = SIGNATURE,
        exclusive = EXCLUSIVE_CANONICALIZATION,
        algorithm = signature_algorithm,
        id = escape(id),
        enveloped = ENVELOPED_SIGNATURE,
        digest = SHA256,
        key_info = if key_info { "<ds:KeyInfo/>" } else { "" },
    )
}

impl std::fmt::Debug for LoginResponse<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginResponse").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuthenticationRequest, ServiceProvider};

    #[test]
    fn saml_request_accepts_both_bindings_and_refuses_unsupported_profiles() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let destination = "https://id.example/tenants/acme/saml/idp/sso";
        let sp = ServiceProvider::new("urn:test:books", "https://sp.example/acs");
        let request = AuthenticationRequest {
            id: "_one",
            service_provider: &sp,
            single_sign_on_address: destination,
            issue_instant: now,
        };
        let address = request.redirect_address("relay");
        let (_, query) = address.split_once('?').expect("query");
        let (_, encoded) = form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "SAMLRequest")
            .expect("request");
        let redirect = login_request(&encoded, true, destination, now).expect("redirect");
        assert_eq!(redirect.issuer, sp.entity_id());
        assert_eq!(redirect.consumer, sp.assertion_consumer_address());
        assert_eq!(redirect.format, NameIdFormat::Persistent);
        assert!(!redirect.passive);
        let xml = request.xml();
        let post = |raw: &str| login_request(&STANDARD.encode(raw), false, destination, now);
        let policy = xml.replace(
            "AllowCreate=",
            &format!("Format=\"{TRANSIENT}\" AllowCreate="),
        );
        assert_eq!(post(&policy).expect("post").format, NameIdFormat::Transient);
        let email = policy
            .replace(TRANSIENT, EMAIL)
            .replace("Version=", "IsPassive=\"1\" Version=");
        let parsed = post(&email).expect("email");
        assert_eq!(parsed.format, NameIdFormat::Email);
        assert!(parsed.passive);
        for invalid in [
            xml.replace("tenants/acme", "tenants/other"),
            xml.replace("ID=\"", "ForceAuthn=\"true\" ID=\""),
            xml.replace("AllowCreate=", "Format=\"unknown\" AllowCreate="),
            xml.replace("</samlp:AuthnRequest>", "<Signature/></samlp:AuthnRequest>"),
            format!("<!DOCTYPE foo>{xml}"),
            xml.replace("urn:test:books", "urn:test:<!-- split -->books"),
        ] {
            assert!(post(&invalid).is_none());
        }
        for when in [now + Duration::seconds(301), now - Duration::seconds(61)] {
            assert!(login_request(&encoded, true, destination, when).is_none());
        }
    }
}
