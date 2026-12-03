//! The certificate of a client of mutual TLS that is not a workload: the
//! one subject value a client of `tls_client_auth` names, how a
//! certificate matches it, and the tenant's authorities for client
//! certificates.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The certificate of
//! a client of mutual TLS" and "Authorities for client certificates", and
//! Decision 0087.

use crate::domain::event::OauthEvent;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_kernel::{DomainError, Timestamp};
use std::net::IpAddr;

hodor_kernel::define_id!(
    /// Identifies an authority for client certificates of a tenant.
    ClientCertificateAuthorityId
);

/// The most authorities for client certificates a tenant has.
pub const MAX_CLIENT_CERTIFICATE_AUTHORITIES: usize = 20;
/// The longest name of an authority, in characters.
pub const MAX_AUTHORITY_NAME_LENGTH: usize = 200;
/// The largest certificate of an authority, in its DER encoding.
pub const MAX_AUTHORITY_CERTIFICATE_BYTES: usize = 16 * 1024;
/// The longest distinguished name a client names, in characters.
pub(crate) const MAX_SUBJECT_DN_LENGTH: usize = 1024;
/// The longest DNS name a client names.
pub(crate) const MAX_SUBJECT_DNS_LENGTH: usize = 253;
/// The longest URI a client names.
pub(crate) const MAX_SUBJECT_URI_LENGTH: usize = 2000;
/// The longest email address a client names.
pub(crate) const MAX_SUBJECT_EMAIL_LENGTH: usize = 254;

pub(crate) fn subject_invalid(reason: impl Into<String>) -> DomainError {
    DomainError::invalid(
        "oauth.client_certificate_subject_invalid",
        "a client using `tls_client_auth` that is not a workload's names one value its \
         certificate holds, in one of `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, \
         `tls_client_auth_san_uri`, `tls_client_auth_san_ip` and `tls_client_auth_san_email`; \
         only such a client has one",
    )
    .with_detail(reason.into())
}

/// The members of RFC 8705, section 2.1.2, a client of `tls_client_auth`
/// names its certificate's subject with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubjectKind {
    /// `tls_client_auth_subject_dn`: the subject's distinguished name.
    SubjectDn,
    /// `tls_client_auth_san_dns`: a DNS name of the alternative names.
    SanDns,
    /// `tls_client_auth_san_uri`: a URI of the alternative names.
    SanUri,
    /// `tls_client_auth_san_ip`: an IP address of the alternative names.
    SanIp,
    /// `tls_client_auth_san_email`: an email address of the alternative
    /// names.
    SanEmail,
}

impl SubjectKind {
    /// Every member, in the order RFC 8705 lists them.
    pub const ALL: [Self; 5] = [
        Self::SubjectDn,
        Self::SanDns,
        Self::SanUri,
        Self::SanIp,
        Self::SanEmail,
    ];

    /// The stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SubjectDn => "subject_dn",
            Self::SanDns => "san_dns",
            Self::SanUri => "san_uri",
            Self::SanIp => "san_ip",
            Self::SanEmail => "san_email",
        }
    }

    /// The client metadata member of RFC 8705.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::SubjectDn => "tls_client_auth_subject_dn",
            Self::SanDns => "tls_client_auth_san_dns",
            Self::SanUri => "tls_client_auth_san_uri",
            Self::SanIp => "tls_client_auth_san_ip",
            Self::SanEmail => "tls_client_auth_san_email",
        }
    }

    /// Reads a stored name.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_subject_invalid` for any other.
    pub fn parse(stored: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == stored)
            .ok_or_else(|| subject_invalid("an unknown member"))
    }
}

/// One attribute of a relative distinguished name: its type, as a dotted
/// object identifier, and its value.
pub type Attribute = (String, String);

/// What a client's certificate holds that a subject value is matched
/// against: its subject, and its subject alternative names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateDetails {
    /// The relative distinguished names of the subject, in the order of
    /// the certificate's encoding, each its attributes; an attribute whose
    /// value is not text is left out.
    pub subject: Vec<Vec<Attribute>>,
    /// Its DNS names.
    pub dns_names: Vec<String>,
    /// Its URIs.
    pub uris: Vec<String>,
    /// Its IP addresses.
    pub ip_addresses: Vec<IpAddr>,
    /// Its email addresses.
    pub emails: Vec<String>,
}

/// The one value a client of `tls_client_auth` that is not a workload's
/// names its certificate by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSubject {
    kind: SubjectKind,
    value: String,
    /// The distinguished name read, for `SubjectDn`: its relative
    /// distinguished names in the order of a certificate's encoding.
    name: Vec<Vec<Attribute>>,
}

impl CertificateSubject {
    /// Reads `value` as `kind` takes it. An IP address is kept as Hodor
    /// writes it.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_subject_invalid`.
    pub fn parse(kind: SubjectKind, value: &str) -> Result<Self, DomainError> {
        let mut name = Vec::new();
        let value = match kind {
            SubjectKind::SubjectDn => {
                if value.chars().count() > MAX_SUBJECT_DN_LENGTH {
                    return Err(subject_invalid(
                        "a distinguished name is at most 1024 characters",
                    ));
                }
                name = read_distinguished_name(value).map_err(subject_invalid)?;
                value.to_owned()
            }
            SubjectKind::SanDns => {
                check_dns_name(value).map_err(subject_invalid)?;
                value.to_owned()
            }
            SubjectKind::SanUri => {
                check_uri(value).map_err(subject_invalid)?;
                value.to_owned()
            }
            SubjectKind::SanIp => value
                .parse::<IpAddr>()
                .map_err(|_| subject_invalid("not an IPv4 or IPv6 address"))?
                .to_string(),
            SubjectKind::SanEmail => {
                check_email(value).map_err(subject_invalid)?;
                value.to_owned()
            }
        };
        Ok(Self { kind, value, name })
    }

    /// Reads the five members of RFC 8705 as a client's change gives
    /// them: at most one of them.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_subject_invalid` for two, or for
    /// a value that breaks its member's rule.
    pub fn from_members(members: [Option<&str>; 5]) -> Result<Option<Self>, DomainError> {
        let mut given = SubjectKind::ALL
            .into_iter()
            .zip(members)
            .filter_map(|(kind, value)| value.map(|value| (kind, value)));
        let Some((kind, value)) = given.next() else {
            return Ok(None);
        };
        if given.next().is_some() {
            return Err(subject_invalid(
                "a client names its certificate with one member only",
            ));
        }
        Self::parse(kind, value).map(Some)
    }

    /// The member.
    #[must_use]
    pub const fn kind(&self) -> SubjectKind {
        self.kind
    }

    /// The value, as it is stored and shown.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The five members as RFC 8705 names them, the client's with its
    /// value and every other `None`.
    #[must_use]
    pub fn members(subject: Option<&Self>) -> [(&'static str, Option<&str>); 5] {
        SubjectKind::ALL.map(|kind| {
            (
                kind.member(),
                subject
                    .filter(|subject| subject.kind == kind)
                    .map(Self::value),
            )
        })
    }

    /// Whether `certificate` holds this value, as its member says.
    #[must_use]
    pub fn matches(&self, certificate: &CertificateDetails) -> bool {
        match self.kind {
            SubjectKind::SubjectDn => same_name(&self.name, &certificate.subject),
            SubjectKind::SanDns => certificate
                .dns_names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&self.value)),
            SubjectKind::SanUri => certificate.uris.contains(&self.value),
            SubjectKind::SanIp => self
                .value
                .parse::<IpAddr>()
                .is_ok_and(|address| certificate.ip_addresses.contains(&address)),
            SubjectKind::SanEmail => certificate
                .emails
                .iter()
                .any(|email| same_email(email, &self.value)),
        }
    }
}

/// The attribute types RFC 4514 names, with RFC 4519's and PKCS #9's
/// `emailAddress`, and their object identifiers.
const ATTRIBUTE_TYPES: &[(&str, &str)] = &[
    ("CN", "2.5.4.3"),
    ("L", "2.5.4.7"),
    ("ST", "2.5.4.8"),
    ("O", "2.5.4.10"),
    ("OU", "2.5.4.11"),
    ("C", "2.5.4.6"),
    ("STREET", "2.5.4.9"),
    ("DC", "0.9.2342.19200300.100.1.25"),
    ("UID", "0.9.2342.19200300.100.1.1"),
    ("SERIALNUMBER", "2.5.4.5"),
    ("EMAILADDRESS", "1.2.840.113549.1.9.1"),
];

/// The object identifier an attribute type names: one of
/// [`ATTRIBUTE_TYPES`] in any case, or a dotted object identifier.
fn attribute_type(given: &str) -> Result<String, &'static str> {
    if let Some((_, oid)) = ATTRIBUTE_TYPES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(given))
    {
        return Ok((*oid).to_owned());
    }
    let arcs: Vec<&str> = given.split('.').collect();
    let numeric = arcs.len() >= 2
        && arcs.iter().all(|arc| {
            !arc.is_empty()
                && arc.bytes().all(|byte| byte.is_ascii_digit())
                && (arc.len() == 1 || !arc.starts_with('0'))
        });
    if numeric {
        Ok(given.to_owned())
    } else {
        Err(
            "an attribute type is CN, L, ST, O, OU, C, STREET, DC, UID, SERIALNUMBER, \
             emailAddress or a dotted object identifier",
        )
    }
}

/// Reads a distinguished name as RFC 4514 writes it, into its relative
/// distinguished names in the order of a certificate's encoding: the
/// reverse of the order written. Spaces around a type, a value, `,`, `+`
/// and `=` that are not escaped are left out.
fn read_distinguished_name(text: &str) -> Result<Vec<Vec<Attribute>>, &'static str> {
    let mut names: Vec<Vec<Attribute>> = Vec::new();
    let mut current: Vec<Attribute> = Vec::new();
    let mut bytes = text.bytes();
    loop {
        // The type, up to `=`.
        let mut kind = String::new();
        loop {
            match bytes.next() {
                Some(b'=') => break,
                Some(b',' | b'+' | b'\\' | b'"') | None => {
                    return Err("an attribute is written `type=value`");
                }
                Some(byte) => kind.push(char::from(byte)),
            }
        }
        let oid = attribute_type(kind.trim_matches(' '))?;
        // The value, up to an unescaped `,` or `+`, or the end.
        let mut value: Vec<u8> = Vec::new();
        // How long the value is without the spaces after it that were not
        // escaped.
        let mut kept = 0;
        let mut started = false;
        let separator = loop {
            match bytes.next() {
                None => break None,
                Some(byte @ (b',' | b'+')) => break Some(byte),
                Some(b' ') if !started => {}
                Some(b'\\') => {
                    started = true;
                    match bytes.next() {
                        Some(
                            special @ (b'"' | b'+' | b',' | b';' | b'<' | b'>' | b'\\' | b' '
                            | b'#' | b'='),
                        ) => value.push(special),
                        Some(high) if high.is_ascii_hexdigit() => {
                            let low = bytes
                                .next()
                                .filter(u8::is_ascii_hexdigit)
                                .ok_or("an escape is `\\` and a special character or two hexadecimal digits")?;
                            let pair = [high, low];
                            let digits = std::str::from_utf8(&pair).map_err(|_| "unreadable")?;
                            value.push(u8::from_str_radix(digits, 16).map_err(|_| "unreadable")?);
                        }
                        _ => {
                            return Err("an escape is `\\` and a special character or two \
                                        hexadecimal digits");
                        }
                    }
                    kept = value.len();
                }
                Some(b'#') if !started => {
                    return Err("a value written in hexadecimal, `#…`, is not taken");
                }
                Some(b'"' | b';' | b'<' | b'>' | b'=') => {
                    return Err("`\"`, `;`, `<`, `>` and `=` in a value are escaped with `\\`");
                }
                Some(byte) => {
                    started = true;
                    value.push(byte);
                    if byte != b' ' {
                        kept = value.len();
                    }
                }
            }
        };
        value.truncate(kept);
        let value = String::from_utf8(value).map_err(|_| "a value is not UTF-8")?;
        if value.is_empty() {
            return Err("each value is at least one character");
        }
        current.push((oid, value));
        match separator {
            Some(b'+') => {}
            Some(_) => names.push(std::mem::take(&mut current)),
            None => {
                names.push(current);
                break;
            }
        }
    }
    names.reverse();
    Ok(names)
}

/// A value as `caseIgnoreMatch` of RFC 4517 compares it: without case,
/// and with every run of spaces one space, none at either end.
fn folded(value: &str) -> String {
    value
        .split(' ')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Whether two names hold the same relative distinguished names in the
/// same order, each the same set of attributes.
fn same_name(expected: &[Vec<Attribute>], found: &[Vec<Attribute>]) -> bool {
    let sorted = |names: &[Attribute]| {
        let mut sorted: Vec<(String, String)> = names
            .iter()
            .map(|(kind, value)| (kind.clone(), folded(value)))
            .collect();
        sorted.sort();
        sorted
    };
    expected.len() == found.len()
        && expected
            .iter()
            .zip(found)
            .all(|(expected, found)| sorted(expected) == sorted(found))
}

fn same_email(found: &str, expected: &str) -> bool {
    match (found.rsplit_once('@'), expected.rsplit_once('@')) {
        (Some((found_local, found_domain)), Some((local, domain))) => {
            found_local == local && found_domain.eq_ignore_ascii_case(domain)
        }
        _ => false,
    }
}

fn check_dns_name(value: &str) -> Result<(), &'static str> {
    const RULE: &str = "a DNS name is at most 253 characters, of labels of letters, digits and \
                        `-`, the first possibly `*`";
    if value.is_empty() || value.len() > MAX_SUBJECT_DNS_LENGTH {
        return Err(RULE);
    }
    let fits = value.split('.').enumerate().all(|(index, label)| {
        (index == 0 && label == "*")
            || (!label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    });
    if fits { Ok(()) } else { Err(RULE) }
}

fn check_uri(value: &str) -> Result<(), &'static str> {
    const RULE: &str = "a URI is absolute, with a scheme, at most 2000 printable characters \
                        without spaces";
    if value.is_empty()
        || value.len() > MAX_SUBJECT_URI_LENGTH
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(RULE);
    }
    let Some((scheme, rest)) = value.split_once(':') else {
        return Err(RULE);
    };
    let scheme_fits = scheme
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    if scheme_fits && !rest.is_empty() {
        Ok(())
    } else {
        Err(RULE)
    }
}

fn check_email(value: &str) -> Result<(), &'static str> {
    const RULE: &str = "an email address is at most 254 printable characters without spaces, \
                        with one `@` and something on each side";
    if value.len() > MAX_SUBJECT_EMAIL_LENGTH || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(RULE);
    }
    match value.split_once('@') {
        Some((local, domain))
            if !local.is_empty() && !domain.is_empty() && !domain.contains('@') =>
        {
            Ok(())
        }
        _ => Err(RULE),
    }
}

/// An authority's certificate as the cryptography adapter reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityCertificate {
    /// Its DER encoding.
    pub der: Vec<u8>,
    /// Its subject, as RFC 4514 writes it.
    pub subject: String,
    /// Its issuer, as RFC 4514 writes it.
    pub issuer: String,
    /// The start of its validity.
    pub not_before: Timestamp,
    /// The end of its validity.
    pub not_after: Timestamp,
    /// The SHA-256 of its DER encoding, in lowercase hexadecimal.
    pub fingerprint: String,
}

pub fn authority_invalid(reason: impl Into<String>) -> DomainError {
    DomainError::invalid(
        "oauth.client_certificate_authority_invalid",
        "an authority for client certificates is one certificate in PEM or as its DER \
         encoding in base64, at most 16 kibibytes, of an authority, within its validity, with \
         a name of 1 to 200 characters",
    )
    .with_detail(reason.into())
}

/// The DER encoding of the one certificate `given` holds: in PEM, or its
/// DER encoding in base64.
///
/// # Errors
///
/// Returns `oauth.client_certificate_authority_invalid`.
pub fn certificate_der(given: &str) -> Result<Vec<u8>, DomainError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let given = given.trim();
    let body = if let Some(rest) = given.strip_prefix(BEGIN) {
        let (body, after) = rest
            .split_once(END)
            .ok_or_else(|| authority_invalid("the PEM has no end"))?;
        if !after.trim().is_empty() {
            return Err(authority_invalid("one certificate only"));
        }
        body
    } else {
        given
    };
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let der = STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| authority_invalid("the certificate is not PEM or base64"))?;
    if der.is_empty() || der.len() > MAX_AUTHORITY_CERTIFICATE_BYTES {
        return Err(authority_invalid("at most 16 kibibytes"));
    }
    Ok(der)
}

/// The PEM of a DER encoding.
#[must_use]
pub fn pem_of(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

/// An authority a tenant trusts to issue the certificates of its clients of
/// `tls_client_auth` with a subject value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertificateAuthority {
    /// Its identifier.
    pub id: ClientCertificateAuthorityId,
    /// For people.
    pub name: String,
    /// The certificate, read.
    pub certificate: AuthorityCertificate,
    /// When it was added.
    pub added_at: Timestamp,
}

impl ClientCertificateAuthority {
    /// A new authority, of a certificate the cryptography adapter read and
    /// found to be an authority's.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_certificate_authority_invalid` for a name
    /// that breaks its rule or a certificate outside its validity at
    /// `now`.
    pub fn new(
        name: &str,
        certificate: AuthorityCertificate,
        now: Timestamp,
    ) -> Result<(Self, OauthEvent), DomainError> {
        let name = name.trim();
        let length = name.chars().count();
        if length == 0 || length > MAX_AUTHORITY_NAME_LENGTH || name.chars().any(char::is_control) {
            return Err(authority_invalid(
                "the name is 1 to 200 characters, without control characters",
            ));
        }
        if now < certificate.not_before || now > certificate.not_after {
            return Err(authority_invalid("the certificate is outside its validity"));
        }
        let authority = Self {
            id: ClientCertificateAuthorityId::generate(),
            name: name.to_owned(),
            certificate,
            added_at: now,
        };
        let event = authority.added_event();
        Ok((authority, event))
    }

    /// The event of its addition.
    #[must_use]
    pub fn added_event(&self) -> OauthEvent {
        OauthEvent::ClientCertificateAuthorityAdded {
            authority_id: self.id,
            name: self.name.clone(),
            fingerprint: self.certificate.fingerprint.clone(),
        }
    }

    /// The event of its removal.
    #[must_use]
    pub fn removed_event(&self) -> OauthEvent {
        OauthEvent::ClientCertificateAuthorityRemoved {
            authority_id: self.id,
            name: self.name.clone(),
            fingerprint: self.certificate.fingerprint.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
