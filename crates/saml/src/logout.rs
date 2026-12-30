//! Front-channel logout scoped to a single, signed-in participant.
use crate::names::{ASSERTION, PROTOCOL, RSA_SHA256, SIGNATURE, SUCCESS};
use crate::response::{is, is_plain_name};
use crate::text::{escape, instant};
use crate::{BrowserRequest, IdentityProviderKey};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use time::{Duration, OffsetDateTime, format_description::well_known::Rfc3339};

/// A logout for one session. Identifiers are opaque and compared exactly.
pub struct LogoutRequest {
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub format: String,
    pub index: String,
}

impl std::fmt::Debug for LogoutRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutRequest").finish_non_exhaustive()
    }
}

impl BrowserRequest {
    /// Unverified issuer for the sole purpose of finding a tenant registration.
    #[must_use]
    pub fn logout_issuer(&self) -> Option<String> {
        self.doc.with_view(|view| {
            let root = view.document().root_element();
            let issuer = root.children().find(xml_sec::Node::is_element)?;
            if !is(root, PROTOCOL, "LogoutRequest") || !is(issuer, ASSERTION, "Issuer") {
                return None;
            }
            Some(issuer.text()?.to_owned())
        })
    }

    /// Require a signature even on peers permitted to send unsigned login
    /// requests. The caller must match the subject, format and index with
    /// a participant of the current session and consume the ID once.
    #[must_use]
    pub fn logout(
        &self,
        destination: &str,
        now: OffsetDateTime,
        pins: &[IdentityProviderKey],
    ) -> Option<LogoutRequest> {
        if pins.is_empty() || !self.authenticates(pins) {
            return None;
        }
        self.doc.with_view(|view| {
            let root = view.document().root_element();
            if !is(root, PROTOCOL, "LogoutRequest")
                || root.attribute("Version")? != "2.0"
                || root.attribute("Destination")? != destination
                || root.attributes().any(|a| {
                    a.namespace().is_some()
                        || !matches!(
                            a.name(),
                            "ID" | "Version"
                                | "IssueInstant"
                                | "Destination"
                                | "NotOnOrAfter"
                                | "Reason"
                        )
                })
                || view
                    .document()
                    .descendants()
                    .any(|n| n.is_pi() || n.is_comment())
                || root
                    .children()
                    .any(|n| n.is_text() && !n.text().unwrap_or_default().trim().is_empty())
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
            if let Some(until) = root.attribute("NotOnOrAfter")
                && OffsetDateTime::parse(until, &Rfc3339).ok()? <= now
            {
                return None;
            }
            let mut fields = root.children().filter(xml_sec::Node::is_element);
            let issuer = fields.next()?;
            let mut name = fields.next()?;
            if is(name, SIGNATURE, "Signature") {
                name = fields.next()?;
            }
            let index = fields.next()?;
            if fields.next().is_some()
                || !is(issuer, ASSERTION, "Issuer")
                || !is(name, ASSERTION, "NameID")
                || !is(index, PROTOCOL, "SessionIndex")
                || name
                    .attributes()
                    .any(|a| a.namespace().is_some() || a.name() != "Format")
                || issuer.attributes().any(|a| {
                    a.namespace().is_some()
                        || a.name() != "Format"
                        || a.value() != "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"
                })
                || index.attributes().len() != 0
                || [issuer, name, index].iter().any(|n| {
                    n.children().any(|c| !c.is_text())
                        || n.text().is_none_or(|v| v.is_empty() || v.len() > 1024)
                })
            {
                return None;
            }
            Some(LogoutRequest {
                id: id.to_owned(),
                issuer: issuer.text()?.to_owned(),
                subject: name.text()?.to_owned(),
                format: name.attribute("Format")?.to_owned(),
                index: index.text()?.to_owned(),
            })
        })
    }
}

/// Exact bytes to sign with the tenant RSA-SHA256 key for HTTP-Redirect.
pub struct LogoutRedirect {
    destination: String,
    query: String,
}

impl std::fmt::Debug for LogoutRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutRedirect").finish_non_exhaustive()
    }
}

impl LogoutRedirect {
    fn new(field: &str, destination: &str, xml: &str, relay: Option<&str>) -> Self {
        let compressed = miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6);
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.append_pair(field, &STANDARD.encode(compressed));
        if let Some(value) = relay {
            query.append_pair("RelayState", value);
        }
        query.append_pair("SigAlg", RSA_SHA256);
        Self {
            destination: destination.to_owned(),
            query: query.finish(),
        }
    }
    /// Notify a registered peer through a signed redirect.
    #[must_use]
    pub fn request(request: &LogoutRequest, destination: &str, now: OffsetDateTime) -> Self {
        let xml = format!(
            concat!(
                r#"<p:LogoutRequest xmlns:p="{}" xmlns:a="{}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" NotOnOrAfter="{}">"#,
                r#"<a:Issuer>{}</a:Issuer><a:NameID Format="{}">{}</a:NameID><p:SessionIndex>{}</p:SessionIndex></p:LogoutRequest>"#
            ),
            PROTOCOL,
            ASSERTION,
            escape(&request.id),
            instant(now),
            escape(destination),
            instant(now + Duration::minutes(2)),
            escape(&request.issuer),
            escape(&request.format),
            escape(&request.subject),
            escape(&request.index)
        );
        Self::new("SAMLRequest", destination, &xml, None)
    }
    /// Acknowledge only a verified request for a session that has ended.
    #[must_use]
    pub fn response(
        id: &str,
        issuer: &str,
        destination: &str,
        request: &str,
        now: OffsetDateTime,
        relay: Option<&str>,
    ) -> Self {
        let xml = format!(
            concat!(
                r#"<p:LogoutResponse xmlns:p="{}" xmlns:a="{}" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" InResponseTo="{}">"#,
                r#"<a:Issuer>{}</a:Issuer><p:Status><p:StatusCode Value="{}"/></p:Status></p:LogoutResponse>"#
            ),
            PROTOCOL,
            ASSERTION,
            escape(id),
            instant(now),
            escape(destination),
            escape(request),
            escape(issuer),
            SUCCESS
        );
        Self::new("SAMLResponse", destination, &xml, relay)
    }
    /// The immutable signed portion of the query.
    #[must_use]
    pub fn signing_input(&self) -> &[u8] {
        self.query.as_bytes()
    }
    /// Finish with the signature for these bytes.
    #[must_use]
    pub fn signed(self, signature: &[u8]) -> String {
        let separator = if self.destination.contains('?') {
            '&'
        } else {
            '?'
        };
        let signature = form_urlencoded::Serializer::new(String::new())
            .append_pair("Signature", &STANDARD.encode(signature))
            .finish();
        format!("{}{separator}{}&{signature}", self.destination, self.query)
    }
}
