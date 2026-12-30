//! Hodor's metadata as a service provider.

use crate::names::{HTTP_POST, METADATA, PROTOCOL};
use crate::response::ServiceProvider;
use crate::text::escape;

/// The metadata an administrator gives the identity provider: Hodor's entity
/// identifier and where responses are posted.
///
/// It says nothing about which element must be signed. Identity providers that
/// read `WantAssertionsSigned` from metadata would then sign the response and
/// the assertion both, and Hodor accepts exactly one signature.
#[must_use]
pub fn metadata(service_provider: &ServiceProvider) -> String {
    metadata_naming(
        service_provider.entity_id(),
        &[service_provider.assertion_consumer_address()],
    )
}

/// The metadata of one entity whose responses are posted to any of
/// `assertion_consumers`, the first the default: a tenant's assertion
/// consumer at the installation's address and at its own host, under one
/// entity identifier.
#[must_use]
pub fn metadata_naming(entity_id: &str, assertion_consumers: &[&str]) -> String {
    metadata_naming_with_logout(entity_id, assertion_consumers, &[])
}

/// Advertise only the browser logout endpoints enabled for this provider.
#[must_use]
pub fn metadata_naming_with_logout(
    entity_id: &str,
    assertion_consumers: &[&str],
    logout_addresses: &[&str],
) -> String {
    metadata_with_encryption(entity_id, assertion_consumers, logout_addresses, None)
}

/// Publish only the active tenant encryption key in service provider metadata.
#[must_use]
pub fn metadata_with_encryption(
    entity_id: &str,
    assertion_consumers: &[&str],
    logout_addresses: &[&str],
    encryption: Option<crate::RsaKey<'_>>,
) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let descriptor = encryption.map_or_else(String::new, |key| {
        format!(
            concat!(
                r#"<md:KeyDescriptor use="encryption" xmlns:ds="{}" xmlns:e="{}">"#,
                "<ds:KeyInfo><ds:KeyValue><ds:RSAKeyValue>",
                "<ds:Modulus>{}</ds:Modulus><ds:Exponent>{}</ds:Exponent>",
                "</ds:RSAKeyValue></ds:KeyValue></ds:KeyInfo>",
                r#"<md:EncryptionMethod Algorithm="{}"/>"#,
                r#"<md:EncryptionMethod Algorithm="{}"><ds:DigestMethod Algorithm="{}"/>"#,
                r#"<e:MGF Algorithm="{}"/></md:EncryptionMethod></md:KeyDescriptor>"#
            ),
            crate::names::SIGNATURE,
            crate::encryption::ENC11,
            STANDARD.encode(key.modulus),
            STANDARD.encode(key.exponent),
            crate::encryption::GCM,
            crate::encryption::OAEP,
            crate::names::SHA256,
            crate::encryption::MGF,
        )
    });
    let logout: String = logout_addresses.iter().map(|location| format!(
        r#"<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{}"/>"#,
        escape(location)
    )).collect();
    let consumers: String = assertion_consumers
        .iter()
        .enumerate()
        .map(|(index, location)| {
            format!(
                r#"<md:AssertionConsumerService Binding="{binding}" Location="{location}" index="{index}"{default}/>"#,
                binding = HTTP_POST,
                location = escape(location),
                default = if index == 0 { r#" isDefault="true""# } else { "" },
            )
        })
        .collect();
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            r#"<md:EntityDescriptor xmlns:md="{metadata}" entityID="{entity}">"#,
            r#"<md:SPSSODescriptor AuthnRequestsSigned="false" protocolSupportEnumeration="{protocol}">"#,
            "{descriptor}{logout}{consumers}",
            r#"</md:SPSSODescriptor>"#,
            r#"</md:EntityDescriptor>"#
        ),
        metadata = METADATA,
        entity = escape(entity_id),
        protocol = PROTOCOL,
        descriptor = descriptor,
        logout = logout,
        consumers = consumers,
    )
}

/// Read one administrator-supplied SP descriptor. This is an import of
/// configuration, never a trust decision based on an embedded signature.
#[must_use]
pub fn read_service_provider(xml: &str) -> Option<ServiceProvider> {
    read_service_provider_with_pins(xml, false)
}

/// A descriptor requiring signed authentication requests is usable only
/// with explicit trusted keys. Never infer trust from an embedded KeyInfo.
#[must_use]
pub fn read_service_provider_with_pins(xml: &str, pinned: bool) -> Option<ServiceProvider> {
    use crate::response::{MAX_RESPONSE_BYTES, compile_profile, is};
    use xml_sec::{XmlSecurity, api::Operation, provider::RustCryptoProvider};
    if xml.len() > MAX_RESPONSE_BYTES {
        return None;
    }
    let provider = RustCryptoProvider;
    let policies = compile_profile(&provider).ok()?;
    let security = XmlSecurity::new(&policies, &provider).ok()?;
    let document = security
        .parse_document(xml.to_owned(), Operation::Verify)
        .ok()?;
    document.with_view(|view| {
        let root = view.document().root_element();
        if !is(root, METADATA, "EntityDescriptor")
            || view
                .document()
                .descendants()
                .any(|n| n.is_pi() || (n != root && is(n, METADATA, "EntityDescriptor")))
        {
            return None;
        }
        let entity = root.attribute("entityID")?;
        let mut providers = root
            .children()
            .filter(|n| is(*n, METADATA, "SPSSODescriptor"));
        let sp = providers.next()?;
        if providers.next().is_some()
            || match sp.attribute("AuthnRequestsSigned") {
                None | Some("false" | "0") => false,
                Some("true" | "1") => !pinned,
                _ => true,
            }
            || !sp
                .attribute("protocolSupportEnumeration")?
                .split_ascii_whitespace()
                .any(|p| p == PROTOCOL)
        {
            return None;
        }
        let mut indices = std::collections::BTreeSet::new();
        let mut posts = Vec::new();
        let mut default = None;
        for consumer in sp
            .children()
            .filter(|n| is(*n, METADATA, "AssertionConsumerService"))
        {
            let index = consumer.attribute("index")?.parse::<u16>().ok()?;
            if !indices.insert(index) {
                return None;
            }
            let binding = consumer.attribute("Binding")?;
            let location = consumer.attribute("Location")?;
            match consumer.attribute("isDefault") {
                Some("true" | "1") if default.is_none() && binding == HTTP_POST => {
                    default = Some(location)
                }
                Some("false" | "0") | None => {}
                _ => return None,
            }
            if binding == HTTP_POST {
                posts.push(location);
            }
        }
        let selected = match (default, posts.as_slice()) {
            (Some(address), _) => address,
            (None, [one]) => *one,
            _ => return None,
        };
        Some(ServiceProvider::new(entity, selected))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_names_the_entity_and_the_assertion_consumer() {
        let service_provider = ServiceProvider::new(
            "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
            "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml",
        );
        let written = metadata(&service_provider);
        assert!(written.contains(r#"entityID="https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata""#));
        assert!(written.contains(
            r#"Location="https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml""#
        ));
        assert!(written.contains(HTTP_POST));
        assert!(!written.contains("WantAssertionsSigned"));
    }

    #[test]
    fn metadata_names_an_assertion_consumer_at_each_address() {
        let written = metadata_naming(
            "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
            &[
                "https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml",
                "https://login.acme.example/interaction/sign-in/providers/corp/saml",
            ],
        );
        assert!(written.contains(r#"entityID="https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata""#));
        assert!(written.contains(r#"Location="https://hodor.example/tenants/acme/interaction/sign-in/providers/corp/saml" index="0" isDefault="true"/>"#));
        assert!(written.contains(r#"Location="https://login.acme.example/interaction/sign-in/providers/corp/saml" index="1"/>"#));
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;

    #[test]
    fn metadata_import_selects_only_the_registered_post_default() {
        let first = "https://sp.example/acs?x=1&y=2";
        let xml = metadata_naming("urn:example:service", &[first, "https://sp.example/other"]);
        let sp = read_service_provider(&xml).expect("default consumer");
        assert_eq!(sp.entity_id(), "urn:example:service");
        assert_eq!(sp.assertion_consumer_address(), first);
        let required = xml.replace(
            r#"AuthnRequestsSigned="false""#,
            r#"AuthnRequestsSigned="true""#,
        );
        assert!(read_service_provider_with_pins(&required, true).is_some());
        assert!(read_service_provider_with_pins(&required, false).is_none());
        for malformed in [
            xml.replace(
                r#"AuthnRequestsSigned="false""#,
                r#"AuthnRequestsSigned="true""#,
            ),
            xml.replace(r#" isDefault="true""#, ""),
            xml.replace(r#"index="1""#, r#"index="1" isDefault="true""#),
            xml.replace(r#"index="1""#, r#"index="0""#),
            xml.replace(HTTP_POST, "other"),
            xml.replace(PROTOCOL, "other"),
            xml.replace(METADATA, "other"),
            xml.replace("md:AssertionConsumerService", "md:NotAConsumer"),
            format!("<!DOCTYPE md>{xml}"),
            xml.repeat(600),
        ] {
            assert!(read_service_provider(&malformed).is_none());
        }
    }
}
