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
            "{consumers}",
            r#"</md:SPSSODescriptor>"#,
            r#"</md:EntityDescriptor>"#
        ),
        metadata = METADATA,
        entity = escape(entity_id),
        protocol = PROTOCOL,
        consumers = consumers,
    )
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
