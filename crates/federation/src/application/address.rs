//! The addresses a provider is given: those of the address the sign-in is
//! on, the installation's, where the tenant is named by `/tenants/{slug}`, or the
//! tenant's own host.
//!
//! See `docs/architecture/contexts/federation.md`, "A provider's addresses
//! on a tenant's host", and Decision 0131.

/// Where a person signs in, or links an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInAddress<'a> {
    /// The tenant's slug.
    pub slug: &'a str,
    /// The tenant's host, when the request reached it; `None` on the
    /// installation's address.
    pub host: Option<HostAddress<'a>>,
}

/// A tenant's host, as a request reached it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAddress<'a> {
    /// The host's name, lowercased, without a port: what a pending
    /// authorization records.
    pub name: &'a str,
    /// `https://` and the name, with the port when it is not 443.
    pub origin: &'a str,
}

impl<'a> SignInAddress<'a> {
    /// The installation's address of the tenant `slug`.
    #[must_use]
    pub const fn installation(slug: &'a str) -> Self {
        Self { slug, host: None }
    }

    /// The name of the host the sign-in is on, `None` on the
    /// installation's address.
    #[must_use]
    pub fn host_name(&self) -> Option<&'a str> {
        self.host.map(|host| host.name)
    }

    /// Where every address of the tenant starts at this address:
    /// `{public_url}/tenants/{slug}`, or the host's origin.
    #[must_use]
    pub fn root(&self, public_url: &str) -> String {
        match self.host {
            Some(host) => host.origin.trim_end_matches('/').to_owned(),
            None => installation_root(public_url, self.slug),
        }
    }
}

/// Where every address of the tenant `slug` starts at the installation's
/// address.
pub(crate) fn installation_root(public_url: &str, slug: &str) -> String {
    format!("{}/tenants/{slug}", public_url.trim_end_matches('/'))
}

/// The page a provider sends people back to, under `root`.
#[must_use]
pub fn callback_address_under(root: &str, alias: &str) -> String {
    format!("{root}/account/providers/{alias}/callback")
}

/// The address Apple posts its answer to, under `root`.
#[must_use]
pub fn form_post_address_under(root: &str, alias: &str) -> String {
    format!("{root}/interaction/sign-in/providers/{alias}/form-post")
}

/// Where one SAML provider posts its responses, under `root`.
#[must_use]
pub fn saml_assertion_consumer_address_under(root: &str, alias: &str) -> String {
    format!("{root}/interaction/sign-in/providers/{alias}/saml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installations_address_names_the_tenant_in_its_path() {
        let at = SignInAddress::installation("acme");
        assert_eq!(at.host_name(), None);
        let root = at.root("https://auth.example.com/");
        assert_eq!(root, "https://auth.example.com/tenants/acme");
        assert_eq!(
            callback_address_under(&root, "corp"),
            "https://auth.example.com/tenants/acme/account/providers/corp/callback"
        );
    }

    #[test]
    fn a_tenants_host_names_the_tenant_by_its_host() {
        let at = SignInAddress {
            slug: "acme",
            host: Some(HostAddress {
                name: "login.acme.example",
                origin: "https://login.acme.example:8443",
            }),
        };
        assert_eq!(at.host_name(), Some("login.acme.example"));
        let root = at.root("https://auth.example.com");
        assert_eq!(root, "https://login.acme.example:8443");
        assert_eq!(
            form_post_address_under(&root, "apple"),
            "https://login.acme.example:8443/interaction/sign-in/providers/apple/form-post"
        );
        assert_eq!(
            saml_assertion_consumer_address_under(&root, "corp"),
            "https://login.acme.example:8443/interaction/sign-in/providers/corp/saml"
        );
    }
}
