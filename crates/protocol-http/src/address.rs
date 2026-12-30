//! The address a request reached: the installation's, where a tenant is
//! named by `/tenants/{slug}`, or a tenant's own host, where it is named by the
//! host alone.
//!
//! The resolution of the tenant leaves it beside the `TenantContext`, and
//! every handler that writes an issuer, an address or a cookie reads it
//! there. See `docs/architecture/contexts/tenant.md`, "How a request finds
//! its tenant" and "Two issuers", and Decision 0131.

use std::borrow::Cow;

/// The address a request reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAddress {
    slug: String,
    host: Option<TenantHost>,
}

/// A tenant's own host, as a request reached it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TenantHost {
    /// The host's name, lowercased, without a port.
    name: String,
    /// `https://` and the name, with the port when it is not 443.
    origin: String,
}

/// What a cookie name starts with on the installation's address.
const SECURE_PREFIX: &str = "__Secure-";

/// What a cookie name starts with on a tenant's host.
const HOST_PREFIX: &str = "__Host-";

impl RequestAddress {
    /// The installation's address, where the tenant `slug` is named in the
    /// path.
    #[must_use]
    pub fn installation(slug: impl Into<String>) -> Self {
        Self {
            slug: slug.into(),
            host: None,
        }
    }

    /// The tenant `slug`'s own host `name`, whose origin is `origin`.
    #[must_use]
    pub fn tenant_host(
        slug: impl Into<String>,
        name: impl Into<String>,
        origin: impl Into<String>,
    ) -> Self {
        Self {
            slug: slug.into(),
            host: Some(TenantHost {
                name: name.into(),
                origin: origin.into(),
            }),
        }
    }

    /// The tenant's slug.
    #[must_use]
    pub fn slug(&self) -> &str {
        &self.slug
    }

    /// The tenant's host when the request reached it, or `None` on the
    /// installation's address: what is recorded with whatever the request
    /// makes, and compared with what it presents.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_ref().map(|host| host.name.as_str())
    }

    /// Whether the request reached a tenant's host.
    #[must_use]
    pub const fn is_tenant_host(&self) -> bool {
        self.host.is_some()
    }

    /// What every path of the tenant starts with at this address:
    /// `/tenants/{slug}` on the installation's, nothing on a tenant's host.
    #[must_use]
    pub fn base(&self) -> Cow<'_, str> {
        match &self.host {
            Some(_) => Cow::Borrowed(""),
            None => Cow::Owned(format!("/tenants/{}", self.slug)),
        }
    }

    /// The issuer of the request: `{public_url}/tenants/{slug}` on the
    /// installation's address, the host's origin on a tenant's host.
    #[must_use]
    pub fn issuer(&self, public_url: &str) -> String {
        match &self.host {
            Some(host) => host.origin.clone(),
            None => format!("{}/tenants/{}", public_url.trim_end_matches('/'), self.slug),
        }
    }

    /// The origin of the request: `public_url` on the installation's
    /// address, the host's on a tenant's host.
    #[must_use]
    pub fn origin(&self, public_url: &str) -> String {
        match &self.host {
            Some(host) => host.origin.clone(),
            None => public_url.trim_end_matches('/').to_owned(),
        }
    }

    /// The address of `path`, a path of the tenant without its base, such
    /// as `/oauth2/token`, at this address.
    #[must_use]
    pub fn url(&self, public_url: &str, path: &str) -> String {
        format!("{}{path}", self.issuer(public_url))
    }

    /// The address the request reached, from the path the router saw,
    /// which starts with `/tenants/{slug}` at both addresses: on a tenant's host
    /// the router is given the path under the tenant's slug.
    #[must_use]
    pub fn reached(&self, public_url: &str, routed_path: &str) -> String {
        let within = routed_path
            .strip_prefix(&format!("/tenants/{}", self.slug))
            .unwrap_or(routed_path);
        self.url(public_url, within)
    }

    /// The name of the cookie `name`, written with the `__Secure-` prefix:
    /// as it is on the installation's address, and with `__Host-` on a
    /// tenant's host.
    #[must_use]
    pub fn cookie_name<'a>(&self, name: &'a str) -> Cow<'a, str> {
        match (&self.host, name.strip_prefix(SECURE_PREFIX)) {
            (Some(_), Some(rest)) => Cow::Owned(format!("{HOST_PREFIX}{rest}")),
            _ => Cow::Borrowed(name),
        }
    }

    /// The address as the federation context reads it, for the addresses
    /// it gives a provider.
    #[must_use]
    pub fn sign_in_address(&self) -> hodor_federation::api::SignInAddress<'_> {
        hodor_federation::api::SignInAddress {
            slug: &self.slug,
            host: self
                .host
                .as_ref()
                .map(|host| hodor_federation::api::HostAddress {
                    name: &host.name,
                    origin: &host.origin,
                }),
        }
    }

    /// The path of the tenant's cookies, followed by `within`, such as
    /// `/interaction`: under `/tenants/{slug}` on the installation's address. A
    /// `__Host-` cookie has `Path=/` alone, so on a tenant's host it is
    /// always `/`.
    #[must_use]
    pub fn cookie_path(&self, within: &str) -> String {
        match &self.host {
            Some(_) => "/".to_owned(),
            None => format!("/tenants/{}{within}", self.slug),
        }
    }
}

/// Written as the base of the tenant's paths at this address, so that an
/// address of the pages is `format!("{address}/account/sign-in")`.
impl std::fmt::Display for RequestAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.base())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "https://hodor.example.net/";

    #[test]
    fn the_installations_address_names_the_tenant_in_its_path() {
        let address = RequestAddress::installation("acme");
        assert_eq!(address.host(), None);
        assert!(!address.is_tenant_host());
        assert_eq!(address.base(), "/tenants/acme");
        assert_eq!(format!("{address}/account"), "/tenants/acme/account");
        assert_eq!(
            address.issuer(PUBLIC),
            "https://hodor.example.net/tenants/acme"
        );
        assert_eq!(address.origin(PUBLIC), "https://hodor.example.net");
        assert_eq!(
            address.url(PUBLIC, "/oauth2/token"),
            "https://hodor.example.net/tenants/acme/oauth2/token"
        );
        assert_eq!(
            address.reached(PUBLIC, "/tenants/acme/oauth2/userinfo"),
            "https://hodor.example.net/tenants/acme/oauth2/userinfo"
        );
        assert_eq!(
            address.cookie_name("__Secure-hodor_session"),
            "__Secure-hodor_session"
        );
        assert_eq!(address.cookie_path(""), "/tenants/acme");
        assert_eq!(
            address.cookie_path("/interaction"),
            "/tenants/acme/interaction"
        );
    }

    #[test]
    fn a_tenants_host_names_the_tenant_by_the_host_alone() {
        let address =
            RequestAddress::tenant_host("acme", "login.example.com", "https://login.example.com");
        assert_eq!(address.host(), Some("login.example.com"));
        assert!(address.is_tenant_host());
        assert_eq!(address.base(), "");
        assert_eq!(format!("{address}/account"), "/account");
        assert_eq!(address.issuer(PUBLIC), "https://login.example.com");
        assert_eq!(address.origin(PUBLIC), "https://login.example.com");
        assert_eq!(
            address.url(PUBLIC, "/oauth2/token"),
            "https://login.example.com/oauth2/token"
        );
        assert_eq!(
            address.reached(PUBLIC, "/tenants/acme/oauth2/userinfo"),
            "https://login.example.com/oauth2/userinfo"
        );
        assert_eq!(
            address.cookie_name("__Secure-hodor_session"),
            "__Host-hodor_session"
        );
        assert_eq!(address.cookie_path(""), "/");
        assert_eq!(address.cookie_path("/interaction"), "/");
    }
}
