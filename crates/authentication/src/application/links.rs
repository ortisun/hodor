//! Where a link in a message starts: the address of the request that asked
//! for it, the installation's or the tenant's own host.
//!
//! See `docs/architecture/contexts/tenant.md`, "Pages, messages and
//! identity providers", and Decision 0131.

use hodor_kernel::TenantContext;

/// Where every address of the tenant `slug` starts at the address `tenant`
/// was reached at: `{public_url}/tenants/{slug}` on the installation's address,
/// the host's origin on the tenant's own host, answered at `host_port`.
pub(crate) fn address_of(
    public_url: &str,
    host_port: u16,
    tenant: &TenantContext,
    slug: &str,
) -> String {
    match tenant.host() {
        Some(host) => hodor_tenant::api::origin_of(host, host_port),
        None => format!("{}/tenants/{slug}", public_url.trim_end_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::TenantId;

    #[test]
    fn a_link_starts_at_the_address_the_request_reached() {
        let installation = TenantContext::assume(TenantId::generate());
        assert_eq!(
            address_of("https://id.example.com/", 443, &installation, "acme"),
            "https://id.example.com/tenants/acme"
        );
        let host = installation.at_host(Some("login.acme.example".to_owned()));
        assert_eq!(
            address_of("https://id.example.com", 443, &host, "acme"),
            "https://login.acme.example"
        );
        assert_eq!(
            address_of("https://id.example.com", 8443, &host, "acme"),
            "https://login.acme.example:8443"
        );
    }
}
