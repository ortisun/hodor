//! Where a sample link of a preview points.
//!
//! The links of a real message are written by the context that asks for
//! it, from the address the person was at, and an invitation from the
//! tenant's host when it has one (Decision 0131). A preview's sample links
//! follow the same rule from the address the administrator is at: the
//! tenant's base on the installation's address,
//! `https://login.example.com/tenants/acme`, or the tenant's own host.

use crate::domain::template::Template;

/// The address a link in a message starts from, without a final slash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkBase(String);

impl LinkBase {
    /// The tenant's base on the installation's address: its public URL,
    /// then `/tenants/{slug}`.
    #[must_use]
    pub fn installation(public_url: &str, slug: &str) -> Self {
        Self(format!(
            "{}/tenants/{slug}",
            public_url.trim_end_matches('/')
        ))
    }

    /// The base `address` a request reached, as the protocol layer writes
    /// it: the installation's `{public_url}/tenants/{slug}`, or a tenant's host's
    /// origin.
    #[must_use]
    pub fn at(address: impl Into<String>) -> Self {
        Self(address.into().trim_end_matches('/').to_owned())
    }

    /// The base as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The person's account page, or one of its pages, with a token in
    /// the fragment, which a browser never sends to a server.
    #[must_use]
    pub fn account_page(&self, page: Option<&str>, token: Option<&str>) -> String {
        let mut link = format!("{}/account", self.0);
        if let Some(page) = page {
            link.push('/');
            link.push_str(page);
        }
        if let Some(token) = token {
            link.push_str("#token=");
            link.push_str(token);
        }
        link
    }
}

impl Template {
    /// The page of the account a message's link opens, for those whose
    /// link carries a token; `None` for the account page itself.
    #[must_use]
    pub const fn account_page(self) -> Option<&'static str> {
        match self {
            Self::EmailVerification => Some("complete-registration"),
            Self::PasswordRecovery => Some("reset-password"),
            Self::EmailChangeVerification => Some("confirm-email"),
            Self::SignInLink => Some("sign-in-link"),
            Self::OrganizationInvitation => Some("accept-invitation"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_starts_from_the_tenants_base() {
        let base = LinkBase::installation("https://login.example.com/", "acme");
        assert_eq!(base.as_str(), "https://login.example.com/tenants/acme");
        assert_eq!(
            base.account_page(Some("reset-password"), Some("abc")),
            "https://login.example.com/tenants/acme/account/reset-password#token=abc"
        );
        assert_eq!(
            base.account_page(None, None),
            "https://login.example.com/tenants/acme/account"
        );
    }
}
