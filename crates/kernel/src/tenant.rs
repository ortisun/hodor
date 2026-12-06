//! The tenant a piece of work runs under.

use crate::id::TenantId;

/// Proof that the current work is scoped to one tenant.
///
/// Every port method that touches tenant data takes a `&TenantContext`, so
/// tenant-scoped data cannot be reached without one.
///
/// A context is created by [`TenantContext::assume`]. Only three places may
/// call it: the HTTP tenant resolver, the worker's job loader and tests. The
/// tenant is never taken from a request body, header or query parameter. See
/// `docs/architecture/multi-tenancy.md`.
///
/// A request's context also says which address of the tenant it reached:
/// the tenant's own host, or `None` for the installation's address. What a
/// client or a browser carries records it and is good only there
/// (Decision 0131).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantContext {
    tenant_id: TenantId,
    host: Option<String>,
}

impl TenantContext {
    /// Asserts that the caller has established which tenant this work
    /// belongs to. The name is deliberately conspicuous: every call site is
    /// a place where tenant isolation is decided.
    #[must_use]
    pub const fn assume(tenant_id: TenantId) -> Self {
        Self {
            tenant_id,
            host: None,
        }
    }

    /// The same context, for work that reached the tenant at `host`, its
    /// own host, or at the installation's address for `None`. Only the HTTP
    /// tenant resolver says so.
    #[must_use]
    pub fn at_host(self, host: Option<String>) -> Self {
        Self { host, ..self }
    }

    /// The tenant this work is scoped to.
    #[must_use]
    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// The tenant's host the work reached, or `None` for the
    /// installation's address and for work no request started.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_carries_its_tenant() {
        let tenant_id = TenantId::generate();
        assert_eq!(TenantContext::assume(tenant_id).tenant_id(), tenant_id);
    }

    #[test]
    fn a_context_says_which_address_it_reached() {
        let tenant_id = TenantId::generate();
        let installation = TenantContext::assume(tenant_id);
        assert_eq!(installation.host(), None);
        let hosted = installation
            .clone()
            .at_host(Some("login.example.com".to_owned()));
        assert_eq!(hosted.tenant_id(), tenant_id);
        assert_eq!(hosted.host(), Some("login.example.com"));
        assert_ne!(hosted, installation);
    }

    #[test]
    fn contexts_of_different_tenants_differ() {
        let a = TenantContext::assume(TenantId::generate());
        let b = TenantContext::assume(TenantId::generate());
        assert_ne!(a, b);
    }
}

/// What in-memory stores use to bind what they keep to the address it was
/// made at, as the database does with its `host` column.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::TenantContext;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// The host each row was made at, by the row's key: `None` for the
    /// installation's address.
    #[derive(Debug)]
    pub struct RowHosts<K> {
        hosts: Arc<Mutex<BTreeMap<K, Option<String>>>>,
    }

    impl<K> Clone for RowHosts<K> {
        fn clone(&self) -> Self {
            Self {
                hosts: Arc::clone(&self.hosts),
            }
        }
    }

    impl<K> Default for RowHosts<K> {
        fn default() -> Self {
            Self {
                hosts: Arc::default(),
            }
        }
    }

    impl<K: Ord> RowHosts<K> {
        /// Records that the row `key` was made at the host of `tenant`.
        pub fn record(&self, key: K, tenant: &TenantContext) {
            self.hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, tenant.host().map(str::to_owned));
        }

        /// Whether the row `key` was made at the host of `tenant`; a row
        /// never recorded was made at the installation's address.
        #[must_use]
        pub fn same(&self, key: &K, tenant: &TenantContext) -> bool {
            self.hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .map_or(tenant.host().is_none(), |host| {
                    host.as_deref() == tenant.host()
                })
        }

        /// The host the row `key` was made at.
        #[must_use]
        pub fn of(&self, key: &K) -> Option<String> {
            self.hosts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .cloned()
                .flatten()
        }
    }
}
