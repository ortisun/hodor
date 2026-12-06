//! A tenant's own host, from the command line: `hodor-cli tenant host` and
//! `tenant hosts`. Specified in `docs/architecture/contexts/tenant.md`,
//! "Command-line tool", and Decision 0131.

use hodor_adapters_postgres::{
    Database, PgDomainStore, PgHostDirectory, PgHostStore, PgTenantDirectory,
};
use hodor_kernel::{Caller, DomainError, SystemClock, TenantContext};
use hodor_tenant::api::{HostOffer, HostPorts, HostService, ListedHost};
use std::sync::Arc;

/// The use cases of hosts, under what the installation offers.
pub(crate) fn service(database: &Database, offer: HostOffer) -> HostService {
    HostService::new(HostPorts {
        units_of_work: Arc::new(database.clone()),
        store: Arc::new(PgHostStore),
        domains: Arc::new(PgDomainStore),
        hosts: Arc::new(PgHostDirectory::new(database.clone())),
        directory: Arc::new(PgTenantDirectory::new(database.clone())),
        clock: Arc::new(SystemClock),
        offer,
    })
}

/// What `tenant host` does.
pub(crate) enum Asked<'a> {
    /// Print the host.
    Read,
    /// Make the verified domain of this name the host.
    Make(&'a str),
    /// Remove the host.
    Remove,
}

/// `tenant host`: `<slug> host <name> issuer <issuer>`, `<slug> host
/// removed`, or `<slug> host none`.
pub(crate) async fn host(
    hosts: &HostService,
    domains: &hodor_tenant::api::DomainService,
    tenant: &TenantContext,
    slug: &str,
    asked: Asked<'_>,
    caller: Caller,
) -> Result<String, DomainError> {
    let read = match asked {
        Asked::Read => hosts.get(tenant).await?,
        Asked::Make(name) => {
            let domain = domains.find(tenant, name).await?;
            hosts.set(tenant, domain.id(), caller).await?
        }
        Asked::Remove => {
            hosts.remove(tenant, caller).await?;
            return Ok(format!("{slug} host removed"));
        }
    };
    Ok(match read.host.zip(read.issuer) {
        Some((host, issuer)) => format!("{slug} host {} issuer {issuer}", host.name()),
        None => format!("{slug} host none"),
    })
}

/// `tenant hosts`: one line a host, `<name> <slug> <status of the tenant>`.
pub(crate) fn lines(listed: &[ListedHost]) -> String {
    listed
        .iter()
        .map(|host| {
            format!(
                "{} {} {}",
                host.name,
                host.tenant.slug,
                host.tenant.status.as_str()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
