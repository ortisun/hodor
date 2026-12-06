//! The verified domains of a tenant, from the command line:
//! `hodor-cli tenant domains`, `claim-domain`, `verify-domain` and
//! `release-domain`. Specified in `docs/architecture/contexts/tenant.md`,
//! "Command-line tool", and Decision 0123.

use hodor_adapters_crypto::OsRandom;
use hodor_adapters_dns::{DnsResolver, Transport, parse_resolvers};
use hodor_adapters_postgres::{Database, PgDomainHolders, PgDomainStore};
use hodor_kernel::{DomainError, SystemClock};
use hodor_tenant::api::{DomainPorts, DomainResolver, DomainService, TenantDomain, TxtAnswer};
use std::error::Error;
use std::sync::Arc;

/// The code of a check that did not find the record: the command prints
/// the domain's line and exits with a non-zero status.
pub(crate) const NOT_VERIFIED: &str = "tenant.domain_not_verified";

/// Answers every lookup as failed: the commands that do not verify look
/// nothing up, so they need no resolver.
struct NoLookups;

#[async_trait::async_trait]
impl DomainResolver for NoLookups {
    async fn txt(&self, _name: &str) -> TxtAnswer {
        TxtAnswer::Failed
    }
}

/// The use cases of domains; `resolvers`, the value of
/// `HODOR_DNS_RESOLVERS`, only for the command that looks records up.
pub(crate) fn service(
    database: &Database,
    resolvers: Option<&str>,
) -> Result<DomainService, Box<dyn Error>> {
    let resolver: Arc<dyn DomainResolver> = match resolvers {
        Some(resolvers) => Arc::new(DnsResolver::new(
            &parse_resolvers(resolvers)?,
            Transport::UdpThenTcp,
        )?),
        None => Arc::new(NoLookups),
    };
    Ok(DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.clone())),
        hosts: Arc::new(hodor_adapters_postgres::PgHostStore),
        resolver,
        random: Arc::new(OsRandom),
        clock: Arc::new(SystemClock),
    }))
}

/// `<id> <name> <status> <outcome of the last check or -> <next check or ->`.
pub(crate) fn line(domain: &TenantDomain) -> String {
    let state = domain.snapshot();
    let outcome = state.check_outcome.map_or("-", |outcome| outcome.as_str());
    let next = state
        .next_check_at
        .map_or_else(|| "-".to_owned(), crate::written);
    format!(
        "{} {} {} {outcome} {next}",
        domain.id(),
        domain.name(),
        domain.status().as_str()
    )
}

/// `<id> <name> unverified`, then the record to publish.
pub(crate) fn claimed(domain: &TenantDomain) -> String {
    format!(
        "{} {} {}\n{} TXT {}",
        domain.id(),
        domain.name(),
        domain.status().as_str(),
        domain.record_name(),
        domain.record_value()
    )
}

/// `<name> <status> <outcome>`, or, unless the record was found, the same
/// line as the message of [`NOT_VERIFIED`].
pub(crate) fn checked(domain: &TenantDomain) -> Result<String, DomainError> {
    let outcome = domain
        .snapshot()
        .check_outcome
        .map_or("-", |outcome| outcome.as_str());
    let line = format!("{} {} {outcome}", domain.name(), domain.status().as_str());
    if outcome == "found" {
        Ok(line)
    } else {
        Err(DomainError::conflict(NOT_VERIFIED, line))
    }
}
