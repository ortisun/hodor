//! DNS adapter: looks up the TXT records of verified domains through the
//! resolvers the operator names, and no other.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "The resolver", and
//! Decision 0123. The resolver asks for the fully qualified name, so no
//! search domain is added; reads no hosts file; keeps no answer, so a
//! record removed is seen at the next check; asks over UDP and falls back
//! to TCP when an answer is truncated; and gives up after
//! [`LOOKUP_TIME_LIMIT`]. It does not validate DNSSEC: Hickory DNS is built
//! without it.

use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::{Resolver, TokioResolver};
use hodor_tenant::api::{DomainResolver, LOOKUP_TIME_LIMIT, TxtAnswer};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// The port DNS servers answer on, unless the operator says another.
const DNS_PORT: u16 = 53;

/// How long one server has to answer one query: the time limit, shared by
/// the attempts.
const QUERY_TIMEOUT: Duration = Duration::from_secs(4);

/// The resolvers named in `HODOR_DNS_RESOLVERS` do not read.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("HODOR_DNS_RESOLVERS: `{0}` is not an IP address with an optional port")]
pub struct ResolversInvalid(String);

/// The host's resolver configuration could not be read.
#[derive(Debug, thiserror::Error)]
#[error("the host's DNS configuration could not be read: {0}")]
pub struct HostConfigurationUnreadable(String);

/// Reads `HODOR_DNS_RESOLVERS`: IP addresses, each with an optional port,
/// separated by commas, such as `10.0.0.2,10.0.0.3:5353` or
/// `[2001:db8::53]:5353`. Empty, or only spaces: no server, so the host's
/// own configuration is used.
///
/// # Errors
///
/// [`ResolversInvalid`] naming the first entry that does not read.
pub fn parse_resolvers(value: &str) -> Result<Vec<SocketAddr>, ResolversInvalid> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<SocketAddr>()
                .or_else(|_| {
                    entry
                        .parse::<IpAddr>()
                        .map(|ip| SocketAddr::new(ip, DNS_PORT))
                })
                .map_err(|_| ResolversInvalid(entry.to_owned()))
        })
        .collect()
}

/// How the resolver reaches its servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// UDP, and TCP on the same port when an answer is truncated: what
    /// Hodor uses.
    UdpThenTcp,
    /// TCP alone, for a server whose UDP port is not reachable, such as
    /// one in a container of a test.
    TcpOnly,
}

/// [`DomainResolver`] over Hickory DNS's stub resolver.
#[derive(Clone)]
pub struct DnsResolver {
    resolver: TokioResolver,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver").finish_non_exhaustive()
    }
}

fn options(mut options: ResolverOpts) -> ResolverOpts {
    options.ndots = 0;
    options.use_hosts_file = ResolveHosts::Never;
    options.cache_size = 0;
    options.timeout = QUERY_TIMEOUT;
    options.attempts = 1;
    options.try_tcp_on_error = false;
    options.recursion_desired = true;
    options.preserve_intermediates = true;
    options
}

impl DnsResolver {
    /// Asks `servers`, in turn, over `transport`; when `servers` is empty,
    /// the servers of the host's own configuration, `/etc/resolv.conf`, over
    /// UDP and then TCP, with its search domains and options set aside.
    ///
    /// # Errors
    ///
    /// [`HostConfigurationUnreadable`] when `servers` is empty and the
    /// host's configuration cannot be read or names no server.
    pub fn new(
        servers: &[SocketAddr],
        transport: Transport,
    ) -> Result<Self, HostConfigurationUnreadable> {
        let provider = TokioRuntimeProvider::default();
        let name_servers: Vec<NameServerConfig> = if servers.is_empty() {
            let (host, _) = hickory_resolver::system_conf::read_system_conf()
                .map_err(|error| HostConfigurationUnreadable(error.to_string()))?;
            host.name_servers().to_vec()
        } else {
            servers
                .iter()
                .map(|server| {
                    let connection = |mut config: ConnectionConfig| {
                        config.port = server.port();
                        config
                    };
                    let connections = match transport {
                        Transport::UdpThenTcp => vec![
                            connection(ConnectionConfig::udp()),
                            connection(ConnectionConfig::tcp()),
                        ],
                        Transport::TcpOnly => vec![connection(ConnectionConfig::tcp())],
                    };
                    NameServerConfig::new(server.ip(), true, connections)
                })
                .collect()
        };
        if name_servers.is_empty() {
            return Err(HostConfigurationUnreadable(
                "it names no DNS server".to_owned(),
            ));
        }
        let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);
        let resolver = Resolver::builder_with_config(config, provider)
            .with_options(options(ResolverOpts::default()))
            .build()
            .map_err(|error| HostConfigurationUnreadable(error.to_string()))?;
        Ok(Self { resolver })
    }

    async fn ask(&self, name: &str) -> TxtAnswer {
        // The final dot makes the name fully qualified: no search domain is
        // added, whatever the host's configuration says.
        let qualified = format!("{}.", name.trim_end_matches('.'));
        match self
            .resolver
            .lookup(qualified.as_str(), RecordType::TXT)
            .await
        {
            Ok(lookup) => {
                let records: Vec<String> = lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::TXT(txt) => Some(
                            txt.txt_data
                                .iter()
                                .map(|part| String::from_utf8_lossy(part))
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect();
                if records.is_empty() {
                    TxtAnswer::NoRecords
                } else {
                    TxtAnswer::Records(records)
                }
            }
            Err(error) if error.is_no_records_found() => TxtAnswer::NoRecords,
            Err(error) => {
                // The worker tells failed lookups once a pass, as the
                // resolver's failure when several tenants' fail together.
                tracing::debug!(error = %error, name = %qualified, "a lookup of a verified domain's record failed");
                TxtAnswer::Failed
            }
        }
    }
}

#[async_trait::async_trait]
impl DomainResolver for DnsResolver {
    async fn txt(&self, name: &str) -> TxtAnswer {
        tokio::time::timeout(LOOKUP_TIME_LIMIT, self.ask(name))
            .await
            .unwrap_or(TxtAnswer::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolvers_read_as_addresses_with_an_optional_port() {
        assert_eq!(parse_resolvers(""), Ok(Vec::new()));
        assert_eq!(parse_resolvers(" , "), Ok(Vec::new()));
        assert_eq!(
            parse_resolvers("10.0.0.2, 10.0.0.3:5353,2001:db8::53,[2001:db8::54]:5353"),
            Ok(vec![
                "10.0.0.2:53".parse().expect("address"),
                "10.0.0.3:5353".parse().expect("address"),
                "[2001:db8::53]:53".parse().expect("address"),
                "[2001:db8::54]:5353".parse().expect("address"),
            ])
        );
        for invalid in [
            "dns.example.com",
            "10.0.0.2:dns",
            "10.0.0.256",
            "10.0.0.2:70000",
        ] {
            assert_eq!(
                parse_resolvers(&format!("10.0.0.1,{invalid}")),
                Err(ResolversInvalid(invalid.to_owned()))
            );
        }
    }

    #[test]
    fn the_resolver_asks_nothing_of_the_hosts_file_or_its_cache() {
        let options = options(ResolverOpts::default());
        assert_eq!(options.ndots, 0);
        assert_eq!(options.use_hosts_file, ResolveHosts::Never);
        assert_eq!(options.cache_size, 0);
        assert!(options.timeout < LOOKUP_TIME_LIMIT);
    }
}
