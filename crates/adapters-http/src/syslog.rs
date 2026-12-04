//! Syslog over TLS, the transport of the audit streams of the format
//! `syslog`, with the rules of the guarded client.
//!
//! See `docs/architecture/contexts/webhooks.md`, "Audit streams", and
//! Decision 0121.

use crate::address::is_public;
use crate::client::{OutboundPolicy, failure, url_invalid};
use hodor_kernel::{DomainError, ErrorKind};
use hodor_webhooks::api::{MAX_CERTIFICATE_AUTHORITY_CERTIFICATES, SyslogSender};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// The longest wait, after the notice that ends TLS, for the receiver to
/// close its side.
const CLOSING_WAIT: Duration = Duration::from_secs(5);

fn forbidden() -> DomainError {
    failure(
        ErrorKind::Forbidden,
        "http.destination_forbidden",
        "the address may not be called",
    )
}

fn unreachable() -> DomainError {
    failure(
        ErrorKind::Unavailable,
        "http.unreachable",
        "the address did not answer",
    )
}

fn timed_out() -> DomainError {
    failure(
        ErrorKind::Unavailable,
        "http.timed_out",
        "the address did not answer in time",
    )
}

fn certificate_authority_invalid() -> DomainError {
    DomainError::invalid(
        "webhooks.audit_stream_certificate_authority_invalid",
        "the certificate authority is not one to four certificates in PEM",
    )
}

/// `host:port`, the host a name, an IPv4 address, or an IPv6 address in
/// brackets.
fn split(address: &str) -> Result<(&str, u16), DomainError> {
    let (host, port) = address.rsplit_once(':').ok_or_else(url_invalid)?;
    let port: u16 = port.parse().map_err(|_| url_invalid())?;
    let host = host.strip_prefix('[').map_or(Ok(host), |inner| {
        inner.strip_suffix(']').ok_or_else(url_invalid)
    })?;
    let printable = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if port == 0 || host.is_empty() || !printable {
        return Err(url_invalid());
    }
    Ok((host, port))
}

/// The roots a receiver's certificate is checked against: the stream's
/// own certificate authority, read as one to four certificates in PEM.
fn roots_of(certificate_authority: &str) -> Result<RootCertStore, DomainError> {
    let certificates = CertificateDer::pem_slice_iter(certificate_authority.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| certificate_authority_invalid())?;
    if certificates.is_empty() || certificates.len() > MAX_CERTIFICATE_AUTHORITY_CERTIFICATES {
        return Err(certificate_authority_invalid());
    }
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| certificate_authority_invalid())?;
    }
    Ok(roots)
}

/// The [`SyslogSender`] of the audit streams: connects only where the
/// guarded client would, checks the receiver's certificate against the
/// operating system's roots or the stream's own certificate authority,
/// writes the frames and closes the connection cleanly.
#[derive(Clone)]
pub struct TlsSyslogSender {
    policy: OutboundPolicy,
    system_roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for TlsSyslogSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsSyslogSender")
            .field("policy", &self.policy)
            .field("system_roots", &self.system_roots.len())
            .finish_non_exhaustive()
    }
}

impl TlsSyslogSender {
    /// Reads the operating system's roots once. A root that does not read
    /// is left out and logged; with none at all, only streams with their
    /// own certificate authority can connect.
    #[must_use]
    pub fn new(policy: OutboundPolicy) -> Self {
        let loaded = rustls_native_certs::load_native_certs();
        for error in &loaded.errors {
            tracing::warn!(%error, "a root certificate of the system could not be read");
        }
        let mut system_roots = RootCertStore::empty();
        let (added, ignored) = system_roots.add_parsable_certificates(loaded.certs);
        if ignored > 0 || added == 0 {
            tracing::warn!(
                added,
                ignored,
                "syslog receivers are checked against the system's roots that could be read"
            );
        }
        Self {
            policy,
            system_roots: Arc::new(system_roots),
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        }
    }

    /// Whether `host:port` is one of the development hosts, exactly.
    fn is_development(&self, host: &str, port: u16) -> bool {
        let named = format!("{host}:{port}");
        self.policy
            .development_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&named))
    }

    /// The addresses `host:port` may be connected to: all public, or a
    /// development host's, whatever they are.
    async fn destinations(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DomainError> {
        let development = self.is_development(host, port);
        if let Ok(literal) = host.parse::<IpAddr>() {
            if !development && !is_public(literal) {
                tracing::warn!("syslog receiver refused: the address is not public");
                return Err(forbidden());
            }
            return Ok(vec![SocketAddr::new(literal, port)]);
        }
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| unreachable())?
            .collect();
        if found.is_empty() {
            return Err(unreachable());
        }
        if !development && found.iter().any(|address| !is_public(address.ip())) {
            tracing::warn!(
                host,
                "syslog receiver refused: the name does not resolve to public addresses only"
            );
            return Err(forbidden());
        }
        Ok(found)
    }

    fn config(&self, certificate_authority: Option<&str>) -> Result<ClientConfig, DomainError> {
        let roots = match certificate_authority {
            Some(authority) => Arc::new(roots_of(authority)?),
            None => Arc::clone(&self.system_roots),
        };
        Ok(
            ClientConfig::builder_with_provider(Arc::clone(&self.provider))
                .with_safe_default_protocol_versions()
                .map_err(|error| {
                    DomainError::internal(
                        "http.client_unavailable",
                        "syslog over TLS cannot be set up",
                    )
                    .with_detail(error.to_string())
                })?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    async fn deliver(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
        frames: &[Vec<u8>],
    ) -> Result<TlsStream<TcpStream>, DomainError> {
        let (host, port) = split(address)?;
        let config = self.config(certificate_authority)?;
        let server_name = ServerName::try_from(host.to_owned()).map_err(|_| url_invalid())?;
        // The connection goes to the addresses just checked.
        let destinations = self.destinations(host, port).await?;
        let connection = tokio::time::timeout(
            self.policy.connect_timeout,
            TcpStream::connect(destinations.as_slice()),
        )
        .await
        .map_err(|_| timed_out())?
        .map_err(|error| {
            tracing::warn!(kind = ?error.kind(), "a syslog receiver could not be connected to");
            unreachable()
        })?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(server_name, connection)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "a syslog receiver's TLS was refused");
                unreachable()
            })?;
        let written = async {
            for frame in frames {
                tls.write_all(frame).await?;
            }
            tls.flush().await?;
            // Closing sends the notice that ends TLS: the receiver knows
            // that nothing was cut short.
            tls.shutdown().await
        };
        written.await.map_err(|error| {
            tracing::warn!(kind = ?error.kind(), "a syslog receiver stopped taking messages");
            unreachable()
        })?;
        Ok(tls)
    }
}

/// Reads what the receiver still sends, such as the session tickets of
/// TLS 1.3, until it closes its side or `until`. Closing a connection with
/// some of it unread makes this machine reset the connection, and a reset
/// can throw away the messages the receiver has not read yet.
async fn closed_by_the_receiver(tls: &mut TlsStream<TcpStream>, until: Instant) {
    let mut rest = [0_u8; 4096];
    let drained = async {
        while let Ok(read) = tls.read(&mut rest).await {
            if read == 0 {
                break;
            }
        }
    };
    // A receiver that keeps its side open got every message all the same:
    // the wait ends, and the connection closes.
    let _ = tokio::time::timeout_at(until, drained).await;
}

#[async_trait::async_trait]
impl SyslogSender for TlsSyslogSender {
    async fn check(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
    ) -> Result<(), DomainError> {
        let (host, port) = split(address)?;
        if let Some(authority) = certificate_authority {
            roots_of(authority)?;
        }
        self.destinations(host, port).await.map(|_| ())
    }

    async fn send(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
        frames: &[Vec<u8>],
        time_limit: Duration,
    ) -> Result<(), DomainError> {
        let started = Instant::now();
        let mut tls = tokio::time::timeout(
            time_limit,
            self.deliver(address, certificate_authority, frames),
        )
        .await
        .map_err(|_| timed_out())??;
        // The messages are written and the notice that ends TLS sent: the
        // wait for the receiver's close stays within the time limit.
        closed_by_the_receiver(
            &mut tls,
            (started + time_limit).min(Instant::now() + CLOSING_WAIT),
        )
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_a_host_and_a_port() {
        assert_eq!(
            split("siem.example.com:6514").expect("read"),
            ("siem.example.com", 6514)
        );
        assert_eq!(
            split("[2001:db8::1]:6514").expect("read"),
            ("2001:db8::1", 6514)
        );
        assert_eq!(split("192.0.2.1:514").expect("read"), ("192.0.2.1", 514));
        for refused in [
            "siem.example.com",
            "siem.example.com:0",
            "siem.example.com:65536",
            ":6514",
            "[2001:db8::1:6514",
            "siem example:6514",
            "siem/example:6514",
        ] {
            assert_eq!(
                split(refused).expect_err(refused).code(),
                "http.url_invalid",
                "{refused}"
            );
        }
    }

    #[test]
    fn a_certificate_authority_that_does_not_read_is_refused() {
        for refused in [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            assert_eq!(
                roots_of(refused).expect_err(refused).code(),
                "webhooks.audit_stream_certificate_authority_invalid"
            );
        }
    }
}
