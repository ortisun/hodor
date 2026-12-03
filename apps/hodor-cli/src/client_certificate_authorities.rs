//! The commands for a tenant's authorities for client certificates.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The command-line
//! tool". The use cases are the OAuth context's own, so a certificate the
//! administration interface refuses is refused here with the same code.

use crate::{caller, existing};
use clap::Subcommand;
use hodor_adapters_crypto::X509CertificateCheck;
use hodor_adapters_postgres::{
    Database, PgClientCertificateAuthorityStore, PgTenantDirectory, PgTenantRepository,
};
use hodor_kernel::{DomainError, SystemClock, TenantContext};
use hodor_oauth::api::{
    ClientCertificateAuthority, ClientCertificateAuthorityId, ClientCertificateAuthorityPorts,
    ClientCertificateAuthorityService, MAX_AUTHORITY_CERTIFICATE_BYTES, authority_invalid,
};
use hodor_tenant::api::TenantService;
use std::io::Read as _;
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

#[derive(Subcommand)]
pub(crate) enum AuthorityCommand {
    /// Add an authority whose certificates may authenticate the tenant's
    /// clients of `tls_client_auth` with a subject value.
    Add {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// For the people who manage it, 1 to 200 characters.
        #[arg(long)]
        name: String,
        /// A file holding the authority's certificate in PEM; `-` reads it
        /// from the standard input.
        #[arg(long)]
        certificate: String,
    },
    /// List the tenant's authorities, oldest first.
    List {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Remove an authority: from the next request, no certificate it
    /// issued authenticates a client.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The authority's identifier.
        #[arg(long)]
        id: String,
    },
}

fn written(at: time::OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_else(|_| at.to_string())
}

/// Reads the certificate of `--certificate`, no more than a PEM of the
/// largest certificate may hold.
fn certificate_from(path: &str) -> Result<String, DomainError> {
    let unreadable = |error: std::io::Error| {
        authority_invalid(format!("the certificate file cannot be read: {error}"))
    };
    let limit = u64::try_from(MAX_AUTHORITY_CERTIFICATE_BYTES * 2).unwrap_or(u64::MAX);
    let mut text = String::new();
    if path == "-" {
        std::io::stdin()
            .take(limit)
            .read_to_string(&mut text)
            .map_err(unreadable)?;
    } else {
        std::fs::File::open(path)
            .map_err(unreadable)?
            .take(limit)
            .read_to_string(&mut text)
            .map_err(unreadable)?;
    }
    Ok(text)
}

fn line(authority: &ClientCertificateAuthority) -> String {
    let certificate = &authority.certificate;
    format!(
        "{}\t{}\t{}\t{}\t{}",
        authority.id,
        certificate.fingerprint,
        written(certificate.not_after),
        authority.name,
        certificate.subject
    )
}

/// Runs one command against the tenant it names.
pub(crate) async fn run(
    database: &Database,
    command: AuthorityCommand,
) -> Result<String, DomainError> {
    let slug = match &command {
        AuthorityCommand::Add { tenant, .. }
        | AuthorityCommand::List { tenant }
        | AuthorityCommand::Remove { tenant, .. } => tenant.clone(),
    };
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.clone())),
        clock.clone(),
    );
    let tenant = TenantContext::assume(existing(&tenants, &slug).await?.tenant_id);
    let service = ClientCertificateAuthorityService::new(ClientCertificateAuthorityPorts {
        units_of_work: units(),
        authorities: Arc::new(PgClientCertificateAuthorityStore),
        certificates: Arc::new(X509CertificateCheck),
        clock,
    });
    match command {
        AuthorityCommand::Add {
            name, certificate, ..
        } => {
            let certificate = certificate_from(&certificate)?;
            let authority = service.add(&tenant, &name, &certificate, caller()).await?;
            Ok(format!(
                "authority {}\nfingerprint {}",
                authority.id, authority.certificate.fingerprint
            ))
        }
        AuthorityCommand::List { .. } => Ok(service
            .list(&tenant)
            .await?
            .iter()
            .map(line)
            .collect::<Vec<_>>()
            .join("\n")),
        AuthorityCommand::Remove { id, .. } => {
            let id: ClientCertificateAuthorityId = id.parse().map_err(|_| {
                DomainError::not_found(
                    "oauth.client_certificate_authority_not_found",
                    "the tenant has no such authority for client certificates",
                )
            })?;
            service.remove(&tenant, id, caller()).await?;
            Ok(format!("removed {id}"))
        }
    }
}
