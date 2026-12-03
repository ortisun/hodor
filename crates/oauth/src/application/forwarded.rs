//! Authenticating a client by the identity a trusted proxy forwarded:
//! `tls_client_auth`, `spiffe_x509` and `linkerd_identity`.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "An identity
//! forwarded by a proxy", and Decision 0056.

use crate::application::client_keys::keys_of;
use crate::application::token::TokenService;
use crate::domain::client::{AuthenticationMethod, Client};
use crate::domain::forwarded::{
    CertificateNames, ForwardedIdentity, WorkloadIdentity, names_match,
};
use hodor_kernel::{DomainError, TenantContext, Timestamp};
use hodor_keys::api::{SvidKind, TrustSource};

impl TokenService {
    /// Checks the identity a trusted proxy forwarded with the request of
    /// `client`, a client of a forwarded identity, against the tenant's
    /// trust domain of the client's identity.
    ///
    /// # Errors
    ///
    /// The outer error is a failure of storage; the inner one the reason
    /// the client is refused, for Hodor's log.
    pub(crate) async fn check_forwarded(
        &self,
        tenant: &TenantContext,
        client: &Client,
        forwarded: Option<&ForwardedIdentity>,
        now: Timestamp,
    ) -> Result<Result<(), &'static str>, DomainError> {
        let settings = &client.snapshot().settings;
        let method = settings.authentication_method;
        if method == AuthenticationMethod::SelfSignedTlsClientAuth
            || settings.certificate_subject.is_some()
        {
            return self
                .check_own_certificate(tenant, client, forwarded, now)
                .await;
        }
        let (Some(trust_domains), Some(certificates)) = (&self.trust_domains, &self.certificates)
        else {
            return Ok(Err("this server checks no forwarded identity"));
        };
        let Some(forwarded) = forwarded else {
            return Ok(Err("no identity was forwarded by a trusted proxy"));
        };
        let Some(identity) = settings.workload_identity() else {
            return Ok(Err("the client is bound to no identity"));
        };
        let takes_certificate = matches!(
            method,
            AuthenticationMethod::TlsClientAuth | AuthenticationMethod::SpiffeX509
        );
        let fits = match forwarded {
            ForwardedIdentity::Certificate { .. } | ForwardedIdentity::Names { .. } => {
                takes_certificate
            }
            ForwardedIdentity::Linkerd(_) => method == AuthenticationMethod::LinkerdIdentity,
        };
        if !fits {
            return Ok(Err(
                "the forwarded identity is not of the kind the method takes",
            ));
        }
        let Some(trust_domain) = trust_domains
            .find_by_name(tenant, identity.trust_domain())
            .await?
        else {
            return Ok(Err(
                "the trust domain of the client's identity is not trusted",
            ));
        };
        let checked_by_mesh = trust_domain.source() == TrustSource::Mesh;
        // The keys of the intermediates the tenant's authority signed and
        // an administrator withdrew: read at every request, so that a
        // withdrawal holds from the next one.
        let withdrawn = match forwarded {
            ForwardedIdentity::Certificate { .. } if trust_domain.bundle().is_some() => {
                trust_domains.withdrawn_keys(tenant).await?
            }
            _ => Vec::new(),
        };
        let verdict = match forwarded {
            ForwardedIdentity::Linkerd(asserted) => match identity {
                WorkloadIdentity::Linkerd(bound) if bound.as_str() == asserted => {
                    if checked_by_mesh {
                        Ok(())
                    } else {
                        Err(
                            "a Linkerd identity is believed only for a trust domain checked by \
                             the mesh",
                        )
                    }
                }
                _ => Err("the forwarded Linkerd identity is not the client's"),
            },
            ForwardedIdentity::Names {
                uris, dns_names, ..
            } => {
                let names = CertificateNames {
                    uris: uris.clone(),
                    dns_names: dns_names.clone(),
                };
                let believed = if checked_by_mesh {
                    Ok(())
                } else {
                    Err(
                        "names without a certificate are believed only for a trust domain \
                         checked by the mesh",
                    )
                };
                names_match(method, &identity, &names).and(believed)
            }
            ForwardedIdentity::Certificate { certificate, chain } => {
                match certificates.names(certificate) {
                    None => Err("the forwarded certificate does not read"),
                    Some(names) => names_match(method, &identity, &names).and_then(|()| {
                        match trust_domain.bundle() {
                            // The mesh checked it, and there is no bundle
                            // to check it against.
                            None if checked_by_mesh => Ok(()),
                            None => Err("the trust domain has no bundle"),
                            Some(bundle) => {
                                let authorities: Vec<&str> = bundle
                                    .keys()
                                    .iter()
                                    .filter(|key| key.kind == SvidKind::X509)
                                    .map(|key| key.jwk.as_str())
                                    .collect();
                                if certificates.chains_to(
                                    certificate,
                                    chain,
                                    &authorities,
                                    &withdrawn,
                                    now,
                                ) {
                                    Ok(())
                                } else {
                                    Err("the certificate does not chain to the trust domain's \
                                         bundle")
                                }
                            }
                        }
                    }),
                }
            }
        };
        Ok(verdict)
    }

    /// Checks the certificate a trusted proxy forwarded for `client`, a
    /// client that is not a workload: against the tenant's authorities
    /// for client certificates and the client's subject value, for
    /// `tls_client_auth`, or against the client's keys, for
    /// `self_signed_tls_client_auth`. See
    /// `docs/architecture/contexts/oauth.md`, "A certificate of the
    /// tenant's authorities, or of the client's keys".
    async fn check_own_certificate(
        &self,
        tenant: &TenantContext,
        client: &Client,
        forwarded: Option<&ForwardedIdentity>,
        now: Timestamp,
    ) -> Result<Result<(), &'static str>, DomainError> {
        let settings = &client.snapshot().settings;
        let Some(certificates) = &self.certificates else {
            return Ok(Err("this server checks no forwarded certificate"));
        };
        let Some(forwarded) = forwarded else {
            return Ok(Err("no identity was forwarded by a trusted proxy"));
        };
        let ForwardedIdentity::Certificate { certificate, chain } = forwarded else {
            return Ok(Err(
                "a client that is not a workload is authenticated by a forwarded certificate, \
                 never by names alone",
            ));
        };
        if let Some(subject) = &settings.certificate_subject {
            let Some(store) = &self.client_certificate_authorities else {
                return Ok(Err(
                    "this server keeps no authorities for client certificates",
                ));
            };
            let authorities: Vec<Vec<u8>> = {
                let mut uow = self.ports.units_of_work.begin(tenant).await?;
                store
                    .list(uow.as_mut())
                    .await?
                    .into_iter()
                    .map(|authority| authority.certificate.der)
                    .collect()
            };
            if authorities.is_empty() {
                return Ok(Err("the tenant has no authority for client certificates"));
            }
            if !certificates.issued_by(certificate, chain, &authorities, now) {
                return Ok(Err(
                    "the certificate has no path to an authority of the tenant for client \
                     certificates",
                ));
            }
            return Ok(match certificates.details(certificate) {
                None => Err("the forwarded certificate does not read"),
                Some(details) if subject.matches(&details) => Ok(()),
                Some(_) => Err("the certificate does not hold the client's subject value"),
            });
        }
        let keys = keys_of(self.client_keys.as_ref(), tenant, client, None).await;
        Ok(
            if keys
                .iter()
                .any(|key| certificates.holds_key(certificate, &key.jwk, now))
            {
                Ok(())
            } else {
                Err("the certificate is outside its validity or holds none of the client's keys")
            },
        )
    }
}
