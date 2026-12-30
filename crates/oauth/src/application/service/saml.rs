//! Registration is separate from OAuth client credentials and grants.
use super::{ApplicationService, application_not_found};
use crate::domain::application::{ApplicationId, SamlClient, SamlClientId, SamlRelease};
use crate::domain::event::OauthEvent;
use hodor_kernel::{Caller, DomainError, TenantContext};

/// A service provider and its registration policy.
#[derive(Debug)]
pub struct RegisterSamlClient<'a> {
    pub entity: &'a str,
    pub consumer: &'a str,
    pub release: SamlRelease,
    pub signing_certificates: Vec<String>,
    pub single_logout_service: Option<String>,
    /// When set, every assertion must be encrypted to this RSA certificate.
    pub encryption_certificate: Option<String>,
}

/// One request, freshly parsed on both visits. A launch has no external consumer.
pub struct SamlSignOn<'a> {
    /// Check against the current pins under the same lock as replay protection.
    pub authenticate: &'a (dyn Fn(&[String]) -> bool + Sync),
    pub issuer: &'a str,
    pub consumer: Option<&'a str>,
    pub id: &'a str,
    pub passive: bool,
    pub email: bool,
    pub session: hodor_session::api::SessionId,
    /// Opaque browser state including a random nonce and all request fields.
    pub ticket: &'a str,
    /// None on the initial visit, then the explicit decision.
    pub answer: Option<bool>,
}

impl std::fmt::Debug for SamlSignOn<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlSignOn").finish_non_exhaustive()
    }
}

/// Only an approved request may proceed to signing.
#[derive(Debug)]
pub enum SamlAdmission {
    Ask {
        application: String,
        client: SamlClient,
    },
    Approved(SamlClient),
    Denied,
}

impl ApplicationService {
    /// Pin the destination and reserve a request once. Launches and third-party
    /// requests need an explicit decision, bound to the same session and app.
    ///
    /// # Errors
    /// Refuses disabled applications, mismatches, replay and passive prompts.
    pub async fn accept_saml_request(
        &self,
        tenant: &TenantContext,
        request: SamlSignOn<'_>,
        caller: Caller,
    ) -> Result<SamlAdmission, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let refused =
            || DomainError::invalid("oauth.saml_request_invalid", "the SAML request was refused");
        let client = self
            .applications
            .saml_by_entity(uow.as_mut(), request.issuer)
            .await?
            .ok_or_else(refused)?;
        let app = self
            .applications
            .get(uow.as_mut(), client.application_id)
            .await?
            .ok_or_else(refused)?;
        let ask = request.consumer.is_none() || !app.snapshot().settings.first_party;
        if !app.is_enabled()
            || client.destination(request.consumer).is_none()
            || (request.email && !client.release.email_name_id)
            || (ask && request.passive)
            || (request.consumer.is_some() && !(request.authenticate)(&client.signing_certificates))
        {
            return Err(refused());
        }
        let now = self.clock.now();
        let hash = self.digest.sha256(
            format!(
                "{}:{}:{}",
                request.session,
                app.snapshot().version,
                request.ticket
            )
            .as_bytes(),
        );
        let mut events = Vec::new();
        if let Some(approved) = request.answer {
            if !self
                .applications
                .take_saml_consent(uow.as_mut(), client.id, request.id, hash, now)
                .await?
            {
                return Err(refused());
            }
            events.push(OauthEvent::SamlConsentDecided {
                client_id: client.id,
                approved,
            });
        } else {
            if !self
                .applications
                .reserve_saml_request(
                    uow.as_mut(),
                    client.id,
                    request.id,
                    ask.then_some(hash),
                    now,
                )
                .await?
            {
                return Err(refused());
            }
            if ask {
                uow.commit().await?;
                return Ok(SamlAdmission::Ask {
                    application: app.name().to_owned(),
                    client,
                });
            }
        }
        let outcome = if request.answer == Some(false) {
            SamlAdmission::Denied
        } else {
            events.push(OauthEvent::SamlRequestAccepted {
                client_id: client.id,
            });
            SamlAdmission::Approved(client)
        };
        self.record(uow.as_mut(), caller, &events)?;
        uow.commit().await?;
        Ok(outcome)
    }

    /// Register one HTTP-POST destination for a service provider.
    ///
    /// # Errors
    /// Refuses an invalid destination, a missing application or a duplicate entity.
    pub async fn register_saml_client(
        &self,
        tenant: &TenantContext,
        application_id: ApplicationId,
        registration: RegisterSamlClient<'_>,
        caller: Caller,
    ) -> Result<SamlClient, DomainError> {
        let client = SamlClient::register(
            application_id,
            registration.entity,
            registration.consumer,
            registration.release,
            registration.signing_certificates,
            registration.single_logout_service,
            registration.encryption_certificate,
        )?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.applications
            .get(uow.as_mut(), application_id)
            .await?
            .ok_or_else(application_not_found)?;
        self.applications
            .register_saml(uow.as_mut(), &client)
            .await?;
        self.record(
            uow.as_mut(),
            caller,
            &[OauthEvent::SamlClientRegistered {
                application_id,
                client_id: client.id,
            }],
        )?;
        uow.commit().await?;
        Ok(client)
    }

    /// List a tenant application's SAML registrations.
    ///
    /// # Errors
    /// Refuses an unknown application or a storage failure.
    pub async fn saml_clients(
        &self,
        tenant: &TenantContext,
        application_id: ApplicationId,
    ) -> Result<Vec<SamlClient>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.applications
            .get(uow.as_mut(), application_id)
            .await?
            .ok_or_else(application_not_found)?;
        self.applications
            .saml_clients(uow.as_mut(), application_id)
            .await
    }

    /// Keep the sealed subject and session index for an issued assertion.
    ///
    /// # Errors
    /// Returns an error if the participant could not be saved.
    pub async fn remember_saml_session(
        &self,
        tenant: &TenantContext,
        client: SamlClientId,
        session: hodor_session::api::SessionId,
        binding: hodor_kernel::SealedSecret,
        expires: hodor_kernel::Timestamp,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.applications
            .remember_saml(
                uow.as_mut(),
                client,
                session,
                binding,
                expires,
                self.clock.now(),
            )
            .await?;
        uow.commit().await
    }

    /// List enabled participants of one browser session.
    ///
    /// # Errors
    /// Returns an error if storage fails.
    pub async fn saml_participants(
        &self,
        tenant: &TenantContext,
        session: hodor_session::api::SessionId,
    ) -> Result<Vec<(SamlClient, hodor_kernel::SealedSecret)>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.applications
            .saml_participants(uow.as_mut(), session, self.clock.now())
            .await
    }

    /// Reserve a verified logout ID while checking that the registration,
    /// signing keys and browser binding have not changed since verification.
    ///
    /// # Errors
    /// Returns an error on storage failure.
    pub async fn claim_saml_logout(
        &self,
        tenant: &TenantContext,
        session: hodor_session::api::SessionId,
        client: &SamlClient,
        binding: &hodor_kernel::SealedSecret,
        id: &str,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let now = self.clock.now();
        let current = self
            .applications
            .saml_participants(uow.as_mut(), session, now)
            .await?;
        if !current.iter().any(|(c, b)| c == client && b == binding) {
            return Ok(false);
        }
        let reserved = self
            .applications
            .reserve_saml_request(uow.as_mut(), client.id, id, None, now)
            .await?;
        uow.commit().await?;
        Ok(reserved)
    }

    /// Replace the complete set atomically. Rotation cannot turn off signing.
    ///
    /// # Errors
    /// Refuses a stale or unknown registration and an empty new set.
    pub async fn rotate_saml_keys(
        &self,
        tenant: &TenantContext,
        application_id: ApplicationId,
        client_id: SamlClientId,
        previous: &[String],
        next: &[String],
        caller: Caller,
    ) -> Result<(), DomainError> {
        if !(1..=4).contains(&next.len()) {
            return Err(DomainError::invalid(
                "oauth.saml_keys_invalid",
                "give one to four signing certificates",
            ));
        }
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self
            .applications
            .rotate_saml(uow.as_mut(), application_id, client_id, previous, next)
            .await?
        {
            return Err(DomainError::conflict(
                "oauth.saml_keys_changed",
                "the registration or its signing keys have changed",
            ));
        }
        self.record(
            uow.as_mut(),
            caller,
            &[OauthEvent::SamlSigningKeysChanged {
                application_id,
                client_id,
            }],
        )?;
        uow.commit().await
    }

    /// Remove a SAML client without affecting the application's other clients.
    ///
    /// # Errors
    /// Refuses an unknown registration.
    pub async fn remove_saml_client(
        &self,
        tenant: &TenantContext,
        application_id: ApplicationId,
        client_id: SamlClientId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self
            .applications
            .remove_saml(uow.as_mut(), application_id, client_id)
            .await?
        {
            return Err(DomainError::not_found(
                "oauth.saml_client_not_found",
                "the SAML client does not exist",
            ));
        }
        self.record(
            uow.as_mut(),
            caller,
            &[OauthEvent::SamlClientRemoved {
                application_id,
                client_id,
            }],
        )?;
        uow.commit().await
    }
}
