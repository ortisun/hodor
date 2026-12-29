//! Registration is separate from OAuth client credentials and grants.
use super::{ApplicationService, application_not_found};
use crate::domain::application::{ApplicationId, SamlClient, SamlClientId, SamlRelease};
use crate::domain::event::OauthEvent;
use hodor_kernel::{Caller, DomainError, TenantContext};

impl ApplicationService {
    /// Pin the destination, enforce first-party status and reserve the ID atomically.
    ///
    /// # Errors
    /// Refuses unknown issuers, third-party or disabled applications, destination
    /// mismatches and replay with the same failure.
    pub async fn accept_saml_request(
        &self,
        tenant: &TenantContext,
        issuer: &str,
        consumer: &str,
        id: &str,
        caller: Caller,
    ) -> Result<SamlClient, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let refused =
            || DomainError::invalid("oauth.saml_request_invalid", "the SAML request was refused");
        let client = self
            .applications
            .saml_by_entity(uow.as_mut(), issuer)
            .await?
            .ok_or_else(refused)?;
        if client.destination(Some(consumer)).is_none()
            || !self
                .applications
                .reserve_saml_request(uow.as_mut(), client.id, id, self.clock.now())
                .await?
        {
            return Err(refused());
        }
        self.record(
            uow.as_mut(),
            caller,
            &[OauthEvent::SamlRequestAccepted {
                client_id: client.id,
            }],
        )?;
        uow.commit().await?;
        Ok(client)
    }

    /// Register one HTTP-POST destination for a service provider.
    ///
    /// # Errors
    /// Refuses an invalid destination, a missing application or a duplicate entity.
    pub async fn register_saml_client(
        &self,
        tenant: &TenantContext,
        application_id: ApplicationId,
        entity: &str,
        consumer: &str,
        release: SamlRelease,
        caller: Caller,
    ) -> Result<SamlClient, DomainError> {
        let client = SamlClient::register(application_id, entity, consumer, release)?;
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
