//! The registration endpoint's use case: a client that registers itself.
//!
//! See `docs/architecture/contexts/oauth.md`, "The registration endpoint",
//! and Decision 0080.

use super::ApplicationService;
use crate::application::registration::{AllowedBy, ClientRegistrationService};
use crate::domain::client::{Client, SelfRegistration};
use crate::domain::client_metadata::{read_client_metadata, software_statement_of};
use crate::domain::event::OauthEvent;
use crate::domain::key::ClientKey;
use crate::domain::pairwise::SubjectType;
use crate::domain::registration::{
    RegistrationRequest, RegistrationSettings, RegistrationWay, check_redirect_hosts,
    check_registration,
};
use crate::domain::registration_token::RegistrationAccessTokenValue;
use crate::domain::secret::{ClientSecret, ClientSecretValue};
use crate::domain::software_statement::with_statement;
use hodor_kernel::{Caller, DomainError, ErrorKind, TenantContext, Timestamp, UnitOfWork};
use time::Duration;

/// The most clients one address may register in a tenant within
/// [`REGISTRATION_WINDOW`].
pub const MOST_REGISTRATIONS_PER_ADDRESS: usize = 10;

/// The window the registrations of an address are counted in.
pub const REGISTRATION_WINDOW: Duration = Duration::seconds(60);

/// What the registration endpoint was sent.
#[derive(Clone)]
pub struct RegisterClient {
    /// The body: the client's metadata, as JSON.
    pub body: serde_json::Value,
    /// The bearer token of the request, if it carries one. A software
    /// statement, if one comes, is the body's `software_statement`.
    pub initial_access_token: Option<String>,
    /// The SHA-256 of the address the request came from, if it is known.
    pub address_hash: Option<[u8; 32]>,
}

impl std::fmt::Debug for RegisterClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the token.
        f.debug_struct("RegisterClient")
            .field("carries_token", &self.initial_access_token.is_some())
            .finish_non_exhaustive()
    }
}

/// A client the registration endpoint registered, with what it is given
/// once.
#[derive(Debug)]
pub struct RegisteredClient {
    /// The client, as stored.
    pub client: Client,
    /// Its first secret, if its method takes one.
    pub secret: Option<ClientSecretValue>,
    /// Its registration access token.
    pub access_token: RegistrationAccessTokenValue,
}

fn too_many_registrations() -> DomainError {
    DomainError::new(
        ErrorKind::RateLimited,
        "oauth.too_many_registrations",
        "this address registered as many clients as it may in a minute; try again later",
    )
    .with_retry_after(60)
}

fn too_many_registered_clients() -> DomainError {
    DomainError::new(
        ErrorKind::Forbidden,
        "oauth.too_many_registered_clients",
        "the application of registered clients holds as many clients as it may",
    )
}

/// Every address a registration names, whatever its member, for the
/// policy's hosts.
fn addresses_of(client: &Client) -> Vec<&str> {
    let settings = &client.snapshot().settings;
    settings
        .redirect_uris
        .iter()
        .chain(&settings.post_logout_redirect_uris)
        .chain(&settings.request_uris)
        .map(String::as_str)
        .chain(settings.backchannel_logout_uri.as_deref())
        .chain(settings.backchannel_notification_endpoint.as_deref())
        .chain(settings.frontchannel_logout_uri.as_deref())
        .chain(settings.jwks_uri.as_deref())
        .chain(settings.sector_identifier_uri.as_deref())
        .chain(settings.display_uris().into_iter().map(|(_, uri)| uri))
        .chain(settings.initiate_login_uri.as_deref())
        .chain(settings.allowed_origins.iter().map(String::as_str))
        .collect()
}

/// Checks what a client names against the tenant's policy, the hosts of
/// its redirect addresses first.
pub(super) fn check_against(
    settings: &RegistrationSettings,
    client: &Client,
) -> Result<(), DomainError> {
    let checked = &client.snapshot().settings;
    check_redirect_hosts(&settings.policy, &checked.redirect_uris)?;
    check_registration(
        &settings.policy,
        &RegistrationRequest {
            grant_types: &checked.grant_types,
            response_types: &checked.response_types,
            scopes: &checked.allowed_scopes,
            authentication_method: checked.authentication_method,
            subject_type: checked.subject_type,
            addresses: &addresses_of(client),
        },
    )
}

impl ApplicationService {
    /// Fewer than [`MOST_REGISTRATIONS_PER_ADDRESS`] clients registered
    /// from this address within the window ending `now`.
    async fn check_registrations_from(
        &self,
        uow: &mut dyn UnitOfWork,
        address_hash: Option<&[u8; 32]>,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let since = now - REGISTRATION_WINDOW;
        if self
            .clients
            .count_registered_since(uow, address_hash, since)
            .await?
            >= MOST_REGISTRATIONS_PER_ADDRESS
        {
            return Err(too_many_registrations());
        }
        Ok(())
    }

    /// Registers a client at the registration endpoint, as
    /// `docs/architecture/contexts/oauth.md`, "What a registration goes
    /// through", says: admitted without spending, read and checked as an
    /// administrator's client and against the policy, its addresses checked
    /// by the guarded outbound client, then stored under the bounds, its
    /// initial access token spent in the same unit of work. A software
    /// statement is checked once the request is admitted, before any
    /// member is read, and its claims take the place of the body's
    /// members (`docs/architecture/contexts/oauth.md`, "Software
    /// statements"). Returns the client, its first secret, once, if its
    /// method takes one, and its registration access token, once.
    ///
    /// # Errors
    ///
    /// `oauth.client_registration_off` (`NotFound`),
    /// `oauth.initial_access_token_required` and
    /// `oauth.initial_access_token_invalid` (`Unauthenticated`),
    /// `oauth.too_many_registrations` (`RateLimited`),
    /// `oauth.software_statement_unapproved`,
    /// `oauth.software_statement_invalid`,
    /// `oauth.client_metadata_invalid`, every `Invalid` error of
    /// a client's settings and keys and of the policy,
    /// `oauth.too_many_registered_clients` (`Forbidden`), and
    /// `oauth.client_registration_modified_concurrently` when the settings
    /// changed their application while the registration was checked.
    pub async fn register_client(
        &self,
        registration: &ClientRegistrationService,
        tenant: &TenantContext,
        command: RegisterClient,
        caller: Caller,
    ) -> Result<RegisteredClient, DomainError> {
        let presented = command.initial_access_token.as_deref();
        let address = command.address_hash.as_ref();
        let now = self.clock.now();

        // A statement that is not text is refused with the other members,
        // once the request is admitted.
        let statement = software_statement_of(&command.body);
        let carried = statement.as_ref().ok().copied().flatten();

        // Admitted, spending nothing, in a unit of work that is dropped
        // without being committed: nothing is called for a caller who may
        // not register. The statement's issuer is found last.
        let (settings, issuer) = {
            let mut uow = self.units_of_work.begin(tenant).await?;
            let settings = registration
                .may_register_with(uow.as_mut(), presented, carried.is_some())
                .await?;
            self.check_registrations_from(uow.as_mut(), address, now)
                .await?;
            let issuer = match carried {
                Some(statement) => Some(registration.issuer_of(uow.as_mut(), statement).await?),
                None => None,
            };
            (settings, issuer)
        };
        let statement = statement?;
        let Some(application_id) = settings.application_id else {
            return Err(DomainError::internal(
                "oauth.client_registration_application_missing",
                "registration is on and names no application",
            ));
        };

        // The statement's claims win over the body's members, and the whole
        // is read and checked as any registration.
        let body = match (statement, &issuer) {
            (Some(statement), Some(issuer)) => {
                let claims = registration
                    .check_statement(tenant, issuer, statement)
                    .await?;
                with_statement(&command.body, &claims)
            }
            _ => command.body.clone(),
        };
        let metadata = read_client_metadata(&body, &settings.policy)?;
        let (mut client, secret) = Client::create(
            application_id,
            metadata.client_type,
            metadata.settings,
            ClientSecret::DEFAULT_LIFETIME,
            now,
            self.random.as_ref(),
            self.digest.as_ref(),
        )?;
        let mut events = client.created_events();
        for jwk in &metadata.keys {
            let key = ClientKey::registered(jwk, now, self.digest.as_ref())?;
            events.push(client.add_key(key, now)?);
        }
        client.check_encryption_keys()?;
        let mut client = client.registered_from(SelfRegistration {
            address_hash: command.address_hash,
            token_hash: None,
        });
        let access_token =
            client.issue_registration_token(self.random.as_ref(), self.digest.as_ref())?;
        check_against(&settings, &client)?;

        // Only now that the caller may register are its addresses called.
        if let Some(url) = client.backchannel_logout_uri() {
            self.check_backchannel_address(url).await?;
        }
        if let Some(url) = client.backchannel_notification_endpoint() {
            self.check_notification_endpoint(url).await?;
        }
        if let Some(url) = client.jwks_uri() {
            self.check_jwks_address(url).await?;
        }
        let checked = &client.snapshot().settings;
        self.check_request_addresses(&checked.request_uris.iter().collect::<Vec<_>>())
            .await?;
        if checked.subject_type == SubjectType::Pairwise {
            self.check_sector_address(checked).await?;
        }

        let mut uow = self.units_of_work.begin(tenant).await?;
        // The settings stay locked until the client is stored, so that two
        // registrations at once cannot pass a bound together.
        let locked = registration.lock_settings(uow.as_mut()).await?;
        if locked.enabled {
            if locked.application_id != Some(application_id) {
                return Err(DomainError::conflict(
                    "oauth.client_registration_modified_concurrently",
                    "the registration settings changed while the registration was checked",
                ));
            }
            check_against(&locked, &client)?;
            if self
                .clients
                .count_for_application(uow.as_mut(), application_id)
                .await?
                >= usize::try_from(locked.max_clients).unwrap_or(usize::MAX)
            {
                return Err(too_many_registered_clients());
            }
            self.check_registrations_from(uow.as_mut(), address, now)
                .await?;
        }
        // Refuses registration turned off since, or the statement's issuer
        // removed since, and spends the token.
        let issuer_id = issuer.as_ref().map(|issuer| issuer.id());
        let admission = registration
            .admit_with(uow.as_mut(), presented, issuer_id, caller)
            .await?;
        self.clients.insert(uow.as_mut(), &client).await?;
        let (way, token_id) = match admission.allowed_by {
            AllowedBy::InitialAccessToken(id) => {
                (RegistrationWay::InitialAccessToken.as_str(), Some(id))
            }
            AllowedBy::SoftwareStatement(_) => (RegistrationWay::SoftwareStatement.as_str(), None),
            AllowedBy::Open => (RegistrationWay::Open.as_str(), None),
        };
        events.push(OauthEvent::ClientRegistered {
            client_id: client.id(),
            application_id,
            way,
            token_id,
            issuer_id,
        });
        self.record(uow.as_mut(), caller, &events)?;
        uow.commit().await?;
        Ok(RegisteredClient {
            client,
            secret,
            access_token,
        })
    }
}
