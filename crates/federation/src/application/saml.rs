//! Signing in through a SAML identity provider, as its service provider.
//!
//! See `docs/architecture/contexts/federation.md`, "Signing in through a
//! SAML identity provider". The checks of a response are the crate
//! `hodor-saml`; this is what the federation context does around them.

use crate::application::address::{installation_root, saml_assertion_consumer_address_under};
use crate::application::openid::{AuthorizationRequest, VerifiedIdentity};
use crate::domain::lifecycle::{GroupClaim, mapped_claims};
use crate::domain::link::Subject;
use crate::domain::provider::{
    IdentityProvider, LONGEST_CLAIM_VALUE, SamlSettings, claims_from, custom_values_from,
};
use hodor_kernel::{DomainError, PublicKey, RandomSource, Secret, TenantContext, Timestamp};
use hodor_saml::{AuthenticationRequest, Expected, ServiceProvider};
use std::sync::Arc;

/// The largest SAML response accepted as it is posted, in bytes.
pub const MAX_SAML_POSTED_BYTES: usize = hodor_saml::MAX_POSTED_BYTES;

/// Opens XML Encryption elements without exposing the tenant private key.
#[async_trait::async_trait]
pub trait SamlDecryption: Send + Sync {
    /// # Errors
    /// Returns an error if the active encryption key cannot be loaded.
    async fn public_key(&self, tenant: &TenantContext) -> Result<PublicKey, DomainError>;
    /// All decryption failures are indistinguishable to the calling provider.
    async fn open(
        &self,
        tenant: &TenantContext,
        element: hodor_saml::EncryptedElement,
    ) -> Option<Vec<u8>>;
}

/// The service provider side of SAML.
#[derive(Clone)]
pub struct SamlClient {
    random: Arc<dyn RandomSource>,
    pub(super) decryption: Option<Arc<dyn SamlDecryption>>,
}

impl std::fmt::Debug for SamlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlClient").finish_non_exhaustive()
    }
}

/// Hodor's entity identifier for one SAML provider, which is also the
/// address of its metadata.
#[must_use]
pub fn saml_metadata_address(public_url: &str, tenant_slug: &str, alias: &str) -> String {
    metadata_address_of(&saml_assertion_consumer_address(
        public_url,
        tenant_slug,
        alias,
    ))
}

/// The metadata address that goes with an assertion consumer address.
pub(crate) fn metadata_address_of(assertion_consumer_address: &str) -> String {
    format!("{assertion_consumer_address}/metadata")
}

/// Where one SAML provider posts its responses.
#[must_use]
pub fn saml_assertion_consumer_address(public_url: &str, tenant_slug: &str, alias: &str) -> String {
    saml_assertion_consumer_address_under(&installation_root(public_url, tenant_slug), alias)
}

/// Hodor, as the service provider of one SAML provider.
#[must_use]
pub fn saml_service_provider(public_url: &str, tenant_slug: &str, alias: &str) -> ServiceProvider {
    service_provider_at(
        public_url,
        tenant_slug,
        alias,
        &saml_assertion_consumer_address(public_url, tenant_slug, alias),
    )
}

/// Hodor, as the service provider of one SAML provider whose responses are
/// posted to `assertion_consumer_address`: at the installation's address or
/// at the tenant's host, under the one entity identifier of the
/// installation's address.
pub(crate) fn service_provider_at(
    public_url: &str,
    tenant_slug: &str,
    alias: &str,
    assertion_consumer_address: &str,
) -> ServiceProvider {
    ServiceProvider::new(
        saml_metadata_address(public_url, tenant_slug, alias),
        assertion_consumer_address,
    )
}

/// The settings of a provider of the kind `saml`. Every such provider has
/// them: its settings were checked as a whole.
pub(crate) fn settings_of(provider: &IdentityProvider) -> Option<&SamlSettings> {
    provider.snapshot().settings.saml.as_ref()
}

impl SamlClient {
    /// Wires the client to its random source.
    #[must_use]
    pub fn new(random: Arc<dyn RandomSource>) -> Self {
        Self {
            random,
            decryption: None,
        }
    }

    /// Enable encrypted responses with this installation's key provider.
    #[must_use]
    pub fn with_decryption(mut self, keys: Arc<dyn SamlDecryption>) -> Self {
        self.decryption = Some(keys);
        self
    }

    /// A new receipt for a posted response: 256 random bits in hexadecimal.
    pub(crate) fn receipt(&self) -> String {
        let mut receipt = [0_u8; 32];
        self.random.fill(&mut receipt);
        receipt.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Prepares one request: the address at the identity provider, the
    /// relay state made for it, and the request's identifier in place of a
    /// nonce. There is no code verifier. The relay state starts with
    /// `mark`, such as `link-` for a link begun from the account page.
    #[must_use]
    pub(crate) fn begin(
        &self,
        settings: &SamlSettings,
        service_provider: &ServiceProvider,
        now: Timestamp,
        mark: &str,
    ) -> AuthorizationRequest {
        let mut state = [0_u8; 32];
        self.random.fill(&mut state);
        let state: String = std::iter::once(mark.to_owned())
            .chain(state.iter().map(|byte| format!("{byte:02x}")))
            .collect();
        let mut id = [0_u8; 20];
        self.random.fill(&mut id);
        let id = hodor_saml::request_id(id);
        let request = AuthenticationRequest {
            id: &id,
            service_provider,
            single_sign_on_address: &settings.single_sign_on_address,
            issue_instant: now,
        };
        AuthorizationRequest {
            url: request.redirect_address(&state),
            state,
            nonce: id,
            code_verifier: Secret::new(String::new()),
        }
    }

    /// Checks a response, as it arrives, against the request it must answer,
    /// and says who the person is. A refusal carries the reason of
    /// `hodor-saml`.
    pub(crate) async fn finish(
        &self,
        tenant: &TenantContext,
        provider: &IdentityProvider,
        service_provider: &ServiceProvider,
        response: &str,
        request_id: &str,
        now: Timestamp,
    ) -> Result<(VerifiedIdentity, Option<super::sign_in::logout::Upstream>), &'static str> {
        // The certificate was checked when it was stored; it is read again
        // here, and refused the same way if it can no longer be used.
        let settings = settings_of(provider).ok_or("another_kind")?;
        let keys = settings.keys().map_err(|_| "certificate_unusable")?;
        let (key, additional) = keys.split_first().ok_or("certificate_unusable")?;
        let assertion = hodor_saml::check_response_with_decryption(
            response,
            &Expected {
                service_provider,
                issuer: &provider.snapshot().settings.issuer,
                key,
                request_id,
                now,
            },
            additional,
            |part| async move { self.decryption.as_ref()?.open(tenant, part).await },
        )
        .await
        .map_err(|refusal| refusal.reason().as_str())?;
        let subject = Subject::parse(assertion.name_id()).map_err(|_| "subject")?;
        let text = |name: &str, longest: usize| {
            assertion
                .first_value(name)
                .map(str::trim)
                .filter(|value| !value.is_empty() && value.chars().count() <= longest)
                .map(str::to_owned)
        };
        let logout = super::sign_in::logout::Upstream::from_assertion(
            provider,
            settings,
            service_provider,
            &assertion,
        );
        Ok((
            VerifiedIdentity {
                subject,
                email: text(&settings.email_attribute, 254),
                // SAML has no way of saying whether an address is vouched for;
                // that is the provider's setting.
                email_verified: false,
                name: text(&settings.name_attribute, 200),
                locale: None,
                claims: claims_from(&settings.claim_attributes, |attribute| {
                    text(attribute, LONGEST_CLAIM_VALUE)
                }),
                custom: custom_values_from(
                    &provider.snapshot().settings.custom_attributes,
                    |attribute| text(attribute, LONGEST_CLAIM_VALUE).map(serde_json::Value::String),
                ),
                // Every `AttributeValue` of every attribute of that name.
                groups: mapped_claims(&provider.snapshot().settings.group_mappings)
                    .into_iter()
                    .map(|claim| {
                        let values = assertion
                            .attributes()
                            .iter()
                            .filter(|attribute| attribute.name() == claim)
                            .flat_map(|attribute| attribute.values().iter().cloned())
                            .collect();
                        (claim, GroupClaim::of_values(values))
                    })
                    .collect(),
            },
            logout,
        ))
    }
}
