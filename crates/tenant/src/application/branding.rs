//! The use cases of a tenant's brand: reading and replacing it, setting
//! and removing logos, and what the hosted pages learn and load.
//!
//! See `docs/architecture/contexts/tenant.md`, "The brand", and Decision
//! 0129.

use crate::application::ports::{LogoStore, TenantRepository};
use crate::domain::branding::Branding;
use crate::domain::event::TenantEvent;
use crate::domain::logo::{Logo, LogoImage, LogoOwner, LogoSummary, is_logo_name, logo_not_found};
use crate::domain::settings::RegistrationPolicy;
use crate::domain::tenant::Tenant;
use hodor_kernel::{
    Caller, Clock, Digest, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWork,
    UnitOfWorkFactory,
};
use std::sync::Arc;

/// A tenant's brand as the interfaces read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandingRead {
    /// The tenant's name: its display name.
    pub name: String,
    /// The default language, the messages and the theme.
    pub branding: Branding,
    /// The tenant's logo, if it has one.
    pub logo: Option<LogoSummary>,
}

/// What the hosted pages learn of a tenant before they show anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDescription {
    /// The tenant's name.
    pub name: String,
    /// Whether anyone may register.
    pub registration: RegistrationPolicy,
    /// The default language and the messages; the theme is given by its
    /// tag.
    pub branding: Branding,
    /// The SHA-256 of the tenant's logo, its name, if it has one.
    pub logo: Option<String>,
    /// The tag of the theme's style sheet, if the tenant has a theme.
    pub theme_tag: Option<String>,
}

/// The use cases of a tenant's brand.
#[derive(Clone)]
pub struct BrandingService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tenants: Arc<dyn TenantRepository>,
    logos: Arc<dyn LogoStore>,
    digest: Arc<dyn Digest>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BrandingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrandingService").finish_non_exhaustive()
    }
}

impl BrandingService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        tenants: Arc<dyn TenantRepository>,
        logos: Arc<dyn LogoStore>,
        digest: Arc<dyn Digest>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            tenants,
            logos,
            digest,
            clock,
        }
    }

    /// The tenant's brand.
    ///
    /// # Errors
    ///
    /// `NotFound` when the tenant does not exist.
    pub async fn read(&self, context: &TenantContext) -> Result<BrandingRead, DomainError> {
        let mut uow = self.units_of_work.begin(context).await?;
        let tenant = self.load(uow.as_mut()).await?;
        let logo = self.logos.find(uow.as_mut(), LogoOwner::Tenant).await?;
        Ok(read_of(&tenant, logo.as_ref()))
    }

    /// Replaces the name, the default language, the messages and the
    /// theme, and records `tenant.branding_changed`.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.display_name_invalid`,
    /// `tenant.branding_invalid` or `tenant.theme_contrast_too_low` when a
    /// rule is broken; nothing is changed then.
    pub async fn replace(
        &self,
        context: &TenantContext,
        name: &str,
        branding: Branding,
        caller: Caller,
    ) -> Result<BrandingRead, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(context).await?;
        let mut tenant = self.load(uow.as_mut()).await?;
        let event = tenant.change_branding(name, branding, now)?;
        self.tenants.update(uow.as_mut(), &tenant).await?;
        let logo = self.logos.find(uow.as_mut(), LogoOwner::Tenant).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(read_of(&tenant, logo.as_ref()))
    }

    /// Sets the logo of the tenant or of one of its organizations from a
    /// file, replacing the one before, and records `tenant.logo_changed`.
    ///
    /// The file is decoded and written again before anything is stored.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.logo_invalid` or `tenant.logo_too_large`, and
    /// `NotFound` with `identity.organization_not_found` for an
    /// organization the tenant does not have.
    pub async fn set_logo(
        &self,
        context: &TenantContext,
        owner: LogoOwner,
        file: &[u8],
        caller: Caller,
    ) -> Result<LogoSummary, DomainError> {
        let image = LogoImage::from_upload(file)?;
        let logo = Logo::new(
            owner,
            image,
            self.digest.as_ref(),
            caller.actor,
            self.clock.now(),
        );
        let mut uow = self.units_of_work.begin(context).await?;
        self.logos.put(uow.as_mut(), &logo).await?;
        let event = TenantEvent::LogoChanged {
            organization_id: owner.organization(),
            sha256: logo.sha256.clone(),
            width: logo.width,
            height: logo.height,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(logo.summary())
    }

    /// Removes the logo of the tenant or of an organization, and records
    /// `tenant.logo_removed`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.logo_not_found` when the owner has none.
    pub async fn remove_logo(
        &self,
        context: &TenantContext,
        owner: LogoOwner,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(context).await?;
        let removed = self
            .logos
            .remove(uow.as_mut(), owner)
            .await?
            .ok_or_else(logo_not_found)?;
        let event = TenantEvent::LogoRemoved {
            organization_id: owner.organization(),
            sha256: removed.sha256,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await
    }

    /// The logo of the tenant or of an organization, without its bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn logo(
        &self,
        context: &TenantContext,
        owner: LogoOwner,
    ) -> Result<Option<LogoSummary>, DomainError> {
        let mut uow = self.units_of_work.begin(context).await?;
        Ok(self
            .logos
            .find(uow.as_mut(), owner)
            .await?
            .map(|logo| logo.summary()))
    }

    /// The PNG of one of the tenant's logos, by its name. A name that is
    /// none of this tenant's logos is not found.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.logo_not_found`.
    pub async fn logo_png(
        &self,
        context: &TenantContext,
        sha256: &str,
    ) -> Result<Vec<u8>, DomainError> {
        if !is_logo_name(sha256) {
            return Err(logo_not_found());
        }
        let mut uow = self.units_of_work.begin(context).await?;
        self.logos
            .find_by_sha256(uow.as_mut(), sha256)
            .await?
            .map(|logo| logo.png)
            .ok_or_else(logo_not_found)
    }

    /// What the hosted pages learn of the tenant: its public description.
    ///
    /// # Errors
    ///
    /// `NotFound` when the tenant does not exist.
    pub async fn describe(
        &self,
        context: &TenantContext,
    ) -> Result<TenantDescription, DomainError> {
        let mut uow = self.units_of_work.begin(context).await?;
        let tenant = self.load(uow.as_mut()).await?;
        let logo = self.logos.find(uow.as_mut(), LogoOwner::Tenant).await?;
        let state = tenant.snapshot();
        let branding = state.settings.branding.clone();
        let theme_tag = branding
            .theme
            .map(|theme| self.tag_of(&theme.style_sheet()));
        Ok(TenantDescription {
            name: state.display_name.clone(),
            registration: state.settings.registration,
            branding,
            logo: logo.map(|logo| logo.sha256),
            theme_tag,
        })
    }

    /// The style sheet of the tenant's theme, when `tag` is its tag. A tag
    /// of an earlier theme, or of none, is not found.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.theme_not_found`.
    pub async fn theme_sheet(
        &self,
        context: &TenantContext,
        tag: &str,
    ) -> Result<String, DomainError> {
        let not_found =
            || DomainError::not_found("tenant.theme_not_found", "there is no such theme");
        let mut uow = self.units_of_work.begin(context).await?;
        let tenant = self.load(uow.as_mut()).await?;
        let sheet = tenant
            .snapshot()
            .settings
            .branding
            .theme
            .map(|theme| theme.style_sheet())
            .ok_or_else(not_found)?;
        if self.tag_of(&sheet) == tag {
            Ok(sheet)
        } else {
            Err(not_found())
        }
    }

    fn tag_of(&self, sheet: &str) -> String {
        Branding::theme_tag(&self.digest.sha256(sheet.as_bytes()))
    }

    async fn load(&self, uow: &mut dyn UnitOfWork) -> Result<Tenant, DomainError> {
        self.tenants
            .get(uow)
            .await?
            .ok_or_else(|| DomainError::not_found("tenant.not_found", "the tenant does not exist"))
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &TenantEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}

fn read_of(tenant: &Tenant, logo: Option<&Logo>) -> BrandingRead {
    let state = tenant.snapshot();
    BrandingRead {
        name: state.display_name.clone(),
        branding: state.settings.branding.clone(),
        logo: logo.map(Logo::summary),
    }
}
