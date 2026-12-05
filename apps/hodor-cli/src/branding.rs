//! A tenant's brand and logos, from the command line: `hodor-cli tenant
//! branding` and `hodor-cli tenant logo`. Specified in
//! `docs/architecture/contexts/tenant.md`, "Command-line tool", and
//! Decision 0129.

use hodor_adapters_crypto::Sha256Digest;
use hodor_adapters_postgres::{Database, PgLogoStore, PgTenantRepository};
use hodor_kernel::{Caller, DomainError, OrganizationId, SystemClock, TenantContext};
use hodor_tenant::api::{
    BrandingRead, BrandingService, LARGEST_LOGO_BYTES, Language, LogoOwner, Theme, logo_too_large,
};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

/// The use cases of the brand.
pub(crate) fn service(database: &Database) -> BrandingService {
    BrandingService::new(
        Arc::new(database.clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgLogoStore),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    )
}

/// What `tenant branding` was asked to change; nothing changes what is not
/// given.
#[derive(Debug, Default)]
pub(crate) struct BrandingChange {
    pub(crate) name: Option<String>,
    pub(crate) default_language: Option<String>,
    pub(crate) sign_in_messages: Vec<String>,
    pub(crate) no_sign_in_message: bool,
    pub(crate) theme: Option<String>,
    pub(crate) no_theme: bool,
}

impl BrandingChange {
    fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.default_language.is_none()
            && self.sign_in_messages.is_empty()
            && !self.no_sign_in_message
            && self.theme.is_none()
            && !self.no_theme
    }
}

fn branding_invalid(message: String) -> DomainError {
    DomainError::invalid("tenant.branding_invalid", message)
}

/// Reads a theme from a JSON file shaped as the theme of `PUT /branding`.
fn theme_of(file: &str) -> Result<Theme, DomainError> {
    let text = std::fs::read_to_string(file).map_err(|error| {
        DomainError::invalid(
            "tenant.theme_invalid",
            format!("the theme's file {file} could not be read: {error}"),
        )
    })?;
    serde_json::from_str(&text).map_err(|error| {
        DomainError::invalid(
            "tenant.theme_invalid",
            format!(
                "a theme is three colors written #rrggbb, accent, text_on_accent and \
                 accent_text, for light and for dark: {error}"
            ),
        )
    })
}

/// `<slug> branding name <name> default-language <language>
/// sign-in-messages <languages or none> theme <custom or none> logo
/// <sha256 or none>`.
fn line(slug: &str, read: &BrandingRead) -> String {
    let languages = if read.branding.sign_in_message.is_empty() {
        "none".to_owned()
    } else {
        read.branding
            .sign_in_message
            .keys()
            .map(|language| language.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{slug} branding name {} default-language {} sign-in-messages {languages} theme {} logo {}",
        read.name,
        read.branding.default_language.as_str(),
        if read.branding.theme.is_some() {
            "custom"
        } else {
            "none"
        },
        read.logo
            .as_ref()
            .map_or("none", |logo| logo.sha256.as_str()),
    )
}

/// Prints the brand, or replaces it with what is given, keeping what is
/// not, and prints what it became.
pub(crate) async fn branding(
    service: &BrandingService,
    tenant: &TenantContext,
    slug: &str,
    change: BrandingChange,
    caller: Caller,
) -> Result<String, DomainError> {
    let read = service.read(tenant).await?;
    if change.is_empty() {
        return Ok(line(slug, &read));
    }
    let mut branding = read.branding;
    if let Some(language) = &change.default_language {
        branding.default_language = Language::parse(language)?;
    }
    if change.no_sign_in_message {
        branding.sign_in_message = BTreeMap::new();
    }
    if !change.sign_in_messages.is_empty() {
        branding.sign_in_message = change
            .sign_in_messages
            .iter()
            .map(|given| {
                let (language, text) = given.split_once('=').ok_or_else(|| {
                    branding_invalid(format!("`{given}` is not `<language>=<text>`"))
                })?;
                Ok((Language::parse(language)?, text.to_owned()))
            })
            .collect::<Result<_, DomainError>>()?;
    }
    if change.no_theme {
        branding.theme = None;
    }
    if let Some(file) = &change.theme {
        branding.theme = Some(theme_of(file)?);
    }
    let name = change.name.unwrap_or(read.name);
    let changed = service.replace(tenant, &name, branding, caller).await?;
    Ok(line(slug, &changed))
}

/// Sets a logo from a PNG file, or removes it.
pub(crate) async fn logo(
    service: &BrandingService,
    tenant: &TenantContext,
    slug: &str,
    organization: Option<OrganizationId>,
    png: Option<&Path>,
    caller: Caller,
) -> Result<String, DomainError> {
    let owner = organization.map_or(LogoOwner::Tenant, LogoOwner::Organization);
    let Some(png) = png else {
        service.remove_logo(tenant, owner, caller).await?;
        return Ok(format!("{slug} logo removed"));
    };
    let size = std::fs::metadata(png)
        .map_err(|error| unreadable(png, &error))?
        .len();
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size > LARGEST_LOGO_BYTES {
        return Err(logo_too_large(size));
    }
    let file = std::fs::read(png).map_err(|error| unreadable(png, &error))?;
    let logo = service.set_logo(tenant, owner, &file, caller).await?;
    Ok(format!(
        "{slug} logo {} {}x{}",
        logo.sha256, logo.width, logo.height
    ))
}

fn unreadable(path: &Path, error: &std::io::Error) -> DomainError {
    DomainError::invalid(
        "tenant.logo_invalid",
        format!("the file {} could not be read: {error}", path.display()),
    )
}
