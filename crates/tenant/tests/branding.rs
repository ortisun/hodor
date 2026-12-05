//! A tenant's brand, run against the in-memory ports: the contrast that
//! refuses a theme and keeps nothing of it, logos written again and kept
//! by their tenant, and what the pages learn.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, CorrelationId, Digest, ErrorKind, OrganizationId, TenantContext, TenantId, Timestamp,
    UserId,
};
use hodor_tenant::api::{
    Branding, BrandingService, Caller, Color, CreateTenant, Language, LogoOwner,
    RegistrationPolicy, TenantService, Theme, ThemeColors, hex,
};
use hodor_tenant::testing::{
    InMemoryLogos, InMemoryTenants, LogoStorePorts, png_file, png_file_with_text, run_logo_contract,
};
use std::collections::BTreeMap;
use std::sync::Arc;

struct World {
    tenants: TenantService,
    branding: BrandingService,
    units_of_work: InMemoryUnitOfWorkFactory,
    logos: InMemoryLogos,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let tenants = InMemoryTenants::default();
    let logos = InMemoryLogos::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    World {
        tenants: TenantService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(tenants.clone()),
            Arc::new(tenants.clone()),
            clock.clone(),
        ),
        branding: BrandingService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(tenants),
            Arc::new(logos.clone()),
            Arc::new(FakeDigest),
            clock,
        ),
        units_of_work,
        logos,
    }
}

fn administrator() -> Caller {
    Caller {
        actor: Actor::User(UserId::generate()),
        correlation_id: CorrelationId::generate(),
    }
}

async fn tenant(world: &World, slug: &str, open: bool) -> TenantContext {
    let tenant = world
        .tenants
        .create(
            CreateTenant {
                slug: slug.to_owned(),
                display_name: slug.to_owned(),
                open_registration: open,
                system: false,
            },
            Caller::system(),
        )
        .await
        .expect("a tenant");
    TenantContext::assume(tenant.id())
}

fn color(written: &str) -> Color {
    Color::parse(written).expect("a color")
}

fn theme() -> Theme {
    Theme {
        light: ThemeColors {
            accent: color("#0b5cad"),
            text_on_accent: color("#ffffff"),
            accent_text: color("#0b5cad"),
        },
        dark: ThemeColors {
            accent: color("#4d9be6"),
            text_on_accent: color("#0f1114"),
            accent_text: color("#8cc0f2"),
        },
    }
}

fn brand() -> Branding {
    Branding {
        default_language: Language::BrazilianPortuguese,
        sign_in_message: BTreeMap::from([
            (Language::English, "Use your Acme account.".to_owned()),
            (
                Language::BrazilianPortuguese,
                "Use a sua conta da Acme.".to_owned(),
            ),
        ]),
        theme: Some(theme()),
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let store = InMemoryLogos::default();
    run_logo_contract(LogoStorePorts {
        units_of_work: &units_of_work,
        store: &store,
        tenant: TenantContext::assume(TenantId::generate()),
        organization: OrganizationId::generate(),
        other_tenant: TenantContext::assume(TenantId::generate()),
    })
    .await;
}

#[tokio::test]
async fn a_brand_is_replaced_whole_and_recorded() {
    let world = world();
    let acme = tenant(&world, "acme", false).await;

    let read = world
        .branding
        .replace(&acme, "Acme Corporation", brand(), administrator())
        .await
        .expect("a brand");
    assert_eq!(read.name, "Acme Corporation");
    assert_eq!(read.branding, brand());
    assert_eq!(read.logo, None);
    assert_eq!(world.branding.read(&acme).await.expect("read"), read);
    assert_eq!(
        world
            .units_of_work
            .committed_event_types()
            .last()
            .map(String::as_str),
        Some("tenant.branding_changed")
    );
    let stored = world.tenants.get(&acme).await.expect("the tenant");
    assert_eq!(stored.snapshot().display_name, "Acme Corporation");
}

#[tokio::test]
async fn a_theme_below_level_aa_is_refused_and_nothing_of_the_brand_changes() {
    let world = world();
    let acme = tenant(&world, "acme", false).await;
    world
        .branding
        .replace(&acme, "Acme", brand(), administrator())
        .await
        .expect("a brand");
    let events = world.units_of_work.committed_events().len();

    let mut pale = brand();
    let mut theme = theme();
    theme.light.accent_text = color("#7fb2c0");
    pale.theme = Some(theme);
    pale.default_language = Language::English;
    let error = world
        .branding
        .replace(&acme, "Another name", pale, administrator())
        .await
        .expect_err("too pale");
    assert_eq!(error.kind(), ErrorKind::Invalid);
    assert_eq!(error.code(), "tenant.theme_contrast_too_low");
    assert_eq!(
        error.message(),
        "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast \
         of 2.32 to 1, below 4.5 to 1"
    );

    let read = world.branding.read(&acme).await.expect("read");
    assert_eq!(read.name, "Acme");
    assert_eq!(read.branding, brand());
    assert_eq!(world.units_of_work.committed_events().len(), events);
}

#[tokio::test]
async fn a_logo_is_written_again_kept_by_its_tenant_and_recorded() {
    let world = world();
    let acme = tenant(&world, "acme", false).await;
    let globex = tenant(&world, "globex", false).await;

    let file = png_file_with_text("<script>alert(1)</script>");
    let summary = world
        .branding
        .set_logo(&acme, LogoOwner::Tenant, &file, administrator())
        .await
        .expect("a logo");
    assert_eq!((summary.width, summary.height), (2, 2));
    let png = world
        .branding
        .logo_png(&acme, &summary.sha256)
        .await
        .expect("served");
    assert_eq!(summary.sha256, hex(&FakeDigest.sha256(&png)));
    assert_ne!(png, file, "Hodor wrote the file again");
    assert!(!String::from_utf8_lossy(&png).contains("script"));

    let error = world
        .branding
        .logo_png(&globex, &summary.sha256)
        .await
        .expect_err("another tenant's");
    assert_eq!(error.code(), "tenant.logo_not_found");
    let error = world
        .branding
        .logo_png(&acme, "../../secrets")
        .await
        .expect_err("not a name");
    assert_eq!(error.code(), "tenant.logo_not_found");

    let changed = world.units_of_work.committed_events();
    let changed = changed.last().expect("an event");
    assert_eq!(changed.event_type, "tenant.logo_changed");
    assert_eq!(changed.payload["organization_id"], serde_json::Value::Null);
    assert_eq!(changed.payload["sha256"], summary.sha256.as_str());
    assert_eq!(changed.payload["width"], 2);

    world
        .branding
        .remove_logo(&acme, LogoOwner::Tenant, administrator())
        .await
        .expect("removed");
    assert_eq!(
        world
            .units_of_work
            .committed_event_types()
            .last()
            .map(String::as_str),
        Some("tenant.logo_removed")
    );
    assert!(world.logos.is_empty());
    let error = world
        .branding
        .remove_logo(&acme, LogoOwner::Tenant, administrator())
        .await
        .expect_err("none left");
    assert_eq!(error.code(), "tenant.logo_not_found");
    assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[tokio::test]
async fn a_refused_file_records_nothing() {
    let world = world();
    let acme = tenant(&world, "acme", false).await;
    let events = world.units_of_work.committed_events().len();
    for file in [b"GIF89a".to_vec(), png_file(1025, 1, 0)] {
        let error = world
            .branding
            .set_logo(&acme, LogoOwner::Tenant, &file, administrator())
            .await
            .expect_err("refused");
        assert_eq!(error.code(), "tenant.logo_invalid");
    }
    assert!(world.logos.is_empty());
    assert_eq!(world.units_of_work.committed_events().len(), events);
}

#[tokio::test]
async fn an_organizations_logo_is_its_own() {
    let world = world();
    let acme = tenant(&world, "acme", false).await;
    let organization = OrganizationId::generate();
    let owner = LogoOwner::Organization(organization);
    let summary = world
        .branding
        .set_logo(&acme, owner, &png_file(4, 4, 9), administrator())
        .await
        .expect("a logo");
    assert_eq!(
        world.branding.logo(&acme, owner).await.expect("read"),
        Some(summary.clone())
    );
    assert_eq!(
        world
            .branding
            .logo(&acme, LogoOwner::Tenant)
            .await
            .expect("read"),
        None
    );
    let event = world.units_of_work.committed_events();
    let event = event.last().expect("an event");
    assert_eq!(
        event.payload["organization_id"],
        organization.to_string().as_str()
    );
    // The description shows the tenant's own logo, not an organization's.
    let description = world.branding.describe(&acme).await.expect("described");
    assert_eq!(description.logo, None);
}

#[tokio::test]
async fn the_description_says_what_the_pages_need_and_a_closed_tenant_says_so() {
    let world = world();
    let closed = tenant(&world, "closed", false).await;
    let open = tenant(&world, "open", true).await;

    let description = world.branding.describe(&closed).await.expect("described");
    assert_eq!(description.name, "closed");
    assert_eq!(description.registration, RegistrationPolicy::Closed);
    assert_eq!(description.branding, Branding::default());
    assert_eq!(description.logo, None);
    assert_eq!(description.theme_tag, None);
    assert_eq!(
        world
            .branding
            .describe(&open)
            .await
            .expect("described")
            .registration,
        RegistrationPolicy::Open
    );

    world
        .branding
        .replace(&closed, "Closed Inc.", brand(), administrator())
        .await
        .expect("a brand");
    let summary = world
        .branding
        .set_logo(
            &closed,
            LogoOwner::Tenant,
            &png_file(2, 2, 1),
            administrator(),
        )
        .await
        .expect("a logo");
    let description = world.branding.describe(&closed).await.expect("described");
    assert_eq!(description.name, "Closed Inc.");
    assert_eq!(description.logo, Some(summary.sha256));
    let tag = description.theme_tag.expect("a theme");
    assert_eq!(tag.len(), 16);
    let sheet = world
        .branding
        .theme_sheet(&closed, &tag)
        .await
        .expect("the sheet");
    assert_eq!(sheet, theme().style_sheet());
    assert_eq!(
        tag,
        Branding::theme_tag(&FakeDigest.sha256(sheet.as_bytes()))
    );

    // The tag of another theme, or another tenant's, is not found.
    let error = world
        .branding
        .theme_sheet(&closed, "0000000000000000")
        .await
        .expect_err("not this theme's");
    assert_eq!(error.code(), "tenant.theme_not_found");
    let error = world
        .branding
        .theme_sheet(&open, &tag)
        .await
        .expect_err("another tenant's");
    assert_eq!(error.code(), "tenant.theme_not_found");
}
