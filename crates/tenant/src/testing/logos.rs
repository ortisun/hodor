//! Logos kept in memory, the contract every store of logos passes, and
//! PNG files for tests.

use crate::api::{BrandingService, Logo, LogoImage, LogoOwner, LogoStore};
use crate::testing::InMemoryTenants;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    Actor, DomainError, OrganizationId, TenantContext, TenantId, Timestamp, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A PNG file of `width` by `height` pixels of red, green, blue and alpha,
/// whose pixels follow `seed`: two seeds give two different logos.
///
/// # Panics
///
/// Panics if the library cannot write it, which is a bug of the test.
#[must_use]
pub fn png_file(width: u32, height: u32, seed: u8) -> Vec<u8> {
    let pixels: Vec<u8> = (0..width * height)
        .flat_map(|index| {
            let value = u8::try_from(index % 251).expect("a byte");
            [value, seed, 0xad, 0xff]
        })
        .collect();
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&pixels).expect("pixels");
    writer.finish().expect("end");
    file
}

/// A PNG file of `side` by `side` pixels of noise, which does not
/// compress: about four bytes a pixel, for tests of the size of a body.
///
/// # Panics
///
/// Panics if the library cannot write it, which is a bug of the test.
#[must_use]
pub fn png_file_of_noise(side: u32) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    let pixels: Vec<u8> = (0..side * side * 4)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_be_bytes()[0]
        })
        .collect();
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, side, side);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&pixels).expect("pixels");
    writer.finish().expect("end");
    file
}

/// A PNG file that carries a text chunk with markup, for tests that check
/// it is gone from what Hodor serves.
///
/// # Panics
///
/// Panics if the library cannot write it, which is a bug of the test.
#[must_use]
pub fn png_file_with_text(text: &str) -> Vec<u8> {
    let mut file = Vec::new();
    let mut encoder = png::Encoder::new(&mut file, 2, 2);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder
        .add_text_chunk("Comment".to_owned(), text.to_owned())
        .expect("text");
    let mut writer = encoder.write_header().expect("header");
    writer.write_image_data(&[7; 16]).expect("pixels");
    writer.finish().expect("end");
    file
}

/// The use cases of the brand on in-memory tenants and logos, with the
/// stand-in for SHA-256.
#[must_use]
pub fn in_memory_branding(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tenants: InMemoryTenants,
    logos: InMemoryLogos,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> BrandingService {
    BrandingService::new(
        units_of_work,
        Arc::new(tenants),
        Arc::new(logos),
        Arc::new(FakeDigest),
        clock,
    )
}

/// Logos kept in memory, by tenant and owner.
#[derive(Debug, Clone, Default)]
pub struct InMemoryLogos {
    rows: Arc<Mutex<BTreeMap<(TenantId, LogoOwner), Logo>>>,
}

impl InMemoryLogos {
    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, LogoOwner), Logo>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many logos every tenant has together.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows().len()
    }

    /// Whether no tenant has a logo.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows().is_empty()
    }
}

#[async_trait::async_trait]
impl LogoStore for InMemoryLogos {
    async fn put(&self, uow: &mut dyn UnitOfWork, logo: &Logo) -> Result<(), DomainError> {
        self.rows()
            .insert((uow.tenant().tenant_id(), logo.owner), logo.clone());
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError> {
        Ok(self.rows().get(&(uow.tenant().tenant_id(), owner)).cloned())
    }

    async fn find_by_sha256(
        &self,
        uow: &mut dyn UnitOfWork,
        sha256: &str,
    ) -> Result<Option<Logo>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), logo)| *owner == tenant && logo.sha256 == sha256)
            .map(|(_, logo)| logo.clone()))
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError> {
        Ok(self.rows().remove(&(uow.tenant().tenant_id(), owner)))
    }
}

/// What the contract of logos runs against.
#[derive(Clone)]
pub struct LogoStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub store: &'a dyn LogoStore,
    /// A tenant.
    pub tenant: TenantContext,
    /// One of its organizations.
    pub organization: OrganizationId,
    /// Another tenant.
    pub other_tenant: TenantContext,
}

impl std::fmt::Debug for LogoStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoStorePorts").finish_non_exhaustive()
    }
}

/// A whole-second moment, so that stored timestamps compare equal.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

/// A logo of an owner, from a PNG of the given seed.
///
/// # Panics
///
/// Panics if the file is refused, which is a bug of the test.
#[must_use]
pub fn sample_logo(owner: LogoOwner, seed: u8) -> Logo {
    let image = LogoImage::from_upload(&png_file(3, 2, seed)).expect("a logo");
    Logo::new(
        owner,
        image,
        &FakeDigest,
        Actor::User(UserId::generate()),
        MOMENT,
    )
}

/// Runs the whole contract.
///
/// # Panics
///
/// Panics when the store breaks a rule of [`LogoStore`].
pub async fn run_logo_contract(ports: LogoStorePorts<'_>) {
    a_logo_is_stored_found_and_replaced(&ports).await;
    a_logo_is_found_by_its_name_only_in_its_tenant(&ports).await;
    a_removed_logo_is_gone(&ports).await;
}

async fn a_logo_is_stored_found_and_replaced(ports: &LogoStorePorts<'_>) {
    let first = sample_logo(LogoOwner::Tenant, 1);
    let of_organization = sample_logo(LogoOwner::Organization(ports.organization), 2);
    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    for logo in [&first, &of_organization] {
        ports.store.put(uow.as_mut(), logo).await.expect("put");
    }
    uow.commit().await.expect("commit");

    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    let found = ports
        .store
        .find(uow.as_mut(), LogoOwner::Tenant)
        .await
        .expect("find");
    assert_eq!(found, Some(first.clone()), "the tenant's logo round-trips");
    let found = ports
        .store
        .find(uow.as_mut(), LogoOwner::Organization(ports.organization))
        .await
        .expect("find");
    assert_eq!(found, Some(of_organization), "the organization's logo too");

    let second = sample_logo(LogoOwner::Tenant, 3);
    ports
        .store
        .put(uow.as_mut(), &second)
        .await
        .expect("replace");
    uow.commit().await.expect("commit");

    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    let found = ports
        .store
        .find(uow.as_mut(), LogoOwner::Tenant)
        .await
        .expect("find");
    assert_eq!(found, Some(second), "a new logo replaces the one before");
    assert_eq!(
        ports
            .store
            .find_by_sha256(uow.as_mut(), &first.sha256)
            .await
            .expect("find"),
        None,
        "the logo replaced is no longer found by its name"
    );
}

async fn a_logo_is_found_by_its_name_only_in_its_tenant(ports: &LogoStorePorts<'_>) {
    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    let logo = ports
        .store
        .find(uow.as_mut(), LogoOwner::Tenant)
        .await
        .expect("find")
        .expect("the tenant's logo");
    let found = ports
        .store
        .find_by_sha256(uow.as_mut(), &logo.sha256)
        .await
        .expect("find");
    assert_eq!(found.map(|found| found.png), Some(logo.png.clone()));
    uow.commit().await.expect("commit");

    let mut uow = ports
        .units_of_work
        .begin(&ports.other_tenant)
        .await
        .expect("begin");
    assert_eq!(
        ports
            .store
            .find_by_sha256(uow.as_mut(), &logo.sha256)
            .await
            .expect("find"),
        None,
        "another tenant does not find it by its name"
    );
    assert_eq!(
        ports
            .store
            .find(uow.as_mut(), LogoOwner::Tenant)
            .await
            .expect("find"),
        None,
        "another tenant has no logo"
    );
    assert_eq!(
        ports
            .store
            .remove(uow.as_mut(), LogoOwner::Tenant)
            .await
            .expect("remove"),
        None,
        "another tenant cannot remove it"
    );
    uow.commit().await.expect("commit");
}

async fn a_removed_logo_is_gone(ports: &LogoStorePorts<'_>) {
    let owner = LogoOwner::Organization(ports.organization);
    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    let removed = ports
        .store
        .remove(uow.as_mut(), owner)
        .await
        .expect("remove")
        .expect("it had one");
    assert_eq!(removed.owner, owner);
    uow.commit().await.expect("commit");

    let mut uow = ports
        .units_of_work
        .begin(&ports.tenant)
        .await
        .expect("begin");
    assert_eq!(
        ports.store.find(uow.as_mut(), owner).await.expect("find"),
        None
    );
    assert_eq!(
        ports
            .store
            .remove(uow.as_mut(), owner)
            .await
            .expect("remove"),
        None,
        "removing it again removes nothing"
    );
    assert!(
        ports
            .store
            .find(uow.as_mut(), LogoOwner::Tenant)
            .await
            .expect("find")
            .is_some(),
        "the tenant's own logo stays"
    );
    uow.commit().await.expect("commit");
}
