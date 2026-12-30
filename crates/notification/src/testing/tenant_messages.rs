//! In-memory stores of a tenant's versions, previews and sender, a brand
//! and verified domains for tests, and the contract every store passes.

use crate::api::{
    LanguageTag, MessageBrand, MessageBrandRead, MessagePreview, MessageSender, MessageSenders,
    MessageTemplates, PreviewId, SenderDomains, Template, TemplateVersion,
};
use hodor_kernel::{
    Actor, DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use time::Duration;

type VersionKey = (TenantId, Template, LanguageTag);

/// A tenant's versions, previews and senders, kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTenantMessages {
    versions: Arc<Mutex<BTreeMap<VersionKey, TemplateVersion>>>,
    previews: Arc<Mutex<BTreeMap<(TenantId, PreviewId), MessagePreview>>>,
    senders: Arc<Mutex<BTreeMap<TenantId, MessageSender>>>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl InMemoryTenantMessages {
    /// How many previews are kept, of every tenant.
    #[must_use]
    pub fn previews_kept(&self) -> usize {
        locked(&self.previews).len()
    }
}

#[async_trait::async_trait]
impl MessageTemplates for InMemoryTenantMessages {
    async fn written(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<(Template, LanguageTag)>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut written: Vec<(Template, LanguageTag)> = locked(&self.versions)
            .keys()
            .filter(|(owner, _, _)| *owner == tenant)
            .map(|(_, template, language)| (*template, language.clone()))
            .collect();
        written.sort_by(|a, b| (a.0.key(), &a.1).cmp(&(b.0.key(), &b.1)));
        Ok(written)
    }

    async fn versions_of(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
    ) -> Result<Vec<TemplateVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(locked(&self.versions)
            .iter()
            .filter(|((owner, of, _), _)| *owner == tenant && *of == template)
            .map(|(_, version)| version.clone())
            .collect())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<Option<TemplateVersion>, DomainError> {
        let key = (uow.tenant().tenant_id(), template, language.clone());
        Ok(locked(&self.versions).get(&key).cloned())
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &TemplateVersion,
    ) -> Result<(), DomainError> {
        let key = (
            uow.tenant().tenant_id(),
            version.template,
            version.language.clone(),
        );
        locked(&self.versions).insert(key, version.clone());
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        template: Template,
        language: &LanguageTag,
    ) -> Result<bool, DomainError> {
        let key = (uow.tenant().tenant_id(), template, language.clone());
        Ok(locked(&self.versions).remove(&key).is_some())
    }

    async fn keep_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        preview: &MessagePreview,
    ) -> Result<(), DomainError> {
        locked(&self.previews).insert((uow.tenant().tenant_id(), preview.id), preview.clone());
        Ok(())
    }

    async fn find_preview(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PreviewId,
        now: Timestamp,
    ) -> Result<Option<MessagePreview>, DomainError> {
        Ok(locked(&self.previews)
            .get(&(uow.tenant().tenant_id(), id))
            .filter(|preview| preview.expires_at > now)
            .cloned())
    }
}

#[async_trait::async_trait]
impl MessageSenders for InMemoryTenantMessages {
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<MessageSender>, DomainError> {
        Ok(locked(&self.senders)
            .get(&uow.tenant().tenant_id())
            .cloned())
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        sender: &MessageSender,
    ) -> Result<(), DomainError> {
        locked(&self.senders).insert(uow.tenant().tenant_id(), sender.clone());
        Ok(())
    }

    async fn remove(&self, uow: &mut dyn UnitOfWork) -> Result<bool, DomainError> {
        Ok(locked(&self.senders)
            .remove(&uow.tenant().tenant_id())
            .is_some())
    }
}

/// A brand for tests: the same for every tenant unless set for one.
#[derive(Debug, Clone)]
pub struct FixedBrand {
    default: MessageBrandRead,
    of_tenant: Arc<Mutex<BTreeMap<TenantId, MessageBrandRead>>>,
}

impl Default for FixedBrand {
    fn default() -> Self {
        Self {
            default: MessageBrandRead {
                name: "Example".to_owned(),
                default_language: None,
                palette: None,
            },
            of_tenant: Arc::default(),
        }
    }
}

impl FixedBrand {
    /// Gives a tenant its brand.
    pub fn set(&self, tenant: TenantId, brand: MessageBrandRead) {
        locked(&self.of_tenant).insert(tenant, brand);
    }
}

#[async_trait::async_trait]
impl MessageBrand for FixedBrand {
    async fn brand(&self, uow: &mut dyn UnitOfWork) -> Result<MessageBrandRead, DomainError> {
        Ok(locked(&self.of_tenant)
            .get(&uow.tenant().tenant_id())
            .cloned()
            .unwrap_or_else(|| self.default.clone()))
    }
}

/// The domains each tenant holds, for tests.
#[derive(Debug, Clone, Default)]
pub struct HeldDomains {
    held: Arc<Mutex<BTreeSet<(TenantId, String)>>>,
}

impl HeldDomains {
    /// The tenant holds `domain` from now on.
    pub fn hold(&self, tenant: TenantId, domain: &str) {
        locked(&self.held).insert((tenant, domain.to_owned()));
    }

    /// The tenant no longer holds `domain`.
    pub fn release(&self, tenant: TenantId, domain: &str) {
        locked(&self.held).remove(&(tenant, domain.to_owned()));
    }
}

#[async_trait::async_trait]
impl SenderDomains for HeldDomains {
    async fn holds(&self, uow: &mut dyn UnitOfWork, domain: &str) -> Result<bool, DomainError> {
        Ok(locked(&self.held).contains(&(uow.tenant().tenant_id(), domain.to_owned())))
    }
}

/// The stores under test.
#[derive(Clone)]
pub struct Stores<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The versions and previews under test.
    pub templates: &'a dyn MessageTemplates,
    /// The senders under test.
    pub senders: &'a dyn MessageSenders,
}

impl std::fmt::Debug for Stores<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stores").finish_non_exhaustive()
    }
}

/// A whole-second moment, so that stored timestamps compare equal after a
/// round trip through any storage.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

fn tag(written: &str) -> LanguageTag {
    LanguageTag::parse(written).expect("a tag")
}

/// A good version of `template` in `language`.
///
/// # Panics
///
/// Never: the version is good.
#[must_use]
pub fn version(template: Template, language: &str, subject: &str) -> TemplateVersion {
    let body = match template.required() {
        Some("link") => "Hello,\n\n[Open]({{link}})\n",
        Some("code") => "Your code: **{{code}}**",
        Some("due_at") => "On {{due_at}}.",
        Some("alert") => "Alert: {{alert}}.",
        _ => "Hello from {{tenant_name}}.",
    };
    TemplateVersion::write(
        template,
        tag(language),
        subject,
        body,
        Actor::User(UserId::generate()),
        MOMENT,
    )
    .expect("a good version")
}

/// Runs `$body`, a future that uses `$uow`, in a unit of work of
/// `$tenant` that is committed after it.
macro_rules! in_tenant {
    ($stores:expr, $tenant:expr, |$uow:ident| $body:expr) => {{
        let mut unit = $stores.units_of_work.begin($tenant).await.expect("begin");
        let $uow: &mut dyn UnitOfWork = unit.as_mut();
        let found = $body.await.expect("works");
        unit.commit().await.expect("commit");
        found
    }};
}

/// Runs every rule a store of a tenant's messages obeys.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_contract(stores: Stores<'_>) {
    a_version_comes_back_as_it_was_and_is_replaced_whole(&stores).await;
    versions_are_listed_by_template_and_language(&stores).await;
    versions_and_senders_are_invisible_to_other_tenants(&stores).await;
    a_preview_is_read_only_in_its_tenant_and_until_it_expires(&stores).await;
    a_sender_is_one_per_tenant(&stores).await;
}

fn new_tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

async fn a_version_comes_back_as_it_was_and_is_replaced_whole(stores: &Stores<'_>) {
    let tenant = new_tenant();
    let first = version(Template::EmailVerification, "pt-BR", "Primeiro");
    let templates = stores.templates;
    let put = first.clone();
    in_tenant!(stores, &tenant, |uow| templates.put(uow, &put));
    let found = in_tenant!(stores, &tenant, |uow| templates.find(
        uow,
        Template::EmailVerification,
        &tag("pt-BR")
    ));
    assert_eq!(found, Some(first));

    let second = version(Template::EmailVerification, "pt-BR", "Segundo");
    let put = second.clone();
    in_tenant!(stores, &tenant, |uow| templates.put(uow, &put));
    let versions = in_tenant!(stores, &tenant, |uow| templates
        .versions_of(uow, Template::EmailVerification));
    assert_eq!(versions, vec![second]);

    let removed = in_tenant!(stores, &tenant, |uow| templates.remove(
        uow,
        Template::EmailVerification,
        &tag("pt-BR")
    ));
    assert!(removed);
    let again = in_tenant!(stores, &tenant, |uow| templates.remove(
        uow,
        Template::EmailVerification,
        &tag("pt-BR")
    ));
    assert!(!again);
}

async fn versions_are_listed_by_template_and_language(stores: &Stores<'_>) {
    let tenant = new_tenant();
    let templates = stores.templates;
    for (template, language) in [
        (Template::SignInCode, "es"),
        (Template::EmailVerification, "pt-BR"),
        (Template::EmailVerification, "en"),
        (Template::SignInCode, "de"),
    ] {
        let put = version(template, language, "Subject");
        in_tenant!(stores, &tenant, |uow| templates.put(uow, &put));
    }
    let written = in_tenant!(stores, &tenant, |uow| templates.written(uow));
    assert_eq!(
        written,
        vec![
            (Template::EmailVerification, tag("en")),
            (Template::EmailVerification, tag("pt-BR")),
            (Template::SignInCode, tag("de")),
            (Template::SignInCode, tag("es")),
        ]
    );
    let of_code = in_tenant!(stores, &tenant, |uow| templates
        .versions_of(uow, Template::SignInCode));
    let mut languages: Vec<String> = of_code.iter().map(|v| v.language.to_string()).collect();
    languages.sort();
    assert_eq!(languages, ["de", "es"]);
}

async fn versions_and_senders_are_invisible_to_other_tenants(stores: &Stores<'_>) {
    let (owner, other) = (new_tenant(), new_tenant());
    let templates = stores.templates;
    let senders = stores.senders;
    let put = version(Template::PasswordChanged, "en", "Mine");
    in_tenant!(stores, &owner, |uow| templates.put(uow, &put));
    let sender = MessageSender::new("Owner", "no-reply@owner.example", Actor::System, MOMENT)
        .expect("a sender");
    in_tenant!(stores, &owner, |uow| senders.put(uow, &sender));

    let (written, found, removed) = in_tenant!(stores, &other, |uow| async move {
        let written = templates.written(&mut *uow).await?;
        let found = templates
            .find(&mut *uow, Template::PasswordChanged, &tag("en"))
            .await?;
        let removed = templates
            .remove(&mut *uow, Template::PasswordChanged, &tag("en"))
            .await?;
        Ok::<_, DomainError>((written, found, removed))
    });
    assert!(written.is_empty());
    assert_eq!(found, None);
    assert!(!removed);
    let (sender_found, sender_removed) = in_tenant!(stores, &other, |uow| async move {
        let found = senders.find(&mut *uow).await?;
        let removed = senders.remove(&mut *uow).await?;
        Ok::<_, DomainError>((found, removed))
    });
    assert_eq!(sender_found, None);
    assert!(!sender_removed);

    // The owner's are still there.
    let still = in_tenant!(stores, &owner, |uow| async move {
        let version = templates
            .find(&mut *uow, Template::PasswordChanged, &tag("en"))
            .await?;
        let sender = senders.find(&mut *uow).await?;
        Ok::<_, DomainError>((version.is_some(), sender.is_some()))
    });
    assert_eq!(still, (true, true));
}

async fn a_preview_is_read_only_in_its_tenant_and_until_it_expires(stores: &Stores<'_>) {
    let (owner, other) = (new_tenant(), new_tenant());
    let templates = stores.templates;
    let preview = MessagePreview {
        id: PreviewId::generate(),
        asked_by: Actor::User(UserId::generate()),
        html: "<!DOCTYPE html><p>preview</p>".to_owned(),
        expires_at: MOMENT + Duration::minutes(5),
    };
    let kept = preview.clone();
    in_tenant!(stores, &owner, |uow| templates.keep_preview(uow, &kept));
    let id = preview.id;
    let found = in_tenant!(stores, &owner, |uow| templates
        .find_preview(uow, id, MOMENT));
    assert_eq!(found, Some(preview));
    let elsewhere = in_tenant!(stores, &other, |uow| templates
        .find_preview(uow, id, MOMENT));
    assert_eq!(elsewhere, None);
    let expired = in_tenant!(stores, &owner, |uow| templates.find_preview(
        uow,
        id,
        MOMENT + Duration::minutes(5)
    ));
    assert_eq!(expired, None);
}

async fn a_sender_is_one_per_tenant(stores: &Stores<'_>) {
    let tenant = new_tenant();
    let senders = stores.senders;
    let first =
        MessageSender::new("First", "first@acme.example", Actor::System, MOMENT).expect("a sender");
    let second = MessageSender::new(
        "Second",
        "second@acme.example",
        Actor::User(UserId::generate()),
        MOMENT + Duration::seconds(1),
    )
    .expect("a sender");
    for sender in [first, second.clone()] {
        in_tenant!(stores, &tenant, |uow| senders.put(uow, &sender));
    }
    let found = in_tenant!(stores, &tenant, |uow| senders.find(uow));
    assert_eq!(found, Some(second));
    let removed = in_tenant!(stores, &tenant, |uow| senders.remove(uow));
    assert!(removed);
    let gone = in_tenant!(stores, &tenant, |uow| senders.find(uow));
    assert_eq!(gone, None);
}
