//! A tenant's messages, on in-memory ports: its versions, their preview,
//! its sender, and how the worker writes and sends each message with them.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, Caller, Clock as _, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId,
};
use hodor_notification::api::{
    DeliveryService, EnqueueMessage, LanguageTag, LinkBase, Locale, MessageBrandRead, MessagePorts,
    MessageService, NotInUse, Palette, PreviewRequest, Rgb, Template, TemplateSource,
    TenantMessagePorts,
};
use hodor_notification::testing::tenant_messages::{
    FixedBrand, HeldDomains, InMemoryTenantMessages, Stores, run_contract,
};
use hodor_notification::testing::{InMemoryMessages, RecordingSender};
use std::sync::Arc;
use time::Duration;

const LINK: &str = "https://login.example.com/tenants/acme/account/reset-password#token=0a1b2c";

struct World {
    units_of_work: Arc<InMemoryUnitOfWorkFactory>,
    queue: InMemoryMessages,
    stores: InMemoryTenantMessages,
    brand: FixedBrand,
    domains: HeldDomains,
    sender: Arc<RecordingSender>,
    clock: Arc<FixedClock>,
    service: MessageService,
    delivery: DeliveryService,
    tenant: TenantContext,
}

fn world(senders_allowed: bool) -> World {
    let units_of_work = Arc::new(InMemoryUnitOfWorkFactory::default());
    let queue = InMemoryMessages::default();
    let stores = InMemoryTenantMessages::default();
    let brand = FixedBrand::default();
    let domains = HeldDomains::default();
    let sender = Arc::new(RecordingSender::default());
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let service = MessageService::new(
        MessagePorts {
            units_of_work: units_of_work.clone(),
            templates: Arc::new(stores.clone()),
            senders: Arc::new(stores.clone()),
            brand: Arc::new(brand.clone()),
            domains: Arc::new(domains.clone()),
            clock: clock.clone(),
        },
        senders_allowed,
    );
    let delivery = DeliveryService::new(
        units_of_work.clone(),
        Arc::new(queue.clone()),
        Arc::new(queue.clone()),
        sender.clone(),
        clock.clone(),
    )
    .with_tenant_messages(TenantMessagePorts {
        templates: Arc::new(stores.clone()),
        senders: Arc::new(stores.clone()),
        brand: Arc::new(brand.clone()),
        domains: Arc::new(domains.clone()),
        senders_allowed,
    });
    let tenant = TenantContext::assume(TenantId::generate());
    brand.set(
        tenant.tenant_id(),
        MessageBrandRead {
            name: "Acme".to_owned(),
            default_language: None,
            palette: None,
        },
    );
    World {
        units_of_work,
        queue,
        stores,
        brand,
        domains,
        sender,
        clock,
        service,
        delivery,
        tenant,
    }
}

fn administrator() -> Caller {
    Caller {
        actor: Actor::User(UserId::generate()),
        correlation_id: hodor_kernel::CorrelationId::generate(),
    }
}

impl World {
    async fn enqueue(&self, template: Template, locale: &str) {
        let notifier = hodor_notification::api::Notifier::new(
            Arc::new(self.queue.clone()),
            self.clock.clone(),
        );
        let variables = template
            .variables()
            .iter()
            .map(|name| {
                let value = match *name {
                    "link" => LINK.to_owned(),
                    "tenant_name" => "Acme".to_owned(),
                    "code" => "987654".to_owned(),
                    other => format!("the {other}"),
                };
                ((*name).to_owned(), value)
            })
            .collect();
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        notifier
            .enqueue(
                uow.as_mut(),
                EnqueueMessage {
                    recipient: "person@example.com".to_owned(),
                    template,
                    locale: Locale::parse(locale).expect("a locale"),
                    variables,
                    expires_at: self.clock.now() + Duration::hours(1),
                },
            )
            .await
            .expect("enqueue");
        uow.commit().await.expect("commit");
    }

    async fn save(&self, template: &str, language: &str, subject: &str, body: &str) {
        self.service
            .save(
                &self.tenant,
                template,
                language,
                subject,
                body,
                administrator(),
            )
            .await
            .expect("saved");
    }

    async fn deliver(&self) {
        let report = self.delivery.deliver_pending(100).await.expect("deliver");
        assert_eq!(report.sent, 1, "{report:?}");
    }

    fn last_sent_event(&self) -> Sent {
        let event = self
            .units_of_work
            .committed_events()
            .into_iter()
            .rev()
            .find(|event| event.event_type == "notification.message_sent")
            .expect("sent");
        Sent {
            language: event.payload["language"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            template_source: event.payload["template_source"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            sender: event.payload["sender"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            has_recipient: event.payload.get("recipient").is_some(),
        }
    }
}

/// What `notification.message_sent` said.
#[derive(Debug, PartialEq, Eq)]
struct Sent {
    language: String,
    template_source: String,
    sender: String,
    has_recipient: bool,
}

#[tokio::test]
async fn the_in_memory_stores_pass_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryTenantMessages::default();
    run_contract(Stores {
        units_of_work: &units_of_work,
        templates: &stores,
        senders: &stores,
    })
    .await;
}

#[tokio::test]
async fn an_administrator_reads_hodors_own_then_saves_and_removes_a_version() {
    let world = world(false);
    let own = world
        .service
        .read(&world.tenant, "email_verification", "pt-br")
        .await
        .expect("Hodor's own");
    assert_eq!(own.source, TemplateSource::BuiltIn);
    assert_eq!(own.language.as_str(), "pt-BR");
    assert!(own.body.contains("({{link}})"), "{}", own.body);
    assert_eq!(own.changed_at, None);

    let missing = world
        .service
        .read(&world.tenant, "email_verification", "es")
        .await
        .expect_err("neither");
    assert_eq!(missing.code(), "notification.template_not_found");

    world
        .save(
            "email_verification",
            "es",
            "Confirme en {{tenant_name}}",
            "[Confirmar]({{link}})",
        )
        .await;
    let saved = world
        .service
        .read(&world.tenant, "email_verification", "es")
        .await
        .expect("saved");
    assert_eq!(saved.source, TemplateSource::Tenant);
    assert!(saved.changed_at.is_some());

    let listed = world.service.list(&world.tenant).await.expect("list");
    assert_eq!(listed.len(), 16);
    let verification = listed
        .iter()
        .find(|summary| summary.template == Template::EmailVerification)
        .expect("listed");
    assert_eq!(
        verification.languages,
        vec![LanguageTag::parse("es").expect("tag")]
    );

    world
        .service
        .remove(&world.tenant, "email_verification", "es", administrator())
        .await
        .expect("removed");
    let again = world
        .service
        .remove(&world.tenant, "email_verification", "es", administrator())
        .await
        .expect_err("gone");
    assert_eq!(again.code(), "notification.template_not_found");
    assert_eq!(
        world.units_of_work.committed_event_types(),
        [
            "notification.template_changed",
            "notification.template_removed"
        ]
    );
    let changed = &world.units_of_work.committed_events()[0].payload;
    assert_eq!(changed["template"], "email_verification");
    assert_eq!(changed["language"], "es");
    assert_eq!(changed["subject"], "Confirme en {{tenant_name}}");
    assert_eq!(changed["body"], "[Confirmar]({{link}})");
}

#[tokio::test]
async fn saving_refuses_what_breaks_a_rule_and_an_eleventh_language() {
    let world = world(false);
    let refused = |template: &'static str,
                   language: &'static str,
                   subject: &'static str,
                   body: &'static str| {
        let service = world.service.clone();
        let tenant = world.tenant.clone();
        async move {
            service
                .save(&tenant, template, language, subject, body, administrator())
                .await
                .expect_err("refused")
                .code()
                .to_owned()
        }
    };
    assert_eq!(
        refused("nope", "en", "S", "B").await,
        "notification.unknown_template"
    );
    assert_eq!(
        refused("email_verification", "english", "S", "[a]({{link}})").await,
        "notification.language_invalid"
    );
    assert_eq!(
        refused("email_verification", "en", "S", "<b>x</b> [a]({{link}})").await,
        "notification.template_invalid"
    );
    assert_eq!(
        refused("email_verification", "en", "S", "[a]({{link}}) {{code}}").await,
        "notification.template_variable_unknown"
    );
    assert_eq!(
        refused("email_verification", "en", "S", "No link").await,
        "notification.template_variable_required"
    );
    assert_eq!(
        refused("sign_in_code", "en", "Your {{code}}", "{{code}}").await,
        "notification.template_variable_required"
    );

    for language in [
        "en", "pt-BR", "es", "fr", "de", "it", "nl", "sv", "fi", "da",
    ] {
        world
            .save(
                "password_changed",
                language,
                "Changed",
                "Changed at {{tenant_name}}.",
            )
            .await;
    }
    // A tenth language already written is replaced; an eleventh is refused.
    world
        .save(
            "already_registered",
            "da",
            "Hej",
            "Hej fra {{tenant_name}}.",
        )
        .await;
    let error = world
        .service
        .save(
            &world.tenant,
            "password_changed",
            "pl",
            "Zmiana",
            "Zmiana w {{tenant_name}}.",
            administrator(),
        )
        .await
        .expect_err("eleventh");
    assert_eq!(error.code(), "notification.too_many_languages");
    assert_eq!(error.kind(), hodor_kernel::ErrorKind::Conflict);
}

#[tokio::test]
async fn a_preview_writes_sample_values_records_nothing_and_is_kept_only_for_the_console() {
    let world = world(false);
    world.brand.set(
        world.tenant.tenant_id(),
        MessageBrandRead {
            name: "Initech".to_owned(),
            default_language: None,
            palette: Some(Palette {
                accent: Rgb([0x11, 0x22, 0x33]),
                text_on_accent: Rgb([0xff, 0xff, 0xff]),
                accent_text: Rgb([0x22, 0x33, 0x44]),
            }),
        },
    );
    let base = LinkBase::installation("https://login.example.com", "acme");
    let request = PreviewRequest {
        template: "email_verification",
        language: "en",
        subject: "Welcome to {{tenant_name}}",
        body: "Hi.\n\n[Confirm your address]({{link}})\n\nUntil {{expires_at}}.",
        base: &base,
        keep_for: None,
    };
    let preview = world
        .service
        .preview(&world.tenant, request)
        .await
        .expect("previewed");
    assert_eq!(preview.subject, "Welcome to Initech");
    assert!(preview.text.contains(
        "Confirm your address\nhttps://login.example.com/tenants/acme/account/complete-registration#token=preview\n"
    ));
    assert!(preview.html.contains("background-color:#112233;"));
    assert!(preview.text.contains(" UTC."));
    assert_eq!(preview.kept, None);
    assert_eq!(world.stores.previews_kept(), 0);

    let asker = Actor::User(UserId::generate());
    let kept = world
        .service
        .preview(
            &world.tenant,
            PreviewRequest {
                keep_for: Some(asker),
                ..request
            },
        )
        .await
        .expect("previewed")
        .kept
        .expect("kept");
    let html = world
        .service
        .read_preview(&world.tenant, kept, asker)
        .await
        .expect("read");
    assert_eq!(html, preview.html);
    // Another person, another tenant, or after five minutes: not found.
    let other = world
        .service
        .read_preview(&world.tenant, kept, Actor::User(UserId::generate()))
        .await
        .expect_err("another person");
    assert_eq!(other.code(), "notification.preview_not_found");
    let elsewhere = world
        .service
        .read_preview(&TenantContext::assume(TenantId::generate()), kept, asker)
        .await
        .expect_err("another tenant");
    assert_eq!(elsewhere.code(), "notification.preview_not_found");
    world.clock.advance(Duration::minutes(5));
    assert!(
        world
            .service
            .read_preview(&world.tenant, kept, asker)
            .await
            .is_err()
    );
    assert!(world.units_of_work.committed_event_types().is_empty());

    let refused = world
        .service
        .preview(
            &world.tenant,
            PreviewRequest {
                body: "[Pay here](https://example.net)",
                ..request
            },
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "notification.template_invalid");
}

#[tokio::test]
async fn a_sender_is_set_only_on_a_domain_the_tenant_holds_and_while_the_installation_allows() {
    let closed = world(false);
    let error = closed
        .service
        .set_sender(
            &closed.tenant,
            "Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect_err("not allowed");
    assert_eq!(error.code(), "notification.tenant_senders_not_allowed");

    let world = world(true);
    let error = world
        .service
        .set_sender(
            &world.tenant,
            "Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect_err("not held");
    assert_eq!(error.code(), "notification.sender_domain_not_verified");
    // Another tenant holding it changes nothing.
    world.domains.hold(TenantId::generate(), "acme.example");
    let error = world
        .service
        .set_sender(
            &world.tenant,
            "Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect_err("held by another");
    assert_eq!(error.code(), "notification.sender_domain_not_verified");
    // A subdomain is verified apart.
    world.domains.hold(world.tenant.tenant_id(), "acme.example");
    let error = world
        .service
        .set_sender(
            &world.tenant,
            "Acme",
            "no-reply@mail.acme.example",
            administrator(),
        )
        .await
        .expect_err("subdomain");
    assert_eq!(error.code(), "notification.sender_domain_not_verified");
    let error = world
        .service
        .set_sender(
            &world.tenant,
            " Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect_err("invalid");
    assert_eq!(error.code(), "notification.sender_invalid");

    let set = world
        .service
        .set_sender(
            &world.tenant,
            "Acme",
            "No-Reply@ACME.example",
            administrator(),
        )
        .await
        .expect("set");
    assert_eq!(set.sender.address, "No-Reply@acme.example");
    assert!(set.in_use());

    world
        .domains
        .release(world.tenant.tenant_id(), "acme.example");
    let read = world.service.sender(&world.tenant).await.expect("read");
    assert_eq!(read.not_in_use, Some(NotInUse::DomainNotVerified));

    world
        .service
        .remove_sender(&world.tenant, administrator())
        .await
        .expect("removed");
    let error = world.service.sender(&world.tenant).await.expect_err("none");
    assert_eq!(error.code(), "notification.sender_not_found");
    assert_eq!(
        world.units_of_work.committed_event_types(),
        ["notification.sender_changed", "notification.sender_removed"]
    );
}

#[tokio::test]
async fn every_message_is_html_with_its_text_from_hodors_own_without_a_version() {
    let world = world(false);
    world.enqueue(Template::PasswordRecovery, "en").await;
    world.deliver().await;
    let sent = &world.sender.sent()[0];
    assert_eq!(sent.subject, "Choose a new password for Acme");
    assert_eq!(sent.from, None);
    assert!(
        sent.body
            .contains(&format!("Choose a new password\n{LINK}\n"))
    );
    assert!(sent.html.starts_with("<!DOCTYPE html>"));
    assert!(sent.html.contains("background-color:#007b92;"));
    assert_eq!(
        world.last_sent_event(),
        Sent {
            language: "en".to_owned(),
            template_source: "built_in".to_owned(),
            sender: "installation".to_owned(),
            has_recipient: false,
        }
    );
}

#[tokio::test]
async fn the_tenants_version_is_chosen_at_delivery_in_the_persons_language() {
    let world = world(false);
    world.enqueue(Template::PasswordRecovery, "pt-PT").await;
    // Saved after the message was asked for, before it was sent.
    world
        .save(
            "password_recovery",
            "pt-BR",
            "Nova senha em {{tenant_name}}",
            "Olá.\n\n[Escolher]({{link}})\n\nAté {{expires_at}}.",
        )
        .await;
    world.deliver().await;
    let sent = &world.sender.sent()[0];
    assert_eq!(sent.subject, "Nova senha em Acme");
    assert!(sent.html.contains("lang=\"pt-BR\""));
    assert_eq!(world.last_sent_event().language, "pt-BR");
    assert_eq!(world.last_sent_event().template_source, "tenant");
}

#[tokio::test]
async fn a_message_falls_back_to_the_tenants_default_language_before_english() {
    let world = world(false);
    world.brand.set(
        world.tenant.tenant_id(),
        MessageBrandRead {
            name: "Acme".to_owned(),
            default_language: Some(LanguageTag::parse("pt-BR").expect("tag")),
            palette: None,
        },
    );
    world.enqueue(Template::PasswordChanged, "de").await;
    world.deliver().await;
    assert_eq!(
        world.sender.sent()[0].subject,
        "Sua senha em Acme foi alterada"
    );
    assert_eq!(world.last_sent_event().template_source, "built_in");
}

#[tokio::test]
async fn a_version_that_cannot_be_written_at_delivery_is_replaced_by_hodors_own() {
    let world = world(false);
    // A version a later rule refuses, stored as an earlier Hodor kept it.
    let broken = hodor_notification::api::TemplateVersion {
        template: Template::PasswordRecovery,
        language: LanguageTag::english(),
        subject: "Recover".to_owned(),
        body: "<b>Recover</b> [here]({{link}})".to_owned(),
        changed_by: Actor::System,
        changed_at: Timestamp::UNIX_EPOCH,
    };
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    hodor_notification::api::MessageTemplates::put(&world.stores, uow.as_mut(), &broken)
        .await
        .expect("put");
    uow.commit().await.expect("commit");

    world.enqueue(Template::PasswordRecovery, "en").await;
    world.deliver().await;
    assert_eq!(
        world.sender.sent()[0].subject,
        "Choose a new password for Acme"
    );
    assert_eq!(world.last_sent_event().template_source, "built_in");
    assert_eq!(world.last_sent_event().language, "en");
}

#[tokio::test]
async fn the_tenants_sender_is_used_only_while_allowed_and_its_domain_is_held() {
    let world = world(true);
    world.domains.hold(world.tenant.tenant_id(), "acme.example");
    world
        .service
        .set_sender(
            &world.tenant,
            "Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect("set");
    world.enqueue(Template::PasswordChanged, "en").await;
    world.deliver().await;
    let sent = &world.sender.sent()[0];
    let from = sent.from.as_ref().expect("the tenant's");
    assert_eq!(from.address, "no-reply@acme.example");
    assert_eq!(from.display_name, "Acme");
    assert_eq!(world.last_sent_event().sender, "tenant");

    // The domain lost: the message goes, from the installation's address.
    world
        .domains
        .release(world.tenant.tenant_id(), "acme.example");
    world.enqueue(Template::PasswordChanged, "en").await;
    world.deliver().await;
    assert_eq!(world.sender.sent()[1].from, None);
    assert_eq!(world.last_sent_event().sender, "installation");
}

#[tokio::test]
async fn a_sender_kept_from_before_is_not_used_once_the_installation_stops_allowing_it() {
    let allowed = world(true);
    allowed
        .domains
        .hold(allowed.tenant.tenant_id(), "acme.example");
    allowed
        .service
        .set_sender(
            &allowed.tenant,
            "Acme",
            "no-reply@acme.example",
            administrator(),
        )
        .await
        .expect("set");
    // The same stores, read by a worker whose installation turned senders
    // off.
    let delivery = DeliveryService::new(
        allowed.units_of_work.clone(),
        Arc::new(allowed.queue.clone()),
        Arc::new(allowed.queue.clone()),
        allowed.sender.clone(),
        allowed.clock.clone(),
    )
    .with_tenant_messages(TenantMessagePorts {
        templates: Arc::new(allowed.stores.clone()),
        senders: Arc::new(allowed.stores.clone()),
        brand: Arc::new(allowed.brand.clone()),
        domains: Arc::new(allowed.domains.clone()),
        senders_allowed: false,
    });
    allowed.enqueue(Template::PasswordChanged, "en").await;
    assert_eq!(delivery.deliver_pending(10).await.expect("deliver").sent, 1);
    assert_eq!(allowed.sender.sent()[0].from, None);
    let read = MessageService::new(
        MessagePorts {
            units_of_work: allowed.units_of_work.clone(),
            templates: Arc::new(allowed.stores.clone()),
            senders: Arc::new(allowed.stores.clone()),
            brand: Arc::new(allowed.brand.clone()),
            domains: Arc::new(allowed.domains.clone()),
            clock: allowed.clock.clone(),
        },
        false,
    )
    .sender(&allowed.tenant)
    .await
    .expect("read");
    assert_eq!(read.not_in_use, Some(NotInUse::NotAllowed));
}
