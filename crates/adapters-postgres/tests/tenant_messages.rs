//! A tenant's messages on PostgreSQL: the contract of the versions,
//! previews and senders, the rules of the tables, what a message reads of
//! the tenant's brand and domains, and the cleanup of expired previews.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    ExpiredKind, ExpiredRowCleanup, PgDomainHolders, PgDomainStore, PgHostStore, PgMessageBrand,
    PgMessageSenders, PgMessageTemplates, PgSenderDomains,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::{
    Actor, Caller, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use hodor_notification::api::{
    LanguageTag, MessageBrand, MessageBrandRead, MessagePreview, MessageTemplates, Palette,
    PreviewId, Rgb, SenderDomains,
};
use hodor_notification::testing::tenant_messages::{Stores, run_contract};
use hodor_tenant::api::{DomainPorts, DomainService};
use hodor_tenant::testing::FakeResolver;
use std::sync::Arc;
use time::Duration;

fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

async fn begin(database: &TestDatabase, tenant: &TenantContext) -> Box<dyn UnitOfWork> {
    UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin")
}

#[tokio::test]
async fn the_postgres_stores_pass_the_contract() {
    let database = TestDatabase::start().await;
    run_contract(Stores {
        units_of_work: database.app(),
        templates: &PgMessageTemplates,
        senders: &PgMessageSenders,
    })
    .await;
}

#[tokio::test]
async fn the_tables_refuse_what_saving_never_writes() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let version = "INSERT INTO notification.message_template
                       (tenant_id, template, language, subject, body, changed_by, changed_at)
                   VALUES ($1, 'email_verification', $2, $3, $4, '{\"kind\":\"system\"}', now())";
    let long_subject = "s".repeat(201);
    let long_body = "b".repeat(10_001);
    for (language, subject, body, constraint) in [
        (
            "pt-br",
            "Confirm",
            "Body",
            "message_template_language_written",
        ),
        (
            "english",
            "Confirm",
            "Body",
            "message_template_language_written",
        ),
        ("en", "", "Body", "message_template_subject_bounded"),
        (
            "en",
            long_subject.as_str(),
            "Body",
            "message_template_subject_bounded",
        ),
        ("en", "Confirm", "", "message_template_body_bounded"),
        (
            "en",
            "Confirm",
            long_body.as_str(),
            "message_template_body_bounded",
        ),
    ] {
        let mut transaction = database.app().begin(&tenant).await.expect("begin");
        let error = sqlx::query(version)
            .bind(tenant.tenant_id().as_uuid())
            .bind(language)
            .bind(subject)
            .bind(body)
            .execute(transaction.connection())
            .await
            .expect_err(constraint);
        assert!(error.to_string().contains(constraint), "{error}");
    }
    let sender = "INSERT INTO notification.message_sender
                      (tenant_id, display_name, address, changed_by, changed_at)
                  VALUES ($1, $2, $3, '{\"kind\":\"system\"}', now())";
    let long_name = "n".repeat(101);
    for (display_name, address, constraint) in [
        (
            "",
            "no-reply@acme.example",
            "message_sender_display_name_bounded",
        ),
        (
            long_name.as_str(),
            "no-reply@acme.example",
            "message_sender_display_name_bounded",
        ),
        ("Acme", "no-reply", "message_sender_address_written"),
        (
            "Acme",
            "no-reply@Acme.Example",
            "message_sender_address_written",
        ),
    ] {
        let mut transaction = database.app().begin(&tenant).await.expect("begin");
        let error = sqlx::query(sender)
            .bind(tenant.tenant_id().as_uuid())
            .bind(display_name)
            .bind(address)
            .execute(transaction.connection())
            .await
            .expect_err(constraint);
        assert!(error.to_string().contains(constraint), "{error}");
    }
}

/// A tenant's row whose brand is `branding`.
async fn tenant_branded(database: &TestDatabase, branding: serde_json::Value) -> TenantContext {
    let tenant = TenantContext::assume(TenantId::generate());
    sqlx::query(
        "INSERT INTO tenant.tenant
             (tenant_id, id, slug, display_name, status, settings, created_at, updated_at)
         VALUES ($1, $1, $2, 'Initech', 'active', $3, now(), now())",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(format!("t-{}", tenant.tenant_id().as_uuid().simple()))
    .bind(serde_json::json!({ "branding": branding }))
    .execute(database.owner())
    .await
    .expect("a tenant");
    tenant
}

async fn brand(database: &TestDatabase, tenant: &TenantContext) -> MessageBrandRead {
    let mut uow = begin(database, tenant).await;
    PgMessageBrand.brand(uow.as_mut()).await.expect("the brand")
}

#[tokio::test]
async fn a_message_reads_the_tenants_name_language_and_light_colors() {
    let database = TestDatabase::start().await;
    let themed = tenant_branded(
        &database,
        serde_json::json!({
            "default_language": "pt-BR",
            "theme": {
                "light": { "accent": "#5b2a86", "text_on_accent": "#ffffff", "accent_text": "#4a2270" },
                "dark": { "accent": "#c9a7eb", "text_on_accent": "#1a1a1a", "accent_text": "#d9c2f0" }
            }
        }),
    )
    .await;
    assert_eq!(
        brand(&database, &themed).await,
        MessageBrandRead {
            name: "Initech".to_owned(),
            default_language: Some(LanguageTag::parse("pt-BR").expect("a tag")),
            palette: Some(Palette {
                accent: Rgb([0x5b, 0x2a, 0x86]),
                text_on_accent: Rgb([0xff, 0xff, 0xff]),
                accent_text: Rgb([0x4a, 0x22, 0x70]),
            }),
        }
    );

    // Settings written before the brand existed: English, Hodor's colors.
    let plain = TenantContext::assume(TenantId::generate());
    sqlx::query(
        "INSERT INTO tenant.tenant
             (tenant_id, id, slug, display_name, status, settings, created_at, updated_at)
         VALUES ($1, $1, $2, 'Plain', 'active', '{}', now(), now())",
    )
    .bind(plain.tenant_id().as_uuid())
    .bind(format!("t-{}", plain.tenant_id().as_uuid().simple()))
    .execute(database.owner())
    .await
    .expect("a tenant");
    let read = brand(&database, &plain).await;
    assert_eq!(read.name, "Plain");
    assert_eq!(read.default_language, Some(LanguageTag::english()));
    assert_eq!(read.palette, None);

    // A tenant without a row: no name, which delivery takes from the
    // message instead.
    let gone = brand(&database, &TenantContext::assume(TenantId::generate())).await;
    assert_eq!(gone.name, "");
    assert_eq!(gone.default_language, None);
}

#[tokio::test]
async fn a_sender_domain_is_held_only_by_the_tenant_that_proved_it() {
    let database = TestDatabase::start().await;
    let resolver = FakeResolver::default();
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: Arc::new(FixedClock::at(now())),
    });
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let claimed = domains
        .claim(&acme, "acme.example", Caller::system())
        .await
        .expect("claimed");
    let mut uow = begin(&database, &acme).await;
    assert!(
        !PgSenderDomains
            .holds(uow.as_mut(), "acme.example")
            .await
            .expect("held"),
        "claimed is not verified"
    );
    drop(uow);
    resolver.publish(&claimed);
    domains
        .verify(&acme, claimed.id(), Caller::system())
        .await
        .expect("verified");

    let mut uow = begin(&database, &acme).await;
    assert!(
        PgSenderDomains
            .holds(uow.as_mut(), "acme.example")
            .await
            .expect("held")
    );
    assert!(
        !PgSenderDomains
            .holds(uow.as_mut(), "mail.acme.example")
            .await
            .expect("held"),
        "a subdomain is not the domain"
    );
    drop(uow);
    let mut uow = begin(&database, &globex).await;
    assert!(
        !PgSenderDomains
            .holds(uow.as_mut(), "acme.example")
            .await
            .expect("held")
    );
}

#[tokio::test]
async fn expired_previews_are_removed_by_the_cleanup() {
    let database = TestDatabase::start().await;
    let now = now();
    let tenant = TenantContext::assume(TenantId::generate());
    let expired = PreviewId::generate();
    let current = PreviewId::generate();
    let mut uow = begin(&database, &tenant).await;
    for (id, expires_at) in [
        (expired, now - Duration::seconds(1)),
        (current, now + Duration::minutes(5)),
    ] {
        PgMessageTemplates
            .keep_preview(
                uow.as_mut(),
                &MessagePreview {
                    id,
                    asked_by: Actor::System,
                    html: "<p>Example</p>".to_owned(),
                    expires_at,
                },
            )
            .await
            .expect("kept");
    }
    uow.commit().await.expect("commit");

    let report = ExpiredRowCleanup::new(
        ExpiredKind::MessagePreviews,
        ExpiredKind::MessagePreviews.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    )
    .run(now, 10)
    .await
    .expect("a pass");
    assert_eq!(report.removed, 1);
    assert_eq!(ExpiredKind::MessagePreviews.name(), "message_previews");
    let left: Vec<(sqlx::types::Uuid,)> =
        sqlx::query_as("SELECT id FROM notification.message_preview")
            .fetch_all(database.owner())
            .await
            .expect("previews");
    assert_eq!(left, [(current.as_uuid(),)]);
}
