//! Text messages through the queue: sent to the gateway, retried, refused
//! for good, and left to expire when the installation has no gateway. See
//! `docs/architecture/contexts/notification.md`, "Text messages".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{TenantContext, TenantId, Timestamp, UnitOfWorkFactory};
use hodor_notification::api::{
    DeliveryReport, DeliveryService, EnqueueMessage, Locale, MessageStatus, Notifier, Template,
    TextMessageCounts,
};
use hodor_notification::testing::{InMemoryMessages, RecordingSender, RecordingTextSender};
use std::sync::Arc;
use time::Duration;

struct World {
    units_of_work: Arc<InMemoryUnitOfWorkFactory>,
    messages: InMemoryMessages,
    emails: Arc<RecordingSender>,
    texts: Arc<RecordingTextSender>,
    clock: Arc<FixedClock>,
    notifier: Notifier,
    delivery: DeliveryService,
    tenant: TenantContext,
}

fn world(with_gateway: bool) -> World {
    let units_of_work = Arc::new(InMemoryUnitOfWorkFactory::default());
    let messages = InMemoryMessages::default();
    let emails = Arc::new(RecordingSender::default());
    let texts = Arc::new(RecordingTextSender::default());
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let mut delivery = DeliveryService::new(
        units_of_work.clone(),
        Arc::new(messages.clone()),
        Arc::new(messages.clone()),
        emails.clone(),
        clock.clone(),
    );
    if with_gateway {
        delivery = delivery.with_text_messages(texts.clone());
    }
    World {
        notifier: Notifier::new(Arc::new(messages.clone()), clock.clone()),
        delivery,
        units_of_work,
        messages,
        emails,
        texts,
        clock,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn code_text(number: &str, locale: &str) -> EnqueueMessage {
    EnqueueMessage {
        recipient: number.to_owned(),
        template: Template::SignInCodeText,
        locale: Locale::parse(locale).expect("valid locale"),
        variables: [
            ("code", "482913"),
            ("tenant_name", "Acme"),
            ("host", "id.example.com"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect(),
        expires_at: Timestamp::UNIX_EPOCH + Duration::minutes(5),
    }
}

impl World {
    async fn enqueue(&self, command: EnqueueMessage) {
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        self.notifier
            .enqueue(uow.as_mut(), command)
            .await
            .expect("enqueue");
        uow.commit().await.expect("commit");
    }

    async fn deliver(&self) -> DeliveryReport {
        self.delivery.deliver_pending(100).await.expect("deliver")
    }

    fn status(&self) -> MessageStatus {
        self.messages.of_tenant(self.tenant.tenant_id())[0]
            .snapshot()
            .status
    }
}

#[tokio::test]
async fn a_text_is_written_in_its_language_and_handed_to_the_gateway() {
    let world = world(true);
    assert_eq!(world.delivery.text_message_provider(), Some("http"));
    world.enqueue(code_text("+5511912345678", "pt-BR")).await;

    let report = world.deliver().await;

    assert_eq!(report.sent, 1);
    assert_eq!(
        report.text_messages,
        TextMessageCounts {
            sent: 1,
            failed: 0,
            expired: 0
        }
    );
    let sent = world.texts.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "+5511912345678");
    assert!(sent[0].body.starts_with("Use 482913 para entrar em Acme."));
    assert!(sent[0].body.ends_with("@id.example.com #482913"));
    assert!(world.emails.sent().is_empty());
    assert_eq!(world.status(), MessageStatus::Sent);
    // Nothing of the text stays stored or reaches an event.
    let events = format!("{:?}", world.units_of_work.committed_events());
    assert!(!events.contains("482913") && !events.contains("5511912345678"));
    assert!(events.contains("text_message"), "{events}");
    let stored = &world.messages.of_tenant(world.tenant.tenant_id())[0];
    assert!(stored.snapshot().variables.is_empty());
}

#[tokio::test]
async fn a_text_the_gateway_did_not_accept_is_tried_again_within_its_life() {
    let world = world(true);
    world.enqueue(code_text("+5511912345678", "en")).await;
    world.texts.refuse(true);
    assert_eq!(world.deliver().await.retrying, 1);
    world.texts.refuse(false);
    world.clock.advance(Duration::seconds(30));
    assert_eq!(world.deliver().await.text_messages.sent, 1);

    // Past its five minutes, a text that was never accepted is dropped.
    let world = self::world(true);
    world.enqueue(code_text("+5511912345678", "en")).await;
    world.texts.refuse(true);
    for _ in 0..4 {
        world.deliver().await;
        world.clock.advance(Duration::minutes(2));
    }
    assert_eq!(world.status(), MessageStatus::Expired);
    assert!(world.texts.sent().is_empty());
}

#[tokio::test]
async fn a_text_refused_for_good_fails_at_once() {
    let world = world(true);
    world.enqueue(code_text("+5511900000000", "en")).await;
    let report = world.deliver().await;
    assert_eq!(report.text_messages.failed, 1);
    assert_eq!(world.status(), MessageStatus::Failed);
    let stored = &world.messages.of_tenant(world.tenant.tenant_id())[0];
    assert_eq!(
        stored.snapshot().last_error.as_deref(),
        Some("notification.text_message_refused")
    );
}

#[tokio::test]
async fn without_a_gateway_a_text_waits_untried_and_expires_with_its_code() {
    let world = world(false);
    assert_eq!(world.delivery.text_message_provider(), None);
    world.enqueue(code_text("+5511912345678", "en")).await;

    let report = world.deliver().await;
    assert_eq!(report.skipped, 1);
    assert_eq!(report.handled(), 0);
    let stored = &world.messages.of_tenant(world.tenant.tenant_id())[0];
    assert_eq!(stored.snapshot().attempts, 0);
    assert_eq!(world.status(), MessageStatus::Pending);
    // Not due again before it expires.
    world.clock.advance(Duration::minutes(4));
    assert_eq!(world.deliver().await, DeliveryReport::default());
    world.clock.advance(Duration::minutes(1));
    let report = world.deliver().await;
    assert_eq!(report.text_messages.expired, 1);
    assert_eq!(world.status(), MessageStatus::Expired);
}

#[tokio::test]
async fn a_text_is_refused_for_a_recipient_that_is_not_a_number() {
    let world = world(true);
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    let refused = world
        .notifier
        .enqueue(uow.as_mut(), code_text("person@example.com", "en"))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "notification.invalid_recipient");
}

#[tokio::test]
async fn a_worker_without_a_mail_server_sends_texts_and_leaves_emails_for_another() {
    let mut world = world(true);
    world.delivery = DeliveryService::for_text_messages_only(
        world.units_of_work.clone(),
        Arc::new(world.messages.clone()),
        Arc::new(world.messages.clone()),
        world.texts.clone(),
        world.clock.clone(),
    );
    world.enqueue(code_text("+5511912345678", "en")).await;
    world
        .enqueue(EnqueueMessage {
            recipient: "ana@example.com".to_owned(),
            template: Template::PasswordRecovery,
            locale: Locale::parse("en").expect("valid locale"),
            variables: [
                ("link", "https://example.com/reset?token=0a1b2c"),
                ("tenant_name", "Acme"),
                ("expires_at", "1970-01-01 01:00 UTC"),
            ]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
            expires_at: Timestamp::UNIX_EPOCH + Duration::hours(1),
        })
        .await;

    let report = world.deliver().await;
    assert_eq!(report.text_messages.sent, 1);
    assert_eq!(report.skipped, 1, "the email waits");
    assert!(world.emails.sent().is_empty());
    let email = world
        .messages
        .of_tenant(world.tenant.tenant_id())
        .into_iter()
        .find(|message| message.snapshot().template == Template::PasswordRecovery)
        .expect("the email");
    assert_eq!(email.snapshot().status, MessageStatus::Pending);
    assert_eq!(email.snapshot().attempts, 0);
    // Left a minute for a worker that has a mail server.
    assert_eq!(world.deliver().await, DeliveryReport::default());
    world.clock.advance(Duration::minutes(1));
    assert_eq!(world.deliver().await.skipped, 1);
}
