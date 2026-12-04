//! Alerts and audit streams, against the in-memory ports.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, Caller, CorrelationId, EventEnvelope, EventHandler, EventMetadata, HttpMethod,
    TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId,
};
use hodor_webhooks::api::{
    Alert, AlertRaiser, AlertService, AuditStreamPorts, AuditStreamSender, AuditStreamService,
    CreateAuditStream, HmacSha256, RetryPolicy, StreamOutcome, StreamSenderPorts, StreamSettings,
    StreamStatus, WebhookFanOut, signature_header, signed_content,
};
use hodor_webhooks::testing::{
    Answer, FakeDestinations, FakeHmac, InMemoryAlertSettings, InMemoryStreams, InMemoryWebhooks,
    RecordingEndpoints, RecordingMailbox, RecordingSyslog, StreamPorts, run_stream_contract,
};
use std::sync::Arc;
use time::Duration;

const START: Timestamp = Timestamp::UNIX_EPOCH;

struct World {
    units: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    settings: InMemoryAlertSettings,
    mailbox: RecordingMailbox,
    streams: InMemoryStreams,
    http: RecordingEndpoints,
    syslog: RecordingSyslog,
    alerts: AlertService,
    raiser: AlertRaiser,
    service: AuditStreamService,
    sender: AuditStreamSender,
    tenant: TenantContext,
}

fn world_with(settings: StreamSettings) -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(START));
    let alert_settings = InMemoryAlertSettings::default();
    let mailbox = RecordingMailbox::default();
    let streams = InMemoryStreams::default();
    let http = RecordingEndpoints::default();
    let syslog = RecordingSyslog::default();
    let alerts = AlertService::new(
        Arc::new(units.clone()),
        Arc::new(alert_settings.clone()),
        clock.clone(),
    );
    let raiser = AlertRaiser::new(
        Arc::new(alert_settings.clone()),
        Arc::new(mailbox.clone()),
        clock.clone(),
    );
    let service = AuditStreamService::new(AuditStreamPorts {
        units_of_work: Arc::new(units.clone()),
        streams: Arc::new(streams.clone()),
        records: Arc::new(streams.clone()),
        secrets: Some(Arc::new(FakeSecretBox)),
        destinations: Arc::new(FakeDestinations),
        syslog: Arc::new(syslog.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    let sender = AuditStreamSender::new(
        StreamSenderPorts {
            units_of_work: Arc::new(units.clone()),
            streams: Arc::new(streams.clone()),
            due: Arc::new(streams.clone()),
            records: Arc::new(streams.clone()),
            secrets: Arc::new(FakeSecretBox),
            http: Arc::new(http.clone()),
            syslog: Arc::new(syslog.clone()),
            hmac: Arc::new(FakeHmac),
            clock: clock.clone(),
        },
        settings,
    );
    World {
        units,
        clock,
        settings: alert_settings,
        mailbox,
        streams,
        http,
        syslog,
        alerts,
        raiser,
        service,
        sender,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn world() -> World {
    world_with(StreamSettings::default())
}

fn caller() -> Caller {
    Caller {
        actor: Actor::User(UserId::generate()),
        correlation_id: CorrelationId::generate(),
    }
}

impl World {
    /// Hands an event of `event_type` in `tenant` to the alerts handler, as
    /// the outbox dispatcher does, and commits.
    async fn happen(&self, tenant: &TenantContext, event_type: &str) -> EventEnvelope {
        let event = EventEnvelope {
            metadata: EventMetadata::new(
                tenant.tenant_id(),
                Actor::User(UserId::generate()),
                CorrelationId::generate(),
                self.clock.as_ref(),
            ),
            event_type: event_type.to_owned(),
            payload: serde_json::json!({ "user_id": UserId::generate(), "role": "tenant_administrator" }),
        };
        let mut uow = self.units.begin(tenant).await.expect("begin");
        if self.raiser.handles(event_type) {
            self.raiser
                .handle(uow.as_mut(), &event)
                .await
                .expect("raise");
        }
        uow.commit().await.expect("commit");
        event
    }

    fn raised(&self) -> Vec<EventEnvelope> {
        self.units
            .committed_events()
            .into_iter()
            .filter(|event| event.event_type == "webhooks.alert_raised")
            .collect()
    }

    async fn stream(&self, format: &str, address: &str) -> (String, Option<String>) {
        let (details, secret) = self
            .service
            .create(
                &self.tenant,
                CreateAuditStream {
                    format: format.to_owned(),
                    address: address.to_owned(),
                    description: None,
                    certificate_authority: None,
                },
                caller(),
            )
            .await
            .expect("created");
        (
            details.stream.id().to_string(),
            secret.map(|secret| secret.expose().clone()),
        )
    }

    fn record(&self, tenant: &TenantContext, count: u64) {
        for _ in 0..count {
            self.streams
                .append(tenant.tenant_id(), START, "identity.user_created");
        }
    }

    /// Leases what is due and sends it, one after the other.
    async fn send_due(&self) -> Vec<StreamOutcome> {
        let mut outcomes = Vec::new();
        for lease in self.sender.lease_due(8).await.expect("lease") {
            outcomes.push(self.sender.send(lease).await.expect("send"));
        }
        outcomes
    }

    /// The sequences of every syslog message sent so far, in order.
    fn sequences_sent(&self) -> Vec<u64> {
        self.syslog
            .sent()
            .iter()
            .flat_map(|batch| batch.frames.clone())
            .map(|frame| {
                let text = String::from_utf8(frame).expect("UTF-8");
                let line = text.split('\u{feff}').nth(1).expect("a line").to_owned();
                let value: serde_json::Value = serde_json::from_str(&line).expect("JSON");
                value["sequence"].as_u64().expect("a sequence")
            })
            .collect()
    }
}

#[tokio::test]
async fn the_in_memory_stores_keep_the_contract() {
    let units = InMemoryUnitOfWorkFactory::default();
    let settings = InMemoryAlertSettings::default();
    let streams = InMemoryStreams::default();
    run_stream_contract(StreamPorts {
        units_of_work: &units,
        alerts: &settings,
        streams: &streams,
    })
    .await;
}

#[tokio::test]
async fn each_of_the_five_events_raises_its_alert_once_and_mails_each_contact() {
    let world = world();
    world
        .alerts
        .replace(
            &world.tenant,
            &["security@acme.example", "oncall@acme.example"],
            &[] as &[&str],
            caller(),
        )
        .await
        .expect("contacts");
    for alert in Alert::ALL {
        world.happen(&world.tenant, alert.event_type()).await;
    }
    let raised = world.raised();
    assert_eq!(raised.len(), 5);
    for (alert, event) in Alert::ALL.into_iter().zip(&raised) {
        assert_eq!(event.payload["alert"], alert.name());
        assert_eq!(event.payload["severity"], alert.severity().as_str());
        assert_eq!(event.payload["source"]["type"], alert.event_type());
        assert_eq!(event.payload["data"]["role"], "tenant_administrator");
        assert_eq!(event.metadata.actor, Actor::System);
        assert_eq!(event.metadata.tenant_id, world.tenant.tenant_id());
    }
    let mailed = world.mailbox.mailed();
    assert_eq!(mailed.len(), 5);
    for (mail, event) in mailed.iter().zip(&raised) {
        assert_eq!(
            mail.recipients,
            ["security@acme.example", "oncall@acme.example"]
        );
        assert_eq!(mail.notice.alert_id, event.metadata.event_id);
        assert_eq!(mail.tenant, world.tenant.tenant_id());
    }
}

#[tokio::test]
async fn other_events_raise_nothing_and_a_tenant_without_contacts_still_records_its_alerts() {
    let world = world();
    for event_type in [
        "authorization.policy_version_published",
        "authorization.role_revoked",
        "session.started",
    ] {
        world.happen(&world.tenant, event_type).await;
    }
    assert!(world.raised().is_empty());
    world.happen(&world.tenant, "keys.version_revoked").await;
    assert_eq!(
        world.raised().len(),
        1,
        "recorded, for webhooks and streams"
    );
    assert!(world.mailbox.mailed().is_empty(), "nobody to mail");
}

#[tokio::test]
async fn an_alert_turned_off_is_not_raised_and_another_tenants_choices_do_not_count() {
    let world = world();
    let other = TenantContext::assume(TenantId::generate());
    world
        .alerts
        .replace(
            &world.tenant,
            &["security@acme.example"],
            &["policy_published"],
            caller(),
        )
        .await
        .expect("choices");
    world
        .happen(&world.tenant, "authorization.policy_bundle_published")
        .await;
    assert!(world.raised().is_empty());

    // The other tenant never changed its choices: its alert is on, and its
    // email goes to nobody, certainly not to this tenant's contacts.
    world
        .happen(&other, "authorization.policy_bundle_published")
        .await;
    let raised = world.raised();
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].metadata.tenant_id, other.tenant_id());
    assert!(world.mailbox.mailed().is_empty());
}

#[tokio::test]
async fn an_event_handed_over_in_another_tenant_is_refused() {
    let world = world();
    let event = EventEnvelope {
        metadata: EventMetadata::new(
            TenantId::generate(),
            Actor::System,
            CorrelationId::generate(),
            world.clock.as_ref(),
        ),
        event_type: "keys.version_revoked".to_owned(),
        payload: serde_json::json!({}),
    };
    let mut uow = world.units.begin(&world.tenant).await.expect("begin");
    let error = world
        .raiser
        .handle(uow.as_mut(), &event)
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "webhooks.tenant_mismatch");
}

#[tokio::test]
async fn an_alert_reaches_the_endpoints_subscribed_to_it_through_the_fan_out() {
    let world = world();
    let webhooks = InMemoryWebhooks::default();
    let fan_out = WebhookFanOut::new(
        Arc::new(webhooks.clone()),
        Arc::new(webhooks.clone()),
        world.clock.clone(),
    );
    let service = hodor_webhooks::api::WebhookService::new(
        Arc::new(world.units.clone()),
        Arc::new(webhooks.clone()),
        Arc::new(webhooks.clone()),
        Arc::new(FakeSecretBox),
        Arc::new(FakeDestinations),
        Arc::new(CountingRandom::default()),
        world.clock.clone(),
    );
    service
        .register(
            &world.tenant,
            hodor_webhooks::api::RegisterEndpoint {
                url: "https://hooks.acme.example/alerts".to_owned(),
                description: None,
                event_types: vec!["webhooks.alert_raised".to_owned()],
            },
            caller(),
        )
        .await
        .expect("registered");
    world.clock.advance(Duration::seconds(1));
    world
        .happen(&world.tenant, "identity.break_glass_account_used")
        .await;
    let alert = world.raised().pop().expect("raised");
    let mut uow = world.units.begin(&world.tenant).await.expect("begin");
    assert!(fan_out.handles("webhooks.alert_raised"));
    fan_out.handle(uow.as_mut(), &alert).await.expect("fan out");
    uow.commit().await.expect("commit");
    let deliveries = webhooks.deliveries_of(world.tenant.tenant_id());
    assert_eq!(deliveries.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(&deliveries[0].snapshot().payload).expect("JSON");
    assert_eq!(body["type"], "webhooks.alert_raised");
    assert_eq!(body["data"]["alert"], "break_glass_account_used");
}

#[tokio::test]
async fn the_choices_are_read_and_replaced_and_the_change_never_names_an_address() {
    let world = world();
    let read = world.alerts.settings(&world.tenant).await.expect("read");
    assert!(read.security_contacts.is_empty());
    assert_eq!(read.version, 0);
    let replaced = world
        .alerts
        .replace(
            &world.tenant,
            &["security@acme.example"],
            &["key_revoked"],
            caller(),
        )
        .await
        .expect("replaced");
    assert_eq!(replaced.version, 1);
    assert_eq!(
        world.alerts.settings(&world.tenant).await.expect("read"),
        replaced
    );
    let changed = world.units.committed_events().pop().expect("recorded");
    assert_eq!(changed.event_type, "webhooks.alert_settings_changed");
    assert_eq!(
        changed.payload,
        serde_json::json!({ "contacts": 1, "turned_off": ["key_revoked"] })
    );
    let error = world
        .alerts
        .replace(&world.tenant, &["nope"], &[] as &[&str], caller())
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "webhooks.security_contacts_invalid");
    let _ = &world.settings;
}

#[tokio::test]
async fn a_new_stream_starts_at_the_chain_head_and_sends_what_comes_after_in_order() {
    let world = world();
    world.record(&world.tenant, 3);
    let (id, secret) = world.stream("syslog", "siem.acme.example:6514").await;
    assert_eq!(secret, None, "a syslog stream has no secret");
    let created = world.units.committed_events().pop().expect("recorded");
    assert_eq!(created.event_type, "webhooks.audit_stream_created");
    assert_eq!(
        created.payload,
        serde_json::json!({ "audit_stream_id": id, "format": "syslog", "place": 3 })
    );
    assert!(world.send_due().await.is_empty(), "nothing after its place");

    world.record(&world.tenant, 5);
    assert_eq!(world.send_due().await, [StreamOutcome::Delivered]);
    assert_eq!(world.sequences_sent(), [4, 5, 6, 7, 8]);
    let listed = world.service.list(&world.tenant).await.expect("list");
    assert_eq!(listed[0].stream.place(), 8);
    assert!(world.send_due().await.is_empty());
}

#[tokio::test]
async fn a_batch_carries_at_most_the_batch_size_and_the_next_follows_at_once() {
    let world = world_with(StreamSettings {
        batch_size: 2,
        ..StreamSettings::default()
    });
    world.stream("syslog", "siem.acme.example:6514").await;
    world.record(&world.tenant, 5);
    for _ in 0..3 {
        assert_eq!(world.send_due().await, [StreamOutcome::Delivered]);
    }
    assert_eq!(world.sequences_sent(), [1, 2, 3, 4, 5]);
    assert_eq!(
        world
            .syslog
            .sent()
            .iter()
            .map(|batch| batch.frames.len())
            .collect::<Vec<_>>(),
        [2, 2, 1]
    );
}

#[tokio::test]
async fn a_failing_receiver_gets_every_record_again_in_order_once_it_recovers() {
    let world = world();
    world.stream("syslog", "siem.acme.example:6514").await;
    world.record(&world.tenant, 2);
    world
        .syslog
        .fail("siem.acme.example:6514", Some("http.unreachable"));

    let retry = RetryPolicy::DEFAULT;
    for attempt in 1..=8_u32 {
        let outcomes = world.send_due().await;
        let expected = if attempt < 8 {
            StreamOutcome::Retrying
        } else {
            StreamOutcome::Failing
        };
        assert_eq!(outcomes, [expected], "attempt {attempt}");
        // Records keep coming while the receiver is down.
        world.record(&world.tenant, 1);
        assert!(world.send_due().await.is_empty(), "it waits");
        world.clock.advance(retry.wait_after(attempt));
    }
    let failing = world.service.list(&world.tenant).await.expect("list");
    let state = failing[0].stream.snapshot();
    assert_eq!(state.status, StreamStatus::Failing);
    assert_eq!(state.place, 0, "nothing is skipped");
    assert!(
        state
            .last_error
            .as_deref()
            .is_some_and(|error| error.starts_with("http.unreachable")),
        "{:?}",
        state.last_error
    );
    let types = world.units.committed_event_types();
    assert_eq!(
        types
            .iter()
            .filter(|kind| *kind == "webhooks.audit_stream_failing")
            .count(),
        1
    );
    assert_eq!(
        world
            .service
            .failing(&world.tenant)
            .await
            .expect("failing")
            .len(),
        1
    );

    // Failing, it is tried every hour.
    assert_eq!(world.send_due().await, [StreamOutcome::Failing]);
    world.clock.advance(Duration::minutes(59));
    assert!(world.send_due().await.is_empty());

    // The receiver comes back; an administrator asks for an attempt at once.
    world.syslog.fail("siem.acme.example:6514", None);
    let id = failing[0].stream.id();
    world
        .service
        .retry(&world.tenant, id, caller())
        .await
        .expect("retry");
    assert_eq!(world.send_due().await, [StreamOutcome::Delivered]);
    let types = world.units.committed_event_types();
    assert!(types.contains(&"webhooks.audit_stream_retry_requested".to_owned()));
    assert!(types.contains(&"webhooks.audit_stream_recovered".to_owned()));

    // Every attempt sent the same records from the first, and the receiver
    // got every one, in order, after its recovery.
    let batches = world.syslog.sent();
    assert_eq!(batches.len(), 10);
    let last = batches.last().expect("the delivered batch");
    assert_eq!(last.frames.len(), 10);
    let delivered: Vec<u64> = world.sequences_sent().into_iter().rev().take(10).collect();
    assert_eq!(delivered, (1..=10).rev().collect::<Vec<u64>>());
    let state = world.service.get(&world.tenant, id).await.expect("read");
    assert_eq!(state.stream.snapshot().status, StreamStatus::Delivering);
    assert_eq!(state.stream.place(), 10);
}

#[tokio::test]
async fn a_tenants_stream_holds_nothing_of_another() {
    let world = world();
    let other = TenantContext::assume(TenantId::generate());
    world.stream("syslog", "siem.acme.example:6514").await;
    world.record(&other, 4);
    assert!(world.send_due().await.is_empty());
    world.record(&world.tenant, 2);
    world.record(&other, 4);
    assert_eq!(world.send_due().await, [StreamOutcome::Delivered]);
    for batch in world.syslog.sent() {
        for frame in batch.frames {
            let text = String::from_utf8(frame).expect("UTF-8");
            assert!(text.contains(&world.tenant.tenant_id().to_string()));
            assert!(!text.contains(&other.tenant_id().to_string()));
        }
    }
    let error = world
        .service
        .get(
            &other,
            world.service.list(&world.tenant).await.expect("list")[0]
                .stream
                .id(),
        )
        .await
        .expect_err("not there");
    assert_eq!(error.code(), "webhooks.audit_stream_not_found");
    assert!(world.service.list(&other).await.expect("list").is_empty());
}

#[tokio::test]
async fn a_stream_of_json_lines_posts_each_batch_signed_with_its_ids_sequences() {
    let world = world();
    let (id, secret) = world
        .stream("json_lines", "https://siem.acme.example/hodor")
        .await;
    let secret = secret.expect("shown once");
    assert!(secret.starts_with("whsec_"));
    world.record(&world.tenant, 3);
    world
        .http
        .answer("https://siem.acme.example/hodor", Answer::Status(503));
    assert_eq!(world.send_due().await, [StreamOutcome::Retrying]);
    world.clock.advance(Duration::seconds(30));
    world
        .http
        .answer("https://siem.acme.example/hodor", Answer::Status(202));
    assert_eq!(world.send_due().await, [StreamOutcome::Delivered]);

    let requests = world.http.requests();
    assert_eq!(requests.len(), 2);
    let request = &requests[1];
    assert_eq!(request.method, HttpMethod::Post);
    let header = |name: &str| {
        request
            .headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .expect(name)
    };
    assert_eq!(header("content-type"), "application/x-ndjson");
    let webhook_id = header("webhook-id");
    assert_eq!(webhook_id, format!("{id}.1.3"));
    assert_eq!(
        requests[0]
            .headers
            .iter()
            .find(|(key, _)| key == "webhook-id")
            .map(|(_, value)| value.clone()),
        Some(webhook_id.clone()),
        "the same records keep the same identifier"
    );
    let body = String::from_utf8(request.body.clone().expect("a body")).expect("UTF-8");
    assert_eq!(body.lines().count(), 3);
    let timestamp: i64 = header("webhook-timestamp").parse().expect("a time");
    let key = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(secret.trim_start_matches("whsec_"))
            .expect("Base64")
    };
    let expected = FakeHmac.mac(&key, &signed_content(&webhook_id, timestamp, &body));
    assert_eq!(header("webhook-signature"), signature_header(&[expected]));
}

#[tokio::test]
async fn a_stream_is_refused_when_its_address_or_its_tenants_count_is_wrong() {
    let world = world();
    for (format, address, code) in [
        (
            "syslog",
            "localhost:6514",
            "webhooks.audit_stream_address_forbidden",
        ),
        (
            "json_lines",
            "https://10.0.0.1/",
            "webhooks.audit_stream_address_forbidden",
        ),
        (
            "syslog",
            "nowhere.example:6514",
            "webhooks.audit_stream_address_unresolvable",
        ),
        (
            "json_lines",
            "siem.example:443",
            "webhooks.audit_stream_address_invalid",
        ),
        (
            "cef",
            "siem.example:6514",
            "webhooks.audit_stream_format_unknown",
        ),
    ] {
        let error = world
            .service
            .create(
                &world.tenant,
                CreateAuditStream {
                    format: format.to_owned(),
                    address: address.to_owned(),
                    description: None,
                    certificate_authority: None,
                },
                caller(),
            )
            .await
            .expect_err(address);
        assert_eq!(error.code(), code, "{address}");
    }
    for number in 0..5 {
        world
            .stream("syslog", &format!("siem{number}.acme.example:6514"))
            .await;
    }
    let error = world
        .service
        .create(
            &world.tenant,
            CreateAuditStream {
                format: "syslog".to_owned(),
                address: "siem9.acme.example:6514".to_owned(),
                description: None,
                certificate_authority: None,
            },
            caller(),
        )
        .await
        .expect_err("a sixth");
    assert_eq!(error.code(), "webhooks.too_many_audit_streams");
}

#[tokio::test]
async fn a_streams_secret_rotates_for_json_lines_only_and_removing_it_takes_its_secrets() {
    let world = world();
    let (json_lines, _) = world
        .stream("json_lines", "https://siem.acme.example/")
        .await;
    let (syslog, _) = world.stream("syslog", "siem.acme.example:6514").await;
    let json_lines = json_lines.parse().expect("id");
    let syslog = syslog.parse().expect("id");
    world.clock.advance(Duration::seconds(5));
    let (details, secret) = world
        .service
        .rotate_secret(&world.tenant, json_lines, Some(1), caller())
        .await
        .expect("rotated");
    assert!(secret.expose().starts_with("whsec_"));
    assert_eq!(details.secrets.len(), 2, "the previous one overlaps");
    let error = world
        .service
        .rotate_secret(&world.tenant, syslog, None, caller())
        .await
        .expect_err("no secret");
    assert_eq!(error.code(), "webhooks.audit_stream_without_secret");

    world
        .service
        .remove(&world.tenant, json_lines, caller())
        .await
        .expect("removed");
    let error = world
        .service
        .get(&world.tenant, json_lines)
        .await
        .expect_err("gone");
    assert_eq!(error.code(), "webhooks.audit_stream_not_found");
    assert_eq!(world.streams.streams_of(world.tenant.tenant_id()).len(), 1);
}

#[tokio::test]
async fn without_keys_a_stream_of_json_lines_cannot_be_made_and_a_syslog_one_can() {
    let units = InMemoryUnitOfWorkFactory::default();
    let streams = InMemoryStreams::default();
    let service = AuditStreamService::new(AuditStreamPorts {
        units_of_work: Arc::new(units),
        streams: Arc::new(streams.clone()),
        records: Arc::new(streams),
        secrets: None,
        destinations: Arc::new(FakeDestinations),
        syslog: Arc::new(RecordingSyslog::default()),
        random: Arc::new(CountingRandom::default()),
        clock: Arc::new(FixedClock::at(START)),
    });
    let tenant = TenantContext::assume(TenantId::generate());
    let command = |format: &str, address: &str| CreateAuditStream {
        format: format.to_owned(),
        address: address.to_owned(),
        description: None,
        certificate_authority: None,
    };
    let error = service
        .create(
            &tenant,
            command("json_lines", "https://siem.acme.example/"),
            caller(),
        )
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "webhooks.not_configured");
    service
        .create(
            &tenant,
            command("syslog", "siem.acme.example:6514"),
            caller(),
        )
        .await
        .expect("made");
}

/// Every time of a stream's answer, to compare with what is stored.
fn times_of(details: &hodor_webhooks::api::AuditStreamDetails) -> Vec<Option<Timestamp>> {
    let state = details.stream.snapshot();
    let mut times = vec![
        Some(state.next_attempt_at),
        state.leased_until,
        state.failing_since,
        state.last_delivered_at,
        Some(state.created_at),
        Some(state.updated_at),
    ];
    for secret in &details.secrets {
        times.push(Some(secret.created_at));
        times.push(secret.expires_at);
    }
    times
}

async fn stored_as_answered(world: &World, answered: &hodor_webhooks::api::AuditStreamDetails) {
    let stored = world
        .service
        .get(&world.tenant, answered.stream.id())
        .await
        .expect("read");
    assert_eq!(times_of(&stored), times_of(answered), "answered as stored");
}

fn to_the_microsecond(times: &[Option<Timestamp>]) -> bool {
    times
        .iter()
        .flatten()
        .all(|at| at.nanosecond() % 1_000 == 0)
}

#[tokio::test]
async fn every_time_answered_is_the_time_stored_with_a_clock_of_nanoseconds() {
    let world = world();
    // The operating system's clock of Linux ticks in nanoseconds;
    // PostgreSQL keeps microseconds.
    world.clock.advance(Duration::nanoseconds(307_610_419));

    let chosen = world
        .alerts
        .replace(
            &world.tenant,
            &["security@acme.example"],
            &["policy_published"],
            caller(),
        )
        .await
        .expect("replaced");
    assert!(to_the_microsecond(&[chosen.updated_at]), "{chosen:?}");
    assert_eq!(
        world.alerts.settings(&world.tenant).await.expect("read"),
        chosen
    );

    let (made, _) = world
        .service
        .create(
            &world.tenant,
            CreateAuditStream {
                format: "json_lines".to_owned(),
                address: "https://siem.acme.example/hodor".to_owned(),
                description: None,
                certificate_authority: None,
            },
            caller(),
        )
        .await
        .expect("created");
    assert!(to_the_microsecond(&times_of(&made)));
    let id = made.stream.id();
    stored_as_answered(&world, &made).await;

    world.clock.advance(Duration::nanoseconds(1_000_000_123));
    let (rotated, _) = world
        .service
        .rotate_secret(&world.tenant, id, Some(2), caller())
        .await
        .expect("rotated");
    assert!(to_the_microsecond(&times_of(&rotated)));
    stored_as_answered(&world, &rotated).await;

    // An attempt that fails, then a retry asked for.
    world.record(&world.tenant, 1);
    world
        .http
        .answer("https://siem.acme.example/hodor", Answer::Status(503));
    world.clock.advance(Duration::nanoseconds(1_000_000_777));
    assert_eq!(world.send_due().await, [StreamOutcome::Retrying]);
    let stored = world.service.get(&world.tenant, id).await.expect("read");
    assert!(to_the_microsecond(&times_of(&stored)), "{stored:?}");
    world.clock.advance(Duration::nanoseconds(999));
    let retried = world
        .service
        .retry(&world.tenant, id, caller())
        .await
        .expect("retried");
    assert!(to_the_microsecond(&times_of(&retried)));
    stored_as_answered(&world, &retried).await;
}
