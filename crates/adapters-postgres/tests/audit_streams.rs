//! Alerts and audit streams on PostgreSQL: the contract, an alert raised
//! once through the real outbox dispatcher with its emails, and a stream
//! reading the real audit log, each tenant's rows out of another's reach.

use hodor_adapters_crypto::Sha256Digest;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    OutboxDispatcher, PgAlertMailbox, PgAlertSettingsStore, PgAuditLog, PgAuditStreamStore,
    PgDeliveryStore, PgDueAuditStreams, PgEndpointStore, PgStreamRecords, PgTenantDirectory,
    PgTenantRepository,
};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::{
    Actor, Caller, CorrelationId, EventEnvelope, EventMetadata, SystemClock, TenantContext,
    Timestamp, UnitOfWorkFactory,
};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_webhooks::api::{
    AlertRaiser, AlertService, AuditStreamPorts, AuditStreamSender, AuditStreamService,
    CreateAuditStream, RetryPolicy, StreamOutcome, StreamSenderPorts, StreamSettings,
    WebhookFanOut,
};
use hodor_webhooks::testing::{
    FakeDestinations, FakeHmac, RecordingEndpoints, RecordingSyslog, StreamPorts,
    run_stream_contract,
};
use std::sync::Arc;

#[tokio::test]
async fn the_postgres_stores_pass_the_contract() {
    let database = TestDatabase::start().await;
    run_stream_contract(StreamPorts {
        units_of_work: database.app(),
        alerts: &PgAlertSettingsStore,
        streams: &PgAuditStreamStore,
    })
    .await;
}

/// Acme and Globex, created as the tenant context does.
async fn tenants(database: &TestDatabase) -> (TenantContext, TenantContext) {
    let service = TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        Arc::new(SystemClock),
    );
    let mut made = Vec::new();
    for (slug, name) in [("acme", "Acme"), ("globex", "Globex")] {
        let tenant = service
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: name.to_owned(),
                    open_registration: false,
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        made.push(TenantContext::assume(tenant.id()));
    }
    (made[0].clone(), made[1].clone())
}

fn dispatcher(database: &TestDatabase) -> OutboxDispatcher {
    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    );
    OutboxDispatcher::new(
        database.platform().clone(),
        database.app().clone(),
        vec![
            Arc::new(AuditHandler::new(audit)),
            Arc::new(WebhookFanOut::new(
                Arc::new(PgEndpointStore),
                Arc::new(PgDeliveryStore),
                Arc::new(SystemClock),
            )),
            Arc::new(AlertRaiser::new(
                Arc::new(PgAlertSettingsStore),
                Arc::new(PgAlertMailbox),
                Arc::new(SystemClock),
            )),
        ],
    )
}

/// Dispatches until the outbox is empty.
async fn dispatch_all(database: &TestDatabase) {
    let dispatcher = dispatcher(database);
    loop {
        let report = dispatcher.dispatch_batch(100).await.expect("dispatch");
        assert_eq!(report.failed, 0);
        if report.delivered == 0 {
            break;
        }
    }
}

/// Records events in the outbox, as a context does with its change.
async fn record(database: &TestDatabase, tenant: &TenantContext, event_type: &str, count: usize) {
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    for _ in 0..count {
        uow.record_event(EventEnvelope {
            metadata: EventMetadata::new(
                tenant.tenant_id(),
                Actor::System,
                CorrelationId::generate(),
                &SystemClock,
            ),
            event_type: event_type.to_owned(),
            payload: serde_json::json!({ "key_id": "k", "version": 2 }),
        });
    }
    uow.commit().await.expect("commit");
}

#[tokio::test]
async fn an_event_raises_its_alert_once_with_an_email_to_each_contact_of_its_tenant_only() {
    let database = TestDatabase::start().await;
    let (acme, globex) = tenants(&database).await;
    AlertService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAlertSettingsStore),
        Arc::new(SystemClock),
    )
    .replace(
        &acme,
        &["security@acme.example", "oncall@acme.example"],
        &[] as &[&str],
        Caller::system(),
    )
    .await
    .expect("contacts");
    record(&database, &acme, "keys.version_revoked", 1).await;
    record(&database, &globex, "keys.version_revoked", 1).await;
    record(&database, &acme, "session.started", 1).await;
    dispatch_all(&database).await;
    // A second pass finds nothing to raise again.
    dispatch_all(&database).await;

    let raised: Vec<(String, String)> = sqlx::query_as(
        "SELECT tenant_id::text, payload->>'alert' FROM platform.outbox
         WHERE event_type = 'webhooks.alert_raised' ORDER BY tenant_id",
    )
    .fetch_all(database.owner())
    .await
    .expect("raised");
    let mut expected = vec![
        (acme.tenant_id().to_string(), "key_revoked".to_owned()),
        (globex.tenant_id().to_string(), "key_revoked".to_owned()),
    ];
    expected.sort();
    assert_eq!(raised, expected, "one alert per event, in its tenant");

    let mails: Vec<(String, String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT tenant_id::text, recipient, template, variables FROM notification.message
         ORDER BY recipient",
    )
    .fetch_all(database.owner())
    .await
    .expect("mails");
    assert_eq!(mails.len(), 2, "Globex has no contacts");
    for (tenant, _, template, variables) in &mails {
        assert_eq!(tenant, &acme.tenant_id().to_string());
        assert_eq!(template, "security_alert");
        assert_eq!(variables["tenant_name"], "Acme");
        assert_eq!(variables["alert"], "a key was revoked");
        assert_eq!(variables["severity"], "high");
    }
    assert_eq!(
        mails
            .iter()
            .map(|(_, recipient, _, _)| recipient.as_str())
            .collect::<Vec<_>>(),
        ["oncall@acme.example", "security@acme.example"]
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit.record WHERE action = 'webhooks.alert_raised'",
    )
    .fetch_one(database.owner())
    .await
    .expect("audited");
    assert_eq!(audited, 2, "each alert is in its tenant's audit log");
}

struct Streams {
    service: AuditStreamService,
    sender: AuditStreamSender,
    syslog: RecordingSyslog,
    http: RecordingEndpoints,
    clock: Arc<FixedClock>,
}

fn streams(database: &TestDatabase) -> Streams {
    let clock = Arc::new(FixedClock::at(Timestamp::now_utc()));
    let syslog = RecordingSyslog::default();
    let http = RecordingEndpoints::default();
    let service = AuditStreamService::new(AuditStreamPorts {
        units_of_work: Arc::new(database.app().clone()),
        streams: Arc::new(PgAuditStreamStore),
        records: Arc::new(PgStreamRecords),
        secrets: Some(Arc::new(FakeSecretBox)),
        destinations: Arc::new(FakeDestinations),
        syslog: Arc::new(syslog.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    let sender = AuditStreamSender::new(
        StreamSenderPorts {
            units_of_work: Arc::new(database.app().clone()),
            streams: Arc::new(PgAuditStreamStore),
            due: Arc::new(PgDueAuditStreams::new(database.platform().clone())),
            records: Arc::new(PgStreamRecords),
            secrets: Arc::new(FakeSecretBox),
            http: Arc::new(http.clone()),
            syslog: Arc::new(syslog.clone()),
            hmac: Arc::new(FakeHmac),
            clock: clock.clone(),
        },
        StreamSettings::default(),
    );
    Streams {
        service,
        sender,
        syslog,
        http,
        clock,
    }
}

fn syslog_stream() -> CreateAuditStream {
    CreateAuditStream {
        format: "syslog".to_owned(),
        address: "siem.acme.example:6514".to_owned(),
        description: None,
        certificate_authority: None,
    }
}

impl Streams {
    async fn send_due(&self) -> Vec<StreamOutcome> {
        let mut outcomes = Vec::new();
        for lease in self.sender.lease_due(8).await.expect("lease") {
            outcomes.push(self.sender.send(lease).await.expect("send"));
        }
        outcomes
    }

    /// Every line sent so far by syslog, in order.
    fn lines(&self) -> Vec<serde_json::Value> {
        self.syslog
            .sent()
            .iter()
            .flat_map(|batch| batch.frames.clone())
            .map(|frame| {
                let text = String::from_utf8(frame).expect("UTF-8");
                let line = text.split('\u{feff}').nth(1).expect("a line").to_owned();
                serde_json::from_str(&line).expect("JSON")
            })
            .collect()
    }
}

#[tokio::test]
async fn a_stream_sends_its_tenants_audit_log_in_order_and_again_after_a_failure() {
    let database = TestDatabase::start().await;
    let (acme, globex) = tenants(&database).await;
    let streams = streams(&database);
    // The tenants' creation is in their audit logs: the stream starts
    // after it.
    dispatch_all(&database).await;
    let (created, _) = streams
        .service
        .create(&acme, syslog_stream(), Caller::system())
        .await
        .expect("created");
    let start = created.stream.place();
    assert!(start > 0);
    record(&database, &globex, "session.started", 3).await;
    dispatch_all(&database).await;
    assert_eq!(
        streams.send_due().await,
        [StreamOutcome::Delivered],
        "its own creation was recorded after its place"
    );
    record(&database, &acme, "session.started", 4).await;
    streams
        .syslog
        .fail("siem.acme.example:6514", Some("http.unreachable"));
    dispatch_all(&database).await;
    assert_eq!(streams.send_due().await, [StreamOutcome::Retrying]);
    assert!(streams.send_due().await.is_empty(), "it waits");
    streams.clock.advance(RetryPolicy::DEFAULT.wait_after(1));
    streams.syslog.fail("siem.acme.example:6514", None);
    assert_eq!(streams.send_due().await, [StreamOutcome::Delivered]);

    let lines = streams.lines();
    let delivered: Vec<u64> = lines
        .iter()
        .map(|line| line["sequence"].as_u64().expect("a sequence"))
        .collect();
    // The first batch, the failed attempt and the second batch again.
    assert_eq!(delivered.len(), 1 + 4 + 4);
    let again: Vec<u64> = (start + 2..=start + 5).collect();
    assert_eq!(delivered[0], start + 1);
    assert_eq!(&delivered[1..5], again.as_slice());
    assert_eq!(&delivered[5..], again.as_slice(), "in order, nothing lost");
    for line in &lines {
        assert_eq!(line["tenant_id"], acme.tenant_id().to_string());
    }
    let read = streams
        .service
        .get(&acme, created.stream.id())
        .await
        .expect("read");
    assert_eq!(read.stream.place(), start + 5);
    let error = streams
        .service
        .get(&globex, created.stream.id())
        .await
        .expect_err("Globex cannot see it");
    assert_eq!(error.code(), "webhooks.audit_stream_not_found");
}

#[tokio::test]
async fn no_line_carries_the_streams_secret_and_two_workers_never_send_one_stream_at_once() {
    let database = TestDatabase::start().await;
    let (acme, _) = tenants(&database).await;
    let streams = streams(&database);
    dispatch_all(&database).await;
    let (created, secret) = streams
        .service
        .create(
            &acme,
            CreateAuditStream {
                format: "json_lines".to_owned(),
                address: "https://siem.acme.example/hodor".to_owned(),
                description: None,
                certificate_authority: None,
            },
            Caller::system(),
        )
        .await
        .expect("created");
    let secret = secret.expect("shown once").expose().clone();
    streams
        .service
        .rotate_secret(&acme, created.stream.id(), Some(1), Caller::system())
        .await
        .expect("rotated");
    dispatch_all(&database).await;

    let first = streams.sender.lease_due(8);
    let second = streams.sender.lease_due(8);
    let (first, second) = tokio::join!(first, second);
    let leases = first.expect("lease").len() + second.expect("lease").len();
    assert_eq!(leases, 1, "the lease is taken once");
    streams.clock.advance(time::Duration::minutes(5));
    assert_eq!(streams.send_due().await, [StreamOutcome::Delivered]);

    let requests = streams.http.requests();
    let body = String::from_utf8(
        requests
            .last()
            .expect("a request")
            .body
            .clone()
            .expect("a body"),
    )
    .expect("UTF-8");
    let actions: Vec<String> = body
        .lines()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).expect("JSON");
            value["action"].as_str().expect("an action").to_owned()
        })
        .collect();
    assert_eq!(
        actions,
        [
            "webhooks.audit_stream_created",
            "webhooks.audit_stream_secret_rotated"
        ]
    );
    assert!(!body.contains(&secret));
    assert!(!body.contains("whsec_"));
    let stored: Vec<(String,)> =
        sqlx::query_as("SELECT tenant_id::text FROM webhooks.audit_stream_secret")
            .fetch_all(database.owner())
            .await
            .expect("secrets");
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .all(|(tenant,)| *tenant == acme.tenant_id().to_string())
    );
}
