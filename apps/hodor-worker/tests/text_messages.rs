//! Text messages, handed by the worker binary to a relay on this machine
//! standing in for the operator's: never to the real Twilio. See
//! `docs/architecture/contexts/notification.md`, "The gateway".

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use hodor_adapters_postgres::PgMessageQueue;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_kernel::{TenantContext, TenantId, Timestamp, UnitOfWorkFactory};
use hodor_notification::api::MessageQueue;
use hodor_notification::testing::{text_message, verification_message};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

const TOKEN: &str = "relay-token-for-tests";

/// What the relay was given: the authorization header and the body.
type Received = Arc<Mutex<Vec<(Option<String>, serde_json::Value)>>>;

/// A relay on this machine that accepts every text and keeps it.
async fn relay() -> (u16, Received) {
    let received: Received = Arc::default();
    let kept = received.clone();
    let router = Router::new().route(
        "/texts",
        post(move |headers: HeaderMap, body: String| {
            let kept = kept.clone();
            async move {
                let authorization = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let body = serde_json::from_str(&body).unwrap_or_default();
                kept.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((authorization, body));
                StatusCode::ACCEPTED
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move { axum::serve(listener, router).await });
    (port, received)
}

fn worker_command(database: &TestDatabase) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hodor-worker"));
    command
        .env_remove("HODOR_SMTP_URL")
        .env_remove("HODOR_MAIL_FROM")
        .env_remove("HODOR_SECRET_KEYS")
        .env_remove("HODOR_SMS_FROM")
        .env_remove("HODOR_SMS_PROVIDER")
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_PLATFORM_DATABASE_URL", database.platform_url())
        .env("HODOR_OPS_ADDR", "127.0.0.1:0")
        .env("HODOR_MAIL_POLL_INTERVAL_MS", "50")
        .env("HODOR_LOG_FORMAT", "pretty")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

async fn stop(mut worker: Child) {
    let status = Command::new("kill")
        .args(["-TERM", &worker.id().to_string()])
        .status()
        .expect("kill should run");
    assert!(status.success(), "sending SIGTERM failed");
    let status = tokio::task::spawn_blocking(move || worker.wait())
        .await
        .expect("wait task")
        .expect("worker exit status");
    assert!(
        status.success(),
        "the worker should exit with code 0: {status}"
    );
}

#[tokio::test]
async fn a_worker_without_a_mail_server_hands_texts_to_the_relay_and_leaves_emails() {
    let (port, received) = relay().await;
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    // A real moment: the worker uses the real clock.
    let now = Timestamp::now_utc().replace_nanosecond(0).expect("valid");
    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    for message in [
        text_message("+5511912345678", now),
        verification_message("person@example.com", now),
    ] {
        PgMessageQueue
            .insert(uow.as_mut(), &message)
            .await
            .expect("insert");
    }
    uow.commit().await.expect("commit");

    let worker = worker_command(&database)
        .env("HODOR_SMS_PROVIDER", "http")
        .env(
            "HODOR_SMS_HTTP_URL",
            format!("http://127.0.0.1:{port}/texts"),
        )
        .env("HODOR_SMS_HTTP_TOKEN", TOKEN)
        .env(
            "HODOR_OUTBOUND_DEVELOPMENT_HOSTS",
            format!("127.0.0.1:{port}"),
        )
        .spawn()
        .expect("worker should start");

    let mut statuses: Vec<(String, String)> = Vec::new();
    for _ in 0..100 {
        statuses =
            sqlx::query_as("SELECT channel, status FROM notification.message ORDER BY channel")
                .fetch_all(database.owner())
                .await
                .expect("read");
        if statuses.iter().any(|(_, status)| status == "sent") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        statuses,
        [
            ("email".to_owned(), "pending".to_owned()),
            ("text_message".to_owned(), "sent".to_owned())
        ]
    );
    let received = received.lock().unwrap_or_else(|e| e.into_inner()).clone();
    assert_eq!(received.len(), 1);
    let (authorization, body) = &received[0];
    assert_eq!(
        authorization.as_deref(),
        Some("Bearer relay-token-for-tests")
    );
    assert_eq!(body["to"], "+5511912345678");
    assert!(
        body["body"]
            .as_str()
            .is_some_and(|text| text.starts_with("123456 ")),
        "{body}"
    );
    assert!(body.get("from").is_none(), "no sender was set: {body}");
    // The email was never tried: it waits for a worker with a mail server.
    let attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM notification.message WHERE channel = 'email'")
            .fetch_one(database.owner())
            .await
            .expect("read");
    assert_eq!(attempts, 0);

    stop(worker).await;
}

#[test]
fn a_gateway_named_without_its_settings_is_refused_at_start() {
    let output = Command::new(env!("CARGO_BIN_EXE_hodor-worker"))
        .env("HODOR_DATABASE_URL", "postgres://unused@127.0.0.1:1/unused")
        .env(
            "HODOR_PLATFORM_DATABASE_URL",
            "postgres://unused@127.0.0.1:1/unused",
        )
        .env_remove("HODOR_SMTP_URL")
        .env("HODOR_SMS_PROVIDER", "twilio")
        .env(
            "HODOR_SMS_TWILIO_ACCOUNT",
            "AC00000000000000000000000000000000",
        )
        .env_remove("HODOR_SMS_TWILIO_KEY")
        .env("HODOR_SMS_TWILIO_SECRET", "hunter2")
        .output()
        .expect("worker should run");
    assert!(!output.status.success());
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(shown.contains("HODOR_SMS_TWILIO_KEY"), "{shown}");
    assert!(!shown.contains("hunter2"), "{shown}");
}
