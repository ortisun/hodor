//! New passwords looked up in a list of breached passwords, against the
//! real server binary and a real database: the tests' list file refused at
//! registration and recovery; a range service on this machine asked for
//! five characters of the hash and nothing more, with nothing of the
//! password in what the server writes; a list that cannot be read allowed
//! or refused as the tenant chose, and recorded in the audit log.
//!
//! Specified in `docs/architecture/contexts/credential.md`, "Passwords
//! found in breach lists", and Decision 0107.

use hodor_adapters_crypto::Sha256Digest;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    OutboxDispatcher, PgAuditLog, PgTenantDirectory, PgTenantRepository,
};
use hodor_audit::api::{AuditHandler, AuditService};
use hodor_kernel::{Caller, SystemClock, TenantContext};
use hodor_tenant::api::{BreachedUnreachable, CreateTenant, TenantService};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

mod support;
use support::{
    Answer, BREACHED_PASSWORD, Browser, ClientWebServer, Server, start_server, start_server_with,
};

const PASSWORD: &str = "correct horse battery staple";
/// The SHA-1 of [`BREACHED_PASSWORD`], in upper-case hexadecimal.
const BREACHED_HASH: &str = "7C2947F23667C531B92CF673E9F5C0CD58B5A77A";

fn tenants(database: &TestDatabase) -> TenantService {
    TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        Arc::new(SystemClock),
    )
}

/// The tenant `acme`, open to registration.
async fn acme(database: &TestDatabase) -> TenantContext {
    let created = tenants(database)
        .create(
            CreateTenant {
                slug: "acme".to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: true,
                system: false,
            },
            Caller::system(),
        )
        .await
        .expect("tenant");
    TenantContext::assume(created.id())
}

async fn choose_when_unreachable(
    database: &TestDatabase,
    tenant: &TenantContext,
    choice: BreachedUnreachable,
) {
    let service = tenants(database);
    let mut settings = service
        .get(tenant)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.password.breached_unreachable = choice;
    service
        .change_settings(tenant, settings, Caller::system())
        .await
        .expect("changed");
}

async fn post(server: &Server, path: &str, body: Value) -> (StatusCode, Value) {
    Browser::new(server)
        .send(
            Method::POST,
            &format!("/tenants/acme/interaction/{path}"),
            Some(body),
        )
        .await
}

/// The token of the newest link sent to `recipient`.
async fn link_token(database: &TestDatabase, recipient: &str) -> String {
    let (link,): (String,) = sqlx::query_as(
        "SELECT variables->>'link' FROM notification.message
         WHERE recipient = $1 AND variables ? 'link'
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(recipient)
    .fetch_one(database.owner())
    .await
    .expect("a message with a link");
    link.split_once("#token=").expect("a token").1.to_owned()
}

/// Asks to register `email` and finishes with `password`.
async fn register(
    server: &Server,
    database: &TestDatabase,
    email: &str,
    password: &str,
) -> (StatusCode, Value) {
    let (status, _) = post(server, "registration", json!({ "email": email })).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = link_token(database, email).await;
    post(
        server,
        "registration/complete",
        json!({ "token": token, "password": password }),
    )
    .await
}

/// Turns every waiting event into an audit record, as the worker does, and
/// answers the details of the tenant's records of an unreachable list.
async fn unreachable_records(database: &TestDatabase, tenant: &TenantContext) -> Vec<Value> {
    let audit = AuditService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAuditLog),
        Arc::new(Sha256Digest),
        Arc::new(SystemClock),
    );
    let dispatcher = OutboxDispatcher::new(
        database.platform().clone(),
        database.app().clone(),
        vec![Arc::new(AuditHandler::new(audit))],
    );
    while dispatcher
        .dispatch_batch(100)
        .await
        .expect("dispatch")
        .delivered
        > 0
    {}
    sqlx::query_scalar(
        "SELECT details FROM audit.record
         WHERE tenant_id = $1 AND action = 'credential.breach_check_unavailable'
         ORDER BY sequence",
    )
    .bind(tenant.tenant_id().as_uuid())
    .fetch_all(database.owner())
    .await
    .expect("records")
}

#[tokio::test]
async fn a_password_of_the_list_file_is_refused_at_registration_and_recovery() {
    let database = TestDatabase::start().await;
    acme(&database).await;
    let server = start_server(&database).await;

    let (status, _) = post(
        &server,
        "registration",
        json!({ "email": "ana@example.com" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = link_token(&database, "ana@example.com").await;
    let (status, body) = post(
        &server,
        "registration/complete",
        json!({ "token": token, "password": BREACHED_PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "credential.password_breached");
    // The link stays good for another password.
    let (status, body) = post(
        &server,
        "registration/complete",
        json!({ "token": token, "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "completed", "{body}");

    let (status, _) = post(&server, "recovery", json!({ "email": "ana@example.com" })).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let token = link_token(&database, "ana@example.com").await;
    let (status, body) = post(
        &server,
        "recovery/complete",
        json!({ "token": token, "password": "passwordpassword" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "credential.password_breached");
    let (status, body) = post(
        &server,
        "recovery/complete",
        json!({ "token": token, "password": "a different long passphrase" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "completed", "{body}");
}

#[tokio::test]
async fn the_range_service_is_asked_for_five_characters_and_nothing_of_the_password_is_written() {
    let database = TestDatabase::start().await;
    let tenant = acme(&database).await;
    let range = ClientWebServer::start();
    // The range of the breached password, with padding of count zero.
    range.serve(
        &format!("/range/{}", &BREACHED_HASH[..5]),
        Answer {
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: format!(
                "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\n{}:42\r\n",
                &BREACHED_HASH[5..]
            )
            .into_bytes(),
            delay: std::time::Duration::ZERO,
        },
    );
    let address = range.url("/range/");
    let server = start_server_with(
        &database,
        &[
            ("HODOR_BREACHED_PASSWORDS_FILE", ""),
            ("HODOR_BREACHED_PASSWORDS_RANGE_URL", &address),
            ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", &range.host),
        ],
    )
    .await;

    let (status, body) = register(&server, &database, "ana@example.com", BREACHED_PASSWORD).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "credential.password_breached");
    // A range the service does not answer is a list that cannot be read:
    // the tenant allows by default, and the audit log says so.
    let (status, body) = register(&server, &database, "bia@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "completed", "{body}");

    let asked = range.asked();
    assert!(!asked.is_empty());
    for path in &asked {
        let range = path.strip_prefix("/range/").expect("the range address");
        assert_eq!(range.len(), 5, "{path}");
        assert!(range.bytes().all(|b| b.is_ascii_hexdigit()), "{path}");
    }
    assert!(asked.contains(&format!("/range/{}", &BREACHED_HASH[..5])));

    let records = unreachable_records(&database, &tenant).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["refused"], false);
    assert!(records[0]["user_id"].is_string());

    // Nothing of either password reached what the server wrote.
    let written = server.lines().join("\n");
    for secret in [
        BREACHED_PASSWORD.to_owned(),
        PASSWORD.to_owned(),
        BREACHED_HASH.to_owned(),
        BREACHED_HASH.to_ascii_lowercase(),
        BREACHED_HASH[5..].to_owned(),
        format!("range/{}", &BREACHED_HASH[..5]),
    ] {
        assert!(!written.contains(&secret), "the server wrote {secret}");
    }
    let records = records.iter().map(Value::to_string).collect::<String>();
    assert!(!records.contains(&BREACHED_HASH[..5]));
}

#[tokio::test]
async fn a_list_that_cannot_be_read_is_refused_or_allowed_as_the_tenant_chose() {
    let database = TestDatabase::start().await;
    let tenant = acme(&database).await;
    // An address on this machine where nothing listens.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let host = closed.local_addr().expect("address").to_string();
    drop(closed);
    let address = format!("http://{host}/range/");
    let server = start_server_with(
        &database,
        &[
            ("HODOR_BREACHED_PASSWORDS_FILE", ""),
            ("HODOR_BREACHED_PASSWORDS_RANGE_URL", &address),
            ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", &host),
        ],
    )
    .await;

    let (status, body) = register(&server, &database, "ana@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "allowed by default: {body}");

    choose_when_unreachable(&database, &tenant, BreachedUnreachable::Refuse).await;
    let (status, body) = register(&server, &database, "bia@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "credential.breach_check_unavailable");
    // Nobody was made: the address can still register.
    let (_, body) = Browser::new(&server)
        .sign_in("acme", "bia@example.com", PASSWORD)
        .await;
    assert_ne!(body["status"], "completed", "{body}");

    let records = unreachable_records(&database, &tenant).await;
    let refused: Vec<_> = records
        .iter()
        .map(|record| record["refused"].clone())
        .collect();
    assert_eq!(refused, [json!(false), json!(true)], "{records:?}");
    assert!(records[1]["user_id"].is_null(), "nobody yet: {records:?}");
}
