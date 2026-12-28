//! The session store on PostgreSQL.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgAdministratorSessionStore, PgSessionStore};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp, UserId};
use hodor_session::api::{
    AdministratorRequirement, AdministratorSessionService, Assurance, ClientInfo, SessionService,
    SessionTimeouts, StartSession,
};
use hodor_session::testing::{
    AdministratorPorts, Ports, SequentialRandom, run_administrator_contract, run_contract,
};
use std::sync::Arc;
use time::Duration;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_contract(Ports {
        units_of_work: database.app(),
        sessions: &PgSessionStore,
    })
    .await;
}

#[tokio::test]
async fn the_postgres_administrator_session_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_administrator_contract(AdministratorPorts {
        units_of_work: database.app(),
        sessions: &PgSessionStore,
        administrators: &PgAdministratorSessionStore,
    })
    .await;
}

#[tokio::test]
async fn an_administrator_session_is_removed_with_its_session() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let sessions = SessionService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSessionStore),
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let administrators = AdministratorSessionService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgAdministratorSessionStore),
        clock.clone(),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let command = StartSession {
        user_id: UserId::generate(),
        assurance: Assurance::MultiFactor,
        methods: vec!["password".to_owned(), "totp".to_owned()],
        timeouts: SessionTimeouts {
            idle: Duration::minutes(30),
            absolute: Duration::hours(12),
        },
        client: ClientInfo::default(),
    };
    let (session, _) = sessions
        .start(&tenant, command, Caller::system())
        .await
        .expect("start");
    let requirement = AdministratorRequirement {
        idle: Duration::minutes(15),
        assurance: Assurance::SingleFactor,
    };
    administrators
        .admit(&tenant, &session, requirement, Caller::system())
        .await
        .expect("admit")
        .expect("a fresh sign-in starts one");
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM session.administrator_session")
            .fetch_one(database.owner())
            .await
            .expect("count")
    };
    assert_eq!(count().await, 1);
    sqlx::query("DELETE FROM session.session")
        .execute(database.owner())
        .await
        .expect("remove the session");
    assert_eq!(count().await, 0);
}

#[tokio::test]
async fn the_use_cases_work_end_to_end_and_store_no_usable_token() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let service = SessionService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSessionStore),
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let command = StartSession {
        user_id: UserId::generate(),
        assurance: Assurance::SingleFactor,
        methods: vec!["password".to_owned()],
        timeouts: SessionTimeouts {
            idle: Duration::minutes(30),
            absolute: Duration::hours(12),
        },
        client: ClientInfo {
            address: Some("203.0.113.9".to_owned()),
            description: Some("Example Browser".to_owned()),
        },
    };

    let (session, token) = service
        .start(&tenant, command, Caller::system())
        .await
        .expect("start");

    // Nothing in the row or in the event contains the token.
    let everything: String = sqlx::query_scalar(
        "SELECT (SELECT string_agg(to_jsonb(s)::text, '') FROM session.session s)
             || (SELECT string_agg(to_jsonb(o)::text, '') FROM platform.outbox o)",
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    assert!(
        !everything.contains(token.expose()),
        "the token must not be stored"
    );

    // Activity is written back, at most once a minute.
    clock.advance(Duration::seconds(30));
    service
        .find_by_token(&tenant, token.expose())
        .await
        .expect("find");
    clock.advance(Duration::seconds(45));
    let found = service
        .find_by_token(&tenant, token.expose())
        .await
        .expect("find")
        .expect("active");
    assert_eq!(found.id(), session.id());
    let last_activity: Timestamp =
        sqlx::query_scalar("SELECT last_activity_at FROM session.session")
            .fetch_one(database.owner())
            .await
            .expect("last activity");
    assert_eq!(last_activity, Timestamp::UNIX_EPOCH + Duration::seconds(75));

    service
        .revoke(&tenant, session.id(), "signed out", Caller::system())
        .await
        .expect("revoke");
    assert_eq!(
        service
            .find_by_token(&tenant, token.expose())
            .await
            .expect("find"),
        None
    );
}

#[tokio::test]
async fn the_database_refuses_a_token_hash_of_the_wrong_size() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let mut tx = database.app().begin(&tenant).await.expect("begin");
    let short = sqlx::query(
        "INSERT INTO session.session
             (tenant_id, id, user_id, token_hash, signed_in_at, assurance, methods, started_at,
              last_activity_at, idle_timeout_seconds, absolute_expires_at)
         VALUES ($1, gen_random_uuid(), gen_random_uuid(), '\\x00', now(), 'single_factor',
                 '{password}', now(), now(), 60, now())",
    )
    .bind(tenant.tenant_id().as_uuid())
    .execute(tx.connection())
    .await;
    assert!(short.is_err());
}

#[tokio::test]
async fn admission_serializes_simultaneous_sign_ins_and_evicts_only_the_same_person() {
    use hodor_session::api::SessionLimit;
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let service = SessionService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSessionStore),
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let user = UserId::generate();
    let command = StartSession {
        user_id: user,
        assurance: Assurance::SingleFactor,
        methods: vec!["password".to_owned()],
        timeouts: SessionTimeouts {
            idle: Duration::minutes(30),
            absolute: Duration::hours(12),
        },
        client: ClientInfo::default(),
    };
    let limit = SessionLimit::RefuseNew(1);
    let attempt = || service.start_limited(&tenant, command.clone(), Caller::system(), limit);
    let (first, second) = tokio::join!(attempt(), attempt());
    let (active, refused) = match (first, second) {
        (Ok(pair), Err(e)) | (Err(e), Ok(pair)) => (pair, e),
        _ => panic!("exactly one browser should receive a session"),
    };
    assert_eq!(refused.code(), "session.limit_reached");
    let history = service
        .sign_ins(&tenant, user, false)
        .await
        .expect("history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].outcome, "refused_by_limit");
    assert!(history[0].session_id.is_none());
    assert_eq!(history[1].session_id, Some(active.0.id()));
    assert!(
        service
            .sign_ins(&other, user, false)
            .await
            .expect("other tenant")
            .is_empty()
    );
    assert!(
        service
            .sign_ins(&tenant, UserId::generate(), false)
            .await
            .expect("other user")
            .is_empty()
    );
    let (separate, _) = service
        .start_limited(&other, command.clone(), Caller::system(), limit)
        .await
        .expect("other tenant");
    let another = UserId::generate();
    service
        .start_limited(
            &tenant,
            StartSession {
                user_id: another,
                ..command.clone()
            },
            Caller::system(),
            limit,
        )
        .await
        .expect("other user");
    service
        .start_limited(
            &tenant,
            command,
            Caller::system(),
            SessionLimit::EndOldest(1),
        )
        .await
        .expect("replace");
    assert_eq!(
        service
            .list_for_user(&tenant, user)
            .await
            .expect("active")
            .len(),
        1
    );
    let kept = service.kept_for_user(&tenant, user).await.expect("kept");
    assert_eq!(
        kept.iter()
            .find(|s| s.id() == active.0.id())
            .expect("previous")
            .snapshot()
            .revocation_reason
            .as_deref(),
        Some("session_limit")
    );
    assert_eq!(
        service.list_for_user(&other, user).await.expect("other")[0].id(),
        separate.id()
    );
    assert_eq!(
        service
            .list_for_user(&tenant, another)
            .await
            .expect("other user")
            .len(),
        1
    );
}

#[tokio::test]
async fn device_trust_is_explicit_time_limited_and_scoped_to_the_browser_and_owner() {
    use hodor_session::api::TokenHash;
    static COOKIE: std::sync::OnceLock<TokenHash> = std::sync::OnceLock::new();

    let database = TestDatabase::start().await;
    let started = Timestamp::UNIX_EPOCH + Duration::days(20_000);
    let clock = Arc::new(FixedClock::at(started + Duration::nanoseconds(123_456_789)));
    let sessions = SessionService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSessionStore),
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    )
    .with_device_cookie(|| COOKIE.get().copied());
    let tenant = TenantContext::assume(TenantId::generate());
    let command = StartSession {
        user_id: UserId::generate(),
        assurance: Assurance::MultiFactor,
        methods: vec!["password".to_owned(), "totp".to_owned()],
        timeouts: SessionTimeouts {
            idle: Duration::minutes(30),
            absolute: Duration::hours(12),
        },
        client: ClientInfo::default(),
    };
    let (session, token) = sessions
        .start(&tenant, command, Caller::system())
        .await
        .expect("start");

    let user = session.user_id();
    assert!(
        sessions
            .trust_browser(&tenant, &session, Caller::system())
            .await
            .is_err()
    );
    let hash =
        TokenHash::of_presented(token.device_cookie().expect("cookie"), &FakeDigest).expect("hash");
    COOKIE.set(hash).expect("first browser");
    assert_eq!(
        sessions
            .device_signals(&tenant, user)
            .await
            .expect("reading"),
        (false, false)
    );
    let until = sessions
        .trust_browser(&tenant, &session, Caller::system())
        .await
        .expect("fresh proof");
    assert_eq!(
        until,
        started + Duration::days(30) + Duration::microseconds(123_456)
    );
    let stored = sessions.devices(&tenant, user).await.expect("read browser");
    assert_eq!(stored[0].trusted_until, Some(until));
    assert_eq!(
        sessions
            .device_signals(&tenant, user)
            .await
            .expect("reading"),
        (false, true)
    );
    assert_eq!(
        sessions
            .device_signals(&tenant, UserId::generate())
            .await
            .expect("other user"),
        (true, false)
    );
    assert_eq!(
        sessions
            .device_signals(&TenantContext::assume(TenantId::generate()), user)
            .await
            .expect("other tenant"),
        (true, false)
    );
    let id = session.snapshot().device_id.expect("id");
    assert!(
        sessions
            .forget_device(&tenant, UserId::generate(), id, Caller::system())
            .await
            .is_err()
    );
    clock.advance(Duration::minutes(6));
    assert!(
        sessions
            .trust_browser(&tenant, &session, Caller::system())
            .await
            .is_err()
    );
    clock.advance(Duration::days(30));
    assert_eq!(
        sessions
            .device_signals(&tenant, user)
            .await
            .expect("reading"),
        (false, false)
    );
    sessions
        .forget_device(&tenant, user, id, Caller::system())
        .await
        .expect("forget");
    assert_eq!(
        sessions
            .device_signals(&tenant, user)
            .await
            .expect("reading"),
        (true, false)
    );
}
