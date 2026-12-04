//! The administrator sessions of the admin console, run against the
//! in-memory stores. See `docs/architecture/admin-console.md`,
//! "Administrator sessions".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp, UserId};
use hodor_session::api::{
    AdministratorRequirement, AdministratorSessionService, Assurance, ClientInfo, Session,
    SessionService, SessionTimeouts, StartSession,
};
use hodor_session::testing::{
    AdministratorPorts, InMemoryAdministratorSessions, InMemorySessions, SequentialRandom,
    run_administrator_contract,
};
use std::sync::Arc;
use time::Duration;

const FIFTEEN_MINUTES: AdministratorRequirement = AdministratorRequirement {
    idle: Duration::minutes(15),
    assurance: Assurance::SingleFactor,
};

struct World {
    sessions: SessionService,
    administrators: AdministratorSessionService,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let store = InMemorySessions::default();
    let sessions = SessionService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(store.clone()),
        Arc::new(FakeDigest),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let administrators = AdministratorSessionService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(InMemoryAdministratorSessions::new(store)),
        clock.clone(),
    );
    World {
        sessions,
        administrators,
        clock,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

impl World {
    async fn sign_in(&self) -> Session {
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
        self.sessions
            .start(&self.tenant, command, Caller::system())
            .await
            .expect("start")
            .0
    }

    async fn admit(&self, session: &Session, tenant: &TenantContext) -> Option<String> {
        self.administrators
            .admit(tenant, session, FIFTEEN_MINUTES, Caller::system())
            .await
            .expect("admit")
            .map(|administrator| administrator.id().to_string())
    }

    fn pass(&self, duration: Duration) {
        self.clock.advance(duration);
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let sessions = InMemorySessions::default();
    let administrators = InMemoryAdministratorSessions::new(sessions.clone());
    run_administrator_contract(AdministratorPorts {
        units_of_work: &units_of_work,
        sessions: &sessions,
        administrators: &administrators,
    })
    .await;
}

#[tokio::test]
async fn a_fresh_sign_in_starts_one_once_and_records_it() {
    let world = world();
    let session = world.sign_in().await;
    let started = world.admit(&session, &world.tenant).await.expect("started");
    world.pass(Duration::minutes(1));
    assert_eq!(
        world.admit(&session, &world.tenant).await.as_deref(),
        Some(started.as_str()),
        "the same one goes on"
    );
    let types = world.units_of_work.committed_event_types();
    assert_eq!(
        types
            .iter()
            .filter(|kind| *kind == "session.administrator_session_started")
            .count(),
        1,
        "{types:?}"
    );
}

#[tokio::test]
async fn an_idle_console_needs_the_person_to_prove_who_they_are_again() {
    let world = world();
    let session = world.sign_in().await;
    world.admit(&session, &world.tenant).await.expect("started");
    world.pass(Duration::minutes(15));
    assert_eq!(world.admit(&session, &world.tenant).await, None);
    let listed = world
        .sessions
        .list_for_user(&world.tenant, session.user_id())
        .await
        .expect("list");
    assert_eq!(
        listed.iter().map(Session::id).collect::<Vec<_>>(),
        [session.id()],
        "the person's session is still active"
    );
}

#[tokio::test]
async fn a_session_of_another_tenant_starts_nothing_here() {
    let world = world();
    let session = world.sign_in().await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    let error = world
        .administrators
        .admit(&elsewhere, &session, FIFTEEN_MINUTES, Caller::system())
        .await
        .expect_err("the session is not stored in that tenant");
    assert_eq!(error.code(), "session.not_found");
    assert!(world.admit(&session, &world.tenant).await.is_some());
}
