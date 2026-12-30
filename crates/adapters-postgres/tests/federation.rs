//! The stores of the federation context, on PostgreSQL.

use hodor_adapters_crypto::{LocalKeyProvider, OsRandom, SecretKeys};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgKeyStore, PgLinkStore, PgMappedMembershipStore, PgPendingAuthorizationStore,
    PgPendingLinkStore, PgProviderStore, PgSealingStateStore, ProviderLifecycleWork,
};
use hodor_federation::api::{
    CreateProvider, FederationService, ProviderKind, ProviderSettings, Subject,
};
use hodor_federation::testing::{
    Ports, run_contract, run_lifecycle_contract, run_pending_link_contract,
};
use hodor_kernel::{
    Caller, Secret, SystemClock, TenantContext, TenantId, UnitOfWorkFactory, UserId,
};
use hodor_keys::api::TenantSecretBox;
use std::sync::Arc;

const SECRET: &str = "the-client-secret-of-the-provider";

#[tokio::test]
async fn the_postgres_stores_pass_the_contract() {
    let database = TestDatabase::start().await;
    run_contract(Ports {
        units_of_work: database.app(),
        providers: &PgProviderStore,
        links: &PgLinkStore,
        pending: &PgPendingAuthorizationStore,
    })
    .await;
    run_pending_link_contract(database.app(), &PgProviderStore, &PgPendingLinkStore).await;
    run_lifecycle_contract(
        database.app(),
        &PgProviderStore,
        &PgLinkStore,
        &PgMappedMembershipStore,
    )
    .await;
}

#[tokio::test]
async fn the_worker_finds_runs_in_every_tenant_and_one_worker_holds_a_run() {
    use hodor_federation::api::{DisablePolicy, ProviderStore as _};

    let database = TestDatabase::start().await;
    let service = service(&database);
    let mut running = Vec::new();
    for policy in [
        DisablePolicy::EndSessions,
        DisablePolicy::Keep,
        DisablePolicy::Unlink,
    ] {
        let tenant = TenantContext::assume(TenantId::generate());
        let provider = service
            .create_provider(&tenant, create("example"), Caller::system())
            .await
            .expect("a provider");
        service
            .disable_provider(&tenant, provider.id(), Some(policy), Caller::system())
            .await
            .expect("disable");
        if policy != DisablePolicy::Keep {
            running.push((tenant.tenant_id(), provider.id()));
        }
    }
    let work = ProviderLifecycleWork::new(database.platform().clone());
    let mut found: Vec<_> = work
        .policy_runs()
        .await
        .expect("runs")
        .into_iter()
        .map(|(tenant, provider)| (tenant.tenant_id(), provider))
        .collect();
    found.sort();
    running.sort();
    assert_eq!(found, running);

    // While one worker holds a provider, another passes it over.
    let (tenant, provider) = running[0];
    let tenant = TenantContext::assume(tenant);
    let mut first = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    assert!(
        PgProviderStore
            .take_for_run(first.as_mut(), provider)
            .await
            .expect("take")
            .is_some()
    );
    let mut second = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    assert!(
        PgProviderStore
            .take_for_run(second.as_mut(), provider)
            .await
            .expect("take")
            .is_none()
    );
    drop(second);
    drop(first);
}

#[tokio::test]
async fn the_worker_finds_the_tenants_whose_memberships_no_mapping_backs() {
    use hodor_federation::api::{MappedMembership, MappedMembershipStore as _};
    use hodor_kernel::{GroupId, Timestamp};

    let database = TestDatabase::start().await;
    let service = service(&database);
    let mut unbacked = Vec::new();
    for _ in 0..2 {
        let tenant = TenantContext::assume(TenantId::generate());
        let provider = service
            .create_provider(&tenant, create("example"), Caller::system())
            .await
            .expect("a provider");
        let mut unit = UnitOfWorkFactory::begin(database.app(), &tenant)
            .await
            .expect("begin");
        PgMappedMembershipStore
            .insert(
                unit.as_mut(),
                &MappedMembership {
                    provider_id: provider.id(),
                    user_id: UserId::generate(),
                    group_id: GroupId::generate(),
                    given_at: Timestamp::now_utc(),
                },
            )
            .await
            .expect("record");
        unit.commit().await.expect("commit");
        unbacked.push(tenant.tenant_id());
    }
    let work = ProviderLifecycleWork::new(database.platform().clone());
    let mut found: Vec<_> = work
        .tenants_with_unbacked()
        .await
        .expect("tenants")
        .into_iter()
        .map(|tenant| tenant.tenant_id())
        .collect();
    found.sort();
    unbacked.sort();
    assert_eq!(found, unbacked);
}

#[tokio::test]
async fn a_provider_s_automatic_linking_domains_are_kept_and_changed_whole() {
    use hodor_federation::api::ChangeProvider;
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());
    let mut given = create("corporate");
    given.settings.automatic_linking_domains =
        vec!["Example.com".to_owned(), "staff.example.org".to_owned()];
    let created = service
        .create_provider(&tenant, given, Caller::system())
        .await
        .expect("a provider");
    let read = service.provider(&tenant, created.id()).await.expect("read");
    assert_eq!(
        read.snapshot().settings.automatic_linking_domains,
        ["example.com", "staff.example.org"]
    );

    let mut settings = read.snapshot().settings.clone();
    settings.automatic_linking_domains = vec!["example.net".to_owned()];
    service
        .change_provider(
            &tenant,
            ChangeProvider {
                id: created.id(),
                settings,
            },
            Caller::system(),
        )
        .await
        .expect("change");
    let read = service.provider(&tenant, created.id()).await.expect("read");
    assert_eq!(
        read.snapshot().settings.automatic_linking_domains,
        ["example.net"]
    );

    // More than twenty is refused by the database itself.
    let many: Vec<String> = (0..21)
        .map(|index| format!("d{index}.example.com"))
        .collect();
    assert!(
        sqlx::query("UPDATE federation.identity_provider SET automatic_linking_domains = $1")
            .bind(&many)
            .execute(database.owner())
            .await
            .is_err()
    );

    // Nor does the database hold domains for a Facebook or a LinkedIn
    // provider, where anybody registers any address; without them, it
    // holds either kind.
    for kind in ["facebook", "linkedin"] {
        let as_kind = |domains: &'static str| {
            sqlx::query(
                "UPDATE federation.identity_provider
                 SET kind = $1, creates_users = false, trusts_email = false,
                     automatic_linking_domains = $2::text[]",
            )
            .bind(kind)
            .bind(domains)
        };
        assert!(
            as_kind("{example.net}")
                .execute(database.owner())
                .await
                .is_err(),
            "{kind}"
        );
        as_kind("{}")
            .execute(database.owner())
            .await
            .unwrap_or_else(|error| panic!("{kind}: {error}"));
    }
}

#[tokio::test]
async fn expired_pending_links_are_removed_by_the_cleanup_in_every_tenant() {
    use hodor_adapters_postgres::{ExpiredKind, ExpiredRowCleanup};
    use hodor_authentication::api::TransactionId;
    use hodor_federation::api::{PendingLink, PendingLinkStore as _};
    use hodor_kernel::Timestamp;

    let database = TestDatabase::start().await;
    let service = service(&database);
    let now = Timestamp::now_utc();
    let mut kept = Vec::new();
    for _ in 0..2 {
        let tenant = TenantContext::assume(TenantId::generate());
        let provider = service
            .create_provider(&tenant, create("example"), Caller::system())
            .await
            .expect("a provider");
        let mut unit = UnitOfWorkFactory::begin(database.app(), &tenant)
            .await
            .expect("begin");
        for expires_at in [
            now - time::Duration::minutes(1),
            now + time::Duration::minutes(5),
        ] {
            let transaction_id = TransactionId::generate();
            PgPendingLinkStore
                .put(
                    unit.as_mut(),
                    &PendingLink {
                        transaction_id,
                        provider_id: provider.id(),
                        subject: Subject::parse("subject-of-ana").expect("subject"),
                        user_id: UserId::generate(),
                        expires_at,
                    },
                )
                .await
                .expect("put");
            if expires_at > now {
                kept.push((tenant.clone(), transaction_id));
            }
        }
        unit.commit().await.expect("commit");
    }

    let kind = ExpiredKind::PendingLinks;
    assert_eq!(
        (kind.name(), kind.default_retention_days()),
        ("pending_links", 0)
    );
    let cleanup = ExpiredRowCleanup::new(
        kind,
        kind.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    );
    let report = cleanup.run(now, 10).await.expect("cleanup");
    assert_eq!(report.removed, 2, "one expired in each tenant");

    for (tenant, transaction_id) in kept {
        let mut unit = UnitOfWorkFactory::begin(database.app(), &tenant)
            .await
            .expect("begin");
        assert!(
            PgPendingLinkStore
                .find(unit.as_mut(), transaction_id)
                .await
                .expect("find")
                .is_some()
        );
    }
}

fn service(database: &TestDatabase) -> FederationService {
    let key = SecretKeys::generate(&OsRandom);
    let root =
        Arc::new(SecretKeys::parse(&Secret::new(format!("test:{}", key.expose()))).expect("keys"));
    let secrets = TenantSecretBox::new(
        Arc::new(database.app().clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root.clone())),
        Arc::new(PgSealingStateStore),
        Some(root),
        Arc::new(SystemClock),
    );
    FederationService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgProviderStore),
        Arc::new(PgLinkStore),
        Arc::new(secrets),
        Arc::new(SystemClock),
    )
}

fn create(alias: &str) -> CreateProvider {
    CreateProvider {
        alias: alias.to_owned(),
        kind: ProviderKind::OpenIdConnect,
        settings: ProviderSettings {
            saml: None,
            display_name: "Example".to_owned(),
            issuer: "https://accounts.example.com".to_owned(),
            client_id: "hodor".to_owned(),
            scopes: ProviderSettings::default_scopes(),
            creates_users: true,
            trusts_email: false,
            automatic_linking_domains: Vec::new(),
            directory: None,
            apple: None,
            microsoft: None,
            custom_attributes: Default::default(),
            precedence: Default::default(),
            group_mappings: Vec::new(),
            on_disable: Default::default(),
        },
        client_secret: Secret::from(SECRET.to_owned()),
    }
}

#[tokio::test]
async fn a_client_secret_is_nowhere_in_the_database_and_still_comes_back() {
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());

    let provider = service
        .create_provider(&tenant, create("example"), Caller::system())
        .await
        .expect("create");

    // Everything the database holds about providers and their events,
    // read as the owner of the tables. Bytes are written out so that any
    // text among them stays readable, whatever the other bytes are.
    let everything: String = sqlx::query_scalar(
        r#"SELECT concat(
               (SELECT string_agg(to_jsonb(t)::text || encode(t.client_secret, 'escape'), '')
                FROM federation.identity_provider t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM platform.outbox t))"#,
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    assert!(
        everything.contains("accounts.example.com"),
        "the dump saw the provider"
    );
    assert!(
        !everything.contains(SECRET),
        "the secret is stored nowhere in the clear"
    );

    let read = service
        .provider(&tenant, provider.id())
        .await
        .expect("read");
    assert_eq!(
        service
            .client_secret(&tenant, &read)
            .await
            .expect("open")
            .expose(),
        SECRET
    );

    // The same bytes under another tenant do not open.
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(service.client_secret(&elsewhere, &read).await.is_err());
}

#[tokio::test]
async fn a_user_and_their_link_are_stored_together_or_not_at_all() {
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());
    let provider = service
        .create_provider(&tenant, create("example"), Caller::system())
        .await
        .expect("create");
    let subject = Subject::parse("subject-1").expect("subject");
    let ana = UserId::generate();

    // Linked, then abandoned: as when creating the user fails afterwards.
    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    service
        .link(
            uow.as_mut(),
            provider.id(),
            subject.clone(),
            ana,
            Caller::system(),
        )
        .await
        .expect("link");
    drop(uow);

    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    assert_eq!(
        service
            .find_user(uow.as_mut(), provider.id(), &subject)
            .await
            .expect("find"),
        None
    );
    service
        .link(
            uow.as_mut(),
            provider.id(),
            subject.clone(),
            ana,
            Caller::system(),
        )
        .await
        .expect("link");
    uow.commit().await.expect("commit");

    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    assert_eq!(
        service
            .find_user(uow.as_mut(), provider.id(), &subject)
            .await
            .expect("find"),
        Some(ana)
    );
    drop(uow);
    let announced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform.outbox WHERE event_type = 'federation.identity_linked'",
    )
    .fetch_one(database.owner())
    .await
    .expect("count");
    assert_eq!(announced, 1, "only the committed link was announced");
}

#[tokio::test]
async fn two_links_of_the_same_identity_made_at_once_leave_one() {
    let database = TestDatabase::start().await;
    let service = Arc::new(service(&database));
    let tenant = TenantContext::assume(TenantId::generate());
    let provider = service
        .create_provider(&tenant, create("example"), Caller::system())
        .await
        .expect("create");

    let attempts: Vec<_> = (0..8)
        .map(|_| {
            let (service, tenant, app) = (service.clone(), tenant.clone(), database.app().clone());
            let provider_id = provider.id();
            tokio::spawn(async move {
                let mut uow = UnitOfWorkFactory::begin(&app, &tenant)
                    .await
                    .expect("begin");
                let user = UserId::generate();
                let subject = Subject::parse("the same person").expect("subject");
                service
                    .link(uow.as_mut(), provider_id, subject, user, Caller::system())
                    .await?;
                uow.commit().await.map(|()| user)
            })
        })
        .collect();
    let mut winners = Vec::new();
    for attempt in attempts {
        match attempt.await.expect("task") {
            Ok(user) => winners.push(user),
            Err(error) => assert_eq!(error.code(), "federation.identity_already_linked"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one link was made");

    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let subject = Subject::parse("the same person").expect("subject");
    assert_eq!(
        service
            .find_user(uow.as_mut(), provider.id(), &subject)
            .await
            .expect("find"),
        Some(winners[0])
    );
}

#[tokio::test]
async fn the_database_itself_refuses_what_the_rules_forbid() {
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());
    let provider = service
        .create_provider(&tenant, create("example"), Caller::system())
        .await
        .expect("create");

    for statement in [
        "UPDATE federation.identity_provider SET alias = 'Not An Alias'",
        "UPDATE federation.identity_provider SET kind = 'something_else'",
        "UPDATE federation.identity_provider SET status = 'half'",
        "UPDATE federation.identity_provider SET issuer = 'ftp://files.example.com'",
        "UPDATE federation.identity_provider SET issuer = 'accounts.example.com'",
        "UPDATE federation.identity_provider SET client_secret = ''",
        // The lifecycle: a policy, a precedence and mappings of their shapes,
        // and a run only whole and only while disabled.
        "UPDATE federation.identity_provider SET on_disable = 'forget'",
        "UPDATE federation.identity_provider SET precedence = '{\"name\": \"always\"}'",
        "UPDATE federation.identity_provider SET precedence = '[]'",
        "UPDATE federation.identity_provider SET precedence = (SELECT jsonb_object_agg(
             'custom_attributes.a' || i, 'person') FROM generate_series(1, 65) AS i)",
        "UPDATE federation.identity_provider SET group_mappings = '{}'",
        "UPDATE federation.identity_provider SET group_mappings = (SELECT jsonb_agg(
             jsonb_build_object('claim', 'groups', 'value', i::text,
                                'group_id', gen_random_uuid())) FROM generate_series(1, 51) AS i)",
        "UPDATE federation.identity_provider SET policy_run = 'end_sessions',
             policy_run_people = 0, policy_run_started_at = now()",
        "UPDATE federation.identity_provider SET status = 'disabled', policy_run = 'keep',
             policy_run_people = 0, policy_run_started_at = now()",
        "UPDATE federation.identity_provider SET status = 'disabled', policy_run = 'unlink'",
        "UPDATE federation.identity_provider SET status = 'disabled',
             policy_run_after = gen_random_uuid()",
    ] {
        let refused = sqlx::query(statement).execute(database.owner()).await;
        assert!(refused.is_err(), "{statement}");
    }
    // What the rules allow, the database allows.
    for statement in [
        "UPDATE federation.identity_provider SET precedence = '{\"name\": \"once\"}',
             group_mappings = '[{\"claim\": \"groups\", \"value\": \"staff\",
                 \"group_id\": \"0b8e8a52-5d0e-4c0e-9d43-7e4d8f6a2c11\"}]'",
        "UPDATE federation.identity_provider SET status = 'disabled', policy_run = 'unlink',
             policy_run_people = 0, policy_run_started_at = now()",
    ] {
        sqlx::query(statement)
            .execute(database.owner())
            .await
            .unwrap_or_else(|error| panic!("{statement}: {error}"));
    }
    sqlx::query(
        "UPDATE federation.identity_provider SET status = 'enabled', policy_run = NULL,
             policy_run_people = NULL, policy_run_started_at = NULL",
    )
    .execute(database.owner())
    .await
    .expect("enabled again");
    // A provider that has links cannot be deleted from under them.
    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let subject = Subject::parse("subject-1").expect("subject");
    service
        .link(
            uow.as_mut(),
            provider.id(),
            subject,
            UserId::generate(),
            Caller::system(),
        )
        .await
        .expect("link");
    uow.commit().await.expect("commit");
    let refused = sqlx::query("DELETE FROM federation.identity_provider")
        .execute(database.owner())
        .await;
    assert!(refused.is_err());
}

#[tokio::test]
async fn a_directory_comes_back_with_its_own_settings() {
    use hodor_federation::api::DirectorySettings;
    let database = TestDatabase::start().await;
    let service = service(&database).allowing_directory_hosts(&["ldap.example.com:636".to_owned()]);
    let tenant = TenantContext::assume(TenantId::generate());
    let mut settings = DirectorySettings::new(
        "ou=people,dc=example,dc=com",
        "(sAMAccountName={identifier})",
    );
    settings.subject_attribute = "objectGUID".to_owned();
    settings
        .claim_attributes
        .insert("given_name".to_owned(), "givenName".to_owned());
    settings
        .claim_attributes
        .insert("address.locality".to_owned(), "l".to_owned());
    let created = service
        .create_provider(
            &tenant,
            CreateProvider {
                alias: "company".to_owned(),
                kind: ProviderKind::Ldap,
                settings: ProviderSettings {
                    saml: None,
                    display_name: "Company".to_owned(),
                    issuer: "ldaps://ldap.example.com".to_owned(),
                    client_id: "cn=hodor,ou=services,dc=example,dc=com".to_owned(),
                    scopes: Vec::new(),
                    creates_users: true,
                    trusts_email: true,
                    automatic_linking_domains: Vec::new(),
                    directory: Some(settings.clone()),
                    apple: None,
                    microsoft: None,
                    custom_attributes: Default::default(),
                    precedence: Default::default(),
                    group_mappings: Vec::new(),
                    on_disable: Default::default(),
                },
                client_secret: Secret::from("the bind password".to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("a directory");
    let read = service.provider(&tenant, created.id()).await.expect("read");
    // Compared field by field: the database keeps times to the
    // microsecond, and some clocks give nanoseconds.
    assert_eq!(read.snapshot().kind, ProviderKind::Ldap);
    assert_eq!(read.snapshot().settings, created.snapshot().settings);
    assert_eq!(read.snapshot().settings.directory, Some(settings));

    // A directory without its settings, or another kind with them, is
    // refused by the database itself.
    for statement in [
        "UPDATE federation.identity_provider SET directory_base = NULL",
        "UPDATE federation.identity_provider SET kind = 'openid_connect'",
        "UPDATE federation.identity_provider SET claim_attributes = '[]'",
    ] {
        assert!(
            sqlx::query(statement)
                .execute(database.owner())
                .await
                .is_err(),
            "{statement}"
        );
    }
}

#[tokio::test]
async fn a_saml_provider_comes_back_with_its_own_settings() {
    use hodor_federation::api::SamlSettings;
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());
    let identity_provider = hodor_saml::testing::TestIdentityProvider::rsa("urn:corp:idp");
    let mut saml = SamlSettings::new(
        "https://idp.corp.example/sso",
        identity_provider.certificate_pem(),
    );
    saml.single_logout_address = Some("https://idp.corp.example/slo".to_owned());
    saml.additional_certificates.push(
        hodor_saml::testing::TestIdentityProvider::ecdsa("urn:corp:idp")
            .certificate_pem()
            .to_owned(),
    );
    saml.email_attribute =
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".to_owned();
    saml.claim_attributes.insert(
        "given_name".to_owned(),
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname".to_owned(),
    );
    let created = service
        .create_provider(
            &tenant,
            CreateProvider {
                alias: "corp".to_owned(),
                kind: ProviderKind::Saml,
                settings: ProviderSettings {
                    display_name: "Corp".to_owned(),
                    issuer: "urn:corp:idp".to_owned(),
                    client_id: String::new(),
                    scopes: Vec::new(),
                    creates_users: true,
                    trusts_email: true,
                    automatic_linking_domains: Vec::new(),
                    directory: None,
                    saml: Some(saml),
                    apple: None,
                    microsoft: None,
                    custom_attributes: Default::default(),
                    precedence: Default::default(),
                    group_mappings: Vec::new(),
                    on_disable: Default::default(),
                },
                client_secret: Secret::from(String::new()),
            },
            Caller::system(),
        )
        .await
        .expect("a SAML provider");
    let read = service.provider(&tenant, created.id()).await.expect("read");
    assert_eq!(read.snapshot().kind, ProviderKind::Saml);
    assert_eq!(read.snapshot().settings, created.snapshot().settings);

    // A SAML provider without its settings, with a client identifier, or
    // another kind with them, is refused by the database itself.
    for statement in [
        "UPDATE federation.identity_provider SET saml_certificate = NULL",
        "UPDATE federation.identity_provider SET client_id = 'hodor'",
        "UPDATE federation.identity_provider SET kind = 'openid_connect'",
    ] {
        assert!(
            sqlx::query(statement)
                .execute(database.owner())
                .await
                .is_err(),
            "{statement}"
        );
    }
}

#[tokio::test]
async fn expired_pending_authorizations_are_removed_in_every_tenant_and_no_other_is() {
    use hodor_adapters_postgres::PendingAuthorizationCleanup;
    use hodor_authentication::api::TransactionId;
    use hodor_federation::api::{PendingAuthorization, PendingAuthorizationStore as _};
    use hodor_kernel::{SealedSecret, Timestamp};

    let database = TestDatabase::start().await;
    let service = service(&database);
    let now = Timestamp::now_utc();
    let mut kept = Vec::new();
    for _ in 0..2 {
        let tenant = TenantContext::assume(TenantId::generate());
        let provider = service
            .create_provider(&tenant, create("example"), Caller::system())
            .await
            .expect("a provider");
        let mut unit = UnitOfWorkFactory::begin(database.app(), &tenant)
            .await
            .expect("begin");
        // Three that expired, one that has not.
        for (index, expires_at) in [
            now - time::Duration::minutes(30),
            now - time::Duration::minutes(1),
            now,
            now + time::Duration::minutes(5),
        ]
        .into_iter()
        .enumerate()
        {
            let transaction_id = TransactionId::generate();
            PgPendingAuthorizationStore
                .put(
                    unit.as_mut(),
                    &PendingAuthorization {
                        transaction_id,
                        link_user_id: None,
                        provider_id: provider.id(),
                        state_hash: [u8::try_from(index).expect("small"); 32],
                        nonce: "nonce".to_owned(),
                        code_verifier: SealedSecret::from_stored(vec![1]),
                        redirect_uri: "https://hodor.example/callback".to_owned(),
                        host: None,
                        expires_at,
                        kept_answer: None,
                        receipt_hash: None,
                    },
                )
                .await
                .expect("put");
            if expires_at > now {
                kept.push((tenant.clone(), transaction_id));
            }
        }
        unit.commit().await.expect("commit");
    }

    let cleanup =
        PendingAuthorizationCleanup::new(database.platform().clone(), database.app().clone());
    // A batch of two in each tenant, then the rest.
    let first = cleanup.run(now, 2).await.expect("cleanup");
    assert_eq!((first.tenants, first.removed), (2, 4));
    let second = cleanup.run(now, 2).await.expect("cleanup");
    assert_eq!((second.tenants, second.removed), (2, 2));
    let third = cleanup.run(now, 2).await.expect("cleanup");
    assert_eq!(
        (third.tenants, third.removed),
        (0, 0),
        "nothing expired is left"
    );

    // The ones that have not expired are still there, each in its tenant.
    for (tenant, transaction_id) in kept {
        let mut unit = UnitOfWorkFactory::begin(database.app(), &tenant)
            .await
            .expect("begin");
        let found = PgPendingAuthorizationStore
            .take(unit.as_mut(), transaction_id)
            .await
            .expect("take");
        assert!(found.is_some());
    }
}

/// The keys context's imported keys, as the federation context reaches
/// them: what the composition roots wire.
struct Held(hodor_keys::api::ImportedKeys);

#[async_trait::async_trait]
impl hodor_federation::api::HeldKeys for Held {
    async fn hold(
        &self,
        tenant: &TenantContext,
        private_key: &Secret<String>,
    ) -> Result<hodor_federation::api::HeldKey, hodor_kernel::DomainError> {
        let key = self.0.import_pem(tenant, private_key).await?;
        Ok(hodor_federation::api::HeldKey {
            id: hodor_federation::api::HeldKeyId::from_uuid(key.id.as_uuid()),
            provider: key.provider,
            material: key.material.as_bytes().to_vec(),
            public_key: key.public_key,
        })
    }

    async fn sign(
        &self,
        tenant: &TenantContext,
        key: &hodor_federation::api::HeldKey,
        message: &[u8],
    ) -> Result<Vec<u8>, hodor_kernel::DomainError> {
        let key = hodor_keys::api::ImportedKey {
            id: hodor_keys::api::KeyVersionId::from_uuid(key.id.as_uuid()),
            provider: key.provider.clone(),
            material: hodor_keys::api::KeyMaterial::from_stored(key.material.clone()),
            public_key: key.public_key.clone(),
        };
        self.0.sign(tenant, &key, message).await
    }
}

#[tokio::test]
async fn apples_key_is_held_by_the_key_provider_and_nowhere_in_the_database() {
    use hodor_adapters_crypto::testing::SigningKey;
    use hodor_federation::api::{AppleSettings, HeldKeys as _, MicrosoftSettings};
    let database = TestDatabase::start().await;
    let root = Arc::new(
        SecretKeys::parse(&Secret::new(format!(
            "test:{}",
            SecretKeys::generate(&OsRandom).expose()
        )))
        .expect("keys"),
    );
    let held = Arc::new(Held(hodor_keys::api::ImportedKeys::new(Arc::new(
        LocalKeyProvider::new(root),
    ))));
    let service = service(&database).with_held_keys(held.clone());
    let tenant = TenantContext::assume(TenantId::generate());
    let apple_key = SigningKey::p256();
    let p8 = apple_key.p8();
    let mut command = create("apple");
    command.kind = ProviderKind::Apple;
    command.settings.issuer = "https://appleid.apple.com".to_owned();
    command.settings.client_id = "com.example.signin".to_owned();
    command.settings.scopes = ProviderSettings::default_scopes_for(ProviderKind::Apple);
    command.settings.apple = Some(AppleSettings {
        team_id: "A1B2C3D4E5".to_owned(),
        key_id: "KEY1234567".to_owned(),
    });
    command.client_secret = Secret::new(p8.clone());
    let provider = service
        .create_provider(&tenant, command, Caller::system())
        .await
        .expect("create");
    let read = service
        .provider(&tenant, provider.id())
        .await
        .expect("read");
    // Compared field by field: the database keeps times to the
    // microsecond, and some clocks give nanoseconds.
    assert_eq!(read.snapshot().kind, ProviderKind::Apple);
    assert_eq!(read.snapshot().settings, provider.snapshot().settings);
    assert_eq!(read.snapshot().held_key, provider.snapshot().held_key);
    let key = read.snapshot().held_key.clone().expect("a held key");
    assert_eq!(key.public_key, apple_key.public_key());

    // The document, and the key in it, are nowhere in the database.
    let everything: String = sqlx::query_scalar(
        r#"SELECT concat(
               (SELECT string_agg(to_jsonb(t)::text || encode(t.apple_key_material, 'base64'), '')
                FROM federation.identity_provider t),
               (SELECT string_agg(to_jsonb(t)::text, '') FROM platform.outbox t))"#,
    )
    .fetch_one(database.owner())
    .await
    .expect("dump");
    let body: String = p8
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(
        everything.contains("A1B2C3D4E5"),
        "the dump saw the provider"
    );
    assert!(
        !everything.contains(&body),
        "the document is stored nowhere"
    );
    assert!(!everything.contains("PRIVATE KEY"));

    // It signs for this tenant, and for no other.
    let signature = held.sign(&tenant, &key, b"m").await.expect("signed");
    assert_eq!(signature.len(), 64);
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(held.sign(&elsewhere, &key, b"m").await.is_err());

    // A file that is not a key is refused, and nothing is stored.
    let mut bad = create("bad-apple");
    bad.kind = ProviderKind::Apple;
    bad.settings = command_settings_of(&read);
    bad.client_secret =
        Secret::new("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_owned());
    let error = service
        .create_provider(&tenant, bad, Caller::system())
        .await
        .expect_err("refused");
    assert_eq!(error.code(), "federation.client_secret_invalid");

    // A new key goes with its identifier, and only so.
    let error = service
        .change_provider_secret(
            &tenant,
            provider.id(),
            &Secret::new(SigningKey::p256().p8()),
            Caller::system(),
        )
        .await
        .expect_err("refused without its identifier");
    assert_eq!(error.code(), "federation.apple_invalid");
    let new_key = SigningKey::p256();
    service
        .change_provider_secret_with_key(
            &tenant,
            provider.id(),
            &Secret::new(new_key.p8()),
            Some("NEWKEY7890"),
            Caller::system(),
        )
        .await
        .expect("a new key");
    let read = service
        .provider(&tenant, provider.id())
        .await
        .expect("read");
    assert_eq!(
        read.snapshot().held_key.as_ref().map(|key| &key.public_key),
        Some(&new_key.public_key())
    );
    assert_eq!(
        read.snapshot()
            .settings
            .apple
            .as_ref()
            .map(|apple| apple.key_id.as_str()),
        Some("NEWKEY7890")
    );

    // The database refuses settings of one kind on another.
    for statement in [
        "UPDATE federation.identity_provider SET apple_key_material = NULL WHERE kind = 'apple'",
        "UPDATE federation.identity_provider SET apple_key_id = 'short' WHERE kind = 'apple'",
        "UPDATE federation.identity_provider SET microsoft_any_tenant = true WHERE kind = 'apple'",
    ] {
        let refused = sqlx::query(statement).execute(database.owner()).await;
        assert!(refused.is_err(), "{statement}");
    }

    // A Microsoft provider's tenants come back sorted, and the database
    // holds one way or the other.
    let mut microsoft = create("microsoft");
    microsoft.kind = ProviderKind::Microsoft;
    microsoft.settings.issuer = "https://login.microsoftonline.com/organizations/v2.0".to_owned();
    microsoft.settings.microsoft = Some(MicrosoftSettings {
        allowed_tenants: vec![
            "72f988bf-86f1-41af-91ab-2d7cd011db47".to_owned(),
            "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4".to_owned(),
        ],
        any_tenant: false,
    });
    let created = service
        .create_provider(&tenant, microsoft, Caller::system())
        .await
        .expect("create");
    let read = service.provider(&tenant, created.id()).await.expect("read");
    assert_eq!(
        read.snapshot()
            .settings
            .microsoft
            .as_ref()
            .map(|microsoft| microsoft.allowed_tenants.clone()),
        Some(vec![
            "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4".to_owned(),
            "72f988bf-86f1-41af-91ab-2d7cd011db47".to_owned(),
        ])
    );
    for statement in [
        "UPDATE federation.identity_provider SET microsoft_any_tenant = true WHERE kind = 'microsoft'",
        "UPDATE federation.identity_provider SET microsoft_allowed_tenants = '{}' WHERE kind = 'microsoft'",
        "UPDATE federation.identity_provider SET microsoft_allowed_tenants = NULL WHERE kind = 'microsoft'",
        "UPDATE federation.identity_provider SET apple_team_id = 'A1B2C3D4E5' WHERE kind = 'microsoft'",
    ] {
        let refused = sqlx::query(statement).execute(database.owner()).await;
        assert!(refused.is_err(), "{statement}");
    }
}

fn command_settings_of(provider: &hodor_federation::api::IdentityProvider) -> ProviderSettings {
    provider.snapshot().settings.clone()
}

#[tokio::test]
async fn facebook_and_linkedin_come_back_and_the_database_holds_them_to_their_word() {
    let database = TestDatabase::start().await;
    let service = service(&database);
    let tenant = TenantContext::assume(TenantId::generate());
    for (alias, kind, issuer) in [
        (
            "facebook",
            ProviderKind::Facebook,
            "https://www.facebook.com",
        ),
        (
            "linkedin",
            ProviderKind::LinkedIn,
            "https://www.linkedin.com/oauth",
        ),
    ] {
        let mut command = create(alias);
        command.kind = kind;
        command.settings.issuer = issuer.to_owned();
        command.settings.scopes = ProviderSettings::default_scopes_for(kind);
        command.settings.creates_users = ProviderSettings::creates_users_by_default(kind);
        if kind == ProviderKind::Facebook {
            command.settings.custom_attributes =
                [("birthday".to_owned(), "birthday".to_owned())].into();
        }
        let created = service
            .create_provider(&tenant, command, Caller::system())
            .await
            .expect("create");
        let read = service.provider(&tenant, created.id()).await.expect("read");
        assert_eq!(read.snapshot().kind, kind);
        assert_eq!(read.snapshot().settings, created.snapshot().settings);
    }

    // What the rules forbid, the database refuses too.
    for statement in [
        "UPDATE federation.identity_provider SET creates_users = true WHERE kind = 'facebook'",
        "UPDATE federation.identity_provider SET trusts_email = true WHERE kind = 'facebook'",
        "UPDATE federation.identity_provider SET trusts_email = true WHERE kind = 'linkedin'",
        "UPDATE federation.identity_provider SET kind = 'instagram' WHERE kind = 'facebook'",
        // Neither vouches for a group.
        "UPDATE federation.identity_provider SET group_mappings = '[{\"claim\": \"groups\",
             \"value\": \"staff\", \"group_id\": \"0b8e8a52-5d0e-4c0e-9d43-7e4d8f6a2c11\"}]'
         WHERE kind IN ('facebook', 'linkedin')",
    ] {
        let refused = sqlx::query(statement).execute(database.owner()).await;
        assert!(refused.is_err(), "{statement}");
    }
    // An OpenID Connect provider may still be trusted with addresses.
    let trusted = sqlx::query(
        "UPDATE federation.identity_provider SET trusts_email = true WHERE kind = 'openid_connect'",
    )
    .execute(database.owner())
    .await;
    assert!(trusted.is_ok(), "{trusted:?}");
}
