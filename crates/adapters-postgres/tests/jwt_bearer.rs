//! The JWT bearer grant on PostgreSQL: the issuers of assertions and the
//! assertions presented, through the contracts, the database's own rules
//! and the cleanup.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    ExpiredKind, ExpiredRowCleanup, PgAccessTokenRecordStore, PgApplicationStore,
    PgAssertionIssuerStore, PgClientStore, PgJwtBearerAssertionStore,
};
use hodor_kernel::{Clock as _, SystemClock, TenantContext, TenantId, UnitOfWorkFactory};
use hodor_oauth::api::JwtBearerAssertionStore as _;
use hodor_oauth::testing::{
    AssertionIssuerStorePorts, run_assertion_issuer_contract, run_jwt_bearer_assertion_contract,
};
use sqlx::types::Uuid;
use time::Duration;

#[tokio::test]
async fn the_postgres_issuer_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_assertion_issuer_contract(AssertionIssuerStorePorts {
        units_of_work: database.app(),
        applications: &PgApplicationStore,
        clients: &PgClientStore,
        access_tokens: &PgAccessTokenRecordStore,
        issuers: &PgAssertionIssuerStore,
    })
    .await;
}

#[tokio::test]
async fn the_postgres_assertion_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_jwt_bearer_assertion_contract(database.app(), &PgJwtBearerAssertionStore).await;
}

#[tokio::test]
async fn of_two_requests_with_the_same_assertion_at_once_exactly_one_is_first() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let until = SystemClock.now() + Duration::minutes(5);
    for round in 0..10 {
        let jti = format!("at-once-{round}");
        let remember = || async {
            let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
                .await
                .expect("begin");
            let first = PgJwtBearerAssertionStore
                .remember(uow.as_mut(), "https://ci.example.com", &jti, until)
                .await
                .expect("remember");
            uow.commit().await.expect("commit");
            first
        };
        let (one, other) = tokio::join!(remember(), remember());
        assert!(one ^ other, "round {round}: {one} and {other}");
    }
}

/// A row the database refuses: what is wrong, its keys, its address, its
/// algorithms, its most lifetime, its rule and its identity provider.
type Refused<'a> = (
    &'a str,
    &'a str,
    Option<&'a str>,
    Vec<String>,
    i32,
    &'a str,
    Option<Uuid>,
);

#[tokio::test]
async fn the_database_keeps_an_issuer_to_its_shape() {
    let database = TestDatabase::start().await;
    let tenant = Uuid::now_v7();
    let key = r#"{"kty":"EC","crv":"P-256","kid":"one","x":"AQ","y":"Ag"}"#;
    let one = format!("[{key}]");
    let insert = "INSERT INTO oauth.assertion_issuer
                      (tenant_id, id, issuer, name, keys, jwks_uri, algorithms, scopes,
                       max_lifetime_seconds, subject_rule, identity_provider_id, created_at,
                       updated_at)
                  VALUES ($1, $2, $3, 'Partner', $4::jsonb, $5, $6, ARRAY['invoices:read'], $7,
                          $8, $9, now(), now())";
    let es256 = vec!["ES256".to_owned()];
    let provider = Some(Uuid::now_v7());
    let cases: [Refused<'_>; 8] = [
        (
            "an empty issuer",
            "[]",
            Some("https://a.example/jwks"),
            es256.clone(),
            300,
            "user_id",
            None,
        ),
        (
            "neither keys nor an address",
            "[]",
            None,
            es256.clone(),
            300,
            "user_id",
            None,
        ),
        (
            "both keys and an address",
            one.as_str(),
            Some("https://a.example/jwks"),
            es256.clone(),
            300,
            "user_id",
            None,
        ),
        (
            "an algorithm not offered",
            one.as_str(),
            None,
            vec!["HS256".to_owned()],
            300,
            "user_id",
            None,
        ),
        (
            "no algorithm",
            one.as_str(),
            None,
            Vec::new(),
            300,
            "user_id",
            None,
        ),
        (
            "a lifetime too long",
            one.as_str(),
            None,
            es256.clone(),
            3601,
            "user_id",
            None,
        ),
        (
            "an unknown rule",
            one.as_str(),
            None,
            es256.clone(),
            300,
            "email",
            None,
        ),
        (
            "a provider for another rule",
            one.as_str(),
            None,
            es256.clone(),
            300,
            "user_id",
            provider,
        ),
    ];
    for (case, keys, address, algorithms, lifetime, rule, provider) in cases {
        let issuer = if case == "an empty issuer" {
            ""
        } else {
            "Partner"
        };
        let refused = sqlx::query(insert)
            .bind(tenant)
            .bind(Uuid::now_v7())
            .bind(issuer)
            .bind(keys)
            .bind(address)
            .bind(&algorithms)
            .bind(lifetime)
            .bind(rule)
            .bind(provider)
            .execute(database.owner())
            .await;
        assert!(refused.is_err(), "{case}");
    }
    // `linked_identity` needs its provider.
    let refused = sqlx::query(insert)
        .bind(tenant)
        .bind(Uuid::now_v7())
        .bind("Partner")
        .bind(one.as_str())
        .bind(None::<&str>)
        .bind(&es256)
        .bind(300)
        .bind("linked_identity")
        .bind(None::<Uuid>)
        .execute(database.owner())
        .await;
    assert!(refused.is_err(), "linked_identity without its provider");
    let issuer = Uuid::now_v7();
    sqlx::query(insert)
        .bind(tenant)
        .bind(issuer)
        .bind("Partner")
        .bind(one.as_str())
        .bind(None::<&str>)
        .bind(&es256)
        .bind(300)
        .bind("workload_bindings")
        .bind(None::<Uuid>)
        .execute(database.owner())
        .await
        .expect("an issuer of its shape");
    // A binding's subject is 1 to 255 characters, and once per issuer.
    let bind =
        "INSERT INTO oauth.assertion_issuer_binding (tenant_id, issuer_id, subject, workload_id)
                VALUES ($1, $2, $3, $4)";
    for subject in [String::new(), "x".repeat(256)] {
        let refused = sqlx::query(bind)
            .bind(tenant)
            .bind(issuer)
            .bind(&subject)
            .bind(Uuid::now_v7())
            .execute(database.owner())
            .await;
        assert!(refused.is_err(), "{}", subject.len());
    }
    sqlx::query(bind)
        .bind(tenant)
        .bind(issuer)
        .bind("job")
        .bind(Uuid::now_v7())
        .execute(database.owner())
        .await
        .expect("bound");
    let again = sqlx::query(bind)
        .bind(tenant)
        .bind(issuer)
        .bind("job")
        .bind(Uuid::now_v7())
        .execute(database.owner())
        .await;
    assert!(again.is_err(), "a subject once per issuer");
    // A binding goes with its issuer.
    sqlx::query("DELETE FROM oauth.assertion_issuer WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(issuer)
        .execute(database.owner())
        .await
        .expect("removed");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth.assertion_issuer_binding")
        .fetch_one(database.owner())
        .await
        .expect("left");
    assert_eq!(left, 0);
}

#[tokio::test]
async fn expired_assertions_are_removed_at_the_next_pass_and_live_ones_stay() {
    let database = TestDatabase::start().await;
    let tenant = Uuid::now_v7();
    let now = SystemClock.now();
    for (jti, expires) in [
        ("one", now - Duration::minutes(10)),
        ("two", now - Duration::seconds(1)),
        ("three", now + Duration::seconds(30)),
    ] {
        sqlx::query(
            "INSERT INTO oauth.jwt_bearer_assertion (tenant_id, issuer, jti, expires_at)
             VALUES ($1, 'https://ci.example.com', $2, $3)",
        )
        .bind(tenant)
        .bind(jti)
        .bind(expires)
        .execute(database.owner())
        .await
        .expect("assertion");
    }
    let report = ExpiredRowCleanup::new(
        ExpiredKind::JwtBearerAssertions,
        ExpiredKind::JwtBearerAssertions.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    )
    .run(now, 100)
    .await
    .expect("cleanup");
    assert_eq!(report.removed, 2);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth.jwt_bearer_assertion")
        .fetch_one(database.owner())
        .await
        .expect("left");
    assert_eq!(left, 1, "the live assertion stays");
    assert_eq!(
        ExpiredKind::JwtBearerAssertions.name(),
        "jwt_bearer_assertions"
    );
    assert_eq!(ExpiredKind::JwtBearerAssertions.default_retention_days(), 0);
}
