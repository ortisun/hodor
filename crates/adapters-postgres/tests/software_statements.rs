//! The issuers of software statements on PostgreSQL: through the contract,
//! and the database's own rules.

use hodor_adapters_postgres::PgSoftwareStatementIssuerStore;
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_oauth::testing::run_software_statement_issuer_contract;

#[tokio::test]
async fn the_postgres_issuer_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_software_statement_issuer_contract(database.app(), &PgSoftwareStatementIssuerStore).await;
}

#[tokio::test]
async fn the_database_keeps_an_issuer_to_its_shape() {
    let database = TestDatabase::start().await;
    let tenant = sqlx::types::Uuid::now_v7();
    let key = r#"{"kty":"EC","crv":"P-256","kid":"one","x":"AQ","y":"Ag"}"#;
    let insert = "INSERT INTO oauth.software_statement_issuer
                      (tenant_id, id, issuer, name, keys, jwks_uri, created_at)
                  VALUES ($1, $2, $3, $4, $5::jsonb, $6, now())";
    let six = format!("[{}]", [key; 6].join(","));
    let one = format!("[{key}]");
    let long = "x".repeat(2001);
    for (case, issuer, name, keys, address) in [
        ("an empty issuer", "", "Directory", one.as_str(), None),
        (
            "an issuer too long",
            long.as_str(),
            "Directory",
            one.as_str(),
            None,
        ),
        ("an empty name", "Directory", "", one.as_str(), None),
        (
            "neither keys nor an address",
            "Directory",
            "Directory",
            "[]",
            None,
        ),
        (
            "both keys and an address",
            "Directory",
            "Directory",
            one.as_str(),
            Some("https://directory.example/jwks"),
        ),
        ("six keys", "Directory", "Directory", six.as_str(), None),
        (
            "keys that are no list",
            "Directory",
            "Directory",
            "{}",
            None,
        ),
    ] {
        let refused = sqlx::query(insert)
            .bind(tenant)
            .bind(sqlx::types::Uuid::now_v7())
            .bind(issuer)
            .bind(name)
            .bind(keys)
            .bind(address)
            .execute(database.owner())
            .await;
        assert!(refused.is_err(), "{case}");
    }
    for address in [None, Some("https://directory.example/jwks")] {
        let keys = if address.is_some() {
            "[]"
        } else {
            one.as_str()
        };
        sqlx::query(insert)
            .bind(tenant)
            .bind(sqlx::types::Uuid::now_v7())
            .bind(format!("Directory {}", address.is_some()))
            .bind("Directory")
            .bind(keys)
            .bind(address)
            .execute(database.owner())
            .await
            .expect("a good row");
    }
    // One `iss` once per tenant; another tenant names it for itself.
    for (owner, accepted) in [(tenant, false), (sqlx::types::Uuid::now_v7(), true)] {
        let inserted = sqlx::query(insert)
            .bind(owner)
            .bind(sqlx::types::Uuid::now_v7())
            .bind("Directory false")
            .bind("Directory")
            .bind(one.as_str())
            .bind(None::<&str>)
            .execute(database.owner())
            .await;
        assert_eq!(inserted.is_ok(), accepted);
    }
}
