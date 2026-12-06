//! PostgreSQL storage for the JWT bearer grant: the issuers of assertions a
//! tenant trusts, with the clients each lists and the subjects each binds
//! to a workload, and the assertions presented, each remembered so that it
//! is used once.
//!
//! See `docs/architecture/contexts/oauth.md`, "The JWT bearer grant".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};
use hodor_oauth::api::{
    AssertionAlgorithm, AssertionIssuer, AssertionIssuerId, AssertionIssuerSnapshot,
    AssertionIssuerStore, ClientId, ClientKey, IssuerKeys, JwtBearerAssertionStore,
    LinkedProviderId, SubjectBinding, SubjectRule, assertion_issuer_not_found,
    assertion_issuer_taken, issuer_client_invalid,
};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;

const UNIQUE_ISSUER: &str = "assertion_issuer_unique";
const CLIENT_CONSTRAINT: &str = "assertion_issuer_client_client_fk";
const COLUMNS: &str = "id, issuer, name, keys, jwks_uri, algorithms, scopes, \
                       max_lifetime_seconds, subject_rule, identity_provider_id, created_at, \
                       updated_at";

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "oauth.stored_data_invalid",
        "stored OAuth data could not be read",
    )
    .with_detail(what.to_owned())
}

/// The keys of an issuer as they are stored: a list of JSON Web Keys.
fn keys_of(issuer: &AssertionIssuer) -> Result<serde_json::Value, DomainError> {
    match &issuer.snapshot().keys {
        IssuerKeys::Address(_) => Ok(serde_json::Value::Array(Vec::new())),
        IssuerKeys::Kept(keys) => keys
            .iter()
            .map(|key| {
                serde_json::from_str(&key.jwk)
                    .map_err(|_| corrupted("a key of an issuer that is not JSON"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
    }
}

/// The clients an issuer lists, in the order of their identifiers.
async fn clients_of(uow: &mut dyn UnitOfWork, issuer: Uuid) -> Result<Vec<ClientId>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT client_id FROM oauth.assertion_issuer_client
         WHERE tenant_id = $1 AND issuer_id = $2
         ORDER BY client_id",
    )
    .bind(tenant.as_uuid())
    .bind(issuer)
    .fetch_all(connection(uow)?)
    .await
    .map_err(get)?;
    Ok(rows.into_iter().map(ClientId::from_uuid).collect())
}

/// The bindings of an issuer, in the order of their subjects.
async fn bindings_of(
    uow: &mut dyn UnitOfWork,
    issuer: Uuid,
) -> Result<Vec<SubjectBinding>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let rows = sqlx::query(
        "SELECT subject, workload_id FROM oauth.assertion_issuer_binding
         WHERE tenant_id = $1 AND issuer_id = $2
         ORDER BY subject",
    )
    .bind(tenant.as_uuid())
    .bind(issuer)
    .fetch_all(connection(uow)?)
    .await
    .map_err(get)?;
    rows.iter()
        .map(|row| {
            Ok(SubjectBinding {
                subject: row.try_get("subject").map_err(get)?,
                workload_id: UserId::from_uuid(row.try_get("workload_id").map_err(get)?),
            })
        })
        .collect()
}

/// An issuer read from its row, its clients and its bindings.
async fn issuer_from(
    uow: &mut dyn UnitOfWork,
    row: &PgRow,
) -> Result<AssertionIssuer, DomainError> {
    let id: Uuid = row.try_get("id").map_err(get)?;
    let updated_at: Timestamp = row.try_get("updated_at").map_err(get)?;
    let jwks_uri: Option<String> = row.try_get("jwks_uri").map_err(get)?;
    let keys: serde_json::Value = row.try_get("keys").map_err(get)?;
    // Keys are read as they were checked, when the issuer was last changed.
    let keys = match jwks_uri {
        Some(address) => IssuerKeys::Address(address),
        None => IssuerKeys::Kept(
            keys.as_array()
                .ok_or_else(|| corrupted("an issuer's keys are not a list"))?
                .iter()
                .map(|jwk| {
                    ClientKey::parse(&jwk.to_string(), updated_at)
                        .map_err(|_| corrupted("a key of an issuer that does not read"))
                })
                .collect::<Result<_, _>>()?,
        ),
    };
    let algorithms: Vec<String> = row.try_get("algorithms").map_err(get)?;
    let algorithms = algorithms
        .iter()
        .map(|name| {
            AssertionAlgorithm::parse(name)
                .map_err(|_| corrupted("an issuer's algorithm that is not known"))
        })
        .collect::<Result<_, _>>()?;
    let rule: String = row.try_get("subject_rule").map_err(get)?;
    let provider: Option<Uuid> = row.try_get("identity_provider_id").map_err(get)?;
    let subject_rule = match (rule.as_str(), provider) {
        ("user_id", None) => SubjectRule::UserId,
        ("linked_identity", Some(provider)) => {
            SubjectRule::LinkedIdentity(LinkedProviderId::from_uuid(provider))
        }
        ("workload_bindings", None) => SubjectRule::WorkloadBindings(bindings_of(uow, id).await?),
        _ => return Err(corrupted("an issuer's subject rule that is not known")),
    };
    let max_lifetime_seconds: i32 = row.try_get("max_lifetime_seconds").map_err(get)?;
    Ok(AssertionIssuer::from_snapshot(AssertionIssuerSnapshot {
        id: AssertionIssuerId::from_uuid(id),
        issuer: row.try_get("issuer").map_err(get)?,
        name: row.try_get("name").map_err(get)?,
        keys,
        algorithms,
        client_ids: clients_of(uow, id).await?,
        scopes: row.try_get("scopes").map_err(get)?,
        max_lifetime_seconds: i64::from(max_lifetime_seconds),
        subject_rule,
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at,
    }))
}

/// Every issuer of `rows`, with its clients and bindings.
async fn issuers_from(
    uow: &mut dyn UnitOfWork,
    rows: Vec<PgRow>,
) -> Result<Vec<AssertionIssuer>, DomainError> {
    let mut issuers = Vec::with_capacity(rows.len());
    for row in &rows {
        issuers.push(issuer_from(uow, row).await?);
    }
    Ok(issuers)
}

/// Stores the clients and the bindings of `issuer`, whose own rows hold
/// none yet.
async fn insert_lists(
    uow: &mut dyn UnitOfWork,
    issuer: &AssertionIssuer,
) -> Result<(), DomainError> {
    let tenant = uow.tenant().tenant_id();
    let state = issuer.snapshot();
    let clients: Vec<Uuid> = state.client_ids.iter().map(|id| id.as_uuid()).collect();
    sqlx::query(
        "INSERT INTO oauth.assertion_issuer_client (tenant_id, issuer_id, client_id)
         SELECT $1, $2, client FROM unnest($3::uuid[]) AS client",
    )
    .bind(tenant.as_uuid())
    .bind(state.id.as_uuid())
    .bind(&clients)
    .execute(connection(uow)?)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database) if database.constraint() == Some(CLIENT_CONSTRAINT) => {
            issuer_client_invalid("a client is not one of the tenant's")
        }
        _ => database_error(&error),
    })?;
    let bindings = state.subject_rule.bindings();
    if !bindings.is_empty() {
        let subjects: Vec<&str> = bindings.iter().map(|one| one.subject.as_str()).collect();
        let workloads: Vec<Uuid> = bindings
            .iter()
            .map(|one| one.workload_id.as_uuid())
            .collect();
        sqlx::query(
            "INSERT INTO oauth.assertion_issuer_binding (tenant_id, issuer_id, subject, workload_id)
             SELECT $1, $2, subject, workload
             FROM unnest($3::text[], $4::uuid[]) AS bound (subject, workload)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&subjects)
        .bind(&workloads)
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
    }
    Ok(())
}

/// The issuers of assertions, in `oauth.assertion_issuer` with
/// `oauth.assertion_issuer_client` and `oauth.assertion_issuer_binding`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAssertionIssuerStore;

#[async_trait::async_trait]
impl AssertionIssuerStore for PgAssertionIssuerStore {
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
                 hashtextextended('oauth.assertion_issuer:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(())
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = issuer.snapshot();
        let algorithms: Vec<&str> = state.algorithms.iter().map(|one| one.as_str()).collect();
        let lifetime = i32::try_from(state.max_lifetime_seconds)
            .map_err(|_| corrupted("an issuer's most lifetime out of range"))?;
        sqlx::query(
            "INSERT INTO oauth.assertion_issuer
                 (tenant_id, id, issuer, name, keys, jwks_uri, algorithms, scopes,
                  max_lifetime_seconds, subject_rule, identity_provider_id, created_at,
                  updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.issuer)
        .bind(&state.name)
        .bind(keys_of(issuer)?)
        .bind(issuer.jwks_uri())
        .bind(&algorithms)
        .bind(&state.scopes)
        .bind(lifetime)
        .bind(state.subject_rule.as_str())
        .bind(
            state
                .subject_rule
                .identity_provider()
                .map(|provider| provider.as_uuid()),
        )
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(UNIQUE_ISSUER) => {
                assertion_issuer_taken()
            }
            _ => database_error(&error),
        })?;
        insert_lists(uow, issuer).await
    }

    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &AssertionIssuer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = issuer.snapshot();
        let algorithms: Vec<&str> = state.algorithms.iter().map(|one| one.as_str()).collect();
        let lifetime = i32::try_from(state.max_lifetime_seconds)
            .map_err(|_| corrupted("an issuer's most lifetime out of range"))?;
        // Everything but its issuer and when it was named.
        let changed = sqlx::query(
            "UPDATE oauth.assertion_issuer
             SET name = $3, keys = $4, jwks_uri = $5, algorithms = $6, scopes = $7,
                 max_lifetime_seconds = $8, subject_rule = $9, identity_provider_id = $10,
                 updated_at = $11
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.name)
        .bind(keys_of(issuer)?)
        .bind(issuer.jwks_uri())
        .bind(&algorithms)
        .bind(&state.scopes)
        .bind(lifetime)
        .bind(state.subject_rule.as_str())
        .bind(
            state
                .subject_rule
                .identity_provider()
                .map(|provider| provider.as_uuid()),
        )
        .bind(state.updated_at)
        .execute(connection(uow)?)
        .await
        .map_err(get)?
        .rows_affected();
        if changed == 0 {
            return Err(assertion_issuer_not_found());
        }
        for table in [
            "DELETE FROM oauth.assertion_issuer_client WHERE tenant_id = $1 AND issuer_id = $2",
            "DELETE FROM oauth.assertion_issuer_binding WHERE tenant_id = $1 AND issuer_id = $2",
        ] {
            sqlx::query(table)
                .bind(tenant.as_uuid())
                .bind(state.id.as_uuid())
                .execute(connection(uow)?)
                .await
                .map_err(get)?;
        }
        insert_lists(uow, issuer).await
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.assertion_issuer WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(issuer_from(uow, &row).await?)),
            None => Ok(None),
        }
    }

    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.assertion_issuer WHERE tenant_id = $1 AND id = $2
             FOR UPDATE"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(issuer_from(uow, &row).await?)),
            None => Ok(None),
        }
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
    ) -> Result<Option<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.assertion_issuer WHERE tenant_id = $1 AND issuer = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(issuer)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(issuer_from(uow, &row).await?)),
            None => Ok(None),
        }
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AssertionIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.assertion_issuer
             WHERE tenant_id = $1
             ORDER BY created_at DESC, id DESC"
        )))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        issuers_from(uow, rows).await
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AssertionIssuerId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Its clients, its bindings and the records of its tokens go with
        // it, by their references.
        let removed =
            sqlx::query("DELETE FROM oauth.assertion_issuer WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(id.as_uuid())
                .execute(connection(uow)?)
                .await
                .map_err(get)?
                .rows_affected();
        Ok(removed > 0)
    }
}

/// [`JwtBearerAssertionStore`] on `oauth.jwt_bearer_assertion`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgJwtBearerAssertionStore;

#[async_trait::async_trait]
impl JwtBearerAssertionStore for PgJwtBearerAssertionStore {
    async fn remember(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
        assertion_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Of two requests with the same assertion at the same moment, the
        // primary key lets one insert and the other find nothing to do.
        let inserted = sqlx::query(
            "INSERT INTO oauth.jwt_bearer_assertion (tenant_id, issuer, jti, expires_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, issuer, jti) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(issuer)
        .bind(assertion_id)
        .bind(expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(inserted.rows_affected() == 1)
    }
}
