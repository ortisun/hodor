//! The purge of deleted tenants in PostgreSQL: the tenant tables read from
//! the catalog, the record of each purge kept by the system tenant, the
//! report signed with the system tenant's key, and the job that runs it
//! all, one worker at a time.
//!
//! See `docs/architecture/contexts/tenant.md`, "Deletion and the purge".

use crate::database::Database;
use crate::keys::PgKeyStore;
use crate::uow::{connection, database_error};
use hodor_kernel::{
    Actor, Caller, DomainError, PublicKey, TenantContext, TenantId, Timestamp, UnitOfWork,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, KeyStore as _, KeyVersionId};
use hodor_tenant::api::{
    AuditChainEnd, PurgeRun, ReportSigner, TenantPurge, TenantPurgeService, TenantPurgeStore,
    compact_report, report_signing_input,
};
use sqlx::PgPool;
use sqlx::types::{Json, Uuid};
use std::collections::{BTreeMap, BTreeSet};

/// The most tenants one pass of the job purges.
pub const TENANTS_PER_PASS: u32 = 10;

/// The advisory lock a pass holds: one number for the whole installation,
/// "hodorprg" in ASCII.
const PURGE_LOCK: i64 = 0x686f_646f_7270_7267;

/// [`TenantPurgeStore`] on PostgreSQL. Finding work and reading across
/// tenants go through `platform`, a connection as a member of
/// `hodor_platform`; the record and the removal of rows go through the
/// system tenant's unit of work.
#[derive(Debug, Clone)]
pub struct PgTenantPurgeStore {
    platform: Option<PgPool>,
}

impl PgTenantPurgeStore {
    /// `platform` must connect as a member of `hodor_platform`.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self {
            platform: Some(platform),
        }
    }

    /// A store that reads and writes the records only, through the system
    /// tenant's units of work: enough for the server, which schedules
    /// deletions and answers reports but purges nothing.
    #[must_use]
    pub const fn records_only() -> Self {
        Self { platform: None }
    }

    fn platform(&self) -> Result<&PgPool, DomainError> {
        self.platform.as_ref().ok_or_else(|| {
            DomainError::internal(
                "tenant.purge_not_here",
                "tenants are purged by the worker, which reaches every tenant",
            )
        })
    }
}

/// The tenant tables and the foreign keys between them, from the catalog:
/// every table that carries the `tenant_isolation` policy and a
/// `tenant_id` column.
///
/// # Errors
///
/// Returns an error if the catalog cannot be read.
pub async fn tenant_tables_in_purge_order(pool: &PgPool) -> Result<Vec<String>, DomainError> {
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.oid::text, n.nspname || '.' || c.relname
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE c.relkind IN ('r', 'p')
           AND NOT c.relispartition
           AND EXISTS (SELECT FROM pg_policy p
                       WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation')
           AND EXISTS (SELECT FROM pg_attribute a
                       WHERE a.attrelid = c.oid AND a.attname = 'tenant_id'
                         AND NOT a.attisdropped)",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| database_error(&error))?;
    let references: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT conrelid::oid::text, confrelid::oid::text
         FROM pg_constraint WHERE contype = 'f' AND conrelid <> confrelid",
    )
    .fetch_all(pool)
    .await
    .map_err(|error| database_error(&error))?;
    let names: BTreeMap<String, String> = tables.into_iter().collect();
    let edges: Vec<(String, String)> = references
        .into_iter()
        .filter_map(|(child, parent)| {
            Some((names.get(&child)?.clone(), names.get(&parent)?.clone()))
        })
        .collect();
    Ok(children_first(names.into_values().collect(), &edges))
}

/// Orders `tables` so that each comes after every table that refers to it
/// (`edges` are `(child, parent)`), by name where the order is free. Tables
/// caught in a cycle come last, by name.
#[must_use]
pub fn children_first(tables: BTreeSet<String>, edges: &[(String, String)]) -> Vec<String> {
    let edges: BTreeSet<&(String, String)> = edges
        .iter()
        .filter(|(child, parent)| child != parent)
        .collect();
    let mut waiting: BTreeMap<&str, usize> =
        tables.iter().map(|table| (table.as_str(), 0)).collect();
    for (_, parent) in &edges {
        if let Some(count) = waiting.get_mut(parent.as_str()) {
            *count += 1;
        }
    }
    let mut ordered = Vec::with_capacity(tables.len());
    while let Some(next) = waiting
        .iter()
        .find(|(_, children)| **children == 0)
        .map(|(table, _)| *table)
    {
        waiting.remove(next);
        for (_, parent) in edges.iter().filter(|(child, _)| child == next) {
            if let Some(count) = waiting.get_mut(parent.as_str()) {
                *count -= 1;
            }
        }
        ordered.push(next.to_owned());
    }
    ordered.extend(waiting.keys().map(|table| (*table).to_owned()));
    ordered
}

type PurgeRow = (
    Uuid,
    String,
    Json<Actor>,
    Timestamp,
    Timestamp,
    Option<Timestamp>,
    Json<BTreeMap<String, u64>>,
    Option<i64>,
    Option<Vec<u8>>,
    Vec<String>,
    Option<String>,
    i32,
);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "the purge's record could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn to_purge(row: PurgeRow) -> Result<TenantPurge, DomainError> {
    let (
        id,
        slug,
        requested_by,
        deleted_at,
        started_at,
        finished_at,
        removed,
        audit_sequence,
        audit_hash,
        keys_held_elsewhere,
        report,
        version,
    ) = row;
    let audit_chain = match (audit_sequence, audit_hash) {
        (Some(sequence), Some(hash)) => Some(AuditChainEnd {
            sequence: u64::try_from(sequence).map_err(|_| corrupted("negative sequence"))?,
            hash: hash
                .try_into()
                .map_err(|_| corrupted("hash of another length"))?,
        }),
        (None, None) => None,
        _ => return Err(corrupted("half an audit chain")),
    };
    Ok(TenantPurge {
        tenant_id: TenantId::from_uuid(id),
        slug,
        deletion_requested_by: requested_by.0,
        deleted_at,
        started_at,
        finished_at,
        removed: removed.0,
        audit_chain,
        keys_held_elsewhere,
        report,
        version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
    })
}

fn audit_columns(purge: &TenantPurge) -> Result<(Option<i64>, Option<Vec<u8>>), DomainError> {
    purge.audit_chain.map_or(Ok((None, None)), |end| {
        let sequence =
            i64::try_from(end.sequence).map_err(|_| corrupted("sequence out of range"))?;
        Ok((Some(sequence), Some(end.hash.to_vec())))
    })
}

fn stored_version(purge: &TenantPurge) -> Result<i32, DomainError> {
    i32::try_from(purge.version).map_err(|_| corrupted("version out of range"))
}

#[async_trait::async_trait]
impl TenantPurgeStore for PgTenantPurgeStore {
    async fn due(&self, now: Timestamp, limit: u32) -> Result<Vec<TenantId>, DomainError> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM (
                 SELECT t.id FROM tenant.tenant t
                 WHERE t.status = 'pending_deletion' AND t.deletion_scheduled_for <= $1
                   AND t.slug <> 'system'
                 UNION
                 SELECT d.tenant_id FROM platform.tenant_directory d
                 WHERE d.status = 'deleted' AND d.slug <> 'system'
                   AND NOT EXISTS (SELECT FROM tenant.purge p
                                   WHERE p.id = d.tenant_id AND p.finished_at IS NOT NULL)
             ) due
             ORDER BY id
             LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(self.platform()?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(rows
            .into_iter()
            .map(|(id,)| TenantId::from_uuid(id))
            .collect())
    }

    async fn tables(&self) -> Result<Vec<String>, DomainError> {
        tenant_tables_in_purge_order(self.platform()?).await
    }

    async fn audit_chain_end(
        &self,
        tenant: TenantId,
    ) -> Result<Option<AuditChainEnd>, DomainError> {
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT sequence, hash FROM audit.chain_head WHERE tenant_id = $1 AND sequence > 0",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(self.platform()?)
        .await
        .map_err(|error| database_error(&error))?;
        row.map(|(sequence, hash)| {
            Ok(AuditChainEnd {
                sequence: u64::try_from(sequence).map_err(|_| corrupted("negative sequence"))?,
                hash: hash
                    .try_into()
                    .map_err(|_| corrupted("hash of another length"))?,
            })
        })
        .transpose()
    }

    async fn keys_held_elsewhere(&self, tenant: TenantId) -> Result<Vec<String>, DomainError> {
        // The material of OpenBao names its key: `openbao:1:<name>:<algorithm>`.
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT CASE WHEN provider = 'openbao'
                         THEN split_part(convert_from(key_material, 'UTF8'), ':', 3)
                         ELSE provider || ':' || id::text END
             FROM keys.key_version WHERE tenant_id = $1 AND provider <> 'local'
             UNION
             SELECT CASE WHEN provider = 'openbao'
                         THEN split_part(convert_from(key_material, 'UTF8'), ':', 3)
                         ELSE provider || ':' || key_id::text END
             FROM keys.certificate_authority WHERE tenant_id = $1 AND provider <> 'local'
             ORDER BY 1",
        )
        .bind(tenant.as_uuid())
        .fetch_all(self.platform()?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(rows.into_iter().map(|(name,)| name).collect())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
    ) -> Result<Option<TenantPurge>, DomainError> {
        let system = uow.tenant().tenant_id();
        let row: Option<PurgeRow> = sqlx::query_as(
            "SELECT id, slug, deletion_requested_by, deleted_at, started_at, finished_at,
                    removed, audit_sequence, audit_hash, keys_held_elsewhere, report, version
             FROM tenant.purge WHERE tenant_id = $1 AND id = $2",
        )
        .bind(system.as_uuid())
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        row.map(to_purge).transpose()
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        let system = uow.tenant().tenant_id();
        let (audit_sequence, audit_hash) = audit_columns(purge)?;
        let inserted = sqlx::query(
            "INSERT INTO tenant.purge
                 (tenant_id, id, slug, deletion_requested_by, deleted_at, started_at,
                  finished_at, removed, audit_sequence, audit_hash, keys_held_elsewhere,
                  report, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT DO NOTHING",
        )
        .bind(system.as_uuid())
        .bind(purge.tenant_id.as_uuid())
        .bind(&purge.slug)
        .bind(Json(purge.deletion_requested_by))
        .bind(purge.deleted_at)
        .bind(purge.started_at)
        .bind(purge.finished_at)
        .bind(Json(&purge.removed))
        .bind(audit_sequence)
        .bind(audit_hash)
        .bind(&purge.keys_held_elsewhere)
        .bind(&purge.report)
        .bind(stored_version(purge)?)
        .execute(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?
        .rows_affected();
        if inserted == 1 {
            Ok(())
        } else {
            Err(DomainError::conflict(
                "tenant.purge_started",
                "the purge of this tenant has started already",
            ))
        }
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        let system = uow.tenant().tenant_id();
        let updated = sqlx::query(
            "UPDATE tenant.purge
             SET finished_at = $3, removed = $4, report = $5, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $6",
        )
        .bind(system.as_uuid())
        .bind(purge.tenant_id.as_uuid())
        .bind(purge.finished_at)
        .bind(Json(&purge.removed))
        .bind(&purge.report)
        .bind(stored_version(purge)?)
        .execute(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?
        .rows_affected();
        if updated == 1 {
            Ok(())
        } else {
            Err(DomainError::conflict(
                "tenant.purge_modified_concurrently",
                "the purge's record was changed by someone else",
            ))
        }
    }

    async fn remove_rows(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
        table: &str,
    ) -> Result<u64, DomainError> {
        let (schema, name) = table.split_once('.').ok_or_else(|| {
            DomainError::internal("tenant.purge_table_unknown", "not a tenant table")
                .with_detail(format!("`{table}` names no schema"))
        })?;
        let removed: i64 = sqlx::query_scalar(
            "SELECT platform.purge_tenant_rows(format('%I.%I', $1::text, $2::text)::regclass, $3)",
        )
        .bind(schema)
        .bind(name)
        .bind(tenant.as_uuid())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        u64::try_from(removed).map_err(|_| corrupted("a negative count of rows"))
    }
}

/// [`ReportSigner`] over the keys context: reports are signed with the
/// system tenant's active ES256 version, made first if it has none, and
/// checked with the version their `kid` names, read from `keys.key_version`.
#[derive(Debug, Clone)]
pub struct KeyReportSigner {
    keys: Option<KeyService>,
    database: Database,
}

impl KeyReportSigner {
    /// Signs with `keys`, and reads public keys through `database`, as the
    /// application role.
    #[must_use]
    pub const fn new(keys: KeyService, database: Database) -> Self {
        Self {
            keys: Some(keys),
            database,
        }
    }

    /// Reads public keys only, for whoever checks reports without the root
    /// keys, such as `hodor-cli`; signing is refused.
    #[must_use]
    pub const fn checking_only(database: Database) -> Self {
        Self {
            keys: None,
            database,
        }
    }
}

#[async_trait::async_trait]
impl ReportSigner for KeyReportSigner {
    async fn sign(&self, system: &TenantContext, payload: &[u8]) -> Result<String, DomainError> {
        let keys = self.keys.as_ref().ok_or_else(|| {
            DomainError::internal(
                "tenant.purge_report_unsigned",
                "reports are signed only where the root keys are",
            )
        })?;
        keys.ensure_active(system, KeyAlgorithm::Es256, Caller::system())
            .await?;
        let (input, signature) = keys
            .sign_naming_key(system, KeyAlgorithm::Es256, |version| {
                report_signing_input(&version.to_string(), payload).into_bytes()
            })
            .await?;
        let input = String::from_utf8(input).map_err(|_| {
            DomainError::internal(
                "tenant.purge_report_failed",
                "the report could not be signed",
            )
        })?;
        Ok(compact_report(&input, &signature.bytes))
    }

    async fn public_key(
        &self,
        system: &TenantContext,
        key_id: &str,
    ) -> Result<Option<PublicKey>, DomainError> {
        let Ok(id) = key_id.parse::<KeyVersionId>() else {
            return Ok(None);
        };
        let mut uow = hodor_kernel::UnitOfWorkFactory::begin(&self.database, system).await?;
        let version = PgKeyStore.get(uow.as_mut(), id).await?;
        Ok(version
            .filter(|version| version.algorithm() == KeyAlgorithm::Es256)
            .and_then(|version| version.public_key().cloned()))
    }
}

/// What one pass of the purge job did.
#[derive(Debug, Default)]
pub struct PurgePass {
    /// Whether another worker held the lock, so that this pass did nothing.
    pub skipped: bool,
    /// What the purges did.
    pub run: PurgeRun,
}

/// Purges the tenants that are due, one worker at a time.
#[derive(Debug, Clone)]
pub struct TenantPurgeJob {
    platform: PgPool,
    purge: TenantPurgeService,
}

impl TenantPurgeJob {
    /// `platform` must connect as a member of `hodor_platform`; it holds
    /// the lock. The purges are run by `purge`.
    #[must_use]
    pub const fn new(platform: PgPool, purge: TenantPurgeService) -> Self {
        Self { platform, purge }
    }

    /// Runs one pass, unless another worker is running one.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn run(&self) -> Result<PurgePass, DomainError> {
        // The lock lives as long as this transaction, and so ends with it
        // whatever happens to the pass.
        let mut lock = self
            .platform
            .begin()
            .await
            .map_err(|error| database_error(&error))?;
        let (held,): (bool,) = sqlx::query_as("SELECT pg_try_advisory_xact_lock($1)")
            .bind(PURGE_LOCK)
            .fetch_one(&mut *lock)
            .await
            .map_err(|error| database_error(&error))?;
        if !held {
            return Ok(PurgePass {
                skipped: true,
                ..PurgePass::default()
            });
        }
        let run = self.purge.run(TENANTS_PER_PASS).await?;
        lock.commit()
            .await
            .map_err(|error| database_error(&error))?;
        Ok(PurgePass {
            skipped: false,
            run,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::children_first;
    use std::collections::BTreeSet;

    fn names(tables: &[&str]) -> BTreeSet<String> {
        tables.iter().map(|table| (*table).to_owned()).collect()
    }

    fn edge(child: &str, parent: &str) -> (String, String) {
        (child.to_owned(), parent.to_owned())
    }

    #[test]
    fn children_come_before_their_parents() {
        let order = children_first(
            names(&["a.parent", "b.child", "c.grandchild", "d.alone"]),
            &[
                edge("b.child", "a.parent"),
                edge("c.grandchild", "b.child"),
                edge("c.grandchild", "a.parent"),
                edge("a.parent", "a.parent"),
            ],
        );
        assert_eq!(order, ["c.grandchild", "b.child", "a.parent", "d.alone"]);
    }

    #[test]
    fn tables_in_a_cycle_come_last() {
        let order = children_first(
            names(&["a.one", "b.two", "c.free"]),
            &[edge("a.one", "b.two"), edge("b.two", "a.one")],
        );
        assert_eq!(order, ["c.free", "a.one", "b.two"]);
    }
}
