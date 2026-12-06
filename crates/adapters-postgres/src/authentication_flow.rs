//! PostgreSQL storage of a tenant's sign-in flow: its row, its versions,
//! its publications and the records of report-only.
//!
//! See `docs/architecture/contexts/authentication.md`, "Storage".

use crate::uow::{connection, database_error};
use hodor_authentication::api::{
    Administrators, Comparison, Ended, FlowApplications, FlowDocument, FlowRef, FlowReportRecord,
    FlowReportStore, FlowStore, FlowVersion, FlowVersionSnapshot, Publication, RecordFilter,
    ReportOnlyRun, RunEnd, TenantFlowSnapshot, VersionState, flow_changed, version_changed,
    version_final, version_not_found,
};
use hodor_authorization::api::{Permission, Role};
use hodor_kernel::{
    Cursor, DomainError, Page, PageRequest, TenantContext, Timestamp, UnitOfWork, UserId,
};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::{Json, Uuid};

/// [`FlowStore`] and [`FlowReportStore`] on `authentication.flow`,
/// `authentication.flow_version`, `authentication.flow_publication` and
/// `authentication.flow_report`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgFlowStore;

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "authentication.stored_data_invalid",
        "the operation could not be completed",
    )
    .with_detail(what.to_owned())
}

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn stored(value: u32) -> Result<i32, DomainError> {
    i32::try_from(value).map_err(|_| corrupted("number out of range"))
}

fn unsigned(value: i32, what: &str) -> Result<u32, DomainError> {
    u32::try_from(value).map_err(|_| corrupted(what))
}

fn optional(value: Option<i32>, what: &str) -> Result<Option<u32>, DomainError> {
    value.map(|value| unsigned(value, what)).transpose()
}

fn flow_ref(value: Option<i32>, what: &str) -> Result<FlowRef, DomainError> {
    Ok(FlowRef::of(optional(value, what)?))
}

fn to_flow(row: &PgRow) -> Result<TenantFlowSnapshot, DomainError> {
    let report_only_version: Option<i32> = row.try_get("report_only_version").map_err(get)?;
    let started_at: Option<Timestamp> = row.try_get("report_only_started_at").map_err(get)?;
    let until: Option<Timestamp> = row.try_get("report_only_until").map_err(get)?;
    let records: i32 = row.try_get("report_only_records").map_err(get)?;
    let ended: Option<String> = row.try_get("report_only_ended").map_err(get)?;
    let report_only = match (report_only_version, started_at, until) {
        (Some(version), Some(started_at), Some(until)) => Some(ReportOnlyRun {
            version: unsigned(version, "negative version in report-only")?,
            started_at,
            until,
            records: unsigned(records, "negative records")?,
            ended: ended
                .as_deref()
                .map(|word| RunEnd::parse(word).ok_or_else(|| corrupted("unknown end of a run")))
                .transpose()?,
        }),
        (None, None, None) => None,
        _ => return Err(corrupted("a run of report-only stored in part")),
    };
    Ok(TenantFlowSnapshot {
        in_force: optional(
            row.try_get("in_force_version").map_err(get)?,
            "negative version in force",
        )?,
        report_only,
        next_version: unsigned(
            row.try_get("next_version").map_err(get)?,
            "negative next version",
        )?,
        changed_at: row.try_get("changed_at").map_err(get)?,
        version: unsigned(row.try_get("version").map_err(get)?, "negative version")?,
    })
}

fn drafted_from_word(from: Option<FlowRef>) -> Option<String> {
    from.map(|from| from.to_string())
}

fn drafted_from(word: Option<&str>) -> Result<Option<FlowRef>, DomainError> {
    word.map(|word| match word {
        "built-in" => Ok(FlowRef::BuiltIn),
        number => number
            .parse::<u32>()
            .map(FlowRef::Version)
            .map_err(|_| corrupted("unknown origin of a version")),
    })
    .transpose()
}

fn to_version(row: &PgRow) -> Result<FlowVersion, DomainError> {
    let Json(document): Json<serde_json::Value> = row.try_get("document").map_err(get)?;
    let document =
        FlowDocument::from_value(document).map_err(|_| corrupted("a document out of shape"))?;
    let digest: Vec<u8> = row.try_get("digest").map_err(get)?;
    let state: String = row.try_get("state").map_err(get)?;
    let from: Option<String> = row.try_get("drafted_from").map_err(get)?;
    let drafted_by: Option<Uuid> = row.try_get("drafted_by").map_err(get)?;
    Ok(FlowVersion::from_snapshot(FlowVersionSnapshot {
        number: unsigned(row.try_get("number").map_err(get)?, "negative number")?,
        state: VersionState::parse(&state).ok_or_else(|| corrupted("unknown state"))?,
        document,
        digest: digest
            .try_into()
            .map_err(|_| corrupted("digest is not 32 bytes"))?,
        drafted_from: drafted_from(from.as_deref())?,
        drafted_by: drafted_by.map(UserId::from_uuid),
        drafted_at: row.try_get("drafted_at").map_err(get)?,
        changed_at: row.try_get("changed_at").map_err(get)?,
        final_at: row.try_get("final_at").map_err(get)?,
        version: unsigned(row.try_get("version").map_err(get)?, "negative version")?,
    }))
}

fn to_publication(row: &PgRow) -> Result<Publication, DomainError> {
    let published_by: Option<Uuid> = row.try_get("published_by").map_err(get)?;
    Ok(Publication {
        sequence: unsigned(row.try_get("sequence").map_err(get)?, "negative sequence")?,
        version: flow_ref(row.try_get("version").map_err(get)?, "negative version")?,
        previous_version: flow_ref(
            row.try_get("previous_version").map_err(get)?,
            "negative previous version",
        )?,
        rollback: row.try_get("rollback").map_err(get)?,
        published_by: published_by.map(UserId::from_uuid),
        published_at: row.try_get("published_at").map_err(get)?,
    })
}

fn to_record(row: &PgRow) -> Result<FlowReportRecord, DomainError> {
    let ended: String = row.try_get("ended").map_err(get)?;
    let comparison: String = row.try_get("comparison").map_err(get)?;
    let user: Uuid = row.try_get("user_id").map_err(get)?;
    Ok(FlowReportRecord {
        id: row.try_get("id").map_err(get)?,
        report_only_version: unsigned(
            row.try_get("report_only_version").map_err(get)?,
            "negative version in report-only",
        )?,
        report_only_started_at: row.try_get("report_only_started_at").map_err(get)?,
        in_force_version: optional(
            row.try_get("in_force_version").map_err(get)?,
            "negative version in force",
        )?,
        transaction_id: row.try_get("transaction_id").map_err(get)?,
        user_id: UserId::from_uuid(user),
        application_id: row.try_get("application_id").map_err(get)?,
        step_up: row.try_get("step_up").map_err(get)?,
        ended: Ended::parse(&ended).ok_or_else(|| corrupted("unknown end of a sign-in"))?,
        asked: row.try_get("asked").map_err(get)?,
        would_ask: row.try_get("would_ask").map_err(get)?,
        would_complete: row.try_get("would_complete").map_err(get)?,
        comparison: Comparison::parse(&comparison)
            .ok_or_else(|| corrupted("unknown comparison"))?,
        recorded_at: row.try_get("recorded_at").map_err(get)?,
    })
}

#[async_trait::async_trait]
impl FlowStore for PgFlowStore {
    async fn flow(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Option<TenantFlowSnapshot>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<PgRow> = sqlx::query(
            "SELECT in_force_version, report_only_version, report_only_started_at,
                    report_only_until, report_only_records, report_only_ended, next_version,
                    changed_at, version
             FROM authentication.flow WHERE tenant_id = $1",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.as_ref().map(to_flow).transpose()
    }

    async fn save_flow(
        &self,
        uow: &mut dyn UnitOfWork,
        flow: &TenantFlowSnapshot,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let run = flow.report_only;
        let query = if flow.version == 0 {
            "INSERT INTO authentication.flow
                 (tenant_id, in_force_version, report_only_version, report_only_started_at,
                  report_only_until, report_only_records, report_only_ended, next_version,
                  changed_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1)
             ON CONFLICT (tenant_id) DO NOTHING"
        } else {
            // The count of records is kept apart from the row's version: a
            // change of the flow read before a record keeps that record.
            "UPDATE authentication.flow
             SET in_force_version = $2, report_only_version = $3, report_only_started_at = $4,
                 report_only_until = $5,
                 report_only_records = CASE
                     WHEN report_only_version IS NOT DISTINCT FROM $3
                      AND report_only_started_at IS NOT DISTINCT FROM $4
                     THEN GREATEST(report_only_records, $6) ELSE $6 END,
                 report_only_ended = $7, next_version = $8, changed_at = $9,
                 version = version + 1
             WHERE tenant_id = $1 AND version = $10"
        };
        let saved = sqlx::query(query)
            .bind(tenant.as_uuid())
            .bind(flow.in_force.map(stored).transpose()?)
            .bind(run.map(|run| stored(run.version)).transpose()?)
            .bind(run.map(|run| run.started_at))
            .bind(run.map(|run| run.until))
            .bind(stored(run.map_or(0, |run| run.records))?)
            .bind(run.and_then(|run| run.ended).map(RunEnd::as_str))
            .bind(stored(flow.next_version)?)
            .bind(flow.changed_at)
            .bind(stored(flow.version)?)
            .execute(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?
            .rows_affected();
        if saved == 1 {
            Ok(())
        } else {
            Err(flow_changed())
        }
    }

    async fn count_record(
        &self,
        uow: &mut dyn UnitOfWork,
        version: u32,
        started_at: Timestamp,
    ) -> Result<Option<u32>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let counted: Option<(i32,)> = sqlx::query_as(
            "UPDATE authentication.flow SET report_only_records = report_only_records + 1
             WHERE tenant_id = $1 AND report_only_version = $2 AND report_only_started_at = $3
             RETURNING report_only_records",
        )
        .bind(tenant.as_uuid())
        .bind(stored(version)?)
        .bind(started_at)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        counted
            .map(|(count,)| unsigned(count, "negative records"))
            .transpose()
    }

    async fn version(
        &self,
        uow: &mut dyn UnitOfWork,
        number: u32,
    ) -> Result<Option<FlowVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<PgRow> = sqlx::query(
            "SELECT number, state, document, digest, drafted_from, drafted_by, drafted_at,
                    changed_at, final_at, version
             FROM authentication.flow_version WHERE tenant_id = $1 AND number = $2",
        )
        .bind(tenant.as_uuid())
        .bind(stored(number)?)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.as_ref().map(to_version).transpose()
    }

    async fn versions(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<FlowVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<PgRow> = sqlx::query(
            "SELECT number, state, document, digest, drafted_from, drafted_by, drafted_at,
                    changed_at, final_at, version
             FROM authentication.flow_version
             WHERE tenant_id = $1 AND ($2::integer IS NULL OR number < $2)
             ORDER BY number DESC LIMIT $3",
        )
        .bind(tenant.as_uuid())
        .bind(before.map(stored).transpose()?)
        .bind(i64::from(limit))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.iter().map(to_version).collect()
    }

    async fn counts(&self, uow: &mut dyn UnitOfWork) -> Result<(usize, usize), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (drafts, versions): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE state = 'draft'), count(*)
             FROM authentication.flow_version WHERE tenant_id = $1",
        )
        .bind(tenant.as_uuid())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok((
            usize::try_from(drafts).map_err(|_| corrupted("negative count"))?,
            usize::try_from(versions).map_err(|_| corrupted("negative count"))?,
        ))
    }

    async fn insert_version(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &FlowVersion,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = version.snapshot();
        let document =
            serde_json::to_value(&state.document).map_err(|_| corrupted("a document"))?;
        let inserted = sqlx::query(
            "INSERT INTO authentication.flow_version
                 (tenant_id, number, state, document, digest, drafted_from, drafted_by,
                  drafted_at, changed_at, final_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1)
             ON CONFLICT (tenant_id, number) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(stored(state.number)?)
        .bind(state.state.as_str())
        .bind(Json(document))
        .bind(state.digest.as_slice())
        .bind(drafted_from_word(state.drafted_from))
        .bind(state.drafted_by.map(|user| user.as_uuid()))
        .bind(state.drafted_at)
        .bind(state.changed_at)
        .bind(state.final_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if inserted == 1 {
            Ok(())
        } else {
            Err(flow_changed())
        }
    }

    async fn update_version(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &FlowVersion,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = version.snapshot();
        let document =
            serde_json::to_value(&state.document).map_err(|_| corrupted("a document"))?;
        // Only a draft at the version read changes: a final row is never
        // asked to change, which its trigger would refuse.
        let updated = sqlx::query(
            "UPDATE authentication.flow_version
             SET state = $3, document = $4, digest = $5, changed_at = $6, final_at = $7,
                 version = version + 1
             WHERE tenant_id = $1 AND number = $2 AND state = 'draft' AND version = $8",
        )
        .bind(tenant.as_uuid())
        .bind(stored(state.number)?)
        .bind(state.state.as_str())
        .bind(Json(document))
        .bind(state.digest.as_slice())
        .bind(state.changed_at)
        .bind(state.final_at)
        .bind(stored(state.version)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if updated == 1 {
            return Ok(());
        }
        match self.stored_state(uow, state.number).await? {
            Some(VersionState::Final) => Err(version_final()),
            Some(VersionState::Draft) => Err(version_changed()),
            None => Err(version_not_found()),
        }
    }

    async fn remove_version(
        &self,
        uow: &mut dyn UnitOfWork,
        number: u32,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM authentication.flow_version
             WHERE tenant_id = $1 AND number = $2 AND state = 'draft'",
        )
        .bind(tenant.as_uuid())
        .bind(stored(number)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if removed == 1 {
            return Ok(());
        }
        match self.stored_state(uow, number).await? {
            Some(_) => Err(version_final()),
            None => Err(version_not_found()),
        }
    }

    async fn publications(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<Publication>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<PgRow> = sqlx::query(
            "SELECT sequence, version, previous_version, rollback, published_by, published_at
             FROM authentication.flow_publication
             WHERE tenant_id = $1 AND ($2::integer IS NULL OR sequence < $2)
             ORDER BY sequence DESC LIMIT $3",
        )
        .bind(tenant.as_uuid())
        .bind(before.map(stored).transpose()?)
        .bind(i64::from(limit))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.iter().map(to_publication).collect()
    }

    async fn insert_publication(
        &self,
        uow: &mut dyn UnitOfWork,
        publication: &Publication,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let inserted = sqlx::query(
            "INSERT INTO authentication.flow_publication
                 (tenant_id, sequence, version, previous_version, rollback, published_by,
                  published_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, sequence) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(stored(publication.sequence)?)
        .bind(publication.version.number().map(stored).transpose()?)
        .bind(
            publication
                .previous_version
                .number()
                .map(stored)
                .transpose()?,
        )
        .bind(publication.rollback)
        .bind(publication.published_by.map(|user| user.as_uuid()))
        .bind(publication.published_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if inserted == 1 {
            Ok(())
        } else {
            Err(flow_changed())
        }
    }
}

impl PgFlowStore {
    async fn stored_state(
        &self,
        uow: &mut dyn UnitOfWork,
        number: u32,
    ) -> Result<Option<VersionState>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state: Option<(String,)> = sqlx::query_as(
            "SELECT state FROM authentication.flow_version WHERE tenant_id = $1 AND number = $2",
        )
        .bind(tenant.as_uuid())
        .bind(stored(number)?)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        state
            .map(|(word,)| VersionState::parse(&word).ok_or_else(|| corrupted("unknown state")))
            .transpose()
    }
}

fn cursor_invalid() -> DomainError {
    DomainError::invalid("request.cursor_invalid", "this cursor is not one of ours")
}

#[async_trait::async_trait]
impl FlowReportStore for PgFlowStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        record: &FlowReportRecord,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO authentication.flow_report
                 (tenant_id, id, report_only_version, report_only_started_at, in_force_version,
                  transaction_id, user_id, application_id, step_up, ended, asked, would_ask,
                  would_complete, comparison, recorded_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(tenant.as_uuid())
        .bind(record.id)
        .bind(stored(record.report_only_version)?)
        .bind(record.report_only_started_at)
        .bind(record.in_force_version.map(stored).transpose()?)
        .bind(record.transaction_id)
        .bind(record.user_id.as_uuid())
        .bind(record.application_id)
        .bind(record.step_up)
        .bind(record.ended.as_str())
        .bind(&record.asked)
        .bind(&record.would_ask)
        .bind(record.would_complete)
        .bind(record.comparison.as_str())
        .bind(record.recorded_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn page(
        &self,
        uow: &mut dyn UnitOfWork,
        filter: &RecordFilter,
        page: &PageRequest,
    ) -> Result<Page<FlowReportRecord>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let before = page
            .cursor()
            .map(|cursor| Uuid::parse_str(cursor.as_str()).map_err(|_| cursor_invalid()))
            .transpose()?;
        let rows: Vec<PgRow> = sqlx::query(
            "SELECT id, report_only_version, report_only_started_at, in_force_version,
                    transaction_id, user_id, application_id, step_up, ended, asked, would_ask,
                    would_complete, comparison, recorded_at
             FROM authentication.flow_report
             WHERE tenant_id = $1 AND report_only_version = $2 AND report_only_started_at = $3
               AND ($4::text IS NULL OR comparison = $4)
               AND ($5::uuid IS NULL OR application_id = $5)
               AND ($6::uuid IS NULL OR id < $6)
             ORDER BY id DESC LIMIT $7",
        )
        .bind(tenant.as_uuid())
        .bind(stored(filter.run.0)?)
        .bind(filter.run.1)
        .bind(filter.comparison.map(Comparison::as_str))
        .bind(filter.application)
        .bind(before)
        .bind(i64::from(page.limit()) + 1)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let mut items = rows.iter().map(to_record).collect::<Result<Vec<_>, _>>()?;
        let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
        let next_cursor = if items.len() > limit {
            items.truncate(limit);
            items.last().map(|last| Cursor::new(last.id.to_string()))
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    async fn summary(
        &self,
        uow: &mut dyn UnitOfWork,
        run: (u32, Timestamp),
    ) -> Result<Vec<(Comparison, u64)>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT comparison, count(*) FROM authentication.flow_report
             WHERE tenant_id = $1 AND report_only_version = $2 AND report_only_started_at = $3
             GROUP BY comparison",
        )
        .bind(tenant.as_uuid())
        .bind(stored(run.0)?)
        .bind(run.1)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter()
            .map(|(word, count)| {
                Ok((
                    Comparison::parse(&word).ok_or_else(|| corrupted("unknown comparison"))?,
                    u64::try_from(count).map_err(|_| corrupted("negative count"))?,
                ))
            })
            .collect()
    }
}

/// [`Administrators`] over `authorization.role_assignment` and
/// `identity.user`: the active people who hold, in the namespace
/// `hodor:admin`, a role that gives `flows:write`.
#[derive(Debug, Clone)]
pub struct PgFlowAdministrators {
    database: crate::database::Database,
}

impl PgFlowAdministrators {
    /// Reads through the application role's connection.
    #[must_use]
    pub const fn new(database: crate::database::Database) -> Self {
        Self { database }
    }
}

#[async_trait::async_trait]
impl Administrators for PgFlowAdministrators {
    async fn who_edit_flows(
        &self,
        tenant: &TenantContext,
        limit: usize,
    ) -> Result<Vec<UserId>, DomainError> {
        let roles: Vec<&str> = Role::ALL
            .into_iter()
            .filter(|role| role.allows(Permission::FlowsWrite))
            .map(Role::as_str)
            .collect();
        let mut transaction = self
            .database
            .begin(tenant)
            .await
            .map_err(|e| database_error(&e))?;
        let people: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT person.id FROM identity.\"user\" AS person
             WHERE person.tenant_id = $1 AND person.kind = 'human' AND person.status = 'active'
               AND EXISTS (SELECT 1 FROM \"authorization\".role_assignment AS held
                           WHERE held.tenant_id = $1 AND held.principal_kind = 'user'
                             AND held.principal_id = person.id::text
                             AND held.namespace = 'hodor:admin' AND held.role = ANY($2))
             ORDER BY person.id LIMIT $3",
        )
        .bind(tenant.tenant_id().as_uuid())
        .bind(&roles)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(transaction.connection())
        .await
        .map_err(|e| database_error(&e))?;
        Ok(people
            .into_iter()
            .map(|(id,)| UserId::from_uuid(id))
            .collect())
    }
}

/// [`FlowApplications`] over `oauth.application`.
#[derive(Debug, Clone)]
pub struct PgFlowApplications {
    database: crate::database::Database,
}

impl PgFlowApplications {
    /// Reads through the application role's connection.
    #[must_use]
    pub const fn new(database: crate::database::Database) -> Self {
        Self { database }
    }
}

#[async_trait::async_trait]
impl FlowApplications for PgFlowApplications {
    async fn existing(
        &self,
        tenant: &TenantContext,
        named: &[Uuid],
    ) -> Result<Vec<Uuid>, DomainError> {
        let mut transaction = self
            .database
            .begin(tenant)
            .await
            .map_err(|e| database_error(&e))?;
        let found: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM oauth.application WHERE tenant_id = $1 AND id = ANY($2)",
        )
        .bind(tenant.tenant_id().as_uuid())
        .bind(named)
        .fetch_all(transaction.connection())
        .await
        .map_err(|e| database_error(&e))?;
        Ok(found.into_iter().map(|(id,)| id).collect())
    }
}
