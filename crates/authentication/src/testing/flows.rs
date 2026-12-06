//! A tenant's flow, its versions, publications and records of report-only,
//! kept in memory, and the contract every store of them passes.

use crate::api::{
    Administrators, Comparison, Ended, FlowDocument, FlowRef, FlowReportRecord, FlowReportStore,
    FlowStore, FlowVersion, Publication, RecordFilter, ReportOnlyRun, TenantFlowSnapshot,
    flow_changed, version_changed, version_final,
};
use hodor_kernel::{
    Cursor, DomainError, Page, PageRequest, TenantContext, TenantId, Timestamp, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use time::Duration;
use uuid::Uuid;

#[derive(Debug, Default)]
struct Tables {
    flows: BTreeMap<TenantId, TenantFlowSnapshot>,
    versions: BTreeMap<(TenantId, u32), FlowVersion>,
    publications: BTreeMap<(TenantId, u32), Publication>,
    records: BTreeMap<(TenantId, Uuid), FlowReportRecord>,
}

/// The flows of every tenant, kept in memory. One lock serves every call.
#[derive(Debug, Clone, Default)]
pub struct InMemoryFlows {
    tables: Arc<Mutex<Tables>>,
}

impl InMemoryFlows {
    fn tables(&self) -> MutexGuard<'_, Tables> {
        self.tables.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many records of report-only every tenant has.
    #[must_use]
    pub fn records(&self) -> usize {
        self.tables().records.len()
    }

    /// Removes the records of one person, as erasing them does.
    pub fn erase(&self, user: UserId) {
        self.tables()
            .records
            .retain(|_, record| record.user_id != user);
    }
}

/// The administrators who could repair a tenant's flow, as a test names
/// them, whatever the tenant.
#[derive(Debug, Clone, Default)]
pub struct NamedAdministrators(Arc<Mutex<Vec<UserId>>>);

impl NamedAdministrators {
    /// Names one more.
    pub fn name(&self, user: UserId) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(user);
    }
}

#[async_trait::async_trait]
impl Administrators for NamedAdministrators {
    async fn who_edit_flows(
        &self,
        _tenant: &TenantContext,
        limit: usize,
    ) -> Result<Vec<UserId>, DomainError> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .take(limit)
            .copied()
            .collect())
    }
}

fn with_version(version: &FlowVersion, number: u32) -> FlowVersion {
    let mut state = version.snapshot().clone();
    state.version = number;
    FlowVersion::from_snapshot(state)
}

#[async_trait::async_trait]
impl FlowStore for InMemoryFlows {
    async fn flow(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Option<TenantFlowSnapshot>, DomainError> {
        Ok(self.tables().flows.get(&uow.tenant().tenant_id()).cloned())
    }

    async fn save_flow(
        &self,
        uow: &mut dyn UnitOfWork,
        flow: &TenantFlowSnapshot,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut tables = self.tables();
        let stored = tables.flows.get(&tenant).map(|stored| stored.version);
        if stored != (flow.version != 0).then_some(flow.version) {
            return Err(flow_changed());
        }
        let mut saved = flow.clone();
        saved.version += 1;
        // The count of records is kept apart from the flow's version: a
        // change of the flow keeps the count made meanwhile.
        if let (Some(run), Some(Some(counted))) = (
            saved.report_only.as_mut(),
            tables.flows.get(&tenant).map(|stored| stored.report_only),
        ) && (run.version, run.started_at) == (counted.version, counted.started_at)
        {
            run.records = run.records.max(counted.records);
        }
        tables.flows.insert(tenant, saved);
        Ok(())
    }

    async fn count_record(
        &self,
        uow: &mut dyn UnitOfWork,
        version: u32,
        started_at: Timestamp,
    ) -> Result<Option<u32>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut tables = self.tables();
        let Some(run) = tables
            .flows
            .get_mut(&tenant)
            .and_then(|flow| flow.report_only.as_mut())
            .filter(|run| run.version == version && run.started_at == started_at)
        else {
            return Ok(None);
        };
        run.records += 1;
        Ok(Some(run.records))
    }

    async fn version(
        &self,
        uow: &mut dyn UnitOfWork,
        number: u32,
    ) -> Result<Option<FlowVersion>, DomainError> {
        Ok(self
            .tables()
            .versions
            .get(&(uow.tenant().tenant_id(), number))
            .cloned())
    }

    async fn versions(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<FlowVersion>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let below = before.unwrap_or(u32::MAX);
        Ok(self
            .tables()
            .versions
            .range((tenant, 0)..(tenant, below))
            .rev()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(_, version)| version.clone())
            .collect())
    }

    async fn counts(&self, uow: &mut dyn UnitOfWork) -> Result<(usize, usize), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let tables = self.tables();
        let of_tenant: Vec<&FlowVersion> = tables
            .versions
            .range((tenant, 0)..=(tenant, u32::MAX))
            .map(|(_, version)| version)
            .collect();
        let drafts = of_tenant
            .iter()
            .filter(|version| !version.is_final())
            .count();
        Ok((drafts, of_tenant.len()))
    }

    async fn insert_version(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &FlowVersion,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), version.number());
        let mut tables = self.tables();
        if tables.versions.contains_key(&key) {
            return Err(flow_changed());
        }
        tables.versions.insert(key, with_version(version, 1));
        Ok(())
    }

    async fn update_version(
        &self,
        uow: &mut dyn UnitOfWork,
        version: &FlowVersion,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), version.number());
        let mut tables = self.tables();
        let stored = tables
            .versions
            .get(&key)
            .ok_or_else(crate::api::version_not_found)?;
        if stored.is_final() {
            return Err(version_final());
        }
        if stored.snapshot().version != version.snapshot().version {
            return Err(version_changed());
        }
        let next = with_version(version, version.snapshot().version + 1);
        tables.versions.insert(key, next);
        Ok(())
    }

    async fn remove_version(
        &self,
        uow: &mut dyn UnitOfWork,
        number: u32,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), number);
        let mut tables = self.tables();
        match tables.versions.get(&key) {
            Some(stored) if stored.is_final() => Err(version_final()),
            Some(_) => {
                tables.versions.remove(&key);
                Ok(())
            }
            None => Err(crate::api::version_not_found()),
        }
    }

    async fn publications(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<Publication>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let below = before.unwrap_or(u32::MAX);
        Ok(self
            .tables()
            .publications
            .range((tenant, 0)..(tenant, below))
            .rev()
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .map(|(_, publication)| publication.clone())
            .collect())
    }

    async fn insert_publication(
        &self,
        uow: &mut dyn UnitOfWork,
        publication: &Publication,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), publication.sequence);
        let mut tables = self.tables();
        if tables.publications.contains_key(&key) {
            return Err(flow_changed());
        }
        tables.publications.insert(key, publication.clone());
        Ok(())
    }
}

fn cursor_invalid() -> DomainError {
    DomainError::invalid("request.cursor_invalid", "this cursor is not one of ours")
}

#[async_trait::async_trait]
impl FlowReportStore for InMemoryFlows {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        record: &FlowReportRecord,
    ) -> Result<(), DomainError> {
        self.tables()
            .records
            .insert((uow.tenant().tenant_id(), record.id), record.clone());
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
            .transpose()?
            .unwrap_or(Uuid::max());
        let limit = usize::try_from(page.limit()).unwrap_or(usize::MAX);
        let mut items: Vec<FlowReportRecord> = self
            .tables()
            .records
            .range((tenant, Uuid::nil())..(tenant, before))
            .rev()
            .map(|(_, record)| record)
            .filter(|record| {
                (record.report_only_version, record.report_only_started_at) == filter.run
                    && filter
                        .comparison
                        .is_none_or(|comparison| record.comparison == comparison)
                    && filter
                        .application
                        .is_none_or(|application| record.application_id == Some(application))
            })
            .take(limit + 1)
            .cloned()
            .collect();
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
        let mut counts: BTreeMap<Comparison, u64> = BTreeMap::new();
        for record in self
            .tables()
            .records
            .iter()
            .filter_map(|((of, _), record)| {
                (*of == tenant
                    && (record.report_only_version, record.report_only_started_at) == run)
                    .then_some(record)
            })
        {
            *counts.entry(record.comparison).or_default() += 1;
        }
        Ok(counts.into_iter().collect())
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct FlowStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store of flows under test.
    pub flows: &'a dyn FlowStore,
    /// The store of records under test.
    pub reports: &'a dyn FlowReportStore,
}

impl std::fmt::Debug for FlowStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowStorePorts").finish_non_exhaustive()
    }
}

const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

fn document() -> FlowDocument {
    FlowDocument::of(&crate::api::AuthFlow::built_in(), "Under test")
}

/// Runs `$body` in a unit of work of `$tenant`, committed when it
/// succeeds.
macro_rules! within {
    ($ports:expr, $tenant:expr, |$uow:ident| $body:expr) => {{
        let mut unit = $ports.units_of_work.begin($tenant).await.expect("begin");
        let $uow = unit.as_mut();
        let answer = $body.await;
        if answer.is_ok() {
            unit.commit().await.expect("commit");
        }
        answer
    }};
}

fn record(
    run: (u32, Timestamp),
    comparison: Comparison,
    application: Option<Uuid>,
) -> FlowReportRecord {
    FlowReportRecord {
        id: Uuid::now_v7(),
        report_only_version: run.0,
        report_only_started_at: run.1,
        in_force_version: None,
        transaction_id: Uuid::now_v7(),
        user_id: UserId::generate(),
        application_id: application,
        step_up: false,
        ended: Ended::Completed,
        asked: vec!["password".to_owned()],
        would_ask: vec!["password".to_owned(), "webauthn".to_owned()],
        would_complete: true,
        comparison,
        recorded_at: MOMENT,
    }
}

/// Runs the whole contract of the stores of flows. Each run uses tenants
/// of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
#[allow(clippy::too_many_lines)]
pub async fn run_flow_contract(ports: FlowStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let flows = ports.flows;

    // A tenant that drafted nothing has no flow; its flow is made once.
    let read = |of: &TenantContext| {
        let of = of.clone();
        let ports = ports.clone();
        async move { within!(ports, &of, |uow| flows.flow(uow)).expect("flow") }
    };
    assert_eq!(read(&tenant).await, None);
    let mut flow = TenantFlowSnapshot::new(MOMENT);
    flow.next_version = 2;
    let saved = flow.clone();
    within!(ports, &tenant, |uow| flows.save_flow(uow, &saved)).expect("make the flow");
    let stored = read(&tenant).await.expect("made");
    assert_eq!(stored.next_version, 2);
    assert_eq!(read(&elsewhere).await, None);

    // Made twice, or changed from a stale read, it is refused.
    let again = flow.clone();
    let error =
        within!(ports, &tenant, |uow| flows.save_flow(uow, &again)).expect_err("made twice");
    assert_eq!(error.code(), "authentication.flow_changed");
    let mut changed = stored.clone();
    changed.in_force = Some(1);
    let first = changed.clone();
    within!(ports, &tenant, |uow| flows.save_flow(uow, &first)).expect("change");
    let stale = changed.clone();
    let error = within!(ports, &tenant, |uow| flows.save_flow(uow, &stale)).expect_err("stale");
    assert_eq!(error.code(), "authentication.flow_changed");
    let stored = read(&tenant).await.expect("stored");
    assert_eq!(stored.in_force, Some(1));
    assert!(stored.version > changed.version);

    // A run of report-only counts its records apart from the flow.
    let started = MOMENT + Duration::hours(1);
    let mut running = stored.clone();
    running.report_only = Some(ReportOnlyRun {
        version: 1,
        started_at: started,
        until: started + Duration::days(7),
        records: 0,
        ended: None,
    });
    let start = running.clone();
    within!(ports, &tenant, |uow| flows.save_flow(uow, &start)).expect("start");
    let counted =
        within!(ports, &tenant, |uow| flows.count_record(uow, 1, started)).expect("count");
    assert_eq!(counted, Some(1));
    let counted =
        within!(ports, &tenant, |uow| flows.count_record(uow, 1, started)).expect("count");
    assert_eq!(counted, Some(2));
    let other_run =
        within!(ports, &tenant, |uow| flows.count_record(uow, 1, MOMENT)).expect("count");
    assert_eq!(other_run, None);
    let other_tenant =
        within!(ports, &elsewhere, |uow| flows.count_record(uow, 1, started)).expect("count");
    assert_eq!(other_tenant, None);
    let stored = read(&tenant).await.expect("stored");
    assert_eq!(stored.report_only.map(|run| run.records), Some(2));
    // The count does not change the flow's version: a change read before
    // it is still stored.
    let mut ended = stored.clone();
    if let Some(run) = ended.report_only.as_mut() {
        run.until = started;
        run.ended = Some(crate::api::RunEnd::Stopped);
    }
    let end = ended.clone();
    within!(ports, &tenant, |uow| flows.save_flow(uow, &end)).expect("end");
    let stored = read(&tenant).await.expect("stored");
    assert_eq!(
        stored.report_only.and_then(|run| run.ended),
        Some(crate::api::RunEnd::Stopped)
    );
    assert_eq!(stored.report_only.map(|run| run.until), Some(started));

    // Versions: stored as given, newest first, within their tenant.
    let drafter = UserId::generate();
    for number in 1..=3 {
        let version = FlowVersion::draft(
            number,
            document(),
            [u8::try_from(number).unwrap_or(0); 32],
            (number > 1).then_some(FlowRef::Version(number - 1)),
            Some(drafter),
            MOMENT,
        );
        within!(ports, &tenant, |uow| flows.insert_version(uow, &version)).expect("insert");
    }
    let one = within!(ports, &tenant, |uow| flows.version(uow, 2))
        .expect("version")
        .expect("found");
    assert_eq!(one.snapshot().document, document());
    assert_eq!(one.snapshot().drafted_from, Some(FlowRef::Version(1)));
    assert_eq!(one.snapshot().drafted_by, Some(drafter));
    assert_eq!(one.snapshot().digest, [2; 32]);
    assert!(
        within!(ports, &elsewhere, |uow| flows.version(uow, 2))
            .expect("version")
            .is_none()
    );
    let newest = within!(ports, &tenant, |uow| flows.versions(uow, None, 2)).expect("versions");
    assert_eq!(
        newest.iter().map(FlowVersion::number).collect::<Vec<_>>(),
        vec![3, 2]
    );
    let older = within!(ports, &tenant, |uow| flows.versions(uow, Some(2), 10)).expect("versions");
    assert_eq!(
        older.iter().map(FlowVersion::number).collect::<Vec<_>>(),
        vec![1]
    );
    assert!(
        within!(ports, &elsewhere, |uow| flows.versions(uow, None, 10))
            .expect("versions")
            .is_empty()
    );

    // A draft changes under its version only.
    let mut changing = one.clone();
    changing
        .change(document(), [7; 32], MOMENT + Duration::minutes(1))
        .expect("a draft changes");
    let first = changing.clone();
    within!(ports, &tenant, |uow| flows.update_version(uow, &first)).expect("update");
    let stale = changing.clone();
    let error =
        within!(ports, &tenant, |uow| flows.update_version(uow, &stale)).expect_err("stale");
    assert_eq!(error.code(), "authentication.flow_version_changed");

    // Made final, it is never changed nor removed again.
    let mut finishing = within!(ports, &tenant, |uow| flows.version(uow, 2))
        .expect("version")
        .expect("found");
    assert_eq!(finishing.snapshot().digest, [7; 32]);
    finishing.make_final(MOMENT + Duration::minutes(2));
    let made_final = finishing.clone();
    within!(ports, &tenant, |uow| flows.update_version(uow, &made_final)).expect("made final");
    let stored = within!(ports, &tenant, |uow| flows.version(uow, 2))
        .expect("version")
        .expect("found");
    assert!(stored.is_final());
    assert_eq!(
        stored.snapshot().final_at,
        Some(MOMENT + Duration::minutes(2))
    );
    let again = stored.clone();
    let error =
        within!(ports, &tenant, |uow| flows.update_version(uow, &again)).expect_err("final");
    assert_eq!(error.code(), "authentication.flow_version_final");
    let error = within!(ports, &tenant, |uow| flows.remove_version(uow, 2)).expect_err("final");
    assert_eq!(error.code(), "authentication.flow_version_final");
    let counts = within!(ports, &tenant, |uow| flows.counts(uow)).expect("counts");
    assert_eq!(counts, (2, 3));

    // A draft is removed, in its own tenant only.
    let error =
        within!(ports, &elsewhere, |uow| flows.remove_version(uow, 3)).expect_err("elsewhere");
    assert_eq!(error.code(), "authentication.flow_version_not_found");
    within!(ports, &tenant, |uow| flows.remove_version(uow, 3)).expect("remove");
    let counts = within!(ports, &tenant, |uow| flows.counts(uow)).expect("counts");
    assert_eq!(counts, (1, 2));

    // Publications: newest first, never twice the same.
    for sequence in 1..=3 {
        let publication = Publication {
            sequence,
            version: FlowRef::Version(sequence),
            previous_version: if sequence == 1 {
                FlowRef::BuiltIn
            } else {
                FlowRef::Version(sequence - 1)
            },
            rollback: sequence == 3,
            published_by: (sequence != 2).then_some(drafter),
            published_at: MOMENT + Duration::minutes(i64::from(sequence)),
        };
        within!(ports, &tenant, |uow| flows
            .insert_publication(uow, &publication))
        .expect("publish");
    }
    let twice = Publication {
        sequence: 3,
        version: FlowRef::BuiltIn,
        previous_version: FlowRef::Version(3),
        rollback: true,
        published_by: None,
        published_at: MOMENT,
    };
    assert!(within!(ports, &tenant, |uow| flows.insert_publication(uow, &twice)).is_err());
    let history =
        within!(ports, &tenant, |uow| flows.publications(uow, None, 10)).expect("history");
    assert_eq!(
        history.iter().map(|one| one.sequence).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(history[2].previous_version, FlowRef::BuiltIn);
    assert!(history[0].rollback);
    assert_eq!(history[1].published_by, None);
    let before =
        within!(ports, &tenant, |uow| flows.publications(uow, Some(3), 1)).expect("history");
    assert_eq!(
        before.iter().map(|one| one.sequence).collect::<Vec<_>>(),
        vec![2]
    );
    assert!(
        within!(ports, &elsewhere, |uow| flows.publications(uow, None, 10))
            .expect("history")
            .is_empty()
    );

    // Records of report-only: a page at a time, newest first, filtered,
    // summed, within their run and their tenant.
    let reports = ports.reports;
    let run = (1, started);
    let application = Uuid::now_v7();
    let made = [
        record(run, Comparison::Same, None),
        record(run, Comparison::AsksMore, Some(application)),
        record(run, Comparison::AsksMore, None),
        record((1, MOMENT), Comparison::CannotComplete, None),
    ];
    for one in made.clone() {
        within!(ports, &tenant, |uow| reports.insert(uow, &one)).expect("record");
    }
    let foreign = record(run, Comparison::AsksLess, None);
    within!(ports, &elsewhere, |uow| reports.insert(uow, &foreign)).expect("record");
    let filter = RecordFilter {
        run,
        comparison: None,
        application: None,
    };
    let first_page = PageRequest::new(Some(2), None);
    let of_run = filter.clone();
    let page = within!(ports, &tenant, |uow| reports.page(
        uow,
        &of_run,
        &first_page
    ))
    .expect("page");
    assert_eq!(
        page.items.iter().map(|one| one.id).collect::<Vec<_>>(),
        vec![made[2].id, made[1].id]
    );
    assert_eq!(page.items[0], made[2]);
    let next = PageRequest::new(Some(2), page.next_cursor.clone());
    let of_run = filter.clone();
    let rest = within!(ports, &tenant, |uow| reports.page(uow, &of_run, &next)).expect("page");
    assert_eq!(
        rest.items.iter().map(|one| one.id).collect::<Vec<_>>(),
        vec![made[0].id]
    );
    assert_eq!(rest.next_cursor, None);
    let more = RecordFilter {
        comparison: Some(Comparison::AsksMore),
        application: Some(application),
        ..filter.clone()
    };
    let all = PageRequest::new(Some(10), None);
    let filtered = within!(ports, &tenant, |uow| reports.page(uow, &more, &all)).expect("page");
    assert_eq!(
        filtered.items.iter().map(|one| one.id).collect::<Vec<_>>(),
        vec![made[1].id]
    );
    let bad = PageRequest::new(Some(10), Some(Cursor::new("not a cursor")));
    let of_run = filter.clone();
    let error =
        within!(ports, &tenant, |uow| reports.page(uow, &of_run, &bad)).expect_err("cursor");
    assert_eq!(error.code(), "request.cursor_invalid");
    let summary = within!(ports, &tenant, |uow| reports.summary(uow, run)).expect("summary");
    let mut summary = summary;
    summary.sort();
    assert_eq!(
        summary,
        vec![(Comparison::Same, 1), (Comparison::AsksMore, 2)]
    );
    let foreign_summary =
        within!(ports, &elsewhere, |uow| reports.summary(uow, run)).expect("summary");
    assert_eq!(foreign_summary, vec![(Comparison::AsksLess, 1)]);
}
