//! Purging deleted tenants, and reading what a purge removed.
//!
//! See `docs/architecture/contexts/tenant.md`, "Deletion and the purge".

use crate::application::ports::{
    ReportSigner, TenantDirectory, TenantPurgeStore, TenantRepository,
};
use crate::application::service::TenantService;
use crate::domain::event::TenantEvent;
use crate::domain::purge::{PurgeReport, SignedReport, TenantPurge, hex, not_deleted};
use crate::domain::slug::Slug;
use crate::domain::tenant::{Tenant, TenantStatus, system_tenant_protected};
use hodor_kernel::{
    Caller, Clock, Digest, DomainError, EventEnvelope, EventMetadata, SignatureVerifier,
    TenantContext, TenantId, UnitOfWork, UnitOfWorkFactory,
};
use std::sync::Arc;
use time::Duration;

/// The most passes over the tables one purge makes each time it runs.
pub const PASSES_PER_RUN: usize = 3;

/// What one purge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeOutcome {
    /// Whether the purge finished and its report is written.
    pub finished: bool,
    /// The rows removed this time.
    pub removed: u64,
}

/// What one run over the tenants due did.
#[derive(Debug, Default)]
pub struct PurgeRun {
    /// Tenants due.
    pub tenants: u64,
    /// Tenants whose purge finished.
    pub finished: u64,
    /// The rows removed, in every tenant.
    pub removed: u64,
    /// The tenants whose purge failed, and why; tried again on the next run.
    pub failures: Vec<(TenantId, DomainError)>,
}

/// A purge's report, as the platform's administrators read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedReport {
    /// The report.
    pub report: PurgeReport,
    /// The report as it was signed, in compact form.
    pub signed_report: String,
    /// The system tenant's key version that signed it.
    pub key_id: String,
    /// Whether the signature holds with that version's public key.
    pub verified: bool,
}

/// The use cases of the purge.
#[derive(Clone)]
pub struct TenantPurgeService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tenants: Arc<dyn TenantRepository>,
    directory: Arc<dyn TenantDirectory>,
    store: Arc<dyn TenantPurgeStore>,
    signer: Arc<dyn ReportSigner>,
    verifier: Arc<dyn SignatureVerifier>,
    digest: Arc<dyn Digest>,
    clock: Arc<dyn Clock>,
    lifecycle: TenantService,
}

impl std::fmt::Debug for TenantPurgeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantPurgeService").finish_non_exhaustive()
    }
}

/// The ports of the purge.
#[derive(Clone)]
pub struct PurgePorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The tenants.
    pub tenants: Arc<dyn TenantRepository>,
    /// Finds the system tenant and the deleted ones.
    pub directory: Arc<dyn TenantDirectory>,
    /// Finds work, removes rows and keeps the records.
    pub store: Arc<dyn TenantPurgeStore>,
    /// Signs reports with the system tenant's key.
    pub signer: Arc<dyn ReportSigner>,
    /// Checks a report's signature.
    pub verifier: Arc<dyn SignatureVerifier>,
    /// SHA-256 of a signed report, for `tenant.purged`.
    pub digest: Arc<dyn Digest>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for PurgePorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PurgePorts").finish_non_exhaustive()
    }
}

impl TenantPurgeService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(ports: PurgePorts) -> Self {
        let lifecycle = TenantService::new(
            ports.units_of_work.clone(),
            ports.tenants.clone(),
            ports.directory.clone(),
            ports.clock.clone(),
        );
        Self {
            lifecycle,
            units_of_work: ports.units_of_work,
            tenants: ports.tenants,
            directory: ports.directory,
            store: ports.store,
            signer: ports.signer,
            verifier: ports.verifier,
            digest: ports.digest,
            clock: ports.clock,
        }
    }

    /// Whether `from` is the system tenant, the only one that deletes
    /// other tenants and reads their reports.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read.
    pub async fn is_system(&self, from: &TenantContext) -> Result<bool, DomainError> {
        Ok(self
            .directory
            .find_by_slug(Slug::system().as_str())
            .await?
            .is_some_and(|entry| entry.tenant_id == from.tenant_id()))
    }

    /// Schedules the deletion of the tenant with `slug`, asked by a
    /// platform administrator from inside `from`, the system tenant. The
    /// tenant is found by its slug in the directory, never taken from the
    /// request's own tenant.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` `tenant.not_found` if `from` is not the system
    /// tenant or no tenant has the slug, `Conflict`
    /// `tenant.system_tenant_protected` for the system tenant,
    /// `tenant.invalid_transition` for a tenant neither active nor
    /// suspended, and `Invalid` for a grace period out of bounds.
    pub async fn schedule_deletion(
        &self,
        from: &TenantContext,
        slug: &str,
        grace: Option<Duration>,
        caller: Caller,
    ) -> Result<Tenant, DomainError> {
        if !self.is_system(from).await? {
            return Err(tenant_not_found());
        }
        let entry = self
            .directory
            .find_by_slug(slug)
            .await?
            .ok_or_else(tenant_not_found)?;
        if entry.tenant_id == from.tenant_id() {
            return Err(system_tenant_protected());
        }
        if entry.status == TenantStatus::Deleted {
            return Err(DomainError::conflict(
                "tenant.invalid_transition",
                "a tenant that is deleted cannot be deleted",
            ));
        }
        // The tenant comes from the directory, asked for by a platform
        // administrator of the system tenant.
        let context = TenantContext::assume(entry.tenant_id);
        self.lifecycle
            .schedule_deletion(&context, grace, caller)
            .await
    }

    /// Purges up to `limit` tenants that are due, one after the other. A
    /// purge that fails is recorded and the run goes on with the others.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenants due cannot be found.
    pub async fn run(&self, limit: u32) -> Result<PurgeRun, DomainError> {
        let due = self.store.due(self.clock.now(), limit).await?;
        let mut run = PurgeRun::default();
        for tenant in due {
            run.tenants += 1;
            match self.purge(tenant).await {
                Ok(outcome) => {
                    run.removed += outcome.removed;
                    if outcome.finished {
                        run.finished += 1;
                    }
                }
                Err(error) => run.failures.push((tenant, error)),
            }
        }
        Ok(run)
    }

    /// Purges one tenant, or goes on with its purge: marks it deleted once
    /// its deletion date has passed, opens the purge's record, removes its
    /// rows table by table until a pass finds none, and writes the signed
    /// report.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` `tenant.system_tenant_protected` for the system
    /// tenant, `tenant.deletion_date_not_reached` before the date,
    /// `tenant.not_deleted` for a tenant whose deletion is not pending, and
    /// an error if storage or signing fails; what was done before stays
    /// done.
    pub async fn purge(&self, tenant: TenantId) -> Result<PurgeOutcome, DomainError> {
        let system = self.system().await?;
        if tenant == system.tenant_id() {
            return Err(system_tenant_protected());
        }
        let caller = Caller::system();
        let mut purge = match self.record(&system, tenant).await? {
            Some(purge) => purge,
            None => self.start(&system, tenant, caller).await?,
        };
        if purge.is_finished() {
            return Ok(PurgeOutcome {
                finished: true,
                removed: 0,
            });
        }

        let tables = self.store.tables().await?;
        let mut removed = 0;
        for _ in 0..PASSES_PER_RUN {
            let mut in_pass = 0;
            for table in &tables {
                in_pass += self.empty(&system, tenant, table).await?;
            }
            removed += in_pass;
            if in_pass == 0 {
                purge = self.record(&system, tenant).await?.ok_or_else(lost)?;
                self.finish(&system, purge, &tables, caller).await?;
                return Ok(PurgeOutcome {
                    finished: true,
                    removed,
                });
            }
        }
        Ok(PurgeOutcome {
            finished: false,
            removed,
        })
    }

    /// The report of a deleted tenant's purge, with whether its signature
    /// holds.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` `tenant.not_found` if no tenant ever had the
    /// slug, and `tenant.purge_report_not_found` if the tenant is not
    /// deleted or its purge has not finished.
    pub async fn report(&self, slug: &str) -> Result<CheckedReport, DomainError> {
        let entry = self
            .directory
            .find_by_slug(slug)
            .await?
            .ok_or_else(tenant_not_found)?;
        if entry.status != TenantStatus::Deleted {
            return Err(no_report());
        }
        let system = self.system().await?;
        let purge = self.record(&system, entry.tenant_id).await?;
        let signed_report = purge.and_then(|purge| purge.report).ok_or_else(no_report)?;
        let signed = SignedReport::parse(&signed_report)?;
        let verified = match self.signer.public_key(&system, &signed.key_id).await? {
            Some(key) => signed.verify(&key, self.verifier.as_ref()),
            None => false,
        };
        Ok(CheckedReport {
            report: signed.report,
            signed_report,
            key_id: signed.key_id,
            verified,
        })
    }

    async fn system(&self) -> Result<TenantContext, DomainError> {
        let entry = self
            .directory
            .find_by_slug(Slug::system().as_str())
            .await?
            .ok_or_else(|| {
                DomainError::conflict(
                    "tenant.system_tenant_missing",
                    "the system tenant does not exist; create it with hodor-cli tenant create-system",
                )
            })?;
        // The system tenant comes from the directory, not from a request.
        Ok(TenantContext::assume(entry.tenant_id))
    }

    async fn record(
        &self,
        system: &TenantContext,
        tenant: TenantId,
    ) -> Result<Option<TenantPurge>, DomainError> {
        let mut uow = self.units_of_work.begin(system).await?;
        self.store.get(uow.as_mut(), tenant).await
    }

    /// Marks the tenant deleted if it is due, then opens the record of its
    /// purge and records `tenant.deleted` in the system tenant.
    async fn start(
        &self,
        system: &TenantContext,
        tenant_id: TenantId,
        caller: Caller,
    ) -> Result<TenantPurge, DomainError> {
        let now = self.clock.now();
        // The tenant comes from the store's list of tenants due, not from a
        // request.
        let context = TenantContext::assume(tenant_id);
        let mut uow = self.units_of_work.begin(&context).await?;
        let mut tenant = self
            .tenants
            .get(uow.as_mut())
            .await?
            .ok_or_else(not_deleted)?;
        match tenant.status() {
            TenantStatus::PendingDeletion => {
                // Its own outbox is purged with it: the event is recorded
                // in the system tenant below, not here.
                tenant.mark_deleted(now)?;
                self.tenants.update(uow.as_mut(), &tenant).await?;
                uow.commit().await?;
            }
            TenantStatus::Deleted => drop(uow),
            _ => return Err(not_deleted()),
        }

        let chain = self.store.audit_chain_end(tenant_id).await?;
        let keys = self.store.keys_held_elsewhere(tenant_id).await?;
        let purge = TenantPurge::start(&tenant, chain, keys, now)?;
        let mut uow = self.units_of_work.begin(system).await?;
        self.store.insert(uow.as_mut(), &purge).await?;
        let event = TenantEvent::Deleted {
            tenant_id,
            slug: purge.slug.clone(),
            deletion_requested_by: purge.deletion_requested_by,
        };
        self.record_event(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(purge)
    }

    /// Removes the tenant's rows from one table and counts them in the
    /// record, in one transaction of the system tenant.
    async fn empty(
        &self,
        system: &TenantContext,
        tenant: TenantId,
        table: &str,
    ) -> Result<u64, DomainError> {
        let mut uow = self.units_of_work.begin(system).await?;
        let removed = self.store.remove_rows(uow.as_mut(), tenant, table).await?;
        if removed > 0 {
            let mut purge = self
                .store
                .get(uow.as_mut(), tenant)
                .await?
                .ok_or_else(lost)?;
            purge.add(table, removed);
            self.store.update(uow.as_mut(), &purge).await?;
        }
        uow.commit().await?;
        Ok(removed)
    }

    /// Signs the report and stores it, with `tenant.purged`.
    async fn finish(
        &self,
        system: &TenantContext,
        mut purge: TenantPurge,
        tables: &[String],
        caller: Caller,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let report = purge.report(tables, now);
        let payload = serde_json::to_vec(&report).map_err(|error| {
            DomainError::internal(
                "tenant.purge_report_failed",
                "the report could not be written",
            )
            .with_detail(error.to_string())
        })?;
        let signed = self.signer.sign(system, &payload).await?;
        let report_sha256 = hex(&self.digest.sha256(signed.as_bytes()));
        purge.finish(signed, now)?;
        let mut uow = self.units_of_work.begin(system).await?;
        self.store.update(uow.as_mut(), &purge).await?;
        let event = TenantEvent::Purged {
            tenant_id: purge.tenant_id,
            slug: purge.slug.clone(),
            rows: report.rows,
            report_sha256,
        };
        self.record_event(uow.as_mut(), caller, &event)?;
        uow.commit().await
    }

    fn record_event(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &TenantEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}

fn no_report() -> DomainError {
    DomainError::not_found(
        "tenant.purge_report_not_found",
        "the tenant has no finished purge",
    )
}

fn lost() -> DomainError {
    DomainError::internal(
        "tenant.purge_record_missing",
        "the purge could not be completed",
    )
}

fn tenant_not_found() -> DomainError {
    DomainError::not_found("tenant.not_found", "the tenant does not exist")
}
