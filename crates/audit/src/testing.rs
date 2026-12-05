//! In-memory log and the contract every audit log passes.

use crate::api::{
    AuditLog, AuditQuery, AuditRecord, ChainAnchor, ChainHead, Signal, SignalCount, hour_of,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    Actor, ClientActorId, CorrelationId, DomainError, EventEnvelope, EventId, EventMetadata,
    TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

/// Audit records kept in memory. It does not make concurrent appends
/// take turns, and it keeps what an abandoned unit of work appended;
/// tests that need either run against PostgreSQL.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAuditLog {
    rows: Arc<Mutex<BTreeMap<TenantId, Vec<AuditRecord>>>>,
    anchors: Arc<Mutex<BTreeMap<TenantId, ChainAnchor>>>,
}

impl InMemoryAuditLog {
    fn anchors(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, ChainAnchor>> {
        self.anchors.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, Vec<AuditRecord>>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes a stored record, as someone with access to the storage
    /// could. For tests of verification.
    ///
    /// # Panics
    ///
    /// Panics if the tenant has no record at that position.
    pub fn tamper(&self, tenant: TenantId, index: usize, change: impl FnOnce(&mut AuditRecord)) {
        let mut rows = self.rows();
        let records = rows.get_mut(&tenant).expect("the tenant has records");
        change(&mut records[index]);
    }

    /// Removes a stored record, as someone with access to the storage
    /// could. For tests of verification.
    ///
    /// # Panics
    ///
    /// Panics if the tenant has no record at that position.
    pub fn remove(&self, tenant: TenantId, index: usize) {
        self.rows()
            .get_mut(&tenant)
            .expect("the tenant has records")
            .remove(index);
    }
}

fn head_of(records: Option<&Vec<AuditRecord>>, anchor: Option<ChainAnchor>) -> ChainHead {
    records
        .and_then(|records| records.iter().max_by_key(|record| record.sequence))
        .map(AuditRecord::as_head)
        .or_else(|| anchor.map(|anchor| anchor.through))
        .unwrap_or(ChainHead::EMPTY)
}

#[async_trait::async_trait]
impl AuditLog for InMemoryAuditLog {
    async fn lock_head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError> {
        self.head(uow).await
    }

    async fn append(
        &self,
        uow: &mut dyn UnitOfWork,
        record: &AuditRecord,
    ) -> Result<(), DomainError> {
        let mut rows = self.rows();
        let records = rows.entry(uow.tenant().tenant_id()).or_default();
        if records
            .iter()
            .any(|stored| stored.event_id == record.event_id || stored.sequence == record.sequence)
        {
            return Err(DomainError::conflict(
                "audit.already_recorded",
                "the event was already recorded",
            ));
        }
        records.push(record.clone());
        Ok(())
    }

    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let anchor = self.anchors().get(&tenant).copied();
        Ok(head_of(self.rows().get(&tenant), anchor))
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, DomainError> {
        let mut found: Vec<AuditRecord> = self
            .rows()
            .get(&uow.tenant().tenant_id())
            .into_iter()
            .flatten()
            .filter(|record| record.sequence > after)
            .cloned()
            .collect();
        found.sort_by_key(|record| record.sequence);
        found.truncate(limit as usize);
        Ok(found)
    }

    async fn search(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &AuditQuery,
    ) -> Result<Vec<AuditRecord>, DomainError> {
        let mut found: Vec<AuditRecord> = self
            .rows()
            .get(&uow.tenant().tenant_id())
            .into_iter()
            .flatten()
            .filter(|record| query.matches(record) && query.is_past_cursor(record.sequence))
            .cloned()
            .collect();
        found.sort_by_key(|record| record.sequence);
        if query.newest_first {
            found.reverse();
        }
        found.truncate(query.limit as usize);
        Ok(found)
    }

    async fn count_signals(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<SignalCount>, DomainError> {
        let mut counts: BTreeMap<(Signal, Timestamp), u64> = BTreeMap::new();
        for record in self
            .rows()
            .get(&uow.tenant().tenant_id())
            .into_iter()
            .flatten()
            .filter(|record| record.occurred_at >= from && record.occurred_at < until)
        {
            if let Some(signal) = Signal::of(record) {
                *counts
                    .entry((signal, hour_of(record.occurred_at)))
                    .or_default() += 1;
            }
        }
        Ok(counts
            .into_iter()
            .map(|((signal, hour), count)| SignalCount {
                signal,
                hour,
                count,
            })
            .collect())
    }

    async fn anchor(&self, uow: &mut dyn UnitOfWork) -> Result<Option<ChainAnchor>, DomainError> {
        Ok(self.anchors().get(&uow.tenant().tenant_id()).copied())
    }

    async fn cut(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
        most: u32,
    ) -> Result<Option<ChainAnchor>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let Some(records) = rows.get_mut(&tenant) else {
            return Ok(None);
        };
        records.sort_by_key(|record| record.sequence);
        let removed = records
            .iter()
            .take(most as usize)
            .take_while(|record| record.recorded_at < before)
            .count();
        if removed == 0 {
            return Ok(None);
        }
        let through = records[removed - 1].as_head();
        records.drain(..removed);
        let anchor = ChainAnchor {
            through,
            removed: removed as u64,
            cut_at: before,
        };
        self.anchors().insert(tenant, anchor);
        Ok(Some(anchor))
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct Ports<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The log under test.
    pub log: &'a dyn AuditLog,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

/// An event of the given tenant, with contents that exercise storage:
/// nested values, a list, text that needs escaping.
#[must_use]
pub fn sample_event(tenant: TenantId, action: &str, number: u64) -> EventEnvelope {
    EventEnvelope {
        metadata: EventMetadata {
            event_id: EventId::generate(),
            tenant_id: tenant,
            // Finer than the database keeps, to show that the record is
            // the same before and after storage.
            occurred_at: Timestamp::UNIX_EPOCH
                + Duration::seconds(i64::try_from(number).unwrap_or(0))
                + Duration::nanoseconds(123_456_789),
            actor: if number.is_multiple_of(2) {
                Actor::User(UserId::generate())
            } else {
                Actor::Anonymous
            },
            correlation_id: CorrelationId::generate(),
            address: None,
        },
        event_type: action.to_owned(),
        payload: serde_json::json!({
            "zeta": number,
            "alpha": { "reason": "line one\nline \"two\" é", "list": [3, 1, 2] },
            "flag": true,
            "nothing": null,
        }),
    }
}

async fn append(ports: &Ports<'_>, tenant: &TenantContext, number: u64) -> AuditRecord {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let head = ports.log.lock_head(uow.as_mut()).await.expect("lock head");
    let record = AuditRecord::next(
        tenant.tenant_id(),
        &head,
        &sample_event(tenant.tenant_id(), "test.happened", number),
        Timestamp::UNIX_EPOCH + Duration::hours(1),
        &FakeDigest,
    );
    ports
        .log
        .append(uow.as_mut(), &record)
        .await
        .expect("append");
    uow.commit().await.expect("commit");
    record
}

async fn append_event(
    ports: &Ports<'_>,
    tenant: &TenantContext,
    event: &EventEnvelope,
) -> AuditRecord {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let head = ports.log.lock_head(uow.as_mut()).await.expect("lock head");
    let record = AuditRecord::next(
        tenant.tenant_id(),
        &head,
        event,
        Timestamp::UNIX_EPOCH + Duration::hours(1),
        &FakeDigest,
    );
    ports
        .log
        .append(uow.as_mut(), &record)
        .await
        .expect("append");
    uow.commit().await.expect("commit");
    record
}

async fn search(ports: &Ports<'_>, tenant: &TenantContext, query: &[(&str, &str)]) -> Vec<u64> {
    let query = AuditQuery::read(query.iter().copied()).expect("a query");
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .log
        .search(uow.as_mut(), &query)
        .await
        .expect("search")
        .into_iter()
        .map(|record| record.sequence)
        .collect()
}

/// An event of a tenant with the given action, actor, address and details.
fn event_of(
    tenant: TenantId,
    action: &str,
    actor: Actor,
    address: Option<&str>,
    seconds: i64,
    details: serde_json::Value,
) -> EventEnvelope {
    EventEnvelope {
        metadata: EventMetadata {
            event_id: EventId::generate(),
            tenant_id: tenant,
            occurred_at: Timestamp::UNIX_EPOCH + Duration::seconds(seconds),
            actor,
            correlation_id: CorrelationId::generate(),
            address: address.map(|address| address.parse().expect("an address")),
        },
        event_type: action.to_owned(),
        payload: details,
    }
}

/// Runs every rule of a search an audit log must obey: each filter, both
/// orders, the cursor, and a tenant's search never reaching another's
/// records. Each run uses tenants of its own.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_search_contract(ports: Ports<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let id = tenant.tenant_id();
    let ana = UserId::generate();
    let scim = ClientActorId::generate();
    let ana_text = format!("user:{ana}");
    let scim_text = format!("client:{scim}");
    let events = [
        event_of(
            id,
            "identity.user_created",
            Actor::User(ana),
            Some("203.0.113.7"),
            10,
            serde_json::json!({ "user_id": "u-1" }),
        ),
        event_of(
            id,
            "oauth.token_issued",
            Actor::Anonymous,
            Some("2001:db8::5"),
            20,
            serde_json::json!({ "client_id": "billing", "user_id": "u-1" }),
        ),
        event_of(
            id,
            "identity.user_suspended",
            Actor::User(ana),
            Some("198.51.100.9"),
            30,
            serde_json::json!({ "user_id": "u-2", "reason": "left" }),
        ),
        event_of(
            id,
            "provisioning.user_replaced",
            Actor::Client(scim),
            None,
            40,
            serde_json::json!({ "user_id": "u-2" }),
        ),
        event_of(
            id,
            "tenant.settings_changed",
            Actor::System,
            None,
            50,
            serde_json::json!({}),
        ),
    ];
    for event in &events {
        append_event(&ports, &tenant, event).await;
    }
    // The other tenant's records match every filter too.
    for event in &events {
        let mut theirs = event.clone();
        theirs.metadata.event_id = EventId::generate();
        theirs.metadata.tenant_id = elsewhere.tenant_id();
        append_event(&ports, &elsewhere, &theirs).await;
    }

    assert_eq!(search(&ports, &tenant, &[]).await, [1, 2, 3, 4, 5]);
    assert_eq!(
        search(&ports, &tenant, &[("sort", "-sequence")]).await,
        [5, 4, 3, 2, 1]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[actor]", &ana_text)]).await,
        [1, 3]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[actor]", &scim_text)]).await,
        [4]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[actor]", "system")]).await,
        [5]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[actor]", "anonymous")]).await,
        [2]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[action]", "identity.*")]).await,
        [1, 3]
    );
    assert_eq!(
        search(
            &ports,
            &tenant,
            &[("filter[action]", "identity.user_created")]
        )
        .await,
        [1]
    );
    assert!(
        search(&ports, &tenant, &[("filter[action]", "identity.user")])
            .await
            .is_empty()
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[target]", "u-1")]).await,
        [1, 2]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[target]", "u-2")]).await,
        [3, 4]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[client]", "billing")]).await,
        [2]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[client]", &scim.to_string())]).await,
        [4]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[address]", "203.0.113.7")]).await,
        [1]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[address]", "198.51.100.0/24")]).await,
        [3]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[address]", "2001:db8::/32")]).await,
        [2]
    );
    assert_eq!(
        search(&ports, &tenant, &[("filter[address]", "0.0.0.0/0")]).await,
        [1, 3]
    );
    assert_eq!(
        search(
            &ports,
            &tenant,
            &[
                ("filter[since]", "1970-01-01T00:00:20Z"),
                ("filter[until]", "1970-01-01T00:00:40Z"),
            ]
        )
        .await,
        [2, 3]
    );
    assert_eq!(
        search(
            &ports,
            &tenant,
            &[("filter[actor]", &ana_text), ("filter[target]", "u-2")]
        )
        .await,
        [3]
    );
    assert_eq!(
        search(&ports, &tenant, &[("cursor", "2"), ("limit", "2")]).await,
        [3, 4]
    );
    assert_eq!(
        search(
            &ports,
            &tenant,
            &[("sort", "-sequence"), ("cursor", "-4"), ("limit", "2")]
        )
        .await,
        [3, 2]
    );
    assert_eq!(
        search(
            &ports,
            &tenant,
            &[
                ("filter[target]", "u-2"),
                ("sort", "-sequence"),
                ("cursor", "-4")
            ]
        )
        .await,
        [3]
    );

    // The other tenant sees its own five, never these.
    let mine = list(&ports, &tenant, 0, 100).await;
    let theirs_found = {
        let query = AuditQuery::read([("filter[target]", "u-1")]).expect("a query");
        let mut uow = ports.units_of_work.begin(&elsewhere).await.expect("begin");
        ports
            .log
            .search(uow.as_mut(), &query)
            .await
            .expect("search")
    };
    assert_eq!(theirs_found.len(), 2);
    assert!(theirs_found.iter().all(|record| !mine.contains(record)));

    // Records come back with their address, and still give their hash.
    let stored = list(&ports, &tenant, 0, 100).await;
    assert_eq!(
        stored[1].address,
        Some("2001:db8::5".parse().expect("an address"))
    );
    assert_eq!(stored[3].address, None);
    for record in &stored {
        assert_eq!(record.computed_hash(id, &FakeDigest), record.hash);
    }
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(ports.log.anchor(uow.as_mut()).await.expect("anchor"), None);
}

/// Runs what the security posture asks of an audit log: a search of the
/// administrative changes alone, and the count of each signal by hour,
/// neither reaching another tenant's records. Each run uses tenants of its
/// own.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_posture_contract(ports: Ports<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let id = tenant.tenant_id();
    let ana = UserId::generate();
    let hour = 3600;
    let events = [
        // 1: an administrative change.
        event_of(
            id,
            "identity.user_suspended",
            Actor::User(ana),
            None,
            10,
            serde_json::json!({}),
        ),
        // 2 to 4: a sign-in, its session and its token.
        event_of(
            id,
            "authentication.succeeded",
            Actor::User(ana),
            None,
            20,
            serde_json::json!({}),
        ),
        event_of(
            id,
            "session.administrator_session_started",
            Actor::User(ana),
            None,
            30,
            serde_json::json!({}),
        ),
        event_of(
            id,
            "oauth.access_token_issued",
            Actor::User(ana),
            None,
            40,
            serde_json::json!({}),
        ),
        // 5: a change by the system is no administrator's.
        event_of(
            id,
            "tenant.settings_changed",
            Actor::System,
            None,
            50,
            serde_json::json!({}),
        ),
        // 6: an administrative change in the next hour.
        event_of(
            id,
            "oauth.client_created",
            Actor::User(ana),
            None,
            hour + 10,
            serde_json::json!({}),
        ),
        // 7 to 9: failures and a reuse in the next hour, and a revocation
        // that is no reuse.
        event_of(
            id,
            "authentication.failed",
            Actor::Anonymous,
            None,
            hour + 20,
            serde_json::json!({}),
        ),
        event_of(
            id,
            "oauth.refresh_token_family_revoked",
            Actor::Anonymous,
            None,
            hour + 30,
            serde_json::json!({ "reason": "refresh_token_reused" }),
        ),
        event_of(
            id,
            "oauth.refresh_token_family_revoked",
            Actor::Anonymous,
            None,
            hour + 40,
            serde_json::json!({ "reason": "revoked_by_client" }),
        ),
        // 10: a failure two hours later.
        event_of(
            id,
            "authentication.failed",
            Actor::Anonymous,
            None,
            2 * hour + 1,
            serde_json::json!({}),
        ),
    ];
    for event in &events {
        append_event(&ports, &tenant, event).await;
    }
    for event in &events {
        let mut theirs = event.clone();
        theirs.metadata.event_id = EventId::generate();
        theirs.metadata.tenant_id = elsewhere.tenant_id();
        append_event(&ports, &elsewhere, &theirs).await;
    }

    let administrative = |newest_first: bool, actor: Option<Actor>| AuditQuery {
        administrative: true,
        newest_first,
        actor,
        ..AuditQuery::default()
    };
    let sequences = |records: Vec<AuditRecord>| -> Vec<u64> {
        records.into_iter().map(|record| record.sequence).collect()
    };
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        sequences(
            ports
                .log
                .search(uow.as_mut(), &administrative(false, None))
                .await
                .expect("search")
        ),
        [1, 6]
    );
    assert_eq!(
        sequences(
            ports
                .log
                .search(uow.as_mut(), &administrative(true, Some(Actor::User(ana))))
                .await
                .expect("search")
        ),
        [6, 1]
    );
    assert!(
        ports
            .log
            .search(
                uow.as_mut(),
                &administrative(true, Some(Actor::User(UserId::generate())))
            )
            .await
            .expect("search")
            .is_empty()
    );

    let start = Timestamp::UNIX_EPOCH;
    let counts = ports
        .log
        .count_signals(uow.as_mut(), start, start + Duration::hours(3))
        .await
        .expect("count");
    let mut counted: Vec<(Signal, i64, u64)> = counts
        .into_iter()
        .map(|count| {
            (
                count.signal,
                (count.hour - start).whole_hours(),
                count.count,
            )
        })
        .collect();
    counted.sort_unstable();
    assert_eq!(
        counted,
        [
            (Signal::SignInsSucceeded, 0, 1),
            (Signal::SignInsFailed, 1, 1),
            (Signal::SignInsFailed, 2, 1),
            (Signal::RefreshTokenReuse, 1, 1),
        ]
    );
    let before_the_last = ports
        .log
        .count_signals(
            uow.as_mut(),
            start + Duration::seconds(20),
            start + Duration::hours(2),
        )
        .await
        .expect("count");
    assert_eq!(
        before_the_last.iter().map(|count| count.count).sum::<u64>(),
        3
    );
    let mut uow = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let theirs = ports
        .log
        .count_signals(uow.as_mut(), start, start + Duration::hours(3))
        .await
        .expect("count");
    assert_eq!(theirs.iter().map(|count| count.count).sum::<u64>(), 4);
}

async fn head(ports: &Ports<'_>, tenant: &TenantContext) -> ChainHead {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.log.head(uow.as_mut()).await.expect("head")
}

async fn list(
    ports: &Ports<'_>,
    tenant: &TenantContext,
    after: u64,
    limit: u32,
) -> Vec<AuditRecord> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .log
        .list(uow.as_mut(), after, limit)
        .await
        .expect("list")
}

/// Runs every rule an audit log must obey. Each run uses tenants of its
/// own, so runs can share one database.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_contract(ports: Ports<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());

    // A tenant with no records has the empty head and an empty list.
    assert_eq!(head(&ports, &tenant).await, ChainHead::EMPTY);
    assert!(list(&ports, &tenant, 0, 10).await.is_empty());

    // Records come back exactly as they were appended, in order, and each
    // still gives its own hash.
    let mut appended = Vec::new();
    for number in 0..5 {
        appended.push(append(&ports, &tenant, number).await);
    }
    let stored = list(&ports, &tenant, 0, 100).await;
    assert_eq!(stored, appended);
    for record in &stored {
        assert_eq!(
            record.computed_hash(tenant.tenant_id(), &FakeDigest),
            record.hash,
            "record {} changed in storage",
            record.sequence
        );
    }
    assert_eq!(
        stored.iter().map(|r| r.sequence).collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );
    assert_eq!(head(&ports, &tenant).await, appended[4].as_head());

    // A list starts after the given sequence and respects its limit.
    assert_eq!(list(&ports, &tenant, 2, 2).await, appended[2..4]);
    assert!(list(&ports, &tenant, 5, 10).await.is_empty());

    // Another tenant has a chain of its own, starting from nothing.
    assert_eq!(head(&ports, &elsewhere).await, ChainHead::EMPTY);
    assert!(list(&ports, &elsewhere, 0, 10).await.is_empty());
    let other = append(&ports, &elsewhere, 0).await;
    assert_eq!(other.sequence, 1);
    assert_eq!(other.previous_hash, [0; 32]);
    assert_eq!(list(&ports, &tenant, 0, 100).await.len(), 5);

    // An event is recorded once: appending it again is refused, and so is
    // a second record with a sequence that is taken.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let current = ports.log.lock_head(uow.as_mut()).await.expect("lock head");
    let mut again = appended[4].clone();
    again.sequence = current.sequence + 1;
    let error = ports
        .log
        .append(uow.as_mut(), &again)
        .await
        .expect_err("the event was already recorded");
    assert_eq!(error.code(), "audit.already_recorded");
    drop(uow);

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let mut taken = appended[4].clone();
    taken.event_id = EventId::generate();
    let error = ports
        .log
        .append(uow.as_mut(), &taken)
        .await
        .expect_err("the sequence is taken");
    assert_eq!(error.code(), "audit.already_recorded");
    drop(uow);
}
