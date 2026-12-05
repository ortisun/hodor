//! In-memory stores and stand-ins for alerts and audit streams, and the
//! contract every implementation of their stores passes.

use crate::api::{
    AlertMailbox, AlertNotice, AlertSettings, AlertSettingsStore, AuditStream, AuditStreamId,
    AuditStreamSecret, AuditStreamSecretId, AuditStreamStore, DueAuditStreams, RetryPolicy,
    StreamRecord, SyslogSender,
};
use hodor_kernel::{
    DomainError, ErrorKind, SealedSecret, TenantContext, TenantId, Timestamp, UnitOfWork,
    UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use time::Duration;

fn tenant_of(uow: &dyn UnitOfWork) -> TenantId {
    uow.tenant().tenant_id()
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The choices of alerts of every tenant, kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAlertSettings {
    rows: Arc<Mutex<BTreeMap<TenantId, AlertSettings>>>,
}

#[async_trait::async_trait]
impl AlertSettingsStore for InMemoryAlertSettings {
    async fn get(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError> {
        Ok(locked(&self.rows).get(&tenant_of(uow)).cloned())
    }

    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError> {
        AlertSettingsStore::get(self, uow).await
    }

    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &AlertSettings,
    ) -> Result<(), DomainError> {
        let mut stored = settings.clone();
        stored.version += 1;
        locked(&self.rows).insert(tenant_of(uow), stored);
        Ok(())
    }
}

/// An alert's emails as a [`RecordingMailbox`] keeps them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailed {
    /// The tenant whose unit of work enqueued them.
    pub tenant: TenantId,
    /// Who they go to.
    pub recipients: Vec<String>,
    /// What they say.
    pub notice: AlertNotice,
}

/// A mailbox for tests: keeps what it was asked to enqueue.
#[derive(Debug, Clone, Default)]
pub struct RecordingMailbox {
    mailed: Arc<Mutex<Vec<Mailed>>>,
}

impl RecordingMailbox {
    /// Everything enqueued so far, oldest first.
    #[must_use]
    pub fn mailed(&self) -> Vec<Mailed> {
        locked(&self.mailed).clone()
    }
}

#[async_trait::async_trait]
impl AlertMailbox for RecordingMailbox {
    async fn enqueue(
        &self,
        uow: &mut dyn UnitOfWork,
        recipients: &[String],
        notice: &AlertNotice,
    ) -> Result<(), DomainError> {
        locked(&self.mailed).push(Mailed {
            tenant: tenant_of(uow),
            recipients: recipients.to_vec(),
            notice: *notice,
        });
        Ok(())
    }
}

#[derive(Debug, Default)]
struct StreamRows {
    streams: BTreeMap<(TenantId, AuditStreamId), AuditStream>,
    secrets: BTreeMap<(TenantId, AuditStreamSecretId), AuditStreamSecret>,
    records: BTreeMap<TenantId, Vec<StreamRecord>>,
}

/// Audit streams, their secrets, and a tenant's records as streams read
/// them, kept in memory. Implements the stores of streams, the search for
/// due ones and the reading of records.
#[derive(Debug, Clone, Default)]
pub struct InMemoryStreams {
    rows: Arc<Mutex<StreamRows>>,
}

impl InMemoryStreams {
    fn rows(&self) -> MutexGuard<'_, StreamRows> {
        locked(&self.rows)
    }

    /// Appends a record to the end of `tenant`'s log, written as a line
    /// that names the tenant and the sequence; answers its sequence.
    pub fn append(&self, tenant: TenantId, occurred_at: Timestamp, action: &str) -> u64 {
        let mut rows = self.rows();
        let records = rows.records.entry(tenant).or_default();
        let sequence = records.last().map_or(0, |last| last.sequence) + 1;
        records.push(StreamRecord {
            sequence,
            occurred_at,
            line: format!(
                r#"{{"tenant_id":"{tenant}","sequence":{sequence},"action":"{action}"}}"#
            ),
        });
        sequence
    }

    /// Removes a tenant's records up to `through`, as its retention does.
    pub fn cut(&self, tenant: TenantId, through: u64) {
        if let Some(records) = self.rows().records.get_mut(&tenant) {
            records.retain(|record| record.sequence > through);
        }
    }

    /// Every stream of a tenant.
    #[must_use]
    pub fn streams_of(&self, tenant: TenantId) -> Vec<AuditStream> {
        self.rows()
            .streams
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, stream)| stream.clone())
            .collect()
    }
}

fn stream_not_found() -> DomainError {
    DomainError::not_found(
        "webhooks.audit_stream_not_found",
        "there is no such audit stream",
    )
}

#[async_trait::async_trait]
impl AuditStreamStore for InMemoryStreams {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError> {
        self.rows()
            .streams
            .insert((tenant_of(uow), stream.id()), stream.clone());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        Ok(self.rows().streams.get(&(tenant_of(uow), id)).cloned())
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        AuditStreamStore::get(self, uow, id).await
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        AuditStreamStore::get(self, uow, id).await
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AuditStream>, DomainError> {
        let tenant = tenant_of(uow);
        let mut found: Vec<AuditStream> = self
            .rows()
            .streams
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, stream)| stream.clone())
            .collect();
        found.sort_by_key(|stream| (stream.snapshot().created_at, stream.id()));
        Ok(found)
    }

    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<u32, DomainError> {
        let tenant = tenant_of(uow);
        let count = self
            .rows()
            .streams
            .keys()
            .filter(|(owner, _)| *owner == tenant)
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError> {
        let key = (tenant_of(uow), stream.id());
        let mut rows = self.rows();
        let stored = rows.streams.get(&key).ok_or_else(stream_not_found)?;
        let mut state = stream.snapshot().clone();
        state.version = stored.snapshot().version + 1;
        rows.streams.insert(key, AuditStream::from_snapshot(state));
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<bool, DomainError> {
        let tenant = tenant_of(uow);
        let mut rows = self.rows();
        let removed = rows.streams.remove(&(tenant, id)).is_some();
        rows.secrets
            .retain(|(owner, _), secret| !(*owner == tenant && secret.audit_stream_id == id));
        Ok(removed)
    }

    async fn add_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        secret: &AuditStreamSecret,
    ) -> Result<(), DomainError> {
        let tenant = tenant_of(uow);
        let mut rows = self.rows();
        if !rows.streams.contains_key(&(tenant, secret.audit_stream_id)) {
            return Err(stream_not_found());
        }
        rows.secrets.insert((tenant, secret.id), secret.clone());
        Ok(())
    }

    async fn secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
    ) -> Result<Vec<AuditStreamSecret>, DomainError> {
        let tenant = tenant_of(uow);
        let mut found: Vec<AuditStreamSecret> = self
            .rows()
            .secrets
            .iter()
            .filter(|((owner, _), secret)| *owner == tenant && secret.audit_stream_id == stream)
            .map(|(_, secret)| secret.clone())
            .collect();
        found.sort_by_key(|secret| std::cmp::Reverse((secret.created_at, secret.id)));
        Ok(found)
    }

    async fn end_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamSecretId,
        expires_at: Timestamp,
    ) -> Result<(), DomainError> {
        if let Some(secret) = self.rows().secrets.get_mut(&(tenant_of(uow), id)) {
            secret.expires_at = Some(expires_at);
        }
        Ok(())
    }

    async fn remove_ended_secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
        now: Timestamp,
    ) -> Result<u64, DomainError> {
        let tenant = tenant_of(uow);
        let mut rows = self.rows();
        let before = rows.secrets.len();
        rows.secrets.retain(|(owner, _), secret| {
            !(*owner == tenant
                && secret.audit_stream_id == stream
                && secret.expires_at.is_some_and(|end| end <= now))
        });
        Ok((before - rows.secrets.len()) as u64)
    }
}

#[async_trait::async_trait]
impl DueAuditStreams for InMemoryStreams {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, AuditStreamId)>, DomainError> {
        let rows = self.rows();
        let mut due: Vec<(Timestamp, AuditStreamId, TenantId)> = rows
            .streams
            .iter()
            .filter(|((tenant, _), stream)| {
                let head = rows
                    .records
                    .get(tenant)
                    .and_then(|records| records.last())
                    .map_or(0, |last| last.sequence);
                stream.is_due(now) && head > stream.place()
            })
            .map(|((tenant, id), stream)| (stream.snapshot().next_attempt_at, *id, *tenant))
            .collect();
        due.sort();
        Ok(due
            .into_iter()
            .take(limit as usize)
            .map(|(_, id, tenant)| (tenant, id))
            .collect())
    }
}

#[async_trait::async_trait]
impl crate::api::StreamRecords for InMemoryStreams {
    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError> {
        Ok(self
            .rows()
            .records
            .get(&tenant_of(uow))
            .and_then(|records| records.last())
            .map_or(0, |last| last.sequence))
    }

    async fn after(
        &self,
        uow: &mut dyn UnitOfWork,
        place: u64,
        limit: u32,
    ) -> Result<Vec<StreamRecord>, DomainError> {
        Ok(self
            .rows()
            .records
            .get(&tenant_of(uow))
            .map(|records| {
                records
                    .iter()
                    .filter(|record| record.sequence > place)
                    .take(limit as usize)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
    }
}

/// What a [`RecordingSyslog`] was asked to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogSent {
    /// `host:port`.
    pub address: String,
    /// The certificate authority it was given.
    pub certificate_authority: Option<String>,
    /// The frames, in order.
    pub frames: Vec<Vec<u8>>,
}

/// A syslog sender for tests: keeps every batch and answers each address
/// as it was told, taking them unless told otherwise. Its check follows the
/// rules of [`crate::testing::FakeDestinations`] for the host.
#[derive(Debug, Clone, Default)]
pub struct RecordingSyslog {
    sent: Arc<Mutex<Vec<SyslogSent>>>,
    failing: Arc<Mutex<BTreeMap<String, &'static str>>>,
}

impl RecordingSyslog {
    /// From now on, fail every batch to `address` with this error code of
    /// the outbound client, or take them again with `None`.
    pub fn fail(&self, address: &str, code: Option<&'static str>) {
        let mut failing = locked(&self.failing);
        match code {
            Some(code) => failing.insert(address.to_owned(), code),
            None => failing.remove(address),
        };
    }

    /// Every batch sent so far, oldest first, those that failed included.
    #[must_use]
    pub fn sent(&self) -> Vec<SyslogSent> {
        locked(&self.sent).clone()
    }
}

#[async_trait::async_trait]
impl SyslogSender for RecordingSyslog {
    async fn check(
        &self,
        address: &str,
        _certificate_authority: Option<&str>,
    ) -> Result<(), DomainError> {
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        hodor_kernel::DestinationCheck::check(
            &crate::testing::FakeDestinations,
            &format!("https://{host}/"),
        )
        .await
    }

    async fn send(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
        frames: &[Vec<u8>],
        _time_limit: std::time::Duration,
    ) -> Result<(), DomainError> {
        locked(&self.sent).push(SyslogSent {
            address: address.to_owned(),
            certificate_authority: certificate_authority.map(str::to_owned),
            frames: frames.to_vec(),
        });
        let failing = locked(&self.failing).get(address).copied();
        match failing {
            Some(code) => Err(DomainError::new(
                ErrorKind::Unavailable,
                code,
                "the address did not answer",
            )),
            None => Ok(()),
        }
    }
}

/// The stores of alerts and streams under test.
#[derive(Clone)]
pub struct StreamPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The choices of alerts under test.
    pub alerts: &'a dyn AlertSettingsStore,
    /// The streams under test.
    pub streams: &'a dyn AuditStreamStore,
}

impl std::fmt::Debug for StreamPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamPorts").finish_non_exhaustive()
    }
}

/// A fixed, whole-second moment, so that stored timestamps compare equal
/// after a round trip through any storage.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

fn at(seconds: i64) -> Timestamp {
    MOMENT + Duration::seconds(seconds)
}

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

/// A valid syslog stream to `address`, placed after `place`.
///
/// # Panics
///
/// Never: the stream is valid.
#[must_use]
pub fn syslog_stream(address: &str, place: u64) -> AuditStream {
    AuditStream::create(
        "syslog",
        address,
        Some("A receiver".to_owned()),
        None,
        place,
        MOMENT,
    )
    .expect("valid stream")
}

/// A secret of `stream` made at `created`, sealed as `bytes`.
#[must_use]
pub fn stream_secret(stream: AuditStreamId, created: Timestamp, bytes: &[u8]) -> AuditStreamSecret {
    AuditStreamSecret {
        id: AuditStreamSecretId::generate(),
        audit_stream_id: stream,
        sealed: SealedSecret::from_stored(bytes.to_vec()),
        created_at: created,
        expires_at: None,
    }
}

macro_rules! in_tenant {
    ($ports:expr, $tenant:expr, |$uow:ident| $body:expr) => {{
        let mut unit = $ports.units_of_work.begin($tenant).await.expect("begin");
        let result: Result<_, DomainError> = async {
            let $uow: &mut dyn UnitOfWork = unit.as_mut();
            $body
        }
        .await;
        if result.is_ok() {
            unit.commit().await.expect("commit");
        }
        result
    }};
}

/// Runs every rule a store of alerts and streams must obey.
///
/// # Panics
///
/// Panics if the implementation breaks a rule.
pub async fn run_stream_contract(ports: StreamPorts<'_>) {
    alert_settings_come_back_as_saved_and_only_in_their_tenant(&ports).await;
    a_stream_comes_back_as_it_was_after_every_change_and_only_in_its_tenant(&ports).await;
    streams_are_listed_oldest_first_and_counted(&ports).await;
    a_streams_secrets_are_kept_newest_first_ended_and_removed_with_it(&ports).await;
}

async fn alert_settings_come_back_as_saved_and_only_in_their_tenant(ports: &StreamPorts<'_>) {
    let (owner, other) = (tenant(), tenant());
    let store = ports.alerts;
    let none = in_tenant!(ports, &owner, |uow| store.get(uow).await).expect("get");
    assert_eq!(none, None);

    let mut settings = AlertSettings::default();
    settings
        .replace(&["security@acme.example"], &["key_revoked"], at(1))
        .expect("valid");
    let saved = settings.clone();
    in_tenant!(ports, &owner, |uow| store.save(uow, &saved).await).expect("save");
    let read = in_tenant!(ports, &owner, |uow| store.lock(uow).await).expect("lock");
    let mut expected = settings.clone();
    expected.version = 1;
    assert_eq!(read, Some(expected.clone()));

    // Saved again, it is replaced and its version moves on.
    let mut again = expected;
    again
        .replace(&[] as &[&str], &[] as &[&str], at(2))
        .expect("valid");
    let saved = again.clone();
    in_tenant!(ports, &owner, |uow| store.save(uow, &saved).await).expect("save again");
    let read = in_tenant!(ports, &owner, |uow| store.get(uow).await).expect("get");
    assert_eq!(read.as_ref().map(|settings| settings.version), Some(2));
    assert_eq!(
        read.map(|settings| settings.security_contacts),
        Some(Vec::new())
    );

    let elsewhere = in_tenant!(ports, &other, |uow| store.get(uow).await).expect("get");
    assert_eq!(elsewhere, None, "another tenant reads nothing");
}

async fn a_stream_comes_back_as_it_was_after_every_change_and_only_in_its_tenant(
    ports: &StreamPorts<'_>,
) {
    let (owner, other) = (tenant(), tenant());
    let store = ports.streams;
    let stream = AuditStream::create(
        "syslog",
        "siem.example.com:6514",
        Some("Our system".to_owned()),
        Some("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_owned()),
        42,
        MOMENT,
    )
    .expect("valid");
    let id = stream.id();
    let inserted = stream.clone();
    in_tenant!(ports, &owner, |uow| store.insert(uow, &inserted).await).expect("insert");
    let read = in_tenant!(ports, &owner, |uow| store.get(uow, id).await).expect("get");
    assert_eq!(read, Some(stream.clone()));

    // Every field a sender changes comes back as it was stored.
    let retry = RetryPolicy::new(1, Duration::seconds(30)).expect("policy");
    let mut changed = stream.clone();
    changed.lease(at(70));
    changed.record_failure(at(10), "the receiver closed the connection", &retry);
    let failing = changed.clone();
    in_tenant!(ports, &owner, |uow| store.update(uow, &failing).await).expect("update");
    let read = in_tenant!(ports, &owner, |uow| store.lock(uow, id).await)
        .expect("lock")
        .expect("stored");
    let mut expected = changed.snapshot().clone();
    expected.version = 1;
    assert_eq!(read.snapshot(), &expected);

    let mut delivered = read.clone();
    delivered.lease(at(100));
    let leased = delivered.clone();
    in_tenant!(ports, &owner, |uow| store.update(uow, &leased).await).expect("lease");
    delivered.record_delivered(at(20), 4_000_000_000);
    let recovered = delivered.clone();
    in_tenant!(ports, &owner, |uow| store.update(uow, &recovered).await).expect("deliver");
    let read = in_tenant!(ports, &owner, |uow| store.take(uow, id).await)
        .expect("take")
        .expect("stored");
    assert_eq!(read.place(), 4_000_000_000);
    assert_eq!(read.snapshot().last_delivered_at, Some(at(20)));
    assert_eq!(read.snapshot().failing_since, None);
    assert_eq!(read.snapshot().version, 3);

    // Another tenant finds, changes and removes nothing.
    let seen = in_tenant!(ports, &other, |uow| store.get(uow, id).await).expect("get");
    assert_eq!(seen, None);
    let error =
        in_tenant!(ports, &other, |uow| store.update(uow, &stream).await).expect_err("refused");
    assert_eq!(error.code(), "webhooks.audit_stream_not_found");
    let removed = in_tenant!(ports, &other, |uow| store.remove(uow, id).await).expect("remove");
    assert!(!removed);
    let removed = in_tenant!(ports, &owner, |uow| store.remove(uow, id).await).expect("remove");
    assert!(removed);
    let gone = in_tenant!(ports, &owner, |uow| store.get(uow, id).await).expect("get");
    assert_eq!(gone, None);
}

async fn streams_are_listed_oldest_first_and_counted(ports: &StreamPorts<'_>) {
    let owner = tenant();
    let store = ports.streams;
    let mut made = Vec::new();
    for number in 0..3 {
        let mut stream = syslog_stream(&format!("siem{number}.example.com:6514"), 0);
        let mut state = stream.snapshot().clone();
        state.created_at = at(100 - number);
        stream = AuditStream::from_snapshot(state);
        let inserted = stream.clone();
        in_tenant!(ports, &owner, |uow| store.insert(uow, &inserted).await).expect("insert");
        made.push(stream.id());
    }
    let elsewhere = syslog_stream("elsewhere.example.com:6514", 0);
    in_tenant!(ports, &tenant(), |uow| store.insert(uow, &elsewhere).await).expect("insert");
    let (count, listed) = in_tenant!(ports, &owner, |uow| {
        Ok((store.count(uow).await?, store.list(uow).await?))
    })
    .expect("list");
    assert_eq!(count, 3);
    let listed: Vec<AuditStreamId> = listed.iter().map(AuditStream::id).collect();
    made.reverse();
    assert_eq!(listed, made, "the oldest first");
}

async fn a_streams_secrets_are_kept_newest_first_ended_and_removed_with_it(
    ports: &StreamPorts<'_>,
) {
    let (owner, other) = (tenant(), tenant());
    let store = ports.streams;
    let stream = AuditStream::create(
        "json_lines",
        "https://siem.example.com/hodor",
        None,
        None,
        0,
        MOMENT,
    )
    .expect("valid");
    let id = stream.id();
    in_tenant!(ports, &owner, |uow| store.insert(uow, &stream).await).expect("insert");
    let older = stream_secret(id, at(1), b"first");
    let newer = stream_secret(id, at(2), b"second");
    for secret in [&older, &newer] {
        in_tenant!(ports, &owner, |uow| store.add_secret(uow, secret).await).expect("add");
    }
    let error = in_tenant!(ports, &other, |uow| store
        .add_secret(uow, &stream_secret(id, at(3), b"x"))
        .await)
    .expect_err("another tenant's stream");
    assert_eq!(error.code(), "webhooks.audit_stream_not_found");

    let secrets = in_tenant!(ports, &owner, |uow| store.secrets(uow, id).await).expect("read");
    assert_eq!(secrets, [newer.clone(), older.clone()]);
    let none = in_tenant!(ports, &other, |uow| store.secrets(uow, id).await).expect("read");
    assert!(none.is_empty());

    in_tenant!(ports, &owner, |uow| store
        .end_secret(uow, older.id, at(5))
        .await)
    .expect("end");
    let removed = in_tenant!(ports, &owner, |uow| store
        .remove_ended_secrets(uow, id, at(5))
        .await)
    .expect("remove ended");
    assert_eq!(removed, 1);
    let secrets = in_tenant!(ports, &owner, |uow| store.secrets(uow, id).await).expect("read");
    assert_eq!(secrets, [newer]);

    in_tenant!(ports, &owner, |uow| store.remove(uow, id).await).expect("remove");
    let secrets = in_tenant!(ports, &owner, |uow| store.secrets(uow, id).await).expect("read");
    assert!(secrets.is_empty(), "removed with the stream");
}
