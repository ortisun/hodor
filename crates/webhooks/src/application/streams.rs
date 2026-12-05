//! Audit streams: the use cases administrators call, and the worker's
//! sending of what streams hold.
//!
//! A batch is sent in three steps, and no transaction is open while a
//! receiver answers: a short one leases the stream and reads the records
//! after its place, the batch is sent, another short one records the new
//! place or the failure. See `docs/architecture/contexts/webhooks.md`,
//! "Audit streams".

use crate::application::ports::{
    AuditStreamStore, DueAuditStreams, HmacSha256, StreamRecords, SyslogSender,
};
use crate::application::service::SecretInForce;
use crate::domain::delivery::RetryPolicy;
use crate::domain::event::WebhookEvent;
use crate::domain::secret::{SECRET_BYTES, SIGNING_SECRET_PURPOSE, overlap, rotation, written};
use crate::domain::signature::{signature_header, signed_content};
use crate::domain::stream::{
    AuditStream, AuditStreamId, AuditStreamSecret, AuditStreamSecretId, MAX_AUDIT_STREAMS,
    StreamFormat, StreamRecord, StreamStatus, batch_id, json_lines_batch, json_lines_body,
    syslog_frame,
};
use hodor_kernel::{
    Caller, Clock, DestinationCheck, DomainError, ErrorKind, EventEnvelope, EventMetadata,
    HttpClient, HttpRequest, RandomSource, Secret, SecretBox, TenantContext, Timestamp, UnitOfWork,
    UnitOfWorkFactory, to_the_microsecond,
};
use std::sync::Arc;
use std::time::Duration;

/// What an administrator gives to make a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateAuditStream {
    /// `syslog` or `json_lines`.
    pub format: String,
    /// `host:port` for syslog, an HTTPS address for JSON lines.
    pub address: String,
    /// What the administrator writes about it.
    pub description: Option<String>,
    /// For syslog, the only roots its receiver's certificate is checked
    /// against, in PEM.
    pub certificate_authority: Option<String>,
}

/// A stream, with the secrets that sign for it now, newest first; none for
/// syslog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditStreamDetails {
    /// The stream.
    pub stream: AuditStream,
    /// Its secrets in force.
    pub secrets: Vec<SecretInForce>,
}

fn stream_not_found() -> DomainError {
    DomainError::not_found(
        "webhooks.audit_stream_not_found",
        "there is no such audit stream",
    )
}

fn not_configured() -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "webhooks.not_configured",
        "this installation is not set up to keep the secrets of streams of JSON lines",
    )
}

/// Turns what an address check says into what an administrator is told.
/// The message never repeats what the name resolved to.
fn refused_address(error: DomainError) -> DomainError {
    match error.code() {
        "http.url_invalid" => DomainError::invalid(
            "webhooks.audit_stream_address_invalid",
            "the stream's address cannot be called",
        ),
        "http.destination_forbidden" => DomainError::invalid(
            "webhooks.audit_stream_address_forbidden",
            "the address leads somewhere Hodor may not call: it must be public",
        ),
        "http.unreachable" => DomainError::invalid(
            "webhooks.audit_stream_address_unresolvable",
            "the address's name does not resolve to any address",
        ),
        _ => error,
    }
}

/// The use cases of administrators on audit streams.
#[derive(Clone)]
pub struct AuditStreamService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    streams: Arc<dyn AuditStreamStore>,
    records: Arc<dyn StreamRecords>,
    secrets: Option<Arc<dyn SecretBox>>,
    destinations: Arc<dyn DestinationCheck>,
    syslog: Arc<dyn SyslogSender>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AuditStreamService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditStreamService").finish_non_exhaustive()
    }
}

/// The ports of [`AuditStreamService`].
#[derive(Clone)]
pub struct AuditStreamPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The streams and their secrets.
    pub streams: Arc<dyn AuditStreamStore>,
    /// The chain head a new stream starts after.
    pub records: Arc<dyn StreamRecords>,
    /// Seals the secrets of streams of JSON lines; `None` when the
    /// installation has no keys, and such streams cannot be made.
    pub secrets: Option<Arc<dyn SecretBox>>,
    /// Checks the address of a stream of JSON lines.
    pub destinations: Arc<dyn DestinationCheck>,
    /// Checks the address of a syslog stream.
    pub syslog: Arc<dyn SyslogSender>,
    /// Draws secrets.
    pub random: Arc<dyn RandomSource>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AuditStreamPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditStreamPorts").finish_non_exhaustive()
    }
}

fn record(
    uow: &mut dyn UnitOfWork,
    clock: &dyn Clock,
    caller: Caller,
    event: &WebhookEvent,
) -> Result<(), DomainError> {
    let metadata = EventMetadata::new(
        uow.tenant().tenant_id(),
        caller.actor,
        caller.correlation_id,
        clock,
    );
    uow.record_event(EventEnvelope::new(metadata, event)?);
    Ok(())
}

impl AuditStreamService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(ports: AuditStreamPorts) -> Self {
        Self {
            units_of_work: ports.units_of_work,
            streams: ports.streams,
            records: ports.records,
            secrets: ports.secrets,
            destinations: ports.destinations,
            syslog: ports.syslog,
            random: ports.random,
            clock: ports.clock,
        }
    }

    /// Makes a secret for a stream and seals it. Answers it sealed, for
    /// storage, and written, to be shown once.
    async fn new_secret(
        &self,
        tenant: &TenantContext,
        stream: AuditStreamId,
        now: Timestamp,
    ) -> Result<(AuditStreamSecret, Secret<String>), DomainError> {
        let secrets = self.secrets.as_ref().ok_or_else(not_configured)?;
        let mut drawn = vec![0_u8; SECRET_BYTES];
        self.random.fill(&mut drawn);
        // Moved, not copied: the secret's bytes are zeroized when it drops.
        let bytes = Secret::new(drawn);
        let sealed = secrets.seal(tenant, SIGNING_SECRET_PURPOSE, &bytes).await?;
        Ok((
            AuditStreamSecret {
                id: AuditStreamSecretId::generate(),
                audit_stream_id: stream,
                sealed,
                created_at: now,
                expires_at: None,
            },
            written(bytes.expose()),
        ))
    }

    async fn details(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStream,
    ) -> Result<AuditStreamDetails, DomainError> {
        let now = to_the_microsecond(self.clock.now());
        let secrets = self
            .streams
            .secrets(uow, stream.id())
            .await?
            .into_iter()
            .filter(|secret| secret.is_in_force(now))
            .map(|secret| SecretInForce {
                created_at: secret.created_at,
                expires_at: secret.expires_at,
            })
            .collect();
        Ok(AuditStreamDetails { stream, secrets })
    }

    /// Makes a stream, placed at the tenant's chain head. Its format, its
    /// address and its certificate authority are checked before anything
    /// is stored. Answers the stream and, for JSON lines, its secret, which
    /// is never shown again.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_format_unknown`,
    /// `webhooks.audit_stream_address_invalid`,
    /// `webhooks.audit_stream_address_forbidden`,
    /// `webhooks.audit_stream_address_unresolvable`,
    /// `webhooks.audit_stream_certificate_authority_invalid`,
    /// `webhooks.description_invalid`, `webhooks.not_configured` for JSON
    /// lines without keys, or `webhooks.too_many_audit_streams` for a
    /// tenant that has 5 already.
    pub async fn create(
        &self,
        tenant: &TenantContext,
        command: CreateAuditStream,
        caller: Caller,
    ) -> Result<(AuditStreamDetails, Option<Secret<String>>), DomainError> {
        let now = to_the_microsecond(self.clock.now());
        let mut stream = AuditStream::create(
            &command.format,
            &command.address,
            command.description,
            command.certificate_authority,
            0,
            now,
        )?;
        match stream.format() {
            StreamFormat::Syslog => self
                .syslog
                .check(
                    stream.address(),
                    stream.snapshot().certificate_authority.as_deref(),
                )
                .await
                .map_err(refused_address)?,
            StreamFormat::JsonLines => self
                .destinations
                .check(stream.address())
                .await
                .map_err(refused_address)?,
        }
        let secret = match stream.format() {
            StreamFormat::JsonLines => Some(self.new_secret(tenant, stream.id(), now).await?),
            StreamFormat::Syslog => None,
        };

        let mut uow = self.units_of_work.begin(tenant).await?;
        if self.streams.count(uow.as_mut()).await? >= MAX_AUDIT_STREAMS {
            return Err(DomainError::conflict(
                "webhooks.too_many_audit_streams",
                "a tenant has at most 5 audit streams",
            ));
        }
        let head = self.records.head(uow.as_mut()).await?;
        stream.start_after(head);
        self.streams.insert(uow.as_mut(), &stream).await?;
        let shown = match secret {
            Some((sealed, shown)) => {
                self.streams.add_secret(uow.as_mut(), &sealed).await?;
                Some(shown)
            }
            None => None,
        };
        record(
            uow.as_mut(),
            self.clock.as_ref(),
            caller,
            &WebhookEvent::AuditStreamCreated {
                audit_stream_id: stream.id(),
                format: stream.format().as_str(),
                place: head,
            },
        )?;
        let details = self.details(uow.as_mut(), stream).await?;
        uow.commit().await?;
        Ok((details, shown))
    }

    /// Every stream of the tenant, the oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<AuditStreamDetails>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let streams = self.streams.list(uow.as_mut()).await?;
        let mut listed = Vec::with_capacity(streams.len());
        for stream in streams {
            listed.push(self.details(uow.as_mut(), stream).await?);
        }
        Ok(listed)
    }

    /// The failing streams of the tenant, for the security posture.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn failing(&self, tenant: &TenantContext) -> Result<Vec<AuditStream>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        Ok(self
            .streams
            .list(uow.as_mut())
            .await?
            .into_iter()
            .filter(|stream| stream.snapshot().status == StreamStatus::Failing)
            .collect())
    }

    /// Reads a stream of the tenant.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        id: AuditStreamId,
    ) -> Result<AuditStreamDetails, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let stream = self
            .streams
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(stream_not_found)?;
        self.details(uow.as_mut(), stream).await
    }

    /// Removes a stream with its secrets.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_not_found`.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        id: AuditStreamId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        if !self.streams.remove(uow.as_mut(), id).await? {
            return Err(stream_not_found());
        }
        record(
            uow.as_mut(),
            self.clock.as_ref(),
            caller,
            &WebhookEvent::AuditStreamRemoved {
                audit_stream_id: id,
            },
        )?;
        uow.commit().await
    }

    /// Gives a stream of JSON lines a new secret. The secret it replaces
    /// keeps signing for `overlap_hours`, 24 unless given. Answers the new
    /// secret, which is never shown again.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_not_found`,
    /// `webhooks.audit_stream_without_secret` for a syslog stream,
    /// `webhooks.overlap_invalid` or `webhooks.not_configured`.
    pub async fn rotate_secret(
        &self,
        tenant: &TenantContext,
        id: AuditStreamId,
        overlap_hours: Option<u32>,
        caller: Caller,
    ) -> Result<(AuditStreamDetails, Secret<String>), DomainError> {
        let overlap = overlap(overlap_hours)?;
        let now = to_the_microsecond(self.clock.now());
        let mut uow = self.units_of_work.begin(tenant).await?;
        // Two rotations of one stream happen one after the other.
        let stream = self
            .streams
            .lock(uow.as_mut(), id)
            .await?
            .ok_or_else(stream_not_found)?;
        if stream.format() != StreamFormat::JsonLines {
            return Err(DomainError::conflict(
                "webhooks.audit_stream_without_secret",
                "a syslog stream has no secret: TLS proves its receiver",
            ));
        }
        let (secret, shown) = self.new_secret(tenant, id, now).await?;
        let existing = self.streams.secrets(uow.as_mut(), id).await?;
        let ends = rotation(&existing, now, overlap);
        for (ending, at) in &ends {
            self.streams.end_secret(uow.as_mut(), *ending, *at).await?;
        }
        self.streams
            .remove_ended_secrets(uow.as_mut(), id, now)
            .await?;
        self.streams.add_secret(uow.as_mut(), &secret).await?;
        record(
            uow.as_mut(),
            self.clock.as_ref(),
            caller,
            &WebhookEvent::AuditStreamSecretRotated {
                audit_stream_id: id,
                previous_expires_at: ends.first().map(|(_, at)| *at).filter(|at| *at > now),
            },
        )?;
        let details = self.details(uow.as_mut(), stream).await?;
        uow.commit().await?;
        Ok((details, shown))
    }

    /// Makes a stream due at once, whatever its status.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_not_found`.
    pub async fn retry(
        &self,
        tenant: &TenantContext,
        id: AuditStreamId,
        caller: Caller,
    ) -> Result<AuditStreamDetails, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut stream = self
            .streams
            .lock(uow.as_mut(), id)
            .await?
            .ok_or_else(stream_not_found)?;
        let event = stream.retry_now(to_the_microsecond(self.clock.now()));
        self.streams.update(uow.as_mut(), &stream).await?;
        record(uow.as_mut(), self.clock.as_ref(), caller, &event)?;
        let details = self.details(uow.as_mut(), stream).await?;
        uow.commit().await?;
        Ok(details)
    }
}

/// How streams are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSettings {
    /// Failed attempts in a row before a stream is failing, and the waits
    /// between them.
    pub retry: RetryPolicy,
    /// The longest one attempt may take.
    pub time_limit: Duration,
    /// The most records one batch carries.
    pub batch_size: u32,
}

impl StreamSettings {
    /// How much longer than an attempt's time limit a lease lasts.
    pub const LEASE_MARGIN: Duration = Duration::from_secs(60);

    /// The most records a batch may be set to carry.
    pub const MAX_BATCH_SIZE: u32 = 1000;
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self {
            retry: RetryPolicy::DEFAULT,
            time_limit: Duration::from_secs(10),
            batch_size: 100,
        }
    }
}

/// A stream leased to this worker, with the batch it sends.
#[derive(Debug, Clone)]
pub struct StreamLease {
    tenant: TenantContext,
    stream: AuditStreamId,
    format: StreamFormat,
    address: String,
    certificate_authority: Option<String>,
    place: u64,
    attempts: u32,
    records: Vec<StreamRecord>,
    secrets: Vec<AuditStreamSecret>,
}

impl StreamLease {
    /// The stream leased.
    #[must_use]
    pub const fn stream(&self) -> AuditStreamId {
        self.stream
    }

    /// The records of the batch, in order.
    #[must_use]
    pub fn records(&self) -> &[StreamRecord] {
        &self.records
    }
}

/// What one attempt of a stream did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamOutcome {
    /// The receiver took the batch.
    Delivered,
    /// It failed and will be tried again.
    Retrying,
    /// It failed, and the stream is failing.
    Failing,
    /// The stream was no longer as it was leased, or was removed.
    Skipped,
}

impl StreamOutcome {
    /// The outcome's name, in metrics and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Retrying => "retrying",
            Self::Failing => "failing",
            Self::Skipped => "skipped",
        }
    }
}

/// The ports of [`AuditStreamSender`].
#[derive(Clone)]
pub struct StreamSenderPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The streams and their secrets.
    pub streams: Arc<dyn AuditStreamStore>,
    /// The search for due streams across tenants.
    pub due: Arc<dyn DueAuditStreams>,
    /// The records after a stream's place.
    pub records: Arc<dyn StreamRecords>,
    /// Opens the secrets.
    pub secrets: Arc<dyn SecretBox>,
    /// The guarded outbound client, for JSON lines.
    pub http: Arc<dyn HttpClient>,
    /// Syslog over TLS.
    pub syslog: Arc<dyn SyslogSender>,
    /// Signs.
    pub hmac: Arc<dyn HmacSha256>,
    /// The time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for StreamSenderPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSenderPorts").finish_non_exhaustive()
    }
}

/// Leases streams that are due and sends their next batch.
#[derive(Clone)]
pub struct AuditStreamSender {
    ports: StreamSenderPorts,
    settings: StreamSettings,
}

impl std::fmt::Debug for AuditStreamSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditStreamSender")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// What an error says about an attempt, without the address.
fn reason(error: &DomainError) -> String {
    format!("{}: {}", error.code(), error.message())
}

impl AuditStreamSender {
    /// Wires the use case to its ports.
    #[must_use]
    pub const fn new(ports: StreamSenderPorts, settings: StreamSettings) -> Self {
        Self { ports, settings }
    }

    /// How streams are sent.
    #[must_use]
    pub const fn settings(&self) -> &StreamSettings {
        &self.settings
    }

    fn lease_length(&self) -> time::Duration {
        let length = self.settings.time_limit + StreamSettings::LEASE_MARGIN;
        time::Duration::try_from(length).unwrap_or(time::Duration::hours(1))
    }

    /// Leases up to `limit` streams that are due, across tenants, each with
    /// the batch it sends next. A stream another worker holds, or with
    /// nothing after its place, is left for later.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn lease_due(&self, limit: u32) -> Result<Vec<StreamLease>, DomainError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now = to_the_microsecond(self.ports.clock.now());
        let candidates = self.ports.due.due(now, limit.saturating_mul(2)).await?;
        let mut leases = Vec::new();
        for (tenant_id, stream) in candidates {
            if leases.len() >= limit as usize {
                break;
            }
            // The worker's job loader is one of the places allowed to
            // establish a tenant context: the tenant comes from the stored
            // stream, not from any request.
            let tenant = TenantContext::assume(tenant_id);
            if let Some(lease) = self.lease_one(&tenant, stream, now).await? {
                leases.push(lease);
            }
        }
        Ok(leases)
    }

    async fn lease_one(
        &self,
        tenant: &TenantContext,
        id: AuditStreamId,
        now: Timestamp,
    ) -> Result<Option<StreamLease>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let Some(mut stream) = self.ports.streams.take(uow.as_mut(), id).await? else {
            return Ok(None);
        };
        if !stream.is_due(now) {
            return Ok(None);
        }
        let mut records = self
            .ports
            .records
            .after(uow.as_mut(), stream.place(), self.settings.batch_size)
            .await?;
        if records.is_empty() {
            return Ok(None);
        }
        let secrets = match stream.format() {
            StreamFormat::JsonLines => {
                let taken = json_lines_batch(&records).len();
                records.truncate(taken);
                self.ports
                    .streams
                    .secrets(uow.as_mut(), id)
                    .await?
                    .into_iter()
                    .filter(|secret| secret.is_in_force(now))
                    .collect()
            }
            StreamFormat::Syslog => Vec::new(),
        };
        stream.lease(now + self.lease_length());
        self.ports.streams.update(uow.as_mut(), &stream).await?;
        uow.commit().await?;
        let state = stream.snapshot();
        Ok(Some(StreamLease {
            tenant: tenant.clone(),
            stream: id,
            format: state.format,
            address: state.address.clone(),
            certificate_authority: state.certificate_authority.clone(),
            place: state.place,
            attempts: state.attempts,
            records,
            secrets,
        }))
    }

    /// Sends the batch of a lease, and records the stream's new place or
    /// the failure.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. A receiver that refuses, does not
    /// answer, or may not be called is not an error here: it is a failed
    /// attempt.
    pub async fn send(&self, lease: StreamLease) -> Result<StreamOutcome, DomainError> {
        let attempt = self.attempt(&lease).await;
        let now = to_the_microsecond(self.ports.clock.now());

        let mut uow = self.ports.units_of_work.begin(&lease.tenant).await?;
        let Some(mut stream) = self.ports.streams.lock(uow.as_mut(), lease.stream).await? else {
            return Ok(StreamOutcome::Skipped);
        };
        if !stream.is_as_leased(lease.place, lease.attempts) {
            return Ok(StreamOutcome::Skipped);
        }
        let (outcome, event) = match attempt {
            Ok(()) => {
                let last = lease
                    .records
                    .last()
                    .map_or(lease.place, |record| record.sequence);
                (StreamOutcome::Delivered, stream.record_delivered(now, last))
            }
            Err(why) => {
                let event = stream.record_failure(now, &why, &self.settings.retry);
                let outcome = if stream.snapshot().status == StreamStatus::Failing {
                    StreamOutcome::Failing
                } else {
                    StreamOutcome::Retrying
                };
                (outcome, event)
            }
        };
        self.ports.streams.update(uow.as_mut(), &stream).await?;
        if let Some(event) = event {
            record(
                uow.as_mut(),
                self.ports.clock.as_ref(),
                Caller::system(),
                &event,
            )?;
        }
        uow.commit().await?;
        Ok(outcome)
    }

    /// Sends the batch; answers why it failed, without the address.
    async fn attempt(&self, lease: &StreamLease) -> Result<(), String> {
        match lease.format {
            StreamFormat::Syslog => {
                let tenant = lease.tenant.tenant_id();
                let frames: Vec<Vec<u8>> = lease
                    .records
                    .iter()
                    .map(|record| syslog_frame(tenant, record))
                    .collect();
                self.ports
                    .syslog
                    .send(
                        &lease.address,
                        lease.certificate_authority.as_deref(),
                        &frames,
                        self.settings.time_limit,
                    )
                    .await
                    .map_err(|error| reason(&error))
            }
            StreamFormat::JsonLines => {
                let request = self.request(lease).await.map_err(|error| reason(&error))?;
                match self.ports.http.send(request).await {
                    Ok(response) if response.is_success() => Ok(()),
                    Ok(response) => Err(format!("the receiver answered {}", response.status)),
                    Err(error) => Err(reason(&error)),
                }
            }
        }
    }

    /// The signed request of a batch of JSON lines. A secret that does not
    /// open fails the attempt, as a receiver that does not answer would.
    async fn request(&self, lease: &StreamLease) -> Result<HttpRequest, DomainError> {
        let webhook_id = batch_id(lease.stream, &lease.records);
        let timestamp = self.ports.clock.now().unix_timestamp();
        let body = json_lines_body(&lease.records);
        let content = signed_content(&webhook_id, timestamp, &body);
        let mut signatures = Vec::with_capacity(lease.secrets.len());
        for secret in &lease.secrets {
            let key = self
                .ports
                .secrets
                .open(&lease.tenant, SIGNING_SECRET_PURPOSE, &secret.sealed)
                .await?;
            signatures.push(self.ports.hmac.mac(key.expose(), &content));
        }
        if signatures.is_empty() {
            return Err(DomainError::internal(
                "webhooks.no_secret",
                "the stream has no secret to sign with",
            ));
        }
        Ok(HttpRequest::post(
            lease.address.clone(),
            "application/x-ndjson",
            body.into_bytes(),
        )
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", timestamp.to_string())
        .header("webhook-signature", signature_header(&signatures))
        .within(self.settings.time_limit))
    }
}
