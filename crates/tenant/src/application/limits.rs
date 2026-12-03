//! Admitting a request of a limited endpoint: counting it against the
//! bounds in force, narrowest first.
//!
//! See `docs/architecture/contexts/tenant.md`, "Limits on requests", and
//! Decision 0105.

use crate::application::ports::TenantRepository;
use crate::domain::event::TenantEvent;
use crate::domain::limits::{
    Bound, LONGEST_COUNTED_CLIENT_ID, LimitedEndpoint, RequestLimitCeilings, Window,
};
use hodor_kernel::{
    Actor, Clock, CorrelationId, DomainError, EventEnvelope, EventMetadata, TenantContext,
    Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::sync::Arc;

/// One counter: a bound of a limited endpoint, for one key, in one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counter<'a> {
    /// The limited endpoint.
    pub endpoint: LimitedEndpoint,
    /// Which of its bounds.
    pub bound: Bound,
    /// The SHA-256 of the client's identifier or of the address; empty
    /// for the bound per tenant.
    pub key: &'a [u8],
    /// The window counted in.
    pub window: Window,
}

/// The one limiter port: counts requests in fixed windows, shared by
/// every server of an installation.
#[async_trait::async_trait]
pub trait RequestLimiter: Send + Sync {
    /// Adds one to the counter, made at zero if the window has none yet,
    /// and answers its count after adding, in the tenant of the unit of
    /// work.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &Counter<'_>,
    ) -> Result<u32, DomainError>;
}

/// A request of a limited endpoint, as far as it is counted: what it
/// names, before anything is checked.
#[derive(Clone, PartialEq, Eq)]
pub struct LimitedRequest<'a> {
    /// The limited endpoint.
    pub endpoint: LimitedEndpoint,
    /// The client's identifier as the request names it, if it names one.
    pub client_id: Option<&'a str>,
    /// The SHA-256 of the client's identifier.
    pub client_key: Option<[u8; 32]>,
    /// The SHA-256 of the address, or of the IPv6 network of 64 bits, the
    /// request came from, if it is known.
    pub address_key: Option<[u8; 32]>,
    /// The request, for the event a refusal records.
    pub correlation_id: CorrelationId,
}

impl std::fmt::Debug for LimitedRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LimitedRequest")
            .field("endpoint", &self.endpoint)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// One bound counted for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// Which bound.
    pub bound: Bound,
    /// The bound in force, in requests a minute.
    pub per_minute: u32,
    /// The requests counted in the window, this one included.
    pub count: u32,
}

impl Counted {
    /// How many more requests the bound takes in the window.
    #[must_use]
    pub const fn left(&self) -> u32 {
        self.per_minute.saturating_sub(self.count)
    }

    /// Whether the request is past the bound.
    #[must_use]
    pub const fn is_past(&self) -> bool {
        self.count > self.per_minute
    }
}

/// What came of counting a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// Each bound counted, narrowest first. When the request is refused,
    /// the last is the one that refused it.
    pub counted: Vec<Counted>,
    /// Seconds until the window ends, at least one.
    pub seconds_left: u32,
}

impl Admission {
    /// The bound that refused the request, if one did.
    #[must_use]
    pub fn refused_by(&self) -> Option<&Counted> {
        self.counted.last().filter(|counted| counted.is_past())
    }

    /// Whether the request may go on.
    #[must_use]
    pub fn admitted(&self) -> bool {
        self.refused_by().is_none()
    }

    /// The bound to report: the one that refused the request, or else the
    /// one with the fewest requests left, the narrowest of equals.
    #[must_use]
    pub fn tightest(&self) -> Option<&Counted> {
        self.refused_by()
            .or_else(|| self.counted.iter().min_by_key(|counted| counted.left()))
    }
}

/// The use case that admits requests of limited endpoints.
#[derive(Clone)]
pub struct RequestLimits {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tenants: Arc<dyn TenantRepository>,
    limiter: Arc<dyn RequestLimiter>,
    ceilings: RequestLimitCeilings,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RequestLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLimits")
            .field("ceilings", &self.ceilings)
            .finish_non_exhaustive()
    }
}

impl RequestLimits {
    /// Wires the use case to its ports and the installation's ceilings.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        tenants: Arc<dyn TenantRepository>,
        limiter: Arc<dyn RequestLimiter>,
        ceilings: RequestLimitCeilings,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            tenants,
            limiter,
            ceilings,
            clock,
        }
    }

    /// The installation's ceilings.
    #[must_use]
    pub const fn ceilings(&self) -> &RequestLimitCeilings {
        &self.ceilings
    }

    /// Counts a request against the bounds in force, narrowest first,
    /// stopping at the first bound it is past, so that the wider bounds
    /// do not count a request a narrower one refused. The request that
    /// takes a counter one past its bound records
    /// `tenant.request_limit_reached`, so each counter records it once a
    /// window at most.
    ///
    /// # Errors
    ///
    /// `NotFound` if the tenant does not exist, and an error if storage
    /// fails.
    pub async fn admit(
        &self,
        tenant: &TenantContext,
        request: &LimitedRequest<'_>,
    ) -> Result<Admission, DomainError> {
        let now = self.clock.now();
        let window = Window::containing(now);
        let mut uow = self.units_of_work.begin(tenant).await?;
        let policy = self
            .tenants
            .get(uow.as_mut())
            .await?
            .ok_or_else(|| DomainError::not_found("tenant.not_found", "the tenant does not exist"))?
            .snapshot()
            .settings
            .request_limits
            .clone();
        let client_key = request
            .client_id
            .filter(|client_id| client_id.len() <= LONGEST_COUNTED_CLIENT_ID)
            .and(request.client_key);
        let mut counted = Vec::with_capacity(Bound::NARROWEST_FIRST.len());
        for bound in Bound::NARROWEST_FIRST {
            let key: &[u8] = match bound {
                Bound::Address => match &request.address_key {
                    Some(key) => key,
                    None => continue,
                },
                Bound::Client => match &client_key {
                    Some(key) => key,
                    None => continue,
                },
                Bound::Tenant => &[],
            };
            let Some(per_minute) = policy.in_force(&self.ceilings, request.endpoint, bound) else {
                continue;
            };
            let counter = Counter {
                endpoint: request.endpoint,
                bound,
                key,
                window,
            };
            let count = self.limiter.count(uow.as_mut(), &counter).await?;
            let this = Counted {
                bound,
                per_minute,
                count,
            };
            counted.push(this);
            if this.is_past() {
                if count == per_minute.saturating_add(1) {
                    self.record_reached(uow.as_mut(), request, this, window.start, now)?;
                }
                break;
            }
        }
        uow.commit().await?;
        Ok(Admission {
            counted,
            seconds_left: window.seconds_left(now),
        })
    }

    fn record_reached(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &LimitedRequest<'_>,
        counted: Counted,
        window_started_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let event = TenantEvent::RequestLimitReached {
            endpoint: request.endpoint,
            bound: counted.bound,
            per_minute: counted.per_minute,
            window_started_at,
            client_id: (counted.bound == Bound::Client)
                .then(|| request.client_id.map(str::to_owned))
                .flatten(),
        };
        let mut metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            Actor::Anonymous,
            request.correlation_id,
            self.clock.as_ref(),
        );
        metadata.occurred_at = now;
        uow.record_event(EventEnvelope::new(metadata, &event)?);
        Ok(())
    }
}
