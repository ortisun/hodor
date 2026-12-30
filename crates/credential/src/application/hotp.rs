//! HOTP tokens: the port and the use cases.

use crate::application::totp::HmacSha1;
use crate::domain::hotp::{
    Hotp, HotpDigits, HotpEnrollment, HotpEvent, HotpId, LONGEST_IMPORTED_SECRET, SEALING_PURPOSE,
    SECRET_BYTES, SHORTEST_IMPORTED_SECRET, code_from_mac, first_match, first_pair, parse_code,
};
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, RandomSource, Secret, SecretBox,
    TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

/// The code an HOTP token shows for `counter` with `secret`, as six or
/// eight digits. What the token computes; used to check codes and by tests
/// that play the part of the token.
#[must_use]
pub fn hotp_code(mac: &dyn HmacSha1, secret: &[u8], counter: u64, digits: HotpDigits) -> String {
    let code = code_of_counter(mac, secret, counter, digits);
    format!("{code:0width$}", width = usize::from(digits.count()))
}

fn code_of_counter(mac: &dyn HmacSha1, secret: &[u8], counter: u64, digits: HotpDigits) -> u32 {
    code_from_mac(&mac.mac(secret, &counter.to_be_bytes()), digits)
}

/// Stores HOTP tokens. Every method works inside the tenant the unit of
/// work is bound to.
#[async_trait::async_trait]
pub trait HotpStore: Send + Sync {
    /// Loads the user's token in use, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn active(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Option<Hotp>, DomainError>;

    /// Loads the user's enrollment waiting to be confirmed, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn pending(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Option<Hotp>, DomainError>;

    /// Stores a new enrollment, in place of any earlier one of the same
    /// user still waiting to be confirmed.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn replace_pending(
        &self,
        uow: &mut dyn UnitOfWork,
        enrollment: &Hotp,
    ) -> Result<(), DomainError>;

    /// Puts a confirmed enrollment in use, removing the token the user had
    /// in use before.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with code `credential.hotp_enrollment_not_found`
    /// if the enrollment is no longer stored as pending.
    async fn activate(&self, uow: &mut dyn UnitOfWork, confirmed: &Hotp)
    -> Result<(), DomainError>;

    /// Puts an imported token in use, removing the token in use and any
    /// enrollment waiting.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn import(&self, uow: &mut dyn UnitOfWork, imported: &Hotp) -> Result<(), DomainError>;

    /// Moves the counter of a token in use to `to`, only if it is not
    /// already past `used`, the counter of the code accepted, and records
    /// `now` as its last use. Answers whether it did; of two calls with the
    /// same `used` at the same moment, one answers `true`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn advance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: HotpId,
        used: u64,
        to: u64,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// Removes the user's token in use and enrollment waiting to be
    /// confirmed. Answers whether there was a token in use.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(&self, uow: &mut dyn UnitOfWork, user_id: UserId) -> Result<bool, DomainError>;
}

/// The answer to a code, or to two codes in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotpCheck {
    /// The code is right and of a counter not passed yet; the counter now
    /// stands after it.
    Verified,
    /// Anything else. No reason is given, on purpose.
    Rejected,
}

/// The use cases of HOTP tokens. See
/// `docs/architecture/contexts/credential.md`, "HOTP tokens".
#[derive(Clone)]
pub struct HotpService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: Arc<dyn HotpStore>,
    secrets: Arc<dyn SecretBox>,
    mac: Arc<dyn HmacSha1>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for HotpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotpService").finish_non_exhaustive()
    }
}

fn enrollment_not_found() -> DomainError {
    DomainError::not_found(
        "credential.hotp_enrollment_not_found",
        "there is no enrollment of an HOTP token waiting to be confirmed; begin again",
    )
}

fn code_wrong() -> DomainError {
    DomainError::invalid(
        "credential.hotp_code_wrong",
        "that is not a code the HOTP token shows",
    )
}

/// The refusal of resynchronizing or removing when no token is in use.
#[must_use]
pub fn hotp_not_found() -> DomainError {
    DomainError::not_found("credential.hotp_not_found", "no HOTP token is in use")
}

impl HotpService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        store: Arc<dyn HotpStore>,
        secrets: Arc<dyn SecretBox>,
        mac: Arc<dyn HmacSha1>,
        random: Arc<dyn RandomSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            store,
            secrets,
            mac,
            random,
            clock,
        }
    }

    /// Begins enrolling a token for a user: makes a secret and keeps it,
    /// sealed, waiting to be confirmed, with the counter 0. The secret is
    /// returned once, with its `otpauth://hotp/` address naming `issuer`
    /// and `account`.
    ///
    /// # Errors
    ///
    /// Returns an error if the secret cannot be sealed or storage fails.
    pub async fn begin_enrollment(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        issuer: &str,
        account: &str,
    ) -> Result<HotpEnrollment, DomainError> {
        let mut secret = vec![0_u8; SECRET_BYTES];
        self.random.fill(&mut secret);
        let secret = Secret::new(secret);
        let sealed = self.secrets.seal(tenant, SEALING_PURPOSE, &secret).await?;
        let enrollment = Hotp::begin(user_id, sealed, self.clock.now());
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store
            .replace_pending(uow.as_mut(), &enrollment)
            .await?;
        uow.commit().await?;
        Ok(HotpEnrollment::new(
            enrollment.id(),
            secret.expose(),
            issuer,
            account,
        ))
    }

    /// Confirms an enrollment with a code the token shows, within the
    /// look-ahead window from the counter 0, and puts the token in use in
    /// place of the one the user had.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `credential.hotp_enrollment_not_found` when
    /// no enrollment waits or it waited too long, and `Invalid` with
    /// `credential.hotp_code_wrong` when the code is not right; the
    /// enrollment then still waits.
    pub async fn confirm_enrollment(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        code: &Secret<String>,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut enrollment = self
            .store
            .pending(uow.as_mut(), user_id)
            .await?
            .filter(|enrollment| enrollment.can_be_confirmed_at(now))
            .ok_or_else(enrollment_not_found)?;
        let Some(used) = self.matching_counter(tenant, &enrollment, code).await? else {
            return Err(code_wrong());
        };
        let event = enrollment.confirm(used, now);
        self.store.activate(uow.as_mut(), &enrollment).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await
    }

    /// Puts in use a token an operator imports, from its secret, the
    /// number of digits it shows and its current counter, in place of the
    /// token in use and any enrollment waiting.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `credential.hotp_secret_invalid` for a secret
    /// of fewer than 16 or more than 64 bytes, with
    /// `credential.hotp_counter_invalid` for a counter too large, and an
    /// error if the secret cannot be sealed or storage fails.
    pub async fn import(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        secret: &Secret<Vec<u8>>,
        digits: HotpDigits,
        counter: u64,
        caller: Caller,
    ) -> Result<(), DomainError> {
        if !(SHORTEST_IMPORTED_SECRET..=LONGEST_IMPORTED_SECRET).contains(&secret.expose().len()) {
            return Err(DomainError::invalid(
                "credential.hotp_secret_invalid",
                "the secret of an HOTP token is 16 to 64 bytes",
            ));
        }
        let sealed = self.secrets.seal(tenant, SEALING_PURPOSE, secret).await?;
        let (token, event) = Hotp::import(user_id, sealed, digits, counter, self.clock.now())?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.import(uow.as_mut(), &token).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await
    }

    /// Checks a code of the user's token in use, over the look-ahead
    /// window. A right code is accepted once: the counter moves past it in
    /// the same call, and never back.
    ///
    /// `None` stands for a sign-in whose identifier belongs to nobody; the
    /// answer is then `Rejected`, as for a user without a token.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or the stored secret does not
    /// open. A wrong code is not an error.
    pub async fn verify(
        &self,
        tenant: &TenantContext,
        user_id: Option<UserId>,
        code: &Secret<String>,
    ) -> Result<HotpCheck, DomainError> {
        let Some(user_id) = user_id else {
            return Ok(HotpCheck::Rejected);
        };
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(active) = self.store.active(uow.as_mut(), user_id).await? else {
            return Ok(HotpCheck::Rejected);
        };
        let Some(used) = self.matching_counter(tenant, &active, code).await? else {
            return Ok(HotpCheck::Rejected);
        };
        if !self
            .store
            .advance(uow.as_mut(), active.id(), used, used + 1, now)
            .await?
        {
            return Ok(HotpCheck::Rejected);
        }
        uow.commit().await?;
        Ok(HotpCheck::Verified)
    }

    /// Brings back a token pressed too often away from Hodor, with two
    /// codes it showed one after the other, looked for over the next
    /// thousand counters. Found at `i` and `i + 1`, the counter becomes
    /// `i + 2`, and `credential.hotp_resynchronized` is recorded with how
    /// many counters were passed over.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or the stored secret does not
    /// open. Codes that are not found are not an error.
    pub async fn resynchronize(
        &self,
        tenant: &TenantContext,
        user_id: Option<UserId>,
        code: &Secret<String>,
        next_code: &Secret<String>,
        caller: Caller,
    ) -> Result<HotpCheck, DomainError> {
        let Some(user_id) = user_id else {
            return Ok(HotpCheck::Rejected);
        };
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(active) = self.store.active(uow.as_mut(), user_id).await? else {
            return Ok(HotpCheck::Rejected);
        };
        let digits = active.snapshot().digits;
        let (Some(first), Some(second)) = (
            parse_code(code.expose(), digits),
            parse_code(next_code.expose(), digits),
        ) else {
            return Ok(HotpCheck::Rejected);
        };
        let codes = self
            .codes_over(tenant, &active, active.resynchronization_window())
            .await?;
        let Some(found) = first_pair(&codes, first, second) else {
            return Ok(HotpCheck::Rejected);
        };
        if !self
            .store
            .advance(uow.as_mut(), active.id(), found + 1, found + 2, now)
            .await?
        {
            return Ok(HotpCheck::Rejected);
        }
        let event = HotpEvent::Resynchronized {
            user_id,
            passed_over: found - active.snapshot().next_counter,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(HotpCheck::Verified)
    }

    /// Whether the user has a token in use.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn has_hotp(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        Ok(self.store.active(uow.as_mut(), user_id).await?.is_some())
    }

    /// Removes the user's token in use and any enrollment waiting to be
    /// confirmed. Answers whether there was a token in use.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn remove(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        caller: Caller,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let removed = self.store.remove(uow.as_mut(), user_id).await?;
        if removed {
            self.record(uow.as_mut(), caller, &HotpEvent::Removed { user_id })?;
        }
        uow.commit().await?;
        Ok(removed)
    }

    /// The counter of the code typed, if it is the code of one of the
    /// look-ahead window's counters.
    async fn matching_counter(
        &self,
        tenant: &TenantContext,
        token: &Hotp,
        code: &Secret<String>,
    ) -> Result<Option<u64>, DomainError> {
        let Some(typed) = parse_code(code.expose(), token.snapshot().digits) else {
            return Ok(None);
        };
        let codes = self.codes_over(tenant, token, token.look_ahead()).await?;
        Ok(first_match(&codes, typed))
    }

    /// The codes of a token over a range of counters, in order.
    async fn codes_over(
        &self,
        tenant: &TenantContext,
        token: &Hotp,
        counters: std::ops::Range<u64>,
    ) -> Result<Vec<(u64, u32)>, DomainError> {
        let secret = self
            .secrets
            .open(tenant, SEALING_PURPOSE, &token.snapshot().sealed_secret)
            .await?;
        let digits = token.snapshot().digits;
        Ok(counters
            .map(|counter| {
                (
                    counter,
                    code_of_counter(self.mac.as_ref(), secret.expose(), counter, digits),
                )
            })
            .collect())
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &HotpEvent,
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
