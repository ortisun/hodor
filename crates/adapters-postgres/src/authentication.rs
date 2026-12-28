//! PostgreSQL storage for the authentication context.
//!
//! See `docs/architecture/contexts/authentication.md`, "Storage".

use crate::uow::{connection, database_error};
use hodor_authentication::api::{
    AttemptCounter, AttemptStore, AttemptSubject, AuthTransaction, BegunEnrollment, EmailMethod,
    EmailSecretHash, EmailSignIn, EmailSignInSnapshot, EmailSignInStore, EmailUse, EnrollmentKind,
    TextMessageCode, TextMessageCodeHash, TextMessageCodeId, TextMessageCodeSnapshot,
    TextMessageCodeStore, TextMessagePurpose, TextMessageUse, TokenPurpose, TransactionId,
    TransactionSnapshot, TransactionStatus, TransactionStore, VerificationToken,
    VerificationTokenHash, VerificationTokenId, VerificationTokenSnapshot, VerificationTokenStore,
};
use hodor_credential::api::{TotpId, WebAuthnRegistrationId};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};
use hodor_session::api::{Assurance, ClientInfo, SessionId};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;

/// [`AttemptStore`] on `authentication.attempt_counter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAttemptStore;

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "authentication.stored_data_invalid",
        "the operation could not be completed",
    )
    .with_detail(what.to_owned())
}

fn stored(value: u32) -> Result<i32, DomainError> {
    i32::try_from(value).map_err(|_| corrupted("counter out of range"))
}

#[async_trait::async_trait]
impl AttemptStore for PgAttemptStore {
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
        now: Timestamp,
    ) -> Result<AttemptCounter, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let connection = connection(uow)?;
        // One statement creates the row if it is missing, locks it, and
        // returns it. The update that changes nothing is what takes the
        // lock when the row already exists; a second transaction asking
        // for the same subject waits here until this one ends.
        //
        // Doing this in two statements, an insert and then a locking
        // select, leaves a gap: a concurrent clear can delete the row in
        // between, and the select then finds nothing.
        let (failures, window_started_at, lockouts, locked_until): (
            i32,
            Timestamp,
            i32,
            Option<Timestamp>,
        ) = sqlx::query_as(
            "INSERT INTO authentication.attempt_counter AS counter
                     (tenant_id, subject_kind, subject_key, failures, window_started_at, lockouts)
                 VALUES ($1, $2, $3, 0, $4, 0)
                 ON CONFLICT (tenant_id, subject_kind, subject_key)
                 DO UPDATE SET failures = counter.failures
                 RETURNING failures, window_started_at, lockouts, locked_until",
        )
        .bind(tenant.as_uuid())
        .bind(subject.kind())
        .bind(subject.key().as_slice())
        .bind(now)
        .fetch_one(&mut *connection)
        .await
        .map_err(|e| database_error(&e))?;

        Ok(AttemptCounter::from_stored(
            *subject,
            u32::try_from(failures).map_err(|_| corrupted("negative failures"))?,
            window_started_at,
            u32::try_from(lockouts).map_err(|_| corrupted("negative lockouts"))?,
            locked_until,
        ))
    }

    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &AttemptCounter,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let subject = counter.subject();
        sqlx::query(
            "UPDATE authentication.attempt_counter
             SET failures = $4, window_started_at = $5, lockouts = $6, locked_until = $7
             WHERE tenant_id = $1 AND subject_kind = $2 AND subject_key = $3",
        )
        .bind(tenant.as_uuid())
        .bind(subject.kind())
        .bind(subject.key().as_slice())
        .bind(stored(counter.failures())?)
        .bind(counter.window_started_at())
        .bind(stored(counter.lockouts())?)
        .bind(counter.stored_locked_until())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn clear(
        &self,
        uow: &mut dyn UnitOfWork,
        subject: &AttemptSubject,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "DELETE FROM authentication.attempt_counter
             WHERE tenant_id = $1 AND subject_kind = $2 AND subject_key = $3",
        )
        .bind(tenant.as_uuid())
        .bind(subject.kind())
        .bind(subject.key().as_slice())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }
}

/// [`TransactionStore`] on `authentication.transaction`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTransactionStore;

/// The identifier of what an enrollment began, in the credential context.
fn enrollment_uuid(begun: BegunEnrollment) -> Uuid {
    match begun {
        BegunEnrollment::AuthenticatorApplication(id) => id.as_uuid(),
        BegunEnrollment::SecurityKey(id) | BegunEnrollment::Passkey(id) => id.as_uuid(),
    }
}

fn unsigned(value: i32, what: &str) -> Result<u32, DomainError> {
    u32::try_from(value).map_err(|_| corrupted(what))
}

fn bytes_32(value: Vec<u8>, what: &str) -> Result<[u8; 32], DomainError> {
    <[u8; 32]>::try_from(value).map_err(|_| corrupted(what))
}

fn to_transaction(row: &PgRow) -> Result<AuthTransaction, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    let flow_version: i32 = row.try_get("flow_version").map_err(get)?;
    let current_step: i32 = row.try_get("current_step").map_err(get)?;
    let candidate: Option<Uuid> = row.try_get("candidate_user_id").map_err(get)?;
    let identifier_key: Option<Vec<u8>> = row.try_get("identifier_key").map_err(get)?;
    let challenge: Option<Vec<u8>> = row.try_get("challenge").map_err(get)?;
    let rejections: i32 = row.try_get("rejections").map_err(get)?;
    let status: String = row.try_get("status").map_err(get)?;
    let binding: Vec<u8> = row.try_get("binding").map_err(get)?;
    let version: i32 = row.try_get("version").map_err(get)?;
    let demanded: Option<String> = row.try_get("demanded_assurance").map_err(get)?;
    let raised: Option<Uuid> = row.try_get("raised_session_id").map_err(get)?;
    let enrollment_kind: Option<String> = row.try_get("enrollment_kind").map_err(get)?;
    let enrollment_id: Option<Uuid> = row.try_get("enrollment_id").map_err(get)?;
    let enrollment = match (enrollment_kind, enrollment_id) {
        (Some(kind), Some(id)) => Some(match EnrollmentKind::from_stored(&kind)? {
            EnrollmentKind::AuthenticatorApplication => {
                BegunEnrollment::AuthenticatorApplication(TotpId::from_uuid(id))
            }
            EnrollmentKind::SecurityKey => {
                BegunEnrollment::SecurityKey(WebAuthnRegistrationId::from_uuid(id))
            }
            EnrollmentKind::Passkey => {
                BegunEnrollment::Passkey(WebAuthnRegistrationId::from_uuid(id))
            }
        }),
        (None, None) => None,
        _ => {
            return Err(corrupted(
                "an enrollment without its kind or its identifier",
            ));
        }
    };
    Ok(AuthTransaction::from_snapshot(TransactionSnapshot {
        id: TransactionId::from_uuid(row.try_get("id").map_err(get)?),
        flow_name: row.try_get("flow_name").map_err(get)?,
        flow_version: unsigned(flow_version, "negative flow version")?,
        current_step: usize::try_from(current_step).map_err(|_| corrupted("negative step"))?,
        identified: row.try_get("identified").map_err(get)?,
        candidate: candidate.map(UserId::from_uuid),
        identifier_key: identifier_key
            .map(|key| bytes_32(key, "identifier key is not 32 bytes"))
            .transpose()?,
        satisfied_methods: row.try_get("satisfied_methods").map_err(get)?,
        carried_methods: row.try_get("carried_methods").map_err(get)?,
        demanded: demanded
            .as_deref()
            .map(Assurance::from_stored)
            .transpose()?,
        raised_session: raised.map(SessionId::from_uuid),
        challenge: challenge
            .map(|challenge| bytes_32(challenge, "challenge is not 32 bytes"))
            .transpose()?,
        enrollment,
        new_password_required: row.try_get("new_password_required").map_err(get)?,
        rejections: unsigned(rejections, "negative rejections")?,
        status: TransactionStatus::from_stored(&status)?,
        started_at: row.try_get("started_at").map_err(get)?,
        expires_at: row.try_get("expires_at").map_err(get)?,
        client: ClientInfo {
            address: row.try_get("client_address").map_err(get)?,
            description: row.try_get("client_description").map_err(get)?,
        },
        application: row.try_get("application_id").map_err(get)?,
        signals: row
            .try_get::<Option<sqlx::types::Json<hodor_authentication::api::RiskSignals>>, _>(
                "signals",
            )
            .map_err(get)?
            .map(|data| data.0),
        binding: bytes_32(binding, "binding is not 32 bytes")?,
        version: unsigned(version, "negative version")?,
    }))
}

#[async_trait::async_trait]
impl TransactionStore for PgTransactionStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = transaction.snapshot();
        sqlx::query(
            "INSERT INTO authentication.transaction
                 (tenant_id, id, flow_name, flow_version, current_step, identified, candidate_user_id,
                  identifier_key, satisfied_methods, rejections, status, started_at, expires_at,
                  client_address, client_description, binding, version, challenge, carried_methods,
                  demanded_assurance, raised_session_id, enrollment_kind, enrollment_id,
                  new_password_required, application_id, host,signals)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
                     $18, $19, $20, $21, $22, $23, $24, $25, $26,$27)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.flow_name)
        .bind(stored(state.flow_version)?)
        .bind(i32::try_from(state.current_step).map_err(|_| corrupted("step out of range"))?)
        .bind(state.identified)
        .bind(state.candidate.map(|user| user.as_uuid()))
        .bind(state.identifier_key.map(|key| key.to_vec()))
        .bind(&state.satisfied_methods)
        .bind(stored(state.rejections)?)
        .bind(state.status.as_str())
        .bind(state.started_at)
        .bind(state.expires_at)
        .bind(&state.client.address)
        .bind(&state.client.description)
        .bind(state.binding.as_slice())
        .bind(stored(state.version)?)
        .bind(state.challenge.map(|challenge| challenge.to_vec()))
        .bind(&state.carried_methods)
        .bind(state.demanded.map(Assurance::as_str))
        .bind(state.raised_session.map(|session| session.as_uuid()))
        .bind(state.enrollment.map(|begun| begun.kind().as_str()))
        .bind(state.enrollment.map(enrollment_uuid))
        .bind(state.new_password_required)
        .bind(state.application)
        // Begun at the address the request reached, and found only there.
        .bind(uow.tenant().host().map(str::to_owned))
        .bind(state.signals.map(sqlx::types::Json))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TransactionId,
    ) -> Result<Option<AuthTransaction>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<PgRow> = sqlx::query(
            "SELECT id, flow_name, flow_version, current_step, identified, candidate_user_id,
                    identifier_key, satisfied_methods, challenge, rejections, status, started_at,
                    expires_at, client_address, client_description, binding, version,
                    carried_methods, demanded_assurance, raised_session_id, enrollment_kind,
                    enrollment_id, new_password_required, application_id, signals
             FROM authentication.transaction
             WHERE tenant_id = $1 AND id = $2 AND host IS NOT DISTINCT FROM $3",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .bind(uow.tenant().host().map(str::to_owned))
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.as_ref().map(to_transaction).transpose()
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: &AuthTransaction,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = transaction.snapshot();
        let connection = connection(uow)?;
        let updated = sqlx::query(
            "UPDATE authentication.transaction
             SET current_step = $3, identified = $4, candidate_user_id = $5, identifier_key = $6,
                 satisfied_methods = $7, rejections = $8, status = $9, challenge = $11,
                 enrollment_kind = $12, enrollment_id = $13, new_password_required = $14, signals=$15,
                 version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $10",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(i32::try_from(state.current_step).map_err(|_| corrupted("step out of range"))?)
        .bind(state.identified)
        .bind(state.candidate.map(|user| user.as_uuid()))
        .bind(state.identifier_key.map(|key| key.to_vec()))
        .bind(&state.satisfied_methods)
        .bind(stored(state.rejections)?)
        .bind(state.status.as_str())
        .bind(stored(state.version)?)
        .bind(state.challenge.map(|challenge| challenge.to_vec()))
        .bind(state.enrollment.map(|begun| begun.kind().as_str()))
        .bind(state.enrollment.map(enrollment_uuid))
        .bind(state.new_password_required)
        .bind(state.signals.map(sqlx::types::Json))
        .execute(&mut *connection)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if updated == 1 {
            return Ok(());
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM authentication.transaction WHERE tenant_id = $1 AND id = $2)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .fetch_one(&mut *connection)
        .await
        .map_err(|e| database_error(&e))?;
        Err(if exists {
            DomainError::conflict(
                "authentication.transaction_modified_concurrently",
                "this sign-in was advanced by another request",
            )
        } else {
            DomainError::not_found(
                "authentication.transaction_not_found",
                "this sign-in does not exist; start again",
            )
        })
    }
}

/// [`VerificationTokenStore`] on `authentication.verification_token`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgVerificationTokenStore;

const TOKEN_COLUMNS: &str = "id, purpose, token_hash, email, user_id, locale, created_at, \
                             expires_at, used_at, replaced_at";

type TokenRow = (
    Uuid,
    String,
    Vec<u8>,
    String,
    Option<Uuid>,
    String,
    Timestamp,
    Timestamp,
    Option<Timestamp>,
    Option<Timestamp>,
);

fn to_token(row: TokenRow) -> Result<VerificationToken, DomainError> {
    let (
        id,
        purpose,
        token_hash,
        email,
        user_id,
        locale,
        created_at,
        expires_at,
        used_at,
        replaced_at,
    ) = row;
    let hash: [u8; 32] = token_hash
        .try_into()
        .map_err(|_| corrupted("token hash is not 32 bytes"))?;
    Ok(VerificationToken::from_snapshot(
        VerificationTokenSnapshot {
            id: VerificationTokenId::from_uuid(id),
            purpose: TokenPurpose::from_stored(&purpose)
                .map_err(|_| corrupted("unknown token purpose"))?,
            token_hash: VerificationTokenHash::from_stored(hash),
            email,
            user_id: user_id.map(UserId::from_uuid),
            locale,
            created_at,
            expires_at,
            used_at,
            replaced_at,
        },
    ))
}

#[async_trait::async_trait]
impl VerificationTokenStore for PgVerificationTokenStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        token: &VerificationToken,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = token.snapshot();
        sqlx::query(
            "INSERT INTO authentication.verification_token
                 (tenant_id, id, purpose, token_hash, email, user_id, locale, created_at,
                  expires_at, used_at, replaced_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.purpose.as_str())
        .bind(state.token_hash.as_bytes().as_slice())
        .bind(&state.email)
        .bind(state.user_id.map(|user| user.as_uuid()))
        .bind(&state.locale)
        .bind(state.created_at)
        .bind(state.expires_at)
        .bind(state.used_at)
        .bind(state.replaced_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn replace_earlier(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        email: &str,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "UPDATE authentication.verification_token
             SET replaced_at = $4
             WHERE tenant_id = $1 AND purpose = $2 AND email = $3
               AND used_at IS NULL AND replaced_at IS NULL",
        )
        .bind(tenant.as_uuid())
        .bind(purpose.as_str())
        .bind(email)
        .bind(now)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn replace_earlier_of_user(
        &self,
        uow: &mut dyn UnitOfWork,
        purpose: TokenPurpose,
        user: UserId,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "UPDATE authentication.verification_token
             SET replaced_at = $4
             WHERE tenant_id = $1 AND purpose = $2 AND user_id = $3
               AND used_at IS NULL AND replaced_at IS NULL",
        )
        .bind(tenant.as_uuid())
        .bind(purpose.as_str())
        .bind(user.as_uuid())
        .bind(now)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<TokenRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLUMNS} FROM authentication.verification_token
             WHERE tenant_id = $1 AND token_hash = $2 AND purpose = $3"
        )))
        .bind(tenant.as_uuid())
        .bind(hash.as_bytes().as_slice())
        .bind(purpose.as_str())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_token).transpose()
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &VerificationTokenHash,
        purpose: TokenPurpose,
        now: Timestamp,
    ) -> Result<Option<VerificationToken>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement checks that the token is good and marks it used.
        // Of several transactions doing this at once, the first locks the
        // row; the others wait, then see `used_at` set and change nothing.
        let row: Option<TokenRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "UPDATE authentication.verification_token
             SET used_at = $4
             WHERE tenant_id = $1 AND token_hash = $2 AND purpose = $3
               AND used_at IS NULL AND replaced_at IS NULL AND expires_at > $4
             RETURNING {TOKEN_COLUMNS}"
        )))
        .bind(tenant.as_uuid())
        .bind(hash.as_bytes().as_slice())
        .bind(purpose.as_str())
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_token).transpose()
    }
}

/// [`EmailSignInStore`] on `authentication.email_sign_in`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgEmailSignInStore;

const EMAIL_SIGN_IN_COLUMNS: &str = "transaction_id, method, secret_hash, identifier_key, \
                                     user_id, created_at, expires_at, used_at";

type EmailSignInRow = (
    Uuid,
    String,
    Vec<u8>,
    Vec<u8>,
    Option<Uuid>,
    Timestamp,
    Timestamp,
    Option<Timestamp>,
);

fn to_email_sign_in(row: EmailSignInRow) -> Result<EmailSignIn, DomainError> {
    let (
        transaction_id,
        method,
        secret_hash,
        identifier_key,
        user_id,
        created_at,
        expires_at,
        used_at,
    ) = row;
    Ok(EmailSignIn::from_snapshot(EmailSignInSnapshot {
        transaction_id: TransactionId::from_uuid(transaction_id),
        method: EmailMethod::from_stored(&method)?,
        secret_hash: EmailSecretHash::from_stored(bytes_32(
            secret_hash,
            "the hash of what was sent is not 32 bytes",
        )?),
        identifier_key: bytes_32(identifier_key, "the identifier key is not 32 bytes")?,
        user_id: user_id.map(UserId::from_uuid),
        created_at,
        expires_at,
        used_at,
    }))
}

#[async_trait::async_trait]
impl EmailSignInStore for PgEmailSignInStore {
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        sent: &EmailSignIn,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = sent.snapshot();
        sqlx::query(
            "INSERT INTO authentication.email_sign_in
                 (tenant_id, transaction_id, method, secret_hash, identifier_key, user_id,
                  created_at, expires_at, used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (tenant_id, transaction_id) DO UPDATE
             SET method = EXCLUDED.method,
                 secret_hash = EXCLUDED.secret_hash,
                 identifier_key = EXCLUDED.identifier_key,
                 user_id = EXCLUDED.user_id,
                 created_at = EXCLUDED.created_at,
                 expires_at = EXCLUDED.expires_at,
                 used_at = EXCLUDED.used_at",
        )
        .bind(tenant.as_uuid())
        .bind(state.transaction_id.as_uuid())
        .bind(state.method.as_str())
        .bind(state.secret_hash.as_bytes().as_slice())
        .bind(state.identifier_key.as_slice())
        .bind(state.user_id.map(|user| user.as_uuid()))
        .bind(state.created_at)
        .bind(state.expires_at)
        .bind(state.used_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<EmailSignIn>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<EmailSignInRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {EMAIL_SIGN_IN_COLUMNS} FROM authentication.email_sign_in
             WHERE tenant_id = $1 AND transaction_id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_email_sign_in).transpose()
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        method: EmailMethod,
        presented: &EmailSecretHash,
        now: Timestamp,
    ) -> Result<EmailUse, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement checks that it is good and marks it used. Of
        // several transactions doing this at once, the first locks the
        // row; the others wait, then see `used_at` set and change nothing.
        let used: Option<(Option<Uuid>,)> = sqlx::query_as(
            "UPDATE authentication.email_sign_in
             SET used_at = $5
             WHERE tenant_id = $1 AND transaction_id = $2 AND method = $3 AND secret_hash = $4
               AND used_at IS NULL AND user_id IS NOT NULL AND expires_at > $5
             RETURNING user_id",
        )
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .bind(method.as_str())
        .bind(presented.as_bytes().as_slice())
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if let Some((user,)) = used {
            let user = user.ok_or_else(|| corrupted("a used row names nobody"))?;
            return Ok(EmailUse::Accepted(UserId::from_uuid(user)));
        }
        // Whether the right secret was used a moment ago by another
        // request, which this one must not overwrite.
        let spent: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM authentication.email_sign_in
             WHERE tenant_id = $1 AND transaction_id = $2 AND method = $3 AND secret_hash = $4
               AND used_at IS NOT NULL",
        )
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .bind(method.as_str())
        .bind(presented.as_bytes().as_slice())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(if spent.is_some() {
            EmailUse::AlreadyUsed
        } else {
            EmailUse::Refused
        })
    }
}

/// [`TextMessageCodeStore`] on `authentication.text_message_code`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTextMessageCodeStore;

const TEXT_MESSAGE_CODE_COLUMNS: &str = "id, purpose, transaction_id, number_key, phone_number, \
                                         user_id, code_hash, rejections, created_at, expires_at, \
                                         used_at";

type TextMessageCodeRow = (
    Uuid,
    String,
    Option<Uuid>,
    Vec<u8>,
    Option<String>,
    Option<Uuid>,
    Vec<u8>,
    i16,
    Timestamp,
    Timestamp,
    Option<Timestamp>,
);

fn to_text_message_code(row: TextMessageCodeRow) -> Result<TextMessageCode, DomainError> {
    let (
        id,
        purpose,
        transaction_id,
        number_key,
        phone_number,
        user_id,
        code_hash,
        rejections,
        created_at,
        expires_at,
        used_at,
    ) = row;
    Ok(TextMessageCode::from_snapshot(TextMessageCodeSnapshot {
        id: TextMessageCodeId::from_uuid(id),
        purpose: TextMessagePurpose::from_stored(&purpose)?,
        transaction_id: transaction_id.map(TransactionId::from_uuid),
        number_key: bytes_32(number_key, "the number key is not 32 bytes")?,
        phone_number,
        user_id: user_id.map(UserId::from_uuid),
        code_hash: TextMessageCodeHash::from_stored(bytes_32(
            code_hash,
            "the hash of the code is not 32 bytes",
        )?),
        rejections: u8::try_from(rejections).map_err(|_| corrupted("rejections out of range"))?,
        created_at,
        expires_at,
        used_at,
    }))
}

async fn text_message_code_where(
    uow: &mut dyn UnitOfWork,
    condition: &str,
    value: Uuid,
) -> Result<Option<TextMessageCode>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let row: Option<TextMessageCodeRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {TEXT_MESSAGE_CODE_COLUMNS} FROM authentication.text_message_code
         WHERE tenant_id = $1 AND {condition}"
    )))
    .bind(tenant.as_uuid())
    .bind(value)
    .fetch_optional(connection(uow)?)
    .await
    .map_err(|e| database_error(&e))?;
    row.map(to_text_message_code).transpose()
}

#[async_trait::async_trait]
impl TextMessageCodeStore for PgTextMessageCodeStore {
    async fn replace(
        &self,
        uow: &mut dyn UnitOfWork,
        code: &TextMessageCode,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = code.snapshot();
        // The code of the same sign-in, or the verification the same
        // person waits for, goes first: one of each at a time.
        let (condition, value) = match state.transaction_id {
            Some(transaction) => ("transaction_id = $2", transaction.as_uuid()),
            None => (
                "purpose = 'phone_verification' AND user_id = $2",
                state
                    .user_id
                    .map(|user| user.as_uuid())
                    .ok_or_else(|| corrupted("a verification names nobody"))?,
            ),
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM authentication.text_message_code WHERE tenant_id = $1 AND {condition}"
        )))
        .bind(tenant.as_uuid())
        .bind(value)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        sqlx::query(
            "INSERT INTO authentication.text_message_code
                 (tenant_id, id, purpose, transaction_id, number_key, phone_number, user_id,
                  code_hash, rejections, created_at, expires_at, used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.purpose.as_str())
        .bind(
            state
                .transaction_id
                .map(|transaction| transaction.as_uuid()),
        )
        .bind(state.number_key.as_slice())
        .bind(&state.phone_number)
        .bind(state.user_id.map(|user| user.as_uuid()))
        .bind(state.code_hash.as_bytes().as_slice())
        .bind(i16::from(state.rejections))
        .bind(state.created_at)
        .bind(state.expires_at)
        .bind(state.used_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn of_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
    ) -> Result<Option<TextMessageCode>, DomainError> {
        text_message_code_where(uow, "transaction_id = $2", transaction.as_uuid()).await
    }

    async fn use_up(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        purpose: TextMessagePurpose,
        presented: &TextMessageCodeHash,
        now: Timestamp,
    ) -> Result<TextMessageUse, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement checks that it is good and marks it used. Of
        // several transactions doing this at once, the first locks the
        // row; the others wait, then see `used_at` set and change nothing.
        let used: Option<(Option<Uuid>,)> = sqlx::query_as(
            "UPDATE authentication.text_message_code
             SET used_at = $5
             WHERE tenant_id = $1 AND transaction_id = $2 AND purpose = $3 AND code_hash = $4
               AND used_at IS NULL AND user_id IS NOT NULL AND expires_at > $5
             RETURNING user_id",
        )
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .bind(purpose.as_str())
        .bind(presented.as_bytes().as_slice())
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if let Some((user,)) = used {
            let user = user.ok_or_else(|| corrupted("a used row names nobody"))?;
            return Ok(TextMessageUse::Accepted(UserId::from_uuid(user)));
        }
        let spent: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM authentication.text_message_code
             WHERE tenant_id = $1 AND transaction_id = $2 AND purpose = $3 AND code_hash = $4
               AND used_at IS NOT NULL",
        )
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .bind(purpose.as_str())
        .bind(presented.as_bytes().as_slice())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(if spent.is_some() {
            TextMessageUse::AlreadyUsed
        } else {
            TextMessageUse::Refused
        })
    }

    async fn verification(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Option<TextMessageCode>, DomainError> {
        text_message_code_where(
            uow,
            "purpose = 'phone_verification' AND user_id = $2",
            user.as_uuid(),
        )
        .await
    }

    async fn reject_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
    ) -> Result<Option<u8>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let counted: Option<(i16,)> = sqlx::query_as(
            "UPDATE authentication.text_message_code
             SET rejections = LEAST(rejections + 1, 5)
             WHERE tenant_id = $1 AND id = $2
             RETURNING rejections",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        counted
            .map(|(count,)| u8::try_from(count).map_err(|_| corrupted("rejections out of range")))
            .transpose()
    }

    async fn use_verification(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TextMessageCodeId,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let used = sqlx::query(
            "UPDATE authentication.text_message_code
             SET used_at = $3
             WHERE tenant_id = $1 AND id = $2 AND used_at IS NULL AND expires_at > $3
               AND rejections < 5",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .bind(now)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(used.rows_affected() == 1)
    }

    async fn drop_verifications_of_number(
        &self,
        uow: &mut dyn UnitOfWork,
        number_key: [u8; 32],
        holder: UserId,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "DELETE FROM authentication.text_message_code
             WHERE tenant_id = $1 AND purpose = 'phone_verification' AND number_key = $2
               AND user_id <> $3",
        )
        .bind(tenant.as_uuid())
        .bind(number_key.as_slice())
        .bind(holder.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }
}
