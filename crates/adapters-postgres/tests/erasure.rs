//! Erasing a person from every context on PostgreSQL: every table that can
//! name a person is erased or kept on purpose, and erasing one person
//! leaves every row of another, in the tenant and outside it. See
//! `docs/architecture/contexts/identity.md`, "Erasure", and Decision 0122.

use hodor_adapters_postgres::testing::{TestDatabase, tenant_tables};
use hodor_adapters_postgres::{ERASED_TABLES, KEPT_TABLES, PgPersonalDataEraser, PgUserRepository};
use hodor_identity::api::{
    CreateUser, IdentifierKind, IdentityService, Profile, UserKind, UserStatus,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Whether a column's name says it can name a person: by an identifier,
/// an address, or a key counted for one of their identifiers.
fn can_name_a_person(column: &str) -> bool {
    column.ends_with("user_id")
        || column.ends_with("email")
        || column.ends_with("subject")
        || column.ends_with("_by")
        || column.ends_with("address")
        || matches!(
            column,
            "recipient"
                | "subject_id"
                | "subject_key"
                | "principal_id"
                | "owner_id"
                | "holder"
                | "holder_id"
                | "member_id"
                | "actor"
                | "identifier_key"
        )
}

#[tokio::test]
async fn every_table_that_can_name_a_person_is_erased_or_kept() {
    let database = TestDatabase::start().await;
    let tables: BTreeSet<String> = tenant_tables(database.owner()).await.into_iter().collect();
    let columns: Vec<(String, String)> = sqlx::query_as(
        "SELECT table_schema || '.' || table_name, column_name
         FROM information_schema.columns
         WHERE data_type IN ('uuid', 'text', 'jsonb', 'bytea')",
    )
    .fetch_all(database.owner())
    .await
    .expect("columns");
    let mut naming: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (table, column) in columns {
        if tables.contains(&table) && can_name_a_person(&column) {
            naming.entry(table).or_default().push(column);
        }
    }
    let known: BTreeSet<&str> = ERASED_TABLES
        .iter()
        .copied()
        .chain(KEPT_TABLES.iter().map(|(table, _)| *table))
        .collect();

    let forgotten: Vec<String> = naming
        .iter()
        .filter(|(table, _)| !known.contains(table.as_str()))
        .map(|(table, columns)| format!("{table} ({})", columns.join(", ")))
        .collect();
    assert!(
        forgotten.is_empty(),
        "tables that can name a person, neither erased nor kept: {forgotten:?}"
    );
    let unknown: Vec<&&str> = known
        .iter()
        .filter(|table| !tables.contains(**table))
        .collect();
    assert!(unknown.is_empty(), "named but not tables: {unknown:?}");
}

const ANA: &str = "ana@example.com";
const BIA: &str = "bia@example.com";
const ANA_PHONE: &str = "+5511911110001";
const BIA_PHONE: &str = "+5511922220002";

/// Every row the test puts in each erased table of a tenant: `$1` is the
/// tenant, `$2` the person, `$3` the person's address as typed and `$4`
/// as normalized. Each statement puts one row.
const ROWS: [(&str, &str); 50] = [
    (
        "credential.password",
        "INSERT INTO credential.password (tenant_id, user_id, password_hash, must_change, changed_at)
         VALUES ($1, $2, 'hash', false, now())",
    ),
    (
        "credential.password_history",
        "INSERT INTO credential.password_history (tenant_id, id, user_id, position, password_hash, replaced_at)
         VALUES ($1, gen_random_uuid(), $2, 1, 'old hash', now())",
    ),
    (
        "credential.totp",
        "INSERT INTO credential.totp (tenant_id, id, user_id, status, sealed_secret, created_at)
         VALUES ($1, gen_random_uuid(), $2, 'pending', '\\x01', now())",
    ),
    (
        "credential.webauthn_credential",
        "INSERT INTO credential.webauthn_credential (tenant_id, id, user_id, credential_id, public_key,
             algorithm, sign_count, backup_eligible, backed_up, transports, name, created_at)
         VALUES ($1, gen_random_uuid(), $2, convert_to(gen_random_uuid()::text, 'UTF8'), '\\x02',
             -7, 0, false, false, ARRAY['usb'], 'Key', now())",
    ),
    (
        "credential.hotp",
        "INSERT INTO credential.hotp (tenant_id, id, user_id, status, sealed_secret, digits,
             next_counter, origin, created_at, confirmed_at)
         VALUES ($1, gen_random_uuid(), $2, 'active', '\\x05', 6, 3, 'imported', now(), now())",
    ),
    (
        "authentication.text_message_code",
        "INSERT INTO authentication.text_message_code (tenant_id, id, purpose, transaction_id,
             number_key, user_id, code_hash, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), 'second_factor', gen_random_uuid(),
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $2,
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now(), now() + interval '5 minutes')",
    ),
    (
        "authentication.text_message_code",
        "INSERT INTO authentication.text_message_code (tenant_id, id, purpose, number_key,
             phone_number, user_id, code_hash, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), 'phone_verification',
             sha256(convert_to('phone:+351912345678', 'UTF8')), '+351912345678', $2,
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now(), now() + interval '5 minutes')",
    ),
    (
        "credential.webauthn_registration",
        "INSERT INTO credential.webauthn_registration (tenant_id, id, user_id, challenge, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), $2, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             now(), now() + interval '5 minutes')",
    ),
    (
        "credential.recovery_code_set",
        "INSERT INTO credential.recovery_code_set (tenant_id, id, user_id, created_at)
         VALUES ($1, gen_random_uuid(), $2, now())",
    ),
    (
        "credential.recovery_code",
        "INSERT INTO credential.recovery_code (tenant_id, id, set_id, code_hash)
         SELECT $1, gen_random_uuid(), id, sha256(convert_to(gen_random_uuid()::text, 'UTF8'))
         FROM credential.recovery_code_set WHERE tenant_id = $1 AND user_id = $2",
    ),
    (
        "credential.access_token",
        "INSERT INTO credential.access_token (tenant_id, id, user_id, token_hash, description, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), $2, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             'laptop', now(), now() + interval '1 day')",
    ),
    (
        "federation.external_identity",
        "INSERT INTO federation.external_identity (tenant_id, id, provider_id, subject, user_id, linked_at, last_used_at)
         VALUES ($1, gen_random_uuid(), $1, gen_random_uuid()::text, $2, now(), now())",
    ),
    (
        "federation.pending_authorization",
        "INSERT INTO federation.pending_authorization (tenant_id, transaction_id, provider_id, state_hash,
             nonce, code_verifier, redirect_uri, expires_at, link_user_id)
         VALUES ($1, gen_random_uuid(), $1, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             'nonce', '\\x03', 'https://id.example.com/callback', now() + interval '10 minutes', $2)",
    ),
    (
        "federation.mapped_membership",
        "INSERT INTO federation.mapped_membership (tenant_id, provider_id, user_id, group_id, given_at)
         VALUES ($1, $1, $2, gen_random_uuid(), now())",
    ),
    (
        "federation.pending_link",
        "INSERT INTO federation.pending_link (tenant_id, transaction_id, provider_id, subject,
             user_id, expires_at)
         VALUES ($1, gen_random_uuid(), $1, gen_random_uuid()::text, $2,
             now() + interval '10 minutes')",
    ),
    // Sign-ins at a SAML or Apple provider whose kept answers name the person: one
    // by the subject they linked there, one by their address as typed.
    (
        "federation.pending_authorization",
        "INSERT INTO federation.pending_authorization (tenant_id, transaction_id, provider_id, state_hash,
             nonce, code_verifier, redirect_uri, expires_at, receipt_hash, answer_subject,
             answer_email_verified)
         SELECT $1, gen_random_uuid(), provider_id, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             'request', '\\x03', 'https://id.example.com/callback', now() + interval '10 minutes',
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), subject, false
         FROM federation.external_identity WHERE tenant_id = $1 AND user_id = $2",
    ),
    (
        "federation.pending_authorization",
        "INSERT INTO federation.pending_authorization (tenant_id, transaction_id, provider_id, state_hash,
             nonce, code_verifier, redirect_uri, expires_at, receipt_hash, answer_subject, answer_email,
             answer_email_verified)
         VALUES ($1, gen_random_uuid(), $1, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             'request', '\\x03', 'https://id.example.com/callback', now() + interval '10 minutes',
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'never-linked-' || gen_random_uuid(), $3, false)",
    ),
    (
        "session.sign_in_history",
        "INSERT INTO session.sign_in_history (tenant_id,user_id,recorded_at,outcome,assurance,methods)
        VALUES ($1,$2,now(),'refused_by_limit','single_factor',ARRAY['password'])",
    ),
    (
        "session.known_device",
        "INSERT INTO session.known_device (tenant_id,id,user_id,secret_hash,first_seen,last_seen)
        VALUES ($1,gen_random_uuid(),$2,sha256(convert_to(gen_random_uuid()::text, 'UTF8')),now(),now())",
    ),
    (
        "session.session",
        "INSERT INTO session.session (tenant_id, id, user_id, token_hash, signed_in_at, assurance, methods,
             started_at, last_activity_at, idle_timeout_seconds, absolute_expires_at, client_address)
         VALUES ($1, gen_random_uuid(), $2, sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now(),
             'single_factor', ARRAY['password'], now(), now(), 1800, now() + interval '12 hours',
             '203.0.113.7')",
    ),
    (
        "federation.saml_session",
        "INSERT INTO federation.saml_session (tenant_id, transaction_id, provider_id, user_id, binding, expires_at)
         VALUES ($1, gen_random_uuid(), $1, $2, '\x03', now() + interval '10 minutes')",
    ),
    (
        "oauth.saml_participant",
        "INSERT INTO oauth.saml_participant (tenant_id, client_id, session_id, binding, expires_at)
         SELECT $1, $1, id, '\x03', absolute_expires_at FROM session.session
         WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    ),
    (
        "session.administrator_session",
        "INSERT INTO session.administrator_session (tenant_id, session_id, id, user_id, started_at,
             last_activity_at, absolute_expires_at, assurance)
         SELECT $1, id, gen_random_uuid(), $2, now(), now(), now() + interval '12 hours', 'multi_factor'
         FROM session.session WHERE tenant_id = $1 AND user_id = $2",
    ),
    (
        "authentication.transaction",
        "INSERT INTO authentication.transaction (tenant_id, id, flow_name, flow_version, current_step,
             identified, satisfied_methods, rejections, status, started_at, expires_at, binding,
             candidate_user_id)
         VALUES ($1, gen_random_uuid(), 'built_in', 1, 1, true, ARRAY[]::text[], 0, 'in_progress',
             now(), now() + interval '10 minutes', sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $2)",
    ),
    (
        "authentication.transaction",
        "INSERT INTO authentication.transaction (tenant_id, id, flow_name, flow_version, current_step,
             identified, satisfied_methods, rejections, status, started_at, expires_at, binding,
             identifier_key)
         VALUES ($1, gen_random_uuid(), 'built_in', 1, 0, false, ARRAY[]::text[], 0, 'in_progress',
             now(), now() + interval '10 minutes', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             sha256(convert_to('email:' || $4, 'UTF8')))",
    ),
    (
        "authentication.email_sign_in",
        "INSERT INTO authentication.email_sign_in (tenant_id, transaction_id, method, secret_hash,
             identifier_key, created_at, expires_at, user_id)
         VALUES ($1, gen_random_uuid(), 'email_code', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now(), now() + interval '10 minutes', $2)",
    ),
    (
        "authentication.email_sign_in",
        "INSERT INTO authentication.email_sign_in (tenant_id, transaction_id, method, secret_hash,
             identifier_key, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), 'email_link', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             sha256(convert_to('email_sign_in:' || $4, 'UTF8')), now(), now() + interval '10 minutes')",
    ),
    (
        "authentication.flow_report",
        "INSERT INTO authentication.flow_report (tenant_id, id, report_only_version,
             report_only_started_at, transaction_id, user_id, step_up, ended, asked, would_ask,
             would_complete, comparison, recorded_at)
         VALUES ($1, gen_random_uuid(), 1, now(), gen_random_uuid(), $2, false, 'completed',
             '{password}', '{password,webauthn}', true, 'asks_more', now())",
    ),
    (
        "authentication.attempt_counter",
        "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
             window_started_at, lockouts)
         VALUES ($1, 'identifier', sha256(convert_to('email:' || $4, 'UTF8')), 2, now(), 0)",
    ),
    (
        "authentication.attempt_counter",
        "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
             window_started_at, lockouts)
         VALUES ($1, 'identifier', sha256(convert_to('recovery:' || $4, 'UTF8')), 1, now(), 0)",
    ),
    (
        "authentication.attempt_counter",
        "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
             window_started_at, lockouts)
         VALUES ($1, 'identifier', sha256(convert_to('username:' || split_part($4, '@', 1), 'UTF8')),
             1, now(), 0)",
    ),
    (
        "authentication.verification_token",
        "INSERT INTO authentication.verification_token (tenant_id, id, purpose, token_hash, email, locale,
             created_at, expires_at, user_id)
         VALUES ($1, gen_random_uuid(), 'password_recovery', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             $3, 'en', now(), now() + interval '1 hour', $2)",
    ),
    (
        "authentication.verification_token",
        "INSERT INTO authentication.verification_token (tenant_id, id, purpose, token_hash, email, locale,
             created_at, expires_at)
         VALUES ($1, gen_random_uuid(), 'registration', sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             $3, 'en', now(), now() + interval '1 hour')",
    ),
    (
        "oauth.consent",
        "INSERT INTO oauth.consent (tenant_id, user_id, client_id, scopes, audiences, given_at, expires_at)
         VALUES ($1, $2, $1, ARRAY['openid'], ARRAY[]::text[], now(), now() + interval '30 days')",
    ),
    (
        "oauth.consent_history",
        "INSERT INTO oauth.consent_history (tenant_id, id, user_id, client_id, action, scopes, audiences,
             by_whom, at)
         VALUES ($1, gen_random_uuid(), $2, $1, 'given', ARRAY['openid'], ARRAY[]::text[], 'person', now())",
    ),
    (
        "oauth.backchannel_authentication_request",
        "INSERT INTO oauth.backchannel_authentication_request (tenant_id, id, request_hash, client_id,
             user_id, scopes, audiences, status, interval_seconds, received_at, expires_at, delivery_mode)
         VALUES ($1, gen_random_uuid(), sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $1, $2,
             ARRAY['openid'], ARRAY[]::text[], 'pending', 5, now(), now() + interval '2 minutes', 'poll')",
    ),
    (
        "oauth.device_authorization",
        "INSERT INTO oauth.device_authorization (tenant_id, id, device_code_hash, user_code_hash,
             client_id, scopes, audiences, status, interval_seconds, received_at, expires_at, user_id,
             answered_at)
         VALUES ($1, gen_random_uuid(), sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $1, ARRAY['openid'],
             ARRAY[]::text[], 'denied', 5, now(), now() + interval '10 minutes', $2, now())",
    ),
    (
        "oauth.authorization_request",
        "INSERT INTO oauth.authorization_request (tenant_id, id, client_id, request, received_at,
             expires_at, secret_hash, consent_user_id, consent_session_id)
         VALUES ($1, gen_random_uuid(), $1, '{}', now(), now() + interval '10 minutes',
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), $2, gen_random_uuid())",
    ),
    (
        "notification.message",
        "INSERT INTO notification.message (tenant_id, id, recipient, template, locale, variables, status,
             attempts, next_attempt_at, expires_at, created_at)
         VALUES ($1, gen_random_uuid(), $3, 'password_changed', 'en', '{\"tenant_name\": \"Acme\"}',
             'pending', 0, now(), now() + interval '1 day', now())",
    ),
    (
        "notification.message",
        "INSERT INTO notification.message (tenant_id, id, recipient, template, locale, variables, status,
             attempts, next_attempt_at, expires_at, created_at, sent_at)
         VALUES ($1, gen_random_uuid(), upper($3), 'email_changed', 'en', '{}', 'sent', 1, now(),
             now() + interval '1 day', now(), now())",
    ),
    (
        "identity.organization_invitation",
        "INSERT INTO identity.organization_invitation (tenant_id, id, organization_id, email, token_hash,
             status, created_at, expires_at)
         VALUES ($1, gen_random_uuid(), $1, $3, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             'pending', now(), now() + interval '7 days')",
    ),
    (
        "identity.organization_invitation",
        "INSERT INTO identity.organization_invitation (tenant_id, id, organization_id, email, token_hash,
             status, created_at, expires_at, accepted_at, accepted_by)
         VALUES ($1, gen_random_uuid(), $1, 'previous.' || $4,
             sha256(convert_to(gen_random_uuid()::text, 'UTF8')), 'accepted', now(),
             now() + interval '7 days', now(), $2)",
    ),
    (
        "identity.break_glass_account",
        "INSERT INTO identity.break_glass_account (tenant_id, user_id, reason, marked_at, marked_by)
         VALUES ($1, $2, 'In the safe', now(), '{\"kind\": \"system\"}')",
    ),
    (
        "provisioning.user_attribute",
        "INSERT INTO provisioning.user_attribute (tenant_id, user_id, created_at, updated_at, external_id)
         VALUES ($1, $2, now(), now(), gen_random_uuid()::text)",
    ),
    (
        "authorization.decision_log",
        "INSERT INTO \"authorization\".decision_log (tenant_id, decided_at, decision_id, namespace,
             subject_kind, subject_id, action, resource_type, effect, reason, duration_us, input)
         VALUES ($1, now(), gen_random_uuid(), 'hodor', 'user', $2::text, 'read', 'document', 'allow',
             'role', 10, '{}')",
    ),
    (
        "authorization.decision_log",
        "INSERT INTO \"authorization\".decision_log (tenant_id, decided_at, decision_id, namespace,
             subject_kind, subject_id, action, resource_type, effect, reason, duration_us, input)
         VALUES ($1, now() - interval '3 days', gen_random_uuid(), 'hodor', 'user', $2::text, 'write',
             'document', 'deny', 'no role', 10, '{}')",
    ),
    (
        "session.session",
        "INSERT INTO session.session (tenant_id, id, user_id, token_hash, signed_in_at, assurance, methods,
             started_at, last_activity_at, idle_timeout_seconds, absolute_expires_at, client_address,
             revoked_at, revocation_reason)
         VALUES ($1, gen_random_uuid(), $2, sha256(convert_to(gen_random_uuid()::text, 'UTF8')),
             now() - interval '2 days', 'single_factor', ARRAY['password'], now() - interval '2 days',
             now() - interval '2 days', 1800, now() + interval '1 hour', '198.51.100.9', now(),
             'signed_out')",
    ),
    (
        "credential.webauthn_credential",
        "INSERT INTO credential.webauthn_credential (tenant_id, id, user_id, credential_id, public_key,
             algorithm, sign_count, backup_eligible, backed_up, transports, name, created_at)
         VALUES ($1, gen_random_uuid(), $2, convert_to(gen_random_uuid()::text, 'UTF8'), '\\x02',
             -257, 3, true, true, ARRAY['internal'], 'Passkey', now())",
    ),
    (
        "oauth.consent_history",
        "INSERT INTO oauth.consent_history (tenant_id, id, user_id, client_id, action, scopes, audiences,
             by_whom, at)
         VALUES ($1, gen_random_uuid(), $2, $1, 'withdrawn', ARRAY['openid'], ARRAY[]::text[],
             'administrator', now())",
    ),
    (
        "authentication.attempt_counter",
        "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
             window_started_at, lockouts)
         VALUES ($1, 'identifier', sha256(convert_to('registration:' || $4, 'UTF8')), 1, now(), 0)",
    ),
];

/// Every row the test puts for a person's phone number: `$1` is the
/// tenant, `$2` the person and `$3` the number. Each statement puts one
/// row that names the number and not the person.
const PHONE_ROWS: [&str; 3] = [
    "INSERT INTO notification.message (tenant_id, id, channel, recipient, template, locale, variables,
         status, attempts, next_attempt_at, expires_at, created_at)
     SELECT $1, gen_random_uuid(), 'text_message', $3, 'sign_in_code_text', 'en', '{}', 'expired', 0,
         now(), now() + interval '5 minutes', now() WHERE $2::uuid IS NOT NULL",
    "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
         window_started_at, lockouts)
     SELECT $1, 'text_message_number', sha256(convert_to('phone:' || $3, 'UTF8')), 1, now(), 0
     WHERE $2::uuid IS NOT NULL",
    "INSERT INTO authentication.text_message_code (tenant_id, id, purpose, transaction_id, number_key,
         code_hash, created_at, expires_at)
     SELECT $1, gen_random_uuid(), 'sign_in', gen_random_uuid(),
         sha256(convert_to('phone:' || $3, 'UTF8')),
         sha256(convert_to(gen_random_uuid()::text, 'UTF8')), now(), now() + interval '5 minutes'
     WHERE $2::uuid IS NOT NULL",
];

/// Gives a person a verified phone number, and puts the rows that name it.
async fn give_phone(
    database: &TestDatabase,
    identity: &IdentityService,
    tenant: &TenantContext,
    person: UserId,
    phone: &str,
) {
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    identity
        .give_verified_phone_in(uow.as_mut(), person, phone, Caller::system())
        .await
        .expect("phone");
    uow.commit().await.expect("commit");
    for statement in PHONE_ROWS {
        sqlx::query(statement)
            .bind(tenant.tenant_id().as_uuid())
            .bind(person.as_uuid())
            .bind(phone)
            .execute(database.owner())
            .await
            .unwrap_or_else(|error| panic!("{statement}: {error}"));
    }
}

/// What every tenant of the test needs for the rows to point at: an
/// application and a client, an identity provider and an organization,
/// each with the tenant's own identifier, and a counter of failures by
/// network address, which names nobody.
const PARENTS: [&str; 6] = [
    "INSERT INTO oauth.application VALUES ($1, $1, 'Billing', false, 'enabled', now(), now(), 0)",
    "INSERT INTO oauth.saml_client (tenant_id, id, application_id, entity_id, assertion_consumer_service)
     VALUES ($1, $1, $1, 'urn:billing', 'https://billing.example.com/acs')",
    "INSERT INTO oauth.client (tenant_id, id, application_id, name, client_type,
         authentication_method, grant_types, redirect_uris, allowed_scopes, require_pkce,
         access_token_seconds, id_token_seconds, refresh_token_seconds,
         refresh_idle_seconds, status, created_at, updated_at, version, response_types)
     VALUES ($1, $1, $1, 'Web', 'public', 'none',
         ARRAY['authorization_code'], ARRAY['https://billing.example.com/callback'],
         ARRAY[]::text[], true, 300, 300, 2592000, 604800, 'enabled', now(), now(), 0,
         ARRAY['code'])",
    "INSERT INTO federation.identity_provider (tenant_id, id, alias, kind, display_name, issuer,
         client_id, client_secret, scopes, creates_users, status, created_at, updated_at)
     VALUES ($1, $1, 'google', 'openid_connect', 'Google', 'https://accounts.example.com',
         'hodor', '\\x04', ARRAY['openid'], false, 'enabled', now(), now())",
    "INSERT INTO identity.organization (tenant_id, id, name, name_normalized, created_at, updated_at)
     VALUES ($1, $1, 'Acme Labs', 'acme labs', now(), now())",
    "INSERT INTO authentication.attempt_counter (tenant_id, subject_kind, subject_key, failures,
         window_started_at, lockouts)
     VALUES ($1, 'address', sha256(convert_to('203.0.113.7', 'UTF8')), 3, now(), 0)",
];

async fn run(
    owner: &PgPool,
    statement: &'static str,
    tenant: TenantId,
    person: UserId,
    typed: &str,
) {
    sqlx::query(statement)
        .bind(tenant.as_uuid())
        .bind(person.as_uuid())
        .bind(typed)
        .bind(typed.to_lowercase())
        .execute(owner)
        .await
        .unwrap_or_else(|error| panic!("{statement}: {error}"));
}

/// How many rows of `tenant` each erased table holds.
async fn counts(owner: &PgPool, tenant: TenantId) -> BTreeMap<&'static str, i64> {
    let mut counted = BTreeMap::new();
    for table in ERASED_TABLES {
        let (schema, name) = table.split_once('.').expect("schema and table");
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            r#"SELECT count(*) FROM "{schema}"."{name}" WHERE tenant_id = $1"#
        )))
        .bind(tenant.as_uuid())
        .fetch_one(owner)
        .await
        .expect("count");
        counted.insert(table, count);
    }
    counted
}

async fn person(identity: &IdentityService, tenant: &TenantContext, email: &str) -> UserId {
    let username = email.split_once('@').expect("an address").0;
    identity
        .create(
            tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![
                    (IdentifierKind::Email, email.to_owned()),
                    (IdentifierKind::Username, username.to_owned()),
                ],
                profile: Profile {
                    display_name: Some(username.to_owned()),
                    locale: None,
                },
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("person")
        .id()
}

#[tokio::test]
async fn erasing_a_person_leaves_no_row_of_theirs_and_every_row_of_another() {
    let database = TestDatabase::start().await;
    let owner = database.owner();
    let identity = IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        Arc::new(FixedClock::at(Timestamp::now_utc())),
    )
    .with_eraser(Arc::new(PgPersonalDataEraser));
    let (acme, globex) = (TenantId::generate(), TenantId::generate());
    let (acme_context, globex_context) =
        (TenantContext::assume(acme), TenantContext::assume(globex));
    let ana = person(&identity, &acme_context, ANA).await;
    let bia = person(&identity, &acme_context, BIA).await;
    // Another tenant's person, with Ana's address.
    let other = person(&identity, &globex_context, ANA).await;
    for tenant in [acme, globex] {
        for statement in PARENTS {
            run(owner, statement, tenant, ana, ANA).await;
        }
    }

    // Ana's address as typed in a form, in another case than stored.
    let typed = "Ana@Example.COM";
    for (_, statement) in ROWS {
        run(owner, statement, acme, ana, typed).await;
    }
    give_phone(&database, &identity, &acme_context, ana, ANA_PHONE).await;
    let with_ana = counts(owner, acme).await;
    for (_, statement) in ROWS {
        run(owner, statement, acme, bia, BIA).await;
        run(owner, statement, globex, other, typed).await;
    }
    give_phone(&database, &identity, &acme_context, bia, BIA_PHONE).await;
    // Another tenant's person, with Ana's number.
    give_phone(&database, &identity, &globex_context, other, ANA_PHONE).await;
    let acme_before = counts(owner, acme).await;
    let globex_before = counts(owner, globex).await;
    for table in ERASED_TABLES {
        assert!(with_ana[table] > 0, "Ana has no row in {table}");
        assert!(
            acme_before[table] > with_ana[table],
            "Bia has no row in {table}"
        );
        assert!(globex_before[table] > 0, "Globex has no row in {table}");
    }
    // Ana's rows are those added before Bia's; the counter of an address
    // stays as it names nobody.
    let ana_rows = |table: &str| {
        let parents = i64::from(table == "authentication.attempt_counter");
        with_ana[table] - parents
    };

    identity
        .remove_person(&acme_context, ana, Caller::system())
        .await
        .expect("removed");

    let acme_after = counts(owner, acme).await;
    for table in ERASED_TABLES {
        assert_eq!(
            acme_after[table],
            acme_before[table] - ana_rows(table),
            "{table}: Ana's rows gone, every other row kept"
        );
    }
    assert_eq!(
        counts(owner, globex).await,
        globex_before,
        "Globex untouched"
    );

    // Nothing of Ana's is found by her identifier or her addresses.
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM session.session WHERE user_id = $1)
              + (SELECT count(*) FROM oauth.consent_history WHERE user_id = $1)
              + (SELECT count(*) FROM notification.message
                 WHERE tenant_id = $2 AND lower(recipient) IN ($3, $4))
              + (SELECT count(*) FROM authentication.verification_token
                 WHERE tenant_id = $2 AND lower(email) = $3)
              + (SELECT count(*) FROM federation.pending_authorization
                 WHERE tenant_id = $2 AND lower(answer_email) = $3)
              + (SELECT count(*) FROM \"authorization\".decision_log WHERE subject_id = $1::text)",
    )
    .bind(ana.as_uuid())
    .bind(acme.as_uuid())
    .bind(ANA)
    .bind(ANA_PHONE)
    .fetch_one(owner)
    .await
    .expect("left");
    assert_eq!(left, 0);

    // The person's row stays, Deleted, with nothing but the identifier.
    let (status, display_name, identifiers): (String, Option<String>, i64) = sqlx::query_as(
        r#"SELECT status, display_name,
                  (SELECT count(*) FROM identity.user_identifier
                   WHERE tenant_id = u.tenant_id AND user_id = u.id)
           FROM identity."user" u WHERE tenant_id = $1 AND id = $2"#,
    )
    .bind(acme.as_uuid())
    .bind(ana.as_uuid())
    .fetch_one(owner)
    .await
    .expect("Ana's row");
    assert_eq!(status, UserStatus::Deleted.as_str());
    assert_eq!(display_name, None);
    assert_eq!(identifiers, 0);
}
