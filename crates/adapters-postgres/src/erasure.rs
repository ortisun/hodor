//! Erasing a person from every context when the person is marked Deleted.
//!
//! One adapter over the tables of every context, as the purge of a tenant
//! is: the identity context asks it through `PersonalDataEraser`, in its
//! unit of work, before it erases its own part. See
//! `docs/architecture/contexts/identity.md`, "Erasure", and Decision 0122.
//!
//! [`ERASED_TABLES`] and [`KEPT_TABLES`] name every table that can name a
//! person; a test of this crate fails for a table that is in neither.

use crate::uow::{connection, database_error};
use hodor_identity::api::{IdentifierKind, PersonalDataEraser};
use hodor_kernel::{DomainError, UnitOfWork, UserId};

/// The tables the eraser removes a person's rows from, besides what the
/// identity context erases itself.
pub const ERASED_TABLES: [&str; 35] = [
    "authentication.attempt_counter",
    "authentication.email_sign_in",
    "authentication.flow_report",
    "authentication.text_message_code",
    "authentication.transaction",
    "authentication.verification_token",
    "authorization.decision_log",
    "credential.access_token",
    "credential.hotp",
    "credential.password",
    "credential.password_history",
    "credential.recovery_code",
    "credential.recovery_code_set",
    "credential.totp",
    "credential.webauthn_credential",
    "credential.webauthn_registration",
    "federation.external_identity",
    "federation.mapped_membership",
    "federation.pending_authorization",
    "federation.pending_link",
    "federation.saml_session",
    "identity.break_glass_account",
    "identity.organization_invitation",
    "notification.message",
    "oauth.authorization_request",
    "oauth.backchannel_authentication_request",
    "oauth.consent",
    "oauth.consent_history",
    "oauth.device_authorization",
    "oauth.saml_participant",
    "provisioning.user_attribute",
    "session.administrator_session",
    "session.known_device",
    "session.session",
    "session.sign_in_history",
];

/// The tables that can name a person and keep what they hold of them, and
/// why. See `docs/architecture/contexts/identity.md`, "Erasure".
pub const KEPT_TABLES: [(&str, &str); 41] = [
    (
        "identity.user",
        "the person's row: identifier, kind, status Deleted and times",
    ),
    (
        "identity.user_identifier",
        "emptied by marking the person Deleted",
    ),
    (
        "identity.group_member",
        "left by marking the person Deleted",
    ),
    (
        "identity.organization_member",
        "left by marking the person Deleted",
    ),
    (
        "identity.organization_member_unit",
        "left by marking the person Deleted",
    ),
    (
        "identity.workload_owner",
        "the identifier of an owner, for a review",
    ),
    (
        "authorization.role_assignment",
        "the identifier of a holder, for a review",
    ),
    (
        "authorization.access_entry",
        "the identifier of a principal, for a review",
    ),
    (
        "credential.api_key",
        "held by service accounts and agents, never by a person",
    ),
    (
        "oauth.access_token",
        "revoked, by hash; its own cleanup removes it",
    ),
    (
        "oauth.assertion_issuer_binding",
        "the subject of an issuer's assertions bound to a service account or an agent, never to \
         a person",
    ),
    (
        "oauth.authorization_code",
        "revoked, by hash; its own cleanup removes it",
    ),
    (
        "oauth.authorization_grant",
        "revoked, without its authorization details; its own cleanup removes it",
    ),
    (
        "oauth.refresh_token_family",
        "revoked, without its authorization details; its own cleanup removes it",
    ),
    (
        "oauth.logout_delivery",
        "a logout token owed to an application; its own cleanup removes it",
    ),
    (
        "oauth.client",
        "the principal of a client is a service account or an agent",
    ),
    (
        "audit.record",
        "never changed; names the person by identifier",
    ),
    (
        "platform.outbox",
        "events waiting to be recorded, by identifier; the dispatcher removes them",
    ),
    (
        "webhooks.delivery",
        "events by identifier; their own cleanup removes them",
    ),
    (
        "webhooks.audit_stream",
        "the address of the tenant's receiver of its audit log, never a person's",
    ),
    (
        "webhooks.alert_settings",
        "the tenant's security contacts: its own mailboxes, which an administrator changes",
    ),
    (
        "tenant.idempotency_key",
        "a kept answer, sealed, removed after 24 hours",
    ),
    ("tenant.resource_lock", "who holds a lock for 30 seconds"),
    (
        "tenant.posture_acceptance",
        "the administrator who accepted a finding",
    ),
    ("tenant.support_grant", "the operator who asked for a grant"),
    ("tenant.domain", "the administrator who claimed a domain"),
    (
        "tenant.host",
        "the administrator who made the tenant's host",
    ),
    ("tenant.logo", "the administrator who set a logo"),
    (
        "notification.message_template",
        "the administrator who saved a tenant's version of a message",
    ),
    (
        "notification.message_preview",
        "the administrator who asked for a preview, removed after five minutes",
    ),
    (
        "notification.message_sender",
        "the administrator who set the tenant's sender, and its address",
    ),
    ("tenant.purge", "who asked for the tenant's deletion"),
    ("tenant.tenant", "who asked for the tenant's deletion"),
    (
        "federation.identity_provider",
        "a provider's settings, of no person",
    ),
    (
        "authentication.flow_version",
        "the administrator who drafted a version of the flow",
    ),
    (
        "authentication.flow_publication",
        "the administrator who published a version of the flow",
    ),
    (
        "authorization.policy_bundle",
        "the administrator who wrote a policy",
    ),
    (
        "authorization.policy_version",
        "the administrator who wrote a policy",
    ),
    (
        "identity.attribute_definition",
        "who may edit an attribute, as a kind, of no person",
    ),
    (
        "keys.intermediate",
        "the subject of a certificate of the installation, of no person",
    ),
    (
        "oauth.client_certificate_authority",
        "the subject of a certificate authority, of no person",
    ),
];

/// [`PersonalDataEraser`] over the tables of every context, in the
/// caller's unit of work.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPersonalDataEraser;

/// Removals by the person's identifier, in an order that leaves no row
/// pointing at a removed one.
const BY_PERSON: [&str; 35] = [
    "DELETE FROM credential.password_history WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.password WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.totp WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.hotp WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.webauthn_credential WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.webauthn_registration WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.recovery_code WHERE tenant_id = $1 AND set_id IN \
     (SELECT id FROM credential.recovery_code_set WHERE tenant_id = $1 AND user_id = $2)",
    "DELETE FROM credential.recovery_code_set WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM credential.access_token WHERE tenant_id = $1 AND user_id = $2",
    // A sign-in at a SAML provider whose kept answer names a subject the
    // person linked there, before the links go.
    "DELETE FROM federation.pending_authorization AS pending WHERE pending.tenant_id = $1 \
     AND pending.answer_subject IS NOT NULL AND EXISTS (SELECT 1 FROM federation.external_identity \
     AS linked WHERE linked.tenant_id = $1 AND linked.user_id = $2 \
     AND linked.provider_id = pending.provider_id AND linked.subject = pending.answer_subject)",
    "DELETE FROM federation.external_identity WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM federation.mapped_membership WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM federation.pending_authorization WHERE tenant_id = $1 AND link_user_id = $2",
    "DELETE FROM federation.pending_link WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM session.administrator_session WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM session.sign_in_history WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM session.known_device WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM federation.saml_session WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM oauth.saml_participant AS p USING session.session AS s \
     WHERE p.tenant_id = $1 AND s.tenant_id = p.tenant_id AND s.id = p.session_id AND s.user_id = $2",
    "DELETE FROM session.session WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM authentication.transaction WHERE tenant_id = $1 AND candidate_user_id = $2",
    "DELETE FROM authentication.email_sign_in WHERE tenant_id = $1 AND user_id = $2",
    // The text of a number the person was verifying, before the code that
    // names the number goes.
    "DELETE FROM notification.message WHERE tenant_id = $1 AND recipient IN \
     (SELECT phone_number FROM authentication.text_message_code WHERE tenant_id = $1 \
     AND user_id = $2 AND phone_number IS NOT NULL)",
    "DELETE FROM authentication.text_message_code WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM authentication.flow_report WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM authentication.verification_token WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM oauth.consent WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM oauth.backchannel_authentication_request WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM oauth.device_authorization WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM oauth.authorization_request WHERE tenant_id = $1 AND consent_user_id = $2",
    // What the person agreed to in authorization details: the grants and
    // the families stay, revoked, until their own cleanup.
    "UPDATE oauth.authorization_grant SET authorization_details = NULL \
     WHERE tenant_id = $1 AND user_id = $2",
    "UPDATE oauth.refresh_token_family SET moved_authorization_details = NULL \
     WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM identity.break_glass_account WHERE tenant_id = $1 AND user_id = $2",
    "DELETE FROM identity.organization_invitation WHERE tenant_id = $1 AND accepted_by = $2",
    "DELETE FROM provisioning.user_attribute WHERE tenant_id = $1 AND user_id = $2",
];

/// Removals by what the person's login identifiers are counted and sent
/// to: `$2` holds the person's email addresses, normalized, and their
/// phone number, and `$3` the keys their attempts are counted by, before
/// hashing.
const BY_IDENTIFIERS: [&str; 8] = [
    "DELETE FROM authentication.verification_token WHERE tenant_id = $1 AND lower(email) = ANY($2)",
    "DELETE FROM notification.message WHERE tenant_id = $1 AND lower(recipient) = ANY($2)",
    "DELETE FROM federation.pending_authorization WHERE tenant_id = $1 AND lower(answer_email) = ANY($2)",
    "DELETE FROM identity.organization_invitation WHERE tenant_id = $1 AND lower(email) = ANY($2)",
    "DELETE FROM authentication.attempt_counter WHERE tenant_id = $1 \
     AND subject_kind IN ('identifier', 'text_message_number') AND subject_key IN \
     (SELECT sha256(convert_to(key, 'UTF8')) FROM unnest($3::text[]) AS key)",
    "DELETE FROM authentication.email_sign_in WHERE tenant_id = $1 AND identifier_key IN \
     (SELECT sha256(convert_to(key, 'UTF8')) FROM unnest($3::text[]) AS key)",
    "DELETE FROM authentication.transaction WHERE tenant_id = $1 AND identifier_key IN \
     (SELECT sha256(convert_to(key, 'UTF8')) FROM unnest($3::text[]) AS key)",
    "DELETE FROM authentication.text_message_code WHERE tenant_id = $1 AND number_key IN \
     (SELECT sha256(convert_to(key, 'UTF8')) FROM unnest($3::text[]) AS key)",
];

/// The keys the authentication context counts attempts at an identifier
/// by: the identifier itself, and for an address, asking to register, to
/// recover and to sign in by email.
fn counted_keys(identifiers: &[(IdentifierKind, String)]) -> Vec<String> {
    let mut keys = Vec::new();
    for (kind, normalized) in identifiers {
        keys.push(format!("{}:{normalized}", kind.as_str()));
        if *kind == IdentifierKind::Email {
            for scope in ["registration", "recovery", "email_sign_in"] {
                keys.push(format!("{scope}:{normalized}"));
            }
        }
    }
    keys
}

#[async_trait::async_trait]
impl PersonalDataEraser for PgPersonalDataEraser {
    async fn erase(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        identifiers: &[(IdentifierKind, String)],
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let recipients: Vec<String> = identifiers
            .iter()
            .filter(|(kind, _)| matches!(kind, IdentifierKind::Email | IdentifierKind::Phone))
            .map(|(_, normalized)| normalized.to_lowercase())
            .collect();
        let keys = counted_keys(identifiers);
        let connection = connection(uow)?;
        for statement in BY_PERSON {
            sqlx::query(statement)
                .bind(tenant.as_uuid())
                .bind(person.as_uuid())
                .execute(&mut *connection)
                .await
                .map_err(|e| database_error(&e))?;
        }
        for statement in BY_IDENTIFIERS {
            sqlx::query(statement)
                .bind(tenant.as_uuid())
                .bind(&recipients)
                .bind(&keys)
                .execute(&mut *connection)
                .await
                .map_err(|e| database_error(&e))?;
        }
        // The history of consents, which the application's role may not
        // change itself (migration 0176).
        sqlx::query("SELECT oauth.erase_consent_history($1)")
            .bind(person.as_uuid())
            .execute(&mut *connection)
            .await
            .map_err(|e| database_error(&e))?;
        sqlx::query(
            r#"DELETE FROM "authorization".decision_log
               WHERE tenant_id = $1 AND subject_kind = 'user' AND subject_id = $2"#,
        )
        .bind(tenant.as_uuid())
        .bind(person.to_string())
        .execute(&mut *connection)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_counted_by_every_key_the_authentication_context_uses() {
        let keys = counted_keys(&[
            (IdentifierKind::Email, "ana@example.com".to_owned()),
            (IdentifierKind::Username, "ana".to_owned()),
            (IdentifierKind::Phone, "+5511912345678".to_owned()),
        ]);
        assert_eq!(
            keys,
            [
                "email:ana@example.com",
                "registration:ana@example.com",
                "recovery:ana@example.com",
                "email_sign_in:ana@example.com",
                "username:ana",
                "phone:+5511912345678",
            ]
        );
    }

    #[test]
    fn no_table_is_both_erased_and_kept() {
        for table in ERASED_TABLES {
            assert!(
                KEPT_TABLES.iter().all(|(kept, _)| *kept != table),
                "{table}"
            );
        }
    }
}
