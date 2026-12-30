//! PostgreSQL storage for the OAuth context.
//!
//! See `docs/architecture/contexts/oauth.md`, "Storage".

use crate::listing::{self, Bound, Listed};
use crate::uow::{connection, database_error};
use hodor_kernel::Page;
use hodor_kernel::list::ListQuery;
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};
use hodor_oauth::api::{
    Application, ApplicationId, ApplicationSettings, ApplicationSnapshot, ApplicationStore,
    ApplicationType, Audience, AuthenticationMethod, BackchannelDeliveryMode,
    BackchannelSigningAlgorithm, BrowserAccessTokens, CertificateSubject, Client, ClientId,
    ClientKey, ClientSecret, ClientSecretHash, ClientSecretId, ClientSettings, ClientSnapshot,
    ClientStore, ClientType, EncryptionChoice, ExchangeRule, GrantType, IdTokenAlgorithm,
    LinkerdIdentity, RegistrationAccessTokenHash, RequestObjectAlgorithm, ResourceServer,
    ResourceServerId, ResourceServerSettings, ResourceServerSnapshot, ResourceServerStore,
    ResponseType, SamlClient, SamlClientId, SamlRelease, ScopeDefinition, SecurityProfile,
    SelfRegistration, SpiffeId, Status, SubjectKind, SubjectType, TokenPolicy, WorkloadIdentity,
};
use sqlx::PgConnection;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;
use time::Duration;

const CLIENT_APPLICATION_CONSTRAINT: &str = "client_application_fk";
const SERVER_APPLICATION_CONSTRAINT: &str = "resource_server_application_fk";
const AUDIENCE_CONSTRAINT: &str = "resource_server_audience_unique";
const ONE_SERVER_CONSTRAINT: &str = "resource_server_application_unique";
fn linkerd_identity_taken() -> DomainError {
    DomainError::conflict(
        "oauth.client_linkerd_identity_taken",
        "a client of the tenant acting as another principal is bound to this Linkerd identity",
    )
}

fn spiffe_id_taken() -> DomainError {
    DomainError::conflict(
        "oauth.client_spiffe_id_taken",
        "a client of the tenant acting as another principal is bound to this SPIFFE identifier",
    )
}

/// Refuses `client` if a client of the tenant acting as another principal
/// is bound to its identity: an identity binds the clients of one service
/// account (Decision 0058). The transaction-scoped advisory lock on the
/// tenant and the identity makes two writes binding it at once wait for
/// each other, so both cannot pass the check.
async fn check_identity(
    connection: &mut PgConnection,
    tenant: Uuid,
    client: &Client,
) -> Result<(), DomainError> {
    let settings = &client.snapshot().settings;
    let Some(identity) = settings.workload_identity() else {
        return Ok(());
    };
    let (column, taken): (&str, fn() -> DomainError) = match identity {
        WorkloadIdentity::Spiffe(_) => ("spiffe_id", spiffe_id_taken),
        WorkloadIdentity::Linkerd(_) => ("linkerd_identity", linkerd_identity_taken),
    };
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtextextended('oauth.client_identity:' || $1::text || ':' || $2, 0))",
    )
    .bind(tenant)
    .bind(identity.as_str())
    .execute(&mut *connection)
    .await
    .map_err(get)?;
    let other: Option<(i32,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT 1 FROM oauth.client
         WHERE tenant_id = $1 AND {column} = $2 AND id <> $3
           AND principal_id IS DISTINCT FROM $4
         LIMIT 1"
    )))
    .bind(tenant)
    .bind(identity.as_str())
    .bind(client.id().as_uuid())
    .bind(settings.principal.map(|principal| principal.as_uuid()))
    .fetch_optional(&mut *connection)
    .await
    .map_err(get)?;
    match other {
        Some(_) => Err(taken()),
        None => Ok(()),
    }
}

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "oauth.stored_data_invalid",
        "stored OAuth data could not be read",
    )
    .with_detail(what.to_owned())
}

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn version_of(version: u32) -> Result<i32, DomainError> {
    i32::try_from(version).map_err(|_| corrupted("version out of range"))
}

fn stored_version(row: &PgRow) -> Result<u32, DomainError> {
    let version: i32 = row.try_get("version").map_err(get)?;
    u32::try_from(version).map_err(|_| corrupted("negative version"))
}

fn seconds(duration: Duration) -> Result<i32, DomainError> {
    i32::try_from(duration.whole_seconds()).map_err(|_| corrupted("duration out of range"))
}

fn application_not_found() -> DomainError {
    DomainError::not_found(
        "oauth.application_not_found",
        "there is no such application",
    )
}

fn modified(code: &'static str) -> DomainError {
    DomainError::conflict(code, "it was changed by someone else; read it again")
}

/// [`ApplicationStore`] on `oauth.application`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgApplicationStore;

fn application_from(row: &PgRow) -> Result<Application, DomainError> {
    let status: String = row.try_get("status").map_err(get)?;
    Ok(Application::from_snapshot(ApplicationSnapshot {
        id: ApplicationId::from_uuid(row.try_get("id").map_err(get)?),
        settings: ApplicationSettings {
            name: row.try_get("name").map_err(get)?,
            first_party: row.try_get("first_party").map_err(get)?,
        },
        status: Status::from_stored(&status)?,
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
        version: stored_version(row)?,
    }))
}

fn saml_client_from(row: &PgRow) -> Result<SamlClient, DomainError> {
    Ok(SamlClient {
        id: SamlClientId::from_uuid(row.try_get("id").map_err(get)?),
        application_id: ApplicationId::from_uuid(row.try_get("application_id").map_err(get)?),
        entity_id: row.try_get("entity_id").map_err(get)?,
        assertion_consumer_service: row.try_get("assertion_consumer_service").map_err(get)?,
        encryption_certificate: row.try_get("encryption_certificate").map_err(get)?,
        single_logout_service: row.try_get("single_logout_service").map_err(get)?,
        signing_certificates: row.try_get("signing_certificates").map_err(get)?,
        release: SamlRelease::parse(
            row.try_get("email_name_id").map_err(get)?,
            &row.try_get("attributes").map_err(get)?,
        )?,
    })
}

const APPLICATION_COLUMNS: &str = "id, name, first_party, status, created_at, updated_at, version";

#[async_trait::async_trait]
impl ApplicationStore for PgApplicationStore {
    async fn saml_by_entity(
        &self,
        uow: &mut dyn UnitOfWork,
        entity: &str,
    ) -> Result<Option<SamlClient>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(
            "SELECT c.id, c.application_id, c.entity_id, c.assertion_consumer_service, c.email_name_id, c.attributes, c.signing_certificates, c.single_logout_service, c.encryption_certificate
             FROM oauth.saml_client c JOIN oauth.application a
               ON (a.tenant_id, a.id) = (c.tenant_id, c.application_id)
             WHERE c.tenant_id = $1 AND c.entity_id = $2 AND a.status = 'enabled'
               FOR SHARE OF a, c",
        )
        .bind(tenant.as_uuid())
        .bind(entity)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        row.as_ref().map(saml_client_from).transpose()
    }

    async fn reserve_saml_request(
        &self,
        uow: &mut dyn UnitOfWork,
        client: SamlClientId,
        request: &str,
        consent: Option<[u8; 32]>,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let db = connection(uow)?;
        sqlx::query("DELETE FROM oauth.saml_request WHERE tenant_id=$1 AND expires_at <= $2")
            .bind(tenant.as_uuid())
            .bind(now)
            .execute(&mut *db)
            .await
            .map_err(get)?;
        let result = sqlx::query(
            "INSERT INTO oauth.saml_request (tenant_id,client_id,request_id,expires_at,consent_hash)
            VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(client.as_uuid())
        .bind(request)
        .bind(now + Duration::minutes(7))
        .bind(consent.as_ref().map(|hash| hash.as_slice()))
        .execute(db)
        .await
        .map_err(get)?;
        Ok(result.rows_affected() == 1)
    }

    async fn take_saml_consent(
        &self,
        uow: &mut dyn UnitOfWork,
        client: SamlClientId,
        request: &str,
        consent: [u8; 32],
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let result = sqlx::query(
            "UPDATE oauth.saml_request SET consent_hash=NULL
             WHERE tenant_id=$1 AND client_id=$2 AND request_id=$3
               AND consent_hash=$4 AND expires_at > $5",
        )
        .bind(tenant.as_uuid())
        .bind(client.as_uuid())
        .bind(request)
        .bind(consent.as_slice())
        .bind(now + Duration::minutes(2))
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(result.rows_affected() == 1)
    }

    async fn register_saml(
        &self,
        uow: &mut dyn UnitOfWork,
        client: &SamlClient,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let db = connection(uow)?;
        // Serialize admission for the limit. The unique constraint also
        // covers simultaneous registration under different applications.
        sqlx::query("SELECT id FROM oauth.application WHERE tenant_id=$1 AND id=$2 FOR UPDATE")
            .bind(tenant.as_uuid())
            .bind(client.application_id.as_uuid())
            .fetch_optional(&mut *db)
            .await
            .map_err(get)?
            .ok_or_else(application_not_found)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth.saml_client WHERE tenant_id=$1 AND application_id=$2",
        )
        .bind(tenant.as_uuid())
        .bind(client.application_id.as_uuid())
        .fetch_one(&mut *db)
        .await
        .map_err(get)?;
        if count >= 20 {
            return Err(DomainError::conflict(
                "oauth.too_many_saml_clients",
                "the application already has 20 SAML clients",
            ));
        }
        let written = sqlx::query(
            "INSERT INTO oauth.saml_client
               (tenant_id, id, application_id, entity_id, assertion_consumer_service, email_name_id, attributes, signing_certificates, single_logout_service, encryption_certificate)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (tenant_id, entity_id) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(client.id.as_uuid())
        .bind(client.application_id.as_uuid())
        .bind(&client.entity_id)
        .bind(&client.assertion_consumer_service)
        .bind(client.release.email_name_id)
        .bind(client.release.mappings())
        .bind(&client.signing_certificates)
        .bind(&client.single_logout_service)
        .bind(&client.encryption_certificate)
        .execute(db)
        .await
        .map_err(get)?;
        if written.rows_affected() == 0 {
            return Err(DomainError::conflict(
                "oauth.saml_entity_taken",
                "the entity is already registered",
            ));
        }
        Ok(())
    }

    async fn saml_clients(
        &self,
        uow: &mut dyn UnitOfWork,
        application_id: ApplicationId,
    ) -> Result<Vec<SamlClient>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows = sqlx::query(
            "SELECT id, application_id, entity_id, assertion_consumer_service, email_name_id, attributes, signing_certificates, single_logout_service, encryption_certificate FROM oauth.saml_client
           WHERE tenant_id=$1 AND application_id=$2 ORDER BY entity_id",
        )
        .bind(tenant.as_uuid())
        .bind(application_id.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        rows.iter().map(saml_client_from).collect()
    }

    async fn remember_saml(
        &self,
        uow: &mut dyn UnitOfWork,
        client: SamlClientId,
        session: hodor_session::api::SessionId,
        binding: hodor_kernel::SealedSecret,
        expires: Timestamp,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let db = connection(uow)?;
        sqlx::query("DELETE FROM oauth.saml_participant WHERE tenant_id=$1 AND expires_at<=$2")
            .bind(tenant.as_uuid())
            .bind(now)
            .execute(&mut *db)
            .await
            .map_err(get)?;
        sqlx::query(
            "INSERT INTO oauth.saml_participant(tenant_id,client_id,session_id,binding,expires_at)
           VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant_id,session_id,client_id)
           DO UPDATE SET binding=EXCLUDED.binding, expires_at=EXCLUDED.expires_at",
        )
        .bind(tenant.as_uuid())
        .bind(client.as_uuid())
        .bind(session.as_uuid())
        .bind(binding.as_bytes())
        .bind(expires)
        .execute(db)
        .await
        .map_err(get)?;
        Ok(())
    }

    async fn saml_participants(
        &self,
        uow: &mut dyn UnitOfWork,
        session: hodor_session::api::SessionId,
        now: Timestamp,
    ) -> Result<Vec<(SamlClient, hodor_kernel::SealedSecret)>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows = sqlx::query(
            "SELECT c.*,p.binding FROM oauth.saml_participant p
          JOIN oauth.saml_client c ON (c.tenant_id,c.id)=(p.tenant_id,p.client_id)
          JOIN oauth.application a ON (a.tenant_id,a.id)=(c.tenant_id,c.application_id)
          WHERE p.tenant_id=$1 AND p.session_id=$2 AND p.expires_at>$3 AND a.status='enabled'
          AND c.single_logout_service IS NOT NULL ORDER BY c.id FOR SHARE OF a,c,p",
        )
        .bind(tenant.as_uuid())
        .bind(session.as_uuid())
        .bind(now)
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        rows.iter()
            .map(|row| {
                Ok((
                    saml_client_from(row)?,
                    hodor_kernel::SealedSecret::from_stored(row.try_get("binding").map_err(get)?),
                ))
            })
            .collect()
    }

    async fn rotate_saml(
        &self,
        uow: &mut dyn UnitOfWork,
        application: ApplicationId,
        id: SamlClientId,
        previous: &[String],
        next: &[String],
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let updated = sqlx::query(
            "UPDATE oauth.saml_client SET signing_certificates=$5
            WHERE tenant_id=$1 AND application_id=$2 AND id=$3 AND signing_certificates=$4",
        )
        .bind(tenant.as_uuid())
        .bind(application.as_uuid())
        .bind(id.as_uuid())
        .bind(previous)
        .bind(next)
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(updated.rows_affected() == 1)
    }

    async fn remove_saml(
        &self,
        uow: &mut dyn UnitOfWork,
        application: ApplicationId,
        id: SamlClientId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM oauth.saml_client WHERE tenant_id=$1 AND application_id=$2 AND id=$3",
        )
        .bind(tenant.as_uuid())
        .bind(application.as_uuid())
        .bind(id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(removed.rows_affected() == 1)
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        application: &Application,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = application.snapshot();
        sqlx::query(
            "INSERT INTO oauth.application
                 (tenant_id, id, name, first_party, status, created_at, updated_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.settings.name)
        .bind(state.settings.first_party)
        .bind(state.status.as_str())
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        application: &Application,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = application.snapshot();
        let updated = sqlx::query(
            "UPDATE oauth.application
             SET name = $3, first_party = $4, status = $5, updated_at = $6,
                 version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $7",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.settings.name)
        .bind(state.settings.first_party)
        .bind(state.status.as_str())
        .bind(state.updated_at)
        .bind(version_of(state.version)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if updated.rows_affected() == 1 {
            Ok(())
        } else {
            Err(modified("oauth.application_modified_concurrently"))
        }
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ApplicationId,
    ) -> Result<Option<Application>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {APPLICATION_COLUMNS} FROM oauth.application
             WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(application_from)
        .transpose()
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<Application>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {APPLICATION_COLUMNS} FROM oauth.application
             WHERE tenant_id = $1 ORDER BY created_at, id"
        )))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(application_from)
        .collect()
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &ListQuery,
    ) -> Result<Page<Application>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let ids = listing::find(connection(uow)?, tenant, &APPLICATIONS, &[], query).await?;
        let mut found = Vec::with_capacity(ids.len());
        for (id, position) in ids {
            if let Some(item) = self.get(uow, ApplicationId::from_uuid(id)).await? {
                found.push((item, position));
            }
        }
        Ok(query.page(found))
    }
}

/// A client's exchange rules as they are stored.
fn exchange_rules_of(settings: &ClientSettings) -> serde_json::Value {
    serde_json::Value::Array(
        settings
            .exchange_rules
            .iter()
            .map(|rule| {
                serde_json::json!({
                    "subject_audience": rule.subject_audience,
                    "audience": rule.audience,
                })
            })
            .collect(),
    )
}

fn exchange_rules_from(stored: &serde_json::Value) -> Result<Vec<ExchangeRule>, DomainError> {
    let invalid = || corrupted("exchange rules");
    stored
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|rule| {
            let text = |name: &str| {
                rule.get(name)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(invalid)
            };
            Ok(ExchangeRule {
                subject_audience: text("subject_audience")?,
                audience: text("audience")?,
            })
        })
        .collect()
}

/// [`ClientStore`] on `oauth.client`, `oauth.client_secret` and
/// `oauth.client_key`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgClientStore;

const CLIENT_COLUMNS: &str = "id, application_id, name, client_type, authentication_method, \
     grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes, require_pkce, \
     id_token_algorithm, access_token_seconds, id_token_seconds, refresh_token_seconds, \
     refresh_idle_seconds, consent_seconds, status, created_at, updated_at, version, principal_id, \
     exchange_rules, backchannel_logout_uri, backchannel_logout_session_required, subject_type, \
     sector_identifier_uri, spiffe_id, linkerd_identity, request_object_signing_alg, \
     certificate_bound_access_tokens, default_max_age, default_acr_values, require_auth_time, \
     userinfo_signed_response_alg, require_pushed_authorization_requests, \
     request_uris, jwks_uri, response_types, application_type, client_uri, logo_uri, policy_uri, \
     tos_uri, registered, registered_from, \
     frontchannel_logout_uri, frontchannel_logout_session_required, browser_access_tokens, \
     initiate_login_uri, registration_token_hash, dpop_bound_access_tokens, security_profile, certificate_subject_kind, certificate_subject, \
     authorization_signed_response_alg, introspection_signed_response_alg, \
     backchannel_token_delivery_mode, backchannel_authentication_request_signing_alg, \
     id_token_encrypted_response_alg, id_token_encrypted_response_enc, \
     userinfo_encrypted_response_alg, userinfo_encrypted_response_enc, \
     request_object_encryption_alg, request_object_encryption_enc, \
     authorization_encrypted_response_alg, authorization_encrypted_response_enc, \
     introspection_encrypted_response_alg, introspection_encrypted_response_enc, \
     backchannel_client_notification_endpoint, allowed_origins, authorization_details_types";

/// A client's subject value, from its two columns.
fn subject_of(row: &PgRow) -> Result<Option<CertificateSubject>, DomainError> {
    let kind: Option<String> = row.try_get("certificate_subject_kind").map_err(get)?;
    let value: Option<String> = row.try_get("certificate_subject").map_err(get)?;
    match (kind, value) {
        (None, None) => Ok(None),
        (Some(kind), Some(value)) => SubjectKind::parse(&kind)
            .and_then(|kind| CertificateSubject::parse(kind, &value))
            .map(Some)
            .map_err(|_| corrupted("subject value")),
        _ => Err(corrupted("subject value")),
    }
}

/// The encryption a client chose, as its two columns `{prefix}_alg` and
/// `{prefix}_enc` hold it.
fn encryption_of(row: &PgRow, prefix: &str) -> Result<Option<EncryptionChoice>, DomainError> {
    let algorithm: Option<String> = row
        .try_get(format!("{prefix}_alg").as_str())
        .map_err(|error| database_error(&error))?;
    let content: Option<String> = row
        .try_get(format!("{prefix}_enc").as_str())
        .map_err(|error| database_error(&error))?;
    EncryptionChoice::parse(prefix, algorithm.as_deref(), content.as_deref())
        .map_err(|_| corrupted("encryption"))
}

/// The two columns of an encryption a client chose.
fn encryption_columns(
    choice: Option<EncryptionChoice>,
) -> (Option<&'static str>, Option<&'static str>) {
    choice.map_or((None, None), |choice| {
        (
            Some(choice.key_management.as_str()),
            Some(choice.content.as_str()),
        )
    })
}

/// A client's default max age, as the column holds it.
fn default_max_age_of(settings: &ClientSettings) -> Result<Option<i32>, DomainError> {
    settings
        .default_max_age
        .map(|seconds| i32::try_from(seconds).map_err(|_| corrupted("default max age")))
        .transpose()
}

async fn load_client(
    connection: &mut PgConnection,
    tenant: Uuid,
    row: &PgRow,
) -> Result<Client, DomainError> {
    let id: Uuid = row.try_get("id").map_err(get)?;
    let client_type: String = row.try_get("client_type").map_err(get)?;
    let method: String = row.try_get("authentication_method").map_err(get)?;
    let grants: Vec<String> = row.try_get("grant_types").map_err(get)?;
    let response_types: Vec<String> = row.try_get("response_types").map_err(get)?;
    let status: String = row.try_get("status").map_err(get)?;
    let duration = |column: &str| -> Result<Duration, DomainError> {
        let value: i32 = row.try_get(column).map_err(get)?;
        Ok(Duration::seconds(i64::from(value)))
    };
    let secrets = sqlx::query(
        "SELECT id, secret_hash, created_at, expires_at FROM oauth.client_secret
         WHERE tenant_id = $1 AND client_id = $2 ORDER BY created_at, id",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(get)?
    .iter()
    .map(|secret| {
        let hash: Vec<u8> = secret.try_get("secret_hash").map_err(get)?;
        let hash: [u8; 32] = hash
            .try_into()
            .map_err(|_| corrupted("secret hash is not 32 bytes"))?;
        Ok(ClientSecret {
            id: ClientSecretId::from_uuid(secret.try_get("id").map_err(get)?),
            hash: ClientSecretHash::from_stored(hash),
            created_at: secret.try_get("created_at").map_err(get)?,
            expires_at: secret.try_get("expires_at").map_err(get)?,
        })
    })
    .collect::<Result<Vec<_>, DomainError>>()?;
    let keys = sqlx::query(
        "SELECT key_id, jwk, added_at FROM oauth.client_key
         WHERE tenant_id = $1 AND client_id = $2 ORDER BY position",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(get)?
    .iter()
    .map(|key| {
        let jwk: serde_json::Value = key.try_get("jwk").map_err(get)?;
        let added_at: Timestamp = key.try_get("added_at").map_err(get)?;
        let key_id: String = key.try_get("key_id").map_err(get)?;
        // Read through the same rules it was stored under, which also
        // writes it in its one form; a key a client registered without a
        // `kid` is kept by its thumbprint (Decision 0091).
        ClientKey::stored(key_id, &jwk.to_string(), added_at).map_err(|_| corrupted("client key"))
    })
    .collect::<Result<Vec<_>, DomainError>>()?;
    Ok(Client::from_snapshot(ClientSnapshot {
        id: ClientId::from_uuid(id),
        application_id: ApplicationId::from_uuid(row.try_get("application_id").map_err(get)?),
        client_type: ClientType::from_stored(&client_type)?,
        settings: ClientSettings {
            name: row.try_get("name").map_err(get)?,
            authentication_method: AuthenticationMethod::parse(&method)
                .map_err(|_| corrupted("authentication method"))?,
            grant_types: grants
                .iter()
                .map(|grant| GrantType::parse(grant).map_err(|_| corrupted("grant type")))
                .collect::<Result<_, _>>()?,
            response_types: response_types
                .iter()
                .map(|kind| ResponseType::parse(kind).map_err(|_| corrupted("response type")))
                .collect::<Result<_, _>>()?,
            redirect_uris: row.try_get("redirect_uris").map_err(get)?,
            post_logout_redirect_uris: row.try_get("post_logout_redirect_uris").map_err(get)?,
            allowed_scopes: row.try_get("allowed_scopes").map_err(get)?,
            authorization_details_types: row.try_get("authorization_details_types").map_err(get)?,
            require_pkce: row.try_get("require_pkce").map_err(get)?,
            id_token_algorithm: IdTokenAlgorithm::parse(
                &row.try_get::<String, _>("id_token_algorithm")
                    .map_err(get)?,
            )
            .map_err(|_| corrupted("ID token algorithm"))?,
            userinfo_algorithm: row
                .try_get::<Option<String>, _>("userinfo_signed_response_alg")
                .map_err(get)?
                .map(|name| {
                    IdTokenAlgorithm::parse_for_userinfo(&name)
                        .map_err(|_| corrupted("UserInfo algorithm"))
                })
                .transpose()?,
            authorization_algorithm: IdTokenAlgorithm::parse_for_authorization(
                &row.try_get::<String, _>("authorization_signed_response_alg")
                    .map_err(get)?,
            )
            .map_err(|_| corrupted("authorization response algorithm"))?,
            introspection_algorithm: IdTokenAlgorithm::parse_for_introspection(
                &row.try_get::<String, _>("introspection_signed_response_alg")
                    .map_err(get)?,
            )
            .map_err(|_| corrupted("introspection algorithm"))?,
            request_object_algorithm: row
                .try_get::<Option<String>, _>("request_object_signing_alg")
                .map_err(get)?
                .map(|name| {
                    RequestObjectAlgorithm::parse(&name)
                        .map_err(|_| corrupted("request object algorithm"))
                })
                .transpose()?,
            id_token_encryption: encryption_of(row, "id_token_encrypted_response")?,
            userinfo_encryption: encryption_of(row, "userinfo_encrypted_response")?,
            request_object_encryption: encryption_of(row, "request_object_encryption")?,
            authorization_encryption: encryption_of(row, "authorization_encrypted_response")?,
            introspection_encryption: encryption_of(row, "introspection_encrypted_response")?,
            require_pushed_requests: row
                .try_get("require_pushed_authorization_requests")
                .map_err(get)?,
            backchannel_delivery_mode: row
                .try_get::<Option<String>, _>("backchannel_token_delivery_mode")
                .map_err(get)?
                .map(|name| {
                    BackchannelDeliveryMode::parse(&name)
                        .map_err(|_| corrupted("backchannel token delivery mode"))
                })
                .transpose()?,
            backchannel_notification_endpoint: row
                .try_get("backchannel_client_notification_endpoint")
                .map_err(get)?,
            backchannel_signing_algorithm: row
                .try_get::<Option<String>, _>("backchannel_authentication_request_signing_alg")
                .map_err(get)?
                .map(|name| {
                    BackchannelSigningAlgorithm::parse(&name)
                        .map_err(|_| corrupted("backchannel authentication request algorithm"))
                })
                .transpose()?,
            request_uris: row.try_get("request_uris").map_err(get)?,
            backchannel_logout_uri: row.try_get("backchannel_logout_uri").map_err(get)?,
            backchannel_logout_session_required: row
                .try_get("backchannel_logout_session_required")
                .map_err(get)?,
            frontchannel_logout_uri: row.try_get("frontchannel_logout_uri").map_err(get)?,
            allowed_origins: row.try_get("allowed_origins").map_err(get)?,
            frontchannel_logout_session_required: row
                .try_get("frontchannel_logout_session_required")
                .map_err(get)?,
            subject_type: SubjectType::parse(
                &row.try_get::<String, _>("subject_type").map_err(get)?,
            )
            .map_err(|_| corrupted("subject type"))?,
            sector_identifier_uri: row.try_get("sector_identifier_uri").map_err(get)?,
            jwks_uri: row.try_get("jwks_uri").map_err(get)?,
            default_max_age: row
                .try_get::<Option<i32>, _>("default_max_age")
                .map_err(get)?
                .map(|seconds| u32::try_from(seconds).map_err(|_| corrupted("default max age")))
                .transpose()?,
            default_acr_values: row.try_get("default_acr_values").map_err(get)?,
            require_auth_time: row.try_get("require_auth_time").map_err(get)?,
            token_policy: TokenPolicy {
                access_token: duration("access_token_seconds")?,
                id_token: duration("id_token_seconds")?,
                refresh_token: duration("refresh_token_seconds")?,
                refresh_idle: duration("refresh_idle_seconds")?,
                consent: duration("consent_seconds")?,
            },
            principal: row
                .try_get::<Option<Uuid>, _>("principal_id")
                .map_err(get)?
                .map(UserId::from_uuid),
            exchange_rules: exchange_rules_from(
                &row.try_get::<serde_json::Value, _>("exchange_rules")
                    .map_err(get)?,
            )?,
            spiffe_id: row
                .try_get::<Option<String>, _>("spiffe_id")
                .map_err(get)?
                .map(|text| SpiffeId::parse(&text).map_err(|_| corrupted("SPIFFE identifier")))
                .transpose()?,
            linkerd_identity: row
                .try_get::<Option<String>, _>("linkerd_identity")
                .map_err(get)?
                .map(|text| {
                    LinkerdIdentity::parse(&text).map_err(|_| corrupted("Linkerd identity"))
                })
                .transpose()?,
            certificate_subject: subject_of(row)?,
            certificate_bound_access_tokens: row
                .try_get("certificate_bound_access_tokens")
                .map_err(get)?,
            dpop_bound_access_tokens: row.try_get("dpop_bound_access_tokens").map_err(get)?,
            security_profile: row
                .try_get::<Option<String>, _>("security_profile")
                .map_err(get)?
                .map(|name| {
                    SecurityProfile::parse(&name).map_err(|_| corrupted("security profile"))
                })
                .transpose()?,
            application_type: row
                .try_get::<Option<String>, _>("application_type")
                .map_err(get)?
                .map(|name| {
                    ApplicationType::parse(&name).map_err(|_| corrupted("application type"))
                })
                .transpose()?,
            client_uri: row.try_get("client_uri").map_err(get)?,
            logo_uri: row.try_get("logo_uri").map_err(get)?,
            policy_uri: row.try_get("policy_uri").map_err(get)?,
            tos_uri: row.try_get("tos_uri").map_err(get)?,
            browser_access_tokens: row
                .try_get::<Option<serde_json::Value>, _>("browser_access_tokens")
                .map_err(get)?
                .map(|mark| {
                    BrowserAccessTokens::from_json(&mark)
                        .map_err(|_| corrupted("mark for access tokens through the browser"))
                })
                .transpose()?,
            initiate_login_uri: row.try_get("initiate_login_uri").map_err(get)?,
        },
        secrets,
        keys,
        status: Status::from_stored(&status)?,
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
        version: stored_version(row)?,
        self_registration: self_registration_of(row)?,
    }))
}

/// What a client that registered itself keeps of it, if it did.
fn self_registration_of(row: &PgRow) -> Result<Option<SelfRegistration>, DomainError> {
    if !row.try_get::<bool, _>("registered").map_err(get)? {
        return Ok(None);
    }
    let address_hash = row
        .try_get::<Option<Vec<u8>>, _>("registered_from")
        .map_err(get)?
        .map(|hash| {
            <[u8; 32]>::try_from(hash).map_err(|_| corrupted("registered address is not 32 bytes"))
        })
        .transpose()?;
    let token_hash = row
        .try_get::<Option<Vec<u8>>, _>("registration_token_hash")
        .map_err(get)?
        .map(|hash| {
            <[u8; 32]>::try_from(hash)
                .map(RegistrationAccessTokenHash::from_stored)
                .map_err(|_| corrupted("registration access token hash is not 32 bytes"))
        })
        .transpose()?;
    Ok(Some(SelfRegistration {
        address_hash,
        token_hash,
    }))
}

/// The hash of a registered client's registration access token, as the
/// column holds it.
fn token_hash_of(client: &Client) -> Option<Vec<u8>> {
    client
        .snapshot()
        .self_registration
        .and_then(|registered| registered.token_hash)
        .map(|hash| hash.as_bytes().to_vec())
}

/// Writes the secrets and keys of a client, which has none stored.
async fn insert_parts(
    connection: &mut PgConnection,
    tenant: Uuid,
    client: &Client,
) -> Result<(), DomainError> {
    let state = client.snapshot();
    for secret in &state.secrets {
        sqlx::query(
            "INSERT INTO oauth.client_secret
                 (tenant_id, client_id, id, secret_hash, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(secret.id.as_uuid())
        .bind(secret.hash.as_bytes().as_slice())
        .bind(secret.created_at)
        .bind(secret.expires_at)
        .execute(&mut *connection)
        .await
        .map_err(get)?;
    }
    for (position, key) in state.keys.iter().enumerate() {
        let jwk: serde_json::Value =
            serde_json::from_str(&key.jwk).map_err(|_| corrupted("client key is not JSON"))?;
        sqlx::query(
            "INSERT INTO oauth.client_key
                 (tenant_id, client_id, key_id, jwk, position, added_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(&key.key_id)
        .bind(sqlx::types::Json(jwk))
        .bind(i32::try_from(position).map_err(|_| corrupted("too many keys"))?)
        .bind(key.added_at)
        .execute(&mut *connection)
        .await
        .map_err(get)?;
    }
    Ok(())
}

fn response_type_names(settings: &ClientSettings) -> Vec<&'static str> {
    settings
        .response_types
        .iter()
        .map(|kind| kind.as_str())
        .collect()
}

/// The mark for access tokens through the browser, as its column holds it.
fn mark_of(settings: &ClientSettings) -> Option<serde_json::Value> {
    settings
        .browser_access_tokens
        .as_ref()
        .map(BrowserAccessTokens::to_json)
}

fn grant_names(settings: &ClientSettings) -> Vec<&'static str> {
    settings
        .grant_types
        .iter()
        .map(|grant| grant.as_str())
        .collect()
}

#[async_trait::async_trait]
impl ClientStore for PgClientStore {
    async fn insert(&self, uow: &mut dyn UnitOfWork, client: &Client) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let state = client.snapshot();
        let settings = &state.settings;
        let policy = settings.token_policy;
        let connection = connection(uow)?;
        check_identity(connection, tenant, client).await?;
        let inserted = sqlx::query(
            "INSERT INTO oauth.client
                 (tenant_id, id, application_id, name, client_type, authentication_method,
                  grant_types, redirect_uris, post_logout_redirect_uris, allowed_scopes,
                  require_pkce, access_token_seconds, id_token_seconds, refresh_token_seconds,
                  refresh_idle_seconds, consent_seconds, status, created_at, updated_at,
                  id_token_algorithm, principal_id, exchange_rules, backchannel_logout_uri,
                  backchannel_logout_session_required, subject_type, sector_identifier_uri,
                  spiffe_id, linkerd_identity, request_object_signing_alg,
                  certificate_bound_access_tokens, default_max_age, default_acr_values,
                  require_auth_time, userinfo_signed_response_alg,
                  require_pushed_authorization_requests, request_uris, jwks_uri, response_types,
                  application_type, client_uri, logo_uri, policy_uri, tos_uri, registered,
                  registered_from, frontchannel_logout_uri, frontchannel_logout_session_required,
                  browser_access_tokens, initiate_login_uri, registration_token_hash,
                  dpop_bound_access_tokens, security_profile,
                  certificate_subject_kind, certificate_subject,
                  authorization_signed_response_alg, introspection_signed_response_alg,
                  backchannel_token_delivery_mode, backchannel_authentication_request_signing_alg,
                  id_token_encrypted_response_alg, id_token_encrypted_response_enc,
                  userinfo_encrypted_response_alg, userinfo_encrypted_response_enc,
                  request_object_encryption_alg, request_object_encryption_enc,
                  authorization_encrypted_response_alg, authorization_encrypted_response_enc,
                  introspection_encrypted_response_alg, introspection_encrypted_response_enc,
                  backchannel_client_notification_endpoint, allowed_origins,
                  authorization_details_types, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                     $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28,
                     $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39, $40, $41, $42,
                     $43, $44, $45, $46, $47, $48, $49, $50, $51, $52, $53, $54, $55, $56,
                     $57, $58, $59, $60, $61, $62, $63, $64, $65, $66,
                     $67, $68, $69, $70, $71, 0)",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(state.application_id.as_uuid())
        .bind(&settings.name)
        .bind(state.client_type.as_str())
        .bind(settings.authentication_method.as_str())
        .bind(grant_names(settings))
        .bind(&settings.redirect_uris)
        .bind(&settings.post_logout_redirect_uris)
        .bind(&settings.allowed_scopes)
        .bind(settings.require_pkce)
        .bind(seconds(policy.access_token)?)
        .bind(seconds(policy.id_token)?)
        .bind(seconds(policy.refresh_token)?)
        .bind(seconds(policy.refresh_idle)?)
        .bind(seconds(policy.consent)?)
        .bind(state.status.as_str())
        .bind(state.created_at)
        .bind(state.updated_at)
        .bind(settings.id_token_algorithm.as_str())
        .bind(settings.principal.map(|principal| principal.as_uuid()))
        .bind(exchange_rules_of(settings))
        .bind(settings.backchannel_logout_uri.as_deref())
        .bind(settings.backchannel_logout_session_required)
        .bind(settings.subject_type.as_str())
        .bind(settings.sector_identifier_uri.as_deref())
        .bind(settings.spiffe_id.as_ref().map(SpiffeId::as_str))
        .bind(
            settings
                .linkerd_identity
                .as_ref()
                .map(LinkerdIdentity::as_str),
        )
        .bind(
            settings
                .request_object_algorithm
                .map(RequestObjectAlgorithm::as_str),
        )
        .bind(settings.certificate_bound_access_tokens)
        .bind(default_max_age_of(settings)?)
        .bind(&settings.default_acr_values)
        .bind(settings.require_auth_time)
        .bind(settings.userinfo_algorithm.map(IdTokenAlgorithm::as_str))
        .bind(settings.require_pushed_requests)
        .bind(&settings.request_uris)
        .bind(settings.jwks_uri.as_deref())
        .bind(response_type_names(settings))
        .bind(settings.application_type.map(ApplicationType::as_str))
        .bind(settings.client_uri.as_deref())
        .bind(settings.logo_uri.as_deref())
        .bind(settings.policy_uri.as_deref())
        .bind(settings.tos_uri.as_deref())
        .bind(state.self_registration.is_some())
        .bind(
            state
                .self_registration
                .and_then(|registered| registered.address_hash)
                .map(|hash| hash.to_vec()),
        )
        .bind(settings.frontchannel_logout_uri.as_deref())
        .bind(settings.frontchannel_logout_session_required)
        .bind(mark_of(settings))
        .bind(settings.initiate_login_uri.as_deref())
        .bind(token_hash_of(client))
        .bind(settings.dpop_bound_access_tokens)
        .bind(settings.security_profile.map(SecurityProfile::as_str))
        .bind(
            settings
                .certificate_subject
                .as_ref()
                .map(|subject| subject.kind().as_str()),
        )
        .bind(
            settings
                .certificate_subject
                .as_ref()
                .map(CertificateSubject::value),
        )
        .bind(settings.authorization_algorithm.as_str())
        .bind(settings.introspection_algorithm.as_str())
        .bind(
            settings
                .backchannel_delivery_mode
                .map(BackchannelDeliveryMode::as_str),
        )
        .bind(
            settings
                .backchannel_signing_algorithm
                .map(BackchannelSigningAlgorithm::as_str),
        )
        .bind(encryption_columns(settings.id_token_encryption).0)
        .bind(encryption_columns(settings.id_token_encryption).1)
        .bind(encryption_columns(settings.userinfo_encryption).0)
        .bind(encryption_columns(settings.userinfo_encryption).1)
        .bind(encryption_columns(settings.request_object_encryption).0)
        .bind(encryption_columns(settings.request_object_encryption).1)
        .bind(encryption_columns(settings.authorization_encryption).0)
        .bind(encryption_columns(settings.authorization_encryption).1)
        .bind(encryption_columns(settings.introspection_encryption).0)
        .bind(encryption_columns(settings.introspection_encryption).1)
        .bind(settings.backchannel_notification_endpoint.as_deref())
        .bind(&settings.allowed_origins)
        .bind(&settings.authorization_details_types)
        .execute(&mut *connection)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some(CLIENT_APPLICATION_CONSTRAINT) =>
            {
                return Err(application_not_found());
            }
            Err(error) => return Err(database_error(&error)),
        }
        insert_parts(connection, tenant, client).await
    }

    async fn update(&self, uow: &mut dyn UnitOfWork, client: &Client) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let state = client.snapshot();
        let settings = &state.settings;
        let policy = settings.token_policy;
        let connection = connection(uow)?;
        check_identity(connection, tenant, client).await?;
        // The type and the application never change, so they are not
        // written.
        let updated = sqlx::query(
            "UPDATE oauth.client
             SET name = $3, authentication_method = $4, grant_types = $5, redirect_uris = $6,
                 post_logout_redirect_uris = $7, allowed_scopes = $8, require_pkce = $9,
                 access_token_seconds = $10, id_token_seconds = $11,
                 refresh_token_seconds = $12, refresh_idle_seconds = $13,
                 consent_seconds = $14, status = $15, updated_at = $16,
                 id_token_algorithm = $18, principal_id = $19, exchange_rules = $20,
                 backchannel_logout_uri = $21, backchannel_logout_session_required = $22,
                 subject_type = $23, sector_identifier_uri = $24, spiffe_id = $25,
                 linkerd_identity = $26, request_object_signing_alg = $27,
                 certificate_bound_access_tokens = $28,
                 default_max_age = $29, default_acr_values = $30, require_auth_time = $31,
                 userinfo_signed_response_alg = $32,
                 require_pushed_authorization_requests = $33, request_uris = $34,
                 jwks_uri = $35,
                 response_types = $36,
                 application_type = $37, client_uri = $38, logo_uri = $39, policy_uri = $40,
                 tos_uri = $41,
                 frontchannel_logout_uri = $42, frontchannel_logout_session_required = $43,
                 browser_access_tokens = $44,
                 initiate_login_uri = $45, registration_token_hash = $46,
                 dpop_bound_access_tokens = $47, security_profile = $48,
                 certificate_subject_kind = $49, certificate_subject = $50,
                 authorization_signed_response_alg = $51,
                 introspection_signed_response_alg = $52,
                 backchannel_token_delivery_mode = $53,
                 backchannel_authentication_request_signing_alg = $54,
                 id_token_encrypted_response_alg = $55, id_token_encrypted_response_enc = $56,
                 userinfo_encrypted_response_alg = $57, userinfo_encrypted_response_enc = $58,
                 request_object_encryption_alg = $59, request_object_encryption_enc = $60,
                 authorization_encrypted_response_alg = $61,
                 authorization_encrypted_response_enc = $62,
                 introspection_encrypted_response_alg = $63,
                 introspection_encrypted_response_enc = $64,
                 backchannel_client_notification_endpoint = $65,
                 allowed_origins = $66,
                 authorization_details_types = $67,
                 version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $17",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(&settings.name)
        .bind(settings.authentication_method.as_str())
        .bind(grant_names(settings))
        .bind(&settings.redirect_uris)
        .bind(&settings.post_logout_redirect_uris)
        .bind(&settings.allowed_scopes)
        .bind(settings.require_pkce)
        .bind(seconds(policy.access_token)?)
        .bind(seconds(policy.id_token)?)
        .bind(seconds(policy.refresh_token)?)
        .bind(seconds(policy.refresh_idle)?)
        .bind(seconds(policy.consent)?)
        .bind(state.status.as_str())
        .bind(state.updated_at)
        .bind(version_of(state.version)?)
        .bind(settings.id_token_algorithm.as_str())
        .bind(settings.principal.map(|principal| principal.as_uuid()))
        .bind(exchange_rules_of(settings))
        .bind(settings.backchannel_logout_uri.as_deref())
        .bind(settings.backchannel_logout_session_required)
        .bind(settings.subject_type.as_str())
        .bind(settings.sector_identifier_uri.as_deref())
        .bind(settings.spiffe_id.as_ref().map(SpiffeId::as_str))
        .bind(
            settings
                .linkerd_identity
                .as_ref()
                .map(LinkerdIdentity::as_str),
        )
        .bind(
            settings
                .request_object_algorithm
                .map(RequestObjectAlgorithm::as_str),
        )
        .bind(settings.certificate_bound_access_tokens)
        .bind(default_max_age_of(settings)?)
        .bind(&settings.default_acr_values)
        .bind(settings.require_auth_time)
        .bind(settings.userinfo_algorithm.map(IdTokenAlgorithm::as_str))
        .bind(settings.require_pushed_requests)
        .bind(&settings.request_uris)
        .bind(settings.jwks_uri.as_deref())
        .bind(response_type_names(settings))
        .bind(settings.application_type.map(ApplicationType::as_str))
        .bind(settings.client_uri.as_deref())
        .bind(settings.logo_uri.as_deref())
        .bind(settings.policy_uri.as_deref())
        .bind(settings.tos_uri.as_deref())
        .bind(settings.frontchannel_logout_uri.as_deref())
        .bind(settings.frontchannel_logout_session_required)
        .bind(mark_of(settings))
        .bind(settings.initiate_login_uri.as_deref())
        .bind(token_hash_of(client))
        .bind(settings.dpop_bound_access_tokens)
        .bind(settings.security_profile.map(SecurityProfile::as_str))
        .bind(
            settings
                .certificate_subject
                .as_ref()
                .map(|subject| subject.kind().as_str()),
        )
        .bind(
            settings
                .certificate_subject
                .as_ref()
                .map(CertificateSubject::value),
        )
        .bind(settings.authorization_algorithm.as_str())
        .bind(settings.introspection_algorithm.as_str())
        .bind(
            settings
                .backchannel_delivery_mode
                .map(BackchannelDeliveryMode::as_str),
        )
        .bind(
            settings
                .backchannel_signing_algorithm
                .map(BackchannelSigningAlgorithm::as_str),
        )
        .bind(encryption_columns(settings.id_token_encryption).0)
        .bind(encryption_columns(settings.id_token_encryption).1)
        .bind(encryption_columns(settings.userinfo_encryption).0)
        .bind(encryption_columns(settings.userinfo_encryption).1)
        .bind(encryption_columns(settings.request_object_encryption).0)
        .bind(encryption_columns(settings.request_object_encryption).1)
        .bind(encryption_columns(settings.authorization_encryption).0)
        .bind(encryption_columns(settings.authorization_encryption).1)
        .bind(encryption_columns(settings.introspection_encryption).0)
        .bind(encryption_columns(settings.introspection_encryption).1)
        .bind(settings.backchannel_notification_endpoint.as_deref())
        .bind(&settings.allowed_origins)
        .bind(&settings.authorization_details_types)
        .execute(&mut *connection)
        .await
        .map_err(get)?;
        if updated.rows_affected() != 1 {
            return Err(modified("oauth.client_modified_concurrently"));
        }
        // The version check above holds the row, so replacing the parts
        // cannot race with another change.
        for table in ["oauth.client_secret", "oauth.client_key"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE tenant_id = $1 AND client_id = $2"
            )))
            .bind(tenant)
            .bind(state.id.as_uuid())
            .execute(&mut *connection)
            .await
            .map_err(get)?;
        }
        insert_parts(connection, tenant, client).await
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientId,
    ) -> Result<Option<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant)
        .bind(id.as_uuid())
        .fetch_optional(&mut *connection)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(load_client(connection, tenant, &row).await?)),
            None => Ok(None),
        }
    }

    async fn bound_to(
        &self,
        uow: &mut dyn UnitOfWork,
        identity: &WorkloadIdentity,
    ) -> Result<Vec<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let column = match identity {
            WorkloadIdentity::Spiffe(_) => "spiffe_id",
            WorkloadIdentity::Linkerd(_) => "linkerd_identity",
        };
        let connection = connection(uow)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client
             WHERE tenant_id = $1 AND {column} = $2 ORDER BY created_at, id"
        )))
        .bind(tenant)
        .bind(identity.as_str())
        .fetch_all(&mut *connection)
        .await
        .map_err(get)?;
        let mut clients = Vec::with_capacity(rows.len());
        for row in &rows {
            clients.push(load_client(connection, tenant, row).await?);
        }
        Ok(clients)
    }

    async fn marked_for_browser_access_tokens(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client
             WHERE tenant_id = $1 AND browser_access_tokens IS NOT NULL ORDER BY created_at, id"
        )))
        .bind(tenant)
        .fetch_all(&mut *connection)
        .await
        .map_err(get)?;
        let mut clients = Vec::with_capacity(rows.len());
        for row in &rows {
            clients.push(load_client(connection, tenant, row).await?);
        }
        Ok(clients)
    }

    async fn holds_security_profile(&self, uow: &mut dyn UnitOfWork) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM oauth.client
             WHERE tenant_id = $1 AND security_profile IS NOT NULL)",
        )
        .bind(tenant)
        .fetch_one(&mut *connection)
        .await
        .map_err(get)
    }

    async fn with_allowed_origin(
        &self,
        uow: &mut dyn UnitOfWork,
        origin: &str,
    ) -> Result<Vec<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        // `@>` reads through the GIN index `client_allowed_origins_idx`.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client
             WHERE tenant_id = $1 AND allowed_origins @> ARRAY[$2::text COLLATE \"C\"]
             ORDER BY created_at, id"
        )))
        .bind(tenant)
        .bind(origin)
        .fetch_all(&mut *connection)
        .await
        .map_err(get)?;
        let mut clients = Vec::with_capacity(rows.len());
        for row in &rows {
            clients.push(load_client(connection, tenant, row).await?);
        }
        Ok(clients)
    }

    async fn list_for_application(
        &self,
        uow: &mut dyn UnitOfWork,
        application_id: ApplicationId,
    ) -> Result<Vec<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client
             WHERE tenant_id = $1 AND application_id = $2 ORDER BY created_at, id"
        )))
        .bind(tenant)
        .bind(application_id.as_uuid())
        .fetch_all(&mut *connection)
        .await
        .map_err(get)?;
        let mut clients = Vec::with_capacity(rows.len());
        for row in &rows {
            clients.push(load_client(connection, tenant, row).await?);
        }
        Ok(clients)
    }

    async fn find_for_application(
        &self,
        uow: &mut dyn UnitOfWork,
        application_id: ApplicationId,
        query: &ListQuery,
    ) -> Result<Page<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let scope = [(
            "row.application_id = $value",
            Bound::Uuid(application_id.as_uuid()),
        )];
        let ids = listing::find(connection(uow)?, tenant, &CLIENTS, &scope, query).await?;
        let mut found = Vec::with_capacity(ids.len());
        for (id, position) in ids {
            if let Some(item) = self.get(uow, ClientId::from_uuid(id)).await? {
                found.push((item, position));
            }
        }
        Ok(query.page(found))
    }

    async fn count_for_application(
        &self,
        uow: &mut dyn UnitOfWork,
        application_id: ApplicationId,
    ) -> Result<usize, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth.client WHERE tenant_id = $1 AND application_id = $2",
        )
        .bind(tenant)
        .bind(application_id.as_uuid())
        .fetch_one(&mut *connection)
        .await
        .map_err(get)?;
        usize::try_from(count).map_err(|_| corrupted("client count"))
    }

    async fn count_registered_since(
        &self,
        uow: &mut dyn UnitOfWork,
        address_hash: Option<&[u8; 32]>,
        since: Timestamp,
    ) -> Result<usize, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        // `IS NOT DISTINCT FROM`: registrations from addresses that were
        // not known are counted together.
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oauth.client
             WHERE tenant_id = $1 AND registered
               AND registered_from IS NOT DISTINCT FROM $2 AND created_at >= $3",
        )
        .bind(tenant)
        .bind(address_hash.map(|hash| hash.to_vec()))
        .bind(since)
        .fetch_one(&mut *connection)
        .await
        .map_err(get)?;
        usize::try_from(count).map_err(|_| corrupted("registration count"))
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientId,
    ) -> Result<Option<Client>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {CLIENT_COLUMNS} FROM oauth.client WHERE tenant_id = $1 AND id = $2 FOR UPDATE"
        )))
        .bind(tenant)
        .bind(id.as_uuid())
        .fetch_optional(&mut *connection)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(load_client(connection, tenant, &row).await?)),
            None => Ok(None),
        }
    }

    async fn delete(&self, uow: &mut dyn UnitOfWork, id: ClientId) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        // Every table that names the client references it with
        // `ON DELETE CASCADE`, so its rows go with it.
        let deleted = sqlx::query("DELETE FROM oauth.client WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(id.as_uuid())
            .execute(&mut *connection)
            .await
            .map_err(get)?;
        Ok(deleted.rows_affected() == 1)
    }
}

/// [`ResourceServerStore`] on `oauth.resource_server` and
/// `oauth.resource_server_scope`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgResourceServerStore;

const SERVER_COLUMNS: &str = "id, application_id, audience, name, created_at, updated_at, version";

async fn load_server(
    connection: &mut PgConnection,
    tenant: Uuid,
    row: &PgRow,
) -> Result<ResourceServer, DomainError> {
    let id: Uuid = row.try_get("id").map_err(get)?;
    let audience: String = row.try_get("audience").map_err(get)?;
    let scopes = sqlx::query(
        "SELECT name, description FROM oauth.resource_server_scope
         WHERE tenant_id = $1 AND resource_server_id = $2 ORDER BY position",
    )
    .bind(tenant)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(get)?
    .iter()
    .map(|scope| {
        Ok(ScopeDefinition {
            name: scope.try_get("name").map_err(get)?,
            description: scope.try_get("description").map_err(get)?,
        })
    })
    .collect::<Result<Vec<_>, DomainError>>()?;
    Ok(ResourceServer::from_snapshot(ResourceServerSnapshot {
        id: ResourceServerId::from_uuid(id),
        application_id: ApplicationId::from_uuid(row.try_get("application_id").map_err(get)?),
        audience: Audience::parse(&audience).map_err(|_| corrupted("audience"))?,
        settings: ResourceServerSettings {
            name: row.try_get("name").map_err(get)?,
            scopes,
        },
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
        version: stored_version(row)?,
    }))
}

async fn insert_scopes(
    connection: &mut PgConnection,
    tenant: Uuid,
    server: &ResourceServer,
) -> Result<(), DomainError> {
    for (position, scope) in server.snapshot().settings.scopes.iter().enumerate() {
        sqlx::query(
            "INSERT INTO oauth.resource_server_scope
                 (tenant_id, resource_server_id, name, description, position)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant)
        .bind(server.id().as_uuid())
        .bind(&scope.name)
        .bind(&scope.description)
        .bind(i32::try_from(position).map_err(|_| corrupted("too many scopes"))?)
        .execute(&mut *connection)
        .await
        .map_err(get)?;
    }
    Ok(())
}

#[async_trait::async_trait]
impl ResourceServerStore for PgResourceServerStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        server: &ResourceServer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let state = server.snapshot();
        let connection = connection(uow)?;
        let inserted = sqlx::query(
            "INSERT INTO oauth.resource_server
                 (tenant_id, id, application_id, audience, name, created_at, updated_at,
                  version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0)",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(state.application_id.as_uuid())
        .bind(state.audience.as_str())
        .bind(&state.settings.name)
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(&mut *connection)
        .await;
        match inserted {
            Ok(_) => {}
            Err(sqlx::Error::Database(error)) => {
                return Err(match error.constraint() {
                    Some(AUDIENCE_CONSTRAINT) => DomainError::conflict(
                        "oauth.audience_taken",
                        "this tenant already has a resource server with this audience",
                    ),
                    Some(ONE_SERVER_CONSTRAINT) => DomainError::conflict(
                        "oauth.application_has_resource_server",
                        "this application already has a resource server",
                    ),
                    Some(SERVER_APPLICATION_CONSTRAINT) => application_not_found(),
                    _ => database_error(&sqlx::Error::Database(error)),
                });
            }
            Err(error) => return Err(database_error(&error)),
        }
        insert_scopes(connection, tenant, server).await
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        server: &ResourceServer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let state = server.snapshot();
        let connection = connection(uow)?;
        // The application and the audience never change.
        let updated = sqlx::query(
            "UPDATE oauth.resource_server
             SET name = $3, updated_at = $4, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $5",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .bind(&state.settings.name)
        .bind(state.updated_at)
        .bind(version_of(state.version)?)
        .execute(&mut *connection)
        .await
        .map_err(get)?;
        if updated.rows_affected() != 1 {
            return Err(modified("oauth.resource_server_modified_concurrently"));
        }
        sqlx::query(
            "DELETE FROM oauth.resource_server_scope
             WHERE tenant_id = $1 AND resource_server_id = $2",
        )
        .bind(tenant)
        .bind(state.id.as_uuid())
        .execute(&mut *connection)
        .await
        .map_err(get)?;
        insert_scopes(connection, tenant, server).await
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ResourceServerId,
    ) -> Result<Option<ResourceServer>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER_COLUMNS} FROM oauth.resource_server WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant)
        .bind(id.as_uuid())
        .fetch_optional(&mut *connection)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(load_server(connection, tenant, &row).await?)),
            None => Ok(None),
        }
    }

    async fn find_by_audience(
        &self,
        uow: &mut dyn UnitOfWork,
        audience: &Audience,
    ) -> Result<Option<ResourceServer>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER_COLUMNS} FROM oauth.resource_server
             WHERE tenant_id = $1 AND audience = $2"
        )))
        .bind(tenant)
        .bind(audience.as_str())
        .fetch_optional(&mut *connection)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(load_server(connection, tenant, &row).await?)),
            None => Ok(None),
        }
    }

    async fn find_by_application(
        &self,
        uow: &mut dyn UnitOfWork,
        application_id: ApplicationId,
    ) -> Result<Option<ResourceServer>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        // On the index of `resource_server_application_unique`.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER_COLUMNS} FROM oauth.resource_server
             WHERE tenant_id = $1 AND application_id = $2"
        )))
        .bind(tenant)
        .bind(application_id.as_uuid())
        .fetch_optional(&mut *connection)
        .await
        .map_err(get)?;
        match row {
            Some(row) => Ok(Some(load_server(connection, tenant, &row).await?)),
            None => Ok(None),
        }
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<ResourceServer>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let connection = connection(uow)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER_COLUMNS} FROM oauth.resource_server
             WHERE tenant_id = $1 ORDER BY created_at, id"
        )))
        .bind(tenant)
        .fetch_all(&mut *connection)
        .await
        .map_err(get)?;
        let mut servers = Vec::with_capacity(rows.len());
        for row in &rows {
            servers.push(load_server(connection, tenant, row).await?);
        }
        Ok(servers)
    }
}

/// The applications, as [the lists](listing) read them.
const APPLICATIONS: Listed = Listed {
    from: "oauth.application AS row",
    filters: &[
        ("status", "row.status = $value"),
        ("first_party", "row.first_party = $value"),
    ],
    sorts: &[
        ("created_at", "row.created_at"),
        ("updated_at", "row.updated_at"),
        ("name", "lower(row.name) COLLATE \"C\""),
    ],
    search: &["lower(row.name) COLLATE \"C\" LIKE $value"],
};

/// The clients of an application, as [the lists](listing) read them; the
/// application is the list's scope.
const CLIENTS: Listed = Listed {
    from: "oauth.client AS row",
    filters: &[
        ("status", "row.status = $value"),
        ("type", "row.client_type = $value"),
        (
            "authentication_method",
            "row.authentication_method = $value",
        ),
    ],
    sorts: &[
        ("created_at", "row.created_at"),
        ("updated_at", "row.updated_at"),
        ("name", "lower(row.name) COLLATE \"C\""),
    ],
    search: &["lower(row.name) COLLATE \"C\" LIKE $value"],
};
