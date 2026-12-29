//! PostgreSQL storage for the federation context.
//!
//! See `docs/architecture/contexts/federation.md`, "Storage".

use crate::listing::{self, Listed};
use crate::uow::{connection, database_error};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_authentication::api::TransactionId;
use hodor_federation::api::{
    Alias, AppleSettings, ClaimAttributes, CustomAttributes, DirectorySettings, DisablePolicy,
    ExternalIdentity, GroupClaim, GroupClaims, GroupMapping, HeldKey, HeldKeyId, IdentityProvider,
    KeptAnswer, LinkId, LinkStore, MappedMembership, MappedMembershipStore, MicrosoftSettings,
    PendingAuthorization, PendingAuthorizationStore, PendingLink, PendingLinkStore, PolicyRun,
    ProviderId, ProviderKind, ProviderSettings, ProviderSnapshot, ProviderStatus, ProviderStore,
    SamlSettings, Subject, precedences_from,
};
use hodor_kernel::Page;
use hodor_kernel::list::ListQuery;
use hodor_kernel::{DomainError, GroupId, PublicKey, SealedSecret, Timestamp, UnitOfWork, UserId};
use serde_json::{Map, Value, json};
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use std::collections::BTreeMap;

const ALIAS_CONSTRAINT: &str = "identity_provider_alias_unique";
const PROVIDER_CONSTRAINT: &str = "external_identity_provider_fk";
const PENDING_PROVIDER_CONSTRAINT: &str = "pending_authorization_provider_fk";

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "federation.stored_data_invalid",
        "a stored identity provider could not be read",
    )
    .with_detail(what.to_owned())
}

fn provider_from(row: &PgRow) -> Result<IdentityProvider, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    let alias: String = row.try_get("alias").map_err(get)?;
    let kind: String = row.try_get("kind").map_err(get)?;
    let status: String = row.try_get("status").map_err(get)?;
    let version: i32 = row.try_get("version").map_err(get)?;
    let claim_attributes: ClaimAttributes = row
        .try_get::<Json<ClaimAttributes>, _>("claim_attributes")
        .map_err(get)?
        .0;
    let custom_attributes: CustomAttributes = row
        .try_get::<Json<CustomAttributes>, _>("custom_attributes")
        .map_err(get)?
        .0;
    let on_disable: String = row.try_get("on_disable").map_err(get)?;
    let precedence = precedences_from(
        &row.try_get::<Json<BTreeMap<String, String>>, _>("precedence")
            .map_err(get)?
            .0,
    )
    .map_err(|_| corrupted("precedence"))?;
    let group_mappings: Vec<GroupMapping> = row
        .try_get::<Json<Vec<GroupMapping>>, _>("group_mappings")
        .map_err(get)?
        .0;
    let policy_run = match row
        .try_get::<Option<String>, _>("policy_run")
        .map_err(get)?
    {
        Some(policy) => Some(PolicyRun {
            policy: DisablePolicy::parse(&policy).map_err(|_| corrupted("policy run"))?,
            after: row
                .try_get::<Option<sqlx::types::Uuid>, _>("policy_run_after")
                .map_err(get)?
                .map(UserId::from_uuid),
            people: u32::try_from(row.try_get::<i32, _>("policy_run_people").map_err(get)?)
                .map_err(|_| corrupted("policy run's people"))?,
            started_at: row.try_get("policy_run_started_at").map_err(get)?,
        }),
        None => None,
    };
    Ok(IdentityProvider::from_snapshot(ProviderSnapshot {
        id: ProviderId::from_uuid(row.try_get("id").map_err(get)?),
        alias: Alias::parse(&alias).map_err(|_| corrupted("alias"))?,
        kind: ProviderKind::from_stored(&kind)?,
        settings: ProviderSettings {
            display_name: row.try_get("display_name").map_err(get)?,
            issuer: row.try_get("issuer").map_err(get)?,
            client_id: row.try_get("client_id").map_err(get)?,
            scopes: row.try_get("scopes").map_err(get)?,
            creates_users: row.try_get("creates_users").map_err(get)?,
            trusts_email: row.try_get("trusts_email").map_err(get)?,
            automatic_linking_domains: row.try_get("automatic_linking_domains").map_err(get)?,
            directory: match row
                .try_get::<Option<String>, _>("directory_base")
                .map_err(get)?
            {
                Some(base) => Some(DirectorySettings {
                    base,
                    filter: row.try_get("directory_filter").map_err(get)?,
                    subject_attribute: row.try_get("directory_subject_attribute").map_err(get)?,
                    email_attribute: row.try_get("directory_email_attribute").map_err(get)?,
                    name_attribute: row.try_get("directory_name_attribute").map_err(get)?,
                    claim_attributes: claim_attributes.clone(),
                }),
                None => None,
            },
            saml: match row
                .try_get::<Option<String>, _>("saml_single_sign_on_address")
                .map_err(get)?
            {
                Some(single_sign_on_address) => Some(SamlSettings {
                    single_sign_on_address,
                    certificate: row.try_get("saml_certificate").map_err(get)?,
                    single_logout_address: row
                        .try_get("saml_single_logout_address")
                        .map_err(get)?,
                    additional_certificates: row
                        .try_get("saml_additional_certificates")
                        .map_err(get)?,
                    email_attribute: row.try_get("saml_email_attribute").map_err(get)?,
                    name_attribute: row.try_get("saml_name_attribute").map_err(get)?,
                    claim_attributes,
                }),
                None => None,
            },
            apple: match row
                .try_get::<Option<String>, _>("apple_team_id")
                .map_err(get)?
            {
                Some(team_id) => Some(AppleSettings {
                    team_id,
                    key_id: row.try_get("apple_key_id").map_err(get)?,
                }),
                None => None,
            },
            microsoft: match row
                .try_get::<Option<bool>, _>("microsoft_any_tenant")
                .map_err(get)?
            {
                Some(any_tenant) => Some(MicrosoftSettings {
                    allowed_tenants: row.try_get("microsoft_allowed_tenants").map_err(get)?,
                    any_tenant,
                }),
                None => None,
            },
            custom_attributes,
            precedence,
            group_mappings,
            on_disable: DisablePolicy::parse(&on_disable).map_err(|_| corrupted("on_disable"))?,
        },
        client_secret: SealedSecret::from_stored(row.try_get("client_secret").map_err(get)?),
        held_key: match row
            .try_get::<Option<sqlx::types::Uuid>, _>("apple_key_version")
            .map_err(get)?
        {
            Some(id) => Some(HeldKey {
                id: HeldKeyId::from_uuid(id),
                provider: row.try_get("apple_key_provider").map_err(get)?,
                material: row.try_get("apple_key_material").map_err(get)?,
                public_key: public_key_from(
                    &row.try_get::<Json<Value>, _>("apple_key_public")
                        .map_err(get)?
                        .0,
                )
                .ok_or_else(|| corrupted("Apple's public key"))?,
            }),
            None => None,
        },
        status: ProviderStatus::from_stored(&status)?,
        created_at: row.try_get("created_at").map_err(get)?,
        updated_at: row.try_get("updated_at").map_err(get)?,
        version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
        policy_run,
    }))
}

/// A public key on P-256 as a JSON Web Key.
fn jwk_of(key: &PublicKey) -> Option<Value> {
    match key {
        PublicKey::P256 { x, y } => Some(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        })),
        _ => None,
    }
}

/// A public key on P-256 read from a JSON Web Key.
fn public_key_from(jwk: &Value) -> Option<PublicKey> {
    let part = |name: &str| {
        jwk.get(name)
            .and_then(Value::as_str)
            .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
            .filter(|bytes| bytes.len() == 32)
    };
    (jwk.get("kty") == Some(&json!("EC")) && jwk.get("crv") == Some(&json!("P-256")))
        .then(|| {
            Some(PublicKey::P256 {
                x: part("x")?,
                y: part("y")?,
            })
        })
        .flatten()
}

/// The columns of Apple's settings and key, and of Microsoft's tenants:
/// empty for every other kind.
struct KindColumns {
    team_id: Option<String>,
    key_id: Option<String>,
    key_version: Option<sqlx::types::Uuid>,
    key_provider: Option<String>,
    key_material: Option<Vec<u8>>,
    key_public: Option<Json<Value>>,
    allowed_tenants: Option<Vec<String>>,
    any_tenant: Option<bool>,
}

fn kind_columns(state: &ProviderSnapshot) -> KindColumns {
    let apple = state.settings.apple.as_ref();
    let key = state.held_key.as_ref();
    let microsoft = state.settings.microsoft.as_ref();
    KindColumns {
        team_id: apple.map(|apple| apple.team_id.clone()),
        key_id: apple.map(|apple| apple.key_id.clone()),
        key_version: key.map(|key| key.id.as_uuid()),
        key_provider: key.map(|key| key.provider.clone()),
        key_material: key.map(|key| key.material.clone()),
        key_public: key.and_then(|key| jwk_of(&key.public_key)).map(Json),
        allowed_tenants: microsoft.map(|microsoft| microsoft.allowed_tenants.clone()),
        any_tenant: microsoft.map(|microsoft| microsoft.any_tenant),
    }
}

/// The claim attributes of a directory or a SAML provider; none for every
/// other kind.
fn claim_attributes_of(state: &ProviderSnapshot) -> Json<&ClaimAttributes> {
    static NONE: ClaimAttributes = ClaimAttributes::new();
    let settings = &state.settings;
    Json(
        settings
            .directory
            .as_ref()
            .map(|directory| &directory.claim_attributes)
            .or_else(|| settings.saml.as_ref().map(|saml| &saml.claim_attributes))
            .unwrap_or(&NONE),
    )
}

/// One part of a provider's SAML settings, for a column that is empty for
/// every other kind.
fn saml_part(state: &ProviderSnapshot, part: fn(&SamlSettings) -> &String) -> Option<String> {
    state.settings.saml.as_ref().map(|saml| part(saml).clone())
}

/// The columns of a provider's lifecycle: its precedence as names, and the
/// run of a disable policy, absent when none is in progress.
struct LifecycleColumns {
    precedence: Json<BTreeMap<String, &'static str>>,
    run_policy: Option<&'static str>,
    run_after: Option<sqlx::types::Uuid>,
    run_people: Option<i32>,
    run_started_at: Option<Timestamp>,
}

fn lifecycle_columns(state: &ProviderSnapshot) -> LifecycleColumns {
    let run = state.policy_run.as_ref();
    LifecycleColumns {
        precedence: Json(
            state
                .settings
                .precedence
                .iter()
                .map(|(field, precedence)| (field.clone(), precedence.as_str()))
                .collect(),
        ),
        run_policy: run.map(|run| run.policy.as_str()),
        run_after: run.and_then(|run| run.after).map(|user| user.as_uuid()),
        run_people: run.map(|run| i32::try_from(run.people).unwrap_or(i32::MAX)),
        run_started_at: run.map(|run| run.started_at),
    }
}

/// The members of `answer_claims` that hold what a SAML answer said for
/// group mappings: `group_claims.<attribute>`, a list of texts, or null
/// when it could not be read.
const GROUP_CLAIMS: &str = "group_claims.";

/// The standard and custom claims of a kept answer and the attributes its
/// group mappings name, as one object.
fn answer_claims_of(
    claims: &BTreeMap<String, String>,
    groups: &GroupClaims,
) -> Json<Map<String, Value>> {
    let mut stored: Map<String, Value> = claims
        .iter()
        .map(|(name, value)| (name.clone(), Value::String(value.clone())))
        .collect();
    for (attribute, claim) in groups {
        let value = match claim {
            GroupClaim::Values(values) => json!(values),
            GroupClaim::Unknown => Value::Null,
        };
        stored.insert(format!("{GROUP_CLAIMS}{attribute}"), value);
    }
    Json(stored)
}

/// The claims and the group claims of a kept answer, read back.
fn answer_claims_from(
    stored: Map<String, Value>,
) -> Result<(BTreeMap<String, String>, GroupClaims), DomainError> {
    let (mut claims, mut groups) = (BTreeMap::new(), GroupClaims::new());
    for (name, value) in stored {
        if let Some(attribute) = name.strip_prefix(GROUP_CLAIMS) {
            let claim = match value {
                Value::Null => GroupClaim::Unknown,
                Value::Array(values) => GroupClaim::Values(
                    values
                        .into_iter()
                        .map(|value| match value {
                            Value::String(text) => Ok(text),
                            _ => Err(corrupted("answer's group claims")),
                        })
                        .collect::<Result<_, _>>()?,
                ),
                _ => return Err(corrupted("answer's group claims")),
            };
            groups.insert(attribute.to_owned(), claim);
        } else {
            let Value::String(text) = value else {
                return Err(corrupted("answer's claims"));
            };
            claims.insert(name, text);
        }
    }
    Ok((claims, groups))
}

/// A pending authorization as it is stored.
fn pending_from(row: &PgRow) -> Result<PendingAuthorization, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    let state_hash: Vec<u8> = row.try_get("state_hash").map_err(get)?;
    let subject: Option<String> = row.try_get("answer_subject").map_err(get)?;
    let refusal: Option<String> = row.try_get("answer_refusal").map_err(get)?;
    let kept_answer = match (subject, refusal) {
        (None, None) => None,
        (Some(subject), None) => {
            let (claims, groups) = answer_claims_from(
                row.try_get::<Option<Json<Map<String, Value>>>, _>("answer_claims")
                    .map_err(get)?
                    .map(|claims| claims.0)
                    .unwrap_or_default(),
            )?;
            Some(KeptAnswer::Verified {
                subject: Subject::parse(&subject).map_err(|_| corrupted("answer's subject"))?,
                email: row.try_get("answer_email").map_err(get)?,
                email_verified: row
                    .try_get::<Option<bool>, _>("answer_email_verified")
                    .map_err(get)?
                    .unwrap_or(false),
                name: row.try_get("answer_name").map_err(get)?,
                claims,
                groups,
            })
        }
        // A name this version does not know is still a refusal: refusing is
        // what fails safe, and an error would stop the sign-in from being
        // taken at all.
        (None, Some(refusal)) => Some(KeptAnswer::Refused {
            reason: KeptAnswer::refusal_named(&refusal).unwrap_or("unknown_refusal"),
        }),
        (Some(_), Some(_)) => return Err(corrupted("kept answer")),
    };
    Ok(PendingAuthorization {
        transaction_id: TransactionId::from_uuid(row.try_get("transaction_id").map_err(get)?),
        link_user_id: row
            .try_get::<Option<sqlx::types::Uuid>, _>("link_user_id")
            .map_err(get)?
            .map(UserId::from_uuid),
        provider_id: ProviderId::from_uuid(row.try_get("provider_id").map_err(get)?),
        state_hash: state_hash.try_into().map_err(|_| corrupted("state hash"))?,
        nonce: row.try_get("nonce").map_err(get)?,
        code_verifier: SealedSecret::from_stored(row.try_get("code_verifier").map_err(get)?),
        redirect_uri: row.try_get("redirect_uri").map_err(get)?,
        host: row.try_get("host").map_err(get)?,
        expires_at: row.try_get("expires_at").map_err(get)?,
        kept_answer,
        receipt_hash: row
            .try_get::<Option<Vec<u8>>, _>("receipt_hash")
            .map_err(get)?
            .map(|hash| hash.try_into().map_err(|_| corrupted("receipt hash")))
            .transpose()?,
    })
}

fn link_from(row: &PgRow) -> Result<ExternalIdentity, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    let subject: String = row.try_get("subject").map_err(get)?;
    Ok(ExternalIdentity {
        id: LinkId::from_uuid(row.try_get("id").map_err(get)?),
        provider_id: ProviderId::from_uuid(row.try_get("provider_id").map_err(get)?),
        subject: Subject::parse(&subject).map_err(|_| corrupted("subject"))?,
        user_id: UserId::from_uuid(row.try_get("user_id").map_err(get)?),
        linked_at: row.try_get("linked_at").map_err(get)?,
        last_used_at: row.try_get("last_used_at").map_err(get)?,
    })
}

/// [`ProviderStore`] on `federation.identity_provider`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgProviderStore;

#[async_trait::async_trait]
impl ProviderStore for PgProviderStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = provider.snapshot();
        let kind = kind_columns(state);
        let lifecycle = lifecycle_columns(state);
        let inserted = sqlx::query(
            "INSERT INTO federation.identity_provider
                 (tenant_id, id, alias, kind, display_name, issuer, client_id, client_secret,
                  scopes, creates_users, trusts_email, status, created_at, updated_at, version,
                    directory_base, directory_filter, directory_subject_attribute,
                    directory_email_attribute, directory_name_attribute,
                    saml_single_sign_on_address, saml_certificate, saml_email_attribute,
                    saml_name_attribute, claim_attributes, custom_attributes,
                    apple_team_id, apple_key_id, apple_key_version, apple_key_provider,
                    apple_key_material, apple_key_public, microsoft_allowed_tenants,
                    microsoft_any_tenant, automatic_linking_domains, on_disable, precedence,
                    group_mappings, policy_run, policy_run_after, policy_run_people,
                    policy_run_started_at, saml_additional_certificates, saml_single_logout_address)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 0,
                     $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25,
                     $26, $27, $28, $29, $30, $31, $32, $33, $34, $35, $36, $37, $38, $39,
                     $40, $41, $42,$43)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.alias.as_str())
        .bind(state.kind.as_str())
        .bind(&state.settings.display_name)
        .bind(&state.settings.issuer)
        .bind(&state.settings.client_id)
        .bind(state.client_secret.as_bytes())
        .bind(&state.settings.scopes)
        .bind(state.settings.creates_users)
        .bind(state.settings.trusts_email)
        .bind(state.status.as_str())
        .bind(state.created_at)
        .bind(state.updated_at)
        .bind(state.settings.directory.as_ref().map(|d| d.base.clone()))
        .bind(state.settings.directory.as_ref().map(|d| d.filter.clone()))
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.subject_attribute.clone()),
        )
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.email_attribute.clone()),
        )
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.name_attribute.clone()),
        )
        .bind(saml_part(state, |s| &s.single_sign_on_address))
        .bind(saml_part(state, |s| &s.certificate))
        .bind(saml_part(state, |s| &s.email_attribute))
        .bind(saml_part(state, |s| &s.name_attribute))
        .bind(claim_attributes_of(state))
        .bind(Json(&state.settings.custom_attributes))
        .bind(kind.team_id)
        .bind(kind.key_id)
        .bind(kind.key_version)
        .bind(kind.key_provider)
        .bind(kind.key_material)
        .bind(kind.key_public)
        .bind(kind.allowed_tenants)
        .bind(kind.any_tenant)
        .bind(&state.settings.automatic_linking_domains)
        .bind(state.settings.on_disable.as_str())
        .bind(lifecycle.precedence)
        .bind(Json(&state.settings.group_mappings))
        .bind(lifecycle.run_policy)
        .bind(lifecycle.run_after)
        .bind(lifecycle.run_people)
        .bind(lifecycle.run_started_at)
        .bind(
            state
                .settings
                .saml
                .as_ref()
                .map_or(&[][..], |s| s.additional_certificates.as_slice()),
        )
        .bind(
            state
                .settings
                .saml
                .as_ref()
                .and_then(|s| s.single_logout_address.as_deref()),
        )
        .execute(connection(uow)?)
        .await;
        match inserted {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error)) if error.constraint() == Some(ALIAS_CONSTRAINT) => {
                Err(DomainError::conflict(
                    "federation.alias_taken",
                    "this tenant already has an identity provider with this alias",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = provider.snapshot();
        let version =
            i32::try_from(state.version).map_err(|_| corrupted("version out of range"))?;
        let kind = kind_columns(state);
        let lifecycle = lifecycle_columns(state);
        // The alias and the kind never change, so they are not written.
        let updated = sqlx::query(
            "UPDATE federation.identity_provider
             SET display_name = $3, issuer = $4, client_id = $5, client_secret = $6,
                 scopes = $7, creates_users = $8, trusts_email = $9, status = $10,
                 updated_at = $11, version = version + 1,
                 directory_base = $13, directory_filter = $14,
                 directory_subject_attribute = $15, directory_email_attribute = $16,
                 directory_name_attribute = $17,
                 saml_single_sign_on_address = $18, saml_certificate = $19,
                 saml_email_attribute = $20, saml_name_attribute = $21,
                 claim_attributes = $22, custom_attributes = $23,
                 apple_team_id = $24, apple_key_id = $25, apple_key_version = $26,
                 apple_key_provider = $27, apple_key_material = $28, apple_key_public = $29,
                 microsoft_allowed_tenants = $30, microsoft_any_tenant = $31,
                 automatic_linking_domains = $32, on_disable = $33, precedence = $34,
                 group_mappings = $35, policy_run = $36, policy_run_after = $37,
                 policy_run_people = $38, policy_run_started_at = $39, saml_additional_certificates = $40, saml_single_logout_address = $41
             WHERE tenant_id = $1 AND id = $2 AND version = $12",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.settings.display_name)
        .bind(&state.settings.issuer)
        .bind(&state.settings.client_id)
        .bind(state.client_secret.as_bytes())
        .bind(&state.settings.scopes)
        .bind(state.settings.creates_users)
        .bind(state.settings.trusts_email)
        .bind(state.status.as_str())
        .bind(state.updated_at)
        .bind(version)
        .bind(state.settings.directory.as_ref().map(|d| d.base.clone()))
        .bind(state.settings.directory.as_ref().map(|d| d.filter.clone()))
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.subject_attribute.clone()),
        )
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.email_attribute.clone()),
        )
        .bind(
            state
                .settings
                .directory
                .as_ref()
                .map(|d| d.name_attribute.clone()),
        )
        .bind(saml_part(state, |s| &s.single_sign_on_address))
        .bind(saml_part(state, |s| &s.certificate))
        .bind(saml_part(state, |s| &s.email_attribute))
        .bind(saml_part(state, |s| &s.name_attribute))
        .bind(claim_attributes_of(state))
        .bind(Json(&state.settings.custom_attributes))
        .bind(kind.team_id)
        .bind(kind.key_id)
        .bind(kind.key_version)
        .bind(kind.key_provider)
        .bind(kind.key_material)
        .bind(kind.key_public)
        .bind(kind.allowed_tenants)
        .bind(kind.any_tenant)
        .bind(&state.settings.automatic_linking_domains)
        .bind(state.settings.on_disable.as_str())
        .bind(lifecycle.precedence)
        .bind(Json(&state.settings.group_mappings))
        .bind(lifecycle.run_policy)
        .bind(lifecycle.run_after)
        .bind(lifecycle.run_people)
        .bind(lifecycle.run_started_at)
        .bind(state.settings.saml.as_ref().map_or(&[][..], |s| s.additional_certificates.as_slice()))
        .bind(state.settings.saml.as_ref().and_then(|s| s.single_logout_address.as_deref()))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if updated.rows_affected() == 1 {
            Ok(())
        } else {
            Err(DomainError::conflict(
                "federation.provider_modified_concurrently",
                "the identity provider was changed by someone else; read it again",
            ))
        }
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, alias, kind, display_name, issuer, client_id, client_secret,
                    scopes, creates_users, trusts_email, status, created_at, updated_at, version,
                    directory_base, directory_filter, directory_subject_attribute,
                    directory_email_attribute, directory_name_attribute,
                    saml_single_sign_on_address, saml_certificate, saml_additional_certificates, saml_single_logout_address, saml_email_attribute,
                    saml_name_attribute, claim_attributes, custom_attributes,
                    apple_team_id, apple_key_id, apple_key_version, apple_key_provider,
                    apple_key_material, apple_key_public, microsoft_allowed_tenants,
                    microsoft_any_tenant, automatic_linking_domains, on_disable, precedence,
                    group_mappings, policy_run, policy_run_after, policy_run_people,
                    policy_run_started_at
             FROM federation.identity_provider
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(provider_from)
        .transpose()
    }

    async fn find_by_alias(
        &self,
        uow: &mut dyn UnitOfWork,
        alias: &Alias,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, alias, kind, display_name, issuer, client_id, client_secret,
                    scopes, creates_users, trusts_email, status, created_at, updated_at, version,
                    directory_base, directory_filter, directory_subject_attribute,
                    directory_email_attribute, directory_name_attribute,
                    saml_single_sign_on_address, saml_certificate, saml_additional_certificates, saml_single_logout_address, saml_email_attribute,
                    saml_name_attribute, claim_attributes, custom_attributes,
                    apple_team_id, apple_key_id, apple_key_version, apple_key_provider,
                    apple_key_material, apple_key_public, microsoft_allowed_tenants,
                    microsoft_any_tenant, automatic_linking_domains, on_disable, precedence,
                    group_mappings, policy_run, policy_run_after, policy_run_people,
                    policy_run_started_at
             FROM federation.identity_provider
             WHERE tenant_id = $1 AND alias = $2",
        )
        .bind(tenant.as_uuid())
        .bind(alias.as_str())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(provider_from)
        .transpose()
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, alias, kind, display_name, issuer, client_id, client_secret,
                    scopes, creates_users, trusts_email, status, created_at, updated_at, version,
                    directory_base, directory_filter, directory_subject_attribute,
                    directory_email_attribute, directory_name_attribute,
                    saml_single_sign_on_address, saml_certificate, saml_additional_certificates, saml_single_logout_address, saml_email_attribute,
                    saml_name_attribute, claim_attributes, custom_attributes,
                    apple_team_id, apple_key_id, apple_key_version, apple_key_provider,
                    apple_key_material, apple_key_public, microsoft_allowed_tenants,
                    microsoft_any_tenant, automatic_linking_domains, on_disable, precedence,
                    group_mappings, policy_run, policy_run_after, policy_run_people,
                    policy_run_started_at
             FROM federation.identity_provider
             WHERE tenant_id = $1 ORDER BY alias COLLATE \"C\"",
        )
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(provider_from)
        .collect()
    }

    async fn take_for_run(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Locked until the unit of work ends; a provider another worker
        // holds is passed over rather than waited for.
        sqlx::query(
            "SELECT id, alias, kind, display_name, issuer, client_id, client_secret,
                    scopes, creates_users, trusts_email, status, created_at, updated_at, version,
                    directory_base, directory_filter, directory_subject_attribute,
                    directory_email_attribute, directory_name_attribute,
                    saml_single_sign_on_address, saml_certificate, saml_additional_certificates, saml_single_logout_address, saml_email_attribute,
                    saml_name_attribute, claim_attributes, custom_attributes,
                    apple_team_id, apple_key_id, apple_key_version, apple_key_provider,
                    apple_key_material, apple_key_public, microsoft_allowed_tenants,
                    microsoft_any_tenant, automatic_linking_domains, on_disable, precedence,
                    group_mappings, policy_run, policy_run_after, policy_run_people,
                    policy_run_started_at
             FROM federation.identity_provider
             WHERE tenant_id = $1 AND id = $2
             FOR UPDATE SKIP LOCKED",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(provider_from)
        .transpose()
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &ListQuery,
    ) -> Result<Page<IdentityProvider>, DomainError> {
        let tenant = uow.tenant().tenant_id().as_uuid();
        let ids = listing::find(connection(uow)?, tenant, &PROVIDERS, &[], query).await?;
        let mut found = Vec::with_capacity(ids.len());
        for (id, position) in ids {
            if let Some(item) = self.get(uow, ProviderId::from_uuid(id)).await? {
                found.push((item, position));
            }
        }
        Ok(query.page(found))
    }
}

/// [`LinkStore`] on `federation.external_identity`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgLinkStore;

#[async_trait::async_trait]
impl LinkStore for PgLinkStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        link: &ExternalIdentity,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Row-level security hides other tenants' providers from the
        // foreign key check too, so a provider of another tenant is
        // refused here like one that does not exist.
        let inserted = sqlx::query(
            "INSERT INTO federation.external_identity
                 (tenant_id, provider_id, subject, user_id, linked_at, last_used_at, id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, provider_id, subject) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(link.provider_id.as_uuid())
        .bind(link.subject.expose())
        .bind(link.user_id.as_uuid())
        .bind(link.linked_at)
        .bind(link.last_used_at)
        .bind(link.id.as_uuid())
        .execute(connection(uow)?)
        .await;
        match inserted {
            Ok(done) => Ok(done.rows_affected() == 1),
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some(PROVIDER_CONSTRAINT) =>
            {
                Err(DomainError::not_found(
                    "federation.provider_not_found",
                    "there is no such identity provider",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<ExternalIdentity>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, provider_id, subject, user_id, linked_at, last_used_at
             FROM federation.external_identity
             WHERE tenant_id = $1 AND provider_id = $2 AND subject = $3",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(subject.expose())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(link_from)
        .transpose()
    }

    async fn mark_used(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
        now: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let updated = sqlx::query(
            "UPDATE federation.external_identity SET last_used_at = $4
             WHERE tenant_id = $1 AND provider_id = $2 AND subject = $3",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(subject.expose())
        .bind(now)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(updated.rows_affected() == 1)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: LinkId,
    ) -> Result<Option<ExternalIdentity>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, provider_id, subject, user_id, linked_at, last_used_at
             FROM federation.external_identity
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(link_from)
        .transpose()
    }

    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT id, provider_id, subject, user_id, linked_at, last_used_at
             FROM federation.external_identity
             WHERE tenant_id = $1 AND user_id = $2
             ORDER BY linked_at, provider_id, subject",
        )
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(link_from)
        .collect()
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<UserId>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed: Option<sqlx::types::Uuid> = sqlx::query_scalar(
            "DELETE FROM federation.external_identity
             WHERE tenant_id = $1 AND provider_id = $2 AND subject = $3
             RETURNING user_id",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(subject.expose())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(removed.map(UserId::from_uuid))
    }

    async fn people_of(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<UserId>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let people: Vec<sqlx::types::Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT user_id FROM federation.external_identity
             WHERE tenant_id = $1 AND provider_id = $2
               AND ($3::uuid IS NULL OR user_id > $3)
             ORDER BY user_id
             LIMIT $4",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(after.map(|user| user.as_uuid()))
        .bind(i64::from(limit))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(people.into_iter().map(UserId::from_uuid).collect())
    }

    async fn remove_of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
    ) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM federation.external_identity
             WHERE tenant_id = $1 AND provider_id = $2 AND user_id = $3",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(user_id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(u32::try_from(removed.rows_affected()).unwrap_or(u32::MAX))
    }
}

/// [`PendingAuthorizationStore`] on `federation.pending_authorization`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPendingAuthorizationStore;

#[async_trait::async_trait]
impl PendingAuthorizationStore for PgPendingAuthorizationStore {
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        pending: &PendingAuthorization,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let stored = sqlx::query(
            "INSERT INTO federation.pending_authorization
                 (tenant_id, transaction_id, provider_id, state_hash, nonce, code_verifier,
                  redirect_uri, expires_at, link_user_id, host)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (tenant_id, transaction_id) DO UPDATE
             SET provider_id = EXCLUDED.provider_id, state_hash = EXCLUDED.state_hash,
                 link_user_id = EXCLUDED.link_user_id, host = EXCLUDED.host,
                 nonce = EXCLUDED.nonce, code_verifier = EXCLUDED.code_verifier,
                 redirect_uri = EXCLUDED.redirect_uri, expires_at = EXCLUDED.expires_at,
                 answer_subject = NULL, answer_email = NULL, answer_name = NULL,
                 answer_refusal = NULL, receipt_hash = NULL, answer_claims = NULL,
                 answer_email_verified = NULL",
        )
        .bind(tenant.as_uuid())
        .bind(pending.transaction_id.as_uuid())
        .bind(pending.provider_id.as_uuid())
        .bind(pending.state_hash.as_slice())
        .bind(&pending.nonce)
        .bind(pending.code_verifier.as_bytes())
        .bind(&pending.redirect_uri)
        .bind(pending.expires_at)
        .bind(pending.link_user_id.map(|user| user.as_uuid()))
        .bind(pending.host.as_deref())
        .execute(connection(uow)?)
        .await;
        match stored {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some(PENDING_PROVIDER_CONSTRAINT) =>
            {
                Err(DomainError::not_found(
                    "federation.provider_not_found",
                    "there is no such identity provider",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement: of several callers at the same moment, one
        // deletes the row and gets it back.
        let row = sqlx::query(
            "DELETE FROM federation.pending_authorization
             WHERE tenant_id = $1 AND transaction_id = $2
             RETURNING transaction_id, provider_id, state_hash, nonce, code_verifier,
                       redirect_uri, expires_at, answer_subject, answer_email, answer_name,
                       answer_refusal, receipt_hash, answer_claims, link_user_id,
                       answer_email_verified, host",
        )
        .bind(tenant.as_uuid())
        .bind(transaction_id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.as_ref().map(pending_from).transpose()
    }

    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        now: Timestamp,
    ) -> Result<Option<PendingAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement: of several responses at the same moment, one
        // claims the pending authorization and gets it back.
        let row = sqlx::query(
            "UPDATE federation.pending_authorization
             SET receipt_hash = $5
             WHERE tenant_id = $1 AND provider_id = $2 AND state_hash = $3
               AND expires_at > $4 AND receipt_hash IS NULL
             RETURNING transaction_id, provider_id, state_hash, nonce, code_verifier,
                       redirect_uri, expires_at, answer_subject, answer_email, answer_name,
                       answer_refusal, receipt_hash, answer_claims, link_user_id,
                       answer_email_verified, host",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(state_hash.as_slice())
        .bind(now)
        .bind(receipt_hash.as_slice())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.as_ref().map(pending_from).transpose()
    }

    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        answer: &KeptAnswer,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (subject, email, email_verified, name, claims, refusal) = match answer {
            KeptAnswer::Verified {
                subject,
                email,
                email_verified,
                name,
                claims,
                groups,
            } => (
                Some(subject.expose()),
                email.as_deref(),
                Some(*email_verified),
                name.as_deref(),
                Some(answer_claims_of(claims, groups)),
                None,
            ),
            KeptAnswer::Refused { reason } => (None, None, None, None, None, Some(*reason)),
        };
        // Only the response that claimed it answers it, and once.
        let kept = sqlx::query(
            "UPDATE federation.pending_authorization
             SET answer_subject = $5, answer_email = $6, answer_name = $7, answer_refusal = $8,
                 answer_claims = $9, answer_email_verified = $10
             WHERE tenant_id = $1 AND provider_id = $2 AND state_hash = $3
               AND receipt_hash = $4
               AND answer_subject IS NULL AND answer_refusal IS NULL",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(state_hash.as_slice())
        .bind(receipt_hash.as_slice())
        .bind(subject)
        .bind(email)
        .bind(name)
        .bind(refusal)
        .bind(claims)
        .bind(email_verified)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(kept.rows_affected() > 0)
    }

    async fn remove_expired(
        &self,
        uow: &mut dyn UnitOfWork,
        now: Timestamp,
        limit: u32,
    ) -> Result<u64, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // A batch at a time, so that one pass holds no lock for long. The
        // batch is chosen once, in a common table expression that locks
        // what it chooses: a limited subquery inside `IN` may be scanned
        // again for every row, and its limit then applies to each scan.
        let removed = sqlx::query(
            "WITH chosen AS (
                 SELECT transaction_id FROM federation.pending_authorization
                 WHERE tenant_id = $1 AND expires_at <= $2
                 LIMIT $3
                 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM federation.pending_authorization AS pending
             USING chosen
             WHERE pending.tenant_id = $1 AND pending.transaction_id = chosen.transaction_id",
        )
        .bind(tenant.as_uuid())
        .bind(now)
        .bind(i64::from(limit))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected())
    }
}

const PENDING_LINK_PROVIDER_CONSTRAINT: &str = "pending_link_provider_fk";

fn pending_link_from(row: &PgRow) -> Result<PendingLink, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    let subject: String = row.try_get("subject").map_err(get)?;
    Ok(PendingLink {
        transaction_id: TransactionId::from_uuid(row.try_get("transaction_id").map_err(get)?),
        provider_id: ProviderId::from_uuid(row.try_get("provider_id").map_err(get)?),
        subject: Subject::parse(&subject).map_err(|_| corrupted("subject"))?,
        user_id: UserId::from_uuid(row.try_get("user_id").map_err(get)?),
        expires_at: row.try_get("expires_at").map_err(get)?,
    })
}

/// [`PendingLinkStore`] on `federation.pending_link`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPendingLinkStore;

#[async_trait::async_trait]
impl PendingLinkStore for PgPendingLinkStore {
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        pending: &PendingLink,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let stored = sqlx::query(
            "INSERT INTO federation.pending_link
                 (tenant_id, transaction_id, provider_id, subject, user_id, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (tenant_id, transaction_id) DO UPDATE
             SET provider_id = EXCLUDED.provider_id, subject = EXCLUDED.subject,
                 user_id = EXCLUDED.user_id, expires_at = EXCLUDED.expires_at",
        )
        .bind(tenant.as_uuid())
        .bind(pending.transaction_id.as_uuid())
        .bind(pending.provider_id.as_uuid())
        .bind(pending.subject.expose())
        .bind(pending.user_id.as_uuid())
        .bind(pending.expires_at)
        .execute(connection(uow)?)
        .await;
        match stored {
            Ok(_) => Ok(()),
            // Row-level security hides other tenants' providers from the
            // foreign key check too.
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some(PENDING_LINK_PROVIDER_CONSTRAINT) =>
            {
                Err(DomainError::not_found(
                    "federation.provider_not_found",
                    "there is no such identity provider",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT transaction_id, provider_id, subject, user_id, expires_at
             FROM federation.pending_link
             WHERE tenant_id = $1 AND transaction_id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(transaction_id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(pending_link_from)
        .transpose()
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement: of several callers at the same moment, one
        // deletes the row and gets it back.
        sqlx::query(
            "DELETE FROM federation.pending_link
             WHERE tenant_id = $1 AND transaction_id = $2
             RETURNING transaction_id, provider_id, subject, user_id, expires_at",
        )
        .bind(tenant.as_uuid())
        .bind(transaction_id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .as_ref()
        .map(pending_link_from)
        .transpose()
    }
}

const MAPPED_MEMBERSHIP_PROVIDER_CONSTRAINT: &str = "mapped_membership_provider_fk";

fn mapped_membership_from(row: &PgRow) -> Result<MappedMembership, DomainError> {
    let get = |error: sqlx::Error| database_error(&error);
    Ok(MappedMembership {
        provider_id: ProviderId::from_uuid(row.try_get("provider_id").map_err(get)?),
        user_id: UserId::from_uuid(row.try_get("user_id").map_err(get)?),
        group_id: GroupId::from_uuid(row.try_get("group_id").map_err(get)?),
        given_at: row.try_get("given_at").map_err(get)?,
    })
}

/// [`MappedMembershipStore`] on `federation.mapped_membership`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgMappedMembershipStore;

#[async_trait::async_trait]
impl MappedMembershipStore for PgMappedMembershipStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        membership: &MappedMembership,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let inserted = sqlx::query(
            "INSERT INTO federation.mapped_membership
                 (tenant_id, provider_id, user_id, group_id, given_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (tenant_id, provider_id, user_id, group_id) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(membership.provider_id.as_uuid())
        .bind(membership.user_id.as_uuid())
        .bind(membership.group_id.as_uuid())
        .bind(membership.given_at)
        .execute(connection(uow)?)
        .await;
        match inserted {
            Ok(_) => Ok(()),
            // Row-level security hides other tenants' providers from the
            // foreign key check too.
            Err(sqlx::Error::Database(error))
                if error.constraint() == Some(MAPPED_MEMBERSHIP_PROVIDER_CONSTRAINT) =>
            {
                Err(DomainError::not_found(
                    "federation.provider_not_found",
                    "there is no such identity provider",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<MappedMembership>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT provider_id, user_id, group_id, given_at
             FROM federation.mapped_membership
             WHERE tenant_id = $1 AND user_id = $2
             ORDER BY provider_id, group_id",
        )
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(mapped_membership_from)
        .collect()
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
        group_id: GroupId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM federation.mapped_membership
             WHERE tenant_id = $1 AND provider_id = $2 AND user_id = $3 AND group_id = $4",
        )
        .bind(tenant.as_uuid())
        .bind(provider_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(group_id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected() == 1)
    }

    async fn unbacked(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: u32,
    ) -> Result<Vec<MappedMembership>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT membership.provider_id, membership.user_id, membership.group_id,
                    membership.given_at
             FROM federation.mapped_membership AS membership
             JOIN federation.identity_provider AS provider
               ON provider.tenant_id = membership.tenant_id
              AND provider.id = membership.provider_id
             WHERE membership.tenant_id = $1
               AND NOT EXISTS (
                   SELECT 1 FROM jsonb_array_elements(provider.group_mappings) AS mapping
                   WHERE mapping ->> 'group_id' = membership.group_id::text
               )
             ORDER BY membership.provider_id, membership.user_id, membership.group_id
             LIMIT $2",
        )
        .bind(tenant.as_uuid())
        .bind(i64::from(limit))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .iter()
        .map(mapped_membership_from)
        .collect()
    }
}

/// The identity providers, as [the lists](listing) read them.
const PROVIDERS: Listed = Listed {
    from: "federation.identity_provider AS row",
    filters: &[
        ("kind", "row.kind = $value"),
        ("status", "row.status = $value"),
    ],
    sorts: &[
        ("created_at", "row.created_at"),
        ("updated_at", "row.updated_at"),
        ("display_name", "lower(row.display_name) COLLATE \"C\""),
        ("alias", "lower(row.alias) COLLATE \"C\""),
    ],
    search: &[
        "lower(row.display_name) COLLATE \"C\" LIKE $value",
        "lower(row.alias) COLLATE \"C\" LIKE $value",
    ],
};

/// How many providers or tenants one pass of the worker's lifecycle jobs
/// finds, across tenants.
const LIFECYCLE_WORK_PER_PASS: i64 = 100;

/// Finds, across tenants, the work of the worker's jobs
/// `provider_policies` and `mapped_groups`: the providers with a run of a
/// disable policy, and the tenants with a membership no mapping backs any
/// more. Only finds them: each is then done in its tenant, as the
/// application role. See `docs/architecture/contexts/federation.md`,
/// "Disabling a provider" and "Groups from a provider".
#[derive(Debug, Clone)]
pub struct ProviderLifecycleWork {
    platform: sqlx::PgPool,
}

impl ProviderLifecycleWork {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the work, never to do it.
    #[must_use]
    pub const fn new(platform: sqlx::PgPool) -> Self {
        Self { platform }
    }

    /// The providers with a run of a disable policy in progress, the
    /// longest running first, at most 100.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn policy_runs(
        &self,
    ) -> Result<Vec<(hodor_kernel::TenantContext, ProviderId)>, DomainError> {
        let rows: Vec<(sqlx::types::Uuid, sqlx::types::Uuid)> = sqlx::query_as(
            "SELECT tenant_id, id FROM federation.identity_provider
             WHERE policy_run IS NOT NULL
             ORDER BY policy_run_started_at, tenant_id, id
             LIMIT $1",
        )
        .bind(LIFECYCLE_WORK_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(rows
            .into_iter()
            .map(|(tenant, id)| {
                // The tenant comes from a stored row, not from any request:
                // the worker's job loader is one of the places allowed to
                // establish a tenant context.
                (
                    hodor_kernel::TenantContext::assume(hodor_kernel::TenantId::from_uuid(tenant)),
                    ProviderId::from_uuid(id),
                )
            })
            .collect())
    }

    /// The tenants with a membership a provider gave that none of its
    /// mappings backs any more, at most 100.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached.
    pub async fn tenants_with_unbacked(
        &self,
    ) -> Result<Vec<hodor_kernel::TenantContext>, DomainError> {
        let tenants: Vec<sqlx::types::Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT membership.tenant_id
             FROM federation.mapped_membership AS membership
             JOIN federation.identity_provider AS provider
               ON provider.tenant_id = membership.tenant_id
              AND provider.id = membership.provider_id
             WHERE NOT EXISTS (
                 SELECT 1 FROM jsonb_array_elements(provider.group_mappings) AS mapping
                 WHERE mapping ->> 'group_id' = membership.group_id::text
             )
             ORDER BY membership.tenant_id
             LIMIT $1",
        )
        .bind(LIFECYCLE_WORK_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(tenants
            .into_iter()
            .map(|tenant| {
                hodor_kernel::TenantContext::assume(hodor_kernel::TenantId::from_uuid(tenant))
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl hodor_federation::api::SamlSessionStore for PgPendingAuthorizationStore {
    async fn stage(
        &self,
        uow: &mut dyn UnitOfWork,
        row: &hodor_federation::api::SamlAssociation,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let db = connection(uow)?;
        sqlx::query("DELETE FROM federation.saml_session WHERE tenant_id=$1 AND expires_at<=$2")
            .bind(tenant.as_uuid())
            .bind(now)
            .execute(&mut *db)
            .await
            .map_err(|e| database_error(&e))?;
        sqlx::query(
            "INSERT INTO federation.saml_session
                 (tenant_id, transaction_id, user_id, provider_id, binding, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant.as_uuid())
        .bind(row.transaction.as_uuid())
        .bind(row.user.as_uuid())
        .bind(row.provider.as_uuid())
        .bind(row.binding.as_bytes())
        .bind(row.expires)
        .execute(db)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn activate(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction: TransactionId,
        user: UserId,
        session: sqlx::types::Uuid,
        now: Timestamp,
        expires: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let db = connection(uow)?;
        sqlx::query(
            "DELETE FROM federation.saml_session
             WHERE tenant_id = $1 AND session_id = $2 AND user_id = $3 AND transaction_id <> $4
               AND EXISTS (SELECT 1 FROM federation.saml_session x
                           WHERE x.tenant_id = $1 AND x.user_id = $3 AND x.transaction_id = $4
                             AND x.session_id IS NULL AND x.expires_at > $5)",
        )
        .bind(tenant.as_uuid())
        .bind(session)
        .bind(user.as_uuid())
        .bind(transaction.as_uuid())
        .bind(now)
        .execute(&mut *db)
        .await
        .map_err(|e| database_error(&e))?;
        sqlx::query(
            "UPDATE federation.saml_session SET session_id = $4, expires_at = $6
             WHERE tenant_id = $1 AND transaction_id = $2 AND user_id = $3
               AND session_id IS NULL AND expires_at > $5",
        )
        .bind(tenant.as_uuid())
        .bind(transaction.as_uuid())
        .bind(user.as_uuid())
        .bind(session)
        .bind(now)
        .bind(expires)
        .execute(db)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn current(
        &self,
        uow: &mut dyn UnitOfWork,
        session: sqlx::types::Uuid,
        now: Timestamp,
    ) -> Result<Option<hodor_federation::api::SamlAssociation>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(
            "SELECT provider_id, transaction_id, user_id, binding, expires_at
             FROM federation.saml_session
             WHERE tenant_id = $1 AND session_id = $2 AND expires_at > $3",
        )
        .bind(tenant.as_uuid())
        .bind(session)
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(|r| {
            let get = |error: sqlx::Error| database_error(&error);
            Ok(hodor_federation::api::SamlAssociation {
                provider: ProviderId::from_uuid(r.try_get("provider_id").map_err(get)?),
                transaction: TransactionId::from_uuid(r.try_get("transaction_id").map_err(get)?),
                user: UserId::from_uuid(r.try_get("user_id").map_err(get)?),
                binding: SealedSecret::from_stored(r.try_get("binding").map_err(get)?),
                expires: r.try_get("expires_at").map_err(get)?,
            })
        })
        .transpose()
    }

    async fn consume(
        &self,
        uow: &mut dyn UnitOfWork,
        session: sqlx::types::Uuid,
        transaction: TransactionId,
        version: u32,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let changed = sqlx::query(
            "DELETE FROM federation.saml_session s
             WHERE tenant_id = $1 AND session_id = $2 AND transaction_id = $3
               AND EXISTS (SELECT 1 FROM federation.identity_provider p
                           WHERE p.tenant_id = s.tenant_id AND p.id = s.provider_id
                             AND p.version = $4 AND p.status = 'enabled' FOR SHARE)",
        )
        .bind(tenant.as_uuid())
        .bind(session)
        .bind(transaction.as_uuid())
        .bind(i64::from(version))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(changed.rows_affected() == 1)
    }
}
