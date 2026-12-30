//! The export of a person's data, `hodor.personal_data.v1`: one document
//! of everything Hodor keeps about a person, gathered from each context's
//! own reads in the tenant of the request. The person downloads it from the
//! account pages, an administrator through the administration interface.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "The export",
//! and `docs/api/interaction-api.md`, "The person's data". The audit
//! records are written by the audit context's rule, with the users among
//! their identifiers asked of the identity context: the export names no
//! other person.

use crate::claims::ClaimsBody;
use crate::interaction::factors::KeyBody;
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, HeaderValue};
use axum::response::{IntoResponse, Response};
use hodor_audit::api::{AuditService, RecordAboutPerson, about_person};
use hodor_authentication::api::FactorService;
use hodor_federation::api::FederationService;
use hodor_identity::api::{GroupService, IdentityService, OrganizationService, User, UserKind};
use hodor_kernel::{Caller, Clock, DomainError, TenantContext, Timestamp, UserId};
use hodor_oauth::api::ConsentService;
use hodor_session::api::{Session, SessionId, SessionService, SessionState};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;

/// The name of the export's format.
pub(crate) const PERSONAL_DATA_FORMAT: &str = "hodor.personal_data.v1";

/// What the export reads, each part from its own context.
#[derive(Clone)]
pub struct PersonalData {
    /// The person, and which identifiers are users.
    pub identity: IdentityService,
    /// The groups the person is in.
    pub groups: GroupService,
    /// The organizations the person is a member of.
    pub organizations: OrganizationService,
    /// The person's factors, without their secrets.
    pub factors: FactorService,
    /// The person's sessions.
    pub sessions: SessionService,
    /// The person's consents and the applications of their sessions.
    /// `None` when the installation has no consent use cases.
    pub consents: Option<ConsentService>,
    /// The person's links to identity providers. `None` when the
    /// installation is not set up for them.
    pub federation: Option<FederationService>,
    /// The audit records about the person.
    pub audit: AuditService,
    /// For the moment of the export.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for PersonalData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonalData").finish_non_exhaustive()
    }
}

pub(crate) fn device_body(device: &hodor_session::api::Device, current: bool) -> serde_json::Value {
    serde_json::json!({"id":device.id.to_string(),"current":current,"host":device.host,
    "first_seen":written(device.first_seen),"last_seen":written(device.last_seen),
    "description":device.description,"trusted_until":device.trusted_until.map(written)})
}
fn written(moment: Timestamp) -> String {
    moment.format(&Rfc3339).unwrap_or_default()
}

#[derive(Serialize)]
struct Document {
    export: &'static str,
    tenant: String,
    exported_at: String,
    person: PersonBody,
    groups: Vec<NamedBody>,
    organizations: Vec<OrganizationBody>,
    factors: FactorsBody,
    sessions: Vec<SessionBody>,
    devices: Vec<serde_json::Value>,
    sign_ins: Vec<SignInBody>,
    consents: Vec<ConsentBody>,
    consent_history: Vec<HistoryBody>,
    linked_identities: Vec<LinkBody>,
    audit_records: RecordsBody,
}

#[derive(Serialize)]
struct PersonBody {
    id: String,
    kind: &'static str,
    status: &'static str,
    created_at: String,
    updated_at: String,
    display_name: Option<String>,
    locale: Option<String>,
    identifiers: Vec<IdentifierBody>,
    claims: ClaimsBody,
    attributes: BTreeMap<String, Value>,
    deletion_due_at: Option<String>,
}

#[derive(Serialize)]
struct IdentifierBody {
    kind: &'static str,
    value: String,
    verified: bool,
    primary: bool,
    added_at: String,
}

#[derive(Serialize)]
struct NamedBody {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct OrganizationBody {
    id: String,
    name: String,
    units: Vec<NamedBody>,
}

#[derive(Serialize)]
struct FactorsBody {
    authenticator_application: Option<bool>,
    keys: Vec<KeyBody>,
    recovery_codes_remaining: u32,
}

#[derive(Serialize)]
pub(crate) struct SignInBody {
    recorded_at: String,
    outcome: String,
    session_id: Option<String>,
    assurance: &'static str,
    methods: Vec<String>,
    description: Option<String>,
    address: Option<String>,
    host: Option<String>,
    location: Option<hodor_session::api::Place>,
}

impl From<hodor_session::api::SignInRecord> for SignInBody {
    fn from(entry: hodor_session::api::SignInRecord) -> Self {
        Self {
            recorded_at: written(entry.recorded_at),
            outcome: entry.outcome,
            session_id: entry.session_id.map(|id| id.to_string()),
            assurance: entry.assurance.as_str(),
            methods: entry.methods,
            description: entry.client.description,
            address: entry.client.address,
            host: entry.host,
            location: entry.location,
        }
    }
}

#[derive(Serialize)]
struct SessionBody {
    location: Option<hodor_session::api::Place>,
    id: String,
    started_at: String,
    last_activity_at: String,
    expires_at: String,
    ended_at: Option<String>,
    end_reason: Option<String>,
    address: Option<String>,
    description: Option<String>,
    methods: Vec<String>,
    assurance: &'static str,
    applications: Vec<ApplicationBody>,
}

#[derive(Serialize)]
struct ApplicationBody {
    client_id: String,
    application: String,
}

#[derive(Serialize)]
struct ConsentBody {
    client_id: String,
    application: String,
    scopes: Vec<String>,
    given_at: String,
    expires_at: String,
}

#[derive(Serialize)]
struct HistoryBody {
    client_id: String,
    application: String,
    action: &'static str,
    scopes: Vec<String>,
    by: &'static str,
    at: String,
}

#[derive(Serialize)]
struct LinkBody {
    id: String,
    provider: String,
    display_name: String,
    linked_at: String,
    last_used_at: String,
}

#[derive(Serialize)]
struct RecordsBody {
    records: Vec<RecordBody>,
    more: bool,
}

#[derive(Serialize)]
struct RecordBody {
    sequence: u64,
    action: String,
    occurred_at: String,
    actor: String,
    client: Option<String>,
    address: Option<String>,
    details: Option<Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    names_another_user: bool,
}

impl From<RecordAboutPerson> for RecordBody {
    fn from(record: RecordAboutPerson) -> Self {
        Self {
            sequence: record.sequence,
            action: record.action,
            occurred_at: record
                .occurred_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            actor: record.actor,
            client: record.client,
            address: record.address.map(|address| address.to_string()),
            details: record.details,
            names_another_user: record.names_another_user,
        }
    }
}

fn person_body(user: &User) -> PersonBody {
    let state = user.snapshot();
    PersonBody {
        id: state.id.to_string(),
        kind: state.kind.as_str(),
        status: state.status.as_str(),
        created_at: written(state.created_at),
        updated_at: written(state.updated_at),
        display_name: state.profile.display_name.clone(),
        locale: state.profile.locale.clone(),
        identifiers: state
            .identifiers
            .iter()
            .map(|identifier| IdentifierBody {
                kind: identifier.value.kind().as_str(),
                value: identifier.value.display().to_owned(),
                verified: identifier.verified_at.is_some(),
                primary: identifier.primary,
                added_at: written(identifier.created_at),
            })
            .collect(),
        claims: ClaimsBody::of(&state.claims, state.kind == UserKind::Human),
        attributes: state
            .attributes
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        deletion_due_at: state.deletion_due_at.map(written),
    }
}

fn session_body(
    session: &Session,
    now: Timestamp,
    applications: Vec<hodor_oauth::api::SignedInApplication>,
) -> SessionBody {
    let state = session.snapshot();
    let ended = session.state_at(now) != SessionState::Active;
    let (ended_at, end_reason) = match (state.revoked_at, &state.revocation_reason) {
        (Some(at), reason) => (Some(written(at)), reason.clone()),
        (None, _) if ended => (
            Some(written(session.expires_at().min(now))),
            Some("expired".to_owned()),
        ),
        (None, _) => (None, None),
    };
    SessionBody {
        id: state.id.to_string(),
        location: state.location.clone(),
        started_at: written(state.started_at),
        last_activity_at: written(state.last_activity_at),
        expires_at: written(session.expires_at()),
        ended_at,
        end_reason,
        address: state.client.address.clone(),
        description: state.client.description.clone(),
        methods: state.methods.clone(),
        assurance: state.assurance.as_str(),
        applications: applications
            .into_iter()
            .map(|signed_in| ApplicationBody {
                client_id: signed_in.client_id.to_string(),
                application: signed_in.application,
            })
            .collect(),
    }
}

impl PersonalData {
    /// Everything Hodor keeps about `person` in `tenant`, as the document
    /// of the export, and records the export with `caller` as the actor
    /// once it is made.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` with `identity.user_not_found` if the tenant has
    /// no such user, and an error if a context cannot be read.
    pub(crate) async fn export(
        &self,
        tenant: &TenantContext,
        slug: &str,
        person: UserId,
        caller: Caller,
    ) -> Result<Vec<u8>, DomainError> {
        let now = self.clock.now();
        let user = self.identity.get(tenant, person).await?;

        let mut groups = Vec::new();
        for id in self.groups.direct_groups(tenant, person).await? {
            let group = self.groups.get(tenant, id).await?;
            groups.push(NamedBody {
                id: id.to_string(),
                name: group.snapshot().name.as_str().to_owned(),
            });
        }

        let mut organizations = Vec::new();
        for membership in self.organizations.organizations_of(tenant, person).await? {
            let organization = self
                .organizations
                .get(tenant, membership.organization)
                .await?;
            let units = self
                .organizations
                .units(tenant, membership.organization)
                .await?
                .into_iter()
                .filter(|unit| membership.units.contains(&unit.id))
                .map(|unit| NamedBody {
                    id: unit.id.to_string(),
                    name: unit.name.as_str().to_owned(),
                })
                .collect();
            organizations.push(OrganizationBody {
                id: membership.organization.to_string(),
                name: organization.snapshot().name.as_str().to_owned(),
                units,
            });
        }

        let factors = self.factors.factors(tenant, person).await?;
        let factors = FactorsBody {
            authenticator_application: factors.authenticator_application,
            keys: factors.keys.iter().map(KeyBody::from).collect(),
            recovery_codes_remaining: factors.recovery_codes_remaining,
        };

        let kept = self.sessions.kept_for_user(tenant, person).await?;
        let ids: Vec<SessionId> = kept.iter().map(Session::id).collect();
        let (mut applications, consents, consent_history) = match &self.consents {
            Some(consents) => (
                consents
                    .applications_of_sessions(tenant, person, &ids)
                    .await?,
                consents.list(tenant, person).await?,
                consents.history(tenant, person).await?,
            ),
            None => (BTreeMap::new(), Vec::new(), Vec::new()),
        };
        let sessions = kept
            .iter()
            .map(|session| {
                let of_session = applications.remove(&session.id()).unwrap_or_default();
                session_body(session, now, of_session)
            })
            .collect();
        let consents = consents
            .into_iter()
            .map(|listed| ConsentBody {
                client_id: listed.consent.client_id.to_string(),
                application: listed.application,
                scopes: listed.consent.scopes,
                given_at: written(listed.consent.given_at),
                expires_at: written(listed.consent.expires_at),
            })
            .collect();
        let consent_history = consent_history
            .into_iter()
            .map(|read| HistoryBody {
                client_id: read.entry.client_id.to_string(),
                application: read.application,
                action: read.entry.action.as_str(),
                scopes: read.entry.scopes,
                by: read.entry.by.as_str(),
                at: written(read.entry.at),
            })
            .collect();

        let linked_identities = match &self.federation {
            Some(federation) => {
                let providers = federation.providers(tenant).await?;
                federation
                    .links_of(tenant, person)
                    .await?
                    .into_iter()
                    .map(|link| {
                        let provider = providers.iter().find(|p| p.id() == link.provider_id);
                        LinkBody {
                            id: link.id.to_string(),
                            provider: provider
                                .map(|p| p.alias().as_str().to_owned())
                                .unwrap_or_default(),
                            display_name: provider
                                .map(|p| p.snapshot().settings.display_name.clone())
                                .unwrap_or_default(),
                            linked_at: written(link.linked_at),
                            last_used_at: written(link.last_used_at),
                        }
                    })
                    .collect()
            }
            None => Vec::new(),
        };

        let about = self.audit.records_about(tenant, person).await?;
        let others: HashSet<UserId> = self
            .identity
            .users_among(tenant, &about.candidates(person))
            .await?;
        let audit_records = RecordsBody {
            records: about
                .records
                .iter()
                .map(|record| RecordBody::from(about_person(record, person, &others)))
                .collect(),
            more: about.more,
        };

        let document = Document {
            export: PERSONAL_DATA_FORMAT,
            tenant: slug.to_owned(),
            exported_at: written(now),
            person: person_body(&user),
            groups,
            organizations,
            factors,
            sessions,
            devices: self
                .sessions
                .devices(tenant, person)
                .await?
                .iter()
                .map(|d| device_body(d, false))
                .collect(),
            sign_ins: self
                .sessions
                .sign_ins(tenant, person, true)
                .await?
                .into_iter()
                .map(SignInBody::from)
                .collect(),
            consents,
            consent_history,
            linked_identities,
            audit_records,
        };
        let bytes = serde_json::to_vec_pretty(&document).map_err(|_| {
            DomainError::internal("identity.export_failed", "the export could not be written")
        })?;
        // Recorded after the document is made: it is in the next export,
        // never in its own.
        self.identity.record_export(tenant, person, caller).await?;
        Ok(bytes)
    }
}

/// The answer that hands the export over: a file to save, never cached.
pub(crate) fn attachment(bytes: Vec<u8>, filename: &str) -> Response {
    let mut response = bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(CONTENT_DISPOSITION, value);
    }
    response
}
