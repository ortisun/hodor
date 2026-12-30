//! The tenant's sign-in flow as the administration and console interfaces
//! manage it: its versions, their reports and simulations, publishing,
//! rolling back and report-only.
//!
//! Specified in `docs/api/admin-api.md`, "The sign-in flow", and
//! Decision 0135.

use super::{
    PageBody, Shared, authorize, body, failed, page_request, parameter, problem, respond, written,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawPathParams, RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json};
use hodor_authentication::api::{
    CannotComplete, CaseContext, CaseOutcome, CasePerson, CaseResult, Catalog, Comparison,
    Condition, Decision, DraftSource, Factor, FlowDocument, FlowProblem, FlowRead, FlowRef,
    FlowReportRecord, FlowService, LARGEST_DOCUMENT, Publication, Refusal, Report, Results,
    ResultsFilter, Severity, SimulationCase, VersionRead, version_not_found,
};
use hodor_kernel::{DomainError, TenantContext, UserId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::problem::Problem;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/flow", get(read))
        .route("/flow:rollback", post(rollback))
        .route("/flow/built-in", get(built_in))
        .route("/flow/authenticators", get(authenticators))
        .route("/flow/publications", get(publications))
        .route("/flow/versions", get(versions).post(draft))
        .route(
            "/flow/versions/{version}",
            get(version).put(change).delete(remove).post(publish),
        )
        .route("/flow/versions/{version}/report", get(report))
        .route("/flow/versions/{version}/simulations", post(simulate))
        .route(
            "/flow/report-only",
            axum::routing::put(start_report_only).delete(stop_report_only),
        )
        .route("/flow/report-only/results", get(results))
}

fn service(state: &super::AdminState) -> Result<&FlowService, Box<Response>> {
    state.flows.as_ref().ok_or_else(|| {
        problem(
            StatusCode::NOT_FOUND,
            "route.not_found",
            "this installation does not let tenants edit their sign-in flow",
        )
    })
}

/// Answers an error of the flow's use cases: a document too large with
/// `413`, and a flow that changed under a change with `412`, as the
/// conventions answer a tag that no longer holds.
fn flow_failed(error: DomainError) -> Box<Response> {
    match error.code() {
        "request.body_too_large" => Box::new(
            Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request.body_too_large",
                error.message(),
            )
            .into_response(),
        ),
        "authentication.flow_changed" => problem(
            StatusCode::PRECONDITION_FAILED,
            "request.precondition_failed",
            "the flow changed since its tag was read",
        ),
        _ => failed(error),
    }
}

fn refused(refusal: &Refusal) -> Box<Response> {
    let problem = Problem::from(refusal.error());
    let problem = match refusal {
        Refusal::Invalid(problems) => problem.with_member(
            "errors",
            serde_json::to_value(problems.iter().map(ProblemBody::from).collect::<Vec<_>>())
                .unwrap_or_default(),
        ),
        Refusal::LockedOut(people) => {
            problem.with_member("people", serde_json::to_value(people).unwrap_or_default())
        }
    };
    Box::new(problem.into_response())
}

/// The number of the version a path names; a path that names none names
/// no version of this tenant.
fn number_in(segment: &str) -> Result<u32, Box<Response>> {
    segment
        .parse()
        .ok()
        .filter(|number| *number > 0)
        .ok_or_else(|| failed(version_not_found()))
}

fn number_of(parameters: &RawPathParams) -> Result<u32, Box<Response>> {
    number_in(&parameter::<String>(parameters, "version").unwrap_or_default())
}

/// The document of a body, refused with `413` past 32 kibibytes and with
/// `422` when it breaks a rule of its shape.
fn document_of(value: serde_json::Value) -> Result<FlowDocument, Box<Response>> {
    if serde_json::to_vec(&value).map_or(0, |written| written.len()) > LARGEST_DOCUMENT {
        return Err(too_large());
    }
    let document = FlowDocument::from_value(value).map_err(failed)?;
    if document.canonical().len() > LARGEST_DOCUMENT {
        return Err(too_large());
    }
    Ok(document)
}

fn too_large() -> Box<Response> {
    problem(
        StatusCode::PAYLOAD_TOO_LARGE,
        "request.body_too_large",
        "the document of a version is larger than 32 kibibytes",
    )
}

/// A version named as the interface names it: a number or `"built-in"`.
#[derive(Deserialize)]
#[serde(untagged)]
enum NamedVersion {
    Number(u32),
    Word(String),
}

impl NamedVersion {
    fn flow_ref(self) -> Result<FlowRef, Box<Response>> {
        match self {
            Self::Number(number) if number > 0 => Ok(FlowRef::Version(number)),
            Self::Word(word) if word == "built-in" => Ok(FlowRef::BuiltIn),
            _ => Err(super::invalid_body()),
        }
    }
}

#[derive(Serialize)]
struct RunBody {
    version: u32,
    started_at: String,
    until: String,
}

#[derive(Serialize)]
struct PublicationBody {
    sequence: u32,
    version: FlowRef,
    previous_version: FlowRef,
    rollback: bool,
    published_by: Option<UserId>,
    published_at: String,
}

impl From<&Publication> for PublicationBody {
    fn from(publication: &Publication) -> Self {
        Self {
            sequence: publication.sequence,
            version: publication.version,
            previous_version: publication.previous_version,
            rollback: publication.rollback,
            published_by: publication.published_by,
            published_at: written(publication.published_at),
        }
    }
}

#[derive(Serialize)]
struct FlowBody {
    in_force: FlowRef,
    report_only: Option<RunBody>,
    latest_publication: Option<PublicationBody>,
}

impl From<&FlowRead> for FlowBody {
    fn from(flow: &FlowRead) -> Self {
        Self {
            in_force: flow.in_force,
            report_only: flow.report_only.as_ref().map(|run| RunBody {
                version: run.version,
                started_at: written(run.started_at),
                until: written(run.until),
            }),
            latest_publication: flow.latest_publication.as_ref().map(PublicationBody::from),
        }
    }
}

#[derive(Serialize)]
struct VersionBody {
    number: u32,
    state: &'static str,
    in_force: bool,
    in_report_only: bool,
    digest: String,
    drafted_from: Option<FlowRef>,
    drafted_by: Option<UserId>,
    drafted_at: String,
    changed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    document: Option<FlowDocument>,
}

impl VersionBody {
    fn of(read: &VersionRead, with_document: bool) -> Self {
        let state = read.version.snapshot();
        Self {
            number: state.number,
            state: state.state.as_str(),
            in_force: read.in_force,
            in_report_only: read.in_report_only,
            digest: super::hexadecimal(&state.digest),
            drafted_from: state.drafted_from,
            drafted_by: state.drafted_by,
            drafted_at: written(state.drafted_at),
            changed_at: written(state.changed_at),
            document: with_document.then(|| state.document.clone()),
        }
    }
}

#[derive(Serialize)]
struct ProblemBody {
    severity: &'static str,
    code: &'static str,
    step: Option<String>,
    message: String,
    people: Vec<UserId>,
}

impl From<&FlowProblem> for ProblemBody {
    fn from(found: &FlowProblem) -> Self {
        Self {
            severity: match found.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            },
            code: found.code,
            step: found.step.clone(),
            message: found.message.clone(),
            people: found.people.clone(),
        }
    }
}

#[derive(Serialize)]
struct ReportBody {
    number: u32,
    digest: String,
    valid: bool,
    problems: Vec<ProblemBody>,
}

impl From<&Report> for ReportBody {
    fn from(report: &Report) -> Self {
        Self {
            number: report.number,
            digest: super::hexadecimal(&report.digest),
            valid: report.valid(),
            problems: report.problems.iter().map(ProblemBody::from).collect(),
        }
    }
}

#[derive(Serialize)]
struct AuthenticatorBody {
    kind: String,
    identifies: bool,
    proves: Option<&'static str>,
    resists_phishing: bool,
    used_as: Vec<&'static str>,
    offered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    why_not: Option<&'static str>,
}

#[derive(Serialize)]
struct AuthenticatorsBody {
    authenticators: Vec<AuthenticatorBody>,
    facts: Vec<&'static str>,
    members: Vec<&'static str>,
}

const fn factor_word(factor: Factor) -> &'static str {
    match factor {
        Factor::Knowledge => "knowledge",
        Factor::Possession => "possession",
        Factor::Inherence => "inherence",
    }
}

impl From<&Catalog> for AuthenticatorsBody {
    fn from(catalog: &Catalog) -> Self {
        Self {
            authenticators: catalog
                .kinds
                .iter()
                .map(|known| AuthenticatorBody {
                    kind: known.kind.clone(),
                    identifies: known.traits.traits.identifies,
                    proves: known.traits.traits.factor.map(factor_word),
                    resists_phishing: known.traits.resists_phishing,
                    used_as: known.used_as(),
                    offered: known.availability.why_not().is_none(),
                    why_not: known.availability.why_not(),
                })
                .collect(),
            facts: Condition::FACTS.to_vec(),
            members: Condition::MEMBERS.to_vec(),
        }
    }
}

/// `GET /flow`.
async fn read(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow").await?;
            let flow = service(&state)?.read(&tenant).await.map_err(flow_failed)?;
            Ok(Json(FlowBody::from(&flow)).into_response())
        }
        .await,
    )
}

/// `GET /flow/built-in`.
async fn built_in(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow/built-in").await?;
            Ok(Json(service(&state)?.built_in()).into_response())
        }
        .await,
    )
}

/// `GET /flow/authenticators`.
async fn authenticators(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow/authenticators").await?;
            let catalog = service(&state)?
                .catalog(&tenant)
                .await
                .map_err(flow_failed)?;
            Ok(Json(AuthenticatorsBody::from(&catalog)).into_response())
        }
        .await,
    )
}

/// `GET /flow/publications`.
async fn publications(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow/publications").await?;
            let page = page_request(query.as_deref())?;
            let page = service(&state)?
                .publications(&tenant, &page)
                .await
                .map_err(flow_failed)?;
            Ok(Json(PageBody {
                items: page.items.iter().map(PublicationBody::from).collect(),
                next_cursor: page.next_cursor.map(|cursor| cursor.as_str().to_owned()),
            })
            .into_response())
        }
        .await,
    )
}

/// `GET /flow/versions`.
async fn versions(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow/versions").await?;
            let page = page_request(query.as_deref())?;
            let page = service(&state)?
                .versions(&tenant, &page)
                .await
                .map_err(flow_failed)?;
            Ok(Json(PageBody {
                items: page
                    .items
                    .iter()
                    .map(|read| VersionBody::of(read, false))
                    .collect(),
                next_cursor: page.next_cursor.map(|cursor| cursor.as_str().to_owned()),
            })
            .into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    #[serde(default)]
    document: Option<serde_json::Value>,
    #[serde(default)]
    from: Option<NamedVersion>,
}

/// `POST /flow/versions`.
async fn draft(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/flow/versions").await?;
            let given: DraftBody = body(&bytes)?;
            let source = match (given.document, given.from) {
                (Some(document), None) => DraftSource::Document(document_of(document)?),
                (None, Some(from)) => DraftSource::From(from.flow_ref()?),
                _ => return Err(super::invalid_body()),
            };
            let read = service(&state)?
                .draft(&tenant, source, caller)
                .await
                .map_err(flow_failed)?;
            Ok((StatusCode::CREATED, Json(VersionBody::of(&read, true))).into_response())
        }
        .await,
    )
}

/// `GET /flow/versions/{number}`.
async fn version(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(&state, &tenant, &headers, "GET", "/flow/versions/{number}").await?;
            let read = service(&state)?
                .version(&tenant, number_of(&parameters)?)
                .await
                .map_err(flow_failed)?;
            Ok(Json(VersionBody::of(&read, true)).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeBody {
    document: serde_json::Value,
}

/// `PUT /flow/versions/{number}`.
async fn change(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "PUT", "/flow/versions/{number}").await?;
            let number = number_of(&parameters)?;
            let given: ChangeBody = body(&bytes)?;
            let document = document_of(given.document)?;
            let read = service(&state)?
                .change(&tenant, number, document, caller)
                .await
                .map_err(flow_failed)?;
            Ok(Json(VersionBody::of(&read, true)).into_response())
        }
        .await,
    )
}

/// `DELETE /flow/versions/{number}`.
async fn remove(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "DELETE",
                "/flow/versions/{number}",
            )
            .await?;
            service(&state)?
                .remove(&tenant, number_of(&parameters)?, caller)
                .await
                .map_err(flow_failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

/// `GET /flow/versions/{number}/report`.
async fn report(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/flow/versions/{number}/report",
            )
            .await?;
            let report = service(&state)?
                .report(&tenant, number_of(&parameters)?)
                .await
                .map_err(flow_failed)?;
            Ok(Json(ReportBody::from(&report)).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PersonGiven {
    User {
        user_id: UserId,
    },
    Described {
        means: Vec<String>,
        #[serde(default)]
        groups: Vec<Uuid>,
    },
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ContextGiven {
    #[serde(default)]
    application_id: Option<Uuid>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    acr_values: Option<String>,
    #[serde(default)]
    max_age: Option<u64>,
    #[serde(default)]
    step_up: bool,
    #[serde(default)]
    signals: hodor_authentication::api::RiskSignals,
    #[serde(default)]
    carried: Vec<String>,
    #[serde(default)]
    alternative: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseGiven {
    person: PersonGiven,
    #[serde(default)]
    context: ContextGiven,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulationBody {
    cases: Vec<CaseGiven>,
}

#[derive(Serialize)]
struct StepBody {
    key: String,
    decision: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    because: Option<&'static str>,
}

#[derive(Serialize)]
struct OutcomeBody {
    steps: Vec<StepBody>,
    alternatives: Vec<String>,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    because: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    methods: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    assurance: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
}

impl From<&CaseOutcome> for OutcomeBody {
    fn from(outcome: &CaseOutcome) -> Self {
        let simulated = &outcome.simulated;
        let steps = simulated
            .steps
            .iter()
            .map(|(key, decision)| match decision {
                Decision::Performed { options } => StepBody {
                    key: key.clone(),
                    decision: "performed",
                    options: options.clone(),
                    because: None,
                },
                Decision::PassedOver(why) => StepBody {
                    key: key.clone(),
                    decision: "passed_over",
                    options: Vec::new(),
                    because: Some(why.as_str()),
                },
            })
            .collect();
        let (completes, because, methods, assurance) = match &simulated.outcome {
            Ok((methods, assurance)) => (true, None, methods.clone(), Some(assurance.as_str())),
            Err(why) => (false, Some(CannotComplete::as_str(*why)), Vec::new(), None),
        };
        Self {
            steps,
            alternatives: simulated.alternatives.clone(),
            outcome: if completes {
                "completes"
            } else {
                "cannot_complete"
            },
            because,
            methods,
            assurance,
            acr: outcome.acr.clone(),
        }
    }
}

#[derive(Serialize)]
struct ResultBody {
    case: usize,
    version: OutcomeBody,
    in_force: OutcomeBody,
    differs: bool,
}

#[derive(Serialize)]
struct SimulationResultsBody {
    results: Vec<ResultBody>,
}

/// `POST /flow/versions/{number}/simulations`.
async fn simulate(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "POST",
                "/flow/versions/{number}/simulations",
            )
            .await?;
            let number = number_of(&parameters)?;
            let given: SimulationBody = body(&bytes)?;
            let cases = given
                .cases
                .into_iter()
                .map(|case| SimulationCase {
                    person: match case.person {
                        PersonGiven::User { user_id } => CasePerson::User(user_id),
                        PersonGiven::Described { means, groups } => {
                            CasePerson::Described { means, groups }
                        }
                    },
                    context: CaseContext {
                        application: case.context.application_id,
                        address: case.context.address,
                        acr_values: case.context.acr_values,
                        max_age: case.context.max_age,
                        step_up: case.context.step_up,
                        signals: case.context.signals,
                        carried: case.context.carried,
                        alternative: case.context.alternative,
                    },
                })
                .collect();
            let results: Vec<CaseResult> = service(&state)?
                .simulate(&tenant, number, cases, caller)
                .await
                .map_err(flow_failed)?;
            Ok(Json(SimulationResultsBody {
                results: results
                    .iter()
                    .enumerate()
                    .map(|(case, result)| ResultBody {
                        case,
                        version: OutcomeBody::from(&result.version),
                        in_force: OutcomeBody::from(&result.in_force),
                        differs: result.differs,
                    })
                    .collect(),
            })
            .into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishBody {
    digest: String,
}

/// `POST /flow/versions/{number}:publish`.
async fn publish(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    parameters: RawPathParams,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            // Checked like the action before anything is answered, so that
            // a caller without a token learns nothing about paths.
            let caller = authorize(
                &state,
                &tenant,
                &headers,
                "POST",
                "/flow/versions/{number}:publish",
            )
            .await?;
            let segment: String = parameter(&parameters, "version").unwrap_or_default();
            let Some(number) = segment.strip_suffix(":publish") else {
                return Err(problem(
                    StatusCode::NOT_FOUND,
                    "route.not_found",
                    "there is no such action on a version of the flow",
                ));
            };
            let number = number_in(number)?;
            let given: PublishBody = body(&bytes)?;
            let flow = service(&state)?
                .publish(&tenant, number, &given.digest, caller)
                .await
                .map_err(flow_failed)?
                .map_err(|refusal| refused(&refusal))?;
            Ok(Json(FlowBody::from(&flow)).into_response())
        }
        .await,
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RollbackBody {
    #[serde(default)]
    version: Option<NamedVersion>,
}

/// `POST /flow:rollback`.
async fn rollback(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "POST", "/flow:rollback").await?;
            let given: RollbackBody = if bytes.is_empty() {
                RollbackBody::default()
            } else {
                body(&bytes)?
            };
            let target = given.version.map(NamedVersion::flow_ref).transpose()?;
            let flow = service(&state)?
                .rollback(&tenant, target, caller)
                .await
                .map_err(flow_failed)?
                .map_err(|refusal| refused(&refusal))?;
            Ok(Json(FlowBody::from(&flow)).into_response())
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportOnlyBody {
    version: u32,
    #[serde(default)]
    days: Option<u32>,
}

/// `PUT /flow/report-only`.
async fn start_report_only(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    respond(
        async {
            let caller = authorize(&state, &tenant, &headers, "PUT", "/flow/report-only").await?;
            let given: ReportOnlyBody = body(&bytes)?;
            let flow = service(&state)?
                .start_report_only(&tenant, given.version, given.days, caller)
                .await
                .map_err(flow_failed)?
                .map_err(|refusal| refused(&refusal))?;
            Ok(Json(FlowBody::from(&flow)).into_response())
        }
        .await,
    )
}

/// `DELETE /flow/report-only`.
async fn stop_report_only(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
) -> Response {
    respond(
        async {
            let caller =
                authorize(&state, &tenant, &headers, "DELETE", "/flow/report-only").await?;
            service(&state)?
                .stop_report_only(&tenant, caller)
                .await
                .map_err(flow_failed)?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        .await,
    )
}

#[derive(Serialize)]
struct RecordBody {
    recorded_at: String,
    transaction_id: Uuid,
    user_id: UserId,
    application_id: Option<Uuid>,
    step_up: bool,
    ended: &'static str,
    asked: Vec<String>,
    would_ask: Vec<String>,
    would_complete: bool,
    comparison: &'static str,
}

impl From<&FlowReportRecord> for RecordBody {
    fn from(record: &FlowReportRecord) -> Self {
        Self {
            recorded_at: written(record.recorded_at),
            transaction_id: record.transaction_id,
            user_id: record.user_id,
            application_id: record.application_id,
            step_up: record.step_up,
            ended: record.ended.as_str(),
            asked: record.asked.clone(),
            would_ask: record.would_ask.clone(),
            would_complete: record.would_complete,
            comparison: record.comparison.as_str(),
        }
    }
}

#[derive(Serialize)]
struct ResultsBody {
    version: Option<u32>,
    in_force: FlowRef,
    summary: serde_json::Map<String, serde_json::Value>,
    items: Vec<RecordBody>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

impl From<&Results> for ResultsBody {
    fn from(results: &Results) -> Self {
        let mut summary = serde_json::Map::new();
        for comparison in Comparison::ALL {
            summary.insert(comparison.as_str().to_owned(), 0.into());
        }
        for (comparison, count) in &results.summary {
            summary.insert(comparison.as_str().to_owned(), (*count).into());
        }
        Self {
            version: results.run.as_ref().map(|run| run.version),
            in_force: results.in_force,
            summary,
            items: results.page.items.iter().map(RecordBody::from).collect(),
            next_cursor: results
                .page
                .next_cursor
                .as_ref()
                .map(|cursor| cursor.as_str().to_owned()),
        }
    }
}

/// The filters of the records of report-only: `filter[comparison]` and
/// `filter[application_id]`.
fn results_filter(query: Option<&str>) -> Result<ResultsFilter, Box<Response>> {
    let invalid = |detail: &'static str| {
        problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.query_invalid",
            detail,
        )
    };
    let mut filter = ResultsFilter::default();
    for (name, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match name.as_ref() {
            "filter[comparison]" => {
                filter.comparison = Some(Comparison::parse(&value).ok_or_else(|| {
                    invalid(
                        "filter[comparison] is one of same, asks_more, asks_less, \
                         asks_otherwise, cannot_complete",
                    )
                })?);
            }
            "filter[application_id]" => {
                filter.application = Some(
                    value
                        .parse()
                        .map_err(|_| invalid("filter[application_id] is an identifier"))?,
                );
            }
            "limit" | "cursor" => {}
            _ if name.starts_with("filter[") => {
                return Err(invalid(
                    "the records filter by comparison and application_id alone",
                ));
            }
            _ => {}
        }
    }
    Ok(filter)
}

/// `GET /flow/report-only/results`.
async fn results(
    State(state): State<Shared>,
    Extension(tenant): Extension<TenantContext>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    respond(
        async {
            authorize(
                &state,
                &tenant,
                &headers,
                "GET",
                "/flow/report-only/results",
            )
            .await?;
            let filter = results_filter(query.as_deref())?;
            let page = page_request(query.as_deref())?;
            let results = service(&state)?
                .results(&tenant, filter, &page)
                .await
                .map_err(flow_failed)?;
            Ok(Json(ResultsBody::from(&results)).into_response())
        }
        .await,
    )
}
