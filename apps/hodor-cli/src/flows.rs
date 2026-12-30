//! A tenant's sign-in flow from the command line: `hodor-cli flow show`,
//! `built-in`, `versions`, `get`, `draft`, `change`, `remove`, `simulate`,
//! `report-only start|stop|results`, `publish` and `rollback`. Specified
//! in `docs/architecture/contexts/authentication.md`, "Editing a tenant's
//! flow", and Decision 0135.
//!
//! The use cases are the authentication context's own, so a version the
//! administration interface refuses is refused here with the same code.
//! The tool acts as the system: publishing asks that at least one
//! administrator could sign in, and a rollback to the built-in flow asks
//! nothing, which is how an operator brings back a tenant nobody can sign
//! in to.

use crate::{caller, existing, secret_box, tenant_service};
use clap::Subcommand;
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, AwsLcHmacSha1, AwsLcHmacSha256, AwsLcVerifier, HashingLimits,
    OsRandom, Sha256Digest,
};
use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
use hodor_adapters_postgres::{
    Database, PgAttemptStore, PgEmailSignInStore, PgFlowAdministrators, PgFlowApplications,
    PgFlowStore, PgGroupPolicy, PgGroupRepository, PgHotpStore, PgLinkStore, PgMessageQueue,
    PgPasswordStore, PgPendingAuthorizationStore, PgProviderStore, PgRecoveryCodeStore,
    PgRequestLimiter, PgRoutingRuleStore, PgTenantRepository, PgTextMessageCodeStore, PgTotpStore,
    PgUserRepository, PgVerifiedDomains, PgWebAuthnStore,
};
use hodor_authentication::api::{
    AttemptGuard, AuthFlow, CaseContext, CaseOutcome, CasePerson, Comparison, Condition,
    DraftSource, EmailAuthenticator, EmailSignInPorts, EnrollmentAuthenticator, FactorService,
    FlowDocument, FlowEngine, FlowPorts, FlowProblem, FlowRead, FlowRef, FlowService,
    HotpAuthenticator, IdentifierAuthenticator, PasskeyAuthenticator, PasswordAuthenticator,
    RecoveryCodeAuthenticator, Refusal, Report, Requirement, ResultsFilter, Severity,
    SignInRouting, SimulationCase, TextMessageAuthenticator, TextMessagePorts, TotpAuthenticator,
    WebAuthnAuthenticator,
};
use hodor_credential::api::{
    CredentialService, HotpService, RecoveryCodeService, RelyingParty, TotpService, WebAuthnService,
};
use hodor_federation::api::{
    EXTERNAL_STEP, ExternalIdentityAuthenticator, ExternalSignIn, FacebookClient,
    FederationService, GitHubClient, OpenIdClient, RoutingPorts, RoutingService, SamlClient,
};
use hodor_identity::api::{GroupService, IdentityService};
use hodor_kernel::{DomainError, PageRequest, SystemClock, TenantContext, UserId};
use hodor_notification::api::Notifier;
use hodor_tenant::api::{RequestLimitCeilings, RequestLimits};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Subcommand)]
pub(crate) enum FlowCommand {
    /// Print what is in force, what runs in report-only and the latest
    /// publication.
    Show {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Print the installation's built-in flow as a document, to start a
    /// version from.
    BuiltIn {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// List the versions, newest first.
    Versions {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Print a version's document and its report.
    Get {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the version.
        #[arg(long)]
        version: u32,
    },
    /// Draft a version from a document, or from a version or the built-in
    /// flow.
    Draft {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// A file holding the document.
        #[arg(long, conflicts_with = "from", required_unless_present = "from")]
        file: Option<PathBuf>,
        /// A version's number, or `built-in`, to start from.
        #[arg(long)]
        from: Option<String>,
    },
    /// Replace a draft's document.
    Change {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the draft.
        #[arg(long)]
        version: u32,
        /// A file holding the document.
        #[arg(long)]
        file: PathBuf,
    },
    /// Remove a draft.
    Remove {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the draft.
        #[arg(long)]
        version: u32,
    },
    /// Answer what a version and the flow in force would decide for each
    /// case of a file, keeping nothing and sending nothing.
    Simulate {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the version.
        #[arg(long)]
        version: u32,
        /// A file holding `{ "cases": [ … ] }`, as the administration
        /// interface takes it.
        #[arg(long)]
        cases: PathBuf,
    },
    /// Run a version beside the flow in force, and read what it would
    /// have asked.
    ReportOnly {
        #[command(subcommand)]
        command: ReportOnlyCommand,
    },
    /// Publish a version: every sign-in that starts after runs it.
    Publish {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the version.
        #[arg(long)]
        version: u32,
    },
    /// Put back the version in force before the current publication, or
    /// the one named.
    Rollback {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// A version's number, or `built-in`, which asks for nothing.
        #[arg(long)]
        version: Option<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum ReportOnlyCommand {
    /// Put a version in report-only; it becomes final.
    Start {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// The number of the version.
        #[arg(long)]
        version: u32,
        /// 1 to 30; 7 unless given.
        #[arg(long)]
        days: Option<u32>,
    },
    /// End report-only.
    Stop {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
    },
    /// Print the summary of the run and its records, newest first.
    Results {
        /// Slug of the tenant.
        #[arg(long)]
        tenant: String,
        /// Only the records of this comparison: `same`, `asks_more`,
        /// `asks_less`, `asks_otherwise` or `cannot_complete`.
        #[arg(long)]
        comparison: Option<String>,
        /// Only the records of this application.
        #[arg(long)]
        application: Option<Uuid>,
        /// At most this many records, 1 to 200.
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

/// What the tool needs to build the same flow the server runs.
pub(crate) struct Installation<'a> {
    /// The keys that seal the tenants' secrets, without which there are no
    /// authenticator applications and no identity providers.
    pub(crate) secret_keys: Option<String>,
    /// The address the server answers at.
    pub(crate) public_url: &'a str,
}

/// The host of the public address, without its port, as the server reads
/// it for the last line of a code by text message.
fn host_of(public_url: &str) -> String {
    let rest = public_url
        .split_once("://")
        .map_or(public_url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or(rest);
    authority
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
        .to_owned()
}

/// The authenticators and the built-in flow, as the server builds them
/// from what the installation offers.
fn engine_and_flow(
    database: &Database,
    installation: &Installation<'_>,
    identity: &IdentityService,
    tenants: &hodor_tenant::api::TenantService,
    held: &Arc<dyn SignInRouting>,
) -> Result<(FlowEngine, AuthFlow), DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let digest = Arc::new(Sha256Digest);
    let random = Arc::new(OsRandom);
    // Nothing is hashed here: a flow reads whether a person has a password.
    let hasher = Arc::new(Argon2idHasher::new(
        Argon2Parameters::default(),
        HashingLimits {
            concurrent: 1,
            queued: 1,
        },
        random.clone(),
    )?);
    let credentials =
        CredentialService::new(units(), Arc::new(PgPasswordStore), hasher, clock.clone());
    let guard = AttemptGuard::new(
        units(),
        Arc::new(PgAttemptStore),
        digest.clone(),
        clock.clone(),
    );
    let webauthn = WebAuthnService::new(
        units(),
        Arc::new(PgWebAuthnStore),
        RelyingParty::from_public_address(installation.public_url)?,
        digest.clone(),
        Arc::new(AwsLcVerifier),
        random.clone(),
        clock.clone(),
    );
    let recovery_codes = || {
        RecoveryCodeService::new(
            units(),
            Arc::new(PgRecoveryCodeStore),
            digest.clone(),
            random.clone(),
            clock.clone(),
        )
    };
    let mut engine = FlowEngine::new()
        .with(Arc::new(IdentifierAuthenticator::new(
            identity.clone(),
            digest.clone(),
        )))
        .with(Arc::new(
            PasswordAuthenticator::new(
                credentials,
                identity.clone(),
                tenants.clone(),
                guard.clone(),
            )
            .with_routing(held.clone()),
        ))
        .with(Arc::new(WebAuthnAuthenticator::new(webauthn.clone())))
        .with(Arc::new(RecoveryCodeAuthenticator::new(
            recovery_codes(),
            tenants.clone(),
            guard.clone(),
        )))
        .with(Arc::new(
            PasskeyAuthenticator::new(
                webauthn.clone(),
                identity.clone(),
                tenants.clone(),
                guard.clone(),
            )
            .with_routing(held.clone()),
        ));
    let by_email = EmailSignInPorts {
        units_of_work: units(),
        sent: Arc::new(PgEmailSignInStore),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard: guard.clone(),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
        public_url: installation.public_url.to_owned(),
    };
    engine = engine
        .with(Arc::new(
            EmailAuthenticator::code(by_email.clone()).with_routing(held.clone()),
        ))
        .with(Arc::new(
            EmailAuthenticator::link(by_email).with_routing(held.clone()),
        ));
    let second_factor = Requirement::Conditional(Condition::MultiFactorNotReached);
    let stronger = Requirement::Conditional(Condition::StrongerAssuranceNeeded);
    let mut flow = AuthFlow::built_in()
        .with_step(
            WebAuthnAuthenticator::KIND,
            WebAuthnAuthenticator::KIND,
            stronger,
        )
        .with_substitute(WebAuthnAuthenticator::KIND, RecoveryCodeAuthenticator::KIND)
        .with_alternative(PasskeyAuthenticator::KIND, PasskeyAuthenticator::KIND)
        .with_alternative(EmailAuthenticator::CODE_KIND, EmailAuthenticator::CODE_KIND)
        .with_alternative(EmailAuthenticator::LINK_KIND, EmailAuthenticator::LINK_KIND);
    let mut factors = FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn,
        recovery_codes(),
    );
    if let Some(setting) = &installation.secret_keys {
        let totp = TotpService::new(
            units(),
            Arc::new(PgTotpStore),
            secret_box(database, setting.clone())?,
            Arc::new(AwsLcHmacSha1),
            random.clone(),
            clock.clone(),
        );
        engine = engine.with(Arc::new(TotpAuthenticator::new(
            totp.clone(),
            tenants.clone(),
            guard.clone(),
        )));
        flow = flow
            .with_step(
                TotpAuthenticator::KIND,
                TotpAuthenticator::KIND,
                second_factor.clone(),
            )
            .with_substitute(TotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND);
        factors = factors.with_totp(totp);
        // An HOTP token comes after the application, as on the server.
        let hotp = HotpService::new(
            units(),
            Arc::new(PgHotpStore),
            secret_box(database, setting.clone())?,
            Arc::new(AwsLcHmacSha1),
            random.clone(),
            clock.clone(),
        );
        engine = engine.with(Arc::new(HotpAuthenticator::new(
            hotp.clone(),
            tenants.clone(),
            guard.clone(),
        )));
        flow = flow
            .with_step(
                HotpAuthenticator::KIND,
                HotpAuthenticator::KIND,
                second_factor.clone(),
            )
            .with_substitute(HotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND);
        factors = factors.with_hotp(hotp);
    }
    // A code by text message, a step and an alternative, each offered where
    // the tenant turned it on. A flow only asks whether a person has a
    // number; nothing here sends a text.
    let texts = Arc::new(TextMessagePorts {
        units_of_work: units(),
        codes: Arc::new(PgTextMessageCodeStore),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(PgMessageQueue), clock.clone()),
        guard: guard.clone(),
        limits: RequestLimits::new(
            units(),
            Arc::new(PgTenantRepository),
            Arc::new(PgRequestLimiter),
            RequestLimitCeilings::default(),
            clock.clone(),
        ),
        digest: digest.clone(),
        random: random.clone(),
        clock: clock.clone(),
        host: host_of(installation.public_url),
    });
    engine = engine
        .with(Arc::new(TextMessageAuthenticator::step(texts.clone())))
        .with(Arc::new(
            TextMessageAuthenticator::sign_in(texts).with_routing(held.clone()),
        ));
    flow = flow
        .with_step(
            TextMessageAuthenticator::STEP_KIND,
            TextMessageAuthenticator::STEP_KIND,
            second_factor,
        )
        .with_substitute(
            TextMessageAuthenticator::STEP_KIND,
            RecoveryCodeAuthenticator::KIND,
        )
        .with_alternative(
            TextMessageAuthenticator::SIGN_IN_KIND,
            TextMessageAuthenticator::SIGN_IN_KIND,
        );
    engine = engine.with(Arc::new(EnrollmentAuthenticator::new(
        factors,
        identity.clone(),
    )));
    flow = flow.with_step(
        EnrollmentAuthenticator::KIND,
        EnrollmentAuthenticator::KIND,
        Requirement::Conditional(Condition::AssuranceNotReached),
    );
    if let Some(setting) = &installation.secret_keys {
        // A flow asks of a provider only whether it is enabled and whether
        // a person is linked to one; nothing here reaches a provider.
        let secrets = secret_box(database, setting.clone())?;
        let http = Arc::new(GuardedHttpClient::new(OutboundPolicy::default())?);
        let federation = FederationService::new(
            units(),
            Arc::new(PgProviderStore),
            Arc::new(PgLinkStore),
            secrets.clone(),
            clock.clone(),
        );
        let external = ExternalSignIn::new(
            federation,
            OpenIdClient::new(
                http.clone(),
                Arc::new(AwsLcVerifier),
                digest.clone(),
                random.clone(),
                clock.clone(),
            ),
            GitHubClient::new(http.clone(), random.clone()),
            FacebookClient::new(http, random.clone(), Arc::new(AwsLcHmacSha256)),
            SamlClient::new(random),
            identity.clone(),
            Arc::new(PgPendingAuthorizationStore),
            units(),
            secrets,
            digest,
            clock,
            installation.public_url,
        );
        engine = engine.with(Arc::new(ExternalIdentityAuthenticator::new(external)));
        flow = flow.with_alternative(EXTERNAL_STEP, EXTERNAL_STEP);
    }
    Ok((engine, flow))
}

/// The use cases of the tenants' flows over the database.
pub(crate) fn service(
    database: &Database,
    installation: &Installation<'_>,
) -> Result<FlowService, DomainError> {
    let units = || Arc::new(database.clone());
    let clock = Arc::new(SystemClock);
    let tenants = tenant_service(database);
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .with_groups(Arc::new(PgGroupRepository));
    let routing = RoutingService::new(RoutingPorts {
        units_of_work: units(),
        rules: Arc::new(PgRoutingRuleStore),
        providers: Arc::new(PgProviderStore),
        verified: Arc::new(PgVerifiedDomains),
        clock: clock.clone(),
    });
    let held: Arc<dyn SignInRouting> = Arc::new(routing);
    let (engine, flow) = engine_and_flow(database, installation, &identity, &tenants, &held)?;
    Ok(FlowService::new(
        FlowPorts {
            units_of_work: units(),
            flows: Arc::new(PgFlowStore),
            reports: Arc::new(PgFlowStore),
            administrators: Arc::new(PgFlowAdministrators::new(database.clone())),
            applications: Some(Arc::new(PgFlowApplications::new(database.clone()))),
            identity: identity.clone(),
            groups: Some(GroupService::new(
                units(),
                Arc::new(PgGroupRepository),
                Arc::new(PgUserRepository),
                Arc::new(PgGroupPolicy),
                clock.clone(),
            )),
            tenants,
            digest: Arc::new(Sha256Digest),
            clock,
        },
        engine,
        flow,
    )
    .with_routing(held))
}

fn named(given: &str) -> Result<FlowRef, DomainError> {
    if given == "built-in" {
        return Ok(FlowRef::BuiltIn);
    }
    given
        .parse::<u32>()
        .ok()
        .filter(|number| *number > 0)
        .map(FlowRef::Version)
        .ok_or_else(|| {
            DomainError::invalid(
                "request.body_invalid",
                format!("`{given}` is neither the number of a version nor `built-in`"),
            )
        })
}

fn read_file(path: &PathBuf) -> Result<serde_json::Value, DomainError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        DomainError::invalid(
            "request.body_invalid",
            format!("{} cannot be read: {error}", path.display()),
        )
    })?;
    serde_json::from_str(&text).map_err(|error| {
        DomainError::invalid(
            "request.body_invalid",
            format!("{} is not JSON: {error}", path.display()),
        )
    })
}

fn document_of(path: &PathBuf) -> Result<FlowDocument, DomainError> {
    FlowDocument::from_value(read_file(path)?)
}

fn written(moment: time::OffsetDateTime) -> String {
    crate::written(moment)
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

const fn severity(problem: &FlowProblem) -> &'static str {
    match problem.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    }
}

fn problem_line(problem: &FlowProblem) -> String {
    format!(
        "{}\t{}\t{}\t{}",
        severity(problem),
        problem.step.as_deref().unwrap_or("-"),
        problem.code,
        problem.message
    )
}

/// `<number>\t<state>\t<valid or invalid>\t<n> errors\t<n> warnings`, then
/// a line a problem.
fn report_lines(state: &str, report: &Report) -> String {
    let errors = report
        .problems
        .iter()
        .filter(|problem| problem.severity == Severity::Error)
        .count();
    let warnings = report.problems.len() - errors;
    let plural = |count: usize, word: &str| {
        if count == 1 {
            format!("{count} {word}")
        } else {
            format!("{count} {word}s")
        }
    };
    let mut lines = format!(
        "{}\t{state}\t{}\t{}\t{}",
        report.number,
        if report.valid() { "valid" } else { "invalid" },
        plural(errors, "error"),
        plural(warnings, "warning"),
    );
    for problem in &report.problems {
        let _ = write!(lines, "\n{}", problem_line(problem));
    }
    lines
}

fn flow_lines(flow: &FlowRead) -> String {
    let mut lines = format!("in force\t{}", flow.in_force);
    if let Some(run) = &flow.report_only {
        let _ = write!(
            lines,
            "\nreport-only\t{}\tuntil {}",
            run.version,
            written(run.until)
        );
    }
    if let Some(publication) = &flow.latest_publication {
        let _ = write!(
            lines,
            "\n{}\t{}\tprevious {}\t{}",
            if publication.rollback {
                "rolled back to"
            } else {
                "published"
            },
            publication.version,
            publication.previous_version,
            written(publication.published_at)
        );
    }
    lines
}

/// `in force\t<version>\tprevious <version>\t<when>`: what a publication
/// or a rollback did.
fn published_line(flow: &FlowRead) -> String {
    match &flow.latest_publication {
        Some(publication) => format!(
            "in force\t{}\tprevious {}\t{}",
            flow.in_force,
            publication.previous_version,
            written(publication.published_at)
        ),
        None => format!("in force\t{}", flow.in_force),
    }
}

/// The refusal of a publication, a rollback or a start of report-only,
/// naming what made it.
fn refused(refusal: &Refusal) -> DomainError {
    let error = refusal.error();
    let mut message = error.message().to_owned();
    match refusal {
        Refusal::Invalid(problems) => {
            for problem in problems {
                let _ = write!(message, "\n{}", problem_line(problem));
            }
        }
        Refusal::LockedOut(people) => {
            for person in people {
                let _ = write!(message, "\n{person}");
            }
        }
    }
    DomainError::invalid(error.code().to_owned(), message)
}

fn decided(outcome: &CaseOutcome) -> String {
    let simulated = &outcome.simulated;
    match &simulated.outcome {
        Ok((methods, _)) => format!(
            "{} → completes {}",
            methods.join(" "),
            outcome.acr.as_deref().unwrap_or("-")
        ),
        Err(why) => format!("cannot complete, {}", why.as_str()),
    }
}

/// A case of a file, as the administration interface takes it.
fn case_of(value: &serde_json::Value) -> Result<SimulationCase, DomainError> {
    let invalid = |what: &str| {
        DomainError::invalid(
            "authentication.flow_simulation_invalid",
            format!("a case {what}"),
        )
    };
    let strings = |value: &serde_json::Value| -> Vec<String> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    let person = &value["person"];
    let person = if let Some(user) = person["user_id"].as_str() {
        CasePerson::User(
            user.parse::<UserId>()
                .map_err(|_| invalid("names a user that is not an identifier"))?,
        )
    } else if person["means"].is_array() {
        CasePerson::Described {
            means: strings(&person["means"]),
            groups: strings(&person["groups"])
                .iter()
                .map(|group| group.parse::<Uuid>())
                .collect::<Result<_, _>>()
                .map_err(|_| invalid("names a group that is not an identifier"))?,
        }
    } else {
        return Err(invalid("names no person: `user_id`, or `means`"));
    };
    let context = &value["context"];
    Ok(SimulationCase {
        person,
        context: CaseContext {
            application: context["application_id"]
                .as_str()
                .map(str::parse::<Uuid>)
                .transpose()
                .map_err(|_| invalid("names an application that is not an identifier"))?,
            address: context["address"].as_str().map(str::to_owned),
            acr_values: context["acr_values"].as_str().map(str::to_owned),
            max_age: context["max_age"].as_u64(),
            step_up: context["step_up"].as_bool().unwrap_or(false),
            signals: context
                .get("signals")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| invalid("has invalid risk signals"))?
                .unwrap_or_default(),
            carried: strings(&context["carried"]),
            alternative: context["alternative"].as_str().map(str::to_owned),
        },
    })
}

async fn tenant_of(database: &Database, slug: &str) -> Result<TenantContext, DomainError> {
    let tenants = tenant_service(database);
    Ok(TenantContext::assume(
        existing(&tenants, slug).await?.tenant_id,
    ))
}

fn slug_of(command: &FlowCommand) -> &str {
    match command {
        FlowCommand::Show { tenant }
        | FlowCommand::BuiltIn { tenant }
        | FlowCommand::Versions { tenant }
        | FlowCommand::Get { tenant, .. }
        | FlowCommand::Draft { tenant, .. }
        | FlowCommand::Change { tenant, .. }
        | FlowCommand::Remove { tenant, .. }
        | FlowCommand::Simulate { tenant, .. }
        | FlowCommand::Publish { tenant, .. }
        | FlowCommand::Rollback { tenant, .. }
        | FlowCommand::ReportOnly {
            command:
                ReportOnlyCommand::Start { tenant, .. }
                | ReportOnlyCommand::Stop { tenant }
                | ReportOnlyCommand::Results { tenant, .. },
        } => tenant,
    }
}

pub(crate) async fn run(
    database: &Database,
    installation: &Installation<'_>,
    command: FlowCommand,
) -> Result<String, DomainError> {
    let flows = service(database, installation)?;
    let tenant = tenant_of(database, slug_of(&command)).await?;
    match command {
        FlowCommand::Show { .. } => Ok(flow_lines(&flows.read(&tenant).await?)),
        FlowCommand::BuiltIn { .. } => serde_json::to_string_pretty(&flows.built_in())
            .map_err(|error| DomainError::internal("flow.unwritable", error.to_string())),
        FlowCommand::Versions { .. } => {
            let page = flows
                .versions(
                    &tenant,
                    &PageRequest::new(Some(PageRequest::MAX_LIMIT), None),
                )
                .await?;
            Ok(page
                .items
                .iter()
                .map(|read| {
                    let state = read.version.snapshot();
                    let mut line = format!(
                        "{}\t{}\t{}\tdrafted by {}\tchanged {}",
                        state.number,
                        state.state.as_str(),
                        hexadecimal(&state.digest),
                        state
                            .drafted_by
                            .map_or_else(|| "-".to_owned(), |user| user.to_string()),
                        written(state.changed_at)
                    );
                    if read.in_force {
                        line.push_str("\tin force");
                    }
                    if read.in_report_only {
                        line.push_str("\tin report-only");
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        FlowCommand::Get { version, .. } => {
            let read = flows.version(&tenant, version).await?;
            let report = flows.report(&tenant, version).await?;
            let document = serde_json::to_string_pretty(&read.version.snapshot().document)
                .map_err(|error| DomainError::internal("flow.unwritable", error.to_string()))?;
            Ok(format!(
                "{document}\n{}",
                report_lines(read.version.snapshot().state.as_str(), &report)
            ))
        }
        FlowCommand::Draft { file, from, .. } => {
            let source = match (file, from) {
                (Some(file), None) => DraftSource::Document(document_of(&file)?),
                (None, Some(from)) => DraftSource::From(named(&from)?),
                _ => {
                    return Err(DomainError::invalid(
                        "request.body_invalid",
                        "give either --file or --from",
                    ));
                }
            };
            let read = flows.draft(&tenant, source, caller()).await?;
            let number = read.version.number();
            Ok(report_lines("draft", &flows.report(&tenant, number).await?))
        }
        FlowCommand::Change { version, file, .. } => {
            flows
                .change(&tenant, version, document_of(&file)?, caller())
                .await?;
            Ok(report_lines(
                "draft",
                &flows.report(&tenant, version).await?,
            ))
        }
        FlowCommand::Remove { version, .. } => {
            flows.remove(&tenant, version, caller()).await?;
            Ok(format!("removed\t{version}"))
        }
        FlowCommand::Simulate { version, cases, .. } => {
            let given = read_file(&cases)?;
            let cases = given["cases"]
                .as_array()
                .ok_or_else(|| {
                    DomainError::invalid(
                        "authentication.flow_simulation_invalid",
                        "the file holds no `cases`",
                    )
                })?
                .iter()
                .map(case_of)
                .collect::<Result<Vec<_>, _>>()?;
            let results = flows.simulate(&tenant, version, cases, caller()).await?;
            Ok(results
                .iter()
                .enumerate()
                .map(|(case, result)| {
                    format!(
                        "{case}\t{}\tthis version: {}\tin force: {}",
                        if result.differs { "differs" } else { "same" },
                        decided(&result.version),
                        decided(&result.in_force)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
        FlowCommand::Publish { version, .. } => {
            let digest = hexadecimal(
                &flows
                    .version(&tenant, version)
                    .await?
                    .version
                    .snapshot()
                    .digest,
            );
            let flow = flows
                .publish(&tenant, version, &digest, caller())
                .await?
                .map_err(|refusal| refused(&refusal))?;
            Ok(published_line(&flow))
        }
        FlowCommand::Rollback { version, .. } => {
            let target = version.as_deref().map(named).transpose()?;
            let flow = flows
                .rollback(&tenant, target, caller())
                .await?
                .map_err(|refusal| refused(&refusal))?;
            Ok(published_line(&flow))
        }
        FlowCommand::ReportOnly { command } => match command {
            ReportOnlyCommand::Start { version, days, .. } => {
                let flow = flows
                    .start_report_only(&tenant, version, days, caller())
                    .await?
                    .map_err(|refusal| refused(&refusal))?;
                Ok(flow_lines(&flow))
            }
            ReportOnlyCommand::Stop { .. } => {
                flows.stop_report_only(&tenant, caller()).await?;
                Ok("report-only ended".to_owned())
            }
            ReportOnlyCommand::Results {
                comparison,
                application,
                limit,
                ..
            } => {
                let comparison = comparison
                    .as_deref()
                    .map(|word| {
                        Comparison::parse(word).ok_or_else(|| {
                            DomainError::invalid(
                                "request.query_invalid",
                                format!("`{word}` is not a comparison"),
                            )
                        })
                    })
                    .transpose()?;
                let results = flows
                    .results(
                        &tenant,
                        ResultsFilter {
                            comparison,
                            application,
                        },
                        &PageRequest::new(Some(limit), None),
                    )
                    .await?;
                let Some(run) = &results.run else {
                    return Ok("no run of report-only is kept".to_owned());
                };
                let mut lines = format!(
                    "version {} beside {}",
                    run.version,
                    match results.in_force {
                        FlowRef::BuiltIn => "the built-in flow".to_owned(),
                        FlowRef::Version(number) => format!("version {number}"),
                    }
                );
                for kind in Comparison::ALL {
                    let count = results
                        .summary
                        .iter()
                        .find(|(counted, _)| *counted == kind)
                        .map_or(0, |(_, count)| *count);
                    let _ = write!(lines, "\t{} {count}", kind.as_str());
                }
                for record in &results.page.items {
                    let _ = write!(
                        lines,
                        "\n{}\t{}\t{}\tasked {}\twould ask {}\t{}",
                        written(record.recorded_at),
                        record.user_id,
                        record
                            .application_id
                            .map_or_else(|| "-".to_owned(), |id| id.to_string()),
                        record.asked.join(" "),
                        record.would_ask.join(" "),
                        record.comparison.as_str()
                    );
                }
                Ok(lines)
            }
        },
    }
}
