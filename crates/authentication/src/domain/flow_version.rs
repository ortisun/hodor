//! A tenant's flow, its versions, its publications and the records of
//! report-only.
//!
//! Specified in `docs/architecture/contexts/authentication.md`, "Versions
//! of a flow" and "Report-only", and Decision 0135.

use crate::domain::flow_document::FlowDocument;
use hodor_kernel::{DomainError, ErrorKind, Timestamp, UserId};
use std::collections::BTreeSet;
use time::Duration;
use uuid::Uuid;

/// The most drafts a tenant holds.
pub const MOST_DRAFTS: usize = 20;
/// The most versions a tenant holds.
pub const MOST_VERSIONS: usize = 500;
/// The most records one run of report-only makes.
pub const MOST_RECORDS: u32 = 100_000;
/// The fewest and most days of a run of report-only, and its default.
pub const REPORT_ONLY_DAYS: (u32, u32, u32) = (1, 30, 7);
/// How long the records of a run are kept after it ended.
pub const RECORDS_KEPT: Duration = Duration::days(30);

/// Whether a version may still change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionState {
    /// Changed only under its tag; may be removed.
    Draft,
    /// It ran, in force or in report-only: never changed or removed.
    Final,
}

impl VersionState {
    /// The word it is stored and answered as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Final => "final",
        }
    }

    /// The state a word names.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "draft" => Some(Self::Draft),
            "final" => Some(Self::Final),
            _ => None,
        }
    }
}

/// A version, or the built-in flow: what a draft starts from, what a
/// rollback names, and what is in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowRef {
    /// The installation's built-in flow.
    BuiltIn,
    /// One of the tenant's versions.
    Version(u32),
}

impl FlowRef {
    /// The number, `None` for the built-in flow.
    #[must_use]
    pub const fn number(self) -> Option<u32> {
        match self {
            Self::BuiltIn => None,
            Self::Version(number) => Some(number),
        }
    }

    /// From a number, `None` meaning the built-in flow.
    #[must_use]
    pub const fn of(number: Option<u32>) -> Self {
        match number {
            Some(number) => Self::Version(number),
            None => Self::BuiltIn,
        }
    }
}

/// Written as the number, or as `"built-in"`.
impl serde::Serialize for FlowRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::BuiltIn => serializer.serialize_str("built-in"),
            Self::Version(number) => serializer.serialize_u32(*number),
        }
    }
}

impl std::fmt::Display for FlowRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BuiltIn => f.write_str("built-in"),
            Self::Version(number) => write!(f, "{number}"),
        }
    }
}

/// A version as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowVersionSnapshot {
    /// Its number within the tenant.
    pub number: u32,
    /// Draft or final.
    pub state: VersionState,
    /// Its document.
    pub document: FlowDocument,
    /// The SHA-256 of the document written in a fixed order.
    pub digest: [u8; 32],
    /// What it was drafted from, if from something.
    pub drafted_from: Option<FlowRef>,
    /// Who drafted it; `None` for `hodor-cli`.
    pub drafted_by: Option<UserId>,
    /// When it was drafted.
    pub drafted_at: Timestamp,
    /// When its document last changed.
    pub changed_at: Timestamp,
    /// When it became final.
    pub final_at: Option<Timestamp>,
    /// Incremented on every stored change, for optimistic locking.
    pub version: u32,
}

/// A version of a tenant's flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowVersion {
    state: FlowVersionSnapshot,
}

/// The refusal to change or remove a version that ran.
#[must_use]
pub fn version_final() -> DomainError {
    DomainError::conflict(
        "authentication.flow_version_final",
        "this version ran and can no longer be changed or removed; draft a new version from it",
    )
}

impl FlowVersion {
    /// A new draft.
    #[must_use]
    pub const fn draft(
        number: u32,
        document: FlowDocument,
        digest: [u8; 32],
        drafted_from: Option<FlowRef>,
        drafted_by: Option<UserId>,
        now: Timestamp,
    ) -> Self {
        Self {
            state: FlowVersionSnapshot {
                number,
                state: VersionState::Draft,
                document,
                digest,
                drafted_from,
                drafted_by,
                drafted_at: now,
                changed_at: now,
                final_at: None,
                version: 0,
            },
        }
    }

    /// Rebuilds a version from storage.
    #[must_use]
    pub const fn from_snapshot(state: FlowVersionSnapshot) -> Self {
        Self { state }
    }

    /// The version as it is stored.
    #[must_use]
    pub const fn snapshot(&self) -> &FlowVersionSnapshot {
        &self.state
    }

    /// Its number.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.state.number
    }

    /// Whether it is final.
    #[must_use]
    pub fn is_final(&self) -> bool {
        self.state.state == VersionState::Final
    }

    /// Replaces a draft's document.
    ///
    /// # Errors
    ///
    /// `Conflict` with `authentication.flow_version_final` for a final
    /// version.
    pub fn change(
        &mut self,
        document: FlowDocument,
        digest: [u8; 32],
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if self.is_final() {
            return Err(version_final());
        }
        self.state.document = document;
        self.state.digest = digest;
        self.state.changed_at = now;
        Ok(())
    }

    /// Makes the version final, for good. A final version stays as it is.
    pub fn make_final(&mut self, now: Timestamp) {
        if !self.is_final() {
            self.state.state = VersionState::Final;
            self.state.final_at = Some(now);
        }
    }
}

/// A run of report-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportOnlyRun {
    /// The version it runs.
    pub version: u32,
    /// When it started.
    pub started_at: Timestamp,
    /// When it ends, or ended: a run stopped early ends when it was
    /// stopped.
    pub until: Timestamp,
    /// How many records it made.
    pub records: u32,
    /// Why it ended, once its end was recorded.
    pub ended: Option<RunEnd>,
}

/// Why a run of report-only ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEnd {
    /// An administrator ended it.
    Stopped,
    /// Its days were over.
    Expired,
    /// Its version was published.
    Published,
    /// It made its 100,000 records.
    Full,
}

impl RunEnd {
    /// The word it is stored and answered as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Expired => "expired",
            Self::Published => "published",
            Self::Full => "full",
        }
    }

    /// The value a word names.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        [Self::Stopped, Self::Expired, Self::Published, Self::Full]
            .into_iter()
            .find(|one| one.as_str() == word)
    }
}

impl ReportOnlyRun {
    /// Whether the run is still running at `now`: not ended, its days not
    /// over, its records not full.
    #[must_use]
    pub fn is_running(&self, now: Timestamp) -> bool {
        self.ended.is_none() && now < self.until && self.records < MOST_RECORDS
    }

    /// Why a run that is not running ended, as far as its row says.
    #[must_use]
    pub fn ended_because(&self) -> RunEnd {
        match self.ended {
            Some(ended) => ended,
            None if self.records >= MOST_RECORDS => RunEnd::Full,
            None => RunEnd::Expired,
        }
    }
}

/// A tenant's flow as it is stored: one row a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantFlowSnapshot {
    /// The version in force; `None` for the built-in flow.
    pub in_force: Option<u32>,
    /// The latest run of report-only, running or ended.
    pub report_only: Option<ReportOnlyRun>,
    /// The number the next version takes.
    pub next_version: u32,
    /// When what is in force or in report-only last changed.
    pub changed_at: Timestamp,
    /// Incremented on every stored change, for optimistic locking.
    pub version: u32,
}

impl TenantFlowSnapshot {
    /// The flow of a tenant that has drafted nothing yet.
    #[must_use]
    pub const fn new(now: Timestamp) -> Self {
        Self {
            in_force: None,
            report_only: None,
            next_version: 1,
            changed_at: now,
            version: 0,
        }
    }

    /// The run of report-only running at `now`, if one is.
    #[must_use]
    pub fn running(&self, now: Timestamp) -> Option<ReportOnlyRun> {
        self.report_only.filter(|run| run.is_running(now))
    }

    /// What is in force.
    #[must_use]
    pub const fn in_force(&self) -> FlowRef {
        FlowRef::of(self.in_force)
    }
}

/// One publication: what was put in force, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    /// Its place in the history, from 1.
    pub sequence: u32,
    /// What was put in force.
    pub version: FlowRef,
    /// What was in force before.
    pub previous_version: FlowRef,
    /// Whether it was a rollback.
    pub rollback: bool,
    /// Who published it; `None` for `hodor-cli`.
    pub published_by: Option<UserId>,
    /// When.
    pub published_at: Timestamp,
}

/// How a sign-in recorded by report-only ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It completed.
    Completed,
    /// It failed at completion.
    Failed,
}

impl Ended {
    /// The word it is stored and answered as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    /// The value a word names.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// What the version in report-only would have asked, beside what was
/// asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Comparison {
    /// The same methods.
    Same,
    /// Every method asked, and more.
    AsksMore,
    /// Fewer of the methods asked, and nothing else.
    AsksLess,
    /// Other methods.
    AsksOtherwise,
    /// The person could not have completed it.
    CannotComplete,
}

impl Comparison {
    /// Every comparison, in the order a summary lists them.
    pub const ALL: [Self; 5] = [
        Self::Same,
        Self::AsksMore,
        Self::AsksLess,
        Self::AsksOtherwise,
        Self::CannotComplete,
    ];

    /// The word it is stored and answered as.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::AsksMore => "asks_more",
            Self::AsksLess => "asks_less",
            Self::AsksOtherwise => "asks_otherwise",
            Self::CannotComplete => "cannot_complete",
        }
    }

    /// The comparison a word names.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.as_str() == word)
    }

    /// Compares what was asked with what would have been.
    #[must_use]
    pub fn of(asked: &[String], would_ask: &[String], would_complete: bool) -> Self {
        if !would_complete {
            return Self::CannotComplete;
        }
        let asked: BTreeSet<&String> = asked.iter().collect();
        let would: BTreeSet<&String> = would_ask.iter().collect();
        if asked == would {
            Self::Same
        } else if would.is_superset(&asked) {
            Self::AsksMore
        } else if would.is_subset(&asked) {
            Self::AsksLess
        } else {
            Self::AsksOtherwise
        }
    }
}

/// A record of report-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowReportRecord {
    /// Its identifier.
    pub id: Uuid,
    /// The version in report-only.
    pub report_only_version: u32,
    /// When its run started.
    pub report_only_started_at: Timestamp,
    /// The version in force; `None` for the built-in flow.
    pub in_force_version: Option<u32>,
    /// The sign-in.
    pub transaction_id: Uuid,
    /// The person.
    pub user_id: UserId,
    /// The application, if any.
    pub application_id: Option<Uuid>,
    /// Whether it was a step-up.
    pub step_up: bool,
    /// How the sign-in ended.
    pub ended: Ended,
    /// The methods asked.
    pub asked: Vec<String>,
    /// The methods the version in report-only would have asked.
    pub would_ask: Vec<String>,
    /// Whether the person could have completed it.
    pub would_complete: bool,
    /// The comparison.
    pub comparison: Comparison,
    /// When it was recorded.
    pub recorded_at: Timestamp,
}

/// The refusal of an operation on report-only that is not running, or
/// that is.
#[must_use]
pub fn report_only_running() -> DomainError {
    DomainError::conflict(
        "authentication.flow_report_only_running",
        "a version is in report-only already; end it first",
    )
}

/// The refusal to end report-only when none is running.
#[must_use]
pub fn report_only_not_running() -> DomainError {
    DomainError::conflict(
        "authentication.flow_report_only_not_running",
        "no version is in report-only",
    )
}

/// The refusal to store a flow that changed since it was read.
#[must_use]
pub fn flow_changed() -> DomainError {
    DomainError::conflict(
        "authentication.flow_changed",
        "the flow changed meanwhile; read it again",
    )
}

/// The refusal to store a version that changed since it was read.
#[must_use]
pub fn version_changed() -> DomainError {
    DomainError::conflict(
        "authentication.flow_version_changed",
        "the version changed since it was read; read it again",
    )
}

/// The refusal of a version this tenant does not have.
#[must_use]
pub fn version_not_found() -> DomainError {
    DomainError::new(
        ErrorKind::NotFound,
        "authentication.flow_version_not_found",
        "this tenant has no such version of its flow",
    )
}

#[cfg(test)]
mod tests {
    use super::Comparison;

    fn methods(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn what_would_be_asked_is_compared_with_what_was() {
        let password = methods(&["password"]);
        let both = methods(&["password", "webauthn"]);
        let code = methods(&["password", "totp"]);
        assert_eq!(Comparison::of(&password, &password, true), Comparison::Same);
        assert_eq!(Comparison::of(&password, &both, true), Comparison::AsksMore);
        assert_eq!(Comparison::of(&both, &password, true), Comparison::AsksLess);
        assert_eq!(
            Comparison::of(&both, &code, true),
            Comparison::AsksOtherwise
        );
        assert_eq!(
            Comparison::of(&password, &password, false),
            Comparison::CannotComplete
        );
    }
}
