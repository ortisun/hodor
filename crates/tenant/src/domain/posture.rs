//! The rules of the security posture this context keeps: its checks and
//! their severities, the score, the acceptance of a finding as a known
//! risk, and the score of each day.
//!
//! See `docs/architecture/contexts/tenant.md`, "The security posture",
//! `docs/api/admin-api.md`, "The security posture", and Decision 0116.
//! The findings themselves are gathered by the administration interface
//! from every context; nothing of them is stored here.

use hodor_kernel::{Actor, DomainError, DomainEvent, Timestamp};
use serde::Serialize;
use time::{Date, Duration};

hodor_kernel::define_id!(
    /// Identifies an acceptance of a finding, in the interface and the
    /// audit log. A finding accepted again gets a new one.
    PostureAcceptanceId
);

/// Longest reason of an acceptance, in characters, once trimmed.
pub const LONGEST_ACCEPTANCE_REASON: usize = 500;

/// Longest identifier of a finding's object, in characters.
pub const LONGEST_FINDING_OBJECT: usize = 200;

/// Fewest days an acceptance lasts.
pub const FEWEST_ACCEPTANCE_DAYS: u32 = 1;

/// Most days an acceptance lasts: a quarter, the rhythm of access reviews.
pub const MOST_ACCEPTANCE_DAYS: u32 = 90;

/// Most acceptances a tenant keeps, those that ended included.
pub const MOST_ACCEPTANCES: usize = 500;

/// How long an acceptance that ended is kept, listed as ended.
pub const ENDED_ACCEPTANCE_KEPT: Duration = Duration::days(90);

/// How many days before today the trend reaches back.
pub const TREND_DAYS: i64 = 30;

/// How bad a failing check is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostureSeverity {
    /// Someone can take the tenant, or a use of it goes unnoticed.
    High,
    /// A weaker setting than the tenant should have.
    Medium,
    /// Something to do soon.
    Low,
}

impl PostureSeverity {
    /// The name the interface writes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// What a failing check of this severity takes from the score.
    #[must_use]
    pub const fn points(self) -> u8 {
        match self {
            Self::High => 20,
            Self::Medium => 10,
            Self::Low => 5,
        }
    }
}

/// One of the checks the posture runs, in the order it lists them. A
/// check's name and severity never change once released: alerts and
/// acceptances refer to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostureCheck {
    /// A person who holds a role, may sign in and has no security key or
    /// passkey (Decision 0115).
    AdministratorWithoutPhishingResistantFactor,
    /// A break-glass account used since it was marked (Decision 0117).
    BreakGlassAccountUsed,
    /// The tenant marks fewer than two break-glass accounts.
    FewerThanTwoBreakGlassAccounts,
    /// A resource server whose binding lets an action be allowed when its
    /// engine fails.
    BindingFailsOpen,
    /// An audit stream whose receiver refused as many attempts in a row as
    /// it may (Decision 0121).
    AuditStreamFailing,
    /// A client marked for access tokens through the browser
    /// (Decision 0083).
    ClientMarkedForBrowserAccessTokens,
    /// A person who has held a role for more than 30 days and has not used
    /// it in the last 30.
    AdministratorRoleUnused,
    /// An active signing key version more than a day past its rotation.
    SigningKeyPastRotation,
    /// A replaced signing key version published more than a day after its
    /// overlap ended.
    RetiredSigningKeyStillPublished,
    /// A client with a weakened setting.
    ClientWeakenedSetting,
    /// Registration on, with confidential clients let go without PKCE
    /// (Decision 0089).
    RegistrationWithoutPkce,
    /// An identity provider that takes every address as vouched for.
    IdentityProviderTrustsEmail,
    /// A verified domain whose checks fail, or one that lost its
    /// verification and was neither verified again nor released
    /// (Decision 0123).
    DomainVerificationFailing,
    /// The version of the sign-in flow in force names a method the tenant
    /// turned off (Decision 0135).
    FlowMethodTurnedOff,
    /// A password policy below the baseline.
    PasswordPolicyBelowBaseline,
    /// A client whose last secret in force expires within 14 days.
    ClientSecretExpiring,
    /// A session policy above the baseline.
    SessionLifetimeAboveBaseline,
}

impl PostureCheck {
    /// Every check, in the order the posture lists them.
    pub const ALL: [Self; 17] = [
        Self::AdministratorWithoutPhishingResistantFactor,
        Self::BreakGlassAccountUsed,
        Self::FewerThanTwoBreakGlassAccounts,
        Self::BindingFailsOpen,
        Self::AuditStreamFailing,
        Self::ClientMarkedForBrowserAccessTokens,
        Self::AdministratorRoleUnused,
        Self::SigningKeyPastRotation,
        Self::RetiredSigningKeyStillPublished,
        Self::ClientWeakenedSetting,
        Self::RegistrationWithoutPkce,
        Self::IdentityProviderTrustsEmail,
        Self::DomainVerificationFailing,
        Self::FlowMethodTurnedOff,
        Self::PasswordPolicyBelowBaseline,
        Self::ClientSecretExpiring,
        Self::SessionLifetimeAboveBaseline,
    ];

    /// The name the interface writes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdministratorWithoutPhishingResistantFactor => {
                "administrator_without_phishing_resistant_factor"
            }
            Self::BreakGlassAccountUsed => "break_glass_account_used",
            Self::FewerThanTwoBreakGlassAccounts => "fewer_than_two_break_glass_accounts",
            Self::BindingFailsOpen => "binding_fails_open",
            Self::AuditStreamFailing => "audit_stream_failing",
            Self::ClientMarkedForBrowserAccessTokens => "client_marked_for_browser_access_tokens",
            Self::AdministratorRoleUnused => "administrator_role_unused",
            Self::SigningKeyPastRotation => "signing_key_past_rotation",
            Self::RetiredSigningKeyStillPublished => "retired_signing_key_still_published",
            Self::ClientWeakenedSetting => "client_weakened_setting",
            Self::RegistrationWithoutPkce => "registration_without_pkce",
            Self::IdentityProviderTrustsEmail => "identity_provider_trusts_email",
            Self::DomainVerificationFailing => "domain_verification_failing",
            Self::FlowMethodTurnedOff => "flow_method_turned_off",
            Self::PasswordPolicyBelowBaseline => "password_policy_below_baseline",
            Self::ClientSecretExpiring => "client_secret_expiring",
            Self::SessionLifetimeAboveBaseline => "session_lifetime_above_baseline",
        }
    }

    /// How bad it is when it fails.
    #[must_use]
    pub const fn severity(self) -> PostureSeverity {
        match self {
            Self::AdministratorWithoutPhishingResistantFactor
            | Self::BreakGlassAccountUsed
            | Self::FewerThanTwoBreakGlassAccounts
            | Self::BindingFailsOpen
            | Self::AuditStreamFailing => PostureSeverity::High,
            Self::ClientMarkedForBrowserAccessTokens
            | Self::AdministratorRoleUnused
            | Self::SigningKeyPastRotation
            | Self::RetiredSigningKeyStillPublished
            | Self::ClientWeakenedSetting
            | Self::RegistrationWithoutPkce
            | Self::IdentityProviderTrustsEmail
            | Self::DomainVerificationFailing
            | Self::FlowMethodTurnedOff
            | Self::PasswordPolicyBelowBaseline => PostureSeverity::Medium,
            Self::ClientSecretExpiring | Self::SessionLifetimeAboveBaseline => PostureSeverity::Low,
        }
    }

    /// The check of a name, if it is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|check| check.name() == name)
    }
}

/// The score of a posture whose failing checks are `failing`: 100 less
/// the points of each, counted once, never below 0.
#[must_use]
pub fn posture_score(failing: impl IntoIterator<Item = PostureCheck>) -> u8 {
    let mut seen: Vec<PostureCheck> = Vec::new();
    let mut score: u8 = 100;
    for check in failing {
        if !seen.contains(&check) {
            seen.push(check);
            score = score.saturating_sub(check.severity().points());
        }
    }
    score
}

/// One check of a posture with its findings counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckCount {
    /// The check.
    pub check: PostureCheck,
    /// Its findings that are not accepted.
    pub findings: u32,
    /// Its accepted findings.
    pub accepted: u32,
}

/// The score of a posture and what it was computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureSummary {
    /// From 0 to 100.
    pub score: u8,
    /// Findings of severity high that are not accepted.
    pub high: u32,
    /// Findings of severity medium that are not accepted.
    pub medium: u32,
    /// Findings of severity low that are not accepted.
    pub low: u32,
    /// Accepted findings, of any severity.
    pub accepted: u32,
    /// Every check, in the order of [`PostureCheck::ALL`].
    pub checks: Vec<CheckCount>,
}

impl PostureSummary {
    /// Sums up findings, each given by its check and whether an acceptance
    /// in force covers it.
    #[must_use]
    pub fn of(findings: impl IntoIterator<Item = (PostureCheck, bool)>) -> Self {
        let mut checks: Vec<CheckCount> = PostureCheck::ALL
            .into_iter()
            .map(|check| CheckCount {
                check,
                findings: 0,
                accepted: 0,
            })
            .collect();
        let (mut high, mut medium, mut low, mut accepted) = (0, 0, 0, 0);
        for (check, is_accepted) in findings {
            let Some(count) = checks.iter_mut().find(|count| count.check == check) else {
                continue;
            };
            if is_accepted {
                count.accepted += 1;
                accepted += 1;
                continue;
            }
            count.findings += 1;
            match check.severity() {
                PostureSeverity::High => high += 1,
                PostureSeverity::Medium => medium += 1,
                PostureSeverity::Low => low += 1,
            }
        }
        let score = posture_score(
            checks
                .iter()
                .filter(|count| count.findings > 0)
                .map(|count| count.check),
        );
        Self {
            score,
            high,
            medium,
            low,
            accepted,
            checks,
        }
    }

    /// The checks that fail: those with a finding that is not accepted.
    #[must_use]
    pub fn failing(&self) -> Vec<PostureCheck> {
        self.checks
            .iter()
            .filter(|count| count.findings > 0)
            .map(|count| count.check)
            .collect()
    }

    /// The row of the day of `at`, as this summary computed at `at`.
    #[must_use]
    pub fn day(&self, at: Timestamp) -> PostureDay {
        PostureDay {
            day: at.date(),
            score: self.score,
            high: self.high,
            medium: self.medium,
            low: self.low,
            accepted: self.accepted,
            failing: self.failing(),
            computed_at: at,
        }
    }
}

/// The score of one day of a tenant: its last computation that day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureDay {
    /// The day, in UTC.
    pub day: Date,
    /// From 0 to 100.
    pub score: u8,
    /// Findings of severity high that were not accepted.
    pub high: u32,
    /// Findings of severity medium that were not accepted.
    pub medium: u32,
    /// Findings of severity low that were not accepted.
    pub low: u32,
    /// Accepted findings.
    pub accepted: u32,
    /// The checks that failed, in the order of [`PostureCheck::ALL`].
    pub failing: Vec<PostureCheck>,
    /// The computation the row keeps.
    pub computed_at: Timestamp,
}

/// What an administrator gives to accept a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptFinding {
    /// The finding's check, by its name.
    pub check: String,
    /// The identifier of the finding's object.
    pub object_id: String,
    /// Why the risk is accepted.
    pub reason: String,
    /// For how many days.
    pub days: u32,
}

/// The stored state of an acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureAcceptanceSnapshot {
    /// The acceptance.
    pub id: PostureAcceptanceId,
    /// The finding's check.
    pub check: PostureCheck,
    /// The identifier of the finding's object.
    pub object_id: String,
    /// Why, 1 to 500 characters.
    pub reason: String,
    /// Who accepted it.
    pub accepted_by: Actor,
    /// When.
    pub accepted_at: Timestamp,
    /// When it ends.
    pub expires_at: Timestamp,
}

/// A finding accepted as a known risk, for a time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureAcceptance {
    snapshot: PostureAcceptanceSnapshot,
}

/// The refusal of an acceptance that breaks a rule.
fn acceptance_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("tenant.posture_acceptance_invalid", message)
}

/// The tenant has no such acceptance.
#[must_use]
pub fn posture_acceptance_not_found() -> DomainError {
    DomainError::not_found(
        "tenant.posture_acceptance_not_found",
        "the tenant has no such acceptance",
    )
}

impl PostureAcceptance {
    /// Accepts a finding at `now`, for the days asked.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.posture_acceptance_invalid` for an unknown
    /// check, an object identifier that is empty or longer than 200
    /// characters, a reason that is empty or longer than 500 characters
    /// once trimmed, or days outside 1 to 90.
    pub fn accept(
        finding: AcceptFinding,
        by: Actor,
        now: Timestamp,
    ) -> Result<(Self, PostureEvent), DomainError> {
        let check = PostureCheck::from_name(&finding.check)
            .ok_or_else(|| acceptance_invalid("the check is not one the posture runs"))?;
        let object_id = finding.object_id.trim().to_owned();
        if object_id.is_empty() || object_id.chars().count() > LONGEST_FINDING_OBJECT {
            return Err(acceptance_invalid(
                "the object of a finding is named by 1 to 200 characters",
            ));
        }
        let reason = finding.reason.trim().to_owned();
        if reason.is_empty() || reason.chars().count() > LONGEST_ACCEPTANCE_REASON {
            return Err(acceptance_invalid(
                "the reason of an acceptance is 1 to 500 characters",
            ));
        }
        if !(FEWEST_ACCEPTANCE_DAYS..=MOST_ACCEPTANCE_DAYS).contains(&finding.days) {
            return Err(acceptance_invalid("a finding is accepted for 1 to 90 days"));
        }
        let acceptance = Self {
            snapshot: PostureAcceptanceSnapshot {
                id: PostureAcceptanceId::generate(),
                check,
                object_id,
                reason,
                accepted_by: by,
                accepted_at: now,
                expires_at: now + Duration::days(i64::from(finding.days)),
            },
        };
        let event = PostureEvent::FindingAccepted {
            acceptance_id: acceptance.id(),
            check: check.name(),
            object_id: acceptance.snapshot.object_id.clone(),
            reason: acceptance.snapshot.reason.clone(),
            expires_at: acceptance.snapshot.expires_at,
        };
        Ok((acceptance, event))
    }

    /// Rebuilds an acceptance from storage.
    #[must_use]
    pub const fn from_snapshot(snapshot: PostureAcceptanceSnapshot) -> Self {
        Self { snapshot }
    }

    /// What is stored.
    #[must_use]
    pub const fn snapshot(&self) -> &PostureAcceptanceSnapshot {
        &self.snapshot
    }

    /// Its identifier.
    #[must_use]
    pub const fn id(&self) -> PostureAcceptanceId {
        self.snapshot.id
    }

    /// The finding's check.
    #[must_use]
    pub const fn check(&self) -> PostureCheck {
        self.snapshot.check
    }

    /// The identifier of the finding's object.
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.snapshot.object_id
    }

    /// Whether it names the finding of `check` about `object_id`.
    #[must_use]
    pub fn names(&self, check: PostureCheck, object_id: &str) -> bool {
        self.snapshot.check == check && self.snapshot.object_id == object_id
    }

    /// Whether it is in force at `now`: before its days have passed.
    #[must_use]
    pub fn in_force_at(&self, now: Timestamp) -> bool {
        now < self.snapshot.expires_at
    }

    /// Whether it ended long enough before `now` to be forgotten.
    #[must_use]
    pub fn forgotten_at(&self, now: Timestamp) -> bool {
        self.snapshot.expires_at + ENDED_ACCEPTANCE_KEPT <= now
    }

    /// The event of its withdrawal.
    #[must_use]
    pub fn withdrawn(&self) -> PostureEvent {
        PostureEvent::AcceptanceWithdrawn {
            acceptance_id: self.id(),
            check: self.snapshot.check.name(),
            object_id: self.snapshot.object_id.clone(),
        }
    }
}

impl PostureDay {
    /// What keeping this day says when the latest day kept before was
    /// `previous`: the posture got worse when a check fails now that did
    /// not then. Nothing when there was no day before.
    #[must_use]
    pub fn worsened_since(&self, previous: Option<&Self>) -> Option<PostureEvent> {
        let previous = previous?;
        let newly_failing: Vec<&'static str> = self
            .failing
            .iter()
            .filter(|check| !previous.failing.contains(check))
            .map(|check| check.name())
            .collect();
        if newly_failing.is_empty() {
            return None;
        }
        Some(PostureEvent::PostureWorsened {
            day: self.day.to_string(),
            score: self.score,
            previous_day: previous.day.to_string(),
            previous_score: previous.score,
            newly_failing,
        })
    }
}

/// What happens to the acceptances of a tenant's posture, and to its
/// score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PostureEvent {
    /// A finding was accepted as a known risk.
    FindingAccepted {
        /// The acceptance.
        acceptance_id: PostureAcceptanceId,
        /// The finding's check.
        check: &'static str,
        /// The identifier of the finding's object.
        object_id: String,
        /// Why.
        reason: String,
        /// When it ends.
        #[serde(with = "time::serde::rfc3339")]
        expires_at: Timestamp,
    },
    /// An acceptance was withdrawn.
    AcceptanceWithdrawn {
        /// The acceptance.
        acceptance_id: PostureAcceptanceId,
        /// The finding's check.
        check: &'static str,
        /// The identifier of the finding's object.
        object_id: String,
    },
    /// A check failed that did not in the latest score kept.
    PostureWorsened {
        /// The day kept, in UTC.
        day: String,
        /// Its score.
        score: u8,
        /// The day of the latest score kept before.
        previous_day: String,
        /// That score.
        previous_score: u8,
        /// The checks that fail now and did not then, by name.
        newly_failing: Vec<&'static str>,
    },
}

impl DomainEvent for PostureEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::FindingAccepted { .. } => "tenant.posture_finding_accepted",
            Self::AcceptanceWithdrawn { .. } => "tenant.posture_acceptance_withdrawn",
            Self::PostureWorsened { .. } => "tenant.posture_worsened",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::UserId;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn finding(check: &str, reason: &str, days: u32) -> AcceptFinding {
        AcceptFinding {
            check: check.to_owned(),
            object_id: " 0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f ".to_owned(),
            reason: reason.to_owned(),
            days,
        }
    }

    #[test]
    fn every_check_has_a_name_it_is_read_back_from_and_a_place_in_the_order() {
        for (place, check) in PostureCheck::ALL.into_iter().enumerate() {
            assert_eq!(PostureCheck::from_name(check.name()), Some(check));
            assert_eq!(
                PostureCheck::ALL.iter().position(|other| *other == check),
                Some(place)
            );
        }
        assert_eq!(PostureCheck::from_name("audit_delivery_failing"), None);
        let mut sorted = PostureCheck::ALL;
        sorted.sort();
        assert_eq!(sorted, PostureCheck::ALL);
    }

    #[test]
    fn the_checks_have_the_severities_of_the_specification() {
        let of = |severity| {
            PostureCheck::ALL
                .into_iter()
                .filter(|check| check.severity() == severity)
                .map(PostureCheck::name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            of(PostureSeverity::High),
            [
                "administrator_without_phishing_resistant_factor",
                "break_glass_account_used",
                "fewer_than_two_break_glass_accounts",
                "binding_fails_open",
                "audit_stream_failing",
            ]
        );
        assert_eq!(
            of(PostureSeverity::Low),
            ["client_secret_expiring", "session_lifetime_above_baseline"]
        );
        assert_eq!(of(PostureSeverity::Medium).len(), 10);
    }

    #[test]
    fn the_score_takes_the_points_of_each_failing_check_once_and_stops_at_zero() {
        assert_eq!(posture_score([]), 100);
        assert_eq!(
            posture_score([PostureCheck::AdministratorWithoutPhishingResistantFactor]),
            80
        );
        assert_eq!(
            posture_score([
                PostureCheck::ClientWeakenedSetting,
                PostureCheck::ClientWeakenedSetting,
                PostureCheck::ClientWeakenedSetting,
            ]),
            90
        );
        assert_eq!(
            posture_score([
                PostureCheck::FewerThanTwoBreakGlassAccounts,
                PostureCheck::PasswordPolicyBelowBaseline,
                PostureCheck::SessionLifetimeAboveBaseline,
            ]),
            65
        );
        assert_eq!(posture_score(PostureCheck::ALL), 0);
    }

    #[test]
    fn a_summary_counts_findings_by_severity_and_leaves_accepted_ones_out_of_the_score() {
        let summary = PostureSummary::of([
            (
                PostureCheck::AdministratorWithoutPhishingResistantFactor,
                false,
            ),
            (
                PostureCheck::AdministratorWithoutPhishingResistantFactor,
                false,
            ),
            (PostureCheck::ClientMarkedForBrowserAccessTokens, true),
            (PostureCheck::ClientSecretExpiring, false),
        ]);
        assert_eq!(summary.score, 75);
        assert_eq!(
            (summary.high, summary.medium, summary.low, summary.accepted),
            (2, 0, 1, 1)
        );
        assert_eq!(
            summary.failing(),
            [
                PostureCheck::AdministratorWithoutPhishingResistantFactor,
                PostureCheck::ClientSecretExpiring,
            ]
        );
        assert_eq!(summary.checks.len(), PostureCheck::ALL.len());
        assert_eq!(
            summary.checks[5],
            CheckCount {
                check: PostureCheck::ClientMarkedForBrowserAccessTokens,
                findings: 0,
                accepted: 1,
            }
        );
        let at = NOW + Duration::hours(30);
        let day = summary.day(at);
        assert_eq!(day.day, at.date());
        assert_eq!((day.score, day.computed_at), (75, at));
        assert_eq!(day.failing, summary.failing());
    }

    #[test]
    fn the_posture_got_worse_when_a_check_fails_that_did_not_in_the_latest_day_kept() {
        let at = NOW + Duration::hours(30);
        let yesterday = PostureSummary::of([(PostureCheck::BindingFailsOpen, false)])
            .day(at - Duration::days(1));
        let today = PostureSummary::of([
            (PostureCheck::BindingFailsOpen, false),
            (PostureCheck::AuditStreamFailing, false),
            (PostureCheck::ClientSecretExpiring, false),
        ])
        .day(at);
        let event = today.worsened_since(Some(&yesterday)).expect("worse");
        assert_eq!(event.event_type(), "tenant.posture_worsened");
        assert_eq!(
            serde_json::to_value(&event).expect("JSON"),
            serde_json::json!({
                "day": "1970-01-02",
                "score": 55,
                "previous_day": "1970-01-01",
                "previous_score": 80,
                "newly_failing": ["audit_stream_failing", "client_secret_expiring"],
            })
        );
        // The first day ever, the same checks, or fewer, are not worse.
        assert_eq!(today.worsened_since(None), None);
        assert_eq!(today.worsened_since(Some(&today)), None);
        assert_eq!(yesterday.worsened_since(Some(&today)), None);
        // A check failing again after a day without it is worse again.
        let fixed = PostureSummary::of([]).day(at);
        assert!(yesterday.worsened_since(Some(&fixed)).is_some());
    }

    #[test]
    fn a_check_with_every_finding_accepted_passes() {
        let summary = PostureSummary::of([
            (PostureCheck::BreakGlassAccountUsed, true),
            (PostureCheck::BreakGlassAccountUsed, true),
        ]);
        assert_eq!(summary.score, 100);
        assert!(summary.failing().is_empty());
        let one_left = PostureSummary::of([
            (PostureCheck::BreakGlassAccountUsed, true),
            (PostureCheck::BreakGlassAccountUsed, false),
        ]);
        assert_eq!(one_left.score, 80);
    }

    #[test]
    fn an_acceptance_lasts_its_days_with_its_reason_trimmed() {
        let by = Actor::User(UserId::generate());
        let (acceptance, event) = PostureAcceptance::accept(
            finding(
                "client_marked_for_browser_access_tokens",
                "  Retired in January  ",
                7,
            ),
            by,
            NOW,
        )
        .expect("accepted");
        let snapshot = acceptance.snapshot();
        assert_eq!(
            snapshot.check,
            PostureCheck::ClientMarkedForBrowserAccessTokens
        );
        assert_eq!(snapshot.object_id, "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f");
        assert_eq!(snapshot.reason, "Retired in January");
        assert_eq!((snapshot.accepted_by, snapshot.accepted_at), (by, NOW));
        assert_eq!(snapshot.expires_at, NOW + Duration::days(7));
        assert!(acceptance.names(
            PostureCheck::ClientMarkedForBrowserAccessTokens,
            "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f"
        ));
        assert!(!acceptance.names(
            PostureCheck::ClientWeakenedSetting,
            "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f"
        ));
        assert_eq!(event.event_type(), "tenant.posture_finding_accepted");
        assert!(acceptance.in_force_at(NOW + Duration::days(7) - Duration::seconds(1)));
        assert!(!acceptance.in_force_at(NOW + Duration::days(7)));
        assert!(!acceptance.forgotten_at(NOW + Duration::days(96)));
        assert!(acceptance.forgotten_at(NOW + Duration::days(97)));
        assert_eq!(
            acceptance.withdrawn().event_type(),
            "tenant.posture_acceptance_withdrawn"
        );
    }

    #[test]
    fn an_acceptance_that_breaks_a_rule_is_refused() {
        let refused = |finding: AcceptFinding| {
            PostureAcceptance::accept(finding, Actor::System, NOW)
                .expect_err("refused")
                .code()
                .to_owned()
        };
        assert_eq!(
            refused(finding("audit_delivery_failing", "why", 7)),
            "tenant.posture_acceptance_invalid"
        );
        assert_eq!(
            refused(finding("binding_fails_open", "   ", 7)),
            "tenant.posture_acceptance_invalid"
        );
        assert_eq!(
            refused(finding("binding_fails_open", &"é".repeat(501), 7)),
            "tenant.posture_acceptance_invalid"
        );
        assert_eq!(
            refused(finding("binding_fails_open", "why", 0)),
            "tenant.posture_acceptance_invalid"
        );
        assert_eq!(
            refused(finding("binding_fails_open", "why", 91)),
            "tenant.posture_acceptance_invalid"
        );
        let mut empty = finding("binding_fails_open", "why", 7);
        empty.object_id = " ".to_owned();
        assert_eq!(refused(empty), "tenant.posture_acceptance_invalid");
        let mut long = finding("binding_fails_open", "why", 7);
        long.object_id = "a".repeat(201);
        assert_eq!(refused(long), "tenant.posture_acceptance_invalid");
        assert!(
            PostureAcceptance::accept(
                finding("binding_fails_open", &"é".repeat(500), 90),
                Actor::System,
                NOW
            )
            .is_ok()
        );
    }
}
