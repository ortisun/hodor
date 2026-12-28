//! Checking a flow: every rule it breaks, each with a code, not the first
//! one only.
//!
//! Specified in `docs/architecture/contexts/authentication.md`, "What makes
//! a flow valid" and "Checking a version". The rules of what makes a flow
//! valid apply to every flow, the built-in one included; a version a
//! tenant writes is held besides to what the installation and the tenant
//! offer, to conditions that can hold, and to limits on its size.

use crate::domain::authenticator::{AuthenticatorTraits, Factor};
use crate::domain::flow::{AuthFlow, Condition, FlowStep};
use crate::domain::flow_document::{
    ConditionDocument, FlowDocument, LARGEST_DOCUMENT, RequirementWord,
};
use hodor_kernel::UserId;
use hodor_session::api::Assurance;
use serde::Serialize;
use std::collections::BTreeSet;
use uuid::Uuid;

/// The most steps a version has.
pub(crate) const MOST_STEPS: usize = 12;
/// The most alternatives a version has.
pub(crate) const MOST_ALTERNATIVES: usize = 8;
/// The fewest and most options of a choice.
pub(crate) const OPTIONS: (usize, usize) = (2, 5);
/// The most substitutes of a step.
pub(crate) const MOST_SUBSTITUTES: usize = 3;
/// The most facts of a condition.
pub(crate) const MOST_FACTS: usize = 8;
/// The deepest nesting of `all`, `any` and `not`.
pub(crate) const DEEPEST_CONDITION: usize = 3;
/// The most entries of `application_in`, `address_in` and `member_of`.
pub(crate) const MOST_ENTRIES: usize = 20;
/// The longest description, in characters.
pub(crate) const LONGEST_DESCRIPTION: usize = 500;
/// The longest key of a choice.
pub(crate) const LONGEST_KEY: usize = 32;

/// How bad a problem is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The version cannot be published or put in report-only.
    Error,
    /// Worth knowing; nothing is refused for it.
    Warning,
}

/// One problem of a version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// An error or a warning.
    pub severity: Severity,
    /// What rule is broken.
    pub code: &'static str,
    /// The key of the step or alternative it concerns, if one.
    pub step: Option<String>,
    /// What is wrong, in words.
    pub message: String,
    /// The people it names: administrators who could not sign in.
    pub people: Vec<UserId>,
}

impl Problem {
    fn error(code: &'static str, step: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code,
            step: step.map(str::to_owned),
            message: message.into(),
            people: Vec::new(),
        }
    }

    fn warning(code: &'static str, step: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            ..Self::error(code, step, message)
        }
    }

    /// The warning that names the administrators who could not sign in
    /// under a version.
    #[must_use]
    pub fn locked_out(people: Vec<UserId>) -> Self {
        let message = match people.len() {
            1 => "1 administrator could not sign in under this version".to_owned(),
            many => format!("{many} administrators could not sign in under this version"),
        };
        Self {
            people,
            ..Self::warning("administrators_locked_out", None, message)
        }
    }

    /// Whether the problem keeps the version from running.
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }
}

/// What one kind of authenticator is, wherever it is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindTraits {
    /// What it contributes to a flow.
    pub traits: AuthenticatorTraits,
    /// Whether a satisfied step resists phishing.
    pub resists_phishing: bool,
}

const fn kind(
    identifies: bool,
    factor: Option<Factor>,
    second_factor: Option<Factor>,
    method: &'static str,
    resists_phishing: bool,
) -> KindTraits {
    KindTraits {
        traits: AuthenticatorTraits {
            identifies,
            factor,
            second_factor,
            method: if method.is_empty() {
                None
            } else {
                Some(method)
            },
        },
        resists_phishing,
    }
}

/// Every kind of authenticator Hodor knows, whether this installation
/// offers it or not, with what it is: so that a version naming one the
/// installation does not offer is told `not_offered` rather than
/// `unknown_authenticator`, and is still checked by every other rule. An
/// installation's own authenticators say the same of themselves; a test
/// holds them together.
pub(crate) const KNOWN_KINDS: &[(&str, KindTraits)] = &[
    ("identifier", kind(true, None, None, "", false)),
    (
        "password",
        kind(false, Some(Factor::Knowledge), None, "password", false),
    ),
    (
        "webauthn",
        kind(false, Some(Factor::Possession), None, "webauthn", true),
    ),
    (
        "totp",
        kind(false, Some(Factor::Possession), None, "totp", false),
    ),
    (
        "hotp",
        kind(false, Some(Factor::Possession), None, "hotp", false),
    ),
    (
        "text_message",
        kind(false, Some(Factor::Possession), None, "text_message", false),
    ),
    (
        "recovery_code",
        kind(
            false,
            Some(Factor::Possession),
            None,
            "recovery_code",
            false,
        ),
    ),
    (
        "enrollment",
        kind(false, Some(Factor::Possession), None, "enrollment", false),
    ),
    (
        "passkey",
        kind(
            true,
            Some(Factor::Possession),
            Some(Factor::Inherence),
            "passkey",
            true,
        ),
    ),
    (
        "email_code",
        kind(true, Some(Factor::Knowledge), None, "email_code", false),
    ),
    (
        "email_link",
        kind(true, Some(Factor::Knowledge), None, "email_link", false),
    ),
    (
        "text_message_code",
        kind(
            true,
            Some(Factor::Possession),
            None,
            "text_message_code",
            false,
        ),
    ),
    (
        "external",
        kind(true, Some(Factor::Knowledge), None, "external", false),
    ),
];

/// What Hodor knows of a kind, if it knows it at all.
#[must_use]
pub(crate) fn known_kind(name: &str) -> Option<KindTraits> {
    KNOWN_KINDS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, traits)| *traits)
}

/// Whether a tenant may use a kind of authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    /// The installation offers it and the tenant has it on.
    Offered,
    /// The installation does not offer it.
    NotInstalled,
    /// The installation offers it; the tenant has it off.
    TurnedOff,
}

impl Availability {
    /// Why the kind is not offered, as the interface says it.
    #[must_use]
    pub const fn why_not(self) -> Option<&'static str> {
        match self {
            Self::Offered => None,
            Self::NotInstalled => Some("not_offered_by_the_installation"),
            Self::TurnedOff => Some("turned_off_by_the_tenant"),
        }
    }
}

/// One kind as a tenant sees it: what it is and whether it may use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogKind {
    /// The kind.
    pub kind: String,
    /// What it is.
    pub traits: KindTraits,
    /// Whether the tenant may use it.
    pub availability: Availability,
}

impl CatalogKind {
    /// Where a flow may name the kind: `step`, `option`, `substitute`,
    /// `alternative`.
    #[must_use]
    pub fn used_as(&self) -> Vec<&'static str> {
        let traits = self.traits.traits;
        match (
            traits.identifies,
            traits.factor.is_some(),
            self.kind.as_str(),
        ) {
            (true, true, _) => vec!["alternative"],
            (true, false, _) | (false, _, "enrollment") => vec!["step"],
            (false, true, "recovery_code") => vec!["step", "substitute"],
            (false, true, _) => vec!["step", "option", "substitute"],
            (false, false, _) => Vec::new(),
        }
    }
}

/// The kinds of authenticator a tenant's flow may name, as the
/// installation and the tenant offer them now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    /// Every kind, in a fixed order.
    pub kinds: Vec<CatalogKind>,
}

impl Catalog {
    /// One kind, if Hodor knows it.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<&CatalogKind> {
        self.kinds.iter().find(|known| known.kind == kind)
    }

    fn traits(&self, kind: &str) -> Option<KindTraits> {
        self.get(kind).map(|known| known.traits)
    }
}

/// What the tenant has among what a document names: its applications and
/// groups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Known {
    /// The applications named that the tenant has.
    pub applications: BTreeSet<Uuid>,
    /// The groups named that the tenant has.
    pub groups: BTreeSet<Uuid>,
}

/// The rules of what makes a flow valid, every one broken, in the order of
/// the flow. `traits` says what each kind is, `None` for a kind the engine
/// does not know.
pub(crate) fn rules(flow: &AuthFlow, traits: &dyn Fn(&str) -> Option<KindTraits>) -> Vec<Problem> {
    let mut problems = Vec::new();
    if flow.steps.is_empty() {
        problems.push(Problem::error(
            "no_step",
            None,
            "a flow has at least one step",
        ));
    }
    let mut keys = BTreeSet::new();
    let mut factors = BTreeSet::new();
    let mut identified = false;
    let mut past_required = false;
    for step in &flow.steps {
        let key = Some(step.key.as_str());
        if !keys.insert(step.key.as_str()) {
            problems.push(Problem::error(
                "duplicate_key",
                key,
                format!("the step key `{}` appears twice", step.key),
            ));
        }
        let Some(known) = step_traits(step, traits, &mut problems) else {
            continue;
        };
        if known.factor.is_some() && !identified {
            problems.push(Problem::error(
                "proof_before_identification",
                key,
                format!(
                    "the step `{}` proves an identity before any step has established whose",
                    step.key
                ),
            ));
        }
        if step.requirement.is_required() {
            if past_required {
                problems.push(Problem::error(
                    "required_after_optional",
                    key,
                    format!(
                        "the required step `{}` comes after a step that is not required",
                        step.key
                    ),
                ));
            }
            identified |= known.identifies;
            factors.extend(known.factor);
            factors.extend(known.second_factor);
        } else {
            past_required = true;
            if known.identifies {
                problems.push(Problem::error(
                    "identification_not_required",
                    key,
                    format!(
                        "the step `{}` establishes who is signing in, so it must be required",
                        step.key
                    ),
                ));
            } else if known.factor.is_none() {
                problems.push(Problem::error(
                    "proves_nothing",
                    key,
                    format!("the step `{}` is not required and proves nothing", step.key),
                ));
            }
        }
    }
    if !flow.steps.is_empty() && !identified {
        problems.push(Problem::error(
            "not_identified",
            None,
            "no step establishes who is signing in",
        ));
    }
    if !flow.steps.is_empty() && assurance_of(&factors) < Some(flow.minimum_assurance) {
        problems.push(Problem::error(
            "minimum_not_reached",
            None,
            "the steps do not reach the flow's minimum assurance",
        ));
    }
    for alternative in &flow.alternatives {
        alternative_rules(flow, alternative, &mut keys, traits, &mut problems);
    }
    substitute_rules(flow, &keys, traits, &mut problems);
    problems
}

/// What a step contributes: its authenticator's traits, or, for a choice,
/// what every option has in common, which is a factor proved by someone
/// already identified. `None`, with the problem recorded, for a kind the
/// engine does not know.
fn step_traits(
    step: &FlowStep,
    traits: &dyn Fn(&str) -> Option<KindTraits>,
    problems: &mut Vec<Problem>,
) -> Option<AuthenticatorTraits> {
    let mut known = None;
    for kind in step.kinds() {
        match traits(kind) {
            Some(found) => {
                known.get_or_insert(found.traits);
            }
            None => {
                problems.push(Problem::error(
                    "unknown_authenticator",
                    Some(&step.key),
                    format!(
                        "the step `{}` names the unknown authenticator `{kind}`",
                        step.key
                    ),
                ));
                return None;
            }
        }
    }
    if step.is_choice() {
        // Each option is held to proving a factor without establishing
        // anyone by the rules of a choice; for the order of the flow, a
        // choice is a factor proved after identification.
        return Some(AuthenticatorTraits {
            identifies: false,
            factor: Some(Factor::Possession),
            second_factor: None,
            method: None,
        });
    }
    known
}

fn alternative_rules<'a>(
    flow: &AuthFlow,
    alternative: &'a FlowStep,
    keys: &mut BTreeSet<&'a str>,
    traits: &dyn Fn(&str) -> Option<KindTraits>,
    problems: &mut Vec<Problem>,
) {
    let key = Some(alternative.key.as_str());
    if !alternative.substitutes.is_empty() {
        problems.push(Problem::error(
            "alternative_invalid",
            key,
            format!(
                "the alternative `{}` has substitutes; only a step that is not required can",
                alternative.key
            ),
        ));
    }
    if !keys.insert(alternative.key.as_str()) {
        problems.push(Problem::error(
            "duplicate_key",
            key,
            format!("the step key `{}` appears twice", alternative.key),
        ));
    }
    let Some(known) = traits(&alternative.authenticator) else {
        problems.push(Problem::error(
            "unknown_authenticator",
            key,
            format!(
                "the step `{}` names the unknown authenticator `{}`",
                alternative.key, alternative.authenticator
            ),
        ));
        return;
    };
    let known = known.traits;
    let Some(factor) = known.factor.filter(|_| known.identifies) else {
        problems.push(Problem::error(
            "alternative_invalid",
            key,
            format!(
                "the alternative `{}` must both establish who is signing in and prove it",
                alternative.key
            ),
        ));
        return;
    };
    let proved: BTreeSet<Factor> = std::iter::once(factor).chain(known.second_factor).collect();
    if assurance_of(&proved) < Some(flow.minimum_assurance) {
        problems.push(Problem::error(
            "alternative_invalid",
            key,
            format!(
                "the alternative `{}` does not reach the flow's minimum assurance",
                alternative.key
            ),
        ));
    }
}

/// Every substitute stands for a step that is not required, proves a
/// factor without establishing who is signing in, and has a key no step,
/// option or alternative has.
fn substitute_rules(
    flow: &AuthFlow,
    keys: &BTreeSet<&str>,
    traits: &dyn Fn(&str) -> Option<KindTraits>,
    problems: &mut Vec<Problem>,
) {
    for step in &flow.steps {
        let key = Some(step.key.as_str());
        let mut seen = BTreeSet::new();
        for substitute in &step.substitutes {
            if step.requirement.is_required() {
                problems.push(Problem::error(
                    "substitute_invalid",
                    key,
                    format!(
                        "the step `{}` is required, so nothing can stand in for it",
                        step.key
                    ),
                ));
                continue;
            }
            let an_option = flow
                .steps
                .iter()
                .any(|any| any.options.iter().any(|option| option == substitute));
            if keys.contains(substitute.as_str()) || an_option || !seen.insert(substitute.as_str())
            {
                problems.push(Problem::error(
                    "substitute_invalid",
                    key,
                    format!(
                        "the substitute `{substitute}` of the step `{}` has the key of another step, alternative or substitute",
                        step.key
                    ),
                ));
                continue;
            }
            let Some(known) = traits(substitute) else {
                problems.push(Problem::error(
                    "unknown_authenticator",
                    key,
                    format!(
                        "the step `{}` names the unknown authenticator `{substitute}`",
                        step.key
                    ),
                ));
                continue;
            };
            if known.traits.identifies || known.traits.factor.is_none() {
                problems.push(Problem::error(
                    "substitute_invalid",
                    key,
                    format!(
                        "the substitute `{substitute}` of the step `{}` must prove a factor without establishing who is signing in",
                        step.key
                    ),
                ));
            }
        }
    }
}

/// One kind of factor is single-factor assurance; two different kinds are
/// multi-factor. Two factors of the same kind are still one.
#[must_use]
pub(crate) fn assurance_of(factors: &BTreeSet<Factor>) -> Option<Assurance> {
    match factors.len() {
        0 => None,
        1 => Some(Assurance::SingleFactor),
        _ => Some(Assurance::MultiFactor),
    }
}

/// Every problem of a version's document against the installation and
/// the tenant as `catalog` and `known` say they are now. The warning about
/// administrators is the caller's, who knows them.
#[must_use]
pub(crate) fn check(document: &FlowDocument, catalog: &Catalog, known: &Known) -> Vec<Problem> {
    let mut problems = Vec::new();
    size(document, &mut problems);
    choices(document, catalog, &mut problems);
    duplicates(document, &mut problems);
    offered(document, catalog, &mut problems);
    conditions(document, known, &mut problems);
    let flow = document.to_flow(0);
    problems.extend(rules(&flow, &|kind| catalog.traits(kind)));
    reachability(document, &flow, catalog, &mut problems);
    for method in ["email_code", "email_link"] {
        let on = catalog
            .get(method)
            .is_some_and(|known| known.availability == Availability::Offered);
        let named = document
            .alternatives
            .iter()
            .any(|alternative| alternative.authenticator == method);
        if on && !named {
            problems.push(Problem::warning(
                "method_not_in_flow",
                None,
                format!("the tenant has `{method}` on, and this version does not offer it"),
            ));
        }
    }
    problems
}

fn too_large(step: Option<&str>, message: impl Into<String>) -> Problem {
    Problem::error("too_large", step, message)
}

fn size(document: &FlowDocument, problems: &mut Vec<Problem>) {
    if document.canonical().len() > LARGEST_DOCUMENT {
        problems.push(too_large(None, "a document is at most 32 kibibytes"));
    }
    if document.description.chars().count() > LONGEST_DESCRIPTION {
        problems.push(too_large(None, "a description is at most 500 characters"));
    }
    if document.steps.len() > MOST_STEPS {
        problems.push(too_large(None, "a flow has at most 12 steps"));
    }
    if document.alternatives.len() > MOST_ALTERNATIVES {
        problems.push(too_large(None, "a flow has at most 8 alternatives"));
    }
    for step in &document.steps {
        let key = Some(step.key());
        if step.substitutes.len() > MOST_SUBSTITUTES {
            problems.push(too_large(key, "a step has at most 3 substitutes"));
        }
        let Some(condition) = &step.condition else {
            continue;
        };
        let parsed = condition.to_condition();
        if parsed.facts() > MOST_FACTS || parsed.depth() > DEEPEST_CONDITION {
            problems.push(too_large(
                key,
                "a condition has at most 8 facts and 3 levels of all, any and not",
            ));
        }
        let mut lengths = Vec::new();
        entries(condition, &mut lengths);
        if lengths.iter().any(|n| *n == 0 || *n > MOST_ENTRIES) {
            problems.push(too_large(
                key,
                "application_in, address_in and member_of each list 1 to 20 entries",
            ));
        }
    }
}

fn entries(condition: &ConditionDocument, lengths: &mut Vec<usize>) {
    match condition {
        ConditionDocument::ApplicationIn(listed)
        | ConditionDocument::AddressIn(listed)
        | ConditionDocument::MemberOf(listed) => lengths.push(listed.len()),
        ConditionDocument::All(each) | ConditionDocument::Any(each) => {
            each.iter().for_each(|one| entries(one, lengths));
        }
        ConditionDocument::Not(inner) => entries(inner, lengths),
        ConditionDocument::Fact(_) => {}
    }
}

fn choices(document: &FlowDocument, catalog: &Catalog, problems: &mut Vec<Problem>) {
    for step in &document.steps {
        let Some(options) = &step.choice else {
            continue;
        };
        let key = step.key();
        let invalid = |message: String| Problem::error("choice_invalid", Some(key), message);
        let well_named = !key.is_empty()
            && key.len() <= LONGEST_KEY
            && key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && known_kind(key).is_none()
            && catalog.get(key).is_none();
        if !well_named {
            problems.push(invalid(format!(
                "the key `{key}` of a choice is 1 to 32 lowercase letters, digits and `_`, and no authenticator's kind"
            )));
        }
        if step.requirement == RequirementWord::Required {
            problems.push(invalid(format!("the choice `{key}` cannot be required")));
        }
        if options.len() < OPTIONS.0 || options.len() > OPTIONS.1 {
            problems.push(invalid(format!(
                "the choice `{key}` has two to five options"
            )));
        }
        for option in options {
            let Some(traits) = catalog.traits(option) else {
                continue;
            };
            let traits = traits.traits;
            if traits.identifies || traits.factor.is_none() || option == "enrollment" {
                problems.push(invalid(format!(
                    "the option `{option}` of the choice `{key}` must prove a factor without establishing who is signing in"
                )));
            }
        }
    }
}

fn duplicates(document: &FlowDocument, problems: &mut Vec<Problem>) {
    let mut seen = BTreeSet::new();
    let named = document
        .steps
        .iter()
        .flat_map(|step| step.kinds().into_iter().map(move |kind| (step.key(), kind)))
        .chain(document.alternatives.iter().map(|alternative| {
            (
                alternative.authenticator.as_str(),
                alternative.authenticator.as_str(),
            )
        }));
    for (key, kind) in named {
        if !seen.insert(kind) {
            problems.push(Problem::error(
                "duplicate_authenticator",
                Some(key),
                format!("the authenticator `{kind}` appears more than once"),
            ));
        }
    }
}

fn offered(document: &FlowDocument, catalog: &Catalog, problems: &mut Vec<Problem>) {
    let named = document
        .steps
        .iter()
        .flat_map(|step| {
            step.kinds()
                .into_iter()
                .chain(step.substitutes.iter().map(String::as_str))
                .map(move |kind| (step.key(), kind))
        })
        .chain(document.alternatives.iter().map(|alternative| {
            (
                alternative.authenticator.as_str(),
                alternative.authenticator.as_str(),
            )
        }));
    let mut told = BTreeSet::new();
    for (key, kind) in named {
        let Some(known) = catalog.get(kind) else {
            continue;
        };
        let why = match known.availability {
            Availability::Offered => continue,
            Availability::NotInstalled => "this installation does not offer it",
            Availability::TurnedOff => "the tenant has it off",
        };
        if told.insert((key, kind)) {
            problems.push(Problem::error(
                "not_offered",
                Some(key),
                format!("`{kind}` is not offered: {why}"),
            ));
        }
    }
}

fn conditions(document: &FlowDocument, known: &Known, problems: &mut Vec<Problem>) {
    for step in &document.steps {
        let key = Some(step.key());
        let invalid = |message: String| Problem::error("condition_invalid", key, message);
        match (step.requirement, &step.condition) {
            (RequirementWord::Conditional, None) => problems.push(invalid(format!(
                "the conditional step `{}` has no condition",
                step.key()
            ))),
            (RequirementWord::Required | RequirementWord::Optional, Some(_)) => {
                problems.push(invalid(format!(
                    "the step `{}` has a condition and is not conditional",
                    step.key()
                )));
            }
            (_, Some(condition)) => {
                let mut wrong = Vec::new();
                entries_named(condition, known, &mut wrong);
                problems.extend(wrong.into_iter().map(invalid));
            }
            (_, None) => {}
        }
    }
}

fn entries_named(condition: &ConditionDocument, known: &Known, wrong: &mut Vec<String>) {
    match condition {
        ConditionDocument::ApplicationIn(listed) => {
            for one in listed {
                if !Uuid::parse_str(one).is_ok_and(|id| known.applications.contains(&id)) {
                    wrong.push(format!("the tenant has no application `{one}`"));
                }
            }
        }
        ConditionDocument::MemberOf(listed) => {
            for one in listed {
                if !Uuid::parse_str(one).is_ok_and(|id| known.groups.contains(&id)) {
                    wrong.push(format!("the tenant has no group `{one}`"));
                }
            }
        }
        ConditionDocument::AddressIn(listed) => {
            for one in listed {
                if crate::domain::flow::AddressRange::parse(one).is_none() {
                    wrong.push(format!(
                        "`{one}` is not a range of addresses written as CIDR"
                    ));
                }
            }
        }
        ConditionDocument::All(each) | ConditionDocument::Any(each) => {
            each.iter().for_each(|one| entries_named(one, known, wrong));
        }
        ConditionDocument::Not(inner) => entries_named(inner, known, wrong),
        ConditionDocument::Fact(_) => {}
    }
}

/// `never_performed` and `always_performed`: whether a condition can hold
/// and whether it can fail, every fact taken as free but for what the
/// flow itself settles.
fn reachability(
    document: &FlowDocument,
    flow: &AuthFlow,
    catalog: &Catalog,
    problems: &mut Vec<Problem>,
) {
    let settled = Settled::of(flow, catalog);
    for step in &document.steps {
        let (RequirementWord::Conditional, Some(written)) = (step.requirement, &step.condition)
        else {
            continue;
        };
        let condition = written.to_condition();
        if condition.facts() > MOST_FACTS || condition.depth() > DEEPEST_CONDITION {
            continue;
        }
        match settled.outcomes(&condition) {
            (false, _) => problems.push(Problem::error(
                "never_performed",
                Some(step.key()),
                format!(
                    "no sign-in can reach the step `{}`: its condition never holds",
                    step.key()
                ),
            )),
            (true, false) => problems.push(Problem::warning(
                "always_performed",
                Some(step.key()),
                format!(
                    "the condition of the step `{}` always holds: the step might as well be optional",
                    step.key()
                ),
            )),
            (true, true) => {}
        }
    }
}

/// What a flow settles about the facts of assurance: `multi_factor_not_
/// reached` is false when the required steps and every alternative are
/// multi-factor by themselves, and the three facts of assurance are false
/// when they are all phishing-resistant.
struct Settled {
    multi_factor: bool,
    phishing_resistant: bool,
}

impl Settled {
    fn of(flow: &AuthFlow, catalog: &Catalog) -> Self {
        let reached = |kinds: Vec<&str>| -> Option<Assurance> {
            let mut factors = BTreeSet::new();
            let mut resists = false;
            for kind in kinds {
                if let Some(known) = catalog.traits(kind) {
                    factors.extend(known.traits.factor);
                    factors.extend(known.traits.second_factor);
                    resists |= known.resists_phishing;
                }
            }
            assurance_of(&factors).map(|reached| {
                if reached == Assurance::MultiFactor && resists {
                    Assurance::PhishingResistant
                } else {
                    reached
                }
            })
        };
        let required = reached(
            flow.steps
                .iter()
                .take(flow.required_steps())
                .flat_map(FlowStep::kinds)
                .collect(),
        );
        let alternatives: Vec<Option<Assurance>> = flow
            .alternatives
            .iter()
            .map(|alternative| reached(vec![alternative.authenticator.as_str()]))
            .collect();
        let all_at_least = |level: Assurance| {
            required >= Some(level) && alternatives.iter().all(|one| *one >= Some(level))
        };
        Self {
            multi_factor: all_at_least(Assurance::MultiFactor),
            phishing_resistant: all_at_least(Assurance::PhishingResistant),
        }
    }

    /// Whether the condition can hold, and whether it can fail.
    fn outcomes(&self, condition: &Condition) -> (bool, bool) {
        let mut atoms: Vec<&Condition> = Vec::new();
        collect_atoms(condition, &mut atoms);
        let mut can_hold = false;
        let mut can_fail = false;
        for assignment in 0_u32..(1 << atoms.len()) {
            let value = |atom: &Condition| -> bool {
                let index = atoms
                    .iter()
                    .position(|known| *known == atom)
                    .unwrap_or_default();
                let free = assignment & (1 << index) != 0;
                match atom {
                    _ if atom.is_about_assurance() && self.phishing_resistant => false,
                    Condition::MultiFactorNotReached if self.multi_factor => false,
                    _ => free,
                }
            };
            if evaluate(condition, &value) {
                can_hold = true;
            } else {
                can_fail = true;
            }
            if can_hold && can_fail {
                break;
            }
        }
        (can_hold, can_fail)
    }
}

fn collect_atoms<'a>(condition: &'a Condition, atoms: &mut Vec<&'a Condition>) {
    match condition {
        Condition::All(each) | Condition::Any(each) => {
            each.iter().for_each(|one| collect_atoms(one, atoms));
        }
        Condition::Not(inner) => collect_atoms(inner, atoms),
        atom => {
            if !atoms.contains(&atom) {
                atoms.push(atom);
            }
        }
    }
}

/// The value of a condition, given the value of each of its facts.
pub(crate) fn evaluate(condition: &Condition, value: &dyn Fn(&Condition) -> bool) -> bool {
    match condition {
        Condition::All(each) => each.iter().all(|one| evaluate(one, value)),
        Condition::Any(each) => each.iter().any(|one| evaluate(one, value)),
        Condition::Not(inner) => !evaluate(inner, value),
        atom => value(atom),
    }
}

#[cfg(test)]
mod tests {
    use super::{Availability, Catalog, CatalogKind, KNOWN_KINDS, Known, Problem, check};
    use crate::domain::flow_document::FlowDocument;
    use serde_json::{Value, json};
    use uuid::Uuid;

    /// Every kind Hodor knows, offered but for those given, which the
    /// tenant has off.
    fn catalog(turned_off: &[&str]) -> Catalog {
        Catalog {
            kinds: KNOWN_KINDS
                .iter()
                .map(|(kind, traits)| CatalogKind {
                    kind: (*kind).to_owned(),
                    traits: *traits,
                    availability: if turned_off.contains(kind) {
                        Availability::TurnedOff
                    } else {
                        Availability::Offered
                    },
                })
                .collect(),
        }
    }

    /// A flow with a password, then `third` and the alternatives given.
    fn document(third: &Value, alternatives: &Value) -> FlowDocument {
        FlowDocument::from_value(json!({
            "minimum_assurance": "single_factor",
            "steps": [
                { "authenticator": "identifier", "requirement": "required" },
                { "authenticator": "password", "requirement": "required" },
                third,
            ],
            "alternatives": alternatives,
        }))
        .expect("in shape")
    }

    fn codes_of(problems: &[Problem]) -> Vec<(&'static str, Option<String>)> {
        problems
            .iter()
            .map(|problem| (problem.code, problem.step.clone()))
            .collect()
    }

    fn errors(document: &FlowDocument, catalog: &Catalog, known: &Known) -> Vec<&'static str> {
        check(document, catalog, known)
            .iter()
            .filter(|problem| problem.is_error())
            .map(|problem| problem.code)
            .collect()
    }

    fn passkey_and_codes() -> Value {
        json!([
            { "authenticator": "passkey" },
            { "authenticator": "email_code" },
            { "authenticator": "email_link" },
        ])
    }

    #[test]
    fn a_choice_of_second_factors_offered_by_the_tenant_breaks_no_rule() {
        let document = document(
            &json!({ "key": "second_factor", "choice": ["webauthn", "totp"],
                     "requirement": "conditional",
                     "condition": { "fact": "stronger_assurance_needed" },
                     "substitutes": ["recovery_code"] }),
            &passkey_and_codes(),
        );
        assert_eq!(
            codes_of(&check(&document, &catalog(&[]), &Known::default())),
            []
        );
    }

    #[test]
    fn a_choice_is_never_required_has_two_to_five_options_each_a_second_factor_and_a_key_of_its_own()
     {
        let catalog = catalog(&[]);
        let known = Known::default();
        for (third, why) in [
            (
                json!({ "key": "second_factor", "choice": ["webauthn", "totp"],
                        "requirement": "required" }),
                "required",
            ),
            (
                json!({ "key": "second_factor", "choice": ["webauthn"],
                        "requirement": "optional" }),
                "one option",
            ),
            (
                json!({ "key": "second_factor",
                        "choice": ["webauthn", "totp", "hotp", "text_message", "recovery_code", "enrollment"],
                        "requirement": "optional" }),
                "six options",
            ),
            (
                json!({ "key": "second_factor", "choice": ["webauthn", "enrollment"],
                        "requirement": "optional" }),
                "enrollment as an option",
            ),
            (
                json!({ "key": "Second Factor", "choice": ["webauthn", "totp"],
                        "requirement": "optional" }),
                "a key not written as one",
            ),
            (
                json!({ "key": "totp_choice_named_after_nothing_and_far_too_long", "choice": ["webauthn", "totp"],
                        "requirement": "optional" }),
                "a key too long",
            ),
            (
                json!({ "key": "webauthn", "choice": ["hotp", "totp"],
                        "requirement": "optional" }),
                "a kind as key",
            ),
        ] {
            let document = document(&third, &passkey_and_codes());
            assert!(
                errors(&document, &catalog, &known).contains(&"choice_invalid"),
                "{why}"
            );
        }
    }

    #[test]
    fn a_code_of_a_token_and_a_code_by_text_message_are_options_and_off_while_the_tenant_has_them_off()
     {
        let document = document(
            &json!({ "key": "second_factor", "choice": ["webauthn", "hotp", "text_message"],
                     "requirement": "conditional",
                     "condition": { "fact": "multi_factor_not_reached" } }),
            &json!([
                { "authenticator": "passkey" },
                { "authenticator": "email_code" },
                { "authenticator": "email_link" },
                { "authenticator": "text_message_code" },
            ]),
        );
        assert_eq!(
            codes_of(&check(&document, &catalog(&[]), &Known::default())),
            []
        );
        let codes = codes_of(&check(
            &document,
            &catalog(&["text_message", "text_message_code"]),
            &Known::default(),
        ));
        assert_eq!(
            codes,
            [
                ("not_offered", Some("second_factor".to_owned())),
                ("not_offered", Some("text_message_code".to_owned())),
            ]
        );
    }

    #[test]
    fn an_authenticator_named_twice_is_a_duplicate_wherever_it_is_named() {
        let catalog = catalog(&[]);
        let document = document(
            &json!({ "key": "second_factor", "choice": ["password", "totp"],
                     "requirement": "optional" }),
            &passkey_and_codes(),
        );
        let problems = check(&document, &catalog, &Known::default());
        assert!(
            codes_of(&problems)
                .contains(&("duplicate_authenticator", Some("second_factor".to_owned()))),
            "{problems:?}"
        );
    }

    #[test]
    fn a_kind_the_tenant_has_off_is_not_offered_and_one_it_has_on_but_leaves_out_is_a_warning() {
        let document = document(
            &json!({ "authenticator": "totp", "requirement": "optional" }),
            &json!([{ "authenticator": "passkey" }, { "authenticator": "email_code" }]),
        );
        let problems = check(&document, &catalog(&["totp"]), &Known::default());
        let codes = codes_of(&problems);
        assert!(codes.contains(&("not_offered", Some("totp".to_owned()))));
        let warning = problems
            .iter()
            .find(|problem| problem.code == "method_not_in_flow")
            .expect("the method left out");
        assert!(!warning.is_error());
        assert!(warning.message.contains("email_link"));
    }

    #[test]
    fn a_condition_names_only_what_the_tenant_has_and_belongs_to_a_conditional_step() {
        let catalog = catalog(&[]);
        let application = Uuid::now_v7();
        let group = Uuid::now_v7();
        let known = Known {
            applications: [application].into(),
            groups: [group].into(),
        };
        let fine = document(
            &json!({ "authenticator": "totp", "requirement": "conditional",
                     "condition": { "any": [
                        { "application_in": [application.to_string()] },
                        { "member_of": [group.to_string()] },
                        { "address_in": ["203.0.113.0/24"] } ] } }),
            &passkey_and_codes(),
        );
        assert_eq!(errors(&fine, &catalog, &known), Vec::<&str>::new());
        for third in [
            json!({ "authenticator": "totp", "requirement": "conditional" }),
            json!({ "authenticator": "totp", "requirement": "optional",
                    "condition": { "fact": "step_up" } }),
            json!({ "authenticator": "totp", "requirement": "conditional",
                    "condition": { "application_in": [Uuid::now_v7().to_string()] } }),
            json!({ "authenticator": "totp", "requirement": "conditional",
                    "condition": { "member_of": ["not a group"] } }),
            json!({ "authenticator": "totp", "requirement": "conditional",
                    "condition": { "address_in": ["203.0.113.0/33"] } }),
        ] {
            let document = document(&third, &passkey_and_codes());
            assert!(
                errors(&document, &catalog, &known).contains(&"condition_invalid"),
                "{third}"
            );
        }
    }

    #[test]
    fn a_condition_that_never_holds_is_an_error_and_one_that_always_holds_a_warning() {
        let catalog = catalog(&[]);
        let never = document(
            &json!({ "authenticator": "totp", "requirement": "conditional",
                     "condition": { "all": [ { "fact": "step_up" },
                                             { "not": { "fact": "step_up" } } ] } }),
            &passkey_and_codes(),
        );
        assert!(errors(&never, &catalog, &Known::default()).contains(&"never_performed"));
        let always = document(
            &json!({ "authenticator": "totp", "requirement": "conditional",
                     "condition": { "any": [ { "fact": "step_up" },
                                             { "not": { "fact": "step_up" } } ] } }),
            &passkey_and_codes(),
        );
        let problems = check(&always, &catalog, &Known::default());
        let warning = problems
            .iter()
            .find(|problem| problem.code == "always_performed")
            .expect("always");
        assert!(!warning.is_error());
    }

    #[test]
    fn a_version_past_its_limits_is_too_large() {
        let catalog = catalog(&[]);
        let known = Known::default();
        let mut long = document(
            &json!({ "authenticator": "totp", "requirement": "optional" }),
            &passkey_and_codes(),
        );
        long.description = "x".repeat(501);
        assert!(errors(&long, &catalog, &known).contains(&"too_large"));
        let deep = document(
            &json!({ "authenticator": "totp", "requirement": "conditional",
                     "condition": { "not": { "all": [ { "any": [ { "not": { "fact": "step_up" } } ] } ] } } }),
            &passkey_and_codes(),
        );
        assert!(errors(&deep, &catalog, &known).contains(&"too_large"));
        let many: Vec<String> = (0..21).map(|n| format!("10.0.{n}.0/24")).collect();
        let listed = document(
            &json!({ "authenticator": "totp", "requirement": "conditional",
                     "condition": { "address_in": many } }),
            &passkey_and_codes(),
        );
        assert!(errors(&listed, &catalog, &known).contains(&"too_large"));
        let substitutes = document(
            &json!({ "authenticator": "totp", "requirement": "optional",
                     "substitutes": ["recovery_code", "hotp", "text_message", "webauthn"] }),
            &passkey_and_codes(),
        );
        assert!(errors(&substitutes, &catalog, &known).contains(&"too_large"));
    }

    #[test]
    fn every_problem_is_told_at_once_not_the_first_only() {
        let document = document(
            &json!({ "key": "second_factor", "choice": ["password"],
                     "requirement": "required",
                     "condition": { "fact": "step_up" } }),
            &json!([{ "authenticator": "passkey" }]),
        );
        let errors = errors(&document, &catalog(&["passkey"]), &Known::default());
        for code in [
            "choice_invalid",
            "duplicate_authenticator",
            "not_offered",
            "condition_invalid",
        ] {
            assert!(errors.contains(&code), "{code}: {errors:?}");
        }
    }
}
