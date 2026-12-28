//! The document of a version of a tenant's flow: what the administration
//! interface, the console and `hodor-cli flow` read and write.
//!
//! Specified in `docs/architecture/contexts/authentication.md`, "Editing a
//! tenant's flow", and Decision 0135. The shape is checked when a document
//! is read, so that a member missing or unknown, or a word that is not one
//! of the words, never reaches storage; every other rule is a problem of
//! the version's report, so that a draft with errors is still kept.

use crate::domain::flow::{AddressRange, AuthFlow, Condition, FlowStep, Requirement, TENANT};
use hodor_kernel::DomainError;
use hodor_session::api::Assurance;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The largest document, written as JSON: 32 kibibytes.
pub const LARGEST_DOCUMENT: usize = 32 * 1024;

/// The document of a version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDocument {
    /// What the version is for.
    #[serde(default)]
    pub description: String,
    /// What every sign-in must reach.
    pub minimum_assurance: AssuranceWord,
    /// The steps, in order.
    pub steps: Vec<StepDocument>,
    /// The alternatives, in order.
    #[serde(default)]
    pub alternatives: Vec<AlternativeDocument>,
}

/// `minimum_assurance` as a document writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceWord {
    /// One factor.
    SingleFactor,
    /// Two kinds of factor.
    MultiFactor,
    /// Two kinds of factor, one of which resists phishing.
    PhishingResistant,
}

impl From<AssuranceWord> for Assurance {
    fn from(word: AssuranceWord) -> Self {
        match word {
            AssuranceWord::SingleFactor => Self::SingleFactor,
            AssuranceWord::MultiFactor => Self::MultiFactor,
            AssuranceWord::PhishingResistant => Self::PhishingResistant,
        }
    }
}

impl From<Assurance> for AssuranceWord {
    fn from(assurance: Assurance) -> Self {
        match assurance {
            Assurance::SingleFactor => Self::SingleFactor,
            Assurance::MultiFactor => Self::MultiFactor,
            Assurance::PhishingResistant => Self::PhishingResistant,
        }
    }
}

/// `requirement` as a document writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementWord {
    /// Performed in every sign-in.
    Required,
    /// Performed when the person has the means for it.
    Optional,
    /// Performed when its condition holds and the person has the means.
    Conditional,
}

/// A step as a document writes it: an authenticator, which is also its
/// key, or a choice under a key the tenant gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDocument {
    /// The kind of authenticator; absent for a choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticator: Option<String>,
    /// The key of a choice; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The options of a choice; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<Vec<String>>,
    /// How the step is required.
    pub requirement: RequirementWord,
    /// The condition of a conditional step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<ConditionDocument>,
    /// The substitutes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub substitutes: Vec<String>,
}

impl StepDocument {
    /// The key the step is known by: its authenticator, or the key of a
    /// choice.
    #[must_use]
    pub fn key(&self) -> &str {
        self.key
            .as_deref()
            .or(self.authenticator.as_deref())
            .unwrap_or_default()
    }

    /// The kinds the step names: its authenticator, or the options of a
    /// choice.
    #[must_use]
    pub fn kinds(&self) -> Vec<&str> {
        match (&self.authenticator, &self.choice) {
            (Some(authenticator), _) => vec![authenticator.as_str()],
            (None, Some(options)) => options.iter().map(String::as_str).collect(),
            (None, None) => Vec::new(),
        }
    }
}

/// An alternative as a document writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeDocument {
    /// The kind of authenticator, which is also its key.
    pub authenticator: String,
}

/// A condition as a document writes it: an object of one member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConditionDocument {
    /// A fact without a value, by name.
    Fact(String),
    /// Application identifiers.
    ApplicationIn(Vec<String>),
    /// Ranges of addresses written as CIDR.
    AddressIn(Vec<String>),
    /// Group identifiers.
    MemberOf(Vec<String>),
    /// Every condition listed holds.
    All(Vec<ConditionDocument>),
    /// At least one condition listed holds.
    Any(Vec<ConditionDocument>),
    /// The condition does not hold.
    Not(Box<ConditionDocument>),
}

impl ConditionDocument {
    /// Every fact named, in order, whether it is one or not.
    fn facts<'a>(&'a self, into: &mut Vec<&'a str>) {
        match self {
            Self::Fact(name) => into.push(name),
            Self::All(each) | Self::Any(each) => each.iter().for_each(|one| one.facts(into)),
            Self::Not(inner) => inner.facts(into),
            Self::ApplicationIn(_) | Self::AddressIn(_) | Self::MemberOf(_) => {}
        }
    }

    /// The condition the engine evaluates. Entries that name nothing, an
    /// application or a group that is not an identifier or a range that is
    /// not CIDR, are left out; the report says so.
    #[must_use]
    pub fn to_condition(&self) -> Condition {
        let uuids = |written: &[String]| -> Vec<Uuid> {
            written
                .iter()
                .filter_map(|one| Uuid::parse_str(one).ok())
                .collect()
        };
        match self {
            Self::Fact(name) => Condition::fact(name).unwrap_or(Condition::Any(Vec::new())),
            Self::ApplicationIn(written) => Condition::ApplicationIn(uuids(written)),
            Self::MemberOf(written) => Condition::MemberOf(uuids(written)),
            Self::AddressIn(written) => Condition::AddressIn(
                written
                    .iter()
                    .filter_map(|one| AddressRange::parse(one))
                    .collect(),
            ),
            Self::All(each) => Condition::All(each.iter().map(Self::to_condition).collect()),
            Self::Any(each) => Condition::Any(each.iter().map(Self::to_condition).collect()),
            Self::Not(inner) => Condition::Not(Box::new(inner.to_condition())),
        }
    }

    /// The condition as a document writes it.
    #[must_use]
    pub fn of(condition: &Condition) -> Self {
        let written = |ids: &[Uuid]| ids.iter().map(Uuid::to_string).collect();
        match condition {
            Condition::ApplicationIn(ids) => Self::ApplicationIn(written(ids)),
            Condition::MemberOf(ids) => Self::MemberOf(written(ids)),
            Condition::AddressIn(ranges) => {
                Self::AddressIn(ranges.iter().map(ToString::to_string).collect())
            }
            Condition::All(each) => Self::All(each.iter().map(Self::of).collect()),
            Condition::Any(each) => Self::Any(each.iter().map(Self::of).collect()),
            Condition::Not(inner) => Self::Not(Box::new(Self::of(inner))),
            fact => Self::Fact(fact.fact_name().unwrap_or_default().to_owned()),
        }
    }
}

fn shape(reason: impl Into<String>) -> DomainError {
    DomainError::invalid("request.body_invalid", reason.into())
}

impl FlowDocument {
    /// Reads a document from JSON, holding it to its shape: every member
    /// known, the required ones present, each word one of the words, each
    /// step either an authenticator or a choice with its key, and each fact
    /// one of the facts.
    ///
    /// # Errors
    ///
    /// `Invalid` with `request.body_invalid`, naming what is wrong.
    pub fn from_value(value: serde_json::Value) -> Result<Self, DomainError> {
        let document: Self = serde_json::from_value(value).map_err(|error| {
            shape(format!(
                "the document of a flow is not well formed: {error}"
            ))
        })?;
        document.check_shape()?;
        Ok(document)
    }

    fn check_shape(&self) -> Result<(), DomainError> {
        for (index, step) in self.steps.iter().enumerate() {
            match (&step.authenticator, &step.key, &step.choice) {
                (Some(_), None, None) | (None, Some(_), Some(_)) => {}
                _ => {
                    return Err(shape(format!(
                        "the step at position {} names either an `authenticator`, or a `key` and \
                         its `choice`",
                        index + 1
                    )));
                }
            }
            let mut facts = Vec::new();
            if let Some(condition) = &step.condition {
                condition.facts(&mut facts);
            }
            if let Some(unknown) = facts.iter().find(|fact| Condition::fact(fact).is_none()) {
                return Err(shape(format!(
                    "`{unknown}` is not a fact; the facts are {}",
                    Condition::FACTS.join(", ")
                )));
            }
        }
        Ok(())
    }

    /// The document written as JSON in a fixed order: what its digest is
    /// made from and what its size is measured on.
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// The flow the engine runs for this document, as the version of this
    /// number. A document with errors is read as well as it can be, so
    /// that a draft can be simulated as it is: a conditional step without a
    /// condition is never performed, and a condition on another step is
    /// left out.
    #[must_use]
    pub fn to_flow(&self, number: u32) -> AuthFlow {
        let steps = self
            .steps
            .iter()
            .map(|step| {
                let requirement = match step.requirement {
                    RequirementWord::Required => Requirement::Required,
                    RequirementWord::Optional => Requirement::Optional,
                    RequirementWord::Conditional => Requirement::Conditional(
                        step.condition
                            .as_ref()
                            .map_or(Condition::Any(Vec::new()), ConditionDocument::to_condition),
                    ),
                };
                FlowStep {
                    key: step.key().to_owned(),
                    authenticator: step.authenticator.clone().unwrap_or_default(),
                    requirement,
                    substitutes: step.substitutes.clone(),
                    options: step.choice.clone().unwrap_or_default(),
                }
            })
            .collect();
        let alternatives = self
            .alternatives
            .iter()
            .map(|alternative| FlowStep::of(&alternative.authenticator, Requirement::Required))
            .collect();
        AuthFlow {
            name: TENANT.to_owned(),
            version: number,
            steps,
            alternatives,
            minimum_assurance: self.minimum_assurance.into(),
        }
    }

    /// The document of a flow, such as the built-in one.
    #[must_use]
    pub fn of(flow: &AuthFlow, description: &str) -> Self {
        let steps = flow
            .steps
            .iter()
            .map(|step| {
                let (requirement, condition) = match &step.requirement {
                    Requirement::Required => (RequirementWord::Required, None),
                    Requirement::Optional => (RequirementWord::Optional, None),
                    Requirement::Conditional(condition) => (
                        RequirementWord::Conditional,
                        Some(ConditionDocument::of(condition)),
                    ),
                };
                StepDocument {
                    authenticator: (!step.is_choice()).then(|| step.authenticator.clone()),
                    key: step.is_choice().then(|| step.key.clone()),
                    choice: step.is_choice().then(|| step.options.clone()),
                    requirement,
                    condition,
                    substitutes: step.substitutes.clone(),
                }
            })
            .collect();
        Self {
            description: description.to_owned(),
            minimum_assurance: flow.minimum_assurance.into(),
            steps,
            alternatives: flow
                .alternatives
                .iter()
                .map(|alternative| AlternativeDocument {
                    authenticator: alternative.authenticator.clone(),
                })
                .collect(),
        }
    }

    /// Every application and group the document's conditions name, as
    /// identifiers, those that are not identifiers left out.
    #[must_use]
    pub fn named(&self) -> (Vec<Uuid>, Vec<Uuid>) {
        fn walk(
            condition: &ConditionDocument,
            applications: &mut Vec<Uuid>,
            groups: &mut Vec<Uuid>,
        ) {
            match condition {
                ConditionDocument::ApplicationIn(written) => {
                    applications.extend(written.iter().filter_map(|one| Uuid::parse_str(one).ok()))
                }
                ConditionDocument::MemberOf(written) => {
                    groups.extend(written.iter().filter_map(|one| Uuid::parse_str(one).ok()));
                }
                ConditionDocument::All(each) | ConditionDocument::Any(each) => {
                    each.iter().for_each(|one| walk(one, applications, groups));
                }
                ConditionDocument::Not(inner) => walk(inner, applications, groups),
                ConditionDocument::Fact(_) | ConditionDocument::AddressIn(_) => {}
            }
        }
        let (mut applications, mut groups) = (Vec::new(), Vec::new());
        for step in &self.steps {
            if let Some(condition) = &step.condition {
                walk(condition, &mut applications, &mut groups);
            }
        }
        applications.sort_unstable();
        applications.dedup();
        groups.sort_unstable();
        groups.dedup();
        (applications, groups)
    }
}

#[cfg(test)]
mod tests {
    use super::{ConditionDocument, FlowDocument};
    use crate::domain::flow::{Condition, Requirement};
    use serde_json::json;

    fn example() -> serde_json::Value {
        json!({
          "description": "A second factor outside the office, and a choice of it",
          "minimum_assurance": "single_factor",
          "steps": [
            { "authenticator": "identifier", "requirement": "required" },
            { "authenticator": "password", "requirement": "required" },
            { "key": "second_factor", "choice": ["webauthn", "totp"],
              "requirement": "conditional",
              "condition": { "all": [ { "fact": "stronger_assurance_needed" },
                                      { "not": { "address_in": ["203.0.113.0/24"] } } ] },
              "substitutes": ["recovery_code"] },
            { "authenticator": "enrollment", "requirement": "conditional",
              "condition": { "fact": "assurance_not_reached" } }
          ],
          "alternatives": [ { "authenticator": "passkey" }, { "authenticator": "email_code" } ]
        })
    }

    #[test]
    fn the_example_of_the_specification_reads_and_runs_as_written() {
        let document = FlowDocument::from_value(example()).expect("the example");
        let flow = document.to_flow(5);
        assert_eq!(flow.name, "tenant");
        assert_eq!(flow.version, 5);
        let keys: Vec<&str> = flow.steps.iter().map(|step| step.key.as_str()).collect();
        assert_eq!(
            keys,
            ["identifier", "password", "second_factor", "enrollment"]
        );
        assert_eq!(flow.steps[2].options, ["webauthn", "totp"]);
        assert!(flow.steps[2].authenticator.is_empty());
        let Requirement::Conditional(Condition::All(parts)) = &flow.steps[2].requirement else {
            panic!("a combined condition");
        };
        assert_eq!(parts[0], Condition::StrongerAssuranceNeeded);
        assert_eq!(flow.alternatives[1].key, "email_code");
        assert_eq!(FlowDocument::of(&flow, &document.description), document);
    }

    #[test]
    fn a_document_out_of_shape_is_refused_naming_what_is_wrong() {
        let cases = [
            json!({ "minimum_assurance": "single_factor" }),
            json!({ "minimum_assurance": "two", "steps": [] }),
            json!({ "minimum_assurance": "single_factor", "steps": [], "extra": 1 }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "authenticator": "password", "requirement": "always" } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "requirement": "required" } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "authenticator": "totp", "key": "x", "requirement": "optional" } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "key": "x", "requirement": "optional" } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "authenticator": "totp", "requirement": "conditional",
                                 "condition": { "fact": "it_rains" } } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "authenticator": "totp", "requirement": "conditional",
                                 "condition": { "weather": ["rain"] } } ] }),
            json!({ "minimum_assurance": "single_factor",
                    "steps": [ { "authenticator": "totp", "requirement": "conditional",
                                 "condition": { "fact": "step_up", "step_up": true } } ] }),
        ];
        for case in cases {
            let error = FlowDocument::from_value(case.clone()).expect_err("out of shape");
            assert_eq!(error.code(), "request.body_invalid", "{case}");
        }
    }

    #[test]
    fn the_canonical_form_does_not_depend_on_the_order_members_were_written() {
        let one = FlowDocument::from_value(json!({
            "steps": [ { "requirement": "required", "authenticator": "identifier" } ],
            "minimum_assurance": "single_factor"
        }))
        .expect("one");
        let two = FlowDocument::from_value(json!({
            "minimum_assurance": "single_factor",
            "steps": [ { "authenticator": "identifier", "requirement": "required" } ]
        }))
        .expect("two");
        assert_eq!(one.canonical(), two.canonical());
    }

    #[test]
    fn entries_that_name_nothing_are_left_out_of_what_runs() {
        let written = ConditionDocument::Any(vec![
            ConditionDocument::AddressIn(vec!["office".to_owned(), "10.0.0.0/8".to_owned()]),
            ConditionDocument::MemberOf(vec!["admins".to_owned()]),
        ]);
        let Condition::Any(parts) = written.to_condition() else {
            panic!("any");
        };
        assert!(matches!(&parts[0], Condition::AddressIn(ranges) if ranges.len() == 1));
        assert!(matches!(&parts[1], Condition::MemberOf(groups) if groups.is_empty()));
    }
}
