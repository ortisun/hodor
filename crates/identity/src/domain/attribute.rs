//! A tenant's custom attributes: the schema of typed, bounded definitions
//! it gives its people, and the rules a person's values are checked by.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "Custom
//! attributes", and Decision 0113. A refusal names the attribute and never
//! a value, which is personal data.

use hodor_kernel::list::{FieldKind, FieldValue, Filter, ListField, ListShape};
use hodor_kernel::{DomainError, Timestamp};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{Date, Month};

/// The most attributes a tenant defines.
pub const MAX_ATTRIBUTES: usize = 50;
/// The longest text any attribute holds, in characters.
pub const LONGEST_TEXT_ATTRIBUTE: u16 = 200;
/// The most allowed values of a text.
pub const MAX_ALLOWED_VALUES: usize = 50;
/// The largest integer every JSON reader holds exactly: 2^53 − 1.
pub const LARGEST_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
/// The largest value of any attribute as JSON writes it: a text of 200
/// characters, four bytes each, and its two quotes.
pub const LARGEST_ATTRIBUTE_VALUE: usize = 4 * LONGEST_TEXT_ATTRIBUTE as usize + 2;
/// The longest name of an attribute.
pub const LONGEST_ATTRIBUTE_NAME: usize = 64;
/// The longest display name of an attribute.
pub const LONGEST_ATTRIBUTE_DISPLAY_NAME: usize = 100;
/// What Hodor resolves of a subject itself, which no attribute may be
/// named.
pub const RESERVED_ATTRIBUTE_NAMES: [&str; 4] = ["status", "kind", "groups", "organizations"];
/// The attributes of SCIM's enterprise extension a definition may name.
pub const SCIM_ATTRIBUTES: [&str; 5] = [
    "employeeNumber",
    "costCenter",
    "organization",
    "division",
    "department",
];

/// A person's values: from the name of each attribute they have a value of
/// to that value, as JSON writes it. Every value was checked against its
/// definition when it was set.
pub type AttributeValues = BTreeMap<String, Value>;

/// Whether `name` follows the rule of an attribute's name: a lowercase
/// letter, then lowercase letters, digits and `_`, at most 64 characters.
#[must_use]
pub fn is_attribute_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=LONGEST_ATTRIBUTE_NAME).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// Who may change an attribute's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Editor {
    /// The person, on the account page, and administrators.
    Person,
    /// Administrators only.
    Administrators,
}

impl Editor {
    /// Every editor, as a filter takes them.
    pub const NAMES: &'static [&'static str] = &["person", "administrators"];

    /// How the interfaces and storage write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Administrators => "administrators",
        }
    }

    /// Reads an editor.
    ///
    /// # Errors
    ///
    /// `identity.attribute_definition_invalid` for anything else.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "person" => Ok(Self::Person),
            "administrators" => Ok(Self::Administrators),
            _ => Err(definition_invalid(
                "editable_by is person or administrators",
            )),
        }
    }
}

/// The type of an attribute, with its bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeType {
    /// Text of at most `max_length` characters, one of `allowed_values`
    /// when there are some.
    Text {
        /// 1 to 200.
        max_length: u16,
        /// The only values it takes, when not empty.
        allowed_values: Vec<String>,
    },
    /// A whole number within the bounds given.
    Integer {
        /// The smallest it takes.
        minimum: Option<i64>,
        /// The largest it takes.
        maximum: Option<i64>,
    },
    /// `true` or `false`.
    Boolean,
    /// A day, `YYYY-MM-DD`.
    Date,
}

impl AttributeType {
    /// Every type's name, as a filter takes them.
    pub const NAMES: &'static [&'static str] = &["text", "integer", "boolean", "date"];

    /// The name of the type.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Text { .. } => "text",
            Self::Integer { .. } => "integer",
            Self::Boolean => "boolean",
            Self::Date => "date",
        }
    }

    /// A text of 200 characters at most, with no allowed values.
    #[must_use]
    pub const fn text() -> Self {
        Self::Text {
            max_length: LONGEST_TEXT_ATTRIBUTE,
            allowed_values: Vec::new(),
        }
    }

    fn checked(self) -> Result<Self, DomainError> {
        match self {
            Self::Text {
                max_length,
                allowed_values,
            } => {
                if !(1..=LONGEST_TEXT_ATTRIBUTE).contains(&max_length) {
                    return Err(definition_invalid("max_length is 1 to 200"));
                }
                if allowed_values.len() > MAX_ALLOWED_VALUES {
                    return Err(definition_invalid("allowed_values holds at most 50 texts"));
                }
                let mut seen = BTreeSet::new();
                let mut kept = Vec::with_capacity(allowed_values.len());
                for value in allowed_values {
                    let value = value.trim().to_owned();
                    let fits = !value.is_empty()
                        && value.chars().count() <= usize::from(max_length)
                        && !value.chars().any(char::is_control);
                    if !fits {
                        return Err(definition_invalid(
                            "each allowed value is a text of 1 to max_length characters without \
                             control characters",
                        ));
                    }
                    if !seen.insert(value.clone()) {
                        return Err(definition_invalid("allowed_values are all different"));
                    }
                    kept.push(value);
                }
                Ok(Self::Text {
                    max_length,
                    allowed_values: kept,
                })
            }
            Self::Integer { minimum, maximum } => {
                let safe = |bound: Option<i64>| {
                    bound.is_none_or(|bound| bound.abs() <= LARGEST_SAFE_INTEGER)
                };
                if !safe(minimum) || !safe(maximum) {
                    return Err(definition_invalid(
                        "minimum and maximum are within -9007199254740991 and 9007199254740991",
                    ));
                }
                if let (Some(minimum), Some(maximum)) = (minimum, maximum)
                    && minimum > maximum
                {
                    return Err(definition_invalid("minimum is not above maximum"));
                }
                Ok(Self::Integer { minimum, maximum })
            }
            other => Ok(other),
        }
    }

    /// Reads a value given in its type's own JSON form. `null` and an
    /// empty text are no value.
    fn value_of_json(&self, value: &Value) -> Result<Option<Value>, ()> {
        match (self, value) {
            (_, Value::Null) => Ok(None),
            (Self::Text { .. } | Self::Date, Value::String(text)) => self.value_of_text(text),
            (Self::Integer { .. }, Value::Number(number)) => {
                let number = number.as_i64().ok_or(())?;
                self.integer(number).map(Some)
            }
            (Self::Boolean, Value::Bool(flag)) => Ok(Some(Value::Bool(*flag))),
            _ => Err(()),
        }
    }

    /// Reads a value given as text, by the type. An empty text is no value.
    fn value_of_text(&self, text: &str) -> Result<Option<Value>, ()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        match self {
            Self::Text {
                max_length,
                allowed_values,
            } => {
                let fits = text.chars().count() <= usize::from(*max_length)
                    && !text.chars().any(char::is_control)
                    && (allowed_values.is_empty()
                        || allowed_values.iter().any(|allowed| allowed == text));
                if fits {
                    Ok(Some(Value::String(text.to_owned())))
                } else {
                    Err(())
                }
            }
            Self::Integer { .. } => {
                let digits = text.strip_prefix('-').unwrap_or(text);
                if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(());
                }
                let number: i64 = text.parse().map_err(|_| ())?;
                self.integer(number).map(Some)
            }
            Self::Boolean => match text.to_ascii_lowercase().as_str() {
                "true" => Ok(Some(Value::Bool(true))),
                "false" => Ok(Some(Value::Bool(false))),
                _ => Err(()),
            },
            Self::Date => {
                if is_date(text) {
                    Ok(Some(Value::String(text.to_owned())))
                } else {
                    Err(())
                }
            }
        }
    }

    fn integer(&self, number: i64) -> Result<Value, ()> {
        let Self::Integer { minimum, maximum } = self else {
            return Err(());
        };
        let within = number.abs() <= LARGEST_SAFE_INTEGER
            && minimum.is_none_or(|minimum| number >= minimum)
            && maximum.is_none_or(|maximum| number <= maximum);
        if within {
            Ok(Value::from(number))
        } else {
            Err(())
        }
    }
}

/// `YYYY-MM-DD`, a day of the calendar.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(at, byte)| at == 4 || at == 7 || byte.is_ascii_digit());
    if !shaped {
        return false;
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u16>().ok();
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let Ok(month) = Month::try_from(u8::try_from(month).unwrap_or(0)) else {
        return false;
    };
    Date::from_calendar_date(i32::from(year), month, u8::try_from(day).unwrap_or(0)).is_ok()
}

/// What an administrator decides about an attribute, all but its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeSettings {
    /// What the account page shows; the name when none.
    pub display_name: Option<String>,
    /// The type and its bounds. Never changes.
    pub kind: AttributeType,
    /// Whether a change must leave it with a value.
    pub required: bool,
    /// Who may change it.
    pub editable_by: Editor,
    /// The attribute of SCIM's enterprise extension that sets it.
    pub scim_attribute: Option<String>,
}

impl AttributeSettings {
    /// Settings of the type given, with every other field at its default.
    #[must_use]
    pub const fn of(kind: AttributeType) -> Self {
        Self {
            display_name: None,
            kind,
            required: false,
            editable_by: Editor::Administrators,
            scim_attribute: None,
        }
    }

    fn checked(mut self, name: &str) -> Result<Self, DomainError> {
        let display_name = self
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(name)
            .to_owned();
        if display_name.chars().count() > LONGEST_ATTRIBUTE_DISPLAY_NAME
            || display_name.chars().any(char::is_control)
        {
            return Err(definition_invalid(
                "display_name is 1 to 100 characters without control characters",
            ));
        }
        self.display_name = Some(display_name);
        self.kind = self.kind.checked()?;
        if let Some(scim) = &self.scim_attribute
            && !SCIM_ATTRIBUTES.contains(&scim.as_str())
        {
            return Err(definition_invalid(
                "scim_attribute is employeeNumber, costCenter, organization, division or \
                 department",
            ));
        }
        Ok(self)
    }
}

/// Everything stored about an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeDefinitionSnapshot {
    /// Its name. Never changes.
    pub name: String,
    /// What an administrator decided; `display_name` is always set.
    pub settings: AttributeSettings,
    /// When it was defined.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Timestamp,
    /// Incremented on every stored change, for optimistic locking.
    pub version: u32,
}

/// An event of the tenant's schema. It carries names, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum AttributeEvent {
    /// An attribute was added.
    Defined {
        /// Its name.
        name: String,
        /// Its type.
        #[serde(rename = "type")]
        kind: &'static str,
    },
    /// An attribute was changed.
    Changed {
        /// Its name.
        name: String,
    },
    /// An attribute was removed, with every value of it.
    Removed {
        /// Its name.
        name: String,
        /// How many people held a value.
        values_removed: u64,
    },
}

impl hodor_kernel::DomainEvent for AttributeEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::Defined { .. } => "identity.attribute_defined",
            Self::Changed { .. } => "identity.attribute_changed",
            Self::Removed { .. } => "identity.attribute_removed",
        }
    }
}

/// An attribute of the tenant's schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeDefinition {
    state: AttributeDefinitionSnapshot,
}

impl AttributeDefinition {
    /// A new attribute, its name and settings checked.
    ///
    /// # Errors
    ///
    /// `identity.attribute_definition_invalid` or
    /// `identity.attribute_name_reserved`.
    pub fn define(
        name: &str,
        settings: AttributeSettings,
        now: Timestamp,
    ) -> Result<(Self, AttributeEvent), DomainError> {
        check_name(name)?;
        let settings = settings.checked(name)?;
        let event = AttributeEvent::Defined {
            name: name.to_owned(),
            kind: settings.kind.name(),
        };
        Ok((
            Self {
                state: AttributeDefinitionSnapshot {
                    name: name.to_owned(),
                    settings,
                    created_at: now,
                    updated_at: now,
                    version: 0,
                },
            },
            event,
        ))
    }

    /// Rebuilds an attribute from what was stored.
    #[must_use]
    pub const fn from_snapshot(state: AttributeDefinitionSnapshot) -> Self {
        Self { state }
    }

    /// Everything about it.
    #[must_use]
    pub const fn snapshot(&self) -> &AttributeDefinitionSnapshot {
        &self.state
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Its settings.
    #[must_use]
    pub const fn settings(&self) -> &AttributeSettings {
        &self.state.settings
    }

    /// What the account page shows.
    #[must_use]
    pub fn display_name(&self) -> &str {
        self.state
            .settings
            .display_name
            .as_deref()
            .unwrap_or(&self.state.name)
    }

    /// Replaces its settings. The same settings change nothing.
    ///
    /// # Errors
    ///
    /// `identity.attribute_definition_invalid`, or
    /// `identity.attribute_type_fixed` for another type.
    pub fn change(
        &mut self,
        settings: AttributeSettings,
        now: Timestamp,
    ) -> Result<Option<AttributeEvent>, DomainError> {
        let settings = settings.checked(&self.state.name)?;
        if settings.kind.name() != self.state.settings.kind.name() {
            return Err(DomainError::conflict(
                "identity.attribute_type_fixed",
                format!(
                    "`{}` is of type {}, which never changes; remove it and define it again",
                    self.state.name,
                    self.state.settings.kind.name()
                ),
            ));
        }
        if settings == self.state.settings {
            return Ok(None);
        }
        self.state.settings = settings;
        self.state.updated_at = now;
        Ok(Some(AttributeEvent::Changed {
            name: self.state.name.clone(),
        }))
    }

    /// Whether a value kept under this attribute still holds by its
    /// definition.
    #[must_use]
    pub fn holds(&self, value: &Value) -> bool {
        self.state
            .settings
            .kind
            .value_of_json(value)
            .is_ok_and(|kept| kept.as_ref() == Some(value))
    }

    /// A value given in its type's own JSON form, checked.
    ///
    /// # Errors
    ///
    /// `identity.attribute_invalid`, naming the attribute.
    pub fn value_of_json(&self, value: &Value) -> Result<Option<Value>, DomainError> {
        self.state
            .settings
            .kind
            .value_of_json(value)
            .map_err(|()| value_invalid(&self.state.name))
    }

    /// A value given as text, read by the type and checked.
    ///
    /// # Errors
    ///
    /// `identity.attribute_invalid`, naming the attribute.
    pub fn value_of_text(&self, text: &str) -> Result<Option<Value>, DomainError> {
        self.state
            .settings
            .kind
            .value_of_text(text)
            .map_err(|()| value_invalid(&self.state.name))
    }

    /// A value given by an identity provider: text read by the type, any
    /// other JSON value in its own form.
    fn value_of_provider(&self, value: &Value) -> Result<Option<Value>, DomainError> {
        match value {
            Value::String(text) => self.value_of_text(text),
            Value::Array(_) | Value::Object(_) => Err(value_invalid(&self.state.name)),
            other => self.value_of_json(other),
        }
    }

    fn may_be_edited_by_person(&self) -> bool {
        self.state.settings.editable_by == Editor::Person
    }
}

fn check_name(name: &str) -> Result<(), DomainError> {
    if !is_attribute_name(name) {
        return Err(definition_invalid(
            "a name is a lowercase letter, then lowercase letters, digits and _, at most 64 \
             characters",
        ));
    }
    if RESERVED_ATTRIBUTE_NAMES.contains(&name) {
        return Err(DomainError::invalid(
            "identity.attribute_name_reserved",
            format!("`{name}` is what Hodor resolves of a subject itself, and cannot be defined"),
        ));
    }
    Ok(())
}

fn definition_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("identity.attribute_definition_invalid", message)
}

fn value_invalid(name: &str) -> DomainError {
    DomainError::invalid(
        "identity.attribute_invalid",
        format!("{name} holds a value its attribute does not take"),
    )
    .with_detail(name)
}

fn unknown(name: &str) -> DomainError {
    // A name given that is not a name is not repeated back.
    if is_attribute_name(name) {
        DomainError::invalid(
            "identity.attribute_unknown",
            format!("{name} is not an attribute of the tenant"),
        )
        .with_detail(name)
    } else {
        DomainError::invalid(
            "identity.attribute_unknown",
            "an attribute is named that the tenant does not have",
        )
    }
}

fn required(name: &str) -> DomainError {
    DomainError::invalid("identity.attribute_required", format!("{name} is required"))
        .with_detail(name)
}

fn not_editable(name: &str) -> DomainError {
    DomainError::invalid(
        "identity.attribute_not_editable",
        format!("{name} is changed by administrators only"),
    )
    .with_detail(name)
}

/// The tenant's schema: every attribute it defines, in the order they were
/// defined.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttributeSchema {
    definitions: Vec<AttributeDefinition>,
}

impl AttributeSchema {
    /// The schema of these attributes, put in the order they were defined.
    #[must_use]
    pub fn new(mut definitions: Vec<AttributeDefinition>) -> Self {
        definitions.sort_by(|one, other| {
            (one.state.created_at, &one.state.name)
                .cmp(&(other.state.created_at, &other.state.name))
        });
        Self { definitions }
    }

    /// Every attribute, in the order they were defined.
    #[must_use]
    pub fn definitions(&self) -> &[AttributeDefinition] {
        &self.definitions
    }

    /// The attribute of that name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&AttributeDefinition> {
        self.definitions
            .iter()
            .find(|definition| definition.name() == name)
    }

    /// The attribute that names this attribute of SCIM's enterprise
    /// extension.
    #[must_use]
    pub fn by_scim_attribute(&self, scim: &str) -> Option<&AttributeDefinition> {
        self.definitions
            .iter()
            .find(|definition| definition.state.settings.scim_attribute.as_deref() == Some(scim))
    }

    /// Checks that a new or changed attribute fits with the others: at most
    /// 50, and a SCIM attribute named once.
    ///
    /// # Errors
    ///
    /// `identity.too_many_attributes` or
    /// `identity.attribute_scim_attribute_taken`.
    pub fn check_with(&self, definition: &AttributeDefinition) -> Result<(), DomainError> {
        let others: Vec<&AttributeDefinition> = self
            .definitions
            .iter()
            .filter(|other| other.name() != definition.name())
            .collect();
        if others.len() >= MAX_ATTRIBUTES {
            return Err(DomainError::conflict(
                "identity.too_many_attributes",
                "a tenant has at most 50 attributes",
            ));
        }
        if let Some(scim) = &definition.state.settings.scim_attribute
            && others
                .iter()
                .any(|other| other.state.settings.scim_attribute.as_ref() == Some(scim))
        {
            return Err(DomainError::conflict(
                "identity.attribute_scim_attribute_taken",
                format!("another attribute is set through `{scim}`"),
            ));
        }
        Ok(())
    }

    /// An administrator's values, which replace every value the person has.
    ///
    /// # Errors
    ///
    /// `identity.attribute_unknown`, `identity.attribute_invalid` or
    /// `identity.attribute_required`, naming the attribute.
    pub fn replaced_by_administrator(
        &self,
        given: &BTreeMap<String, Value>,
    ) -> Result<AttributeValues, DomainError> {
        let mut values = AttributeValues::new();
        for (name, value) in given {
            let definition = self.get(name).ok_or_else(|| unknown(name))?;
            if let Some(value) = definition.value_of_json(value)? {
                values.insert(name.clone(), value);
            }
        }
        self.check_required(&values)?;
        Ok(values)
    }

    /// The person's own values, which replace those they may edit; the
    /// others are kept as they were.
    ///
    /// # Errors
    ///
    /// `identity.attribute_unknown`, `identity.attribute_not_editable`,
    /// `identity.attribute_invalid` or `identity.attribute_required`,
    /// naming the attribute.
    pub fn replaced_by_person(
        &self,
        current: &AttributeValues,
        given: &BTreeMap<String, Value>,
    ) -> Result<AttributeValues, DomainError> {
        let mut values: AttributeValues = current
            .iter()
            .filter(|(name, _)| {
                self.get(name)
                    .is_some_and(|definition| !definition.may_be_edited_by_person())
            })
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        for (name, value) in given {
            let definition = self.get(name).ok_or_else(|| unknown(name))?;
            if !definition.may_be_edited_by_person() {
                return Err(not_editable(name));
            }
            if let Some(value) = definition.value_of_json(value)? {
                values.insert(name.clone(), value);
            }
        }
        self.check_required_where(&values, AttributeDefinition::may_be_edited_by_person)?;
        Ok(values)
    }

    /// Values set or cleared as text, the others kept: by SCIM, strictly.
    ///
    /// # Errors
    ///
    /// `identity.attribute_unknown` or `identity.attribute_invalid`,
    /// naming the attribute.
    pub fn changed_by_text(
        &self,
        current: &AttributeValues,
        changes: &[(String, Option<String>)],
    ) -> Result<AttributeValues, DomainError> {
        let mut values = current.clone();
        for (name, text) in changes {
            let definition = self.get(name).ok_or_else(|| unknown(name))?;
            match text.as_deref().map(|text| definition.value_of_text(text)) {
                Some(Err(error)) => return Err(error),
                Some(Ok(Some(value))) => {
                    values.insert(name.clone(), value);
                }
                Some(Ok(None)) | None => {
                    values.remove(name);
                }
            }
        }
        Ok(values)
    }

    /// What an identity provider gave, leniently: a value that breaks its
    /// attribute, or names one the schema does not have, is left out; the
    /// others are added to what the person has.
    #[must_use]
    pub fn given_by_provider(
        &self,
        current: &AttributeValues,
        given: &BTreeMap<String, Value>,
    ) -> AttributeValues {
        let mut values = current.clone();
        for (name, value) in given {
            let Some(definition) = self.get(name) else {
                continue;
            };
            if let Ok(Some(value)) = definition.value_of_provider(value) {
                values.insert(name.clone(), value);
            }
        }
        values
    }

    /// What an identity provider gave at a sign-in after the first, as its
    /// precedence says, leniently: each attribute of `provider_wins` is
    /// replaced by the value given, or removed when none is given; each of
    /// `person_wins` is set only when the person has no value. A value that
    /// breaks its attribute is left out and the person's kept; an attribute
    /// the schema does not have is passed over. Answers the values, how
    /// many attributes changed and how many values were left out.
    #[must_use]
    pub fn synchronized_by_provider(
        &self,
        current: &AttributeValues,
        given: &BTreeMap<String, Value>,
        provider_wins: &BTreeSet<String>,
        person_wins: &BTreeSet<String>,
    ) -> (AttributeValues, u32, u32) {
        let mut values = current.clone();
        let (mut changed, mut left_out) = (0, 0);
        for name in provider_wins.iter().chain(person_wins) {
            let Some(definition) = self.get(name) else {
                continue;
            };
            let held = current.get(name);
            if person_wins.contains(name) && held.is_some() {
                continue;
            }
            let wanted = match given
                .get(name)
                .map(|value| definition.value_of_provider(value))
            {
                None | Some(Ok(None)) => None,
                Some(Ok(Some(value))) => Some(value),
                Some(Err(_)) => {
                    left_out += 1;
                    continue;
                }
            };
            if wanted.as_ref() == held {
                continue;
            }
            changed += 1;
            match wanted {
                Some(value) => values.insert(name.clone(), value),
                None => values.remove(name),
            };
        }
        (values, changed, left_out)
    }

    /// Checks that every required attribute has a value, as an
    /// administrator's change must leave them.
    ///
    /// # Errors
    ///
    /// `identity.attribute_required`, naming the first that has none.
    pub fn check_required(&self, values: &AttributeValues) -> Result<(), DomainError> {
        self.check_required_where(values, |_| true)
    }

    fn check_required_where(
        &self,
        values: &AttributeValues,
        applies: impl Fn(&AttributeDefinition) -> bool,
    ) -> Result<(), DomainError> {
        for definition in &self.definitions {
            if definition.state.settings.required
                && applies(definition)
                && !values.contains_key(definition.name())
            {
                return Err(required(definition.name()));
            }
        }
        Ok(())
    }
}

/// The tenant's custom attributes, as a list reads them.
pub static CUSTOM_ATTRIBUTES: ListShape = ListShape {
    name: "custom attributes",
    fields: &[
        ListField::filter("type", FieldKind::Choice(AttributeType::NAMES)),
        ListField::filter("editable_by", FieldKind::Choice(Editor::NAMES)),
        ListField::filter("required", FieldKind::Boolean),
        ListField::sort("name", FieldKind::Text),
        ListField::sort("created_at", FieldKind::Time),
        ListField::sort("updated_at", FieldKind::Time),
    ],
    search: "the name or the display name",
};

/// An attribute's value of a field the list is sorted by.
#[must_use]
pub fn attribute_value(definition: &AttributeDefinition, field: &str) -> FieldValue {
    match field {
        "name" => FieldValue::text(definition.name()),
        "updated_at" => FieldValue::time(definition.state.updated_at),
        _ => FieldValue::time(definition.state.created_at),
    }
}

/// Whether an attribute matches a filter of the list.
#[must_use]
pub fn attribute_matches(definition: &AttributeDefinition, filter: &Filter) -> bool {
    let settings = &definition.state.settings;
    match filter.field {
        "type" => filter.value == FieldValue::text(settings.kind.name()),
        "editable_by" => filter.value == FieldValue::text(settings.editable_by.as_str()),
        "required" => filter.value == FieldValue::Boolean(settings.required),
        _ => false,
    }
}

/// Whether the name or the display name of an attribute starts with a
/// search, in lowercase.
#[must_use]
pub fn attribute_named(definition: &AttributeDefinition, search: &str) -> bool {
    definition.name().starts_with(search)
        || definition.display_name().to_lowercase().starts_with(search)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    fn define(name: &str, settings: AttributeSettings) -> AttributeDefinition {
        AttributeDefinition::define(name, settings, NOW)
            .expect("defined")
            .0
    }

    fn department() -> AttributeDefinition {
        define(
            "department",
            AttributeSettings {
                required: true,
                ..AttributeSettings::of(AttributeType::Text {
                    max_length: 20,
                    allowed_values: vec!["Sales".into(), "Support".into()],
                })
            },
        )
    }

    fn badge() -> AttributeDefinition {
        define(
            "badge_number",
            AttributeSettings {
                editable_by: Editor::Person,
                ..AttributeSettings::of(AttributeType::Integer {
                    minimum: Some(1),
                    maximum: Some(99_999),
                })
            },
        )
    }

    fn pronouns() -> AttributeDefinition {
        define(
            "pronouns",
            AttributeSettings {
                editable_by: Editor::Person,
                required: true,
                ..AttributeSettings::of(AttributeType::Text {
                    max_length: 10,
                    allowed_values: Vec::new(),
                })
            },
        )
    }

    fn schema() -> AttributeSchema {
        AttributeSchema::new(vec![
            department(),
            badge(),
            pronouns(),
            define("contractor", AttributeSettings::of(AttributeType::Boolean)),
            define("start_date", AttributeSettings::of(AttributeType::Date)),
        ])
    }

    fn given(value: Value) -> BTreeMap<String, Value> {
        value
            .as_object()
            .expect("an object")
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    }

    #[test]
    fn a_name_is_lowercase_words_and_never_one_hodor_resolves() {
        for name in ["department", "a", "employee_number_2", &"a".repeat(64)] {
            assert!(is_attribute_name(name), "{name}");
        }
        for name in ["", "Department", "2fa", "_x", "a-b", "a.b", &"a".repeat(65)] {
            let error = AttributeDefinition::define(
                name,
                AttributeSettings::of(AttributeType::Boolean),
                NOW,
            )
            .expect_err(name);
            assert_eq!(error.code(), "identity.attribute_definition_invalid");
        }
        for name in RESERVED_ATTRIBUTE_NAMES {
            let error = AttributeDefinition::define(
                name,
                AttributeSettings::of(AttributeType::Boolean),
                NOW,
            )
            .expect_err(name);
            assert_eq!(error.code(), "identity.attribute_name_reserved");
        }
    }

    #[test]
    fn the_bounds_of_a_definition_are_checked() {
        let text = |max_length, allowed_values: Vec<&str>| {
            AttributeSettings::of(AttributeType::Text {
                max_length,
                allowed_values: allowed_values.into_iter().map(str::to_owned).collect(),
            })
        };
        for refused in [
            text(0, vec![]),
            text(201, vec![]),
            text(3, vec!["long"]),
            text(10, vec!["a", "a"]),
            text(10, vec![" "]),
            AttributeSettings::of(AttributeType::Integer {
                minimum: Some(2),
                maximum: Some(1),
            }),
            AttributeSettings::of(AttributeType::Integer {
                minimum: Some(-LARGEST_SAFE_INTEGER - 1),
                maximum: None,
            }),
            AttributeSettings {
                display_name: Some("a".repeat(101)),
                ..AttributeSettings::of(AttributeType::Date)
            },
            AttributeSettings {
                scim_attribute: Some("manager".into()),
                ..AttributeSettings::of(AttributeType::Date)
            },
        ] {
            let error =
                AttributeDefinition::define("x", refused.clone(), NOW).expect_err("refused");
            assert_eq!(
                error.code(),
                "identity.attribute_definition_invalid",
                "{refused:?}"
            );
        }
        let many: Vec<String> = (0..51).map(|at| at.to_string()).collect();
        assert!(
            AttributeDefinition::define(
                "x",
                AttributeSettings::of(AttributeType::Text {
                    max_length: 10,
                    allowed_values: many
                }),
                NOW
            )
            .is_err()
        );
        let kept = define("x", text(200, vec![" Sales "]));
        assert_eq!(kept.display_name(), "x", "the name when none is given");
        assert_eq!(
            kept.settings().kind,
            AttributeType::Text {
                max_length: 200,
                allowed_values: vec!["Sales".into()]
            }
        );
    }

    #[test]
    fn values_are_read_by_their_type_and_bounds() {
        let schema = schema();
        let values = schema
            .replaced_by_administrator(&given(json!({
                "department": " Sales ",
                "badge_number": 4512,
                "pronouns": "she/her",
                "contractor": false,
                "start_date": "2024-02-29",
            })))
            .expect("kept");
        assert_eq!(values["department"], json!("Sales"), "trimmed");
        assert_eq!(values["badge_number"], json!(4512));
        assert_eq!(values["contractor"], json!(false));
        assert_eq!(values["start_date"], json!("2024-02-29"));

        let base = json!({"department": "Sales", "pronouns": "she"});
        for (name, value) in [
            ("department", json!("Marketing")),
            ("department", json!(7)),
            ("badge_number", json!("12")),
            ("badge_number", json!(0)),
            ("badge_number", json!(100_000)),
            ("badge_number", json!(1.5)),
            ("pronouns", json!("a\u{7}b")),
            ("pronouns", json!("x".repeat(11))),
            ("contractor", json!("true")),
            ("start_date", json!("2023-02-29")),
            ("start_date", json!("2023-2-28")),
            ("start_date", json!(true)),
        ] {
            let mut body = given(base.clone());
            body.insert(name.into(), value.clone());
            let error = schema
                .replaced_by_administrator(&body)
                .expect_err("refused");
            assert_eq!(error.code(), "identity.attribute_invalid", "{name} {value}");
            assert_eq!(error.detail(), Some(name));
            let shown = format!("{} {:?}", error.message(), error.detail());
            assert!(
                !shown.contains("Marketing") && !shown.contains("100000"),
                "{shown}"
            );
        }
    }

    #[test]
    fn text_is_read_by_the_type_for_scim_and_the_command_line() {
        let schema = schema();
        let values = schema
            .changed_by_text(
                &AttributeValues::new(),
                &[
                    ("badge_number".into(), Some("701".into())),
                    ("contractor".into(), Some("TRUE".into())),
                    ("start_date".into(), Some("2026-11-24".into())),
                    ("department".into(), Some("Support".into())),
                ],
            )
            .expect("read");
        assert_eq!(values["badge_number"], json!(701));
        assert_eq!(values["contractor"], json!(true));
        for (name, text) in [
            ("badge_number", "+7"),
            ("badge_number", "7.0"),
            ("badge_number", "99999999999999999999"),
            ("contractor", "yes"),
            ("start_date", "24/11/2026"),
        ] {
            let error = schema
                .changed_by_text(&values, &[(name.into(), Some(text.into()))])
                .expect_err(text);
            assert_eq!(error.code(), "identity.attribute_invalid");
        }
        let cleared = schema
            .changed_by_text(
                &values,
                &[
                    ("badge_number".into(), None),
                    ("department".into(), Some(String::new())),
                ],
            )
            .expect("cleared");
        assert!(!cleared.contains_key("badge_number"));
        assert!(!cleared.contains_key("department"));
        assert_eq!(cleared["contractor"], json!(true), "the others kept");
        assert_eq!(
            schema
                .changed_by_text(&values, &[("nothing".into(), Some("x".into()))])
                .expect_err("unknown")
                .code(),
            "identity.attribute_unknown"
        );
    }

    #[test]
    fn an_administrator_replaces_every_value_and_must_give_the_required_ones() {
        let schema = schema();
        let error = schema
            .replaced_by_administrator(&given(json!({"pronouns": "she"})))
            .expect_err("required");
        assert_eq!(error.code(), "identity.attribute_required");
        assert_eq!(error.detail(), Some("department"));
        let error = schema
            .replaced_by_administrator(&given(
                json!({"department": "Sales", "pronouns": "she", "x": 1}),
            ))
            .expect_err("unknown");
        assert_eq!(error.code(), "identity.attribute_unknown");
        assert_eq!(error.detail(), Some("x"));
        let error = schema
            .replaced_by_administrator(&given(
                json!({"department": "Sales", "pronouns": "she", "Not A Name": 1}),
            ))
            .expect_err("unknown");
        assert!(!error.message().contains("Not A Name"));
        let values = schema
            .replaced_by_administrator(&given(
                json!({"department": "Sales", "pronouns": "she", "badge_number": null}),
            ))
            .expect("null is no value");
        assert!(!values.contains_key("badge_number"));
    }

    #[test]
    fn the_person_changes_only_what_they_may_edit_and_keeps_the_rest() {
        let schema = schema();
        let current = given(json!({"department": "Sales", "pronouns": "she", "badge_number": 1}));
        let values = schema
            .replaced_by_person(&current, &given(json!({"pronouns": "they"})))
            .expect("changed");
        assert_eq!(values["department"], json!("Sales"), "kept");
        assert_eq!(values["pronouns"], json!("they"));
        assert!(!values.contains_key("badge_number"), "left out is removed");

        let error = schema
            .replaced_by_person(
                &current,
                &given(json!({"pronouns": "they", "department": "Sales"})),
            )
            .expect_err("not editable, even unchanged");
        assert_eq!(error.code(), "identity.attribute_not_editable");
        assert_eq!(error.detail(), Some("department"));

        let error = schema
            .replaced_by_person(&current, &given(json!({"badge_number": 2})))
            .expect_err("a required one the person edits");
        assert_eq!(error.code(), "identity.attribute_required");
        assert_eq!(error.detail(), Some("pronouns"));

        // A required attribute only administrators edit does not hold the
        // person back.
        let without = given(json!({"pronouns": "she"}));
        assert!(
            schema
                .replaced_by_person(&without, &given(json!({"pronouns": "they"})))
                .is_ok()
        );
    }

    #[test]
    fn a_provider_gives_what_holds_and_nothing_else() {
        let schema = schema();
        let values = schema.given_by_provider(
            &AttributeValues::new(),
            &given(json!({
                "department": "Marketing",
                "badge_number": "4512",
                "contractor": true,
                "start_date": ["2026-01-01"],
                "unknown": "x",
                "pronouns": "she",
            })),
        );
        assert_eq!(
            values,
            given(json!({"badge_number": 4512, "contractor": true, "pronouns": "she"}))
        );
    }

    #[test]
    fn a_definition_holds_only_what_it_takes() {
        let mut narrowed = department();
        narrowed
            .change(
                AttributeSettings {
                    required: true,
                    ..AttributeSettings::of(AttributeType::Text {
                        max_length: 20,
                        allowed_values: vec!["Sales".into()],
                    })
                },
                NOW,
            )
            .expect("changed");
        assert!(narrowed.holds(&json!("Sales")));
        assert!(!narrowed.holds(&json!("Support")));
        assert!(!narrowed.holds(&json!(1)));
        assert!(badge().holds(&json!(99_999)));
        assert!(!badge().holds(&json!(100_000)));
    }

    #[test]
    fn the_type_never_changes_and_the_same_settings_change_nothing() {
        let mut attribute = badge();
        let same = attribute.settings().clone();
        assert_eq!(attribute.change(same, NOW).expect("same"), None);
        let error = attribute
            .change(AttributeSettings::of(AttributeType::Boolean), NOW)
            .expect_err("type");
        assert_eq!(error.code(), "identity.attribute_type_fixed");
        let changed = attribute
            .change(
                AttributeSettings {
                    display_name: Some("Badge".into()),
                    ..attribute.settings().clone()
                },
                NOW,
            )
            .expect("changed");
        assert_eq!(
            changed,
            Some(AttributeEvent::Changed {
                name: "badge_number".into()
            })
        );
    }

    #[test]
    fn a_schema_holds_fifty_and_each_scim_attribute_once() {
        let mut definitions = Vec::new();
        for at in 0..50 {
            definitions.push(define(
                &format!("a{at}"),
                AttributeSettings::of(AttributeType::Boolean),
            ));
        }
        let full = AttributeSchema::new(definitions);
        let one_more = define("b", AttributeSettings::of(AttributeType::Boolean));
        assert_eq!(
            full.check_with(&one_more).expect_err("full").code(),
            "identity.too_many_attributes"
        );
        assert!(
            full.check_with(&define("a0", AttributeSettings::of(AttributeType::Date)))
                .is_ok()
        );

        let scim = |name: &str| {
            define(
                name,
                AttributeSettings {
                    scim_attribute: Some("department".into()),
                    ..AttributeSettings::of(AttributeType::text())
                },
            )
        };
        let schema = AttributeSchema::new(vec![scim("department")]);
        assert_eq!(
            schema.check_with(&scim("unit")).expect_err("taken").code(),
            "identity.attribute_scim_attribute_taken"
        );
        assert!(schema.check_with(&scim("department")).is_ok());
        assert_eq!(
            schema
                .by_scim_attribute("department")
                .map(AttributeDefinition::name),
            Some("department")
        );
    }

    #[test]
    fn the_largest_value_of_any_attribute_is_a_text_of_two_hundred_characters() {
        assert_eq!(LARGEST_ATTRIBUTE_VALUE, 802);
        let largest = json!("\u{10FFFF}".repeat(200)).to_string();
        assert!(largest.len() <= LARGEST_ATTRIBUTE_VALUE);
        assert!(json!(-LARGEST_SAFE_INTEGER).to_string().len() < LARGEST_ATTRIBUTE_VALUE);
    }

    #[test]
    fn the_list_reads_its_filters_and_its_search() {
        let schema = schema();
        let filter = |field: &'static str, value: FieldValue| Filter { field, value };
        let typed: Vec<&str> = schema
            .definitions()
            .iter()
            .filter(|definition| {
                attribute_matches(definition, &filter("type", FieldValue::text("text")))
            })
            .map(AttributeDefinition::name)
            .collect();
        assert_eq!(typed, ["department", "pronouns"]);
        let editable: Vec<&str> = schema
            .definitions()
            .iter()
            .filter(|definition| {
                attribute_matches(
                    definition,
                    &filter("editable_by", FieldValue::text("person")),
                )
            })
            .map(AttributeDefinition::name)
            .collect();
        assert_eq!(editable, ["badge_number", "pronouns"]);
        let required: Vec<&str> = schema
            .definitions()
            .iter()
            .filter(|definition| {
                attribute_matches(definition, &filter("required", FieldValue::Boolean(true)))
            })
            .map(AttributeDefinition::name)
            .collect();
        assert_eq!(required, ["department", "pronouns"]);
        assert!(attribute_named(&department(), "dep"));
        for name in AttributeType::NAMES {
            assert!(
                [
                    AttributeType::text(),
                    AttributeType::Integer {
                        minimum: None,
                        maximum: None
                    },
                    AttributeType::Boolean,
                    AttributeType::Date
                ]
                .iter()
                .any(|kind| kind.name() == *name)
            );
        }
    }

    #[test]
    fn a_provider_keeps_its_fields_up_to_date_by_their_precedence() {
        let schema = schema();
        let current = given(json!({"department": "Sales", "badge_number": 7}));
        let names = |list: &[&str]| list.iter().map(|name| (*name).to_owned()).collect();

        // The provider wins: its value replaces the person's, and nothing
        // given removes it; an attribute the schema lacks is passed over.
        let (values, changed, left_out) = schema.synchronized_by_provider(
            &current,
            &given(json!({"department": "Support", "unknown": "x"})),
            &names(&["department", "badge_number", "unknown"]),
            &BTreeSet::new(),
        );
        assert_eq!(values, given(json!({"department": "Support"})));
        assert_eq!((changed, left_out), (2, 0));

        // The person wins: set only where the person has nothing.
        let (values, changed, left_out) = schema.synchronized_by_provider(
            &current,
            &given(json!({"department": "Support", "contractor": true})),
            &BTreeSet::new(),
            &names(&["department", "contractor"]),
        );
        assert_eq!(
            values,
            given(json!({"department": "Sales", "badge_number": 7, "contractor": true}))
        );
        assert_eq!((changed, left_out), (1, 0));

        // A value that breaks its attribute is left out, the person's kept;
        // the same value again changes nothing.
        let (values, changed, left_out) = schema.synchronized_by_provider(
            &current,
            &given(json!({"department": "Marketing", "badge_number": "7"})),
            &names(&["department", "badge_number"]),
            &BTreeSet::new(),
        );
        assert_eq!(values, current);
        assert_eq!((changed, left_out), (0, 1));
    }
}
