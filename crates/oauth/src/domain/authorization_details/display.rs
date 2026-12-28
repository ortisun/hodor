//! The words a type of authorization details gives the consent page: a
//! name and a summary for each language of the hosted pages, written by
//! the tenant's administrator, and the summary of one detail as the page
//! shows it, the administrator's words apart from the client's values.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Types of
//! authorization details" and "What the person is asked".

use super::pointer::Pointer;
use super::schema::DetailsSchema;
use hodor_kernel::DomainError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The languages of the hosted pages: English, required, and Brazilian
/// Portuguese.
pub const DISPLAY_LANGUAGES: [&str; 2] = ["en", "pt-BR"];
/// The language every type speaks.
pub(crate) const REQUIRED_LANGUAGE: &str = "en";
/// The longest name of a type, in characters.
pub(crate) const MAX_DISPLAY_NAME_LENGTH: usize = 100;
/// The longest summary, in characters, placeholders included.
pub(crate) const MAX_SUMMARY_LENGTH: usize = 300;
/// The most placeholders of a summary.
pub(crate) const MAX_PLACEHOLDERS: usize = 10;

/// The name and summary of a type in one language.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageDisplay {
    /// What the detail is, such as "Payment".
    pub name: String,
    /// What it does, with placeholders: `Pay {/instructedAmount/amount}`.
    pub summary: String,
}

/// The words of a type, by language tag.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TypeDisplay(BTreeMap<String, LanguageDisplay>);

/// A piece of a summary: the administrator's words, or a placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Placeholder(String),
}

/// A part of a summary as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SummaryPart {
    /// The administrator's words.
    Text {
        /// The words.
        text: String,
    },
    /// The client's value of the member a placeholder names.
    Value {
        /// The value: a string, a number, a boolean, `null`, or an array
        /// of those.
        value: Value,
    },
    /// A placeholder whose member the detail does not hold, which the page
    /// words as "not given".
    Missing {
        /// Always `null`.
        value: Value,
        /// Always true.
        missing: bool,
    },
}

/// The words of a type in one language, for one detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShownWords {
    /// The type's name.
    pub name: String,
    /// The summary, filled with the detail's values.
    pub summary: Vec<SummaryPart>,
}

/// A detail as the consent page, the device page and the account page
/// show it: see `docs/api/interaction-api.md`, "What the request asks
/// for".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShownDetail {
    /// Its `type`.
    #[serde(rename = "type")]
    pub type_name: String,
    /// The name of the resource server of its type.
    pub resource_server: String,
    /// Its words in each language of the type, English always.
    pub display: BTreeMap<String, ShownWords>,
    /// Every scalar it holds, by its JSON pointer.
    pub members: Vec<DetailMember>,
}

/// A member a detail holds, for the list the page shows folded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetailMember {
    /// Where it is, as a JSON pointer.
    pub pointer: String,
    /// Its value: a string, a number, a boolean or `null`.
    pub value: Value,
}

fn display_invalid(reason: impl Into<String>) -> DomainError {
    DomainError::invalid(
        "oauth.authorization_details_display_invalid",
        "a type's display gives, in English and optionally in Brazilian Portuguese, a name of \
         1 to 100 characters and a summary of 1 to 300 characters with at most 10 placeholders, \
         each to a member the schema bounds to 100 characters, without control characters",
    )
    .with_detail(reason)
}

/// Reads a summary into its pieces: `{{` and `}}` write a brace, and
/// `{/pointer}` is a placeholder.
fn pieces(summary: &str) -> Result<Vec<Piece>, &'static str> {
    let mut read = Vec::new();
    let mut text = String::new();
    let mut characters = summary.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '{' if characters.peek() == Some(&'{') => {
                characters.next();
                text.push('{');
            }
            '}' if characters.peek() == Some(&'}') => {
                characters.next();
                text.push('}');
            }
            '{' => {
                let mut pointer = String::new();
                loop {
                    match characters.next() {
                        Some('}') => break,
                        Some('{') | None => return Err("a placeholder is not closed"),
                        Some(inside) => pointer.push(inside),
                    }
                }
                if !pointer.starts_with('/') || Pointer::segments(&pointer).is_none() {
                    return Err("a placeholder is not a JSON pointer to a member");
                }
                if !text.is_empty() {
                    read.push(Piece::Text(std::mem::take(&mut text)));
                }
                read.push(Piece::Placeholder(pointer));
            }
            '}' => return Err("a brace is closed that was not opened; write }} for one"),
            other => text.push(other),
        }
    }
    if !text.is_empty() {
        read.push(Piece::Text(text));
    }
    Ok(read)
}

impl TypeDisplay {
    /// The words of each language, by tag.
    #[must_use]
    pub fn languages(&self) -> &BTreeMap<String, LanguageDisplay> {
        &self.0
    }

    /// The display from its languages, unchecked: see
    /// [`TypeDisplay::checked`].
    #[must_use]
    pub const fn new(languages: BTreeMap<String, LanguageDisplay>) -> Self {
        Self(languages)
    }

    /// The display, checked against the schema of its type: the languages
    /// of the pages, English among them; each name and summary within its
    /// length and without control characters, with the spaces at either
    /// end removed; each placeholder a member the schema bounds.
    ///
    /// # Errors
    ///
    /// Returns `oauth.authorization_details_display_invalid` otherwise,
    /// saying which language and why.
    pub fn checked(self, schema: &DetailsSchema) -> Result<Self, DomainError> {
        if !self.0.contains_key(REQUIRED_LANGUAGE) {
            return Err(display_invalid("English is required"));
        }
        let mut checked = BTreeMap::new();
        for (language, words) in self.0 {
            if !DISPLAY_LANGUAGES.contains(&language.as_str()) {
                return Err(display_invalid(format!(
                    "{language} is not a language of the pages: en and pt-BR are"
                )));
            }
            let name = words.name.trim();
            if name.is_empty()
                || name.chars().count() > MAX_DISPLAY_NAME_LENGTH
                || name.chars().any(char::is_control)
            {
                return Err(display_invalid(format!(
                    "{language}: the name is 1 to 100 characters without control characters"
                )));
            }
            let summary = words.summary.trim();
            if summary.is_empty()
                || summary.chars().count() > MAX_SUMMARY_LENGTH
                || summary.chars().any(char::is_control)
            {
                return Err(display_invalid(format!(
                    "{language}: the summary is 1 to 300 characters without control characters"
                )));
            }
            let read =
                pieces(summary).map_err(|why| display_invalid(format!("{language}: {why}")))?;
            let placeholders: Vec<&String> = read
                .iter()
                .filter_map(|piece| match piece {
                    Piece::Placeholder(pointer) => Some(pointer),
                    Piece::Text(_) => None,
                })
                .collect();
            if placeholders.len() > MAX_PLACEHOLDERS {
                return Err(display_invalid(format!(
                    "{language}: the summary holds more than 10 placeholders"
                )));
            }
            if let Some(unbounded) = placeholders
                .iter()
                .find(|pointer| !schema.is_bounded(pointer))
            {
                return Err(display_invalid(format!(
                    "{language}: {unbounded} is not a member the schema defines and bounds to \
                     100 characters"
                )));
            }
            checked.insert(
                language,
                LanguageDisplay {
                    name: name.to_owned(),
                    summary: summary.to_owned(),
                },
            );
        }
        Ok(Self(checked))
    }

    /// The name in `language`, otherwise in English.
    #[must_use]
    pub fn name_in(&self, language: &str) -> Option<&str> {
        self.0
            .get(language)
            .or_else(|| self.0.get(REQUIRED_LANGUAGE))
            .map(|words| words.name.as_str())
    }

    /// The detail as the pages show it, its type's resource server being
    /// `resource_server`.
    #[must_use]
    pub fn shown(&self, detail: &Value, type_name: &str, resource_server: &str) -> ShownDetail {
        ShownDetail {
            type_name: type_name.to_owned(),
            resource_server: resource_server.to_owned(),
            display: self
                .0
                .iter()
                .map(|(language, words)| {
                    (
                        language.clone(),
                        ShownWords {
                            name: words.name.clone(),
                            summary: summary_of(&words.summary, detail),
                        },
                    )
                })
                .collect(),
            members: members_of(detail),
        }
    }

    /// The summary of each language for `detail`, as parts: the
    /// administrator's words, and each placeholder filled with the
    /// detail's value, or marked missing.
    #[must_use]
    pub fn summaries(&self, detail: &Value) -> BTreeMap<String, Vec<SummaryPart>> {
        self.0
            .iter()
            .map(|(language, words)| (language.clone(), summary_of(&words.summary, detail)))
            .collect()
    }
}

/// The parts of `summary` for `detail`. A summary that cannot be read,
/// which a checked display never holds, is shown as its words.
fn summary_of(summary: &str, detail: &Value) -> Vec<SummaryPart> {
    let Ok(read) = pieces(summary) else {
        return vec![SummaryPart::Text {
            text: summary.to_owned(),
        }];
    };
    read.into_iter()
        .map(|piece| match piece {
            Piece::Text(text) => SummaryPart::Text { text },
            Piece::Placeholder(pointer) => match detail.pointer(&pointer) {
                Some(value) if !matches!(value, Value::Object(_)) => SummaryPart::Value {
                    value: value.clone(),
                },
                _ => SummaryPart::Missing {
                    value: Value::Null,
                    missing: true,
                },
            },
        })
        .collect()
}

/// Every scalar `detail` holds, by its JSON pointer, its `type` apart, in
/// the order Hodor keeps its members.
#[must_use]
pub fn members_of(detail: &Value) -> Vec<DetailMember> {
    fn walk(value: &Value, pointer: &Pointer, found: &mut Vec<DetailMember>) {
        match value {
            Value::Object(members) => {
                for (name, member) in members {
                    if pointer.is_root() && name == "type" {
                        continue;
                    }
                    walk(member, &pointer.child(name), found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, &pointer.child(&index.to_string()), found);
                }
            }
            scalar => found.push(DetailMember {
                pointer: pointer.as_text(),
                value: scalar.clone(),
            }),
        }
    }
    let mut found = Vec::new();
    walk(detail, &Pointer::root(), &mut found);
    found
}
