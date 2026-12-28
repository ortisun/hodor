//! Rich authorization requests (RFC 9396): the parameter
//! `authorization_details`, a JSON array of details, each an object whose
//! `type` names a type of authorization details of the tenant; how it is
//! read and checked, how one detail covers another, and which details a
//! token carries.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Rich authorization
//! requests", and Decision 0136.

mod details_type;
mod display;
mod pointer;
mod schema;

pub use details_type::{
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    AuthorizationDetailsTypeSnapshot, MAX_CLIENT_DETAILS_TYPES, MAX_TYPES_PER_RESOURCE_SERVER,
    MAX_TYPES_PER_TENANT, check_client_types, is_type_name,
};
pub use display::{
    DISPLAY_LANGUAGES, DetailMember, LanguageDisplay, ShownDetail, ShownWords, SummaryPart,
    TypeDisplay, members_of,
};
pub use schema::{DRAFT_2020_12, DetailsSchema, SchemaFailure};

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

/// The parameter's name, in a request and a token.
pub const AUTHORIZATION_DETAILS: &str = "authorization_details";
/// The most bytes of the parameter, as JSON.
pub const MAX_DETAILS_BYTES: usize = 8192;
/// The most details of a request.
pub const MAX_DETAILS: usize = 10;
/// How deep the parameter may nest, its array being the first level.
pub const MAX_DETAILS_DEPTH: usize = 10;
/// The `error` of every failure of the parameter (RFC 9396, section 5).
pub const INVALID_AUTHORIZATION_DETAILS: &str = "invalid_authorization_details";

/// Why the parameter is refused: which detail, which member of it and
/// why, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailsFailure {
    /// The index of the detail, when the failure is about one.
    pub index: Option<usize>,
    /// The member, as a JSON pointer from the detail.
    pub pointer: String,
    /// Why, in words.
    pub reason: &'static str,
}

impl DetailsFailure {
    const fn whole(reason: &'static str) -> Self {
        Self {
            index: None,
            pointer: String::new(),
            reason,
        }
    }

    fn of(index: usize, pointer: impl Into<String>, reason: &'static str) -> Self {
        Self {
            index: Some(index),
            pointer: pointer.into(),
            reason,
        }
    }

    /// The `error_description` the client is answered: the detail by its
    /// index, the member by its pointer, and the reason.
    #[must_use]
    pub fn description(&self) -> String {
        match self.index {
            None => format!("authorization_details {}", self.reason),
            Some(index) if self.pointer.is_empty() => {
                format!("authorization_details[{index}] {}", self.reason)
            }
            Some(index) => format!(
                "authorization_details[{index}] at {} {}",
                self.pointer, self.reason
            ),
        }
    }
}

impl fmt::Display for DetailsFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.description())
    }
}

/// Details a request asked for, a person agreed to, or a token carries:
/// each an object with a `type` that is a string, kept as Hodor wrote it
/// after reading it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthorizationDetails(Vec<Value>);

impl AuthorizationDetails {
    /// Details already read and checked, such as those of storage.
    #[must_use]
    pub const fn from_checked(details: Vec<Value>) -> Self {
        Self(details)
    }

    /// No details.
    #[must_use]
    pub const fn none() -> Self {
        Self(Vec::new())
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The details, in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Value] {
        &self.0
    }

    /// The details as one JSON array.
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::Array(self.0.clone())
    }

    /// The details as one JSON array, or `None` when there are none: what
    /// storage and tokens hold.
    #[must_use]
    pub fn to_optional_value(&self) -> Option<Value> {
        (!self.is_empty()).then(|| self.to_value())
    }

    /// Details read back from storage or a token, `None` for none.
    #[must_use]
    pub fn from_optional_value(value: Option<Value>) -> Self {
        match value {
            Some(Value::Array(details)) => Self(
                details
                    .into_iter()
                    .filter(|detail| type_of(detail).is_some())
                    .collect(),
            ),
            _ => Self::none(),
        }
    }

    /// The types of the details, each once, in the order of the details:
    /// what events carry, never the values.
    #[must_use]
    pub fn types(&self) -> Vec<String> {
        let mut types: Vec<String> = Vec::new();
        for detail in &self.0 {
            if let Some(name) = type_of(detail)
                && !types.iter().any(|known| known == name)
            {
                types.push(name.to_owned());
            }
        }
        types
    }

    /// The details whose type `keep` answers true for, in order.
    #[must_use]
    pub fn of_types(&self, keep: impl Fn(&str) -> bool) -> Self {
        Self(
            self.0
                .iter()
                .filter(|detail| type_of(detail).is_some_and(&keep))
                .cloned()
                .collect(),
        )
    }

    /// Whether every detail is covered by one of `agreed`, the rule of
    /// [`covers`].
    #[must_use]
    pub fn covered_by(&self, agreed: &Self) -> bool {
        self.0
            .iter()
            .all(|requested| agreed.0.iter().any(|one| covers(one, requested)))
    }

    /// Checks the details against the tenant's `types`, as a request is
    /// checked once its parameter is read: each detail's type is one of
    /// them and one of `allowed`, the client's; no string holds a control
    /// or formatting character; and each detail holds to its type's
    /// schema.
    ///
    /// # Errors
    ///
    /// Returns the first failure, in that order.
    pub fn check(
        &self,
        allowed: &[String],
        types: &[AuthorizationDetailsType],
    ) -> Result<(), DetailsFailure> {
        let mut found: Vec<&AuthorizationDetailsType> = Vec::with_capacity(self.0.len());
        for (index, detail) in self.0.iter().enumerate() {
            let name = type_of(detail).unwrap_or_default();
            let known = types.iter().find(|kind| kind.type_name() == name);
            match known {
                Some(kind) if allowed.iter().any(|one| one == name) => found.push(kind),
                _ => {
                    return Err(DetailsFailure::of(
                        index,
                        "/type",
                        "is not a type this client may ask for",
                    ));
                }
            }
        }
        for (index, detail) in self.0.iter().enumerate() {
            check_strings(detail, index)?;
        }
        for (index, (detail, kind)) in self.0.iter().zip(found).enumerate() {
            kind.check(detail)
                .map_err(|failure| DetailsFailure::of(index, failure.pointer, failure.reason))?;
        }
        Ok(())
    }

    /// The details an access token for `audiences` carries: those whose
    /// type is one of `types`, of one of `servers` whose audience is among
    /// `audiences`. A detail of a type the tenant removed is left out.
    #[must_use]
    pub fn for_audiences(
        &self,
        types: &[AuthorizationDetailsType],
        servers: &[crate::domain::resource_server::ResourceServer],
        audiences: &[String],
    ) -> Self {
        self.of_types(|name| {
            types.iter().any(|kind| {
                kind.type_name() == name
                    && servers.iter().any(|server| {
                        server.id() == kind.resource_server_id()
                            && audiences
                                .iter()
                                .any(|audience| audience == server.audience().as_str())
                    })
            })
        })
    }

    /// The details as the pages show them, in order, with the words of
    /// their types in `types` and the names of their resource servers in
    /// `servers`. A detail whose type the tenant removed since is left
    /// out: no token will carry it.
    #[must_use]
    pub fn shown(
        &self,
        types: &[AuthorizationDetailsType],
        servers: &[crate::domain::resource_server::ResourceServer],
    ) -> Vec<ShownDetail> {
        self.0
            .iter()
            .filter_map(|detail| {
                let name = type_of(detail)?;
                let kind = types.iter().find(|kind| kind.type_name() == name)?;
                let server = servers
                    .iter()
                    .find(|server| server.id() == kind.resource_server_id())
                    .map(|server| server.snapshot().settings.name.clone())
                    .unwrap_or_default();
                Some(kind.display().shown(detail, name, &server))
            })
            .collect()
    }

    /// The resource servers of the details' types, each once, in the order
    /// of the details.
    #[must_use]
    pub fn resource_servers(
        &self,
        types: &[AuthorizationDetailsType],
    ) -> Vec<crate::domain::resource_server::ResourceServerId> {
        let mut servers = Vec::new();
        for name in self.types() {
            if let Some(kind) = types.iter().find(|kind| kind.type_name() == name)
                && !servers.contains(&kind.resource_server_id())
            {
                servers.push(kind.resource_server_id());
            }
        }
        servers
    }
}

/// The `type` of a detail, when it is an object with a `type` that is a
/// string.
#[must_use]
pub fn type_of(detail: &Value) -> Option<&str> {
    detail.get("type").and_then(Value::as_str)
}

/// Whether `agreed` covers `requested`: the same member names, every
/// scalar equal, strings byte for byte and numbers by value, every object
/// covered member by member, and every element of every array equal to an
/// element of the agreed array, an empty array covered only by an empty
/// one. Removing values from an array narrows; leaving a member out never
/// does, since for some types a missing member means "any".
#[must_use]
pub fn covers(agreed: &Value, requested: &Value) -> bool {
    match (agreed, requested) {
        (Value::Object(agreed), Value::Object(requested)) => {
            agreed.len() == requested.len()
                && requested.iter().all(|(name, value)| {
                    agreed
                        .get(name)
                        .is_some_and(|agreed_value| covers(agreed_value, value))
                })
        }
        (Value::Array(agreed), Value::Array(requested)) => {
            if requested.is_empty() {
                agreed.is_empty()
            } else {
                requested
                    .iter()
                    .all(|element| agreed.iter().any(|one| json_equal(one, element)))
            }
        }
        (agreed, requested) => json_equal(agreed, requested),
    }
}

/// Whether two JSON values are equal as values: strings byte for byte,
/// numbers by value, arrays element by element, objects member by member.
#[must_use]
pub fn json_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => number_order(a, b) == Some(Ordering::Equal),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| json_equal(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(name, value)| b.get(name).is_some_and(|other| json_equal(value, other)))
        }
        (a, b) => a == b,
    }
}

/// How two numbers compare by value: exactly between integers, otherwise
/// as floating point.
pub(crate) fn number_order(a: &Number, b: &Number) -> Option<Ordering> {
    let whole = |n: &Number| {
        n.as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
    };
    match (whole(a), whole(b)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

/// Whether `character` is one of Unicode's formatting characters, general
/// category `Cf`: among them the marks that reverse the direction of text
/// and the joiners that cannot be seen.
#[must_use]
pub fn is_formatting(character: char) -> bool {
    matches!(
        u32::from(character),
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn clean(text: &str) -> bool {
    !text
        .chars()
        .any(|character| character.is_control() || is_formatting(character))
}

/// Refuses a detail with a string, a member name included, that holds a
/// control character or a formatting character.
fn check_strings(detail: &Value, index: usize) -> Result<(), DetailsFailure> {
    fn walk(value: &Value, pointer: &pointer::Pointer) -> Result<(), String> {
        match value {
            Value::String(text) if !clean(text) => Err(pointer.as_text()),
            Value::Array(items) => {
                for (position, item) in items.iter().enumerate() {
                    walk(item, &pointer.child(&position.to_string()))?;
                }
                Ok(())
            }
            Value::Object(members) => {
                for (name, member) in members {
                    let here = pointer.child(name);
                    if !clean(name) {
                        return Err(here.as_text());
                    }
                    walk(member, &here)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    walk(detail, &pointer::Pointer::root()).map_err(|at| {
        DetailsFailure::of(
            index,
            at,
            "holds a control character or a formatting character",
        )
    })
}

/// Reads a JSON value, refusing a member named twice in one object and
/// nesting deeper than [`MAX_DETAILS_DEPTH`]. Why it refused is kept in
/// `refusal`.
struct Strict<'a> {
    depth: usize,
    refusal: &'a Cell<Option<&'static str>>,
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("not a JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        if self.depth > MAX_DETAILS_DEPTH {
            self.refusal.set(Some("nests more than 10 levels deep"));
            return Err(A::Error::custom("too deep"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Strict {
            depth: self.depth + 1,
            refusal: self.refusal,
        })? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        if self.depth > MAX_DETAILS_DEPTH {
            self.refusal.set(Some("nests more than 10 levels deep"));
            return Err(A::Error::custom("too deep"));
        }
        let mut members = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            if members.contains_key(&name) {
                self.refusal.set(Some("names a member twice in one object"));
                return Err(A::Error::custom("a member named twice"));
            }
            let value = map.next_value_seed(Strict {
                depth: self.depth + 1,
                refusal: self.refusal,
            })?;
            members.insert(name, value);
        }
        Ok(Value::Object(members))
    }
}

/// Checks the shape of read details: an array of 1 to 10 objects, each
/// with a `type` that is a string.
fn shaped(value: Value) -> Result<AuthorizationDetails, DetailsFailure> {
    let Value::Array(details) = value else {
        return Err(DetailsFailure::whole("is not a JSON array"));
    };
    if details.is_empty() {
        return Err(DetailsFailure::whole("holds no detail"));
    }
    if details.len() > MAX_DETAILS {
        return Err(DetailsFailure::whole("holds more than 10 details"));
    }
    for (index, detail) in details.iter().enumerate() {
        if !detail.is_object() {
            return Err(DetailsFailure::of(index, "", "is not a JSON object"));
        }
        if type_of(detail).is_none() {
            return Err(DetailsFailure::of(
                index,
                "/type",
                "is missing or is not a string",
            ));
        }
    }
    Ok(AuthorizationDetails(details))
}

/// How many arrays and objects a value nests, its own level counted.
fn depth_of(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth_of).max().unwrap_or(0),
        Value::Object(members) => 1 + members.values().map(depth_of).max().unwrap_or(0),
        _ => 0,
    }
}

/// Reads the parameter as a form or a query gives it, a string holding a
/// JSON array: its size, then its shape.
///
/// # Errors
///
/// Returns the first failure: larger than 8,192 bytes, not JSON, a member
/// named twice in one object, nested more than 10 deep, not an array of 1
/// to 10 objects each with a `type` that is a string.
pub fn read_details(text: &str) -> Result<AuthorizationDetails, DetailsFailure> {
    if text.len() > MAX_DETAILS_BYTES {
        return Err(DetailsFailure::whole("is larger than 8192 bytes"));
    }
    let refusal = Cell::new(None);
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let read = Strict {
        depth: 1,
        refusal: &refusal,
    }
    .deserialize(&mut deserializer)
    .and_then(|value| deserializer.end().map(|()| value));
    match read {
        Ok(value) => shaped(value),
        Err(_) => Err(DetailsFailure::whole(
            refusal.get().unwrap_or("is not JSON"),
        )),
    }
}

/// Reads the parameter as a request object or a signed request gives it,
/// a JSON array: a string there is refused. Its size is that of the array
/// as Hodor writes it compactly.
///
/// # Errors
///
/// Returns the first failure, as [`read_details`] does.
pub fn read_details_claim(value: &Value) -> Result<AuthorizationDetails, DetailsFailure> {
    if !value.is_array() {
        return Err(DetailsFailure::whole(
            "is not a JSON array: a request object holds it as one",
        ));
    }
    if value.to_string().len() > MAX_DETAILS_BYTES {
        return Err(DetailsFailure::whole("is larger than 8192 bytes"));
    }
    if depth_of(value) > MAX_DETAILS_DEPTH {
        return Err(DetailsFailure::whole("nests more than 10 levels deep"));
    }
    shaped(value.clone())
}

/// What a request object's `authorization_details` that is not an array
/// becomes among the request's parameters: never a value a form could
/// hold as JSON, so that the check refuses it as a request object's.
pub(crate) const NOT_AN_ARRAY: &str = "\u{0}not an array";

/// Reads the parameter among a request's parameters: as a form or a query
/// gives it, or as a checked request object gave it, written compactly,
/// [`NOT_AN_ARRAY`] when it was not an array there.
///
/// # Errors
///
/// Returns the first failure, as [`read_details`] does.
pub(crate) fn read_parameter(value: &str) -> Result<AuthorizationDetails, DetailsFailure> {
    if value == NOT_AN_ARRAY {
        return Err(DetailsFailure::whole(
            "is not a JSON array: a request object holds it as one",
        ));
    }
    read_details(value)
}

/// What the check of a sample detail against a type answers: the summary
/// of each language of the type.
pub type Summaries = BTreeMap<String, Vec<SummaryPart>>;

/// Checks one detail against `kind`, as a request would but for whether a
/// client may ask for the type: its size, its shape, its strings and its
/// schema. Answers the summaries the consent page would show.
///
/// # Errors
///
/// Returns the first failure.
pub fn check_sample(
    detail: &Value,
    kind: &AuthorizationDetailsType,
) -> Result<Summaries, DetailsFailure> {
    let details = read_details_claim(&Value::Array(vec![detail.clone()]))?;
    if type_of(detail) != Some(kind.type_name()) {
        return Err(DetailsFailure::of(
            0,
            "/type",
            "is not the type it is checked against",
        ));
    }
    details.check(&[kind.type_name().to_owned()], std::slice::from_ref(kind))?;
    Ok(kind.display().summaries(detail))
}

#[cfg(test)]
mod schema_tests;
#[cfg(test)]
mod tests;
