//! Hodor's own reading of a closed profile of JSON Schema draft 2020-12,
//! for the schema of a type of authorization details: which keywords it
//! reads, how a schema is checked when it is saved, and how a detail is
//! checked against it. Nothing is fetched, every object is closed, and
//! `pattern` is matched by the `regex` crate, in time linear in the text.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The schema of a
//! type", and Decision 0136.

use super::pointer::{Pointer, unescape_token};
use super::{json_equal, number_order};
use hodor_kernel::DomainError;
use regex::{Regex, RegexBuilder};
use serde_json::{Map, Number, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use time::format_description::well_known::Rfc3339;

/// The only `$schema` a schema may name.
pub const DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
/// The most bytes of a schema, as JSON.
pub(crate) const MAX_SCHEMA_BYTES: usize = 16 * 1024;
/// How deep schemas may be nested, `$ref` followed.
pub(crate) const MAX_SCHEMA_DEPTH: usize = 16;
/// The most entries of `$defs`.
pub(crate) const MAX_DEFINITIONS: usize = 32;
/// The most properties a schema defines, in all its nested schemas.
pub(crate) const MAX_PROPERTIES: usize = 200;
/// The longest `pattern`, in characters.
pub(crate) const MAX_PATTERN_LENGTH: usize = 200;
/// The largest compiled program of a `pattern`.
const MAX_PATTERN_PROGRAM_BYTES: usize = 256 * 1024;

/// The kinds of JSON value `type` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Object,
    Array,
    String,
    Number,
    Integer,
    Boolean,
    Null,
}

impl Kind {
    fn read(name: &str) -> Option<Self> {
        Some(match name {
            "object" => Self::Object,
            "array" => Self::Array,
            "string" => Self::String,
            "number" => Self::Number,
            "integer" => Self::Integer,
            "boolean" => Self::Boolean,
            "null" => Self::Null,
            _ => return None,
        })
    }

    fn holds(self, value: &Value) -> bool {
        match (self, value) {
            (Self::Object, Value::Object(_))
            | (Self::Array, Value::Array(_))
            | (Self::String, Value::String(_))
            | (Self::Number, Value::Number(_))
            | (Self::Boolean, Value::Bool(_))
            | (Self::Null, Value::Null) => true,
            (Self::Integer, Value::Number(number)) => is_integer(number),
            _ => false,
        }
    }
}

/// Whether a number is an integer, as JSON Schema reads one: `1.0` is.
fn is_integer(number: &Number) -> bool {
    number.is_i64() || number.is_u64() || number.as_f64().is_some_and(|f| f.fract() == 0.0)
}

/// A `format` that is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Uri,
    Date,
    DateTime,
}

/// One schema, compiled: the keywords it holds, its nested schemas by
/// their place in the arena.
#[derive(Debug, Clone, Default)]
struct Node {
    kinds: Option<Vec<Kind>>,
    allowed: Option<Vec<Value>>,
    constant: Option<Value>,
    properties: BTreeMap<String, usize>,
    required: Vec<String>,
    items: Option<usize>,
    min_items: Option<u64>,
    max_items: Option<u64>,
    unique_items: bool,
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<Regex>,
    format: Option<Format>,
    minimum: Option<Number>,
    maximum: Option<Number>,
    exclusive_minimum: Option<Number>,
    exclusive_maximum: Option<Number>,
    reference: Option<usize>,
}

/// Why a detail does not hold to its schema: where, as a JSON pointer,
/// and why. Never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaFailure {
    /// The member, as a JSON pointer from the detail.
    pub pointer: String,
    /// Why, in words.
    pub reason: &'static str,
}

/// A schema of a type, compiled once it has been checked.
#[derive(Debug, Clone)]
pub struct DetailsSchema {
    nodes: Vec<Node>,
}

fn invalid(pointer: &Pointer, reason: &str) -> DomainError {
    DomainError::invalid(
        "oauth.authorization_details_schema_invalid",
        "the schema is not JSON Schema as Hodor's profile of draft 2020-12 reads it",
    )
    .with_detail(format!("{}: {reason}", pointer.as_text()))
}

fn unsupported(pointer: &Pointer, keyword: &str) -> DomainError {
    DomainError::invalid(
        "oauth.authorization_details_schema_unsupported",
        "the schema uses a keyword outside Hodor's profile of JSON Schema 2020-12",
    )
    .with_detail(format!("{}: {keyword}", pointer.as_text()))
}

/// The compiler of one schema: the arena it fills, and the `$defs` it
/// resolves references to.
struct Compiler<'a> {
    nodes: Vec<Node>,
    definitions: BTreeMap<String, usize>,
    raw_definitions: Option<&'a Map<String, Value>>,
    properties: usize,
}

fn non_negative(value: &Value, pointer: &Pointer) -> Result<u64, DomainError> {
    value
        .as_u64()
        .ok_or_else(|| invalid(pointer, "is not a whole number of zero or more"))
}

fn number(value: &Value, pointer: &Pointer) -> Result<Number, DomainError> {
    match value {
        Value::Number(number) => Ok(number.clone()),
        _ => Err(invalid(pointer, "is not a number")),
    }
}

impl<'a> Compiler<'a> {
    /// Compiles the schema at `value`, placed at `pointer`, `depth` deep,
    /// into a new node, and answers its place.
    fn compile(
        &mut self,
        value: &Value,
        pointer: &Pointer,
        depth: usize,
    ) -> Result<usize, DomainError> {
        if depth > MAX_SCHEMA_DEPTH {
            return Err(invalid(pointer, "schemas are nested more than 16 deep"));
        }
        let Value::Object(members) = value else {
            return Err(invalid(pointer, "a schema is a JSON object"));
        };
        let place = self.nodes.len();
        self.nodes.push(Node::default());
        let mut node = Node::default();
        let at_top = pointer.is_root();
        for (keyword, given) in members {
            let here = pointer.child(keyword);
            match keyword.as_str() {
                "$schema" => {
                    if !at_top || given.as_str() != Some(DRAFT_2020_12) {
                        return Err(invalid(
                            &here,
                            "is given only at the top, as https://json-schema.org/draft/2020-12/schema",
                        ));
                    }
                }
                "type" => node.kinds = Some(read_kinds(given, &here)?),
                "enum" => match given {
                    Value::Array(values) if !values.is_empty() => {
                        node.allowed = Some(values.clone());
                    }
                    _ => return Err(invalid(&here, "is an array of at least one value")),
                },
                "const" => node.constant = Some(given.clone()),
                "properties" => {
                    let Value::Object(properties) = given else {
                        return Err(invalid(&here, "is an object of schemas"));
                    };
                    for (name, schema) in properties {
                        if at_top && name == "type" {
                            return Err(invalid(
                                &here.child(name),
                                "type is Hodor's member of every detail, not the schema's",
                            ));
                        }
                        self.properties += 1;
                        if self.properties > MAX_PROPERTIES {
                            return Err(invalid(
                                &here,
                                "the schema defines more than 200 properties",
                            ));
                        }
                        let child = self.compile(schema, &here.child(name), depth + 1)?;
                        node.properties.insert(name.clone(), child);
                    }
                }
                "required" => node.required = read_names(given, &here)?,
                "additionalProperties" => {
                    if given != &Value::Bool(false) {
                        return Err(invalid(
                            &here,
                            "is only false: every object of a detail is closed",
                        ));
                    }
                }
                "items" => node.items = Some(self.compile(given, &here, depth + 1)?),
                "minItems" => node.min_items = Some(non_negative(given, &here)?),
                "maxItems" => node.max_items = Some(non_negative(given, &here)?),
                "uniqueItems" => {
                    node.unique_items = given
                        .as_bool()
                        .ok_or_else(|| invalid(&here, "is true or false"))?;
                }
                "minLength" => node.min_length = Some(non_negative(given, &here)?),
                "maxLength" => node.max_length = Some(non_negative(given, &here)?),
                "pattern" => node.pattern = Some(read_pattern(given, &here)?),
                "format" => {
                    node.format = Some(match given.as_str() {
                        Some("uri") => Format::Uri,
                        Some("date") => Format::Date,
                        Some("date-time") => Format::DateTime,
                        _ => {
                            return Err(invalid(&here, "is uri, date or date-time"));
                        }
                    });
                }
                "minimum" => node.minimum = Some(number(given, &here)?),
                "maximum" => node.maximum = Some(number(given, &here)?),
                "exclusiveMinimum" => node.exclusive_minimum = Some(number(given, &here)?),
                "exclusiveMaximum" => node.exclusive_maximum = Some(number(given, &here)?),
                "$defs" => {
                    if !at_top {
                        return Err(invalid(&here, "is given only at the top of the schema"));
                    }
                    // Read once the rest of the top is: see `compile_schema`.
                }
                "$ref" => node.reference = Some(self.reference(given, &here, depth)?),
                "title" | "description" | "examples" | "$comment" => {}
                other => return Err(unsupported(&here, other)),
            }
        }
        self.nodes[place] = node;
        Ok(place)
    }

    /// The node a `$ref` names, compiling its definition the first time.
    fn reference(
        &mut self,
        given: &Value,
        pointer: &Pointer,
        depth: usize,
    ) -> Result<usize, DomainError> {
        let Some(target) = given.as_str() else {
            return Err(invalid(pointer, "is a text"));
        };
        let Some(name) = target.strip_prefix("#/$defs/") else {
            return Err(unsupported(pointer, "$ref to anything but #/$defs/<name>"));
        };
        if name.contains('/') {
            return Err(unsupported(pointer, "$ref to anything but #/$defs/<name>"));
        }
        let name = unescape_token(name).ok_or_else(|| invalid(pointer, "is not a JSON pointer"))?;
        if let Some(place) = self.definitions.get(&name) {
            return Ok(*place);
        }
        let definition = self
            .raw_definitions
            .and_then(|definitions| definitions.get(&name))
            .ok_or_else(|| invalid(pointer, "names a definition $defs does not hold"))?;
        // The place is taken before the definition is compiled, so that a
        // definition that refers to itself is found as a cycle afterwards
        // rather than compiled without end.
        let place = self.nodes.len();
        self.definitions.insert(name.clone(), place);
        let compiled = self.compile(
            definition,
            &Pointer::root().child("$defs").child(&name),
            depth + 1,
        )?;
        debug_assert_eq!(compiled, place);
        Ok(place)
    }
}

fn read_kinds(given: &Value, pointer: &Pointer) -> Result<Vec<Kind>, DomainError> {
    let names: Vec<&Value> = match given {
        Value::String(_) => vec![given],
        Value::Array(names) if !names.is_empty() => names.iter().collect(),
        _ => return Err(invalid(pointer, "is a type or an array of types")),
    };
    let mut kinds = Vec::with_capacity(names.len());
    for name in names {
        let kind = name.as_str().and_then(Kind::read).ok_or_else(|| {
            invalid(
                pointer,
                "names object, array, string, number, integer, boolean or null",
            )
        })?;
        if kinds.contains(&kind) {
            return Err(invalid(pointer, "names a type twice"));
        }
        kinds.push(kind);
    }
    Ok(kinds)
}

fn read_names(given: &Value, pointer: &Pointer) -> Result<Vec<String>, DomainError> {
    let Value::Array(names) = given else {
        return Err(invalid(pointer, "is an array of member names"));
    };
    let mut read: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let Some(name) = name.as_str() else {
            return Err(invalid(pointer, "is an array of member names"));
        };
        if read.iter().any(|known| known == name) {
            return Err(invalid(pointer, "names a member twice"));
        }
        read.push(name.to_owned());
    }
    Ok(read)
}

fn read_pattern(given: &Value, pointer: &Pointer) -> Result<Regex, DomainError> {
    let Some(pattern) = given.as_str() else {
        return Err(invalid(pointer, "is a text"));
    };
    if pattern.chars().count() > MAX_PATTERN_LENGTH {
        return Err(invalid(pointer, "is longer than 200 characters"));
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_PATTERN_PROGRAM_BYTES)
        .build()
        .map_err(|_| {
            invalid(
                pointer,
                "is not a regular expression the regex crate reads within 256 kibibytes: \
                 lookarounds and back-references are not read",
            )
        })
}

/// The places a node leads to: its properties, its items and its
/// reference.
fn edges(node: &Node) -> impl Iterator<Item = usize> + '_ {
    node.properties
        .values()
        .copied()
        .chain(node.items)
        .chain(node.reference)
}

impl DetailsSchema {
    /// Checks and compiles a schema, as it is saved.
    ///
    /// # Errors
    ///
    /// Returns `oauth.authorization_details_schema_unsupported` for a
    /// keyword outside the profile, or a `$ref` to anything but
    /// `#/$defs/<name>`, and `oauth.authorization_details_schema_invalid`
    /// for anything else that breaks its rule: each names the place by a
    /// JSON pointer.
    pub fn compile(schema: &Value) -> Result<Self, DomainError> {
        let root = Pointer::root();
        if serde_json::to_string(schema).map_or(usize::MAX, |text| text.len()) > MAX_SCHEMA_BYTES {
            return Err(invalid(&root, "the schema is larger than 16 kibibytes"));
        }
        let Value::Object(top) = schema else {
            return Err(invalid(&root, "a schema is a JSON object"));
        };
        if top.get("type").and_then(Value::as_str) != Some("object") {
            return Err(invalid(
                &root.child("type"),
                "the schema at the top is of type object",
            ));
        }
        let raw_definitions = match top.get("$defs") {
            None => None,
            Some(Value::Object(definitions)) if definitions.len() <= MAX_DEFINITIONS => {
                Some(definitions)
            }
            Some(Value::Object(_)) => {
                return Err(invalid(
                    &root.child("$defs"),
                    "holds more than 32 definitions",
                ));
            }
            Some(_) => {
                return Err(invalid(&root.child("$defs"), "is an object of schemas"));
            }
        };
        let mut compiler = Compiler {
            nodes: Vec::new(),
            definitions: BTreeMap::new(),
            raw_definitions,
            properties: 0,
        };
        let top_place = compiler.compile(schema, &root, 1)?;
        debug_assert_eq!(top_place, 0);
        // Every definition is checked, whether or not anything refers to it.
        if let Some(definitions) = raw_definitions {
            for name in definitions.keys() {
                if !compiler.definitions.contains_key(name) {
                    let reference = Value::String(format!("#/$defs/{}", escape_token(name)));
                    compiler.reference(&reference, &root.child("$defs").child(name), 1)?;
                }
            }
        }
        let schema = Self {
            nodes: compiler.nodes,
        };
        schema.check_acyclic_and_shallow()?;
        Ok(schema)
    }

    /// Refuses a schema whose references form a cycle, or whose nested
    /// schemas, references followed, are more than 16 deep.
    fn check_acyclic_and_shallow(&self) -> Result<(), DomainError> {
        // 0: not seen, 1: on the path, 2: done, with its depth below.
        let mut state = vec![0_u8; self.nodes.len()];
        let mut below = vec![0_usize; self.nodes.len()];
        for start in 0..self.nodes.len() {
            if state[start] == 0 {
                self.visit(start, &mut state, &mut below)?;
            }
        }
        if below[0] > MAX_SCHEMA_DEPTH {
            return Err(invalid(
                &Pointer::root(),
                "schemas are nested more than 16 deep, $ref followed",
            ));
        }
        Ok(())
    }

    fn visit(
        &self,
        place: usize,
        state: &mut [u8],
        below: &mut [usize],
    ) -> Result<usize, DomainError> {
        state[place] = 1;
        let mut deepest = 0;
        for next in edges(&self.nodes[place]) {
            let depth = match state[next] {
                0 => self.visit(next, state, below)?,
                1 => {
                    return Err(invalid(
                        &Pointer::root().child("$defs"),
                        "a $ref leads back to where it started: references form a cycle",
                    ));
                }
                _ => below[next],
            };
            deepest = deepest.max(depth);
        }
        state[place] = 2;
        below[place] = deepest + 1;
        Ok(deepest + 1)
    }

    /// The nodes that apply at `place`: it, then each it refers to.
    fn chain(&self, place: usize) -> impl Iterator<Item = &Node> + '_ {
        let mut next = Some(place);
        std::iter::from_fn(move || {
            let node = &self.nodes[next?];
            next = node.reference;
            Some(node)
        })
    }

    /// The schema of the member at `pointer` of a detail, references
    /// followed, if the schema defines one: properties of objects, and
    /// the items of an array for a segment that is an index.
    fn member(&self, pointer: &str) -> Option<usize> {
        let mut place = 0;
        for segment in Pointer::segments(pointer)? {
            place = self.chain(place).find_map(|node| {
                node.properties.get(&segment).copied().or_else(|| {
                    segment
                        .bytes()
                        .all(|b| b.is_ascii_digit())
                        .then_some(node.items)
                        .flatten()
                })
            })?;
        }
        Some(place)
    }

    /// Whether the member at `pointer` is defined and bounded to at most
    /// 100 characters, for a placeholder of a summary: a string whose
    /// `maxLength` is 100 or less, an `enum`, a `const`, a number, an
    /// integer, a boolean, or an array of those.
    #[must_use]
    pub fn is_bounded(&self, pointer: &str) -> bool {
        self.member(pointer)
            .is_some_and(|place| self.bounded_at(place, true))
    }

    fn bounded_at(&self, place: usize, array_allowed: bool) -> bool {
        let nodes: Vec<&Node> = self.chain(place).collect();
        if nodes
            .iter()
            .any(|node| node.allowed.is_some() || node.constant.is_some())
        {
            return true;
        }
        let Some(kinds) = nodes.iter().find_map(|node| node.kinds.as_ref()) else {
            return false;
        };
        let max_length = nodes.iter().filter_map(|node| node.max_length).min();
        kinds.iter().all(|kind| match kind {
            Kind::Number | Kind::Integer | Kind::Boolean | Kind::Null => true,
            Kind::String => max_length.is_some_and(|length| length <= 100),
            Kind::Array => {
                array_allowed
                    && nodes
                        .iter()
                        .find_map(|node| node.items)
                        .is_some_and(|items| self.bounded_at(items, false))
            }
            Kind::Object => false,
        })
    }

    /// Checks a detail against the schema, every object closed, the
    /// detail's own `type` apart.
    ///
    /// # Errors
    ///
    /// Returns the first failure, by the member's JSON pointer and why.
    pub fn check(&self, detail: &Value) -> Result<(), SchemaFailure> {
        self.check_at(0, detail, &Pointer::root(), true)
    }

    fn check_at(
        &self,
        place: usize,
        value: &Value,
        pointer: &Pointer,
        top: bool,
    ) -> Result<(), SchemaFailure> {
        let fail = |reason: &'static str| SchemaFailure {
            pointer: pointer.as_text(),
            reason,
        };
        let nodes: Vec<&Node> = self.chain(place).collect();
        for node in &nodes {
            if let Some(kinds) = &node.kinds
                && !kinds.iter().any(|kind| kind.holds(value))
            {
                return Err(fail("is not of a type the schema allows"));
            }
            if let Some(allowed) = &node.allowed
                && !allowed.iter().any(|one| json_equal(one, value))
            {
                return Err(fail("is not one of the values the schema allows"));
            }
            if let Some(constant) = &node.constant
                && !json_equal(constant, value)
            {
                return Err(fail("is not the value the schema requires"));
            }
            match value {
                Value::String(text) => check_text(node, text).map_err(fail)?,
                Value::Number(number) => check_number(node, number).map_err(fail)?,
                Value::Array(items) => {
                    check_array(node, items).map_err(fail)?;
                    if let Some(schema) = node.items {
                        for (index, item) in items.iter().enumerate() {
                            self.check_at(schema, item, &pointer.child(&index.to_string()), false)?;
                        }
                    }
                }
                Value::Object(members) => {
                    for name in &node.required {
                        if !members.contains_key(name) {
                            return Err(SchemaFailure {
                                pointer: pointer.child(name).as_text(),
                                reason: "is required and missing",
                            });
                        }
                    }
                    for (name, schema) in &node.properties {
                        if let Some(member) = members.get(name) {
                            self.check_at(*schema, member, &pointer.child(name), false)?;
                        }
                    }
                }
                Value::Bool(_) | Value::Null => {}
            }
        }
        // Every object is closed: a member that no schema of the chain
        // defines is refused, the detail's own `type` at the top apart. A
        // value an `enum` or a `const` allows is what it is, whole.
        let whole = nodes
            .iter()
            .any(|node| node.allowed.is_some() || node.constant.is_some());
        if let Value::Object(members) = value
            && !whole
        {
            for name in members.keys() {
                let defined = (top && name == "type")
                    || nodes.iter().any(|node| node.properties.contains_key(name));
                if !defined {
                    return Err(SchemaFailure {
                        pointer: pointer.child(name).as_text(),
                        reason: "is not a member the type defines",
                    });
                }
            }
        }
        Ok(())
    }
}

fn check_text(node: &Node, text: &str) -> Result<(), &'static str> {
    let length = text.chars().count() as u64;
    if node.min_length.is_some_and(|least| length < least) {
        return Err("is shorter than the schema allows");
    }
    if node.max_length.is_some_and(|most| length > most) {
        return Err("is longer than the schema allows");
    }
    if let Some(pattern) = &node.pattern
        && !pattern.is_match(text)
    {
        return Err("does not match the pattern");
    }
    match node.format {
        None => Ok(()),
        Some(Format::Uri) if is_absolute_uri(text) => Ok(()),
        Some(Format::Uri) => Err("is not an absolute URI"),
        Some(Format::Date) if is_date(text) => Ok(()),
        Some(Format::Date) => Err("is not a date as RFC 3339 writes one"),
        Some(Format::DateTime) if time::OffsetDateTime::parse(text, &Rfc3339).is_ok() => Ok(()),
        Some(Format::DateTime) => Err("is not a date and time as RFC 3339 writes one"),
    }
}

fn check_number(node: &Node, number: &Number) -> Result<(), &'static str> {
    let order = |bound: &Option<Number>| bound.as_ref().and_then(|b| number_order(number, b));
    if matches!(order(&node.minimum), Some(Ordering::Less)) {
        return Err("is less than the minimum");
    }
    if matches!(order(&node.maximum), Some(Ordering::Greater)) {
        return Err("is more than the maximum");
    }
    if matches!(
        order(&node.exclusive_minimum),
        Some(Ordering::Less | Ordering::Equal)
    ) {
        return Err("is not more than the exclusive minimum");
    }
    if matches!(
        order(&node.exclusive_maximum),
        Some(Ordering::Greater | Ordering::Equal)
    ) {
        return Err("is not less than the exclusive maximum");
    }
    Ok(())
}

fn check_array(node: &Node, items: &[Value]) -> Result<(), &'static str> {
    let count = items.len() as u64;
    if node.min_items.is_some_and(|least| count < least) {
        return Err("has fewer elements than the schema allows");
    }
    if node.max_items.is_some_and(|most| count > most) {
        return Err("has more elements than the schema allows");
    }
    if node.unique_items {
        for (index, item) in items.iter().enumerate() {
            if items[index + 1..]
                .iter()
                .any(|later| json_equal(item, later))
            {
                return Err("holds an element twice");
            }
        }
    }
    Ok(())
}

/// Whether `text` is an absolute URI (RFC 3986, section 4.3): a scheme,
/// then anything a URI may hold, percent-encoding well formed, and no
/// fragment.
fn is_absolute_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let mut letters = scheme.bytes();
    let scheme_ok = letters.next().is_some_and(|b| b.is_ascii_alphabetic())
        && letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok || rest.is_empty() || rest.contains('#') {
        return false;
    }
    let bytes = rest.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let b = bytes[index];
        if b == b'%' {
            let hex = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(index + 1) && hex(index + 2)) {
                return false;
            }
            index += 3;
            continue;
        }
        let allowed = b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=".contains(&b);
        if !allowed {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `text` is a full date of RFC 3339, `2026-12-06`, that the
/// calendar has.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, b)| index == 4 || index == 7 || b.is_ascii_digit())
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        text[0..4].parse::<i32>(),
        text[5..7].parse::<u8>(),
        text[8..10].parse::<u8>(),
    ) else {
        return false;
    };
    time::Month::try_from(month)
        .ok()
        .and_then(|month| time::Date::from_calendar_date(year, month, day).ok())
        .is_some()
}

/// A member name written as a segment of a JSON pointer.
fn escape_token(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}
