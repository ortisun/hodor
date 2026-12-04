//! Reading a list with one grammar: filters on the fields a list names, a
//! search of the start of its names, an order, and a cursor of that order.
//!
//! A context says what each of its lists may be filtered and sorted by, a
//! [`ListShape`]; a caller's request becomes a [`ListQuery`] checked
//! against it; a repository answers a page of it, on PostgreSQL through
//! one query builder and in memory through [`ListQuery::select`], which
//! orders and compares the same way. See `docs/api/admin-conventions.md`,
//! "Lists", and Decision 0109.

use crate::clock::Timestamp;
use crate::error::DomainError;
use crate::page::{Cursor, Page, PageRequest};
use std::cmp::Ordering;

/// The longest search, in characters.
pub const LONGEST_SEARCH: usize = 100;

/// The longest value of a filter, in characters.
pub const LONGEST_FILTER_VALUE: usize = 320;

/// The field every list is sorted by when the caller names none.
pub const DEFAULT_SORT: &str = "created_at";

/// What a field holds, which says how a filter's value is read and how
/// the field is ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Text, compared without regard to case: a filter matches the whole
    /// value, an order is the order of its lowercase bytes.
    Text,
    /// One of a few words, matched exactly.
    Choice(&'static [&'static str]),
    /// `true` or `false`.
    Boolean,
    /// A moment, ordered in time, to the microsecond.
    Time,
}

/// A field of a list, and whether the list may be filtered or sorted by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListField {
    /// Its name, as the answer's items name it.
    pub name: &'static str,
    /// What it holds.
    pub kind: FieldKind,
    /// Whether `filter[<name>]` is taken.
    pub filter: bool,
    /// Whether `sort=<name>` is taken.
    pub sort: bool,
}

impl ListField {
    /// A field the list is filtered by.
    #[must_use]
    pub const fn filter(name: &'static str, kind: FieldKind) -> Self {
        Self {
            name,
            kind,
            filter: true,
            sort: false,
        }
    }

    /// A field the list is sorted by.
    #[must_use]
    pub const fn sort(name: &'static str, kind: FieldKind) -> Self {
        Self {
            name,
            kind,
            filter: false,
            sort: true,
        }
    }

    /// A field the list is filtered and sorted by.
    #[must_use]
    pub const fn both(name: &'static str, kind: FieldKind) -> Self {
        Self {
            name,
            kind,
            filter: true,
            sort: true,
        }
    }
}

/// What a list may be read by: its fields, and what its search matches.
#[derive(Debug, PartialEq, Eq)]
pub struct ListShape {
    /// The list's name, for the messages of a refusal.
    pub name: &'static str,
    /// Its fields. `created_at` is among them, sortable: the default order.
    pub fields: &'static [ListField],
    /// The names whose start a search matches, as the documentation says
    /// them.
    pub search: &'static str,
}

impl ListShape {
    /// The field of that name.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&'static ListField> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// The fields the list is filtered by.
    pub fn filters(&self) -> impl Iterator<Item = &'static ListField> {
        self.fields.iter().filter(|field| field.filter)
    }

    /// The fields the list is sorted by.
    pub fn sorts(&self) -> impl Iterator<Item = &'static ListField> {
        self.fields.iter().filter(|field| field.sort)
    }

    fn names(fields: impl Iterator<Item = &'static ListField>) -> String {
        let names: Vec<&str> = fields.map(|field| field.name).collect();
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(", ")
        }
    }
}

/// A value of a field: what a filter compares, and where an order is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// Text, kept in lowercase.
    Text(String),
    /// A yes or a no.
    Boolean(bool),
    /// A moment, to the microsecond.
    Time(Timestamp),
}

impl FieldValue {
    /// Text as a list compares it: in lowercase.
    #[must_use]
    pub fn text(value: &str) -> Self {
        Self::Text(value.to_lowercase())
    }

    /// A moment as a list compares it: to the microsecond, as it is stored.
    #[must_use]
    pub fn time(value: Timestamp) -> Self {
        let nanoseconds = value.nanosecond();
        Self::Time(
            value
                .replace_nanosecond(nanoseconds - nanoseconds % 1_000)
                .unwrap_or(value),
        )
    }

    fn compare(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Text(one), Self::Text(other)) => one.as_bytes().cmp(other.as_bytes()),
            (Self::Boolean(one), Self::Boolean(other)) => one.cmp(other),
            (Self::Time(one), Self::Time(other)) => one.cmp(other),
            // A list orders by one field, so its values are of one kind.
            _ => Ordering::Equal,
        }
    }

    fn encode(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Boolean(value) => value.to_string(),
            Self::Time(moment) => (moment.unix_timestamp_nanos() / 1_000).to_string(),
        }
    }

    fn decode(kind: FieldKind, encoded: &str) -> Option<Self> {
        match kind {
            FieldKind::Text | FieldKind::Choice(_) => Some(Self::Text(encoded.to_owned())),
            FieldKind::Boolean => encoded.parse().ok().map(Self::Boolean),
            FieldKind::Time => {
                let microseconds: i128 = encoded.parse().ok()?;
                Timestamp::from_unix_timestamp_nanos(microseconds.checked_mul(1_000)?)
                    .ok()
                    .map(Self::Time)
            }
        }
    }
}

/// A filter of a list: the field, and the value it must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// The field's name.
    pub field: &'static str,
    /// The value, in lowercase when it is text.
    pub value: FieldValue,
}

/// The order of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sort {
    /// The field it orders by; the identifier orders items of one value.
    pub field: &'static str,
    /// What the field holds.
    pub kind: FieldKind,
    /// From the greatest value to the least.
    pub descending: bool,
}

impl Sort {
    fn spec(&self) -> String {
        if self.descending {
            format!("-{}", self.field)
        } else {
            self.field.to_owned()
        }
    }
}

/// Where a page ends: the value of the order's field, and the identifier,
/// of its last item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Position {
    /// The value of the field the list is sorted by.
    pub value: FieldValue,
    /// The item's identifier, in its canonical form.
    pub id: String,
}

impl Position {
    fn compare(&self, other: &Self) -> Ordering {
        self.value
            .compare(&other.value)
            .then_with(|| self.id.cmp(&other.id))
    }
}

/// A request for one page of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListQuery {
    shape: &'static ListShape,
    filters: Vec<Filter>,
    search: Option<String>,
    sort: Sort,
    limit: u32,
    after: Option<Position>,
}

/// A refusal whose message, which the caller reads, says what the list
/// takes.
fn query_invalid(message: String) -> DomainError {
    DomainError::invalid("request.query_invalid", message)
}

fn cursor_invalid() -> DomainError {
    DomainError::invalid(
        "request.cursor_invalid",
        "the cursor is not one of this list in this order; read the list again without it",
    )
}

impl ListQuery {
    /// The first page of the whole list, in its default order.
    #[must_use]
    pub fn first(shape: &'static ListShape, limit: u32) -> Self {
        Self {
            shape,
            filters: Vec::new(),
            search: None,
            sort: Self::default_sort(shape),
            limit: limit.clamp(1, PageRequest::MAX_LIMIT),
            after: None,
        }
    }

    fn default_sort(shape: &'static ListShape) -> Sort {
        Sort {
            field: DEFAULT_SORT,
            kind: shape
                .field(DEFAULT_SORT)
                .map_or(FieldKind::Time, |field| field.kind),
            descending: false,
        }
    }

    /// Reads a request for a page of the list: `filter[<field>]`,
    /// `search`, `sort`, `limit` and `cursor`, decoded. Other names are
    /// left to the caller.
    ///
    /// # Errors
    ///
    /// `request.query_invalid` for a field the list is not filtered or
    /// sorted by, a value the field cannot hold, a field filtered twice,
    /// a search longer than [`LONGEST_SEARCH`] or a limit outside 1 to
    /// 200; `request.cursor_invalid` for a cursor of another order, or
    /// none at all.
    pub fn read<'a>(
        shape: &'static ListShape,
        pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, DomainError> {
        let mut query = Self::first(shape, PageRequest::DEFAULT_LIMIT);
        let mut cursor = None;
        for (name, value) in pairs {
            if let Some(field) = name
                .strip_prefix("filter[")
                .and_then(|rest| rest.strip_suffix(']'))
            {
                query.add_filter(field, value)?;
                continue;
            }
            match name {
                "search" => {
                    if value.chars().count() > LONGEST_SEARCH {
                        return Err(query_invalid(format!(
                            "search is at most {LONGEST_SEARCH} characters"
                        )));
                    }
                    query.search = (!value.is_empty()).then(|| value.to_lowercase());
                }
                "sort" => {
                    let (descending, name) = match value.strip_prefix('-') {
                        Some(name) => (true, name),
                        None => (false, value),
                    };
                    let field = shape
                        .field(name)
                        .filter(|field| field.sort)
                        .ok_or_else(|| {
                            query_invalid(format!(
                                "{} is sorted by {}, each ascending or with - before it descending",
                                shape.name,
                                ListShape::names(shape.sorts())
                            ))
                        })?;
                    query.sort = Sort {
                        field: field.name,
                        kind: field.kind,
                        descending,
                    };
                }
                "limit" => {
                    query.limit = value
                        .parse()
                        .ok()
                        .filter(|limit| (1..=PageRequest::MAX_LIMIT).contains(limit))
                        .ok_or_else(|| {
                            query_invalid("limit must be a number from 1 to 200".to_owned())
                        })?;
                }
                "cursor" => cursor = Some(value),
                _ => {}
            }
        }
        match cursor {
            Some(cursor) => query.continued(&Cursor::new(cursor)),
            None => Ok(query),
        }
    }

    fn add_filter(&mut self, name: &str, value: &str) -> Result<(), DomainError> {
        let shape = self.shape;
        let field = shape
            .field(name)
            .filter(|field| field.filter)
            .ok_or_else(|| {
                query_invalid(format!(
                    "{} is filtered by {}",
                    shape.name,
                    ListShape::names(shape.filters())
                ))
            })?;
        if self.filter(field.name).is_some() {
            return Err(query_invalid(format!("filter[{name}] is given twice")));
        }
        let refused = |what: String| query_invalid(format!("filter[{name}] {what}"));
        let value = match field.kind {
            FieldKind::Text => {
                if value.is_empty() || value.chars().count() > LONGEST_FILTER_VALUE {
                    return Err(refused(format!(
                        "is 1 to {LONGEST_FILTER_VALUE} characters"
                    )));
                }
                FieldValue::text(value)
            }
            FieldKind::Choice(choices) => {
                if !choices.contains(&value) {
                    return Err(refused(format!("is one of {}", choices.join(", "))));
                }
                FieldValue::Text(value.to_owned())
            }
            FieldKind::Boolean => FieldValue::Boolean(
                value
                    .parse()
                    .map_err(|_| refused("is true or false".to_owned()))?,
            ),
            FieldKind::Time => return Err(refused("is not taken".to_owned())),
        };
        self.filters.push(Filter {
            field: field.name,
            value,
        });
        Ok(())
    }

    /// The same request, from where `cursor` says the last page ended.
    ///
    /// # Errors
    ///
    /// `request.cursor_invalid` when the cursor was not made by a list in
    /// this order.
    pub fn continued(&self, cursor: &Cursor) -> Result<Self, DomainError> {
        let decoded = decode_hex(cursor.as_str()).ok_or_else(cursor_invalid)?;
        let (spec, rest) = decoded.split_once('\n').ok_or_else(cursor_invalid)?;
        let (value, id) = rest.rsplit_once('\n').ok_or_else(cursor_invalid)?;
        if spec != self.sort.spec() || id.is_empty() {
            return Err(cursor_invalid());
        }
        let value = FieldValue::decode(self.sort.kind, value).ok_or_else(cursor_invalid)?;
        Ok(Self {
            after: Some(Position {
                value,
                id: id.to_owned(),
            }),
            ..self.clone()
        })
    }

    /// The list it reads.
    #[must_use]
    pub const fn shape(&self) -> &'static ListShape {
        self.shape
    }

    /// The filters, all of which an item must match.
    #[must_use]
    pub fn filters(&self) -> &[Filter] {
        &self.filters
    }

    /// The value a field is filtered to, if it is.
    #[must_use]
    pub fn filter(&self, field: &str) -> Option<&FieldValue> {
        self.filters
            .iter()
            .find(|filter| filter.field == field)
            .map(|filter| &filter.value)
    }

    /// The search, in lowercase: the start of a name of each item.
    #[must_use]
    pub fn search(&self) -> Option<&str> {
        self.search.as_deref()
    }

    /// The order.
    #[must_use]
    pub const fn sort(&self) -> Sort {
        self.sort
    }

    /// How many items a page holds at most.
    #[must_use]
    pub const fn limit(&self) -> u32 {
        self.limit
    }

    /// Where the previous page ended, if this is not the first.
    #[must_use]
    pub const fn after(&self) -> Option<&Position> {
        self.after.as_ref()
    }

    /// A page of what a repository found: up to one more item than the
    /// limit, in the order, each with its position. The one more says a
    /// next page exists; the cursor is the position of the page's last.
    #[must_use]
    pub fn page<T>(&self, mut found: Vec<(T, Position)>) -> Page<T> {
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let more = found.len() > limit;
        found.truncate(limit);
        let next_cursor = more.then(|| found.last()).flatten().map(|(_, position)| {
            Cursor::new(encode_hex(&format!(
                "{}\n{}\n{}",
                self.sort.spec(),
                position.value.encode(),
                position.id
            )))
        });
        Page {
            items: found.into_iter().map(|(item, _)| item).collect(),
            next_cursor,
        }
    }

    /// The page of `items` this query reads, for a repository that holds
    /// its items in memory: those that match every filter and the search,
    /// in the order, after the cursor. It orders and compares as the
    /// query of PostgreSQL does.
    ///
    /// `value` gives an item's value of a field it is sorted by, `matches`
    /// whether it matches a filter, `named` whether one of its names
    /// starts with the (lowercase) search, and `id` its identifier.
    pub fn select<T>(
        &self,
        items: impl IntoIterator<Item = T>,
        value: impl Fn(&T, &str) -> FieldValue,
        matches: impl Fn(&T, &Filter) -> bool,
        named: impl Fn(&T, &str) -> bool,
        id: impl Fn(&T) -> String,
    ) -> Page<T> {
        let mut found: Vec<(T, Position)> = items
            .into_iter()
            .filter(|item| self.filters.iter().all(|filter| matches(item, filter)))
            .filter(|item| self.search().is_none_or(|search| named(item, search)))
            .map(|item| {
                let position = Position {
                    value: value(&item, self.sort.field),
                    id: id(&item),
                };
                (item, position)
            })
            .collect();
        let descending = self.sort.descending;
        found.sort_by(|(_, one), (_, other)| {
            let order = one.compare(other);
            if descending { order.reverse() } else { order }
        });
        if let Some(after) = &self.after {
            found.retain(|(_, position)| {
                let order = position.compare(after);
                if descending {
                    order == Ordering::Less
                } else {
                    order == Ordering::Greater
                }
            });
        }
        found.truncate(usize::try_from(self.limit).unwrap_or(usize::MAX) + 1);
        self.page(found)
    }
}

fn encode_hex(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUSES: &[&str] = &["active", "suspended"];
    const PEOPLE: ListShape = ListShape {
        name: "people",
        fields: &[
            ListField::both("name", FieldKind::Text),
            ListField::filter("status", FieldKind::Choice(STATUSES)),
            ListField::filter("admin", FieldKind::Boolean),
            ListField::sort("created_at", FieldKind::Time),
        ],
        search: "the name",
    };

    #[derive(Debug, Clone, PartialEq)]
    struct Person {
        id: String,
        name: &'static str,
        status: &'static str,
        admin: bool,
        created_at: Timestamp,
    }

    fn people() -> Vec<Person> {
        let at =
            |seconds: i64| Timestamp::from_unix_timestamp(1_800_000_000 + seconds).expect("moment");
        vec![
            Person {
                id: "a3".into(),
                name: "Bia",
                status: "active",
                admin: false,
                created_at: at(3),
            },
            Person {
                id: "a1".into(),
                name: "ana",
                status: "active",
                admin: true,
                created_at: at(1),
            },
            Person {
                id: "a2".into(),
                name: "Ana",
                status: "suspended",
                admin: false,
                created_at: at(1),
            },
            Person {
                id: "a4".into(),
                name: "Caio",
                status: "active",
                admin: false,
                created_at: at(4),
            },
        ]
    }

    fn read(query: &str) -> Result<ListQuery, DomainError> {
        let pairs: Vec<(&str, &str)> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
            .collect();
        ListQuery::read(&PEOPLE, pairs)
    }

    fn select(query: &ListQuery) -> Page<Person> {
        query.select(
            people(),
            |person, field| match field {
                "name" => FieldValue::text(person.name),
                _ => FieldValue::time(person.created_at),
            },
            |person, filter| match filter.field {
                "name" => filter.value == FieldValue::text(person.name),
                "status" => filter.value == FieldValue::Text(person.status.to_owned()),
                _ => filter.value == FieldValue::Boolean(person.admin),
            },
            |person, search| person.name.to_lowercase().starts_with(search),
            |person| person.id.clone(),
        )
    }

    fn ids(page: &Page<Person>) -> Vec<&str> {
        page.items.iter().map(|person| person.id.as_str()).collect()
    }

    #[test]
    fn a_list_is_read_by_its_fields_in_its_default_order() {
        let query = read("").expect("query");
        assert_eq!(query.sort().field, "created_at");
        // Two of one moment are in the order of their identifiers.
        assert_eq!(ids(&select(&query)), ["a1", "a2", "a3", "a4"]);
        let active = read("filter[status]=active&filter[admin]=false").expect("query");
        assert_eq!(ids(&select(&active)), ["a3", "a4"]);
        let named = read("filter[name]=ANA").expect("query");
        assert_eq!(ids(&select(&named)), ["a1", "a2"], "without regard to case");
    }

    #[test]
    fn a_search_matches_the_start_of_a_name_without_regard_to_case() {
        assert_eq!(
            ids(&select(&read("search=AN").expect("query"))),
            ["a1", "a2"]
        );
        assert_eq!(
            ids(&select(&read("search=na").expect("query"))),
            Vec::<&str>::new()
        );
        assert_eq!(ids(&select(&read("search=").expect("query"))).len(), 4);
    }

    #[test]
    fn a_list_sorted_either_way_is_paged_with_a_cursor_of_that_order() {
        let query = read("sort=-name&limit=2").expect("query");
        let first = select(&query);
        assert_eq!(ids(&first), ["a4", "a3"]);
        let cursor = first.next_cursor.expect("more");
        let second = select(&query.continued(&cursor).expect("continued"));
        assert_eq!(
            ids(&second),
            ["a2", "a1"],
            "ties in the order of identifiers, reversed"
        );
        assert!(second.next_cursor.is_none());

        let by_time = read("sort=created_at&limit=3").expect("query");
        let first = select(&by_time);
        assert_eq!(ids(&first), ["a1", "a2", "a3"]);
        let rest = select(
            &by_time
                .continued(&first.next_cursor.expect("more"))
                .expect("on"),
        );
        assert_eq!(ids(&rest), ["a4"]);

        // A cursor of one order is refused in another.
        let other = read("sort=name").expect("query");
        assert_eq!(
            other.continued(&cursor).expect_err("another order").code(),
            "request.cursor_invalid"
        );
        for garbage in ["zz", "0a", "6e616d65"] {
            assert_eq!(
                other
                    .continued(&Cursor::new(garbage))
                    .expect_err(garbage)
                    .code(),
                "request.cursor_invalid"
            );
        }
    }

    #[test]
    fn what_a_list_is_not_read_by_is_refused() {
        for bad in [
            "filter[nickname]=x",
            "filter[created_at]=1",
            "filter[status]=gone",
            "filter[admin]=yes",
            "filter[name]=",
            "filter[status]=active&filter[status]=suspended",
            "sort=status",
            "sort=-",
            "limit=0",
            "limit=201",
            "limit=many",
        ] {
            assert_eq!(
                read(bad).expect_err(bad).code(),
                "request.query_invalid",
                "{bad}"
            );
        }
        let long = format!("search={}", "a".repeat(LONGEST_SEARCH + 1));
        assert_eq!(
            read(&long).expect_err("long").code(),
            "request.query_invalid"
        );
        let error = read("sort=status").expect_err("refused");
        assert!(
            error.message().contains("name, created_at"),
            "{}",
            error.message()
        );
        // Names a list does not use are left alone.
        assert!(read("expand=everything").is_ok());
    }

    #[test]
    fn a_moment_is_kept_to_the_microsecond_in_a_cursor() {
        let moment =
            Timestamp::from_unix_timestamp_nanos(1_800_000_000_123_456_789).expect("moment");
        let value = FieldValue::time(moment);
        let decoded = FieldValue::decode(FieldKind::Time, &value.encode()).expect("decoded");
        assert_eq!(decoded, value);
        assert_eq!(
            FieldValue::decode(FieldKind::Time, "1800000000123456"),
            Some(FieldValue::Time(
                Timestamp::from_unix_timestamp_nanos(1_800_000_000_123_456_000).expect("moment")
            ))
        );
    }
}
