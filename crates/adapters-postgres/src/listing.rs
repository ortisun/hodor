//! One query for every list the administration interface reads with
//! filters, a search, an order and a cursor: a [`Listed`] says how a
//! list's fields are read from its table, and [`find`] answers the
//! identifiers of a page, each with its position, in the tenant the unit
//! of work is bound to. See `docs/api/admin-conventions.md`, "Lists".

use crate::uow::database_error;
use hodor_kernel::list::{FieldKind, FieldValue, ListQuery, Position};
use hodor_kernel::{DomainError, Timestamp};
use sqlx::types::Uuid;
use sqlx::{PgConnection, Postgres, QueryBuilder, Row};

/// A value bound in a list's query.
#[derive(Debug, Clone)]
pub(crate) enum Bound {
    Text(String),
    Uuid(Uuid),
    Boolean(bool),
    Time(Timestamp),
}

impl From<&FieldValue> for Bound {
    fn from(value: &FieldValue) -> Self {
        match value {
            FieldValue::Text(text) => Self::Text(text.clone()),
            FieldValue::Boolean(value) => Self::Boolean(*value),
            FieldValue::Time(moment) => Self::Time(*moment),
        }
    }
}

/// How a list is read from its table. Every condition and expression
/// names the table `row`; a condition holds `$value` once, where its value
/// is bound.
#[derive(Debug)]
pub(crate) struct Listed {
    /// The table, as `<schema>.<table> AS row`.
    pub from: &'static str,
    /// Per field filtered by, the condition: `row.status = $value`.
    pub filters: &'static [(&'static str, &'static str)],
    /// Per field sorted by, the expression of its value as it is ordered:
    /// a text field in lowercase in the `C` collation, so that it orders
    /// by bytes as `ListQuery::select` does, written as an index of it is.
    pub sorts: &'static [(&'static str, &'static str)],
    /// The conditions one of which a search matches, `$value` being the
    /// pattern of the start of a name in lowercase:
    /// `lower(row.name) COLLATE "C" LIKE $value`.
    pub search: &'static [&'static str],
}

fn push_condition(query: &mut QueryBuilder<Postgres>, condition: &str, value: Bound) {
    let (before, after) = condition.split_once("$value").unwrap_or((condition, ""));
    query.push(before.to_owned());
    match value {
        Bound::Text(text) => query.push_bind(text),
        Bound::Uuid(id) => query.push_bind(id),
        Bound::Boolean(value) => query.push_bind(value),
        Bound::Time(moment) => query.push_bind(moment),
    };
    query.push(after.to_owned());
}

/// The pattern of a search: what starts with it, `%` and `_` taken as
/// they are.
fn pattern(search: &str) -> String {
    let mut escaped = String::with_capacity(search.len() + 1);
    for character in search.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped.push('%');
    escaped
}

/// The identifiers of the page `query` asks for, each with its position,
/// up to one more than the limit, of the rows of the unit of work's
/// tenant that also meet `scope`: conditions of the list itself, each with
/// its value, such as the application of a list of clients.
///
/// # Errors
///
/// Returns an error if storage fails, or `Internal` if a field of the
/// query has no expression in `listed`.
pub(crate) async fn find(
    connection: &mut PgConnection,
    tenant: Uuid,
    listed: &Listed,
    scope: &[(&str, Bound)],
    query: &ListQuery,
) -> Result<Vec<(Uuid, Position)>, DomainError> {
    let unknown = |field: &str| {
        DomainError::internal(
            "storage.list_field_unknown",
            format!("the list has no column for {field}"),
        )
    };
    let sort = query.sort();
    let expression = listed
        .sorts
        .iter()
        .find(|(field, _)| *field == sort.field)
        .map(|(_, expression)| *expression)
        .ok_or_else(|| unknown(sort.field))?;
    let ordered = format!("({expression})");

    let mut builder: QueryBuilder<Postgres> = QueryBuilder::new("SELECT row.id, ");
    builder.push(ordered.clone());
    builder.push(" AS position FROM ");
    builder.push(listed.from);
    builder.push(" WHERE row.tenant_id = ");
    builder.push_bind(tenant);
    for (condition, value) in scope {
        builder.push(" AND ");
        push_condition(&mut builder, condition, value.clone());
    }
    for filter in query.filters() {
        let condition = listed
            .filters
            .iter()
            .find(|(field, _)| *field == filter.field)
            .map(|(_, condition)| *condition)
            .ok_or_else(|| unknown(filter.field))?;
        builder.push(" AND ");
        push_condition(&mut builder, condition, Bound::from(&filter.value));
    }
    if let Some(search) = query.search() {
        builder.push(" AND (");
        for (index, condition) in listed.search.iter().enumerate() {
            if index > 0 {
                builder.push(" OR ");
            }
            push_condition(&mut builder, condition, Bound::Text(pattern(search)));
        }
        builder.push(")");
    }
    let (comparison, direction) = if sort.descending {
        ("<", "DESC")
    } else {
        (">", "ASC")
    };
    if let Some(after) = query.after() {
        let id = Uuid::parse_str(&after.id).map_err(|_| {
            DomainError::invalid(
                "request.cursor_invalid",
                "the cursor is not one of this list in this order; read the list again without it",
            )
        })?;
        builder.push(format!(" AND ({ordered}, row.id) {comparison} ("));
        match &after.value {
            FieldValue::Text(text) => builder.push_bind(text.clone()),
            FieldValue::Boolean(value) => builder.push_bind(*value),
            FieldValue::Time(moment) => builder.push_bind(*moment),
        };
        builder.push(", ");
        builder.push_bind(id);
        builder.push(")");
    }
    builder.push(format!(
        " ORDER BY {ordered} {direction}, row.id {direction} LIMIT "
    ));
    builder.push_bind(i64::from(query.limit()) + 1);

    let rows = builder
        .build()
        .fetch_all(connection)
        .await
        .map_err(|error| database_error(&error))?;
    rows.iter()
        .map(|row| {
            let id: Uuid = row.try_get("id").map_err(|error| database_error(&error))?;
            let value = match sort.kind {
                FieldKind::Text | FieldKind::Choice(_) => FieldValue::Text(
                    row.try_get("position")
                        .map_err(|error| database_error(&error))?,
                ),
                FieldKind::Boolean => FieldValue::Boolean(
                    row.try_get("position")
                        .map_err(|error| database_error(&error))?,
                ),
                FieldKind::Time => FieldValue::time(
                    row.try_get("position")
                        .map_err(|error| database_error(&error))?,
                ),
            };
            Ok((
                id,
                Position {
                    value,
                    id: id.to_string(),
                },
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::pattern;

    #[test]
    fn a_search_is_the_start_of_a_name_with_its_wildcards_taken_as_they_are() {
        assert_eq!(pattern("ana"), "ana%");
        assert_eq!(pattern("50%_a\\b"), "50\\%\\_a\\\\b%");
    }
}
