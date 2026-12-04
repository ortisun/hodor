//! The options every list command takes, and the reading of every page.
//!
//! Specified in `docs/api/admin-conventions.md`, "Lists": the options are
//! the parameters of the list in the administration interface, read by the
//! same [`ListQuery`], so a field or a value the interface refuses is
//! refused here with the same code.

use hodor_kernel::list::{ListQuery, ListShape};
use hodor_kernel::{DomainError, Page};
use std::future::Future;

/// The most items a page holds; the commands read every page.
const PAGE: &str = "200";

/// The options of a list command.
#[derive(Debug, Clone, Default, clap::Args)]
pub(crate) struct ListOptions {
    /// A field and the value it must hold, as `status=active`. Repeat it
    /// for several; an item holds every one.
    #[arg(long = "filter", value_name = "FIELD=VALUE")]
    filters: Vec<String>,
    /// The start of a name, without regard to case.
    #[arg(long)]
    search: Option<String>,
    /// The field to sort by, or `-` and the field to sort by it
    /// descending. By default, the moment each item was made.
    #[arg(long, allow_hyphen_values = true)]
    sort: Option<String>,
}

impl ListOptions {
    /// The query of the first page of `shape` these options ask for.
    ///
    /// # Errors
    ///
    /// `request.query_invalid` for a filter not written `<field>=<value>`,
    /// and whatever [`ListQuery::read`] refuses.
    pub(crate) fn query(&self, shape: &'static ListShape) -> Result<ListQuery, DomainError> {
        let mut pairs = vec![("limit".to_owned(), PAGE.to_owned())];
        for filter in &self.filters {
            let (field, value) = filter.split_once('=').ok_or_else(|| {
                DomainError::invalid(
                    "request.query_invalid",
                    format!("the filter {filter} is not written <field>=<value>"),
                )
            })?;
            pairs.push((format!("filter[{field}]"), value.to_owned()));
        }
        if let Some(search) = &self.search {
            pairs.push(("search".to_owned(), search.clone()));
        }
        if let Some(sort) = &self.sort {
            pairs.push(("sort".to_owned(), sort.clone()));
        }
        ListQuery::read(
            shape,
            pairs
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        )
    }
}

/// Every item of the list `query` reads, page after page.
///
/// # Errors
///
/// Whatever reading a page returns.
pub(crate) async fn every<T, F, R>(query: ListQuery, mut read: F) -> Result<Vec<T>, DomainError>
where
    F: FnMut(ListQuery) -> R,
    R: Future<Output = Result<Page<T>, DomainError>>,
{
    let mut items = Vec::new();
    let mut next = query.clone();
    loop {
        let page = read(next.clone()).await?;
        items.extend(page.items);
        match page.next_cursor {
            Some(cursor) => next = query.continued(&cursor)?,
            None => return Ok(items),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::list::FieldValue;

    fn options(filters: &[&str], search: Option<&str>, sort: Option<&str>) -> ListOptions {
        ListOptions {
            filters: filters.iter().map(|filter| (*filter).to_owned()).collect(),
            search: search.map(str::to_owned),
            sort: sort.map(str::to_owned),
        }
    }

    #[test]
    fn the_options_are_the_parameters_of_the_list() {
        let shape = &hodor_identity::api::USERS;
        let query = options(
            &["status=suspended", "email=Ana@Example.com"],
            Some("An"),
            Some("-created_at"),
        )
        .query(shape)
        .expect("read");
        assert_eq!(query.filter("status"), Some(&FieldValue::text("suspended")));
        assert_eq!(
            query.filter("email"),
            Some(&FieldValue::text("ana@example.com"))
        );
        assert_eq!(query.search(), Some("an"));
        assert!(query.sort().descending);
        assert_eq!(query.sort().field, "created_at");
        assert_eq!(query.limit(), 200);

        for wrong in [
            options(&["status"], None, None),
            options(&["nickname=x"], None, None),
            options(&[], None, Some("email")),
        ] {
            assert_eq!(
                wrong.query(shape).expect_err("refused").code(),
                "request.query_invalid"
            );
        }
    }
}
