//! The language of a version of a template: a tag such as `en` or `pt-BR`,
//! and the order in which a message's version is chosen.
//!
//! See `docs/architecture/contexts/notification.md`, "Versions per
//! template and language" and "Choosing the version".

use hodor_kernel::DomainError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// The most languages a tenant writes in.
pub const MOST_LANGUAGES: usize = 10;

/// A language of two or three lowercase letters, optionally followed by a
/// hyphen and a region of two uppercase letters: `en`, `pt-BR`, `fr-CA`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LanguageTag(String);

impl LanguageTag {
    /// Reads a tag written in either case, and writes it in its form:
    /// `pt-br` becomes `pt-BR`.
    ///
    /// # Errors
    ///
    /// Returns `notification.language_invalid` for anything else.
    pub fn parse(written: &str) -> Result<Self, DomainError> {
        let refused = || {
            DomainError::invalid(
                "notification.language_invalid",
                format!(
                    "a language is two or three letters, optionally a hyphen and a region of two \
                     letters, such as en or pt-BR, not {written:?}"
                ),
            )
        };
        let (language, region) = match written.split_once('-') {
            Some((language, region)) => (language, Some(region)),
            None => (written, None),
        };
        if !(2..=3).contains(&language.len()) || !language.bytes().all(|b| b.is_ascii_alphabetic())
        {
            return Err(refused());
        }
        let mut tag = language.to_ascii_lowercase();
        if let Some(region) = region {
            if region.len() != 2 || !region.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(refused());
            }
            tag.push('-');
            tag.push_str(&region.to_ascii_uppercase());
        }
        Ok(Self(tag))
    }

    /// English, the language messages fall back to last.
    #[must_use]
    pub fn english() -> Self {
        Self("en".to_owned())
    }

    /// The tag as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The language without its region: `pt` of `pt-BR`.
    #[must_use]
    pub fn language(&self) -> &str {
        self.0.split('-').next().unwrap_or(&self.0)
    }

    /// Whether the tag names a region.
    #[must_use]
    pub fn has_region(&self) -> bool {
        self.0.contains('-')
    }

    /// The best tag for a locale a message was asked in, which may be
    /// written loosely, such as `pt_br` or `en-GB-oxendict`: its language
    /// and, when the next part is a region, that region. `None` when it
    /// names no language this form can write.
    #[must_use]
    pub fn of_locale(locale: &str) -> Option<Self> {
        let mut parts = locale.split(['-', '_']);
        let language = parts.next()?;
        if let Some(region) = parts.next()
            && let Ok(tag) = Self::parse(&format!("{language}-{region}"))
        {
            return Some(tag);
        }
        Self::parse(language).ok()
    }
}

impl TryFrom<String> for LanguageTag {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<LanguageTag> for String {
    fn from(tag: LanguageTag) -> Self {
        tag.0
    }
}

impl fmt::Display for LanguageTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whose words a message is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateSource {
    /// The tenant's version.
    Tenant,
    /// Hodor's own.
    BuiltIn,
}

impl TemplateSource {
    /// The name the source is reported under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::BuiltIn => "built_in",
        }
    }
}

/// Chooses the version a message is written in: for the message's
/// language, then the tenant's default language, then English, in turn,
/// the tenant's version in exactly that tag, then the tenant's version in
/// the same language with another region or none, the one without a
/// region first and then by tag, then Hodor's own in that language. The
/// first found is answered, with whose it is.
///
/// `tenant` is the tags of the tenant's versions of the template;
/// `built_in` those of Hodor's own. Answers `None` only when neither has
/// any version in any of the three languages, which cannot happen while
/// Hodor writes every template in English.
#[must_use]
pub fn choose(
    asked: Option<&LanguageTag>,
    default: Option<&LanguageTag>,
    tenant: &[LanguageTag],
    built_in: &[LanguageTag],
) -> Option<(LanguageTag, TemplateSource)> {
    let english = LanguageTag::english();
    for wanted in [asked, default, Some(&english)].into_iter().flatten() {
        if let Some(exact) = tenant.iter().find(|tag| *tag == wanted) {
            return Some((exact.clone(), TemplateSource::Tenant));
        }
        let mut same: Vec<&LanguageTag> = tenant
            .iter()
            .filter(|tag| tag.language() == wanted.language())
            .collect();
        same.sort_by_key(|tag| (tag.has_region(), tag.as_str().to_owned()));
        if let Some(first) = same.first() {
            return Some(((*first).clone(), TemplateSource::Tenant));
        }
        let mut own: Vec<&LanguageTag> = built_in
            .iter()
            .filter(|tag| tag.language() == wanted.language())
            .collect();
        own.sort_by_key(|tag| (*tag != wanted, tag.has_region(), tag.as_str().to_owned()));
        if let Some(first) = own.first() {
            return Some(((*first).clone(), TemplateSource::BuiltIn));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(written: &str) -> LanguageTag {
        LanguageTag::parse(written).expect("a tag")
    }

    fn tags(written: &[&str]) -> Vec<LanguageTag> {
        written.iter().map(|w| tag(w)).collect()
    }

    #[test]
    fn a_tag_is_written_in_its_form() {
        assert_eq!(tag("pt-br").as_str(), "pt-BR");
        assert_eq!(tag("EN").as_str(), "en");
        assert_eq!(tag("fil").as_str(), "fil");
        assert_eq!(tag("fr-ca").language(), "fr");
        for refused in [
            "", "e", "engl", "en-", "en-GBR", "en_GB", "e1", "pt-B1", "en-GB-x",
        ] {
            let error = LanguageTag::parse(refused).expect_err(refused);
            assert_eq!(error.code(), "notification.language_invalid");
        }
    }

    #[test]
    fn a_locale_written_loosely_gives_its_tag() {
        assert_eq!(LanguageTag::of_locale("pt_br"), Some(tag("pt-BR")));
        assert_eq!(LanguageTag::of_locale("en-GB-oxendict"), Some(tag("en-GB")));
        assert_eq!(LanguageTag::of_locale("zh-Hant-TW"), Some(tag("zh")));
        assert_eq!(LanguageTag::of_locale("x"), None);
    }

    #[test]
    fn the_language_matters_more_than_whose_words_they_are() {
        let built_in = tags(&["en", "pt-BR"]);
        // pt-PT: the tenant's pt-BR, before Hodor's pt-BR.
        assert_eq!(
            choose(
                Some(&tag("pt-PT")),
                None,
                &tags(&["en", "pt-BR"]),
                &built_in
            ),
            Some((tag("pt-BR"), TemplateSource::Tenant))
        );
        // Hodor's pt-BR before the tenant's English.
        assert_eq!(
            choose(Some(&tag("pt-PT")), None, &tags(&["en"]), &built_in),
            Some((tag("pt-BR"), TemplateSource::BuiltIn))
        );
        // Exactly the tag first.
        assert_eq!(
            choose(
                Some(&tag("fr-CA")),
                None,
                &tags(&["fr", "fr-CA"]),
                &built_in
            ),
            Some((tag("fr-CA"), TemplateSource::Tenant))
        );
        // The one without a region, then by tag.
        assert_eq!(
            choose(
                Some(&tag("fr-BE")),
                None,
                &tags(&["fr-FR", "fr-CA", "fr"]),
                &built_in
            ),
            Some((tag("fr"), TemplateSource::Tenant))
        );
        assert_eq!(
            choose(
                Some(&tag("fr-BE")),
                None,
                &tags(&["fr-FR", "fr-CA"]),
                &built_in
            ),
            Some((tag("fr-CA"), TemplateSource::Tenant))
        );
    }

    #[test]
    fn a_language_nobody_writes_falls_back_to_the_default_then_english() {
        let built_in = tags(&["en", "pt-BR"]);
        assert_eq!(
            choose(Some(&tag("de")), Some(&tag("pt-BR")), &[], &built_in),
            Some((tag("pt-BR"), TemplateSource::BuiltIn))
        );
        assert_eq!(
            choose(
                Some(&tag("de")),
                Some(&tag("es")),
                &tags(&["es"]),
                &built_in
            ),
            Some((tag("es"), TemplateSource::Tenant))
        );
        assert_eq!(
            choose(None, None, &tags(&["es"]), &built_in),
            Some((tag("en"), TemplateSource::BuiltIn))
        );
        assert_eq!(
            choose(Some(&tag("de")), None, &tags(&["en-GB"]), &built_in),
            Some((tag("en-GB"), TemplateSource::Tenant))
        );
        assert_eq!(choose(Some(&tag("de")), None, &[], &[]), None);
    }
}
