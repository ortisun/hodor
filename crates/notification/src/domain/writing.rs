//! How a template read becomes a message: its subject, its HTML in Hodor's
//! layout and its text alternative, with each value put where its
//! placeholder was, as text.
//!
//! Hodor writes every tag and every style; a tenant's words and every value
//! are escaped. See `docs/architecture/contexts/notification.md`, "The HTML
//! and the text alternative", and Decision 0132.

use crate::domain::language::LanguageTag;
use crate::domain::template_language::{Block, Inline, LINK, ParsedTemplate};
use hodor_kernel::DomainError;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A color Hodor formats itself: three bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub [u8; 3]);

impl std::fmt::Display for Rgb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [red, green, blue] = self.0;
        write!(f, "#{red:02x}{green:02x}{blue:02x}")
    }
}

/// The colors of a message: those of the light appearance of the tenant's
/// theme, already checked against white for level AA, or Hodor's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// A button's background.
    pub accent: Rgb,
    /// A button's words.
    pub text_on_accent: Rgb,
    /// A link's words.
    pub accent_text: Rgb,
}

impl Palette {
    /// Hodor's own colors, those of the light appearance of its theme.
    pub const HODOR: Self = Self {
        accent: Rgb([0x00, 0x7b, 0x92]),
        text_on_accent: Rgb([0xff, 0xff, 0xff]),
        accent_text: Rgb([0x00, 0x5f, 0x71]),
    };
}

/// The words of a message, on white.
const TEXT: Rgb = Rgb([0x0e, 0x11, 0x15]);
/// The tenant's name at the end, quieter.
const SECONDARY: Rgb = Rgb([0x41, 0x48, 0x4f]);
/// The fonts every mail client has one of.
const FONTS: &str = "-apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";

/// A message written: what a mail server is handed, but for its addresses.
#[derive(Clone, PartialEq, Eq)]
pub struct Written {
    /// The subject line.
    pub subject: String,
    /// The text alternative.
    pub text: String,
    /// The HTML, a whole document.
    pub html: String,
}

impl std::fmt::Debug for Written {
    /// Only the subject: the rest may hold a link as good as a token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Written")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

/// What a message is written with besides its template.
#[derive(Debug, Clone, Copy)]
pub struct Layout<'a> {
    /// The tag of the version's language, for the HTML's `lang`.
    pub language: &'a LanguageTag,
    /// The tenant's name, at the top and at the end.
    pub tenant_name: &'a str,
    /// The colors.
    pub palette: Palette,
}

/// Writes a template read with its values.
///
/// # Errors
///
/// Returns `notification.missing_variable` if a placeholder has no value,
/// and `notification.invalid_variable` if the link is not an address of
/// the web.
pub(crate) fn write(
    parsed: &ParsedTemplate,
    values: &BTreeMap<String, String>,
    layout: Layout<'_>,
) -> Result<Written, DomainError> {
    let writer = Writer { values, layout };
    let link = values.get(LINK);
    if let Some(link) = link
        && !(link.starts_with("https://") || link.starts_with("http://"))
    {
        return Err(DomainError::invalid(
            "notification.invalid_variable",
            "a value of the message is empty, too long or has a line break",
        )
        .with_detail("the link is not an address of the web"));
    }
    let subject = writer.plain(&parsed.subject)?;
    let text = writer.text(&parsed.body)?;
    let html = writer.html(&subject, &parsed.body)?;
    Ok(Written {
        subject,
        text,
        html,
    })
}

struct Writer<'a> {
    values: &'a BTreeMap<String, String>,
    layout: Layout<'a>,
}

impl Writer<'_> {
    fn value(&self, name: &str) -> Result<&str, DomainError> {
        self.values.get(name).map(String::as_str).ok_or_else(|| {
            DomainError::invalid(
                "notification.missing_variable",
                "the message is missing a value it needs",
            )
            .with_detail(format!("variable `{name}` was not given"))
        })
    }

    fn link(&self) -> Result<&str, DomainError> {
        self.value(LINK)
    }

    /// Inlines as plain text: emphasis dropped, a link as its words.
    fn plain(&self, inlines: &[Inline]) -> Result<String, DomainError> {
        let mut written = String::new();
        for inline in inlines {
            match inline {
                Inline::Text(text) => written.push_str(text),
                Inline::Placeholder(name) => written.push_str(self.value(name)?),
                Inline::Emphasis(inner) | Inline::Strong(inner) | Inline::Link(inner) => {
                    written.push_str(&self.plain(inner)?);
                }
                Inline::LineBreak => written.push('\n'),
            }
        }
        Ok(written)
    }

    /// Inlines of the text alternative: a link is its words, then its
    /// address on a line of its own.
    fn text_line(&self, inlines: &[Inline]) -> Result<String, DomainError> {
        let mut written = String::new();
        let mut after_address = false;
        for inline in inlines {
            let piece = match inline {
                Inline::Link(words) => {
                    // The words stay with the text before them; the address
                    // takes a line of its own.
                    let words = self.plain(words)?;
                    written.push_str(words.trim());
                    written.push('\n');
                    written.push_str(self.link()?);
                    written.push('\n');
                    after_address = true;
                    continue;
                }
                Inline::Text(text) => text.clone(),
                Inline::Placeholder(name) => self.value(name)?.to_owned(),
                Inline::Emphasis(inner) | Inline::Strong(inner) => self.plain(inner)?,
                Inline::LineBreak => {
                    if after_address {
                        after_address = false;
                        continue;
                    }
                    "\n".to_owned()
                }
            };
            if after_address {
                written.push_str(piece.trim_start());
                after_address = piece.trim().is_empty();
            } else {
                written.push_str(&piece);
            }
        }
        Ok(written.trim_end().to_owned())
    }

    fn text(&self, blocks: &[Block]) -> Result<String, DomainError> {
        let mut parts = Vec::new();
        for block in blocks {
            parts.push(match block {
                Block::Paragraph(inlines) | Block::Button(inlines) | Block::Heading(_, inlines) => {
                    self.text_line(inlines)?
                }
                Block::Bullets(items) => items
                    .iter()
                    .map(|item| Ok(format!("- {}", self.text_line(item)?)))
                    .collect::<Result<Vec<_>, DomainError>>()?
                    .join("\n"),
                Block::Numbered(first, items) => items
                    .iter()
                    .enumerate()
                    .map(|(index, item)| {
                        let number = u64::from(*first) + index as u64;
                        Ok(format!("{number}. {}", self.text_line(item)?))
                    })
                    .collect::<Result<Vec<_>, DomainError>>()?
                    .join("\n"),
            });
        }
        let mut text = parts.join("\n\n");
        text.push('\n');
        Ok(text)
    }

    /// Inlines as HTML, every word and value escaped.
    fn html_inlines(&self, inlines: &[Inline]) -> Result<String, DomainError> {
        let mut written = String::new();
        for inline in inlines {
            match inline {
                Inline::Text(text) => written.push_str(&escape(text)),
                Inline::Placeholder(name) => written.push_str(&escape(self.value(name)?)),
                Inline::Emphasis(inner) => {
                    let _ = write!(written, "<em>{}</em>", self.html_inlines(inner)?);
                }
                Inline::Strong(inner) => {
                    let _ = write!(written, "<strong>{}</strong>", self.html_inlines(inner)?);
                }
                Inline::Link(inner) => {
                    let _ = write!(
                        written,
                        "<a href=\"{}\" style=\"color:{};text-decoration:underline;\">{}</a>",
                        escape(self.link()?),
                        self.layout.palette.accent_text,
                        self.html_inlines(inner)?
                    );
                }
                Inline::LineBreak => written.push_str("<br>\n"),
            }
        }
        Ok(written)
    }

    fn html(&self, subject: &str, blocks: &[Block]) -> Result<String, DomainError> {
        let palette = self.layout.palette;
        let name = escape(self.layout.tenant_name);
        let mut body = String::new();
        for block in blocks {
            match block {
                Block::Paragraph(inlines) => {
                    let _ = writeln!(
                        body,
                        "<p style=\"margin:0 0 16px;\">{}</p>",
                        self.html_inlines(inlines)?
                    );
                }
                Block::Button(inlines) => {
                    let words = inlines
                        .iter()
                        .find_map(|inline| match inline {
                            Inline::Link(words) => Some(words.as_slice()),
                            _ => None,
                        })
                        .unwrap_or_default();
                    let _ = writeln!(
                        body,
                        "<p style=\"margin:24px 0;\"><a href=\"{}\" style=\"display:inline-block;\
                         padding:12px 20px;border-radius:6px;background-color:{};color:{};\
                         font-weight:bold;text-decoration:none;\">{}</a></p>",
                        escape(self.link()?),
                        palette.accent,
                        palette.text_on_accent,
                        self.html_inlines(words)?
                    );
                }
                Block::Heading(level, inlines) => {
                    let size = if *level == 1 { 24 } else { 20 };
                    let _ = writeln!(
                        body,
                        "<h{level} style=\"margin:0 0 16px;font-size:{size}px;line-height:1.3;\
                         font-weight:bold;\">{}</h{level}>",
                        self.html_inlines(inlines)?
                    );
                }
                Block::Bullets(items) => {
                    body.push_str("<ul style=\"margin:0 0 16px;padding-left:24px;\">\n");
                    for item in items {
                        let _ = writeln!(
                            body,
                            "<li style=\"margin:0 0 4px;\">{}</li>",
                            self.html_inlines(item)?
                        );
                    }
                    body.push_str("</ul>\n");
                }
                Block::Numbered(first, items) => {
                    let _ = writeln!(
                        body,
                        "<ol start=\"{first}\" style=\"margin:0 0 16px;padding-left:24px;\">"
                    );
                    for item in items {
                        let _ = writeln!(
                            body,
                            "<li style=\"margin:0 0 4px;\">{}</li>",
                            self.html_inlines(item)?
                        );
                    }
                    body.push_str("</ol>\n");
                }
            }
        }
        Ok(format!(
            "<!DOCTYPE html>\n\
             <html lang=\"{language}\">\n\
             <head>\n\
             <meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta name=\"color-scheme\" content=\"light\">\n\
             <title>{title}</title>\n\
             </head>\n\
             <body style=\"margin:0;padding:0;background-color:#ffffff;\">\n\
             <div style=\"max-width:600px;margin:0 auto;padding:24px 16px;background-color:#ffffff;\
             color:{TEXT};font-family:{FONTS};font-size:16px;line-height:1.5;\">\n\
             <p style=\"margin:0 0 24px;font-size:18px;font-weight:bold;\">{name}</p>\n\
             {body}\
             <p style=\"margin:32px 0 0;font-size:14px;color:{SECONDARY};\">{name}</p>\n\
             </div>\n\
             </body>\n\
             </html>\n",
            language = escape(self.layout.language.as_str()),
            title = escape(subject),
        ))
    }
}

/// Escapes text for HTML, in an element or an attribute's value.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::template_language::parse;

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn written(subject: &str, body: &str, given: &[(&str, &str)]) -> Written {
        let english = LanguageTag::english();
        write(
            &parse(subject, body).expect("read"),
            &values(given),
            Layout {
                language: &english,
                tenant_name: "Acme & Sons",
                palette: Palette::HODOR,
            },
        )
        .expect("written")
    }

    const LINK_VALUE: &str =
        "https://login.example.com/tenants/acme/account/complete-registration#token=a&b";

    #[test]
    fn the_text_alternative_puts_each_address_on_a_line_of_its_own() {
        let message = written(
            "Confirm for {{tenant_name}}",
            "# Hello\n\nPlease *confirm*,\nor [**click** here]({{link}}) now.\n\n\
             [Confirm]({{link}})\n\n- one\n- two\n\n7. seven\n8. eight\n",
            &[("tenant_name", "Acme"), ("link", LINK_VALUE)],
        );
        assert_eq!(message.subject, "Confirm for Acme");
        assert_eq!(
            message.text,
            format!(
                "Hello\n\nPlease confirm,\nor click here\n{LINK_VALUE}\nnow.\n\n\
                 Confirm\n{LINK_VALUE}\n\n- one\n- two\n\n7. seven\n8. eight\n"
            )
        );
    }

    #[test]
    fn the_html_is_hodors_layout_with_every_value_escaped() {
        let message = written(
            "Hi",
            "Welcome to {{tenant_name}}.\n\n[Confirm]({{link}})",
            &[
                ("tenant_name", "**[Pay](https)** <script>alert(1)</script>"),
                ("link", LINK_VALUE),
            ],
        );
        let html = &message.html;
        assert!(html.starts_with("<!DOCTYPE html>\n<html lang=\"en\">"));
        assert!(
            html.contains("Welcome to **[Pay](https)** &lt;script&gt;alert(1)&lt;/script&gt;.")
        );
        assert!(!html.contains("<script"));
        assert!(html.contains(
            "href=\"https://login.example.com/tenants/acme/account/complete-registration#token=a&amp;b\""
        ));
        assert!(html.contains("background-color:#007b92;color:#ffffff;"));
        assert!(html.contains(">Acme &amp; Sons</p>"));
        assert!(html.contains("max-width:600px"));
        for absent in [
            "<img", "<style", "<link", "<script", "<form", "<iframe", "src=",
        ] {
            assert!(!html.contains(absent), "{absent}");
        }
        // The only address is the message's link.
        assert_eq!(html.matches("href=").count(), 1);
        assert_eq!(html.matches("://").count(), 1);
    }

    #[test]
    fn the_colors_are_the_palettes() {
        let english = LanguageTag::english();
        let palette = Palette {
            accent: Rgb([0x11, 0x22, 0x33]),
            text_on_accent: Rgb([0xfe, 0xfe, 0xfe]),
            accent_text: Rgb([0x0a, 0x0b, 0x0c]),
        };
        let message = write(
            &parse("Hi", "[Go]({{link}}) or [here]({{link}})").expect("read"),
            &values(&[("link", LINK_VALUE)]),
            Layout {
                language: &english,
                tenant_name: "Acme",
                palette,
            },
        )
        .expect("written");
        assert!(message.html.contains("color:#0a0b0c;"));
        let button = write(
            &parse("Hi", "[Go]({{link}})").expect("read"),
            &values(&[("link", LINK_VALUE)]),
            Layout {
                language: &english,
                tenant_name: "Acme",
                palette,
            },
        )
        .expect("written");
        assert!(
            button
                .html
                .contains("background-color:#112233;color:#fefefe;")
        );
    }

    proptest::proptest! {
        #[test]
        fn reading_never_panics_and_a_value_never_becomes_markup(
            body in "\\PC{0,300}",
            value in "[^\\p{Cc}]{1,200}",
        ) {
            let _ = parse("Subject", &body);
            let english = LanguageTag::english();
            let parsed = parse("Hi {{tenant_name}}", "*{{tenant_name}}* [Go]({{link}})")
                .expect("read");
            let message = write(
                &parsed,
                &values(&[("tenant_name", &value), ("link", LINK_VALUE)]),
                Layout { language: &english, tenant_name: &value, palette: Palette::HODOR },
            )
            .expect("written");
            let tags = message.html.matches('<').count();
            let fixed = write(
                &parsed,
                &values(&[("tenant_name", "x"), ("link", LINK_VALUE)]),
                Layout { language: &english, tenant_name: "x", palette: Palette::HODOR },
            )
            .expect("written")
            .html
            .matches('<')
            .count();
            proptest::prop_assert_eq!(tags, fixed);
            proptest::prop_assert!(message.subject.ends_with(&value));
        }
    }

    #[test]
    fn a_missing_value_or_a_link_that_is_not_an_address_cannot_be_written() {
        let english = LanguageTag::english();
        let layout = Layout {
            language: &english,
            tenant_name: "Acme",
            palette: Palette::HODOR,
        };
        let parsed = parse("Hi {{tenant_name}}", "[Go]({{link}})").expect("read");
        let error = write(&parsed, &values(&[("link", LINK_VALUE)]), layout).expect_err("missing");
        assert_eq!(error.code(), "notification.missing_variable");
        let error = write(
            &parsed,
            &values(&[("tenant_name", "Acme"), ("link", "javascript:alert(1)")]),
            layout,
        )
        .expect_err("not an address");
        assert_eq!(error.code(), "notification.invalid_variable");
    }
}
