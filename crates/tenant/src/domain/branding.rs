//! A tenant's brand: its default language, its messages on the sign-in
//! page and the colors of its theme, checked for contrast.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "The brand" and
//! "The theme"; the reasons are Decision 0129. The name of the brand is the
//! tenant's display name, and its logo is in [`crate::domain::logo`].

use hodor_kernel::DomainError;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

/// The longest message on the sign-in page, in characters.
pub const LONGEST_SIGN_IN_MESSAGE: usize = 300;

/// The least contrast of text against what it is on: level AA of the Web
/// Content Accessibility Guidelines 2.2, success criterion 1.4.3.
pub const TEXT_CONTRAST: f64 = 4.5;

/// The least contrast of the parts of a control and of the focus ring:
/// success criteria 1.4.11 and 2.4.13.
pub const CONTROL_CONTRAST: f64 = 3.0;

/// The backgrounds of the Hodor theme in its light appearance, which a
/// theme is checked against. A test of the pages holds them to the compiled
/// theme.
pub const LIGHT_BACKGROUNDS: [Color; 2] = [Color([0xff, 0xff, 0xff]), Color([0xef, 0xf1, 0xf2])];

/// The backgrounds of the Hodor theme in its dark appearance.
pub const DARK_BACKGROUNDS: [Color; 2] = [Color([0x18, 0x1c, 0x20]), Color([0x22, 0x26, 0x2b])];

fn branding_invalid(message: impl Into<String>) -> DomainError {
    DomainError::invalid("tenant.branding_invalid", message.into())
}

fn theme_invalid(message: impl Into<String>) -> DomainError {
    DomainError::invalid("tenant.theme_invalid", message.into())
}

/// A color written `#rrggbb`: three bytes, nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Color([u8; 3]);

impl Color {
    /// Reads a color written `#rrggbb` in hexadecimal digits of either case.
    ///
    /// # Errors
    ///
    /// Returns `tenant.theme_invalid` for anything else: three digits, an
    /// alpha, a name or a function.
    pub fn parse(written: &str) -> Result<Self, DomainError> {
        let refused = || theme_invalid(format!("a color is written #rrggbb, not {written:?}"));
        let digits = written.strip_prefix('#').ok_or_else(refused)?;
        if digits.len() != 6 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(refused());
        }
        let byte = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16).map_err(|_| refused());
        Ok(Self([byte(0)?, byte(2)?, byte(4)?]))
    }

    /// The color from its three bytes.
    #[must_use]
    pub const fn from_bytes(red: u8, green: u8, blue: u8) -> Self {
        Self([red, green, blue])
    }

    /// Its three bytes: red, green and blue.
    #[must_use]
    pub const fn bytes(self) -> [u8; 3] {
        self.0
    }

    /// The relative luminance of the Web Content Accessibility Guidelines.
    #[must_use]
    pub fn luminance(self) -> f64 {
        let linear = |channel: u8| {
            let value = f64::from(channel) / 255.0;
            if value <= 0.040_45 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        let [red, green, blue] = self.0;
        0.2126 * linear(red) + 0.7152 * linear(green) + 0.0722 * linear(blue)
    }
}

impl fmt::Display for Color {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [red, green, blue] = self.0;
        write!(f, "#{red:02x}{green:02x}{blue:02x}")
    }
}

impl Serialize for Color {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Color {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let written = String::deserialize(deserializer)?;
        Self::parse(&written).map_err(|error| serde::de::Error::custom(error.message()))
    }
}

/// The contrast ratio of two colors, from 1 to 21.
#[must_use]
pub fn contrast(first: Color, second: Color) -> f64 {
    let (first, second) = (first.luminance(), second.luminance());
    let (lighter, darker) = if first >= second {
        (first, second)
    } else {
        (second, first)
    };
    (lighter + 0.05) / (darker + 0.05)
}

/// A ratio written with two decimals, rounded down, so that a ratio said
/// to be below a level is below it.
fn written_ratio(ratio: f64) -> String {
    let hundredths = (ratio * 100.0).floor() / 100.0;
    format!("{hundredths:.2}")
}

/// A language of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Language {
    /// English, `en`.
    #[default]
    English,
    /// Brazilian Portuguese, `pt-BR`.
    BrazilianPortuguese,
}

impl Language {
    /// Every language of the pages.
    pub const ALL: [Self; 2] = [Self::English, Self::BrazilianPortuguese];

    /// Its tag, as the pages and the interfaces write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::BrazilianPortuguese => "pt-BR",
        }
    }

    /// Reads a tag.
    ///
    /// # Errors
    ///
    /// Returns `tenant.branding_invalid` for a language the pages do not
    /// have.
    pub fn parse(tag: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|language| language.as_str() == tag)
            .ok_or_else(|| branding_invalid(format!("the pages are in en and pt-BR, not {tag:?}")))
    }
}

impl Serialize for Language {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let tag = String::deserialize(deserializer)?;
        Self::parse(&tag).map_err(|error| serde::de::Error::custom(error.message()))
    }
}

/// One of the two appearances of the pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Appearance {
    /// The light appearance.
    Light,
    /// The dark appearance.
    Dark,
}

impl Appearance {
    const fn name(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    const fn backgrounds(self) -> [Color; 2] {
        match self {
            Self::Light => LIGHT_BACKGROUNDS,
            Self::Dark => DARK_BACKGROUNDS,
        }
    }
}

/// The three colors of one appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeColors {
    /// Primary buttons and the focus ring.
    pub accent: Color,
    /// The text of a primary button.
    pub text_on_accent: Color,
    /// Links and words in the accent.
    pub accent_text: Color,
}

impl ThemeColors {
    /// The first pair of this appearance below level AA, in the order of
    /// the specification: the accent on each background, the text on the
    /// accent, the accent's text on each background.
    fn first_failing(&self, appearance: Appearance) -> Option<String> {
        let below =
            |first: &str, first_color: Color, second: &str, second_color: Color, least: f64| {
                let ratio = contrast(first_color, second_color);
                (ratio < least).then(|| {
                format!(
                    "in the {} appearance, {first} {first_color} on {second} {second_color} has a \
                     contrast of {} to 1, below {least} to 1",
                    appearance.name(),
                    written_ratio(ratio),
                )
            })
            };
        let backgrounds = appearance.backgrounds();
        backgrounds
            .iter()
            .find_map(|background| {
                below(
                    "accent",
                    self.accent,
                    "the background",
                    *background,
                    CONTROL_CONTRAST,
                )
            })
            .or_else(|| {
                below(
                    "text_on_accent",
                    self.text_on_accent,
                    "the accent",
                    self.accent,
                    TEXT_CONTRAST,
                )
            })
            .or_else(|| {
                backgrounds.iter().find_map(|background| {
                    below(
                        "accent_text",
                        self.accent_text,
                        "the background",
                        *background,
                        TEXT_CONTRAST,
                    )
                })
            })
    }
}

/// A tenant's theme: three colors for each appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Theme {
    /// The colors of the light appearance.
    pub light: ThemeColors,
    /// The colors of the dark appearance.
    pub dark: ThemeColors,
}

impl Theme {
    /// Checks every pair against level AA, light first.
    ///
    /// # Errors
    ///
    /// Returns `tenant.theme_contrast_too_low`, naming the first pair below
    /// its level.
    pub fn check_contrast(&self) -> Result<(), DomainError> {
        match self
            .light
            .first_failing(Appearance::Light)
            .or_else(|| self.dark.first_failing(Appearance::Dark))
        {
            Some(message) => Err(DomainError::invalid(
                "tenant.theme_contrast_too_low",
                message,
            )),
            None => Ok(()),
        }
    }

    /// The style sheet Hodor writes from the theme: five custom properties
    /// of the Hodor theme, each from two colors Hodor formats itself, and
    /// nothing else.
    #[must_use]
    pub fn style_sheet(&self) -> String {
        let pair = |light: Color, dark: Color| format!("light-dark({light}, {dark})");
        let accent = pair(self.light.accent, self.dark.accent);
        let on_accent = pair(self.light.text_on_accent, self.dark.text_on_accent);
        let accent_text = pair(self.light.accent_text, self.dark.accent_text);
        format!(
            "/* The tenant's theme, written by Hodor from its colors. */\n\
             [data-astryx-theme=\"hodor\"] {{\n  \
             --color-accent: {accent};\n  \
             --focus-outline-color: {accent};\n  \
             --color-on-accent: {on_accent};\n  \
             --color-text-accent: {accent_text};\n  \
             --color-icon-accent: {accent_text};\n\
             }}\n"
        )
    }
}

/// The parts of a brand kept in the tenant's settings: its default
/// language, its messages on the sign-in page and its theme. Settings
/// stored before the brand existed read as the default: English, no
/// message, Hodor's colors.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Branding {
    /// The language the pages fall back to.
    #[serde(default)]
    pub default_language: Language,
    /// The message under the sign-in heading, by language.
    #[serde(default)]
    pub sign_in_message: BTreeMap<Language, String>,
    /// The theme, or none for Hodor's colors.
    #[serde(default)]
    pub theme: Option<Theme>,
}

impl Branding {
    /// Checks the messages and the theme's contrast.
    ///
    /// # Errors
    ///
    /// Returns `tenant.branding_invalid` for a message that is empty, too
    /// long, has a control character or a space at either end, and
    /// `tenant.theme_contrast_too_low` for a theme below level AA.
    pub fn validate(&self) -> Result<(), DomainError> {
        for (language, message) in &self.sign_in_message {
            let length = message.chars().count();
            if length == 0 || length > LONGEST_SIGN_IN_MESSAGE {
                return Err(branding_invalid(format!(
                    "a message on the sign-in page has 1 to {LONGEST_SIGN_IN_MESSAGE} \
                     characters; the one in {} has {length}",
                    language.as_str()
                )));
            }
            if message.chars().any(char::is_control) {
                return Err(branding_invalid(format!(
                    "a message on the sign-in page has no control character, such as a line \
                     break; the one in {} has one",
                    language.as_str()
                )));
            }
            if message.trim() != message {
                return Err(branding_invalid(format!(
                    "a message on the sign-in page has no space at either end; the one in {} has",
                    language.as_str()
                )));
            }
        }
        self.theme.as_ref().map_or(Ok(()), Theme::check_contrast)
    }

    /// The tag of the theme's style sheet, the first 16 hexadecimal digits
    /// of its SHA-256, given the digest of the sheet.
    #[must_use]
    pub fn theme_tag(sha256: &[u8; 32]) -> String {
        sha256[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn color(written: &str) -> Color {
        Color::parse(written).expect("a color")
    }

    fn colors(accent: &str, text_on_accent: &str, accent_text: &str) -> ThemeColors {
        ThemeColors {
            accent: color(accent),
            text_on_accent: color(text_on_accent),
            accent_text: color(accent_text),
        }
    }

    /// The colors of the Hodor theme itself.
    fn hodor() -> Theme {
        Theme {
            light: colors("#007b92", "#ffffff", "#005f71"),
            dark: colors("#007b92", "#ffffff", "#6fc8df"),
        }
    }

    #[test]
    fn a_color_is_six_hexadecimal_digits_and_is_written_lowercase() {
        assert_eq!(color("#0B5CAD").to_string(), "#0b5cad");
        assert_eq!(color("#000000"), Color::from_bytes(0, 0, 0));
        for written in [
            "#fff",
            "0b5cad",
            "#0b5cad80",
            "#0b5cag",
            "blue",
            "rgb(0, 0, 0)",
            "#0b5cad;",
            "#0b5cad}",
            "#0b5cad url(https://tracker.example/x)",
            "",
            "#",
            "#éééééé",
        ] {
            let error = Color::parse(written).expect_err(written);
            assert_eq!(error.code(), "tenant.theme_invalid", "{written}");
        }
    }

    #[test]
    fn the_contrast_is_that_of_the_guidelines() {
        let black = Color::from_bytes(0, 0, 0);
        let white = Color::from_bytes(255, 255, 255);
        assert!((contrast(black, white) - 21.0).abs() < 1e-9);
        assert!((contrast(white, black) - 21.0).abs() < 1e-9);
        assert!((contrast(white, white) - 1.0).abs() < 1e-9);
        // A grey known from the guidelines' examples: #767676 on white is
        // the lightest grey that passes 4.5 to 1.
        let grey = color("#767676");
        assert!(contrast(grey, white) >= TEXT_CONTRAST);
        assert!(contrast(color("#777777"), white) < TEXT_CONTRAST);
    }

    #[test]
    fn a_ratio_is_written_rounded_down() {
        assert_eq!(written_ratio(4.499_9), "4.49");
        assert_eq!(written_ratio(2.0), "2.00");
        assert_eq!(written_ratio(21.0), "21.00");
    }

    #[test]
    fn the_hodor_theme_passes_its_own_check() {
        hodor().check_contrast().expect("Hodor's colors pass");
    }

    #[test]
    fn a_theme_below_level_aa_is_refused_with_the_pair_named() {
        let mut theme = hodor();
        theme.light.accent_text = color("#7fb2c0");
        let error = theme.check_contrast().expect_err("too light");
        assert_eq!(error.code(), "tenant.theme_contrast_too_low");
        assert_eq!(
            error.message(),
            "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a \
             contrast of 2.32 to 1, below 4.5 to 1"
        );

        let mut theme = hodor();
        theme.dark.text_on_accent = color("#0f1114");
        let error = theme
            .check_contrast()
            .expect_err("dark text on a dark accent");
        assert!(
            error.message().starts_with(
                "in the dark appearance, text_on_accent #0f1114 on the accent #007b92"
            ),
            "{}",
            error.message()
        );

        let mut theme = hodor();
        theme.light.accent = color("#bfe3ea");
        theme.light.text_on_accent = color("#000000");
        let error = theme.check_contrast().expect_err("a pale accent");
        assert!(
            error
                .message()
                .starts_with("in the light appearance, accent #bfe3ea on the background #ffffff"),
            "{}",
            error.message()
        );
        assert!(
            error.message().ends_with("below 3 to 1"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn the_light_appearance_is_checked_before_the_dark_one() {
        let mut theme = hodor();
        theme.light.accent_text = color("#ffffff");
        theme.dark.accent_text = color("#000000");
        let error = theme.check_contrast().expect_err("both fail");
        assert!(error.message().starts_with("in the light appearance"));
    }

    #[test]
    fn the_accent_text_is_checked_against_every_background_of_its_appearance() {
        // Passes on white, not on the page's grey.
        let mut theme = hodor();
        theme.light.accent_text = color("#6f6f6f");
        assert!(contrast(color("#6f6f6f"), color("#ffffff")) >= TEXT_CONTRAST);
        let error = theme.check_contrast().expect_err("too light on the grey");
        assert!(
            error.message().contains("on the background #eff1f2"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn the_style_sheet_holds_only_the_five_properties_of_hodors_colors() {
        let sheet = hodor().style_sheet();
        assert_eq!(
            sheet,
            "/* The tenant's theme, written by Hodor from its colors. */\n\
             [data-astryx-theme=\"hodor\"] {\n  \
             --color-accent: light-dark(#007b92, #007b92);\n  \
             --focus-outline-color: light-dark(#007b92, #007b92);\n  \
             --color-on-accent: light-dark(#ffffff, #ffffff);\n  \
             --color-text-accent: light-dark(#005f71, #6fc8df);\n  \
             --color-icon-accent: light-dark(#005f71, #6fc8df);\n\
             }\n"
        );
    }

    #[test]
    fn a_theme_read_from_json_never_carries_anything_but_colors() {
        let good = r##"{"light":{"accent":"#007B92","text_on_accent":"#ffffff","accent_text":"#005f71"},
                       "dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##;
        let theme: Theme = serde_json::from_str(good).expect("a theme");
        assert_eq!(theme, hodor());
        for escaping in [
            r##"{"light":{"accent":"#007b92;} body{background:url(https://tracker.example)}","text_on_accent":"#ffffff","accent_text":"#005f71"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##,
            r##"{"light":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#005f71","background":"#000000"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##,
            r##"{"light":{"accent":"#007b92","text_on_accent":"#ffffff"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##,
            r##"{"light":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#005f71"}}"##,
            r##"{"light":{"accent":"var(--x)","text_on_accent":"#ffffff","accent_text":"#005f71"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##,
            r##"{"light":{"accent":"#007b92\" ","text_on_accent":"#ffffff","accent_text":"#005f71"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"}}"##,
            r##"{"light":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#005f71"},"dark":{"accent":"#007b92","text_on_accent":"#ffffff","accent_text":"#6fc8df"},"css":"*{}"}"##,
        ] {
            assert!(
                serde_json::from_str::<Theme>(escaping).is_err(),
                "{escaping}"
            );
        }
    }

    #[test]
    fn a_style_sheet_holds_no_character_a_rule_could_be_escaped_with() {
        // Whatever the colors, the sheet is the same text with other digits.
        let theme = Theme {
            light: colors("#000000", "#ffffff", "#000000"),
            dark: colors("#ffffff", "#000000", "#ffffff"),
        };
        let sheet = theme.style_sheet();
        let template = hodor().style_sheet();
        let shape = |text: &str| {
            text.chars()
                .map(|character| {
                    if character.is_ascii_hexdigit() {
                        '0'
                    } else {
                        character
                    }
                })
                .collect::<String>()
        };
        assert_eq!(shape(&sheet), shape(&template));
        assert!(!sheet.contains("url("));
        assert!(!sheet.contains("@import"));
    }

    #[test]
    fn messages_are_one_line_of_at_most_300_characters() {
        let with = |message: &str| Branding {
            sign_in_message: BTreeMap::from([(Language::English, message.to_owned())]),
            ..Branding::default()
        };
        with("Use your Acme account.")
            .validate()
            .expect("a message");
        with(&"a".repeat(300)).validate().expect("300 characters");
        for refused in [
            String::new(),
            "a".repeat(301),
            "two\nlines".to_owned(),
            "a tab\there".to_owned(),
            " padded".to_owned(),
        ] {
            let error = with(&refused).validate().expect_err(&refused);
            assert_eq!(error.code(), "tenant.branding_invalid", "{refused:?}");
        }
    }

    #[test]
    fn a_language_is_one_the_pages_have() {
        assert_eq!(
            Language::parse("pt-BR").expect("pt-BR"),
            Language::BrazilianPortuguese
        );
        assert_eq!(Language::parse("en").expect("en"), Language::English);
        for refused in ["fr", "pt", "pt-br", "EN", ""] {
            let error = Language::parse(refused).expect_err(refused);
            assert_eq!(error.code(), "tenant.branding_invalid");
        }
        let messages: BTreeMap<Language, String> =
            serde_json::from_str(r#"{"pt-BR":"Olá","en":"Hello"}"#).expect("by language");
        assert_eq!(messages.len(), 2);
        assert!(serde_json::from_str::<BTreeMap<Language, String>>(r#"{"fr":"Salut"}"#).is_err());
    }

    #[test]
    fn settings_stored_before_the_brand_read_as_the_default() {
        let branding: Branding = serde_json::from_str("{}").expect("empty");
        assert_eq!(branding, Branding::default());
        assert_eq!(branding.default_language, Language::English);
        assert!(branding.theme.is_none());
    }

    #[test]
    fn the_tag_is_the_first_sixteen_digits() {
        let mut digest = [0_u8; 32];
        digest[0] = 0x9f;
        digest[7] = 0x18;
        digest[8] = 0xff;
        assert_eq!(Branding::theme_tag(&digest), "9f00000000000018");
    }
}
