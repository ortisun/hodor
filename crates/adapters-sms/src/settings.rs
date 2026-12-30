//! The worker's settings of the text message gateway, and the sender they
//! choose. See `docs/architecture/contexts/notification.md`, "Configuration".

use crate::relay::RelaySender;
use crate::twilio::TwilioSender;
use hodor_kernel::{HttpClient, Secret};
use hodor_notification::api::TextMessageSender;
use std::sync::Arc;

/// Twilio's address, unless `HODOR_SMS_TWILIO_URL` says otherwise.
pub const DEFAULT_TWILIO_URL: &str = "https://api.twilio.com";

/// The longest name a text may be sent from, where a country allows a
/// name instead of a number.
const LONGEST_SENDER_NAME: usize = 11;

/// The gateway the operator chose for the installation, from
/// `HODOR_SMS_PROVIDER` and the settings of its adapter.
#[derive(Debug, Clone)]
pub enum GatewaySettings {
    /// No gateway: nothing is sent, and the texts wait in the queue and
    /// expire with their codes.
    None,
    /// Twilio's Programmable Messaging.
    Twilio(TwilioSettings),
    /// A relay of the operator's.
    Relay(RelaySettings),
}

/// What Twilio's adapter needs.
#[derive(Debug, Clone)]
pub struct TwilioSettings {
    /// Twilio's address, without a path, such as `https://api.twilio.com`.
    pub url: String,
    /// The account's identifier, which Twilio calls its Account SID and
    /// starts with `AC`.
    pub account: String,
    /// An API key of the account, starting with `SK`.
    pub key: String,
    /// The key's secret.
    pub secret: Secret<String>,
    /// Whom the texts come from.
    pub origin: TwilioOrigin,
}

/// Whom Twilio sends a text from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwilioOrigin {
    /// A number in E.164, or a name of letters and digits.
    From(String),
    /// A messaging service of the account, starting with `MG`, which
    /// chooses the number itself.
    MessagingService(String),
}

/// What the relay adapter needs.
#[derive(Debug, Clone)]
pub struct RelaySettings {
    /// The relay's address.
    pub url: String,
    /// The bearer token Hodor presents to it.
    pub token: Secret<String>,
    /// The sender, handed to the relay when it is set.
    pub from: Option<String>,
}

/// A setting of the gateway that is missing or cannot be read. Names the
/// setting, never its value, which may be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsError {
    setting: &'static str,
    reason: &'static str,
}

impl SettingsError {
    const fn new(setting: &'static str, reason: &'static str) -> Self {
        Self { setting, reason }
    }

    /// The setting at fault, such as `HODOR_SMS_TWILIO_KEY`.
    #[must_use]
    pub const fn setting(&self) -> &'static str {
        self.setting
    }
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.setting, self.reason)
    }
}

impl std::error::Error for SettingsError {}

impl GatewaySettings {
    /// Reads the settings through `get`, which answers a setting's value
    /// by its name, such as `std::env::var`. An empty value counts as
    /// unset.
    ///
    /// # Errors
    ///
    /// Returns an error naming the setting when the provider is not one
    /// Hodor knows, or a setting the provider needs is missing or cannot
    /// be read.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, SettingsError> {
        let get = |name: &str| get(name).filter(|value| !value.trim().is_empty());
        let Some(provider) = get("HODOR_SMS_PROVIDER") else {
            return Ok(Self::None);
        };
        match provider.trim() {
            "twilio" => twilio(&get).map(Self::Twilio),
            "http" => relay(&get).map(Self::Relay),
            _ => Err(SettingsError::new(
                "HODOR_SMS_PROVIDER",
                "must be twilio or http, or be left unset",
            )),
        }
    }

    /// The provider chosen, as the metric of texts sent labels it: `twilio`
    /// or `http`, `None` when no text is sent.
    #[must_use]
    pub const fn provider(&self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Twilio(_) => Some("twilio"),
            Self::Relay(_) => Some("http"),
        }
    }
}

/// The sender of the gateway `settings` choose, speaking through `http`;
/// `None` when no gateway is set.
#[must_use]
pub fn text_message_sender(
    settings: &GatewaySettings,
    http: Arc<dyn HttpClient>,
) -> Option<Arc<dyn TextMessageSender>> {
    match settings {
        GatewaySettings::None => None,
        GatewaySettings::Twilio(twilio) => Some(Arc::new(TwilioSender::new(twilio, http))),
        GatewaySettings::Relay(relay) => Some(Arc::new(RelaySender::new(relay, http))),
    }
}

fn twilio(get: &impl Fn(&str) -> Option<String>) -> Result<TwilioSettings, SettingsError> {
    let url = match get("HODOR_SMS_TWILIO_URL") {
        Some(url) => address("HODOR_SMS_TWILIO_URL", url)?,
        None => DEFAULT_TWILIO_URL.to_owned(),
    };
    let account = identifier(
        get,
        "HODOR_SMS_TWILIO_ACCOUNT",
        "AC",
        "is required with twilio: the account's identifier, starting with AC",
    )?;
    let key = identifier(
        get,
        "HODOR_SMS_TWILIO_KEY",
        "SK",
        "is required with twilio: an API key of the account, starting with SK",
    )?;
    let secret = get("HODOR_SMS_TWILIO_SECRET").ok_or(SettingsError::new(
        "HODOR_SMS_TWILIO_SECRET",
        "is required with twilio: the API key's secret",
    ))?;
    // A messaging service is used instead of a sender when both are set.
    let origin = if get("HODOR_SMS_TWILIO_MESSAGING_SERVICE").is_some() {
        TwilioOrigin::MessagingService(identifier(
            get,
            "HODOR_SMS_TWILIO_MESSAGING_SERVICE",
            "MG",
            "must be a messaging service of the account, starting with MG",
        )?)
    } else {
        TwilioOrigin::From(sender(get)?.ok_or(SettingsError::new(
            "HODOR_SMS_FROM",
            "is required with twilio unless HODOR_SMS_TWILIO_MESSAGING_SERVICE is set",
        ))?)
    };
    Ok(TwilioSettings {
        url,
        account,
        key,
        secret: Secret::new(secret),
        origin,
    })
}

fn relay(get: &impl Fn(&str) -> Option<String>) -> Result<RelaySettings, SettingsError> {
    let url = get("HODOR_SMS_HTTP_URL").ok_or(SettingsError::new(
        "HODOR_SMS_HTTP_URL",
        "is required with http: the address of the operator's relay",
    ))?;
    let url = address("HODOR_SMS_HTTP_URL", url)?;
    let token = get("HODOR_SMS_HTTP_TOKEN").ok_or(SettingsError::new(
        "HODOR_SMS_HTTP_TOKEN",
        "is required with http: the bearer token Hodor presents to the relay",
    ))?;
    Ok(RelaySettings {
        url,
        token: Secret::new(token),
        from: sender(get)?,
    })
}

/// An address the client is to call: `https://`, or `http://` for a
/// development host, which only the outbound client's exception lets
/// through.
fn address(setting: &'static str, value: String) -> Result<String, SettingsError> {
    let value = value.trim().to_owned();
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    match rest {
        Some(rest) if !rest.is_empty() && !value.chars().any(char::is_whitespace) => Ok(value),
        _ => Err(SettingsError::new(
            setting,
            "must be an address starting with https://",
        )),
    }
}

/// One of Twilio's identifiers: a prefix of two letters, then letters and
/// digits. They go in the path of the request, so nothing else is taken.
fn identifier(
    get: &impl Fn(&str) -> Option<String>,
    setting: &'static str,
    prefix: &str,
    reason: &'static str,
) -> Result<String, SettingsError> {
    let value = get(setting).ok_or(SettingsError::new(setting, reason))?;
    let value = value.trim();
    match value.strip_prefix(prefix) {
        Some(rest) if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            Ok(value.to_owned())
        }
        _ => Err(SettingsError::new(setting, reason)),
    }
}

/// `HODOR_SMS_FROM`: a number in E.164, or a name of letters and digits.
fn sender(get: &impl Fn(&str) -> Option<String>) -> Result<Option<String>, SettingsError> {
    let Some(value) = get("HODOR_SMS_FROM") else {
        return Ok(None);
    };
    let value = value.trim();
    let number = value.strip_prefix('+').is_some_and(|digits| {
        (7..=15).contains(&digits.len())
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !digits.starts_with('0')
    });
    let name = (1..=LONGEST_SENDER_NAME).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b' ')
        && value.bytes().any(|b| b.is_ascii_alphabetic());
    if number || name {
        Ok(Some(value.to_owned()))
    } else {
        Err(SettingsError::new(
            "HODOR_SMS_FROM",
            "must be a number in E.164, such as +15005550006, or a name of at most 11 letters and digits",
        ))
    }
}
