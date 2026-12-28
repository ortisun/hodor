//! The policies that apply inside a tenant.
//!
//! Other contexts read these settings; only the tenant context changes
//! them. Settings are validated as a whole: a tenant never holds a partly
//! valid policy.

use crate::domain::branding::Branding;
use crate::domain::limits::RequestLimitPolicy;
use hodor_kernel::DomainError;
use serde::{Deserialize, Serialize};
use time::Duration;

const MINUTE: u32 = 60;
const HOUR: u32 = 60 * MINUTE;
const DAY: u32 = 24 * HOUR;

fn invalid(message: &'static str) -> DomainError {
    DomainError::invalid("tenant.settings_invalid", message)
}

/// Rules for the passwords users choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Fewest characters a password may have.
    pub min_length: u16,
    /// Most characters a password may have.
    pub max_length: u16,
    /// How many previous passwords cannot be reused.
    pub history_depth: u8,
    /// Whether passwords found in breach lists are rejected.
    pub reject_breached: bool,
    /// What happens to a new password when the list of breached passwords
    /// cannot be read. Settings stored before it read as `Allow`.
    #[serde(default)]
    pub breached_unreachable: BreachedUnreachable,
}

/// What happens to a new password when the list of breached passwords
/// cannot be read. Either way the audit log records it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreachedUnreachable {
    /// The password is accepted as if it were not in the list.
    #[default]
    Allow,
    /// The password is refused, and the person can try again.
    Refuse,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            max_length: 128,
            history_depth: 5,
            reject_breached: true,
            breached_unreachable: BreachedUnreachable::Allow,
        }
    }
}

impl PasswordPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if !(8..=128).contains(&self.min_length) {
            return Err(invalid(
                "the minimum password length must be between 8 and 128",
            ));
        }
        if self.max_length < self.min_length || self.max_length > 1024 {
            return Err(invalid(
                "the maximum password length must be between the minimum length and 1024",
            ));
        }
        if self.history_depth > 24 {
            return Err(invalid("the password history depth must be at most 24"));
        }
        Ok(())
    }
}

/// Response to a fully authenticated sign-in at the session limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WhenReached {
    /// Make room by ending the oldest sessions first.
    #[default]
    EndOldest,
    /// Keep all active sessions and refuse the new sign-in.
    RefuseNew,
}

/// Tenant-wide bound on each person's active browser sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct SessionLimitPolicy {
    /// One to 100, or no limit. A missing field must not silently clear a limit.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub maximum: Option<u8>,
    /// What happens when the maximum is reached.
    pub when_reached: WhenReached,
}

impl From<&TenantSettings> for SessionLimitPolicy {
    fn from(settings: &TenantSettings) -> Self {
        settings.session_limit
    }
}

/// How long sessions last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    /// Seconds of inactivity after which a session ends.
    pub idle_timeout_seconds: u32,
    /// Seconds after which a session ends regardless of activity.
    pub absolute_timeout_seconds: u32,
}

impl Default for SessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_seconds: 30 * MINUTE,
            absolute_timeout_seconds: 12 * HOUR,
        }
    }
}

impl SessionPolicy {
    /// The idle timeout as a duration.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        Duration::seconds(i64::from(self.idle_timeout_seconds))
    }

    /// The absolute timeout as a duration.
    #[must_use]
    pub fn absolute_timeout(&self) -> Duration {
        Duration::seconds(i64::from(self.absolute_timeout_seconds))
    }

    fn validate(&self) -> Result<(), DomainError> {
        if self.idle_timeout_seconds < MINUTE
            || self.idle_timeout_seconds > self.absolute_timeout_seconds
        {
            return Err(invalid(
                "the idle timeout must be between 1 minute and the absolute timeout",
            ));
        }
        if self.absolute_timeout_seconds > 30 * DAY {
            return Err(invalid("the absolute timeout must be at most 30 days"));
        }
        Ok(())
    }
}

/// When repeated failed logins lock an account, and for how long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutPolicy {
    /// Failed attempts that trigger a lockout.
    pub max_failures: u8,
    /// Seconds over which failed attempts are counted.
    pub window_seconds: u32,
    /// Seconds the first lockout lasts; later ones grow from here.
    pub first_lockout_seconds: u32,
    /// Seconds the longest lockout lasts.
    pub longest_lockout_seconds: u32,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failures: 5,
            window_seconds: 15 * MINUTE,
            first_lockout_seconds: MINUTE,
            longest_lockout_seconds: HOUR,
        }
    }
}

impl LockoutPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if !(3..=20).contains(&self.max_failures) {
            return Err(invalid(
                "failed attempts before lockout must be between 3 and 20",
            ));
        }
        if !(MINUTE..=DAY).contains(&self.window_seconds) {
            return Err(invalid(
                "the lockout window must be between 1 minute and 24 hours",
            ));
        }
        if self.first_lockout_seconds < 10
            || self.first_lockout_seconds > self.longest_lockout_seconds
        {
            return Err(invalid(
                "the first lockout must last between 10 seconds and the longest lockout",
            ));
        }
        if self.longest_lockout_seconds > DAY {
            return Err(invalid("the longest lockout must be at most 24 hours"));
        }
        Ok(())
    }
}

/// Who may create an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationPolicy {
    /// Only administrators and invitations create users.
    #[default]
    Closed,
    /// Anyone can register.
    Open,
}

/// Whether a sign-in to the tenant needs a second factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondFactorPolicy {
    /// One factor is enough, unless the flow asks for more.
    #[default]
    NotRequired,
    /// No sign-in completes with one factor.
    Required,
}

/// How strongly a person proved who they are, as an assurance level of a
/// tenant requires it. Ordered: a sign-in that reaches one reaches every
/// requirement before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceRequirement {
    /// One factor.
    SingleFactor,
    /// Two kinds of factor.
    MultiFactor,
    /// Two kinds of factor, one of them a key held by the person that
    /// answered a challenge for this tenant's address.
    PhishingResistant,
}

impl AssuranceRequirement {
    /// Every requirement, weakest first.
    pub const ALL: [Self; 3] = [
        Self::SingleFactor,
        Self::MultiFactor,
        Self::PhishingResistant,
    ];

    /// The name used in settings, on the command line and in the
    /// administration interface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleFactor => "single_factor",
            Self::MultiFactor => "multi_factor",
            Self::PhishingResistant => "phishing_resistant",
        }
    }

    /// The requirement a name stands for, if any.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|requirement| requirement.as_str() == name)
    }
}

/// The `acr` of a tenant's level for a single-factor sign-in, until the
/// tenant renames it.
pub const ACR_SINGLE_FACTOR: &str = "urn:hodor:acr:single-factor";
/// The `acr` of a tenant's level for a multi-factor sign-in, until the
/// tenant renames it.
pub const ACR_MULTI_FACTOR: &str = "urn:hodor:acr:mfa";

/// One assurance level of a tenant: the `acr` value that names it, and
/// what a sign-in must reach to be at it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssuranceLevel {
    /// The name applications ask for in `acr_values` and tokens carry in
    /// `acr`.
    pub acr: String,
    /// What a sign-in must reach.
    pub requirement: AssuranceRequirement,
}

/// The assurance levels of a tenant. See
/// `docs/architecture/contexts/tenant.md`, "Assurance levels".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AssuranceLevels(Vec<AssuranceLevel>);

impl Default for AssuranceLevels {
    fn default() -> Self {
        Self(vec![
            AssuranceLevel {
                acr: ACR_SINGLE_FACTOR.to_owned(),
                requirement: AssuranceRequirement::SingleFactor,
            },
            AssuranceLevel {
                acr: ACR_MULTI_FACTOR.to_owned(),
                requirement: AssuranceRequirement::MultiFactor,
            },
        ])
    }
}

impl AssuranceLevels {
    /// The most levels a tenant has: one per requirement.
    pub const MAX: usize = 3;
    /// The longest name of a level.
    pub const MAX_NAME: usize = 255;

    /// The levels, weakest first.
    ///
    /// # Errors
    ///
    /// Returns `tenant.settings_invalid` when they break a rule of the
    /// specification.
    pub fn new(mut levels: Vec<AssuranceLevel>) -> Result<Self, DomainError> {
        levels.sort_by_key(|level| level.requirement);
        let levels = Self(levels);
        levels.validate()?;
        Ok(levels)
    }

    /// The levels, weakest first.
    #[must_use]
    pub fn levels(&self) -> Vec<&AssuranceLevel> {
        let mut levels: Vec<&AssuranceLevel> = self.0.iter().collect();
        levels.sort_by_key(|level| level.requirement);
        levels
    }

    /// What a request's `acr_values` asks for: the weakest of the levels
    /// of this tenant it names. `None` when it names none of them.
    #[must_use]
    pub fn asked(&self, acr_values: &str) -> Option<AssuranceRequirement> {
        acr_values
            .split(' ')
            .filter_map(|name| self.0.iter().find(|level| level.acr == name))
            .map(|level| level.requirement)
            .min()
    }

    /// The name of the strongest level that a sign-in reaching `reached`
    /// is at. `None` when it reaches no level of this tenant.
    #[must_use]
    pub fn reached(&self, reached: AssuranceRequirement) -> Option<&str> {
        self.0
            .iter()
            .filter(|level| level.requirement <= reached)
            .max_by_key(|level| level.requirement)
            .map(|level| level.acr.as_str())
    }

    fn validate(&self) -> Result<(), DomainError> {
        if self.0.is_empty() || self.0.len() > Self::MAX {
            return Err(invalid("a tenant has one to three assurance levels"));
        }
        for (index, level) in self.0.iter().enumerate() {
            let named = !level.acr.is_empty()
                && level.acr.len() <= Self::MAX_NAME
                && level.acr.bytes().all(|b| (0x21..=0x7e).contains(&b));
            if !named {
                return Err(invalid(
                    "the name of an assurance level is 1 to 255 characters of printable ASCII without spaces",
                ));
            }
            let repeated = self.0[..index].iter().any(|earlier| {
                earlier.acr == level.acr || earlier.requirement == level.requirement
            });
            if repeated {
                return Err(invalid(
                    "no two assurance levels have the same name or the same requirement",
                ));
            }
        }
        Ok(())
    }
}

/// How people must prove who they are to sign in.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthenticationPolicy {
    /// Whether a second factor is required.
    #[serde(default)]
    pub second_factor: SecondFactorPolicy,
    /// The levels applications ask for and tokens name. Settings stored
    /// before they existed read as the default.
    #[serde(default)]
    pub assurance_levels: AssuranceLevels,
    /// Whether people may sign in with a code or a link by email.
    /// Settings stored before this policy existed read as the default.
    #[serde(default)]
    pub email_sign_in: EmailSignInPolicy,
    /// Whether people may add a phone number and use it to sign in or as
    /// a second factor. Settings stored before this policy existed read as
    /// the default, every use off.
    #[serde(default)]
    pub text_messages: TextMessagePolicy,
}

/// Whether people of the tenant may sign in with a code or a link sent to
/// their address, each on its own. Both are off by default. Specified in
/// `docs/architecture/contexts/tenant.md`, "Email sign-in policy".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EmailSignInPolicy {
    /// A code sent to the address.
    #[serde(default)]
    pub code: bool,
    /// A link sent to the address, opened in the browser that asked.
    #[serde(default)]
    pub link: bool,
}

/// The most country calling codes a tenant lists.
pub const MAX_COUNTRIES: usize = 50;

/// The country calling codes of the International Telecommunication Union
/// that name a country or an area, without the codes of services shared
/// by every country, such as `800` or `882`. No code begins another, so a
/// number has at most one of them.
pub const COUNTRY_CALLING_CODES: &[&str] = &[
    "1", "7", "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45",
    "46", "47", "48", "49", "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63",
    "64", "65", "66", "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98", "211",
    "212", "213", "216", "218", "220", "221", "222", "223", "224", "225", "226", "227", "228",
    "229", "230", "231", "232", "233", "234", "235", "236", "237", "238", "239", "240", "241",
    "242", "243", "244", "245", "246", "247", "248", "249", "250", "251", "252", "253", "254",
    "255", "256", "257", "258", "260", "261", "262", "263", "264", "265", "266", "267", "268",
    "269", "290", "291", "297", "298", "299", "350", "351", "352", "353", "354", "355", "356",
    "357", "358", "359", "370", "371", "372", "373", "374", "375", "376", "377", "378", "379",
    "380", "381", "382", "383", "385", "386", "387", "389", "420", "421", "423", "500", "501",
    "502", "503", "504", "505", "506", "507", "508", "509", "590", "591", "592", "593", "594",
    "595", "596", "597", "598", "599", "670", "672", "673", "674", "675", "676", "677", "678",
    "679", "680", "681", "682", "683", "685", "686", "687", "688", "689", "690", "691", "692",
    "850", "852", "853", "855", "856", "880", "886", "960", "961", "962", "963", "964", "965",
    "966", "967", "968", "970", "971", "972", "973", "974", "975", "976", "977", "992", "993",
    "994", "995", "996", "998",
];

/// The country calling code a number written as `+` and its digits
/// begins with, if it begins with one Hodor knows.
#[must_use]
pub fn country_calling_code(number: &str) -> Option<&'static str> {
    let digits = number.strip_prefix('+')?;
    COUNTRY_CALLING_CODES
        .iter()
        .copied()
        .find(|code| digits.starts_with(code))
}

/// Whether people of the tenant may use their phone: add a number, sign in
/// with a code texted to it, and count it as a second factor, each on its
/// own, and the countries a number may belong to. Every use is off by
/// default. Specified in `docs/architecture/contexts/tenant.md`, "Text
/// message policy".
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TextMessagePolicy {
    /// Whether people may add a verified phone number and be found by it.
    #[serde(default)]
    pub phone_numbers: bool,
    /// Whether a code by text message signs a person in on its own.
    #[serde(default)]
    pub sign_in: bool,
    /// Whether a code by text message is a second factor.
    #[serde(default)]
    pub second_factor: bool,
    /// The country calling codes a number may have, such as `55`.
    #[serde(default)]
    pub countries: Vec<String>,
}

impl TextMessagePolicy {
    /// Whether a number written as `+` and its digits belongs to a
    /// country the tenant lists.
    #[must_use]
    pub fn allows_country_of(&self, number: &str) -> bool {
        country_calling_code(number)
            .is_some_and(|code| self.countries.iter().any(|listed| listed == code))
    }

    fn validate(&self) -> Result<(), DomainError> {
        if (self.sign_in || self.second_factor) && !self.phone_numbers {
            return Err(invalid(
                "a code by text message to sign in or as a second factor needs phone numbers on",
            ));
        }
        if self.phone_numbers && self.countries.is_empty() {
            return Err(invalid(
                "phone numbers need at least one country calling code",
            ));
        }
        if self.countries.len() > MAX_COUNTRIES {
            return Err(invalid("a tenant lists at most 50 country calling codes"));
        }
        for (index, country) in self.countries.iter().enumerate() {
            if !COUNTRY_CALLING_CODES.contains(&country.as_str()) {
                return Err(invalid(
                    "a country is one of the country calling codes of the International Telecommunication Union",
                ));
            }
            if self.countries[..index].contains(country) {
                return Err(invalid("a country calling code is listed once"));
            }
        }
        Ok(())
    }
}

/// The bound on how deep groups may be nested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPolicy {
    /// The deepest a group may be: the longest chain of groups inside it,
    /// counting itself.
    pub max_depth: u8,
}

impl Default for GroupPolicy {
    fn default() -> Self {
        Self { max_depth: 5 }
    }
}

impl GroupPolicy {
    fn validate(&self) -> Result<(), DomainError> {
        if !(1..=10).contains(&self.max_depth) {
            return Err(invalid("the depth of groups must be between 1 and 10"));
        }
        Ok(())
    }
}

/// What deprovisioning a person through SCIM does to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deprovisioning {
    /// Deactivate them: they can be restored.
    #[default]
    Deactivate,
    /// Deactivate them and mark them Deleted: they are erased.
    Delete,
}

impl Deprovisioning {
    /// The name the policy is stored and written under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deactivate => "deactivate",
            Self::Delete => "delete",
        }
    }
}

/// What the tenant's SCIM server does. Specified in
/// `docs/architecture/contexts/tenant.md`, "SCIM deprovisioning policy".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProvisioningPolicy {
    /// What deprovisioning a person does.
    #[serde(default)]
    pub deprovisioning: Deprovisioning,
}

/// How long a request a client pushes waits for its browser, and whether
/// every client of the tenant must push its requests. Specified in
/// `docs/architecture/contexts/tenant.md`, "Pushed authorization request
/// policy".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushedRequestPolicy {
    /// The life of a pushed request, in seconds: 10 to 600.
    pub lifetime_seconds: u16,
    /// Whether every client must push its requests.
    pub required: bool,
}

impl PushedRequestPolicy {
    /// The shortest life a tenant may give a pushed request, in seconds.
    pub const SHORTEST_LIFETIME_SECONDS: u16 = 10;
    /// The longest, in seconds.
    pub const LONGEST_LIFETIME_SECONDS: u16 = 600;

    /// The life of a pushed request.
    #[must_use]
    pub fn lifetime(&self) -> Duration {
        Duration::seconds(i64::from(self.lifetime_seconds))
    }

    fn validate(&self) -> Result<(), DomainError> {
        if !(Self::SHORTEST_LIFETIME_SECONDS..=Self::LONGEST_LIFETIME_SECONDS)
            .contains(&self.lifetime_seconds)
        {
            return Err(invalid(
                "the life of a pushed request must be between 10 and 600 seconds",
            ));
        }
        Ok(())
    }
}

impl Default for PushedRequestPolicy {
    fn default() -> Self {
        Self {
            lifetime_seconds: 60,
            required: false,
        }
    }
}

/// Whether every DPoP proof sent to the tenant must carry a nonce Hodor
/// gave. Specified in `docs/architecture/contexts/tenant.md`, "DPoP
/// policy", and Decision 0090.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DpopPolicy {
    /// Whether a proof without a nonce in force is refused with
    /// `use_dpop_nonce`.
    pub nonces_required: bool,
}

/// Whether the tenant offers session management to its clients' pages:
/// `session_state`, the browser state and the `check_session_iframe`.
/// Specified in `docs/architecture/contexts/tenant.md`, "Session
/// management policy", and Decision 0088.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionManagementPolicy {
    /// Whether session management is on. Off unless the tenant turns it
    /// on.
    pub enabled: bool,
}

/// How long an administrator session of the console lasts without a
/// request of the console, and whether one starts only on a
/// phishing-resistant sign-in. Its 12 hours are fixed. Specified in
/// `docs/architecture/contexts/tenant.md`, "Administrator session
/// policy", and Decision 0115.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdministratorSessionPolicy {
    /// Seconds without a request of the console after which an
    /// administrator session ends, from 5 to 15 minutes.
    pub idle_timeout_seconds: u32,
    /// Whether an administrator session starts only on a session whose
    /// assurance is phishing-resistant.
    pub phishing_resistant_required: bool,
}

impl AdministratorSessionPolicy {
    /// The shortest idle limit a tenant may set.
    pub const SHORTEST_IDLE_SECONDS: u32 = 5 * MINUTE;
    /// The longest idle limit, and the default: Requirement-Console-01.
    pub const LONGEST_IDLE_SECONDS: u32 = 15 * MINUTE;

    /// The idle limit as a duration.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        Duration::seconds(i64::from(self.idle_timeout_seconds))
    }

    fn validate(&self) -> Result<(), DomainError> {
        if !(Self::SHORTEST_IDLE_SECONDS..=Self::LONGEST_IDLE_SECONDS)
            .contains(&self.idle_timeout_seconds)
        {
            return Err(invalid(
                "the idle limit of administrator sessions must be between 5 and 15 minutes",
            ));
        }
        Ok(())
    }
}

impl Default for AdministratorSessionPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_seconds: Self::LONGEST_IDLE_SECONDS,
            phishing_resistant_required: false,
        }
    }
}

/// Whether the tenant offers client-initiated backchannel authentication,
/// how long a request lives at most and how long a client waits between
/// two polls; the least an approval must reach, whether the person is
/// sent a message, and the most an authentication device service may
/// vouch for. Specified in `docs/architecture/contexts/tenant.md`,
/// "Backchannel authentication policy", and Decisions 0095 and 0100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackchannelAuthenticationPolicy {
    /// Whether the tenant offers it. Off unless turned on.
    pub enabled: bool,
    /// The life of a request, and the most a client may ask for, in
    /// seconds: 10 to 600.
    pub lifetime_seconds: u16,
    /// How long a client waits between two polls, in seconds: 5 to 60.
    pub interval_seconds: u16,
    /// The least an approval must reach, whatever the request asks.
    /// Settings stored before it existed read as `multi_factor`.
    #[serde(default = "BackchannelAuthenticationPolicy::default_approval_assurance")]
    pub approval_assurance: AssuranceRequirement,
    /// Whether the person a request names is sent a message by email when
    /// it arrives. Off unless turned on.
    #[serde(default)]
    pub email: bool,
    /// The most an authentication device service may vouch for when it
    /// approves; `None`, the default, lets no service approve.
    #[serde(default)]
    pub device_service_assurance: Option<AssuranceRequirement>,
}

impl BackchannelAuthenticationPolicy {
    /// The shortest life a tenant may give a request, in seconds.
    pub const SHORTEST_LIFETIME_SECONDS: u16 = 10;
    /// The longest, in seconds.
    pub const LONGEST_LIFETIME_SECONDS: u16 = 600;
    /// The shortest interval between two polls, in seconds.
    pub const SHORTEST_INTERVAL_SECONDS: u16 = 5;
    /// The longest, in seconds.
    pub const LONGEST_INTERVAL_SECONDS: u16 = 60;

    const fn default_approval_assurance() -> AssuranceRequirement {
        AssuranceRequirement::MultiFactor
    }

    fn validate(&self) -> Result<(), DomainError> {
        if !(Self::SHORTEST_LIFETIME_SECONDS..=Self::LONGEST_LIFETIME_SECONDS)
            .contains(&self.lifetime_seconds)
        {
            return Err(invalid(
                "the life of a backchannel authentication request must be between 10 and 600 \
                 seconds",
            ));
        }
        if !(Self::SHORTEST_INTERVAL_SECONDS..=Self::LONGEST_INTERVAL_SECONDS)
            .contains(&self.interval_seconds)
        {
            return Err(invalid(
                "the interval between two polls must be between 5 and 60 seconds",
            ));
        }
        Ok(())
    }
}

impl Default for BackchannelAuthenticationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            lifetime_seconds: 120,
            interval_seconds: 5,
            approval_assurance: Self::default_approval_assurance(),
            email: false,
            device_service_assurance: None,
        }
    }
}

/// How long a tenant keeps its audit records, its ended sessions and an
/// account whose person asked for its deletion:
/// `docs/architecture/contexts/tenant.md`, "Retention policy".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Days an audit record is kept after it was recorded; `None`, the
    /// default, keeps it forever.
    pub audit_records_days: Option<u32>,
    /// Days an ended session is kept after it ended or expired; `None`,
    /// the default, follows the installation's retention of `sessions`.
    pub sessions_days: Option<u32>,
    /// Days to keep sign-in outcomes. Missing values follow the installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_history_days: Option<u32>,
    /// Days between a person asking for their account's deletion and the
    /// deletion. Settings stored before it existed read as 14.
    #[serde(default = "RetentionPolicy::default_account_deletion_grace_days")]
    pub account_deletion_grace_days: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            audit_records_days: None,
            sessions_days: None,
            sign_in_history_days: None,
            account_deletion_grace_days: Self::default_account_deletion_grace_days(),
        }
    }
}

impl RetentionPolicy {
    /// The most days an account waits for its deletion.
    pub const LONGEST_ACCOUNT_DELETION_GRACE_DAYS: u32 = 30;

    const fn default_account_deletion_grace_days() -> u32 {
        14
    }

    /// The fewest days an audit record is kept.
    pub const SHORTEST_AUDIT_RECORDS_DAYS: u32 = 30;
    /// The most days a tenant may keep anything for.
    pub const LONGEST_DAYS: u32 = 3650;

    fn validate(&self) -> Result<(), DomainError> {
        if self.audit_records_days.is_some_and(|days| {
            !(Self::SHORTEST_AUDIT_RECORDS_DAYS..=Self::LONGEST_DAYS).contains(&days)
        }) {
            return Err(invalid(
                "audit records are kept between 30 and 3650 days, or forever",
            ));
        }
        if self
            .sessions_days
            .is_some_and(|days| days > Self::LONGEST_DAYS)
        {
            return Err(invalid(
                "ended sessions are kept between 0 and 3650 days, or as the installation keeps them",
            ));
        }
        if self
            .sign_in_history_days
            .is_some_and(|days| !(1..=Self::LONGEST_DAYS).contains(&days))
        {
            return Err(invalid(
                "sign-in history is kept between 1 and 3650 days, or as the installation keeps it",
            ));
        }
        if self.account_deletion_grace_days > Self::LONGEST_ACCOUNT_DELETION_GRACE_DAYS {
            return Err(invalid(
                "an account waits between 0 and 30 days for the deletion its person asked for",
            ));
        }
        Ok(())
    }
}

/// All the policies of one tenant.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TenantSettings {
    /// Rules for passwords.
    pub password: PasswordPolicy,
    /// Session lifetimes.
    pub session: SessionPolicy,
    /// Existing tenants have no concurrent session limit.
    #[serde(default)]
    pub session_limit: SessionLimitPolicy,
    /// Lockout after failed logins.
    pub lockout: LockoutPolicy,
    /// Who may register.
    pub registration: RegistrationPolicy,
    /// How people must prove who they are. Settings stored before this
    /// policy existed read as the default.
    #[serde(default)]
    pub authentication: AuthenticationPolicy,
    /// How deep groups may be nested. Settings stored before this policy
    /// existed read as the default.
    #[serde(default)]
    pub groups: GroupPolicy,
    /// What the SCIM server does. Settings stored before this policy
    /// existed read as the default.
    #[serde(default)]
    pub provisioning: ProvisioningPolicy,
    /// How pushed authorization requests are kept and whether they are
    /// required. Settings stored before this policy existed read as the
    /// default.
    #[serde(default)]
    pub pushed_requests: PushedRequestPolicy,
    /// Whether DPoP proofs must carry a nonce. Settings stored before this
    /// policy existed read as the default.
    #[serde(default)]
    pub dpop: DpopPolicy,
    /// Whether session management is on. Settings stored before this
    /// policy existed read as the default.
    #[serde(default)]
    pub session_management: SessionManagementPolicy,
    /// How long administrators' sessions of the console last without
    /// activity, and whether administrators sign in with a security key
    /// or a passkey. Settings stored before this policy existed read as
    /// the default: 15 minutes, no rule.
    #[serde(default)]
    pub administrator_sessions: AdministratorSessionPolicy,
    /// Whether backchannel authentication is offered, and its bounds.
    /// Settings stored before this policy existed read as the default,
    /// off.
    #[serde(default)]
    pub backchannel_authentication: BackchannelAuthenticationPolicy,
    /// The tenant's own bounds on requests, within the installation's
    /// ceilings. Settings stored before this policy existed read as the
    /// default, none.
    #[serde(default)]
    pub request_limits: RequestLimitPolicy,
    /// How long audit records and ended sessions are kept. Settings
    /// stored before this policy existed read as the default: records
    /// forever, sessions as the installation keeps them.
    #[serde(default)]
    pub retention: RetentionPolicy,
    /// The brand's default language, its messages on the sign-in page and
    /// its theme. Settings stored before the brand existed read as the
    /// default: English, no message, Hodor's colors.
    #[serde(default)]
    pub branding: Branding,
}

impl TenantSettings {
    /// Checks every policy against its allowed range.
    ///
    /// # Errors
    ///
    /// Returns an `Invalid` error naming the first rule that is broken.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.password.validate()?;
        self.session.validate()?;
        if self
            .session_limit
            .maximum
            .is_some_and(|n| !(1..=100).contains(&n))
        {
            return Err(invalid(
                "the maximum number of active sessions must be 1 to 100",
            ));
        }
        self.administrator_sessions.validate()?;
        self.lockout.validate()?;
        self.groups.validate()?;
        self.pushed_requests.validate()?;
        self.backchannel_authentication.validate()?;
        self.request_limits.validate()?;
        self.retention.validate()?;
        self.branding.validate()?;
        self.authentication.text_messages.validate()?;
        self.authentication.assurance_levels.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_messages(
        phone_numbers: bool,
        sign_in: bool,
        second_factor: bool,
        countries: &[&str],
    ) -> TextMessagePolicy {
        TextMessagePolicy {
            phone_numbers,
            sign_in,
            second_factor,
            countries: countries.iter().map(|code| (*code).to_owned()).collect(),
        }
    }

    #[test]
    fn the_text_message_policy_is_off_by_default_and_read_from_older_settings() {
        let settings = TenantSettings::default();
        assert_eq!(
            settings.authentication.text_messages,
            TextMessagePolicy::default()
        );
        let mut stored = serde_json::to_value(&settings).expect("serialize");
        stored["authentication"]
            .as_object_mut()
            .expect("object")
            .remove("text_messages");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings");
        assert_eq!(
            read.authentication.text_messages,
            TextMessagePolicy::default()
        );
    }

    #[test]
    fn the_text_message_policy_follows_its_rules() {
        let check = |policy: TextMessagePolicy| {
            let mut settings = TenantSettings::default();
            settings.authentication.text_messages = policy;
            settings.validate()
        };
        assert!(check(text_messages(true, true, true, &["55", "351", "1"])).is_ok());
        assert!(check(text_messages(true, false, false, &["55"])).is_ok());
        assert!(check(text_messages(false, false, false, &["55"])).is_ok());
        for refused in [
            text_messages(false, true, false, &["55"]),
            text_messages(false, false, true, &["55"]),
            text_messages(true, false, false, &[]),
            text_messages(true, false, false, &["55", "55"]),
            text_messages(true, false, false, &["800"]),
            text_messages(true, false, false, &["5"]),
            text_messages(true, false, false, &["+55"]),
        ] {
            let error = check(refused).expect_err("refused");
            assert_eq!(error.code(), "tenant.settings_invalid");
        }
        let many: Vec<&str> = COUNTRY_CALLING_CODES.iter().copied().take(51).collect();
        assert!(check(text_messages(true, false, false, &many)).is_err());
        assert!(check(text_messages(true, false, false, &many[..50])).is_ok());
    }

    #[test]
    fn no_country_calling_code_begins_another() {
        for (index, code) in COUNTRY_CALLING_CODES.iter().enumerate() {
            assert!(code.bytes().all(|byte| byte.is_ascii_digit()) && !code.starts_with('0'));
            for (other_index, other) in COUNTRY_CALLING_CODES.iter().enumerate() {
                if index != other_index {
                    assert!(!other.starts_with(code), "{code} begins {other}");
                }
            }
        }
    }

    #[test]
    fn a_number_belongs_to_one_country_and_the_policy_lists_it_or_not() {
        assert_eq!(country_calling_code("+5511912345678"), Some("55"));
        assert_eq!(country_calling_code("+351912345678"), Some("351"));
        assert_eq!(country_calling_code("+14155550100"), Some("1"));
        assert_eq!(country_calling_code("+80012345678"), None);
        assert_eq!(country_calling_code("5511912345678"), None);
        let policy = text_messages(true, true, false, &["55"]);
        assert!(policy.allows_country_of("+5511912345678"));
        assert!(!policy.allows_country_of("+351912345678"));
    }

    #[test]
    fn the_defaults_match_the_specification_and_are_valid() {
        let settings = TenantSettings::default();
        assert_eq!(settings.password.min_length, 12);
        assert_eq!(settings.password.max_length, 128);
        assert_eq!(settings.password.history_depth, 5);
        assert!(settings.password.reject_breached);
        assert_eq!(
            settings.password.breached_unreachable,
            BreachedUnreachable::Allow
        );
        assert_eq!(settings.session.idle_timeout(), Duration::minutes(30));
        assert_eq!(settings.session.absolute_timeout(), Duration::hours(12));
        assert_eq!(settings.lockout.max_failures, 5);
        assert_eq!(settings.lockout.window_seconds, 15 * MINUTE);
        assert_eq!(settings.lockout.first_lockout_seconds, MINUTE);
        assert_eq!(settings.lockout.longest_lockout_seconds, HOUR);
        assert_eq!(settings.registration, RegistrationPolicy::Closed);
        assert_eq!(
            settings.authentication.second_factor,
            SecondFactorPolicy::NotRequired
        );
        settings.validate().expect("defaults are valid");
    }

    #[test]
    fn settings_stored_before_the_authentication_policy_read_as_the_default() {
        let mut stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("authentication");
        let read: TenantSettings = serde_json::from_value(stored).expect("still reads");
        assert_eq!(read, TenantSettings::default());
    }

    #[test]
    fn a_password_policy_stored_before_the_breach_choice_allows_when_unreachable() {
        let mut stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        stored["password"]
            .as_object_mut()
            .expect("an object")
            .remove("breached_unreachable");
        stored["password"]["reject_breached"] = serde_json::json!(false);
        let read: TenantSettings = serde_json::from_value(stored).expect("still reads");
        assert!(!read.password.reject_breached);
        assert_eq!(
            read.password.breached_unreachable,
            BreachedUnreachable::Allow
        );
        let refusing = serde_json::to_value(BreachedUnreachable::Refuse).expect("serializes");
        assert_eq!(refusing, serde_json::json!("refuse"));
    }

    #[test]
    fn the_depth_of_groups_is_five_by_default_and_bounded() {
        let mut settings = TenantSettings::default();
        assert_eq!(settings.groups.max_depth, 5);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored.as_object_mut().expect("an object").remove("groups");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.groups.max_depth, 5,
            "settings stored before the policy read as the default"
        );
        for depth in [0, 11] {
            settings.groups.max_depth = depth;
            assert!(settings.validate().is_err(), "{depth}");
        }
        settings.groups.max_depth = 10;
        settings.validate().expect("valid");
    }

    #[test]
    fn a_pushed_request_lives_a_minute_by_default_and_ten_to_six_hundred_seconds() {
        let mut settings = TenantSettings::default();
        assert_eq!(settings.pushed_requests.lifetime_seconds, 60);
        assert_eq!(settings.pushed_requests.lifetime(), Duration::minutes(1));
        assert!(!settings.pushed_requests.required);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("pushed_requests");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.pushed_requests,
            PushedRequestPolicy::default(),
            "settings stored before the policy read as the default"
        );
        for seconds in [0, 9, 601, u16::MAX] {
            settings.pushed_requests.lifetime_seconds = seconds;
            assert_eq!(
                settings.validate().expect_err("refused").code(),
                "tenant.settings_invalid",
                "{seconds}"
            );
        }
        for seconds in [10, 600] {
            settings.pushed_requests.lifetime_seconds = seconds;
            settings.validate().expect("valid");
        }
    }

    #[test]
    fn backchannel_authentication_is_off_by_default_and_bounded() {
        let mut settings = TenantSettings::default();
        let policy = settings.backchannel_authentication;
        assert!(!policy.enabled);
        assert_eq!(policy.lifetime_seconds, 120);
        assert_eq!(policy.interval_seconds, 5);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("backchannel_authentication");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.backchannel_authentication,
            BackchannelAuthenticationPolicy::default(),
            "settings stored before the policy read as the default, off"
        );
        for seconds in [0, 9, 601, u16::MAX] {
            settings.backchannel_authentication.lifetime_seconds = seconds;
            assert_eq!(
                settings.validate().expect_err("refused").code(),
                "tenant.settings_invalid",
                "{seconds}"
            );
        }
        settings.backchannel_authentication.lifetime_seconds = 600;
        for seconds in [0, 4, 61] {
            settings.backchannel_authentication.interval_seconds = seconds;
            assert_eq!(
                settings.validate().expect_err("refused").code(),
                "tenant.settings_invalid",
                "{seconds}"
            );
        }
        for seconds in [5, 60] {
            settings.backchannel_authentication.interval_seconds = seconds;
            settings.validate().expect("valid");
        }
    }

    #[test]
    fn an_approval_asks_for_multi_factor_and_no_service_may_vouch_unless_set() {
        let policy = BackchannelAuthenticationPolicy::default();
        assert_eq!(policy.approval_assurance, AssuranceRequirement::MultiFactor);
        assert!(!policy.email);
        assert_eq!(policy.device_service_assurance, None);
        // A policy stored by Issue-154, with its three settings alone, reads
        // the three of Issue-155 as their defaults.
        let older = serde_json::json!({
            "enabled": true,
            "lifetime_seconds": 300,
            "interval_seconds": 10
        });
        let read: BackchannelAuthenticationPolicy =
            serde_json::from_value(older).expect("older policy reads");
        assert_eq!(
            read,
            BackchannelAuthenticationPolicy {
                enabled: true,
                lifetime_seconds: 300,
                interval_seconds: 10,
                ..BackchannelAuthenticationPolicy::default()
            }
        );
        let set = BackchannelAuthenticationPolicy {
            approval_assurance: AssuranceRequirement::PhishingResistant,
            email: true,
            device_service_assurance: Some(AssuranceRequirement::SingleFactor),
            ..policy
        };
        let written = serde_json::to_value(set).expect("serializes");
        assert_eq!(written["approval_assurance"], "phishing_resistant");
        assert_eq!(written["device_service_assurance"], "single_factor");
        assert_eq!(
            serde_json::from_value::<BackchannelAuthenticationPolicy>(written).expect("reads"),
            set
        );
    }

    #[test]
    fn nonces_are_not_required_unless_the_tenant_asks() {
        let settings = TenantSettings::default();
        assert!(!settings.dpop.nonces_required);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        assert_eq!(
            stored["dpop"],
            serde_json::json!({ "nonces_required": false })
        );
        stored.as_object_mut().expect("an object").remove("dpop");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.dpop,
            DpopPolicy::default(),
            "settings stored before the policy read as the default"
        );
    }

    #[test]
    fn administrator_sessions_idle_out_after_15_minutes_unless_the_tenant_sets_less() {
        let mut settings = TenantSettings::default();
        assert_eq!(
            settings.administrator_sessions.idle_timeout(),
            Duration::minutes(15)
        );
        assert!(!settings.administrator_sessions.phishing_resistant_required);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("administrator_sessions");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.administrator_sessions,
            AdministratorSessionPolicy::default(),
            "settings stored before the policy read as the default"
        );
        for seconds in [5 * MINUTE, 10 * MINUTE, 15 * MINUTE] {
            settings.administrator_sessions.idle_timeout_seconds = seconds;
            settings.validate().expect("within 5 to 15 minutes");
        }
        for seconds in [5 * MINUTE - 1, 15 * MINUTE + 1, 30 * MINUTE] {
            settings.administrator_sessions.idle_timeout_seconds = seconds;
            assert!(settings.validate().is_err(), "{seconds} is refused");
        }
    }

    #[test]
    fn session_management_is_off_unless_the_tenant_turns_it_on() {
        let settings = TenantSettings::default();
        assert!(!settings.session_management.enabled);
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        assert_eq!(
            stored["session_management"],
            serde_json::json!({ "enabled": false })
        );
        stored
            .as_object_mut()
            .expect("an object")
            .remove("session_management");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(
            read.session_management,
            SessionManagementPolicy::default(),
            "settings stored before the policy read as the default"
        );
    }

    #[test]
    fn deprovisioning_deactivates_by_default_and_is_stored_by_name() {
        let mut settings = TenantSettings::default();
        assert_eq!(
            settings.provisioning.deprovisioning,
            Deprovisioning::Deactivate
        );
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("provisioning");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(read.provisioning.deprovisioning, Deprovisioning::Deactivate);
        settings.provisioning.deprovisioning = Deprovisioning::Delete;
        let stored = serde_json::to_value(&settings).expect("serializes");
        assert_eq!(stored["provisioning"]["deprovisioning"], "delete");
    }

    #[test]
    fn signing_in_by_email_is_off_by_default_and_read_from_older_settings() {
        let mut settings = TenantSettings::default();
        assert_eq!(
            settings.authentication.email_sign_in,
            EmailSignInPolicy {
                code: false,
                link: false
            }
        );
        let mut stored = serde_json::to_value(&settings).expect("serializes");
        stored["authentication"]
            .as_object_mut()
            .expect("an object")
            .remove("email_sign_in");
        let read: TenantSettings = serde_json::from_value(stored).expect("older settings read");
        assert_eq!(read, TenantSettings::default());
        settings.authentication.email_sign_in.link = true;
        let stored = serde_json::to_value(&settings).expect("serializes");
        assert_eq!(
            stored["authentication"]["email_sign_in"],
            serde_json::json!({ "code": false, "link": true })
        );
        settings.validate().expect("valid");
    }

    #[test]
    fn a_required_second_factor_is_stored_by_name() {
        let mut settings = TenantSettings::default();
        settings.authentication.second_factor = SecondFactorPolicy::Required;
        let stored = serde_json::to_value(&settings).expect("serializes");
        assert_eq!(stored["authentication"]["second_factor"], "required");
        settings.validate().expect("valid");
    }

    fn rejected(change: impl FnOnce(&mut TenantSettings)) -> bool {
        let mut settings = TenantSettings::default();
        change(&mut settings);
        settings
            .validate()
            .is_err_and(|e| e.code() == "tenant.settings_invalid")
    }

    #[test]
    fn password_policy_bounds_are_enforced() {
        assert!(rejected(|s| s.password.min_length = 7));
        assert!(rejected(|s| s.password.min_length = 129));
        assert!(rejected(|s| s.password.max_length = 11));
        assert!(rejected(|s| s.password.max_length = 1025));
        assert!(rejected(|s| s.password.history_depth = 25));
        assert!(!rejected(|s| s.password.min_length = 8));
        assert!(!rejected(|s| s.password.history_depth = 0));
    }

    #[test]
    fn session_policy_bounds_are_enforced() {
        assert!(rejected(|s| s.session_limit.maximum = Some(0)));
        assert!(rejected(|s| s.session_limit.maximum = Some(101)));
        assert!(!rejected(|s| s.session_limit.maximum = Some(100)));
        assert!(rejected(|s| s.session.idle_timeout_seconds = 59));
        assert!(rejected(
            |s| s.session.idle_timeout_seconds = s.session.absolute_timeout_seconds + 1
        ));
        assert!(rejected(
            |s| s.session.absolute_timeout_seconds = 30 * DAY + 1
        ));
        assert!(!rejected(
            |s| s.session.idle_timeout_seconds = s.session.absolute_timeout_seconds
        ));
    }

    #[test]
    fn lockout_policy_bounds_are_enforced() {
        assert!(rejected(|s| s.lockout.max_failures = 2));
        assert!(rejected(|s| s.lockout.max_failures = 21));
        assert!(rejected(|s| s.lockout.window_seconds = 59));
        assert!(rejected(|s| s.lockout.window_seconds = DAY + 1));
        assert!(rejected(|s| s.lockout.first_lockout_seconds = 9));
        assert!(rejected(
            |s| s.lockout.first_lockout_seconds = s.lockout.longest_lockout_seconds + 1
        ));
        assert!(rejected(|s| s.lockout.longest_lockout_seconds = DAY + 1));
    }

    fn level(acr: &str, requirement: AssuranceRequirement) -> AssuranceLevel {
        AssuranceLevel {
            acr: acr.to_owned(),
            requirement,
        }
    }

    #[test]
    fn the_default_levels_are_the_two_of_the_specification() {
        let levels = AssuranceLevels::default();
        let names: Vec<&str> = levels.levels().iter().map(|l| l.acr.as_str()).collect();
        assert_eq!(names, [ACR_SINGLE_FACTOR, ACR_MULTI_FACTOR]);
        let stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        assert_eq!(
            stored["authentication"]["assurance_levels"][1]["requirement"],
            "multi_factor"
        );
    }

    #[test]
    fn settings_stored_before_the_levels_read_the_default_levels() {
        let mut stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        stored["authentication"]
            .as_object_mut()
            .expect("an object")
            .remove("assurance_levels");
        let read: TenantSettings = serde_json::from_value(stored).expect("still reads");
        assert_eq!(read, TenantSettings::default());
    }

    #[test]
    fn levels_are_kept_weakest_first_whatever_order_they_come_in() {
        let levels = AssuranceLevels::new(vec![
            level("strong", AssuranceRequirement::PhishingResistant),
            level("weak", AssuranceRequirement::SingleFactor),
        ])
        .expect("valid");
        let names: Vec<&str> = levels.levels().iter().map(|l| l.acr.as_str()).collect();
        assert_eq!(names, ["weak", "strong"]);
    }

    #[test]
    fn the_rules_of_the_levels_are_enforced() {
        let refused = |levels: Vec<AssuranceLevel>| {
            AssuranceLevels::new(levels).is_err_and(|e| e.code() == "tenant.settings_invalid")
        };
        assert!(refused(Vec::new()));
        assert!(refused(vec![
            level("a", AssuranceRequirement::SingleFactor),
            level("b", AssuranceRequirement::MultiFactor),
            level("c", AssuranceRequirement::PhishingResistant),
            level("d", AssuranceRequirement::PhishingResistant),
        ]));
        assert!(refused(vec![level("", AssuranceRequirement::SingleFactor)]));
        assert!(refused(vec![level(
            "with space",
            AssuranceRequirement::SingleFactor
        )]));
        assert!(refused(vec![level(
            "caf\u{e9}",
            AssuranceRequirement::SingleFactor
        )]));
        assert!(refused(vec![level(
            &"x".repeat(256),
            AssuranceRequirement::SingleFactor
        )]));
        assert!(refused(vec![
            level("same", AssuranceRequirement::SingleFactor),
            level("same", AssuranceRequirement::MultiFactor),
        ]));
        assert!(refused(vec![
            level("one", AssuranceRequirement::MultiFactor),
            level("two", AssuranceRequirement::MultiFactor),
        ]));
        assert!(!refused(vec![level(
            &"x".repeat(255),
            AssuranceRequirement::MultiFactor
        )]));
        assert!(rejected(|s| {
            s.authentication.assurance_levels = AssuranceLevels(Vec::new());
        }));
    }

    #[test]
    fn a_request_asks_for_the_weakest_level_of_this_tenant_it_names() {
        let levels = AssuranceLevels::new(vec![
            level("one", AssuranceRequirement::SingleFactor),
            level("mfa", AssuranceRequirement::MultiFactor),
            level("strong", AssuranceRequirement::PhishingResistant),
        ])
        .expect("valid");
        assert_eq!(
            levels.asked("strong"),
            Some(AssuranceRequirement::PhishingResistant)
        );
        assert_eq!(
            levels.asked("strong mfa"),
            Some(AssuranceRequirement::MultiFactor)
        );
        assert_eq!(
            levels.asked("unknown strong"),
            Some(AssuranceRequirement::PhishingResistant)
        );
        assert_eq!(levels.asked("unknown other"), None);
        assert_eq!(levels.asked(""), None);
    }

    #[test]
    fn a_sign_in_is_at_the_strongest_level_it_reaches() {
        let levels = AssuranceLevels::new(vec![
            level("mfa", AssuranceRequirement::MultiFactor),
            level("strong", AssuranceRequirement::PhishingResistant),
        ])
        .expect("valid");
        assert_eq!(levels.reached(AssuranceRequirement::SingleFactor), None);
        assert_eq!(
            levels.reached(AssuranceRequirement::MultiFactor),
            Some("mfa")
        );
        assert_eq!(
            levels.reached(AssuranceRequirement::PhishingResistant),
            Some("strong")
        );
        let defaults = AssuranceLevels::default();
        assert_eq!(
            defaults.reached(AssuranceRequirement::PhishingResistant),
            Some(ACR_MULTI_FACTOR)
        );
    }

    #[test]
    fn settings_round_trip_through_json() {
        let settings = TenantSettings {
            registration: RegistrationPolicy::Open,
            ..TenantSettings::default()
        };
        let json = serde_json::to_value(&settings).expect("serializable");
        assert_eq!(json["registration"], "open");
        assert_eq!(json["session"]["idle_timeout_seconds"], 1800);
        let back: TenantSettings = serde_json::from_value(json).expect("deserializable");
        assert_eq!(back, settings);
    }

    #[test]
    fn retention_reads_as_forever_when_stored_before_it_and_keeps_its_bounds() {
        let mut stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        stored
            .as_object_mut()
            .expect("an object")
            .remove("retention");
        let read: TenantSettings = serde_json::from_value(stored).expect("still reads");
        assert_eq!(read.retention, RetentionPolicy::default());
        assert_eq!(read.retention.audit_records_days, None);
        assert_eq!(read.retention.account_deletion_grace_days, 14);

        let mut stored = serde_json::to_value(TenantSettings::default()).expect("serializes");
        stored["retention"]
            .as_object_mut()
            .expect("an object")
            .remove("account_deletion_grace_days");
        let read: TenantSettings = serde_json::from_value(stored).expect("still reads");
        assert_eq!(read.retention.account_deletion_grace_days, 14);

        for (audit, sessions, grace, valid) in [
            (Some(30), Some(0), 0, true),
            (Some(3650), Some(3650), 30, true),
            (None, None, 14, true),
            (Some(29), None, 14, false),
            (Some(3651), None, 14, false),
            (None, Some(3651), 14, false),
            (None, None, 31, false),
        ] {
            let settings = TenantSettings {
                retention: RetentionPolicy {
                    audit_records_days: audit,
                    sessions_days: sessions,
                    sign_in_history_days: None,
                    account_deletion_grace_days: grace,
                },
                ..TenantSettings::default()
            };
            assert_eq!(
                settings.validate().is_ok(),
                valid,
                "{audit:?} {sessions:?} {grace}"
            );
        }
    }
}
