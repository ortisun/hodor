//! What a provider does after a person's first sign-in and when it is
//! disabled: its precedence per field, its group mappings and its disable
//! policy, and the rules that apply them.
//!
//! See `docs/architecture/contexts/federation.md`, "Disabling a provider",
//! "Keeping a person up to date" and "Groups from a provider", and
//! Decision 0130.

use crate::domain::provider::{ClaimAttributes, CustomAttributes, ProviderKind};
use hodor_identity::api::{ClaimField, PostalAddress, Profile, StandardClaims};
use hodor_kernel::{DomainError, GroupId, Timestamp, UserId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// What happens to the people linked to a provider when it is disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DisablePolicy {
    /// They keep their sessions, their grants, their links and the groups
    /// it gave: what disabling did before Issue-184.
    #[default]
    Keep,
    /// Every session of each person linked to it ends, and every grant is
    /// revoked.
    EndSessions,
    /// As [`DisablePolicy::EndSessions`], and their links to it are
    /// removed, with the groups it gave them.
    Unlink,
}

impl DisablePolicy {
    /// Every policy's name, as interfaces write them.
    pub const NAMES: [&'static str; 3] = ["keep", "end_sessions", "unlink"];

    /// The name used in storage, in events and in interfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keep => "keep",
            Self::EndSessions => "end_sessions",
            Self::Unlink => "unlink",
        }
    }

    /// Reads a policy's name.
    ///
    /// # Errors
    ///
    /// Returns `federation.disable_policy_invalid` for any other name.
    pub fn parse(name: &str) -> Result<Self, DomainError> {
        match name {
            "keep" => Ok(Self::Keep),
            "end_sessions" => Ok(Self::EndSessions),
            "unlink" => Ok(Self::Unlink),
            _ => Err(DomainError::invalid(
                "federation.disable_policy_invalid",
                "a disable policy is keep, end_sessions or unlink",
            )),
        }
    }

    /// Whether the worker has something to do for it: a run.
    #[must_use]
    pub const fn runs(self) -> bool {
        !matches!(self, Self::Keep)
    }
}

/// The run of a disable policy, kept on the provider while the worker
/// applies it, a batch of people at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRun {
    /// `end_sessions` or `unlink`.
    pub policy: DisablePolicy,
    /// The last person done, by identifier; `None` before the first batch.
    pub after: Option<UserId>,
    /// How many people it has reached.
    pub people: u32,
    /// When it started.
    pub started_at: Timestamp,
}

impl PolicyRun {
    /// A run of `policy` that has reached nobody yet.
    #[must_use]
    pub const fn start(policy: DisablePolicy, now: Timestamp) -> Self {
        Self {
            policy,
            after: None,
            people: 0,
            started_at: now,
        }
    }
}

/// How many people the worker reaches in one unit of work.
pub const PEOPLE_PER_BATCH: u32 = 100;

/// Who wins a field of a person at the sign-ins after the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Precedence {
    /// The provider's value replaces the person's, and a value it no
    /// longer gives is removed.
    Provider,
    /// The provider fills the field only when the person has no value.
    Person,
    /// Set at the first sign-in, and never after.
    Once,
}

impl Precedence {
    /// The name used in storage and in interfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Person => "person",
            Self::Once => "once",
        }
    }

    /// Reads a precedence's name, for `field`.
    ///
    /// # Errors
    ///
    /// Returns `federation.precedence_invalid`, naming the field.
    pub fn parse(field: &str, name: &str) -> Result<Self, DomainError> {
        match name {
            "provider" => Ok(Self::Provider),
            "person" => Ok(Self::Person),
            "once" => Ok(Self::Once),
            _ => Err(precedence_invalid(
                field,
                "a precedence is provider, person or once",
            )),
        }
    }
}

/// A provider's precedence: each field it names, with who wins it. A field
/// it does not name is [`Precedence::Once`].
pub type Precedences = BTreeMap<String, Precedence>;

/// The most fields a precedence names.
pub const MAX_PRECEDENCE_FIELDS: usize = 64;

/// How a custom attribute is named in a precedence:
/// `custom_attributes.<name>`.
pub const CUSTOM_ATTRIBUTE_FIELD: &str = "custom_attributes.";

/// The standard claims a precedence names, by their names: each claim of
/// text, and `address` whole.
const PRECEDENCE_CLAIMS: [&str; 12] = [
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "phone_number",
    "address",
];

fn precedence_invalid(field: &str, rule: &str) -> DomainError {
    DomainError::invalid(
        "federation.precedence_invalid",
        format!("`{field}`: {rule}"),
    )
    .with_detail(field.to_owned())
}

/// Reads a precedence as interfaces give it: an object from a field to
/// `provider`, `person` or `once`.
///
/// # Errors
///
/// Returns `federation.precedence_invalid`, naming the first field whose
/// value is not one of the three.
pub fn precedences_from(given: &BTreeMap<String, String>) -> Result<Precedences, DomainError> {
    given
        .iter()
        .map(|(field, name)| Ok((field.clone(), Precedence::parse(field, name)?)))
        .collect()
}

/// The fields a provider of `kind` can give, besides its custom
/// attributes: what its precedence may name.
fn precedence_fields(kind: ProviderKind, claims: Option<&ClaimAttributes>) -> BTreeSet<String> {
    let names = |list: &[&str]| list.iter().map(|&name| name.to_owned()).collect();
    match kind {
        ProviderKind::OpenIdConnect | ProviderKind::Microsoft | ProviderKind::LinkedIn => {
            let mut fields: BTreeSet<String> = names(&["name", "locale"]);
            fields.extend(PRECEDENCE_CLAIMS.iter().map(|&name| name.to_owned()));
            fields
        }
        ProviderKind::GitHub => names(&["name", "picture", "website"]),
        ProviderKind::Facebook => names(&["name"]),
        ProviderKind::Ldap | ProviderKind::Saml => {
            let mut fields: BTreeSet<String> = names(&["name"]);
            for claim in claims.into_iter().flat_map(BTreeMap::keys) {
                let field = if claim.starts_with("address.") {
                    "address"
                } else {
                    claim.as_str()
                };
                fields.insert(field.to_owned());
            }
            fields
        }
        ProviderKind::Apple => BTreeSet::new(),
    }
}

/// Checks a precedence against the provider's kind and settings as they
/// will be: each field one the kind gives, or one of its custom
/// attributes, at most 64, and none for Apple.
pub(crate) fn check_precedence(
    kind: ProviderKind,
    precedence: &Precedences,
    claims: Option<&ClaimAttributes>,
    custom: &CustomAttributes,
) -> Result<(), DomainError> {
    if precedence.len() > MAX_PRECEDENCE_FIELDS {
        return Err(DomainError::invalid(
            "federation.precedence_invalid",
            "a precedence names at most 64 fields",
        ));
    }
    if kind == ProviderKind::Apple {
        if let Some(field) = precedence.keys().next() {
            return Err(precedence_invalid(
                field,
                "Apple gives the name only at the first authorization, so it takes no precedence",
            ));
        }
        return Ok(());
    }
    let fields = precedence_fields(kind, claims);
    for field in precedence.keys() {
        let given = match field.strip_prefix(CUSTOM_ATTRIBUTE_FIELD) {
            Some(name) => custom.contains_key(name),
            None => fields.contains(field),
        };
        if !given {
            return Err(precedence_invalid(
                field,
                "the provider does not give this field: one its kind cannot give, or a custom \
                 attribute it does not give",
            ));
        }
    }
    Ok(())
}

/// A provider's rule that a person whose claim holds an exact value is a
/// member of a group of the tenant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GroupMapping {
    /// The provider's name of the claim or attribute.
    pub claim: String,
    /// The value, compared exactly.
    pub value: String,
    /// The group of the tenant.
    pub group_id: GroupId,
}

/// The most group mappings a provider has.
pub const MAX_GROUP_MAPPINGS: usize = 50;
/// The longest value a mapping compares, in characters.
pub const LONGEST_MAPPED_VALUE: usize = 1024;
/// The most values of a claim Hodor reads for groups; past it, the claim
/// is one it cannot read.
pub const MOST_CLAIM_VALUES: usize = 1000;

fn group_mappings_invalid(place: Option<usize>, rule: &str) -> DomainError {
    let message = match place {
        Some(place) => format!("group mapping {}: {rule}", place + 1),
        None => rule.to_owned(),
    };
    let error = DomainError::invalid("federation.group_mappings_invalid", message);
    match place {
        Some(place) => error.with_detail((place + 1).to_string()),
        None => error,
    }
}

/// The error of a mapping, by its place from zero, that names a group the
/// tenant does not have.
#[must_use]
pub(crate) fn group_not_in_tenant(place: usize) -> DomainError {
    group_mappings_invalid(Some(place), "the tenant has no such group")
}

/// Whether a provider of `kind` can vouch for a group: one whose fields an
/// organization controls, not the person.
#[must_use]
pub const fn maps_groups(kind: ProviderKind, lets_in_any_organization: bool) -> bool {
    match kind {
        ProviderKind::OpenIdConnect | ProviderKind::Ldap | ProviderKind::Saml => true,
        ProviderKind::Microsoft => !lets_in_any_organization,
        ProviderKind::GitHub
        | ProviderKind::Facebook
        | ProviderKind::LinkedIn
        | ProviderKind::Apple => false,
    }
}

/// Checks a provider's group mappings: at most 50, each claim named by
/// the rule of the kind's names, each value 1 to 1024 characters, each
/// mapping once, and none for a kind that cannot vouch for a group.
/// Whether each group exists is the caller's to check.
pub(crate) fn check_group_mappings(
    kind: ProviderKind,
    lets_in_any_organization: bool,
    mappings: &[GroupMapping],
    is_directory_attribute: impl Fn(&str) -> bool,
) -> Result<(), DomainError> {
    if mappings.is_empty() {
        return Ok(());
    }
    if !maps_groups(kind, lets_in_any_organization) {
        return Err(group_mappings_invalid(
            None,
            "this provider cannot map groups: everything it says is typed by the person, or set \
             by any organization",
        ));
    }
    if mappings.len() > MAX_GROUP_MAPPINGS {
        return Err(group_mappings_invalid(
            None,
            "a provider has at most 50 group mappings",
        ));
    }
    let mut seen = BTreeSet::new();
    for (place, mapping) in mappings.iter().enumerate() {
        let named = if kind == ProviderKind::Ldap {
            is_directory_attribute(&mapping.claim)
        } else {
            (1..=255).contains(&mapping.claim.chars().count())
                && !mapping
                    .claim
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
        };
        if !named {
            return Err(group_mappings_invalid(
                Some(place),
                if kind == ProviderKind::Ldap {
                    "a directory's attribute name is a letter followed by letters, digits and \
                     hyphens"
                } else {
                    "a claim's name is 1 to 255 characters without spaces"
                },
            ));
        }
        if !(1..=LONGEST_MAPPED_VALUE).contains(&mapping.value.chars().count()) {
            return Err(group_mappings_invalid(
                Some(place),
                "a value is 1 to 1024 characters",
            ));
        }
        if !seen.insert(mapping) {
            return Err(group_mappings_invalid(
                Some(place),
                "the same claim, value and group are mapped twice",
            ));
        }
    }
    Ok(())
}

/// What a claim of a provider says for group mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupClaim {
    /// Every value it carries; none when it is absent.
    Values(Vec<String>),
    /// Hodor cannot read it: the token says it is elsewhere, it has more
    /// than 1000 values, or it is neither a text nor a list. Its mappings
    /// neither give nor take away.
    Unknown,
}

/// The claims a provider's group mappings name, as a sign-in read them.
/// A claim that is not here is absent: a person in none of its values.
pub type GroupClaims = BTreeMap<String, GroupClaim>;

impl GroupClaim {
    /// The claim of what a provider said as a list of values, such as a
    /// directory's attribute or a SAML attribute: unknown past 1000.
    #[must_use]
    pub fn of_values(values: Vec<String>) -> Self {
        if values.len() > MOST_CLAIM_VALUES {
            Self::Unknown
        } else {
            Self::Values(values)
        }
    }

    /// The claim `name` of an ID token, at its top level: a text, or a
    /// list whose texts are kept and whose other members are skipped;
    /// unknown when the token says it is elsewhere, through
    /// `_claim_names`, or it is anything else.
    #[must_use]
    pub fn of_token(token: &Map<String, Value>, name: &str) -> Self {
        let elsewhere = token
            .get("_claim_names")
            .and_then(Value::as_object)
            .is_some_and(|names| names.contains_key(name));
        if elsewhere {
            return Self::Unknown;
        }
        match token.get(name) {
            None => Self::Values(Vec::new()),
            Some(Value::String(text)) => Self::Values(vec![text.clone()]),
            Some(Value::Array(values)) => Self::of_values(
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            ),
            Some(_) => Self::Unknown,
        }
    }
}

/// The distinct claims a provider's mappings name.
#[must_use]
pub(crate) fn mapped_claims(mappings: &[GroupMapping]) -> BTreeSet<String> {
    mappings
        .iter()
        .map(|mapping| mapping.claim.clone())
        .collect()
}

/// The mapped groups a person belongs in, from what a sign-in read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MappedGroups {
    /// The groups a mapping gives, whose claim holds its value.
    pub belongs: BTreeSet<GroupId>,
    /// The groups only a claim Hodor could not read decides: neither given
    /// nor taken away.
    pub undecided: BTreeSet<GroupId>,
    /// How many of the claims named could not be read.
    pub unknown_claims: u32,
}

/// Works out the mapped groups a person belongs in: a group is given by a
/// mapping whose claim holds its value exactly, and undecided when it is
/// not given and a mapping to it names a claim that could not be read.
#[must_use]
pub(crate) fn mapped_groups(mappings: &[GroupMapping], claims: &GroupClaims) -> MappedGroups {
    let mut groups = MappedGroups::default();
    let mut unreadable = BTreeSet::new();
    for mapping in mappings {
        match claims.get(&mapping.claim) {
            Some(GroupClaim::Unknown) => {
                unreadable.insert(mapping.claim.as_str());
                groups.undecided.insert(mapping.group_id);
            }
            Some(GroupClaim::Values(values)) if values.contains(&mapping.value) => {
                groups.belongs.insert(mapping.group_id);
            }
            _ => {}
        }
    }
    groups
        .undecided
        .retain(|group| !groups.belongs.contains(group));
    groups.unknown_claims = u32::try_from(unreadable.len()).unwrap_or(u32::MAX);
    groups
}

/// What a sign-in does to a person's mapped groups through one provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GroupChanges {
    /// The groups to give: the person belongs in them and is not a direct
    /// member.
    pub give: BTreeSet<GroupId>,
    /// The groups this provider gave the person that they no longer belong
    /// in: their records go, and the membership unless another provider's
    /// record holds it.
    pub take_away: BTreeSet<GroupId>,
}

/// The changes to a person's groups: `direct` are the groups they are a
/// direct member of, and `given` those this provider gave them.
#[must_use]
pub(crate) fn group_changes(
    mapped: &MappedGroups,
    direct: &BTreeSet<GroupId>,
    given: &BTreeSet<GroupId>,
) -> GroupChanges {
    GroupChanges {
        give: mapped.belongs.difference(direct).copied().collect(),
        take_away: given
            .iter()
            .filter(|group| !mapped.belongs.contains(group) && !mapped.undecided.contains(group))
            .copied()
            .collect(),
    }
}

/// What a provider said of a person, for keeping them up to date.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Said<'a> {
    /// The name it gave.
    pub name: Option<&'a str>,
    /// The language it gave.
    pub locale: Option<&'a str>,
    /// The standard claims it gave, not yet checked.
    pub claims: &'a StandardClaims,
}

/// A person's profile and standard claims as a later sign-in leaves them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SynchronizedProfile {
    /// The display name and the language.
    pub profile: Profile,
    /// The standard claims.
    pub claims: StandardClaims,
    /// How many fields changed.
    pub changed: u32,
    /// How many values were left out because they break a rule.
    pub left_out: u32,
}

/// What the provider gave of one field.
enum Given<T> {
    /// It gave nothing.
    Nothing,
    /// It gave this, which keeps to the field's rule.
    Value(T),
    /// It gave something that breaks the field's rule.
    Broken,
}

/// The one rule of a field under a precedence: what the person keeps.
/// Adds to `left_out` when a broken value would have been written.
fn decide<T: Clone>(
    precedence: Precedence,
    current: Option<&T>,
    given: Given<T>,
    left_out: &mut u32,
) -> Option<T> {
    match (precedence, given) {
        (Precedence::Once, _) => current.cloned(),
        (Precedence::Person, _) if current.is_some() => current.cloned(),
        (Precedence::Person | Precedence::Provider, Given::Broken) => {
            *left_out += 1;
            current.cloned()
        }
        (Precedence::Person, Given::Nothing) => None,
        (Precedence::Person | Precedence::Provider, Given::Value(value)) => Some(value),
        (Precedence::Provider, Given::Nothing) => None,
    }
}

/// Whether text has something in it once trimmed.
fn something(text: Option<&str>) -> bool {
    text.is_some_and(|text| !text.trim().is_empty())
}

/// Brings a person's profile and standard claims up to date with what a
/// provider said, as its `precedence` says, leniently: a value that breaks
/// its rule is left out and the person's kept. The email address is never
/// among them.
#[must_use]
pub(crate) fn synchronized_profile(
    precedence: &Precedences,
    profile: &Profile,
    claims: &StandardClaims,
    said: Said<'_>,
    now: Timestamp,
) -> SynchronizedProfile {
    let of = |field: &str| precedence.get(field).copied().unwrap_or(Precedence::Once);
    let mut left_out = 0;
    let mut changed = 0;

    // The name and the language, each checked as a profile keeps it.
    let text_given =
        |value: Option<&str>, check: &dyn Fn(String) -> Option<Option<String>>| match value
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            None => Given::Nothing,
            Some(value) => match check(value.to_owned()) {
                Some(Some(kept)) => Given::Value(kept),
                Some(None) => Given::Nothing,
                None => Given::Broken,
            },
        };
    let name_rule = |name: String| {
        Profile {
            display_name: Some(name),
            locale: None,
        }
        .checked()
        .ok()
        .map(|profile| profile.display_name)
    };
    let locale_rule = |locale: String| {
        Profile {
            display_name: None,
            locale: Some(locale),
        }
        .checked()
        .ok()
        .map(|profile| profile.locale)
    };
    let display_name = decide(
        of("name"),
        profile.display_name.as_ref(),
        text_given(said.name, &name_rule),
        &mut left_out,
    );
    let locale = decide(
        of("locale"),
        profile.locale.as_ref(),
        text_given(said.locale, &locale_rule),
        &mut left_out,
    );
    changed += u32::from(display_name != profile.display_name);
    changed += u32::from(locale != profile.locale);

    // The standard claims, each checked by its rule.
    let kept = said.claims.clone().lenient(now);
    let mut synchronized = claims.clone();
    for field in ClaimField::ALL {
        let name = field.as_str();
        if name.starts_with("address.") || name == "phone_number" {
            continue;
        }
        let given = match (something(said.claims.get(field)), kept.get(field)) {
            (false, _) => Given::Nothing,
            (true, Some(value)) => Given::Value(value.to_owned()),
            (true, None) => Given::Broken,
        };
        let current = claims.get(field).map(str::to_owned);
        let decided = decide(of(name), current.as_ref(), given, &mut left_out);
        changed += u32::from(decided != current);
        synchronized.set(field, decided);
    }

    // The telephone number, with whether the provider vouches for it.
    let number_given = match (
        something(said.claims.phone_number.as_deref()),
        &kept.phone_number,
    ) {
        (false, _) => Given::Nothing,
        (true, Some(number)) => Given::Value((number.clone(), kept.phone_number_verified)),
        (true, None) => Given::Broken,
    };
    let number_now = claims
        .phone_number
        .clone()
        .map(|number| (number, claims.phone_number_verified));
    let number = decide(
        of("phone_number"),
        number_now.as_ref(),
        number_given,
        &mut left_out,
    );
    changed += u32::from(number != number_now);
    synchronized.phone_number = number.as_ref().map(|(number, _)| number.clone());
    synchronized.phone_number_verified = number.is_some_and(|(_, verified)| verified);

    // The address, its parts together.
    let raw_address = said.claims.address.as_ref();
    let address_given = if raw_address
        .is_none_or(|address| address.parts().iter().all(|(_, part)| !something(*part)))
    {
        Given::Nothing
    } else {
        let kept_address = kept.address.clone().unwrap_or_default();
        let every_part_kept = raw_address.is_some_and(|address| {
            address
                .parts()
                .iter()
                .zip(kept_address.parts())
                .all(|((_, given), (_, kept))| !something(*given) || kept.is_some())
        });
        if every_part_kept {
            Given::Value(kept_address)
        } else {
            Given::Broken
        }
    };
    let address: Option<PostalAddress> = decide(
        of("address"),
        claims.address.as_ref(),
        address_given,
        &mut left_out,
    );
    changed += u32::from(address != claims.address);
    synchronized.address = address;

    SynchronizedProfile {
        profile: Profile {
            display_name,
            locale,
        },
        claims: synchronized,
        changed,
        left_out,
    }
}

/// The custom attributes a precedence names, by who wins each: those of
/// the provider, and those of the person.
#[must_use]
pub(crate) fn attribute_precedence(
    precedence: &Precedences,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut provider = BTreeSet::new();
    let mut person = BTreeSet::new();
    for (field, wins) in precedence {
        if let Some(name) = field.strip_prefix(CUSTOM_ATTRIBUTE_FIELD) {
            match wins {
                Precedence::Provider => {
                    provider.insert(name.to_owned());
                }
                Precedence::Person => {
                    person.insert(name.to_owned());
                }
                Precedence::Once => {}
            }
        }
    }
    (provider, person)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> Timestamp {
        Timestamp::from_unix_timestamp(1_796_547_600).expect("a time")
    }

    fn group(n: u8) -> GroupId {
        GroupId::from_uuid(uuid::Uuid::from_bytes([n; 16]))
    }

    fn mapping(claim: &str, value: &str, n: u8) -> GroupMapping {
        GroupMapping {
            claim: claim.to_owned(),
            value: value.to_owned(),
            group_id: group(n),
        }
    }

    fn named(pairs: &[(&str, Precedence)]) -> Precedences {
        pairs
            .iter()
            .map(|(field, wins)| ((*field).to_owned(), *wins))
            .collect()
    }

    #[test]
    fn a_disable_policy_is_one_of_three_and_only_two_run() {
        for name in DisablePolicy::NAMES {
            assert_eq!(
                DisablePolicy::parse(name).map(DisablePolicy::as_str),
                Ok(name)
            );
        }
        assert_eq!(
            DisablePolicy::parse("End_Sessions").map_err(|error| error.code().to_owned()),
            Err("federation.disable_policy_invalid".to_owned())
        );
        assert!(!DisablePolicy::Keep.runs());
        assert!(DisablePolicy::EndSessions.runs());
        assert!(DisablePolicy::Unlink.runs());
        assert_eq!(DisablePolicy::default(), DisablePolicy::Keep);
    }

    #[test]
    fn a_precedence_names_only_the_fields_the_kind_gives() {
        let custom: CustomAttributes = [("department".to_owned(), "dept".to_owned())].into();
        let check = |kind, precedence: &[(&str, Precedence)], claims: Option<&ClaimAttributes>| {
            check_precedence(kind, &named(precedence), claims, &custom)
                .map_err(|error| (error.code().to_owned(), error.detail().map(str::to_owned)))
        };
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                &[
                    ("name", Precedence::Provider),
                    ("locale", Precedence::Person),
                    ("address", Precedence::Provider),
                    ("phone_number", Precedence::Once),
                    ("custom_attributes.department", Precedence::Provider),
                ],
                None
            ),
            Ok(())
        );
        let refused = |field: &str| {
            Err((
                "federation.precedence_invalid".to_owned(),
                Some(field.to_owned()),
            ))
        };
        assert_eq!(
            check(
                ProviderKind::GitHub,
                &[("locale", Precedence::Provider)],
                None
            ),
            refused("locale")
        );
        assert_eq!(
            check(
                ProviderKind::Facebook,
                &[("picture", Precedence::Provider)],
                None
            ),
            refused("picture")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                &[("custom_attributes.badge", Precedence::Provider)],
                None
            ),
            refused("custom_attributes.badge")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                &[("address.locality", Precedence::Provider)],
                None
            ),
            refused("address.locality")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                &[("email", Precedence::Provider)],
                None
            ),
            refused("email")
        );
        assert_eq!(
            check(ProviderKind::Apple, &[("name", Precedence::Once)], None),
            refused("name")
        );
        let directory: ClaimAttributes = [
            ("given_name".to_owned(), "givenName".to_owned()),
            ("address.locality".to_owned(), "l".to_owned()),
        ]
        .into();
        assert_eq!(
            check(
                ProviderKind::Ldap,
                &[
                    ("name", Precedence::Provider),
                    ("given_name", Precedence::Provider),
                    ("address", Precedence::Person),
                ],
                Some(&directory)
            ),
            Ok(())
        );
        assert_eq!(
            check(
                ProviderKind::Saml,
                &[("family_name", Precedence::Provider)],
                Some(&directory)
            ),
            refused("family_name")
        );
        assert_eq!(
            check(
                ProviderKind::Ldap,
                &[("locale", Precedence::Provider)],
                Some(&directory)
            ),
            refused("locale")
        );
        let many: Precedences = (0..=MAX_PRECEDENCE_FIELDS)
            .map(|n| (format!("custom_attributes.a{n}"), Precedence::Once))
            .collect();
        assert_eq!(
            check_precedence(ProviderKind::OpenIdConnect, &many, None, &custom)
                .map_err(|error| error.code().to_owned()),
            Err("federation.precedence_invalid".to_owned())
        );
        assert_eq!(
            precedences_from(&[("name".to_owned(), "everyone".to_owned())].into())
                .map_err(|error| error.detail().map(str::to_owned)),
            Err(Some("name".to_owned()))
        );
    }

    #[test]
    fn group_mappings_keep_to_their_rules_and_their_kinds() {
        let directory = |name: &str| name.chars().all(|c| c.is_ascii_alphanumeric());
        let check = |kind, any, mappings: &[GroupMapping]| {
            check_group_mappings(kind, any, mappings, directory)
                .map_err(|error| (error.code().to_owned(), error.detail().map(str::to_owned)))
        };
        let good = [
            mapping("groups", "Finance", 1),
            mapping("groups", "finance", 1),
            mapping("groups", "Finance", 2),
        ];
        assert_eq!(check(ProviderKind::OpenIdConnect, false, &good), Ok(()));
        assert_eq!(check(ProviderKind::Microsoft, false, &good), Ok(()));
        assert_eq!(check(ProviderKind::Saml, false, &good), Ok(()));
        for (kind, any) in [
            (ProviderKind::GitHub, false),
            (ProviderKind::Facebook, false),
            (ProviderKind::LinkedIn, false),
            (ProviderKind::Apple, false),
            (ProviderKind::Microsoft, true),
        ] {
            assert_eq!(
                check(kind, any, &good),
                Err(("federation.group_mappings_invalid".to_owned(), None))
            );
            assert_eq!(check(kind, any, &[]), Ok(()));
        }
        let at = |place: &str| {
            Err((
                "federation.group_mappings_invalid".to_owned(),
                Some(place.to_owned()),
            ))
        };
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                false,
                &[mapping("groups", "a", 1), mapping("groups", "a", 1)]
            ),
            at("2")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                false,
                &[mapping("my groups", "a", 1)]
            ),
            at("1")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                false,
                &[mapping("groups", "", 1)]
            ),
            at("1")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                false,
                &[mapping("groups", &"x".repeat(LONGEST_MAPPED_VALUE + 1), 1)]
            ),
            at("1")
        );
        assert_eq!(
            check(
                ProviderKind::OpenIdConnect,
                false,
                &[mapping("groups", &"é".repeat(LONGEST_MAPPED_VALUE), 1)]
            ),
            Ok(())
        );
        assert_eq!(
            check(ProviderKind::Ldap, false, &[mapping("member-of", "a", 1)]),
            at("1")
        );
        assert_eq!(
            check(
                ProviderKind::Ldap,
                false,
                &[mapping("memberOf", "cn=a, dc=b", 1)]
            ),
            Ok(())
        );
        let many: Vec<GroupMapping> = (0..=MAX_GROUP_MAPPINGS)
            .map(|n| mapping("groups", &n.to_string(), 1))
            .collect();
        assert_eq!(
            check(ProviderKind::OpenIdConnect, false, &many),
            Err(("federation.group_mappings_invalid".to_owned(), None))
        );
    }

    #[test]
    fn a_token_s_claim_is_read_for_groups_only_when_it_can_be() {
        let token = json!({
            "groups": ["Finance", 7, "Sales", {"name": "x"}],
            "one": "Finance",
            "number": 7,
            "hasgroups": true,
            "many": vec!["a"; MOST_CLAIM_VALUES + 1],
            "enough": vec!["a"; MOST_CLAIM_VALUES],
            "_claim_names": {"wids": "src1"},
        });
        let token = token.as_object().expect("an object");
        let values =
            |list: &[&str]| GroupClaim::Values(list.iter().map(|&v| v.to_owned()).collect());
        assert_eq!(
            GroupClaim::of_token(token, "groups"),
            values(&["Finance", "Sales"])
        );
        assert_eq!(GroupClaim::of_token(token, "one"), values(&["Finance"]));
        assert_eq!(GroupClaim::of_token(token, "absent"), values(&[]));
        assert_eq!(GroupClaim::of_token(token, "number"), GroupClaim::Unknown);
        assert_eq!(
            GroupClaim::of_token(token, "hasgroups"),
            GroupClaim::Unknown
        );
        assert_eq!(GroupClaim::of_token(token, "many"), GroupClaim::Unknown);
        assert!(matches!(
            GroupClaim::of_token(token, "enough"),
            GroupClaim::Values(values) if values.len() == MOST_CLAIM_VALUES
        ));
        assert_eq!(GroupClaim::of_token(token, "wids"), GroupClaim::Unknown);
    }

    #[test]
    fn a_group_is_given_by_an_exact_value_and_undecided_by_a_claim_not_read() {
        let mappings = [
            mapping("groups", "Finance", 1),
            mapping("groups", "Sales", 2),
            mapping("roles", "Admin", 3),
            mapping("groups", "Admin", 3),
            mapping("memberOf", "x", 4),
        ];
        let claims: GroupClaims = [
            (
                "groups".to_owned(),
                GroupClaim::Values(vec!["Finance".to_owned(), "sales".to_owned()]),
            ),
            ("roles".to_owned(), GroupClaim::Unknown),
        ]
        .into();
        let mapped = mapped_groups(&mappings, &claims);
        assert_eq!(mapped.belongs, [group(1)].into());
        assert_eq!(mapped.undecided, [group(3)].into());
        assert_eq!(mapped.unknown_claims, 1);

        // Given what is not direct; taken away what this provider gave and
        // nothing decides; an administrator's membership is never in
        // `given`, so it is never taken.
        let direct: BTreeSet<GroupId> = [group(2), group(5)].into();
        let given: BTreeSet<GroupId> = [group(2), group(3), group(4)].into();
        let changes = group_changes(&mapped, &direct, &given);
        assert_eq!(changes.give, [group(1)].into());
        assert_eq!(changes.take_away, [group(2), group(4)].into());

        // A member the provider gave and an administrator took out is
        // given again.
        let changes = group_changes(&mapped, &BTreeSet::new(), &[group(1)].into());
        assert_eq!(changes.give, [group(1)].into());
        assert!(changes.take_away.is_empty());
    }

    fn claims(pairs: &[(ClaimField, &str)]) -> StandardClaims {
        let mut claims = StandardClaims::default();
        for (field, value) in pairs {
            claims.set(*field, Some((*value).to_owned()));
        }
        claims
    }

    #[test]
    fn once_changes_nothing_person_fills_what_is_empty_and_provider_replaces_and_removes() {
        let profile = Profile {
            display_name: Some("Ana".to_owned()),
            locale: None,
        };
        let current = claims(&[
            (ClaimField::GivenName, "Ana"),
            (ClaimField::FamilyName, "Silva"),
            (ClaimField::Nickname, "ana"),
        ]);
        let given = claims(&[
            (ClaimField::GivenName, "Ana Maria"),
            (ClaimField::Nickname, "aninha"),
            (ClaimField::Website, "https://ana.example"),
            (ClaimField::Gender, "female"),
        ]);
        let said = Said {
            name: Some("Ana Maria Silva"),
            locale: Some("pt-BR"),
            claims: &given,
        };

        let nothing = synchronized_profile(&Precedences::new(), &profile, &current, said, now());
        assert_eq!(nothing.profile, profile);
        assert_eq!(nothing.claims, current);
        assert_eq!((nothing.changed, nothing.left_out), (0, 0));

        let precedence = named(&[
            ("name", Precedence::Person),
            ("locale", Precedence::Person),
            ("given_name", Precedence::Provider),
            ("family_name", Precedence::Provider),
            ("nickname", Precedence::Person),
            ("website", Precedence::Person),
            ("gender", Precedence::Once),
        ]);
        let synchronized = synchronized_profile(&precedence, &profile, &current, said, now());
        // The person's name stays; the empty language is filled.
        assert_eq!(synchronized.profile.display_name.as_deref(), Some("Ana"));
        assert_eq!(synchronized.profile.locale.as_deref(), Some("pt-BR"));
        // Replaced, and removed when the provider gives none.
        assert_eq!(synchronized.claims.given_name.as_deref(), Some("Ana Maria"));
        assert_eq!(synchronized.claims.family_name, None);
        // The person's value stays; an empty field is filled; once is once.
        assert_eq!(synchronized.claims.nickname.as_deref(), Some("ana"));
        assert_eq!(
            synchronized.claims.website.as_deref(),
            Some("https://ana.example")
        );
        assert_eq!(synchronized.claims.gender, None);
        assert_eq!((synchronized.changed, synchronized.left_out), (4, 0));
    }

    #[test]
    fn a_value_that_breaks_its_rule_is_left_out_and_the_person_s_kept() {
        let profile = Profile {
            display_name: Some("Ana".to_owned()),
            locale: Some("en".to_owned()),
        };
        let mut current = claims(&[
            (ClaimField::Birthdate, "1990-01-02"),
            (ClaimField::AddressLocality, "Recife"),
        ]);
        current.phone_number = Some("+5581999990000".to_owned());
        current.phone_number_verified = true;
        let mut given = claims(&[
            (ClaimField::Birthdate, "yesterday"),
            (ClaimField::AddressLocality, "Olinda"),
            (ClaimField::AddressPostalCode, &"9".repeat(40)),
        ]);
        given.phone_number = Some("not a number".to_owned());
        let said = Said {
            name: Some(&"n".repeat(Profile::MAX_DISPLAY_NAME_LENGTH + 1)),
            locale: Some("not a language"),
            claims: &given,
        };
        let precedence = named(&[
            ("name", Precedence::Provider),
            ("locale", Precedence::Provider),
            ("birthdate", Precedence::Provider),
            ("phone_number", Precedence::Provider),
            ("address", Precedence::Provider),
        ]);
        let synchronized = synchronized_profile(&precedence, &profile, &current, said, now());
        assert_eq!(synchronized.profile, profile);
        assert_eq!(synchronized.claims, current);
        assert_eq!((synchronized.changed, synchronized.left_out), (0, 5));
    }

    #[test]
    fn a_telephone_number_carries_whether_the_provider_vouches_for_it() {
        let profile = Profile::default();
        let current = StandardClaims {
            phone_number: Some("+5581999990000".to_owned()),
            phone_number_verified: false,
            ..StandardClaims::default()
        };
        let given = StandardClaims {
            phone_number: Some("+55 81 99999-0000".to_owned()),
            phone_number_verified: true,
            ..StandardClaims::default()
        };
        let said = Said {
            name: None,
            locale: None,
            claims: &given,
        };
        let precedence = named(&[("phone_number", Precedence::Provider)]);
        let synchronized = synchronized_profile(&precedence, &profile, &current, said, now());
        assert_eq!(
            synchronized.claims.phone_number.as_deref(),
            Some("+5581999990000")
        );
        assert!(synchronized.claims.phone_number_verified);
        assert_eq!(synchronized.changed, 1);

        // Gone at the provider: removed, and verified no more.
        let none = StandardClaims::default();
        let said = Said {
            name: None,
            locale: None,
            claims: &none,
        };
        let synchronized = synchronized_profile(&precedence, &profile, &current, said, now());
        assert_eq!(synchronized.claims.phone_number, None);
        assert!(!synchronized.claims.phone_number_verified);
    }

    #[test]
    fn the_custom_attributes_of_a_precedence_are_split_by_who_wins() {
        let precedence = named(&[
            ("custom_attributes.department", Precedence::Provider),
            ("custom_attributes.badge", Precedence::Person),
            ("custom_attributes.floor", Precedence::Once),
            ("given_name", Precedence::Provider),
        ]);
        let (provider, person) = attribute_precedence(&precedence);
        assert_eq!(provider, ["department".to_owned()].into());
        assert_eq!(person, ["badge".to_owned()].into());
    }
}
