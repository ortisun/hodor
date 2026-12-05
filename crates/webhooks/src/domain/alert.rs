//! Alerts: the five kinds of administrative activity a tenant's security
//! team hears of at once, and the tenant's choices of who hears them.
//!
//! See `docs/architecture/contexts/webhooks.md`, "Alerts", and Decision
//! 0121.

use crate::domain::event::{AlertSource, WebhookEvent};
use hodor_kernel::{DomainError, EventEnvelope, Timestamp};
use std::collections::BTreeSet;
use time::Duration;

/// The most security contacts a tenant names.
pub const MAX_SECURITY_CONTACTS: usize = 10;

/// The shortest and longest address of a security contact, in characters.
pub const SECURITY_CONTACT_LENGTH: std::ops::RangeInclusive<usize> = 3..=254;

/// How long the email of an alert waits to be sent before it is dropped.
pub const ALERT_EMAIL_LIFETIME: Duration = Duration::hours(24);

/// How bad what an alert says is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AlertSeverity {
    /// Someone may have taken the tenant, or a door to it was opened.
    High,
    /// The tenant's security changed and someone should look.
    Medium,
}

impl AlertSeverity {
    /// The name written in events, emails and answers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
        }
    }
}

/// One of the alerts. A fixed list: a name and a severity never change
/// once released, since receivers filter on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Alert {
    /// A role of the administration interface was given.
    AdministratorRoleGiven,
    /// A version of one of the tenant's keys was revoked.
    KeyRevoked,
    /// A bundle for Open Policy Agent was published.
    PolicyPublished,
    /// A break-glass account was used.
    BreakGlassAccountUsed,
    /// A check of the security posture started failing.
    PostureWorsened,
}

impl Alert {
    /// Every alert, in the order the specification lists them.
    pub const ALL: [Self; 5] = [
        Self::AdministratorRoleGiven,
        Self::KeyRevoked,
        Self::PolicyPublished,
        Self::BreakGlassAccountUsed,
        Self::PostureWorsened,
    ];

    /// The alert's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdministratorRoleGiven => "administrator_role_given",
            Self::KeyRevoked => "key_revoked",
            Self::PolicyPublished => "policy_published",
            Self::BreakGlassAccountUsed => "break_glass_account_used",
            Self::PostureWorsened => "posture_worsened",
        }
    }

    /// How bad it is.
    #[must_use]
    pub const fn severity(self) -> AlertSeverity {
        match self {
            Self::AdministratorRoleGiven | Self::KeyRevoked | Self::BreakGlassAccountUsed => {
                AlertSeverity::High
            }
            Self::PolicyPublished | Self::PostureWorsened => AlertSeverity::Medium,
        }
    }

    /// The one event type that raises it.
    #[must_use]
    pub const fn event_type(self) -> &'static str {
        match self {
            Self::AdministratorRoleGiven => "authorization.role_assigned",
            Self::KeyRevoked => "keys.version_revoked",
            Self::PolicyPublished => "authorization.policy_bundle_published",
            Self::BreakGlassAccountUsed => "identity.break_glass_account_used",
            Self::PostureWorsened => "tenant.posture_worsened",
        }
    }

    /// What happened, as the email says it after "Security alert for the
    /// tenant:". Names nothing of the event's data.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::AdministratorRoleGiven => "a role of the administration interface was given",
            Self::KeyRevoked => "a key was revoked",
            Self::PolicyPublished => "a policy was published",
            Self::BreakGlassAccountUsed => "a break-glass account was used",
            Self::PostureWorsened => "a check of the security posture started failing",
        }
    }

    /// The alert an event of this type raises, if any.
    #[must_use]
    pub fn raised_by(event_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|alert| alert.event_type() == event_type)
    }

    /// The alert of a name, if it is one.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alert| alert.name() == name)
    }

    /// The event that records this alert, raised by `source`.
    #[must_use]
    pub fn raised(self, source: &EventEnvelope) -> WebhookEvent {
        WebhookEvent::AlertRaised {
            alert: self.name(),
            severity: self.severity().as_str(),
            source: AlertSource {
                event_id: source.metadata.event_id,
                event_type: source.event_type.clone(),
                occurred_at: source.metadata.occurred_at,
                actor: source.metadata.actor,
            },
            data: source.payload.clone(),
        }
    }
}

/// A tenant's choices of alerts: who receives them by email, and which are
/// turned off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertSettings {
    /// The addresses every alert is sent to, in the order given.
    pub security_contacts: Vec<String>,
    /// The alerts turned off.
    pub turned_off: BTreeSet<Alert>,
    /// When they were last changed; `None` for a tenant that never did.
    pub updated_at: Option<Timestamp>,
    /// Incremented on every stored change.
    pub version: u32,
}

impl Default for AlertSettings {
    /// A new tenant's: no contacts and every alert on.
    fn default() -> Self {
        Self {
            security_contacts: Vec::new(),
            turned_off: BTreeSet::new(),
            updated_at: None,
            version: 0,
        }
    }
}

fn contacts_invalid(message: &'static str) -> DomainError {
    DomainError::invalid("webhooks.security_contacts_invalid", message)
}

fn alert_unknown(name: &str) -> DomainError {
    DomainError::invalid(
        "webhooks.alert_unknown",
        "an alert turned off is not one of the five, or is named twice",
    )
    .with_detail(name.chars().take(100).collect::<String>())
}

/// Reads the security contacts: 0 to 10 addresses, each 3 to 254
/// characters with one `@`, no space or control character, and each at
/// most once whatever its case.
fn security_contacts<S: AsRef<str>>(given: &[S]) -> Result<Vec<String>, DomainError> {
    if given.len() > MAX_SECURITY_CONTACTS {
        return Err(contacts_invalid(
            "a tenant names at most 10 security contacts",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut contacts = Vec::with_capacity(given.len());
    for contact in given {
        let contact = contact.as_ref().trim();
        let shaped = SECURITY_CONTACT_LENGTH.contains(&contact.chars().count())
            && contact.matches('@').count() == 1
            && !contact.starts_with('@')
            && !contact.ends_with('@')
            && !contact
                .chars()
                .any(|character| character.is_whitespace() || character.is_control());
        if !shaped {
            return Err(contacts_invalid(
                "a security contact is an email address of 3 to 254 characters, with one @ and \
                 no space",
            ));
        }
        if !seen.insert(contact.to_lowercase()) {
            return Err(contacts_invalid("a security contact is named at most once"));
        }
        contacts.push(contact.to_owned());
    }
    Ok(contacts)
}

impl AlertSettings {
    /// Whether the tenant receives `alert`.
    #[must_use]
    pub fn is_on(&self, alert: Alert) -> bool {
        !self.turned_off.contains(&alert)
    }

    /// Replaces the security contacts and the alerts turned off, at `now`.
    /// Answers the event that records the change, which names how many
    /// contacts there are and never an address.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.security_contacts_invalid` or
    /// `webhooks.alert_unknown`.
    pub fn replace<S: AsRef<str>, T: AsRef<str>>(
        &mut self,
        security_contacts: &[S],
        turned_off: &[T],
        now: Timestamp,
    ) -> Result<WebhookEvent, DomainError> {
        let contacts = self::security_contacts(security_contacts)?;
        let mut off = BTreeSet::new();
        for name in turned_off {
            let name = name.as_ref();
            let alert = Alert::from_name(name).ok_or_else(|| alert_unknown(name))?;
            if !off.insert(alert) {
                return Err(alert_unknown(name));
            }
        }
        self.security_contacts = contacts;
        self.turned_off = off;
        self.updated_at = Some(now);
        Ok(WebhookEvent::AlertSettingsChanged {
            contacts: u32::try_from(self.security_contacts.len()).unwrap_or(u32::MAX),
            turned_off: self.turned_off.iter().map(|alert| alert.name()).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::clock::testing::FixedClock;
    use hodor_kernel::{Actor, CorrelationId, EventMetadata, TenantId, UserId};

    const NOW: Timestamp = Timestamp::UNIX_EPOCH;

    #[test]
    fn every_alert_has_a_name_a_severity_and_the_one_event_type_that_raises_it() {
        let names: Vec<(&str, &str, &str)> = Alert::ALL
            .into_iter()
            .map(|alert| (alert.name(), alert.severity().as_str(), alert.event_type()))
            .collect();
        assert_eq!(
            names,
            [
                (
                    "administrator_role_given",
                    "high",
                    "authorization.role_assigned"
                ),
                ("key_revoked", "high", "keys.version_revoked"),
                (
                    "policy_published",
                    "medium",
                    "authorization.policy_bundle_published"
                ),
                (
                    "break_glass_account_used",
                    "high",
                    "identity.break_glass_account_used"
                ),
                ("posture_worsened", "medium", "tenant.posture_worsened"),
            ]
        );
        for alert in Alert::ALL {
            assert_eq!(Alert::raised_by(alert.event_type()), Some(alert));
            assert_eq!(Alert::from_name(alert.name()), Some(alert));
        }
    }

    #[test]
    fn other_events_raise_nothing() {
        for event_type in [
            "authorization.policy_version_published",
            "authorization.principal_role_assigned",
            "authorization.role_revoked",
            "keys.version_created",
            "webhooks.alert_raised",
            "identity.break_glass_account_marked",
            "",
        ] {
            assert_eq!(Alert::raised_by(event_type), None, "{event_type}");
        }
    }

    #[test]
    fn an_alert_carries_its_source_and_the_sources_data_as_it_was() {
        let user = UserId::generate();
        let source = EventEnvelope {
            metadata: EventMetadata::new(
                TenantId::generate(),
                Actor::User(user),
                CorrelationId::generate(),
                &FixedClock::at(NOW),
            ),
            event_type: "identity.break_glass_account_used".to_owned(),
            payload: serde_json::json!({ "user_id": user.to_string(), "how": "sign_in" }),
        };
        let raised = Alert::BreakGlassAccountUsed.raised(&source);
        assert_eq!(
            serde_json::to_value(&raised).expect("JSON"),
            serde_json::json!({
                "alert": "break_glass_account_used",
                "severity": "high",
                "source": {
                    "event_id": source.metadata.event_id.to_string(),
                    "type": "identity.break_glass_account_used",
                    "occurred_at": "1970-01-01T00:00:00Z",
                    "actor": { "kind": "user", "id": user.to_string() },
                },
                "data": { "user_id": user.to_string(), "how": "sign_in" },
            })
        );
    }

    #[test]
    fn a_new_tenant_has_no_contacts_and_every_alert_on() {
        let settings = AlertSettings::default();
        assert!(settings.security_contacts.is_empty());
        assert!(Alert::ALL.into_iter().all(|alert| settings.is_on(alert)));
    }

    #[test]
    fn replacing_the_choices_records_how_many_contacts_never_an_address() {
        let mut settings = AlertSettings::default();
        let event = settings
            .replace(
                &[" security@acme.example ", "oncall@acme.example"],
                &["policy_published"],
                NOW,
            )
            .expect("valid");
        assert_eq!(
            settings.security_contacts,
            ["security@acme.example", "oncall@acme.example"]
        );
        assert!(!settings.is_on(Alert::PolicyPublished));
        assert!(settings.is_on(Alert::KeyRevoked));
        assert_eq!(settings.updated_at, Some(NOW));
        let written = serde_json::to_string(&event).expect("JSON");
        assert_eq!(
            written,
            r#"{"contacts":2,"turned_off":["policy_published"]}"#
        );
    }

    #[test]
    fn contacts_that_break_a_rule_are_refused() {
        let eleven: Vec<String> = (0..11).map(|n| format!("c{n}@acme.example")).collect();
        for contacts in [
            eleven,
            vec!["no-at-sign".to_owned()],
            vec!["two@@acme.example".to_owned()],
            vec!["a@b".to_owned(), "A@B".to_owned()],
            vec!["with space@acme.example".to_owned()],
            vec!["@acme.example".to_owned()],
            vec![format!("{}@acme.example", "a".repeat(250))],
        ] {
            let mut settings = AlertSettings::default();
            let error = settings
                .replace(&contacts, &[] as &[&str], NOW)
                .expect_err("refused");
            assert_eq!(error.code(), "webhooks.security_contacts_invalid");
            assert_eq!(settings, AlertSettings::default());
        }
    }

    #[test]
    fn an_unknown_alert_or_one_named_twice_is_refused() {
        for off in [vec!["nope"], vec!["key_revoked", "key_revoked"]] {
            let error = AlertSettings::default()
                .replace(&[] as &[&str], &off, NOW)
                .expect_err("refused");
            assert_eq!(error.code(), "webhooks.alert_unknown");
        }
    }
}
