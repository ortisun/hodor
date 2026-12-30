//! The worker's settings of the text message gateway.

use hodor_adapters_sms::{DEFAULT_TWILIO_URL, GatewaySettings, TwilioOrigin};
use std::collections::BTreeMap;

const ACCOUNT: &str = "AC00000000000000000000000000000000";
const KEY: &str = "SK00000000000000000000000000000000";
const SERVICE: &str = "MG0123456789abcdef0123456789abcdef";

fn read(pairs: &[(&str, &str)]) -> Result<GatewaySettings, hodor_adapters_sms::SettingsError> {
    let settings: BTreeMap<String, String> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    GatewaySettings::from_lookup(|name| settings.get(name).cloned())
}

fn twilio_with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut pairs = vec![
        ("HODOR_SMS_PROVIDER", "twilio"),
        ("HODOR_SMS_TWILIO_ACCOUNT", ACCOUNT),
        ("HODOR_SMS_TWILIO_KEY", KEY),
        ("HODOR_SMS_TWILIO_SECRET", "the-key-secret"),
    ];
    pairs.extend_from_slice(extra);
    pairs
}

fn refused_setting(pairs: &[(&str, &str)]) -> &'static str {
    let error = read(pairs).expect_err("refused");
    let text = error.to_string();
    assert!(text.starts_with(error.setting()), "{text}");
    for secret in ["the-key-secret", "the-relay-token"] {
        assert!(!text.contains(secret), "{text}");
    }
    error.setting()
}

#[test]
fn without_a_provider_nothing_is_sent() {
    for pairs in [
        vec![],
        vec![("HODOR_SMS_PROVIDER", "")],
        vec![
            ("HODOR_SMS_PROVIDER", "  "),
            ("HODOR_SMS_TWILIO_ACCOUNT", ACCOUNT),
        ],
    ] {
        let settings = read(&pairs).expect("settings");
        assert!(matches!(settings, GatewaySettings::None));
        assert_eq!(settings.provider(), None);
    }
}

#[test]
fn twilio_is_read_with_its_default_address_and_a_sender() {
    let GatewaySettings::Twilio(twilio) =
        read(&twilio_with(&[("HODOR_SMS_FROM", "+15005550006")])).expect("settings")
    else {
        panic!("twilio");
    };
    assert_eq!(twilio.url, DEFAULT_TWILIO_URL);
    assert_eq!(twilio.account, ACCOUNT);
    assert_eq!(twilio.key, KEY);
    assert_eq!(twilio.secret.expose(), "the-key-secret");
    assert_eq!(twilio.origin, TwilioOrigin::From("+15005550006".to_owned()));
}

#[test]
fn a_messaging_service_is_used_instead_of_the_sender() {
    let settings = read(&twilio_with(&[
        ("HODOR_SMS_FROM", "Acme"),
        ("HODOR_SMS_TWILIO_MESSAGING_SERVICE", SERVICE),
        ("HODOR_SMS_TWILIO_URL", "http://text-message-receiver:9800"),
    ]))
    .expect("settings");
    assert_eq!(settings.provider(), Some("twilio"));
    let GatewaySettings::Twilio(twilio) = settings else {
        panic!("twilio");
    };
    assert_eq!(
        twilio.origin,
        TwilioOrigin::MessagingService(SERVICE.to_owned())
    );
    assert_eq!(twilio.url, "http://text-message-receiver:9800");
}

#[test]
fn twilio_refuses_what_is_missing_or_malformed_and_names_the_setting() {
    assert_eq!(refused_setting(&twilio_with(&[])), "HODOR_SMS_FROM");
    for (missing, setting) in [
        ("HODOR_SMS_TWILIO_ACCOUNT", "HODOR_SMS_TWILIO_ACCOUNT"),
        ("HODOR_SMS_TWILIO_KEY", "HODOR_SMS_TWILIO_KEY"),
        ("HODOR_SMS_TWILIO_SECRET", "HODOR_SMS_TWILIO_SECRET"),
    ] {
        let pairs: Vec<_> = twilio_with(&[("HODOR_SMS_FROM", "Acme")])
            .into_iter()
            .filter(|(name, _)| *name != missing)
            .collect();
        assert_eq!(refused_setting(&pairs), setting);
    }
    for (name, value) in [
        ("HODOR_SMS_TWILIO_ACCOUNT", "SK0123"),
        ("HODOR_SMS_TWILIO_ACCOUNT", "AC/../../evil"),
        ("HODOR_SMS_TWILIO_ACCOUNT", "AC"),
        ("HODOR_SMS_TWILIO_KEY", "AC0123"),
        ("HODOR_SMS_TWILIO_MESSAGING_SERVICE", "XX0123"),
        ("HODOR_SMS_TWILIO_URL", "ftp://api.twilio.com"),
        ("HODOR_SMS_TWILIO_URL", "https://"),
        ("HODOR_SMS_FROM", "+0123456789"),
        ("HODOR_SMS_FROM", "+12345"),
        ("HODOR_SMS_FROM", "A name too long"),
        ("HODOR_SMS_FROM", "12345"),
    ] {
        let mut pairs = twilio_with(&[("HODOR_SMS_FROM", "Acme")]);
        pairs.retain(|(setting, _)| *setting != name);
        pairs.push((name, value));
        assert_eq!(refused_setting(&pairs), name, "{name}={value}");
    }
}

#[test]
fn the_relay_is_read_with_its_address_token_and_optional_sender() {
    let settings = read(&[
        ("HODOR_SMS_PROVIDER", "http"),
        ("HODOR_SMS_HTTP_URL", "https://relay.example.com/texts"),
        ("HODOR_SMS_HTTP_TOKEN", "the-relay-token"),
    ])
    .expect("settings");
    assert_eq!(settings.provider(), Some("http"));
    let GatewaySettings::Relay(relay) = settings else {
        panic!("relay");
    };
    assert_eq!(relay.url, "https://relay.example.com/texts");
    assert_eq!(relay.token.expose(), "the-relay-token");
    assert_eq!(relay.from, None);

    let GatewaySettings::Relay(relay) = read(&[
        ("HODOR_SMS_PROVIDER", "http"),
        ("HODOR_SMS_HTTP_URL", "https://relay.example.com/texts"),
        ("HODOR_SMS_HTTP_TOKEN", "the-relay-token"),
        ("HODOR_SMS_FROM", "Acme"),
    ])
    .expect("settings") else {
        panic!("relay");
    };
    assert_eq!(relay.from.as_deref(), Some("Acme"));
}

#[test]
fn the_relay_refuses_what_is_missing_and_names_the_setting() {
    assert_eq!(
        refused_setting(&[
            ("HODOR_SMS_PROVIDER", "http"),
            ("HODOR_SMS_HTTP_TOKEN", "the-relay-token"),
        ]),
        "HODOR_SMS_HTTP_URL"
    );
    assert_eq!(
        refused_setting(&[
            ("HODOR_SMS_PROVIDER", "http"),
            ("HODOR_SMS_HTTP_URL", "https://relay.example.com/texts"),
        ]),
        "HODOR_SMS_HTTP_TOKEN"
    );
    assert_eq!(
        refused_setting(&[
            ("HODOR_SMS_PROVIDER", "http"),
            ("HODOR_SMS_HTTP_URL", "relay.example.com"),
            ("HODOR_SMS_HTTP_TOKEN", "the-relay-token"),
        ]),
        "HODOR_SMS_HTTP_URL"
    );
}

#[test]
fn an_unknown_provider_is_refused() {
    for provider in ["vonage", "Twilio", "sns"] {
        assert_eq!(
            refused_setting(&[("HODOR_SMS_PROVIDER", provider)]),
            "HODOR_SMS_PROVIDER"
        );
    }
}

#[test]
fn no_secret_is_shown_by_the_settings_or_the_senders() {
    let twilio = read(&twilio_with(&[("HODOR_SMS_FROM", "Acme")])).expect("settings");
    let relay = read(&[
        ("HODOR_SMS_PROVIDER", "http"),
        ("HODOR_SMS_HTTP_URL", "https://relay.example.com/texts"),
        ("HODOR_SMS_HTTP_TOKEN", "the-relay-token"),
    ])
    .expect("settings");
    for settings in [twilio, relay] {
        let shown = format!("{settings:?}");
        assert!(!shown.contains("the-key-secret"), "{shown}");
        assert!(!shown.contains("the-relay-token"), "{shown}");
    }
}
