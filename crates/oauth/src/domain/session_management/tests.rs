use super::*;
use crate::domain::application::ApplicationId;
use crate::domain::client::{ClientSettings, ClientType, GrantType};
use crate::domain::secret::ClientSecret;
use hodor_kernel::Timestamp;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};

#[test]
fn a_browser_state_is_32_random_bytes_in_base64url() {
    let random = CountingRandom::default();
    let first = BrowserState::generate(&random);
    let second = BrowserState::generate(&random);
    assert_eq!(first.as_str().len(), 43);
    assert_ne!(first, second, "each is new");
    assert_eq!(BrowserState::read(first.as_str()), Some(first.clone()));
    assert_eq!(format!("{first:?}"), "BrowserState(…)", "never printed");
}

#[test]
fn anything_else_in_the_cookie_is_no_browser_state() {
    let made = BrowserState::generate(&CountingRandom::default());
    for presented in [
        "",
        "short",
        &made.as_str()[..42],
        &format!("{}A", made.as_str()),
        &made
            .as_str()
            .replace(|c: char| c.is_ascii_alphanumeric(), "="),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/",
        // 43 characters whose last one holds bits past the 32 bytes.
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
    ] {
        assert_eq!(BrowserState::read(presented), None, "{presented:?}");
    }
}

#[test]
fn a_session_with_a_browser_state_keeps_it() {
    let random = CountingRandom::default();
    let kept = BrowserState::generate(&random);
    let answer = browser_state_for(true, Some(kept.as_str()), &random);
    assert_eq!(answer.state, Some(kept));
    assert_eq!(answer.cookie, BrowserStateCookie::Keep);
}

#[test]
fn a_session_without_a_browser_state_gets_a_new_one() {
    let random = CountingRandom::default();
    for presented in [None, Some("not a browser state")] {
        let answer = browser_state_for(true, presented, &random);
        let made = answer.state.clone().expect("a browser state");
        assert_eq!(
            answer.cookie,
            BrowserStateCookie::Set(made),
            "{presented:?}"
        );
    }
}

#[test]
fn without_a_session_the_browser_state_is_forgotten() {
    let random = CountingRandom::default();
    let old = BrowserState::generate(&random);
    for presented in [old.as_str(), "anything"] {
        let answer = browser_state_for(false, Some(presented), &random);
        assert_eq!(answer.state, None);
        assert_eq!(answer.cookie, BrowserStateCookie::Forget, "{presented}");
    }
    let answer = browser_state_for(false, None, &random);
    assert_eq!(answer.state, None);
    assert_eq!(answer.cookie, BrowserStateCookie::Nothing);
}

#[test]
fn an_origin_is_written_as_a_browser_writes_it() {
    for (address, origin) in [
        (
            "https://App.Example.com/callback",
            "https://app.example.com",
        ),
        (
            "https://app.example.com:443/callback",
            "https://app.example.com",
        ),
        (
            "https://app.example.com:8443/cb?x=1",
            "https://app.example.com:8443",
        ),
        ("http://localhost:3000/cb", "http://localhost:3000"),
        ("http://localhost:80/cb", "http://localhost"),
        ("http://[::1]:8080/cb", "http://[::1]:8080"),
        ("https://app.example.com", "https://app.example.com"),
    ] {
        assert_eq!(origin_of(address).as_deref(), Some(origin), "{address}");
    }
    for address in ["com.example.app:/callback", "ftp://app.example.com/", ""] {
        assert_eq!(origin_of(address), None, "{address}");
    }
}

#[test]
fn a_session_state_is_the_hash_of_its_four_parts_then_the_salt() {
    let value = session_state_with(
        &FakeDigest,
        "client",
        "https://app.example.com",
        "state",
        "salt",
    );
    let (hashed, salt) = value.split_once('.').expect("a dot");
    assert_eq!(salt, "salt");
    assert_eq!(hashed.len(), 64);
    assert!(
        hashed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let expected: String = FakeDigest
        .sha256(b"client https://app.example.com state salt")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(hashed, expected);
    assert!(
        !value.contains(' '),
        "no space, as the specification requires"
    );
}

#[test]
fn each_part_changes_the_session_state() {
    let base = session_state_with(&FakeDigest, "c", "https://a.example", "s", "salt");
    for other in [
        session_state_with(&FakeDigest, "d", "https://a.example", "s", "salt"),
        session_state_with(&FakeDigest, "c", "https://b.example", "s", "salt"),
        session_state_with(&FakeDigest, "c", "https://a.example", "t", "salt"),
        session_state_with(&FakeDigest, "c", "https://a.example", "", "salt"),
        session_state_with(&FakeDigest, "c", "https://a.example", "s", "pepper"),
    ] {
        assert_ne!(base, other);
    }
}

#[test]
fn an_answer_gets_a_new_salt_and_the_origin_of_its_redirect_address() {
    let random = CountingRandom::default();
    let browser = BrowserState::generate(&random);
    let first = session_state(
        &FakeDigest,
        &random,
        "client",
        "https://App.example.com:443/callback?x=1",
        Some(&browser),
    )
    .expect("a web address");
    let second = session_state(
        &FakeDigest,
        &random,
        "client",
        "https://app.example.com/callback",
        Some(&browser),
    )
    .expect("a web address");
    let (_, salt) = first.split_once('.').expect("a dot");
    assert_eq!(salt.len(), 22, "16 bytes in base64url");
    assert_ne!(first, second, "a new salt for each answer");
    assert_eq!(
        first,
        session_state_with(
            &FakeDigest,
            "client",
            "https://app.example.com",
            browser.as_str(),
            salt
        )
    );
    let without = session_state(
        &FakeDigest,
        &random,
        "client",
        "https://app.example.com/callback",
        None,
    )
    .expect("a web address");
    let (_, salt) = without.split_once('.').expect("a dot");
    assert_eq!(
        without,
        session_state_with(&FakeDigest, "client", "https://app.example.com", "", salt),
        "without a browser state, the empty text"
    );
    assert_eq!(
        session_state(
            &FakeDigest,
            &random,
            "client",
            "com.example.app:/callback",
            Some(&browser)
        ),
        None,
        "no page of a native application can ask the iframe"
    );
}

#[test]
fn an_origin_is_the_clients_only_when_a_redirect_address_has_it() {
    let settings = ClientSettings::new(
        "Payroll",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec![
            "https://payroll.example.com/callback".to_owned(),
            "https://payroll.example.com:8443/other".to_owned(),
        ],
    );
    let (client, _) = Client::create(
        ApplicationId::generate(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        Timestamp::UNIX_EPOCH,
        &CountingRandom::default(),
        &FakeDigest,
    )
    .expect("client");
    assert!(is_client_origin(&client, "https://payroll.example.com"));
    assert!(is_client_origin(
        &client,
        "https://payroll.example.com:8443"
    ));
    for other in [
        "https://payroll.example.com:443",
        "https://PAYROLL.example.com",
        "http://payroll.example.com",
        "https://evil.example.com",
        "null",
        "",
    ] {
        assert!(!is_client_origin(&client, other), "{other}");
    }
}
