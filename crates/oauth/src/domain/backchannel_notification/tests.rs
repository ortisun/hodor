use super::*;
use crate::domain::client::{ClientSettings, ClientType, GrantType};
use crate::domain::profile::SecurityProfile;
use time::Duration;

const NOW: Timestamp = Timestamp::UNIX_EPOCH;

fn notification(mode: BackchannelDeliveryMode) -> BackchannelNotification {
    BackchannelNotification::make(
        BackchannelRequestId::generate(),
        ClientId::generate(),
        mode,
        NOW,
    )
    .expect("a mode that notifies")
}

fn call_centre(mode: BackchannelDeliveryMode, endpoint: Option<&str>) -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    settings.backchannel_delivery_mode = Some(mode);
    settings.backchannel_notification_endpoint = endpoint.map(str::to_owned);
    settings
}

const ENDPOINT: &str = "https://desk.example.com/ciba/notify";

#[test]
fn a_notification_endpoint_is_checked_as_a_logout_address_is() {
    for good in [
        ENDPOINT,
        "https://desk.example.com:8443/notify?tenant=acme",
        "https://[2001:db8::1]/notify",
    ] {
        assert!(check_notification_endpoint(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "desk.example.com/notify",
        "ftp://desk.example.com/notify",
        "https://user:password@desk.example.com/notify",
        "https://desk.example.com/notify#fragment",
        "https://desk.example.com/not ify",
    ] {
        assert_eq!(
            check_notification_endpoint(bad).expect_err(bad).code(),
            "oauth.client_backchannel_notification_endpoint_invalid",
            "{bad}"
        );
    }
    let long = format!("https://desk.example.com/{}", "a".repeat(2000));
    assert!(check_notification_endpoint(&long).is_err());
}

#[test]
fn the_endpoint_goes_with_ping_and_push_and_with_nothing_else() {
    for mode in [BackchannelDeliveryMode::Ping, BackchannelDeliveryMode::Push] {
        let checked = call_centre(mode, Some(ENDPOINT))
            .checked(ClientType::Confidential)
            .expect("kept");
        assert_eq!(checked.backchannel_delivery_mode, Some(mode));
        assert_eq!(
            checked.backchannel_notification_endpoint.as_deref(),
            Some(ENDPOINT)
        );
        assert_eq!(
            call_centre(mode, None)
                .checked(ClientType::Confidential)
                .expect_err("no endpoint")
                .code(),
            "oauth.client_backchannel_authentication_invalid"
        );
        assert_eq!(
            call_centre(mode, Some("http//desk"))
                .checked(ClientType::Confidential)
                .expect_err("bad endpoint")
                .code(),
            "oauth.client_backchannel_notification_endpoint_invalid"
        );
    }
    assert_eq!(
        call_centre(BackchannelDeliveryMode::Poll, Some(ENDPOINT))
            .checked(ClientType::Confidential)
            .expect_err("poll has none")
            .code(),
        "oauth.client_backchannel_authentication_invalid"
    );
    let mut web = ClientSettings::new(
        "Web",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec!["https://desk.example.com/callback".to_owned()],
    );
    web.backchannel_notification_endpoint = Some(ENDPOINT.to_owned());
    assert_eq!(
        web.checked(ClientType::Confidential)
            .expect_err("no grant")
            .code(),
        "oauth.client_backchannel_authentication_invalid"
    );
    for name in ["poll", "ping", "push"] {
        assert_eq!(
            BackchannelDeliveryMode::parse(name).expect(name).as_str(),
            name
        );
    }
    assert!(BackchannelDeliveryMode::parse("pull").is_err());
}

#[test]
fn a_client_whose_tokens_are_bound_may_not_push() {
    for bind in [
        |settings: &mut ClientSettings| settings.certificate_bound_access_tokens = true,
        |settings: &mut ClientSettings| settings.dpop_bound_access_tokens = true,
    ] {
        let mut push = call_centre(BackchannelDeliveryMode::Push, Some(ENDPOINT));
        bind(&mut push);
        assert_eq!(
            push.checked(ClientType::Confidential)
                .expect_err("bound")
                .code(),
            "oauth.client_backchannel_authentication_invalid"
        );
        let mut ping = call_centre(BackchannelDeliveryMode::Ping, Some(ENDPOINT));
        bind(&mut ping);
        assert!(ping.checked(ClientType::Confidential).is_ok());
    }
}

#[test]
fn no_security_profile_lets_a_client_push() {
    for profile in [
        SecurityProfile::Fapi2Security,
        SecurityProfile::Fapi1Advanced,
        SecurityProfile::FapiCiba,
    ] {
        let push = call_centre(BackchannelDeliveryMode::Push, Some(ENDPOINT));
        let breach = profile
            .breach(ClientType::Confidential, &push)
            .expect("refused");
        assert!(breach.contains("push"), "{profile:?}: {breach}");
        // The rule of push is read before that of grants, so that it holds
        // for a profile that allows the grant.
        let ping = call_centre(BackchannelDeliveryMode::Ping, Some(ENDPOINT));
        assert!(
            !profile
                .breach(ClientType::Confidential, &ping)
                .expect("the grant is still refused")
                .contains("push")
        );
    }
}

#[test]
fn a_notification_token_is_a_bearer_token_of_at_most_1024_characters() {
    for good in [
        "a",
        "8d67dc78-7faa-4d41-aabd-67707b374255",
        "abc.DEF_~+/xyz==",
        &"t".repeat(1024),
    ] {
        assert!(check_notification_token(good).is_ok(), "{good}");
    }
    for bad in [
        "",
        "=",
        "has space",
        "quote\"",
        "a=b",
        "é",
        &"t".repeat(1025),
    ] {
        assert!(check_notification_token(bad).is_err(), "{bad}");
    }
}

#[test]
fn only_ping_and_push_are_notified() {
    assert!(
        BackchannelNotification::make(
            BackchannelRequestId::generate(),
            ClientId::generate(),
            BackchannelDeliveryMode::Poll,
            NOW,
        )
        .is_none()
    );
    let made = notification(BackchannelDeliveryMode::Ping);
    assert_eq!(made.status(), NotificationStatus::Pending);
    assert!(made.is_due(NOW));
    assert!(BackchannelDeliveryMode::Ping.polls());
    assert!(!BackchannelDeliveryMode::Push.polls());
}

#[test]
fn what_a_client_refuses_is_not_asked_again() {
    for retried in [None, Some(500), Some(503), Some(599), Some(408), Some(429)] {
        assert!(is_tried_again(retried), "{retried:?}");
    }
    for refused in [
        Some(300),
        Some(302),
        Some(307),
        Some(400),
        Some(401),
        Some(403),
        Some(404),
        Some(499),
    ] {
        assert!(!is_tried_again(refused), "{refused:?}");
    }

    let policy = LogoutRetryPolicy::DEFAULT;
    let mut failing = notification(BackchannelDeliveryMode::Ping);
    failing
        .lease(NOW, NOW + Duration::seconds(70))
        .expect("due");
    assert!(failing.is_as_leased(0));
    assert!(
        failing
            .record_failure(NOW, Some(503), "the client answered 503", &policy)
            .is_none()
    );
    assert_eq!(failing.status(), NotificationStatus::Pending);
    assert_eq!(
        failing.snapshot().next_attempt_at,
        NOW + Duration::seconds(30)
    );
    assert!(!failing.is_due(NOW));

    let mut refused = notification(BackchannelDeliveryMode::Push);
    refused
        .lease(NOW, NOW + Duration::seconds(70))
        .expect("due");
    let event = refused
        .record_failure(NOW, Some(401), "the client answered 401", &policy)
        .expect("set aside");
    assert_eq!(refused.status(), NotificationStatus::SetAside);
    assert_eq!(refused.snapshot().attempts, 1);
    assert!(matches!(
        event,
        OauthEvent::BackchannelNotificationSetAside { attempts: 1, .. }
    ));
}

#[test]
fn the_last_attempt_sets_a_notification_aside_and_a_success_delivers_it() {
    let policy = LogoutRetryPolicy::new(2, Duration::seconds(1)).expect("policy");
    let mut notification = notification(BackchannelDeliveryMode::Ping);
    let mut now = NOW;
    for attempt in 1..=2 {
        notification
            .lease(now, now + Duration::seconds(70))
            .expect("due");
        let set_aside = notification.record_failure(now, None, "no answer", &policy);
        assert_eq!(set_aside.is_some(), attempt == 2);
        now += Duration::hours(1);
    }
    assert_eq!(notification.status(), NotificationStatus::SetAside);
    assert!(notification.lease(now, now + Duration::seconds(1)).is_err());

    let mut delivered = super::tests::notification(BackchannelDeliveryMode::Ping);
    delivered
        .lease(NOW, NOW + Duration::seconds(70))
        .expect("due");
    delivered.record_success(NOW, 204);
    assert_eq!(delivered.status(), NotificationStatus::Delivered);
    assert_eq!(delivered.snapshot().finished_at, Some(NOW));
    assert!(!delivered.is_as_leased(0));
    assert_eq!(
        NotificationStatus::from_name("set_aside"),
        Some(NotificationStatus::SetAside)
    );
}

#[test]
fn what_a_notification_says() {
    assert_eq!(ping_body("abc"), json!({"auth_req_id": "abc"}));
    let pushed = push_body(
        "abc",
        PushedTokenFields {
            access_token: "at",
            token_type: "Bearer",
            expires_in: 600,
            refresh_token: None,
            id_token: Some("id"),
        },
    );
    assert_eq!(
        pushed,
        json!({
            "auth_req_id": "abc",
            "access_token": "at",
            "token_type": "Bearer",
            "expires_in": 600,
            "id_token": "id",
        })
    );
    assert_eq!(
        push_error_body("abc", "access_denied", "the person denied the request"),
        json!({
            "error": "access_denied",
            "error_description": "the person denied the request",
            "auth_req_id": "abc",
        })
    );
}
