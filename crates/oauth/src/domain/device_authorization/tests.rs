//! The device authorization grant, case by case: the user code, the
//! states of a request and each poll.

use super::*;
use crate::testing::DistinctRandom;
use hodor_kernel::random::testing::FakeDigest;
use hodor_session::api::SessionId;
use std::sync::Mutex;

fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

fn request(client: ClientId) -> (DeviceAuthorization, DeviceCode, UserCode) {
    let code = UserCode::draw(&DistinctRandom);
    let (request, device_code) = DeviceAuthorization::receive(
        NewDeviceAuthorization {
            client_id: client,
            scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
            audiences: vec!["https://films.example.com".to_owned()],
            authorization_details: crate::domain::authorization_details::AuthorizationDetails::none(
            ),
        },
        &code,
        now(),
        &DistinctRandom,
        &FakeDigest,
    );
    (request, device_code, code)
}

fn person() -> SignedInPerson {
    SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: now(),
        methods: vec!["pwd".to_owned()],
        acr: Some("single_factor".to_owned()),
    }
}

/// Bytes given in order, then the last one again.
struct Bytes(Mutex<Vec<u8>>);

impl RandomSource for Bytes {
    fn fill(&self, buffer: &mut [u8]) {
        let mut bytes = self.0.lock().expect("bytes");
        for byte in buffer {
            *byte = if bytes.len() > 1 {
                bytes.remove(0)
            } else {
                bytes[0]
            };
        }
    }
}

#[test]
fn a_user_code_is_eight_letters_of_the_alphabet_shown_in_two_groups() {
    for _ in 0..200 {
        let code = UserCode::draw(&DistinctRandom);
        let shown = code.shown();
        assert_eq!(shown.len(), 9);
        assert_eq!(&shown[4..5], "-");
        assert!(
            shown
                .bytes()
                .filter(|b| *b != b'-')
                .all(|b| USER_CODE_ALPHABET.contains(&b)),
            "{shown}"
        );
    }
    // No vowel, and nothing that looks like a digit.
    for letter in b"AEIOUY01" {
        assert!(!USER_CODE_ALPHABET.contains(letter));
    }
}

#[test]
fn a_byte_beyond_the_last_whole_round_of_the_alphabet_is_drawn_again() {
    // 240 and above would make the first sixteen letters likelier: they
    // are skipped, and 0 to 7 give B, C, D, F, G, H, J, K.
    let random = Bytes(Mutex::new(vec![240, 255, 0, 21, 2, 243, 3, 4, 5, 26, 7, 7]));
    let code = UserCode::draw(&random);
    assert_eq!(code.shown(), "BCDF-GHJK");
}

#[test]
fn a_typed_code_is_read_in_any_case_without_hyphens_or_spaces() {
    let code = UserCode::read("WDJB-MJHT").expect("a code");
    assert_eq!(code.shown(), "WDJB-MJHT");
    for typed in ["wdjbmjht", "wdjb mjht", " Wd-Jb-Mj-Ht ", "WDJB\tMJHT"] {
        assert_eq!(UserCode::read(typed), Some(code.clone()), "{typed}");
    }
    assert_eq!(
        code.hash(&FakeDigest),
        UserCode::read("wdjbmjht")
            .expect("a code")
            .hash(&FakeDigest)
    );
}

#[test]
fn what_is_not_eight_letters_of_the_alphabet_is_no_code() {
    for typed in [
        "",
        "WDJB-MJH",
        "WDJB-MJHTT",
        "WDJA-MJHT",
        "WDJB-MJH0",
        "WDJB_MJHT",
        "ŴDJB-MJHT",
        &"B".repeat(65),
    ] {
        assert_eq!(UserCode::read(typed), None, "{typed}");
    }
}

#[test]
fn a_request_is_pending_its_codes_kept_only_as_hashes() {
    let client = ClientId::generate();
    let (request, device_code, user_code) = request(client);
    assert_eq!(request.status(), DeviceAuthorizationStatus::Pending);
    assert_eq!(device_code.expose().len(), 43);
    assert_eq!(
        DeviceCodeHash::of_presented(device_code.expose(), &FakeDigest),
        Some(request.snapshot().device_code_hash)
    );
    assert_eq!(
        request.snapshot().user_code_hash,
        user_code.hash(&FakeDigest)
    );
    assert_eq!(request.expires_in(now()), 600);
    assert_eq!(request.snapshot().interval, Duration::seconds(5));
    assert!(request.is_waiting(now()));
    // A value without the shape is never hashed.
    assert_eq!(DeviceCodeHash::of_presented("short", &FakeDigest), None);
    // The event names the request and the client, never a code.
    assert_eq!(
        request.requested_event(),
        OauthEvent::DeviceAuthorizationRequested {
            request_id: request.id(),
            client_id: client,
            expires_at: now() + Duration::seconds(600),
        }
    );
}

#[test]
fn a_person_approves_once_with_their_sign_in() {
    let client = ClientId::generate();
    let (mut request, _, _) = request(client);
    let person = person();
    let event = request.approve(&person, now()).expect("approved");
    assert_eq!(
        event,
        OauthEvent::DeviceAuthorizationApproved {
            request_id: request.id(),
            client_id: client,
            user_id: person.user_id,
            authorization_details_types: Vec::new(),
        }
    );
    assert_eq!(request.status(), DeviceAuthorizationStatus::Approved);
    assert_eq!(request.approver(), Some(person.user_id));
    let sign_in = request.snapshot().sign_in.clone().expect("a sign-in");
    assert_eq!(sign_in.session_id, person.session_id);
    assert_eq!(sign_in.acr.as_deref(), Some("single_factor"));
    // The code names nothing now: neither a second approval nor a denial.
    assert!(!request.is_waiting(now()));
    let other = self::person();
    assert_eq!(
        request.approve(&other, now()).expect_err("used").code(),
        "oauth.user_code_unknown"
    );
    assert_eq!(
        request.deny(other.user_id, now()).expect_err("used").code(),
        "oauth.user_code_unknown"
    );
    assert_eq!(request.approver(), Some(person.user_id));
}

#[test]
fn a_person_denies_and_the_code_names_nothing_afterwards() {
    let client = ClientId::generate();
    let (mut request, _, _) = request(client);
    let user = UserId::generate();
    assert_eq!(
        request.deny(user, now()).expect("denied"),
        OauthEvent::DeviceAuthorizationDenied {
            request_id: request.id(),
            client_id: client,
            user_id: user,
        }
    );
    assert_eq!(request.status(), DeviceAuthorizationStatus::Denied);
    assert_eq!(request.approver(), None);
    assert!(request.approve(&person(), now()).is_err());
}

#[test]
fn an_expired_request_cannot_be_answered() {
    let (mut request, _, _) = request(ClientId::generate());
    let later = now() + Duration::seconds(600);
    assert!(!request.is_waiting(later));
    assert_eq!(
        request
            .approve(&person(), later)
            .expect_err("expired")
            .code(),
        "oauth.user_code_unknown"
    );
    assert!(request.deny(UserId::generate(), later).is_err());
    assert_eq!(request.status(), DeviceAuthorizationStatus::Pending);
}

#[test]
fn a_poll_before_the_interval_slows_the_device_down_by_five_seconds_up_to_sixty() {
    let client = ClientId::generate();
    let (mut request, _, _) = request(client);
    assert_eq!(request.poll(client, now()), DevicePoll::Pending);
    assert_eq!(
        request.poll(client, now() + Duration::seconds(4)),
        DevicePoll::SlowDown
    );
    assert_eq!(request.snapshot().interval, Duration::seconds(10));
    // The interval counts from the last poll, the one too soon included.
    assert_eq!(
        request.poll(client, now() + Duration::seconds(13)),
        DevicePoll::SlowDown
    );
    assert_eq!(request.snapshot().interval, Duration::seconds(15));
    assert_eq!(
        request.poll(client, now() + Duration::seconds(28)),
        DevicePoll::Pending
    );
    let mut at = now() + Duration::seconds(28);
    for _ in 0..20 {
        at += Duration::seconds(1);
        request.poll(client, at);
    }
    assert_eq!(request.snapshot().interval, Duration::seconds(60));
}

#[test]
fn an_answered_request_is_answered_however_soon() {
    let client = ClientId::generate();
    let (mut approved, _, _) = request(client);
    assert_eq!(approved.poll(client, now()), DevicePoll::Pending);
    approved.approve(&person(), now()).expect("approved");
    assert_eq!(
        approved.poll(client, now() + Duration::seconds(1)),
        DevicePoll::Approved
    );
    let (mut denied, _, _) = request(client);
    assert_eq!(denied.poll(client, now()), DevicePoll::Pending);
    denied.deny(UserId::generate(), now()).expect("denied");
    assert_eq!(
        denied.poll(client, now() + Duration::seconds(1)),
        DevicePoll::Denied
    );
    assert_eq!(
        denied.poll(client, now() + Duration::seconds(2)),
        DevicePoll::Denied
    );
}

#[test]
fn another_clients_poll_changes_nothing_and_is_answered_as_an_unknown_code() {
    let client = ClientId::generate();
    let (mut request, _, _) = request(client);
    request.approve(&person(), now()).expect("approved");
    let before = request.clone();
    assert_eq!(
        request.poll(ClientId::generate(), now()),
        DevicePoll::OtherClient
    );
    assert_eq!(request, before);
    assert_eq!(
        DevicePoll::OtherClient.refusal(),
        Some(unknown_device_code())
    );
    // Its own client still gets the tokens.
    assert_eq!(request.poll(client, now()), DevicePoll::Approved);
}

#[test]
fn a_request_past_its_life_is_expired_whatever_its_state() {
    let client = ClientId::generate();
    let later = now() + Duration::seconds(600);
    let (mut pending, _, _) = request(client);
    assert_eq!(pending.poll(client, later), DevicePoll::Expired);
    let (mut approved, _, _) = request(client);
    approved.approve(&person(), now()).expect("approved");
    assert_eq!(approved.poll(client, later), DevicePoll::Expired);
    let (mut denied, _, _) = request(client);
    denied.deny(UserId::generate(), now()).expect("denied");
    assert_eq!(denied.poll(client, later), DevicePoll::Expired);
}

#[test]
fn the_tokens_are_given_once() {
    let client = ClientId::generate();
    let (mut request, _, _) = request(client);
    let person = person();
    // Nothing is given before an approval.
    assert!(request.redeem(now()).is_err());
    request.approve(&person, now()).expect("approved");
    assert_eq!(request.poll(client, now()), DevicePoll::Approved);
    let grant = request.redeem(now()).expect("redeemed");
    assert_eq!(grant.user_id, person.user_id);
    assert_eq!(grant.session_id, person.session_id);
    assert_eq!(grant.client_id, client);
    assert_eq!(grant.scopes, request.snapshot().scopes);
    assert_eq!(grant.audiences, request.snapshot().audiences);
    assert_eq!(request.status(), DeviceAuthorizationStatus::Redeemed);
    assert_eq!(request.snapshot().grant_id, Some(grant.id));
    // A second poll, at once or later, is refused, and nothing is given
    // again.
    assert_eq!(request.poll(client, now()), DevicePoll::Redeemed);
    assert_eq!(
        request.poll(client, now() + Duration::seconds(700)),
        DevicePoll::Redeemed
    );
    assert!(request.redeem(now()).is_err());
    // What the tokens are issued from: the person's sign-in, no nonce and
    // no redirect address.
    let code = request.as_code(grant.id).expect("a code");
    assert_eq!(code.user_id, person.user_id);
    assert_eq!(code.methods, person.methods);
    assert_eq!(code.acr, person.acr);
    assert_eq!(code.nonce, None);
    assert!(code.redirect_uri.is_empty());
}

#[test]
fn each_poll_answers_the_error_rfc_8628_names() {
    let error = |poll: DevicePoll| poll.refusal().map(|refusal| refusal.error);
    assert_eq!(error(DevicePoll::Pending), Some("authorization_pending"));
    assert_eq!(error(DevicePoll::SlowDown), Some("slow_down"));
    assert_eq!(error(DevicePoll::Denied), Some("access_denied"));
    assert_eq!(error(DevicePoll::Expired), Some("expired_token"));
    assert_eq!(error(DevicePoll::Redeemed), Some("invalid_grant"));
    assert_eq!(error(DevicePoll::OtherClient), Some("invalid_grant"));
    assert_eq!(error(DevicePoll::Approved), None);
}

#[test]
fn a_stored_status_reads_back() {
    for status in DeviceAuthorizationStatus::ALL {
        assert_eq!(
            DeviceAuthorizationStatus::parse(status.as_str()),
            Some(status)
        );
    }
    assert_eq!(DeviceAuthorizationStatus::parse("expired"), None);
}
