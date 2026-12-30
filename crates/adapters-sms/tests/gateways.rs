//! The two senders against a gateway the test runs on this machine, never
//! the real Twilio: what each request holds, and which answers are
//! accepted, refused for good, or tried again.

use hodor_adapters_sms::{
    GatewaySettings, RelaySettings, TwilioOrigin, TwilioSettings, text_message_sender,
};
use hodor_kernel::{
    DomainError, ErrorKind, HttpClient, HttpMethod, HttpRequest, HttpResponse, Secret,
};
use hodor_notification::api::{MessageId, TextMessage, TextMessageSender};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A request as the gateway read it.
#[derive(Debug)]
struct Received {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Received {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// A gateway that answers every request with `status` and `body`, after
/// `delay`, and hands each request it read to the test.
async fn gateway(
    status: u16,
    body: &'static str,
    delay: Duration,
) -> (String, mpsc::UnboundedReceiver<Received>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = format!("http://{}", listener.local_addr().expect("address"));
    let (sent, received) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let sent = sent.clone();
            tokio::spawn(async move {
                let mut read = Vec::new();
                let mut buffer = [0_u8; 4096];
                let (head, content_length) = loop {
                    let Ok(count) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if count == 0 {
                        return;
                    }
                    read.extend_from_slice(&buffer[..count]);
                    if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&read[..end]).into_owned();
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        read.drain(..end + 4);
                        break (head, length);
                    }
                };
                while read.len() < content_length {
                    let Ok(count) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if count == 0 {
                        break;
                    }
                    read.extend_from_slice(&buffer[..count]);
                }
                let mut lines = head.lines();
                let request_line = lines.next().unwrap_or_default().to_owned();
                let headers = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_owned()))
                    .collect();
                let _ = sent.send(Received {
                    request_line,
                    headers,
                    body: String::from_utf8_lossy(&read).into_owned(),
                });
                tokio::time::sleep(delay).await;
                let answer = format!(
                    "HTTP/1.1 {status} Answer\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, received)
}

/// The outbound port answered with a plain client, as the guarded client
/// answers it in the worker; its errors carry the same codes.
struct PlainClient(reqwest::Client);

impl PlainClient {
    fn shared() -> Arc<dyn HttpClient> {
        Arc::new(Self(
            reqwest::Client::builder()
                .timeout(Duration::from_millis(500))
                .build()
                .expect("client"),
        ))
    }
}

#[async_trait::async_trait]
impl HttpClient for PlainClient {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        let method = match request.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
        };
        let mut built = self.0.request(method, &request.url);
        for (name, value) in &request.headers {
            built = built.header(name, value);
        }
        if let Some(body) = request.body {
            built = built.body(body);
        }
        let response = built.send().await.map_err(|error| {
            let code = if error.is_timeout() {
                "http.timed_out"
            } else {
                "http.unreachable"
            };
            DomainError::new(ErrorKind::Unavailable, code, "the address did not answer")
        })?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        let body = response
            .bytes()
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

const ACCOUNT: &str = "AC00000000000000000000000000000000";
const KEY: &str = "SK00000000000000000000000000000000";

fn twilio(url: &str, origin: TwilioOrigin) -> Arc<dyn TextMessageSender> {
    let settings = GatewaySettings::Twilio(TwilioSettings {
        url: format!("{url}/"),
        account: ACCOUNT.to_owned(),
        key: KEY.to_owned(),
        secret: Secret::new("key-secret".to_owned()),
        origin,
    });
    text_message_sender(&settings, PlainClient::shared()).expect("a sender")
}

fn relay(url: &str, from: Option<&str>) -> Arc<dyn TextMessageSender> {
    let settings = GatewaySettings::Relay(RelaySettings {
        url: format!("{url}/relay"),
        token: Secret::new("relay-token".to_owned()),
        from: from.map(str::to_owned),
    });
    text_message_sender(&settings, PlainClient::shared()).expect("a sender")
}

fn text() -> TextMessage {
    TextMessage {
        message_id: MessageId::generate(),
        to: "+5511912345678".to_owned(),
        body: "123456 is your code for Acme. It expires in 5 minutes. Never share it.\n\n@id.example.com #123456".to_owned(),
    }
}

fn form(body: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(body.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

const TWILIO_ACCEPTED: &str = r#"{"sid":"SM0123456789abcdef0123456789abcdef","status":"queued"}"#;

#[tokio::test]
async fn twilio_is_sent_a_form_from_the_number_with_the_key_and_its_secret() {
    let (url, mut received) = gateway(201, TWILIO_ACCEPTED, Duration::ZERO).await;
    let sender = twilio(&url, TwilioOrigin::From("+15005550006".to_owned()));
    assert_eq!(sender.provider(), "twilio");
    let text = text();

    sender.send(&text).await.expect("accepted");

    let request = received.recv().await.expect("a request");
    assert_eq!(
        request.request_line,
        format!("POST /2010-04-01/Accounts/{ACCOUNT}/Messages.json HTTP/1.1")
    );
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    // Basic authentication of the key and its secret.
    let expected = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("{KEY}:key-secret")
        )
    );
    assert_eq!(request.header("authorization"), Some(expected.as_str()));
    assert_eq!(
        form(&request.body),
        vec![
            ("To".to_owned(), text.to.clone()),
            ("Body".to_owned(), text.body.clone()),
            ("From".to_owned(), "+15005550006".to_owned()),
        ]
    );
}

#[tokio::test]
async fn twilio_is_sent_the_messaging_service_in_place_of_a_number() {
    let (url, mut received) = gateway(201, TWILIO_ACCEPTED, Duration::ZERO).await;
    let sender = twilio(
        &url,
        TwilioOrigin::MessagingService("MG0123456789abcdef0123456789abcdef".to_owned()),
    );

    sender.send(&text()).await.expect("accepted");

    let fields = form(&received.recv().await.expect("a request").body);
    assert!(fields.iter().all(|(name, _)| name != "From"));
    assert!(fields.contains(&(
        "MessagingServiceSid".to_owned(),
        "MG0123456789abcdef0123456789abcdef".to_owned()
    )));
}

#[tokio::test]
async fn a_number_twilio_says_cannot_receive_the_text_is_refused_for_good() {
    for code in [21_211, 21_408, 21_610, 21_614] {
        let body: &'static str = Box::leak(
            format!(r#"{{"code":{code},"message":"The 'To' number +5511912345678 is not valid.","status":400}}"#)
                .into_boxed_str(),
        );
        let (url, _received) = gateway(400, body, Duration::ZERO).await;
        let error = twilio(&url, TwilioOrigin::From("Acme".to_owned()))
            .send(&text())
            .await
            .expect_err("refused");
        assert_eq!(error.kind(), ErrorKind::Invalid, "{code}");
        assert_eq!(error.code(), "notification.text_message_refused");
        assert_eq!(error.detail(), Some(format!("twilio {code}").as_str()));
        assert!(!error.to_string().contains("+5511912345678"));
    }
}

#[tokio::test]
async fn every_other_answer_of_twilio_is_tried_again() {
    for (status, body) in [
        // Hodor's credentials refused: a gateway set up wrongly refuses
        // every text, and dropping them all at once would be worse.
        (
            401,
            r#"{"code":20003,"message":"Authenticate","status":401}"#,
        ),
        (
            400,
            r#"{"code":21606,"message":"The From phone number is not valid","status":400}"#,
        ),
        (
            429,
            r#"{"code":20429,"message":"Too Many Requests","status":429}"#,
        ),
        (500, "not json"),
        (503, ""),
    ] {
        let (url, _received) = gateway(status, body, Duration::ZERO).await;
        let error = twilio(&url, TwilioOrigin::From("Acme".to_owned()))
            .send(&text())
            .await
            .expect_err("not accepted");
        assert_eq!(error.kind(), ErrorKind::Unavailable, "{status}");
        assert_eq!(error.code(), "notification.text_message_not_accepted");
        assert!(
            error
                .detail()
                .expect("detail")
                .starts_with(&format!("twilio answered {status}"))
        );
    }
}

#[tokio::test]
async fn a_gateway_that_does_not_answer_in_time_is_tried_again() {
    let (url, _received) = gateway(201, TWILIO_ACCEPTED, Duration::from_secs(3)).await;
    let error = twilio(&url, TwilioOrigin::From("Acme".to_owned()))
        .send(&text())
        .await
        .expect_err("timed out");
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(
        error.code(),
        "notification.text_message_gateway_unreachable"
    );
    assert_eq!(error.detail(), Some("http.timed_out"));

    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        format!("http://{}", listener.local_addr().expect("address"))
    };
    let error = relay(&closed, None)
        .send(&text())
        .await
        .expect_err("unreachable");
    assert_eq!(error.kind(), ErrorKind::Unavailable);
    assert_eq!(
        error.code(),
        "notification.text_message_gateway_unreachable"
    );
}

#[tokio::test]
async fn the_relay_is_sent_json_with_the_bearer_token() {
    let (url, mut received) = gateway(202, "", Duration::ZERO).await;
    let sender = relay(&url, Some("Acme"));
    assert_eq!(sender.provider(), "http");
    let text = text();

    sender.send(&text).await.expect("accepted");

    let request = received.recv().await.expect("a request");
    assert_eq!(request.request_line, "POST /relay HTTP/1.1");
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(request.header("authorization"), Some("Bearer relay-token"));
    let body: serde_json::Value = serde_json::from_str(&request.body).expect("json");
    assert_eq!(
        body,
        serde_json::json!({
            "message_id": text.message_id.to_string(),
            "to": "+5511912345678",
            "from": "Acme",
            "body": text.body,
        })
    );
}

#[tokio::test]
async fn the_relay_is_sent_no_sender_when_none_is_set() {
    let (url, mut received) = gateway(200, "{}", Duration::ZERO).await;
    relay(&url, None).send(&text()).await.expect("accepted");
    let body: serde_json::Value =
        serde_json::from_str(&received.recv().await.expect("a request").body).expect("json");
    assert!(body.get("from").is_none());
    assert_eq!(body["to"], "+5511912345678");
}

#[tokio::test]
async fn the_relay_refuses_for_good_with_422_and_is_tried_again_otherwise() {
    let (url, _received) = gateway(422, r#"{"error":"not a mobile number"}"#, Duration::ZERO).await;
    let error = relay(&url, None).send(&text()).await.expect_err("refused");
    assert_eq!(error.kind(), ErrorKind::Invalid);
    assert_eq!(error.code(), "notification.text_message_refused");
    assert_eq!(error.detail(), Some("relay 422"));

    for status in [400, 401, 404, 500, 503] {
        let (url, _received) = gateway(status, "", Duration::ZERO).await;
        let error = relay(&url, None)
            .send(&text())
            .await
            .expect_err("not accepted");
        assert_eq!(error.kind(), ErrorKind::Unavailable, "{status}");
        assert_eq!(
            error.detail(),
            Some(format!("relay answered {status}").as_str())
        );
    }
}

#[test]
fn no_gateway_means_no_sender() {
    assert!(text_message_sender(&GatewaySettings::None, PlainClient::shared()).is_none());
}

#[test]
fn no_sender_shows_its_secret() {
    let twilio = hodor_adapters_sms::TwilioSender::new(
        &TwilioSettings {
            url: "https://api.twilio.com".to_owned(),
            account: ACCOUNT.to_owned(),
            key: KEY.to_owned(),
            secret: Secret::new("key-secret".to_owned()),
            origin: TwilioOrigin::From("Acme".to_owned()),
        },
        PlainClient::shared(),
    );
    let relay = hodor_adapters_sms::RelaySender::new(
        &RelaySettings {
            url: "https://relay.example.com".to_owned(),
            token: Secret::new("relay-token".to_owned()),
            from: None,
        },
        PlainClient::shared(),
    );
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        format!("{KEY}:key-secret"),
    );
    for shown in [format!("{twilio:?}"), format!("{relay:?}")] {
        assert!(!shown.contains("key-secret"), "{shown}");
        assert!(!shown.contains(&encoded), "{shown}");
        assert!(!shown.contains("relay-token"), "{shown}");
    }
    let text = text();
    let shown = format!("{text:?}");
    assert!(
        !shown.contains(&text.to) && !shown.contains("123456"),
        "{shown}"
    );
}
