//! Delivery to a real mail server, running in a container. What it
//! received is read back through its own interface.

use hodor_adapters_smtp::{ConfigurationError, SmtpSender};
use hodor_kernel::Secret;
use hodor_notification::api::{Email, EmailSender, FromAddress};
use hodor_test_containers::HOST;
use std::time::Duration;
use testcontainers::core::IntoContainerPort as _;
use testcontainers::{ContainerAsync, GenericImage};

struct MailServer {
    _container: ContainerAsync<GenericImage>,
    smtp_port: u16,
    api: String,
}

impl MailServer {
    async fn start() -> Self {
        let started = hodor_test_containers::start(
            "the mail server",
            || GenericImage::new("axllent/mailpit", "v1.27"),
            &[1025.tcp(), 8025.tcp()],
        )
        .await;
        let smtp_port = started.port(1025);
        let api_port = started.port(8025);
        let server = Self {
            _container: started.into_container(),
            smtp_port,
            api: format!("http://{HOST}:{api_port}/api/v1"),
        };
        for _ in 0..100 {
            if server.get("messages").await.is_some() {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the mail server did not become ready");
    }

    async fn get(&self, path: &str) -> Option<serde_json::Value> {
        let response = reqwest::get(format!("{}/{path}", self.api)).await.ok()?;
        let text = response.error_for_status().ok()?.text().await.ok()?;
        serde_json::from_str(&text).ok()
    }

    fn sender(&self) -> SmtpSender {
        let url = Secret::from(format!("smtp://{HOST}:{}", self.smtp_port));
        SmtpSender::new(&url, "Hodor <no-reply@example.com>").expect("valid configuration")
    }

    /// A message as it was received, its headers and its parts.
    async fn raw(&self, id: &str) -> String {
        reqwest::get(format!("{}/message/{id}/raw", self.api))
            .await
            .expect("raw")
            .text()
            .await
            .expect("text")
    }

    /// The messages received, newest first, each in full.
    async fn received(&self) -> Vec<serde_json::Value> {
        let list = self.get("messages").await.expect("list");
        let mut received = Vec::new();
        for summary in list["messages"].as_array().expect("messages") {
            let id = summary["ID"].as_str().expect("identifier");
            received.push(self.get(&format!("message/{id}")).await.expect("message"));
        }
        received
    }
}

fn email() -> Email {
    Email {
        recipient: "pessoa@example.com".to_owned(),
        from: None,
        subject: "Confirme seu endereço de email em Padaria São João".to_owned(),
        body:
            "Olá,\n\nAbra este link:\n\nhttps://example.com/verify?token=0a1b2c&next=%2Finicio\n\n\
               O link funciona uma única vez.\n"
                .to_owned(),
        html: "<!DOCTYPE html>\n<html lang=\"pt-BR\"><body><p>Olá, São João</p>\
               <a href=\"https://example.com/verify?token=0a1b2c&amp;next=%2Finicio\">Abrir</a>\
               </body></html>\n"
            .to_owned(),
    }
}

#[tokio::test]
async fn a_message_arrives_as_it_was_written() {
    let server = MailServer::start().await;

    server.sender().send(&email()).await.expect("accepted");

    let received = server.received().await;
    assert_eq!(received.len(), 1);
    let message = &received[0];
    assert_eq!(message["To"][0]["Address"], "pessoa@example.com");
    assert_eq!(message["From"]["Address"], "no-reply@example.com");
    assert_eq!(message["From"]["Name"], "Hodor");
    assert_eq!(message["Subject"], email().subject.as_str());
    let text = message["Text"]
        .as_str()
        .expect("text")
        .replace("\r\n", "\n");
    assert_eq!(text.trim_end(), email().body.trim_end());
    // The HTML is the other version of the same message, and nothing is
    // attached.
    let html = message["HTML"]
        .as_str()
        .expect("html")
        .replace("\r\n", "\n");
    assert_eq!(html.trim_end(), email().html.trim_end());
    assert!(message["Attachments"].as_array().is_none_or(Vec::is_empty));

    // multipart/alternative, the text first, and marked as written by no
    // person.
    let id = message["ID"].as_str().expect("identifier");
    let headers = server
        .get(&format!("message/{id}/headers"))
        .await
        .expect("headers");
    assert_eq!(headers["Auto-Submitted"][0], "auto-generated");
    let content_type = headers["Content-Type"][0].as_str().expect("type");
    assert!(
        content_type.starts_with("multipart/alternative"),
        "{content_type}"
    );
    let raw = server.raw(id).await;
    let plain = raw.find("Content-Type: text/plain").expect("text part");
    let markup = raw.find("Content-Type: text/html").expect("html part");
    assert!(plain < markup);
}

#[tokio::test]
async fn a_message_from_the_tenants_sender_is_sent_from_its_address() {
    let server = MailServer::start().await;
    let mut message = email();
    message.from = Some(FromAddress {
        display_name: "Padaria São João".to_owned(),
        address: "no-reply@padaria.example".to_owned(),
    });

    server.sender().send(&message).await.expect("accepted");

    let received = &server.received().await[0];
    assert_eq!(received["From"]["Address"], "no-reply@padaria.example");
    assert_eq!(received["From"]["Name"], "Padaria São João");
    assert!(received["ReplyTo"].as_array().is_none_or(Vec::is_empty));
    // The envelope's sender is the tenant's address too.
    assert_eq!(received["ReturnPath"], "no-reply@padaria.example");
}

#[tokio::test]
async fn each_message_is_delivered_separately() {
    let server = MailServer::start().await;
    let sender = server.sender();

    for index in 0..3 {
        let mut message = email();
        message.recipient = format!("person{index}@example.com");
        sender.send(&message).await.expect("accepted");
    }

    assert_eq!(server.received().await.len(), 3);
}

#[tokio::test]
async fn a_mail_server_that_cannot_be_reached_is_an_error_to_retry() {
    // Nothing listens on this port: bind one, note it, and let it go.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    drop(listener);
    let url = Secret::from(format!("smtp://user:hunter2@127.0.0.1:{port}"));
    let sender = SmtpSender::new(&url, "no-reply@example.com").expect("valid configuration");

    let error = sender.send(&email()).await.expect_err("unreachable");

    assert_eq!(error.code(), "notification.delivery_failed");
    let shown = format!("{error} {:?} {sender:?}", error.detail());
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(!shown.contains("0a1b2c"), "{shown}");
}

#[test]
fn configuration_that_is_not_valid_is_refused_without_repeating_it() {
    let good = Secret::from("smtps://user:hunter2@mail.example.com:465".to_owned());
    for (url, from, expected) in [
        (
            "http://user:hunter2@mail.example.com",
            "no-reply@example.com",
            ConfigurationError::InvalidServerAddress,
        ),
        (
            "user:hunter2 at mail",
            "no-reply@example.com",
            ConfigurationError::InvalidServerAddress,
        ),
        (
            good.expose().as_str(),
            "not an address",
            ConfigurationError::InvalidSenderAddress,
        ),
    ] {
        let error = SmtpSender::new(&Secret::from(url.to_owned()), from).expect_err("refused");
        assert_eq!(error, expected);
        assert!(!error.to_string().contains("hunter2"));
    }
    let sender = SmtpSender::new(&good, "Hodor <no-reply@example.com>").expect("valid");
    assert!(!format!("{sender:?}").contains("hunter2"));
}

#[tokio::test]
async fn a_recipient_that_cannot_be_addressed_is_an_error_not_to_retry() {
    let url = Secret::from("smtp://127.0.0.1:1".to_owned());
    let sender = SmtpSender::new(&url, "no-reply@example.com").expect("valid configuration");
    let mut message = email();
    message.recipient = "not an address".to_owned();

    let error = sender.send(&message).await.expect_err("refused");

    assert_eq!(error.kind(), hodor_kernel::ErrorKind::Invalid);
    assert_eq!(error.code(), "notification.recipient_refused");
}
