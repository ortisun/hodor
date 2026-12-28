//! Syslog over TLS against a receiver the test runs on this machine, with
//! a certificate authority of its own.
//!
//! This machine's addresses are what the guarded client refuses, so the
//! receiver is reached through the development exception, and the same
//! receiver shows that without it nothing connects.

use hodor_adapters_http::{OutboundPolicy, TlsSyslogSender};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp};
use hodor_webhooks::api::{
    AuditStreamPorts, AuditStreamSender, AuditStreamService, CreateAuditStream, RetryPolicy,
    StreamOutcome, StreamSenderPorts, StreamSettings, SyslogSender as _,
};
use hodor_webhooks::testing::{FakeDestinations, FakeHmac, InMemoryStreams, RecordingEndpoints};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// A certificate authority, and a receiver's certificate it signed for
/// `localhost` and 127.0.0.1.
struct Authority {
    pem: String,
    server: Arc<ServerConfig>,
}

fn new_authority() -> Authority {
    let authority_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "Acme security event management");
    let certificate =
        rcgen::CertifiedIssuer::self_signed(params, authority_key).expect("authority");
    let receiver_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let receiver = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .expect("params")
        .signed_by(&receiver_key, &certificate)
        .expect("receiver");
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(receiver.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(receiver_key.serialize_der())),
    )
    .expect("server");
    Authority {
        pem: certificate.pem(),
        server: Arc::new(server),
    }
}

/// What a receiver got from each connection: everything until the TLS
/// notice that ends it, or the error that cut it short.
type Received = Arc<Mutex<Vec<Result<Vec<u8>, String>>>>;

/// Takes TLS connections on `listener` and keeps what each one wrote.
fn receive(listener: TcpListener, server: Arc<ServerConfig>) -> Received {
    let received: Received = Arc::default();
    let kept = received.clone();
    let acceptor = TlsAcceptor::from(server);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let kept = kept.clone();
            tokio::spawn(async move {
                let outcome = match acceptor.accept(stream).await {
                    Ok(mut tls) => {
                        let mut bytes = Vec::new();
                        tls.read_to_end(&mut bytes)
                            .await
                            .map(|_| bytes)
                            .map_err(|error| error.to_string())
                    }
                    Err(error) => Err(error.to_string()),
                };
                kept.lock().expect("lock").push(outcome);
            });
        }
    });
    received
}

async fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = format!(
        "127.0.0.1:{}",
        listener.local_addr().expect("address").port()
    );
    (listener, address)
}

fn sender(development: &str) -> TlsSyslogSender {
    TlsSyslogSender::new(OutboundPolicy {
        development_hosts: vec![development.to_owned()],
        ..OutboundPolicy::default()
    })
}

/// Waits for a receiver to have kept `count` connections.
async fn settled(received: &Received, count: usize) -> Vec<Result<Vec<u8>, String>> {
    for _ in 0..200 {
        let now = received.lock().expect("lock").clone();
        if now.len() >= count {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the receiver kept fewer than {count} connections");
}

#[tokio::test]
async fn frames_arrive_in_order_over_tls_checked_against_the_streams_authority() {
    let authority = new_authority();
    let (listener, address) = listener().await;
    let received = receive(listener, authority.server.clone());
    let frames = vec![b"5 first".to_vec(), b"6 second".to_vec()];
    let syslog = sender(&address);
    syslog
        .check(&address, Some(&authority.pem))
        .await
        .expect("checked");
    syslog
        .send(
            &address,
            Some(&authority.pem),
            &frames,
            Duration::from_secs(5),
        )
        .await
        .expect("sent");
    let kept = settled(&received, 1).await;
    assert_eq!(
        kept[0].as_deref(),
        Ok(b"5 first6 second".as_slice()),
        "every frame in order, and the connection closed cleanly"
    );
}

#[tokio::test]
async fn a_receiver_whose_certificate_is_not_trusted_is_not_written_to() {
    let authority = new_authority();
    let other = new_authority();
    let (listener, address) = listener().await;
    let received = receive(listener, authority.server.clone());
    let syslog = sender(&address);
    for certificate_authority in [None, Some(other.pem.as_str())] {
        let error = syslog
            .send(
                &address,
                certificate_authority,
                &[b"5 first".to_vec()],
                Duration::from_secs(5),
            )
            .await
            .expect_err("untrusted");
        assert_eq!(error.code(), "http.unreachable");
    }
    let kept = settled(&received, 2).await;
    assert!(kept.iter().all(Result::is_err), "{kept:?}");
}

#[tokio::test]
async fn an_address_that_is_not_public_is_refused_before_anything_connects() {
    let authority = new_authority();
    let (listener, address) = listener().await;
    let received = receive(listener, authority.server.clone());
    let guarded = TlsSyslogSender::new(OutboundPolicy::default());
    for (address, code) in [
        (address.as_str(), "http.destination_forbidden"),
        ("localhost:6514", "http.destination_forbidden"),
        ("[::1]:6514", "http.destination_forbidden"),
        ("siem.example.com", "http.url_invalid"),
        ("nowhere.invalid:6514", "http.unreachable"),
    ] {
        let checked = guarded
            .check(address, None)
            .await
            .expect_err(address)
            .code()
            .to_owned();
        assert_eq!(checked, code, "{address}");
        let sent = guarded
            .send(address, Some(&authority.pem), &[], Duration::from_secs(5))
            .await
            .expect_err(address)
            .code()
            .to_owned();
        assert_eq!(sent, code, "{address}");
    }
    let error = guarded
        .check("siem.example.com:6514", Some("not a certificate"))
        .await
        .expect_err("unreadable");
    assert_eq!(
        error.code(),
        "webhooks.audit_stream_certificate_authority_invalid"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(received.lock().expect("lock").is_empty());
}

/// The demonstration of Milestone 22 lost the last messages of a batch: the
/// sender closed while the receiver's TLS 1.3 session tickets were unread,
/// so its machine, Linux, reset the connection, and the receiver, which had
/// not yet read the messages, lost them with it. The sender now reads until
/// the receiver closes; here the receiver reads late, and gets everything.
#[tokio::test]
async fn a_receiver_that_reads_late_still_gets_every_frame() {
    let authority = new_authority();
    let (listener, address) = listener().await;
    let acceptor = TlsAcceptor::from(authority.server.clone());
    let reader = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("a connection");
        let mut tls = acceptor.accept(stream).await.expect("TLS");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut bytes = Vec::new();
        tls.read_to_end(&mut bytes)
            .await
            .map(|_| bytes)
            .map_err(|error| error.to_string())
    });
    let frames: Vec<Vec<u8>> = (0..200)
        .map(|index| {
            let message = format!("{index:03} {}", "x".repeat(200));
            format!("{} {message}", message.len()).into_bytes()
        })
        .collect();
    sender(&address)
        .send(
            &address,
            Some(&authority.pem),
            &frames,
            Duration::from_secs(5),
        )
        .await
        .expect("sent");
    let received = reader.await.expect("the reader").expect("every byte");
    assert_eq!(received, frames.concat(), "every frame, none lost");
}

#[tokio::test]
async fn a_receiver_that_keeps_its_side_open_took_the_batch_within_the_time_limit() {
    let authority = new_authority();
    let (listener, address) = listener().await;
    let acceptor = TlsAcceptor::from(authority.server.clone());
    let (taken, mut got) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("a connection");
        let mut tls = acceptor.accept(stream).await.expect("TLS");
        let mut bytes = vec![0_u8; 7];
        tls.read_exact(&mut bytes).await.expect("the frame");
        taken.send(bytes).await.expect("kept");
        // Never closes its side while the test runs.
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(tls);
    });
    let started = std::time::Instant::now();
    sender(&address)
        .send(
            &address,
            Some(&authority.pem),
            &[b"5 first".to_vec()],
            Duration::from_secs(1),
        )
        .await
        .expect("delivered: every message was written and the notice sent");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(got.recv().await.expect("the frame"), b"5 first");
}

#[tokio::test]
async fn a_receiver_that_does_not_finish_in_time_fails_the_attempt() {
    let authority = new_authority();
    let (listener, address) = listener().await;
    // Takes the connection and never answers the TLS greeting.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let error = sender(&address)
        .send(
            &address,
            Some(&authority.pem),
            &[b"5 first".to_vec()],
            Duration::from_millis(300),
        )
        .await
        .expect_err("too slow");
    assert_eq!(error.code(), "http.timed_out");
}

/// Reads frames framed by octet counting.
fn frames(mut bytes: &[u8]) -> Vec<String> {
    let mut read = Vec::new();
    while !bytes.is_empty() {
        let space = bytes.iter().position(|b| *b == b' ').expect("a length");
        let length: usize = std::str::from_utf8(&bytes[..space])
            .expect("digits")
            .parse()
            .expect("a length");
        let frame = &bytes[space + 1..space + 1 + length];
        read.push(String::from_utf8(frame.to_vec()).expect("UTF-8"));
        bytes = &bytes[space + 1 + length..];
    }
    read
}

#[tokio::test]
async fn a_stream_retries_a_receiver_that_was_down_and_then_sends_every_record_in_order() {
    let authority = new_authority();
    // A port with nothing listening: the receiver is down.
    let (listener, address) = listener().await;
    drop(listener);
    let syslog = Arc::new(sender(&address));
    let streams = InMemoryStreams::default();
    let units = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let tenant = TenantContext::assume(TenantId::generate());
    let service = AuditStreamService::new(AuditStreamPorts {
        units_of_work: Arc::new(units.clone()),
        streams: Arc::new(streams.clone()),
        records: Arc::new(streams.clone()),
        secrets: None,
        destinations: Arc::new(FakeDestinations),
        syslog: syslog.clone(),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    service
        .create(
            &tenant,
            CreateAuditStream {
                format: "syslog".to_owned(),
                address: address.clone(),
                description: None,
                certificate_authority: Some(authority.pem.clone()),
            },
            Caller::system(),
        )
        .await
        .expect("created");
    for action in ["session.started", "keys.version_revoked", "session.ended"] {
        streams.append(tenant.tenant_id(), Timestamp::UNIX_EPOCH, action);
    }
    let worker = AuditStreamSender::new(
        StreamSenderPorts {
            units_of_work: Arc::new(units.clone()),
            streams: Arc::new(streams.clone()),
            due: Arc::new(streams.clone()),
            records: Arc::new(streams.clone()),
            secrets: Arc::new(FakeSecretBox),
            http: Arc::new(RecordingEndpoints::default()),
            syslog,
            hmac: Arc::new(FakeHmac),
            clock: clock.clone(),
        },
        StreamSettings::default(),
    );
    let send_due = || async {
        let mut outcomes = Vec::new();
        for lease in worker.lease_due(8).await.expect("lease") {
            outcomes.push(worker.send(lease).await.expect("send"));
        }
        outcomes
    };
    assert_eq!(send_due().await, [StreamOutcome::Retrying]);
    let stream = &streams.streams_of(tenant.tenant_id())[0];
    assert_eq!(stream.place(), 0);
    assert!(
        stream
            .snapshot()
            .last_error
            .as_deref()
            .is_some_and(|error| error.starts_with("http.unreachable")),
        "{:?}",
        stream.snapshot().last_error
    );

    // The receiver comes back on the same address.
    let listener = TcpListener::bind(&address).await.expect("the same port");
    let received = receive(listener, authority.server.clone());
    clock.advance(RetryPolicy::DEFAULT.wait_after(1));
    assert_eq!(send_due().await, [StreamOutcome::Delivered]);
    let kept = settled(&received, 1).await;
    let got = frames(kept[0].as_deref().expect("closed cleanly"));
    assert_eq!(got.len(), 3);
    for (frame, (sequence, action)) in got.iter().zip([
        (1, "session.started"),
        (2, "keys.version_revoked"),
        (3, "session.ended"),
    ]) {
        assert!(
            frame.starts_with(&format!(
                "<110>1 1970-01-01T00:00:00.000000Z - hodor - audit \
                 [hodor@32473 tenant_id=\"{}\" sequence=\"{sequence}\"] \u{feff}",
                tenant.tenant_id()
            )),
            "{frame}"
        );
        assert!(
            frame.ends_with(&format!(r#""sequence":{sequence},"action":"{action}"}}"#)),
            "{frame}"
        );
    }
    assert_eq!(streams.streams_of(tenant.tenant_id())[0].place(), 3);
}
