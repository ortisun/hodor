//! Lookups against a real DNS server, CoreDNS in a container, serving a
//! zone of its own: never the public internet.

use hodor_adapters_dns::{DnsResolver, Transport};
use hodor_tenant::api::{DomainResolver, LOOKUP_TIME_LIMIT, TxtAnswer};
use hodor_test_containers::HOST;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use testcontainers::core::IntoContainerPort as _;
use testcontainers::{ContainerAsync, GenericImage, ImageExt as _};

const COREFILE: &str = "\
example.com:53 {
    file /zones/example.com
}
broken.example.net:53 {
    template ANY ANY {
        rcode SERVFAIL
    }
}
";

const ZONE: &str = r#"$ORIGIN example.com.
@ 3600 IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 60
@ 3600 IN NS ns.example.com.
ns 3600 IN A 192.0.2.53
nothing 3600 IN A 192.0.2.1
_hodor-challenge.found 3600 IN TXT "hodor-domain-verification=abc"
_hodor-challenge.split 3600 IN TXT "hodor-domain-" "verification=abc"
_hodor-challenge.several 3600 IN TXT "v=spf1 -all"
_hodor-challenge.several 3600 IN TXT "hodor-domain-verification=def"
_hodor-challenge.delegated 3600 IN CNAME _hodor-challenge.found.example.com.
"#;

struct Server {
    _container: ContainerAsync<GenericImage>,
    udp: SocketAddr,
    tcp: SocketAddr,
}

async fn server() -> Server {
    let started = hodor_test_containers::start(
        "the DNS server",
        || {
            GenericImage::new("coredns/coredns", "1.12.4")
                .with_copy_to("/Corefile", COREFILE.as_bytes().to_vec())
                .with_copy_to("/zones/example.com", ZONE.as_bytes().to_vec())
                .with_cmd(["-conf", "/Corefile"])
        },
        &[53.udp(), 53.tcp()],
    )
    .await;
    let address = |port| SocketAddr::new(HOST.parse().expect("host"), port);
    let server = Server {
        udp: address(started.port(53.udp())),
        tcp: address(started.port(53.tcp())),
        _container: started.into_container(),
    };
    let resolver = DnsResolver::new(&[server.tcp], Transport::TcpOnly).expect("resolver");
    for _ in 0..100 {
        if matches!(
            resolver.txt("_hodor-challenge.found.example.com").await,
            TxtAnswer::Records(_)
        ) {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the DNS server did not become ready");
}

fn records(values: &[&str]) -> TxtAnswer {
    TxtAnswer::Records(values.iter().map(|value| (*value).to_owned()).collect())
}

async fn answers_of(resolver: &DnsResolver) {
    let cases = [
        (
            "_hodor-challenge.found.example.com",
            records(&["hodor-domain-verification=abc"]),
        ),
        // The strings of one record are joined as they are.
        (
            "_hodor-challenge.split.example.com",
            records(&["hodor-domain-verification=abc"]),
        ),
        // A record name given with its final dot is the same name.
        (
            "_hodor-challenge.found.example.com.",
            records(&["hodor-domain-verification=abc"]),
        ),
        // A record delegated with a CNAME is followed.
        (
            "_hodor-challenge.delegated.example.com",
            records(&["hodor-domain-verification=abc"]),
        ),
        // A name with an address and no TXT record, and a name that does
        // not exist, have no records.
        ("nothing.example.com", TxtAnswer::NoRecords),
        ("_hodor-challenge.missing.example.com", TxtAnswer::NoRecords),
        // A server that fails is a failed lookup, not a missing record.
        ("_hodor-challenge.broken.example.net", TxtAnswer::Failed),
    ];
    for (name, expected) in cases {
        assert_eq!(resolver.txt(name).await, expected, "{name}");
    }
    let TxtAnswer::Records(mut several) =
        resolver.txt("_hodor-challenge.several.example.com").await
    else {
        panic!("several records");
    };
    several.sort();
    assert_eq!(several, ["hodor-domain-verification=def", "v=spf1 -all"]);
}

#[tokio::test]
async fn records_are_read_over_udp_and_over_tcp() {
    let server = server().await;
    let over_udp = DnsResolver::new(&[server.udp], Transport::UdpThenTcp).expect("resolver");
    answers_of(&over_udp).await;
    let over_tcp = DnsResolver::new(&[server.tcp], Transport::TcpOnly).expect("resolver");
    answers_of(&over_tcp).await;
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_fails_within_the_time_limit() {
    // A port of this machine nothing listens on: the connection is refused.
    let unused = std::net::TcpListener::bind((HOST, 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port");
    let resolver = DnsResolver::new(&[unused], Transport::TcpOnly).expect("resolver");
    let started = Instant::now();
    assert_eq!(
        resolver.txt("_hodor-challenge.example.com").await,
        TxtAnswer::Failed
    );
    assert!(started.elapsed() <= LOOKUP_TIME_LIMIT + Duration::from_secs(1));
}
