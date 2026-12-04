//! The hashes of the audit log kept outside the database.
//!
//! Every interval, the worker writes the head of each tenant's chain that
//! moved since its last write to the address the operator named: a file it
//! appends lines to, or a service it posts them to. Specified in
//! `docs/operations/deployment.md`, "The hashes of the audit log kept
//! outside"; the reasons are Decision 0112.

use hodor_adapters_http::{OutboundPolicy, ServiceHttpClient};
use hodor_adapters_postgres::AuditChainHeads;
use hodor_audit::api::{ChainHead, KeptHash};
use hodor_kernel::{
    Clock as _, DomainError, HttpClient, HttpRequest, SystemClock, TenantId, Timestamp,
};
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use std::collections::HashMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// The shortest interval between two writes, in seconds.
const SHORTEST_INTERVAL: u64 = 60;
/// The longest, in seconds.
const LONGEST_INTERVAL: u64 = 86_400;
/// The longest a service may take to answer a write.
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Where the hashes go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Destination {
    /// A file lines are added to.
    File(PathBuf),
    /// A service the lines are posted to.
    Service(String),
}

impl Destination {
    /// Reads `HODOR_AUDIT_ANCHOR_URL`: nothing when empty.
    ///
    /// # Errors
    ///
    /// Says why an address cannot be used: another scheme, a `file://`
    /// address that is not an absolute path, or plain HTTP to another
    /// machine.
    pub(crate) fn read(setting: &str) -> Result<Option<Self>, String> {
        let setting = setting.trim();
        if setting.is_empty() {
            return Ok(None);
        }
        let refused = |why: &str| format!("HODOR_AUDIT_ANCHOR_URL: {why}");
        if let Some(path) = setting.strip_prefix("file://") {
            if !path.starts_with('/') || path.len() < 2 {
                return Err(refused(
                    "a file:// address is an absolute path, such as file:///var/lib/hodor/anchors.ndjson",
                ));
            }
            return Ok(Some(Self::File(PathBuf::from(path))));
        }
        let (scheme, rest) = setting.split_once("://").ok_or_else(|| {
            refused("the address is file://, https:// or, on this machine, http://")
        })?;
        let host = rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default()
            .rsplit_once('@')
            .map_or(
                rest.split(['/', '?', '#']).next().unwrap_or_default(),
                |(_, host)| host,
            );
        if host.is_empty() {
            return Err(refused("the address names no host"));
        }
        match scheme {
            "https" => Ok(Some(Self::Service(setting.to_owned()))),
            "http" if this_machine(host) => Ok(Some(Self::Service(setting.to_owned()))),
            "http" => Err(refused(
                "plain http:// is accepted only to localhost, 127.0.0.1 or [::1]",
            )),
            _ => Err(refused(
                "the address is file://, https:// or, on this machine, http://",
            )),
        }
    }

    /// The origin of a service, which its client is allowed to call.
    fn origin(url: &str) -> Option<String> {
        let (scheme, rest) = url.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        Some(format!("{scheme}://{authority}"))
    }
}

/// Whether a host, with its port, is this machine.
fn this_machine(authority: &str) -> bool {
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Reads `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS`.
///
/// # Errors
///
/// Says so when it is outside 60 to 86400 seconds.
pub(crate) fn interval(seconds: u64) -> Result<Duration, String> {
    if (SHORTEST_INTERVAL..=LONGEST_INTERVAL).contains(&seconds) {
        Ok(Duration::from_secs(seconds))
    } else {
        Err(format!(
            "HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS: `{seconds}` is not from 60 to 86400 seconds"
        ))
    }
}

/// The heads among `heads` that are not the ones last written.
pub(crate) fn moved(written: &HashMap<TenantId, ChainHead>, heads: Vec<KeptHash>) -> Vec<KeptHash> {
    heads
        .into_iter()
        .filter(|kept| written.get(&kept.tenant_id) != Some(&kept.head))
        .collect()
}

/// The lines of a write, each ended by a line feed.
pub(crate) fn lines(heads: &[KeptHash]) -> String {
    heads.iter().fold(String::new(), |mut text, kept| {
        text.push_str(&kept.line());
        text.push('\n');
        text
    })
}

/// Writes the heads that moved, and remembers what it wrote.
pub(crate) struct AnchorWriter {
    heads: AuditChainHeads,
    destination: Destination,
    http: Option<Arc<dyn HttpClient>>,
    written: HashMap<TenantId, ChainHead>,
}

impl AnchorWriter {
    /// A writer to `destination`, reading heads through `heads`.
    ///
    /// # Errors
    ///
    /// Returns an error if the client of a service cannot be built.
    pub(crate) fn new(
        heads: AuditChainHeads,
        destination: Destination,
    ) -> Result<Self, DomainError> {
        let http = match &destination {
            Destination::File(_) => None,
            Destination::Service(url) => {
                let origin = Destination::origin(url).unwrap_or_default();
                let client = ServiceHttpClient::new(
                    &[origin],
                    OutboundPolicy {
                        timeout: TIME_LIMIT,
                        connect_timeout: TIME_LIMIT.min(Duration::from_secs(5)),
                        max_response_bytes: 64 * 1024,
                        development_hosts: Vec::new(),
                    },
                )?;
                Some(Arc::new(client) as Arc<dyn HttpClient>)
            }
        };
        Ok(Self {
            heads,
            destination,
            http,
            written: HashMap::new(),
        })
    }

    /// Writes every head that moved since the last write that succeeded,
    /// and answers how many.
    ///
    /// # Errors
    ///
    /// Returns an error if the heads cannot be read or the write fails;
    /// nothing is then remembered as written.
    pub(crate) async fn pass(&mut self, now: Timestamp) -> Result<usize, DomainError> {
        let mut heads = Vec::new();
        let mut after = None;
        loop {
            let page = self.heads.read(now, after).await?;
            let Some(last) = page.last().map(|kept| kept.tenant_id) else {
                break;
            };
            heads.extend(page);
            after = Some(last);
        }
        let moved = moved(&self.written, heads);
        if moved.is_empty() {
            return Ok(0);
        }
        let text = lines(&moved);
        match (&self.destination, &self.http) {
            (Destination::File(path), _) => append(path.clone(), text).await?,
            (Destination::Service(url), Some(http)) => post(http.as_ref(), url, text).await?,
            (Destination::Service(_), None) => {
                return Err(DomainError::internal(
                    "audit.anchor_unwritable",
                    "the service of the hashes kept outside has no client",
                ));
            }
        }
        for kept in &moved {
            self.written.insert(kept.tenant_id, kept.head);
        }
        Ok(moved.len())
    }
}

fn unwritable(detail: String) -> DomainError {
    DomainError::internal(
        "audit.anchor_unwritable",
        "the hashes kept outside could not be written",
    )
    .with_detail(detail)
}

/// Adds `text` to the file, making it when missing, and waits until it is
/// on disk.
async fn append(path: PathBuf, text: String) -> Result<(), DomainError> {
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        file.write_all(text.as_bytes())?;
        file.sync_data()
    })
    .await
    .map_err(|error| unwritable(error.to_string()))?
    .map_err(|error| unwritable(format!("the file cannot be written: {}", error.kind())))
}

async fn post(http: &dyn HttpClient, url: &str, text: String) -> Result<(), DomainError> {
    let mut request = HttpRequest::post(url, "application/x-ndjson", text.into_bytes());
    request.time_limit = Some(TIME_LIMIT);
    let answer = http.send(request).await?;
    if (200..300).contains(&answer.status) {
        Ok(())
    } else {
        Err(unwritable(format!(
            "the service answered {}",
            answer.status
        )))
    }
}

/// Writes the hashes kept outside until asked to stop: now, then after
/// every interval. Without an address, says so once and does nothing.
pub(crate) async fn anchor_loop(
    writer: Option<AnchorWriter>,
    interval: Duration,
    mut stopped: watch::Receiver<bool>,
) {
    let Some(mut writer) = writer else {
        return;
    };
    let meter = opentelemetry::global::meter("hodor.worker");
    let writes: Counter<u64> = meter
        .u64_counter("hodor.audit.anchor.writes")
        .with_description("Writes of the hashes of the audit log kept outside, by outcome")
        .build();
    let heads: Counter<u64> = meter
        .u64_counter("hodor.audit.anchor.heads")
        .with_description("Heads of audit chains written outside the database")
        .build();

    while !*stopped.borrow() {
        match writer.pass(SystemClock.now()).await {
            Ok(count) => {
                writes.add(1, &[KeyValue::new("outcome", "ok")]);
                heads.add(count as u64, &[]);
            }
            Err(error) => {
                writes.add(1, &[KeyValue::new("outcome", "error")]);
                tracing::warn!(
                    code = error.code(),
                    detail = ?error.detail(),
                    "the hashes of the audit log could not be written outside the database; \
                     they are tried again at the next interval"
                );
            }
        }
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            _ = stopped.changed() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_address_is_a_file_https_or_http_on_this_machine() {
        assert_eq!(Destination::read("").expect("none"), None);
        assert_eq!(
            Destination::read("file:///var/lib/hodor/anchors.ndjson").expect("a file"),
            Some(Destination::File(PathBuf::from(
                "/var/lib/hodor/anchors.ndjson"
            )))
        );
        for accepted in [
            "https://anchors.example.com/hodor",
            "http://localhost:8080/anchors",
            "http://127.0.0.1/anchors",
            "http://[::1]:9000/",
        ] {
            assert_eq!(
                Destination::read(accepted).expect(accepted),
                Some(Destination::Service(accepted.to_owned()))
            );
        }
        for refused in [
            "file://relative/path",
            "file://",
            "http://anchors.example.com/",
            "http://10.0.0.5/",
            "http://localhost.example.com/",
            "ftp://anchors.example.com/",
            "s3://bucket/anchors",
            "anchors.ndjson",
            "https:///nothing",
        ] {
            assert!(
                Destination::read(refused).is_err(),
                "{refused} was accepted"
            );
        }
    }

    #[test]
    fn the_interval_is_a_minute_to_a_day() {
        assert_eq!(interval(60), Ok(Duration::from_secs(60)));
        assert_eq!(interval(86_400), Ok(Duration::from_secs(86_400)));
        assert!(interval(59).is_err());
        assert!(interval(86_401).is_err());
    }

    fn kept(tenant: TenantId, sequence: u64) -> KeptHash {
        KeptHash {
            tenant_id: tenant,
            slug: "acme".to_owned(),
            head: ChainHead {
                sequence,
                hash: [u8::try_from(sequence).unwrap_or(0); 32],
            },
            written_at: Timestamp::UNIX_EPOCH,
        }
    }

    #[test]
    fn only_heads_that_moved_are_written_again() {
        let one = TenantId::generate();
        let two = TenantId::generate();
        let mut written = HashMap::new();
        assert_eq!(moved(&written, vec![kept(one, 3), kept(two, 1)]).len(), 2);
        written.insert(one, kept(one, 3).head);
        written.insert(two, kept(two, 1).head);
        let again = moved(&written, vec![kept(one, 3), kept(two, 2)]);
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].tenant_id, two);
    }

    #[tokio::test]
    async fn lines_are_added_to_the_file_and_read_back() {
        let path =
            std::env::temp_dir().join(format!("hodor-anchors-{}.ndjson", TenantId::generate()));
        let one = TenantId::generate();
        append(path.clone(), lines(&[kept(one, 3)]))
            .await
            .expect("written");
        append(path.clone(), lines(&[kept(one, 4)]))
            .await
            .expect("written");
        let contents = std::fs::read_to_string(&path).expect("read");
        std::fs::remove_file(&path).expect("removed");
        let read = KeptHash::read_all(&contents).expect("lines");
        assert_eq!(
            read.iter()
                .map(|kept| kept.head.sequence)
                .collect::<Vec<_>>(),
            [3, 4]
        );
    }
}
