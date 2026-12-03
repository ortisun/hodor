use super::*;
use hodor_kernel::HttpResponse;
use std::io::Write as _;
use std::sync::Mutex;

/// "password", whose SHA-1 is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
const LISTED: &str = "password";
const LISTED_HASH: &str = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

fn secret(value: &str) -> Secret<String> {
    Secret::from(value.to_owned())
}

#[test]
fn the_hash_is_the_sha1_of_the_password_in_upper_case() {
    assert_eq!(hash_of(&secret(LISTED)).expose(), LISTED_HASH);
    assert_eq!(
        hash_of(&secret("pässwörd")).expose().len(),
        HASH_LENGTH,
        "the UTF-8 bytes, whatever the characters"
    );
}

/// A range service that answers one body and keeps every request.
struct Service {
    status: u16,
    body: String,
    failure: Option<DomainError>,
    asked: Mutex<Vec<HttpRequest>>,
}

impl Service {
    fn answering(body: &str) -> Arc<Self> {
        Arc::new(Self {
            status: 200,
            body: body.to_owned(),
            failure: None,
            asked: Mutex::default(),
        })
    }
}

#[async_trait]
impl HttpClient for Service {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        self.asked.lock().expect("asked").push(request);
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        Ok(HttpResponse {
            status: self.status,
            headers: Vec::new(),
            body: self.body.clone().into_bytes(),
        })
    }
}

fn range(service: &Arc<Service>) -> BreachedPasswordRange {
    BreachedPasswordRange::new(service.clone(), "https://range.example/range/")
}

#[tokio::test]
async fn a_range_query_sends_five_characters_of_the_hash_and_asks_for_padding() {
    let service = Service::answering(&format!(
        "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{}:3730471\r\n",
        &LISTED_HASH[5..]
    ));
    assert_eq!(range(&service).contains(&secret(LISTED)).await, Ok(true));
    let asked = service.asked.lock().expect("asked");
    let [request] = asked.as_slice() else {
        panic!("one request: {asked:?}")
    };
    assert_eq!(request.method, HttpMethod::Get);
    assert_eq!(request.url, "https://range.example/range/5BAA6");
    assert_eq!(request.body, None);
    assert_eq!(request.time_limit, Some(RANGE_TIME_LIMIT));
    assert!(
        request
            .headers
            .contains(&("Add-Padding".to_owned(), "true".to_owned()))
    );
    // Nothing else of the hash, or of the password, is in the request.
    let sent = format!("{request:?}");
    assert!(!sent.contains(&LISTED_HASH[5..]), "{sent}");
    assert!(!sent.contains(&LISTED_HASH[..6]), "{sent}");
    assert!(!sent.contains(LISTED), "{sent}");
}

#[tokio::test]
async fn no_request_carries_more_than_five_characters_of_the_hash() {
    for password in [
        "password",
        "correct horse battery staple",
        "",
        "ü",
        "x".repeat(4096).as_str(),
    ] {
        let service = Service::answering("");
        let _ = range(&service).contains(&secret(password)).await;
        let hash = hash_of(&secret(password));
        let asked = service.asked.lock().expect("asked");
        let sent = asked[0]
            .url
            .strip_prefix("https://range.example/range/")
            .expect("the address");
        assert_eq!(sent, &hash.expose()[..RANGE_LENGTH]);
        let everything = format!("{:?}", asked[0]);
        assert!(!everything.contains(&hash.expose()[..RANGE_LENGTH + 1]));
    }
}

#[tokio::test]
async fn a_suffix_of_count_zero_is_padding_and_another_range_is_not_a_match() {
    let padded = Service::answering(&format!("{}:0\n", &LISTED_HASH[5..]));
    assert_eq!(range(&padded).contains(&secret(LISTED)).await, Ok(false));
    let lower = Service::answering(&format!("{}:2\n", LISTED_HASH[5..].to_ascii_lowercase()));
    assert_eq!(range(&lower).contains(&secret(LISTED)).await, Ok(true));
    let other = Service::answering("0018A45C4D1DEF81644B54AB7F969B88D65:1\n");
    assert_eq!(range(&other).contains(&secret(LISTED)).await, Ok(false));
}

#[tokio::test]
async fn a_service_that_cannot_be_read_is_unreachable() {
    let failed = Arc::new(Service {
        status: 200,
        body: String::new(),
        failure: Some(DomainError::new(
            ErrorKind::Unavailable,
            "http.timed_out",
            "the request ran out of time",
        )),
        asked: Mutex::default(),
    });
    let refused = Arc::new(Service {
        status: 503,
        body: String::new(),
        failure: None,
        asked: Mutex::default(),
    });
    for service in [failed, refused] {
        let error = range(&service)
            .contains(&secret(LISTED))
            .await
            .expect_err("unreachable");
        assert_eq!(error.kind(), ErrorKind::Unavailable);
        assert_eq!(error.code(), "credential.breach_list_unreachable");
        assert!(!error.to_string().contains("5BAA6"));
    }
}

/// A list file under the system's temporary directory, removed when
/// dropped.
struct ListOnDisk(std::path::PathBuf);

impl ListOnDisk {
    /// `count` hashes in ascending order, with [`LISTED_HASH`] among them
    /// when `with_listed`, each line ending in a carriage return and a
    /// line feed, as the downloader writes them.
    fn with(count: u32, with_listed: bool) -> Self {
        let mut lines: Vec<String> = (0..count)
            .map(|n| {
                format!(
                    "{:040X}:{}",
                    u128::from(n) * 0x0123_4567_89AB_CDEF_u128,
                    n + 1
                )
            })
            .collect();
        if with_listed {
            lines.push(format!("{LISTED_HASH}:3730471"));
        }
        lines.sort();
        // Tests run in parallel in one process, and two of them may ask for
        // the same list; a number of its own keeps each file apart, so that
        // one test removing its file never takes another's.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let own = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hodor-breached-{}-{own}-{count}-{with_listed}.txt",
            std::process::id()
        ));
        let mut file = File::create(&path).expect("a file");
        for line in lines {
            write!(file, "{line}\r\n").expect("written");
        }
        Self(path)
    }
}

impl Drop for ListOnDisk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn a_list_file_is_searched_by_halves() {
    for (count, with_listed) in [
        (0, true),
        (3, true),
        (50_000, true),
        (50_000, false),
        (1, false),
    ] {
        let path = ListOnDisk::with(count, with_listed);
        let list = BreachedPasswordFile::open(&path.0).expect("a list");
        assert_eq!(
            list.contains(&secret(LISTED)).await,
            Ok(with_listed),
            "{count} {with_listed}"
        );
        assert_eq!(
            list.contains(&secret("not in any list, surely")).await,
            Ok(false)
        );
    }
    // Every hash of a large list is found, the first and the last too.
    let path = ListOnDisk::with(20_000, false);
    BreachedPasswordFile::open(&path.0).expect("a list");
    let text = std::fs::read_to_string(&path.0).expect("read");
    for line in text.lines().step_by(997).chain(text.lines().last()) {
        let hash = &line[..HASH_LENGTH];
        assert!(search(&path.0, hash).expect("searched"), "{hash}");
        let mut absent = hash.to_owned();
        absent.replace_range(HASH_LENGTH - 1.., "G");
        assert!(!search(&path.0, &absent).expect("searched"), "{absent}");
    }
}

#[test]
fn a_list_file_of_another_shape_is_refused_when_opened() {
    let path =
        std::env::temp_dir().join(format!("hodor-breached-shape-{}.txt", std::process::id()));
    std::fs::File::create(&path)
        .and_then(|mut file| file.write_all(b"password\n"))
        .expect("written");
    let error = BreachedPasswordFile::open(&path).expect_err("another shape");
    assert_eq!(error.code(), "credential.breach_list_unreadable");
    let _ = std::fs::remove_file(&path);
    let error = BreachedPasswordFile::open(&path).expect_err("no file");
    assert_eq!(error.code(), "credential.breach_list_unreadable");
}

#[tokio::test]
async fn a_list_file_that_is_gone_is_unreachable() {
    let path = ListOnDisk::with(3, true);
    let list = BreachedPasswordFile::open(&path.0).expect("a list");
    drop(path);
    let error = list.contains(&secret(LISTED)).await.expect_err("gone");
    assert_eq!(error.code(), "credential.breach_list_unreachable");
}
