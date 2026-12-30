//! What the tests of the running server share: the server as a process,
//! and a browser as far as these tests need one.

#![allow(dead_code, reason = "each test file uses the parts it needs")]

pub(crate) mod spiffe;

use hodor_adapters_postgres::testing::TestDatabase;
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::{Client, Method, Response, StatusCode};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead as _, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Light hashing parameters, the same for the test's setup and for the
/// server, so that the test is quick. The algorithm is the real one.
pub(crate) const MEMORY_KIBIBYTES: u32 = 1024;
pub(crate) const PASSES: u32 = 1;

/// How long a server may take to become ready. A test file starts a
/// server and a database per test, all at once, and on a busy machine ten
/// seconds were not always enough.
const READY_WITHIN: Duration = Duration::from_secs(30);

/// How many of the last lines the server wrote are kept, and shown when it
/// does not become ready or a test fails.
const LINES_KEPT: usize = 200;
const LINES_SHOWN: usize = 40;

/// The list of breached passwords the server reads in the tests. Among
/// them is [`BREACHED_PASSWORD`].
pub(crate) const BREACHED_PASSWORDS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/support/breached-passwords.txt"
);

/// A password of [`BREACHED_PASSWORDS`].
pub(crate) const BREACHED_PASSWORD: &str = "a breached password of the tests";

pub(crate) struct Server {
    process: Child,
    /// Where the public listener answers.
    pub(crate) base: String,
    /// Where the operations listener answers.
    pub(crate) ops: String,
    output: Arc<Mutex<Output>>,
    readers: Vec<JoinHandle<()>>,
    /// Whether a panic already showed what the server wrote.
    shown: bool,
}

impl Server {
    /// The last lines the server wrote, on both of its outputs.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.output
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lines
            .iter()
            .cloned()
            .collect()
    }
}

impl Drop for Server {
    #[expect(
        clippy::print_stderr,
        reason = "the test's own output, shown when the test fails"
    )]
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if std::thread::panicking() && !self.shown {
            eprintln!("the end of what the server wrote:\n{}", tail(&self.output));
        }
    }
}

/// What the server wrote, on its standard output and its standard error.
#[derive(Default)]
struct Output {
    lines: VecDeque<String>,
    /// The addresses of the public and the operations listeners, from the
    /// line the server writes once it listens.
    listening: Option<(String, String)>,
}

/// Reads one stream of the server on a thread of its own until the server
/// closes it, so that the server never waits on a full pipe.
fn read_into(stream: impl Read + Send + 'static, output: &Arc<Mutex<Output>>) -> JoinHandle<()> {
    let output = Arc::clone(output);
    std::thread::spawn(move || {
        let mut stream = BufReader::new(stream);
        let mut line = Vec::new();
        while stream
            .read_until(b'\n', &mut line)
            .is_ok_and(|read| read > 0)
        {
            let text = String::from_utf8_lossy(&line).trim_end().to_owned();
            line.clear();
            let mut output = output.lock().unwrap_or_else(PoisonError::into_inner);
            if output.listening.is_none() {
                output.listening = listening(&text);
            }
            if output.lines.len() == LINES_KEPT {
                output.lines.pop_front();
            }
            output.lines.push_back(text);
        }
    })
}

/// The addresses in the line `hodor-server started`, written in JSON.
fn listening(line: &str) -> Option<(String, String)> {
    let line: serde_json::Value = serde_json::from_str(line).ok()?;
    if line["message"] != "hodor-server started" {
        return None;
    }
    Some((
        line["listen"].as_str()?.to_owned(),
        line["ops"].as_str()?.to_owned(),
    ))
}

fn tail(output: &Mutex<Output>) -> String {
    let output = output.lock().unwrap_or_else(PoisonError::into_inner);
    let skipped = output.lines.len().saturating_sub(LINES_SHOWN);
    output
        .lines
        .iter()
        .skip(skipped)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) async fn start_server(database: &TestDatabase) -> Server {
    start_server_with(database, &[]).await
}

/// Starts the server with more settings than the tests usually need.
///
/// The server chooses its own ports and says which in the line it writes
/// once it listens. Ports chosen here and handed to it would be free when
/// chosen, not when the server binds them: on a busy machine another test,
/// another server or a connection may take one in between, and the server
/// then stops at once.
pub(crate) async fn start_server_with(
    database: &TestDatabase,
    settings: &[(&str, &str)],
) -> Server {
    // The tests' own short list of breached passwords, never a service
    // outside; a test that names it empty asks a range service instead.
    let (list, settings): (Vec<_>, Vec<_>) = settings
        .iter()
        .copied()
        .partition(|(name, _)| *name == "HODOR_BREACHED_PASSWORDS_FILE");
    let list = list.first().map_or(BREACHED_PASSWORDS, |(_, value)| *value);
    // Interoperability CI runs the exact release binary from the container image.
    let executable = std::env::var_os("HODOR_TEST_SERVER_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_hodor-server").into());
    let mut command = Command::new(executable);
    if !list.is_empty() {
        command.env("HODOR_BREACHED_PASSWORDS_FILE", list);
    }
    let mut process = command
        .envs(settings)
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_LISTEN_ADDR", "127.0.0.1:0")
        .env("HODOR_OPS_ADDR", "127.0.0.1:0")
        .env("HODOR_LOG_FORMAT", "json")
        .env(
            "HODOR_PASSWORD_HASH_MEMORY_KIBIBYTES",
            MEMORY_KIBIBYTES.to_string(),
        )
        .env("HODOR_PASSWORD_HASH_PASSES", PASSES.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the server should start");
    let output = Arc::new(Mutex::new(Output::default()));
    let readers = vec![
        read_into(process.stdout.take().expect("standard output"), &output),
        read_into(process.stderr.take().expect("standard error"), &output),
    ];
    let mut server = Server {
        process,
        base: String::new(),
        ops: String::new(),
        output,
        readers,
        shown: false,
    };

    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("client");
    let deadline = Instant::now() + READY_WITHIN;
    loop {
        if let Some(status) = server.process.try_wait().expect("the server's status") {
            // Everything it wrote, up to its last line.
            for reader in server.readers.drain(..) {
                let _ = reader.join();
            }
            server.shown = true;
            panic!(
                "the server stopped before it was ready, {status}; the end of what it wrote:\n{}",
                tail(&server.output)
            );
        }
        let listening = server
            .output
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listening
            .clone();
        if let Some((public, ops)) = listening {
            let ready = client.get(format!("http://{ops}/readyz")).send().await;
            if ready.is_ok_and(|response| response.status().is_success()) {
                server.base = format!("http://{public}");
                server.ops = format!("http://{ops}");
                return server;
            }
        }
        if Instant::now() >= deadline {
            server.shown = true;
            panic!(
                "the server did not become ready within {} seconds; the end of what it wrote:\n{}",
                READY_WITHIN.as_secs(),
                tail(&server.output)
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A browser, as far as these tests need one.
pub(crate) struct Browser {
    /// The connection the browser sends requests over.
    pub(crate) client: Client,
    base: String,
    /// The cookies the server has set.
    pub(crate) cookies: BTreeMap<String, String>,
    /// The token to send back with requests that change something.
    pub(crate) csrf_token: Option<String>,
}

impl Browser {
    pub(crate) fn new(server: &Server) -> Self {
        Self {
            client: Client::new(),
            base: server.base.clone(),
            cookies: BTreeMap::new(),
            csrf_token: None,
        }
    }

    /// A browser that does not follow redirects, so that a test sees where
    /// each answer sends it.
    pub(crate) fn not_following(server: &Server) -> Self {
        Self {
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("client"),
            ..Self::new(server)
        }
    }

    fn keep_cookies(&mut self, response: &Response) {
        for cookie in response.headers().get_all(SET_COOKIE) {
            let cookie = cookie.to_str().expect("ascii");
            let (name, value) = cookie
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .expect("name=value");
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    /// Sends a request as a browser navigates: with its cookies, and a
    /// form body when one is given. Answers the status, where it sends the
    /// browser if anywhere, and the body as text.
    pub(crate) async fn navigate(
        &mut self,
        method: Method,
        path: &str,
        form: Option<&str>,
    ) -> (StatusCode, Option<String>, String) {
        let url = if path.starts_with("http") {
            path.to_owned()
        } else {
            format!("{}{path}", self.base)
        };
        let mut request = self.client.request(method, url);
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header(COOKIE, cookies.join("; "));
        }
        if let Some(form) = form {
            request = request
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form.to_owned());
        }
        let response: Response = request.send().await.expect("response");
        self.keep_cookies(&response);
        let status = response.status();
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        (status, location, response.text().await.unwrap_or_default())
    }

    pub(crate) async fn send(
        &mut self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header(COOKIE, cookies.join("; "));
        }
        if let Some(token) = &self.csrf_token {
            request = request.header("x-csrf-token", token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response: Response = request.send().await.expect("response");
        for cookie in response.headers().get_all(SET_COOKIE) {
            let cookie = cookie.to_str().expect("ascii");
            let (name, value) = cookie
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .expect("name=value");
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let status = response.status();
        let body: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
        if let Some(token) = body["csrf_token"].as_str() {
            self.csrf_token = Some(token.to_owned());
        }
        (status, body)
    }

    pub(crate) async fn sign_in(
        &mut self,
        tenant: &str,
        identifier: &str,
        password: &str,
    ) -> (StatusCode, serde_json::Value) {
        let base = format!("/tenants/{tenant}/interaction/sign-in");
        self.send(Method::POST, &base, None).await;
        self.send(
            Method::POST,
            &format!("{base}/steps/identifier"),
            Some(serde_json::json!({ "identifier": identifier })),
        )
        .await;
        self.send(
            Method::POST,
            &format!("{base}/steps/password"),
            Some(serde_json::json!({ "password": password })),
        )
        .await
    }
}

/// The bytes of a secret written in base32 without padding (RFC 4648).
pub(crate) fn base32(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bytes, mut buffer, mut bits) = (Vec::new(), 0_u32, 0_u32);
    for character in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|&c| c == character)
            .expect("base32");
        buffer = (buffer << 5) | u32::try_from(value).expect("small");
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((buffer >> bits) & 0xff).expect("a byte"));
        }
    }
    bytes
}

/// What the client's own web server answers at a path.
#[derive(Clone)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
    pub(crate) delay: std::time::Duration,
}

impl Answer {
    pub(crate) fn content(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: vec![(
                "content-type".to_owned(),
                "application/oauth-authz-req+jwt".to_owned(),
            )],
            body: body.into(),
            delay: std::time::Duration::ZERO,
        }
    }
}

type Answers = Arc<std::sync::Mutex<std::collections::BTreeMap<String, Answer>>>;

/// The client's own web server, where it keeps its request objects: on
/// this machine, so reached through the development exception, as the
/// other tests of fetched addresses are. Every path asked is kept, so that
/// a test can say what was never fetched.
pub(crate) struct ClientWebServer {
    pub(crate) host: String,
    answers: Answers,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
}

impl ClientWebServer {
    pub(crate) fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let host = listener.local_addr().expect("address").to_string();
        let answers: Answers = Arc::default();
        let asked: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let (shared_answers, shared_asked) = (answers.clone(), asked.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answers, asked) = (shared_answers.clone(), shared_asked.clone());
                std::thread::spawn(move || answer(stream, &answers, &asked));
            }
        });
        Self {
            host,
            answers,
            asked,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.host)
    }

    pub(crate) fn serve(&self, path: &str, answer: Answer) {
        self.answers
            .lock()
            .expect("answers")
            .insert(path.to_owned(), answer);
    }

    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("asked").clone()
    }
}

fn answer(
    mut stream: std::net::TcpStream,
    answers: &Answers,
    asked: &std::sync::Mutex<Vec<String>>,
) {
    use std::io::{Read as _, Write as _};
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut received = Vec::new();
    let mut chunk = [0_u8; 4096];
    while !received.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => received.extend_from_slice(&chunk[..read]),
        }
    }
    let head = String::from_utf8_lossy(&received);
    let path = head
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    asked.lock().expect("asked").push(path.clone());
    let found = answers.lock().expect("answers").get(&path).cloned();
    let answer = found.unwrap_or(Answer {
        status: 404,
        headers: Vec::new(),
        body: Vec::new(),
        delay: std::time::Duration::ZERO,
    });
    std::thread::sleep(answer.delay);
    let mut written = format!(
        "HTTP/1.1 {} Answer\r\ncontent-length: {}\r\nconnection: close\r\n",
        answer.status,
        answer.body.len()
    );
    for (name, value) in &answer.headers {
        written.push_str(&format!("{name}: {value}\r\n"));
    }
    written.push_str("\r\n");
    let _ = stream.write_all(written.as_bytes());
    let _ = stream.write_all(&answer.body);
}

/// A key a client holds and proves with DPoP (RFC 9449): a real P-256 key,
/// whose proofs the server checks as it checks any.
pub(crate) struct DpopKey {
    pair: aws_lc_rs::signature::EcdsaKeyPair,
    jwk: serde_json::Value,
}

impl DpopKey {
    /// A new key.
    pub(crate) fn generate() -> Self {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
        use base64::Engine as _;
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
        let public = pair.public_key().as_ref().to_vec();
        let (x, y) = public[1..].split_at(32);
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": encode(x), "y": encode(y),
        });
        Self { pair, jwk }
    }

    /// Its thumbprint (RFC 7638), as `jkt` and `dpop_jkt` write it.
    pub(crate) fn thumbprint(&self) -> String {
        use aws_lc_rs::digest::{SHA256, digest};
        use base64::Engine as _;
        let required = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.jwk["x"].as_str().expect("x"),
            self.jwk["y"].as_str().expect("y"),
        );
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(digest(&SHA256, required.as_bytes()).as_ref())
    }

    /// A fresh proof for `method` at `address`, and for `access_token`
    /// when one is given.
    pub(crate) fn proof(&self, method: &str, address: &str, access_token: Option<&str>) -> String {
        self.proof_with_nonce(method, address, access_token, None)
    }

    /// The same, carrying `nonce` when one is given.
    pub(crate) fn proof_with_nonce(
        &self,
        method: &str,
        address: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        use aws_lc_rs::digest::{SHA256, digest};
        use base64::Engine as _;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let mut jti = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut jti).expect("random");
        let mut claims = serde_json::json!({
            "htm": method,
            "htu": address,
            "iat": now,
            "jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(jti),
        });
        if let Some(token) = access_token {
            claims["ath"] = serde_json::json!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(digest(&SHA256, token.as_bytes()).as_ref())
            );
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::json!(nonce);
        }
        self.signed(
            &serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk }),
            &claims,
        )
    }

    /// `header` and `claims` signed with the key, whatever they say.
    pub(crate) fn signed(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        use base64::Engine as _;
        let encode = |value: &serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(value).expect("JSON"))
        };
        let input = format!("{}.{}", encode(header), encode(claims));
        let signature = self
            .pair
            .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
            .expect("signed");
        format!(
            "{input}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.as_ref())
        )
    }

    /// The key as a JSON Web Key.
    pub(crate) const fn jwk(&self) -> &serde_json::Value {
        &self.jwk
    }
}

/// `token`, an `id_token_hint`, encrypted by `josekit` to the key of `alg`
/// `algorithm` that the tenant `slug` publishes, as a client whose ID
/// tokens come encrypted sends it back: `A128CBC-HS256`, `cty` `JWT`.
pub(crate) async fn encrypted_to_tenant(
    server: &Server,
    slug: &str,
    algorithm: &str,
    token: &str,
) -> String {
    use josekit::jwe::{self, JweHeader};
    use josekit::jwk::Jwk;
    let set: serde_json::Value =
        reqwest::get(format!("{}/tenants/{slug}/oauth2/jwks", server.base))
            .await
            .expect("key set")
            .json()
            .await
            .expect("JSON");
    let key = set["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .find(|key| key["use"] == "enc" && key["alg"] == algorithm)
        .expect("a key of the algorithm");
    let serde_json::Value::Object(map) = key.clone() else {
        panic!("a key is an object")
    };
    let key = Jwk::from_map(map).expect("josekit reads it");
    let mut header = JweHeader::new();
    header.set_content_encryption("A128CBC-HS256");
    header.set_content_type("JWT");
    header.set_key_id(key.key_id().expect("a kid"));
    let encrypter: Box<dyn jwe::JweEncrypter> = match algorithm {
        "RSA-OAEP-256" => Box::new(jwe::RSA_OAEP_256.encrypter_from_jwk(&key).expect("key")),
        "ECDH-ES" => Box::new(jwe::ECDH_ES.encrypter_from_jwk(&key).expect("key")),
        other => panic!("not a tenant's algorithm: {other}"),
    };
    jwe::serialize_compact(token.as_bytes(), &header, encrypter.as_ref()).expect("encrypted")
}

/// `compact` with a byte of its ciphertext changed.
pub(crate) fn tampered(compact: &str) -> String {
    let mut parts: Vec<String> = compact.split('.').map(str::to_owned).collect();
    // The first character carries six bits of the first byte, never
    // padding.
    let ciphertext = &mut parts[3];
    let first = ciphertext.remove(0);
    ciphertext.insert(0, if first == 'A' { 'B' } else { 'A' });
    parts.join(".")
}

/// Seed an active pre-upgrade credential without using the retired HTTP routes.
pub(crate) async fn legacy_key(
    database: &TestDatabase,
    tenant: &hodor_kernel::TenantContext,
    account: &str,
    scope: &str,
    application: Option<&str>,
) -> (String, String) {
    let keys = hodor_credential::api::ApiKeyService::new(
        std::sync::Arc::new(database.app().clone()),
        std::sync::Arc::new(hodor_adapters_postgres::PgApiKeyStore),
        std::sync::Arc::new(hodor_adapters_crypto::Sha256Digest),
        std::sync::Arc::new(hodor_adapters_crypto::OsRandom),
        std::sync::Arc::new(hodor_kernel::SystemClock),
    );
    let (record, secret) = keys
        .create(
            tenant,
            account.parse().expect("account ID"),
            hodor_credential::api::ApiKeySettings {
                name: "Reports".to_owned(),
                scopes: vec![scope.to_owned()],
                application: application.map(|id| id.parse().expect("application id")),
            },
            time::Duration::days(1),
            hodor_kernel::Caller::system(),
        )
        .await
        .expect("issue administration token");
    let key = secret.expose().to_owned();
    let key_id = record.id().to_string();
    (key_id, key)
}
