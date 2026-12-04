//! Where a new password is looked up: a list of passwords found in
//! breaches, read by a range of the SHA-1 of the password from a service,
//! or from a list file the operator gives.
//!
//! Specified in `docs/architecture/contexts/credential.md`, "Passwords
//! found in breach lists", and Decision 0107. Nothing here logs the
//! password, its hash, the five characters sent, or the address asked,
//! whose path holds them.

use async_trait::async_trait;
use aws_lc_rs::digest;
use hodor_credential::api::BreachedPasswords;
use hodor_kernel::{DomainError, ErrorKind, HttpClient, HttpMethod, HttpRequest, Secret};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The range service of Pwned Passwords, which the range is added to.
pub const DEFAULT_RANGE_ADDRESS: &str = "https://api.pwnedpasswords.com/range/";

/// How long the range service has to answer.
pub const RANGE_TIME_LIMIT: Duration = Duration::from_secs(3);

/// How many characters of the hash leave the installation.
pub const RANGE_LENGTH: usize = 5;

/// Characters of a SHA-1 written in hexadecimal.
const HASH_LENGTH: usize = 40;

/// Below this many bytes, a list file is read line by line instead of by
/// halves.
const SCANNED: u64 = 8 * 1024;

fn unreachable() -> DomainError {
    DomainError::new(
        ErrorKind::Unavailable,
        "credential.breach_list_unreachable",
        "the list of breached passwords could not be read",
    )
}

/// The SHA-1 of the password's UTF-8 bytes, in upper-case hexadecimal.
fn hash_of(password: &Secret<String>) -> Secret<String> {
    let hash = digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        password.expose().as_bytes(),
    );
    let mut written = String::with_capacity(HASH_LENGTH);
    for byte in hash.as_ref() {
        let _ = write!(written, "{byte:02X}");
    }
    Secret::from(written)
}

/// The part of a line of a list before `:COUNT`, if it has the shape of a
/// hash or of the rest of one, `length` characters of hexadecimal.
fn key_of(line: &str, length: usize) -> Option<&str> {
    let key = line.split_once(':').map_or(line, |(key, _)| key).trim_end();
    (key.len() == length && key.bytes().all(|b| b.is_ascii_hexdigit())).then_some(key)
}

/// The count after `:`, absent when the line has none.
fn count_of(line: &str) -> Option<u64> {
    line.split_once(':')
        .and_then(|(_, count)| count.trim().parse().ok())
}

/// Looks a password up by a range of its hash at a service that answers
/// as Pwned Passwords does, through the guarded outbound client.
pub struct BreachedPasswordRange {
    client: Arc<dyn HttpClient>,
    address: String,
}

impl BreachedPasswordRange {
    /// A lookup at `address`, which the first five characters of the hash
    /// are added to, such as [`DEFAULT_RANGE_ADDRESS`].
    #[must_use]
    pub fn new(client: Arc<dyn HttpClient>, address: impl Into<String>) -> Self {
        Self {
            client,
            address: address.into(),
        }
    }

    /// The request for the range of `hash`: the address and five
    /// characters, padding asked for, nothing else.
    fn request(&self, hash: &str) -> HttpRequest {
        HttpRequest {
            method: HttpMethod::Get,
            url: format!("{}{}", self.address, &hash[..RANGE_LENGTH]),
            headers: vec![
                ("Add-Padding".to_owned(), "true".to_owned()),
                ("User-Agent".to_owned(), "hodor".to_owned()),
            ],
            body: None,
            time_limit: Some(RANGE_TIME_LIMIT),
        }
    }
}

impl std::fmt::Debug for BreachedPasswordRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachedPasswordRange")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl BreachedPasswords for BreachedPasswordRange {
    async fn contains(&self, password: &Secret<String>) -> Result<bool, DomainError> {
        let hash = hash_of(password);
        let suffix = &hash.expose()[RANGE_LENGTH..];
        let answer = self
            .client
            .send(self.request(hash.expose()))
            .await
            .map_err(|error| {
                tracing::warn!(
                    source = "range",
                    code = error.code(),
                    "the list of breached passwords could not be read"
                );
                unreachable()
            })?;
        if !answer.is_success() {
            tracing::warn!(
                source = "range",
                status = answer.status,
                "the list of breached passwords could not be read"
            );
            return Err(unreachable());
        }
        let Ok(body) = std::str::from_utf8(&answer.body) else {
            tracing::warn!(
                source = "range",
                "the list of breached passwords answered something else"
            );
            return Err(unreachable());
        };
        Ok(body.lines().any(|line| {
            key_of(line, HASH_LENGTH - RANGE_LENGTH)
                .is_some_and(|key| key.eq_ignore_ascii_case(suffix))
                // A count of zero is padding.
                && count_of(line) != Some(0)
        }))
    }
}

/// Looks a password up in a list file: one hash a line, in upper-case
/// hexadecimal, followed or not by `:COUNT`, in ascending order. The file
/// is searched by halves and never loaded.
#[derive(Debug, Clone)]
pub struct BreachedPasswordFile {
    path: PathBuf,
}

impl BreachedPasswordFile {
    /// The list at `path`, once its first line was read and has the shape
    /// of a line of the list.
    ///
    /// # Errors
    ///
    /// Returns `credential.breach_list_unreadable` (`Invalid`) when the file
    /// cannot be opened or read, or its first line is not a hash.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, DomainError> {
        let path = path.into();
        let unreadable = |detail: &str| {
            DomainError::invalid(
                "credential.breach_list_unreadable",
                format!("the list of breached passwords {detail}"),
            )
        };
        let file = File::open(&path).map_err(|_| unreadable("cannot be opened"))?;
        let mut first = String::new();
        BufReader::new(file)
            .read_line(&mut first)
            .map_err(|_| unreadable("cannot be read"))?;
        if key_of(first.trim_end(), HASH_LENGTH).is_none() {
            return Err(unreadable(
                "does not start with a SHA-1 in hexadecimal, followed or not by `:COUNT`",
            ));
        }
        Ok(Self { path })
    }
}

/// Reads the line that starts at the reader's position, without its end.
fn line_at(reader: &mut BufReader<File>, line: &mut String) -> std::io::Result<usize> {
    line.clear();
    let read = reader.read_line(line)?;
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(read)
}

/// Whether the sorted list at `path` holds `hash`.
fn search(path: &Path, hash: &str) -> std::io::Result<bool> {
    let file = File::open(path)?;
    let length = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    // The line of `hash`, if there is one, starts in `low..high`, and
    // `low` is where a line starts.
    let (mut low, mut high) = (0_u64, length);
    while high - low > SCANNED {
        let middle = low + (high - low) / 2;
        reader.seek(SeekFrom::Start(middle))?;
        // The rest of the line `middle` falls in.
        let skipped = line_at(&mut reader, &mut line)? as u64;
        let start = middle + skipped;
        if start >= high {
            high = middle + 1;
            continue;
        }
        let read = line_at(&mut reader, &mut line)? as u64;
        let Some(key) = key_of(&line, HASH_LENGTH) else {
            return Err(std::io::Error::other("a line of another shape"));
        };
        match key.to_ascii_uppercase().as_str().cmp(hash) {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => low = start + read,
            std::cmp::Ordering::Greater => high = start,
        }
    }
    reader.seek(SeekFrom::Start(low))?;
    let mut position = low;
    while position < high {
        let read = line_at(&mut reader, &mut line)?;
        if read == 0 {
            break;
        }
        position += read as u64;
        if key_of(&line, HASH_LENGTH).is_some_and(|key| key.eq_ignore_ascii_case(hash)) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[async_trait]
impl BreachedPasswords for BreachedPasswordFile {
    async fn contains(&self, password: &Secret<String>) -> Result<bool, DomainError> {
        let hash = hash_of(password);
        let path = self.path.clone();
        let found = tokio::task::spawn_blocking(move || search(&path, hash.expose()))
            .await
            .map_err(|_| unreachable())?;
        found.map_err(|error| {
            tracing::warn!(source = "file", kind = %error.kind(), "the list of breached passwords could not be read");
            unreachable()
        })
    }
}

#[cfg(test)]
mod tests;
