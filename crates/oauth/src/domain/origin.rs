//! The origins a program running in a browser calls the token endpoint,
//! the revocation endpoint and UserInfo from: a client's `allowed_origins`.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Allowed origins"
//! and "Calls from a browser on another origin", and Decision 0106.

use crate::domain::client::{MAX_REDIRECT_URI_LENGTH, is_port};
use hodor_kernel::DomainError;

/// The most origins a client lists.
pub const MAX_ALLOWED_ORIGINS: usize = 10;

/// The longest origin, as given.
pub const MAX_ALLOWED_ORIGIN_LENGTH: usize = MAX_REDIRECT_URI_LENGTH;

pub(crate) fn origin_invalid(reason: impl Into<String>) -> DomainError {
    DomainError::invalid(
        "oauth.client_allowed_origin_invalid",
        "an allowed origin is `https://` and a host with a port or without one, or plain HTTP to \
         127.0.0.1 or [::1], with nothing after it; a client lists at most 10",
    )
    .with_detail(reason)
}

/// Whether `host` is a name of letters, digits, hyphens and dots, with no
/// empty label.
fn is_name(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Whether `host` is an address in brackets, such as `[::1]` or
/// `[2001:db8::1]`.
fn is_bracketed_address(host: &str) -> bool {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|inside| {
            inside.contains(':')
                && inside
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        })
}

/// Reads one allowed origin and writes it as a browser does: the scheme
/// and the host in lower case, the port only when it is not the scheme's
/// own.
///
/// # Errors
///
/// Returns `oauth.client_allowed_origin_invalid`, whose detail says which
/// rule the origin broke. The detail never repeats the origin.
pub fn read_allowed_origin(value: &str) -> Result<String, DomainError> {
    if value.is_empty() || value.len() > MAX_ALLOWED_ORIGIN_LENGTH {
        return Err(origin_invalid("the origin is empty or too long"));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(origin_invalid(
            "the origin has a space or a character outside ASCII",
        ));
    }
    if value.contains('*') {
        return Err(origin_invalid("an origin is never a pattern"));
    }
    let lowered = value.to_ascii_lowercase();
    let (scheme, authority, default_port) = if let Some(rest) = lowered.strip_prefix("https://") {
        ("https", rest, 443)
    } else if let Some(rest) = lowered.strip_prefix("http://") {
        ("http", rest, 80)
    } else {
        return Err(origin_invalid("the scheme is neither HTTPS nor HTTP"));
    };
    if authority.contains(['/', '?', '#', '\\']) {
        return Err(origin_invalid(
            "an origin has no path, not even `/`, no query and no fragment",
        ));
    }
    if authority.contains('@') {
        return Err(origin_invalid("an origin has no name and password"));
    }
    let (host, port) = if authority.starts_with('[') {
        match authority.split_once(']') {
            Some((inside, "")) => (format!("{inside}]"), None),
            Some((inside, after)) => match after.strip_prefix(':') {
                Some(port) => (format!("{inside}]"), Some(port)),
                None => return Err(origin_invalid("the host is neither a name nor an address")),
            },
            None => return Err(origin_invalid("the host is neither a name nor an address")),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (authority.to_owned(), None),
        }
    };
    if !is_name(&host) && !is_bracketed_address(&host) {
        return Err(origin_invalid("the host is neither a name nor an address"));
    }
    let port = match port {
        None => None,
        Some(port) if is_port(port) => Some(
            port.parse::<u16>()
                .map_err(|_| origin_invalid("the port is not a port"))?,
        ),
        Some(_) => return Err(origin_invalid("the port is not a port")),
    };
    if scheme == "http" && host != "127.0.0.1" && host != "[::1]" {
        return Err(origin_invalid("plain HTTP goes only to 127.0.0.1 or [::1]"));
    }
    Ok(match port {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    })
}

/// Reads a client's allowed origins: each as [`read_allowed_origin`]
/// writes it, the repeats removed, the first of each kept in its place.
///
/// # Errors
///
/// Returns `oauth.client_allowed_origin_invalid` for an origin that breaks
/// a rule, or for more than [`MAX_ALLOWED_ORIGINS`] of them.
pub(crate) fn read_allowed_origins(values: Vec<String>) -> Result<Vec<String>, DomainError> {
    let mut kept: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let origin = read_allowed_origin(&value)?;
        if !kept.contains(&origin) {
            kept.push(origin);
        }
    }
    if kept.len() > MAX_ALLOWED_ORIGINS {
        return Err(origin_invalid("a client lists at most 10 origins"));
    }
    Ok(kept)
}

#[cfg(test)]
mod tests;
