//! Access tokens presented with `Authorization: Bearer` (RFC 6750) or
//! `Authorization: DPoP` (RFC 9449), DPoP proofs, and the refusals the
//! resource servers of Hodor answer with.

use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use hodor_oauth::api::{BearerRefusal, DPOP_HEADER, MAX_PROOF_BYTES, PROOF_ALGORITHMS};

/// How a token came in the `Authorization` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// `Bearer`: whoever holds the token may use it.
    Bearer,
    /// `DPoP`: the token is bound to a key, and a proof of it came.
    Dpop,
}

/// The token of `Authorization: Bearer` or `Authorization: DPoP`, with its
/// scheme, or nothing. A header with another scheme carries no token.
pub(crate) fn presented(headers: &HeaderMap) -> Result<Option<(Scheme, &str)>, ()> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    let (scheme, token) = value.trim().split_once(' ').ok_or(())?;
    let scheme = if scheme.eq_ignore_ascii_case("bearer") {
        Scheme::Bearer
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Scheme::Dpop
    } else {
        return Err(());
    };
    let token = token.trim();
    if token.is_empty() {
        return Err(());
    }
    Ok(Some((scheme, token)))
}

/// The DPoP proof of the request's `DPoP` header, or nothing. Two headers,
/// a header that is not text or one larger than a proof may be is refused.
pub(crate) fn dpop_proof(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(DPOP_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || value.len() > MAX_PROOF_BYTES {
        return Err(());
    }
    let proof = value.to_str().map_err(|_| ())?.trim();
    if proof.is_empty() {
        return Err(());
    }
    Ok(Some(proof))
}

/// The token of `Authorization: Bearer`, or nothing. A header with another
/// scheme carries no bearer token: where no proof is read yet, a token
/// presented as `DPoP` is refused as a header that is not a bearer token.
pub(crate) fn bearer(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    match presented(headers)? {
        None => Ok(None),
        Some((Scheme::Bearer, token)) => Ok(Some(token)),
        Some((Scheme::Dpop, _)) => Err(()),
    }
}

/// The response, never to be kept by a cache.
pub(crate) fn not_cached(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The answer to a refused token: `401` with the challenge, or `403` when
/// the token lacks `scope`. `surface` names the resource server in the log.
pub(crate) fn refused(refusal: BearerRefusal, scope: &str, surface: &str) -> Response {
    let (status, challenge) = challenge(refusal, scope, surface);
    answered(status, &challenge)
}

/// The same, for a request that presented its token with the `DPoP`
/// scheme: the challenge is `DPoP`, naming the algorithms of a proof.
pub(crate) fn refused_dpop(refusal: BearerRefusal, scope: &str, surface: &str) -> Response {
    let (status, challenge) = dpop_challenge(refusal, scope, surface);
    answered(status, &challenge)
}

fn answered(status: StatusCode, challenge: &str) -> Response {
    let mut response = status.into_response();
    if let Ok(value) = HeaderValue::from_str(challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    not_cached(response)
}

/// The status and the `WWW-Authenticate` challenge of a refused token,
/// for a surface that writes its own body. `surface` names the resource
/// server in the log.
pub(crate) fn challenge(
    refusal: BearerRefusal,
    scope: &str,
    surface: &str,
) -> (StatusCode, String) {
    match refusal {
        BearerRefusal::Missing => (StatusCode::UNAUTHORIZED, "Bearer".to_owned()),
        BearerRefusal::InvalidToken(reason) => {
            tracing::info!(reason, surface, "a bearer token was refused");
            (
                StatusCode::UNAUTHORIZED,
                "Bearer error=\"invalid_token\"".to_owned(),
            )
        }
        BearerRefusal::InsufficientScope => (
            StatusCode::FORBIDDEN,
            format!("Bearer error=\"insufficient_scope\", scope=\"{scope}\""),
        ),
        // Only a token presented as DPoP has a proof to refuse.
        BearerRefusal::InvalidDpopProof(_) => dpop_challenge(refusal, scope, surface),
    }
}

/// The status and the `DPoP` challenge of a refused token presented with
/// the `DPoP` scheme (RFC 9449, section 7.1).
pub(crate) fn dpop_challenge(
    refusal: BearerRefusal,
    scope: &str,
    surface: &str,
) -> (StatusCode, String) {
    let algorithms = format!("algs=\"{}\"", PROOF_ALGORITHMS.join(" "));
    match refusal {
        BearerRefusal::Missing => (StatusCode::UNAUTHORIZED, format!("DPoP {algorithms}")),
        BearerRefusal::InvalidToken(reason) => {
            tracing::info!(reason, surface, "a DPoP-bound token was refused");
            (
                StatusCode::UNAUTHORIZED,
                format!("DPoP error=\"invalid_token\", {algorithms}"),
            )
        }
        BearerRefusal::InvalidDpopProof(reason) => {
            tracing::info!(reason, surface, "a DPoP proof was refused");
            (
                StatusCode::UNAUTHORIZED,
                format!("DPoP error=\"invalid_dpop_proof\", {algorithms}"),
            )
        }
        BearerRefusal::InsufficientScope => (
            StatusCode::FORBIDDEN,
            format!("DPoP error=\"insufficient_scope\", scope=\"{scope}\", {algorithms}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(value).expect("header"),
        );
        headers
    }

    #[test]
    fn a_bearer_token_is_read_from_its_header_only() {
        assert_eq!(bearer(&HeaderMap::new()), Ok(None));
        assert_eq!(bearer(&with("Bearer abc.def.ghi")), Ok(Some("abc.def.ghi")));
        assert_eq!(bearer(&with("bearer abc")), Ok(Some("abc")));
        assert_eq!(bearer(&with("Basic abc")), Err(()));
        assert_eq!(bearer(&with("Bearer ")), Err(()));
        assert_eq!(bearer(&with("Bearer")), Err(()));
        assert_eq!(bearer(&with("DPoP abc")), Err(()));
    }

    #[test]
    fn a_dpop_token_and_its_proof_are_read_from_their_headers() {
        assert_eq!(
            presented(&with("DPoP abc.def.ghi")),
            Ok(Some((Scheme::Dpop, "abc.def.ghi")))
        );
        assert_eq!(
            presented(&with("dpop abc")),
            Ok(Some((Scheme::Dpop, "abc")))
        );
        assert_eq!(
            presented(&with("Bearer abc")),
            Ok(Some((Scheme::Bearer, "abc")))
        );
        assert_eq!(presented(&with("DPoP ")), Err(()));

        let mut headers = HeaderMap::new();
        assert_eq!(dpop_proof(&headers), Ok(None));
        headers.insert(DPOP_HEADER, HeaderValue::from_static("a.b.c"));
        assert_eq!(dpop_proof(&headers), Ok(Some("a.b.c")));
        headers.append(DPOP_HEADER, HeaderValue::from_static("d.e.f"));
        assert_eq!(dpop_proof(&headers), Err(()), "two proofs");
        let mut large = HeaderMap::new();
        large.insert(
            DPOP_HEADER,
            HeaderValue::from_str(&"a".repeat(MAX_PROOF_BYTES + 1)).expect("header"),
        );
        assert_eq!(dpop_proof(&large), Err(()), "too large");
    }

    #[test]
    fn a_dpop_challenge_names_the_algorithms() {
        let response = refused_dpop(
            BearerRefusal::InvalidDpopProof("replayed"),
            "openid",
            "test",
        );
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 PS256 RS256\""
        );
        let response = refused_dpop(BearerRefusal::InvalidToken("bound"), "openid", "test");
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "DPoP error=\"invalid_token\", algs=\"ES256 PS256 RS256\""
        );
    }

    #[test]
    fn a_missing_scope_is_named_in_the_challenge() {
        let response = refused(BearerRefusal::InsufficientScope, "authz:evaluate", "test");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "Bearer error=\"insufficient_scope\", scope=\"authz:evaluate\""
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
