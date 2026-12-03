use super::*;

fn refused(value: &str) -> String {
    let error = read_allowed_origin(value).expect_err(value);
    assert_eq!(
        error.code(),
        "oauth.client_allowed_origin_invalid",
        "{value}"
    );
    error.detail().unwrap_or_default().to_owned()
}

#[test]
fn an_origin_is_kept_as_a_browser_writes_it() {
    for (given, kept) in [
        ("https://app.example.com", "https://app.example.com"),
        ("HTTPS://App.Example.COM", "https://app.example.com"),
        ("https://app.example.com:443", "https://app.example.com"),
        (
            "https://app.example.com:8443",
            "https://app.example.com:8443",
        ),
        ("http://127.0.0.1", "http://127.0.0.1"),
        ("http://127.0.0.1:80", "http://127.0.0.1"),
        ("http://127.0.0.1:5173", "http://127.0.0.1:5173"),
        ("http://[::1]:5173", "http://[::1]:5173"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]"),
        (
            "https://xn--bcher-kva.example",
            "https://xn--bcher-kva.example",
        ),
    ] {
        assert_eq!(read_allowed_origin(given).as_deref(), Ok(kept), "{given}");
    }
}

#[test]
fn a_wildcard_is_refused() {
    for value in [
        "*",
        "https://*.example.com",
        "https://app.example.com:*",
        "https://*",
    ] {
        assert_eq!(refused(value), "an origin is never a pattern", "{value}");
    }
}

#[test]
fn an_origin_with_a_path_a_query_or_a_fragment_is_refused() {
    for value in [
        "https://app.example.com/",
        "https://app.example.com/callback",
        "https://app.example.com?x=1",
        "https://app.example.com#top",
        "https://app.example.com:8443/",
        "https://app.example.com\\path",
    ] {
        assert_eq!(
            refused(value),
            "an origin has no path, not even `/`, no query and no fragment",
            "{value}"
        );
    }
}

#[test]
fn plain_http_goes_only_to_a_loopback_address() {
    for value in [
        "http://localhost",
        "http://localhost:5173",
        "http://app.example.com",
        "http://10.0.0.1",
    ] {
        assert_eq!(
            refused(value),
            "plain HTTP goes only to 127.0.0.1 or [::1]",
            "{value}"
        );
    }
}

#[test]
fn every_other_shape_is_refused() {
    for value in [
        "",
        "app.example.com",
        "ftp://app.example.com",
        "null",
        "com.example.app:",
        "https://",
        "https://user:secret@app.example.com",
        "https://app..example.com",
        "https://app_example.com",
        "https://app.example.com:0",
        "https://app.example.com:65536",
        "https://app.example.com:",
        "https://[::1",
        "https://[::1]x",
        "https://[]",
        "https://app example.com",
        "https://bücher.example",
    ] {
        refused(value);
    }
    assert_eq!(
        refused(&format!("https://{}.example.com", "a".repeat(2000))),
        "the origin is empty or too long"
    );
}

#[test]
fn a_refusal_never_repeats_the_origin() {
    let error = read_allowed_origin("https://secret-host.example.com/path").expect_err("a path");
    assert!(!error.to_string().contains("secret-host"));
    assert!(!error.detail().unwrap_or_default().contains("secret-host"));
}

#[test]
fn repeats_are_removed_once_written_as_a_browser_writes_them() {
    assert_eq!(
        read_allowed_origins(vec![
            "https://b.example.com".to_owned(),
            "https://a.example.com".to_owned(),
            "HTTPS://B.example.com:443".to_owned(),
        ]),
        Ok(vec![
            "https://b.example.com".to_owned(),
            "https://a.example.com".to_owned(),
        ])
    );
    assert_eq!(read_allowed_origins(Vec::new()), Ok(Vec::new()));
}

#[test]
fn a_client_lists_at_most_ten_origins() {
    let ten: Vec<String> = (0..10)
        .map(|n| format!("https://app{n}.example.com"))
        .collect();
    assert_eq!(
        read_allowed_origins(ten.clone()).map(|kept| kept.len()),
        Ok(10)
    );
    let mut eleven = ten;
    eleven.push("https://app10.example.com".to_owned());
    let error = read_allowed_origins(eleven).expect_err("eleven");
    assert_eq!(error.code(), "oauth.client_allowed_origin_invalid");
    assert_eq!(error.detail(), Some("a client lists at most 10 origins"));
}
