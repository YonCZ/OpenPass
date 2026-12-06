use openpass_core::login_url::normalize_https_url;

#[test]
fn https_normalization_is_exact_and_rejects_ambiguity() {
    assert_eq!(
        normalize_https_url("https://Example.COM:443/some/path?query=yes#fragment").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        normalize_https_url("https://example.com:444/login").unwrap(),
        "https://example.com:444"
    );
    for invalid in [
        "http://example.com",
        "https://user@example.com",
        "https://user:password@example.com",
        "https://example.com.",
        "https://exa\u{308}mple.com",
        "https://%65xample.com",
        "https:///missing-host",
        "not a URL",
        "",
    ] {
        assert!(normalize_https_url(invalid).is_err(), "accepted {invalid}");
    }
}
