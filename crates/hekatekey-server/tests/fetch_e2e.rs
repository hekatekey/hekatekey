//! The SSRF-safe fetcher against a real local HTTPS server: special-use
//! destinations refused (by IP literal and by name), https only, no
//! redirects followed, size and time bounds, and the certificate checked
//! against the host name (subjectAltName DNS-ID, never the Common Name).
//! Needs no database.

use hekatekey_server::testing;

use std::sync::Arc;
use std::time::Duration;

use hekatekey_server::clients::fetch::{get_json, FetchError, FetchLimits, Fetcher, SafeFetcher};
use serde_json::json;
use testing::tls::{Route, TestHttps};

fn limits() -> FetchLimits {
    FetchLimits {
        max_bytes: 5 * 1024,
        timeout: Duration::from_secs(5),
    }
}

// req: cimd-8.6-a, cimd-8.6-c
#[tokio::test]
async fn the_production_fetcher_never_reaches_special_use_addresses() {
    let server = TestHttps::start().await;
    server.set("/doc", Route::json(&json!({"ok": true})));
    // The test fetcher (loopback allowed) reaches it...
    assert!(server
        .fetcher()
        .get(&server.url("/doc"), limits())
        .await
        .is_ok());
    // ...the production one never does, by name or by address literal.
    let production = SafeFetcher::new(Arc::default());
    for url in [
        server.url("/doc"),
        format!("https://127.0.0.1:{}/doc", server.port),
        format!("https://[::1]:{}/doc", server.port),
        "https://169.254.169.254/latest/meta-data/".to_string(),
        "https://10.0.0.1/x".to_string(),
        "https://[fd00::1]/x".to_string(),
        "https://[::ffff:127.0.0.1]/x".to_string(),
    ] {
        assert_eq!(
            production.get(&url, limits()).await.unwrap_err(),
            FetchError::ForbiddenAddress,
            "{url}"
        );
    }
    assert_eq!(server.hits("/doc"), 1);
}

// req: cimd-8.6-e
#[tokio::test]
async fn only_https_urls_are_fetched() {
    let fetcher = SafeFetcher::new(Arc::default());
    for url in [
        "http://example.com/x",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://example.com/x",
        "https://user:pw@example.com/x",
        "not a url",
    ] {
        assert_eq!(
            fetcher.get(url, limits()).await.unwrap_err(),
            FetchError::NotHttps,
            "{url}"
        );
    }
}

// req: cimd-5-e, cimd-5-d
#[tokio::test]
async fn redirects_are_not_followed_and_non_200_is_an_error() {
    let server = TestHttps::start().await;
    server.set(
        "/moved",
        Route::json(&json!({}))
            .status(302)
            .with_header("location", &server.url("/target")),
    );
    server.set("/target", Route::json(&json!({"ok": true})));
    let fetcher = server.fetcher();
    let response = fetcher.get(&server.url("/moved"), limits()).await.unwrap();
    assert_eq!(response.status, 302);
    assert_eq!(server.hits("/target"), 0, "the redirect was not followed");
    assert_eq!(
        get_json(fetcher.as_ref(), &server.url("/moved"), limits())
            .await
            .unwrap_err(),
        FetchError::Status(302)
    );
    assert_eq!(
        get_json(fetcher.as_ref(), &server.url("/missing"), limits())
            .await
            .unwrap_err(),
        FetchError::Status(404)
    );
}

// req: cimd-8.7-a
#[tokio::test]
async fn responses_are_size_and_time_bounded() {
    let server = TestHttps::start().await;
    server.set("/big", Route::json(&json!({"pad": "x".repeat(10 * 1024)})));
    let mut slow = Route::json(&json!({}));
    slow.delay = Duration::from_secs(3);
    server.set("/slow", slow);
    let fetcher = server.fetcher();
    assert_eq!(
        fetcher
            .get(&server.url("/big"), limits())
            .await
            .unwrap_err(),
        FetchError::TooLarge
    );
    assert_eq!(
        fetcher
            .get(
                &server.url("/slow"),
                FetchLimits {
                    max_bytes: 1024,
                    timeout: Duration::from_millis(300)
                }
            )
            .await
            .unwrap_err(),
        FetchError::Timeout
    );
}

#[tokio::test]
async fn only_json_is_accepted_as_a_document() {
    let server = TestHttps::start().await;
    let mut html = Route::json(&json!({}));
    html.headers = vec![("content-type".into(), "text/html".into())];
    server.set("/html", html);
    assert_eq!(
        get_json(server.fetcher().as_ref(), &server.url("/html"), limits())
            .await
            .unwrap_err(),
        FetchError::NotJson
    );
}

// req: fapi2-sp-5.2.1-e
// req: rfc9101-8-b, rfc9101-8-c, rfc9101-8-d, rfc9101-11.1-a, oidc-core-16.17-d, oauth-2.1-1.5-c
#[tokio::test]
async fn the_certificate_must_name_the_host_in_its_subject_alt_name() {
    // Valid for another name only.
    let other = TestHttps::start_for(&["other.example"], false).await;
    other.set("/doc", Route::json(&json!({})));
    assert!(other
        .fetcher()
        .get(&other.url("/doc"), limits())
        .await
        .is_err());
    // `localhost` only in the Common Name: not accepted.
    let cn_only = TestHttps::start_for(&["localhost"], true).await;
    cn_only.set("/doc", Route::json(&json!({})));
    assert!(cn_only
        .fetcher()
        .get(&cn_only.url("/doc"), limits())
        .await
        .is_err());
    // A certificate from a CA the fetcher does not trust.
    let good = TestHttps::start().await;
    good.set("/doc", Route::json(&json!({})));
    let stranger = SafeFetcher::new(testing::tls::outbound(&other.ca_der, &["localhost"]));
    assert!(stranger.get(&good.url("/doc"), limits()).await.is_err());
    assert!(good
        .fetcher()
        .get(&good.url("/doc"), limits())
        .await
        .is_ok());
}
