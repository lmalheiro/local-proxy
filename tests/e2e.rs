//! End-to-end tests: the proxy binary between a client and a local origin
//! (PLAN.md §8).

mod support;

use support::{Origin, Proxy, exchange, get, tls_over};
use tokio::io::AsyncWriteExt;

/// What every response to the browser must say.
fn assert_not_cacheable_by_browser(got: &support::Got) {
    assert_eq!(got.header("cache-control"), "no-store", "{:?}", got.headers);
    assert_eq!(got.header("pragma"), "no-cache");
    assert!(got.headers.get("expires").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn http_miss_then_hit() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.http_url("/max-age");

    let first = get(&client, &url, &[]).await;
    assert_eq!(
        (first.status, first.cache(), first.body.as_str()),
        (200, "miss", "max-age")
    );
    assert_not_cacheable_by_browser(&first);
    let second = get(&client, &url, &[]).await;
    assert_eq!(
        (second.status, second.cache(), second.body.as_str()),
        (200, "hit", "max-age")
    );
    assert_not_cacheable_by_browser(&second);
    assert_eq!(origin.hits("/max-age"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn https_is_intercepted_and_cached() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/max-age");

    let first = get(&client, &url, &[]).await;
    assert_eq!((first.status, first.cache()), (200, "miss"));
    assert_not_cacheable_by_browser(&first);
    let second = get(&client, &url, &[]).await;
    assert_eq!(
        (second.status, second.cache(), second.body.as_str()),
        (200, "hit", "max-age")
    );
    assert_eq!(origin.hits("/max-age"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn http_and_https_are_cached_apart() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    get(&client, &origin.http_url("/max-age"), &[]).await;
    let https = get(&client, &origin.https_url("/max-age"), &[]).await;
    assert_eq!(https.cache(), "miss");
    assert_eq!(origin.hits("/max-age"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn absolute_form_reaches_origin_in_origin_form() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let got = get(&proxy.client(), &origin.http_url("/echo?x=1"), &[]).await;
    assert_eq!(
        got.body,
        format!("GET /echo?x=1 host=localhost:{}", origin.http_port)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_store_is_never_cached() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    for _ in 0..2 {
        let got = get(&client, &origin.https_url("/no-store"), &[]).await;
        assert_not_cacheable_by_browser(&got);
        assert_ne!(got.cache(), "hit");
    }
    assert_eq!(origin.hits("/no-store"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_cache_is_revalidated() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/no-cache");
    assert_eq!(get(&client, &url, &[]).await.cache(), "miss");
    let second = get(&client, &url, &[]).await;
    // Asked the origin again, which answered 304: the body came from the cache.
    assert_eq!(
        (second.status, second.cache(), second.body.as_str()),
        (200, "revalidated", "no-cache")
    );
    assert_eq!(origin.hits("/no-cache"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_revalidates_a_fresh_copy() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/max-age");
    get(&client, &url, &[]).await;
    assert_eq!(get(&client, &url, &[]).await.cache(), "hit");
    for reload in [
        ("cache-control", "max-age=0"),
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
    ] {
        let got = get(&client, &url, &[reload]).await;
        assert_eq!(
            (got.status, got.cache(), got.body.as_str()),
            (200, "revalidated", "max-age"),
            "{reload:?}"
        );
    }
    assert_eq!(origin.hits("/max-age"), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn heuristic_freshness() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/heuristic");
    assert_eq!(get(&client, &url, &[]).await.cache(), "miss");
    assert_eq!(get(&client, &url, &[]).await.cache(), "hit");
    assert_eq!(origin.hits("/heuristic"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn vary_keeps_variants_apart() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/vary");
    let en = [("accept-language", "en")];
    let fr = [("accept-language", "fr")];
    assert_eq!(get(&client, &url, &en).await.body, "en");
    assert_eq!(get(&client, &url, &fr).await.body, "fr");
    let again = get(&client, &url, &en).await;
    assert_eq!((again.cache(), again.body.as_str()), ("hit", "en"));
    let again = get(&client, &url, &fr).await;
    assert_eq!((again.cache(), again.body.as_str()), ("hit", "fr"));
    assert_eq!(origin.hits("/vary"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_mode_skips_private_and_credentials() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    for _ in 0..2 {
        let private = get(&client, &origin.https_url("/private"), &[("cookie", "s=1")]).await;
        assert_eq!(private.body, "s=1");
        let auth = get(
            &client,
            &origin.https_url("/auth"),
            &[("authorization", "Bearer a")],
        )
        .await;
        assert_eq!(auth.body, "Bearer a");
    }
    assert_eq!(origin.hits("/private"), 2);
    assert_eq!(origin.hits("/auth"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cookies_are_delivered_but_never_replayed() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/cookie");
    let first = get(&client, &url, &[]).await;
    assert_eq!(
        (first.cache(), first.header("set-cookie")),
        ("miss", "session=abc; Path=/")
    );
    let second = get(&client, &url, &[]).await;
    assert_eq!((second.cache(), second.body.as_str()), ("hit", "cookie"));
    assert!(second.headers.get("set-cookie").is_none());
    assert_eq!(origin.hits("/cookie"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn private_mode_stores_per_credentials() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &["--private-cache"]).await;
    let client = proxy.client();
    let private = origin.https_url("/private");

    // A private page is reused for the same cookie only.
    assert_eq!(
        get(&client, &private, &[("cookie", "s=alice")])
            .await
            .cache(),
        "miss"
    );
    let again = get(&client, &private, &[("cookie", "s=alice")]).await;
    assert_eq!((again.cache(), again.body.as_str()), ("hit", "s=alice"));
    let other = get(&client, &private, &[("cookie", "s=bob")]).await;
    assert_eq!((other.cache(), other.body.as_str()), ("miss", "s=bob"));
    assert_eq!(origin.hits("/private"), 2);

    // A response to an authenticated request, for the same credentials only.
    let auth = origin.https_url("/auth");
    get(&client, &auth, &[("authorization", "Bearer alice")]).await;
    let again = get(&client, &auth, &[("authorization", "Bearer alice")]).await;
    assert_eq!(
        (again.cache(), again.body.as_str()),
        ("hit", "Bearer alice")
    );
    let other = get(&client, &auth, &[("authorization", "Bearer bob")]).await;
    assert_eq!((other.cache(), other.body.as_str()), ("miss", "Bearer bob"));
    let anonymous = get(&client, &auth, &[]).await;
    assert_eq!((anonymous.cache(), anonymous.body.as_str()), ("miss", ""));
    assert_eq!(origin.hits("/auth"), 3);

    // Set-Cookie is delivered on the miss, never replayed from a hit.
    let cookie = origin.https_url("/cookie");
    let first = get(&client, &cookie, &[]).await;
    assert_eq!(
        (first.cache(), first.header("set-cookie")),
        ("miss", "session=abc; Path=/")
    );
    let second = get(&client, &cookie, &[]).await;
    assert_eq!(second.cache(), "hit");
    assert!(second.headers.get("set-cookie").is_none());
    assert_eq!(origin.hits("/cookie"), 1);

    // no-store still means no-store.
    get(&client, &origin.https_url("/no-store"), &[]).await;
    get(&client, &origin.https_url("/no-store"), &[]).await;
    assert_eq!(origin.hits("/no-store"), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_survives_a_crash() {
    let origin = Origin::start().await;
    let mut proxy = Proxy::start(&origin, &[]).await;
    let url = origin.https_url("/max-age");
    assert_eq!(get(&proxy.client(), &url, &[]).await.cache(), "miss");
    proxy.restart().await;
    let got = get(&proxy.client(), &url, &[]).await;
    assert_eq!((got.cache(), got.body.as_str()), ("hit", "max-age"));
    assert_eq!(origin.hits("/max-age"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn bypassed_hosts_are_tunnelled() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &["--bypass", "localhost"]).await;
    // The client now talks TLS to the origin itself.
    let client = proxy.client_trusting(&[&origin.ca_pem]);
    let got = get(&client, &origin.https_url("/max-age"), &[]).await;
    assert_eq!(got.header("cache-control"), "max-age=60");
    assert!(got.headers.get("x-cache-status").is_none());
    // Plain HTTP to the same host is still cached.
    let http = get(&proxy.client(), &origin.http_url("/max-age"), &[]).await;
    assert_eq!(http.cache(), "miss");
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_pages() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let ca = get(&client, "http://local-proxy/ca.crt", &[]).await;
    assert_eq!(ca.status, 200);
    assert_eq!(ca.body.as_bytes(), proxy.ca_pem());
    let status = get(&client, "http://local-proxy/", &[]).await;
    assert!(status.body.contains("local-proxy"));
    // The proxy's own address is the proxy, not an origin to loop to.
    let own = get(&client, &format!("{}/proxy.pac", proxy.url()), &[]).await;
    assert!(
        own.body
            .contains(&format!("PROXY 127.0.0.1:{}", proxy.port))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn request_must_name_the_tunnel_host() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let mut tcp = proxy.connect().await;
    let connect = format!(
        "CONNECT localhost:{0} HTTP/1.1\r\nHost: localhost:{0}\r\n\r\n",
        origin.https_port
    );
    let reply = exchange(&mut tcp, &connect).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let mut tls = tls_over(tcp, "localhost", &proxy.ca_pem()).await;
    let reply = exchange(
        &mut tls,
        "GET /max-age HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 421"), "{reply}");
    assert_eq!(origin.hits("/max-age"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_after_plain_requests_on_one_connection() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let mut tcp = proxy.connect().await;
    let plain = format!(
        "GET http://localhost:{0}/max-age HTTP/1.1\r\nHost: localhost:{0}\r\n\r\n",
        origin.http_port
    );
    for _ in 0..2 {
        let reply = exchange(&mut tcp, &plain).await;
        assert!(
            reply.starts_with("HTTP/1.1 200") && reply.ends_with("max-age"),
            "{reply}"
        );
    }
    let connect = format!(
        "CONNECT localhost:{0} HTTP/1.1\r\nHost: localhost:{0}\r\n\r\n",
        origin.https_port
    );
    let reply = exchange(&mut tcp, &connect).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let mut tls = tls_over(tcp, "localhost", &proxy.ca_pem()).await;
    let request = format!(
        "GET /max-age HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        origin.https_port
    );
    let reply = exchange(&mut tls, &request).await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.ends_with("max-age"),
        "{reply}"
    );
    tls.shutdown().await.ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_host_is_a_502() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let got = get(&proxy.client(), "http://does-not-exist.invalid/", &[]).await;
    assert_eq!(got.status, 502);
    // The proxy is still up.
    let ok = get(&proxy.client(), &origin.http_url("/max-age"), &[]).await;
    assert_eq!(ok.status, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn post_is_forwarded_and_not_cached() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    for url in [origin.http_url("/echo"), origin.https_url("/echo")] {
        for _ in 0..2 {
            let resp = client.post(&url).body("hello").send().await.unwrap();
            assert_eq!(resp.headers()["cache-control"], "no-store");
            let body = resp.text().await.unwrap();
            assert!(
                body.starts_with("POST /echo ") && body.ends_with(" body=hello"),
                "{body}"
            );
        }
    }
    assert_eq!(origin.hits("/echo"), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn head_is_served_from_the_cache() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    let url = origin.https_url("/max-age");
    let head = client.head(&url).send().await.unwrap();
    assert_eq!(head.status(), 200);
    let got = get(&client, &url, &[]).await;
    assert_eq!((got.cache(), got.body.as_str()), ("hit", "max-age"));
    let head = client.head(&url).send().await.unwrap();
    assert_eq!(head.headers()["x-cache-status"], "hit");
    assert_eq!(origin.hits("/max-age"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn objects_over_the_size_limit_are_not_stored() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &["--max-object-size", "16K"]).await;
    let client = proxy.client();
    for _ in 0..2 {
        let got = get(&client, &origin.https_url("/big"), &[]).await;
        assert_eq!(got.body.len(), 64 * 1024);
    }
    assert_eq!(origin.hits("/big"), 2);
    // Small objects are still cached.
    get(&client, &origin.https_url("/max-age"), &[]).await;
    assert_eq!(
        get(&client, &origin.https_url("/max-age"), &[])
            .await
            .cache(),
        "hit"
    );
}
