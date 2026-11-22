//! End-to-end tests: the proxy binary between a client and a local origin
//! (PLAN.md §8).

mod support;

use std::os::unix::fs::PermissionsExt;

use support::{Listen, Origin, Proxy, Relay, exchange, get, post, tls_over, websocket_echo};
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

/// WebSockets work every way a browser reaches the proxy: `wss://` and
/// `ws://`, through CONNECT and through the Unix socket. They are never
/// cached.
#[tokio::test(flavor = "multi_thread")]
async fn websockets() {
    let origin = Origin::start().await;
    let proxy = Proxy::start_listening(&origin, Listen::TcpAndSocket, &[]).await;
    let wss = format!("wss://localhost:{}/ws", origin.https_port);
    let ws = format!("ws://localhost:{}/ws", origin.http_port);
    let connect =
        |port: u16| format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");

    // CONNECT, then TLS, which the proxy intercepts.
    let mut tcp = proxy.connect().await;
    let reply = exchange(&mut tcp, &connect(origin.https_port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let tls = tls_over(tcp, "localhost", &proxy.ca_pem()).await;
    assert_eq!(websocket_echo(tls, &wss, "one").await, "echo: one");

    // CONNECT to a plain port: the tunnel passes it through.
    let mut tcp = proxy.connect().await;
    let reply = exchange(&mut tcp, &connect(origin.http_port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert_eq!(websocket_echo(tcp, &ws, "two").await, "echo: two");

    // Through the socket, as Firefox uses it: TLS is intercepted, and plain
    // HTTP goes through the proxy's HTTP side.
    let tunnel = proxy.tunnel("localhost", origin.https_port).await;
    let tls = tls_over(tunnel, "localhost", &proxy.ca_pem()).await;
    assert_eq!(websocket_echo(tls, &wss, "three").await, "echo: three");
    let tunnel = proxy.tunnel("localhost", origin.http_port).await;
    assert_eq!(websocket_echo(tunnel, &ws, "four").await, "echo: four");

    // An origin that offers HTTP/2, as most do: the handshake still goes
    // over HTTP/1.1, the only version that carries it.
    let h2 = format!("wss://localhost:{}/ws", origin.h2_port);
    let mut tcp = proxy.connect().await;
    let reply = exchange(&mut tcp, &connect(origin.h2_port)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let tls = tls_over(tcp, "localhost", &proxy.ca_pem()).await;
    assert_eq!(websocket_echo(tls, &h2, "five").await, "echo: five");
    let tunnel = proxy.tunnel("localhost", origin.h2_port).await;
    let tls = tls_over(tunnel, "localhost", &proxy.ca_pem()).await;
    assert_eq!(websocket_echo(tls, &h2, "six").await, "echo: six");
    // Other requests to it still use HTTP/2, where the origin sees the
    // whole URI and no `Host` header.
    let url = format!("https://localhost:{}/echo", origin.h2_port);
    let page = get(&proxy.client(), &url, &[]).await;
    assert_eq!(page.body, format!("GET {url} host="));

    assert_eq!(origin.hits("/ws"), 6);
}

/// A WebSocket stays open while the page sends nothing for longer than the
/// browser side's read timeout, which still cuts a stalled request body.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_websocket_stays_open() {
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio_tungstenite::tungstenite::Message;

    let origin = Origin::start().await;
    let proxy = Proxy::start_listening(
        &origin,
        Listen::TcpAndSocket,
        &["--client-read-timeout", "1"],
    )
    .await;
    let tunnel = proxy.tunnel("localhost", origin.https_port).await;
    let tls = tls_over(tunnel, "localhost", &proxy.ca_pem()).await;
    let url = format!("wss://localhost:{}/ws", origin.https_port);
    let (mut ws, _) = tokio_tungstenite::client_async(&url, tls).await.unwrap();
    for message in ["after a pause", "after another"] {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        ws.send(Message::text(message)).await.unwrap();
        match ws.next().await {
            Some(Ok(Message::Text(text))) => assert_eq!(text.as_str(), format!("echo: {message}")),
            other => panic!("{other:?}"),
        }
    }

    // A request body that stalls as long is cut short: the origin never
    // answers it.
    let mut tcp = proxy.connect().await;
    let head = format!(
        "POST http://localhost:{0}/echo HTTP/1.1\r\nHost: localhost:{0}\r\nContent-Length: 10\r\n\r\nhalf",
        origin.http_port
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let _ = tcp.write_all(b" more!").await;
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply);
    assert!(!reply.starts_with("HTTP/1.1 200"), "{reply}");
}

/// A connection to an origin that sat unused may have died without a word.
/// Once it has been idle a while, the next request goes on a new one
/// instead of hanging on it.
#[tokio::test(flavor = "multi_thread")]
async fn idle_origin_connections_are_not_reused() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &["--upstream-idle-timeout", "1"]).await;
    let client = proxy.client();
    // HTTP/1.1, then HTTP/2.
    for port in [origin.https_port, origin.h2_port] {
        let relay = Relay::start(port).await;
        let url = format!("https://localhost:{}/no-store", relay.port);
        assert_eq!(get(&client, &url, &[]).await.status, 200);
        relay.go_quiet();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(get(&client, &url, &[]).await.status, 200);
        assert_eq!(relay.connections(), 2);
    }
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

#[tokio::test(flavor = "multi_thread")]
async fn status_page_shows_the_eviction_manager() {
    let origin = Origin::start().await;
    // Room for one 64 KiB object, not two.
    let proxy = Proxy::start(&origin, &["--cache-size", "100K"]).await;
    let client = proxy.client();
    assert_eq!(status_row(&client, "Stored objects").await, "0");
    assert_eq!(status_row(&client, "Evicted size").await, "0 B");

    get(&client, &origin.https_url("/big?first"), &[]).await;
    wait_for_status_row(&client, "Stored objects", "1").await;
    let stored = status_row(&client, "Stored size").await;
    assert!(stored.contains(" KiB (6"), "{stored}");
    assert_eq!(
        status_row(&client, "Evicted objects").await,
        "0 (since the proxy started)"
    );

    // The second object pushes the first one out.
    get(&client, &origin.https_url("/big?second"), &[]).await;
    wait_for_status_row(&client, "Evicted objects", "1 (since the proxy started)").await;
    assert_eq!(status_row(&client, "Stored objects").await, "1");
    let evicted = status_row(&client, "Evicted size").await;
    assert!(evicted.ends_with(" KiB"), "{evicted}");
}

/// The status page's histograms, drawn from a scan of the cache directory:
/// the objects' sizes, and how revalidations changed their headroom.
#[tokio::test(flavor = "multi_thread")]
async fn status_page_shows_sizes_and_headroom() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let client = proxy.client();
    get(&client, &origin.https_url("/big"), &[]).await;
    let url = origin.https_url("/no-cache");
    get(&client, &url, &[]).await;
    // The 304 rewrites the stored headers in place.
    assert_eq!(get(&client, &url, &[]).await.cache(), "revalidated");

    // A scan is reused for a few seconds, and the objects are stored once
    // their responses have been sent.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let page = loop {
        let page = get(&client, "http://local-proxy/", &[]).await.body;
        let objects = |id| histogram(&page, id).iter().map(|(_, n)| n).sum::<u64>();
        if objects("apparent-sizes") == 2 && objects("headroom") == 1 {
            break page;
        }
        assert!(std::time::Instant::now() < deadline, "{page}");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    // 64 KiB of body, and its key, headers and headroom.
    let apparent = histogram(&page, "apparent-sizes");
    assert!(apparent.contains(&("≤ 128 KiB".into(), 1)), "{apparent:?}");
    let real = histogram(&page, "real-sizes");
    assert_eq!(real.iter().map(|(_, n)| n).sum::<u64>(), 2, "{real:?}");
    // Their extra space on disk, and each row's share of it all.
    assert!(page.contains(">Extra<"), "{page}");
    assert!(
        page.contains("<th>All<td><td class=n>2<td class=n>"),
        "{page}"
    );
    assert!(page.contains("<td class=n>100 %</table>"), "{page}");
    let headroom = histogram(&page, "headroom");
    assert!(
        headroom.contains(&("outgrown: withdrawn".into(), 0)),
        "{headroom:?}"
    );
    assert!(page.contains("(1 never were)"), "{page}");
}

/// Through the Unix socket, as Firefox uses it: SOCKS5, then TLS or plain
/// HTTP inside the tunnel. Both are cached like requests through the HTTP
/// proxy, in the same cache entries.
#[tokio::test(flavor = "multi_thread")]
async fn socks_over_the_unix_socket() {
    let origin = Origin::start().await;
    let proxy = Proxy::start_listening(&origin, Listen::TcpAndSocket, &[]).await;

    // Only this user may connect.
    let mode = std::fs::metadata(proxy.socket())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let dir_mode = std::fs::metadata(proxy.socket().parent().unwrap())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o777, 0o700);

    // HTTPS: the tunnel's TLS is intercepted.
    let https = format!(
        "GET /max-age HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        origin.https_port
    );
    for expected in ["miss", "hit"] {
        let tunnel = proxy.tunnel("localhost", origin.https_port).await;
        let mut tls = tls_over(tunnel, "localhost", &proxy.ca_pem()).await;
        let reply = exchange(&mut tls, &https).await;
        let lower = reply.to_ascii_lowercase();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(
            lower.contains(&format!("x-cache-status: {expected}")),
            "{reply}"
        );
        assert!(lower.contains("cache-control: no-store"), "{reply}");
        assert!(reply.ends_with("max-age"), "{reply}");
    }

    // Plain HTTP comes through the tunnel in origin-form, with keep-alive.
    let http = format!(
        "GET /max-age HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        origin.http_port
    );
    let mut tunnel = proxy.tunnel("localhost", origin.http_port).await;
    for expected in ["miss", "hit"] {
        let reply = exchange(&mut tunnel, &http).await;
        assert!(
            reply
                .to_ascii_lowercase()
                .contains(&format!("x-cache-status: {expected}")),
            "{reply}"
        );
        assert!(reply.ends_with("max-age"), "{reply}");
    }
    // The same entry as through the HTTP proxy.
    let through_http_proxy = get(&proxy.client(), &origin.http_url("/max-age"), &[]).await;
    assert_eq!(through_http_proxy.cache(), "hit");
    // Once over HTTPS, once over HTTP.
    assert_eq!(origin.hits("/max-age"), 2);

    // The requests must name the tunnel's host.
    let reply = exchange(
        &mut tunnel,
        "GET /max-age HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n",
    )
    .await;
    assert!(reply.starts_with("HTTP/1.1 421"), "{reply}");
}

/// Under the user unit's sandboxing, run by systemd, the proxy starts and
/// serves hits. Its seccomp filters can refuse a call the proxy makes:
/// `RestrictSUIDSGID=` refused the `openat2` that reads hits (finding 18).
/// `/large` is stored through io_uring (finding 19).
#[tokio::test(flavor = "multi_thread")]
async fn under_the_user_units_sandboxing() {
    let origin = Origin::start().await;
    let Some(proxy) = Proxy::start_sandboxed(&origin, &[]).await else {
        eprintln!("no systemd user manager here: nothing to check");
        return;
    };
    misses_then_hits_through_the_socket(&proxy, &origin).await;
}

/// `/max-age` and `/large`, each a miss then a hit, through the proxy's
/// socket: a sandboxed proxy has no TCP port.
async fn misses_then_hits_through_the_socket(proxy: &Proxy, origin: &Origin) {
    let mut tunnel = proxy.tunnel("localhost", origin.http_port).await;
    for path in ["/max-age", "/large"] {
        let http = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            origin.http_port
        );
        for expected in ["miss", "hit"] {
            let reply = exchange(&mut tunnel, &http).await;
            assert!(
                reply
                    .to_ascii_lowercase()
                    .contains(&format!("x-cache-status: {expected}")),
                "{path}: {}\n{}",
                &reply[..reply.len().min(500)],
                proxy.log()
            );
            if path == "/large" {
                assert!(
                    reply.ends_with(&support::large_body()),
                    "{path}: wrong body"
                );
            }
        }
    }
    assert_eq!(origin.hits("/max-age"), 1);
    assert_eq!(origin.hits("/large"), 1);
}

/// durable-cache writes stored bodies through io_uring by default, which a
/// seccomp filter can forbid, as Docker's default profile does: there the
/// proxy refuses to start, and its error names the flag that switches
/// io_uring off. With that flag, it stores and serves hits.
#[tokio::test(flavor = "multi_thread")]
async fn io_uring_forbidden() {
    // `EPERM`, as Docker's profile answers; without it systemd kills the
    // process at the first call.
    const NO_IO_URING: &[&str] = &[
        "SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register",
        "SystemCallErrorNumber=EPERM",
    ];
    let Some(stderr) = support::sandboxed_exit(NO_IO_URING, &[]).await else {
        eprintln!("no systemd user manager here: nothing to check");
        return;
    };
    assert!(
        stderr.contains("io_uring ring") && stderr.contains("--no-io-uring switches"),
        "{stderr}"
    );

    let origin = Origin::start().await;
    let proxy = Proxy::start_sandboxed_with(&origin, NO_IO_URING, &["--no-io-uring"])
        .await
        .expect("the systemd user manager answered a moment ago");
    misses_then_hits_through_the_socket(&proxy, &origin).await;
}

/// A body well past the 64 KiB that durable-cache writes without io_uring
/// comes back whole, from a hit and after a crash, however it was stored:
/// left to the kernel to write back (the default), synchronised
/// (`--sync-stores`), or without io_uring (`--no-io-uring`).
#[tokio::test(flavor = "multi_thread")]
async fn large_objects_come_back_whole() {
    let body = support::large_body();
    for args in [&[][..], &["--sync-stores"], &["--no-io-uring"]] {
        let origin = Origin::start().await;
        let mut proxy = Proxy::start(&origin, args).await;
        let url = origin.https_url("/large");
        for expected in ["miss", "hit"] {
            let got = get(&proxy.client(), &url, &[]).await;
            assert_eq!(got.cache(), expected, "{args:?}");
            assert!(
                got.body == body,
                "{args:?}: a {expected} with the wrong body"
            );
        }
        proxy.restart().await;
        let got = get(&proxy.client(), &url, &[]).await;
        assert_eq!(got.cache(), "hit", "{args:?}, after a crash");
        assert!(got.body == body, "{args:?}: the wrong body after a crash");
        assert_eq!(origin.hits("/large"), 1, "{args:?}");
    }
}

/// With only the socket, as the user service runs: no TCP listener, the
/// status page through the socket, and no PAC file.
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_alone() {
    let origin = Origin::start().await;
    let proxy = Proxy::start_listening(&origin, Listen::SocketOnly, &[]).await;
    let socket = proxy.socket().display().to_string();
    assert!(
        proxy
            .log()
            .contains(&format!("listening on {socket} (SOCKS5),")),
        "{}",
        proxy.log()
    );

    let mut tunnel = proxy.tunnel("local-proxy", 80).await;
    let page = exchange(&mut tunnel, "GET / HTTP/1.1\r\nHost: local-proxy\r\n\r\n").await;
    assert!(page.contains("<h1>local-proxy</h1>"), "{page}");
    assert!(
        page.contains(&format!(
            "<code>{socket}</code> (SOCKS5 proxy on a Unix socket)"
        )),
        "{page}"
    );
    assert!(!page.contains("(HTTP proxy)"), "{page}");
    let mut tunnel = proxy.tunnel("local-proxy", 80).await;
    let pac = exchange(
        &mut tunnel,
        "GET /proxy.pac HTTP/1.1\r\nHost: local-proxy\r\n\r\n",
    )
    .await;
    assert!(pac.starts_with("HTTP/1.1 404"), "{pac}");

    let tunnel = proxy.tunnel("localhost", origin.https_port).await;
    let mut tls = tls_over(tunnel, "localhost", &proxy.ca_pem()).await;
    let reply = exchange(
        &mut tls,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            origin.https_port
        ),
    )
    .await;
    assert!(
        reply.ends_with(&format!("GET /echo host=localhost:{}", origin.https_port)),
        "{reply}"
    );
}

/// durable-cache reads hits straight from the page cache by default, with
/// reads that tmpfs lacks: with its cache there, the proxy refuses to start,
/// and its error names the flag that switches those reads off. With that
/// flag, it serves hits from tokio's blocking pool.
#[tokio::test(flavor = "multi_thread")]
async fn a_cache_on_tmpfs() {
    let shm = std::path::Path::new("/dev/shm");
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    if !mounts
        .lines()
        .any(|line| line.starts_with("tmpfs /dev/shm tmpfs "))
    {
        eprintln!("/dev/shm is not a tmpfs here: nothing to check");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let cache = tempfile::Builder::new()
        .prefix("cache")
        .tempdir_in(shm)
        .unwrap();
    // On the socket alone: a proxy that starts after all takes no port.
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_local-proxy"))
        .arg("--socket")
        .arg(dir.path().join("proxy.sock"))
        .arg("--cache-dir")
        .arg(cache.path())
        .arg("--ca-dir")
        .arg(dir.path().join("ca"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let output = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait_with_output())
        .await
        .expect("the proxy started with its cache on a tmpfs: does tmpfs read without waiting now?")
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("RWF_NOWAIT") && stderr.contains("--no-page-cache-reads switches"),
        "{stderr}"
    );

    let origin = Origin::start().await;
    let proxy = Proxy::start_with_cache_in(&origin, shm, &["--no-page-cache-reads"]).await;
    let client = proxy.client();
    let url = origin.http_url("/max-age");
    assert_eq!(get(&client, &url, &[]).await.cache(), "miss");
    assert_eq!(get(&client, &url, &[]).await.cache(), "hit");
}

/// pingora removes whatever is at the socket's path before it binds: the
/// proxy refuses a path that holds anything but a socket.
#[test]
fn a_file_is_never_taken_for_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "keep me").unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_local-proxy"))
        .arg("--socket")
        .arg(&file)
        .arg("--cache-dir")
        .arg(dir.path().join("cache"))
        .arg("--ca-dir")
        .arg(dir.path().join("ca"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("exists and is not a socket"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep me");
}

/// A browser's request for a page.
const NAVIGATION: [(&str, &str); 2] = [
    ("accept", "text/html,application/xhtml+xml,*/*;q=0.8"),
    ("accept-encoding", "gzip, deflate, br, zstd"),
];

#[tokio::test(flavor = "multi_thread")]
async fn no_ads_removes_youtube_ads() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(
        &origin,
        &["--no-ads", "--resolve", "www.youtube.com=127.0.0.1"],
    )
    .await;
    let client = proxy.client();
    let youtube = format!("https://www.youtube.com:{}", origin.https_port);

    // The watch page: the ads in its scripts are gone, the rest is as it was.
    let page = get(&client, &format!("{youtube}/watch?v=x"), &NAVIGATION).await;
    assert_eq!(page.status, 200, "{}", page.body);
    println!("ECHO {}", page.body);
    assert_eq!(page.body, support::WATCH_HTML_CLEANED);
    // The proxy reads the page, so it asked for it uncompressed; and a
    // cleaned page is not stored.
    assert_eq!(page.header("x-accept-encoding"), "");
    assert_eq!(page.cache(), "bypass");
    assert_not_cacheable_by_browser(&page);

    // The player's API, as the web app calls it when moving to a video.
    let player = post(
        &client,
        &format!("{youtube}/youtubei/v1/player?prettyPrint=false"),
        &[
            ("content-type", "application/json"),
            ("accept-encoding", "gzip"),
        ],
        r#"{"videoId":"y"}"#,
    )
    .await;
    assert_eq!(player.body, support::PLAYER_JSON_CLEANED);
    assert_eq!(player.header("x-accept-encoding"), "");

    // Other sites are left alone, even at the same paths.
    let elsewhere = get(&client, &origin.https_url("/watch?v=x"), &NAVIGATION).await;
    assert_eq!(elsewhere.body, support::WATCH_HTML);
    assert_eq!(
        elsewhere.header("x-accept-encoding"),
        "gzip, deflate, br, zstd"
    );

    wait_for_status_row(&client, "YouTube ads", "removed, from 2 responses so far").await;
    let cleaned: Vec<String> = proxy
        .log()
        .lines()
        .filter(|line| line.ends_with(" ads-removed"))
        .filter_map(|line| line.split_once(" access] "))
        .map(|(_, entry)| entry.split(' ').nth(1).unwrap_or("").to_string())
        .collect();
    assert_eq!(
        cleaned,
        [
            format!("{youtube}/watch?v=x"),
            format!("{youtube}/youtubei/v1/player?prettyPrint=false")
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn youtube_ads_are_kept_without_no_ads() {
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &["--resolve", "www.youtube.com=127.0.0.1"]).await;
    let client = proxy.client();
    let youtube = format!("https://www.youtube.com:{}", origin.https_port);

    let page = get(&client, &format!("{youtube}/watch?v=x"), &NAVIGATION).await;
    assert_eq!(page.body, support::WATCH_HTML);
    assert_eq!(page.header("x-accept-encoding"), "gzip, deflate, br, zstd");
    assert_eq!(
        status_row(&client, "YouTube ads").await,
        "shown (--no-ads removes them)"
    );
}

/// The value of a row of the proxy's status page.
async fn status_row(client: &reqwest::Client, label: &str) -> String {
    let page = get(client, "http://local-proxy/", &[]).await.body;
    let row = format!("<tr><td>{label}<td>");
    let start = page
        .find(&row)
        .unwrap_or_else(|| panic!("no `{label}` row in {page}"))
        + row.len();
    page[start..].split('<').next().unwrap().to_string()
}

/// The rows of one of the status page's histograms: label and objects.
fn histogram(page: &str, id: &str) -> Vec<(String, u64)> {
    let Some(start) = page.find(&format!("<section id={id}>")) else {
        return Vec::new();
    };
    let section = &page[start..];
    let section = &section[..section.find("</section>").expect("a closed section")];
    section
        .split("<td class=l>")
        .skip(1)
        .map(|row| {
            let label = row.split('<').next().unwrap().to_string();
            let objects = row.split("<td class=n>").nth(1).unwrap();
            (label, objects.split('<').next().unwrap().parse().unwrap())
        })
        .collect()
}

/// Wait until a row of the status page shows `expected`: the eviction
/// manager is told about an object once its response has been stored.
async fn wait_for_status_row(client: &reqwest::Client, label: &str, expected: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let value = status_row(client, label).await;
        if value == expected {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "`{label}` is `{value}`, not `{expected}`"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}
