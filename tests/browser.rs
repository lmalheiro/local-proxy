//! A headless Firefox through the proxy: the page renders, the browser
//! caches nothing, and the proxy caches everything (PLAN.md §8), through
//! the HTTP proxy and through the Unix socket (SOCKS5). One more test,
//! ignored by default because it needs the internet, plays YouTube videos
//! through `--no-ads`.
//!
//! Firefox is driven over WebDriver BiDi, which it serves itself when
//! started with `--remote-debugging-port`; no geckodriver is needed. The
//! tests need Firefox and NSS's `certutil` (Debian: `firefox-esr`,
//! `libnss3-tools`); without them they say so and pass. Set
//! `LOCAL_PROXY_FIREFOX` to use another Firefox binary.

mod support;

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use support::{Listen, Origin, Proxy};

/// What the test page loads besides itself, all `max-age=3600`.
const SUBRESOURCES: [&str; 3] = ["/style.css", "/app.js", "/logo.png"];

/// Evaluated on the page: the script ran, the stylesheet applied and the
/// image decoded.
const RENDERED: &str = "[document.title, getComputedStyle(document.body).backgroundColor, \
                        document.images[0].naturalWidth].join('|')";
const RENDERED_OK: &str = "script ran|rgb(1, 2, 3)|1";

#[tokio::test(flavor = "multi_thread")]
async fn firefox_caches_nothing_and_the_proxy_everything() {
    let Some(tools) = Tools::find() else { return };
    let origin = Origin::start().await;
    let proxy = Proxy::start(&origin, &[]).await;
    let mut firefox = Firefox::launch(&tools, Via::HttpProxy(proxy.port), &[&proxy.ca_pem()]).await;
    caches_nothing_and_the_proxy_everything(&mut firefox, &proxy, &origin).await;
    websockets_echo(&mut firefox, &origin).await;
}

/// The same through the Unix socket, as Firefox uses it with the user
/// service: as a SOCKS5 proxy, the only kind it can use on a socket.
#[tokio::test(flavor = "multi_thread")]
async fn firefox_through_the_unix_socket() {
    let Some(tools) = Tools::find() else { return };
    let origin = Origin::start().await;
    let proxy = Proxy::start_listening(&origin, Listen::SocketOnly, &[]).await;
    let socket = proxy.socket();
    let mut firefox = Firefox::launch(&tools, Via::Socket(&socket), &[&proxy.ca_pem()]).await;
    caches_nothing_and_the_proxy_everything(&mut firefox, &proxy, &origin).await;
    websockets_echo(&mut firefox, &origin).await;

    // The proxy's own pages, through the socket too.
    firefox.navigate("http://local-proxy/").await;
    assert_eq!(
        firefox
            .evaluate("document.querySelector('h1').textContent")
            .await,
        "local-proxy"
    );
}

/// A page's WebSocket through the proxy: `wss://` from an HTTPS page, to
/// an origin with HTTP/1.1 only and to one that offers HTTP/2, and `ws://`
/// from a plain page. Firefox talks HTTP/2 to the proxy when it can, and
/// pingora does not take WebSockets over HTTP/2 (RFC 8441), so Firefox must
/// open them over HTTP/1.1.
async fn websockets_echo(firefox: &mut Firefox, origin: &Origin) {
    for (page, url) in [
        (
            origin.https_url("/max-age"),
            format!("wss://localhost:{}/ws", origin.https_port),
        ),
        (
            origin.https_url("/max-age"),
            format!("wss://localhost:{}/ws", origin.h2_port),
        ),
        (
            origin.http_url("/max-age"),
            format!("ws://localhost:{}/ws", origin.http_port),
        ),
    ] {
        firefox.navigate(&page).await;
        let answer = firefox
            .evaluate(&format!(
                "new Promise(resolve => {{
                    const ws = new WebSocket('{url}');
                    ws.onopen = () => ws.send('hello');
                    ws.onmessage = event => {{ resolve(event.data); ws.close(); }};
                    ws.onclose = event => resolve('closed: ' + event.code);
                    setTimeout(() => resolve('timed out'), 10000);
                }})"
            ))
            .await;
        assert_eq!(answer, "echo: hello", "{url}");
    }
}

/// Visit a page twice: it renders each time, Firefox fetches everything from
/// the network, and the proxy serves the second visit from its cache.
async fn caches_nothing_and_the_proxy_everything(
    firefox: &mut Firefox,
    proxy: &Proxy,
    origin: &Origin,
) {
    let base = format!("https://localhost:{}", origin.https_port);

    // Two visits to a page that shares its stylesheet, script and image.
    for visit in 1..=2 {
        firefox.visit = visit;
        firefox
            .navigate(&format!("{base}/page.html?visit={visit}"))
            .await;
        assert_eq!(
            firefox.evaluate(RENDERED).await,
            RENDERED_OK,
            "visit {visit}"
        );
        firefox.settle().await;
    }

    let log = wait_for_log(proxy, |log| {
        SUBRESOURCES.iter().all(|path| {
            log.iter()
                .filter(|a| a.url == format!("{base}{path}"))
                .count()
                >= 2
        })
    })
    .await;
    let seen: Vec<&Seen> = firefox
        .responses
        .iter()
        .filter(|r| r.url.starts_with(&base))
        .collect();
    let context = format!("Firefox saw: {seen:#?}\nthe proxy logged: {log:#?}");

    // Everything the proxy sent told Firefox not to store it.
    for response in seen.iter().filter(|r| !r.from_cache) {
        assert_eq!(
            response.header("cache-control"),
            Some("no-store"),
            "{response:#?}"
        );
    }
    // On each visit, Firefox fetched each file from the network: nothing came
    // from its cache across visits. (Within one page, Firefox may reuse an
    // image the page has just loaded; that is the page's own list of
    // available images, not the HTTP cache.)
    for visit in 1..=2 {
        for path in SUBRESOURCES {
            let first = seen
                .iter()
                .find(|r| r.visit == visit && r.url == format!("{base}{path}"));
            assert!(
                first.is_some_and(|r| !r.from_cache),
                "visit {visit}, {path}: not fetched from the network\n{context}"
            );
        }
    }
    // The proxy served the second visit's files from its own cache, so the
    // origin saw each file once.
    for path in SUBRESOURCES {
        let statuses: Vec<&str> = log
            .iter()
            .filter(|a| a.url == format!("{base}{path}"))
            .map(|a| a.cache.as_str())
            .collect();
        assert_eq!(statuses, ["miss", "hit"], "{path}\n{context}");
        assert_eq!(origin.hits(path), 1, "{path}\n{context}");
    }
}

/// The control for the test above: talking to the origin directly, the same
/// Firefox keeps these files in its own cache. Without it, the test above
/// could pass because the browser never caches them anyway.
#[tokio::test(flavor = "multi_thread")]
async fn firefox_caches_when_it_talks_to_the_origin_directly() {
    let Some(tools) = Tools::find() else { return };
    let origin = Origin::start().await;
    let mut firefox = Firefox::launch(&tools, Via::Direct, &[&origin.ca_pem]).await;
    let base = format!("https://localhost:{}", origin.https_port);

    for visit in 1..=2 {
        firefox
            .navigate(&format!("{base}/page.html?visit={visit}"))
            .await;
        assert_eq!(
            firefox.evaluate(RENDERED).await,
            RENDERED_OK,
            "visit {visit}"
        );
        firefox.settle().await;
    }

    for path in SUBRESOURCES {
        assert_eq!(
            origin.hits(path),
            1,
            "{path}: Firefox fetched it again instead of using its cache"
        );
    }
}

/// Real YouTube through `--no-ads`: videos play, and no ad plays before
/// them, whether a video is opened directly (its ads come in the watch
/// page) or from a link in the page (they come from the web app's API).
/// YouTube changes often; this checks that the proxy still finds its ads.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the internet: cargo test --test browser -- --ignored"]
async fn youtube_plays_without_ads() {
    let Some(tools) = Tools::find() else { return };
    // Through the socket, as with the user service.
    let proxy = Proxy::start_for_internet(Listen::SocketOnly, &["--no-ads"]).await;
    let socket = proxy.socket();
    let mut firefox = Firefox::launch(&tools, Via::Socket(&socket), &[&proxy.ca_pem()]).await;

    // Without --no-ads, the second one played a pre-roll ad when this test
    // was written.
    for video in ["kJQP7kiw5Fk", "fJ9rUzIMcZQ"] {
        firefox
            .navigate(&format!("https://www.youtube.com/watch?v={video}"))
            .await;
        plays_without_ads(&mut firefox, video).await;
    }
    for _ in 0..3 {
        let video = firefox.evaluate(CLICK_RELATED_VIDEO).await;
        assert_ne!(video, "none", "no related video to click");
        plays_without_ads(&mut firefox, &video).await;
    }

    // The ads were there to remove.
    let log = proxy.log();
    assert!(
        log.lines()
            .any(|line| line.ends_with(" ads-removed") && line.contains("/watch?v=")),
        "no watch page had ads to remove\n{log}"
    );
}

/// Clicks a link to another video in the page; the video's id.
const CLICK_RELATED_VIDEO: &str = "(() => {
    const current = new URLSearchParams(location.search).get('v');
    const link = [...document.querySelectorAll('a[href*=\"/watch?v=\"]')]
        .find(a => a.offsetParent && !a.closest('#player')
            && new URL(a.href).searchParams.get('v') !== current);
    if (!link) return 'none';
    link.click();
    return new URL(link.href).searchParams.get('v');
})()";

/// The player's state: whether it shows an ad, the video it plays and how
/// far, and the ads its response announces.
const PLAYER_STATE: &str = "(() => {
    const player = document.querySelector('#movie_player');
    const video = document.querySelector('video');
    if (!player || !player.getVideoData || !video) return JSON.stringify({});
    const response = player.getPlayerResponse() || {};
    return JSON.stringify({
        ad: player.classList.contains('ad-showing'),
        video: player.getVideoData().video_id,
        time: video.currentTime,
        announced: ['adPlacements', 'adSlots', 'playerAds'].filter(k => response[k]),
    });
})()";

/// Wait until `video` has played for a few seconds, checking that no ad
/// shows or is announced meanwhile.
async fn plays_without_ads(firefox: &mut Firefox, video: &str) {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let state: Value = serde_json::from_str(&firefox.evaluate(PLAYER_STATE).await).unwrap();
        assert_ne!(state["ad"], true, "{video}: an ad is showing: {state}");
        assert!(
            state["announced"].as_array().is_none_or(Vec::is_empty),
            "{video}: the player has ads to play: {state}"
        );
        if state["video"] == video && state["time"].as_f64().unwrap_or(0.0) >= 3.0 {
            return;
        }
        assert!(Instant::now() < deadline, "{video} did not play: {state}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Poll the proxy's access log until `done` holds for it.
async fn wait_for_log(
    proxy: &Proxy,
    done: impl Fn(&[support::Access]) -> bool,
) -> Vec<support::Access> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = proxy.access_log();
        if done(&log) || Instant::now() > deadline {
            return log;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------
// Firefox

struct Tools {
    firefox: String,
}

impl Tools {
    fn find() -> Option<Tools> {
        let firefox = std::env::var("LOCAL_PROXY_FIREFOX").unwrap_or_else(|_| "firefox".into());
        let runs = |program: &str, arg: &str| {
            Command::new(program)
                .arg(arg)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
        };
        if !runs(&firefox, "--version") {
            eprintln!("skipped: `{firefox}` not found (set LOCAL_PROXY_FIREFOX)");
            return None;
        }
        if !runs("certutil", "-H") {
            eprintln!("skipped: NSS `certutil` not found (Debian: libnss3-tools)");
            return None;
        }
        Some(Tools { firefox })
    }
}

/// A response Firefox reported (`network.responseCompleted`).
#[derive(Debug)]
struct Seen {
    /// Which visit (navigation) of the test it belongs to.
    visit: u32,
    url: String,
    #[allow(dead_code)] // shown in failure messages
    status: u64,
    from_cache: bool,
    headers: Vec<(String, String)>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Preferences for a quiet, test-friendly profile. Firefox's remote agent
/// adds its own recommended ones on top.
const BASE_PREFS: &str = r#"
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("app.update.disabledForTesting", true);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("services.settings.server", "data:,#remote-settings-dummy/v1");
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.safebrowsing.downloads.enabled", false);
user_pref("network.trr.mode", 5);
user_pref("security.OCSP.enabled", 0);
user_pref("extensions.update.enabled", false);
user_pref("browser.newtabpage.enabled", false);
user_pref("media.autoplay.default", 0);
user_pref("media.autoplay.blocking_policy", 0);
"#;

/// How Firefox reaches the origins.
enum Via<'a> {
    Direct,
    /// The proxy's TCP port, as an HTTP proxy for HTTP and HTTPS.
    HttpProxy(u16),
    /// The proxy's Unix socket, as a SOCKS5 proxy.
    Socket(&'a Path),
}

struct Firefox {
    child: Child,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    context: String,
    responses: Vec<Seen>,
    /// The visit the responses recorded from now on belong to.
    visit: u32,
    profile: tempfile::TempDir,
}

impl Firefox {
    /// Start a headless Firefox with a fresh profile that trusts `cas`,
    /// going `via` the proxy or not.
    async fn launch(tools: &Tools, via: Via<'_>, cas: &[&[u8]]) -> Firefox {
        let profile = tempfile::tempdir().unwrap();
        let db = format!("sql:{}", profile.path().display());
        certutil(&["-N", "-d", &db, "--empty-password"]);
        for (i, ca) in cas.iter().enumerate() {
            let file = profile.path().join(format!("ca{i}.pem"));
            fs::write(&file, ca).unwrap();
            let name = format!("test-ca-{i}");
            certutil(&[
                "-A",
                "-d",
                &db,
                "-n",
                &name,
                "-t",
                "C,,",
                "-i",
                file.to_str().unwrap(),
            ]);
        }

        let mut prefs = BASE_PREFS.to_string();
        match via {
            Via::HttpProxy(port) => prefs.push_str(&format!(
                r#"
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", {port});
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", {port});
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.proxy.allow_hijacking_localhost", true);
"#
            )),
            // What README.md tells users to set, plus the two that let
            // Firefox proxy `localhost`, where the test origin is.
            Via::Socket(socket) => prefs.push_str(&format!(
                r#"
user_pref("network.proxy.type", 1);
user_pref("network.proxy.share_proxy_settings", false);
user_pref("network.proxy.http", "");
user_pref("network.proxy.http_port", 0);
user_pref("network.proxy.ssl", "");
user_pref("network.proxy.ssl_port", 0);
user_pref("network.proxy.socks", "file://{}");
user_pref("network.proxy.socks_port", 0);
user_pref("network.proxy.socks_version", 5);
user_pref("network.proxy.socks5_remote_dns", true);
user_pref("network.proxy.no_proxies_on", "");
user_pref("network.proxy.allow_hijacking_localhost", true);
"#,
                socket.display()
            )),
            Via::Direct => prefs.push_str("user_pref(\"network.proxy.type\", 0);\n"),
        }
        fs::write(profile.path().join("user.js"), prefs).unwrap();

        let port = support::free_port();
        let log = fs::File::create(profile.path().join("firefox.log")).unwrap();
        let child = Command::new(&tools.firefox)
            .args(["--headless", "--no-remote", "--profile"])
            .arg(profile.path())
            .arg(format!("--remote-debugging-port={port}"))
            .arg("about:blank")
            .env("MOZ_CRASHREPORTER_DISABLE", "1")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("cannot start Firefox");

        let deadline = Instant::now() + Duration::from_secs(60);
        let url = format!("ws://127.0.0.1:{port}/session");
        let ws = loop {
            match tokio_tungstenite::connect_async(&url).await {
                Ok((ws, _)) => break ws,
                Err(e) => {
                    let log =
                        fs::read_to_string(profile.path().join("firefox.log")).unwrap_or_default();
                    assert!(
                        Instant::now() < deadline,
                        "Firefox's WebDriver BiDi did not come up: {e}\n{log}"
                    );
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        };

        let mut firefox = Firefox {
            child,
            ws,
            next_id: 0,
            context: String::new(),
            responses: Vec::new(),
            visit: 0,
            profile,
        };
        firefox
            .command("session.new", json!({ "capabilities": {} }))
            .await;
        firefox
            .command(
                "session.subscribe",
                json!({ "events": ["network.responseCompleted"] }),
            )
            .await;
        let tree = firefox.command("browsingContext.getTree", json!({})).await;
        firefox.context = tree["contexts"][0]["context"]
            .as_str()
            .expect("a browsing context")
            .to_string();
        firefox
    }

    /// Send a BiDi command and wait for its result, recording the events
    /// that arrive meanwhile.
    async fn command(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        let message = json!({ "id": id, "method": method, "params": params });
        self.ws
            .send(Message::text(message.to_string()))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let next = tokio::time::timeout(remaining, self.ws.next())
                .await
                .unwrap_or_else(|_| panic!("{method}: no answer from Firefox\n{}", self.log()));
            let Message::Text(text) = next.expect("Firefox closed the session").unwrap() else {
                continue;
            };
            let message: Value = serde_json::from_str(text.as_str()).unwrap();
            if message["type"] == "event" {
                self.record(&message);
            } else if message["id"] == id {
                assert_ne!(message["type"], "error", "{method} failed: {message}");
                return message["result"].clone();
            }
        }
    }

    fn record(&mut self, event: &Value) {
        if event["method"] != "network.responseCompleted" {
            return;
        }
        let response = &event["params"]["response"];
        let headers = response["headers"]
            .as_array()
            .map(|headers| {
                headers
                    .iter()
                    .map(|h| {
                        let name = h["name"].as_str().unwrap_or("").to_ascii_lowercase();
                        let value = h["value"]["value"].as_str().unwrap_or("").to_string();
                        (name, value)
                    })
                    .collect()
            })
            .unwrap_or_default();
        self.responses.push(Seen {
            visit: self.visit,
            url: response["url"].as_str().unwrap_or("").to_string(),
            status: response["status"].as_u64().unwrap_or(0),
            from_cache: response["fromCache"].as_bool().unwrap_or(false),
            headers,
        });
    }

    /// Load `url` and wait for its `load` event.
    async fn navigate(&mut self, url: &str) {
        let context = self.context.clone();
        self.command(
            "browsingContext.navigate",
            json!({ "context": context, "url": url, "wait": "complete" }),
        )
        .await;
    }

    /// Evaluate a JavaScript expression in the page; its value as a string.
    async fn evaluate(&mut self, expression: &str) -> String {
        let context = self.context.clone();
        let result = self
            .command(
                "script.evaluate",
                json!({
                    "expression": expression,
                    "target": { "context": context },
                    "awaitPromise": true,
                }),
            )
            .await;
        match &result["result"]["value"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }

    /// Give events that trail a navigation time to arrive.
    async fn settle(&mut self) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.command("browsingContext.getTree", json!({})).await;
    }

    fn log(&self) -> String {
        fs::read_to_string(self.profile.path().join("firefox.log")).unwrap_or_default()
    }
}

impl Drop for Firefox {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn certutil(args: &[&str]) {
    let output = Command::new("certutil").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "certutil {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
