//! Test fixtures: a scripted origin (HTTP and HTTPS), the proxy binary in
//! its own directories, and clients that go through it.

#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{AlpnError, Ssl, SslAcceptor, SslConnector, SslMethod, select_next_proto};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;

// ---------------------------------------------------------------------------
// Origin

/// A local origin with one behaviour per path, counting the requests it gets.
pub struct Origin {
    pub http_port: u16,
    pub https_port: u16,
    /// Also HTTPS, but offering HTTP/2 as most origins do. `https_port`
    /// speaks HTTP/1.1 only.
    pub h2_port: u16,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    /// The CA that signed the origin's certificate, as a PEM file.
    pub ca_file: PathBuf,
    pub ca_pem: Vec<u8>,
    _dir: TempDir,
}

impl Origin {
    pub async fn start() -> Origin {
        let dir = tempfile::tempdir().unwrap();
        let (ca, ca_key) = make_ca("test origin CA");
        // It also stands in for YouTube, for `--no-ads`.
        let (cert, key) = make_leaf(&ca, &ca_key, &["localhost", "www.youtube.com"]);
        let ca_pem = ca.to_pem().unwrap();
        let ca_file = dir.path().join("origin-ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        let acceptor = |h2: bool| {
            let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            acceptor.set_certificate(&cert).unwrap();
            acceptor.set_private_key(&key).unwrap();
            if h2 {
                acceptor.set_alpn_select_callback(|_, offered| {
                    select_next_proto(b"\x02h2\x08http/1.1", offered).ok_or(AlpnError::NOACK)
                });
            }
            Arc::new(acceptor.build())
        };

        let hits = Arc::new(Mutex::new(HashMap::new()));
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http.local_addr().unwrap().port();
        let https_port = https.local_addr().unwrap().port();
        let h2_port = h2.local_addr().unwrap().port();

        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = http.accept().await.unwrap();
                let h = h.clone();
                tokio::spawn(async move { serve(tcp, h).await });
            }
        });
        for (listener, acceptor) in [(https, acceptor(false)), (h2, acceptor(true))] {
            let h = hits.clone();
            tokio::spawn(async move {
                loop {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let (h, acceptor) = (h.clone(), acceptor.clone());
                    tokio::spawn(async move {
                        let ssl = Ssl::new(acceptor.context()).unwrap();
                        let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
                        if Pin::new(&mut tls).accept().await.is_err() {
                            return;
                        }
                        if tls.ssl().selected_alpn_protocol() == Some(b"h2") {
                            serve_h2(tls, h).await;
                        } else {
                            serve(tls, h).await;
                        }
                    });
                }
            });
        }
        Origin {
            http_port,
            https_port,
            h2_port,
            hits,
            ca_file,
            ca_pem,
            _dir: dir,
        }
    }

    /// How many requests the origin has had for `path`.
    pub fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    pub fn http_url(&self, path: &str) -> String {
        format!("http://localhost:{}{path}", self.http_port)
    }

    pub fn https_url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.https_port)
    }
}

/// A TCP relay to one of the origin's ports, whose connections can go
/// quiet: open, but carrying nothing more, like connections a router has
/// forgotten. Connections opened afterwards carry traffic as usual.
pub struct Relay {
    pub port: u16,
    quiet: Arc<watch::Sender<()>>,
    connections: Arc<AtomicUsize>,
}

impl Relay {
    pub async fn start(to: u16) -> Relay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let quiet = Arc::new(watch::Sender::new(()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (q, count) = (quiet.clone(), connections.clone());
        tokio::spawn(async move {
            loop {
                let (mut inbound, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let mut quiet = q.subscribe();
                tokio::spawn(async move {
                    let mut outbound = TcpStream::connect(("127.0.0.1", to)).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        // Hold both ends open until the test ends.
                        _ = quiet.changed() => std::future::pending::<()>().await,
                    }
                });
            }
        });
        Relay {
            port,
            quiet,
            connections,
        }
    }

    /// Make the connections open so far go quiet.
    pub fn go_quiet(&self) {
        self.quiet.send_replace(());
    }

    /// How many connections the relay has had.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

type Hits = Arc<Mutex<HashMap<String, usize>>>;

async fn serve<S>(io: S, hits: Hits)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| handle(req, hits.clone()));
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await;
}

async fn serve_h2<S>(io: S, hits: Hits)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| handle(req, hits.clone()));
    let _ = http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), service)
        .await;
}

async fn handle(
    req: Request<hyper::body::Incoming>,
    hits: Hits,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.uri().path() == "/ws" {
        *hits.lock().unwrap().entry("/ws".to_string()).or_default() += 1;
        return Ok(websocket(req));
    }
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    Ok(respond(Request::from_parts(parts, body), &hits))
}

/// `/ws`: a WebSocket that answers each message with `echo: ` and the
/// message.
fn websocket(req: Request<hyper::body::Incoming>) -> Response<Full<Bytes>> {
    let upgrade = req
        .headers()
        .get("upgrade")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    let Some(key) = req.headers().get("sec-websocket-key").filter(|_| upgrade) else {
        let mut resp = Response::new(Full::new(Bytes::from_static(b"not a WebSocket")));
        *resp.status_mut() = StatusCode::BAD_REQUEST;
        return resp;
    };
    let accept = derive_accept_key(key.as_bytes());
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let mut ws =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
        while let Some(Ok(message)) = ws.next().await {
            let echo = match message {
                Message::Text(text) => Message::text(format!("echo: {}", text.as_str())),
                Message::Binary(data) => Message::binary([b"echo: ", &data[..]].concat()),
                Message::Close(_) => break,
                _ => continue,
            };
            if ws.send(echo).await.is_err() {
                break;
            }
        }
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-accept", accept)
        .body(Full::default())
        .unwrap()
}

/// Open a WebSocket to `url` over `stream`, send `message`, and return the
/// answer.
pub async fn websocket_echo<S>(stream: S, url: &str, message: &str) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ws, response) = tokio_tungstenite::client_async(url, stream)
        .await
        .unwrap_or_else(|e| panic!("WebSocket handshake with {url}: {e}"));
    assert_eq!(response.status(), 101);
    ws.send(Message::text(message)).await.unwrap();
    let answer = match ws.next().await {
        Some(Ok(Message::Text(text))) => text.as_str().to_string(),
        other => panic!("no answer from {url}: {other:?}"),
    };
    ws.close(None).await.unwrap();
    answer
}

fn respond(req: Request<Bytes>, hits: &Mutex<HashMap<String, usize>>) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    *hits.lock().unwrap().entry(path.clone()).or_default() += 1;
    let header = |name: &str| {
        req.headers()
            .get(name)
            .map(|v| v.to_str().unwrap_or("").to_string())
            .unwrap_or_default()
    };

    let mut resp = Response::builder();
    let mut etag = None;
    let body: Bytes = match path.as_str() {
        "/max-age" => {
            resp = resp.header("cache-control", "max-age=60");
            etag = Some("\"v1\"");
            "max-age".into()
        }
        "/no-store" => {
            resp = resp.header("cache-control", "no-store");
            "no-store".into()
        }
        "/no-cache" => {
            resp = resp.header("cache-control", "no-cache");
            etag = Some("\"v1\"");
            "no-cache".into()
        }
        "/heuristic" => {
            let modified = SystemTime::now() - Duration::from_secs(10 * 24 * 3600);
            resp = resp.header("last-modified", httpdate::fmt_http_date(modified));
            "heuristic".into()
        }
        "/vary" => {
            resp = resp
                .header("cache-control", "max-age=60")
                .header("vary", "Accept-Language");
            header("accept-language").into()
        }
        "/private" => {
            resp = resp.header("cache-control", "private, max-age=60");
            header("cookie").into()
        }
        "/cookie" => {
            resp = resp
                .header("cache-control", "max-age=60")
                .header("set-cookie", "session=abc; Path=/");
            "cookie".into()
        }
        "/auth" => {
            resp = resp.header("cache-control", "max-age=60");
            header("authorization").into()
        }
        "/echo" => {
            let mut echo = format!("{} {} host={}", req.method(), req.uri(), header("host"));
            if !req.body().is_empty() {
                echo += &format!(" body={}", String::from_utf8_lossy(req.body()));
            }
            echo.into()
        }
        "/big" => {
            resp = resp.header("cache-control", "max-age=60");
            "x".repeat(64 * 1024).into()
        }
        "/large" => {
            resp = resp.header("cache-control", "max-age=60");
            large_body().into()
        }
        // A page with a stylesheet, a script and an image, all long-lived:
        // what a browser would normally keep in its own cache.
        "/page.html" => {
            resp = resp
                .header("content-type", "text/html; charset=utf-8")
                .header("cache-control", LONG_LIVED);
            Bytes::from_static(PAGE_HTML)
        }
        "/style.css" => {
            resp = resp
                .header("content-type", "text/css")
                .header("cache-control", LONG_LIVED);
            Bytes::from_static(b"body { background-color: rgb(1, 2, 3); }")
        }
        "/app.js" => {
            resp = resp
                .header("content-type", "text/javascript")
                .header("cache-control", LONG_LIVED);
            Bytes::from_static(b"document.addEventListener('DOMContentLoaded', () => { document.title = 'script ran'; });")
        }
        // YouTube stand-ins, for `--no-ads`. They say which Accept-Encoding
        // they were asked with.
        "/watch" => {
            resp = resp
                .header("content-type", "text/html; charset=utf-8")
                .header("x-accept-encoding", header("accept-encoding"));
            Bytes::from_static(WATCH_HTML.as_bytes())
        }
        "/youtubei/v1/player" => {
            resp = resp
                .header("content-type", "application/json; charset=UTF-8")
                .header("x-accept-encoding", header("accept-encoding"));
            Bytes::from_static(PLAYER_JSON.as_bytes())
        }
        "/logo.png" => {
            resp = resp
                .header("content-type", "image/png")
                .header("cache-control", LONG_LIVED);
            Bytes::from_static(PNG_1X1)
        }
        _ => {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap();
        }
    };
    if let Some(etag) = etag {
        resp = resp.header("etag", etag);
        if header("if-none-match") == etag {
            return resp
                .status(StatusCode::NOT_MODIFIED)
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
    }
    resp.body(Full::new(body)).unwrap()
}

const LONG_LIVED: &str = "public, max-age=3600";

/// The body of `/large`: 1 MiB, well past the first 64 KiB that durable-cache
/// writes without io_uring. Each 16-byte line names its own offset, so a
/// chunk stored in the wrong place, twice, or as zeros cannot go unnoticed.
pub fn large_body() -> String {
    (0..1 << 16)
        .map(|line| format!("{:015}\n", line * 16))
        .collect()
}

// The empty icon keeps browsers from asking for `/favicon.ico`.
const PAGE_HTML: &[u8] = b"<!doctype html><html><head><meta charset=utf-8><title>loading</title>\
<link rel=icon href=\"data:,\">\
<link rel=stylesheet href=/style.css><script src=/app.js></script></head>\
<body><img src=/logo.png alt=''><p>local-proxy test page</p></body></html>";

/// A YouTube watch page: the player's response, with a pre-roll ad, and the
/// page's data, with an ad among the related videos. Escaped as YouTube
/// escapes it.
pub const WATCH_HTML: &str = concat!(
    "<!doctype html><html><head><title>watch</title></head><body>",
    r#"<script nonce="n">var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"#,
    r#""videoDetails":{"videoId":"x","title":"\u003c/script\u003e \u0026 more"},"#,
    r#""adPlacements":[{"adPlacementRenderer":{"renderer":{"adBreakServiceRenderer":{}}}}],"#,
    r#""playerAds":[{"playerLegacyDesktopWatchAdsRenderer":{}}],"adSlots":[{"adSlotRenderer":{}}],"#,
    r#""streamingData":{"expiresInSeconds":"21540"}};var meta = document.createElement('meta');</script>"#,
    r#"<script nonce="n">var ytInitialData = {"secondaryResults":{"results":["#,
    r#"{"lockupViewModel":{"contentId":"a"}},{"adSlotRenderer":{"slotId":"1"}},{"lockupViewModel":{"contentId":"b"}}]}};</script>"#,
    "</body></html>",
);

/// [`WATCH_HTML`] without its ads.
pub const WATCH_HTML_CLEANED: &str = concat!(
    "<!doctype html><html><head><title>watch</title></head><body>",
    r#"<script nonce="n">var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"#,
    r#""videoDetails":{"videoId":"x","title":"\u003c/script\u003e \u0026 more"},"#,
    r#""streamingData":{"expiresInSeconds":"21540"}};var meta = document.createElement('meta');</script>"#,
    r#"<script nonce="n">var ytInitialData = {"secondaryResults":{"results":["#,
    r#"{"lockupViewModel":{"contentId":"a"}},{"lockupViewModel":{"contentId":"b"}}]}};</script>"#,
    "</body></html>",
);

/// A response of the player API (`/youtubei/v1/player`), with ads.
pub const PLAYER_JSON: &str = r#"{"videoDetails":{"videoId":"y"},"adPlacements":[{"adPlacementRenderer":{}}],"playerAds":[{}],"streamingData":{}}"#;

/// [`PLAYER_JSON`] without its ads.
pub const PLAYER_JSON_CLEANED: &str = r#"{"videoDetails":{"videoId":"y"},"streamingData":{}}"#;

/// A 1x1 transparent PNG.
const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

// ---------------------------------------------------------------------------
// Proxy

/// Where the proxy listens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Listen {
    /// A TCP port only (the HTTP proxy).
    Tcp,
    /// A TCP port and a Unix socket (SOCKS5).
    TcpAndSocket,
    /// A Unix socket only, as the user service runs.
    SocketOnly,
}

/// The proxy binary, running with its own cache and CA directories.
pub struct Proxy {
    child: Option<Child>,
    /// The TCP port; unused with [`Listen::SocketOnly`].
    pub port: u16,
    pub dir: PathBuf,
    args: Vec<String>,
    /// Trusted for origin certificates instead of the system store.
    origin_ca: Option<PathBuf>,
    listen: Listen,
    _tmp: Option<TempDir>,
    /// The cache, in a directory of its own (see [`Proxy::start_with_cache_in`]).
    cache: TempDir,
    /// Run by systemd under the user unit's sandboxing, with these unit
    /// properties added (see [`Proxy::start_sandboxed`]).
    sandbox: Option<Vec<String>>,
    /// The transient unit running the proxy, while it runs sandboxed.
    unit: Option<String>,
}

impl Proxy {
    /// Start a proxy that trusts `origin`'s CA for origin certificates.
    pub async fn start(origin: &Origin, args: &[&str]) -> Proxy {
        Self::start_trusting(Some(origin.ca_file.clone()), args, Listen::Tcp).await
    }

    /// Like [`Proxy::start`], listening as `listen` says.
    pub async fn start_listening(origin: &Origin, listen: Listen, args: &[&str]) -> Proxy {
        Self::start_trusting(Some(origin.ca_file.clone()), args, listen).await
    }

    /// Start a proxy for real sites: it checks origin certificates against
    /// the system store, as it does in use.
    pub async fn start_for_internet(listen: Listen, args: &[&str]) -> Proxy {
        Self::start_trusting(None, args, listen).await
    }

    /// Like [`Proxy::start`], with the cache in a directory under `parent`.
    /// The others keep theirs under the target directory, not in the
    /// system's temporary directory, which may be a tmpfs: there the cache
    /// cannot serve hits from the page cache, as it does in use.
    pub async fn start_with_cache_in(origin: &Origin, parent: &Path, args: &[&str]) -> Proxy {
        let origin_ca = Some(origin.ca_file.clone());
        Self::start_in(origin_ca, args, Listen::Tcp, parent, None).await
    }

    /// Like [`Proxy::start_listening`] with [`Listen::SocketOnly`], as the
    /// user service runs it: systemd runs it as a transient user unit,
    /// with the sandboxing of `contrib/systemd/local-proxy.service`. `None`
    /// where no systemd user manager answers.
    pub async fn start_sandboxed(origin: &Origin, args: &[&str]) -> Option<Proxy> {
        Self::start_sandboxed_with(origin, &[], args).await
    }

    /// Like [`Proxy::start_sandboxed`], with `properties` (`Key=value`)
    /// added to the user unit's sandboxing.
    pub async fn start_sandboxed_with(
        origin: &Origin,
        properties: &[&str],
        args: &[&str],
    ) -> Option<Proxy> {
        if !systemd_user_manager() {
            return None;
        }
        let origin_ca = Some(origin.ca_file.clone());
        let parent = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let sandbox = Some(properties.iter().map(|p| p.to_string()).collect());
        Some(Self::start_in(origin_ca, args, Listen::SocketOnly, parent, sandbox).await)
    }

    async fn start_trusting(origin_ca: Option<PathBuf>, args: &[&str], listen: Listen) -> Proxy {
        let parent = Path::new(env!("CARGO_TARGET_TMPDIR"));
        Self::start_in(origin_ca, args, listen, parent, None).await
    }

    async fn start_in(
        origin_ca: Option<PathBuf>,
        args: &[&str],
        listen: Listen,
        cache_parent: &Path,
        sandbox: Option<Vec<String>>,
    ) -> Proxy {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tempfile::Builder::new()
            .prefix("cache")
            .tempdir_in(cache_parent)
            .unwrap();
        let mut proxy = Proxy {
            child: None,
            port: 0,
            dir: tmp.path().to_path_buf(),
            args: args.iter().map(|s| s.to_string()).collect(),
            origin_ca,
            listen,
            _tmp: Some(tmp),
            cache,
            sandbox,
            unit: None,
        };
        proxy.spawn().await;
        proxy
    }

    /// The Unix socket, with [`Listen::TcpAndSocket`] or
    /// [`Listen::SocketOnly`].
    pub fn socket(&self) -> PathBuf {
        self.dir.join("run").join("proxy.sock")
    }

    /// A SOCKS5 tunnel to `host:port` through the proxy's Unix socket.
    pub async fn tunnel(&self, host: &str, port: u16) -> UnixStream {
        let mut stream = UnixStream::connect(self.socket()).await.unwrap();
        let reply = socks_connect(&mut stream, host, port).await.unwrap();
        assert_eq!(reply, 0, "SOCKS reply to CONNECT {host}:{port}");
        stream
    }

    /// Kill the proxy (as a crash would) and start it again on the same
    /// directories.
    pub async fn restart(&mut self) {
        self.kill();
        self.spawn().await;
    }

    /// Start the proxy on a free port. The port is only known to be free
    /// when it is picked, so another test may take it first: the proxy is
    /// ready when its own status page answers, and a port someone else
    /// answers on is given up for another.
    async fn spawn(&mut self) {
        for _ in 0..10 {
            let port = free_port();
            self.launch(port);
            if self.wait_ready(port).await {
                self.port = port;
                return;
            }
            self.kill();
        }
        panic!("could not start the proxy on a free port");
    }

    fn launch(&mut self, port: u16) {
        let conf = self.dir.join("pingora.yaml");
        std::fs::write(
            &conf,
            format!(
                "---\nversion: 1\nthreads: 2\npid_file: {dir}/pingora.pid\nupgrade_sock: {dir}/upgrade.sock\n",
                dir = self.dir.display()
            ),
        )
        .unwrap();
        let log = std::fs::File::create(self.dir.join("proxy.log")).unwrap();
        let binary = env!("CARGO_BIN_EXE_local-proxy");
        let mut command = if let Some(properties) = &self.sandbox {
            let (command, unit) = systemd_run(properties);
            self.unit = Some(unit);
            command
        } else {
            Command::new(binary)
        };
        if self.listen != Listen::SocketOnly {
            command.arg("--listen").arg(format!("127.0.0.1:{port}"));
        }
        if self.listen != Listen::Tcp {
            command.arg("--socket").arg(self.socket());
        }
        command
            .arg("--cache-dir")
            .arg(self.cache.path())
            .arg("--ca-dir")
            .arg(self.dir.join("ca"));
        if let Some(ca) = &self.origin_ca {
            command.arg("--upstream-ca-file").arg(ca);
        }
        let child = command
            .arg("-c")
            .arg(&conf)
            .args(&self.args)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .expect("cannot start the proxy");
        self.child = Some(child);
    }

    /// True once the proxy answers on `port`; false if something else does.
    async fn wait_ready(&mut self, port: u16) -> bool {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                panic!("proxy exited with {status}; log:\n{}", self.log());
            }
            assert!(
                Instant::now() < deadline,
                "proxy did not start; log:\n{}",
                self.log()
            );
            if self.listen == Listen::SocketOnly {
                if self.socket_ready().await {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            if let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)).await {
                let probe = "GET http://local-proxy/ HTTP/1.1\r\nHost: local-proxy\r\nConnection: close\r\n\r\n";
                let mut reply = Vec::new();
                let exchanged = async {
                    tcp.write_all(probe.as_bytes()).await?;
                    tcp.read_to_end(&mut reply).await
                };
                let _ = tokio::time::timeout(Duration::from_secs(2), exchanged).await;
                return String::from_utf8_lossy(&reply).contains("<h1>local-proxy</h1>");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Whether the status page answers through the socket.
    async fn socket_ready(&self) -> bool {
        let Ok(mut stream) = UnixStream::connect(self.socket()).await else {
            return false;
        };
        let exchanged = async {
            if socks_connect(&mut stream, "local-proxy", 80).await? != 0 {
                return Ok(Vec::new());
            }
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: local-proxy\r\nConnection: close\r\n\r\n")
                .await?;
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        };
        matches!(
            tokio::time::timeout(Duration::from_secs(2), exchanged).await,
            Ok(Ok(reply)) if String::from_utf8_lossy(&reply).contains("<h1>local-proxy</h1>")
        )
    }

    fn kill(&mut self) {
        if let Some(unit) = self.unit.take() {
            let _ = Command::new("systemctl")
                .args(["--user", "kill", "--signal=SIGKILL", &unit])
                .stderr(Stdio::null())
                .status();
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("proxy.log")).unwrap_or_default()
    }

    /// The proxy's access log so far: one entry per request.
    pub fn access_log(&self) -> Vec<Access> {
        self.log()
            .lines()
            .filter_map(|line| {
                let (_, entry) = line.split_once(" access] ")?;
                let mut fields = entry.split(' ');
                Some(Access {
                    method: fields.next()?.to_string(),
                    url: fields.next()?.to_string(),
                    status: fields.next()?.parse().ok()?,
                    cache: fields.next()?.to_string(),
                })
            })
            .collect()
    }

    pub fn ca_pem(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("ca").join("ca.crt")).unwrap()
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// A client that goes through the proxy and trusts its CA.
    pub fn client(&self) -> reqwest::Client {
        self.client_trusting(&[&self.ca_pem()])
    }

    pub fn client_trusting(&self, cas: &[&[u8]]) -> reqwest::Client {
        let mut builder = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(self.url()).unwrap())
            .tls_built_in_root_certs(false)
            .timeout(Duration::from_secs(10));
        for ca in cas {
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(ca).unwrap());
        }
        builder.build().unwrap()
    }

    /// Open a raw connection to the proxy.
    pub async fn connect(&self) -> TcpStream {
        TcpStream::connect(("127.0.0.1", self.port)).await.unwrap()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Whether a systemd user manager answers, to run the proxy as a transient
/// user unit.
pub fn systemd_user_manager() -> bool {
    Command::new("systemctl")
        .args(["--user", "show-environment"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// A command that runs the proxy binary, given as its further arguments, as
/// a transient user unit under the user unit's sandboxing plus `properties`,
/// and the unit's name. systemd-run waits for the unit and passes its
/// output on, and its exit status.
fn systemd_run(properties: &[String]) -> (Command, String) {
    static UNITS: AtomicUsize = AtomicUsize::new(0);
    let unit = format!(
        "local-proxy-test-{}-{}",
        std::process::id(),
        UNITS.fetch_add(1, Ordering::Relaxed)
    );
    let mut command = Command::new("systemd-run");
    command
        .args(["--user", "--quiet", "--collect", "--pipe", "--wait"])
        .arg(format!("--unit={unit}"))
        .arg("--setenv=RUST_LOG=info");
    for setting in user_unit_sandboxing().iter().chain(properties) {
        command.arg(format!("--property={setting}"));
    }
    command.arg("--").arg(env!("CARGO_BIN_EXE_local-proxy"));
    (command, unit)
}

/// Run the proxy on a socket alone, with a new cache under the target
/// directory, as [`Proxy::start_sandboxed_with`] would, and wait for it to
/// exit, for a proxy that must refuse to start: what it wrote to stderr,
/// or `None` where no systemd user manager answers. Panics if it is still
/// running after 20 s.
pub async fn sandboxed_exit(properties: &[&str], args: &[&str]) -> Option<String> {
    if !systemd_user_manager() {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let cache = tempfile::Builder::new()
        .prefix("cache")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let properties: Vec<String> = properties.iter().map(|p| p.to_string()).collect();
    let (command, unit) = systemd_run(&properties);
    let mut command = tokio::process::Command::from(command);
    let child = command
        .arg("--socket")
        .arg(dir.path().join("proxy.sock"))
        .arg("--cache-dir")
        .arg(cache.path())
        .arg("--ca-dir")
        .arg(dir.path().join("ca"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("cannot start systemd-run");
    let exited = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output()).await;
    let Ok(output) = exited else {
        let _ = Command::new("systemctl")
            .args(["--user", "kill", "--signal=SIGKILL", &unit])
            .stderr(Stdio::null())
            .status();
        panic!("the proxy is still running after 20 s, under {properties:?}");
    };
    let output = output.unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "the proxy exited successfully: {stderr}"
    );
    Some(stderr)
}

/// The settings under "# Sandboxing" in `contrib/systemd/local-proxy.service`,
/// up to the next blank line, as `Key=value`.
fn user_unit_sandboxing() -> Vec<String> {
    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/contrib/systemd/local-proxy.service"
    );
    let unit = std::fs::read_to_string(unit).unwrap();
    let settings: Vec<String> = unit
        .lines()
        .skip_while(|line| !line.starts_with("# Sandboxing"))
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| !line.starts_with('#'))
        .map(str::to_string)
        .collect();
    assert!(!settings.is_empty(), "no sandboxing found in {unit}");
    settings
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// One line of the proxy's access log.
#[derive(Debug, Clone)]
pub struct Access {
    pub method: String,
    pub url: String,
    pub status: u16,
    /// The `x-cache-status` the request got: `hit`, `miss`, …
    pub cache: String,
}

// ---------------------------------------------------------------------------
// Responses

pub struct Got {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: String,
}

impl Got {
    pub fn cache(&self) -> &str {
        self.header("x-cache-status")
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap())
            .unwrap_or("")
    }
}

pub async fn get(client: &reqwest::Client, url: &str, headers: &[(&str, &str)]) -> Got {
    let mut req = client.get(url);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = req
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {url}: {e:?}"));
    Got {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp.text().await.unwrap(),
    }
}

pub async fn post(
    client: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Got {
    let mut req = client.post(url).body(body.to_string());
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = req
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST {url}: {e:?}"));
    Got {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp.text().await.unwrap(),
    }
}

/// Send raw bytes on a connection and read one response head and its
/// `Content-Length` body.
pub async fn exchange<S>(stream: &mut S, request: &str) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await.unwrap();
    read_response(stream).await
}

pub async fn read_response<S>(stream: &mut S) -> String
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert!(
            n == 1,
            "connection closed after {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).unwrap();
    let length = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).await.unwrap();
    head + &String::from_utf8_lossy(&body)
}

/// Open a SOCKS5 tunnel to `host:port` over `stream`, without
/// authentication; the reply code (0 is success).
pub async fn socks_connect<S>(stream: &mut S, host: &str, port: u16) -> std::io::Result<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(&[5, 1, 0]).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice != [5, 0] {
        return Err(std::io::Error::other(format!(
            "SOCKS method choice {choice:?}"
        )));
    }
    let mut request = vec![5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    Ok(reply[1])
}

/// TLS to `host` over an established tunnel, trusting `ca_pem`.
pub async fn tls_over<S>(tcp: S, host: &str, ca_pem: &[u8]) -> tokio_openssl::SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .cert_store_mut()
        .add_cert(X509::from_pem(ca_pem).unwrap())
        .unwrap();
    connector.set_alpn_protos(b"\x08http/1.1").unwrap();
    let ssl = connector
        .build()
        .configure()
        .unwrap()
        .into_ssl(host)
        .unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls)
        .connect()
        .await
        .expect("TLS through the tunnel");
    tls
}

// ---------------------------------------------------------------------------
// Certificates for the origin

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn serial() -> openssl::asn1::Asn1Integer {
    let mut bn = BigNum::new().unwrap();
    bn.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    bn.to_asn1_integer().unwrap()
}

fn make_ca(cn: &str) -> (X509, PKey<Private>) {
    let key = key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&serial()).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    b.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}

fn make_leaf(ca: &X509, ca_key: &PKey<Private>, hosts: &[&str]) -> (X509, PKey<Private>) {
    let key = key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, hosts[0]).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(&serial()).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(ca.subject_name()).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let mut san = SubjectAlternativeName::new();
    for host in hosts {
        san.dns(host);
    }
    let san = san
        .ip("127.0.0.1")
        .build(&b.x509v3_context(Some(ca), None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(ca_key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}
