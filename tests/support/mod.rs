//! Test fixtures: a scripted origin (HTTP and HTTPS), the proxy binary in
//! its own directories, and clients that go through it.

#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{Ssl, SslAcceptor, SslConnector, SslMethod};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Origin

/// A local origin with one behaviour per path, counting the requests it gets.
pub struct Origin {
    pub http_port: u16,
    pub https_port: u16,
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
        let (cert, key) = make_leaf(&ca, &ca_key, "localhost");
        let ca_pem = ca.to_pem().unwrap();
        let ca_file = dir.path().join("origin-ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = Arc::new(acceptor.build());

        let hits = Arc::new(Mutex::new(HashMap::new()));
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http.local_addr().unwrap().port();
        let https_port = https.local_addr().unwrap().port();

        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = http.accept().await.unwrap();
                let h = h.clone();
                tokio::spawn(async move { serve(tcp, h).await });
            }
        });
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = https.accept().await.unwrap();
                let (h, acceptor) = (h.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let ssl = Ssl::new(acceptor.context()).unwrap();
                    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
                    if Pin::new(&mut tls).accept().await.is_ok() {
                        serve(tls, h).await;
                    }
                });
            }
        });
        Origin {
            http_port,
            https_port,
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

async fn serve<S>(io: S, hits: Arc<Mutex<HashMap<String, usize>>>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req: Request<hyper::body::Incoming>| {
        let hits = hits.clone();
        async move {
            let (parts, body) = req.into_parts();
            let body = body
                .collect()
                .await
                .map(|b| b.to_bytes())
                .unwrap_or_default();
            Ok::<_, Infallible>(respond(Request::from_parts(parts, body), &hits))
        }
    });
    let _ = http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .await;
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

// The empty icon keeps browsers from asking for `/favicon.ico`.
const PAGE_HTML: &[u8] = b"<!doctype html><html><head><meta charset=utf-8><title>loading</title>\
<link rel=icon href=\"data:,\">\
<link rel=stylesheet href=/style.css><script src=/app.js></script></head>\
<body><img src=/logo.png alt=''><p>local-proxy test page</p></body></html>";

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

/// The proxy binary, running with its own cache and CA directories.
pub struct Proxy {
    child: Option<Child>,
    pub port: u16,
    pub dir: PathBuf,
    args: Vec<String>,
    origin_ca: PathBuf,
    _tmp: Option<TempDir>,
}

impl Proxy {
    /// Start a proxy that trusts `origin`'s CA for origin certificates.
    pub async fn start(origin: &Origin, args: &[&str]) -> Proxy {
        let tmp = tempfile::tempdir().unwrap();
        let mut proxy = Proxy {
            child: None,
            port: 0,
            dir: tmp.path().to_path_buf(),
            args: args.iter().map(|s| s.to_string()).collect(),
            origin_ca: origin.ca_file.clone(),
            _tmp: Some(tmp),
        };
        proxy.spawn().await;
        proxy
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
        let child = Command::new(env!("CARGO_BIN_EXE_local-proxy"))
            .arg("--listen")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--cache-dir")
            .arg(self.dir.join("cache"))
            .arg("--ca-dir")
            .arg(self.dir.join("ca"))
            .arg("--upstream-ca-file")
            .arg(&self.origin_ca)
            .arg("-c")
            .arg(&conf)
            .args(&self.args)
            .env("RUST_LOG", "info")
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

    fn kill(&mut self) {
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

/// TLS to `host` over an established tunnel, trusting `ca_pem`.
pub async fn tls_over(
    tcp: TcpStream,
    host: &str,
    ca_pem: &[u8],
) -> tokio_openssl::SslStream<TcpStream> {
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

fn make_leaf(ca: &X509, ca_key: &PKey<Private>, host: &str) -> (X509, PKey<Private>) {
    let key = key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, host).unwrap();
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
    let san = SubjectAlternativeName::new()
        .dns(host)
        .ip("127.0.0.1")
        .build(&b.x509v3_context(Some(ca), None))
        .unwrap();
    b.append_extension(san).unwrap();
    b.sign(ca_key, MessageDigest::sha256()).unwrap();
    (b.build(), key)
}
