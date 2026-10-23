//! The connection handler in front of pingora's HTTP proxy (PLAN.md §5.1).
//!
//! pingora answers `CONNECT` with 405, so every request is looked at here
//! first: a `CONNECT` becomes a tunnel, which is either intercepted (TLS is
//! terminated with a minted certificate and the requests inside go through
//! the same HTTP proxy) or passed through untouched. Anything else is plain
//! HTTP and goes straight to the HTTP proxy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::apps::{HttpPersistentSettings, HttpServerApp, ServerApp};
use pingora::protocols::http::ServerSession;
use pingora::protocols::l4::stream::Stream as L4Stream;
use pingora::protocols::{GetSocketDigest, Stream};
use pingora::proxy::HttpProxy;
use pingora::server::ShutdownWatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::TunnelPolicy;
use crate::mitm::Mitm;
use crate::proxy::LocalProxy;
use crate::target::{is_own_address, split_authority};

/// How long an idle client connection is kept open between requests.
const KEEPALIVE: Duration = Duration::from_secs(60);
/// How long a client has to start TLS once its tunnel is open.
const TLS_START_TIMEOUT: Duration = Duration::from_secs(30);
/// How long connecting a passed-through tunnel to its origin may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest `CONNECT` request head accepted.
const MAX_HEAD: usize = 16 * 1024;
/// First byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

pub struct Frontend {
    http: Arc<HttpProxy<LocalProxy>>,
    mitm: Option<Mitm>,
    policy: TunnelPolicy,
    allow_remote: bool,
    listen: SocketAddr,
}

impl Frontend {
    pub fn new(
        http: Arc<HttpProxy<LocalProxy>>,
        mitm: Option<Mitm>,
        policy: TunnelPolicy,
        allow_remote: bool,
        listen: SocketAddr,
    ) -> Self {
        Self {
            http,
            mitm,
            policy,
            allow_remote,
            listen,
        }
    }

    /// Handle a `CONNECT`; the connection is the tunnel's from here on.
    async fn tunnel(&self, mut client: L4Stream, authority: &str, shutdown: &ShutdownWatch) {
        let Some((host, Some(port))) = split_authority(authority) else {
            respond(&mut client, "400 Bad Request").await;
            return;
        };

        if !(self.mitm.is_some() && self.policy.should_intercept(&host, port)) {
            self.pass_through(client, &host, port).await;
            return;
        }

        if !respond(&mut client, "200 Connection Established").await {
            return;
        }
        // Only TLS can be intercepted; anything else goes through as is.
        let mut first = [0u8; 1];
        match tokio::time::timeout(TLS_START_TIMEOUT, client.read(&mut first)).await {
            Ok(Ok(1)) => client.rewind(&first),
            _ => return,
        }
        if first[0] != TLS_HANDSHAKE {
            log::debug!("tunnel to {host}:{port} does not start with TLS; passing it through");
            if let Some(origin) = self.connect_origin(&host, port).await {
                splice(client, origin).await;
            }
            return;
        }

        let mitm = self.mitm.as_ref().expect("checked above");
        let tls = match mitm.accept(client, &host, port).await {
            Ok(tls) => tls,
            Err(e) => {
                // Usually the browser does not trust the local CA yet.
                log::info!("TLS handshake with the browser for {host}:{port} failed: {e}");
                return;
            }
        };
        let stream: Stream = Box::new(tls);
        // pingora serves the requests inside the tunnel, keep-alive included.
        let _ = ServerApp::process_new(&self.http, stream, shutdown).await;
    }

    /// A tunnel the proxy does not look into.
    async fn pass_through(&self, mut client: L4Stream, host: &str, port: u16) {
        let Some(origin) = self.connect_origin(host, port).await else {
            respond(&mut client, "502 Bad Gateway").await;
            return;
        };
        if respond(&mut client, "200 Connection Established").await {
            splice(client, origin).await;
        }
    }

    async fn connect_origin(&self, host: &str, port: u16) -> Option<tokio::net::TcpStream> {
        let connect = async {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
            let addrs: Vec<SocketAddr> = addrs.into_iter().filter(|a| !self.is_self(*a)).collect();
            tokio::net::TcpStream::connect(&addrs[..]).await
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Ok(Ok(stream)) => Some(stream),
            Ok(Err(e)) => {
                log::info!("cannot connect to {host}:{port}: {e}");
                None
            }
            Err(_) => {
                log::info!("connecting to {host}:{port} timed out");
                None
            }
        }
    }

    fn is_self(&self, addr: SocketAddr) -> bool {
        is_own_address(self.listen, addr)
    }

    fn client_allowed(&self, client: &L4Stream) -> bool {
        if self.allow_remote {
            return true;
        }
        let peer = client
            .get_socket_digest()
            .and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).copied());
        match peer {
            Some(addr) => addr.ip().is_loopback() || addr.ip().to_canonical().is_loopback(),
            None => false,
        }
    }
}

#[async_trait]
impl ServerApp for Frontend {
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let mut client = into_l4(stream)?;
        if !self.client_allowed(&client) {
            log::warn!("refused a client that is not on this machine (see --allow-remote)");
            return None;
        }
        let mut settings: Option<HttpPersistentSettings> = None;
        let mut reused = false;
        // The keep-alive loop pingora would run, with a look at each request
        // first, since a CONNECT may follow plain requests.
        loop {
            if reused && *shutdown.borrow() {
                return None;
            }
            let mut shutdown_changed = shutdown.clone();
            let head = tokio::select! {
                head = tokio::time::timeout(KEEPALIVE, read_head(&mut client)) => head,
                _ = shutdown_changed.changed(), if reused => return None,
            };
            match head {
                Ok(Ok(Head::Connect(authority))) => {
                    self.tunnel(client, &authority, shutdown).await;
                    return None;
                }
                Ok(Ok(Head::Http)) => {}
                Ok(Ok(Head::Invalid)) => {
                    respond(&mut client, "400 Bad Request").await;
                    return None;
                }
                // Closed, failed or idle for too long.
                _ => return None,
            }

            let mut session = ServerSession::new_http1(Box::new(client));
            let keepalive = (!*shutdown.borrow()).then_some(KEEPALIVE.as_secs());
            session.set_keepalive(keepalive);
            if let Some(settings) = settings.take() {
                settings.apply_to_session(&mut session);
            }
            let next = self.http.process_new_http(session, shutdown).await?;
            let (stream, next_settings) = next.consume();
            client = into_l4(stream)?;
            settings = next_settings;
            reused = true;
        }
    }

    async fn cleanup(&self) {
        self.http.http_cleanup().await;
    }
}

/// The TCP stream behind a pingora stream, so it can be peeked and rewound.
fn into_l4(stream: Stream) -> Option<L4Stream> {
    match stream.into_any().downcast::<L4Stream>() {
        Ok(l4) => Some(*l4),
        Err(_) => {
            log::error!("unexpected stream type from the listener");
            None
        }
    }
}

enum Head {
    /// A `CONNECT` with its target; its head has been consumed.
    Connect(String),
    /// Anything else; nothing has been consumed.
    Http,
    /// A `CONNECT` that does not parse.
    Invalid,
}

/// Read enough of the next request to tell a `CONNECT` from anything else.
/// Whatever is not part of a `CONNECT` head is put back on the stream.
async fn read_head(client: &mut L4Stream) -> std::io::Result<Head> {
    const CONNECT: &[u8] = b"CONNECT ";
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 2048];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        let prefix = buf.len().min(CONNECT.len());
        if buf[..prefix] != CONNECT[..prefix] {
            client.rewind(&buf);
            return Ok(Head::Http);
        }
        if buf.len() < CONNECT.len() {
            continue;
        }
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&buf) {
            Ok(httparse::Status::Complete(len)) => {
                let authority = request.path.unwrap_or_default().to_string();
                client.rewind(&buf[len..]);
                return Ok(Head::Connect(authority));
            }
            Ok(httparse::Status::Partial) if buf.len() < MAX_HEAD => continue,
            _ => return Ok(Head::Invalid),
        }
    }
}

/// Write a body-less response; false when the client is gone.
async fn respond(client: &mut L4Stream, status: &str) -> bool {
    let extra = if status.starts_with("200") {
        ""
    } else {
        "Content-Length: 0\r\nConnection: close\r\n"
    };
    let response = format!("HTTP/1.1 {status}\r\n{extra}\r\n");
    client.write_all(response.as_bytes()).await.is_ok() && client.flush().await.is_ok()
}

/// Copy bytes both ways until either side closes.
async fn splice(mut client: L4Stream, mut origin: tokio::net::TcpStream) {
    if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut origin).await {
        log::debug!("tunnel closed: {e}");
    }
}
