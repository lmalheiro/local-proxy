//! The HTTP side of the proxy: routing, the cache, and the rewrite that
//! keeps the browser from caching (PLAN.md §5.3–§5.8).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use durable_cache::FsCache;
use http::HeaderValue;
use http::header::{ACCEPT_ENCODING, HOST, SET_COOKIE, UPGRADE};
use pingora::cache::eviction::simple_lru::Manager;
use pingora::cache::filters::request_cacheable;
use pingora::cache::key::HashBinary;
use pingora::cache::lock::CacheKeyLockImpl;
use pingora::cache::{CacheKey, CacheMeta, CachePhase, ForcedFreshness, HitHandler, RespCacheable};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::HttpModules;
use pingora::modules::http::compression::ResponseCompressionBuilder;
use pingora::protocols::TcpKeepalive;
use pingora::protocols::tls::CaType;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType, Result};

use crate::admin;
use crate::ads;
use crate::cache_policy::{self, CacheMode};
use crate::target::{
    ADMIN_HOST, Scheme, Target, TunnelInfo, is_own_address, parse_absolute_form, split_authority,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// TCP keepalive on connections to origins. Probes after a minute of
/// silence keep a router from forgetting a long-lived connection, such as a
/// WebSocket's; and data left unacknowledged for 20 s closes a connection
/// that died anyway, instead of the kernel's quarter of an hour, so that
/// pingora retries the request on a new one.
fn tcp_keepalive() -> TcpKeepalive {
    TcpKeepalive {
        idle: Duration::from_secs(60),
        interval: Duration::from_secs(15),
        count: 4,
        #[cfg(target_os = "linux")]
        user_timeout: Duration::from_secs(20),
    }
}

/// Everything the proxy needs, fixed at startup.
pub struct ProxySettings {
    pub cache: &'static FsCache,
    pub eviction: &'static Manager,
    pub lock: &'static CacheKeyLockImpl,
    pub max_object_size: usize,
    pub mode: CacheMode,
    /// The TCP listener's address, if there is one.
    pub listen: Option<SocketAddr>,
    pub upstream_ca: Option<Arc<CaType>>,
    /// Remove YouTube's ads (`--no-ads`).
    pub no_ads: bool,
    /// Addresses to use instead of looking these hosts up (tests).
    pub resolve: Vec<(String, IpAddr)>,
    /// How long to wait for each read of a request body from the browser.
    pub client_read_timeout: Duration,
    /// How long a connection to an origin may wait unused for its next
    /// request. One idle for long may have died without a word: a router
    /// forgets idle connections, and Cloudflare silently drops the packets
    /// of one it no longer knows, so a request sent on it would hang until
    /// the kernel gives up, a quarter of an hour later. Firefox, likewise,
    /// pings an HTTP/2 connection idle for over 58 s before it trusts it.
    pub upstream_idle_timeout: Duration,
    pub admin: admin::Info,
}

#[derive(Default)]
pub struct Stats {
    pub requests: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub revalidated: AtomicU64,
    /// Responses that YouTube ads were removed from.
    pub ads_removed: AtomicU64,
}

pub struct LocalProxy {
    settings: ProxySettings,
    stats: Stats,
}

impl LocalProxy {
    pub fn new(settings: ProxySettings) -> Self {
        Self {
            settings,
            stats: Stats::default(),
        }
    }

    /// Decide where a request goes.
    fn route(&self, session: &Session) -> Route {
        let req = session.req_header();

        // Inside a tunnel (intercepted TLS, or plain HTTP through SOCKS): the
        // request must name the tunnel's host, or one origin could fill
        // another's cache entries.
        if let Some((tunnel, scheme)) = tunnel_info(session) {
            let authority = req
                .uri
                .authority()
                .map(|a| a.as_str())
                .or_else(|| req.headers.get(HOST).and_then(|h| h.to_str().ok()));
            let Some((host, port)) = authority.and_then(split_authority) else {
                return Route::Reject(400);
            };
            if host != tunnel.host || port.unwrap_or(scheme.default_port()) != tunnel.port {
                return Route::Reject(421);
            }
            let target = Target {
                scheme,
                host,
                port: tunnel.port,
            };
            if self.is_admin(&target) {
                return Route::Admin;
            }
            return Route::Origin(target, None);
        }

        // A proxy request: `GET http://host/path`.
        if let Some((target, origin_form)) = parse_absolute_form(req.raw_path()) {
            if self.is_admin(&target) {
                return Route::Admin;
            }
            return Route::Origin(target, Some(origin_form));
        }

        // An ordinary request sent to the proxy itself.
        Route::Admin
    }

    fn is_admin(&self, target: &Target) -> bool {
        if target.host == ADMIN_HOST {
            return true;
        }
        let Some(listen) = self.settings.listen else {
            return false;
        };
        target.port == listen.port()
            && (target.host == "localhost"
                || target
                    .host
                    .parse()
                    .is_ok_and(|ip| is_own_address(listen, SocketAddr::new(ip, target.port))))
    }

    async fn resolve(&self, target: &Target) -> Result<SocketAddr> {
        let host = target.host.to_ascii_lowercase();
        if let Some((_, ip)) = self.settings.resolve.iter().find(|(h, _)| *h == host) {
            return Ok(SocketAddr::new(*ip, target.port));
        }
        let addrs = tokio::net::lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|e| {
                Error::because(
                    ErrorType::HTTPStatus(502),
                    format!("cannot resolve {}", target.host),
                    e,
                )
            })?;
        // pingora connects to one address. Prefer IPv4: a host with an IPv6
        // address but no working IPv6 route is more common than the reverse.
        let mut chosen: Option<SocketAddr> = None;
        for addr in addrs {
            if let Some(listen) = self.settings.listen
                && is_own_address(listen, addr)
            {
                return Error::e_explain(
                    ErrorType::HTTPStatus(508),
                    format!("{target} is this proxy"),
                );
            }
            if chosen.is_none_or(|c| c.is_ipv6() && addr.is_ipv4()) {
                chosen = Some(addr);
            }
        }
        chosen.ok_or_else(|| {
            Error::explain(
                ErrorType::HTTPStatus(502),
                format!("{} has no address", target.host),
            )
        })
    }
}

enum Route {
    /// Forward to this origin; for an absolute-form request, with this
    /// origin-form target.
    Origin(Target, Option<Vec<u8>>),
    /// The proxy's own pages.
    Admin,
    /// Answer with this status.
    Reject(u16),
}

/// The tunnel a request arrived through, and the scheme of its requests: an
/// intercepted TLS tunnel carries it in its TLS digest, a SOCKS tunnel with
/// plain HTTP in its proxy digest.
fn tunnel_info(session: &Session) -> Option<(&TunnelInfo, Scheme)> {
    let digest = session.digest()?;
    if let Some(tunnel) = digest
        .ssl_digest
        .as_ref()
        .and_then(|ssl| ssl.extension.get::<TunnelInfo>())
    {
        return Some((tunnel, Scheme::Https));
    }
    let tunnel = digest
        .proxy_digest
        .as_ref()?
        .user_data
        .as_ref()?
        .downcast_ref::<TunnelInfo>()?;
    Some((tunnel, Scheme::Http))
}

#[derive(Default)]
pub struct Ctx {
    target: Option<Target>,
    /// For an absolute-form request, the origin-form target sent upstream.
    origin_form: Option<Vec<u8>>,
    /// Private mode: the origin's cookies, for the miss response (§5.6).
    set_cookies: Vec<HeaderValue>,
    /// `--no-ads`: the response is cleaned of YouTube's ads (§5.12).
    ads: Option<ads::Kind>,
}

impl Ctx {
    fn target(&self) -> Result<&Target> {
        self.target
            .as_ref()
            .ok_or_else(|| Error::explain(ErrorType::InternalError, "request has no target"))
    }
}

#[async_trait]
impl ProxyHttp for LocalProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx::default()
    }

    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        // pingora's default: response compression, turned off.
        modules.add_module(ResponseCompressionBuilder::enable(0));
        if self.settings.no_ads {
            modules.add_module(Box::new(ads::CleanerBuilder));
        }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        // Once upgraded, a WebSocket is read from the browser like a request
        // body, and a page may not send anything for minutes: pingora's read
        // timeout would close it. The origin side has no read timeout.
        let timeout =
            (!is_websocket(session.req_header())).then_some(self.settings.client_read_timeout);
        session.set_read_timeout(timeout);
        match self.route(session) {
            Route::Origin(target, origin_form) => {
                if self.settings.no_ads {
                    let req = session.req_header();
                    let path = origin_form.as_deref().unwrap_or(req.raw_path());
                    ctx.ads = ads::kind_for(&target, req, path);
                    if let Some(kind) = ctx.ads
                        && let Some(cleaner) =
                            session.downstream_modules_ctx.get_mut::<ads::Cleaner>()
                    {
                        cleaner.clean(kind);
                    }
                }
                ctx.target = Some(target);
                ctx.origin_form = origin_form;
                Ok(false)
            }
            Route::Admin => {
                admin::serve(session, &self.settings.admin, &self.stats).await?;
                Ok(true)
            }
            Route::Reject(status) => {
                session.respond_error(status).await?;
                Ok(true)
            }
        }
    }

    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<()> {
        let req = session.req_header();
        if ctx.target.is_none() || !request_cacheable(req) || req.headers.contains_key(UPGRADE) {
            return Ok(());
        }
        // A cleaned response is not the origin's, and is fetched
        // uncompressed: it is not stored.
        if ctx.ads.is_some() {
            return Ok(());
        }
        let s = &self.settings;
        session
            .cache
            .enable(s.cache, Some(s.eviction), None, Some(s.lock), None);
        session.cache.set_max_file_size_bytes(s.max_object_size);
        Ok(())
    }

    fn cache_key_callback(&self, session: &Session, ctx: &mut Ctx) -> Result<CacheKey> {
        let path_and_query = match &ctx.origin_form {
            Some(origin_form) => origin_form.as_slice(),
            None => session.req_header().raw_path(),
        };
        Ok(CacheKey::new(ctx.target()?.url(path_and_query), ""))
    }

    async fn cache_hit_filter(
        &self,
        session: &mut Session,
        _meta: &CacheMeta,
        _hit_handler: &mut HitHandler,
        is_fresh: bool,
        _ctx: &mut Ctx,
    ) -> Result<Option<ForcedFreshness>> {
        // A reload asks for a fresh copy: revalidate (usually a 304).
        if is_fresh && cache_policy::wants_revalidation(session.req_header()) {
            return Ok(Some(ForcedFreshness::ForceExpired));
        }
        Ok(None)
    }

    fn response_cache_filter(
        &self,
        session: &Session,
        resp: &ResponseHeader,
        _ctx: &mut Ctx,
    ) -> Result<RespCacheable> {
        Ok(cache_policy::response_cacheability(
            session.req_header(),
            resp,
            self.settings.mode,
            SystemTime::now(),
        ))
    }

    fn cache_vary_filter(
        &self,
        meta: &CacheMeta,
        _ctx: &mut Ctx,
        req: &RequestHeader,
    ) -> Option<HashBinary> {
        cache_policy::variance(meta.response_header(), req, self.settings.mode)
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let target = ctx.target()?;
        let addr = self.resolve(target).await?;
        let mut peer = HttpPeer::new(addr, target.scheme == Scheme::Https, target.sni());
        // Offer HTTP/2 to TLS origins, falling back to HTTP/1.1. A WebSocket
        // handshake is an HTTP/1.1 upgrade: over HTTP/2 the origin would
        // answer it as a plain GET.
        if is_websocket(session.req_header()) {
            peer.options.set_http_version(1, 1);
        } else {
            peer.options.set_http_version(2, 1);
        }
        peer.options.connection_timeout = Some(CONNECT_TIMEOUT);
        peer.options.total_connection_timeout = Some(TOTAL_CONNECT_TIMEOUT);
        peer.options.idle_timeout = Some(self.settings.upstream_idle_timeout);
        peer.options.tcp_keepalive = Some(tcp_keepalive());
        if let Some(ca) = &self.settings.upstream_ca {
            peer.options.ca = Some(ca.clone());
        }
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // An absolute-form request goes to the origin in origin-form, with
        // the target's host (RFC 9112 §3.2.2).
        if let Some(origin_form) = &ctx.origin_form {
            upstream_request.set_raw_path(origin_form)?;
            upstream_request.insert_header(HOST, ctx.target()?.authority())?;
        }
        // The proxy reads the body to clean it, so it asks for it
        // uncompressed.
        if ctx.ads.is_some() {
            upstream_request.remove_header(&ACCEPT_ENCODING);
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // Responses are stored without their cookies, and pingora serves a
        // miss from the stored copy: keep them to put back (§5.6).
        ctx.set_cookies = upstream_response
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .cloned()
            .collect();
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if !ctx.set_cookies.is_empty() && !response.headers.contains_key(SET_COOKIE) {
            for cookie in ctx.set_cookies.drain(..) {
                response.append_header(SET_COOKIE, cookie)?;
            }
        }
        cache_policy::forbid_browser_caching(response)?;
        response.insert_header(
            "x-cache-status",
            cache_policy::cache_status(&session.cache.phase()),
        )?;
        Ok(())
    }

    fn suppress_error_log(&self, _session: &Session, _ctx: &Ctx, error: &Error) -> bool {
        // Our own refusals (unknown host, loops) are expected while browsing;
        // the access log records them.
        matches!(error.etype(), ErrorType::HTTPStatus(_))
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Ctx) {
        let Some(target) = &ctx.target else { return };
        let phase = session.cache.phase();
        let counter = match &phase {
            CachePhase::Hit | CachePhase::Stale | CachePhase::StaleUpdating => {
                Some(&self.stats.hits)
            }
            CachePhase::Miss | CachePhase::Expired => Some(&self.stats.misses),
            CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => {
                Some(&self.stats.revalidated)
            }
            _ => None,
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        let status = session
            .response_written()
            .map_or(0, |resp| resp.status.as_u16());
        let path = match &ctx.origin_form {
            Some(origin_form) => String::from_utf8_lossy(origin_form),
            None => String::from_utf8_lossy(session.req_header().raw_path()),
        };
        let method = session.req_header().method.as_str().to_owned();
        let cache = cache_policy::cache_status(&phase);
        let ads_removed = session
            .downstream_modules_ctx
            .get::<ads::Cleaner>()
            .is_some_and(|cleaner| cleaner.removed);
        let note = if ads_removed {
            self.stats.ads_removed.fetch_add(1, Ordering::Relaxed);
            " ads-removed"
        } else {
            ""
        };
        match error {
            Some(e) => {
                log::info!(target: "access", "{method} {target}{path} {status} {cache}{note} error: {e}")
            }
            None => log::info!(target: "access", "{method} {target}{path} {status} {cache}{note}"),
        }
    }
}

/// A WebSocket handshake: the only upgrade pingora forwards by default.
fn is_websocket(req: &RequestHeader) -> bool {
    req.headers
        .get(UPGRADE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}
