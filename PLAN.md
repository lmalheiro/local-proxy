# local-proxy — implementation plan

Implements [PROMPT.md](PROMPT.md): a local HTTP(S) proxy that browsers are
configured to use. It caches every cacheable response on disk (pingora-cache +
durable-cache) and rewrites responses so the browser itself caches nothing.

API names below were checked against the sources of `pingora-* 0.9.0` and
`durable-cache 0.1.1` (crates.io, 2026-10-22).

**Status (2026-10-22): phases 0–4 are implemented**, and so is most of
phase 5 (see [README.md](README.md) for usage). The implementation differs
from the original plan in these places, each corrected in its section below:

| Section | Planned | Implemented, and why |
|---|---|---|
| §5.4 | Strip `Proxy-*` headers and the browser's conditional headers ourselves | pingora 0.9 already does both (hop-by-hop policy; `filters::upstream::request_filter` on every cache-enabled request). |
| §5.4 | Use the first DNS answer | Prefer IPv4: pingora connects to a single address. |
| §5.5 | Private mode adds `Authorization` to the variance when present | Always added, even empty (finding 13). Without it, an anonymous request was served another user's response; the end-to-end test caught this. |
| §5.6 | Shared mode never stores responses with `Set-Cookie` | Both modes store them **without** the cookie. Many CDNs set tracking cookies on cacheable pages and images (Wikipedia, for example), so the original rule left much of the web uncached. |
| §5.11 | Intercept port 443 only by default | Every TLS tunnel by default; `--intercept-ports` narrows it. Sites on other ports (8443…) would otherwise never be cached. |
| §3 | — | Finding 12: tokio ≥ 1.54 crashes pingora 0.9.0 on every connection, so tokio is pinned below 1.54. |

---

## 1. What the spec requires

| Spec line | Consequence |
|---|---|
| Browsers are *configured* to use the proxy | An **explicit forward proxy** (browser proxy setting), not an iptables-redirect interceptor. "Transparent" is read as "pages behave the same". Plain HTTP arrives as absolute-form requests (`GET http://host/path`); HTTPS arrives as `CONNECT host:443`. |
| Proxy caches all cacheable content, and changes its headers | For HTTPS, the proxy must see the plaintext. That means **TLS interception**: a local CA that the browsers trust, and a certificate made on the fly for each host. Without it, HTTPS content (most of the web) can be neither cached nor modified. No browser setting avoids this (see below). |
| Browser caches none of it | Rewrite the response headers **after** the proxy has cached the response, on both hits and misses, to `Cache-Control: no-store`. |
| Use pingora, pingora-proxy, pingora-cache, durable-cache | `ProxyHttp` for the HTTP logic; `FsCache` (durable-cache) as the `Storage`; `simple_lru::Manager` for eviction; `hotupgrade::install` for recovery and hot upgrades. Pinned to the **pingora 0.9.x** line, which is what durable-cache supports. |

**Why configuring the browser is not enough for HTTPS.** For an `https://`
URL, a browser never sends the request itself to the proxy, whatever the
proxy setting: HTTP proxy, "secure" HTTPS proxy, PAC file or SOCKS. It sends
`CONNECT host:443` and then runs TLS directly with the origin through that
tunnel. The proxy only sees the host name and encrypted bytes. Those bytes
cannot be cached either, because every connection uses new session keys. An
HTTPS proxy setting only encrypts the hop from the browser to the proxy; the
`CONNECT` tunnel still runs inside it. The only way for the proxy to read
HTTPS responses is to terminate TLS itself, which is interception.

---

## 2. Architecture

```
 Browser ──TCP──▶ 127.0.0.1:3128
                    │
          ┌─────────▼──────────────────────────┐
          │ Frontend  (impl pingora ServerApp) │  peeks the first bytes
          └──┬───────────────────────────┬─────┘
             │ "CONNECT host:port"       │ anything else (absolute-form HTTP)
             ▼                           │
     reply "200 Connection Established"  │
             │                           │
     ┌───────┴─────────────┐             │
     │ intercept?          │             │
     ├─ no (bypass list,   │             │
     │  not TLS, odd port) ──▶ blind tunnel (copy_bidirectional)
     └─ yes ──▶ TLS handshake with a cert for the SNI host,
                signed by the local CA; the tunnel target goes
                into SslDigest.extension
                     │                   │
                     ▼                   ▼
          ┌──────────────────────────────────────────────┐
          │ HttpProxy<LocalProxy>  (pingora-proxy)       │
          │  request_filter       local admin pages      │
          │  request_cache_filter enable FsCache (GET/HEAD)
          │  cache_key_callback   scheme://host:port/p?q │
          │  cache_hit_filter     browser reload ⇒ revalidate
          │  upstream_peer        async DNS ⇒ HttpPeer   │
          │  upstream_request_filter origin-form, strip Proxy-*
          │  response_cache_filter RFC 9111 storability  │
          │  cache_vary_filter    Vary                   │
          │  response_filter      ⇒ Cache-Control: no-store
          └───────────────┬──────────────────────────────┘
                          ▼
          FsCache (durable-cache, on disk) + LRU eviction manager
          hotupgrade::install: recovery at startup, read-only hand-over
```

The two paths share one `Arc<HttpProxy<LocalProxy>>`, so plain HTTP and
intercepted HTTPS go through the same cache logic.

---

## 3. Findings from the sources that shape the design

1. **pingora rejects `CONNECT` with 405 by default.**
   `HttpServerOptions::allow_connect_method_proxying` only lets `CONNECT` into
   the normal proxy flow, as a blind tunnel. It cannot intercept TLS. So
   `CONNECT` is handled *before* pingora's HTTP layer, in a custom `ServerApp`
   that owns the `HttpProxy`. pingora documents this use: `pingora_proxy::http_proxy()`
   "is useful when you need to integrate `HttpProxy` into a custom accept loop".
2. **Absolute-form targets are kept verbatim.** For `GET http://host/p`,
   `RequestHeader::raw_path()` holds the whole URL, while `uri` holds only the
   path and `uri.authority()` is `None`. We must parse `raw_path()` to find the
   host, and call `set_uri(origin_form)` in `upstream_request_filter`.
   Otherwise the origin receives the absolute form.
3. **`HttpPeer::new` does a blocking DNS lookup and panics if it fails**
   (`to_socket_addrs().unwrap()`). Resolve with `tokio::net::lookup_host`
   first, then pass the resulting `SocketAddr` to `HttpPeer::new`.
4. **`response_filter` runs after caching and also on cache hits.**
   `upstream_response_filter` runs *before* caching. The browser-facing
   rewrite goes in `response_filter`. If it ran earlier, it would make
   everything uncacheable for the proxy too.
5. **`resp_cacheable` semantics.** It treats `no-store` and `private` as
   uncacheable. It stores `no-cache` and `max-age=0` responses as already
   stale, so they are revalidated (cheap 304s). It has **no heuristic
   freshness**: a response with only `Last-Modified` is not stored unless we
   add that rule (§5.6).
6. **TLS server hooks only work with openssl or boringssl.**
   `pingora_core::protocols::tls::server::handshake_with_callback(acceptor, io, &callbacks)`
   with an acceptor that has no certificate pauses the handshake and calls
   `TlsAccept::certificate_callback`. There we read the SNI and install a
   minted certificate with `tls::ext::ssl_use_certificate` and
   `ssl_use_private_key`. Then `handshake_complete_callback` returns an
   `Arc<dyn Any>`, which lands in `SslDigest.extension`. The HTTP hooks read
   it back through `session.digest()?.ssl_digest?.extension.get::<TunnelTarget>()`.
   That is how each request learns its tunnel's `host:port`. ⇒ Use the
   **`openssl`** feature. The rustls backend has no certificate callback.
7. **`Storage` methods take `&'static self`.** `FsCache`, the eviction
   manager and the cache lock are created once with `Box::leak`, as in the
   durable-cache example.
8. **durable-cache needs Linux and a local file system** (`flock` leases). It
   needs `hotupgrade::install` to rebuild the LRU view from disk at startup.
9. **`ServerConf::threads` defaults to 1.** Set it explicitly, for example
   to the number of CPUs, with `Server::new_with_opt_and_conf`.
10. **On a miss, the browser receives the *stored* header, not the
    upstream's.** durable-cache supports streaming reads while an object is
    being written. Because of that, pingora switches a miss to
    `ServeFromCache::CacheHeaderMiss` and builds the downstream header from
    the `CacheMeta` that `response_cache_filter` returned
    (`proxy_cache.rs`, `enable_miss`). So a header removed from the stored
    copy, such as `Set-Cookie`, is also missing from the miss response.
    It has to be added back in `response_filter` (§5.6).
11. **`cache_vary_filter` runs on every lookup, not only for `Vary`.** It
    is called with the stored `CacheMeta` and the current request whenever
    a primary slot is found, and again when a response is stored. So it can
    add our own variance keys, such as credentials in private mode (§5.5).
12. **tokio ≥ 1.54 crashes pingora-core 0.9.0.** tokio 1.54.0 made
    `BufReader::with_capacity(0, …)` panic, and pingora creates every
    accepted TCP stream with a zero-capacity `BufStream`
    (`protocols/l4/stream.rs`). `Cargo.toml` pins tokio below 1.54 until a
    pingora release fixes this.
13. **A `None` variance means "this object does not vary".** When the
    primary slot holds an object, pingora asks `cache_vary_filter` for the
    current request's variance. If the answer is `None`, it serves that
    object, whatever variance it was stored with. So any variance key we add
    must be present for every request, even when empty.

---

## 4. Project layout and dependencies

```toml
[dependencies]
pingora       = { version = "0.9", features = ["proxy", "cache", "openssl"] }
durable-cache = "0.1"
async-trait   = "0.1"
tokio         = { version = "1", features = ["net", "io-util", "rt", "time", "sync", "fs"] }
http          = "1"
httparse      = "1"        # parse the CONNECT head ourselves
lru           = "0.12"     # minted leaf-cert cache
clap          = { version = "4", features = ["derive"] }
directories   = "5"        # XDG paths for the CA and the cache
log = "0.4"; env_logger = "0.11"; anyhow = "1"; bytes = "1"

[dev-dependencies]
reqwest  = { version = "0.12", features = ["rustls-tls"] }  # .proxy() + custom root CA
tokio    = { version = "1", features = ["macros", "rt-multi-thread"] }
hyper / axum (test origin), tempfile
```

- The umbrella `pingora` crate re-exports `pingora::proxy`, `pingora::cache`,
  `pingora::core` and `pingora::tls` (the openssl crate). Cargo unifies them
  with the `pingora-cache 0.9` that durable-cache depends on, so the types
  match.
- Certificates are generated with the openssl crate (`pingora::tls::x509`),
  which is already linked. This avoids a second crypto stack (rcgen pulls in
  ring or aws-lc), and the keys come out in the form the callback needs.
- The system already has the build requirements: Rust 1.98 and OpenSSL 3.5
  dev headers (`pkg-config`).

```
src/
  main.rs          CLI, Server bootstrap, wiring (§5.10)
  config.rs        CLI and config: listen, cache dir and size, max object size,
                   CA dir, bypass list, intercept ports, thread count,
                   --private-cache
  frontend.rs      ServerApp: CONNECT detection → intercept / passthrough / HTTP
  tunnel.rs        blind passthrough (tokio::io::copy_bidirectional)
  ca.rs            local CA load/create, leaf minting + LRU, TlsAccept impl
  target.rs        TunnelTarget; resolve scheme/host/port for a request
  proxy.rs         LocalProxy: impl ProxyHttp
  cache_policy.rs  pure functions: storability, heuristic freshness,
                   reload detection, browser header rewrite
  admin.rs         local pages: /, /ca.crt, /proxy.pac
tests/
  e2e.rs
```

---

## 5. Component design

### 5.1 Frontend (`frontend.rs`)

```rust
struct Frontend { http: Arc<HttpProxy<LocalProxy>>, mitm: Arc<Mitm>, policy: Policy }

#[async_trait]
impl ServerApp for Frontend {
    async fn process_new(self: &Arc<Self>, mut s: Stream, sd: &ShutdownWatch) -> Option<Stream> {
        let mut head = [0u8; 8];
        if !s.try_peek(&mut head).await.ok()? || &head != b"CONNECT " {
            return self.http.process_new(s, sd).await;          // plain HTTP (keep-alive loop stays in pingora)
        }
        let target = read_connect_head(&mut s).await?;          // httparse, ≤ 8 KiB, host:port
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.ok()?;
        if !self.policy.intercept(&target) || !looks_like_tls(&mut s).await {  // peek: 0x16
            tunnel::passthrough(s, &target).await;               // blind copy
            return None;
        }
        let tls = handshake_with_callback(&self.mitm.acceptor, s, &self.mitm.callbacks_for(target)).await.ok()?;
        let mut stream: Stream = Box::new(tls);
        // serve keep-alive requests inside the tunnel ourselves
        while let Some(next) = self.http.process_new(stream, sd).await { stream = next; }
        None
    }
    async fn cleanup(&self) { self.http.cleanup().await }       // graceful shutdown
}
```

- The browser sends nothing after the `CONNECT` head until it receives the
  200, so reading the head directly leaves no stray bytes behind.
- A `CONNECT` may arrive on a connection that was already used for plain
  HTTP. That works because `process_new` peeks again on every reuse.
- Requests in origin-form with no tunnel (`GET / HTTP/1.1` sent straight to
  the proxy) go to admin pages (§5.9).

### 5.2 Local CA and certificate minting (`ca.rs`)

- On first run, create the CA under `$XDG_DATA_HOME/local-proxy/`:
  `ca.crt` and `ca.key` (mode 0600). It uses ECDSA P-256, CN
  `local-proxy CA (<hostname>)`, 10-year validity, `basicConstraints CA:TRUE, pathlen:0`
  and `keyUsage keyCertSign,cRLSign`.
- Subcommand `local-proxy ca --print-path | --regenerate`.
- One leaf key pair (P-256) is generated at startup and shared by all
  minted certificates. This is the usual approach, and it makes minting
  cheap.
- Leaf certificate per host: SAN DNS (or IP SAN for IP literals), EKU
  serverAuth, random 128-bit serial, `notBefore = now − 1 day`, validity
  ≤ 397 days. Kept in `Mutex<LruCache<String, X509>>` (about 1024 entries).
- `TlsAccept` implementation, created per tunnel:
  - `certificate_callback`: name = SNI, or the CONNECT host when there is no
    SNI. Mint or look up the certificate, then call `ssl_use_certificate`,
    `ssl_use_private_key` and `ssl_add_chain_cert(ca)`.
  - `handshake_complete_callback`: returns `Arc::new(TunnelTarget { host, port })`.
- `SslAcceptor::mozilla_intermediate_v5` with no certificate. ALPN offers
  `http/1.1` only at first, and `h2` in phase 4. pingora's `ServerApp`
  switches to its HTTP/2 server automatically when ALPN selects h2.

### 5.3 Request target (`target.rs`)

Each request is resolved, in order, to one of:
1. `TunnelTarget` from `SslDigest.extension` ⇒ `https://host:port`. Check
   that the `Host` header names the same host; otherwise answer 421. This
   stops one origin from polluting another's cache entries.
2. Absolute-form `raw_path()` ⇒ `http://host[:port]` (only the `http`
   scheme is accepted here).
3. Neither ⇒ a request to the proxy itself ⇒ admin pages, or 400.

The result is stored in `CTX` (`struct Ctx { target: Target, admin: bool, … }`),
so every later hook uses the same values.

### 5.4 Upstream (`proxy.rs`)

- `upstream_peer`: `tokio::net::lookup_host((host, port))`, then
  `HttpPeer::new(addr, tls, host)`, preferring an IPv4 address because
  pingora connects to one address only. Set `peer.options` connect timeouts
  (10 s, 20 s in total) and offer HTTP/2 to TLS origins. Refuse with 508 if
  the address is the proxy's own listener (loop guard).
- Upstream certificate checks stay **on** (`verify_cert: true`, system trust
  store). An interception proxy must never hide a bad origin certificate.
  If the origin's TLS fails, return 502 with a short explanation page.
- `upstream_request_filter`, for an absolute-form request only:
  `set_raw_path(origin_form)` to send origin-form, and `Host` set to the
  target's authority (RFC 9112 §3.2.2).
- Left to pingora, which already does them before our filter runs:
  - removing hop-by-hop headers, `Proxy-Connection` and
    `Proxy-Authorization` included (`HttpUpstreamRequestPolicy`);
  - on cache-enabled requests, removing the browser's conditional and
    `Range` headers and adding its own validators when revalidating
    (`pingora_cache::filters::upstream::request_filter`).
- WebSocket (`Upgrade:`) and other non-GET/HEAD methods are proxied
  unchanged, without the cache.

### 5.5 Cache wiring

- `request_cache_filter`: for GET or HEAD, no `Upgrade`, target resolved,
  not an admin request: call `session.cache.enable(FS_CACHE, Some(LRU), None, Some(CACHE_LOCK), None)`
  and `session.cache.set_max_file_size_bytes(cfg.max_object)`.
  - The cache lock (`CacheLock::new_boxed`, leaked) merges the many identical
    parallel requests a browser makes into one upstream fetch.
- `cache_key_callback`: `CacheKey::new(format!("{scheme}://{host}:{port}{path_and_query}"), "")`,
  with the host lowercased and the port always explicit. The user tag is
  empty because there is a single local user.
- `cache_vary_filter`: same as the durable-cache example. Responses with
  `Vary: *` are not stored. In private mode (§5.6) it also adds:
  - the request's `Authorization` value, always, even when empty
    (finding 13);
  - the request's `Cookie` value, when the stored response has
    `Cache-Control: private`.

  This keeps logged-in pages for different accounts apart. A browser's
  cache gets that separation for free by being per profile. The cost is
  that a private page is only reused while the cookie stays the same.
  This works because of findings 11 and 13 in §3.

### 5.6 Storability policy (`cache_policy.rs`, used by `response_cache_filter`)

There are two modes. The `--private-cache` flag selects private mode; the
default is shared mode.

| | Shared mode (default) | Private mode (`--private-cache`) |
|---|---|---|
| Follows RFC 9111 rules for | a shared cache | a private cache: what the browser's own cache would have stored |
| `Cache-Control: no-store` | not stored | not stored |
| `Cache-Control: private` | not stored | stored, kept apart per `Cookie` (§5.5) |
| Request with `Authorization` | not stored, unless `public`, `s-maxage` or `must-revalidate` | stored, kept apart per `Authorization` (§5.5) |
| Response with `Set-Cookie` | stored **without** its `Set-Cookie`, as Chromium does; the browser still gets the cookie on the miss | same as shared mode |
| Intended for | any local setup | a proxy used by one person only |

`resp_cacheable` hard-codes the shared rules, so we run its three public
steps ourselves:

1. Parse `CacheControl::from_resp_headers(resp)`. In private mode, parse
   it from a copy of the header with the `private` directive removed, and
   treat `Authorization` as absent.
2. `fresh_until = calculate_fresh_until(now, cc, resp, authorization_present, &DEFAULTS)`.
   If that is `None`, try **heuristic freshness** (RFC 9111 §4.2.2). It
   applies when the response has `Last-Modified`, no explicit freshness,
   no `no-store`, and a heuristically cacheable status (200, 203, 204, 300,
   301, 308, 404, 405, 410, 414, 501). Freshness is 10 % × (Date −
   Last-Modified), capped at 24 h. Browsers do the same, so without this
   rule many assets the browser used to keep would be fetched again.
   Still `None` ⇒ `Uncacheable(OriginNotCache)`.
3. `(swr, sie) = calculate_serve_stale_durations(cc, &DEFAULTS)`, then
   `CacheMeta::new(fresh_until, now, swr, sie, stored_header)`.
   `stored_header` is the **original** response header, keeping
   `private`, which the variance rule in §5.5 reads. Two things are
   removed from it: in shared mode, the fields named by `private="…"`
   (`strip_private_headers`); in both modes, `Set-Cookie`.

Other rules, in both modes:
- `Vary: *` and status 206 are not stored. pingora stores full 200s and
  serves ranges from them on hits.

**Getting `Set-Cookie` back to the browser.** Finding 10
in §3 means that removing `Set-Cookie` from the stored copy also removes
it from the miss response. To fix that:
- `upstream_response_filter` saves the upstream `Set-Cookie` values in
  `CTX`. It runs only for upstream responses (including a revalidation
  304), before caching.
- `response_filter` appends them again when `CTX` holds any.

Hits never carry a cookie. Replaying a stored session cookie on a later
hit could undo a logout or switch accounts.

### 5.7 Browser reloads (`cache_hit_filter`)

- A request with `Cache-Control: no-cache` or `Pragma: no-cache`
  (Ctrl+Shift+R), or with `Cache-Control: max-age=0` (normal reload of the
  main document), returns `Some(ForcedFreshness::ForceExpired)`. The proxy
  then revalidates with the origin, which usually costs a 304, and still
  serves from its cache.
- Without this, reload stops working once the browser no longer caches.

### 5.8 Making the browser cache nothing (`response_filter`)

This filter runs for every response sent to the browser: hits, misses,
revalidated responses and 304s.

- Remove `Cache-Control`, `Expires`, `Pragma` and `Age`.
- Add `Cache-Control: no-store` and `Pragma: no-cache` (for HTTP/1.0
  clients).
- Keep `ETag` and `Last-Modified`. They do no harm, since the browser stores
  nothing to revalidate, and page scripts sometimes read them.
- Add `x-cache-status: hit|miss|stale|expired|revalidated|bypass` for
  debugging, as in the example.
- Applied to **all** responses, including ones the proxy did not cache
  (decision D3).
- Runs after the `Set-Cookie` restore from §5.6 has been done.

Known side effects:
- `no-store` turns off the back/forward cache in browsers. Back navigations
  are then served from the proxy cache instead.
- Service-worker `CacheStorage` is controlled by page scripts. It is not the
  HTTP cache, so this proxy cannot control it.

### 5.9 Admin endpoints (`admin.rs`, served from `request_filter`)

These answer origin-form requests to the proxy itself, and the magic host
`http://local-proxy/`:
- `/`: status page (cache directory, size, hit and miss counters).
- `/ca.crt`: download the CA for installation.
- `/proxy.pac`: optional PAC file.
- Optionally, `PURGE <url>` from loopback through `is_purge`.

### 5.10 Wiring (`main.rs`)

```rust
let mut server = Server::new_with_opt_and_conf(opt, conf /* threads = num_cpus */);
server.bootstrap();
let cache: &'static FsCache = Box::leak(Box::new(FsCache::new(FsCacheConfig::new(&cfg.cache_dir, None))?));
let lru:   &'static Manager = Box::leak(Box::new(Manager::new(cfg.cache_size)));
let lock = Box::leak(CacheLock::new_boxed(Duration::from_secs(10)));
hotupgrade::install(&mut server, cache, lru, None);          // recovery + read-only hand-over
let http = Arc::new(pingora::proxy::http_proxy(&server.configuration, LocalProxy::new(cache, lru, lock, &cfg)));
let mut svc = Service::new("local-proxy".into(), Frontend::new(http, Mitm::load(&cfg)?, cfg.policy()));
svc.add_tcp(&cfg.listen);                                     // default 127.0.0.1:3128
server.add_service(svc);
server.run_forever();
```

### 5.11 Passthrough (`tunnel.rs`)

A `CONNECT` is passed through without interception when:
- the host matches the bypass list (globs such as `*.bank.example`, for
  certificate-pinned services),
- `--intercept-ports` is given and does not list the port (by default
  every port is intercepted), or
- the first byte from the client is not a TLS record (`0x16`).

In that case: resolve the host, `TcpStream::connect`, then
`tokio::io::copy_bidirectional`.

---

## 6. Security

- The CA key can impersonate any site to this machine's browsers. Store it
  with mode 0600, never send it anywhere, and support `ca --regenerate`.
  Explain this in the README.
- Listen on `127.0.0.1` only. Refuse non-loopback clients unless
  `--allow-remote` is given, so the proxy is never an open intercepting
  proxy.
- Upstream TLS verification is always on.
- The cache directory (mode 0700) holds decrypted HTTPS content. The default
  shared mode (§5.6) keeps out authenticated and `private` responses, and
  cookies are never stored in either mode.
- `--private-cache` stores logged-in pages and responses to authenticated
  requests on disk. Entries are kept apart by credentials (§5.5), but
  anything that can read the cache directory can read them. Use it only
  when the proxy serves one person. The README and `--help` must say so,
  and the proxy logs a warning at startup when the flag is on.
- Cache keys include scheme, host and port, plus the Host check from §5.3,
  so one origin cannot poison another's entries.

---

## 7. Milestones

Each phase ends with a working build and tests.

| # | Scope | Done when |
|---|---|---|
| 0 | Dependencies, CLI, `Server` bootstrap, `Frontend` passing everything to `HttpProxy`; plain HTTP forward proxy (absolute → origin-form, async DNS, `Proxy-*` removal). No cache yet. | `curl -x 127.0.0.1:3128 http://example.com/` works; NXDOMAIN gives 502, not a panic. |
| 1 | Cache for HTTP: `FsCache` + LRU + `hotupgrade::install`, cache key, `response_cache_filter`, `cache_vary_filter`, `response_filter` rewrite, `x-cache-status`. | Second request is a `hit`; the browser receives `Cache-Control: no-store`; still a hit after a restart. |
| 2 | `CONNECT` with blind passthrough. | Browsing HTTPS sites works through the proxy (not cached yet). |
| 3 | TLS interception: CA create/load, leaf minting + LRU, `TlsAccept`, `TunnelTarget` through `SslDigest.extension`, Host check. | `curl --proxy … --cacert ca.crt https://…` is a `hit` the second time; Firefox with the CA imported browses normally. |
| 4 | Browser polish: reload → `ForceExpired`, heuristic freshness, Set-Cookie rule, `--private-cache` (§5.5, §5.6), cache lock, max object size, bypass list and intercept ports, admin pages (`/ca.crt`), h2 to the browser (ALPN) and to origins. | DevTools shows no "(disk cache)" or "(memory cache)" entries; reload revalidates; pinned hosts pass through; private mode serves logged-in pages from cache only to the same credentials. |
| 5 | Hardening: error pages, timeouts, logging, thread count, README (CA install for Firefox and Chromium, proxy setup), optional systemd user unit. | Full e2e suite green; a week of daily browsing without regressions. |

---

## 8. Testing

- **Unit tests**: target parsing (absolute-form, IPv6 literals, default
  ports), `cache_policy` (heuristics, Set-Cookie, reload detection, header
  rewrite), certificate minting (verify the leaf against the CA with
  openssl; SANs for names and IPs).
- **End-to-end tests** (`tests/e2e.rs`):
  - In-process test origin (axum) on HTTP and HTTPS. Its certificate is
    signed by a *test* origin CA, which the proxy trusts through a hidden
    `--upstream-ca` option.
  - The proxy runs as the built binary (`CARGO_BIN_EXE_local-proxy`) with a
    temporary cache directory and CA directory.
  - Client: reqwest with `Proxy::all` and the proxy's CA as root.
  - Checks:
    - miss, then hit, with an origin hit counter
    - `no-store` on every response
    - persistence across a restart
    - `Vary`
    - revalidation 304s on reload
    - shared mode: `no-store`, `private` and `Set-Cookie` responses are
      never stored
    - private mode:
      - a `private` response is a hit for the same cookie and a miss for
        a different one
      - a response to a request with `Authorization` is a hit only for
        the same credentials
      - a `Set-Cookie` response is stored; the miss delivers the cookie;
        the hit has no `Set-Cookie`
      - `no-store` is never stored
    - heuristic freshness
    - bypass passthrough
    - absolute-form request reaches the origin in origin-form
    - Host/SNI mismatch gives 421
- **Headless browser** (`tests/browser.rs`): Firefox is driven over
  WebDriver BiDi, with a fresh profile that trusts the proxy's CA (NSS
  `certutil`). A page with a stylesheet, a script and an image
  (`max-age=3600`) is visited twice. The test checks four things:
  - it renders on both visits;
  - on each visit, Firefox fetches every file from the network, never from
    its own cache;
  - every network response carries `no-store`;
  - the proxy logs miss then hit for each file, and the origin sees each
    file once.

  A control test visits the origin directly and shows that the same
  Firefox does cache those files, so the first test is not passing by
  accident. Two Firefox behaviours that are not HTTP caching showed up
  while writing it:
  - within a single page, Firefox may reuse an image the page has just
    loaded (reported as `fromCache`, with no response headers);
  - its favicon code re-requests `/favicon.ico` on its own and reuses the
    404 answer.

  The test page declares an empty icon, and only the first fetch of each
  file per visit is checked.
- **Manual**: Firefox and Chromium pointed at the proxy, with the CA
  imported. Browse common sites and check the DevTools Network "Size"
  column.

---

## 9. Browser setup (for the README)

- **Firefox**: Settings → Network Settings → Manual proxy `127.0.0.1:3128`,
  with "Also use this proxy for HTTPS". Then Settings → Certificates →
  Import `ca.crt`, and trust it to identify websites.
- **Chromium / Chrome on Linux**: start with `--proxy-server=127.0.0.1:3128`,
  or use the system proxy settings (or `/proxy.pac`). Import the CA:
  `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n local-proxy -i ca.crt`.
- Browsers send proxied traffic over TCP, so HTTP/3 (QUIC) does not bypass
  the proxy.

---

## 10. Decisions

Agreed on 2026-10-22.

| # | Decision | Outcome |
|---|---|---|
| D1 | HTTPS: intercept with a local CA, or rely on browser configuration | **Intercept**, with a bypass list. Browser configuration alone cannot expose HTTPS content to the proxy (§1). |
| D2 | Cache semantics: shared or private | **Shared** by default, plus a `--private-cache` flag (§5.5, §5.6), built in phase 4. |
| D3 | Rewrite browser cache headers on all responses, or only on ones the proxy stored | **All responses.** |
| D4 | Heuristic freshness | **On** (10 %, capped at 24 h). |
| D5 | TLS backend | **openssl** (no objection raised). boringssl also works but is harder to build; rustls lacks the certificate callback. |
| D6 | True transparent mode (iptables REDIRECT, no browser setup) | **Out of scope** (no objection raised). The design allows a second listener later (SO_ORIGINAL_DST + SNI → same `HttpProxy`). |

---

## 11. Risks and limitations

- Clients that pin certificates, or non-browser apps using the proxy, break
  under interception. The bypass list handles them.
- durable-cache 0.1 is new and not yet used in production, and it is tied
  to pingora 0.9.x. Keep the cache directory disposable.
- Range requests on a miss are not stored. Large media is fetched in full
  only when the browser asks for the whole file. Large objects are limited
  by `--max-object-size`.
- `no-store` turns off the back/forward cache, and service-worker caches
  are outside the proxy's control (§5.8).
- The CA key is sensitive (§6).
