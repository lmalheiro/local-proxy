# local-proxy — implementation plan

Implements [PROMPT.md](PROMPT.md): a local HTTP(S) proxy that browsers are
configured to use. It caches every cacheable response on disk (pingora-cache +
durable-cache) and rewrites responses so the browser itself caches nothing.

API names below were checked against the sources of `pingora-* 0.9.0` and
`durable-cache 0.1.1` (crates.io, 2026-10-22). durable-cache is now 0.3.0
(findings 17 and 19).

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
| §5.4 | — | Finding 16: connections to origins leave the pool after 60 s idle, with TCP keepalive and a 20 s limit on unacknowledged data. A pooled connection that had died silently stalled tesourodireto.com.br for a quarter of an hour. |

Added since, on request:
- the status page shows the eviction manager's figures (§5.9);
- `--no-ads` removes YouTube's ads (§5.12, 2026-11-06);
- the status page shows histograms of the cache's contents (§5.9,
  2026-11-07);
- durable-cache 0.2.0, which serves cached hits from the page cache
  (finding 17, 2026-11-18);
- durable-cache 0.3.0, which writes stores through io_uring, with stores
  left to the kernel to write back and run on the workers (finding 19,
  2026-11-22).

Running as a per-user service on Debian (§12): the systemd user unit, the
README's install steps, and a Unix socket that Firefox uses as a SOCKS5
proxy are done; the rest is planned.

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
14. **pingora sends a WebSocket handshake over HTTP/2 if the origin offers
    it.** The handshake is an HTTP/1.1 upgrade and means nothing in HTTP/2,
    so the origin answers it as a plain GET: echo.websocket.org sent its
    web page, ws.postman-echo.com a 404. pingora does not fall back by
    itself. It also cannot take a WebSocket over HTTP/2 from the browser
    (RFC 8441); Firefox then opens it over HTTP/1.1, which works.
15. **pingora's read timeout on the browser side (60 s) also applies to an
    upgraded connection**, which is read like a request body. A WebSocket
    on which the page sent nothing for a minute was closed
    (`Downstream ReadTimedout … reading body`). The origin side has no
    read timeout.
16. **pingora keeps idle connections to origins until the origin closes
    them, and reuses them without a check.** A connection that died
    silently while idle stays in the pool: a router forgot it, or the
    origin dropped it and its goodbye never arrived. The next request sent
    on it hangs. The kernel resends it for a quarter of an hour
    (`tcp_retries2`) before pingora sees `ETIMEDOUT` and retries, maybe on
    another dead connection. Cloudflare drops the packets of a connection
    it no longer knows instead of resetting it. Seen on 2026-11-10 with
    tesourodireto.com.br, behind Cloudflare: the page stalled, and its
    stuck connections had sat idle for 50 to 60 minutes. Measured the same
    day on this network: over IPv4, through the home router's NAT, an
    idle connection to Cloudflare still worked after 240 s but went silent
    by 390 s. Cloudflare's own close of an idle HTTP/1.1 connection, at
    400 s, never arrived. Over IPv6 the close arrived. So the router
    forgets an idle connection after 4 to 6.5 minutes. Firefox avoids
    this on its own: it pings an HTTP/2 connection idle for over 58 s
    before trusting it, and it reaches Cloudflare over HTTP/3.
17. **durable-cache 0.2.0 (2026-11-18) keeps the record format and serves
    hits from the page cache on the worker.** The format is still revision
    1; its specification is now SDS-LAYOUT.OBJECTFILE-02. A cache written
    by 0.1.1 is served as is, and `cache_stats/record.rs` still reads it.
    The API the proxy uses is unchanged; `FsCacheConfig` gains three
    options, on by default on Linux, and `FsCache::new` fails where they
    cannot work:
    - **page-cache reads:** `openat2` with `RESOLVE_CACHED` and `preadv2`
      with `RWF_NOWAIT` serve a cached hit on the worker. tmpfs and
      overlayfs lack `RWF_NOWAIT` (Linux 6.12), and Debian 13 mounts `/tmp`
      as a tmpfs. The proxy keeps them on, so there it refuses to start,
      and its error names `--no-page-cache-reads`, which switches them off:
      every hit then goes through the blocking pool. Falling back to that
      on its own would hide the slower path, and would retry after any
      failure, not only this one.
    - **`O_NOATIME`:** the process must own the cache root. The proxy
      creates its cache directory itself.
    - **durability:** `Strict` (the default) synchronises each store
      before publishing it. `NoStoreSync` skips that; after a host crash,
      ext4 in its default `data=ordered` mode leaves such a record short,
      which is a miss. The proxy kept `Strict` until 0.3.0 (finding 19).
      `FsCache::flush` matters
      only with the discard after a host restart, which the proxy does not
      turn on; `hotupgrade::install` calls it anyway.
18. **systemd's `RestrictSUIDSGID=` refuses `openat2` (2026-11-18).** The
    user service failed at every start after the update to durable-cache
    0.2.0: "openat2 with RESOLVE_CACHED: Function not implemented (os
    error 38)", on ext4. The setting's seccomp filter can check the mode
    that `open` and `openat` take, but not the one inside `openat2`'s
    `struct open_how`, so it makes every `openat2` fail with `ENOSYS`.
    Each of the unit's other settings, tried alone in a transient unit,
    leaves `openat2` working. The unit drops `RestrictSUIDSGID=`: in a user
    service it only kept the proxy from making files set-user-ID to its
    own user. The tests had run the proxy outside systemd. One now runs it
    as a transient user unit with the unit's sandboxing, and fails with
    the setting back.
19. **durable-cache 0.3.0 (2026-11-22) writes stores through io_uring and
    runs unsynchronised stores on the workers.** The record format is
    unchanged (revision 1, 44-byte header), so the cache stays warm and
    `cache_stats/record.rs` still reads it. Asked for on 2026-11-22: use the
    new options to make the cache as fast as possible.
    - **tokio 1.53.3 at least:** durable-cache calls `AsyncFd::register`,
      added in tokio 1.53.3, but asks only for tokio 1. With the 1.53.1 the
      lock file held, it did not build. `Cargo.toml` now asks for
      `>=1.53.3, <1.54`.
    - **io_uring** (`with_io_uring`, on by default): the chunks of a body
      that end past its first 64 KiB go to the kernel through a ring,
      without a handoff to the blocking pool, so hits keep their latency
      during a burst of large stores. `FsCache::new` fails where the
      process may not use io_uring: Docker's default seccomp profile
      (Docker 25 on), `kernel.io_uring_disabled`. As with the page-cache
      reads, the proxy keeps it on and refuses to start there, and its
      error names `--no-io-uring`. Both durable-cache errors are
      `InternalError`s, and an old kernel's io_uring and tmpfs's reads
      both fail as `Unsupported`, so the hint follows the option the error
      names (`with_io_uring`, `with_page_cache_reads`), not the error's
      kind. The setting exists only under durable-cache's `cfg(io_uring)`
      (Linux on x86-64, AArch64, RISC-V, LoongArch, POWER), which
      `main.rs` spells out. The user unit's sandboxing leaves io_uring
      working: the sandboxed test stores a 1 MiB body.
    - **durability: `NoStoreSync`**, unless `--sync-stores`. The inline
      write slots (`with_inline_write_slots`, 3 by default) apply only to
      unsynchronised stores. In them, a store's opening, writes and
      publication run on the worker, without handoffs, and no fill waits
      for an `fdatasync`. strace counts for one 1 MiB fill: 2 `pwrite`s
      (the header and the first 64 KiB), 17 `io_uring_enter`, 1 `rename`,
      and no `fdatasync`. `--sync-stores` adds the `fdatasync`, and
      `--no-io-uring` makes it 19 `pwrite`s. A crash of the proxy loses
      nothing, as the kernel holds the data. A host crash loses the stores
      not yet written back: on ext4 `data=ordered` (this machine's
      `/home`), XFS and btrfs they come back short, which is a miss. On a
      file system that may record a file's length before its data, a hit
      could serve a zero-filled body, so the README sends those to
      `--sync-stores`. The cache is disposable (§11), and losing a few
      seconds of stores to a power cut costs only refetches.
    - **Inline slots: durable-cache's default of 3.** It uses at most the
      runtime's workers less one, so none with 1 thread, one with 2 (the
      tests' configuration; it logs the cut once), and all three from 4.
      More slots would let more workers stall at once when the kernel
      throttles writers, which it does for up to 200 ms once the host's
      dirty data passes its limit, and every task on a stalled worker
      waits.
    - **The discard after a host restart stays off.** It makes
      `NoStoreSync` safe on any file system, at the cost of the whole cache
      after a host restart that was not preceded by `FsCache::flush`.
      `hotupgrade::install` flushes at `ShutdownRuntimes`, but the user
      unit stops the proxy with SIGINT, pingora's quick shutdown, which
      gives the runtimes no time: the flush rarely completes, and nearly
      every reboot would empty the cache. It would also keep each store's
      publication on the blocking pool.
    - **Threads.** pingora gives each service its own runtime with
      `ServerConf::threads` workers. The proxy sets it to `--threads`, or
      to `available_parallelism()` (8 here), unless `-c` gives a
      configuration file, whose `threads` then applies (pingora's default
      is 1). durable-cache's two background services, the upgrade watcher
      and Eviction Recovery, ask for one worker each, and pingora's main
      loop has one more. The blocking pool keeps tokio's 512 threads at
      most (`max_blocking_threads` unset).

---

## 4. Project layout and dependencies

```toml
[dependencies]
pingora       = { version = "0.9", features = ["proxy", "cache", "openssl"] }
durable-cache = "0.3"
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
  ads.rs           --no-ads: which YouTube responses to clean, the
                   cleaning, and the downstream module that does it
  admin/           local pages: /, /ca.crt, /proxy.pac
    mod.rs           routing, the PAC file
    status.rs        the status page, styled by status.css
    histograms.rs    the status page's histograms
  cache_stats/     the status page's scan of the cache directory
    mod.rs           what a scan found, and the scan itself
    histogram.rs     the buckets: sizes, headroom changes
    record.rs        durable-cache's records: everything that depends on
                     their format (D9)
    scanner.rs       one scan at a time, reused for 3 s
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
- A connection whose first byte is `0x05` is a SOCKS5 client, which is
  how Firefox uses the proxy's Unix socket (`--socket`). Its tunnel is
  handled like a CONNECT's, except that plain HTTP can come through it
  too (§12.3).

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
  unchanged, without the cache. Two findings (14 and 15) make WebSockets
  need care:
  - `upstream_peer` offers the origin HTTP/1.1 only for a WebSocket
    handshake;
  - `request_filter` lifts the browser side's read timeout for one, and
    keeps pingora's 60 s for everything else (a hidden
    `--client-read-timeout` lets the tests shorten it).
- Connections to origins (finding 16), set in `upstream_peer`:
  - `idle_timeout` of 60 s: a connection idle that long is closed, not
    reused (a hidden `--upstream-idle-timeout` lets the tests shorten
    it);
  - TCP keepalive after 60 s of silence keeps a router from forgetting a
    long-lived connection, such as a WebSocket's;
  - `TCP_USER_TIMEOUT` of 20 s: a connection that dies in use fails
    within 20 s instead of the kernel's quarter of an hour, and pingora
    retries the request on a new one.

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

### 5.9 Admin endpoints (`admin/`, served from `request_filter`)

These answer origin-form requests to the proxy itself, and the magic host
`http://local-proxy/`:
- `/`: status page (cache directory, size, hit and miss counters, the
  eviction manager's stored and evicted objects and bytes, and with
  `--no-ads` how many responses YouTube ads were removed from), and three
  histograms (D9):
  - **apparent size:** each object's file length, which is what the
    eviction manager counts against the cache size. An *Extra* column
    gives how much more disk space each row's objects take. The scan adds
    up their real sizes by apparent size, because a small object falls in
    another row by its real size: 1.1 KiB of file takes a 4 KiB block;
  - **real size:** the disk space each file takes, in whole blocks, with
    each row's *Share* of the total;
  - **revalidation headroom:** durable-cache keeps 512 B of headroom
    after each record's metadata, so a `304` can rewrite the headers in
    place. A revalidation whose headers outgrow it withdraws the record,
    which is then fetched again. The histogram shows how revalidations
    changed the headroom, for objects whose `updated` time is later than
    their `created` time, plus the withdrawn records still on disk.

  `cache_stats/` scans the cache directory to get them. It reads each
  record's 44-byte header and its key and metadata, and checks both
  CRC-32Cs as durable-cache does. pingora compresses the stored headers,
  so the headroom moves less than the headers' text does. The scan runs
  on tokio's blocking pool, one at a time, and is reused for 3 s. The page
  waits up to 3 s for a new scan, then shows the previous one.
- `/ca.crt`: download the CA for installation.
- `/proxy.pac`: optional PAC file.
- Optionally, `PURGE <url>` from loopback through `is_purge`.

### 5.10 Wiring (`main.rs`)

```rust
let mut server = Server::new_with_opt_and_conf(opt, conf /* threads = num_cpus */);
server.bootstrap();
// Page-cache reads unless --no-page-cache-reads; tmpfs lacks them (finding 17).
// Unsynchronised stores unless --sync-stores, and io_uring unless --no-io-uring (finding 19).
let cache_config = FsCacheConfig::new(&cfg.cache_dir, None)
    .with_durability(if cfg.sync_stores { Durability::Strict } else { Durability::NoStoreSync })
    .with_page_cache_reads(!cfg.no_page_cache_reads)
    .with_io_uring(!cfg.no_io_uring);
let cache: &'static FsCache = Box::leak(Box::new(open_cache(cache_config)?));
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

### 5.12 YouTube ads (`--no-ads`, `ads.rs`)

YouTube streams a video ad from `googlevideo.com`, the same servers as the
video, so blocking hosts cannot remove it. The player learns which ads to
play from its response. A watch page embeds it as `ytInitialPlayerResponse`,
and when the viewer moves to another video the web app fetches it from
`/youtubei/v1/get_watch` (or `/player`). With `--no-ads` the proxy removes,
wherever they occur in that JSON:
- `adPlacements`, `adSlots` and `playerAds`, which announce the video ads;
- list items that are ad renderers (`adSlotRenderer`, `searchPyvRenderer`,
  the `promoted…` ones, and so on), alone or as the `content` of a
  `richItemRenderer` or `richSectionRenderer`, and members whose value is
  one (the home page's masthead). These are the ads in feeds, search
  results and related videos.

Which responses are cleaned (`ads::kind_for`):
- hosts `youtube.com`, `youtube-nocookie.com` and their subdomains;
- pages, that is GET requests with `Accept: text/html`. In them, only the
  JSON assigned to `ytInitialPlayerResponse` and `ytInitialData` is
  rewritten; the rest of the page is copied byte for byte;
- the API calls `/youtubei/v1/{player,get_watch,next,browse,search,reel}`;
- only `200` responses of the expected type, uncompressed.

How:
- `request_filter` decides and tells the request's `ads::Cleaner`, a
  downstream module. The request skips the cache. `upstream_request_filter`
  removes `Accept-Encoding`, so the body comes uncompressed: pingora can
  only decompress gzip and brotli, and only for clients that do not accept
  them.
- The module holds the body back (up to 16 MiB), cleans it once it is
  complete, and sends it chunked, without `Content-Length`. It is a module,
  not `response_body_filter`, because an HTTP/2 upstream can end a response
  with a `Done` task and no last body chunk; only modules hear of that
  (`response_done_filter`).
- The JSON is written back with `serde_json`, keeping member order
  (`preserve_order`) and escaping `< > & ' =` as YouTube does. The `<`
  matters: a string holding `</script>` would otherwise end the script.
- The access log marks cleaned responses `ads-removed`, and the status page
  counts them.

Checked on 2026-11-06 with a headless Firefox, logged out:
- every watch page carried `adPlacements`;
- without the flag, Bohemian Rhapsody played a 15-second pre-roll when
  opened second; with it, no ad played and the player announced none;
- videos opened from links came through `get_watch`, cleaned in the same
  way.

`youtube_plays_without_ads` in `tests/browser.rs` (ignored by default)
repeats this check.

Not covered:
- Ads that YouTube stitches into the video stream itself (server-side
  insertion; the player configuration has a `daiConfig`). The proxy cannot
  cut those out.
- Requests to Google's ad servers are not blocked. Once the ads are gone,
  the requests an ad makes are gone too, but each page still sends its
  conversion pings.
- The feed renderer names come from ad blockers' lists. A logged-out
  session showed no feed ads to check them against.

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
| 5 | Hardening: error pages, timeouts, logging, thread count, README (CA install for Firefox and Chromium, proxy setup), systemd user unit (§12). | Full e2e suite green; a week of daily browsing without regressions. |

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
    temporary cache directory and CA directory. The cache's is under
    `target/tmp` (`CARGO_TARGET_TMPDIR`), not in `/tmp`, which may be a
    tmpfs: so the tests serve hits from the page cache, as in use
    (finding 17).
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
    - SOCKS5 over a Unix socket: HTTPS and plain HTTP, the `Host` check,
      the socket's modes, the socket on its own, and a regular file that
      is never taken for the socket (§12.3)
    - WebSockets: `wss://` and `ws://`, through CONNECT and through the
      socket, to an origin port that speaks HTTP/1.1 only and to one that
      offers HTTP/2. The origin echoes each message. One stays open through
      pauses longer than the read timeout, while a request body stalled as
      long is cut. Firefox opens all three kinds from a page, through both
      ways in.
    - Origin connections that go quiet in the pool, over HTTP/1.1 and
      HTTP/2: a relay in front of the origin keeps them open but carries
      nothing more on them. Once they have been idle past the (shortened)
      timeout, the next request goes on a new connection. Without the
      timeout it hangs (finding 16).
    - A cache on a tmpfs (`/dev/shm`): the proxy refuses to start, and its
      error names `--no-page-cache-reads`; with that flag, it serves a hit
      (finding 17).
    - A 1 MiB body (`/large`), whose every 16-byte line names its offset,
      stored by default, with `--sync-stores` and with `--no-io-uring`:
      miss, hit, and a hit after a crash, each with the whole body
      (finding 19).
    - io_uring forbidden (a transient unit with
      `SystemCallFilter=~io_uring_setup …` and `EPERM`): the proxy refuses
      to start, and its error names `--no-io-uring`; with that flag, it
      stores and serves `/max-age` and `/large` (finding 19).
    - The user unit's sandboxing: where a systemd user manager answers,
      the proxy runs as a transient unit (`systemd-run --user`) with the
      settings under "# Sandboxing" in the unit, and serves a miss, then a
      hit, through its socket, of a small body and of a 1 MiB one, which
      goes through io_uring (findings 18 and 19).
    - `--no-ads`: the origin also stands in for `www.youtube.com` (a hidden
      `--resolve` option points the proxy at it). Its watch page and player
      response come back without their ads, fetched without
      `Accept-Encoding`; other hosts and the flag's absence leave them
      unchanged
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

  `firefox_through_the_unix_socket` runs the first test again, with
  Firefox using the proxy's Unix socket as its SOCKS proxy (the README's
  `user.js` settings), and loads `http://local-proxy/` through it.

  `youtube_plays_without_ads` plays real YouTube videos through `--no-ads`,
  opened directly and from links. It checks that each plays, that no ad
  shows, and that the player announces none. It needs the internet, so it
  is ignored unless run with `--ignored`. Without the flag, it fails on
  the first video.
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
| D7 | YouTube ads (`--no-ads`, asked for on 2026-11-06): block hosts, or edit responses | **Edit YouTube's JSON** (§5.12). Video ads stream from the same servers as the videos, so blocking hosts cannot remove them. |
| D8 | Per-user service: TCP port or Unix socket (2026-11-06) | **Unix socket, as SOCKS5**, and no TCP port by default: only Firefox is used, it can only use a socket as a SOCKS proxy, and a socket is private to its user (§12.3). `--listen` adds TCP for Chromium. |
| D9 | Histograms of the cache (2026-11-07): an API in durable-cache, or read its records | **Read the records**, in `cache_stats/record.rs`. durable-cache (0.1 to 0.3) has no API for this. Its record format is fixed by its specification, and the unit tests write their records through durable-cache itself, so a format change fails them. A statistics API in durable-cache would remove this coupling. |

---

## 11. Risks and limitations

- Clients that pin certificates, or non-browser apps using the proxy, break
  under interception. The bypass list handles them.
- durable-cache is new (0.3) and not yet used in production, and it is
  tied to pingora 0.9.x. Keep the cache directory disposable.
- Range requests on a miss are not stored. Large media is fetched in full
  only when the browser asks for the whole file. Large objects are limited
  by `--max-object-size`.
- `no-store` turns off the back/forward cache, and service-worker caches
  are outside the proxy's control (§5.8).
- The CA key is sensitive (§6).
- `--no-ads` depends on how YouTube describes its ads today, and YouTube
  changes it often. Ads inserted into the video stream itself cannot be
  removed (§5.12).
- The status page's histograms read durable-cache's record format
  directly (D9). A new format revision makes every record "unreadable"
  there until `cache_stats/record.rs` follows it.

---

## 12. Running as a per-user service on Debian

Asked for on 2026-11-06. The goal: each user runs their own proxy as a
systemd **user** service, not a system service, with their own cache, CA,
options and port. It is installed from GitHub without root, except for
the build tools.

### 12.1 What already fits

- **Per-user state.** The cache is in `$XDG_CACHE_HOME/local-proxy` and
  the CA in `$XDG_DATA_HOME/local-proxy` (the `directories` crate). The
  user manager gives the service the user's `HOME`, so these resolve per
  user.
- **Foreground and stderr.** The proxy runs in the foreground and logs to
  stderr, which journald collects (`journalctl --user -u local-proxy`).
- **Loopback.** By default it only accepts connections from the machine
  itself.
- **Crash-safe cache.** durable-cache recovers the cache after a hard stop
  or a crash. Only responses that were in flight are lost; a crash of the
  machine also loses the stores the kernel had not written back yet
  (finding 19).

### 12.2 Findings

Checked on this machine (Debian 13, systemd 257) on 2026-11-06.

1. **SIGTERM hangs.** On SIGTERM, pingora's graceful terminate sleeps for
   `grace_period_seconds`, 300 s by default, whether or not connections
   are open. A later SIGINT does not cut that short. systemd sends SIGTERM
   and gives up after 90 s, so stopping, logging out and shutting down
   would each hang for 90 s. The unit therefore sets `KillSignal=SIGINT`
   (fast shutdown). Measured: the stop took 16 ms.
2. **Shared `/tmp` paths.** pingora's `pid_file` and `upgrade_sock`
   default to `/tmp/pingora.pid` and `/tmp/pingora_upgrade.sock`, shared
   by every user and every pingora program. Only `-d` and hot upgrades
   (`-u`, SIGQUIT) use them, so the service does not, but two users'
   upgrades would collide.
3. **Rust version.** Debian 13 ships rustc 1.85, and the project needs
   1.88 (let-chains). Debian packages `rustup` 1.27.
4. **Native build dependencies.**
   - A C compiler and `make` (`build-essential`), for OpenSSL and
     zstd-sys.
   - `perl`, for OpenSSL's `Configure`.
   - `cmake`, for libz-ng-sys.

   OpenSSL is vendored, so `libssl-dev` is not needed.
5. **Sandboxing.** The user unit can use the seccomp-based options
   (`NoNewPrivileges`, `MemoryDenyWriteExecute`, `SystemCallArchitectures`
   and so on); the proxy runs under them. `RestrictSUIDSGID` is left out:
   it refuses `openat2`, which the proxy reads hits with (finding 18). A
   test runs the proxy under the unit's own settings. The mount-namespace
   options (`ProtectSystem`, `PrivateTmp`) are left out, for two reasons:
   - in a user manager they need user namespaces;
   - they would have to list the cache and CA directories, which the
     options can move.
6. **Other local users.** Anyone on the machine can connect to
   `127.0.0.1:PORT`. Another user can then do three things:
   - browse through your proxy and your network connection;
   - fill and use your cache, with what the origins send (they cannot
     forge content: origin certificates are checked);
   - read your status page.

   With `--private-cache`, stored private responses stay keyed by cookies
   and credentials they do not have. This does not matter on a
   single-user desktop; on a shared machine, it does. The service now
   listens on a Unix socket only that user can use (§12.3), so this only
   applies when `--listen` adds a TCP port.
7. **Options file.** `$LOCAL_PROXY_OPTIONS` in `ExecStart`, read from an
   `EnvironmentFile`, is split at whitespace by systemd. That is enough
   for every option except values with spaces.
8. **Unix sockets: SOCKS only.** Firefox can reach a proxy on a Unix
   socket, but only as a SOCKS proxy. Tested with Firefox 153 ESR and a
   SOCKS5 server on a socket:
   - Settings: `network.proxy.socks` set to
     `file:///run/user/1000/…/proxy.sock`, with `socks_version` 5.
   - Firefox sends a SOCKS5 CONNECT with the host name (as
     `socks5_remote_dns` asks) and no authentication.
   - Over the tunnel it sends plain HTTP in origin-form (`GET /path` with
     `Host`), or a TLS handshake.

   Pointing the HTTP or HTTPS proxy at the socket (as `file://…`, a bare
   path or `unix:…`) makes Firefox connect nowhere. Chromium only takes
   `host:port` proxies. Socket paths are limited to 108 bytes.

### 12.3 Done

- `contrib/systemd/local-proxy.service`:
  - `ExecStart=%h/.local/bin/local-proxy $LOCAL_PROXY_OPTIONS`, with the
    options from `~/.config/local-proxy/options.env`;
  - `KillSignal=SIGINT` and `Restart=on-failure`;
  - the seccomp-based sandboxing, without `RestrictSUIDSGID` (finding
    18).
- README, "Installing as a user service (Debian)":
  - install the build tools and rustup;
  - `git clone`, then `cargo install --locked --path . --root ~/.local`;
  - copy the unit, then `systemctl --user enable --now local-proxy`;
  - options, day-to-day commands, updating, uninstalling.
- Tested on this machine under another unit name and port:
  - `systemd-analyze --user verify` is clean;
  - the proxy starts under the sandboxing;
  - an HTTPS request through it works and is logged to the journal;
  - after a SIGKILL, systemd restarts it;
  - `systemctl --user stop` takes 16 ms.

- **SOCKS5 on a Unix socket** (finding 8; asked for on 2026-11-06, for
  Firefox only):
  - **`--socket PATH`** adds a Unix socket listener (pingora's `add_uds`)
    with mode 0600; its directory is created with mode 0700. pingora
    removes whatever is at the path before it binds, so the proxy refuses
    a path that holds anything but a socket. Paths are limited to 107
    bytes.
  - **`--listen` defaults to `127.0.0.1:3128` only without `--socket`.**
    With a socket and no `--listen`, there is no TCP port; `--listen` adds
    one back.
  - **Peer check.** A TCP peer must be on loopback (unless
    `--allow-remote`). Any other client must be the proxy's own user, by
    `SO_PEERCRED`. pingora reports no address for a Unix socket client,
    and on a TCP socket the kernel reports no user, so that check refuses
    both.
  - **Frontend.** A connection whose first byte is `0x05` is SOCKS5
    (`socks.rs`): no authentication, `CONNECT` only, to a domain, IPv4 or
    IPv6 address. The reply comes before the first bytes of the tunnel;
    then:
    - TLS to a host the policy intercepts is intercepted, as for CONNECT;
    - a request line (`A`–`Z`) is plain HTTP and goes to the HTTP proxy.
      The tunnel's target rides along as the stream's proxy digest
      (`set_proxy_digest`, `ProxyDigest::user_data`), which pingora's
      HTTP/1 server copies into each request's digest;
    - anything else is passed through.
  - **`route()`** finds the tunnel in the TLS digest (HTTPS) or the proxy
    digest (HTTP). The request must name the tunnel's host. The proxy's
    own pages answer in any tunnel, so `http://local-proxy/` works
    through SOCKS.
  - **Status page and PAC file.** The status page lists both addresses.
    `/proxy.pac` is a 404 without a TCP port, since a PAC file cannot name
    a socket.
  - **The unit** passes `--socket %t/local-proxy/proxy.sock`, with
    `RuntimeDirectory=local-proxy` (0700, removed at stop).
  - **README.** Firefox's settings page cannot name a socket, so the
    settings go in `user.js`. They also clear the HTTP and HTTPS proxies,
    which would otherwise take precedence.
  - **Tested:**
    - unit tests for the handshake and `SO_PEERCRED`;
    - end-to-end, over a socket: HTTPS and plain HTTP (with keep-alive,
      sharing cache entries with the HTTP proxy), the `Host` check, the
      modes 0600 and 0700, the socket alone, and a regular file that is
      never taken for the socket;
    - Firefox through the socket, with the README's `user.js` settings;
    - the YouTube test, through the socket;
    - the unit on this machine: start, status page, HTTPS and plain HTTP
      with `curl -x socks5h://localhost/run/user/1000/…/proxy.sock`, and
      the runtime directory removed at stop.

### 12.4 Planned

**S1: fit the service better.** Small code changes.
- **Runtime paths.** Without `-c`, put `pid_file` and `upgrade_sock` in
  `$XDG_RUNTIME_DIR/local-proxy/` (mode 0700), falling back to the cache
  directory.
- **Quick SIGTERM.** In the default `ServerConf`, set
  `grace_period_seconds` and `graceful_shutdown_timeout_seconds` to about
  5 s. `kill`, and service managers that only send SIGTERM, then work too,
  and the unit's `KillSignal=SIGINT` becomes a precaution. A hot upgrade's
  old process then also lets go after 5 s, which suits a local proxy.
- **Journald log lines.** When `JOURNAL_STREAM` is set, leave out
  env_logger's timestamp (journald adds its own) and prefix each line with
  its syslog priority (`<3>` for errors, …). `journalctl -p warning` then
  works, and errors are highlighted.
- **Same-user check for the TCP port.** The socket already serves only
  its user (§12.3), so this only matters when `--listen` adds a TCP port
  (Chromium). Serve a loopback connection only if its socket belongs to
  the proxy's own user. Find the UID by looking up the peer's
  address and port in `/proc/net/tcp` and `/proc/net/tcp6` (the `uid`
  column, as identd does). Others get a `403` page that says why, and
  `--allow-other-users` turns the check off. Unit-test the parsing of
  `/proc`; the end-to-end tests cover the same-user path.

**S2: one-command install.**
- **`local-proxy service install [OPTIONS…]`.**
  - Writes the unit, embedded with `include_str!`, to
    `~/.config/systemd/user/`, with `ExecStart` set to the running
    binary's path.
  - Writes `options.env`.
  - Runs `systemctl --user daemon-reload` and `enable --now`.
  - `service uninstall` undoes it.

  Installing then needs no clone:
  `cargo install --locked --git https://github.com/lmalheiro/local-proxy --root ~/.local`,
  then `~/.local/bin/local-proxy service install --no-ads`.
- **`local-proxy ca install`.** Imports the CA with `certutil` into
  `~/.pki/nssdb` (Chromium) and into every Firefox profile listed in
  `profiles.ini`; Firefox must be restarted. `ca uninstall` removes it.
- **Desktop proxy.** `service install --desktop-proxy` would set GNOME's
  proxy with `gsettings` (`org.gnome.system.proxy`). Chromium follows it,
  and so does Firefox with its default "Use system proxy settings". No
  per-browser setup is then needed.
- **Optional PAC file on disk.** `~/.config/local-proxy/proxy.pac`, used
  through a `file://` URL, would say `PROXY 127.0.0.1:PORT; DIRECT`.
  Browsers then keep working while the service is stopped, uncached and
  with ads. The fallback is silent, so this is opt-in.

**S3: distribution without Rust**, once the project is on GitHub.
- **GitHub Actions.** Run the tests on every push. On tags, build release
  binaries for x86_64 and aarch64 Linux (for the glibc of Debian 12 and
  later) and attach them with the unit file. Installing becomes a
  download and `service install`.
- **Optional `.deb`** (cargo-deb), with `/usr/bin/local-proxy` and
  `/usr/lib/systemd/user/local-proxy.service`. The package is installed
  system-wide, but it is still a per-user service: each user runs
  `systemctl --user enable --now local-proxy`, or an admin enables it for
  everyone with `systemctl --global enable local-proxy`.

**Not planned:**
- **Socket activation.** pingora takes listening sockets only through its
  own upgrade protocol, not from systemd (`LISTEN_FDS`), and starting at
  login is enough.
- **One system service for all users.** Users would share one CA and one
  cache, which the per-user design avoids.
