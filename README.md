# local-proxy

A local HTTP(S) proxy for your browsers. It keeps a disk cache of everything
cacheable, and tells the browsers not to cache anything themselves, so the
proxy is the only cache. Built on [Pingora] 0.9 (`pingora-proxy`,
`pingora-cache`) with [durable-cache] as the on-disk storage. The cache
survives restarts and crashes.

How it works, and why, is in [PLAN.md](PLAN.md).

[Pingora]: https://github.com/cloudflare/pingora
[durable-cache]: https://crates.io/crates/durable-cache

## What it does

- **Plain HTTP** requests are forwarded and cached.
- **HTTPS** is intercepted. The proxy answers the browser's TLS handshake
  with a certificate for the site, signed by a local CA that you import into
  the browsers once, then caches the responses like plain HTTP ones. A
  browser never sends the content of an HTTPS request to a proxy in the
  clear, so caching HTTPS requires this. Hosts on the `--bypass` list, and
  tunnels that do not start with TLS, are passed through untouched.
- **Caching** follows RFC 9111 for a shared cache. That includes `Vary`,
  revalidation with `ETag`/`Last-Modified`, and the same `Last-Modified`
  heuristic browsers use (10 % of the document's age, at most a day).
  Cookies are never stored: a response that sets one is stored without it,
  the browser gets the cookie on that first response, and later hits carry
  none.
- **Every response to the browser** gets `Cache-Control: no-store` and
  `Pragma: no-cache`, plus an `x-cache-status` header (`hit`, `miss`,
  `revalidated`, `stale`, `expired` or `bypass`).
- **Reloading** a page (F5, Ctrl+Shift+R) makes the proxy check with the
  origin instead of serving its copy unchecked. When the content has not
  changed, that costs a `304`.
- **HTTP/2** is used with the browser inside intercepted tunnels, and with
  origins that support it.

## Requirements

- Linux (durable-cache relies on Linux file APIs) and a local file system for
  the cache directory.
- Rust 1.88 or newer. OpenSSL is built from source as part of the build.

## Running it

```bash
cargo build --release
./target/release/local-proxy
```

On first start it creates the CA in `~/.local/share/local-proxy/` (`ca.crt`,
and `ca.key` readable only by you). It then listens on `127.0.0.1:3128` and
caches in `~/.cache/local-proxy/` (10 GiB by default).

Common options (`--help` lists them all):

| Option | Default | Meaning |
|---|---|---|
| `--listen ADDR` | `127.0.0.1:3128` | Where browsers connect. A non-loopback address also needs `--allow-remote`. |
| `--cache-dir DIR` | `~/.cache/local-proxy` | The cache. |
| `--cache-size SIZE` | `10G` | Beyond this, the least recently used objects are evicted. |
| `--max-object-size SIZE` | `512M` | Larger responses are passed through, not stored. |
| `--private-cache` | off | Also store `private` responses and responses to authenticated requests (see below). |
| `--bypass HOSTS` | none | Hosts never intercepted, e.g. `--bypass '*.mybank.example,pinned.example'`. |
| `--intercept-ports PORTS` | every port | Only intercept tunnels to these ports. |
| `--no-intercept` | off | Never intercept HTTPS: only plain HTTP is cached. |
| `--ca-dir DIR` | `~/.local/share/local-proxy` | Where the CA lives. |

Log output goes to stderr. `RUST_LOG=info` (the default) prints one access
line per request with its cache status, and `RUST_LOG=debug` prints more.
Stop the proxy with Ctrl+C. pingora's own options also work: `-d` runs it in
the background, `-c FILE` reads a [pingora configuration file], and `-u`
takes over the socket of a running instance (hot upgrade).

[pingora configuration file]: https://github.com/cloudflare/pingora/blob/main/docs/user_guide/conf.md

## Setting up the browsers

1. **Import the CA**, `~/.local/share/local-proxy/ca.crt`. With the proxy
   configured, you can also download it from <http://local-proxy/ca.crt>.
   - **Firefox:** Settings → Privacy & Security → Certificates → View
     Certificates → Authorities → Import, then tick "Trust this CA to
     identify websites".
   - **Chromium / Chrome on Linux** (uses the NSS database):
     ```bash
     certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n local-proxy -i ~/.local/share/local-proxy/ca.crt
     ```
2. **Point the browser at the proxy.**
   - **Firefox:** Settings → General → Network Settings → Manual proxy
     configuration: HTTP proxy `127.0.0.1`, port `3128`, and tick "Also use
     this proxy for HTTPS".
   - **Chromium / Chrome:** start it with `--proxy-server=127.0.0.1:3128`, or
     set the system proxy. Either browser can also use the PAC file at
     <http://local-proxy/proxy.pac>.
3. **Check it:** <http://local-proxy/> shows the proxy's status and its hit
   counts. In DevTools → Network, responses carry `x-cache-status`, and none
   come "(disk cache)" or "(memory cache)" anymore.

`local-proxy ca path` prints where the certificate is, and `local-proxy ca
show` prints it.

## Cache modes

By default the proxy follows the rules for a **shared** cache. It does not
store responses marked `Cache-Control: private` (typically logged-in pages),
or responses to requests that carry `Authorization`. That is safe even when
several people or browser profiles on the machine use the proxy.

`--private-cache` follows the rules for a **private** cache instead, which
is what the browser's own cache did. Logged-in pages are then cached too,
and each one is reused only for the same cookies or credentials, so one
account never sees another's pages. They are, however, stored on disk in
the cache directory. **Use `--private-cache` only when the proxy serves one
person.**

## Security

- **The CA key can impersonate any website to browsers that trust it.** It
  is created with mode `0600` and never leaves the machine. If it may have
  leaked, run `local-proxy ca regenerate`, then remove the old certificate
  from the browsers and import the new one.
- The proxy only accepts connections from this machine unless
  `--allow-remote` is given.
- It always checks origin certificates against the system trust store, so a
  bad origin certificate becomes a `502`. It is never hidden behind the
  proxy's own certificate.
- The cache directory (mode `0700`) holds decrypted HTTPS content.

## Limits

- **Certificate pinning:** apps that pin certificates fail when intercepted.
  Add their hosts to `--bypass`.
- **Back/forward cache:** `no-store` turns off the browsers' back/forward
  cache, so going back reloads the page (from the proxy cache).
- **Service workers:** pages that keep their own copies with the Cache API
  are not affected, since that is not the HTTP cache.
- **Site icons:** browsers keep site icons (favicons) in their own store,
  outside the HTTP cache, whatever the headers say.
- **Range requests:** these do not fill the cache. A media file is stored
  once something fetches it whole.
- **Version pins:** durable-cache supports the pingora 0.9 line only.
  `tokio` is pinned below 1.54, because 1.54 crashes pingora 0.9.0 on every
  connection (see `Cargo.toml`).

## Development

```bash
cargo test           # unit, end-to-end and headless-browser tests
cargo clippy --all-targets
```

The browser tests (`tests/browser.rs`) drive a headless Firefox over
WebDriver BiDi, which Firefox serves itself, so no geckodriver is needed.
They need Firefox and NSS's `certutil` (Debian: `firefox-esr`,
`libnss3-tools`). Without them the tests print `skipped` and pass.
`LOCAL_PROXY_FIREFOX` selects another Firefox binary. They check two things:

- **Through the proxy:** a page with a stylesheet, a script and an image,
  all `max-age=3600`, renders on both of two visits. Firefox fetches every
  file from the network on each visit and never from its own cache; the
  proxy answers the second visit from its cache; and the origin sees each
  file once.
- **Directly to the origin (the control):** the same Firefox does cache
  those files, which shows the first test would notice if browser caching
  happened.

The end-to-end tests (`tests/e2e.rs`) start the real binary between a client
and a local origin, over both HTTP and HTTPS. They check the following:

- hits and misses, and the browser-facing headers
- revalidation and reloads
- `Vary`, heuristic freshness and cookies
- both cache modes
- the cache surviving a crash
- bypass, the `Host` check inside tunnels, and size limits
