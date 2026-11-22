# local-proxy

A local HTTP(S) proxy for your browsers. It keeps a disk cache of everything
cacheable, and tells the browsers not to cache anything themselves, so the
proxy is the only cache. Built on [Pingora] 0.9 (`pingora-proxy`,
`pingora-cache`) with [durable-cache] as the on-disk storage. The cache
survives restarts and crashes of the proxy. A crash of the whole machine
loses only the latest stores (see "Requirements").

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
- **WebSockets** (`ws://` and `wss://`) go through, and are never cached.
  They stay open as long as the page and the server keep them open, however
  long they stay idle.
- **Two ways in:** an HTTP proxy on a TCP port, and a SOCKS5 proxy on a Unix
  socket (`--socket`), which only your own programs can use. Firefox can
  use either; Chromium only the TCP port. The user service uses the socket.
- **YouTube ads** go away with `--no-ads`: the video ads before and during
  videos, and the ads in the home page, search results and related videos.
  The proxy removes them from the data YouTube sends the player and the
  page, because video ads come from the same servers as the videos and
  cannot be blocked by host.

## Requirements

- Linux (durable-cache relies on Linux file APIs) and a local file system for
  the cache directory. On ext4, XFS or btrfs, cache hits are read straight
  from the page cache. tmpfs and overlayfs lack the reads that need: with
  the cache on one of those, the proxy refuses to start unless given
  `--no-page-cache-reads`, and then every hit goes through a thread pool.
- Stored bodies are written through io_uring, past their first 64 KiB.
  Where io_uring is forbidden (Docker's default seccomp profile since
  Docker 25, or the `kernel.io_uring_disabled` setting), the proxy refuses
  to start unless given `--no-io-uring`, and then every write goes through
  the thread pool.
- Stores are not flushed to the disk one by one: the kernel writes them
  back, so a power loss or a crash of the machine loses the last few
  seconds of them. On ext4 (in its default `data=ordered` mode), XFS and
  btrfs, those come back as misses. On other file systems, such a crash
  could leave a stored response zero-filled, which a hit would serve: use
  `--sync-stores` there.
- Rust 1.88 or newer, a C compiler, `make`, `cmake` and `perl`. OpenSSL,
  zlib-ng and zstd are built from source as part of the build. On Debian,
  see "Installing as a user service" below.

## Running it

```bash
cargo build --release
./target/release/local-proxy
```

On first start it creates the CA in `~/.local/share/local-proxy/` (`ca.crt`,
and `ca.key` readable only by you). It then listens on `127.0.0.1:3128` and
caches in `~/.cache/local-proxy/` (10 GiB by default). With
`--socket "$XDG_RUNTIME_DIR/local-proxy/proxy.sock"` it listens on that Unix
socket instead, as the user service does.

Common options (`--help` lists them all):

| Option | Default | Meaning |
|---|---|---|
| `--listen ADDR` | `127.0.0.1:3128`, none with `--socket` | The TCP address browsers connect to, as an HTTP proxy. A non-loopback address also needs `--allow-remote`. |
| `--socket PATH` | none | A Unix socket browsers connect to, as a SOCKS5 proxy. Only your own programs can connect. Without `--listen`, there is no TCP port. |
| `--cache-dir DIR` | `~/.cache/local-proxy` | The cache. |
| `--cache-size SIZE` | `10G` | Beyond this, the least recently used objects are evicted. |
| `--max-object-size SIZE` | `512M` | Larger responses are passed through, not stored. |
| `--no-page-cache-reads` | off | Read every cache hit on a thread pool, not straight from the page cache. Needed on tmpfs and overlayfs (see "Requirements"). |
| `--no-io-uring` | off | Write every stored body on a thread pool, not through io_uring. Needed where io_uring is forbidden (see "Requirements"). |
| `--sync-stores` | off | Flush each store to the disk before publishing it. Slower fills; needed for crash safety on file systems other than ext4, XFS and btrfs (see "Requirements"). |
| `--threads N` | the number of CPUs | Worker threads. Ignored with `-c`, whose file sets `threads` (pingora's default: 1). Stores run on the workers from 2 threads up, and use all three of their slots from 4 up. |
| `--private-cache` | off | Also store `private` responses and responses to authenticated requests (see below). |
| `--bypass HOSTS` | none | Hosts never intercepted, e.g. `--bypass '*.mybank.example,pinned.example'`. |
| `--intercept-ports PORTS` | every port | Only intercept tunnels to these ports. |
| `--no-intercept` | off | Never intercept HTTPS: only plain HTTP is cached. |
| `--no-ads` | off | Remove YouTube's ads (see "What it does"). YouTube must be intercepted, which is the default. |
| `--ca-dir DIR` | `~/.local/share/local-proxy` | Where the CA lives. |

Log output goes to stderr. `RUST_LOG=info` (the default) prints one access
line per request with its cache status, and `RUST_LOG=debug` prints more.
Stop the proxy with Ctrl+C. pingora's own options also work: `-d` runs it in
the background, `-c FILE` reads a [pingora configuration file], and `-u`
takes over the listening sockets of a running instance (hot upgrade).

[pingora configuration file]: https://github.com/cloudflare/pingora/blob/main/docs/user_guide/conf.md

For everyday use, install it as a user service instead (next section).

## Installing as a user service (Debian)

A systemd *user* service runs the proxy as you. It starts when you log in
and stops when you log out, with your own cache, CA and settings. Nothing
is installed system-wide, and root is only needed for the build tools.
These steps are for Debian 13. Other distributions with systemd work the
same way once the build tools are installed.

1. **Install the build tools.** Debian 13's own Rust (1.85) is too old, so
   Rust comes from `rustup`. `libnss3-tools` provides `certutil`, used to
   trust the CA in Chromium.
   ```bash
   sudo apt install git build-essential cmake perl rustup libnss3-tools
   rustup default stable
   ```
2. **Build it and install it** in `~/.local/bin`. Keep the clone for
   updates. The first build takes a few minutes.
   ```bash
   git clone https://github.com/lmalheiro/local-proxy.git ~/.local/src/local-proxy
   cd ~/.local/src/local-proxy
   cargo install --locked --path . --root ~/.local
   ```
3. **Install the service and start it.** It listens on a Unix socket,
   `/run/user/<your uid>/local-proxy/proxy.sock`, and on no TCP port.
   ```bash
   install -Dm644 contrib/systemd/local-proxy.service ~/.config/systemd/user/local-proxy.service
   systemctl --user daemon-reload
   systemctl --user enable --now local-proxy
   ```
4. **Set up Firefox** as described in "Setting up the browsers" below:
   import the CA, created on the first start as
   `~/.local/share/local-proxy/ca.crt`, and use the socket as its SOCKS
   proxy.

**Options** go in `~/.config/local-proxy/options.env`, on one line:

```bash
mkdir -p ~/.config/local-proxy
echo 'LOCAL_PROXY_OPTIONS="--no-ads --cache-size 20G"' > ~/.config/local-proxy/options.env
systemctl --user restart local-proxy
```

The line is split at spaces, so an option's value cannot contain one. The
same file can also set `RUST_LOG=warn`, which leaves out the access log.
For a browser that cannot use the socket, such as Chromium, add a TCP port
as well: `--listen 127.0.0.1:3128`.

**Day to day:**

| To | Run |
|---|---|
| See whether it runs | `systemctl --user status local-proxy` |
| Follow its log | `journalctl --user -u local-proxy -f` |
| Restart it | `systemctl --user restart local-proxy` |
| Stop it until the next login | `systemctl --user stop local-proxy` |
| Stop starting it at login | `systemctl --user disable local-proxy` |

While it is stopped, browsers set to use it cannot load pages. Debian adds
`~/.local/bin` to your `PATH` at the next login, after which commands such
as `local-proxy ca path` work.

**Updating** keeps the cache and the CA:

```bash
cd ~/.local/src/local-proxy
git pull
cargo install --locked --path . --root ~/.local
install -Dm644 contrib/systemd/local-proxy.service ~/.config/systemd/user/local-proxy.service
systemctl --user daemon-reload
systemctl --user restart local-proxy
```

**Uninstalling:**

```bash
systemctl --user disable --now local-proxy
rm ~/.config/systemd/user/local-proxy.service
systemctl --user daemon-reload
cargo uninstall --root ~/.local local-proxy
rm -rf ~/.cache/local-proxy             # the cache
rm -rf ~/.local/share/local-proxy       # the CA
rm -rf ~/.config/local-proxy ~/.local/src/local-proxy
```

Then remove the CA from the browsers and set them back to connect
directly.

Good to know:

- **Logged out:** the service only runs while you are logged in. If you
  want it to keep running without a session, run `loginctl enable-linger`;
  browsers do not need that.
- **Stopping:** the service is stopped with SIGINT. pingora's usual
  SIGTERM would wait five minutes for the browsers' open connections, and
  make logging out hang.
- **Several users on one machine:** each user's socket is their own, and
  only that user's programs can connect to it. A TCP port added with
  `--listen` is different: each user needs their own port, and anyone
  logged in to the machine can use it.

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
   - **Firefox, through the socket** (the user service, or `--socket`):
     Firefox can only use a Unix socket as a SOCKS proxy, and its settings
     page cannot name one, so the settings go in the profile's `user.js`.
     Find the profile folder in `about:profiles` ("Root Directory"), then
     run, with Firefox closed:
     ```bash
     profile=~/.mozilla/firefox/xxxxxxxx.default-esr   # your profile folder
     cat >> "$profile/user.js" <<EOF
     user_pref("network.proxy.type", 1);
     user_pref("network.proxy.share_proxy_settings", false);
     user_pref("network.proxy.http", "");
     user_pref("network.proxy.http_port", 0);
     user_pref("network.proxy.ssl", "");
     user_pref("network.proxy.ssl_port", 0);
     user_pref("network.proxy.socks", "file:///run/user/$(id -u)/local-proxy/proxy.sock");
     user_pref("network.proxy.socks_port", 0);
     user_pref("network.proxy.socks_version", 5);
     user_pref("network.proxy.socks5_remote_dns", true);
     EOF
     ```
     Firefox applies `user.js` at every start, over its own settings. To
     go back, delete these lines and set the proxy in Settings again.
   - **Firefox, through the TCP port:** Settings → General → Network
     Settings → Manual proxy configuration: HTTP proxy `127.0.0.1`, port
     `3128`, and tick "Also use this proxy for HTTPS".
   - **Chromium / Chrome** (TCP port only): start it with
     `--proxy-server=127.0.0.1:3128`, or set the system proxy. With a TCP
     port, either browser can also use the PAC file at
     <http://local-proxy/proxy.pac>.
3. **Check it:** <http://local-proxy/> shows the proxy's status: hit
   counts, what the cache holds against its size limit, and what it has
   evicted. Histograms from a scan of the cache directory follow:
   - the objects' sizes as files, which is what the size limit counts,
     and how much more disk space the objects of each size take;
   - their sizes on disk, in whole blocks, and each size's share of the
     disk space;
   - how revalidations changed the headroom each object keeps for its
     headers.

   In DevTools → Network, responses carry `x-cache-status`, and none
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
- The proxy only accepts TCP connections from this machine unless
  `--allow-remote` is given. On its Unix socket it only accepts your own
  programs: only you can connect to the socket (mode `0600`, in a `0700`
  directory), and the proxy also checks the connecting process's user.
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
- **YouTube ads:** `--no-ads` follows how YouTube describes its ads today,
  and YouTube changes that often. Ads that YouTube splices into the video
  stream itself cannot be removed. The pages YouTube ads are removed from
  are not cached, and are fetched from YouTube uncompressed.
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

The first check runs a second time with Firefox using the proxy's Unix
socket as its SOCKS proxy, with the `user.js` settings shown above.

A third browser test plays real YouTube videos through `--no-ads` and
checks that no ad plays. It needs the internet, so it only runs when asked
for: `cargo test --test browser -- --ignored`.

The end-to-end tests (`tests/e2e.rs`) start the real binary between a client
and a local origin, over both HTTP and HTTPS. They check the following:

- hits and misses, and the browser-facing headers
- revalidation and reloads
- `Vary`, heuristic freshness and cookies
- both cache modes
- the cache surviving a crash
- bypass, the `Host` check inside tunnels, and size limits
- `--no-ads` on a local stand-in for YouTube
- SOCKS5 over the Unix socket: HTTPS and plain HTTP, the socket's
  permissions, and the socket on its own
- WebSockets every way in, to origins with and without HTTP/2, and left
  idle
- connections to origins that die silently while idle: the next request
  goes on a new connection instead of hanging
- a cache on a tmpfs: the proxy refuses it unless given
  `--no-page-cache-reads`, and then serves its hits through the thread pool
- a 1 MiB body, stored every way (the default, `--sync-stores`,
  `--no-io-uring`), comes back whole, from a hit and after a crash
- io_uring forbidden by a seccomp filter: the proxy refuses to start
  unless given `--no-io-uring`, and then stores and serves hits
- the user service's sandboxing: systemd runs the proxy as a transient
  unit with the unit file's settings
- the status page: the eviction manager's figures, and the histograms
