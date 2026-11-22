//! local-proxy: a local HTTP(S) proxy that caches what browsers fetch on
//! disk, with durable-cache behind pingora's HTTP cache, and tells the
//! browsers not to cache anything themselves. See PLAN.md.

mod admin;
mod ads;
mod ca;
mod cache_policy;
mod cache_stats;
mod config;
mod frontend;
mod mitm;
mod proxy;
mod socks;
mod target;

use std::fs;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use durable_cache::{Durability, FsCache, FsCacheConfig, hotupgrade};
use pingora::cache::eviction::simple_lru::Manager;
use pingora::cache::lock::CacheLock;
use pingora::protocols::tls::CaType;
use pingora::server::Server;
use pingora::server::configuration::ServerConf;
use pingora::services::listening::Service;

use crate::ca::CertAuthority;
use crate::cache_policy::CacheMode;
use crate::config::{CaAction, Cli, Command, RunArgs, TunnelPolicy};
use crate::frontend::Frontend;
use crate::mitm::Mitm;
use crate::proxy::{LocalProxy, ProxySettings};

/// How long a request waits for another one fetching the same URL.
const CACHE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

fn main() -> anyhow::Result<()> {
    // pingora-cache suggests a header compression dictionary on first use;
    // it is an optimisation, not a problem, so its warning is hidden.
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info,pingora_cache::meta=error"),
    )
    .init();
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Ca { action, ca_dir }) => ca_command(action, &ca_dir),
        None => run(cli.run),
    }
}

fn ca_command(action: CaAction, dir: &std::path::Path) -> anyhow::Result<()> {
    let ca = match action {
        CaAction::Regenerate => {
            let ca = CertAuthority::regenerate(dir)?;
            eprintln!(
                "New CA created. Import {} into your browsers and remove the old one.",
                ca.cert_path().display()
            );
            ca
        }
        _ => CertAuthority::load_or_create(dir)?,
    };
    match action {
        CaAction::Path => println!("{}", ca.cert_path().display()),
        CaAction::Show => print!("{}", String::from_utf8_lossy(ca.cert_pem())),
        CaAction::Regenerate => {}
    }
    Ok(())
}

fn run(args: RunArgs) -> anyhow::Result<()> {
    let listen = args.tcp_listen();
    if let Some(listen) = listen
        && !args.allow_remote
        && !listen.ip().is_loopback()
    {
        bail!(
            "refusing to listen on {listen}: it is reachable from other machines. \
             Pass --allow-remote if that is intended."
        );
    }
    if let Some(socket) = &args.socket {
        prepare_socket_path(socket)?;
    }
    let mode = if args.private_cache {
        log::warn!(
            "--private-cache: logged-in pages and responses to authenticated requests \
             are stored in {}. Use this only when the proxy serves one person.",
            args.cache_dir.display()
        );
        CacheMode::Private
    } else {
        CacheMode::Shared
    };

    let ca = Arc::new(CertAuthority::load_or_create(&args.ca_dir)?);
    let mitm = if args.no_intercept {
        None
    } else {
        log::info!(
            "intercepting HTTPS; browsers must trust {}",
            ca.cert_path().display()
        );
        Some(Mitm::new(ca.clone())?)
    };
    let upstream_ca = match &args.upstream_ca_file {
        Some(path) => Some(load_ca_file(path)?),
        None => None,
    };

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&args.cache_dir)
        .with_context(|| format!("cannot create {}", args.cache_dir.display()))?;

    let mut server = if args.server.conf.is_some() {
        Server::new(Some(args.server)).context("cannot read the pingora configuration")?
    } else {
        let mut conf = ServerConf::new().context("default pingora configuration")?;
        conf.threads = args
            .threads
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
        Server::new_with_opt_and_conf(Some(args.server), conf)
    };
    server.bootstrap();

    // Stores are left to the kernel to write back unless --sync-stores
    // says otherwise. A fill then never waits for an fdatasync, and opens,
    // writes and publishes its record on the worker, in one of
    // durable-cache's three inline write slots, rather than on the
    // blocking pool. It uses at most the workers less one, so all three
    // need four threads or more. The discard after a host restart stays
    // off (finding 19).
    let durability = if args.sync_stores {
        Durability::Strict
    } else {
        Durability::NoStoreSync
    };
    let cache_config = FsCacheConfig::new(&args.cache_dir, None).with_durability(durability);
    #[cfg(target_os = "linux")]
    let cache_config = cache_config.with_page_cache_reads(!args.no_page_cache_reads);
    // Where durable-cache has its io_uring ring: its build script's
    // `cfg(io_uring)`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "powerpc64"
        )
    ))]
    let cache_config = cache_config.with_io_uring(!args.no_io_uring);
    let scanner = cache_stats::Scanner::new(args.cache_dir.clone(), cache_config.meta_headroom());
    // pingora's `Storage` methods take `&'static self`: the cache, its
    // eviction manager and its lock live as long as the process.
    let cache = open_cache(cache_config)?;
    let cache: &'static FsCache = Box::leak(Box::new(cache));
    let eviction: &'static Manager = Box::leak(Box::new(Manager::new(args.cache_size)));
    let lock: &'static CacheLock = Box::leak(CacheLock::new_boxed(CACHE_LOCK_TIMEOUT));
    // Rebuilds the eviction view from disk at startup, and makes the cache
    // read-only in a process that hands its socket over (`-u`).
    hotupgrade::install(&mut server, cache, eviction, None);

    let settings = ProxySettings {
        cache,
        eviction,
        lock,
        max_object_size: args.max_object_size,
        mode,
        listen,
        upstream_ca,
        no_ads: args.no_ads,
        resolve: args.resolve,
        client_read_timeout: Duration::from_secs(args.client_read_timeout),
        upstream_idle_timeout: Duration::from_secs(args.upstream_idle_timeout),
        admin: admin::Info {
            ca_pem: ca.cert_pem().to_vec().into(),
            cache_dir: args.cache_dir.clone(),
            cache_size: args.cache_size,
            eviction,
            scanner,
            mode,
            intercept: mitm.is_some(),
            no_ads: args.no_ads,
            listen,
            socket: args.socket.clone(),
        },
    };
    let http = Arc::new(pingora::proxy::http_proxy(
        &server.configuration,
        LocalProxy::new(settings),
    ));
    let policy = TunnelPolicy {
        intercept: mitm.is_some(),
        ports: args.intercept_ports,
        bypass: args.bypass,
    };
    if args.no_ads && !policy.should_intercept("www.youtube.com", 443) {
        log::warn!(
            "--no-ads has no effect: YouTube's HTTPS is not intercepted \
             (--no-intercept, --bypass or --intercept-ports)"
        );
    }
    let frontend = Frontend::new(http, mitm, policy, args.allow_remote, listen);
    let mut service = Service::new("local-proxy".to_string(), frontend);
    if let Some(listen) = listen {
        service.add_tcp(&listen.to_string());
    }
    if let Some(socket) = &args.socket {
        let path = socket
            .to_str()
            .context("the --socket path is not valid UTF-8")?;
        // Only this user may connect; the frontend checks the peer's uid too.
        service.add_uds(path, Some(fs::Permissions::from_mode(0o600)));
    }
    server.add_service(service);

    let mut listeners = Vec::new();
    if let Some(listen) = listen {
        listeners.push(listen.to_string());
    }
    if let Some(socket) = &args.socket {
        listeners.push(format!("{} (SOCKS5)", socket.display()));
    }
    log::info!(
        "local-proxy listening on {}, caching in {}",
        listeners.join(" and "),
        args.cache_dir.display()
    );
    server.run_forever()
}

/// Open the cache. Unless switched off, durable-cache reads a hit straight
/// from the page cache when it is there, with reads that fail rather than
/// wait for the device, and writes stored bodies through io_uring. Where
/// either is missing, it refuses to start; the error then names the flag
/// that switches it off. tmpfs and overlayfs lack the reads; Docker's
/// default seccomp profile and `kernel.io_uring_disabled` forbid io_uring.
fn open_cache(config: FsCacheConfig) -> anyhow::Result<FsCache> {
    FsCache::new(config).map_err(|e| {
        // durable-cache's error names the `FsCacheConfig` option that asked
        // for what failed. An old kernel's io_uring and tmpfs's reads both
        // fail as `Unsupported`, so the kind cannot tell them apart.
        let message = e.to_string();
        let hint = if message.contains("with_page_cache_reads") {
            ". --no-page-cache-reads switches those reads off"
        } else if message.contains("with_io_uring") {
            ". --no-io-uring switches io_uring off"
        } else {
            ""
        };
        anyhow::anyhow!("cannot open the cache directory: {message}{hint}")
    })
}

/// Make the socket's directory (private to this user) and check the path:
/// pingora removes whatever is there before it binds.
fn prepare_socket_path(socket: &Path) -> anyhow::Result<()> {
    // `sun_path` holds 108 bytes, with the terminating NUL.
    if socket.as_os_str().len() > 107 {
        bail!(
            "the --socket path is too long for a Unix socket (107 bytes at most): {}",
            socket.display()
        );
    }
    if let Some(dir) = socket.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("cannot create {}", dir.display()))?;
    }
    match fs::symlink_metadata(socket) {
        Ok(meta) if !meta.file_type().is_socket() => bail!(
            "refusing to use {} as the socket: it exists and is not a socket",
            socket.display()
        ),
        _ => Ok(()),
    }
}

fn load_ca_file(path: &std::path::Path) -> anyhow::Result<Arc<CaType>> {
    let pem = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let certs = openssl::x509::X509::stack_from_pem(&pem)
        .with_context(|| format!("{} holds no PEM certificates", path.display()))?;
    if certs.is_empty() {
        bail!("{} holds no PEM certificates", path.display());
    }
    Ok(Arc::new(certs.into_boxed_slice()))
}
