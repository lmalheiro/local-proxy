//! local-proxy: a local HTTP(S) proxy that caches what browsers fetch on
//! disk, with durable-cache behind pingora's HTTP cache, and tells the
//! browsers not to cache anything themselves. See PLAN.md.

mod admin;
mod ca;
mod cache_policy;
mod config;
mod frontend;
mod mitm;
mod proxy;
mod target;

use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use durable_cache::{FsCache, FsCacheConfig, hotupgrade};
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
    if !args.allow_remote && !args.listen.ip().is_loopback() {
        bail!(
            "refusing to listen on {}: it is reachable from other machines. \
             Pass --allow-remote if that is intended.",
            args.listen
        );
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

    // pingora's `Storage` methods take `&'static self`: the cache, its
    // eviction manager and its lock live as long as the process.
    let cache = FsCache::new(FsCacheConfig::new(&args.cache_dir, None))
        .map_err(|e| anyhow::anyhow!("cannot open the cache directory: {e}"))?;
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
        listen: args.listen,
        upstream_ca,
        admin: admin::Info {
            ca_pem: ca.cert_pem().to_vec().into(),
            cache_dir: args.cache_dir.clone(),
            cache_size: args.cache_size,
            mode,
            intercept: mitm.is_some(),
            listen: args.listen,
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
    let frontend = Frontend::new(http, mitm, policy, args.allow_remote, args.listen);
    let mut service = Service::new("local-proxy".to_string(), frontend);
    service.add_tcp(&args.listen.to_string());
    server.add_service(service);

    log::info!(
        "local-proxy listening on {}, caching in {}",
        args.listen,
        args.cache_dir.display()
    );
    server.run_forever()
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
