//! Command line and run-time settings.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use pingora::server::configuration::Opt;

#[derive(Parser)]
#[command(
    name = "local-proxy",
    version,
    about = "A local HTTP(S) proxy that caches on disk, so the browser does not have to",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub run: RunArgs,
}

#[derive(Subcommand)]
pub enum Command {
    /// Manage the local certificate authority that signs intercepted sites.
    Ca {
        #[command(subcommand)]
        action: CaAction,

        /// Where the CA certificate and key are kept.
        #[arg(long, global = true, default_value_os_t = default_ca_dir())]
        ca_dir: PathBuf,
    },
}

#[derive(Subcommand, Clone, Copy)]
pub enum CaAction {
    /// Print the path of the CA certificate, creating the CA if needed.
    Path,
    /// Print the CA certificate (PEM), creating the CA if needed.
    Show,
    /// Replace the CA with a new one. Browsers must import the new certificate.
    Regenerate,
}

/// The TCP address used when neither `--listen` nor `--socket` is given.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:3128";

#[derive(Args)]
pub struct RunArgs {
    /// The TCP address browsers connect to, as an HTTP proxy (or SOCKS5).
    /// Defaults to 127.0.0.1:3128, unless --socket is given: then there is
    /// no TCP listener unless this option asks for one.
    #[arg(long)]
    pub listen: Option<SocketAddr>,

    /// Also, or instead, listen on this Unix socket, as a SOCKS5 proxy: the
    /// only kind of proxy Firefox can use on a socket. Only programs of the
    /// user running the proxy can connect. For example
    /// `$XDG_RUNTIME_DIR/local-proxy/proxy.sock`.
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// The cache directory, created if it does not exist.
    #[arg(long, default_value_os_t = default_cache_dir())]
    pub cache_dir: PathBuf,

    /// Size of the cache on disk; the least recently used objects are evicted
    /// beyond it. Accepts K, M, G and T suffixes (powers of 1024).
    #[arg(long, default_value = "10G", value_parser = parse_size)]
    pub cache_size: usize,

    /// Responses larger than this are passed through without being cached.
    #[arg(long, default_value = "512M", value_parser = parse_size)]
    pub max_object_size: usize,

    /// Read every cache hit on a thread pool. By default a hit is read
    /// straight from the page cache when it is there, with reads that tmpfs
    /// and overlayfs lack: with the cache directory on one of those, the
    /// proxy refuses to start unless given this flag.
    #[arg(long)]
    pub no_page_cache_reads: bool,

    /// Write every stored body on a thread pool. By default the parts of a
    /// body past its first 64 KiB go to the kernel through io_uring, which
    /// some sandboxes forbid (Docker's default seccomp profile, the
    /// `kernel.io_uring_disabled` setting): there the proxy refuses to
    /// start unless given this flag.
    #[arg(long)]
    pub no_io_uring: bool,

    /// Flush each stored response to the disk before it is published
    /// (fdatasync), so a power loss or a host crash never leaves a stored
    /// response that differs from the origin's, on any file system. By
    /// default stores are left to the kernel to write back: much faster to
    /// fill, and on ext4, XFS and btrfs such a crash only loses the
    /// latest stores. Use it with the cache on another file system.
    #[arg(long)]
    pub sync_stores: bool,

    /// Where the CA certificate and key are kept.
    #[arg(long, default_value_os_t = default_ca_dir())]
    pub ca_dir: PathBuf,

    /// Cache like the browser's own private cache: also store `private`
    /// responses, responses to requests with `Authorization`, and responses
    /// that set cookies (without the cookie). Logged-in pages then live in the
    /// cache directory. Use only when the proxy serves one person.
    #[arg(long)]
    pub private_cache: bool,

    /// Hosts whose HTTPS traffic is tunnelled without interception, so it is
    /// not cached. `example.com` matches that host only; `*.example.com`
    /// matches its subdomains and the domain itself. Repeat the flag or
    /// separate with commas.
    #[arg(long, value_delimiter = ',')]
    pub bypass: Vec<String>,

    /// Only intercept tunnels to these ports (for example `443`); tunnels to
    /// other ports pass through untouched. By default every TLS tunnel is
    /// intercepted, whatever its port.
    #[arg(long, value_delimiter = ',')]
    pub intercept_ports: Vec<u16>,

    /// Never intercept HTTPS: every CONNECT is a plain tunnel and only
    /// plain-HTTP content is cached.
    #[arg(long)]
    pub no_intercept: bool,

    /// Remove YouTube's ads: the video ads before, during and after videos,
    /// and the ads in the home page, search results and related videos.
    /// Needs YouTube's HTTPS to be intercepted (the default).
    #[arg(long)]
    pub no_ads: bool,

    /// Worker threads. Defaults to the number of CPUs. Ignored when a
    /// configuration file is given with `-c`.
    #[arg(long)]
    pub threads: Option<usize>,

    /// Accept clients from other machines. Without it, only loopback
    /// clients are served.
    #[arg(long)]
    pub allow_remote: bool,

    /// Trust only the CAs in this PEM file for origin certificates, instead
    /// of the system store. Meant for tests.
    #[arg(long, hide = true)]
    pub upstream_ca_file: Option<PathBuf>,

    /// Connect to this address for this host (`HOST=IP`) instead of looking
    /// it up. Meant for tests.
    #[arg(long, hide = true, value_parser = parse_resolve)]
    pub resolve: Vec<(String, IpAddr)>,

    /// How long to wait for each read of a request body from a browser, in
    /// seconds; WebSockets wait as long as they stay open. Pingora's own
    /// default. Meant for tests.
    #[arg(long, hide = true, default_value_t = 60)]
    pub client_read_timeout: u64,

    /// How long a connection to an origin may wait unused for its next
    /// request, in seconds, before it is closed. Meant for tests.
    #[arg(long, hide = true, default_value_t = 60)]
    pub upstream_idle_timeout: u64,

    /// Pingora's own options: `-c` reads a configuration file, `-u` takes
    /// over the listening socket of a running instance, `-d` daemonizes.
    #[command(flatten)]
    pub server: Opt,
}

impl RunArgs {
    /// The TCP listener's address, if there is one.
    pub fn tcp_listen(&self) -> Option<SocketAddr> {
        match (self.listen, &self.socket) {
            (Some(listen), _) => Some(listen),
            (None, Some(_)) => None,
            (None, None) => Some(DEFAULT_LISTEN.parse().expect("a valid address")),
        }
    }
}

fn project_dirs() -> Option<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", "local-proxy")
}

fn default_cache_dir() -> PathBuf {
    project_dirs()
        .map(|d| d.cache_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("local-proxy-cache"))
}

fn default_ca_dir() -> PathBuf {
    project_dirs()
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("local-proxy-ca"))
}

/// Parse a byte size such as `512M` or `10G`.
pub fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (digits, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, ""),
    };
    let n: usize = digits.parse().map_err(|_| format!("invalid size `{s}`"))?;
    let shift = match unit
        .trim()
        .to_ascii_uppercase()
        .trim_end_matches(['B', 'I'])
    {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("invalid size unit in `{s}`")),
    };
    n.checked_mul(1usize << shift)
        .ok_or_else(|| format!("size `{s}` is too large"))
}

fn parse_resolve(s: &str) -> Result<(String, IpAddr), String> {
    let (host, ip) = s
        .split_once('=')
        .ok_or_else(|| format!("`{s}` is not HOST=IP"))?;
    let ip = ip
        .parse()
        .map_err(|_| format!("invalid address in `{s}`"))?;
    Ok((host.to_ascii_lowercase(), ip))
}

/// Which CONNECT tunnels are intercepted.
#[derive(Clone, Debug)]
pub struct TunnelPolicy {
    pub intercept: bool,
    /// Empty: every port.
    pub ports: Vec<u16>,
    pub bypass: Vec<String>,
}

impl TunnelPolicy {
    pub fn should_intercept(&self, host: &str, port: u16) -> bool {
        self.intercept
            && (self.ports.is_empty() || self.ports.contains(&port))
            && !self.bypassed(host)
    }

    fn bypassed(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.bypass.iter().any(|pattern| {
            let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
            match pattern.strip_prefix("*.") {
                Some(domain) => {
                    host == domain
                        || host
                            .strip_suffix(domain)
                            .is_some_and(|rest| rest.ends_with('.'))
                }
                None => host == pattern,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_args(args: &[&str]) -> RunArgs {
        let cli = Cli::try_parse_from(std::iter::once("local-proxy").chain(args.iter().copied()))
            .unwrap();
        cli.run
    }

    #[test]
    fn listeners() {
        let default = DEFAULT_LISTEN.parse().ok();
        assert_eq!(run_args(&[]).tcp_listen(), default);
        assert_eq!(run_args(&["--socket", "/run/p.sock"]).tcp_listen(), None);
        let both = run_args(&["--socket", "/run/p.sock", "--listen", "127.0.0.1:3130"]);
        assert_eq!(both.tcp_listen(), "127.0.0.1:3130".parse().ok());
        assert_eq!(
            run_args(&["--listen", "[::1]:3128"]).tcp_listen(),
            "[::1]:3128".parse().ok()
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("123"), Ok(123));
        assert_eq!(parse_size("4K"), Ok(4096));
        assert_eq!(parse_size("512M"), Ok(512 << 20));
        assert_eq!(parse_size("10G"), Ok(10 << 30));
        assert_eq!(parse_size("2GiB"), Ok(2 << 30));
        assert!(parse_size("ten").is_err());
        assert!(parse_size("1X").is_err());
    }

    #[test]
    fn bypass_patterns() {
        let policy = TunnelPolicy {
            intercept: true,
            ports: vec![443],
            bypass: vec!["*.bank.example".into(), "pinned.example".into()],
        };
        assert!(!policy.should_intercept("bank.example", 443));
        assert!(!policy.should_intercept("www.Bank.example", 443));
        assert!(policy.should_intercept("notbank.example", 443));
        assert!(!policy.should_intercept("pinned.example", 443));
        assert!(policy.should_intercept("sub.pinned.example", 443));
        assert!(!policy.should_intercept("other.example", 8443));
        let any_port = TunnelPolicy {
            ports: vec![],
            ..policy.clone()
        };
        assert!(any_port.should_intercept("other.example", 8443));
        assert!(!any_port.should_intercept("bank.example", 8443));
        let off = TunnelPolicy {
            intercept: false,
            ..policy
        };
        assert!(!off.should_intercept("other.example", 443));
    }
}
