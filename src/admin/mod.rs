//! The proxy's own pages, for requests addressed to the proxy itself
//! (`http://local-proxy/`, or its listening address): a status page, the CA
//! certificate to import, and a PAC file (PLAN.md §5.9).

mod histograms;
mod status;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http::Method;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use pingora::Result;
use pingora::cache::eviction::EvictionManager;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;

use crate::cache_policy::{CacheMode, forbid_browser_caching};
use crate::cache_stats::Scanner;
use crate::proxy::Stats;

pub struct Info {
    pub ca_pem: Bytes,
    pub cache_dir: PathBuf,
    pub cache_size: usize,
    /// The cache's eviction manager: what is stored, and what was evicted.
    /// Its view of what is stored is rebuilt from disk at startup.
    pub eviction: &'static dyn EvictionManager,
    /// Scans the cache directory for the histograms of the status page.
    pub scanner: Arc<Scanner>,
    pub mode: CacheMode,
    pub intercept: bool,
    /// YouTube's ads are removed (`--no-ads`).
    pub no_ads: bool,
    /// The TCP listener's address, if there is one.
    pub listen: Option<SocketAddr>,
    /// The Unix socket browsers can use as a SOCKS5 proxy, if there is one.
    pub socket: Option<PathBuf>,
}

pub async fn serve(session: &mut Session, info: &Info, stats: &Stats) -> Result<()> {
    let (status, content_type, body) = match session.req_header().uri.path() {
        "/" => (
            200,
            "text/html; charset=utf-8",
            status::page(info, stats).await,
        ),
        "/ca.crt" => (200, "application/x-x509-ca-cert", info.ca_pem.clone()),
        "/proxy.pac" => match pac(info) {
            Some(pac) => (200, "application/x-ns-proxy-autoconfig", pac),
            // A PAC file cannot name a Unix socket.
            None => (
                404,
                "text/plain; charset=utf-8",
                Bytes::from_static(b"no PAC file: this proxy only listens on a Unix socket\n"),
            ),
        },
        _ => (
            404,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"not found\n"),
        ),
    };
    let head_only = session.req_header().method == Method::HEAD;
    let mut resp = ResponseHeader::build(status, Some(4))?;
    resp.insert_header(CONTENT_TYPE, content_type)?;
    resp.insert_header(CONTENT_LENGTH, body.len())?;
    forbid_browser_caching(&mut resp)?;
    session
        .write_response_header(Box::new(resp), head_only)
        .await?;
    if !head_only {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

/// The TCP address browsers use, if there is one.
fn proxy_address(info: &Info) -> Option<SocketAddr> {
    let mut addr = info.listen?;
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    Some(addr)
}

fn pac(info: &Info) -> Option<Bytes> {
    let address = proxy_address(info)?;
    let pac = format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\") return \"DIRECT\";\n\
         \x20 return \"PROXY {}\";\n\
         }}\n",
        address
    );
    Some(pac.into())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::human_size;

    #[test]
    fn sizes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(10 << 30), "10.0 GiB");
    }
}
