//! The proxy's own pages, for requests addressed to the proxy itself
//! (`http://local-proxy/`, or its listening address): a status page, the CA
//! certificate to import, and a PAC file (PLAN.md §5.9).

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::Method;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use pingora::Result;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;

use crate::cache_policy::{CacheMode, forbid_browser_caching};
use crate::proxy::Stats;

pub struct Info {
    pub ca_pem: Bytes,
    pub cache_dir: PathBuf,
    pub cache_size: usize,
    pub mode: CacheMode,
    pub intercept: bool,
    pub listen: SocketAddr,
}

pub async fn serve(session: &mut Session, info: &Info, stats: &Stats) -> Result<()> {
    let (status, content_type, body) = match session.req_header().uri.path() {
        "/" => (200, "text/html; charset=utf-8", status_page(info, stats)),
        "/ca.crt" => (200, "application/x-x509-ca-cert", info.ca_pem.clone()),
        "/proxy.pac" => (200, "application/x-ns-proxy-autoconfig", pac(info)),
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

fn proxy_address(info: &Info) -> SocketAddr {
    let mut addr = info.listen;
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    addr
}

fn pac(info: &Info) -> Bytes {
    format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\") return \"DIRECT\";\n\
         \x20 return \"PROXY {}\";\n\
         }}\n",
        proxy_address(info)
    )
    .into()
}

fn status_page(info: &Info, stats: &Stats) -> Bytes {
    let mode = match info.mode {
        CacheMode::Shared => "shared (private and logged-in responses are not stored)",
        CacheMode::Private => "private (logged-in responses are stored; one person only)",
    };
    let https = if info.intercept {
        "intercepted and cached (the browser must trust the CA below)"
    } else {
        "passed through, not cached (--no-intercept)"
    };
    let mut page = String::new();
    let _ = write!(
        page,
        "<!doctype html><meta charset=utf-8><title>local-proxy</title>\
         <style>body{{font:15px/1.5 system-ui,sans-serif;max-width:40em;margin:2em auto;padding:0 1em}}\
         td{{padding:.2em 1em .2em 0}}</style>\
         <h1>local-proxy</h1><table>\
         <tr><td>Proxy address<td><code>{proxy}</code>\
         <tr><td>Cache directory<td><code>{dir}</code>\
         <tr><td>Cache size<td>{size}\
         <tr><td>Cache mode<td>{mode}\
         <tr><td>HTTPS<td>{https}\
         <tr><td>Requests<td>{requests}\
         <tr><td>Hits<td>{hits}\
         <tr><td>Revalidated<td>{revalidated}\
         <tr><td>Misses<td>{misses}\
         </table>\
         <p><a href=\"/ca.crt\">Download the CA certificate</a> and import it into the browser \
         as a trusted authority for websites. <a href=\"/proxy.pac\">PAC file</a>.</p>",
        proxy = proxy_address(info),
        dir = escape(&info.cache_dir.display().to_string()),
        size = human_size(info.cache_size),
        requests = stats.requests.load(Ordering::Relaxed),
        hits = stats.hits.load(Ordering::Relaxed),
        revalidated = stats.revalidated.load(Ordering::Relaxed),
        misses = stats.misses.load(Ordering::Relaxed),
    );
    page.into()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}
