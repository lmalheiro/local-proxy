//! The status page: the proxy's settings and counters, then the histograms
//! of the cache's contents.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;

use bytes::Bytes;

use super::{Info, escape, histograms, human_size, proxy_address};
use crate::cache_policy::CacheMode;
use crate::proxy::Stats;

/// The page's colors are tokens, with their own steps in dark mode.
const STYLE: &str = include_str!("status.css");

pub(super) async fn page(info: &Info, stats: &Stats) -> Bytes {
    let mode = match info.mode {
        CacheMode::Shared => "shared (private and logged-in responses are not stored)",
        CacheMode::Private => "private (logged-in responses are stored; one person only)",
    };
    let https = if info.intercept {
        "intercepted and cached (the browser must trust the CA below)"
    } else {
        "passed through, not cached (--no-intercept)"
    };
    let ads = if info.no_ads {
        format!(
            "removed, from {} responses so far",
            stats.ads_removed.load(Ordering::Relaxed)
        )
    } else {
        "shown (--no-ads removes them)".to_string()
    };
    let mut addresses = Vec::new();
    if let Some(address) = proxy_address(info) {
        addresses.push(format!("<code>{address}</code> (HTTP proxy)"));
    }
    if let Some(socket) = &info.socket {
        addresses.push(format!(
            "<code>{}</code> (SOCKS5 proxy on a Unix socket)",
            escape(&socket.display().to_string())
        ));
    }
    let eviction = info.eviction;
    let stored_size = eviction.total_size();
    let used = if info.cache_size == 0 {
        0.0
    } else {
        stored_size as f64 * 100.0 / info.cache_size as f64
    };
    let mut page = String::new();
    let _ = write!(
        page,
        "<!doctype html><meta charset=utf-8><title>local-proxy</title>\
         <style>{STYLE}</style>\
         <h1>local-proxy</h1><table>\
         <tr><td>Proxy address<td>{proxy}\
         <tr><td>Cache directory<td><code>{dir}</code>\
         <tr><td>Cache size<td>{size}\
         <tr><td>Stored objects<td>{stored_items}\
         <tr><td>Stored size<td>{stored_size} ({used:.1} % of the cache size)\
         <tr><td>Evicted objects<td>{evicted_items} (since the proxy started)\
         <tr><td>Evicted size<td>{evicted_size}\
         <tr><td>Cache mode<td>{mode}\
         <tr><td>HTTPS<td>{https}\
         <tr><td>YouTube ads<td>{ads}\
         <tr><td>Requests<td>{requests}\
         <tr><td>Hits<td>{hits}\
         <tr><td>Revalidated<td>{revalidated}\
         <tr><td>Misses<td>{misses}\
         </table>\
         <p><a href=\"/ca.crt\">Download the CA certificate</a> and import it into the browser \
         as a trusted authority for websites.{pac}</p>",
        proxy = addresses.join("<br>"),
        pac = if info.listen.is_some() {
            " <a href=\"/proxy.pac\">PAC file</a>."
        } else {
            ""
        },
        dir = escape(&info.cache_dir.display().to_string()),
        size = human_size(info.cache_size),
        stored_items = eviction.total_items(),
        stored_size = human_size(stored_size),
        evicted_items = eviction.evicted_items(),
        evicted_size = human_size(eviction.evicted_size()),
        requests = stats.requests.load(Ordering::Relaxed),
        hits = stats.hits.load(Ordering::Relaxed),
        revalidated = stats.revalidated.load(Ordering::Relaxed),
        misses = stats.misses.load(Ordering::Relaxed),
    );
    let scan = info.scanner.latest().await;
    histograms::cache_contents(&mut page, scan.as_deref(), info.scanner.is_running());
    page.into()
}
