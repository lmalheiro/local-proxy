//! The proxy's own pages, for requests addressed to the proxy itself
//! (`http://local-proxy/`, or its listening address): a status page, the CA
//! certificate to import, and a PAC file (PLAN.md §5.9).

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::Method;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use pingora::Result;
use pingora::cache::eviction::EvictionManager;
use pingora::http::ResponseHeader;
use pingora::proxy::Session;

use crate::cache_policy::{CacheMode, forbid_browser_caching};
use crate::cache_stats::{self, Bucket, HEADROOM_BUCKETS, SIZE_BUCKETS, Scan, Scanner};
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
            status_page(info, stats).await,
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

async fn status_page(info: &Info, stats: &Stats) -> Bytes {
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
    cache_contents(&mut page, scan.as_deref(), info.scanner.is_running());
    page.into()
}

/// The page's colors are tokens, with their own steps in dark mode. Bars
/// are thin, square at the baseline and rounded at the end; a row lights
/// up under the pointer, and its title gives the figures again.
const STYLE: &str = "\
:root{color-scheme:light;--surface:#fcfcfb;--ink:#0b0b0b;--ink-2:#52514e;--muted:#898781;\
--axis:#c3c2b7;--hover:rgba(11,11,11,.05);--bar:#2a78d6;--used:#e34948;--freed:#2a78d6;--same:#898781}\
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface:#1a1a19;--ink:#f0efec;\
--ink-2:#c3c2b7;--axis:#383835;--hover:rgba(255,255,255,.06);--bar:#3987e5;--used:#e66767;--freed:#3987e5}}\
body{background:var(--surface);color:var(--ink);font:15px/1.5 system-ui,sans-serif;\
max-width:40em;margin:2em auto;padding:0 1em}\
td{padding:.2em 1em .2em 0}td:first-child{white-space:nowrap}\
h2{font-size:1.15em;margin:1.8em 0 .3em}h3{font-size:1em;margin:1.4em 0 .2em}\
.note{color:var(--ink-2)}\
.hist{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}\
.hist th{font-weight:normal;color:var(--muted);text-align:left;padding:.1em .75em .1em 0}\
.hist td{padding:.1em .75em .1em 0}\
.hist .n{text-align:right;white-space:nowrap}\
.hist .l{white-space:nowrap;color:var(--ink-2)}\
.hist td.b{width:60%;border-left:1px solid var(--axis);padding:3px 0}\
.hist i{display:block;height:12px;min-width:2px;border-radius:0 4px 4px 0;background:var(--bar)}\
.hist .used i{background:var(--used)}.hist .freed i{background:var(--freed)}\
.hist .same i{background:var(--same)}\
.hist tr:hover td{background:var(--hover)}\
.hist .sum th,.hist .sum td{border-top:1px solid var(--axis);color:var(--ink)}";

/// One row of a histogram.
struct Row {
    label: String,
    objects: u64,
    /// The objects' total size, for a histogram of sizes.
    bytes: Option<u64>,
    /// The bar's color, for a histogram whose rows differ in kind.
    class: &'static str,
}

/// The histograms drawn from a scan of the cache directory.
fn cache_contents(page: &mut String, scan: Option<&Scan>, running: bool) {
    page.push_str("<h2>Object sizes</h2>");
    let Some(scan) = scan else {
        page.push_str(
            "<p class=note>Scanning the cache directory; reload the page in a moment.</p>",
        );
        return;
    };
    let age = scan.finished.elapsed().as_secs();
    let _ = write!(
        page,
        "<p class=note>From a scan of the cache directory {}, which took {} ms.",
        if age == 0 {
            "just now".to_string()
        } else {
            format!("{age} s ago")
        },
        scan.took.as_millis(),
    );
    if running {
        page.push_str(" A new scan is under way.");
    }
    if scan.unreadable > 0 {
        let _ = write!(
            page,
            " {} files named like objects could not be read: damaged, \
             or caught in the middle of an update.",
            scan.unreadable
        );
    }
    page.push_str("</p>");
    let objects = scan.apparent.total.objects;
    if objects == 0 {
        page.push_str("<p>No objects are stored.</p>");
        return;
    }

    // Both histograms on the same rows and the same scale, so that they
    // compare bar for bar.
    let used = |b: usize| scan.apparent.buckets[b].objects + scan.real.buckets[b].objects > 0;
    let first = (0..SIZE_BUCKETS).find(|&b| used(b)).unwrap_or(0);
    let last = (0..SIZE_BUCKETS).rfind(|&b| used(b)).unwrap_or(0);
    let scale = (first..=last)
        .flat_map(|b| [scan.apparent.buckets[b], scan.real.buckets[b]])
        .map(|bucket| bucket.objects)
        .max()
        .unwrap_or(1);
    let rows = |buckets: &[Bucket; SIZE_BUCKETS]| -> Vec<Row> {
        (first..=last)
            .map(|b| Row {
                label: size_label(b),
                objects: buckets[b].objects,
                bytes: Some(buckets[b].bytes),
                class: "",
            })
            .collect()
    };
    page.push_str(
        "<section id=apparent-sizes><h3>Apparent size</h3>\
         <p>Each object's file length: its body, plus its key, headers and headroom. \
         The cache size limit counts this.</p>",
    );
    histogram(
        page,
        "Size",
        &rows(&scan.apparent.buckets),
        scale,
        Some(scan.apparent.total),
    );
    page.push_str(
        "</section><section id=real-sizes><h3>Real size</h3>\
         <p>The disk space each file takes, in whole blocks, as <code>du</code> counts it.</p>",
    );
    histogram(
        page,
        "Size",
        &rows(&scan.real.buckets),
        scale,
        Some(scan.real.total),
    );
    let (apparent, real) = (scan.apparent.total.bytes, scan.real.total.bytes);
    if apparent > 0 {
        let change = (real as f64 / apparent as f64 - 1.0) * 100.0;
        let _ = write!(
            page,
            "<p>The files take {} on disk for {} of data: {:.1} % {}.</p>",
            human_size(real as usize),
            human_size(apparent as usize),
            change.abs(),
            if change < 0.0 { "less" } else { "more" },
        );
    }
    page.push_str("</section>");

    let headroom = scan.headroom;
    let _ = write!(
        page,
        "<section id=headroom><h2>Revalidation headroom</h2>\
         <p>Each object keeps {headroom} B of headroom after its headers, so that a \
         revalidation can rewrite them in place; headers that outgrow it withdraw the \
         object, which is then fetched again. ",
    );
    let changed = scan.revalidated() + scan.withdrawn();
    if changed == 0 {
        let _ = write!(
            page,
            "None of the {objects} objects has been revalidated yet.</p></section>"
        );
        return;
    }
    let _ = write!(
        page,
        "This is how revalidations changed it, for the {} objects revalidated at least \
         once ({} never were).",
        scan.revalidated(),
        scan.never_revalidated,
    );
    if scan.withdrawn() > 0 {
        let _ = write!(
            page,
            " The first row counts the {} withdrawn records not fetched again yet.",
            scan.withdrawn()
        );
    }
    page.push_str("</p>");
    let rows: Vec<Row> = (0..HEADROOM_BUCKETS)
        .map(|b| Row {
            label: headroom_label(b, headroom),
            objects: scan.headroom_changes[b],
            bytes: None,
            class: match b {
                cache_stats::UNCHANGED => "same",
                b if b < cache_stats::UNCHANGED => "used",
                _ => "freed",
            },
        })
        .collect();
    let scale = scan.headroom_changes.iter().copied().max().unwrap_or(1);
    histogram(page, "Change", &rows, scale, None);
    if scan.most_used > 0 {
        let _ = write!(
            page,
            "<p>The most headroom a stored object has used: {} of {headroom} B.</p>",
            scan.most_used
        );
    }
    page.push_str("</section>");
}

/// A histogram as a table: each row its label, its bar, and its figures.
fn histogram(page: &mut String, head: &str, rows: &[Row], scale: u64, total: Option<Bucket>) {
    let sizes = rows.iter().any(|row| row.bytes.is_some());
    let all: u64 = rows.iter().map(|row| row.objects).sum();
    let _ = write!(
        page,
        "<table class=hist><tr><th>{head}<th><th class=n>Objects{}",
        if sizes { "<th class=n>Total" } else { "" }
    );
    for row in rows {
        let share = if all == 0 {
            0.0
        } else {
            row.objects as f64 * 100.0 / all as f64
        };
        let bytes = row.bytes.map(|b| human_size(b as usize));
        let _ = write!(
            page,
            "<tr class=\"{class}\" title=\"{objects} objects ({share:.1} %){of}\">\
             <td class=l>{label}<td class=b>",
            class = row.class,
            objects = row.objects,
            of = bytes.as_ref().map(|b| format!(", {b}")).unwrap_or_default(),
            label = row.label,
        );
        if row.objects > 0 {
            let width = row.objects as f64 * 100.0 / scale.max(1) as f64;
            let _ = write!(page, "<i style=\"width:{width:.1}%\"></i>");
        }
        let _ = write!(page, "<td class=n>{}", row.objects);
        if let Some(bytes) = bytes {
            let _ = write!(page, "<td class=n>{bytes}");
        }
    }
    if let Some(total) = total {
        let _ = write!(
            page,
            "<tr class=sum><th>All<td><td class=n>{}<td class=n>{}",
            total.objects,
            human_size(total.bytes as usize)
        );
    }
    page.push_str("</table>");
}

fn size_label(bucket: usize) -> String {
    match cache_stats::size_bound(bucket) {
        Some(bound) => format!("≤ {}", exact_size(bound)),
        None => format!(
            "> {}",
            exact_size(cache_stats::size_bound(bucket - 1).unwrap_or(0))
        ),
    }
}

fn headroom_label(bucket: usize, headroom: u32) -> String {
    match bucket {
        0 => "outgrown: withdrawn".to_string(),
        1 => format!("used 257–{headroom} B"),
        2 => "used 129–256 B".to_string(),
        3 => "used 65–128 B".to_string(),
        4 => "used 17–64 B".to_string(),
        5 => "used 1–16 B".to_string(),
        6 => "unchanged".to_string(),
        7 => "freed 1–16 B".to_string(),
        8 => "freed 17–64 B".to_string(),
        _ => "freed over 64 B".to_string(),
    }
}

/// A size that is a power of two, in the largest unit that keeps it whole.
fn exact_size(mut bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut unit = 0;
    while bytes >= 1024 && bytes.is_multiple_of(1024) && unit < UNITS.len() - 1 {
        bytes /= 1024;
        unit += 1;
    }
    format!("{bytes} {}", UNITS[unit])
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
    use super::{exact_size, human_size, size_label};

    #[test]
    fn sizes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(10 << 30), "10.0 GiB");
        assert_eq!(exact_size(512), "512 B");
        assert_eq!(exact_size(64 << 20), "64 MiB");
        assert_eq!(size_label(0), "≤ 512 B");
        assert_eq!(size_label(3), "≤ 4 KiB");
        assert_eq!(size_label(18), "> 64 MiB");
    }
}
