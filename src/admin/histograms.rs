//! The status page's histograms of the cache's contents: object sizes, as
//! files and on disk, and the headroom revalidations used.

use std::fmt::Write as _;

use super::human_size;
use crate::cache_stats::{self, Bucket, HEADROOM_BUCKETS, SIZE_BUCKETS, Scan};

/// One row of a histogram.
struct Row {
    label: String,
    objects: u64,
    /// The objects' total size, for a histogram of sizes.
    bytes: Option<u64>,
    /// The bar's color, for a histogram whose rows differ in kind.
    class: &'static str,
    /// Its cell in the table's last column, if the table has one.
    extra: Option<String>,
}

/// The "All" row of a histogram of sizes.
struct Total {
    bucket: Bucket,
    /// Its cell in the table's last column, if the table has one.
    extra: Option<String>,
}

/// The histograms drawn from a scan of the cache directory.
pub(super) fn cache_contents(page: &mut String, scan: Option<&Scan>, running: bool) {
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
    let rows = |buckets: &[Bucket; SIZE_BUCKETS], extra: &dyn Fn(usize) -> String| -> Vec<Row> {
        (first..=last)
            .map(|b| Row {
                label: size_label(b),
                objects: buckets[b].objects,
                bytes: Some(buckets[b].bytes),
                class: "",
                extra: Some(extra(b)),
            })
            .collect()
    };
    let (apparent, real) = (&scan.apparent, &scan.real);
    page.push_str(
        "<section id=apparent-sizes><h3>Apparent size</h3>\
         <p>Each object's file length: its body, plus its key, headers and headroom. \
         The cache size limit counts this. <em>Extra</em>: how much more disk space \
         the objects of each row take than their length.</p>",
    );
    histogram(
        page,
        "Size",
        Some("Extra"),
        &rows(&apparent.buckets, &|b| {
            extra_space(apparent.buckets[b].bytes, scan.real_by_apparent[b])
        }),
        scale,
        Some(Total {
            bucket: apparent.total,
            extra: Some(extra_space(apparent.total.bytes, real.total.bytes)),
        }),
    );
    page.push_str(
        "</section><section id=real-sizes><h3>Real size</h3>\
         <p>The disk space each file takes, in whole blocks, as <code>du</code> counts it. \
         <em>Share</em>: each row's part of the disk space all objects take.</p>",
    );
    histogram(
        page,
        "Size",
        Some("Share"),
        &rows(&real.buckets, &|b| {
            share(real.buckets[b].bytes, real.total.bytes)
        }),
        scale,
        Some(Total {
            bucket: real.total,
            extra: Some(share(real.total.bytes, real.total.bytes)),
        }),
    );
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
            extra: None,
            class: match b {
                cache_stats::UNCHANGED => "same",
                b if b < cache_stats::UNCHANGED => "used",
                _ => "freed",
            },
        })
        .collect();
    let scale = scan.headroom_changes.iter().copied().max().unwrap_or(1);
    histogram(page, "Change", None, &rows, scale, None);
    if scan.most_used > 0 {
        let _ = write!(
            page,
            "<p>The most headroom a stored object has used: {} of {headroom} B.</p>",
            scan.most_used
        );
    }
    page.push_str("</section>");
}

/// A histogram as a table: each row its label, its bar, and its figures,
/// then a cell under `extra_head` if there is one.
fn histogram(
    page: &mut String,
    head: &str,
    extra_head: Option<&str>,
    rows: &[Row],
    scale: u64,
    total: Option<Total>,
) {
    let sizes = rows.iter().any(|row| row.bytes.is_some());
    let all: u64 = rows.iter().map(|row| row.objects).sum();
    let _ = write!(
        page,
        // The same widths in the tables of sizes, so their bars line up.
        "<table class=hist><tr><th class={}>{head}<th><th class=\"n k\">Objects{}",
        if sizes { "s" } else { "c" },
        if sizes { "<th class=\"n t\">Total" } else { "" }
    );
    if let Some(extra_head) = extra_head {
        let _ = write!(page, "<th class=\"n x\">{extra_head}");
    }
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
        if let Some(extra) = &row.extra {
            let _ = write!(page, "<td class=n>{extra}");
        }
    }
    if let Some(total) = total {
        let _ = write!(
            page,
            "<tr class=sum><th>All<td><td class=n>{}<td class=n>{}",
            total.bucket.objects,
            human_size(total.bucket.bytes as usize)
        );
        if let Some(extra) = total.extra {
            let _ = write!(page, "<td class=n>{extra}");
        }
    }
    page.push_str("</table>");
}

/// How much more disk space `real` bytes are than `apparent` bytes, or
/// less on a file system that compresses; a dash for an empty row.
fn extra_space(apparent: u64, real: u64) -> String {
    if apparent == 0 {
        return "–".to_string();
    }
    percent((real as f64 / apparent as f64 - 1.0) * 100.0, true)
}

/// `part` as a share of `whole`; a dash for an empty row.
fn share(part: u64, whole: u64) -> String {
    if part == 0 || whole == 0 {
        return "–".to_string();
    }
    percent(part as f64 * 100.0 / whole as f64, false)
}

/// A percentage, with one decimal below 10 and none above.
fn percent(value: f64, signed: bool) -> String {
    let decimals = if value.abs() < 9.95 { 1 } else { 0 };
    let text = if signed {
        format!("{value:+.decimals$} %")
    } else {
        format!("{value:.decimals$} %")
    };
    text.replace('-', "−")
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

#[cfg(test)]
mod tests {
    use super::{exact_size, extra_space, share, size_label};

    #[test]
    fn labels() {
        assert_eq!(exact_size(512), "512 B");
        assert_eq!(exact_size(64 << 20), "64 MiB");
        assert_eq!(size_label(0), "≤ 512 B");
        assert_eq!(size_label(3), "≤ 4 KiB");
        assert_eq!(size_label(18), "> 64 MiB");
    }

    #[test]
    fn percentages() {
        // 1.1 KiB of files in one 4 KiB block each.
        assert_eq!(extra_space(1126, 4096), "+264 %");
        assert_eq!(extra_space(4000, 4096), "+2.4 %");
        assert_eq!(extra_space(4096, 4096), "+0.0 %");
        // A file system that compresses.
        assert_eq!(extra_space(8192, 4096), "−50 %");
        assert_eq!(extra_space(0, 0), "–");
        assert_eq!(share(1, 3), "33 %");
        assert_eq!(share(1, 200), "0.5 %");
        assert_eq!(share(5, 5), "100 %");
        assert_eq!(share(0, 5), "–");
    }
}
