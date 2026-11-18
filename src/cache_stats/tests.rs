//! The scan of records that durable-cache itself wrote.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use durable_cache::{FsCache, FsCacheConfig};
use pingora::cache::storage::{MissFinishType, Storage};
use pingora::cache::trace::Span;
use pingora::cache::{CacheKey, CacheMeta};
use pingora::http::ResponseHeader;

use super::record::NAME_LEN;
use super::*;

const HEADROOM: u32 = 512;

/// A cache under `root`. The tests' directories may be on a tmpfs, which
/// cannot serve hits from the page cache; these tests only store and
/// revalidate.
fn cache(root: &Path) -> &'static FsCache {
    let config = FsCacheConfig::new(root, Some(HEADROOM)).with_page_cache_reads(false);
    let cache = FsCache::new(config).unwrap();
    Box::leak(Box::new(cache))
}

/// When the tests' objects were stored, in the past: a revalidation
/// must name it, and its own time comes later.
fn created() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_789)
}

/// The stored metadata, with one more header of `extra` characters.
fn meta(extra: usize) -> CacheMeta {
    let mut header = ResponseHeader::build(200, None).unwrap();
    header.append_header("etag", "\"v1\"").unwrap();
    if extra > 0 {
        header.append_header("x-filler", noise(extra)).unwrap();
    }
    CacheMeta::new(
        created() + Duration::from_secs(3600),
        created(),
        0,
        0,
        header,
    )
}

/// What a revalidation stores: the same `created`, a later `updated`.
fn revalidated(extra: usize) -> CacheMeta {
    let mut meta = meta(extra);
    meta.update_freshness(created() + Duration::from_secs(7200), 0, 0);
    meta
}

/// Store an object; the size the eviction manager is told.
async fn store(cache: &'static FsCache, key: &CacheKey, body: usize) -> u64 {
    let trace = Span::inactive().handle();
    let mut miss = cache.get_miss_handler(key, &meta(0), &trace).await.unwrap();
    miss.write_body(Bytes::from(vec![b'x'; body]), true)
        .await
        .unwrap();
    match miss.finish().await.unwrap() {
        MissFinishType::Created(size) => size as u64,
        _ => panic!("a new object is created"),
    }
}

async fn update(cache: &'static FsCache, key: &CacheKey, meta: CacheMeta) {
    let trace = Span::inactive().handle();
    let _ = cache.update_meta(key, &meta, &trace).await;
}

/// Characters that do not compress much: pingora compresses the
/// headers it stores.
fn noise(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            char::from(ALPHABET[(state % 64) as usize])
        })
        .collect()
}

fn objects(histogram: &SizeHistogram) -> Vec<(usize, u64)> {
    (0..SIZE_BUCKETS)
        .filter(|&b| histogram.buckets[b].objects > 0)
        .map(|b| (b, histogram.buckets[b].objects))
        .collect()
}

#[tokio::test]
async fn sizes_of_what_durable_cache_stored() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path());
    let small = store(cache, &CacheKey::new("/small", ""), 2000).await;
    let big = store(cache, &CacheKey::new("/big", ""), 100 << 10).await;

    let scan = scan(dir.path(), HEADROOM);
    assert_eq!(scan.unreadable, 0);
    // The apparent size is the size the eviction manager counts.
    assert_eq!(
        scan.apparent.total,
        Bucket {
            objects: 2,
            bytes: small + big
        }
    );
    // 2000 bytes and 100 KiB, each with its key, headers and headroom.
    assert_eq!(objects(&scan.apparent), [(3, 1), (8, 1)]);
    assert!(small > 2000 + u64::from(HEADROOM));
    assert_eq!(scan.real.total.objects, 2);
    assert_eq!(scan.real.total.bytes % 512, 0);
    // Each object's real size, in the bucket of its apparent size.
    assert_eq!(
        scan.real_by_apparent.iter().sum::<u64>(),
        scan.real.total.bytes
    );
    let small_real = scan.real_by_apparent[3];
    assert!(
        small_real > 0 && small_real.is_multiple_of(512),
        "{small_real}"
    );
    assert_eq!(scan.real.total.bytes - small_real, scan.real_by_apparent[8]);
    assert_eq!(scan.never_revalidated, 2);
    assert_eq!(scan.revalidated(), 0);
    assert_eq!(scan.withdrawn(), 0);
}

#[tokio::test]
async fn headroom_changed_by_revalidations() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path());
    let (same, grown, outgrown, untouched) = (
        CacheKey::new("/same", ""),
        CacheKey::new("/grown", ""),
        CacheKey::new("/outgrown", ""),
        CacheKey::new("/untouched", ""),
    );
    for key in [&same, &grown, &outgrown, &untouched] {
        store(cache, key, 100).await;
    }
    update(cache, &same, revalidated(0)).await;
    // A header of 200 characters, about 150 bytes once compressed.
    update(cache, &grown, revalidated(200)).await;
    // Far more than the headroom: the record is withdrawn.
    update(cache, &outgrown, revalidated(4000)).await;

    let scan = scan(dir.path(), HEADROOM);
    assert_eq!(scan.unreadable, 0);
    assert_eq!(scan.apparent.total.objects, 3);
    assert_eq!(scan.never_revalidated, 1);
    assert_eq!(scan.revalidated(), 2);
    assert_eq!(scan.withdrawn(), 1);
    let rows: Vec<(usize, u64)> = (0..HEADROOM_BUCKETS)
        .filter(|&b| scan.headroom_changes[b] > 0)
        .map(|b| (b, scan.headroom_changes[b]))
        .collect();
    // Withdrawn; used some; and about unchanged, as the new times may
    // take a byte or two more or less than the old ones.
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0], (WITHDRAWN, 1));
    assert!(matches!(rows[1], (1..=4, 1)), "{rows:?}");
    assert!(matches!(rows[2], (5..=7, 1)), "{rows:?}");
    assert!(
        (64..=u64::from(HEADROOM)).contains(&scan.most_used),
        "{}",
        scan.most_used
    );
}

#[tokio::test]
async fn only_records_are_counted() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path());
    store(cache, &CacheKey::new("/object", ""), 100).await;
    let shard = dir.path().join("ab").join("cd");
    fs::create_dir_all(&shard).unwrap();
    let name = "abcd".to_string() + &"0".repeat(NAME_LEN - 4);
    // Named like a record, but not one: unreadable.
    fs::write(shard.join(&name), b"not a record").unwrap();
    // Not named like a record: ignored.
    fs::write(shard.join(format!("{name}.1.2.tmp")), b"").unwrap();
    fs::write(dir.path().join("notes.txt"), b"").unwrap();
    fs::create_dir_all(dir.path().join("zz").join("cd")).unwrap();
    fs::write(dir.path().join("zz").join("cd").join(&name), b"").unwrap();

    let scan = scan(dir.path(), HEADROOM);
    assert_eq!(scan.apparent.total.objects, 1);
    assert_eq!(scan.unreadable, 1);
}

#[tokio::test]
async fn the_scanner_reuses_a_recent_scan() {
    let dir = tempfile::tempdir().unwrap();
    let cache = cache(dir.path());
    let scanner = Scanner::new(dir.path().to_path_buf(), HEADROOM);
    let first = scanner.latest().await.unwrap();
    assert_eq!(first.apparent.total.objects, 0);
    store(cache, &CacheKey::new("/object", ""), 100).await;
    let again = scanner.latest().await.unwrap();
    assert!(Arc::ptr_eq(&first, &again));
}
