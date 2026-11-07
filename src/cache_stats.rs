//! What the status page shows about the cache directory itself: how big
//! the stored objects are, as files and on disk, and how revalidations
//! changed their metadata headroom. The eviction manager knows how many
//! objects there are and their total size, but not how the sizes are
//! distributed, nor what the disk really holds.
//!
//! The numbers come from a scan of the directory, which reads each record's
//! fixed header and its metadata. That ties this module to durable-cache's
//! record format, revision 1 (its SDS-LAYOUT.OBJECTFILE-01). A record of any
//! other revision counts as unreadable. The tests write their records
//! through durable-cache itself, so a format change makes them fail.

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use pingora::cache::CacheMeta;
use tokio::sync::watch;

/// A scan is reused for this long, so that reloading the status page does
/// not walk the whole cache each time.
const MAX_AGE: Duration = Duration::from_secs(3);
/// How long the status page waits for a scan before it shows the previous
/// one, if any, and lets the new one finish in the background.
const WAIT: Duration = Duration::from_secs(3);

// The record format: a fixed 44-byte header, then the cache key, the
// metadata region (the internal segment, the header segment, then the free
// headroom), and the body. All integers are little-endian.
const HEADER_LEN: usize = 44;
const MAGIC: &[u8; 4] = b"PDCR";
const FORMAT_VERSION: u32 = 1;
/// The version of a record whose metadata outgrew its region in a
/// revalidation: readers take it for a miss, and the next request fetches
/// the object again and replaces the file.
const WITHDRAWN_VERSION: u32 = 0;
const VERSION_OFFSET: usize = 4;
const BODY_LEN_OFFSET: usize = 8;
const META_CAPACITY_OFFSET: usize = 16;
const KEY_LEN_OFFSET: usize = 20;
const INTERNAL_LEN_OFFSET: usize = 24;
const HEADER_LEN_OFFSET: usize = 28;
const META_CRC_OFFSET: usize = 32;
/// The header's checksum covers every field before it.
const HEADER_CRC_OFFSET: usize = 40;
/// More than any real key and metadata: a header claiming more is damaged.
const MAX_KEY_AND_META: u64 = 16 << 20;
/// A record's name: 32 hex digits, in `<root>/<name[0..2]>/<name[2..4]>/`.
const NAME_LEN: usize = 32;

/// Size buckets: up to 512 B, then up to each power of two to 64 MiB, then
/// more than that.
pub const SIZE_BUCKETS: usize = 19;
const SMALLEST_BOUND: u64 = 512;

/// The rows of the headroom histogram, from the most headroom used to the
/// most freed: withdrawn (outgrew it), used 257 to all of it, 129-256,
/// 65-128, 17-64 and 1-16, unchanged, then freed 1-16, 17-64 and more.
pub const HEADROOM_BUCKETS: usize = 10;
pub const UNCHANGED: usize = 6;
pub const WITHDRAWN: usize = 0;
const USED_EDGES: [u64; 4] = [16, 64, 128, 256];
const FREED_EDGES: [u64; 2] = [16, 64];

/// Objects counted in one bucket, and their total size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bucket {
    pub objects: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SizeHistogram {
    pub buckets: [Bucket; SIZE_BUCKETS],
    pub total: Bucket,
}

impl SizeHistogram {
    fn add(&mut self, size: u64) {
        for bucket in [&mut self.buckets[size_bucket(size)], &mut self.total] {
            bucket.objects += 1;
            bucket.bytes += size;
        }
    }
}

/// The bucket of a size: `size_bound(bucket)` is the largest size in it.
pub fn size_bucket(size: u64) -> usize {
    if size <= SMALLEST_BOUND {
        return 0;
    }
    let bucket = (size - 1).ilog2() + 1 - SMALLEST_BOUND.ilog2();
    (bucket as usize).min(SIZE_BUCKETS - 1)
}

/// The largest size in a bucket; `None` for the last one, which has no
/// bound.
pub fn size_bound(bucket: usize) -> Option<u64> {
    (bucket < SIZE_BUCKETS - 1).then(|| SMALLEST_BOUND << bucket)
}

/// The bucket of a headroom change: negative when the metadata grew into
/// the headroom, positive when it shrank and freed some.
pub fn headroom_bucket(change: i64) -> usize {
    let size = change.unsigned_abs();
    match change {
        0 => UNCHANGED,
        _ if change < 0 => UNCHANGED - 1 - USED_EDGES.iter().filter(|&&edge| size > edge).count(),
        _ => UNCHANGED + 1 + FREED_EDGES.iter().filter(|&&edge| size > edge).count(),
    }
}

/// What a scan of the cache directory found.
#[derive(Clone, Debug)]
pub struct Scan {
    /// When it finished, and how long it took.
    pub finished: Instant,
    pub took: Duration,
    /// Each object's file length: what the eviction manager counts against
    /// the cache size.
    pub apparent: SizeHistogram,
    /// The disk space each object's file takes, in whole blocks.
    pub real: SizeHistogram,
    /// The headroom every record started with.
    pub headroom: u32,
    /// How revalidations changed the headroom, for the objects revalidated
    /// at least once and the records withdrawn because their metadata
    /// outgrew it.
    pub headroom_changes: [u64; HEADROOM_BUCKETS],
    /// Objects never revalidated: their headroom is as it was stored.
    pub never_revalidated: u64,
    /// The most headroom an object still stored has used.
    pub most_used: u64,
    /// Files named like records that are not valid ones: damaged, of
    /// another format, or caught in the middle of an update.
    pub unreadable: u64,
}

impl Scan {
    pub fn revalidated(&self) -> u64 {
        self.headroom_changes.iter().sum::<u64>() - self.headroom_changes[WITHDRAWN]
    }

    pub fn withdrawn(&self) -> u64 {
        self.headroom_changes[WITHDRAWN]
    }
}

/// Scan the cache directory under `root`, whose records were written with
/// `headroom` bytes of metadata headroom.
pub fn scan(root: &Path, headroom: u32) -> Scan {
    let started = Instant::now();
    let mut scan = Scan {
        finished: started,
        took: Duration::ZERO,
        apparent: SizeHistogram::default(),
        real: SizeHistogram::default(),
        headroom,
        headroom_changes: [0; HEADROOM_BUCKETS],
        never_revalidated: 0,
        most_used: 0,
        unreadable: 0,
    };
    for first in shard_dirs(root) {
        for second in shard_dirs(&first) {
            let Ok(entries) = fs::read_dir(&second) else {
                continue;
            };
            for entry in entries.flatten() {
                // Temporaries and anything else are not records.
                if !is_hex(&entry.file_name(), NAME_LEN) {
                    continue;
                }
                match read_record(&entry.path()) {
                    Some(Record::Object(object)) => scan.add(object),
                    Some(Record::Withdrawn) => scan.headroom_changes[WITHDRAWN] += 1,
                    None => scan.unreadable += 1,
                }
            }
        }
    }
    scan.finished = Instant::now();
    scan.took = scan.finished - started;
    scan
}

impl Scan {
    fn add(&mut self, object: Object) {
        self.apparent.add(object.apparent);
        self.real.add(object.real);
        if !object.revalidated {
            self.never_revalidated += 1;
            return;
        }
        let change = i64::from(object.headroom_left) - i64::from(self.headroom);
        self.headroom_changes[headroom_bucket(change)] += 1;
        if change < 0 {
            self.most_used = self.most_used.max(change.unsigned_abs());
        }
    }
}

/// The subdirectories of `dir` named like shards: two hex digits.
fn shard_dirs(dir: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| is_hex(&entry.file_name(), 2))
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .map(|entry| entry.path())
}

fn is_hex(name: &std::ffi::OsStr, len: usize) -> bool {
    let name = name.as_encoded_bytes();
    name.len() == len && name.iter().all(u8::is_ascii_hexdigit)
}

enum Record {
    Object(Object),
    Withdrawn,
}

struct Object {
    apparent: u64,
    real: u64,
    revalidated: bool,
    headroom_left: u32,
}

/// Read a record's header and metadata, as durable-cache validates them; a
/// file that fails is `None`.
fn read_record(path: &Path) -> Option<Record> {
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    let mut header = [0u8; HEADER_LEN];
    file.read_exact_at(&mut header, 0).ok()?;
    let u32_at =
        |offset: usize| u32::from_le_bytes(header[offset..offset + 4].try_into().expect("4 bytes"));
    if &header[..MAGIC.len()] != MAGIC
        || crc32c::crc32c(&header[..HEADER_CRC_OFFSET]) != u32_at(HEADER_CRC_OFFSET)
    {
        return None;
    }
    match u32_at(VERSION_OFFSET) {
        FORMAT_VERSION => {}
        WITHDRAWN_VERSION => return Some(Record::Withdrawn),
        _ => return None,
    }
    let body_len = u64::from_le_bytes(
        header[BODY_LEN_OFFSET..BODY_LEN_OFFSET + 8]
            .try_into()
            .expect("8 bytes"),
    );
    let capacity = u32_at(META_CAPACITY_OFFSET);
    let key_len = u64::from(u32_at(KEY_LEN_OFFSET));
    let internal_len = u32_at(INTERNAL_LEN_OFFSET);
    let segments_len = internal_len.checked_add(u32_at(HEADER_LEN_OFFSET))?;
    let record_len = (HEADER_LEN as u64)
        .checked_add(key_len)?
        .checked_add(u64::from(capacity))?
        .checked_add(body_len)?;
    let key_and_meta = key_len + u64::from(segments_len);
    if segments_len > capacity || record_len != metadata.len() || key_and_meta > MAX_KEY_AND_META {
        return None;
    }

    // The key and both segments, which the metadata checksum covers.
    let mut region = vec![0u8; key_and_meta as usize];
    file.read_exact_at(&mut region, HEADER_LEN as u64).ok()?;
    if crc32c::crc32c(&region) != u32_at(META_CRC_OFFSET) {
        return None;
    }
    let (internal, headers) = region[key_len as usize..].split_at(internal_len as usize);
    let meta = CacheMeta::deserialize(internal, headers).ok()?;
    Some(Record::Object(Object {
        apparent: metadata.len(),
        real: metadata.blocks() * 512,
        // A revalidation keeps `created` and moves `updated` to its own time.
        revalidated: meta.updated() > meta.created(),
        headroom_left: capacity - segments_len,
    }))
}

/// Runs scans for the status page: at most one at a time, and reusing the
/// last one while it is recent.
pub struct Scanner {
    root: PathBuf,
    headroom: u32,
    latest: watch::Sender<Option<Arc<Scan>>>,
    running: AtomicBool,
}

impl Scanner {
    pub fn new(root: PathBuf, headroom: u32) -> Arc<Self> {
        Arc::new(Scanner {
            root,
            headroom,
            latest: watch::Sender::new(None),
            running: AtomicBool::new(false),
        })
    }

    /// A recent scan, waiting a moment for a new one if the last is old.
    /// While a long scan runs this is the previous one, or `None` at first.
    pub async fn latest(self: &Arc<Self>) -> Option<Arc<Scan>> {
        let mut updates = self.latest.subscribe();
        let recent = updates
            .borrow()
            .as_ref()
            .is_some_and(|scan| scan.finished.elapsed() < MAX_AGE);
        if !recent {
            self.start();
            let _ = tokio::time::timeout(WAIT, updates.changed()).await;
        }
        updates.borrow().clone()
    }

    /// A scan is under way.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    fn start(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let scanner = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            // Lets the next scan start even if this one panics.
            struct Done<'a>(&'a AtomicBool);
            impl Drop for Done<'_> {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            let _done = Done(&scanner.running);
            let scan = scan(&scanner.root, scanner.headroom);
            scanner.latest.send_replace(Some(Arc::new(scan)));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bytes::Bytes;
    use durable_cache::{FsCache, FsCacheConfig};
    use pingora::cache::CacheKey;
    use pingora::cache::storage::{MissFinishType, Storage};
    use pingora::cache::trace::Span;
    use pingora::http::ResponseHeader;
    use std::time::SystemTime;

    const HEADROOM: u32 = 512;

    fn cache(root: &Path) -> &'static FsCache {
        let cache = FsCache::new(FsCacheConfig::new(root, Some(HEADROOM))).unwrap();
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

    #[test]
    fn buckets() {
        assert_eq!(size_bucket(0), 0);
        assert_eq!(size_bucket(512), 0);
        assert_eq!(size_bucket(513), 1);
        assert_eq!(size_bucket(4096), 3);
        assert_eq!(size_bucket(4097), 4);
        assert_eq!(size_bucket(64 << 20), 17);
        assert_eq!(size_bucket((64 << 20) + 1), 18);
        assert_eq!(size_bucket(u64::MAX), 18);
        assert_eq!(size_bound(3), Some(4096));
        assert_eq!(size_bound(17), Some(64 << 20));
        assert_eq!(size_bound(18), None);

        let rows: Vec<usize> = [-600, -257, -256, -129, -128, -65, -64, -17, -16, -1]
            .into_iter()
            .map(headroom_bucket)
            .collect();
        assert_eq!(rows, [1, 1, 2, 2, 3, 3, 4, 4, 5, 5]);
        let rows: Vec<usize> = [0, 1, 16, 17, 64, 65, 9999]
            .into_iter()
            .map(headroom_bucket)
            .collect();
        assert_eq!(rows, [6, 7, 7, 8, 8, 9, 9]);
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
}
