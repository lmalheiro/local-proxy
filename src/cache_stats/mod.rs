//! What the status page shows about the cache directory itself: how big
//! the stored objects are, as files and on disk, and how revalidations
//! changed their metadata headroom. The eviction manager knows how many
//! objects there are and their total size, but not how the sizes are
//! distributed, nor what the disk really holds.
//!
//! The numbers come from a scan of the directory, which reads each record's
//! fixed header and its metadata. `record` holds everything that depends on
//! durable-cache's record format (PLAN.md D9).

mod histogram;
mod record;
mod scanner;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::time::{Duration, Instant};

pub use histogram::{
    Bucket, HEADROOM_BUCKETS, SIZE_BUCKETS, SizeHistogram, UNCHANGED, WITHDRAWN, headroom_bucket,
    size_bound, size_bucket,
};
use record::{Object, Record};
pub use scanner::Scanner;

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
    /// The disk space the objects of each apparent-size bucket take. Small
    /// objects fall in another bucket by their real size, so the buckets of
    /// `real` cannot be compared with those of `apparent` row by row.
    pub real_by_apparent: [u64; SIZE_BUCKETS],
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
        real_by_apparent: [0; SIZE_BUCKETS],
        headroom,
        headroom_changes: [0; HEADROOM_BUCKETS],
        never_revalidated: 0,
        most_used: 0,
        unreadable: 0,
    };
    for path in record::paths(root) {
        match record::read(&path) {
            Some(Record::Object(object)) => scan.add(object),
            Some(Record::Withdrawn) => scan.headroom_changes[WITHDRAWN] += 1,
            None => scan.unreadable += 1,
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
        self.real_by_apparent[size_bucket(object.apparent)] += object.real;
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
