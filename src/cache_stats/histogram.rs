//! The buckets of the histograms: object sizes by powers of two, and
//! headroom changes.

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
    pub(super) fn add(&mut self, size: u64) {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
