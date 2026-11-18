//! durable-cache's records, as the scan reads them: where they are, and
//! what their header and metadata say. Everything here depends on its
//! record format, revision 1 (its SDS-LAYOUT.OBJECTFILE-02, PLAN.md D9). A
//! record of any other revision counts as unreadable. The tests write their
//! records through durable-cache itself, so a format change makes them fail.

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};

use pingora::cache::CacheMeta;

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
pub(super) const NAME_LEN: usize = 32;

/// The files under `root` named like records. Temporaries, leases and
/// anything else are left out.
pub(super) fn paths(root: &Path) -> impl Iterator<Item = PathBuf> + use<> {
    shard_dirs(root)
        .flat_map(|first| shard_dirs(&first))
        .flat_map(|second| fs::read_dir(second).into_iter().flatten().flatten())
        .filter(|entry| is_hex(&entry.file_name(), NAME_LEN))
        .map(|entry| entry.path())
}

/// The subdirectories of `dir` named like shards: two hex digits.
fn shard_dirs(dir: &Path) -> impl Iterator<Item = PathBuf> + use<> {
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

pub(super) enum Record {
    Object(Object),
    Withdrawn,
}

pub(super) struct Object {
    /// The file's length.
    pub apparent: u64,
    /// The disk space the file takes.
    pub real: u64,
    pub revalidated: bool,
    /// The metadata region's free bytes.
    pub headroom_left: u32,
}

/// Read a record's header and metadata, as durable-cache validates them; a
/// file that fails is `None`.
pub(super) fn read(path: &Path) -> Option<Record> {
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
