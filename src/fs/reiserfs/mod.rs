//! Read ReiserFS version 3 volumes (on-disk formats 3.5 and 3.6).
//!
//! Every multi-byte field is little-endian. The superblock sits at byte
//! 65536 (at byte 8192 on volumes made by the oldest 3.5 tools) and names
//! the format by its magic: `ReIsErFs` (3.5), `ReIsEr2Fs` (3.6) or
//! `ReIsEr3Fs` (either format with a relocated or non-default-sized
//! journal; the version field then tells the two apart).
//!
//! All metadata and data live in one balanced tree, the S+tree:
//!
//! ```text
//! node      block head: level (1 = leaf) | item count | free space | ...   24 bytes
//! internal  N keys (16 bytes each), then N+1 child pointers (8 bytes each)
//! leaf      N item headers (24 bytes each), item bodies packed at the end
//! key       directory id | object id | offset | type
//! ```
//!
//! A version 1 key stores a 32-bit offset and a 32-bit "uniqueness" that
//! encodes the type; a version 2 key packs a 60-bit offset and a 4-bit
//! type into one 64-bit word. An object is the run of items sharing its
//! `(directory id, object id)` pair: a stat-data item at offset 0, then
//! either directory items (keyed by name hash) or file body items (keyed
//! by byte offset + 1). File bodies are indirect items (arrays of block
//! numbers, 0 for a hole) and direct items (tails stored in the leaf).
//!
//! Extended attributes are ordinary files below the hidden root directory
//! `.reiserfs_priv/xattrs/<objectid>.<generation>/`, one per attribute,
//! each starting with an 8-byte header.
//!
//! The journal is a ring of transactions (description block, logged
//! blocks, commit block). Transactions that were committed but not yet
//! written in place are replayed on open into an in-memory overlay, so an
//! uncleanly unmounted volume reads as the Linux driver would mount it.
//! The device itself is never written.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, XattrPair};
use crate::{Error, Result};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

readonly_filesystem!(Reiserfs, "reiserfs", xattrs);

/// Byte offset of the superblock.
const SB_OFFSET: u64 = 64 * 1024;
/// Byte offset of the superblock on volumes made by the oldest tools.
const SB_OFFSET_OLD: u64 = 8 * 1024;
/// Bytes of the superblock this reader looks at (the 3.6 layout).
const SB_LEN: usize = 204;
const MAGIC_3_5: &[u8] = b"ReIsErFs";
const MAGIC_3_6: &[u8] = b"ReIsEr2Fs";
const MAGIC_JR: &[u8] = b"ReIsEr3Fs";
const DESC_MAGIC: &[u8] = b"ReIsErLB";

const MIN_BLOCK: usize = 512;
/// The block size is a 16-bit field.
const MAX_BLOCK: usize = 32768;
const BLOCK_HEAD: usize = 24;
const ITEM_HEAD: usize = 24;
const KEY_LEN: usize = 16;
const CHILD_LEN: usize = 8;
const DEH_LEN: usize = 16;
/// Deepest accepted tree. The Linux driver stops at 7 levels.
const MAX_LEVEL: u16 = 16;

const ROOT_DIR_ID: u32 = 1;
const ROOT_OBJECT_ID: u32 = 2;

// Item types in key order.
const TY_STAT: u8 = 0;
const TY_INDIRECT: u8 = 1;
const TY_DIRECT: u8 = 2;
const TY_DIRENTRY: u8 = 3;
/// Sorts after every real type.
const TY_ANY: u8 = 15;

// Version 1 keys spell the type as a "uniqueness".
const V1_INDIRECT: u32 = 0xffff_fffe;
const V1_DIRECT: u32 = 0xffff_ffff;
const V1_DIRENTRY: u32 = 500;

const SD_V1_LEN: usize = 32;
const SD_V2_LEN: usize = 44;

const DOT_OFFSET: u32 = 1;
const DOT_DOT_OFFSET: u32 = 2;
/// Bits of a directory entry offset that hold the name hash; the low
/// seven bits number the entries whose names collide.
const HASH_MASK: u32 = 0x7fff_ff80;
const GENERATION_MAX: u32 = 127;
/// Set in an entry's state when it is not being deleted.
const DEH_VISIBLE: u16 = 1 << 2;

const PRIV_ROOT: &str = ".reiserfs_priv";
const XATTR_DIR: &str = "xattrs";
const XATTR_MAGIC: u32 = 0x5246_5841;
const XATTR_HEADER: usize = 8;
/// Largest accepted attribute value (Linux caps values at 64 KiB).
const MAX_XATTR: u64 = 1 << 20;
/// Longest accepted symbolic link target.
const MAX_SYMLINK: u64 = 4096;
const NAME_MAX: u32 = 255;

/// Tree nodes kept in memory.
const CACHE_BLOCKS: usize = 256;
/// Largest journal (in blocks) that is examined for replay.
const MAX_JOURNAL_BLOCKS: u64 = 1 << 20;
/// Memory limit for blocks replayed from a separate journal device.
const MAX_EXTERNAL_REPLAY: u64 = 256 << 20;
/// Transaction length limit the Linux driver assumes for 4 KiB blocks
/// when the superblock does not give one.
const DEFAULT_TRANS_MAX: u64 = 1024;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("reiserfs: {reason}"))
}

fn missing(path: &str) -> Error {
    Error::InvalidArgument(format!("reiserfs: missing {path:?}"))
}

fn le16(buf: &[u8], off: usize) -> u16 {
    let mut word = [0; 2];
    if let Some(src) = buf.get(off..off.saturating_add(2)) {
        word.copy_from_slice(src);
    }
    u16::from_le_bytes(word)
}

fn le32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_le_bytes(word)
}

fn le64(buf: &[u8], off: usize) -> u64 {
    u64::from(le32(buf, off)) | u64::from(le32(buf, off.saturating_add(4))) << 32
}

/// On-disk format generation of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Version 1 keys and stat data; files up to 2 GiB.
    V3_5,
    /// Version 2 keys and stat data (older items may remain version 1).
    V3_6,
}

/// Function that orders names inside directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameHash {
    /// Not recorded in the superblock; directories are searched linearly.
    Unknown,
    Tea,
    Rupasov,
    R5,
}

/// Inputs for [`Reiserfs::open_with`].
#[derive(Default)]
pub struct Options<'a> {
    /// The separate journal device of a volume made with a relocated
    /// journal. Without it such a volume is read as it is on disk.
    pub journal: Option<&'a mut dyn BlockDevice>,
    /// Read the volume as it is on disk, ignoring the journal.
    pub skip_replay: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    dir: u32,
    obj: u32,
    off: u64,
    ty: u8,
}

impl Key {
    fn stat(dir: u32, obj: u32) -> Self {
        Self {
            dir,
            obj,
            off: 0,
            ty: TY_STAT,
        }
    }

    fn v1(buf: &[u8], at: usize) -> Self {
        let ty = match le32(buf, at + 12) {
            0 => TY_STAT,
            V1_INDIRECT => TY_INDIRECT,
            V1_DIRECT => TY_DIRECT,
            V1_DIRENTRY => TY_DIRENTRY,
            _ => TY_ANY,
        };
        Self {
            dir: le32(buf, at),
            obj: le32(buf, at + 4),
            off: u64::from(le32(buf, at + 8)),
            ty,
        }
    }

    fn v2(buf: &[u8], at: usize) -> Self {
        let word = le64(buf, at + 8);
        let ty = (word >> 60) as u8;
        Self {
            dir: le32(buf, at),
            obj: le32(buf, at + 4),
            off: word & ((1 << 60) - 1),
            ty: if ty <= TY_DIRENTRY { ty } else { TY_ANY },
        }
    }

    /// Decode a key that carries no version, as in internal nodes. Only a
    /// version 2 key can have 1, 2 or 3 in its top four bits: version 1
    /// uniqueness values put 0 or 15 there.
    fn guess(buf: &[u8], at: usize) -> Self {
        match le32(buf, at + 12) >> 28 {
            1..=3 => Self::v2(buf, at),
            _ => Self::v1(buf, at),
        }
    }
}

/// One leaf of the tree.
struct Leaf {
    buf: Arc<[u8]>,
    items: usize,
    /// Smallest key of the leaf to the right, if there is one.
    right: Option<Key>,
}

#[derive(Clone, Copy)]
struct Item {
    key: Key,
    /// Entry count of a directory item.
    count: usize,
    /// Body position inside the leaf block and its length.
    loc: usize,
    len: usize,
    v1: bool,
}

impl Leaf {
    fn item(&self, i: usize) -> Result<Item> {
        let at = BLOCK_HEAD + i * ITEM_HEAD;
        let v1 = le16(&self.buf, at + 22) == 0;
        let key = if v1 {
            Key::v1(&self.buf, at)
        } else {
            Key::v2(&self.buf, at)
        };
        let len = usize::from(le16(&self.buf, at + 18));
        let loc = usize::from(le16(&self.buf, at + 20));
        if i >= self.items
            || loc < BLOCK_HEAD + self.items * ITEM_HEAD
            || loc + len > self.buf.len()
        {
            return Err(invalid("item outside its leaf"));
        }
        Ok(Item {
            key,
            count: usize::from(le16(&self.buf, at + 16)),
            loc,
            len,
            v1,
        })
    }

    /// Number of items whose key satisfies `before`, which must hold for
    /// a prefix of the (sorted) leaf.
    fn count_while(&self, before: impl Fn(&Key) -> bool) -> Result<usize> {
        let (mut lo, mut hi) = (0, self.items);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if before(&self.item(mid)?.key) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }
}

/// Forward iteration over the items at or after a key.
struct Cursor {
    leaf: Leaf,
    idx: usize,
    /// Every further item must sort after this key.
    floor: Option<Key>,
    /// Key the current leaf was searched with.
    sought: Key,
}

/// One entry of a directory item.
struct RawEntry<'a> {
    offset: u32,
    dir: u32,
    obj: u32,
    name: &'a [u8],
}

/// Decode the entries of a directory item body, hidden ones excluded.
fn entries(body: &[u8], count: usize) -> Result<Vec<RawEntry<'_>>> {
    let heads = count
        .checked_mul(DEH_LEN)
        .filter(|&n| n <= body.len())
        .ok_or_else(|| invalid("directory item too short"))?;
    let mut out = Vec::with_capacity(count);
    // Names are packed from the end of the item towards the headers.
    let mut end = body.len();
    for i in 0..count {
        let at = i * DEH_LEN;
        let start = usize::from(le16(body, at + 12));
        if start < heads || start > end {
            return Err(invalid("directory entry outside its item"));
        }
        let name = body.get(start..end).unwrap_or_default();
        let name = name.split(|&b| b == 0).next().unwrap_or_default();
        end = start;
        if le16(body, at + 14) & DEH_VISIBLE != 0 {
            out.push(RawEntry {
                offset: le32(body, at),
                dir: le32(body, at + 4),
                obj: le32(body, at + 8),
                name,
            });
        }
    }
    Ok(out)
}

/// The "r5" hash.
fn hash_r5(name: &[u8]) -> u32 {
    name.iter().fold(0u32, |a, &b| {
        // Bytes are signed and widened before the shifts.
        let c = i32::from(b as i8);
        a.wrapping_add((c << 4) as u32)
            .wrapping_add((c >> 4) as u32)
            .wrapping_mul(11)
    })
}

/// The "rupasov" hash: the name read as a decimal number whose digits are
/// the (signed) bytes less `'0'`, plus a constant depending on the length.
fn hash_rupasov(name: &[u8]) -> u32 {
    let mut a = name.iter().fold(0u32, |a, &b| {
        a.wrapping_mul(10)
            .wrapping_add((i32::from(b as i8) - 48) as u32)
    });
    for i in name.len().max(40)..256 {
        a = a.wrapping_add(i as u32);
    }
    a << 7
}

/// The "tea" hash: a keyed TEA variant folded over 16-byte chunks.
fn hash_tea(name: &[u8]) -> u32 {
    const DELTA: u32 = 0x9e37_79b9;
    fn mix(h: &mut [u32; 2], k: [u32; 4], rounds: u32) {
        let (mut b0, mut b1, mut sum) = (h[0], h[1], 0u32);
        for _ in 0..rounds {
            sum = sum.wrapping_add(DELTA);
            b0 = b0.wrapping_add(
                (b1 << 4).wrapping_add(k[0]) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(k[1]),
            );
            b1 = b1.wrapping_add(
                (b0 << 4).wrapping_add(k[2]) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(k[3]),
            );
        }
        h[0] = h[0].wrapping_add(b0);
        h[1] = h[1].wrapping_add(b1);
    }
    // Bytes are signed: one above 0x7f sets every higher bit of its word.
    fn signed(b: u8) -> u32 {
        i32::from(b as i8) as u32
    }
    fn word(b: &[u8]) -> u32 {
        b.iter()
            .take(4)
            .enumerate()
            .fold(0, |w, (i, &b)| w | signed(b) << (8 * i))
    }
    let mut h = [0x9464_a485u32, 0x542e_1a94];
    let len = name.len() as u32;
    let mut pad = len | len << 8;
    pad |= pad << 16;
    let mut chunks = name.chunks_exact(16);
    for c in &mut chunks {
        let k = [word(c), word(&c[4..]), word(&c[8..]), word(&c[12..])];
        mix(&mut h, k, 6);
    }
    let rest = chunks.remainder();
    let whole = rest.len() / 4;
    let mut k = [pad; 4];
    for (i, slot) in k.iter_mut().enumerate().take(whole) {
        *slot = word(&rest[i * 4..]);
    }
    // The trailing 0..=3 bytes shift into the first padding word.
    for &b in &rest[whole * 4..] {
        k[whole] = k[whole] << 8 | signed(b);
    }
    mix(&mut h, k, 10);
    h[0] ^ h[1]
}

/// Parsed superblock.
#[derive(Clone)]
struct Super {
    block_count: u32,
    free_blocks: u32,
    root_block: u32,
    journal_first: u32,
    journal_dev: u32,
    journal_size: u32,
    journal_trans_max: u32,
    journal_magic: u32,
    block_size: usize,
    clean: bool,
    /// `ReIsEr3Fs`: relocated or non-default journal.
    custom_journal: bool,
    format: Format,
    hash: NameHash,
    tree_height: u16,
    bitmaps: u16,
    uuid: [u8; 16],
    label: String,
}

impl Super {
    /// Parse a superblock; `None` when the bytes are not one.
    fn parse(raw: &[u8]) -> Option<Self> {
        let magic = raw.get(52..62)?;
        let version = le16(raw, 72);
        let (format, custom_journal) = if magic.starts_with(MAGIC_3_6) {
            (Format::V3_6, false)
        } else if magic.starts_with(MAGIC_JR) {
            let format = if version == 0 {
                Format::V3_5
            } else {
                Format::V3_6
            };
            (format, true)
        } else if magic.starts_with(MAGIC_3_5) {
            (Format::V3_5, false)
        } else {
            return None;
        };
        let block_size = usize::from(le16(raw, 44));
        if !block_size.is_power_of_two() || !(MIN_BLOCK..=MAX_BLOCK).contains(&block_size) {
            return None;
        }
        let (uuid, label) = match format {
            Format::V3_5 => ([0; 16], String::new()),
            Format::V3_6 => {
                let mut uuid = [0; 16];
                uuid.copy_from_slice(raw.get(84..100)?);
                let label = raw.get(100..116)?;
                let label = label.split(|&b| b == 0).next().unwrap_or_default();
                (uuid, String::from_utf8_lossy(label).into_owned())
            }
        };
        Some(Self {
            block_count: le32(raw, 0),
            free_blocks: le32(raw, 4),
            root_block: le32(raw, 8),
            journal_first: le32(raw, 12),
            journal_dev: le32(raw, 16),
            journal_size: le32(raw, 20),
            journal_trans_max: le32(raw, 24),
            journal_magic: le32(raw, 28),
            block_size,
            clean: le16(raw, 50) == 1,
            custom_journal,
            format,
            hash: match le32(raw, 64) {
                1 => NameHash::Tea,
                2 => NameHash::Rupasov,
                3 => NameHash::R5,
                _ => NameHash::Unknown,
            },
            tree_height: le16(raw, 68),
            bitmaps: le16(raw, 70),
            uuid,
            label,
        })
    }
}

/// Where the current content of a replayed block lives.
enum Replayed {
    /// A journal block of the main device.
    Log(u64),
    /// Copied from a separate journal device.
    Mem(Arc<[u8]>),
}

/// A resolved object.
#[derive(Clone, Copy)]
struct Node {
    attrs: FileAttrs,
    dir: u32,
    obj: u32,
    /// Second half of the name of the object's attribute directory.
    generation: u32,
}

/// Part of a file body, located once and reused by sequential reads.
struct Extent {
    start: u64,
    end: u64,
    kind: ExtentKind,
}

enum ExtentKind {
    /// No item covers the range.
    Hole,
    /// A tail stored in the leaf `buf` at `loc`.
    Direct { buf: Arc<[u8]>, loc: usize },
    /// Block numbers stored in the leaf `buf` at `loc`.
    Indirect { buf: Arc<[u8]>, loc: usize },
}

/// Position in the body of one object.
struct Body {
    dir: u32,
    obj: u32,
    len: u64,
    pos: u64,
    extent: Option<Extent>,
}

/// An opened ReiserFS volume.
pub struct Reiserfs {
    sb: Super,
    /// Byte offset the superblock was found at.
    sb_offset: u64,
    /// Bytes of the device covered by valid block numbers.
    limit: u64,
    /// Blocks rewritten by unreplayed journal transactions.
    overlay: HashMap<u32, Replayed>,
    replayed: u32,
    cache: HashMap<u32, Arc<[u8]>>,
}

/// Find the superblock: `(byte offset, parsed)`.
fn find_super(dev: &mut dyn BlockDevice) -> Result<Option<(u64, Super)>> {
    let total = dev.total_size();
    for off in [SB_OFFSET, SB_OFFSET_OLD] {
        if total < off + SB_LEN as u64 {
            continue;
        }
        let mut raw = [0; SB_LEN];
        dev.read_at(off, &mut raw)?;
        if let Some(sb) = Super::parse(&raw) {
            return Ok(Some((off, sb)));
        }
    }
    Ok(None)
}

/// Whether the device holds a ReiserFS superblock at byte 65536 or 8192.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(find_super(dev)?.is_some())
}

/// Open a ReiserFS volume; see [`Reiserfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Reiserfs> {
    Reiserfs::open(dev)
}

impl Reiserfs {
    /// Open a volume, replaying its journal into memory when the journal
    /// is on the same device.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a volume with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options<'_>) -> Result<Self> {
        let (sb_offset, sb) = find_super(dev)?.ok_or_else(|| invalid("no superblock"))?;
        let mut fs = Self {
            sb,
            sb_offset,
            limit: 0,
            overlay: HashMap::new(),
            replayed: 0,
            cache: HashMap::new(),
        };
        fs.set_limit(dev);
        if !options.skip_replay {
            match options.journal {
                Some(journal) => fs.replay(journal, true)?,
                None if fs.journal_is_external() => {}
                None => fs.replay(dev, false)?,
            }
            // The superblock is journaled like any other block.
            let bs = fs.sb.block_size as u64;
            if let Ok(nr) = u32::try_from(sb_offset / bs)
                && fs.overlay.contains_key(&nr)
            {
                let block = fs.node(dev, nr)?;
                let at = (sb_offset % bs) as usize;
                let sb = block.get(at..).and_then(Super::parse);
                fs.sb = sb.ok_or_else(|| invalid("journal holds a damaged superblock"))?;
                if fs.sb.block_size as u64 != bs {
                    return Err(invalid("journal changes the block size"));
                }
                fs.set_limit(dev);
            }
        }
        let root = fs.stat(dev, ROOT_DIR_ID, ROOT_OBJECT_ID)?;
        if root.attrs.kind != EntryKind::Dir {
            return Err(invalid("root is not a directory"));
        }
        Ok(fs)
    }

    fn set_limit(&mut self, dev: &mut dyn BlockDevice) {
        let declared = u64::from(self.sb.block_count) * self.sb.block_size as u64;
        self.limit = declared.min(dev.total_size());
    }

    /// On-disk format generation.
    pub fn format(&self) -> Format {
        self.sb.format
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.sb.block_size as u32
    }

    /// Function that orders names inside directories.
    pub fn name_hash(&self) -> NameHash {
        self.sb.hash
    }

    /// Volume label (3.6 format only; empty otherwise).
    pub fn label(&self) -> &str {
        &self.sb.label
    }

    /// Volume UUID (3.6 format only; zero otherwise).
    pub fn uuid(&self) -> [u8; 16] {
        self.sb.uuid
    }

    /// Tree height recorded in the superblock.
    pub fn tree_height(&self) -> u16 {
        self.sb.tree_height
    }

    /// Whether the volume was unmounted cleanly.
    pub fn is_clean(&self) -> bool {
        self.sb.clean
    }

    /// Byte offset of the superblock: 65536, or 8192 on the oldest volumes.
    pub fn superblock_offset(&self) -> u64 {
        self.sb_offset
    }

    /// Whether the superblock carries the `ReIsEr3Fs` magic of a volume
    /// with a relocated or non-default-sized journal.
    pub fn has_custom_journal(&self) -> bool {
        self.sb.custom_journal
    }

    /// Whether the journal lives on a separate device, to be supplied
    /// through [`Options::journal`].
    pub fn journal_is_external(&self) -> bool {
        self.sb.custom_journal && self.sb.journal_dev != 0
    }

    /// Number of journal transactions replayed into memory on open.
    pub fn replayed_transactions(&self) -> u32 {
        self.replayed
    }

    fn stats(&self) -> crate::fs::StatFs {
        let bs = self.sb.block_size as u64;
        let blocks = u64::from(self.sb.block_count);
        // The bitmap count is a 16-bit field that overflows on big volumes.
        let bitmaps = match self.sb.bitmaps {
            0 => blocks.div_ceil(bs * 8),
            n => u64::from(n),
        };
        let free = u64::from(self.sb.free_blocks).min(blocks);
        crate::fs::StatFs {
            block_size: self.sb.block_size as u32,
            // As the Linux driver reports it: bitmaps and superblock excluded.
            blocks: blocks.saturating_sub(bitmaps + 1),
            blocks_free: free,
            blocks_avail: free,
            inodes: 0,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    // ------------------------------------------------------------------
    // Blocks
    // ------------------------------------------------------------------

    /// Read `buf` from block `nr` at `within`, honouring replayed blocks.
    /// The range may run into the following blocks when none of them was
    /// replayed (the caller checks).
    fn read_blocks(
        &self,
        dev: &mut dyn BlockDevice,
        nr: u32,
        within: usize,
        buf: &mut [u8],
    ) -> Result<()> {
        let bs = self.sb.block_size as u64;
        let mut start = u64::from(nr) * bs;
        match self.overlay.get(&nr) {
            Some(Replayed::Mem(data)) => {
                let src = data.get(within..within.saturating_add(buf.len()));
                buf.copy_from_slice(src.ok_or_else(|| invalid("read past a replayed block"))?);
                return Ok(());
            }
            Some(Replayed::Log(log)) => start = log * bs,
            None => {}
        }
        let start = start + within as u64;
        match start.checked_add(buf.len() as u64) {
            Some(end) if end <= self.limit => dev.read_at(start, buf),
            _ => Err(invalid("block outside the volume")),
        }
    }

    /// Load a tree node (or any whole metadata block) through the cache.
    fn node(&mut self, dev: &mut dyn BlockDevice, nr: u32) -> Result<Arc<[u8]>> {
        if let Some(block) = self.cache.get(&nr) {
            return Ok(block.clone());
        }
        let block: Arc<[u8]> = match self.overlay.get(&nr) {
            Some(Replayed::Mem(data)) => data.clone(),
            _ => {
                let mut buf = vec![0; self.sb.block_size];
                self.read_blocks(dev, nr, 0, &mut buf)?;
                buf.into()
            }
        };
        if self.cache.len() >= CACHE_BLOCKS {
            self.cache.clear();
        }
        self.cache.insert(nr, block.clone());
        Ok(block)
    }

    // ------------------------------------------------------------------
    // Journal
    // ------------------------------------------------------------------

    /// Collect the committed transactions that were not yet written in
    /// place, following the Linux driver's replay rules. `jdev` holds the
    /// journal; it is the volume itself unless `external`.
    fn replay(&mut self, jdev: &mut dyn BlockDevice, external: bool) -> Result<()> {
        let bs = self.sb.block_size;
        let first = u64::from(self.sb.journal_first);
        let size = u64::from(self.sb.journal_size);
        let jlimit = if external {
            jdev.total_size()
        } else {
            self.limit
        };
        // Ring plus the header block that follows it.
        let fits = (first + size + 1)
            .checked_mul(bs as u64)
            .is_some_and(|end| end <= jlimit);
        if first == 0 && !external || !(3..=MAX_JOURNAL_BLOCKS).contains(&size) || !fits {
            return if external {
                Err(Error::InvalidArgument(
                    "reiserfs: journal device does not hold the journal".into(),
                ))
            } else {
                // No usable journal: the volume is read as it is.
                Ok(())
            };
        }
        let journal = Journal {
            first,
            size,
            bs,
            // Each transaction lists its blocks in the description and
            // commit blocks, `half` numbers in each.
            half: (bs - 24) / 4,
            trans_max: match u64::from(self.sb.journal_trans_max) {
                0 => DEFAULT_TRANS_MAX,
                n => n,
            },
        };
        let mut header = vec![0; bs];
        journal.read(jdev, size, &mut header)?;
        if self.sb.custom_journal && le32(&header, 28) != self.sb.journal_magic {
            return if external {
                Err(Error::InvalidArgument(
                    "reiserfs: journal device belongs to another volume".into(),
                ))
            } else {
                Ok(())
            };
        }
        let last_flushed = le32(&header, 0);
        let unflushed = u64::from(le32(&header, 4));
        let (start, oldest, mount) = if last_flushed > 0 && unflushed < size {
            (unflushed, last_flushed.wrapping_add(1), le32(&header, 8))
        } else {
            // No usable header: look through the whole ring for the
            // oldest transaction of the newest mount.
            let mut found: Option<(u64, u32)> = None;
            let (mut newest_mount, mut oldest_invalid) = (0u32, 0u32);
            let mut at = 0;
            while at < size {
                let tx = journal.transaction(jdev, at)?;
                let valid = tx.as_ref().is_some_and(|tx| {
                    !(oldest_invalid != 0 && tx.id > oldest_invalid) && tx.mount >= newest_mount
                });
                match tx {
                    Some(tx) if valid && tx.committed => {
                        if found.is_none_or(|(_, id)| tx.id < id) {
                            found = Some((at, tx.id));
                        }
                        newest_mount = newest_mount.max(tx.mount);
                        at += tx.blocks.len() as u64 + 2;
                    }
                    Some(tx) if valid => {
                        oldest_invalid = tx.id;
                        at += 1;
                    }
                    _ => at += 1,
                }
            }
            match found {
                Some((at, id)) => (at, id, newest_mount),
                None => return Ok(()),
            }
        };
        let (mut at, mut oldest, mut consumed, mut copied) = (start, oldest, 0u64, 0u64);
        let ring = first..=first + size;
        while consumed < size {
            let Some(tx) = journal.transaction(jdev, at)? else {
                break;
            };
            if !tx.committed || tx.id < oldest || tx.mount != mount {
                break;
            }
            // A transaction that targets the journal itself or a block
            // outside the volume is damaged; nothing after it is trusted.
            if tx.blocks.iter().any(|&real| {
                real >= self.sb.block_count || !external && ring.contains(&u64::from(real))
            }) {
                break;
            }
            for (i, &real) in tx.blocks.iter().enumerate() {
                let log = (at + 1 + i as u64) % size;
                let entry = if external {
                    copied += bs as u64;
                    if copied > MAX_EXTERNAL_REPLAY {
                        return Err(Error::Unsupported(
                            "reiserfs: more than 256 MiB of unreplayed journal on a separate \
                             device"
                                .into(),
                        ));
                    }
                    let mut block = vec![0; bs];
                    journal.read(jdev, log, &mut block)?;
                    Replayed::Mem(block.into())
                } else {
                    Replayed::Log(first + log)
                };
                self.overlay.insert(real, entry);
            }
            let used = tx.blocks.len() as u64 + 2;
            consumed += used;
            at = (at + used) % size;
            oldest = tx.id.wrapping_add(1);
            self.replayed += 1;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Tree
    // ------------------------------------------------------------------

    /// Descend to the leaf that holds `target` or the gap where it would be.
    fn find_leaf(&mut self, dev: &mut dyn BlockDevice, target: &Key) -> Result<Leaf> {
        let bs = self.sb.block_size;
        let mut nr = self.sb.root_block;
        let mut right = None;
        let mut expect = None;
        loop {
            let buf = self.node(dev, nr)?;
            let level = le16(&buf, 0);
            let items = usize::from(le16(&buf, 2));
            // Levels strictly decrease, so the descent ends.
            match expect {
                Some(want) if want != level => return Err(invalid("tree levels out of order")),
                None if level == 0 || level > MAX_LEVEL => {
                    return Err(invalid("bad tree root level"));
                }
                _ => {}
            }
            if level == 1 {
                if BLOCK_HEAD + items * ITEM_HEAD > bs {
                    return Err(invalid("leaf item count too large"));
                }
                return Ok(Leaf { buf, items, right });
            }
            if items == 0 || BLOCK_HEAD + items * (KEY_LEN + CHILD_LEN) + CHILD_LEN > bs {
                return Err(invalid("bad internal node"));
            }
            // Child `i` holds the keys from key `i - 1` up to key `i`.
            let key = |i: usize| Key::guess(&buf, BLOCK_HEAD + i * KEY_LEN);
            let (mut lo, mut hi) = (0, items);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if key(mid) <= *target {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo < items {
                right = Some(key(lo));
            }
            nr = le32(&buf, BLOCK_HEAD + items * KEY_LEN + lo * CHILD_LEN);
            expect = Some(level - 1);
        }
    }

    /// The last item whose key is not after `target`, if the leaf for
    /// `target` has one.
    fn find_le(
        &mut self,
        dev: &mut dyn BlockDevice,
        target: &Key,
    ) -> Result<Option<(Arc<[u8]>, Item)>> {
        let leaf = self.find_leaf(dev, target)?;
        match leaf.count_while(|k| k <= target)? {
            0 => Ok(None),
            n => Ok(Some((leaf.buf.clone(), leaf.item(n - 1)?))),
        }
    }

    /// Start iterating at the first item whose key is not before `target`.
    fn seek(&mut self, dev: &mut dyn BlockDevice, target: Key) -> Result<Cursor> {
        let leaf = self.find_leaf(dev, &target)?;
        let idx = leaf.count_while(|k| *k < target)?;
        Ok(Cursor {
            leaf,
            idx,
            floor: None,
            sought: target,
        })
    }

    /// The next item in key order. Keys must strictly increase, which
    /// bounds the walk on a damaged tree: no item is produced twice.
    fn next_item(
        &mut self,
        dev: &mut dyn BlockDevice,
        cur: &mut Cursor,
    ) -> Result<Option<(Arc<[u8]>, Item)>> {
        loop {
            if cur.idx < cur.leaf.items {
                let item = cur.leaf.item(cur.idx)?;
                cur.idx += 1;
                if item.key < cur.sought || cur.floor.is_some_and(|f| item.key <= f) {
                    return Err(invalid("tree keys out of order"));
                }
                cur.floor = Some(item.key);
                return Ok(Some((cur.leaf.buf.clone(), item)));
            }
            let Some(next) = cur.leaf.right else {
                return Ok(None);
            };
            if next <= cur.sought {
                return Err(invalid("tree keys out of order"));
            }
            cur.leaf = self.find_leaf(dev, &next)?;
            cur.idx = cur.leaf.count_while(|k| *k < next)?;
            cur.sought = next;
        }
    }

    // ------------------------------------------------------------------
    // Objects
    // ------------------------------------------------------------------

    /// Load the stat data of object `(dir, obj)`.
    fn stat(&mut self, dev: &mut dyn BlockDevice, dir: u32, obj: u32) -> Result<Node> {
        let key = Key::stat(dir, obj);
        let (buf, item) = match self.find_le(dev, &key)? {
            Some((buf, item)) if item.key == key => (buf, item),
            _ => return Err(invalid("object has no stat data")),
        };
        let sd = buf.get(item.loc..item.loc + item.len).unwrap_or_default();
        let need = if item.v1 { SD_V1_LEN } else { SD_V2_LEN };
        if sd.len() < need {
            return Err(invalid("stat data too short"));
        }
        let mode = le16(sd, 0);
        let kind = match mode & 0o170000 {
            0o040000 => EntryKind::Dir,
            0o100000 => EntryKind::Regular,
            0o120000 => EntryKind::Symlink,
            0o060000 => EntryKind::Block,
            0o020000 => EntryKind::Char,
            0o140000 => EntryKind::Socket,
            0o010000 => EntryKind::Fifo,
            _ => return Err(invalid("unknown file type")),
        };
        let device = matches!(kind, EntryKind::Block | EntryKind::Char);
        let bs = self.sb.block_size as u64;
        // Both layouts end with a word that is the device number for
        // device nodes and something else otherwise. Device numbers are
        // stored in the Linux `dev_t` layouts, old (16-bit) and new.
        let (nlink, uid, gid, size, times, stored, last) = if item.v1 {
            let size = u64::from(le32(sd, 8));
            let last = le32(sd, 24);
            // The stored count is not maintained reliably; the Linux
            // driver caps it by the size.
            let cap = size.div_ceil(512).next_multiple_of(bs / 512);
            let stored = if device { 0 } else { u64::from(last).min(cap) };
            (
                u32::from(le16(sd, 2)),
                u32::from(le16(sd, 4)),
                u32::from(le16(sd, 6)),
                size,
                12,
                stored,
                last,
            )
        } else {
            (
                le32(sd, 4),
                le32(sd, 16),
                le32(sd, 20),
                le64(sd, 8),
                24,
                // An old quota bug left odd counts; the driver evens them.
                u64::from(le32(sd, 36)).next_multiple_of(2),
                le32(sd, 40),
            )
        };
        // `st_blocks` as the Linux driver derives it: the stored count
        // covers whole data blocks only, so the stat data and (for files)
        // one pointer per block are added; directories and symbolic
        // links are charged by their size.
        let overhead = if item.v1 { SD_V1_LEN } else { SD_V2_LEN } as u64;
        let blocks = match kind {
            EntryKind::Dir | EntryKind::Symlink => size.saturating_add(overhead) / 512,
            _ => {
                (stored * 512)
                    .saturating_add(size.div_ceil(bs) * 4)
                    .saturating_add(overhead)
                    / 512
            }
        };
        Ok(Node {
            attrs: FileAttrs {
                kind,
                mode: mode & 0o7777,
                uid,
                gid,
                size,
                blocks,
                nlink,
                atime: le32(sd, times),
                mtime: le32(sd, times + 4),
                ctime: le32(sd, times + 8),
                rdev: if device { last } else { 0 },
                inode: obj,
            },
            dir,
            obj,
            // Version 2 stat data of anything but a device node stores it.
            generation: if item.v1 || device { dir } else { last },
        })
    }

    /// Visit the visible entries of a directory in on-disk (hash) order,
    /// `.` and `..` included. The callback returns `false` to stop.
    fn visit_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir: &Node,
        mut f: impl FnMut(&RawEntry<'_>) -> bool,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("reiserfs: not a directory".into()));
        }
        let mut cur = self.seek(dev, Key::stat(dir.dir, dir.obj))?;
        while let Some((buf, item)) = self.next_item(dev, &mut cur)? {
            if (item.key.dir, item.key.obj) != (dir.dir, dir.obj) {
                break;
            }
            if item.key.ty != TY_DIRENTRY {
                continue;
            }
            let body = buf.get(item.loc..item.loc + item.len).unwrap_or_default();
            for e in entries(body, item.count)? {
                if !f(&e) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Find `name` in a directory: the `(dir, obj)` pair it points at.
    fn find_entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir: &Node,
        name: &[u8],
    ) -> Result<Option<(u32, u32)>> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("reiserfs: not a directory".into()));
        }
        // Entries are keyed by the hash of their name, with the low bits
        // numbering colliding names; `.` and `..` have fixed offsets.
        let hash = match name {
            b"." => DOT_OFFSET,
            b".." => DOT_DOT_OFFSET,
            _ => {
                let hash = match self.sb.hash {
                    NameHash::Tea => hash_tea(name),
                    NameHash::Rupasov => hash_rupasov(name),
                    NameHash::R5 => hash_r5(name),
                    NameHash::Unknown => {
                        let mut found = None;
                        self.visit_dir(dev, dir, |e| {
                            if e.name == name {
                                found = Some((e.dir, e.obj));
                            }
                            found.is_none()
                        })?;
                        return Ok(found);
                    }
                };
                match hash & HASH_MASK {
                    0 => GENERATION_MAX + 1,
                    h => h,
                }
            }
        };
        let mut upper = hash | GENERATION_MAX;
        // The candidates may straddle items; walk towards lower offsets.
        // `upper` strictly decreases within a 128-wide window.
        loop {
            let target = Key {
                dir: dir.dir,
                obj: dir.obj,
                off: u64::from(upper),
                ty: TY_DIRENTRY,
            };
            let Some((buf, item)) = self.find_le(dev, &target)? else {
                return Ok(None);
            };
            if (item.key.dir, item.key.obj, item.key.ty) != (dir.dir, dir.obj, TY_DIRENTRY) {
                return Ok(None);
            }
            let body = buf.get(item.loc..item.loc + item.len).unwrap_or_default();
            let list = entries(body, item.count)?;
            let hit = list
                .iter()
                .find(|e| (hash..=upper).contains(&e.offset) && e.name == name);
            if let Some(e) = hit {
                return Ok(Some((e.dir, e.obj)));
            }
            match u32::try_from(item.key.off) {
                Ok(lowest) if lowest > hash && lowest <= upper => upper = lowest - 1,
                _ => return Ok(None),
            }
        }
    }

    fn root(&mut self, dev: &mut dyn BlockDevice) -> Result<Node> {
        self.stat(dev, ROOT_DIR_ID, ROOT_OBJECT_ID)
    }

    fn child(&mut self, dev: &mut dyn BlockDevice, dir: &Node, name: &str) -> Result<Option<Node>> {
        match self.find_entry(dev, dir, name.as_bytes())? {
            Some((d, o)) => self.stat(dev, d, o).map(Some),
            None => Ok(None),
        }
    }

    /// Resolve a path. Symbolic links are not followed; the directory
    /// that stores extended attributes does not exist as a path.
    fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut stack = vec![self.root(dev)?];
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if part == ".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            let dir = stack.last().copied().ok_or_else(|| missing(path))?;
            if stack.len() == 1 && part == PRIV_ROOT {
                return Err(missing(path));
            }
            let node = self.child(dev, &dir, part)?;
            stack.push(node.ok_or_else(|| missing(path))?);
        }
        stack.pop().ok_or_else(|| missing(path))
    }

    /// List children and their metadata; symbolic links are not followed.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let is_root = (dir.dir, dir.obj) == (ROOT_DIR_ID, ROOT_OBJECT_ID);
        let mut found = Vec::new();
        self.visit_dir(dev, &dir, |e| {
            let hidden =
                e.name == b"." || e.name == b".." || is_root && e.name == PRIV_ROOT.as_bytes();
            if !hidden {
                let name = String::from_utf8_lossy(e.name).into_owned();
                found.push((name, e.dir, e.obj));
            }
            true
        })?;
        let mut out = Vec::with_capacity(found.len());
        for (name, d, o) in found {
            let a = self.stat(dev, d, o)?.attrs;
            out.push(DirEntry {
                name,
                inode: a.inode,
                kind: a.kind,
                size: if a.kind == EntryKind::Regular {
                    a.size
                } else {
                    0
                },
            });
        }
        Ok(out)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "reiserfs: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            fs: self,
            dev,
            body: Body::new(&node),
        })
    }

    /// Read the stored link target without following it. Bytes that are
    /// not UTF-8 are replaced.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "reiserfs: expected a symbolic link".into(),
            ));
        }
        if node.attrs.size > MAX_SYMLINK {
            return Err(invalid("symbolic link too long"));
        }
        let target = self.read_whole(dev, &node)?;
        let target = target.split(|&b| b == 0).next().unwrap_or_default();
        Ok(String::from_utf8_lossy(target).into_owned())
    }

    /// Extended attributes of a path, with their namespace prefix
    /// (`user.`, `trusted.`, `security.`, `system.`).
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let node = self.lookup(dev, path)?;
        let root = self.root(dev)?;
        let mut dir = match self.child(dev, &root, PRIV_ROOT)? {
            Some(dir) => dir,
            None => return Ok(Vec::new()),
        };
        let own = format!("{:X}.{:X}", node.obj, node.generation);
        for name in [XATTR_DIR, &own] {
            dir = match self.child(dev, &dir, name)? {
                Some(next) if next.attrs.kind == EntryKind::Dir => next,
                _ => return Ok(Vec::new()),
            };
        }
        let mut files = Vec::new();
        self.visit_dir(dev, &dir, |e| {
            if e.name != b"." && e.name != b".." {
                let name = String::from_utf8_lossy(e.name).into_owned();
                files.push((name, e.dir, e.obj));
            }
            true
        })?;
        let mut out = Vec::with_capacity(files.len());
        for (name, d, o) in files {
            let file = self.stat(dev, d, o)?;
            if file.attrs.kind != EntryKind::Regular {
                continue;
            }
            if file.attrs.size > MAX_XATTR + XATTR_HEADER as u64 {
                return Err(invalid("extended attribute too large"));
            }
            let mut value = self.read_whole(dev, &file)?;
            // An attribute whose body never reached the disk (the driver
            // does not order attribute data before the commit) has no
            // valid header; the driver fails to read it too.
            if value.len() < XATTR_HEADER || le32(&value, 0) != XATTR_MAGIC {
                continue;
            }
            value.drain(..XATTR_HEADER);
            out.push(XattrPair { name, value });
        }
        Ok(out)
    }

    /// Read a whole body whose size the caller has bounded.
    fn read_whole(&mut self, dev: &mut dyn BlockDevice, node: &Node) -> Result<Vec<u8>> {
        let mut body = Body::new(node);
        let mut out = vec![0; node.attrs.size as usize];
        let mut done = 0;
        while done < out.len() {
            done += self.read_body(dev, &mut body, &mut out[done..])?;
        }
        Ok(out)
    }

    /// Find what covers byte `pos` of an object's body.
    fn locate(&mut self, dev: &mut dyn BlockDevice, body: &Body, pos: u64) -> Result<Extent> {
        let bs = self.sb.block_size as u64;
        // Body items are keyed by the offset of their first byte plus one.
        let target = Key {
            dir: body.dir,
            obj: body.obj,
            off: pos.saturating_add(1),
            ty: TY_ANY,
        };
        if let Some((buf, item)) = self.find_le(dev, &target)?
            && (item.key.dir, item.key.obj) == (body.dir, body.obj)
            && item.key.off >= 1
        {
            let start = item.key.off - 1;
            let (span, kind) = match item.key.ty {
                TY_DIRECT => (item.len as u64, ExtentKind::Direct { buf, loc: item.loc }),
                TY_INDIRECT => (
                    (item.len / 4) as u64 * bs,
                    ExtentKind::Indirect { buf, loc: item.loc },
                ),
                _ => (0, ExtentKind::Hole),
            };
            let end = start.saturating_add(span);
            if pos < end {
                return Ok(Extent { start, end, kind });
            }
        }
        // Nothing stored here: zeros up to the next block boundary, where
        // the search starts over.
        Ok(Extent {
            start: pos,
            end: (pos / bs).saturating_add(1).saturating_mul(bs),
            kind: ExtentKind::Hole,
        })
    }

    /// Read from the current position of `body`; 0 only at its end.
    fn read_body(
        &mut self,
        dev: &mut dyn BlockDevice,
        body: &mut Body,
        out: &mut [u8],
    ) -> Result<usize> {
        let pos = body.pos;
        let want = body.len.saturating_sub(pos).min(out.len() as u64);
        if want == 0 {
            return Ok(0);
        }
        if !matches!(&body.extent, Some(e) if (e.start..e.end).contains(&pos)) {
            body.extent = Some(self.locate(dev, body, pos)?);
        }
        let Some(extent) = &body.extent else {
            return Err(invalid("file body not located"));
        };
        let rel = pos - extent.start;
        let mut n = want.min(extent.end - pos) as usize;
        match &extent.kind {
            ExtentKind::Hole => out[..n].fill(0),
            ExtentKind::Direct { buf, loc } => {
                // `locate` checked that `rel` lies inside the item.
                let at = loc + rel as usize;
                let src = buf.get(at..at + n);
                out[..n].copy_from_slice(src.ok_or_else(|| invalid("tail outside its leaf"))?);
            }
            ExtentKind::Indirect { buf, loc } => {
                let bs = self.sb.block_size;
                let index = (rel / bs as u64) as usize;
                let within = (rel % bs as u64) as usize;
                let pointer = |i: usize| le32(buf, loc + i * 4);
                let first = pointer(index);
                // Take a run of holes or of consecutive blocks in one go.
                // `n` already stops at the end of the item.
                let mut run = 1;
                while within + n > run * bs {
                    let next = pointer(index + run);
                    let follows = if first == 0 {
                        next == 0
                    } else {
                        self.overlay.is_empty() && u64::from(next) == u64::from(first) + run as u64
                    };
                    if !follows {
                        break;
                    }
                    run += 1;
                }
                n = n.min(run * bs - within);
                if first == 0 {
                    out[..n].fill(0);
                } else {
                    self.read_blocks(dev, first, within, &mut out[..n])?;
                }
            }
        }
        body.pos += n as u64;
        Ok(n)
    }
}

impl Body {
    fn new(node: &Node) -> Self {
        Self {
            dir: node.dir,
            obj: node.obj,
            len: node.attrs.size,
            pos: 0,
            extent: None,
        }
    }
}

/// Geometry of the journal ring.
struct Journal {
    /// First block of the ring on the journal device.
    first: u64,
    /// Blocks in the ring; the journal header follows them.
    size: u64,
    bs: usize,
    half: usize,
    trans_max: u64,
}

/// A transaction found in the journal.
struct Transaction {
    id: u32,
    mount: u32,
    /// Whether a matching commit block follows the logged blocks.
    committed: bool,
    /// Home location of each logged block.
    blocks: Vec<u32>,
}

impl Journal {
    /// Read ring block `index` (`size` is the journal header).
    fn read(&self, jdev: &mut dyn BlockDevice, index: u64, buf: &mut [u8]) -> Result<()> {
        jdev.read_at((self.first + index) * self.bs as u64, buf)
    }

    /// Decode the transaction whose description block is ring block `at`;
    /// `None` when that block does not start a plausible transaction.
    fn transaction(&self, jdev: &mut dyn BlockDevice, at: u64) -> Result<Option<Transaction>> {
        let mut desc = vec![0; self.bs];
        self.read(jdev, at, &mut desc)?;
        if desc.get(self.bs - 12..self.bs - 4) != Some(DESC_MAGIC) {
            return Ok(None);
        }
        let (id, len, mount) = (le32(&desc, 0), le32(&desc, 4), le32(&desc, 8));
        let count = len as usize;
        if len == 0
            || u64::from(len) > self.trans_max
            || u64::from(len) + 2 > self.size
            || count > self.half * 2
        {
            return Ok(None);
        }
        let mut commit = vec![0; self.bs];
        self.read(jdev, (at + u64::from(len) + 1) % self.size, &mut commit)?;
        let committed = le32(&commit, 0) == id && le32(&commit, 4) == len;
        let blocks = (0..count)
            .map(|i| {
                if i < self.half {
                    le32(&desc, 12 + i * 4)
                } else {
                    le32(&commit, 8 + (i - self.half) * 4)
                }
            })
            .collect();
        Ok(Some(Transaction {
            id,
            mount,
            committed,
            blocks,
        }))
    }
}

/// A seekable ReiserFS file. Holes read as zeros.
pub struct FileReader<'a> {
    fs: &'a mut Reiserfs,
    dev: &'a mut dyn BlockDevice,
    body: Body,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.body.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.fs
            .read_body(self.dev, &mut self.body, buf)
            .map_err(io::Error::other)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.body.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.body.len) + i128::from(x),
        };
        self.body.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "reiserfs: invalid file offset")
        })?;
        Ok(self.body.pos)
    }
}
