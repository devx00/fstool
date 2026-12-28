//! Read IBM JFS (the Linux / OS/2 "JFS2" on-disk format, magic `JFS1`).
//!
//! All multi-byte fields are little-endian. The layout, in bytes from the
//! start of the aggregate (volume):
//!
//! ```text
//! 0x8000  primary superblock        0xF000  secondary superblock
//! 0x9000  aggregate inode map       0xB000  aggregate inode table
//! ```
//!
//! The aggregate inode table holds the "special" inodes: 2 is the block
//! allocation map and 16 describes the (only) fileset. The data of inode
//! 16 is the fileset inode map: a control page followed by 4 KiB inode
//! allocation groups (IAGs), each addressing 128 inode extents of 32
//! 512-byte inodes. A copy of the table lives at `s_ait2`; it is used
//! when the primary one is damaged.
//!
//! File data is described by an xtree (a B+-tree of extents keyed by file
//! block) rooted in the inode; directories are dtrees (B+-trees of
//! UCS-2LE names) rooted in the inode, with an optional index table that
//! maps stable readdir cookies to entries. Disk addresses are 40 bits
//! wide, counted in aggregate blocks of 512..4096 bytes.
//!
//! Names are 16-bit units. OS/2 and Linux mounts with `iocharset=utf8`
//! store UCS-2; a Linux mount without `iocharset` (the default) stores one
//! byte of the name per unit, usually UTF-8. [`NameEncoding::Auto`] tells
//! the two apart per name. Volumes made with `jfs_mkfs -O` match names
//! case-insensitively.
//!
//! The journal is never replayed: metadata is read as found on disk, and
//! [`Jfs::log_dirty`] tells whether a replay was pending. An external
//! journal device is therefore not needed.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};
use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Jfs, "jfs", xattrs);

const MAGIC: &[u8; 4] = b"JFS1";
/// Byte offsets of the primary and secondary superblocks.
const SUPER1_OFF: u64 = 0x8000;
const SUPER2_OFF: u64 = 0xF000;
/// Bytes of the superblock this reader looks at.
const SUPER_LEN: usize = 184;
/// Byte offset of the primary aggregate inode table.
const AITBL_OFF: u64 = 0xB000;
/// Metadata page size (xtree pages, IAGs, map pages, log pages).
const PSIZE: usize = 4096;
/// On-disk inode size.
const DISIZE: usize = 512;
const INOS_PER_EXT: u32 = 32;
const L2_INOS_PER_IAG: u32 = 12;
/// Offset of the inode extent array inside an IAG.
const IAG_INOEXT: u64 = 3072;

/// Aggregate inode of the block allocation map.
const BMAP_I: u64 = 2;
/// Aggregate inode describing the fileset; also `di_fileset` of its inodes.
const FILESYSTEM_I: u32 = 16;
/// `di_fileset` of aggregate inodes.
const AGGREGATE_I: u32 = 1;
const ROOT_I: u32 = 2;

// Superblock `s_flag` bits.
const JFS_INLINELOG: u32 = 0x0000_0800;
const JFS_BAD_SAIT: u32 = 0x0001_0000;
const JFS_DIR_INDEX: u32 = 0x0020_0000;
const JFS_OS2: u32 = 0x4000_0000;
/// `s_state` of a cleanly unmounted aggregate.
const FM_CLEAN: u32 = 0;

const LOG_MAGIC: u32 = 0x8765_4321;
/// Log superblock state after a clean shutdown or a completed replay.
const LOG_REDONE: u32 = 1;

// Offsets inside the 512-byte inode.
const DI_FILESET: usize = 4;
const DI_NUMBER: usize = 8;
const DI_SIZE: usize = 24;
const DI_NBLOCKS: usize = 32;
const DI_NLINK: usize = 40;
const DI_UID: usize = 44;
const DI_GID: usize = 48;
const DI_MODE: usize = 52;
const DI_ATIME: usize = 56;
const DI_CTIME: usize = 64;
const DI_MTIME: usize = 72;
const DI_EA: usize = 104;
const DI_NEXT_INDEX: usize = 120;
/// Directory index table (or its xtree root) of a directory.
const DI_DIRTABLE: usize = 128;
/// dtree root of a directory, xtree root of anything else.
const DI_TREE: usize = 224;
/// Fast symlink target, inline file data, or the device number.
const DI_INLINE: usize = 256;
/// Inline extended attributes.
const DI_INLINE_EA: usize = 384;
/// Bytes of in-inode data (symlink target or inline file body).
const IDATASIZE: usize = 256;
const INLINE_EA_SIZE: usize = 128;

// `dxd_t` / B+-tree root flags.
const DXD_INDEX: u8 = 0x80;
const DXD_INLINE: u8 = 0x40;
const DXD_EXTENT: u8 = 0x20;
const BT_LEAF: u8 = 0x02;
const BT_INTERNAL: u8 = 0x04;
/// Extent allocated but never written: reads as zeros.
const XAD_NOTRECORDED: u8 = 0x08;

const XAD_SIZE: usize = 16;
/// First extent slot of an xtree page; the header takes two.
const XT_FIRST: usize = 2;
const XT_ROOT_BYTES: usize = 288;
/// The xtree root of a directory's index table shares the table's space.
const XT_DIR_ROOT_BYTES: usize = 96;
/// Deepest accepted xtree / dtree. A 40-bit address space needs far less.
const MAX_DEPTH: usize = 16;

const DT_SLOT: usize = 32;
const DT_ROOT_SLOTS: usize = 9;
/// Name characters in the head slot of a leaf entry.
const DT_HEAD_CHARS: usize = 11;
const DT_HEAD_CHARS_LEGACY: usize = 13;
/// Name characters in a continuation slot.
const DT_SLOT_CHARS: usize = 15;
/// Entries the in-inode directory index table holds.
const INLINE_DIRTABLE: u32 = 12;
/// Cookies 0 and 1 stand for `.` and `..`.
const DIR_INDEX_FIRST: u32 = 2;
const DIR_INDEX_VALID: u8 = 1;

const NAME_MAX: u32 = 255;
/// Longest accepted symlink target.
const MAX_SYMLINK: u64 = 65536;
/// Largest accepted extended attribute list (the format's limit is 64 KiB
/// of values plus headers).
const MAX_EA: u64 = 1 << 20;

const S_IFMT: u32 = 0o170000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("jfs: {reason}"))
}

fn le16(buf: &[u8], off: usize) -> u16 {
    let mut b = [0; 2];
    if let Some(src) = buf.get(off..off.saturating_add(2)) {
        b.copy_from_slice(src);
    }
    u16::from_le_bytes(b)
}

fn le32(buf: &[u8], off: usize) -> u32 {
    let mut b = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        b.copy_from_slice(src);
    }
    u32::from_le_bytes(b)
}

fn le64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0; 8];
    if let Some(src) = buf.get(off..off.saturating_add(8)) {
        b.copy_from_slice(src);
    }
    u64::from_le_bytes(b)
}

fn byte(buf: &[u8], off: usize) -> u8 {
    buf.get(off).copied().unwrap_or(0)
}

/// Decode a `pxd_t` at `off`: a 24-bit length and a 40-bit address, both
/// in aggregate blocks. Returns `(address, length)`.
fn pxd(buf: &[u8], off: usize) -> (u64, u32) {
    let len_addr = le32(buf, off);
    let addr = (u64::from(len_addr >> 24) << 32) | u64::from(le32(buf, off + 4));
    (addr, len_addr & 0x00ff_ffff)
}

/// File block offset of the extent descriptor (`xad_t`) in slot `i`.
fn xad_off(page: &[u8], i: usize) -> u64 {
    let at = i * XAD_SIZE;
    (u64::from(byte(page, at + 3)) << 32) | u64::from(le32(page, at + 4))
}

/// Upper-case one character the way a case-insensitive (OS/2) volume
/// folds names: one-to-one mappings only.
fn fold(c: char) -> char {
    let mut up = c.to_uppercase();
    match (up.next(), up.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// How the 16-bit units of directory entry names are interpreted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NameEncoding {
    /// Per name: UTF-8 bytes when every unit is below 256 and together
    /// they form valid UTF-8, UCS-2 otherwise.
    #[default]
    Auto,
    /// UCS-2 / UTF-16, as written by OS/2 and by Linux mounts with
    /// `iocharset=utf8`.
    Ucs2,
    /// One byte of the name per unit, as written by Linux mounts without
    /// an `iocharset` (the default): the bytes are usually UTF-8.
    Bytes,
}

/// Choices the image cannot make by itself; see [`Jfs::open_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Interpretation of name units; detected per name by default.
    pub names: NameEncoding,
}

/// Turn the stored units of a name into a string, lossily.
fn decode_name(units: &[u16], encoding: NameEncoding) -> String {
    if encoding != NameEncoding::Ucs2 && units.iter().all(|&u| u < 0x100) {
        let bytes: Vec<u8> = units.iter().map(|&u| u as u8).collect();
        match String::from_utf8(bytes) {
            Ok(s) => return s,
            Err(e) if encoding == NameEncoding::Bytes => {
                return String::from_utf8_lossy(e.as_bytes()).into_owned();
            }
            // Not UTF-8: these are Latin-1 characters stored as UCS-2.
            Err(_) => {}
        }
    }
    String::from_utf16_lossy(units)
}

/// Whether a stored name is the path component `part`, optionally
/// ignoring case.
fn name_matches(units: &[u16], part: &str, encoding: NameEncoding, fold_case: bool) -> bool {
    if units.iter().all(|&u| u < 0x80) {
        // Plain ASCII means the same in every encoding.
        let part = part.as_bytes();
        return units.len() == part.len()
            && units.iter().zip(part).all(|(&u, &p)| {
                let u = u as u8;
                u == p || (fold_case && u.eq_ignore_ascii_case(&p))
            });
    }
    let name = decode_name(units, encoding);
    name == part || (fold_case && name.chars().map(fold).eq(part.chars().map(fold)))
}

/// What a reader needs to turn block numbers into device reads.
#[derive(Clone, Copy)]
struct Geo {
    l2bsize: u32,
    /// Device size in bytes; nothing is read past it.
    total: u64,
}

impl Geo {
    fn bsize(self) -> u64 {
        1 << self.l2bsize
    }

    fn bytes(self, blocks: u64) -> Result<u64> {
        blocks
            .checked_mul(self.bsize())
            .ok_or_else(|| invalid("block address overflow"))
    }

    fn read(self, dev: &mut dyn BlockDevice, off: u64, buf: &mut [u8]) -> Result<()> {
        match off.checked_add(buf.len() as u64) {
            Some(end) if end <= self.total => dev.read_at(off, buf),
            _ => Err(invalid("read past the end of the device")),
        }
    }
}

/// The in-inode root page of an xtree.
#[derive(Clone)]
struct XtRoot {
    raw: [u8; XT_ROOT_BYTES],
    /// Valid bytes of `raw`.
    len: usize,
}

impl XtRoot {
    fn new(src: &[u8]) -> Self {
        let mut raw = [0; XT_ROOT_BYTES];
        let len = src.len().min(XT_ROOT_BYTES);
        if let Some(src) = src.get(..len) {
            raw[..len].copy_from_slice(src);
        }
        Self { raw, len }
    }
}

/// A run of consecutive file blocks that are either all mapped to
/// consecutive disk blocks or all unmapped.
#[derive(Clone, Copy)]
struct Run {
    /// First file block of the run.
    start: u64,
    /// One past the last file block.
    end: u64,
    /// Disk block of `start`; `None` for a hole or an unwritten extent.
    addr: Option<u64>,
}

/// Find the run containing file block `blk`. `scratch` is reused for the
/// tree pages below the root.
fn xt_lookup(
    geo: Geo,
    dev: &mut dyn BlockDevice,
    root: &XtRoot,
    blk: u64,
    scratch: &mut Vec<u8>,
) -> Result<Run> {
    let mut in_root = true;
    // Smallest key known to lie right of `blk`: where a hole must end.
    let mut upper = u64::MAX;
    for _ in 0..MAX_DEPTH {
        let page: &[u8] = if in_root {
            root.raw.get(..root.len).unwrap_or(&[])
        } else {
            scratch
        };
        let flag = byte(page, 16);
        let next = usize::from(le16(page, 18));
        if next < XT_FIRST || next.saturating_mul(XAD_SIZE) > page.len() {
            return Err(invalid("bad xtree page header"));
        }
        // First slot whose offset is beyond `blk`.
        let (mut lo, mut hi) = (XT_FIRST, next);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if xad_off(page, mid) <= blk {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < next {
            upper = upper.min(xad_off(page, lo));
        }
        let hole = |start: u64| {
            if upper > blk {
                Ok(Run {
                    start,
                    end: upper,
                    addr: None,
                })
            } else {
                Err(invalid("unsorted xtree"))
            }
        };
        if lo == XT_FIRST {
            return hole(blk);
        }
        let at = (lo - 1) * XAD_SIZE;
        let off = xad_off(page, lo - 1);
        let (addr, len) = pxd(page, at + 8);
        if flag & BT_LEAF != 0 {
            let len = u64::from(len);
            if blk - off >= len {
                return hole(blk);
            }
            let unwritten = byte(page, at) & XAD_NOTRECORDED != 0;
            return Ok(Run {
                start: off,
                end: off + len,
                addr: (!unwritten).then_some(addr),
            });
        }
        if flag & BT_INTERNAL == 0 {
            return Err(invalid("xtree page is neither leaf nor internal"));
        }
        let at = geo.bytes(addr)?;
        scratch.resize(PSIZE, 0);
        geo.read(dev, at, scratch)?;
        in_root = false;
    }
    Err(invalid("xtree too deep"))
}

/// Read `buf` at byte `pos` of the file mapped by `root`; holes read as
/// zeros. `run` caches the mapping between calls.
fn xt_read(
    geo: Geo,
    dev: &mut dyn BlockDevice,
    root: &XtRoot,
    mut pos: u64,
    mut buf: &mut [u8],
    run: &mut Option<Run>,
    scratch: &mut Vec<u8>,
) -> Result<()> {
    while !buf.is_empty() {
        let blk = pos >> geo.l2bsize;
        let r = match *run {
            Some(r) if r.start <= blk && blk < r.end => r,
            _ => {
                let r = xt_lookup(geo, dev, root, blk, scratch)?;
                *run = Some(r);
                r
            }
        };
        let run_end = r.end.saturating_mul(geo.bsize());
        let n = run_end.saturating_sub(pos).min(buf.len() as u64) as usize;
        let (now, rest) = buf.split_at_mut(n);
        match r.addr {
            Some(addr) => {
                let block = addr
                    .checked_add(blk - r.start)
                    .ok_or_else(|| invalid("block address overflow"))?;
                let at = geo
                    .bytes(block)?
                    .checked_add(pos & (geo.bsize() - 1))
                    .ok_or_else(|| invalid("block address overflow"))?;
                geo.read(dev, at, now)?;
            }
            None => now.fill(0),
        }
        pos += n as u64;
        buf = rest;
    }
    Ok(())
}

/// One inode, as stored.
struct Inode {
    attrs: FileAttrs,
    raw: [u8; DISIZE],
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.attrs.kind == EntryKind::Dir
    }

    /// The xtree rooted at the usual place (files, long symlinks, maps).
    fn xtree(&self) -> XtRoot {
        XtRoot::new(&self.raw[DI_TREE..])
    }
}

/// A leaf entry handed to directory visitors.
struct RawEntry<'a> {
    inode: u32,
    name: &'a [u16],
}

/// A parsed dtree page: the root inside an inode or a page on disk.
struct DtPage<'a> {
    raw: &'a [u8],
    leaf: bool,
    /// Slots in the page, header included.
    slots: usize,
    /// Sorted slot numbers of the entries.
    stbl: &'a [u8],
}

impl<'a> DtPage<'a> {
    fn parse(raw: &'a [u8], root: bool) -> Result<Self> {
        let flag = byte(raw, 16);
        let leaf = match (flag & BT_LEAF != 0, flag & BT_INTERNAL != 0) {
            (true, false) => true,
            (false, true) => false,
            _ => return Err(invalid("dtree page is neither leaf nor internal")),
        };
        let count = usize::from(byte(raw, 17));
        let (slots, stbl_at) = if root {
            (DT_ROOT_SLOTS, 24)
        } else {
            (
                usize::from(byte(raw, 20)),
                usize::from(byte(raw, 21)) * DT_SLOT,
            )
        };
        if slots * DT_SLOT > raw.len() || count > slots {
            return Err(invalid("bad dtree page header"));
        }
        let stbl = raw
            .get(stbl_at..stbl_at + count)
            .ok_or_else(|| invalid("dtree slot table outside its page"))?;
        Ok(Self {
            raw,
            leaf,
            slots,
            stbl,
        })
    }

    /// The 32 bytes of slot `n`; slot 0 is the header.
    fn slot(&self, n: u8) -> Result<&'a [u8]> {
        let n = usize::from(n);
        if n == 0 || n >= self.slots {
            return Err(invalid("dtree slot out of range"));
        }
        self.raw
            .get(n * DT_SLOT..(n + 1) * DT_SLOT)
            .ok_or_else(|| invalid("dtree slot out of range"))
    }

    /// Decode the leaf entry in slot `n`: inode, directory index, and the
    /// name collected into `name`.
    fn leaf_entry(&self, n: u8, head_chars: usize, name: &mut Vec<u16>) -> Result<(u32, u32)> {
        let head = self.slot(n)?;
        let mut left = usize::from(byte(head, 5));
        let mut next = byte(head, 4);
        name.clear();
        let take = left.min(head_chars);
        name.extend((0..take).map(|i| le16(head, 6 + 2 * i)));
        left -= take;
        // Each continuation slot shortens `left`, so the chain is bounded
        // by the 255-character name limit.
        while left > 0 {
            let s = self.slot(next)?;
            let take = left.min(DT_SLOT_CHARS);
            name.extend((0..take).map(|i| le16(s, 2 + 2 * i)));
            left -= take;
            next = byte(s, 0);
        }
        Ok((le32(head, 0), le32(head, 28)))
    }
}

/// Where the journal of a volume lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLocation {
    /// Inside the aggregate, at this byte range.
    Inline { offset: u64, len: u64 },
    /// On a separate device identified by this UUID.
    External { uuid: [u8; 16] },
}

/// An opened JFS volume.
pub struct Jfs {
    geo: Geo,
    version: u32,
    flags: u32,
    state: u32,
    label: String,
    uuid: [u8; 16],
    log: LogLocation,
    log_dirty: bool,
    names: NameEncoding,
    /// xtree of the fileset inode map.
    imap: XtRoot,
    imap_size: u64,
    stats: StatFs,
    /// Mapping cache and page buffer for inode map reads.
    imap_run: Option<Run>,
    scratch: Vec<u8>,
}

/// Read and sanity-check the superblock at `off`.
fn read_super(dev: &mut dyn BlockDevice, off: u64) -> Result<Option<[u8; SUPER_LEN]>> {
    let mut sb = [0; SUPER_LEN];
    match off.checked_add(SUPER_LEN as u64) {
        Some(end) if end <= dev.total_size() => dev.read_at(off, &mut sb)?,
        _ => return Ok(None),
    }
    let bsize = le32(&sb, 16);
    let ok = &sb[..4] == MAGIC
        && matches!(le32(&sb, 4), 1 | 2)
        && matches!(bsize, 512 | 1024 | 2048 | 4096)
        && u32::from(le16(&sb, 20)) == bsize.trailing_zeros();
    Ok(ok.then_some(sb))
}

/// Whether the device carries a JFS superblock (primary or secondary).
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(read_super(dev, SUPER1_OFF)?.is_some() || read_super(dev, SUPER2_OFF)?.is_some())
}

/// Open a JFS volume; see [`Jfs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Jfs> {
    Jfs::open(dev)
}

impl Jfs {
    /// Open a JFS volume. The secondary superblock and the secondary
    /// aggregate inode table are used when the primary copies are
    /// damaged. The journal is not replayed; see [`Jfs::log_dirty`].
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// As [`Jfs::open`], with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let sb = match read_super(dev, SUPER1_OFF)? {
            Some(sb) => sb,
            None => read_super(dev, SUPER2_OFF)?.ok_or_else(|| invalid("no valid superblock"))?,
        };
        let geo = Geo {
            l2bsize: u32::from(le16(&sb, 20)),
            total: dev.total_size(),
        };
        let flags = le32(&sb, 36);
        let state = le32(&sb, 40);

        let (log_addr, log_len) = pxd(&sb, 72);
        let mut log_dirty = state != FM_CLEAN;
        let log = if flags & JFS_INLINELOG != 0 {
            let offset = geo.bytes(log_addr)?;
            let len = geo.bytes(u64::from(log_len))?;
            // The log superblock is the second page of the log. A log
            // that cannot be read does not prevent reading the volume.
            let mut ls = [0; 32];
            let at = offset.saturating_add(PSIZE as u64);
            if geo.read(dev, at, &mut ls).is_ok() && le32(&ls, 0) == LOG_MAGIC {
                log_dirty |= le32(&ls, 28) != LOG_REDONE;
            }
            LogLocation::Inline { offset, len }
        } else {
            let mut uuid = [0; 16];
            uuid.copy_from_slice(&sb[168..184]);
            LogLocation::External { uuid }
        };

        let mut label: &[u8] = &sb[152..168];
        if label[0] == 0 {
            // Volumes older than the 16-byte label carry an 11-byte one.
            label = &sb[101..112];
        }
        let label = label.split(|&b| b == 0).next().unwrap_or(&[]);
        let mut uuid = [0; 16];
        uuid.copy_from_slice(&sb[136..152]);

        // Aggregate inode tables: the fixed primary one, then the copy.
        let mut tables = vec![AITBL_OFF];
        if flags & JFS_BAD_SAIT == 0 {
            tables.push(geo.bytes(pxd(&sb, 48).0)?);
        }
        let mut found = None;
        let mut err = invalid("no aggregate inode table");
        for table in tables {
            match Self::fileset(geo, dev, table) {
                Ok(f) => {
                    found = Some((table, f));
                    break;
                }
                Err(e) => err = e,
            }
        }
        let Some((table, (imap, imap_size, numinos, numfree, l2nbperiext))) = found else {
            return Err(err);
        };

        // Block map control page: total and free block counts.
        let total_blocks = geo.total >> geo.l2bsize;
        let mut scratch = Vec::new();
        let mut dbmap = [0; 16];
        let (blocks, free) = match Self::special(geo, dev, table, BMAP_I).and_then(|ino| {
            xt_read(
                geo,
                dev,
                &XtRoot::new(&ino[DI_TREE..]),
                0,
                &mut dbmap,
                &mut None,
                &mut scratch,
            )
        }) {
            Ok(()) => {
                let blocks = le64(&dbmap, 0).min(total_blocks);
                (blocks, le64(&dbmap, 8).min(blocks))
            }
            // s_size counts 512-byte units.
            Err(_) => ((le64(&sb, 8) >> (geo.l2bsize - 9)).min(total_blocks), 0),
        };
        // As the Linux driver: every free block could still become inodes.
        let used = u64::from(numinos.saturating_sub(numfree));
        let inodes = (u64::from(numinos)
            + ((free >> l2nbperiext.min(63)) << INOS_PER_EXT.trailing_zeros()))
        .min(u64::from(u32::MAX));

        let mut fs = Self {
            geo,
            version: le32(&sb, 4),
            flags,
            state,
            label: String::from_utf8_lossy(label).into_owned(),
            uuid,
            log,
            log_dirty,
            names: options.names,
            imap,
            imap_size,
            stats: StatFs {
                block_size: 1 << geo.l2bsize,
                blocks,
                blocks_free: free,
                blocks_avail: free,
                inodes,
                inodes_free: inodes.saturating_sub(used),
                name_max: NAME_MAX,
            },
            imap_run: None,
            scratch,
        };
        if !fs.inode(dev, ROOT_I)?.is_dir() {
            return Err(invalid("root is not a directory"));
        }
        Ok(fs)
    }

    /// Read aggregate inode `n` from the table at byte `table`.
    fn special(geo: Geo, dev: &mut dyn BlockDevice, table: u64, n: u64) -> Result<[u8; DISIZE]> {
        let mut raw = [0; DISIZE];
        let at = table
            .checked_add(n * DISIZE as u64)
            .ok_or_else(|| invalid("aggregate inode table address overflow"))?;
        geo.read(dev, at, &mut raw)?;
        if u64::from(le32(&raw, DI_NUMBER)) != n || le32(&raw, DI_FILESET) != AGGREGATE_I {
            return Err(invalid("bad aggregate inode"));
        }
        Ok(raw)
    }

    /// Load the fileset inode from the table at byte `table` and read the
    /// control page of its inode map. Returns the map's xtree and size,
    /// the inode counts (total, free) and log2 of the blocks per extent.
    fn fileset(
        geo: Geo,
        dev: &mut dyn BlockDevice,
        table: u64,
    ) -> Result<(XtRoot, u64, u32, u32, u32)> {
        let raw = Self::special(geo, dev, table, u64::from(FILESYSTEM_I))?;
        let imap = XtRoot::new(&raw[DI_TREE..]);
        let size = le64(&raw, DI_SIZE);
        if size < 2 * PSIZE as u64 {
            return Err(invalid("fileset inode map too small"));
        }
        let mut ctl = [0; 24];
        xt_read(geo, dev, &imap, 0, &mut ctl, &mut None, &mut Vec::new())?;
        Ok((imap, size, le32(&ctl, 8), le32(&ctl, 12), le32(&ctl, 20)))
    }

    /// Volume label from the superblock.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Volume UUID from the superblock.
    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    /// On-disk format version (1 or 2).
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Aggregate block size in bytes (512..4096).
    pub fn block_size(&self) -> u32 {
        1 << self.geo.l2bsize
    }

    /// Whether names are matched case-insensitively (the OS/2 flavour).
    /// Listings always show names as stored.
    pub fn case_insensitive(&self) -> bool {
        self.flags & JFS_OS2 != 0
    }

    /// Whether directories carry the index table (stable readdir cookies).
    pub fn has_dir_index(&self) -> bool {
        self.flags & JFS_DIR_INDEX != 0
    }

    /// Where the journal lives. It is never read beyond its superblock.
    pub fn log_location(&self) -> LogLocation {
        self.log
    }

    /// Whether the volume was not cleanly unmounted, so that the journal
    /// may hold changes that were never applied. The volume is read as
    /// found on disk either way. Decided from the superblock state and,
    /// for an inline journal, the journal's own superblock.
    pub fn log_dirty(&self) -> bool {
        self.log_dirty
    }

    /// Raw `s_state` of the superblock (0 = clean).
    pub fn state(&self) -> u32 {
        self.state
    }

    fn stats(&self) -> StatFs {
        self.stats
    }

    /// Load fileset inode `ino` through the inode allocation map.
    fn inode(&mut self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Inode> {
        let iag = u64::from(ino >> L2_INOS_PER_IAG);
        let ext = u64::from((ino & ((1 << L2_INOS_PER_IAG) - 1)) / INOS_PER_EXT);
        // The map starts with a control page; IAG n is page n + 1.
        let page = (iag + 1) * PSIZE as u64;
        if page + PSIZE as u64 > self.imap_size {
            return Err(invalid("inode number outside the inode map"));
        }
        let mut ixpxd = [0; 8];
        xt_read(
            self.geo,
            dev,
            &self.imap,
            page + IAG_INOEXT + ext * 8,
            &mut ixpxd,
            &mut self.imap_run,
            &mut self.scratch,
        )?;
        let (addr, len) = pxd(&ixpxd, 0);
        if addr == 0 || len == 0 {
            return Err(invalid("inode extent not allocated"));
        }
        let at = self
            .geo
            .bytes(addr)?
            .checked_add(u64::from(ino % INOS_PER_EXT) * DISIZE as u64)
            .ok_or_else(|| invalid("block address overflow"))?;
        let mut raw = [0; DISIZE];
        self.geo.read(dev, at, &mut raw)?;
        if le32(&raw, DI_NUMBER) != ino || le32(&raw, DI_FILESET) != FILESYSTEM_I {
            return Err(invalid("inode does not match its number"));
        }
        let nlink = le32(&raw, DI_NLINK);
        if nlink == 0 {
            return Err(invalid("directory entry points at a free inode"));
        }
        let mode = le32(&raw, DI_MODE);
        let kind = match mode & S_IFMT {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => return Err(invalid("unknown file type")),
        };
        let rdev = if matches!(kind, EntryKind::Char | EntryKind::Block) {
            // Stored in the kernel's 32-bit dev_t encoding.
            le32(&raw, DI_INLINE)
        } else {
            0
        };
        Ok(Inode {
            attrs: FileAttrs {
                kind,
                mode: (mode & 0o7777) as u16,
                uid: le32(&raw, DI_UID),
                gid: le32(&raw, DI_GID),
                size: le64(&raw, DI_SIZE),
                blocks: le64(&raw, DI_NBLOCKS)
                    .saturating_mul(self.geo.bsize())
                    .div_ceil(512),
                nlink,
                atime: le32(&raw, DI_ATIME),
                mtime: le32(&raw, DI_MTIME),
                ctime: le32(&raw, DI_CTIME),
                rdev,
                inode: ino,
            },
            raw,
        })
    }

    fn head_chars(&self) -> usize {
        if self.has_dir_index() {
            DT_HEAD_CHARS
        } else {
            DT_HEAD_CHARS_LEGACY
        }
    }

    /// Read the dtree page at block `addr`, `len` blocks long.
    fn dt_page(&self, dev: &mut dyn BlockDevice, addr: u64, len: u32) -> Result<Vec<u8>> {
        let bytes = self.geo.bytes(u64::from(len))?;
        if bytes == 0 || bytes > PSIZE as u64 {
            return Err(invalid("bad dtree page size"));
        }
        let mut page = vec![0; bytes as usize];
        self.geo.read(dev, self.geo.bytes(addr)?, &mut page)?;
        Ok(page)
    }

    /// Visit the entries below one dtree page in name order. Returns
    /// `false` once the callback asked to stop.
    fn dt_walk(
        &self,
        dev: &mut dyn BlockDevice,
        raw: &[u8],
        depth: usize,
        seen: &mut HashSet<u64>,
        name: &mut Vec<u16>,
        f: &mut dyn FnMut(RawEntry<'_>) -> Result<bool>,
    ) -> Result<bool> {
        let page = DtPage::parse(raw, depth == 0)?;
        for &n in page.stbl {
            if page.leaf {
                let (inode, _) = page.leaf_entry(n, self.head_chars(), name)?;
                if !f(RawEntry { inode, name })? {
                    return Ok(false);
                }
                continue;
            }
            if depth + 1 >= MAX_DEPTH {
                return Err(invalid("dtree too deep"));
            }
            let (addr, len) = pxd(page.slot(n)?, 0);
            if !seen.insert(addr) {
                return Err(invalid("dtree loop"));
            }
            let child = self.dt_page(dev, addr, len)?;
            if !self.dt_walk(dev, &child, depth + 1, seen, name, f)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Visit every entry of `dir` in name order until the callback
    /// returns `false`.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        f: &mut dyn FnMut(RawEntry<'_>) -> Result<bool>,
    ) -> Result<()> {
        if !dir.is_dir() {
            return Err(Error::InvalidArgument("jfs: not a directory".into()));
        }
        let mut seen = HashSet::new();
        let mut name = Vec::new();
        self.dt_walk(dev, &dir.raw[DI_TREE..], 0, &mut seen, &mut name, f)?;
        Ok(())
    }

    /// Resolve a path without following symlinks. Names match exactly,
    /// or ignoring case on a case-insensitive volume.
    fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        let (names, fold_case) = (self.names, self.case_insensitive());
        let mut node = self.inode(dev, ROOT_I)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let ino = if part == ".." {
                if !node.is_dir() {
                    return Err(Error::InvalidArgument("jfs: not a directory".into()));
                }
                // The dtree root records the parent directory.
                le32(&node.raw, DI_TREE + 20)
            } else {
                let mut found = None;
                self.visit_dir(dev, &node, &mut |e| {
                    if name_matches(e.name, part, names, fold_case) {
                        found = Some(e.inode);
                    }
                    Ok(found.is_none())
                })?;
                found.ok_or_else(|| Error::InvalidArgument(format!("jfs: missing {path:?}")))?
            };
            node = self.inode(dev, ino)?;
        }
        Ok(node)
    }

    /// List the children of a directory in on-disk (name) order.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut raw = Vec::new();
        self.visit_dir(dev, &dir, &mut |e| {
            raw.push((decode_name(e.name, self.names), e.inode));
            Ok(true)
        })?;
        let mut entries = Vec::with_capacity(raw.len());
        for (name, inode) in raw {
            let a = self.inode(dev, inode)?.attrs;
            entries.push(DirEntry {
                name,
                inode,
                kind: a.kind,
                size: if a.kind == EntryKind::Regular {
                    a.size
                } else {
                    0
                },
            });
        }
        Ok(entries)
    }

    /// One past the highest directory index (readdir cookie) the
    /// directory has handed out; cookies start at 2. Zero on a volume
    /// without directory indexes.
    pub fn dir_index_end(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        let dir = self.lookup(dev, path)?;
        if !dir.is_dir() {
            return Err(Error::InvalidArgument("jfs: not a directory".into()));
        }
        if !self.has_dir_index() {
            return Ok(0);
        }
        Ok(le32(&dir.raw, DI_NEXT_INDEX).max(DIR_INDEX_FIRST))
    }

    /// Resolve a directory index (readdir cookie) through the directory's
    /// index table. `None` when the cookie is unused or was freed.
    pub fn dir_entry_by_index(
        &mut self,
        dev: &mut dyn BlockDevice,
        path: &str,
        index: u32,
    ) -> Result<Option<DirEntry>> {
        let end = self.dir_index_end(dev, path)?;
        if index < DIR_INDEX_FIRST || index >= end {
            return Ok(None);
        }
        let dir = self.lookup(dev, path)?;
        let at = u64::from(index - DIR_INDEX_FIRST) * 8;
        let mut slot = [0; 8];
        if end - DIR_INDEX_FIRST <= INLINE_DIRTABLE {
            let at = DI_DIRTABLE + at as usize;
            slot.copy_from_slice(&dir.raw[at..at + 8]);
        } else {
            // The table outgrew the inode: it is a file whose xtree root
            // took the table's place.
            let root = XtRoot::new(&dir.raw[DI_DIRTABLE..DI_DIRTABLE + XT_DIR_ROOT_BYTES]);
            let mut scratch = Vec::new();
            xt_read(self.geo, dev, &root, at, &mut slot, &mut None, &mut scratch)?;
        }
        if slot[1] != DIR_INDEX_VALID {
            return Ok(None);
        }
        let addr = (u64::from(slot[3]) << 32) | u64::from(le32(&slot, 4));
        let page;
        let raw: &[u8] = if addr == 0 {
            &dir.raw[DI_TREE..]
        } else {
            // The page header records the page's own extent.
            let mut head = [0; DT_SLOT];
            self.geo.read(dev, self.geo.bytes(addr)?, &mut head)?;
            page = self.dt_page(dev, addr, pxd(&head, 24).1)?;
            &page
        };
        let parsed = DtPage::parse(raw, addr == 0)?;
        // The table records the entry's position in the sorted slot table.
        let Some(&n) = parsed
            .stbl
            .get(usize::from(slot[2]))
            .filter(|_| parsed.leaf)
        else {
            return Err(invalid("directory index points at no entry"));
        };
        let mut name = Vec::new();
        let (inode, stored) = parsed.leaf_entry(n, self.head_chars(), &mut name)?;
        if stored != index {
            return Err(invalid("directory index does not match its entry"));
        }
        let a = self.inode(dev, inode)?.attrs;
        Ok(Some(DirEntry {
            name: decode_name(&name, self.names),
            inode,
            kind: a.kind,
            size: if a.kind == EntryKind::Regular {
                a.size
            } else {
                0
            },
        }))
    }

    /// Open a streaming, seekable regular-file reader. Holes and
    /// unwritten extents read as zeros.
    pub fn open_file_reader<'a>(
        &mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "jfs: expected a regular file".into(),
            ));
        }
        let len = node.attrs.size;
        // The data descriptor shares its flag byte with the xtree header.
        let flag = node.raw[DI_TREE + 16];
        let source = if flag & DXD_INDEX == 0 && flag & DXD_INLINE != 0 {
            if len > IDATASIZE as u64 {
                return Err(invalid("inline file data larger than the inode"));
            }
            let mut data = [0; IDATASIZE];
            data.copy_from_slice(&node.raw[DI_INLINE..]);
            Source::Inline(data)
        } else {
            Source::Tree(node.xtree())
        };
        Ok(FileReader {
            dev,
            geo: self.geo,
            source,
            len,
            pos: 0,
            run: None,
            scratch: Vec::new(),
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "jfs: expected a symbolic link".into(),
            ));
        }
        let size = node.attrs.size;
        if size > MAX_SYMLINK {
            return Err(invalid("symbolic link too long"));
        }
        let mut buf = vec![0; size as usize];
        if buf.len() < IDATASIZE {
            // Fast symlink: the target lives in the inode.
            buf.copy_from_slice(&node.raw[DI_INLINE..DI_INLINE + size as usize]);
        } else {
            let mut scratch = Vec::new();
            xt_read(
                self.geo,
                dev,
                &node.xtree(),
                0,
                &mut buf,
                &mut None,
                &mut scratch,
            )?;
        }
        if let Some(nul) = buf.iter().position(|&b| b == 0) {
            buf.truncate(nul);
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    /// Extended attributes of a path (the path itself, not a link
    /// target). Names in a Linux namespace (`user.`, `system.`,
    /// `security.`, `trusted.`) are returned as stored; any other name is
    /// an OS/2 attribute and gets the `os2.` prefix, as on Linux.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let node = self.lookup(dev, path)?;
        let flag = node.raw[DI_EA];
        let size = u64::from(le32(&node.raw, DI_EA + 4));
        let (addr, len) = pxd(&node.raw, DI_EA + 8);
        let list = if flag & DXD_INLINE != 0 {
            if size > INLINE_EA_SIZE as u64 {
                return Err(invalid("inline extended attributes larger than the inode"));
            }
            node.raw[DI_INLINE_EA..DI_INLINE_EA + size as usize].to_vec()
        } else if flag & DXD_EXTENT != 0 {
            if size > MAX_EA || size > self.geo.bytes(u64::from(len))? {
                return Err(invalid("bad extended attribute extent"));
            }
            let mut list = vec![0; size as usize];
            self.geo.read(dev, self.geo.bytes(addr)?, &mut list)?;
            list
        } else {
            return Ok(Vec::new());
        };
        if list.len() < 4 {
            return Ok(Vec::new());
        }
        // The list starts with its own length, header included.
        let end = le32(&list, 0) as usize;
        let list = list
            .get(..end)
            .ok_or_else(|| invalid("extended attribute list overruns its storage"))?;
        let bad = || invalid("truncated extended attribute");
        let mut out = Vec::new();
        let mut at = 4;
        while at < list.len() {
            // flag, name length, value length, name, NUL, value.
            let head = list.get(at..at + 4).ok_or_else(bad)?;
            let name_len = usize::from(head[1]);
            let value_len = usize::from(le16(head, 2));
            let name = list.get(at + 4..at + 4 + name_len).ok_or_else(bad)?;
            let value_at = at + 4 + name_len + 1;
            let value = list.get(value_at..value_at + value_len).ok_or_else(bad)?;
            let name = String::from_utf8_lossy(name);
            let known = ["user.", "system.", "security.", "trusted."]
                .iter()
                .any(|p| name.starts_with(p));
            out.push(XattrPair {
                name: if known {
                    name.into_owned()
                } else {
                    format!("os2.{name}")
                },
                value: value.to_vec(),
            });
            at = value_at + value_len;
        }
        Ok(out)
    }
}

enum Source {
    Tree(XtRoot),
    /// File body stored in the inode.
    Inline([u8; IDATASIZE]),
}

/// A seekable JFS file. Extents are resolved on demand, so opening a
/// heavily fragmented file costs nothing up front.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    geo: Geo,
    source: Source,
    len: u64,
    pos: u64,
    run: Option<Run>,
    scratch: Vec<u8>,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        let Some(buf) = buf.get_mut(..n) else {
            return Ok(0);
        };
        match &self.source {
            Source::Tree(root) => xt_read(
                self.geo,
                self.dev,
                root,
                self.pos,
                buf,
                &mut self.run,
                &mut self.scratch,
            )
            .map_err(io::Error::other)?,
            Source::Inline(data) => {
                // `len` was checked against the inline area on open.
                let at = self.pos as usize;
                match data.get(at..at + n) {
                    Some(src) => buf.copy_from_slice(src),
                    None => return Err(io::Error::other("jfs: inline data out of range")),
                }
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "jfs: invalid file offset"))?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pxd_addresses_are_40_bits() {
        // len 0x123456, address 0xAB_89ABCDEF.
        let raw = [0x56, 0x34, 0x12, 0xAB, 0xEF, 0xCD, 0xAB, 0x89];
        assert_eq!(pxd(&raw, 0), (0xAB_89AB_CDEF, 0x12_3456));
        // xad: flag, 2 reserved, off1, off2, then a pxd.
        let mut xad = [0u8; 48];
        xad[32 + 3] = 0x7F;
        xad[32 + 4..32 + 8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(xad_off(&xad, 2), 0x7F_DEAD_BEEF);
    }

    #[test]
    fn names_decode_and_match() {
        assert_eq!(fold('a'), 'A');
        assert_eq!(fold('ä'), 'Ä');
        assert_eq!(fold('п'), 'П');
        assert_eq!(fold('ß'), 'ß'); // no single upper-case form
        let ucs2 = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        let bytes = |s: &str| s.bytes().map(u16::from).collect::<Vec<_>>();
        use NameEncoding::{Auto, Bytes, Ucs2};
        assert!(name_matches(&ucs2("ReadMe.TXT"), "README.txt", Auto, true));
        assert!(!name_matches(
            &ucs2("ReadMe.TXT"),
            "README.txt",
            Auto,
            false
        ));
        assert!(!name_matches(&ucs2("abc"), "abcd", Auto, true));
        // The same name as written with and without iocharset=utf8.
        for enc in [Auto, Ucs2] {
            assert_eq!(decode_name(&ucs2("Grüße 漢"), enc), "Grüße 漢");
            assert!(name_matches(&ucs2("Grüße"), "GRÜßE", enc, true));
        }
        for enc in [Auto, Bytes] {
            assert_eq!(decode_name(&bytes("Grüße 漢"), enc), "Grüße 漢");
            assert!(name_matches(&bytes("Grüße"), "GRÜßE", enc, true));
            assert!(!name_matches(&bytes("Grüße"), "GRÜßE", enc, false));
        }
        // Latin-1 text that is not UTF-8 stays UCS-2 under detection.
        assert_eq!(decode_name(&ucs2("café"), Auto), "café");
        assert_eq!(decode_name(&ucs2("café"), Bytes), "caf\u{fffd}");
        assert_eq!(decode_name(&bytes("é"), Ucs2), "Ã©");
        // Unpaired surrogates are listed lossily.
        assert_eq!(decode_name(&[0x61, 0xD83D], Auto), "a\u{fffd}");
    }
}
