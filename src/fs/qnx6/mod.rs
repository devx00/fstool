//! Read QNX6 ("Power-Safe", `fs-qnx6.so`) filesystems.
//!
//! The filesystem is written in the byte order of the machine that
//! formatted it; the superblock magic tells which. Block sizes are powers
//! of two from 512 to 32768.
//!
//! ```text
//! 0x0000  boot block area (0x2000 bytes; absent on some partitions)
//! 0x2000  superblock 1 (512 bytes used, 0x1000 reserved)
//! 0x3000  block 0 of the data area (rounded up to a whole block for
//!         block sizes above 4096), `sb_num_blocks` blocks
//! ......  superblock 2, right behind the data area
//! ```
//!
//! The two superblocks alternate; the valid one (magic and CRC) with the
//! higher serial number is the stable state. A superblock carries root
//! nodes for three system files: the inode table, the block bitmap and
//! the long-filename table. A root node, like an inode, has a size, 16
//! block pointers and a level count: with level 0 the pointers name data
//! blocks, with level n they name blocks of pointers of level n - 1.
//! `0xffffffff` marks an unallocated pointer (a hole).
//!
//! Inodes are 128 bytes; inode `n` is entry `n - 1` of the inode table and
//! the root directory is inode 1. Directories are files of 32-byte
//! entries: an inode number, a length and up to 27 name bytes. A length
//! above 27 marks a long name: the entry then holds the index of a block
//! of the long-filename table (a 16-bit length followed by up to 510 name
//! bytes) and a checksum of the name.
//!
//! The Audi MMI 3G variant differs only in its superblock: it sits at
//! offset 0 with a shorter header, the data area starts at 0x1000, and
//! long names carry no checksum.
//!
//! The 16-bit field at inode offset 34, called `di_ext_mode` by the Linux
//! driver (which ignores it), is the link count on every image written by
//! QNX that was examined. Device numbers of special files are not
//! recoverable: no public description says where they are kept, and the
//! Linux driver reports 0 as well.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Qnx6, "qnx6");

const MAGIC: u32 = 0x6819_1122;
const SUPERBLOCK_SIZE: usize = 512;
/// Space reserved for a superblock in front of the data area.
const SUPERBLOCK_AREA: u64 = 0x1000;
const BOOT_AREA: u64 = 0x2000;
const INODE_SIZE: u64 = 128;
const DIR_ENTRY: usize = 32;
const POINTERS: usize = 16;
const MAX_LEVELS: u8 = 5;
const SHORT_NAME: usize = 27;
const LONG_NAME: usize = 510;
const HOLE: u32 = u32::MAX;
const MIN_BLOCK: u32 = 512;
const MAX_BLOCK: u32 = 32768;
/// Largest directory accepted, in bytes (a million entries).
const MAX_DIR_SIZE: u64 = 32 << 20;
const MAX_SYMLINK: u64 = 4096;
const ROOT_INODE: u32 = 1;

const S_IFMT: u16 = 0o170000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx6: {reason}"))
}

fn kind_of(mode: u16) -> EntryKind {
    match mode & S_IFMT {
        0o040000 => EntryKind::Dir,
        0o100000 => EntryKind::Regular,
        0o120000 => EntryKind::Symlink,
        0o020000 => EntryKind::Char,
        0o060000 => EntryKind::Block,
        0o010000 => EntryKind::Fifo,
        0o140000 => EntryKind::Socket,
        _ => EntryKind::Unknown,
    }
}

/// CRC-32 as the superblock uses it: polynomial 0x04c11db7, MSB first,
/// zero initial value, no final inversion.
fn crc32_be(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |mut crc, &b| {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
        crc
    })
}

/// Checksum a long directory entry stores for its name: rotate right by
/// one bit, add the next byte.
pub fn long_name_checksum(name: &[u8]) -> u32 {
    name.iter().fold(0u32, |crc, &b| {
        ((crc >> 1).wrapping_add(u32::from(b))) ^ if crc & 1 != 0 { 0x8000_0000 } else { 0 }
    })
}

/// Superblock layout to expect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Variant {
    /// Standard layout at 0x2000, then at 0, then the Audi MMI layout.
    #[default]
    Auto,
    /// Standard QNX6 superblock, behind a boot block area or at offset 0.
    Standard,
    /// Audi MMI 3G superblock at offset 0.
    Mmi,
}

/// Options for [`Qnx6::open_with`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub variant: Variant,
}

/// Size, block pointers and tree depth of a file or system file.
#[derive(Clone, Copy)]
struct Tree {
    size: u64,
    ptrs: [u32; POINTERS],
    levels: u8,
}

/// What the image needs to be read: byte order and block geometry.
#[derive(Clone, Copy)]
struct Geometry {
    be: bool,
    block_size: u32,
    /// log2 of the number of pointers in a block.
    ptr_bits: u32,
    /// Byte offset of block 0.
    data_start: u64,
    blocks: u64,
}

/// One cached block of leaf pointers, keyed by its block number.
struct PtrCache {
    block: Option<u32>,
    data: Vec<u8>,
}

impl PtrCache {
    fn new() -> Self {
        Self {
            block: None,
            data: Vec::new(),
        }
    }
}

/// Where a file block lives.
enum Mapped {
    /// Byte offset on the device.
    At(u64),
    /// Unallocated, together with this many following file blocks
    /// (the count includes the block asked for).
    Hole(u64),
}

impl Geometry {
    fn u16(&self, buf: &[u8], off: usize) -> u16 {
        let mut b = [0; 2];
        if let Some(src) = buf.get(off..off.saturating_add(2)) {
            b.copy_from_slice(src);
        }
        if self.be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    }

    fn u32(&self, buf: &[u8], off: usize) -> u32 {
        let mut b = [0; 4];
        if let Some(src) = buf.get(off..off.saturating_add(4)) {
            b.copy_from_slice(src);
        }
        if self.be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }

    fn u64(&self, buf: &[u8], off: usize) -> u64 {
        let mut b = [0; 8];
        if let Some(src) = buf.get(off..off.saturating_add(8)) {
            b.copy_from_slice(src);
        }
        if self.be {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    }

    /// Parse the 80-byte root node (or the same fields of an inode, whose
    /// pointers and level sit at other offsets).
    fn tree(&self, buf: &[u8], size: usize, ptrs: usize, levels: usize) -> Tree {
        let mut t = Tree {
            size: self.u64(buf, size),
            ptrs: [HOLE; POINTERS],
            levels: buf.get(levels).copied().unwrap_or(u8::MAX),
        };
        for (i, p) in t.ptrs.iter_mut().enumerate() {
            *p = self.u32(buf, ptrs + i * 4);
        }
        t
    }

    /// Byte offset of data block `block`.
    fn block_offset(&self, block: u32) -> Result<u64> {
        if u64::from(block) >= self.blocks {
            return Err(invalid("block pointer past the end of the filesystem"));
        }
        Ok(self.data_start + u64::from(block) * u64::from(self.block_size))
    }

    /// Number of file blocks one pointer of the given level spans.
    fn span(&self, level: u32) -> u64 {
        1u64.checked_shl(self.ptr_bits * level).unwrap_or(u64::MAX)
    }

    /// Locate file block `block` of `tree`.
    fn map(
        &self,
        dev: &mut dyn BlockDevice,
        tree: &Tree,
        cache: &mut PtrCache,
        block: u64,
    ) -> Result<Mapped> {
        if tree.levels > MAX_LEVELS {
            return Err(invalid("too many block pointer levels"));
        }
        let levels = u32::from(tree.levels);
        let top_span = self.span(levels);
        // Past what 16 pointers of this depth can address: a hole to the
        // end, as in the Linux driver.
        let Some(&first) = usize::try_from(block / top_span)
            .ok()
            .and_then(|i| tree.ptrs.get(i))
        else {
            return Ok(Mapped::Hole(u64::MAX));
        };
        let mut ptr = first;
        let mask = (1u64 << self.ptr_bits) - 1;
        for level in (0..levels).rev() {
            if ptr == HOLE {
                let span = self.span(level + 1);
                return Ok(Mapped::Hole(span - block % span));
            }
            let at = self.block_offset(ptr)?;
            // `span(level)` cannot overflow here: a pointer of this level
            // exists, so the level below spans less than the top one.
            let idx = ((block / self.span(level)) & mask) as usize;
            if level == 0 {
                if cache.block != Some(ptr) {
                    cache.block = None;
                    cache.data.resize(self.block_size as usize, 0);
                    dev.read_at(at, &mut cache.data)?;
                    cache.block = Some(ptr);
                }
                ptr = self.u32(&cache.data, idx * 4);
            } else {
                let mut word = [0; 4];
                dev.read_at(at + idx as u64 * 4, &mut word)?;
                ptr = self.u32(&word, 0);
            }
        }
        if ptr == HOLE {
            return Ok(Mapped::Hole(1));
        }
        Ok(Mapped::At(self.block_offset(ptr)?))
    }

    /// Fill `buf` from offset `pos` of `tree`; holes read as zeros. The
    /// caller keeps the range inside the file.
    fn read(
        &self,
        dev: &mut dyn BlockDevice,
        tree: &Tree,
        cache: &mut PtrCache,
        mut pos: u64,
        mut buf: &mut [u8],
    ) -> Result<()> {
        let bs = u64::from(self.block_size);
        while !buf.is_empty() {
            let within = pos % bs;
            let n = match self.map(dev, tree, cache, pos / bs)? {
                Mapped::At(at) => {
                    let n = (bs - within).min(buf.len() as u64) as usize;
                    dev.read_at(at + within, &mut buf[..n])?;
                    n
                }
                Mapped::Hole(blocks) => {
                    let bytes = blocks.saturating_mul(bs).saturating_sub(within);
                    let n = bytes.min(buf.len() as u64) as usize;
                    buf[..n].fill(0);
                    n
                }
            };
            pos += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// A parsed, checked superblock.
#[derive(Clone, Copy)]
struct Superblock {
    serial: u64,
    ctime: u32,
    atime: u32,
    flags: u32,
    volume_id: [u8; 16],
    block_size: u32,
    num_inodes: u32,
    free_inodes: u32,
    num_blocks: u32,
    free_blocks: u32,
    /// Root nodes, still raw: they are parsed once the geometry is known.
    roots: [u8; 240],
    crc_ok: bool,
}

fn word(raw: &[u8], off: usize, be: bool) -> u32 {
    let mut b = [0; 4];
    if let Some(src) = raw.get(off..off.saturating_add(4)) {
        b.copy_from_slice(src);
    }
    if be {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

/// Byte order of a superblock, from its magic.
fn byte_order(raw: &[u8]) -> Option<bool> {
    if word(raw, 0, false) == MAGIC {
        Some(false)
    } else if word(raw, 0, true) == MAGIC {
        Some(true)
    } else {
        None
    }
}

fn valid_block_size(bs: u32) -> bool {
    bs.is_power_of_two() && (MIN_BLOCK..=MAX_BLOCK).contains(&bs)
}

impl Superblock {
    /// Parse a superblock of the given layout and byte order. `None` when
    /// the magic or the block size rules it out; a CRC mismatch is only
    /// recorded, because the first superblock is still needed to find the
    /// second one.
    fn parse(raw: &[u8; SUPERBLOCK_SIZE], be: bool, mmi: bool) -> Option<Self> {
        if word(raw, 0, be) != MAGIC {
            return None;
        }
        // Offsets of: block size (followed by inode and block counts),
        // the first root node.
        let (geo, roots_at) = if mmi { (40, 64) } else { (48, 72) };
        let block_size = word(raw, geo, be);
        if !valid_block_size(block_size) {
            return None;
        }
        let serial_bytes: [u8; 8] = raw.get(8..16)?.try_into().ok()?;
        let mut sb = Self {
            serial: if be {
                u64::from_be_bytes(serial_bytes)
            } else {
                u64::from_le_bytes(serial_bytes)
            },
            ctime: 0,
            atime: 0,
            flags: 0,
            volume_id: [0; 16],
            block_size,
            num_inodes: word(raw, geo + 4, be),
            free_inodes: word(raw, geo + 8, be),
            num_blocks: word(raw, geo + 12, be),
            free_blocks: word(raw, geo + 16, be),
            roots: [0; 240],
            crc_ok: crc32_be(raw.get(8..)?) == word(raw, 4, be),
        };
        sb.roots.copy_from_slice(raw.get(roots_at..roots_at + 240)?);
        if mmi {
            // The 12-byte id is the only identification the layout has.
            sb.volume_id
                .get_mut(..12)?
                .copy_from_slice(raw.get(28..40)?);
        } else {
            sb.ctime = word(raw, 16, be);
            sb.atime = word(raw, 20, be);
            sb.flags = word(raw, 24, be);
            sb.volume_id.copy_from_slice(raw.get(32..48)?);
        }
        Some(sb)
    }

    /// Offset of the data area for a superblock at `at`.
    fn data_start(&self, at: u64) -> u64 {
        (at + SUPERBLOCK_AREA).next_multiple_of(u64::from(self.block_size))
    }
}

fn read_superblock(dev: &mut dyn BlockDevice, at: u64) -> Result<Option<[u8; SUPERBLOCK_SIZE]>> {
    match at.checked_add(SUPERBLOCK_SIZE as u64) {
        Some(end) if end <= dev.total_size() => {
            let mut raw = [0; SUPERBLOCK_SIZE];
            dev.read_at(at, &mut raw)?;
            Ok(Some(raw))
        }
        _ => Ok(None),
    }
}

/// An inode as stored.
struct Inode {
    tree: Tree,
    uid: u32,
    gid: u32,
    ftime: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    mode: u16,
    nlink: u16,
    status: u8,
}

impl Inode {
    fn kind(&self) -> EntryKind {
        kind_of(self.mode)
    }
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
    inode: Inode,
}

/// An opened QNX6 filesystem.
pub struct Qnx6 {
    geo: Geometry,
    mmi: bool,
    /// Offset of the first superblock: 0x2000 behind a boot area, else 0.
    superblock_offset: u64,
    /// Which superblock is in use: 0 for the first, 1 for the second.
    active: u8,
    sb: Superblock,
    inodes: Tree,
    bitmap: Tree,
    longfile: Tree,
}

/// Whether a QNX6 superblock magic (either byte order) with a plausible
/// block size sits at 0x2000 or at offset 0.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    for at in [BOOT_AREA, 0] {
        let Some(raw) = read_superblock(dev, at)? else {
            continue;
        };
        let Some(be) = byte_order(&raw) else {
            continue;
        };
        if Superblock::parse(&raw, be, false).is_some()
            || (at == 0 && Superblock::parse(&raw, be, true).is_some())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Open a QNX6 filesystem; see [`Qnx6::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Qnx6> {
    Qnx6::open(dev)
}

impl Qnx6 {
    /// Open a QNX6 filesystem, detecting byte order and superblock layout.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a QNX6 filesystem with an explicit superblock layout.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let candidates: &[(u64, bool)] = match options.variant {
            Variant::Auto => &[(BOOT_AREA, false), (0, false), (0, true)],
            Variant::Standard => &[(BOOT_AREA, false), (0, false)],
            Variant::Mmi => &[(0, true)],
        };
        let mut first_err = None;
        for &(at, mmi) in candidates {
            match Self::open_at(dev, at, mmi) {
                Ok(Some(fs)) => return Ok(fs),
                Ok(None) => {}
                Err(Error::Io(e)) => return Err(Error::Io(e)),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        Err(first_err.unwrap_or_else(|| invalid("no superblock found")))
    }

    /// Try one superblock position and layout. `Ok(None)` when there is
    /// no superblock of that layout there at all.
    fn open_at(dev: &mut dyn BlockDevice, at: u64, mmi: bool) -> Result<Option<Self>> {
        let Some(raw1) = read_superblock(dev, at)? else {
            return Ok(None);
        };
        let Some(be) = byte_order(&raw1) else {
            return Ok(None);
        };
        let Some(sb1) = Superblock::parse(&raw1, be, mmi) else {
            return Ok(None);
        };
        // The second superblock follows the data area the first describes.
        let second = u64::from(sb1.num_blocks)
            .checked_mul(u64::from(sb1.block_size))
            .and_then(|len| len.checked_add(sb1.data_start(at)));
        let sb2 = match second {
            Some(off) => read_superblock(dev, off)?
                .and_then(|raw| Superblock::parse(&raw, be, mmi))
                .filter(|sb| sb.crc_ok),
            None => None,
        };
        let (sb, active) = match (sb1.crc_ok, sb2) {
            (true, Some(sb2)) if sb2.serial > sb1.serial => (sb2, 1),
            (true, _) => (sb1, 0),
            (false, Some(sb2)) => (sb2, 1),
            (false, None) => return Err(invalid("superblock checksum mismatch")),
        };
        let geo = Geometry {
            be,
            block_size: sb.block_size,
            ptr_bits: sb.block_size.trailing_zeros() - 2,
            data_start: sb.data_start(at),
            blocks: u64::from(sb.num_blocks),
        };
        let fs = Self {
            geo,
            mmi,
            superblock_offset: at,
            active,
            sb,
            inodes: geo.tree(&sb.roots, 0, 8, 72),
            bitmap: geo.tree(&sb.roots, 80, 88, 152),
            longfile: geo.tree(&sb.roots, 160, 168, 232),
        };
        for tree in [&fs.inodes, &fs.bitmap, &fs.longfile] {
            if tree.levels > MAX_LEVELS {
                return Err(invalid("too many block pointer levels in a root node"));
            }
        }
        if fs.inode(dev, ROOT_INODE)?.kind() != EntryKind::Dir {
            return Err(invalid("root inode is not a directory"));
        }
        Ok(Some(fs))
    }

    /// Whether the filesystem is big-endian.
    pub fn is_big_endian(&self) -> bool {
        self.geo.be
    }

    /// Whether this is the Audi MMI 3G superblock variant.
    pub fn is_mmi(&self) -> bool {
        self.mmi
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.geo.block_size
    }

    /// Offset of the first superblock: 0x2000 behind a boot block area,
    /// 0 without one.
    pub fn superblock_offset(&self) -> u64 {
        self.superblock_offset
    }

    /// Index (0 or 1) of the superblock in use and its serial number.
    pub fn active_superblock(&self) -> (u8, u64) {
        (self.active, self.sb.serial)
    }

    /// The 16-byte volume id (12 bytes, zero-padded, for the MMI variant).
    pub fn volume_id(&self) -> [u8; 16] {
        self.sb.volume_id
    }

    /// Creation and last-access time of the filesystem (zero for MMI).
    pub fn times(&self) -> (u32, u32) {
        (self.sb.ctime, self.sb.atime)
    }

    /// The superblock's flag word (zero for MMI).
    pub fn flags(&self) -> u32 {
        self.sb.flags
    }

    /// Creation time (`di_ftime`, seconds since 1970) of `path`.
    pub fn creation_time(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        Ok(self.lookup(dev, path)?.inode.ftime)
    }

    /// The inode status byte of `path`: 1 directory, 2 deleted, 3 normal.
    pub fn inode_status(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u8> {
        Ok(self.lookup(dev, path)?.inode.status)
    }

    /// Size in bytes of the block bitmap system file.
    pub fn bitmap_size(&self) -> u64 {
        self.bitmap.size
    }

    fn stats(&self) -> crate::fs::StatFs {
        let free = u64::from(self.sb.free_blocks);
        crate::fs::StatFs {
            block_size: self.geo.block_size,
            blocks: self.geo.blocks,
            blocks_free: free,
            blocks_avail: free,
            inodes: u64::from(self.sb.num_inodes),
            inodes_free: u64::from(self.sb.free_inodes),
            name_max: LONG_NAME as u32,
        }
    }

    fn inode(&self, dev: &mut dyn BlockDevice, number: u32) -> Result<Inode> {
        if number == 0 {
            return Err(invalid("inode number 0"));
        }
        let off = u64::from(number - 1) * INODE_SIZE;
        if off + INODE_SIZE > self.inodes.size {
            return Err(invalid("inode number past the inode table"));
        }
        let mut raw = [0; INODE_SIZE as usize];
        self.geo
            .read(dev, &self.inodes, &mut PtrCache::new(), off, &mut raw)?;
        let g = &self.geo;
        Ok(Inode {
            tree: g.tree(&raw, 0, 36, 100),
            uid: g.u32(&raw, 8),
            gid: g.u32(&raw, 12),
            ftime: g.u32(&raw, 16),
            mtime: g.u32(&raw, 20),
            atime: g.u32(&raw, 24),
            ctime: g.u32(&raw, 28),
            mode: g.u16(&raw, 32),
            nlink: g.u16(&raw, 34),
            status: raw[101],
        })
    }

    fn node(&self, dev: &mut dyn BlockDevice, number: u32) -> Result<Node> {
        let inode = self.inode(dev, number)?;
        let bs = u64::from(self.geo.block_size);
        let size = inode.tree.size;
        Ok(Node {
            attrs: FileAttrs {
                kind: inode.kind(),
                mode: inode.mode & 0o7777,
                uid: inode.uid,
                gid: inode.gid,
                size,
                blocks: size.div_ceil(bs).saturating_mul(bs / 512),
                // The MMI variant is not known to keep a link count.
                nlink: u32::from(inode.nlink).max(1),
                atime: inode.atime,
                mtime: inode.mtime,
                ctime: inode.ctime,
                rdev: 0,
                inode: number,
            },
            inode,
        })
    }

    /// The name stored in block `index` of the long-filename table.
    fn long_name(&self, dev: &mut dyn BlockDevice, index: u32) -> Result<Vec<u8>> {
        let bs = u64::from(self.geo.block_size);
        let off = u64::from(index) * bs;
        if off + bs > self.longfile.size {
            return Err(invalid("long filename index past the table"));
        }
        let mut cache = PtrCache::new();
        let mut len = [0; 2];
        self.geo
            .read(dev, &self.longfile, &mut cache, off, &mut len)?;
        let len = usize::from(self.geo.u16(&len, 0));
        if len == 0 || len > LONG_NAME {
            return Err(invalid("bad long filename length"));
        }
        let mut name = vec![0; len];
        self.geo
            .read(dev, &self.longfile, &mut cache, off + 2, &mut name)?;
        Ok(name)
    }

    /// Walk the live entries of `dir`, `.` and `..` included. The callback
    /// receives the inode number and the name and returns `false` to stop.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut f: impl FnMut(&mut dyn BlockDevice, u32, Vec<u8>) -> Result<bool>,
    ) -> Result<()> {
        if dir.kind() != EntryKind::Dir {
            return Err(Error::InvalidArgument("qnx6: not a directory".into()));
        }
        if dir.tree.size > MAX_DIR_SIZE {
            return Err(invalid("directory too large"));
        }
        let bs = u64::from(self.geo.block_size);
        let blocks = dir.tree.size.div_ceil(bs);
        let mut cache = PtrCache::new();
        let mut buf = vec![0; self.geo.block_size as usize];
        let mut block = 0;
        while block < blocks {
            let at = match self.geo.map(dev, &dir.tree, &mut cache, block)? {
                Mapped::At(at) => at,
                Mapped::Hole(skip) => {
                    block = block.saturating_add(skip);
                    continue;
                }
            };
            dev.read_at(at, &mut buf)?;
            // A directory's size need not be a whole number of blocks.
            let used = (dir.tree.size - block * bs).min(bs) as usize;
            let entries = buf.get(..used).unwrap_or(&buf);
            for entry in entries.chunks_exact(DIR_ENTRY) {
                let inode = self.geo.u32(entry, 0);
                let len = usize::from(entry[4]);
                if inode == 0 || len == 0 {
                    continue;
                }
                let name = if len <= SHORT_NAME {
                    entry[5..5 + len].to_vec()
                } else {
                    self.long_name(dev, self.geo.u32(entry, 8))?
                };
                if !f(dev, inode, name)? {
                    return Ok(());
                }
            }
            block += 1;
        }
        Ok(())
    }

    /// Resolve a path; symbolic links are not followed.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut node = self.node(dev, ROOT_INODE)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let mut found = None;
            self.visit_dir(dev, &node.inode, |_, inode, name| {
                if name == part.as_bytes() {
                    found = Some(inode);
                }
                Ok(found.is_none())
            })?;
            let number =
                found.ok_or_else(|| Error::InvalidArgument(format!("qnx6: missing {path:?}")))?;
            node = self.node(dev, number)?;
        }
        Ok(node)
    }

    /// List children and their metadata; symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.visit_dir(dev, &dir.inode, |dev, number, name| {
            if name != b"." && name != b".." {
                let inode = self.inode(dev, number)?;
                let kind = inode.kind();
                entries.push(DirEntry {
                    name: String::from_utf8_lossy(&name).into_owned(),
                    inode: number,
                    kind,
                    size: if kind == EntryKind::Regular {
                        inode.tree.size
                    } else {
                        0
                    },
                });
            }
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Whether the checksum stored with the directory entry `path` names
    /// matches its long name. `None` for a short name, and for the MMI
    /// variant, which stores no checksum.
    pub fn long_name_checksum_ok(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Option<bool>> {
        let (parent, name) = match path.trim_end_matches('/').rsplit_once('/') {
            Some((parent, name)) => (parent, name),
            None => ("", path),
        };
        if self.mmi || name.len() <= SHORT_NAME {
            self.lookup(dev, path)?;
            return Ok(None);
        }
        let dir = self.lookup(dev, parent)?.inode;
        let bs = u64::from(self.geo.block_size);
        let mut cache = PtrCache::new();
        let mut entry = [0; DIR_ENTRY];
        let mut pos = 0;
        while pos + DIR_ENTRY as u64 <= dir.tree.size.min(MAX_DIR_SIZE) {
            if let Mapped::Hole(skip) = self.geo.map(dev, &dir.tree, &mut cache, pos / bs)? {
                pos = (pos / bs).saturating_add(skip).saturating_mul(bs);
                continue;
            }
            self.geo.read(dev, &dir.tree, &mut cache, pos, &mut entry)?;
            pos += DIR_ENTRY as u64;
            if self.geo.u32(&entry, 0) == 0 || usize::from(entry[4]) <= SHORT_NAME {
                continue;
            }
            let stored = self.long_name(dev, self.geo.u32(&entry, 8))?;
            if stored == name.as_bytes() {
                return Ok(Some(
                    long_name_checksum(&stored) == self.geo.u32(&entry, 12),
                ));
            }
        }
        Err(Error::InvalidArgument(format!("qnx6: missing {path:?}")))
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "qnx6: expected a regular file".into(),
            ));
        }
        if node.inode.tree.levels > MAX_LEVELS {
            return Err(invalid("too many block pointer levels"));
        }
        Ok(FileReader {
            dev,
            geo: self.geo,
            tree: node.inode.tree,
            cache: PtrCache::new(),
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "qnx6: expected a symbolic link".into(),
            ));
        }
        if node.attrs.size == 0 || node.attrs.size > MAX_SYMLINK {
            return Err(invalid("invalid symbolic link length"));
        }
        let mut buf = vec![0; node.attrs.size as usize];
        self.geo
            .read(dev, &node.inode.tree, &mut PtrCache::new(), 0, &mut buf)?;
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(end);
        if buf.is_empty() {
            return Err(invalid("empty symbolic link"));
        }
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("qnx6: non-UTF-8 symbolic link".into()))
    }
}

/// A seekable QNX6 file. Unallocated blocks read as zeros.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    geo: Geometry,
    tree: Tree,
    cache: PtrCache,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.tree.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .tree
            .size
            .saturating_sub(self.pos)
            .min(buf.len() as u64) as usize;
        if n > 0 {
            self.geo
                .read(
                    self.dev,
                    &self.tree,
                    &mut self.cache,
                    self.pos,
                    &mut buf[..n],
                )
                .map_err(io::Error::other)?;
            self.pos += n as u64;
        }
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.tree.size) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "qnx6: invalid file offset")
        })?;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_crc_matches_the_standard_check_value() {
        // The POSIX cksum polynomial without its final inversion (and
        // without the length suffix): the complement of the catalogued
        // CRC-32/CKSUM check value 0x765e7680.
        assert_eq!(crc32_be(b""), 0);
        assert_eq!(crc32_be(b"123456789"), 0x89a1_897f);
    }

    #[test]
    fn long_name_checksums_of_names_written_by_qnx() {
        // Checksums stored by fs-qnx6.so for these two names (identical
        // on little- and big-endian filesystems).
        assert_eq!(
            long_name_checksum(
                b"another_very_long_file_name_to_find_out_how_the_long_entries_work.txt"
            ),
            0x37e3_ff60
        );
        assert_eq!(
            long_name_checksum(
                b"very_long_file_name_that_will_never_fit_in_a_regular_directory_entry.txt"
            ),
            0x297a_5044
        );
    }
}
