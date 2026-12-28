//! Read JFFS2 (Journalling Flash File System, version 2) images.
//!
//! JFFS2 has no superblock and no fixed structure: the medium is a log of
//! self-describing nodes, written back to back inside erase blocks. Every
//! node starts with
//!
//! ```text
//! magic 0x1985 (u16) | node type (u16) | total length (u32) | header CRC (u32)
//! ```
//!
//! in the byte order of the machine that wrote it, and nodes are padded to
//! four bytes. The node types read here:
//!
//! - *dirent* (`0xE001`): `(parent inode, name) -> inode` with a version;
//!   the highest version of a name wins and `inode == 0` removes the name.
//! - *inode* (`0xE002`): the metadata of an inode plus, optionally, one
//!   fragment `[offset, offset + dsize)` of its content, compressed per
//!   node. Fragments are applied in version order, later ones overwriting
//!   earlier ones; the node with the highest version supplies the metadata
//!   and the file size.
//! - *xattr* (`0xE008`) and *xref* (`0xE009`): an attribute value, and the
//!   binding of one to an inode.
//! - *cleanmarker*, *padding* and *summary* nodes carry no file data. A
//!   summary only repeats what the nodes of its erase block say, so it is
//!   skipped and every block is scanned in full.
//!
//! Opening an image scans it completely, the way the Linux driver mounts
//! it, and keeps an index (one small record per live node); file data is
//! read and decompressed on demand, one node at a time.
//!
//! The scan follows the driver's rules: nodes cannot cross an erase block
//! boundary, a node whose *accurate* bit has been cleared is obsolete, the
//! header CRC is computed with that bit set, node, name and data CRCs must
//! match, and unknown node types are skipped. The erase block size is not
//! recorded anywhere, so it is inferred (see [`Options::erase_size`]).
//!
//! # Differences from the driver
//!
//! - Data CRCs are verified for every node while scanning (the driver does
//!   it lazily); a node that fails is dropped, so older data shows through.
//! - A node of an unknown *incompatible* type is skipped; the driver would
//!   refuse to mount.
//! - Only what is reachable from the root (inode 1) is kept, a directory is
//!   entered through one entry only, and entries whose inode has no valid
//!   node are dropped, so the listing is always a finite tree.
//! - A directory's link count is 2 plus its subdirectories, also for the
//!   root (the driver reports one more there).
//! - Raw NAND dumps that still interleave the out-of-band bytes are not
//!   understood; strip them first.
//!
//! # Truncation
//!
//! The content of a file is rebuilt by replaying its nodes in version
//! order and then cutting the result at the `isize` of the newest node —
//! exactly the driver's procedure. Nodes made obsolete by a truncation are
//! not always marked on the medium (NAND flash cannot be rewritten in
//! place), yet their stale bytes cannot reappear: whenever a file grows
//! past its current end, by `truncate` or by a write beyond it, the driver
//! first logs a hole node (compressor *zero*) covering everything from the
//! old end to the new position, and that node, being newer, hides whatever
//! older nodes still say about the range.

mod compr;

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, XattrPair};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Jffs2, "jffs2", xattrs);

const MAGIC: u16 = 0x1985;
/// Set in the node type of every node that has not been made obsolete.
const ACCURATE: u16 = 0x2000;
const TYPE_DIRENT: u16 = 0xe001;
const TYPE_INODE: u16 = 0xe002;
const TYPE_XATTR: u16 = 0xe008;
const TYPE_XREF: u16 = 0xe009;

/// Common node header.
const HEADER: u64 = 12;
const DIRENT_SIZE: u64 = 40;
const INODE_SIZE: u64 = 68;
const XATTR_SIZE: u64 = 32;
const XREF_SIZE: u64 = 28;

const ROOT_INO: u32 = 1;
/// Node offsets are 32-bit: nothing beyond 4 GiB can belong to the image.
const MAX_IMAGE: u64 = 1 << 32;
/// Largest node accepted. A node never exceeds its erase block.
const MAX_NODE: u64 = 16 << 20;
/// Largest decompressed node body. The driver writes at most one memory
/// page per node; `mkfs.jffs2 -s` allows a little more.
const MAX_DSIZE: u64 = 1 << 20;
/// Device bytes fetched per read while scanning.
const CHUNK: u64 = 64 << 10;
/// Erase block sizes considered by auto-detection: 4 KiB to 16 MiB.
const ERASE_SHIFTS: core::ops::RangeInclusive<u32> = 12..=24;
/// How much erased (`0xFF`) flash [`probe`] reads through before the first
/// node.
const PROBE_SKIP: u64 = 4 << 20;
const MAX_SYMLINK: u32 = 4096;
const NAME_MAX: u32 = 254;
const PAGE: u32 = 4096;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;

/// An odd xref sequence number records the removal of the binding.
const XREF_DELETED: u32 = 1;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("jffs2: {reason}"))
}

/// Byte order of an image: that of the machine that wrote it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    /// Fields outside `buf` read as zero; callers size their buffers.
    fn u16(self, buf: &[u8], off: usize) -> u16 {
        let mut w = [0; 2];
        if let Some(src) = buf.get(off..off.saturating_add(2)) {
            w.copy_from_slice(src);
        }
        match self {
            Self::Little => u16::from_le_bytes(w),
            Self::Big => u16::from_be_bytes(w),
        }
    }

    fn u32(self, buf: &[u8], off: usize) -> u32 {
        let mut w = [0; 4];
        if let Some(src) = buf.get(off..off.saturating_add(4)) {
            w.copy_from_slice(src);
        }
        match self {
            Self::Little => u32::from_le_bytes(w),
            Self::Big => u32::from_be_bytes(w),
        }
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// The CRC of JFFS2: the CRC-32 polynomial with a zero seed and no final
/// inversion.
fn crc32(data: &[u8]) -> u32 {
    data.iter().fold(0, |crc, &b| {
        CRC_TABLE[usize::from((crc as u8) ^ b)] ^ (crc >> 8)
    })
}

/// Round a node length up to the four-byte node alignment.
fn pad(len: u64) -> u64 {
    len.saturating_add(3) & !3
}

/// The header of the node in `raw` (at least [`HEADER`] bytes): node type
/// and total length, if magic and header CRC hold in byte order `e`.
fn header(e: Endian, raw: &[u8]) -> Option<(u16, u64)> {
    if e.u16(raw, 0) != MAGIC {
        return None;
    }
    let mut head = [0; 8];
    head.copy_from_slice(raw.get(..8)?);
    // The CRC covers the node as written, before any obsoletion.
    let high = match e {
        Endian::Little => 3,
        Endian::Big => 2,
    };
    head[high] |= (ACCURATE >> 8) as u8;
    if crc32(&head) != e.u32(raw, 8) {
        return None;
    }
    Some((e.u16(raw, 2), u64::from(e.u32(raw, 4))))
}

/// A sliding read buffer over the scanned part of the device.
struct Window {
    buf: Vec<u8>,
    base: u64,
    limit: u64,
}

impl Window {
    fn new(limit: u64) -> Self {
        Self {
            buf: Vec::new(),
            base: 0,
            limit,
        }
    }

    /// `len` bytes at `pos`; the caller keeps `pos + len` within the limit
    /// and `len` within [`MAX_NODE`].
    fn get(&mut self, dev: &mut dyn BlockDevice, pos: u64, len: u64) -> Result<&[u8]> {
        let loaded = self.base + self.buf.len() as u64;
        if pos < self.base || pos + len > loaded {
            let want = len.max(CHUNK).min(self.limit.saturating_sub(pos));
            if want < len {
                return Err(invalid("read past the end of the image"));
            }
            self.buf.resize(want as usize, 0);
            self.base = pos;
            if let Err(e) = dev.read_at(pos, &mut self.buf) {
                self.buf.clear();
                return Err(e);
            }
        }
        let at = (pos - self.base) as usize;
        self.buf
            .get(at..at + len as usize)
            .ok_or_else(|| invalid("read past the end of the image"))
    }

    /// From an erased word at `pos`, the next position within the loaded
    /// bytes (and before `end`) that is not erased, or where they stop.
    fn skip_erased(&self, pos: u64, end: u64) -> u64 {
        let loaded = (self.base + self.buf.len() as u64).min(end);
        let mut at = pos;
        while at + 4 <= loaded {
            let o = (at - self.base) as usize;
            if self.buf.get(o..o + 4) != Some(&[0xff; 4]) {
                return at;
            }
            at += 4;
        }
        at.max(pos + 4)
    }
}

/// What the image cannot say about itself. The default detects everything.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Erase block size of the flash the image was made for, in bytes.
    /// Nodes never cross an erase block boundary, which matters only for
    /// what is recovered around damaged nodes. `None` infers it: the
    /// smallest power of two from 4 KiB to 16 MiB whose boundaries no node
    /// crosses. Give it for flashes whose erase blocks are not a power of
    /// two.
    pub erase_size: Option<u32>,
    /// Byte order. `None` takes it from the first valid node.
    pub big_endian: Option<bool>,
}

/// One inode node that carries content.
#[derive(Clone, Copy)]
struct Frag {
    ino: u32,
    version: u32,
    /// Range of the file this node supplies.
    offset: u32,
    size: u32,
    /// Stored (compressed) length and where the node starts.
    csize: u32,
    pos: u32,
    compr: u8,
}

/// What is known about one inode: the metadata of its newest node.
#[derive(Clone, Copy, Default)]
struct Inode {
    /// Whether any inode node exists; otherwise a directory that only its
    /// entries prove.
    present: bool,
    version: u32,
    mode: u32,
    uid: u16,
    gid: u16,
    isize: u32,
    atime: u32,
    mtime: u32,
    ctime: u32,
    /// End of the highest fragment.
    end: u64,
    nlink: u32,
    /// This inode's run in `Jffs2::frags`.
    first: u32,
    count: u32,
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
}

struct Dirent {
    pino: u32,
    ino: u32,
    name: Box<[u8]>,
}

/// A scanned dirent node, before versions are resolved.
struct RawDirent {
    pino: u32,
    version: u32,
    ino: u32,
    mctime: u32,
    name: Box<[u8]>,
}

/// The newest node of one extended attribute.
#[derive(Clone, Copy)]
struct Xattr {
    version: u32,
    pos: u32,
    prefix: u8,
    name_len: u8,
    value_len: u16,
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
    ino: u32,
}

/// An opened JFFS2 image.
pub struct Jffs2 {
    endian: Endian,
    erase_size: Option<u32>,
    /// Bytes of the device that were scanned.
    size: u64,
    inodes: BTreeMap<u32, Inode>,
    /// Content nodes, sorted by inode, then version.
    frags: Vec<Frag>,
    /// Live directory entries, sorted by parent, then name.
    dirents: Vec<Dirent>,
    xattrs: BTreeMap<u32, Xattr>,
    /// Live `(inode, xattr id, sequence)` bindings, sorted.
    xrefs: Vec<(u32, u32, u32)>,
}

/// Whether the device holds a JFFS2 image: its first bytes that are not
/// erased flash must be a node with a valid header CRC, in either byte
/// order. Data that merely contains the magic somewhere is not claimed.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    let limit = dev.total_size().min(PROBE_SKIP);
    let mut win = Window::new(limit);
    let mut pos = 0;
    while pos + HEADER <= limit {
        let raw = win.get(dev, pos, HEADER)?;
        if raw.get(..4) == Some(&[0xff; 4]) {
            pos = win.skip_erased(pos, limit);
            continue;
        }
        return Ok([Endian::Little, Endian::Big]
            .into_iter()
            .any(|e| matches!(header(e, raw), Some((_, len)) if len >= HEADER)));
    }
    Ok(false)
}

/// Open a JFFS2 image; see [`Jffs2::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Jffs2> {
    Jffs2::open(dev)
}

/// First pass: find the byte order and the erase block size.
fn detect(
    dev: &mut dyn BlockDevice,
    limit: u64,
    mut endian: Option<Endian>,
) -> Result<(Endian, Option<u32>)> {
    let mut win = Window::new(limit);
    // Bit `s` set: no node seen so far crosses a multiple of `1 << s`.
    let mut alive = ERASE_SHIFTS.fold(0u32, |m, s| m | 1 << s);
    let mut pos = 0;
    while pos + HEADER <= limit {
        let raw = win.get(dev, pos, HEADER)?;
        if raw.get(..4) == Some(&[0xff; 4]) {
            pos = win.skip_erased(pos, limit);
            continue;
        }
        let found = match endian {
            Some(e) => header(e, raw).map(|h| (e, h)),
            None => [Endian::Little, Endian::Big]
                .into_iter()
                .find_map(|e| header(e, raw).map(|h| (e, h))),
        };
        match found {
            Some((e, (_, len))) if (HEADER..=MAX_NODE).contains(&len) && len <= limit - pos => {
                endian = Some(e);
                for s in ERASE_SHIFTS {
                    if pos >> s != (pos + len - 1) >> s {
                        alive &= !(1 << s);
                    }
                }
                pos += pad(len);
            }
            _ => pos += 4,
        }
    }
    let endian = endian.ok_or_else(|| invalid("no valid node found"))?;
    let erase = (alive != 0).then(|| 1u32 << alive.trailing_zeros());
    Ok((endian, erase))
}

/// Second pass: everything collected from the valid nodes.
struct Scan {
    endian: Endian,
    nodes: u64,
    inodes: BTreeMap<u32, Inode>,
    frags: Vec<Frag>,
    dirents: Vec<RawDirent>,
    xattrs: BTreeMap<u32, Xattr>,
    xrefs: Vec<(u32, u32, u32)>,
}

impl Scan {
    /// Scan one erase block, `[start, end)`.
    fn block(
        &mut self,
        dev: &mut dyn BlockDevice,
        win: &mut Window,
        start: u64,
        end: u64,
    ) -> Result<()> {
        let e = self.endian;
        let mut pos = start;
        while pos + HEADER <= end {
            let raw = win.get(dev, pos, HEADER)?;
            if raw.get(..4) == Some(&[0xff; 4]) {
                pos = win.skip_erased(pos, end);
                continue;
            }
            let Some((ty, len)) = header(e, raw) else {
                pos += 4;
                continue;
            };
            // A node cannot run over the end of its erase block.
            if !(HEADER..=MAX_NODE).contains(&len) || len > end - pos {
                pos += 4;
                continue;
            }
            self.nodes += 1;
            if ty & ACCURATE != 0 {
                let fixed = match ty {
                    TYPE_DIRENT => DIRENT_SIZE,
                    TYPE_INODE => INODE_SIZE,
                    TYPE_XATTR => XATTR_SIZE,
                    TYPE_XREF => XREF_SIZE,
                    // Cleanmarker, padding, summary and anything unknown.
                    _ => 0,
                };
                if fixed != 0 && len >= fixed {
                    let raw = win.get(dev, pos, len)?;
                    // Positions fit: the scan stops at `MAX_IMAGE`.
                    let at = pos as u32;
                    match ty {
                        TYPE_DIRENT => self.dirent(raw),
                        TYPE_INODE => self.inode(raw, at),
                        TYPE_XATTR => self.xattr(raw, at),
                        _ => self.xref(raw),
                    }
                }
            }
            pos += pad(len);
        }
        Ok(())
    }

    fn dirent(&mut self, raw: &[u8]) {
        let e = self.endian;
        let nsize = usize::from(raw.get(28).copied().unwrap_or(0));
        let (Some(fixed), Some(name)) = (raw.get(..32), raw.get(40..40 + nsize)) else {
            return;
        };
        if crc32(fixed) != e.u32(raw, 32) || crc32(name) != e.u32(raw, 36) {
            return;
        }
        // The driver cuts a name at its first NUL.
        let name = name.split(|&b| b == 0).next().unwrap_or(name);
        self.dirents.push(RawDirent {
            pino: e.u32(raw, 12),
            version: e.u32(raw, 16),
            ino: e.u32(raw, 20),
            mctime: e.u32(raw, 24),
            name: name.into(),
        });
    }

    fn inode(&mut self, raw: &[u8], pos: u32) {
        let e = self.endian;
        let Some(fixed) = raw.get(..60) else {
            return;
        };
        if crc32(fixed) != e.u32(raw, 64) {
            return;
        }
        let (ino, version) = (e.u32(raw, 12), e.u32(raw, 16));
        let (isize, offset) = (e.u32(raw, 28), e.u32(raw, 44));
        let (csize, dsize) = (e.u32(raw, 48), e.u32(raw, 52));
        let compr = raw.get(56).copied().unwrap_or(0);
        // The driver's sanity checks, then the data CRC.
        if offset > isize || pad(INODE_SIZE + u64::from(csize)) != pad(raw.len() as u64) {
            return;
        }
        let Some(data) = raw.get(INODE_SIZE as usize..INODE_SIZE as usize + csize as usize) else {
            return;
        };
        if csize != 0 && crc32(data) != e.u32(raw, 60) {
            return;
        }
        // Old drivers wrote hole nodes with the two sizes swapped.
        let size = if compr == compr::ZERO && dsize == 0 {
            csize
        } else {
            dsize
        };
        let rec = self.inodes.entry(ino).or_default();
        if !rec.present || version > rec.version {
            rec.present = true;
            rec.version = version;
            rec.mode = e.u32(raw, 20);
            rec.uid = e.u16(raw, 24);
            rec.gid = e.u16(raw, 26);
            rec.isize = isize;
            rec.atime = e.u32(raw, 32);
            rec.mtime = e.u32(raw, 36);
            rec.ctime = e.u32(raw, 40);
        }
        if size != 0 {
            rec.end = rec.end.max(u64::from(offset) + u64::from(size));
            self.frags.push(Frag {
                ino,
                version,
                offset,
                size,
                csize,
                pos,
                compr,
            });
        }
    }

    fn xattr(&mut self, raw: &[u8], pos: u32) {
        let e = self.endian;
        let Some(fixed) = raw.get(..28) else {
            return;
        };
        if crc32(fixed) != e.u32(raw, 28) {
            return;
        }
        let (xid, version) = (e.u32(raw, 12), e.u32(raw, 16));
        let name_len = raw.get(21).copied().unwrap_or(0);
        let value_len = e.u16(raw, 22);
        let body = usize::from(name_len) + 1 + usize::from(value_len);
        if pad(XATTR_SIZE + body as u64) != raw.len() as u64 {
            return;
        }
        let Some(data) = raw.get(XATTR_SIZE as usize..XATTR_SIZE as usize + body) else {
            return;
        };
        if crc32(data) != e.u32(raw, 24) {
            return;
        }
        let new = Xattr {
            version,
            pos,
            prefix: raw.get(20).copied().unwrap_or(0),
            name_len,
            value_len,
        };
        self.xattrs
            .entry(xid)
            .and_modify(|old| {
                if version > old.version {
                    *old = new;
                }
            })
            .or_insert(new);
    }

    fn xref(&mut self, raw: &[u8]) {
        let e = self.endian;
        let Some(fixed) = raw.get(..24) else {
            return;
        };
        if raw.len() as u64 != XREF_SIZE || crc32(fixed) != e.u32(raw, 24) {
            return;
        }
        self.xrefs
            .push((e.u32(raw, 12), e.u32(raw, 16), e.u32(raw, 20)));
    }
}

/// A name that can be listed and looked up as one path component.
fn usable_name(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/')
}

/// The run of `list` (sorted by `key`) whose key equals `want`.
fn run<T, K: Ord>(list: &[T], want: &K, key: impl Fn(&T) -> K) -> core::ops::Range<usize> {
    let lo = list.partition_point(|x| key(x) < *want);
    let hi = list.partition_point(|x| key(x) <= *want);
    lo..hi.max(lo)
}

impl Jffs2 {
    /// Open a JFFS2 image, detecting byte order and erase block size. The
    /// whole image is scanned once to index its nodes.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a JFFS2 image with explicit geometry; see [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        if let Some(erase) = options.erase_size
            && (erase < HEADER as u32 || !erase.is_multiple_of(4))
        {
            return Err(Error::InvalidArgument(
                "jffs2: erase block size must be a multiple of 4".into(),
            ));
        }
        let size = dev.total_size().min(MAX_IMAGE);
        let forced = options.big_endian.map(|big| match big {
            true => Endian::Big,
            false => Endian::Little,
        });
        let (endian, detected) = detect(dev, size, forced)?;
        let erase_size = options.erase_size.or(detected);

        let mut scan = Scan {
            endian,
            nodes: 0,
            inodes: BTreeMap::new(),
            frags: Vec::new(),
            dirents: Vec::new(),
            xattrs: BTreeMap::new(),
            xrefs: Vec::new(),
        };
        let mut win = Window::new(size);
        let step = erase_size.map_or(size, u64::from);
        let mut start = 0;
        while start < size {
            let end = start.saturating_add(step).min(size);
            scan.block(dev, &mut win, start, end)?;
            start = end;
        }
        drop(win);
        if scan.nodes == 0 {
            return Err(invalid("no valid node found"));
        }
        let Scan {
            mut inodes,
            mut frags,
            dirents: raw,
            mut xattrs,
            mut xrefs,
            ..
        } = scan;

        // Newest version of every name; equal versions: the later node.
        let mut raw = raw;
        raw.sort_by(|a, b| (a.pino, &a.name, a.version).cmp(&(b.pino, &b.name, b.version)));
        // Per directory, the newest dirent version and its time stamp.
        let mut touched: BTreeMap<u32, (u32, u32)> = BTreeMap::new();
        let mut live: Vec<Dirent> = Vec::new();
        let mut iter = raw.into_iter().peekable();
        while let Some(d) = iter.next() {
            let t = touched.entry(d.pino).or_insert((d.version, d.mctime));
            if d.version >= t.0 {
                *t = (d.version, d.mctime);
            }
            let newest = iter
                .peek()
                .is_none_or(|n| n.pino != d.pino || n.name != d.name);
            if newest && d.ino != 0 && usable_name(&d.name) {
                live.push(Dirent {
                    pino: d.pino,
                    ino: d.ino,
                    name: d.name,
                });
            }
        }

        // Walk down from the root. An inode without any node of its own is
        // a directory if it has entries (the driver makes one up) and does
        // not exist otherwise. A directory is entered once only, so the
        // result is a tree whatever the image claims.
        let root = inodes.entry(ROOT_INO).or_default();
        if root.present && !root.is_dir() {
            return Err(invalid("root inode is not a directory"));
        }
        let mut keep = vec![false; live.len()];
        let mut seen = BTreeSet::from([ROOT_INO]);
        let mut queue = VecDeque::from([ROOT_INO]);
        while let Some(dir) = queue.pop_front() {
            let mut subdirs = 0u32;
            for i in run(&live, &dir, |d| d.pino) {
                let Some(d) = live.get(i) else { continue };
                let has_entries = !run(&live, &d.ino, |d| d.pino).is_empty();
                let rec = match inodes.get_mut(&d.ino) {
                    Some(rec) => rec,
                    None if has_entries => inodes.entry(d.ino).or_default(),
                    None => continue,
                };
                if !rec.present || rec.is_dir() {
                    if !seen.insert(d.ino) {
                        continue;
                    }
                    queue.push_back(d.ino);
                    subdirs += 1;
                } else {
                    rec.nlink = rec.nlink.saturating_add(1);
                }
                if let Some(k) = keep.get_mut(i) {
                    *k = true;
                }
            }
            if let Some(rec) = inodes.get_mut(&dir) {
                if !rec.present {
                    // What the driver reports for a directory it made up.
                    *rec = Inode {
                        mode: S_IFDIR | 0o755,
                        ..Inode::default()
                    };
                }
                rec.nlink = subdirs.saturating_add(2);
                if let Some(&(version, mctime)) = touched.get(&dir)
                    && (!rec.present || version > rec.version)
                {
                    rec.mtime = mctime;
                    rec.ctime = mctime;
                }
            }
        }
        drop(touched);
        let mut keep = keep.into_iter();
        live.retain(|_| keep.next().unwrap_or(false));
        live.shrink_to_fit();

        // Only what the tree reaches is kept.
        inodes.retain(|ino, rec| seen.contains(ino) || rec.nlink != 0);
        frags.retain(|f| inodes.contains_key(&f.ino));
        frags.shrink_to_fit();
        frags.sort_by_key(|f| (f.ino, f.version));
        for (i, f) in frags.iter().enumerate() {
            if let Some(rec) = inodes.get_mut(&f.ino) {
                if rec.count == 0 {
                    rec.first = i as u32;
                }
                rec.count += 1;
            }
        }

        // Per (inode, xattr) the highest sequence number decides, and an
        // odd one means the binding was removed.
        xrefs.sort_unstable();
        let mut bound: Vec<(u32, u32, u32)> = Vec::new();
        let mut iter = xrefs.into_iter().peekable();
        while let Some(r) = iter.next() {
            let newest = iter.peek().is_none_or(|n| (n.0, n.1) != (r.0, r.1));
            if newest
                && r.2 & XREF_DELETED == 0
                && inodes.contains_key(&r.0)
                && xattrs.contains_key(&r.1)
            {
                bound.push(r);
            }
        }
        let used: BTreeSet<u32> = bound.iter().map(|r| r.1).collect();
        xattrs.retain(|xid, _| used.contains(xid));

        Ok(Self {
            endian,
            erase_size,
            size,
            inodes,
            frags,
            dirents: live,
            xattrs,
            xrefs: bound,
        })
    }

    /// Whether the image is big-endian.
    pub fn is_big_endian(&self) -> bool {
        self.endian == Endian::Big
    }

    /// Erase block size the image was scanned with: the one given in
    /// [`Options`], else the inferred one. `None` when no power of two
    /// fits, in which case the image was scanned as a single block.
    pub fn erase_size(&self) -> Option<u32> {
        self.erase_size
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: PAGE,
            blocks: self.size / u64::from(PAGE),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.inodes.len() as u64,
            inodes_free: 0,
            name_max: NAME_MAX,
        }
    }

    fn inode(&self, ino: u32) -> Result<&Inode> {
        self.inodes
            .get(&ino)
            .ok_or_else(|| invalid("directory entry without an inode"))
    }

    /// Content nodes of an inode, oldest version first.
    fn frags_of(&self, rec: &Inode) -> &[Frag] {
        let first = rec.first as usize;
        self.frags
            .get(first..first.saturating_add(rec.count as usize))
            .unwrap_or(&[])
    }

    fn children(&self, dir: u32) -> &[Dirent] {
        self.dirents
            .get(run(&self.dirents, &dir, |d| d.pino))
            .unwrap_or(&[])
    }

    /// The body of the newest content node: where symbolic links keep
    /// their target and device nodes their numbers.
    fn special(&self, dev: &mut dyn BlockDevice, rec: &Inode, max: u32) -> Result<Vec<u8>> {
        let frag = self
            .frags_of(rec)
            .last()
            .ok_or_else(|| invalid("special inode without a data node"))?;
        if frag.size > max {
            return Err(invalid("oversized special inode"));
        }
        load(dev, frag)
    }

    fn attrs(&self, dev: &mut dyn BlockDevice, ino: u32, with_rdev: bool) -> Result<FileAttrs> {
        let rec = self.inode(ino)?;
        let kind = match rec.mode & S_IFMT {
            0o100000 => EntryKind::Regular,
            S_IFDIR => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        let size = match kind {
            // As the driver: a file ends with its last fragment even if
            // its recorded size says more.
            EntryKind::Regular => u64::from(rec.isize).min(rec.end),
            EntryKind::Symlink => self.frags_of(rec).last().map_or(0, |f| u64::from(f.size)),
            _ => 0,
        };
        let mut rdev = 0;
        if with_rdev && matches!(kind, EntryKind::Char | EntryKind::Block) {
            // Two encodings: the old 8:8 one, and the 32-bit one whose
            // layout `rdev` uses too.
            let raw = self.special(dev, rec, 4)?;
            rdev = match raw.len() {
                2 => u32::from(self.endian.u16(&raw, 0)),
                4 => self.endian.u32(&raw, 0),
                _ => return Err(invalid("device node without device numbers")),
            };
        }
        Ok(FileAttrs {
            kind,
            mode: (rec.mode & 0o7777) as u16,
            uid: u32::from(rec.uid),
            gid: u32::from(rec.gid),
            size,
            blocks: size.div_ceil(512),
            nlink: rec.nlink,
            atime: rec.atime,
            mtime: rec.mtime,
            ctime: rec.ctime,
            rdev,
            inode: ino,
        })
    }

    /// Resolve a path. Symbolic links are not followed.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut ino = ROOT_INO;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let dir = self.children(ino);
            // Exact bytes first; names that are not UTF-8 are reachable
            // by the lossy form they are listed under.
            let found = dir
                .binary_search_by(|d| (*d.name).cmp(part.as_bytes()))
                .ok()
                .and_then(|i| dir.get(i))
                .or_else(|| {
                    dir.iter()
                        .find(|d| String::from_utf8_lossy(&d.name) == part)
                })
                .ok_or_else(|| Error::InvalidArgument(format!("jffs2: missing {path:?}")))?;
            ino = found.ino;
        }
        Ok(Node {
            attrs: self.attrs(dev, ino, true)?,
            ino,
        })
    }

    /// List children and their metadata. Symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("jffs2: not a directory".into()));
        }
        self.children(dir.ino)
            .iter()
            .map(|d| {
                let a = self.attrs(dev, d.ino, false)?;
                Ok(DirEntry {
                    name: String::from_utf8_lossy(&d.name).into_owned(),
                    inode: d.ino,
                    kind: a.kind,
                    size: if a.kind == EntryKind::Regular {
                        a.size
                    } else {
                        0
                    },
                })
            })
            .collect()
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
                "jffs2: expected a regular file".into(),
            ));
        }
        let len = node.attrs.size;
        // Replaying the nodes oldest first, each overwriting its range,
        // leaves every byte with the newest node that covers it. So go
        // newest first and give each node only what is still uncovered.
        let mut map = Vec::new();
        let mut covered: BTreeMap<u64, u64> = BTreeMap::new();
        let mut merged = Vec::new();
        for frag in self.frags_of(self.inode(node.ino)?).iter().rev() {
            let lo = u64::from(frag.offset);
            let hi = (lo + u64::from(frag.size)).min(len);
            if lo >= hi {
                continue;
            }
            let (mut new_lo, mut new_hi) = (lo, hi);
            let mut at = lo;
            if let Some((&s, &e)) = covered.range(..lo).next_back()
                && e >= lo
            {
                new_lo = s;
                new_hi = new_hi.max(e);
                at = at.max(e);
                merged.push(s);
            }
            for (&s, &e) in covered.range(lo..=hi) {
                if s > at {
                    map.push(Piece {
                        start: at,
                        end: s,
                        frag: *frag,
                    });
                }
                at = at.max(e);
                new_hi = new_hi.max(e);
                merged.push(s);
            }
            if at < hi {
                map.push(Piece {
                    start: at,
                    end: hi,
                    frag: *frag,
                });
            }
            for s in merged.drain(..) {
                covered.remove(&s);
            }
            covered.insert(new_lo, new_hi);
        }
        map.sort_unstable_by_key(|p| p.start);
        Ok(FileReader {
            dev,
            map,
            len,
            pos: 0,
            cached: None,
            body: Vec::new(),
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "jffs2: expected a symbolic link".into(),
            ));
        }
        let mut target = self.special(dev, self.inode(node.ino)?, MAX_SYMLINK)?;
        if let Some(nul) = target.iter().position(|&b| b == 0) {
            target.truncate(nul);
        }
        if target.is_empty() {
            return Err(invalid("empty symbolic link"));
        }
        String::from_utf8(target)
            .map_err(|_| Error::Unsupported("jffs2: non-UTF-8 symbolic link".into()))
    }

    /// Extended attributes of a path, under the names Linux reports. POSIX
    /// ACLs are converted from the JFFS2 encoding to the `system.posix_acl_*`
    /// xattr encoding; an ACL that cannot be converted is left out.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let ino = self.lookup(dev, path)?.ino;
        // (sequence, pair); a name bound twice keeps the newer binding.
        let mut found: Vec<(u32, XattrPair)> = Vec::new();
        for &(_, xid, seq) in self
            .xrefs
            .get(run(&self.xrefs, &ino, |r| r.0))
            .unwrap_or(&[])
        {
            let Some(x) = self.xattrs.get(&xid) else {
                continue;
            };
            let name_len = usize::from(x.name_len);
            let mut data = vec![0; name_len + 1 + usize::from(x.value_len)];
            dev.read_at(u64::from(x.pos) + XATTR_SIZE, &mut data)?;
            let (name, value) = data.split_at(name_len);
            let value = value.get(1..).unwrap_or(&[]);
            let name = String::from_utf8_lossy(name);
            let (name, value) = match x.prefix {
                1 => (format!("user.{name}"), value.to_vec()),
                2 => (format!("security.{name}"), value.to_vec()),
                3 | 4 => {
                    let Some(acl) = posix_acl(self.endian, value) else {
                        continue;
                    };
                    let which = if x.prefix == 3 { "access" } else { "default" };
                    (format!("system.posix_acl_{which}"), acl)
                }
                5 => (format!("trusted.{name}"), value.to_vec()),
                _ => continue,
            };
            match found.iter_mut().find(|(_, p)| p.name == name) {
                Some(old) if seq > old.0 => *old = (seq, XattrPair { name, value }),
                Some(_) => {}
                None => found.push((seq, XattrPair { name, value })),
            }
        }
        Ok(found.into_iter().map(|(_, pair)| pair).collect())
    }
}

/// Convert a JFFS2 ACL (version 1; entries without an id are four bytes
/// long, the others eight) to the Linux xattr form (version 2, eight-byte
/// little-endian entries).
fn posix_acl(e: Endian, raw: &[u8]) -> Option<Vec<u8>> {
    const UNDEFINED_ID: u32 = u32::MAX;
    if raw.len() < 4 || e.u32(raw, 0) != 1 {
        return None;
    }
    let mut out = 2u32.to_le_bytes().to_vec();
    let mut at = 4;
    while at < raw.len() {
        let entry = raw.get(at..at + 4)?;
        let (tag, perm) = (e.u16(entry, 0), e.u16(entry, 2));
        let id = match tag {
            // Owner, owning group, mask, others.
            0x01 | 0x04 | 0x10 | 0x20 => {
                at += 4;
                UNDEFINED_ID
            }
            // Named user, named group.
            0x02 | 0x08 => {
                let id = e.u32(raw.get(at + 4..at + 8)?, 0);
                at += 8;
                id
            }
            _ => return None,
        };
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    Some(out)
}

/// A range of a file and the node whose data it shows.
struct Piece {
    start: u64,
    end: u64,
    frag: Frag,
}

/// A seekable JFFS2 file. Ranges no node covers are holes and read as
/// zeros; one decompressed node is cached.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    /// Disjoint pieces, sorted by start.
    map: Vec<Piece>,
    len: u64,
    pos: u64,
    /// Position of the node whose body is in `body`.
    cached: Option<u32>,
    body: Vec<u8>,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        if left == 0 || buf.is_empty() {
            return Ok(0);
        }
        // The first piece that ends after the position.
        let next = self.map.partition_point(|p| p.end <= self.pos);
        let piece = self.map.get(next);
        let (zeros, end) = match piece {
            Some(p) if p.start <= self.pos => (p.frag.compr == compr::ZERO, p.end),
            Some(p) => (true, p.start),
            None => (true, self.len),
        };
        let n = (end - self.pos).min(left).min(buf.len() as u64) as usize;
        let dst = &mut buf[..n];
        match piece {
            Some(p) if !zeros => {
                let frag = p.frag;
                if self.cached != Some(frag.pos) {
                    self.cached = None;
                    self.body = load(self.dev, &frag).map_err(io::Error::other)?;
                    self.cached = Some(frag.pos);
                }
                let from = (self.pos - u64::from(frag.offset)) as usize;
                let src = self
                    .body
                    .get(from..from + n)
                    .ok_or_else(|| io::Error::other("jffs2: node shorter than its range"))?;
                dst.copy_from_slice(src);
            }
            _ => dst.fill(0),
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Read and decompress the whole body of one content node.
fn load(dev: &mut dyn BlockDevice, frag: &Frag) -> Result<Vec<u8>> {
    if u64::from(frag.size) > MAX_DSIZE {
        return Err(Error::Unsupported(format!(
            "jffs2: node of {} bytes exceeds the {MAX_DSIZE}-byte limit",
            frag.size
        )));
    }
    // `csize` was checked against the node, and the node against
    // `MAX_NODE` and the image, when it was scanned.
    let mut stored = vec![0; frag.csize as usize];
    dev.read_at(u64::from(frag.pos) + INODE_SIZE, &mut stored)?;
    compr::decompress(frag.compr, &stored, frag.size as usize)
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "jffs2: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
