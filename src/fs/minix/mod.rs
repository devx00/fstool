//! Native, read-only Minix filesystem reader.
//!
//! Covers every on-disk revision the Linux driver and MINIX itself know:
//!
//! | magic    | version | directory entry        | inode    |
//! |----------|---------|------------------------|----------|
//! | `0x137F` | V1      | 16-bit ino + 14 bytes  | 32 bytes |
//! | `0x138F` | V1      | 16-bit ino + 30 bytes  | 32 bytes |
//! | `0x2468` | V2      | 16-bit ino + 14 bytes  | 64 bytes |
//! | `0x2478` | V2      | 16-bit ino + 30 bytes  | 64 bytes |
//! | `0x4D5A` | V3      | 32-bit ino + 60 bytes  | 64 bytes |
//!
//! Each magic may also appear byte-swapped, in which case every multi-byte
//! field of the image (superblock, inodes, zone pointers, directory inode
//! numbers, bitmap words) is big-endian.
//!
//! Layout: block 0 is the boot block, the superblock lives at byte 1024,
//! and the inode bitmap, zone bitmap and inode table follow from block 2.
//! V1 and V2 use 1024-byte blocks; V3 records its block size. Data is
//! addressed in *zones* of `block_size << s_log_zone_size` bytes. An
//! inode holds seven direct zones, one single- and one double-indirect
//! zone and, from V2 on, a triple-indirect zone; a zero pointer is a
//! hole. V1 inodes carry a 16-bit uid, an 8-bit gid and one timestamp;
//! V2/V3 inodes carry 16-bit uid/gid and separate atime/mtime/ctime.
//! Symbolic links keep their target in ordinary data zones and device
//! nodes keep their number in the first zone slot.
//!
//! Names and link targets that are not UTF-8 are surfaced lossily.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs};
use crate::{Error, Result};
use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Minix, "minix");

const SUPER_OFFSET: u64 = 1024;
const SUPER_LEN: usize = 32;
const DIRECT_ZONES: u64 = 7;
const MAX_BLOCK_SIZE: u32 = 65536;
const MAX_LOG_ZONE: u16 = 16;
const MAX_SYMLINK: u64 = 65536;
const ROOT_INO: u32 = 1;

fn invalid(reason: impl AsRef<str>) -> Error {
    Error::InvalidImage(format!("minix: {}", reason.as_ref()))
}

/// On-disk revision of a Minix filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// 32-byte inodes, 16-bit zone numbers, two indirection levels.
    V1,
    /// 64-byte inodes, 32-bit zone numbers, three indirection levels.
    V2,
    /// V2 inodes with a variable block size and 60-character names.
    V3,
}

/// Byte-order aware field decoding over a bounds-checked slice.
#[derive(Clone, Copy)]
struct Endian {
    big: bool,
}

impl Endian {
    fn u16(self, buf: &[u8], off: usize) -> u16 {
        match buf.get(off..).and_then(|b| b.first_chunk::<2>()) {
            Some(b) if self.big => u16::from_be_bytes(*b),
            Some(b) => u16::from_le_bytes(*b),
            None => 0,
        }
    }

    fn u32(self, buf: &[u8], off: usize) -> u32 {
        match buf.get(off..).and_then(|b| b.first_chunk::<4>()) {
            Some(b) if self.big => u32::from_be_bytes(*b),
            Some(b) => u32::from_le_bytes(*b),
            None => 0,
        }
    }
}

/// Geometry needed to locate inodes and map file blocks. Small and
/// `Copy` so that a file reader can outlive the borrow of [`Minix`].
#[derive(Clone, Copy)]
struct Layout {
    version: Version,
    endian: Endian,
    name_len: usize,
    block_size: u32,
    log_zone: u32,
    inodes: u32,
    zones: u32,
    imap_blocks: u32,
    zmap_blocks: u32,
    first_data_zone: u32,
    dev_size: u64,
}

#[derive(Clone, Copy)]
struct Inode {
    attrs: FileAttrs,
    zones: [u32; 10],
}

/// The most recently used indirect block of each indirection level.
#[derive(Default)]
struct Cache {
    slots: [Option<(u32, Vec<u8>)>; 3],
}

impl Layout {
    /// Decode the 32 bytes at offset 1024. `Ok(None)` means no Minix
    /// magic; `Err` means a magic was found but the geometry is absurd.
    fn parse(sb: &[u8; SUPER_LEN], dev_size: u64) -> Result<Option<Self>> {
        let mut failure = None;
        // V3 keeps its magic at offset 24; V1/V2 at offset 16.
        for (off, v3) in [(24usize, true), (16, false)] {
            let magic = [sb[off], sb[off + 1]];
            let le = u16::from_le_bytes(magic);
            let be = u16::from_be_bytes(magic);
            let classify = |m: u16| match (m, v3) {
                (0x4d5a, true) => Some((Version::V3, 60)),
                (0x137f, false) => Some((Version::V1, 14)),
                (0x138f, false) => Some((Version::V1, 30)),
                (0x2468, false) => Some((Version::V2, 14)),
                (0x2478, false) => Some((Version::V2, 30)),
                _ => None,
            };
            let (big, (version, name_len)) = match (classify(le), classify(be)) {
                (Some(found), _) => (false, found),
                (None, Some(found)) => (true, found),
                (None, None) => continue,
            };
            match Self::geometry(sb, Endian { big }, version, name_len, dev_size) {
                Ok(layout) => return Ok(Some(layout)),
                Err(e) => failure = failure.or(Some(e)),
            }
        }
        failure.map_or(Ok(None), Err)
    }

    fn geometry(
        sb: &[u8; SUPER_LEN],
        e: Endian,
        version: Version,
        name_len: usize,
        dev_size: u64,
    ) -> Result<Self> {
        let (inodes, zones, imap_blocks, zmap_blocks, first, log_zone, block_size) = match version {
            Version::V1 => (
                u32::from(e.u16(sb, 0)),
                u32::from(e.u16(sb, 2)),
                e.u16(sb, 4),
                e.u16(sb, 6),
                e.u16(sb, 8),
                e.u16(sb, 10),
                1024,
            ),
            Version::V2 => (
                u32::from(e.u16(sb, 0)),
                e.u32(sb, 20),
                e.u16(sb, 4),
                e.u16(sb, 6),
                e.u16(sb, 8),
                e.u16(sb, 10),
                1024,
            ),
            Version::V3 => (
                e.u32(sb, 0),
                e.u32(sb, 20),
                e.u16(sb, 6),
                e.u16(sb, 8),
                e.u16(sb, 10),
                e.u16(sb, 12),
                u32::from(e.u16(sb, 28)),
            ),
        };
        // A 16-bit field cannot say 65536; MINIX never went past 4096.
        if !(1024..MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_multiple_of(512) {
            return Err(invalid(format!("unsupported block size {block_size}")));
        }
        if log_zone > MAX_LOG_ZONE {
            return Err(invalid(format!("zone shift {log_zone} is out of range")));
        }
        if inodes == 0 || imap_blocks == 0 || zmap_blocks == 0 {
            return Err(invalid("empty inode table or bitmaps"));
        }
        let mut layout = Self {
            version,
            endian: e,
            name_len,
            block_size,
            log_zone: u32::from(log_zone),
            inodes,
            zones,
            imap_blocks: u32::from(imap_blocks),
            zmap_blocks: u32::from(zmap_blocks),
            first_data_zone: u32::from(first),
            dev_size,
        };
        let bs = u64::from(block_size);
        let inode_blocks = (u64::from(inodes) * layout.inode_size()).div_ceil(bs);
        let first_data_block = layout.inode_table_block() + inode_blocks;
        // MINIX 3 leaves the 16-bit field zero when the value does not fit.
        if layout.first_data_zone == 0 && version == Version::V3 {
            let zone = first_data_block.div_ceil(1 << layout.log_zone);
            layout.first_data_zone =
                u32::try_from(zone).map_err(|_| invalid("first data zone overflow"))?;
        }
        let first_zone = u64::from(layout.first_data_zone);
        if first_zone << layout.log_zone < first_data_block {
            return Err(invalid("first data zone overlaps the inode table"));
        }
        if u64::from(zones) <= first_zone {
            return Err(invalid("no data zones"));
        }
        let bits = bs * 8;
        if u64::from(imap_blocks) * bits < u64::from(inodes) + 1
            || u64::from(zmap_blocks) * bits < u64::from(zones) - first_zone + 1
        {
            return Err(invalid("bitmaps are too small for the volume"));
        }
        if first_data_block * bs > dev_size {
            return Err(invalid("metadata extends past the end of the device"));
        }
        Ok(layout)
    }

    fn inode_size(&self) -> u64 {
        match self.version {
            Version::V1 => 32,
            Version::V2 | Version::V3 => 64,
        }
    }

    /// Bytes per zone pointer inside an indirect block.
    fn pointer_size(&self) -> usize {
        match self.version {
            Version::V1 => 2,
            Version::V2 | Version::V3 => 4,
        }
    }

    fn ino_size(&self) -> usize {
        match self.version {
            Version::V1 | Version::V2 => 2,
            Version::V3 => 4,
        }
    }

    fn dirent_size(&self) -> usize {
        self.ino_size() + self.name_len
    }

    fn inode_table_block(&self) -> u64 {
        2 + u64::from(self.imap_blocks) + u64::from(self.zmap_blocks)
    }

    /// Count the clear bits among the first `bits` bits of a bitmap that
    /// starts at `block`. Bitmaps are arrays of 16-bit words in the
    /// image's byte order, numbered from the least significant bit.
    fn count_free(&self, dev: &mut dyn BlockDevice, block: u64, bits: u64) -> Result<u64> {
        let mut buf = vec![0u8; self.block_size as usize];
        let mut pos = block * u64::from(self.block_size);
        let mut left = bits;
        let mut free = 0u64;
        while left > 0 {
            let words = left.div_ceil(16).min(buf.len() as u64 / 2) as usize;
            let chunk = &mut buf[..words * 2];
            dev.read_at(pos, chunk)?;
            pos += chunk.len() as u64;
            for word in chunk.chunks_exact(2) {
                let take = left.min(16) as u32;
                let mask = if take == 16 {
                    u16::MAX
                } else {
                    (1u16 << take) - 1
                };
                let value = self.endian.u16(word, 0) & mask;
                free += u64::from(take - value.count_ones());
                left -= u64::from(take);
            }
        }
        Ok(free)
    }

    fn inode(&self, dev: &mut dyn BlockDevice, ino: u32) -> Result<Inode> {
        if ino == 0 || ino > self.inodes {
            return Err(invalid(format!("inode {ino} is out of range")));
        }
        let size = self.inode_size();
        let off = self.inode_table_block() * u64::from(self.block_size) + u64::from(ino - 1) * size;
        let mut raw = [0u8; 64];
        let raw = &mut raw[..size as usize];
        dev.read_at(off, raw)?;
        let e = self.endian;
        let mode = e.u16(raw, 0);
        let mut zones = [0u32; 10];
        let (nlink, uid, gid, len, atime, mtime, ctime) = match self.version {
            Version::V1 => {
                for (i, zone) in zones.iter_mut().take(9).enumerate() {
                    *zone = u32::from(e.u16(raw, 14 + 2 * i));
                }
                let time = e.u32(raw, 8);
                (
                    u32::from(raw[13]),
                    u32::from(e.u16(raw, 2)),
                    u32::from(raw[12]),
                    e.u32(raw, 4),
                    time,
                    time,
                    time,
                )
            }
            Version::V2 | Version::V3 => {
                for (i, zone) in zones.iter_mut().enumerate() {
                    *zone = e.u32(raw, 24 + 4 * i);
                }
                (
                    u32::from(e.u16(raw, 2)),
                    u32::from(e.u16(raw, 4)),
                    u32::from(e.u16(raw, 6)),
                    e.u32(raw, 8),
                    e.u32(raw, 12),
                    e.u32(raw, 16),
                    e.u32(raw, 20),
                )
            }
        };
        let kind = match mode & 0o170000 {
            0o100000 => EntryKind::Regular,
            0o040000 => EntryKind::Dir,
            0o120000 => EntryKind::Symlink,
            0o020000 => EntryKind::Char,
            0o060000 => EntryKind::Block,
            0o010000 => EntryKind::Fifo,
            0o140000 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        };
        // The first zone slot of a device node is its number, an old 8:8
        // `dev_t` in every version (MINIX and the Linux driver alike),
        // which is also the low half of the Linux layout the crate uses.
        let rdev = match kind {
            EntryKind::Char | EntryKind::Block => zones[0] & 0xffff,
            _ => 0,
        };
        let size = u64::from(len);
        let attrs = FileAttrs {
            kind,
            mode: mode & 0o7777,
            uid,
            gid,
            size,
            blocks: self.allocation(size) * u64::from(self.block_size / 512),
            nlink,
            atime,
            mtime,
            ctime,
            rdev,
            inode: ino,
        };
        Ok(Inode { attrs, zones })
    }

    /// Data plus indirect blocks a file of `size` bytes spans, which is
    /// what the Linux driver reports as `st_blocks` (holes included).
    fn allocation(&self, size: u64) -> u64 {
        let pointers = u64::from(self.block_size) / self.pointer_size() as u64;
        let mut blocks = size.div_ceil(u64::from(self.block_size));
        let mut total = blocks;
        let mut direct = DIRECT_ZONES;
        for _ in 0..self.max_depth() {
            if blocks <= direct {
                break;
            }
            blocks = (blocks - direct).div_ceil(pointers);
            total += blocks;
            direct = 1;
        }
        total
    }

    fn max_depth(&self) -> usize {
        match self.version {
            Version::V1 => 2,
            Version::V2 | Version::V3 => 3,
        }
    }

    /// Validate a non-zero zone number and return its first block.
    fn zone_block(&self, zone: u32) -> Result<u64> {
        if zone < self.first_data_zone || zone >= self.zones {
            return Err(invalid(format!("zone {zone} is outside the data area")));
        }
        Ok(u64::from(zone) << self.log_zone)
    }

    /// Translate a file block index to a device block; `None` is a hole.
    fn map(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        cache: &mut Cache,
        file_block: u64,
    ) -> Result<Option<u64>> {
        let within = file_block & ((1u64 << self.log_zone) - 1);
        let mut index = file_block >> self.log_zone;
        let zone = if index < DIRECT_ZONES {
            inode.zones[index as usize]
        } else {
            index -= DIRECT_ZONES;
            let psize = self.pointer_size();
            let pointers = u64::from(self.block_size) / psize as u64;
            // Find the indirection depth whose span contains `index`.
            let mut depth = 1usize;
            let mut span = pointers;
            while index >= span {
                index -= span;
                depth += 1;
                if depth > self.max_depth() {
                    return Err(invalid("file offset exceeds the addressable size"));
                }
                span *= pointers;
            }
            let mut zone = inode.zones[6 + depth];
            for level in (0..depth).rev() {
                if zone == 0 {
                    return Ok(None);
                }
                let block = self.zone_block(zone)?;
                let div = pointers.pow(level as u32);
                let slot = (index / div) as usize;
                index %= div;
                let entry = &mut cache.slots[level];
                if entry.as_ref().is_none_or(|(cached, _)| *cached != zone) {
                    let mut data = entry.take().map(|(_, data)| data).unwrap_or_default();
                    data.resize(self.block_size as usize, 0);
                    dev.read_at(block * u64::from(self.block_size), &mut data)?;
                    *entry = Some((zone, data));
                }
                let data = entry.as_ref().map_or(&[][..], |(_, data)| data);
                zone = match psize {
                    2 => u32::from(self.endian.u16(data, slot * 2)),
                    _ => self.endian.u32(data, slot * 4),
                };
            }
            zone
        };
        if zone == 0 {
            return Ok(None);
        }
        Ok(Some(self.zone_block(zone)? + within))
    }

    /// Fill `buf` from byte `pos` of the inode's data; holes read as zero.
    /// The caller keeps the range inside the inode's size.
    fn read_data(
        &self,
        dev: &mut dyn BlockDevice,
        inode: &Inode,
        cache: &mut Cache,
        mut pos: u64,
        mut buf: &mut [u8],
    ) -> Result<()> {
        let bs = u64::from(self.block_size);
        while !buf.is_empty() {
            let off = pos % bs;
            let n = (bs - off).min(buf.len() as u64) as usize;
            let (head, rest) = buf.split_at_mut(n);
            match self.map(dev, inode, cache, pos / bs)? {
                Some(block) => dev.read_at(block * bs + off, head)?,
                None => head.fill(0),
            }
            pos += n as u64;
            buf = rest;
        }
        Ok(())
    }

    /// Call `visit(name, ino)` for every live entry, including `.` and
    /// `..`, until it returns `false`.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut visit: impl FnMut(&[u8], u32) -> bool,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("minix: not a directory".into()));
        }
        let bs = u64::from(self.block_size);
        let size = dir.attrs.size;
        let volume = (u64::from(self.zones) << self.log_zone) * bs;
        if size > volume.min(self.dev_size) {
            return Err(invalid("directory is larger than the volume"));
        }
        let entry = self.dirent_size();
        let ino_size = self.ino_size();
        let mut cache = Cache::default();
        let mut block = vec![0u8; self.block_size as usize];
        // A block listed twice would let a small image fake a huge
        // directory; a real directory never shares blocks.
        let mut seen = HashSet::new();
        let mut pos = 0;
        while pos < size {
            let n = (size - pos).min(bs) as usize;
            if let Some(phys) = self.map(dev, dir, &mut cache, pos / bs)? {
                if !seen.insert(phys) {
                    return Err(invalid("directory block is referenced twice"));
                }
                let data = &mut block[..n];
                dev.read_at(phys * bs, data)?;
                for record in data.chunks_exact(entry) {
                    let ino = match ino_size {
                        2 => u32::from(self.endian.u16(record, 0)),
                        _ => self.endian.u32(record, 0),
                    };
                    let name = record.get(ino_size..).unwrap_or_default();
                    let name = name.split(|&b| b == 0).next().unwrap_or_default();
                    if ino == 0 || name.is_empty() || name.contains(&b'/') {
                        continue;
                    }
                    if !visit(name, ino) {
                        return Ok(());
                    }
                }
            }
            pos += n as u64;
        }
        Ok(())
    }
}

/// An opened Minix filesystem. Inodes, directories and zone maps are
/// decoded on demand from the borrowed block device.
pub struct Minix {
    layout: Layout,
    state: Option<u16>,
    max_size: u32,
    free_inodes: u64,
    free_zones: u64,
}

fn read_super(dev: &mut dyn BlockDevice) -> Result<Option<Layout>> {
    let size = dev.total_size();
    if size < SUPER_OFFSET + SUPER_LEN as u64 {
        return Ok(None);
    }
    let mut sb = [0u8; SUPER_LEN];
    dev.read_at(SUPER_OFFSET, &mut sb)?;
    Layout::parse(&sb, size)
}

/// Report whether the device carries a plausible Minix superblock: one of
/// the ten magics (five revisions, either byte order) at byte 1040 or
/// 1048 together with a self-consistent geometry. The two-byte magic
/// alone is too weak to tell Minix from unrelated data.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(matches!(read_super(dev), Ok(Some(_))))
}

/// Open the filesystem at the beginning of the device or partition.
pub fn open(dev: &mut dyn BlockDevice) -> Result<Minix> {
    Minix::open(dev)
}

impl Minix {
    /// Open the filesystem at the beginning of the device or partition.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let layout = read_super(dev)?.ok_or_else(|| invalid("no superblock magic"))?;
        let mut sb = [0u8; SUPER_LEN];
        dev.read_at(SUPER_OFFSET, &mut sb)?;
        let e = layout.endian;
        let (state, max_size) = match layout.version {
            Version::V1 | Version::V2 => (Some(e.u16(&sb, 18)), e.u32(&sb, 12)),
            Version::V3 => (None, e.u32(&sb, 16)),
        };
        if layout.inode(dev, ROOT_INO)?.attrs.kind != EntryKind::Dir {
            return Err(invalid("root inode is not a directory"));
        }
        // Bit 0 of either map is reserved and always set; zone bit `n`
        // stands for zone `first_data_zone + n - 1`.
        let free_inodes = layout.count_free(dev, 2, u64::from(layout.inodes) + 1)?;
        let free_zones = layout.count_free(
            dev,
            2 + u64::from(layout.imap_blocks),
            u64::from(layout.zones - layout.first_data_zone) + 1,
        )?;
        Ok(Self {
            layout,
            state,
            max_size,
            free_inodes,
            free_zones,
        })
    }

    /// On-disk revision.
    pub fn version(&self) -> Version {
        self.layout.version
    }

    /// Whether the image stores its fields big-endian (swapped magic).
    pub fn is_big_endian(&self) -> bool {
        self.layout.endian.big
    }

    /// Longest file name a directory entry can hold: 14, 30 or 60.
    pub fn name_max(&self) -> u32 {
        self.layout.name_len as u32
    }

    /// Filesystem block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.layout.block_size
    }

    /// Bytes per allocation zone: `block_size << s_log_zone_size`.
    pub fn zone_size(&self) -> u64 {
        u64::from(self.layout.block_size) << self.layout.log_zone
    }

    /// Number of inodes in the inode table.
    pub fn inode_count(&self) -> u32 {
        self.layout.inodes
    }

    /// Size of the volume in zones, metadata included.
    pub fn zone_count(&self) -> u32 {
        self.layout.zones
    }

    /// Largest file size the creator recorded (`s_max_size`).
    pub fn max_file_size(&self) -> u32 {
        self.max_size
    }

    /// The V1/V2 `s_state` word: bit 0 set means cleanly unmounted, bit 1
    /// means errors were detected. V3 has no such field.
    pub fn state(&self) -> Option<u16> {
        self.state
    }

    fn stats(&self) -> StatFs {
        let l = &self.layout;
        StatFs {
            block_size: l.block_size,
            blocks: u64::from(l.zones - l.first_data_zone) << l.log_zone,
            blocks_free: self.free_zones << l.log_zone,
            blocks_avail: self.free_zones << l.log_zone,
            inodes: u64::from(l.inodes),
            inodes_free: self.free_inodes,
            name_max: l.name_len as u32,
        }
    }

    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Inode> {
        let l = &self.layout;
        let mut inode = l.inode(dev, ROOT_INO)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if inode.attrs.kind != EntryKind::Dir {
                return Err(Error::InvalidArgument(format!(
                    "minix: {path:?} crosses a non-directory"
                )));
            }
            let mut next = None;
            l.visit_dir(dev, &inode, |name, ino| {
                if String::from_utf8_lossy(name) == part {
                    next = Some(ino);
                }
                next.is_none()
            })?;
            let ino =
                next.ok_or_else(|| Error::InvalidArgument(format!("minix: missing {path:?}")))?;
            inode = l.inode(dev, ino)?;
        }
        Ok(inode)
    }

    /// List the children of a directory. Symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut raw = Vec::new();
        self.layout.visit_dir(dev, &dir, |name, ino| {
            if !matches!(name, b"." | b"..") {
                raw.push((String::from_utf8_lossy(name).into_owned(), ino));
            }
            true
        })?;
        let mut entries = Vec::with_capacity(raw.len());
        for (name, ino) in raw {
            // An entry naming a nonexistent inode stays visible as an
            // unknown node instead of hiding its siblings.
            let (kind, size) = match self.layout.inode(dev, ino) {
                Ok(i) if i.attrs.kind == EntryKind::Regular => (EntryKind::Regular, i.attrs.size),
                Ok(i) => (i.attrs.kind, 0),
                Err(Error::InvalidImage(_)) => (EntryKind::Unknown, 0),
                Err(e) => return Err(e),
            };
            entries.push(DirEntry {
                name,
                inode: ino,
                kind,
                size,
            });
        }
        Ok(entries)
    }

    /// Attributes of the node at `path`, without following a final link.
    pub fn attrs(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<FileAttrs> {
        Ok(self.lookup(dev, path)?.attrs)
    }

    /// Open a streaming, seekable regular-file reader.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "minix: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            dev,
            layout: self.layout,
            inode,
            cache: Cache::default(),
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let inode = self.lookup(dev, path)?;
        if inode.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "minix: expected a symbolic link".into(),
            ));
        }
        if inode.attrs.size > MAX_SYMLINK {
            return Err(invalid("symbolic link target is too long"));
        }
        let mut buf = vec![0u8; inode.attrs.size as usize];
        self.layout
            .read_data(dev, &inode, &mut Cache::default(), 0, &mut buf)?;
        let target = buf.split(|&b| b == 0).next().unwrap_or_default();
        Ok(String::from_utf8_lossy(target).into_owned())
    }
}

/// A seekable Minix file. Zone pointers are resolved as the file is read;
/// holes read as zeros.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    layout: Layout,
    inode: Inode,
    cache: Cache,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.inode.attrs.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len().saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            self.layout
                .read_data(
                    self.dev,
                    &self.inode,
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
            SeekFrom::End(x) => i128::from(self.len()) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "minix: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
