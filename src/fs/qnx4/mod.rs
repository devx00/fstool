//! Read QNX4 filesystems (the `Fsys` / `fs-qnx4.so` on-disk format).
//!
//! Everything is little-endian and addressed in 512-byte blocks; block
//! numbers on disk are 1-based.
//!
//! ```text
//! block 1   boot loader
//! block 2   superblock: four 64-byte inode entries `/`, `.inodes`,
//!           `.boot`, `.altboot`
//! block 3.. allocation bitmap (`.bitmap`, one bit per block, set = used)
//! block 4.. root directory (as written by `dinit`; located through the
//!           superblock entry, not assumed)
//! ```
//!
//! A directory is a file of 64-byte entries. An entry is either the inode
//! itself (16-byte name, size, first extent, times, mode, owner, link
//! count) or, with `QNX4_FILE_LINK` set, a link entry: a 48-byte name plus
//! the block and slot of an inode entry kept elsewhere (normally in
//! `/.inodes`). Hard links and names longer than 16 bytes use link
//! entries.
//!
//! A file's first extent is stored in its inode entry; further extents are
//! in a chain of extent blocks (`xblk`, up to 60 extents each, signature
//! `IamXblk`).
//!
//! Names longer than 48 bytes (QNX 4.25 patch D and `fs-qnx4.so`, up to
//! 505 bytes) are kept in `/.longfilenames`: the link entry holds a
//! truncated alias and, in bytes 53..57, the 1-based number of a block
//! whose bytes 6.. hold the NUL-terminated name (bytes 0..4 and 4 point
//! back at the directory block and slot). This layout has no public
//! specification; it was established from an image written by
//! `fs-qnx4.so`.
//!
//! Device numbers of special files are not recoverable: no public
//! description says where the format keeps them, and the Linux driver
//! reports 0 as well.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Qnx4, "qnx4");

const BLOCK: u64 = 512;
const ENTRY: usize = 64;
const ENTRIES_PER_BLOCK: u64 = 8;
/// 0-based block holding the superblock.
const SUPER_BLOCK: u64 = 1;
const SHORT_NAME: usize = 16;
const LINK_NAME: usize = 48;
const LONG_NAME: usize = 505;
/// Offset of the name inside a `.longfilenames` block.
const LONG_NAME_OFFSET: usize = 6;
const XBLK_EXTENTS: usize = 60;
const XBLK_SIGNATURE: &[u8; 8] = b"IamXblk\0";
/// Largest directory accepted, in bytes (half a million entries).
const MAX_DIR_SIZE: u64 = 32 << 20;
const MAX_SYMLINK: u64 = 4096;
/// Largest bitmap scanned for the free-block count (covers 256 GiB).
const MAX_BITMAP: u64 = 64 << 20;

/// The entry is in use.
pub const STATUS_USED: u8 = 0x01;
/// The file was modified since the last backup.
pub const STATUS_MODIFIED: u8 = 0x02;
/// The file is being grown.
pub const STATUS_BUSY: u8 = 0x04;
/// The directory entry is a link to an inode entry stored elsewhere.
pub const STATUS_LINK: u8 = 0x08;
/// The entry is an inode referenced by link entries.
pub const STATUS_INODE: u8 = 0x10;
/// The filesystem was cleanly unmounted (root entry only).
pub const STATUS_FSYSCLEAN: u8 = 0x20;

const S_IFMT: u16 = 0o170000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx4: {reason}"))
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

/// The bytes of `raw` up to the first NUL.
fn cstr(raw: &[u8]) -> &[u8] {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw.get(..end).unwrap_or(raw)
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

/// A contiguous run of blocks of one file.
#[derive(Clone, Copy)]
struct Extent {
    /// First block of the run within the file.
    file: u64,
    /// First block of the run on the device, 0-based.
    phys: u64,
    /// Length in blocks.
    len: u64,
}

/// One 64-byte inode entry and where it was found.
#[derive(Clone, Copy)]
struct Inode {
    /// 0-based block of the entry.
    blk: u64,
    /// Slot of the entry within the block.
    idx: u8,
    size: u32,
    first_blk: u32,
    first_len: u32,
    xblk: u32,
    ftime: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    num_xtnts: u16,
    mode: u16,
    uid: u16,
    gid: u16,
    nlink: u16,
    status: u8,
}

impl Inode {
    fn parse(raw: &[u8], blk: u64, idx: u8) -> Self {
        Self {
            blk,
            idx,
            size: le32(raw, 16),
            first_blk: le32(raw, 20),
            first_len: le32(raw, 24),
            xblk: le32(raw, 28),
            ftime: le32(raw, 32),
            mtime: le32(raw, 36),
            atime: le32(raw, 40),
            ctime: le32(raw, 44),
            num_xtnts: le16(raw, 48),
            mode: le16(raw, 50),
            uid: le16(raw, 52),
            gid: le16(raw, 54),
            nlink: le16(raw, 56),
            status: raw.get(63).copied().unwrap_or(0),
        }
    }

    fn kind(&self) -> EntryKind {
        kind_of(self.mode)
    }

    /// Inode number as the Linux driver numbers them: block * 8 + slot.
    fn number(&self) -> u32 {
        // Block numbers are 32-bit on disk; the top three bits wrap exactly
        // as they do in the Linux driver.
        (self.blk.wrapping_mul(ENTRIES_PER_BLOCK) as u32).wrapping_add(u32::from(self.idx))
    }

    fn attrs(&self) -> FileAttrs {
        let size = u64::from(self.size);
        FileAttrs {
            kind: self.kind(),
            mode: self.mode & 0o7777,
            uid: u32::from(self.uid),
            gid: u32::from(self.gid),
            size,
            blocks: size.div_ceil(BLOCK),
            nlink: u32::from(self.nlink),
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            rdev: 0,
            inode: self.number(),
        }
    }
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
    inode: Inode,
}

impl From<Inode> for Node {
    fn from(inode: Inode) -> Self {
        Self {
            attrs: inode.attrs(),
            inode,
        }
    }
}

/// An opened QNX4 filesystem.
pub struct Qnx4 {
    /// Device size in whole blocks.
    blocks: u64,
    root: Inode,
    /// Blocks covered by the allocation bitmap and how many of them are
    /// free; zero when the bitmap could not be read.
    bitmap_blocks: u64,
    free_blocks: u64,
}

/// Whether block 2 holds a QNX4 superblock: a root entry named `/` that
/// is a used directory with a first extent. The format has no magic
/// number; this is the check the Linux driver makes, tightened.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    if dev.total_size() < (SUPER_BLOCK + 1) * BLOCK {
        return Ok(false);
    }
    let mut raw = [0; ENTRY];
    dev.read_at(SUPER_BLOCK * BLOCK, &mut raw)?;
    Ok(root_entry(&raw, dev.total_size() / BLOCK).is_some())
}

/// Parse the superblock's root entry, or `None` when it is not one.
fn root_entry(raw: &[u8; ENTRY], blocks: u64) -> Option<Inode> {
    if raw[0] != b'/' || raw[1..SHORT_NAME].iter().any(|&b| b != 0) {
        return None;
    }
    let root = Inode::parse(raw, SUPER_BLOCK, 0);
    let first = u64::from(root.first_blk);
    let ok = root.kind() == EntryKind::Dir
        && root.status & STATUS_USED != 0
        && root.status & STATUS_LINK == 0
        && root.num_xtnts >= 1
        && root.first_len >= 1
        && first > SUPER_BLOCK + 1
        && first - 1 + u64::from(root.first_len) <= blocks
        && root.size != 0
        && u64::from(root.size).is_multiple_of(ENTRY as u64);
    ok.then_some(root)
}

/// Open a QNX4 filesystem; see [`Qnx4::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Qnx4> {
    Qnx4::open(dev)
}

/// What a directory slot refers to.
struct Slot {
    name: Vec<u8>,
    /// Status byte of the directory slot itself.
    status: u8,
    inode: Inode,
}

impl Qnx4 {
    /// Open a QNX4 filesystem and validate its superblock.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        let blocks = dev.total_size() / BLOCK;
        if blocks < SUPER_BLOCK + 1 {
            return Err(invalid("device too small"));
        }
        let mut raw = [0; ENTRY];
        dev.read_at(SUPER_BLOCK * BLOCK, &mut raw)?;
        let root = root_entry(&raw, blocks).ok_or_else(|| invalid("no root entry in block 2"))?;
        let mut fs = Self {
            blocks,
            root,
            bitmap_blocks: 0,
            free_blocks: 0,
        };
        // The bitmap only feeds statfs; a damaged one is not fatal.
        if let Ok(Some((covered, free))) = fs.scan_bitmap(dev) {
            fs.bitmap_blocks = covered;
            fs.free_blocks = free;
        }
        Ok(fs)
    }

    /// Whether the filesystem was cleanly unmounted.
    pub fn is_clean(&self) -> bool {
        self.root.status & STATUS_FSYSCLEAN != 0
    }

    /// The raw status byte (`STATUS_*`) of the inode `path` resolves to.
    pub fn status_flags(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u8> {
        Ok(self.lookup(dev, path)?.inode.status)
    }

    /// Creation time (`di_ftime`, seconds since 1970) of `path`.
    pub fn creation_time(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<u32> {
        Ok(self.lookup(dev, path)?.inode.ftime)
    }

    fn stats(&self) -> crate::fs::StatFs {
        let blocks = if self.bitmap_blocks == 0 {
            self.blocks
        } else {
            self.bitmap_blocks
        };
        crate::fs::StatFs {
            block_size: BLOCK as u32,
            blocks,
            blocks_free: self.free_blocks,
            blocks_avail: self.free_blocks,
            inodes: 0,
            inodes_free: 0,
            name_max: LONG_NAME as u32,
        }
    }

    /// Count the blocks `/.bitmap` covers and the free ones among them.
    fn scan_bitmap(&self, dev: &mut dyn BlockDevice) -> Result<Option<(u64, u64)>> {
        let mut found = None;
        self.visit_dir(dev, &self.root, |_, slot| {
            if slot.name == b".bitmap" {
                found = Some(slot.inode);
            }
            Ok(found.is_none())
        })?;
        let Some(inode) = found else {
            return Ok(None);
        };
        let size = u64::from(inode.size);
        if size > MAX_BITMAP {
            return Ok(None);
        }
        let extents = self.extents(dev, &inode)?;
        let covered = (size * 8).min(self.blocks);
        let (mut used, mut pos) = (0u64, 0u64);
        let mut buf = [0; BLOCK as usize];
        while pos * 8 < covered {
            read_extents(dev, &extents, pos, &mut buf)?;
            // Bits past `covered` in the last block are not counted.
            let bits = (covered - pos * 8).min(BLOCK * 8) as usize;
            let full = bits / 8;
            used += buf
                .iter()
                .take(full)
                .map(|b| u64::from(b.count_ones()))
                .sum::<u64>();
            if let Some(&last) = buf.get(full).filter(|_| !bits.is_multiple_of(8)) {
                used += u64::from((last & ((1u8 << (bits % 8)) - 1)).count_ones());
            }
            pos += BLOCK;
        }
        Ok(Some((covered, covered.saturating_sub(used))))
    }

    fn read_block(&self, dev: &mut dyn BlockDevice, blk: u64) -> Result<[u8; BLOCK as usize]> {
        if blk >= self.blocks {
            return Err(invalid("block number past the end of the device"));
        }
        let mut buf = [0; BLOCK as usize];
        dev.read_at(blk * BLOCK, &mut buf)?;
        Ok(buf)
    }

    /// Convert an on-disk extent to a device run, validating it.
    fn extent(&self, file: u64, blk: u32, len: u32) -> Result<Extent> {
        let (blk, len) = (u64::from(blk), u64::from(len));
        if blk == 0 || blk - 1 + len > self.blocks {
            return Err(invalid("extent outside the device"));
        }
        Ok(Extent {
            file,
            phys: blk - 1,
            len,
        })
    }

    /// The extent list of a file: the extent in the inode entry, then the
    /// chain of extent blocks. At most `di_num_xtnts` extents are taken,
    /// as in the Linux driver, which also bounds the walk.
    fn extents(&self, dev: &mut dyn BlockDevice, inode: &Inode) -> Result<Vec<Extent>> {
        let total = usize::from(inode.num_xtnts);
        let mut out = Vec::new();
        if total == 0 {
            return Ok(out);
        }
        let mut file = 0u64;
        if inode.first_len != 0 {
            let e = self.extent(0, inode.first_blk, inode.first_len)?;
            file = e.len;
            out.push(e);
        }
        let mut seen = 1;
        let mut next = inode.xblk;
        while seen < total && next != 0 {
            let raw = self.read_block(dev, u64::from(next) - 1)?;
            if raw.get(496..504) != Some(XBLK_SIGNATURE.as_slice()) {
                return Err(invalid("extent block without its signature"));
            }
            let count = usize::from(raw[8]);
            if count == 0 || count > XBLK_EXTENTS {
                return Err(invalid("bad extent count in extent block"));
            }
            for i in 0..count {
                if seen >= total {
                    break;
                }
                seen += 1;
                let (blk, len) = (le32(&raw, 16 + i * 8), le32(&raw, 20 + i * 8));
                if len == 0 {
                    continue;
                }
                let e = self.extent(file, blk, len)?;
                file += e.len;
                out.push(e);
            }
            next = le32(&raw, 0);
        }
        Ok(out)
    }

    /// Read the inode entry in slot `idx` of 0-based block `blk`.
    fn inode_at(&self, dev: &mut dyn BlockDevice, blk: u64, idx: u8) -> Result<Inode> {
        if u64::from(idx) >= ENTRIES_PER_BLOCK {
            return Err(invalid("inode slot out of range"));
        }
        let raw = self.read_block(dev, blk)?;
        let off = usize::from(idx) * ENTRY;
        let entry = raw
            .get(off..off + ENTRY)
            .ok_or_else(|| invalid("inode slot out of range"))?;
        Ok(Inode::parse(entry, blk, idx))
    }

    /// The long name stored in 1-based block `blk` of `.longfilenames`,
    /// if that block holds one.
    fn long_name(&self, dev: &mut dyn BlockDevice, blk: u32) -> Result<Option<Vec<u8>>> {
        let blk = u64::from(blk);
        if blk == 0 || blk > self.blocks {
            return Ok(None);
        }
        let raw = self.read_block(dev, blk - 1)?;
        let name = raw
            .get(LONG_NAME_OFFSET..LONG_NAME_OFFSET + LONG_NAME)
            .map(cstr)
            .unwrap_or_default();
        Ok((!name.is_empty()).then(|| name.to_vec()))
    }

    /// Walk the live entries of `dir`, `.` and `..` included. The callback
    /// returns `false` to stop.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut f: impl FnMut(&mut dyn BlockDevice, Slot) -> Result<bool>,
    ) -> Result<()> {
        if dir.kind() != EntryKind::Dir {
            return Err(Error::InvalidArgument("qnx4: not a directory".into()));
        }
        let size = u64::from(dir.size);
        if size > MAX_DIR_SIZE {
            return Err(invalid("directory too large"));
        }
        let extents = self.extents(dev, dir)?;
        let mut left = size.div_ceil(BLOCK);
        for e in &extents {
            for blk in e.phys..e.phys + e.len.min(left) {
                let raw = self.read_block(dev, blk)?;
                for (idx, entry) in raw.chunks_exact(ENTRY).enumerate() {
                    let status = entry[ENTRY - 1];
                    if entry[0] == 0 || status & (STATUS_USED | STATUS_LINK) == 0 {
                        continue;
                    }
                    let slot = if status & STATUS_LINK != 0 {
                        let target = u64::from(le32(entry, 48));
                        if target == 0 {
                            return Err(invalid("link entry without an inode block"));
                        }
                        let inode = self.inode_at(dev, target - 1, entry[52])?;
                        let name = match self.long_name(dev, le32(entry, 53))? {
                            Some(name) => name,
                            None => cstr(&entry[..LINK_NAME]).to_vec(),
                        };
                        Slot {
                            name,
                            status,
                            inode,
                        }
                    } else {
                        Slot {
                            name: cstr(&entry[..SHORT_NAME]).to_vec(),
                            status,
                            inode: Inode::parse(entry, blk, idx as u8),
                        }
                    };
                    if !f(dev, slot)? {
                        return Ok(());
                    }
                }
            }
            left = left.saturating_sub(e.len);
            if left == 0 {
                break;
            }
        }
        Ok(())
    }

    /// Resolve a path. Link entries (hard links, the stored `.` and `..`)
    /// are followed to their inode; symbolic links are not.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut inode = self.root;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let mut found = None;
            self.visit_dir(dev, &inode, |_, slot| {
                if slot.name == part.as_bytes() {
                    found = Some(slot.inode);
                }
                Ok(found.is_none())
            })?;
            inode =
                found.ok_or_else(|| Error::InvalidArgument(format!("qnx4: missing {path:?}")))?;
        }
        Ok(inode.into())
    }

    /// List children and their metadata. Link entries report the inode
    /// they point at; symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.visit_dir(dev, &dir.inode, |_, slot| {
            if slot.name != b"." && slot.name != b".." {
                let kind = slot.inode.kind();
                entries.push(DirEntry {
                    name: String::from_utf8_lossy(&slot.name).into_owned(),
                    inode: slot.inode.number(),
                    kind,
                    size: if kind == EntryKind::Regular {
                        u64::from(slot.inode.size)
                    } else {
                        0
                    },
                });
            }
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Whether the directory entry `path` names is a link entry, i.e. its
    /// inode lives in `/.inodes` (hard links and long names).
    pub fn is_link_entry(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<bool> {
        let (parent, name) = match path.trim_end_matches('/').rsplit_once('/') {
            Some((parent, name)) => (parent, name),
            None => ("", path),
        };
        let dir = self.lookup(dev, parent)?;
        let mut found = None;
        self.visit_dir(dev, &dir.inode, |_, slot| {
            if slot.name == name.as_bytes() {
                found = Some(slot.status & STATUS_LINK != 0);
            }
            Ok(found.is_none())
        })?;
        found.ok_or_else(|| Error::InvalidArgument(format!("qnx4: missing {path:?}")))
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
                "qnx4: expected a regular file".into(),
            ));
        }
        let extents = self.extents(dev, &node.inode)?;
        Ok(FileReader {
            dev,
            extents,
            len: node.attrs.size,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "qnx4: expected a symbolic link".into(),
            ));
        }
        if node.attrs.size == 0 || node.attrs.size > MAX_SYMLINK {
            return Err(invalid("invalid symbolic link length"));
        }
        let extents = self.extents(dev, &node.inode)?;
        let mut buf = vec![0; node.attrs.size as usize];
        read_extents(dev, &extents, 0, &mut buf)?;
        let target = cstr(&buf);
        if target.is_empty() {
            return Err(invalid("empty symbolic link"));
        }
        String::from_utf8(target.to_vec())
            .map_err(|_| Error::Unsupported("qnx4: non-UTF-8 symbolic link".into()))
    }
}

/// Fill `buf` from file offset `pos`. Blocks no extent covers read as
/// zeros, as in the Linux driver.
fn read_extents(
    dev: &mut dyn BlockDevice,
    extents: &[Extent],
    mut pos: u64,
    mut buf: &mut [u8],
) -> Result<()> {
    while !buf.is_empty() {
        let blk = pos / BLOCK;
        // Extents are sorted by file block and contiguous.
        let i = extents.partition_point(|e| e.file + e.len <= blk);
        let n = match extents.get(i) {
            Some(e) if e.file <= blk => {
                let within = pos - e.file * BLOCK;
                let n = (e.len * BLOCK - within).min(buf.len() as u64) as usize;
                // The extent was checked against the device when listed.
                dev.read_at(e.phys * BLOCK + within, &mut buf[..n])?;
                n
            }
            _ => {
                buf.fill(0);
                buf.len()
            }
        };
        pos += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// A seekable QNX4 file.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    extents: Vec<Extent>,
    len: u64,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n > 0 {
            read_extents(self.dev, &self.extents, self.pos, &mut buf[..n])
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
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "qnx4: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
