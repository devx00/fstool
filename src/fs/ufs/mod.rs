//! Read the Berkeley Fast File System: UFS1 (FFS) and UFS2.
//!
//! The layout follows the BSD headers `ufs/ffs/fs.h`, `ufs/ufs/dinode.h`,
//! `ufs/ufs/dir.h` and `ufs/ufs/extattr.h`:
//!
//! ```text
//! superblock   1376 bytes at byte 65536, 8192, 0 or 262144; magic at +1372
//! cylinder     `fs_fpg` fragments each; the inode table of group `c`
//! groups       starts `fs_iblkno` fragments into the group
//! dinode       128 bytes (UFS1, 32-bit block numbers) or 256 bytes (UFS2,
//!              64-bit block numbers, birth time, extended attribute area)
//! file data    12 direct blocks, then single, double and triple indirect
//!              blocks; addresses count fragments, 0 is a hole
//! directory    records `ino | reclen | type | namlen | name` (4.4BSD) or
//!              `ino | reclen | namlen16 | name` (4.2BSD, Sun, NeXTstep)
//! ```
//!
//! Either byte order is accepted; it is taken from the superblock magic.
//! The variants differ only in details this reader derives from the
//! superblock (see [`Flavour`]) or takes from [`Options`]:
//!
//! * FreeBSD, NetBSD (FFSv1, FFSv2, FFSv2 with extended attributes),
//!   OpenBSD and Mac OS X write the 4.4BSD inode (32-bit ids at the end of
//!   the dinode) and directory formats, with symbolic links shorter than
//!   `fs_maxsymlinklen` stored in the inode's block-pointer area.
//! * 4.2BSD/4.3BSD, NeXTstep and HP-UX keep 16-bit ids and 16-bit name
//!   lengths in directory records.
//! * SunOS 4 and Solaris use the old directory records; Solaris keeps
//!   32-bit ids in a later field whenever the 16-bit one holds 0xffff and
//!   stores device numbers in SVR4 form, in the first direct-block slot on
//!   SPARC and the second on x86.
//!
//! Soft-updates journals (`.sujournal`) and gjournal are plain files and
//! flags here: the on-disk tree is read as it stands, nothing is replayed,
//! and an unclean filesystem opens like a clean one. A snapshot file reads
//! as the frozen filesystem image it stands for: blocks it never copied
//! come from the live device, as in the BSD kernels.

use crate::block::BlockDevice;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs, XattrPair};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};

readonly_filesystem!(Ufs, "ufs", xattrs);

const MAGIC_UFS1: u32 = 0x0001_1954;
const MAGIC_UFS2: u32 = 0x1954_0119;
/// NetBSD FFSv2 with the extended attribute area in use.
const MAGIC_UFS2EA: u32 = 0x1901_2038;
/// Solaris multi-terabyte UFS.
const MAGIC_SUN_MTB: u32 = 0x00de_cade;
/// Old 4.2BSD-era images (the Linux driver's `UFS_MAGIC_BW`).
const MAGIC_BW: u32 = 0x0f24_2697;
/// HP-UX: long file names, secure, feature bits, 4 GB uids.
const MAGIC_HP: [u32; 4] = [0x0009_5014, 0x0061_2195, 0x0019_5612, 0x0523_1994];

/// Bytes of the superblock that carry fields.
const SB_LEN: usize = 1376;
/// Where a superblock may sit, in the order the BSD kernels search.
const SB_OFFSETS: [u64; 4] = [65536, 8192, 0, 262_144];
const SB_UFS1: u64 = 8192;

const MIN_BSIZE: u64 = 4096;
const MAX_BSIZE: u64 = 65536;
const MIN_FSIZE: u64 = 512;
const MAX_FRAG: u64 = 8;

const ROOT_INO: u32 = 2;
const NDADDR: usize = 12;
const NIADDR: usize = 3;
const UFS1_INODE: u64 = 128;
const UFS2_INODE: u64 = 256;
/// Bytes of the block-pointer area, which also holds short symlinks.
const UFS1_PTRS: usize = (NDADDR + NIADDR) * 4;
const UFS2_PTRS: usize = (NDADDR + NIADDR) * 8;
/// External (extended attribute) block addresses in a UFS2 dinode.
const NXADDR: u64 = 2;

const FS_FLAGS_UPDATED: u8 = 0x80;
const FS_44INODEFMT: u32 = 2;
/// `fs_state + fs_time` on SunOS and Solaris.
const SUN_FSOKAY: u32 = 0x7c26_9d38;

const IFMT: u16 = 0o170000;
const IFIFO: u16 = 0o010000;
const IFCHR: u16 = 0o020000;
const IFDIR: u16 = 0o040000;
const IFBLK: u16 = 0o060000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;
const IFSOCK: u16 = 0o140000;

/// `di_flags` bit marking a snapshot file.
const SF_SNAPSHOT: u32 = 0x0020_0000;

/// Directory records are laid out in chunks of (a multiple of) this size.
const DIRBLK: usize = 512;
/// Fixed part of a directory record.
const DIRENT_HEAD: usize = 8;
const DT_WHT: u8 = 14;
const NAME_MAX: u32 = 255;
/// Largest directory accepted; real ones are a few megabytes at most.
const MAX_DIR_SIZE: u64 = 1 << 28;
/// Directory entries accepted even when the inode table is smaller (hard
/// links may outnumber inodes).
const MIN_DIR_ENTRIES: u64 = 65536;
/// Longest accepted symbolic link target (`MAXPATHLEN` is 1024).
const MAX_SYMLINK: u64 = 4096;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("ufs: {reason}"))
}

/// Byte-order-aware field access; out-of-range reads yield zero.
#[derive(Clone, Copy)]
struct Order {
    be: bool,
}

impl Order {
    fn bytes<const N: usize>(buf: &[u8], off: usize) -> [u8; N] {
        let mut out = [0; N];
        if let Some(src) = off.checked_add(N).and_then(|end| buf.get(off..end)) {
            out.copy_from_slice(src);
        }
        out
    }
    fn u16(self, buf: &[u8], off: usize) -> u16 {
        let b = Self::bytes(buf, off);
        if self.be {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    }
    fn u32(self, buf: &[u8], off: usize) -> u32 {
        let b = Self::bytes(buf, off);
        if self.be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }
    fn u64(self, buf: &[u8], off: usize) -> u64 {
        let b = Self::bytes(buf, off);
        if self.be {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    }
    fn i64(self, buf: &[u8], off: usize) -> i64 {
        self.u64(buf, off) as i64
    }
}

/// On-disk dialect. Auto-detection reports [`Flavour::Bsd44`],
/// [`Flavour::OldBsd`] or [`Flavour::Solaris`]; the others read like one
/// of those and exist so a caller can force what the image cannot tell
/// (the names follow the Linux driver's `ufstype=` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    /// 4.4BSD and descendants: FreeBSD, NetBSD, OpenBSD, Mac OS X
    /// (`44bsd`, `ufs2`). 32-bit ids, typed directory records.
    Bsd44,
    /// 4.2BSD/4.3BSD (`old`): 16-bit ids, 16-bit directory name lengths.
    OldBsd,
    /// Solaris on SPARC or x86 (`sun`, `sunx86`): old directory records,
    /// extended 32-bit ids, expanded device numbers.
    Solaris,
    /// SunOS 4 (`sunos`): as [`Flavour::OldBsd`].
    SunOs,
    /// NeXTstep, also its CD-ROMs (`nextstep`, `nextstep-cd`): as
    /// [`Flavour::OldBsd`].
    NextStep,
    /// OpenStep (`openstep`): as [`Flavour::Bsd44`].
    OpenStep,
    /// HP-UX (`hp`): as [`Flavour::OldBsd`].
    HpUx,
}

/// Inputs the image cannot always supply.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Force a dialect instead of deriving it from the superblock.
    pub flavour: Option<Flavour>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ids {
    /// 16-bit uid/gid at offset 4.
    Old,
    /// Solaris: 32-bit ids at 116/120 when the 16-bit field is 0xffff.
    Eft,
    /// 32-bit ids at 112/116.
    New,
}

/// Seconds and nanoseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

/// The inode fields [`FileAttrs`] cannot hold.
#[derive(Debug, Clone, Copy)]
pub struct InodeInfo {
    pub ino: u32,
    /// Full `di_mode`, file type bits included.
    pub mode: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// 512-byte sectors held, extended attribute blocks included.
    pub blocks: u64,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    /// Creation time; UFS2 only.
    pub birthtime: Option<Timestamp>,
    /// `di_flags` (`UF_*`/`SF_*`; `SF_SNAPSHOT` is 0x0020_0000).
    pub flags: u32,
    pub generation: u32,
    /// Device number exactly as stored, for device nodes; 0 otherwise.
    pub rdev_raw: u64,
    /// Bytes in the UFS2 extended attribute area.
    pub ext_size: u32,
}

/// The parts of the superblock needed to reach data.
#[derive(Clone, Copy)]
struct Geom {
    order: Order,
    ufs2: bool,
    bsize: u64,
    fsize: u64,
    /// Block pointers per indirect block.
    nindir: u64,
    dev_size: u64,
}

impl Geom {
    /// Read `buf` at byte `off` of the block at fragment address `addr`.
    fn read(&self, dev: &mut dyn BlockDevice, addr: u64, off: u64, buf: &mut [u8]) -> Result<()> {
        let start = addr
            .checked_mul(self.fsize)
            .and_then(|b| b.checked_add(off));
        match start.and_then(|s| Some((s, s.checked_add(buf.len() as u64)?))) {
            Some((start, end)) if end <= self.dev_size => dev.read_at(start, buf),
            _ => Err(invalid("block address outside the device")),
        }
    }
}

#[derive(Clone)]
struct Inode {
    info: InodeInfo,
    db: [u64; NDADDR],
    ib: [u64; NIADDR],
    /// The raw block-pointer area: the target of a short symlink.
    ptrs: [u8; UFS2_PTRS],
    extb: [u64; NXADDR as usize],
}

/// A resolved path.
struct Node {
    attrs: FileAttrs,
    inode: Inode,
}

/// One cached block of an inode table.
struct InodeCache {
    addr: u64,
    buf: Vec<u8>,
}

/// Logical-to-physical block mapping of one file, with the most recently
/// used indirect block of each level cached.
struct BlockMap {
    g: Geom,
    db: [u64; NDADDR],
    ib: [u64; NIADDR],
    cache: [(u64, Vec<u8>); NIADDR],
    /// Reading a snapshot: holes pass through to the device.
    snapshot: bool,
}

impl BlockMap {
    fn new(g: Geom, inode: &Inode) -> Self {
        Self {
            g,
            db: inode.db,
            ib: inode.ib,
            cache: Default::default(),
            snapshot: inode.info.mode & IFMT == IFREG && inode.info.flags & SF_SNAPSHOT != 0,
        }
    }

    /// Entry `idx` of the indirect block at `addr`.
    fn entry(
        &mut self,
        dev: &mut dyn BlockDevice,
        slot: usize,
        addr: u64,
        idx: u64,
    ) -> Result<u64> {
        let g = self.g;
        let (key, buf) = self
            .cache
            .get_mut(slot)
            .ok_or_else(|| invalid("indirection too deep"))?;
        if *key != addr || buf.is_empty() {
            *key = 0;
            buf.resize(g.bsize as usize, 0);
            if let Err(e) = g.read(dev, addr, 0, buf) {
                buf.clear();
                return Err(e);
            }
            *key = addr;
        }
        let idx = usize::try_from(idx).map_err(|_| invalid("bad indirect index"))?;
        Ok(if g.ufs2 {
            g.order.u64(buf, idx.saturating_mul(8))
        } else {
            u64::from(g.order.u32(buf, idx.saturating_mul(4)))
        })
    }

    /// Fragment address of logical block `lbn`; 0 for a hole.
    fn bmap(&mut self, dev: &mut dyn BlockDevice, lbn: u64) -> Result<u64> {
        if let Some(&addr) = usize::try_from(lbn).ok().and_then(|i| self.db.get(i)) {
            return Ok(addr);
        }
        let mut rel = lbn - NDADDR as u64;
        // Blocks reached through one pointer of the tree's top block.
        let mut span = 1u64;
        for level in 0..NIADDR {
            let cover = span.saturating_mul(self.g.nindir);
            if rel < cover {
                let mut addr = self.ib[level];
                let mut div = span;
                for slot in (0..=level).rev() {
                    if addr == 0 {
                        return Ok(0);
                    }
                    addr = self.entry(dev, slot, addr, rel / div)?;
                    rel %= div;
                    div = (div / self.g.nindir).max(1);
                }
                return Ok(addr);
            }
            rel -= cover;
            span = cover;
        }
        Err(invalid("file offset beyond the triple indirect block"))
    }

    /// Fill the start of `buf` from file offset `pos`, staying inside one
    /// block. The caller keeps `pos + buf.len()` within the file size.
    fn read(&mut self, dev: &mut dyn BlockDevice, pos: u64, buf: &mut [u8]) -> Result<usize> {
        let boff = pos % self.g.bsize;
        let n = (self.g.bsize - boff).min(buf.len() as u64) as usize;
        let Some(dst) = buf.get_mut(..n) else {
            return Ok(0);
        };
        match self.bmap(dev, pos / self.g.bsize)? {
            // Unchanged since the snapshot: the block is still in place,
            // and the snapshot's block numbers are device block numbers.
            0 if self.snapshot => match pos.checked_add(n as u64) {
                Some(end) if end <= self.g.dev_size => dev.read_at(pos, dst)?,
                _ => dst.fill(0),
            },
            0 => dst.fill(0),
            // Snapshot markers below one block's worth of fragments: not
            // in use when the snapshot was taken, or the snapshot's own.
            addr if self.snapshot && addr < self.g.bsize / self.g.fsize => dst.fill(0),
            addr => self.g.read(dev, addr, boff, dst)?,
        }
        Ok(n)
    }
}

/// A raw directory record.
struct RawEntry<'a> {
    ino: u32,
    /// `d_type`; 0 in the old record format.
    dtype: u8,
    name: &'a [u8],
}

/// An opened UFS1 or UFS2 filesystem.
pub struct Ufs {
    g: Geom,
    flavour: Flavour,
    old_dirents: bool,
    ids: Ids,
    sun_rdev: bool,
    /// Symlinks shorter than this live in the inode; 0 when unknown.
    maxsymlinklen: u64,
    sb_offset: u64,
    ncg: u64,
    ipg: u64,
    fpg: u64,
    iblkno: u64,
    cgoffset: u64,
    cgmask: u32,
    inode_size: u64,
    /// Inodes per block.
    inopb: u64,
    frag: u64,
    clean: bool,
    flags: u32,
    volume: String,
    last_mount: String,
    stats: StatFs,
}

/// A superblock that passed the geometry checks.
struct RawSb {
    off: u64,
    buf: [u8; SB_LEN],
    order: Order,
    magic: u32,
}

impl RawSb {
    fn u32(&self, off: usize) -> u32 {
        self.order.u32(&self.buf, off)
    }
    fn ufs2(&self) -> bool {
        matches!(self.magic, MAGIC_UFS2 | MAGIC_UFS2EA)
    }
    fn updated(&self) -> bool {
        self.ufs2() || self.buf[211] & FS_FLAGS_UPDATED != 0
    }
    /// `(block size, fragment size)` when the geometry fields are sane.
    fn sizes(&self) -> Option<(u64, u64)> {
        let (bsize, fsize) = (u64::from(self.u32(48)), u64::from(self.u32(52)));
        let sane = bsize.is_power_of_two()
            && fsize.is_power_of_two()
            && (MIN_BSIZE..=MAX_BSIZE).contains(&bsize)
            && (MIN_FSIZE..=bsize).contains(&fsize)
            && bsize / fsize <= MAX_FRAG
            && u64::from(self.u32(56)) == bsize / fsize
            && self.u32(44) != 0
            && self.u32(184) != 0
            && self.u32(188) != 0;
        sane.then_some((bsize, fsize))
    }
}

fn known_magic(magic: u32) -> bool {
    matches!(
        magic,
        MAGIC_UFS1 | MAGIC_UFS2 | MAGIC_UFS2EA | MAGIC_SUN_MTB | MAGIC_BW
    ) || MAGIC_HP.contains(&magic)
}

/// Search the standard locations for a superblock.
fn find_superblock(dev: &mut dyn BlockDevice) -> Result<Option<RawSb>> {
    let total = dev.total_size();
    let mut fallback = None;
    for off in SB_OFFSETS {
        if off.checked_add(SB_LEN as u64).is_none_or(|end| end > total) {
            continue;
        }
        let mut buf = [0; SB_LEN];
        dev.read_at(off, &mut buf)?;
        let le = Order { be: false };
        let be = Order { be: true };
        let order = if known_magic(le.u32(&buf, 1372)) {
            le
        } else if known_magic(be.u32(&buf, 1372)) {
            be
        } else {
            continue;
        };
        let sb = RawSb {
            off,
            buf,
            order,
            magic: order.u32(&buf, 1372),
        };
        if sb.sizes().is_none() {
            continue;
        }
        // A UFS2 superblock records where it belongs; the first backup of
        // a UFS1 filesystem with 64 KiB blocks may sit at byte 65536.
        let recorded = order.u64(&sb.buf, 1000);
        let primary = if sb.ufs2() {
            recorded == off
        } else {
            off == SB_UFS1 || (sb.updated() && recorded == off)
        };
        if primary {
            return Ok(Some(sb));
        }
        fallback.get_or_insert(sb);
    }
    Ok(fallback)
}

/// Whether the device holds a UFS1 or UFS2 superblock at one of the
/// standard offsets, in either byte order.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(find_superblock(dev)?.is_some())
}

/// Open a UFS filesystem; see [`Ufs::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Ufs> {
    Ufs::open(dev)
}

/// A NUL-terminated superblock string.
fn c_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn clamp_time(sec: i64) -> u32 {
    sec.clamp(0, i64::from(u32::MAX)) as u32
}

impl Ufs {
    /// Open a filesystem, deriving byte order, version and dialect from
    /// the superblock.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open a filesystem with explicit [`Options`].
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let sb = find_superblock(dev)?.ok_or_else(|| invalid("no superblock found"))?;
        let (bsize, fsize) = sb.sizes().ok_or_else(|| invalid("bad block geometry"))?;
        let ufs2 = sb.ufs2();
        let order = sb.order;
        let (ncg, ipg, fpg) = (
            u64::from(sb.u32(44)),
            u64::from(sb.u32(184)),
            u64::from(sb.u32(188)),
        );
        let iblkno = u64::from(sb.u32(16));
        let cgoffset = u64::from(sb.u32(24));
        if ncg.saturating_mul(ipg) > u64::from(u32::MAX) + 1 {
            return Err(invalid("more inodes than inode numbers"));
        }
        if iblkno >= fpg || (!ufs2 && cgoffset >= fpg) {
            return Err(invalid("inode table outside its cylinder group"));
        }
        let inode_size = if ufs2 { UFS2_INODE } else { UFS1_INODE };

        // Dialect. SunOS and Solaris sign the superblock with a state word
        // (at 1336 on SPARC, in place of `fs_npsect` on x86); the BSDs
        // record the inode format and the inline symlink limit instead.
        let maxsymlinklen = sb.u32(1320) as i32;
        let old_time = sb.u32(32);
        let sun = !ufs2
            && (sb.magic == MAGIC_SUN_MTB
                || sb.u32(1336).wrapping_add(old_time) == SUN_FSOKAY
                || sb.u32(132).wrapping_add(old_time) == SUN_FSOKAY);
        let detected = if ufs2 {
            Flavour::Bsd44
        } else if sun {
            Flavour::Solaris
        } else if MAGIC_HP.contains(&sb.magic) {
            Flavour::HpUx
        } else if sb.u32(1324) == FS_44INODEFMT && maxsymlinklen > 0 {
            Flavour::Bsd44
        } else {
            Flavour::OldBsd
        };
        let flavour = match options.flavour {
            // UFS2 exists in the 4.4BSD dialect only.
            Some(f) if !ufs2 => f,
            _ => detected,
        };
        let (old_dirents, ids) = match flavour {
            Flavour::Bsd44 | Flavour::OpenStep => (false, Ids::New),
            Flavour::Solaris => (true, Ids::Eft),
            Flavour::OldBsd | Flavour::SunOs | Flavour::NextStep | Flavour::HpUx => {
                (true, Ids::Old)
            }
        };
        // An image converted halfway (new inodes, old directories or the
        // reverse) says so field by field; honour that when not forced.
        let (old_dirents, ids) = if options.flavour.is_none() && detected == Flavour::OldBsd {
            (
                maxsymlinklen <= 0,
                if sb.u32(1324) == FS_44INODEFMT {
                    Ids::New
                } else {
                    Ids::Old
                },
            )
        } else {
            (old_dirents, ids)
        };
        let ptrs = if ufs2 { UFS2_PTRS } else { UFS1_PTRS } as u64;
        let maxsymlinklen = if matches!(flavour, Flavour::Bsd44 | Flavour::OpenStep) {
            u64::try_from(maxsymlinklen).unwrap_or(0).min(ptrs)
        } else {
            0
        };

        // Sizes and free counts: the 64-bit fields once a UFS1 superblock
        // has been upgraded (always for UFS2), the original ones before.
        let new = sb.updated() && order.u64(&sb.buf, 1080) != 0;
        let frag = bsize / fsize;
        let (dsize, nbfree, nifree, nffree) = if new {
            (
                order.u64(&sb.buf, 1088),
                order.u64(&sb.buf, 1016),
                order.u64(&sb.buf, 1024),
                order.u64(&sb.buf, 1032),
            )
        } else {
            (
                u64::from(sb.u32(40)),
                u64::from(sb.u32(196)),
                u64::from(sb.u32(200)),
                u64::from(sb.u32(204)),
            )
        };
        let free = nbfree.saturating_mul(frag).saturating_add(nffree);
        let reserve = (u128::from(dsize) * u128::from(sb.u32(60).min(100)) / 100) as u64;
        // As the BSDs count them: the two reserved inodes are not files.
        let inodes = (ncg * ipg).saturating_sub(u64::from(ROOT_INO));
        let fs = Self {
            g: Geom {
                order,
                ufs2,
                bsize,
                fsize,
                nindir: bsize / if ufs2 { 8 } else { 4 },
                dev_size: dev.total_size(),
            },
            flavour,
            old_dirents,
            ids,
            sun_rdev: flavour == Flavour::Solaris,
            maxsymlinklen,
            sb_offset: sb.off,
            ncg,
            ipg,
            fpg,
            iblkno,
            cgoffset: if ufs2 { 0 } else { cgoffset },
            cgmask: sb.u32(28),
            inode_size,
            inopb: bsize / inode_size,
            frag,
            clean: sb.buf[209] != 0,
            flags: if sb.updated() {
                sb.u32(1312)
            } else {
                u32::from(sb.buf[211])
            },
            // Before the upgrade these bytes were the tail of the mount point.
            volume: if sb.updated() {
                c_string(&sb.buf[680..712])
            } else {
                String::new()
            },
            last_mount: c_string(&sb.buf[212..if sb.updated() { 680 } else { 724 }]),
            stats: StatFs {
                block_size: fsize as u32,
                blocks: dsize,
                blocks_free: free.min(dsize),
                blocks_avail: free.min(dsize).saturating_sub(reserve),
                inodes,
                inodes_free: nifree.min(inodes),
                name_max: NAME_MAX,
            },
        };
        let root = fs.inode(dev, ROOT_INO, None)?;
        if root.info.mode & IFMT != IFDIR {
            return Err(invalid("root is not a directory"));
        }
        Ok(fs)
    }

    /// 1 for UFS1 (FFS), 2 for UFS2.
    pub fn version(&self) -> u8 {
        if self.g.ufs2 { 2 } else { 1 }
    }

    /// Whether multi-byte fields are stored big-endian.
    pub fn is_big_endian(&self) -> bool {
        self.g.order.be
    }

    /// The dialect in use: detected, or the one given in [`Options`].
    pub fn flavour(&self) -> Flavour {
        self.flavour
    }

    /// Block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.g.bsize as u32
    }

    /// Fragment size in bytes: the unit of block addresses.
    pub fn fragment_size(&self) -> u32 {
        self.g.fsize as u32
    }

    /// Byte offset at which the superblock was found.
    pub fn superblock_offset(&self) -> u64 {
        self.sb_offset
    }

    /// Volume label (`fs_volname`); empty when unset or not recorded.
    pub fn volume_name(&self) -> &str {
        &self.volume
    }

    /// Where the filesystem was last mounted (`fs_fsmnt`).
    pub fn last_mount_point(&self) -> &str {
        &self.last_mount
    }

    /// Whether the superblock is marked clean. Reading never depends on it.
    pub fn is_clean(&self) -> bool {
        self.clean
    }

    /// `fs_flags`: 0x02 soft updates, 0x08 soft-updates journal, 0x40
    /// gjournal, among others.
    pub fn flags(&self) -> u32 {
        self.flags
    }

    fn stats(&self) -> StatFs {
        self.stats
    }

    /// Load inode `ino`. With a cache, whole inode-table blocks are kept
    /// so neighbouring inodes cost no further device reads.
    fn inode(
        &self,
        dev: &mut dyn BlockDevice,
        ino: u32,
        cache: Option<&mut InodeCache>,
    ) -> Result<Inode> {
        let n = u64::from(ino);
        if ino < ROOT_INO || n >= self.ncg * self.ipg {
            return Err(invalid("inode number out of range"));
        }
        let cg = n / self.ipg;
        let in_cg = n % self.ipg;
        // UFS1 staggers the group headers across the old disk geometry.
        let stagger = self.cgoffset * (cg & u64::from(!self.cgmask));
        let addr = self
            .fpg
            .checked_mul(cg)
            .and_then(|a| a.checked_add(stagger))
            .and_then(|a| a.checked_add(self.iblkno))
            .and_then(|a| a.checked_add((in_cg / self.inopb).checked_mul(self.frag)?))
            .ok_or_else(|| invalid("inode address overflow"))?;
        let off = in_cg % self.inopb * self.inode_size;
        let mut raw = [0u8; UFS2_INODE as usize];
        let raw = &mut raw[..self.inode_size as usize];
        let mut direct = true;
        if let Some(cache) = cache {
            if cache.addr != addr || cache.buf.is_empty() {
                cache.buf.resize(self.g.bsize as usize, 0);
                cache.addr = addr;
                // The last table block of a truncated image may be partial.
                if self.g.read(dev, addr, 0, &mut cache.buf).is_err() {
                    cache.buf.clear();
                }
            }
            if let Some(src) = cache
                .buf
                .get(off as usize..(off + self.inode_size) as usize)
            {
                raw.copy_from_slice(src);
                direct = false;
            }
        }
        if direct {
            self.g.read(dev, addr, off, raw)?;
        }
        self.parse_inode(ino, raw)
    }

    fn parse_inode(&self, ino: u32, raw: &[u8]) -> Result<Inode> {
        let o = self.g.order;
        let mode = o.u16(raw, 0);
        if mode == 0 {
            return Err(invalid("entry refers to an unallocated inode"));
        }
        let nlink = u32::from(o.u16(raw, 2));
        let mut db = [0; NDADDR];
        let mut ib = [0; NIADDR];
        let mut ptrs = [0; UFS2_PTRS];
        let mut extb = [0; NXADDR as usize];
        let ts = |sec: i64, nsec: u32| Timestamp { sec, nsec };
        let i32s = |off: usize| i64::from(o.u32(raw, off) as i32);
        let info;
        if self.g.ufs2 {
            for (i, d) in db.iter_mut().enumerate() {
                *d = o.u64(raw, 112 + i * 8);
            }
            for (i, d) in ib.iter_mut().enumerate() {
                *d = o.u64(raw, 208 + i * 8);
            }
            for (i, d) in extb.iter_mut().enumerate() {
                *d = o.u64(raw, 96 + i * 8);
            }
            ptrs = Order::bytes(raw, 112);
            info = InodeInfo {
                ino,
                mode,
                nlink,
                uid: o.u32(raw, 4),
                gid: o.u32(raw, 8),
                size: o.u64(raw, 16),
                blocks: o.u64(raw, 24),
                atime: ts(o.i64(raw, 32), o.u32(raw, 68)),
                mtime: ts(o.i64(raw, 40), o.u32(raw, 64)),
                ctime: ts(o.i64(raw, 48), o.u32(raw, 72)),
                birthtime: Some(ts(o.i64(raw, 56), o.u32(raw, 76))),
                flags: o.u32(raw, 88),
                generation: o.u32(raw, 80),
                rdev_raw: db[0],
                ext_size: o.u32(raw, 92),
            };
        } else {
            for (i, d) in db.iter_mut().enumerate() {
                *d = u64::from(o.u32(raw, 40 + i * 4));
            }
            for (i, d) in ib.iter_mut().enumerate() {
                *d = u64::from(o.u32(raw, 88 + i * 4));
            }
            let area: [u8; UFS1_PTRS] = Order::bytes(raw, 40);
            ptrs[..UFS1_PTRS].copy_from_slice(&area);
            let (ouid, ogid) = (o.u16(raw, 4), o.u16(raw, 6));
            let (uid, gid) = match self.ids {
                Ids::New => (o.u32(raw, 112), o.u32(raw, 116)),
                Ids::Old => (u32::from(ouid), u32::from(ogid)),
                Ids::Eft => (
                    if ouid == 0xffff {
                        o.u32(raw, 116)
                    } else {
                        u32::from(ouid)
                    },
                    if ogid == 0xffff {
                        o.u32(raw, 120)
                    } else {
                        u32::from(ogid)
                    },
                ),
            };
            info = InodeInfo {
                ino,
                mode,
                nlink,
                uid,
                gid,
                size: o.u64(raw, 8),
                blocks: u64::from(o.u32(raw, 104)),
                atime: ts(i32s(16), o.u32(raw, 20)),
                mtime: ts(i32s(24), o.u32(raw, 28)),
                ctime: ts(i32s(32), o.u32(raw, 36)),
                birthtime: None,
                flags: o.u32(raw, 100),
                generation: o.u32(raw, 108),
                // Solaris keeps the device in the second slot on x86.
                rdev_raw: if self.sun_rdev && !o.be { db[1] } else { db[0] },
                ext_size: 0,
            };
        }
        let mut inode = Inode {
            info,
            db,
            ib,
            ptrs,
            extb,
        };
        if !matches!(mode & IFMT, IFCHR | IFBLK) {
            inode.info.rdev_raw = 0;
        }
        Ok(inode)
    }

    fn kind(mode: u16) -> EntryKind {
        match mode & IFMT {
            IFREG => EntryKind::Regular,
            IFDIR => EntryKind::Dir,
            IFLNK => EntryKind::Symlink,
            IFCHR => EntryKind::Char,
            IFBLK => EntryKind::Block,
            IFIFO => EntryKind::Fifo,
            IFSOCK => EntryKind::Socket,
            _ => EntryKind::Unknown,
        }
    }

    /// The device number in the Linux `dev_t` layout
    /// (`major << 8 | minor & 0xff | (minor & !0xff) << 12`).
    fn rdev(&self, raw: u64) -> u32 {
        let raw = raw as u32;
        if !self.sun_rdev {
            // FreeBSD, NetBSD and OpenBSD agree with that layout for
            // majors and minors below 256; NetBSD's is identical.
            return raw;
        }
        // Solaris: a compressed 16-bit device, or 14-bit major and 18-bit
        // minor.
        let (major, minor) = if raw & 0xffff_0000 == 0 || raw & 0xffff_0000 == 0xffff_0000 {
            ((raw >> 8) & 0x7f, raw & 0xff)
        } else {
            (raw >> 18, raw & 0x3_ffff)
        };
        (major << 8) | (minor & 0xff) | ((minor & !0xff) << 12)
    }

    fn node(&self, inode: Inode) -> Node {
        let i = &inode.info;
        Node {
            attrs: FileAttrs {
                kind: Self::kind(i.mode),
                mode: i.mode & 0o7777,
                uid: i.uid,
                gid: i.gid,
                size: i.size,
                blocks: i.blocks,
                nlink: i.nlink,
                atime: clamp_time(i.atime.sec),
                mtime: clamp_time(i.mtime.sec),
                ctime: clamp_time(i.ctime.sec),
                rdev: self.rdev(i.rdev_raw),
                inode: i.ino,
            },
            inode,
        }
    }

    /// Walk the records of directory `dir`, `.` and `..` included. The
    /// callback returns `false` to stop.
    fn visit_dir(
        &self,
        dev: &mut dyn BlockDevice,
        dir: &Inode,
        mut f: impl FnMut(&mut dyn BlockDevice, RawEntry<'_>) -> Result<bool>,
    ) -> Result<()> {
        if dir.info.mode & IFMT != IFDIR {
            return Err(Error::InvalidArgument("ufs: not a directory".into()));
        }
        let size = dir.info.size;
        if size > MAX_DIR_SIZE.min(self.g.dev_size) {
            return Err(invalid("directory too large"));
        }
        let o = self.g.order;
        let mut map = BlockMap::new(self.g, dir);
        let mut buf = vec![0; self.g.bsize as usize];
        // More names than inodes means blocks mapped over and over.
        let mut budget = (self.ncg * self.ipg).max(MIN_DIR_ENTRIES);
        let mut pos = 0;
        while pos < size {
            let len = (size - pos).min(self.g.bsize) as usize;
            let block = &mut buf[..len];
            // Directories have no holes; a missing block is damage.
            if map.bmap(dev, pos / self.g.bsize)? == 0 {
                return Err(invalid("hole in a directory"));
            }
            map.read(dev, pos, block)?;
            pos += len as u64;
            let mut at = 0;
            while let Some(head) = block.get(at..at + DIRENT_HEAD) {
                let ino = o.u32(head, 0);
                let reclen = usize::from(o.u16(head, 4));
                // The old format has a 16-bit length where the new one
                // has the type and an 8-bit length.
                let (dtype, namlen) = if self.old_dirents {
                    (0, usize::from(o.u16(head, 6)))
                } else {
                    (head[6], usize::from(head[7]))
                };
                let rec = block.get(at + DIRENT_HEAD..at + reclen.max(DIRENT_HEAD));
                let name = rec.and_then(|r| r.get(..namlen));
                let sane = reclen >= DIRENT_HEAD && reclen.is_multiple_of(4);
                let (Some(name), true) = (name, sane) else {
                    // Damaged record: resume at the next directory chunk.
                    at = (at / DIRBLK + 1) * DIRBLK;
                    continue;
                };
                at += reclen;
                if ino == 0 || namlen == 0 || dtype == DT_WHT {
                    continue;
                }
                budget = budget
                    .checked_sub(1)
                    .ok_or_else(|| invalid("directory has more entries than inodes exist"))?;
                if !f(dev, RawEntry { ino, dtype, name })? {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// Resolve a path. `..` follows the stored entry; symbolic links are
    /// not followed.
    fn lookup(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let mut inode = self.inode(dev, ROOT_INO, None)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let mut found = None;
            self.visit_dir(dev, &inode, |_, e| {
                if e.name == part.as_bytes() {
                    found = Some(e.ino);
                }
                Ok(found.is_none())
            })?;
            let ino =
                found.ok_or_else(|| Error::InvalidArgument(format!("ufs: missing {path:?}")))?;
            inode = self.inode(dev, ino, None)?;
        }
        Ok(self.node(inode))
    }

    /// List children and their metadata; symbolic links are not followed.
    pub fn list_path(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        let mut cache = InodeCache {
            addr: 0,
            buf: Vec::new(),
        };
        self.visit_dir(dev, &dir.inode, |dev, e| {
            if e.name != b"." && e.name != b".." {
                let info = self.inode(dev, e.ino, Some(&mut cache))?.info;
                let kind = Self::kind(info.mode);
                entries.push(DirEntry {
                    name: String::from_utf8_lossy(e.name).into_owned(),
                    inode: e.ino,
                    kind,
                    size: if kind == EntryKind::Regular {
                        info.size
                    } else {
                        0
                    },
                });
            }
            Ok(true)
        })?;
        Ok(entries)
    }

    /// The directory records of `path` as stored: name, inode number and
    /// the `d_type` byte (0 in the old record format, which has none).
    pub fn raw_entries(
        &self,
        dev: &mut dyn BlockDevice,
        path: &str,
    ) -> Result<Vec<(String, u32, u8)>> {
        let dir = self.lookup(dev, path)?;
        let mut entries = Vec::new();
        self.visit_dir(dev, &dir.inode, |_, e| {
            entries.push((String::from_utf8_lossy(e.name).into_owned(), e.ino, e.dtype));
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Inode fields beyond [`FileAttrs`]: 64-bit and nanosecond times,
    /// birth time, flags, generation, raw device number.
    pub fn inode_info(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<InodeInfo> {
        Ok(self.lookup(dev, path)?.inode.info)
    }

    /// Open a streaming, seekable regular-file reader. Holes read as zeros.
    pub fn open_file_reader<'a>(
        &self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let node = self.lookup(dev, path)?;
        if node.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "ufs: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            dev,
            map: BlockMap::new(self.g, &node.inode),
            len: node.attrs.size,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let inode = self.lookup(dev, path)?.inode;
        if inode.info.mode & IFMT != IFLNK {
            return Err(Error::InvalidArgument(
                "ufs: expected a symbolic link".into(),
            ));
        }
        let size = inode.info.size;
        if size == 0 || size > MAX_SYMLINK {
            return Err(invalid("invalid symbolic link length"));
        }
        let len = size as usize;
        let area = if self.g.ufs2 { UFS2_PTRS } else { UFS1_PTRS };
        // Short targets live in the block-pointer area: below the limit
        // the superblock records (4.4BSD), or when the inode holds no
        // blocks of its own (the dialects without that field).
        let ext_sectors = if inode.info.ext_size == 0 {
            0
        } else {
            u64::from(inode.info.ext_size).div_ceil(self.g.fsize) * (self.g.fsize / 512)
        };
        let inline = len <= area
            && (size < self.maxsymlinklen || inode.info.blocks.saturating_sub(ext_sectors) == 0);
        let mut buf = vec![0; len];
        if inline {
            buf.copy_from_slice(&inode.ptrs[..len]);
        } else {
            let mut map = BlockMap::new(self.g, &inode);
            let mut done = 0;
            while done < len {
                done += map.read(dev, done as u64, &mut buf[done..])?;
            }
        }
        if buf.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        String::from_utf8(buf)
            .map_err(|_| Error::Unsupported("ufs: non-UTF-8 symbolic link".into()))
    }

    /// Extended attributes from the UFS2 inode's attribute area, named
    /// `user.<name>` and `system.<name>` after their namespace. UFS1 has
    /// no such area and yields none.
    pub fn xattrs(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<XattrPair>> {
        let inode = self.lookup(dev, path)?.inode;
        let size = u64::from(inode.info.ext_size);
        if size == 0 {
            return Ok(Vec::new());
        }
        if size > NXADDR * self.g.bsize {
            return Err(invalid("extended attribute area too large"));
        }
        let mut area = vec![0; size as usize];
        for (chunk, &addr) in area.chunks_mut(self.g.bsize as usize).zip(&inode.extb) {
            if addr == 0 {
                return Err(invalid("missing extended attribute block"));
            }
            self.g.read(dev, addr, 0, chunk)?;
        }
        let o = self.g.order;
        let mut out = Vec::new();
        let mut at = 0usize;
        while let Some(head) = area.get(at..at + 8) {
            // length | namespace | content padding | name length | name,
            // content aligned to 8 bytes.
            let len = o.u32(head, 0) as usize;
            if len == 0 {
                break;
            }
            let (ns, pad, namelen) = (head[4], usize::from(head[5]), usize::from(head[6]));
            let base = (7 + namelen).next_multiple_of(8);
            let rec = at
                .checked_add(len)
                .and_then(|end| area.get(at..end))
                .filter(|_| len.is_multiple_of(8) && base + pad <= len)
                .ok_or_else(|| invalid("bad extended attribute record"))?;
            let name = String::from_utf8_lossy(&rec[7..7 + namelen]);
            let prefix = match ns {
                1 => "user".to_string(),
                2 => "system".to_string(),
                n => format!("namespace{n}"),
            };
            out.push(XattrPair {
                name: format!("{prefix}.{name}"),
                value: rec[base..len - pad].to_vec(),
            });
            at += len;
        }
        Ok(out)
    }
}

/// A seekable UFS file.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    map: BlockMap,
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
        let want = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < want {
            let n = self
                .map
                .read(self.dev, self.pos, &mut buf[done..want])
                .map_err(io::Error::other)?;
            done += n;
            self.pos += n as u64;
        }
        Ok(done)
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
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ufs: invalid file offset"))?;
        Ok(self.pos)
    }
}
