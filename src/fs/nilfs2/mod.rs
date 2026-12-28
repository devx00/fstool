//! Read NILFS2, the Linux log-structured filesystem with continuous
//! checkpoints.
//!
//! The layout is the one declared by the kernel's
//! `include/uapi/linux/nilfs2_ondisk.h`; every field is little-endian.
//!
//! ```text
//! 1024          primary superblock
//! segments      segment 0 starts at `s_first_data_block`, segment n at
//!               n * `s_blocks_per_segment`; each holds a chain of logs
//!               (partial segments): summary blocks, payload blocks and,
//!               when the log closes a checkpoint, a super root block
//! end - 4096    secondary superblock (4 KiB-aligned)
//! ```
//!
//! A superblock names the last log known to carry a super root. Logs are
//! chained by sequence number and `ss_next`, so the newest super root is
//! found by walking forward from there for as long as logs validate. The
//! super root holds the inodes of three metadata files:
//!
//! - the DAT maps virtual block numbers to disk blocks; every block
//!   pointer outside the DAT itself is virtual;
//! - the cpfile is an array of checkpoints, each embedding the inode of
//!   the ifile (inode table) as of that checkpoint;
//! - the sufile counts clean segments.
//!
//! A file maps its blocks through seven 64-bit words in the inode: either
//! six direct pointers or the root of a B-tree whose nodes are blocks.
//! Every checkpoint that the cleaner has not reclaimed (snapshots never
//! are) can be opened through [`Options::checkpoint`].
//!
//! Blocks written by `fsync` after the newest super root sit in data-only
//! logs; like the kernel's mount-time recovery, the reader overlays them on
//! the latest checkpoint. NILFS2 stores neither access times nor extended
//! attributes (`i_xattr` is reserved and always zero).

use crate::block::BlockDevice;
use crate::crc::crc32_append;
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle, StatFs};
use crate::{Error, Result};
use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

readonly_filesystem!(Nilfs2, "nilfs2");

const SB_OFFSET: u64 = 1024;
/// Bytes read for a superblock; `s_bytes` may not exceed it.
const SB_SIZE: usize = 1024;
const SB_MAGIC: u16 = 0x3434;
/// Offset of `s_sum` in the superblock.
const SB_SUM: usize = 16;
/// `s_state` bit: cleanly unmounted.
const VALID_FS: u16 = 1;
const MIN_REV: u32 = 2;
const MAX_LOG_BLOCK_SIZE: u32 = 6;
const MIN_SEGMENT_BLOCKS: u64 = 16;
const MIN_RESERVED_SEGMENTS: u64 = 8;

const SUMMARY_MAGIC: u32 = 0x1eaf_fa11;
/// Fixed summary header up to and including `ss_pad`.
const SUMMARY_MIN: usize = 56;
const SS_LOGBGN: u16 = 1;
const SS_LOGEND: u16 = 2;
const SS_SR: u16 = 4;
const SS_SYNDT: u16 = 8;
const FINFO_SIZE: usize = 24;
const BINFO_V_SIZE: usize = 16;
const BINFO_NODE_SIZE: usize = 8;

/// The inode fields every revision has; `s_inode_size` may be larger.
const INODE_MIN: usize = 128;
/// Bytes of block mapping in an inode.
const BMAP: usize = 56;
const BMAP_LARGE: u8 = 1;
const DIRECT_PTRS: u64 = 6;
const BTREE_ROOT: u8 = 1;
const BTREE_LEVEL_MAX: u8 = 14;
/// Children of the B-tree root embedded in an inode.
const ROOT_CHILDREN: usize = 3;
/// Header (8) plus alignment pad (8) of a B-tree node block.
const NODE_HEADER: usize = 16;
/// Nodes one key search may visit before the tree is declared broken.
const SEEK_BUDGET: u32 = 1 << 16;

const DAT_ENTRY_MIN: usize = 32;
/// Offset of the ifile inode in a checkpoint.
const CP_IFILE: usize = 64;
const CP_MIN: usize = CP_IFILE + INODE_MIN;
const CP_SNAPSHOT: u32 = 1;
const CP_INVALID: u32 = 2;
const CP_MINOR: u32 = 8;
const CPFILE_HEADER: usize = 32;
/// Checkpoints returned by one listing at most.
const MAX_CHECKPOINTS: usize = 1 << 20;
const SU_MIN: usize = 16;
/// Offset of the DAT inode in the super root.
const SR_DAT: usize = 16;

const ROOT_INO: u64 = 2;
const DIRENT_HEADER: usize = 12;
const NAME_MAX: u32 = 255;
/// Blocks recovered from `fsync` logs at most.
const MAX_RECOVERED: usize = 1 << 20;
/// Bytes of metadata blocks kept in memory.
const CACHE_BYTES: usize = 16 << 20;
/// Bytes checksummed per device read.
const CRC_CHUNK: usize = 64 << 10;

const S_IFMT: u16 = 0o170000;
const S_IFIFO: u16 = 0o010000;
const S_IFCHR: u16 = 0o020000;
const S_IFDIR: u16 = 0o040000;
const S_IFBLK: u16 = 0o060000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const S_IFSOCK: u16 = 0o140000;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("nilfs2: {reason}"))
}

fn le16(buf: &[u8], off: usize) -> u16 {
    let bytes = buf.get(off..).and_then(|s| s.first_chunk());
    bytes.map_or(0, |b| u16::from_le_bytes(*b))
}

fn le32(buf: &[u8], off: usize) -> u32 {
    let bytes = buf.get(off..).and_then(|s| s.first_chunk());
    bytes.map_or(0, |b| u32::from_le_bytes(*b))
}

fn le64(buf: &[u8], off: usize) -> u64 {
    let bytes = buf.get(off..).and_then(|s| s.first_chunk());
    bytes.map_or(0, |b| u64::from_le_bytes(*b))
}

/// The kernel's `crc32_le`: the IEEE polynomial with a caller-supplied
/// seed and no inversion at either end.
struct Crc(u32);

impl Crc {
    fn new(seed: u32) -> Self {
        Self(!seed)
    }

    fn update(&mut self, data: &[u8]) {
        self.0 = crc32_append(self.0, data);
    }

    fn finish(self) -> u32 {
        !self.0
    }
}

/// The superblock fields the reader uses.
#[derive(Clone)]
struct Super {
    block_bits: u32,
    block_size: usize,
    crc_seed: u32,
    nsegments: u64,
    dev_size: u64,
    first_data_block: u64,
    blocks_per_segment: u64,
    reserved_percent: u64,
    last_cno: u64,
    last_pseg: u64,
    last_seq: u64,
    state: u16,
    inode_size: usize,
    dat_entry_size: usize,
    checkpoint_size: usize,
    uuid: [u8; 16],
    volume: String,
}

impl Super {
    /// Parse and validate one superblock copy; `None` when it is not a
    /// NILFS2 superblock or its checksum fails.
    fn parse(raw: &[u8; SB_SIZE]) -> Option<Self> {
        if le16(raw, 6) != SB_MAGIC {
            return None;
        }
        let bytes = usize::from(le16(raw, 8));
        if !(SB_SUM + 4..=SB_SIZE).contains(&bytes) {
            return None;
        }
        let seed = le32(raw, 12);
        let mut crc = Crc::new(seed);
        crc.update(raw.get(..SB_SUM)?);
        crc.update(&[0; 4]);
        crc.update(raw.get(SB_SUM + 4..bytes)?);
        if crc.finish() != le32(raw, SB_SUM) {
            return None;
        }
        let log_block_size = le32(raw, 20);
        if log_block_size > MAX_LOG_BLOCK_SIZE {
            return None;
        }
        let block_bits = log_block_size + 10;
        let mut uuid = [0; 16];
        uuid.copy_from_slice(raw.get(152..168)?);
        let label = raw.get(168..248)?;
        let label = label.split(|&b| b == 0).next().unwrap_or(label);
        Some(Self {
            block_bits,
            block_size: 1 << block_bits,
            crc_seed: seed,
            nsegments: le64(raw, 24),
            dev_size: le64(raw, 32),
            first_data_block: le64(raw, 40),
            blocks_per_segment: u64::from(le32(raw, 48)),
            reserved_percent: u64::from(le32(raw, 52)),
            last_cno: le64(raw, 56),
            last_pseg: le64(raw, 64),
            last_seq: le64(raw, 72),
            state: le16(raw, 116),
            inode_size: usize::from(le16(raw, 144)),
            dat_entry_size: usize::from(le16(raw, 146)),
            checkpoint_size: usize::from(le16(raw, 148)),
            uuid,
            volume: String::from_utf8_lossy(label).into_owned(),
        })
        .filter(|_| le32(raw, 0) >= MIN_REV)
    }

    /// Reject geometry the reader (and the kernel) cannot work with.
    fn check(&self, raw_incompat: u64, segment_usage_size: usize) -> Result<()> {
        if raw_incompat != 0 {
            return Err(Error::Unsupported(format!(
                "nilfs2: unknown incompatible features {raw_incompat:#x}"
            )));
        }
        let bs = self.block_size;
        if !(INODE_MIN..=bs).contains(&self.inode_size) {
            return Err(invalid("bad inode size"));
        }
        if !(DAT_ENTRY_MIN..=bs).contains(&self.dat_entry_size) {
            return Err(invalid("bad DAT entry size"));
        }
        if !(CP_MIN..=bs).contains(&self.checkpoint_size) {
            return Err(invalid("bad checkpoint size"));
        }
        if !(SU_MIN..=bs).contains(&segment_usage_size) {
            return Err(invalid("bad segment usage size"));
        }
        if self.blocks_per_segment < MIN_SEGMENT_BLOCKS {
            return Err(invalid("too few blocks per segment"));
        }
        if self.nsegments == 0 {
            return Err(invalid("no segments"));
        }
        // The super root holds three inodes after its 16-byte header.
        if self.inode_size.saturating_mul(3).saturating_add(SR_DAT) > bs {
            return Err(invalid("super root does not fit in a block"));
        }
        Ok(())
    }

    /// First block and one-past-the-last block of a segment.
    fn segment_range(&self, segnum: u64) -> Option<(u64, u64)> {
        if segnum >= self.nsegments {
            return None;
        }
        let start = segnum.checked_mul(self.blocks_per_segment)?;
        let end = start.checked_add(self.blocks_per_segment)?;
        Some((
            if segnum == 0 {
                self.first_data_block
            } else {
                start
            },
            end,
        ))
    }
}

/// Where the secondary superblock of a `size`-byte device sits.
fn sb2_offset(size: u64) -> Option<u64> {
    (size >> 12).checked_sub(1).map(|n| n << 12)
}

/// Read the superblock copy at `off`, with the raw fields `Super::check`
/// wants. Foreign or short data is `None`.
fn read_super(dev: &mut dyn BlockDevice, off: u64) -> Result<Option<(Super, u64, usize)>> {
    match off.checked_add(SB_SIZE as u64) {
        Some(end) if end <= dev.total_size() => {}
        _ => return Ok(None),
    }
    let mut raw = [0; SB_SIZE];
    dev.read_at(off, &mut raw)?;
    Ok(Super::parse(&raw).map(|sb| (sb, le64(&raw, 272), usize::from(le16(&raw, 150)))))
}

/// Every valid superblock copy, the one to trust first in front.
fn supers(dev: &mut dyn BlockDevice) -> Result<Vec<(Super, u64, usize)>> {
    let mut found = Vec::new();
    if let Some(sb) = read_super(dev, SB_OFFSET)? {
        found.push(sb);
    }
    // The secondary copy sits at the end of the device the filesystem was
    // made on, which an image file may have been padded past.
    let mut places = vec![sb2_offset(dev.total_size())];
    if let Some((sb, ..)) = found.first() {
        let recorded = sb2_offset(sb.dev_size);
        if !places.contains(&recorded) {
            places.push(recorded);
        }
    }
    for off in places.into_iter().flatten() {
        if off <= SB_OFFSET {
            continue;
        }
        let Some(sb) = read_super(dev, off)? else {
            continue;
        };
        // A stale copy left inside the segment area by a resize is not a
        // superblock.
        let segments = sb.0.nsegments.checked_mul(sb.0.blocks_per_segment);
        let area = segments.and_then(|b| b.checked_mul(sb.0.block_size as u64));
        if area.is_none_or(|area| off < area) {
            continue;
        }
        let newer = found.first().is_none_or(|p| p.0.last_cno < sb.0.last_cno);
        found.insert(if newer { 0 } else { found.len() }, sb);
        break;
    }
    Ok(found)
}

/// Whether the device carries a NILFS2 superblock with a valid checksum,
/// at either of its two places.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(!supers(dev)?.is_empty())
}

/// Open the latest checkpoint; see [`Nilfs2::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Nilfs2> {
    Nilfs2::open(dev)
}

/// What to open; the default is the latest checkpoint.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Checkpoint (or snapshot) number to open instead of the latest, as
    /// listed by [`Nilfs2::checkpoints`] and `lscp`.
    pub checkpoint: Option<u64>,
}

/// One entry of the checkpoint file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Checkpoint number (`CNO` in `lscp`).
    pub number: u64,
    /// Creation time, seconds since the epoch.
    pub created: u64,
    /// Whether the checkpoint is a snapshot, which the cleaner never
    /// reclaims.
    pub snapshot: bool,
    /// Whether it is a minor checkpoint, written without a user request.
    pub minor: bool,
    /// Inodes in use.
    pub inodes: u64,
    /// Blocks in use.
    pub blocks: u64,
    /// Blocks this checkpoint added to the log.
    pub block_increment: u64,
}

/// The on-disk inode fields the reader uses.
#[derive(Clone, Copy)]
struct Inode {
    blocks: u64,
    size: u64,
    ctime: u64,
    mtime: u64,
    uid: u32,
    gid: u32,
    mode: u16,
    links: u16,
    bmap: [u8; BMAP],
}

impl Inode {
    fn parse(raw: &[u8]) -> Result<Self> {
        let raw = raw
            .get(..INODE_MIN)
            .ok_or_else(|| invalid("truncated inode"))?;
        let mut bmap = [0; BMAP];
        bmap.copy_from_slice(&raw[56..56 + BMAP]);
        Ok(Self {
            blocks: le64(raw, 0),
            size: le64(raw, 8),
            ctime: le64(raw, 16),
            mtime: le64(raw, 24),
            uid: le32(raw, 40),
            gid: le32(raw, 44),
            mode: le16(raw, 48),
            links: le16(raw, 50),
            bmap,
        })
    }

    fn kind(&self) -> EntryKind {
        match self.mode & S_IFMT {
            S_IFREG => EntryKind::Regular,
            S_IFDIR => EntryKind::Dir,
            S_IFLNK => EntryKind::Symlink,
            S_IFCHR => EntryKind::Char,
            S_IFBLK => EntryKind::Block,
            S_IFIFO => EntryKind::Fifo,
            S_IFSOCK => EntryKind::Socket,
            _ => EntryKind::Unknown,
        }
    }

    fn attrs(&self, ino: u64) -> FileAttrs {
        let kind = self.kind();
        // Seconds are stored in 64 bits; clamp rather than wrap.
        let secs = |t: u64| u32::try_from(t).unwrap_or(u32::MAX);
        FileAttrs {
            kind,
            mode: self.mode & 0o7777,
            uid: self.uid,
            gid: self.gid,
            size: self.size,
            // `i_blocks` is already in 512-byte units.
            blocks: self.blocks,
            nlink: u32::from(self.links),
            // No access time is stored.
            atime: secs(self.mtime),
            mtime: secs(self.mtime),
            ctime: secs(self.ctime),
            // Device nodes keep the number, in the kernel's `new_encode_dev`
            // layout, where other files keep their block mapping.
            rdev: if matches!(kind, EntryKind::Char | EntryKind::Block) {
                le64(&self.bmap, 0) as u32
            } else {
                0
            },
            inode: ino as u32,
        }
    }
}

/// Whether block pointers of a mapping are disk blocks (the DAT) or
/// virtual blocks to translate through the DAT (everything else).
#[derive(Clone, Copy, PartialEq)]
enum Ptr {
    Physical,
    Virtual,
}

/// Layout of a "persistent object allocator" file (DAT, ifile): groups of
/// a bitmap block and entry blocks, behind blocks of group descriptors.
#[derive(Clone, Copy)]
struct Palloc {
    entry_size: u64,
    entries_per_block: u64,
    entries_per_group: u64,
    blocks_per_group: u64,
    groups_per_desc_block: u64,
    blocks_per_desc_block: u64,
}

impl Palloc {
    /// `entry_size` is between 1 and `block_size`.
    fn new(block_size: usize, entry_size: usize) -> Self {
        let bs = block_size as u64;
        let entries_per_block = bs / (entry_size as u64).max(1);
        let entries_per_group = bs * 8;
        let blocks_per_group = entries_per_group.div_ceil(entries_per_block.max(1)) + 1;
        let groups_per_desc_block = bs / 4;
        Self {
            entry_size: entry_size as u64,
            entries_per_block: entries_per_block.max(1),
            entries_per_group,
            blocks_per_group,
            groups_per_desc_block,
            blocks_per_desc_block: groups_per_desc_block * blocks_per_group + 1,
        }
    }

    /// File block and byte offset of entry `nr`.
    fn locate(&self, nr: u64) -> Option<(u64, usize)> {
        let group = nr / self.entries_per_group;
        let in_group = nr % self.entries_per_group;
        let desc = (group / self.groups_per_desc_block).checked_mul(self.blocks_per_desc_block)?;
        let bitmap = (group % self.groups_per_desc_block)
            .checked_mul(self.blocks_per_group)?
            .checked_add(desc)?
            .checked_add(1)?;
        let block = bitmap
            .checked_add(1)?
            .checked_add(in_group / self.entries_per_block)?;
        let off = (in_group % self.entries_per_block) * self.entry_size;
        Some((block, off as usize))
    }
}

enum NodeBuf {
    Root([u8; BMAP]),
    Block(Arc<[u8]>),
}

/// A B-tree node: header, `capacity` keys, then `capacity` pointers.
struct Node {
    buf: NodeBuf,
    keys: usize,
    capacity: usize,
    level: u8,
    len: usize,
}

impl Node {
    fn root(bmap: &[u8; BMAP]) -> Result<Self> {
        let level = bmap[1];
        let len = usize::from(le16(bmap, 2));
        if level == 0 || level >= BTREE_LEVEL_MAX || len > ROOT_CHILDREN {
            return Err(invalid("corrupt B-tree root"));
        }
        Ok(Self {
            buf: NodeBuf::Root(*bmap),
            keys: 8,
            capacity: ROOT_CHILDREN,
            level,
            len,
        })
    }

    fn bytes(&self) -> &[u8] {
        match &self.buf {
            NodeBuf::Root(b) => b,
            NodeBuf::Block(b) => b,
        }
    }

    fn key(&self, i: usize) -> u64 {
        le64(self.bytes(), self.keys + i * 8)
    }

    fn ptr(&self, i: usize) -> u64 {
        le64(self.bytes(), self.keys + (self.capacity + i) * 8)
    }

    /// Index of the last key not above `key`.
    fn find(&self, key: u64) -> Option<usize> {
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.key(mid) <= key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo.checked_sub(1)
    }
}

/// A validated log (partial segment).
struct Log {
    start: u64,
    nblocks: u64,
    flags: u16,
    /// Size of the summary header; file records follow it.
    header: usize,
    nfinfo: u32,
    sumbytes: u64,
    next: u64,
}

/// Walks the chain of logs: through a segment, then on to the segment the
/// last valid log named, for as long as sequence numbers and checksums
/// hold.
#[derive(Clone)]
struct Cursor {
    pseg: u64,
    seq: u64,
    seg_end: u64,
    next_segment: Option<u64>,
    /// The current segment has yielded no log yet.
    fresh: bool,
    /// Segments entered; bounds the walk.
    fed: u64,
}

impl Cursor {
    fn new(sb: &Super) -> Result<Self> {
        let segnum = sb.last_pseg / sb.blocks_per_segment;
        let (_, end) = sb
            .segment_range(segnum)
            .filter(|&(start, _)| sb.last_pseg >= start)
            .ok_or_else(|| invalid("last log lies outside the segments"))?;
        Ok(Self {
            pseg: sb.last_pseg,
            seq: sb.last_seq,
            seg_end: end,
            next_segment: None,
            fresh: false,
            fed: 0,
        })
    }

    fn next(&mut self, dev: &mut dyn BlockDevice, sb: &Super) -> Result<Option<Log>> {
        loop {
            if self.pseg < self.seg_end
                && let Some(log) = read_log(dev, sb, self.pseg, self.seq, self.seg_end)?
            {
                self.next_segment = Some(log.next / sb.blocks_per_segment);
                self.fresh = false;
                self.pseg = log.start + log.nblocks;
                return Ok(Some(log));
            }
            if self.fresh || self.fed >= sb.nsegments {
                return Ok(None);
            }
            let Some((start, end)) = self.next_segment.and_then(|n| sb.segment_range(n)) else {
                return Ok(None);
            };
            self.seq = self.seq.wrapping_add(1);
            self.pseg = start;
            self.seg_end = end;
            self.fresh = true;
            self.fed += 1;
        }
    }
}

/// Validate the log at `pseg`: magic, sequence number, extent and the
/// checksum over all of its blocks. `None` ends the chain.
fn read_log(
    dev: &mut dyn BlockDevice,
    sb: &Super,
    pseg: u64,
    seq: u64,
    seg_end: u64,
) -> Result<Option<Log>> {
    let bs = sb.block_size;
    let dev_blocks = dev.total_size() >> sb.block_bits;
    if pseg >= dev_blocks {
        return Ok(None);
    }
    let mut head = [0; SUMMARY_MIN];
    dev.read_at(pseg << sb.block_bits, &mut head)?;
    let header = usize::from(le16(&head, 12));
    let nblocks = u64::from(le32(&head, 40));
    let sumbytes = u64::from(le32(&head, 48));
    let end = pseg.saturating_add(nblocks);
    if le32(&head, 8) != SUMMARY_MAGIC
        || le64(&head, 16) != seq
        || !(SUMMARY_MIN..=bs).contains(&header)
        || nblocks == 0
        || end > seg_end
        || end > dev_blocks
        || sumbytes < header as u64
        || sumbytes > nblocks << sb.block_bits
    {
        return Ok(None);
    }
    // `ss_datasum` covers the whole log but itself.
    let mut crc = Crc::new(sb.crc_seed);
    let mut chunk = vec![0; CRC_CHUNK.max(bs)];
    let mut pos = (pseg << sb.block_bits) + 4;
    let stop = end << sb.block_bits;
    while pos < stop {
        let n = (stop - pos).min(chunk.len() as u64) as usize;
        let part = &mut chunk[..n];
        dev.read_at(pos, part)?;
        crc.update(part);
        pos += n as u64;
    }
    if crc.finish() != le32(&head, 0) {
        return Ok(None);
    }
    Ok(Some(Log {
        start: pseg,
        nblocks,
        flags: le16(&head, 14),
        header,
        nfinfo: le32(&head, 44),
        sumbytes,
        next: le64(&head, 32),
    }))
}

/// The metadata file inodes of a super root.
struct SuperRoot {
    dat: Inode,
    cpfile: Inode,
    sufile: Inode,
}

fn read_super_root(dev: &mut dyn BlockDevice, sb: &Super, block: u64) -> Result<Option<SuperRoot>> {
    let mut raw = vec![0; sb.block_size];
    dev.read_at(block << sb.block_bits, &mut raw)?;
    let bytes = usize::from(le16(&raw, 4));
    let need = SR_DAT + 3 * sb.inode_size;
    let Some(body) = raw.get(4..bytes).filter(|_| bytes >= need) else {
        return Ok(None);
    };
    let mut crc = Crc::new(sb.crc_seed);
    crc.update(body);
    if crc.finish() != le32(&raw, 0) {
        return Ok(None);
    }
    let inode = |n: usize| Inode::parse(raw.get(SR_DAT + n * sb.inode_size..).unwrap_or(&[]));
    Ok(Some(SuperRoot {
        dat: inode(0)?,
        cpfile: inode(1)?,
        sufile: inode(2)?,
    }))
}

/// The newest super root reachable from the superblock, its checkpoint
/// number, and the cursor standing just after its log.
fn find_super_root(dev: &mut dyn BlockDevice, sb: &Super) -> Result<(SuperRoot, u64, Cursor)> {
    let mut cursor = Cursor::new(sb)?;
    let mut cno = sb.last_cno;
    let mut found = None;
    while let Some(log) = cursor.next(dev, sb)? {
        let closes = log.flags & SS_SR != 0 && log.flags & SS_LOGEND != 0;
        let root = if closes {
            read_super_root(dev, sb, log.start + log.nblocks - 1)?
        } else {
            None
        };
        match root {
            Some(root) => {
                let first = found.is_none();
                found = Some((root, cno, cursor.clone()));
                cno = cno.wrapping_add(1);
                // After a clean unmount nothing newer can follow.
                if first && sb.state & VALID_FS != 0 {
                    break;
                }
            }
            // The superblock must point at a log with a super root.
            None if found.is_none() => break,
            None => {}
        }
    }
    found.ok_or_else(|| invalid("no valid super root"))
}

/// A resolved path.
struct Entry {
    ino: u64,
    inode: Inode,
    attrs: FileAttrs,
}

/// An opened NILFS2 filesystem, as of one checkpoint.
pub struct Nilfs2 {
    sb: Super,
    dev_blocks: u64,
    dat: Inode,
    cpfile: Inode,
    ifile: Inode,
    dat_layout: Palloc,
    ifile_layout: Palloc,
    latest: u64,
    current: Checkpoint,
    /// Blocks `fsync` wrote after the latest checkpoint: (inode, file
    /// block) to disk block.
    recovered: HashMap<(u64, u64), u64>,
    cache: HashMap<u64, Arc<[u8]>>,
    cache_blocks: usize,
    stats: StatFs,
}

impl Nilfs2 {
    /// Open the latest checkpoint.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open the filesystem as of the checkpoint `options` selects. Both
    /// superblock copies are tried, the newer first.
    pub fn open_with(dev: &mut dyn BlockDevice, options: Options) -> Result<Self> {
        let mut last = invalid("no valid superblock");
        for (sb, incompat, su_size) in supers(dev)? {
            match Self::mount(dev, sb, incompat, su_size, &options) {
                Ok(fs) => return Ok(fs),
                // A checkpoint that does not exist is the caller's mistake,
                // not a reason to fall back to an older superblock.
                Err(e @ Error::InvalidArgument(_)) => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn mount(
        dev: &mut dyn BlockDevice,
        sb: Super,
        incompat: u64,
        su_size: usize,
        options: &Options,
    ) -> Result<Self> {
        sb.check(incompat, su_size)?;
        let (root, latest, cursor) = find_super_root(dev, &sb)?;
        let empty = Checkpoint {
            number: 0,
            created: 0,
            snapshot: false,
            minor: false,
            inodes: 0,
            blocks: 0,
            block_increment: 0,
        };
        let mut fs = Self {
            dev_blocks: dev.total_size() >> sb.block_bits,
            dat: root.dat,
            cpfile: root.cpfile,
            ifile: root.dat,
            dat_layout: Palloc::new(sb.block_size, sb.dat_entry_size),
            ifile_layout: Palloc::new(sb.block_size, sb.inode_size),
            latest,
            current: empty,
            recovered: HashMap::new(),
            cache: HashMap::new(),
            cache_blocks: (CACHE_BYTES / sb.block_size).max(16),
            stats: StatFs {
                block_size: sb.block_size as u32,
                blocks: 0,
                blocks_free: 0,
                blocks_avail: 0,
                inodes: 0,
                inodes_free: 0,
                name_max: NAME_MAX,
            },
            sb,
        };
        let number = options.checkpoint.unwrap_or(latest);
        let (cp, ifile) = fs.checkpoint(dev, number)?.ok_or_else(|| {
            if options.checkpoint.is_some() {
                Error::InvalidArgument(format!("nilfs2: no checkpoint {number}"))
            } else {
                invalid("latest checkpoint is missing")
            }
        })?;
        fs.current = cp;
        fs.ifile = ifile;
        if number == latest && fs.sb.state & VALID_FS == 0 {
            fs.roll_forward(dev, cursor)?;
        }
        if fs.read_inode(dev, ROOT_INO)?.kind() != EntryKind::Dir {
            return Err(invalid("root is not a directory"));
        }
        fs.load_stats(dev, &root.sufile)?;
        Ok(fs)
    }

    /// Volume label from the superblock.
    pub fn volume_name(&self) -> &str {
        &self.sb.volume
    }

    /// Volume UUID from the superblock.
    pub fn uuid(&self) -> [u8; 16] {
        self.sb.uuid
    }

    /// Filesystem block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.sb.block_size as u32
    }

    /// On-disk inode size in bytes.
    pub fn inode_size(&self) -> u32 {
        self.sb.inode_size as u32
    }

    /// The checkpoint this instance reads.
    pub fn checkpoint_info(&self) -> Checkpoint {
        self.current
    }

    /// Number of the newest checkpoint, the one [`Nilfs2::open`] reads.
    pub fn latest_checkpoint(&self) -> u64 {
        self.latest
    }

    /// Number of blocks recovered from `fsync` logs written after the
    /// latest checkpoint.
    pub fn recovered_blocks(&self) -> usize {
        self.recovered.len()
    }

    fn stats(&self) -> StatFs {
        self.stats
    }

    /// Read a metadata block through the cache.
    fn block(&mut self, dev: &mut dyn BlockDevice, nr: u64) -> Result<Arc<[u8]>> {
        if let Some(block) = self.cache.get(&nr) {
            return Ok(block.clone());
        }
        if nr >= self.dev_blocks {
            return Err(invalid("block lies past the end of the device"));
        }
        let mut buf = vec![0; self.sb.block_size];
        dev.read_at(nr << self.sb.block_bits, &mut buf)?;
        if self.cache.len() >= self.cache_blocks {
            self.cache.clear();
        }
        let block: Arc<[u8]> = buf.into();
        self.cache.insert(nr, block.clone());
        Ok(block)
    }

    /// Translate a virtual block number through the DAT.
    fn translate(&mut self, dev: &mut dyn BlockDevice, vblock: u64) -> Result<u64> {
        let dat = self.dat.bmap;
        let entry = self.dat_layout.locate(vblock);
        let (blkoff, off) = entry.ok_or_else(|| invalid("virtual block out of range"))?;
        let block = self
            .lookup_block(dev, &dat, blkoff, Ptr::Physical)?
            .ok_or_else(|| invalid("virtual block has no DAT entry"))?;
        match le64(&self.block(dev, block)?, off) {
            0 => Err(invalid("virtual block is not allocated")),
            nr => Ok(nr),
        }
    }

    fn resolve(&mut self, dev: &mut dyn BlockDevice, ptr: u64, mode: Ptr) -> Result<u64> {
        match mode {
            Ptr::Physical => Ok(ptr),
            Ptr::Virtual => self.translate(dev, ptr),
        }
    }

    /// Load the B-tree node block `ptr`, which must sit at `level`. The
    /// strictly falling level bounds every descent.
    fn child(&mut self, dev: &mut dyn BlockDevice, ptr: u64, mode: Ptr, level: u8) -> Result<Node> {
        if ptr == 0 {
            return Err(invalid("null B-tree pointer"));
        }
        let nr = self.resolve(dev, ptr, mode)?;
        let block = self.block(dev, nr)?;
        let capacity = (self.sb.block_size - NODE_HEADER) / 16;
        let len = usize::from(le16(&block, 2));
        let &[flags, stored, ..] = &*block else {
            return Err(invalid("corrupt B-tree node"));
        };
        if flags & BTREE_ROOT != 0 || stored != level || len > capacity {
            return Err(invalid("corrupt B-tree node"));
        }
        Ok(Node {
            buf: NodeBuf::Block(block),
            keys: NODE_HEADER,
            capacity,
            level,
            len,
        })
    }

    /// Disk block mapped at `key` of a block mapping; `None` for a hole.
    fn lookup_block(
        &mut self,
        dev: &mut dyn BlockDevice,
        bmap: &[u8; BMAP],
        key: u64,
        mode: Ptr,
    ) -> Result<Option<u64>> {
        if bmap[0] & BMAP_LARGE == 0 {
            if key >= DIRECT_PTRS {
                return Ok(None);
            }
            return match le64(bmap, 8 + key as usize * 8) {
                0 => Ok(None),
                ptr => self.resolve(dev, ptr, mode).map(Some),
            };
        }
        let mut node = Node::root(bmap)?;
        loop {
            let Some(i) = node.find(key) else {
                return Ok(None);
            };
            let ptr = node.ptr(i);
            if node.level == 1 {
                if node.key(i) != key || ptr == 0 {
                    return Ok(None);
                }
                return self.resolve(dev, ptr, mode).map(Some);
            }
            node = self.child(dev, ptr, mode, node.level - 1)?;
        }
    }

    /// Smallest mapped key at or above `start`.
    fn seek_key(
        &mut self,
        dev: &mut dyn BlockDevice,
        bmap: &[u8; BMAP],
        start: u64,
        mode: Ptr,
    ) -> Result<Option<u64>> {
        if bmap[0] & BMAP_LARGE == 0 {
            return Ok((start..DIRECT_PTRS).find(|&k| le64(bmap, 8 + k as usize * 8) != 0));
        }
        let root = Node::root(bmap)?;
        let mut budget = SEEK_BUDGET;
        self.seek_node(dev, &root, start, mode, &mut budget)
    }

    fn seek_node(
        &mut self,
        dev: &mut dyn BlockDevice,
        node: &Node,
        start: u64,
        mode: Ptr,
        budget: &mut u32,
    ) -> Result<Option<u64>> {
        *budget = budget
            .checked_sub(1)
            .ok_or_else(|| invalid("B-tree search does not converge"))?;
        for i in node.find(start).unwrap_or(0)..node.len {
            if node.level == 1 {
                if node.key(i) >= start && node.ptr(i) != 0 {
                    return Ok(Some(node.key(i)));
                }
                continue;
            }
            let child = self.child(dev, node.ptr(i), mode, node.level - 1)?;
            if let Some(key) = self.seek_node(dev, &child, start, mode, budget)? {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    /// Largest mapped key.
    fn last_key(
        &mut self,
        dev: &mut dyn BlockDevice,
        bmap: &[u8; BMAP],
        mode: Ptr,
    ) -> Result<Option<u64>> {
        if bmap[0] & BMAP_LARGE == 0 {
            return Ok((0..DIRECT_PTRS)
                .rev()
                .find(|&k| le64(bmap, 8 + k as usize * 8) != 0));
        }
        let mut node = Node::root(bmap)?;
        loop {
            let Some(last) = node.len.checked_sub(1) else {
                return Ok(None);
            };
            if node.level == 1 {
                return Ok(Some(node.key(last)));
            }
            node = self.child(dev, node.ptr(last), mode, node.level - 1)?;
        }
    }

    /// Checkpoint `number` and its ifile inode; `None` when the cpfile has
    /// no such (valid) checkpoint.
    fn checkpoint(
        &mut self,
        dev: &mut dyn BlockDevice,
        number: u64,
    ) -> Result<Option<(Checkpoint, Inode)>> {
        let size = self.sb.checkpoint_size;
        let per_block = (self.sb.block_size / size) as u64;
        // The file header takes the place of the first checkpoint(s).
        let first = CPFILE_HEADER.div_ceil(size) as u64;
        let Some(slot) = number
            .checked_sub(1)
            .and_then(|n| n.checked_add(first))
            .filter(|_| number != 0)
        else {
            return Ok(None);
        };
        let cpfile = self.cpfile.bmap;
        let Some(nr) = self.lookup_block(dev, &cpfile, slot / per_block, Ptr::Virtual)? else {
            return Ok(None);
        };
        let block = self.block(dev, nr)?;
        let off = (slot % per_block) as usize * size;
        Self::parse_checkpoint(block.get(off..off + size).unwrap_or(&[]), number)
    }

    fn parse_checkpoint(raw: &[u8], number: u64) -> Result<Option<(Checkpoint, Inode)>> {
        let flags = le32(raw, 0);
        if flags & CP_INVALID != 0 || raw.len() < CP_MIN {
            return Ok(None);
        }
        let cp = Checkpoint {
            number,
            created: le64(raw, 32),
            snapshot: flags & CP_SNAPSHOT != 0,
            minor: flags & CP_MINOR != 0,
            block_increment: le64(raw, 40),
            inodes: le64(raw, 48),
            blocks: le64(raw, 56),
        };
        Ok(Some((cp, Inode::parse(&raw[CP_IFILE..])?)))
    }

    /// Every checkpoint still in the checkpoint file, oldest first, as
    /// `lscp -a` lists them. Any of them can be opened with
    /// [`Options::checkpoint`]; only snapshots are guaranteed to be intact.
    pub fn checkpoints(&mut self, dev: &mut dyn BlockDevice) -> Result<Vec<Checkpoint>> {
        let size = self.sb.checkpoint_size;
        let per_block = (self.sb.block_size / size) as u64;
        let first = CPFILE_HEADER.div_ceil(size) as u64;
        let cpfile = self.cpfile.bmap;
        let mut list = Vec::new();
        let mut key = 0;
        // Deleted ranges are holes in the file, so step by mapped block.
        while let Some(blkoff) = self.seek_key(dev, &cpfile, key, Ptr::Virtual)? {
            let Some(nr) = self.lookup_block(dev, &cpfile, blkoff, Ptr::Virtual)? else {
                break;
            };
            let block = self.block(dev, nr)?;
            for (i, raw) in block.chunks_exact(size).enumerate() {
                let slot = blkoff
                    .checked_mul(per_block)
                    .and_then(|s| s.checked_add(i as u64));
                let Some(number) = slot.and_then(|s| s.checked_sub(first)).map(|n| n + 1) else {
                    continue;
                };
                if let Some((cp, _)) = Self::parse_checkpoint(raw, number)? {
                    if list.len() >= MAX_CHECKPOINTS {
                        return Err(invalid("too many checkpoints"));
                    }
                    list.push(cp);
                }
            }
            match blkoff.checked_add(1) {
                Some(next) => key = next,
                None => break,
            }
        }
        Ok(list)
    }

    /// The checkpoints marked as snapshots, oldest first (`lscp -s`).
    pub fn snapshots(&mut self, dev: &mut dyn BlockDevice) -> Result<Vec<Checkpoint>> {
        let mut list = self.checkpoints(dev)?;
        list.retain(|cp| cp.snapshot);
        Ok(list)
    }

    /// Overlay the data blocks of complete `fsync` logs that follow the
    /// newest super root, as the kernel's mount-time recovery does. File
    /// sizes are left alone, so only blocks inside a file take effect.
    fn roll_forward(&mut self, dev: &mut dyn BlockDevice, mut cursor: Cursor) -> Result<()> {
        let mut pending = Vec::new();
        let mut inside = false;
        while let Some(log) = cursor.next(dev, &self.sb)? {
            if !inside {
                if log.flags & SS_LOGBGN == 0 || log.flags & SS_SYNDT == 0 {
                    continue;
                }
                inside = true;
            } else if log.flags & SS_SYNDT == 0 {
                break;
            }
            if !self.scan_sync_log(dev, &log, &mut pending)? {
                break;
            }
            if log.flags & SS_LOGEND != 0 {
                for (key, block) in pending.drain(..) {
                    if self.recovered.len() >= MAX_RECOVERED {
                        return Ok(());
                    }
                    self.recovered.insert(key, block);
                }
                inside = false;
            }
        }
        Ok(())
    }

    /// Collect the (inode, file block) to disk block pairs a data-only log
    /// describes. `false` when its summary is inconsistent.
    fn scan_sync_log(
        &self,
        dev: &mut dyn BlockDevice,
        log: &Log,
        out: &mut Vec<((u64, u64), u64)>,
    ) -> Result<bool> {
        let bs = self.sb.block_size;
        let sum_blocks = log.sumbytes.div_ceil(bs as u64);
        // Bounded by the log, which `read_log` found inside the device.
        let Ok(len) = usize::try_from(sum_blocks << self.sb.block_bits) else {
            return Ok(false);
        };
        let mut summary = vec![0; len];
        dev.read_at(log.start << self.sb.block_bits, &mut summary)?;
        let log_end = log.start + log.nblocks;
        let mut block = log.start + sum_blocks;
        let mut off = log.header;
        // Records never straddle a block: one that does not fit starts
        // the next block.
        let take = |off: &mut usize, size: usize| {
            if *off % bs + size > bs {
                *off = (*off / bs + 1) * bs;
            }
            let at = *off;
            *off += size;
            summary.get(at..at + size)
        };
        for _ in 0..log.nfinfo {
            let Some(finfo) = take(&mut off, FINFO_SIZE) else {
                return Ok(false);
            };
            let ino = le64(finfo, 0);
            let nblocks = u64::from(le32(finfo, 16));
            let ndata = u64::from(le32(finfo, 20));
            if ndata > nblocks || nblocks > log_end - block {
                return Ok(false);
            }
            for _ in 0..ndata {
                let Some(binfo) = take(&mut off, BINFO_V_SIZE) else {
                    return Ok(false);
                };
                out.push(((ino, le64(binfo, 8)), block));
                block += 1;
            }
            for _ in ndata..nblocks {
                if take(&mut off, BINFO_NODE_SIZE).is_none() {
                    return Ok(false);
                }
                block += 1;
            }
        }
        Ok(true)
    }

    fn load_stats(&mut self, dev: &mut dyn BlockDevice, sufile: &Inode) -> Result<()> {
        let sb = &self.sb;
        let per_segment = sb.blocks_per_segment;
        let blocks = sb
            .nsegments
            .saturating_mul(per_segment)
            .saturating_sub(sb.first_data_block);
        let reserved = (sb.nsegments.saturating_mul(sb.reserved_percent))
            .div_ceil(100)
            .max(MIN_RESERVED_SEGMENTS)
            .saturating_mul(per_segment);
        // The sufile header starts with the number of clean segments.
        let clean = match self.lookup_block(dev, &sufile.bmap, 0, Ptr::Virtual)? {
            Some(nr) => le64(&self.block(dev, nr)?, 0),
            None => return Err(invalid("segment usage file has no header")),
        };
        let free = clean.saturating_mul(per_segment).min(blocks);
        // The inode table can grow to fill the descriptor blocks it has.
        let ifile = self.ifile.bmap;
        let layout = self.ifile_layout;
        let desc_blocks = match self.last_key(dev, &ifile, Ptr::Virtual)? {
            Some(last) => last.div_ceil(layout.blocks_per_desc_block).max(1),
            None => 0,
        };
        let inodes = layout
            .entries_per_group
            .saturating_mul(layout.groups_per_desc_block)
            .saturating_mul(desc_blocks);
        self.stats.blocks = blocks;
        self.stats.blocks_free = free;
        self.stats.blocks_avail = free.saturating_sub(reserved);
        self.stats.inodes = inodes;
        self.stats.inodes_free = inodes.saturating_sub(self.current.inodes);
        Ok(())
    }

    fn read_inode(&mut self, dev: &mut dyn BlockDevice, ino: u64) -> Result<Inode> {
        let ifile = self.ifile.bmap;
        let entry = self.ifile_layout.locate(ino);
        let (blkoff, off) = entry.ok_or_else(|| invalid("inode number out of range"))?;
        let nr = self
            .lookup_block(dev, &ifile, blkoff, Ptr::Virtual)?
            .ok_or_else(|| invalid("inode is not in the inode file"))?;
        let block = self.block(dev, nr)?;
        let inode = Inode::parse(block.get(off..).unwrap_or(&[]))?;
        if inode.links == 0 {
            return Err(invalid("inode is deleted"));
        }
        Ok(inode)
    }

    /// Disk block holding block `blkoff` of a file; `None` for a hole.
    fn file_block(
        &mut self,
        dev: &mut dyn BlockDevice,
        ino: u64,
        inode: &Inode,
        blkoff: u64,
    ) -> Result<Option<u64>> {
        if !self.recovered.is_empty()
            && let Some(&nr) = self.recovered.get(&(ino, blkoff))
        {
            return Ok(Some(nr));
        }
        self.lookup_block(dev, &inode.bmap, blkoff, Ptr::Virtual)
    }

    /// Call `f(name, inode, file type)` for every entry of a directory,
    /// `.` and `..` included, until it returns `false`.
    fn visit_dir(
        &mut self,
        dev: &mut dyn BlockDevice,
        dir: &Entry,
        mut f: impl FnMut(&[u8], u64, u8) -> bool,
    ) -> Result<()> {
        if dir.attrs.kind != EntryKind::Dir {
            return Err(Error::InvalidArgument("nilfs2: not a directory".into()));
        }
        let bs = self.sb.block_size;
        let blocks = dir.inode.size.div_ceil(bs as u64);
        // Every block must be mapped, so this also bounds the walk.
        if blocks > self.dev_blocks {
            return Err(invalid("directory is larger than the device"));
        }
        let corrupt = || invalid("corrupt directory entry");
        for blkoff in 0..blocks {
            let nr = self
                .file_block(dev, dir.ino, &dir.inode, blkoff)?
                .ok_or_else(|| invalid("hole in a directory"))?;
            let block = self.block(dev, nr)?;
            let mut off = 0;
            while off + DIRENT_HEADER + 4 <= bs {
                let ino = le64(&block, off);
                let mut rec = usize::from(le16(&block, off + 8));
                // A record spanning a 64 KiB block does not fit the field.
                if rec == 0xffff && bs == 1 << 16 {
                    rec = 1 << 16;
                }
                let head = block.get(off + 10..off + DIRENT_HEADER);
                let &[name_len, file_type] = head.ok_or_else(corrupt)? else {
                    return Err(corrupt());
                };
                let name_len = usize::from(name_len);
                let end = off + rec;
                if rec % 8 != 0 || rec < (DIRENT_HEADER + name_len + 7) & !7 || end > bs {
                    return Err(corrupt());
                }
                let name = block.get(off + DIRENT_HEADER..off + DIRENT_HEADER + name_len);
                if ino != 0 && name_len != 0 && !f(name.ok_or_else(corrupt)?, ino, file_type) {
                    return Ok(());
                }
                off = end;
            }
        }
        Ok(())
    }

    fn entry(&mut self, dev: &mut dyn BlockDevice, ino: u64) -> Result<Entry> {
        let inode = self.read_inode(dev, ino)?;
        Ok(Entry {
            ino,
            inode,
            attrs: inode.attrs(ino),
        })
    }

    /// Resolve a path from the root. Symbolic links are not followed.
    fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Entry> {
        let mut node = self.entry(dev, ROOT_INO)?;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            let mut found = None;
            self.visit_dir(dev, &node, |name, ino, _| {
                if name == part.as_bytes() {
                    found = Some(ino);
                }
                found.is_none()
            })?;
            let ino =
                found.ok_or_else(|| Error::InvalidArgument(format!("nilfs2: missing {path:?}")))?;
            node = self.entry(dev, ino)?;
        }
        Ok(node)
    }

    /// List the children of a directory with their type, inode number
    /// and, for regular files, size.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        let dir = self.lookup(dev, path)?;
        let mut raw = Vec::new();
        self.visit_dir(dev, &dir, |name, ino, file_type| {
            if name != b"." && name != b".." {
                raw.push((String::from_utf8_lossy(name).into_owned(), ino, file_type));
            }
            true
        })?;
        let mut entries = Vec::with_capacity(raw.len());
        for (name, ino, file_type) in raw {
            // A damaged inode should not hide the rest of the directory:
            // fall back to the type the entry itself records.
            let (kind, size) = match self.read_inode(dev, ino) {
                Ok(inode) if inode.kind() == EntryKind::Regular => (EntryKind::Regular, inode.size),
                Ok(inode) => (inode.kind(), 0),
                Err(_) => (
                    match file_type {
                        1 => EntryKind::Regular,
                        2 => EntryKind::Dir,
                        3 => EntryKind::Char,
                        4 => EntryKind::Block,
                        5 => EntryKind::Fifo,
                        6 => EntryKind::Socket,
                        7 => EntryKind::Symlink,
                        _ => EntryKind::Unknown,
                    },
                    0,
                ),
            };
            entries.push(DirEntry {
                name,
                inode: ino as u32,
                kind,
                size,
            });
        }
        Ok(entries)
    }

    /// Open a streaming, seekable regular-file reader. Holes read as
    /// zeros.
    pub fn open_file_reader<'a>(
        &'a mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let entry = self.lookup(dev, path)?;
        if entry.attrs.kind != EntryKind::Regular {
            return Err(Error::InvalidArgument(
                "nilfs2: expected a regular file".into(),
            ));
        }
        Ok(FileReader {
            fs: self,
            dev,
            ino: entry.ino,
            inode: entry.inode,
            pos: 0,
        })
    }

    /// Read the stored link target without following it.
    pub fn read_symlink(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<String> {
        let entry = self.lookup(dev, path)?;
        if entry.attrs.kind != EntryKind::Symlink {
            return Err(Error::InvalidArgument(
                "nilfs2: expected a symbolic link".into(),
            ));
        }
        // The target and its NUL share the file's first block.
        let len = usize::try_from(entry.inode.size)
            .ok()
            .filter(|&len| len != 0 && len < self.sb.block_size)
            .ok_or_else(|| invalid("invalid symbolic link length"))?;
        let nr = self
            .file_block(dev, entry.ino, &entry.inode, 0)?
            .ok_or_else(|| invalid("symbolic link has no data"))?;
        let block = self.block(dev, nr)?;
        let target = block.get(..len).unwrap_or(&[]);
        if target.contains(&0) {
            return Err(invalid("NUL in symbolic link"));
        }
        Ok(String::from_utf8_lossy(target).into_owned())
    }
}

/// A seekable NILFS2 file. Every block is looked up through the file's
/// block mapping and the DAT; unmapped blocks read as zeros.
pub struct FileReader<'a> {
    fs: &'a mut Nilfs2,
    dev: &'a mut dyn BlockDevice,
    ino: u64,
    inode: Inode,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.inode.size
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bits = self.fs.sb.block_bits;
        let bs = self.fs.sb.block_size;
        let mut done = 0;
        while done < buf.len() && self.pos < self.inode.size {
            let within = (self.pos & (bs as u64 - 1)) as usize;
            let left = usize::try_from(self.inode.size - self.pos).unwrap_or(usize::MAX);
            let n = (bs - within).min(buf.len() - done).min(left);
            let dst = &mut buf[done..done + n];
            let block = self
                .fs
                .file_block(self.dev, self.ino, &self.inode, self.pos >> bits)
                .map_err(io::Error::other)?;
            match block {
                Some(nr) if nr < self.fs.dev_blocks => self
                    .dev
                    .read_at((nr << bits) + within as u64, dst)
                    .map_err(io::Error::other)?,
                Some(_) => {
                    return Err(io::Error::other(invalid(
                        "file block lies past the end of the device",
                    )));
                }
                None => dst.fill(0),
            }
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
            SeekFrom::End(x) => i128::from(self.inode.size) + i128::from(x),
        };
        self.pos = u64::try_from(new).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "nilfs2: invalid file offset")
        })?;
        Ok(self.pos)
    }
}
