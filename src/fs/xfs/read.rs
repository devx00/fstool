//! XFS read path over untrusted images: fork mapping, directory blocks,
//! attribute forks, remote symlinks and inode status.
//!
//! Everything here decodes straight from the on-disk layouts (described
//! in the *XFS Algorithms & Data Structures* book and
//! `fs/xfs/libxfs/xfs_da_format.h`) and trusts no image-derived value:
//! every offset goes through a checked accessor, every walk has a depth
//! cap and a visited set, and what one call returns is bounded by the
//! device size.
//!
//! ## Layouts decoded here
//!
//! Block headers are chosen by each block's own magic, so v4 (no CRC)
//! and v5 volumes share one code path.
//!
//! ```text
//!   directory data / block blocks       header   magic
//!     XD2D data, XD2B block  (v4)        16 B    __be32 @ 0
//!     XDD3 data, XDB3 block  (v5)        64 B    __be32 @ 0
//!   da-btree blocks (xfs_da_blkinfo is 12 B on v4, 56 B on v5)
//!     node          0xfebe / 0x3ebe      16 / 64 B, magic __be16 @ 8
//!     attr leaf     0xfbee / 0x3bee      32 / 80 B, magic __be16 @ 8
//!   remote attr value blocks             0 (v4) / 56 B "XARM" per FS block
//!   remote symlink blocks                0 (v4) / 56 B "XSLM" per extent
//! ```
//!
//! Whether a directory entry carries a file-type byte is a superblock
//! property (`XFS_SB_VERSION2_FTYPE` on v4, `INCOMPAT_FTYPE` on v5), not
//! an inode-version one.

use std::collections::HashSet;

use super::bmbt::{self, Extent};
use super::inode::{self, DinodeCore, XfsTimestamp};
use super::{ExtentMap, Xfs, dir};
use crate::block::BlockDevice;
use crate::{Error, Result};

/// `sb_versionnum` bit: `sb_features2` is valid.
const XFS_SB_VERSION_MOREBITSBIT: u16 = 0x8000;
/// `sb_features2` bit: directory entries carry a file type (v4).
const XFS_SB_VERSION2_FTYPE: u32 = 0x0200;

/// `di_flags` bit: the file's data lives on the realtime device.
pub const XFS_DIFLAG_REALTIME: u16 = 0x0001;

const XFS_ATTR_LOCAL: u8 = 0x01;
const XFS_ATTR_ROOT: u8 = 0x02;
const XFS_ATTR_SECURE: u8 = 0x04;
const XFS_ATTR_PARENT: u8 = 0x08;
const XFS_ATTR_INCOMPLETE: u8 = 0x80;

const XFS_ATTR_LEAF_MAGIC: u16 = 0xfbee;
const XFS_ATTR3_LEAF_MAGIC: u16 = 0x3bee;
const XFS_ATTR3_RMT_MAGIC: u32 = 0x5841_524d; // "XARM"
const XFS_ATTR3_RMT_HDR: usize = 56;
const XFS_SYMLINK_MAGIC: u32 = 0x5853_4c4d; // "XSLM"
const XFS_SYMLINK_HDR: usize = 56;

/// Largest attribute value XFS stores (`XFS_XATTR_SIZE_MAX`).
const XFS_XATTR_SIZE_MAX: usize = 65536;
/// Longest symlink target XFS stores (`XFS_SYMLINK_MAXLEN`).
const XFS_SYMLINK_MAXLEN: u64 = 1024;
/// Deepest da-btree followed (`XFS_DA_NODE_MAXDEPTH` is 5).
const MAX_DA_DEPTH: usize = 8;

fn bad(msg: impl Into<String>) -> Error {
    Error::InvalidImage(msg.into())
}

fn bytes<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    off.checked_add(N)
        .and_then(|end| b.get(off..end))
        .and_then(|s| <[u8; N]>::try_from(s).ok())
        .ok_or_else(|| bad("xfs: metadata field lies outside its block"))
}

fn be16(b: &[u8], off: usize) -> Result<u16> {
    bytes(b, off).map(u16::from_be_bytes)
}

fn be32(b: &[u8], off: usize) -> Result<u32> {
    bytes(b, off).map(u32::from_be_bytes)
}

fn be64(b: &[u8], off: usize) -> Result<u64> {
    bytes(b, off).map(u64::from_be_bytes)
}

fn byte(b: &[u8], off: usize) -> Result<u8> {
    b.get(off)
        .copied()
        .ok_or_else(|| bad("xfs: metadata field lies outside its block"))
}

fn slice(b: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    off.checked_add(len)
        .and_then(|end| b.get(off..end))
        .ok_or_else(|| bad("xfs: metadata record lies outside its block"))
}

/// Which fork of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fork {
    Data,
    Attr,
}

/// One directory entry as stored: the name is raw bytes (XFS names are
/// not required to be UTF-8).
#[derive(Debug, Clone)]
pub(super) struct RawDirEntry {
    pub name: Vec<u8>,
    pub ino: u64,
    pub ftype: u8,
}

/// Inode status beyond what the generic [`crate::fs::FileAttrs`] carries:
/// 64-bit inode number, project id, full-range timestamps, flags.
#[derive(Debug, Clone)]
pub struct XfsStat {
    /// Inode number (64-bit; `FileAttrs::inode` only has the low half).
    pub ino: u64,
    /// `di_mode`, file-type bits included.
    pub mode: u16,
    /// On-disk inode version: 1, 2 or 3.
    pub version: u8,
    pub uid: u32,
    pub gid: u32,
    /// Project id (`di_projid_hi:di_projid_lo`); 0 on a v1 inode.
    pub projid: u32,
    /// Link count — `di_onlink` on a v1 inode, `di_nlink` otherwise.
    pub nlink: u32,
    pub size: u64,
    /// `di_nblocks`: FS blocks held by both forks, mapping blocks included.
    pub nblocks: u64,
    pub atime: XfsTimestamp,
    pub mtime: XfsTimestamp,
    pub ctime: XfsTimestamp,
    /// Creation time; v3 inodes only.
    pub crtime: Option<XfsTimestamp>,
    pub generation: u32,
    /// `di_flags`.
    pub flags: u16,
    /// `di_flags2` (0 before v3).
    pub flags2: u64,
    /// `di_format` of the data fork: 0 device, 1 local, 2 extent list,
    /// 3 B-tree.
    pub format: u8,
    /// `di_aformat` of the attribute fork (same encoding); meaningful
    /// when `forkoff != 0`.
    pub aformat: u8,
    /// `di_forkoff`: where the attribute fork starts inside the inode, in
    /// 8-byte units; 0 when there is none.
    pub forkoff: u8,
    /// Extent count of the data fork.
    pub nextents: u32,
    /// Extent count of the attribute fork.
    pub anextents: u16,
    /// `(major, minor)` of a character / block special file.
    pub rdev: Option<(u32, u32)>,
    /// The file's data is on the realtime device, which a single image
    /// does not contain; it cannot be read.
    pub realtime: bool,
}

/// Decode a shortform directory. Returns the parent inode and entries.
pub(super) fn parse_shortform(lit: &[u8], has_ftype: bool) -> Result<(u64, Vec<RawDirEntry>)> {
    let count = byte(lit, 0)? as usize;
    let wide = byte(lit, 1)? != 0;
    let ino_len = if wide { 8 } else { 4 };
    let ino_at = |off: usize| -> Result<u64> {
        if wide {
            be64(lit, off)
        } else {
            be32(lit, off).map(u64::from)
        }
    };
    let parent = ino_at(2)?;
    let mut pos = 2 + ino_len;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let namelen = byte(lit, pos)? as usize;
        // namelen(1) + offset tag(2), then the name.
        let name = slice(lit, pos + 3, namelen)?.to_vec();
        let mut cur = pos + 3 + namelen;
        let ftype = if has_ftype {
            cur += 1;
            byte(lit, cur - 1)?
        } else {
            dir::XFS_DIR3_FT_UNKNOWN
        };
        let ino = ino_at(cur)?;
        pos = cur + ino_len;
        out.push(RawDirEntry { name, ino, ftype });
    }
    Ok((parent, out))
}

/// Decode the entries of one directory data block or single-block
/// ("block" form) directory into `out`.
pub(super) fn parse_dir_block(
    block: &[u8],
    has_ftype: bool,
    out: &mut Vec<RawDirEntry>,
) -> Result<()> {
    let (start, tail) = match be32(block, 0)? {
        dir::XFS_DIR2_DATA_MAGIC => (16, false),
        dir::XFS_DIR2_BLOCK_MAGIC => (16, true),
        dir::XFS_DIR3_DATA_MAGIC => (64, false),
        dir::XFS_DIR3_BLOCK_MAGIC => (64, true),
        magic => {
            return Err(bad(format!(
                "xfs: directory block has magic {magic:#010x}, not a data block"
            )));
        }
    };
    let end = if tail {
        // xfs_dir2_block_tail { count, stale } closes the block; the
        // leaf (hash) array of `count` 8-byte entries sits before it.
        let tail_off = block
            .len()
            .checked_sub(8)
            .ok_or_else(|| bad("xfs: directory block shorter than its tail"))?;
        let count = be32(block, tail_off)? as usize;
        count
            .checked_mul(8)
            .and_then(|leaf| tail_off.checked_sub(leaf))
            .filter(|&e| e >= start)
            .ok_or_else(|| bad("xfs: directory block leaf array overruns the block"))?
    } else {
        block.len()
    };
    let mut pos = start;
    while pos < end {
        if be16(block, pos)? == dir::XFS_DIR2_DATA_FREE_TAG {
            let len = be16(block, pos + 2)? as usize;
            if len < 8 || len > end - pos {
                return Err(bad("xfs: directory free region has a bad length"));
            }
            pos += len;
            continue;
        }
        let ino = be64(block, pos)?;
        let namelen = byte(block, pos + 8)? as usize;
        if namelen == 0 {
            return Err(bad("xfs: directory entry with an empty name"));
        }
        let ft = usize::from(has_ftype);
        // inumber(8) namelen(1) name [ftype] tag(2), padded to 8 bytes.
        let len = (8 + 1 + namelen + ft + 2 + 7) & !7;
        if len > end - pos {
            return Err(bad("xfs: directory entry overruns its block"));
        }
        let name = slice(block, pos + 9, namelen)?.to_vec();
        let ftype = if has_ftype {
            byte(block, pos + 9 + namelen)?
        } else {
            dir::XFS_DIR3_FT_UNKNOWN
        };
        out.push(RawDirEntry { name, ino, ftype });
        pos += len;
    }
    Ok(())
}

/// Userland name of an attribute, or `None` for entries that are not
/// attributes a reader should surface (half-written ones and parent
/// pointers).
fn attr_name(flags: u8, raw: &[u8]) -> Option<String> {
    if flags & (XFS_ATTR_INCOMPLETE | XFS_ATTR_PARENT) != 0 {
        return None;
    }
    let prefix = if flags & XFS_ATTR_ROOT != 0 {
        "trusted."
    } else if flags & XFS_ATTR_SECURE != 0 {
        "security."
    } else {
        "user."
    };
    Some(format!("{prefix}{}", String::from_utf8_lossy(raw)))
}

/// Decode a shortform (in-inode) attribute fork.
fn parse_shortform_attrs(fork: &[u8], out: &mut Vec<(String, Vec<u8>)>) -> Result<()> {
    // xfs_attr_sf_hdr { __be16 totsize; u8 count; u8 padding }
    let count = byte(fork, 2)? as usize;
    let mut pos = 4;
    for _ in 0..count {
        let namelen = byte(fork, pos)? as usize;
        let valuelen = byte(fork, pos + 1)? as usize;
        let flags = byte(fork, pos + 2)?;
        let name = slice(fork, pos + 3, namelen)?;
        let value = slice(fork, pos + 3 + namelen, valuelen)?;
        if let Some(n) = attr_name(flags, name) {
            out.push((n, value.to_vec()));
        }
        pos += 3 + namelen + valuelen;
    }
    Ok(())
}

/// State of one attribute-tree walk.
struct AttrWalk<'e> {
    map: ExtentMap<'e>,
    visited: HashSet<u32>,
    out: Vec<(String, Vec<u8>)>,
    /// Name + value bytes that may still be returned.
    budget: u64,
}

impl Xfs {
    /// Whether directory entries carry a file-type byte.
    pub(super) fn has_ftype(&self) -> bool {
        if self.sb.is_v5() {
            self.sb.features_incompat & super::superblock::XFS_SB_FEAT_INCOMPAT_FTYPE != 0
        } else {
            self.sb.versionnum & XFS_SB_VERSION_MOREBITSBIT != 0
                && self.sb.features2 & XFS_SB_VERSION2_FTYPE != 0
        }
    }

    /// The bytes of one fork inside the inode. An absent attribute fork
    /// is an empty slice.
    pub(super) fn fork_area<'a>(
        &self,
        ino_buf: &'a [u8],
        core: &DinodeCore,
        fork: Fork,
    ) -> Result<&'a [u8]> {
        let end = (self.sb.inodesize as usize).min(ino_buf.len());
        let lit = core.literal_offset;
        let split = if core.forkoff == 0 {
            end
        } else {
            lit + core.forkoff as usize * 8
        };
        let range = match fork {
            Fork::Data => lit..split,
            Fork::Attr if core.forkoff == 0 => return Ok(&[]),
            Fork::Attr => split..end,
        };
        if range.end > end {
            return Err(bad("xfs: inode fork offset lies outside the inode"));
        }
        ino_buf
            .get(range)
            .ok_or_else(|| bad("xfs: inode fork offset lies outside the inode"))
    }

    /// The extent list of a fork in extent-list or B-tree form (any
    /// depth).
    pub(super) fn fork_extents(
        &self,
        dev: &mut dyn BlockDevice,
        ino_buf: &[u8],
        core: &DinodeCore,
        fork: Fork,
    ) -> Result<Vec<Extent>> {
        let area = self.fork_area(ino_buf, core, fork)?;
        // XFS_DINODE_FMT_*: 2 = extents, 3 = btree.
        let (format, count) = match fork {
            Fork::Data => (byte(ino_buf, 5)?, core.nextents),
            Fork::Attr => (core.aformat, core.anextents as u32),
        };
        match format {
            2 => bmbt::decode_extents(area, count),
            3 => bmbt::walk_btree(dev, &self.bmbt_layout(), area),
            other => Err(Error::InvalidArgument(format!(
                "xfs: extent list requested for non-extent inode (format={other})"
            ))),
        }
    }

    /// Every entry of a directory in any form, as stored: "." and ".."
    /// are present for block-based directories (they are real entries
    /// there) and absent for shortform ones.
    pub(super) fn dir_raw(
        &self,
        dev: &mut dyn BlockDevice,
        ino_buf: &[u8],
        core: &DinodeCore,
    ) -> Result<Vec<RawDirEntry>> {
        if !core.is_dir() {
            return Err(Error::InvalidArgument(
                "xfs: target is not a directory".into(),
            ));
        }
        match byte(ino_buf, 5)? {
            1 => {
                let lit = self.fork_area(ino_buf, core, Fork::Data)?;
                Ok(parse_shortform(lit, self.has_ftype())?.1)
            }
            2 | 3 => {
                let extents = self.fork_extents(dev, ino_buf, core, Fork::Data)?;
                self.dir_entries_from_extents(dev, &extents)
            }
            other => Err(bad(format!("xfs: directory inode has di_format {other}"))),
        }
    }

    /// Parent of a shortform directory (its ".." lives in the header).
    pub(super) fn shortform_parent(&self, ino_buf: &[u8], core: &DinodeCore) -> Result<u64> {
        let lit = self.fork_area(ino_buf, core, Fork::Data)?;
        if byte(lit, 1)? != 0 {
            be64(lit, 2)
        } else {
            be32(lit, 2).map(u64::from)
        }
    }

    /// Decode every data block a block / leaf / node / btree directory
    /// maps below the leaf offset. The hash index and free index above it
    /// add nothing to a listing and are not read.
    fn dir_entries_from_extents(
        &self,
        dev: &mut dyn BlockDevice,
        extents: &[Extent],
    ) -> Result<Vec<RawDirEntry>> {
        let bs = self.sb.blocksize as u64;
        let dbs = self.sb.dir_block_size() as u64;
        let fpb = (dbs / bs).max(1);
        let data_end = dir::XFS_DIR2_LEAF_FIRSTDB_BYTES / bs;
        let dev_size = dev.total_size();
        // Directory-block-aligned logical addresses some extent covers. A
        // directory cannot hold more blocks than the device does, which
        // bounds this list (and the listing) on overlapping extents.
        let mut lblks: Vec<u64> = Vec::new();
        for e in extents {
            let end = e.offset.saturating_add(e.blockcount as u64).min(data_end);
            let mut l = e.offset.div_ceil(fpb).saturating_mul(fpb);
            while l < end {
                if (lblks.len() as u64).saturating_mul(dbs) >= dev_size {
                    return Err(bad("xfs: directory maps more blocks than the device holds"));
                }
                lblks.push(l);
                l += fpb;
            }
        }
        lblks.sort_unstable();
        lblks.dedup();
        let map = ExtentMap::new(extents);
        let has_ftype = self.has_ftype();
        let dbs = dbs as usize;
        let mut out = Vec::new();
        let mut batch: Vec<u8> = Vec::new();
        let mut idx = 0;
        while idx < lblks.len() {
            let lblk = lblks[idx];
            // Consecutive data blocks inside one extent are physically
            // contiguous: fetch them with one device read.
            let n = self.dir_batch_len(&map, &lblks[idx..], fpb);
            if n > 1
                && let Some(ext) = map.find(lblk)
            {
                let phys = self.fsb_to_byte(ext.startblock.saturating_add(lblk - ext.offset));
                batch.resize(n * dbs, 0);
                dev.read_at(phys, &mut batch)?;
                for block in batch.chunks_exact(dbs) {
                    parse_dir_block(block, has_ftype, &mut out)?;
                }
                idx += n;
                continue;
            }
            let block = self.read_dir_block_at_logical(dev, &map, lblk, dbs)?;
            parse_dir_block(&block, has_ftype, &mut out)?;
            idx += 1;
        }
        Ok(out)
    }

    /// Every extended attribute of an inode: shortform, leaf and node
    /// forms, local and remote values, attribute forks in extent-list and
    /// B-tree form. Names carry their namespace prefix (`user.`,
    /// `trusted.`, `security.`).
    pub(super) fn attrs_raw(
        &self,
        dev: &mut dyn BlockDevice,
        ino_buf: &[u8],
        core: &DinodeCore,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        if core.forkoff == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        match core.aformat {
            0 => {}
            1 => parse_shortform_attrs(self.fork_area(ino_buf, core, Fork::Attr)?, &mut out)?,
            2 | 3 => {
                let extents = self.fork_extents(dev, ino_buf, core, Fork::Attr)?;
                if extents.is_empty() {
                    return Ok(out);
                }
                let mut walk = AttrWalk {
                    map: ExtentMap::new(&extents),
                    visited: HashSet::new(),
                    out,
                    budget: dev.total_size(),
                };
                self.attr_walk(dev, &mut walk, 0, 0)?;
                out = walk.out;
            }
            other => {
                return Err(bad(format!("xfs: unknown attribute-fork format {other}")));
            }
        }
        Ok(out)
    }

    /// Visit attribute-fork block `blkno`: descend a da-node, decode a
    /// leaf.
    fn attr_walk(
        &self,
        dev: &mut dyn BlockDevice,
        walk: &mut AttrWalk<'_>,
        blkno: u32,
        depth: usize,
    ) -> Result<()> {
        let bs = self.sb.blocksize as usize;
        if depth > MAX_DA_DEPTH {
            return Err(bad("xfs: attribute tree is too deep"));
        }
        if !walk.visited.insert(blkno)
            || (walk.visited.len() as u64).saturating_mul(bs as u64) > dev.total_size()
        {
            return Err(bad("xfs: attribute tree revisits a block"));
        }
        let block = self.read_dir_block_at_logical(dev, &walk.map, blkno as u64, bs)?;
        let (leaf, hdr, count_off) = match be16(&block, 8)? {
            dir::XFS_DA_NODE_MAGIC => (false, 16, 12),
            dir::XFS_DA3_NODE_MAGIC => (false, 64, 56),
            XFS_ATTR_LEAF_MAGIC => (true, 32, 12),
            XFS_ATTR3_LEAF_MAGIC => (true, 80, 56),
            magic => {
                return Err(bad(format!(
                    "xfs: attribute block {blkno} has magic {magic:#06x}"
                )));
            }
        };
        let count = be16(&block, count_off)? as usize;
        if !leaf {
            // xfs_da_node_entry { __be32 hashval; __be32 before }
            for i in 0..count {
                let child = be32(&block, hdr + i * 8 + 4)?;
                self.attr_walk(dev, walk, child, depth + 1)?;
            }
            return Ok(());
        }
        for i in 0..count {
            // xfs_attr_leaf_entry { __be32 hashval; __be16 nameidx;
            //                       u8 flags; u8 pad }
            let e = hdr + i * 8;
            let idx = be16(&block, e + 4)? as usize;
            let flags = byte(&block, e + 6)?;
            let (name, value) = if flags & XFS_ATTR_LOCAL != 0 {
                // { __be16 valuelen; u8 namelen; u8 nameval[] }
                let valuelen = be16(&block, idx)? as usize;
                let namelen = byte(&block, idx + 2)? as usize;
                let Some(name) = attr_name(flags, slice(&block, idx + 3, namelen)?) else {
                    continue;
                };
                (name, slice(&block, idx + 3 + namelen, valuelen)?.to_vec())
            } else {
                // { __be32 valueblk; __be32 valuelen; u8 namelen; u8 name[] }
                let valueblk = be32(&block, idx)?;
                let valuelen = be32(&block, idx + 4)? as usize;
                let namelen = byte(&block, idx + 8)? as usize;
                let Some(name) = attr_name(flags, slice(&block, idx + 9, namelen)?) else {
                    continue;
                };
                if valuelen > XFS_XATTR_SIZE_MAX {
                    return Err(bad(format!(
                        "xfs: attribute value of {valuelen} bytes exceeds the format limit"
                    )));
                }
                let value = self.read_attr_remote(dev, &walk.map, valueblk, valuelen)?;
                (name, value)
            };
            walk.budget = walk
                .budget
                .checked_sub((name.len() + value.len()) as u64)
                .ok_or_else(|| bad("xfs: attributes exceed the size of the device"))?;
            walk.out.push((name, value));
        }
        Ok(())
    }

    /// Read a remote attribute value starting at attribute-fork block
    /// `valueblk`. On v5 every FS block of the value starts with a
    /// 56-byte `xfs_attr3_rmt_hdr`; on v4 the value bytes are bare.
    fn read_attr_remote(
        &self,
        dev: &mut dyn BlockDevice,
        map: &ExtentMap<'_>,
        valueblk: u32,
        valuelen: usize,
    ) -> Result<Vec<u8>> {
        let bs = self.sb.blocksize as usize;
        let hdr = if self.sb.is_v5() {
            XFS_ATTR3_RMT_HDR
        } else {
            0
        };
        let mut out = Vec::with_capacity(valuelen);
        let mut lblk = valueblk as u64;
        while out.len() < valuelen {
            let block = self.read_dir_block_at_logical(dev, map, lblk, bs)?;
            if hdr != 0 && be32(&block, 0)? != XFS_ATTR3_RMT_MAGIC {
                return Err(bad("xfs: remote attribute block has a bad magic"));
            }
            let take = (valuelen - out.len()).min(bs - hdr);
            out.extend_from_slice(slice(&block, hdr, take)?);
            lblk += 1;
        }
        Ok(out)
    }

    /// Target bytes of a symlink, inline or remote (data fork in extent
    /// or B-tree form). On v5 each *extent* of a remote target starts
    /// with one 56-byte `xfs_dsymlink_hdr`; v4 has none.
    pub(super) fn symlink_raw(
        &self,
        dev: &mut dyn BlockDevice,
        ino_buf: &[u8],
        core: &DinodeCore,
    ) -> Result<Vec<u8>> {
        if core.size > XFS_SYMLINK_MAXLEN {
            return Err(bad(format!(
                "xfs: symlink target of {} bytes exceeds the format limit",
                core.size
            )));
        }
        let size = core.size as usize;
        let format = byte(ino_buf, 5)?;
        if format == 1 {
            let lit = self.fork_area(ino_buf, core, Fork::Data)?;
            return Ok(slice(lit, 0, size)
                .map_err(|_| bad("xfs: inline symlink target exceeds the inode"))?
                .to_vec());
        }
        let extents = self.fork_extents(dev, ino_buf, core, Fork::Data)?;
        let bs = self.sb.blocksize as usize;
        let hdr = if self.sb.is_v5() { XFS_SYMLINK_HDR } else { 0 };
        let mut out = Vec::with_capacity(size);
        for e in &extents {
            if out.len() >= size {
                break;
            }
            // Read no further into the extent than the target needs.
            let want = hdr + (size - out.len());
            let have = (e.blockcount as usize).saturating_mul(bs);
            let mut buf = vec![0u8; want.min(have)];
            dev.read_at(self.fsb_to_byte(e.startblock), &mut buf)?;
            if hdr != 0 && be32(&buf, 0)? != XFS_SYMLINK_MAGIC {
                return Err(bad("xfs: remote symlink block has a bad magic"));
            }
            out.extend_from_slice(buf.get(hdr..).unwrap_or(&[]));
        }
        if out.len() < size {
            return Err(bad("xfs: remote symlink target is longer than its extents"));
        }
        Ok(out)
    }

    /// Full status of a decoded inode.
    pub(super) fn stat_of(&self, ino: u64, ino_buf: &[u8], core: &DinodeCore) -> XfsStat {
        let special = matches!(core.mode & inode::S_IFMT, inode::S_IFCHR | inode::S_IFBLK);
        let rdev = (special && ino_buf.get(5) == Some(&0))
            .then(|| be32(ino_buf, core.literal_offset).ok())
            .flatten()
            .map(inode::decode_xfs_dev);
        XfsStat {
            ino,
            mode: core.mode,
            version: core.version,
            uid: core.uid,
            gid: core.gid,
            projid: core.projid,
            nlink: core.nlink,
            size: core.size,
            nblocks: core.nblocks,
            atime: core.atime,
            mtime: core.mtime,
            ctime: core.ctime,
            crtime: core.crtime,
            generation: core.generation,
            flags: core.flags,
            flags2: core.flags2,
            format: ino_buf.get(5).copied().unwrap_or(0),
            aformat: core.aformat,
            forkoff: core.forkoff,
            nextents: core.nextents,
            anextents: core.anextents,
            rdev,
            realtime: core.is_reg() && core.flags & XFS_DIFLAG_REALTIME != 0,
        }
    }

    /// Free-space and inode counters from the on-disk superblock.
    pub(super) fn stat_fs(&self, dev: &mut dyn BlockDevice) -> Result<crate::fs::StatFs> {
        let mut sec = [0u8; 512];
        dev.read_at(0, &mut sec)?;
        let imax_pct = u64::from(byte(&sec, 127)?);
        let icount = be64(&sec, 128)?;
        let ifree = be64(&sec, 136)?;
        let fdblocks = be64(&sec, 144)?.min(self.sb.dblocks);
        // An internal log is carved out of the data device.
        let log = if self.sb.logstart != 0 {
            u64::from(self.sb.logblocks)
        } else {
            0
        };
        let inopb = u64::from(self.sb.inopblock);
        // Inodes are allocated on demand: every free block could become
        // inodes, up to the `sb_imax_pct` share of the volume.
        let mut inodes = icount.saturating_add(fdblocks.saturating_mul(inopb));
        if imax_pct != 0 {
            let cap = (self.sb.dblocks / 100)
                .saturating_mul(imax_pct)
                .saturating_mul(inopb);
            inodes = inodes.min(cap.max(icount));
        }
        let used = icount.saturating_sub(ifree);
        Ok(crate::fs::StatFs {
            block_size: self.sb.blocksize,
            blocks: self.sb.dblocks.saturating_sub(log),
            blocks_free: fdblocks,
            blocks_avail: fdblocks,
            inodes,
            inodes_free: inodes.saturating_sub(used),
            name_max: 255,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBackend;
    use crate::fs::xfs::superblock;

    fn volume(version: u16) -> (Xfs, MemoryBackend) {
        let sb = superblock::synth_sb_for_tests(1024, 64, 64, 1, 512, 2, 128, version);
        let mut dev = MemoryBackend::new(64 * 1024);
        dev.write_at(0, &sb).unwrap();
        let xfs = Xfs::open(&mut dev).unwrap();
        (xfs, dev)
    }

    /// Hand-built inode holding a remote symlink in two extents.
    fn symlink_inode(version: u8, size: u64, extents: &[Extent]) -> (Vec<u8>, DinodeCore) {
        let mut ino = vec![0u8; 512];
        ino[0..2].copy_from_slice(&inode::XFS_DINODE_MAGIC.to_be_bytes());
        ino[2..4].copy_from_slice(&(inode::S_IFLNK | 0o777).to_be_bytes());
        ino[4] = version;
        ino[5] = 2;
        ino[56..64].copy_from_slice(&size.to_be_bytes());
        ino[76..80].copy_from_slice(&(extents.len() as u32).to_be_bytes());
        let lit = if version >= 3 { 176 } else { 100 };
        for (i, e) in extents.iter().enumerate() {
            ino[lit + i * 16..lit + i * 16 + 16].copy_from_slice(&e.encode().unwrap());
        }
        let core = DinodeCore::decode_with(&ino, false).unwrap();
        (ino, core)
    }

    fn ext(offset: u64, startblock: u64, blockcount: u32) -> Extent {
        Extent {
            offset,
            startblock,
            blockcount,
            unwritten: false,
        }
    }

    /// No tool lets us force a symlink target into two extents, so this
    /// layout is hand-built: on v5 the 56-byte header is per extent, and a
    /// two-block extent carries only one.
    #[test]
    fn v5_remote_symlink_header_is_per_extent() {
        let (xfs, mut dev) = volume(superblock::XFS_SB_VERSION_5);
        let target: Vec<u8> = (0..1020u32).map(|i| b'a' + (i % 26) as u8).collect();
        // Extent 1: one block at fsb 10 → 968 payload bytes.
        // Extent 2: two blocks at fsb 20 → the remaining 52.
        let mut blk = vec![0u8; 1024];
        blk[0..4].copy_from_slice(&XFS_SYMLINK_MAGIC.to_be_bytes());
        blk[56..].copy_from_slice(&target[..968]);
        dev.write_at(10 * 1024, &blk).unwrap();
        let mut blk = vec![0u8; 2048];
        blk[0..4].copy_from_slice(&XFS_SYMLINK_MAGIC.to_be_bytes());
        blk[56..56 + 52].copy_from_slice(&target[968..]);
        dev.write_at(20 * 1024, &blk).unwrap();
        let (ino, core) = symlink_inode(3, 1020, &[ext(0, 10, 1), ext(1, 20, 2)]);
        assert_eq!(xfs.symlink_raw(&mut dev, &ino, &core).unwrap(), target);

        // One two-block extent: a single header, payload runs across the
        // block boundary.
        let mut blk = vec![0u8; 2048];
        blk[0..4].copy_from_slice(&XFS_SYMLINK_MAGIC.to_be_bytes());
        blk[56..56 + 1020].copy_from_slice(&target);
        dev.write_at(30 * 1024, &blk).unwrap();
        let (ino, core) = symlink_inode(3, 1020, &[ext(0, 30, 2)]);
        assert_eq!(xfs.symlink_raw(&mut dev, &ino, &core).unwrap(), target);
    }

    #[test]
    fn remote_symlink_shorter_than_size_is_an_error() {
        let (xfs, mut dev) = volume(superblock::XFS_SB_VERSION_4);
        // v4 has no header: one 1024-byte block holds exactly 1024 bytes.
        let (ino, core) = symlink_inode(2, 1024, &[ext(0, 10, 1)]);
        assert_eq!(xfs.symlink_raw(&mut dev, &ino, &core).unwrap().len(), 1024);
        let (ino, core) = symlink_inode(2, 1024, &[]);
        assert!(xfs.symlink_raw(&mut dev, &ino, &core).is_err());
        let (ino, core) = symlink_inode(2, 5000, &[ext(0, 10, 8)]);
        assert!(xfs.symlink_raw(&mut dev, &ino, &core).is_err());
    }

    /// The wide counter layout is chosen per inode, and only on a volume
    /// with the feature.
    #[test]
    fn extent_counter_layout_follows_the_inode_flag() {
        let (narrow, _) = symlink_inode(3, 10, &[ext(0, 10, 1)]);
        let core = DinodeCore::decode_with(&narrow, true).unwrap();
        assert_eq!((core.nextents, core.anextents), (1, 0));
        let mut wide = narrow.clone();
        wide[120..128].copy_from_slice(&inode::XFS_DIFLAG2_NREXT64.to_be_bytes());
        wide[24..32].copy_from_slice(&5u64.to_be_bytes());
        wide[76..80].copy_from_slice(&3u32.to_be_bytes());
        let core = DinodeCore::decode_with(&wide, true).unwrap();
        assert_eq!((core.nextents, core.anextents), (5, 3));
        let core = DinodeCore::decode_with(&wide, false).unwrap();
        assert_eq!(core.nextents, 3);
    }

    #[test]
    fn dir_block_rejects_overrunning_records() {
        let mut out = Vec::new();
        // v4 data block, one entry whose padded length passes the end.
        let mut blk = vec![0u8; 32];
        blk[0..4].copy_from_slice(&dir::XFS_DIR2_DATA_MAGIC.to_be_bytes());
        blk[16..24].copy_from_slice(&77u64.to_be_bytes());
        blk[24] = 200;
        assert!(parse_dir_block(&blk, false, &mut out).is_err());
        // Free region of length 0 would never advance.
        blk[16..18].copy_from_slice(&0xffffu16.to_be_bytes());
        blk[18..20].copy_from_slice(&0u16.to_be_bytes());
        assert!(parse_dir_block(&blk, false, &mut out).is_err());
        // Block-form tail claiming more leaf entries than the block has.
        let mut blk = vec![0u8; 64];
        blk[0..4].copy_from_slice(&dir::XFS_DIR2_BLOCK_MAGIC.to_be_bytes());
        blk[56..60].copy_from_slice(&1000u32.to_be_bytes());
        assert!(parse_dir_block(&blk, false, &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn shortform_names_are_raw_bytes() {
        // count=1, i8count=0, parent=128; entry: namelen 2, tag, name
        // ff fe, ftype 1, ino 300.
        let lit = [1u8, 0, 0, 0, 0, 128, 2, 0, 0x60, 0xff, 0xfe, 1, 0, 0, 1, 44];
        let (parent, e) = parse_shortform(&lit, true).unwrap();
        assert_eq!(parent, 128);
        assert_eq!(e[0].name, [0xff, 0xfe]);
        assert_eq!((e[0].ino, e[0].ftype), (300, 1));
        // Without ftype the same bytes run short.
        assert!(parse_shortform(&lit[..15], true).is_err());
    }
}
