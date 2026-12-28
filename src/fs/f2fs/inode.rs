//! F2FS inode / dnode block parsing.
//!
//! Every node block (inode, direct node, indirect node) is 4 KiB and
//! ends with a 24-byte `node_footer`. An *inode* block is laid out as
//!
//! ```text
//! 0x000  fixed fields, i_name, i_dir_level, i_ext        (360 bytes)
//! 0x168  i_addr[923]   u32 slots, carved up as:
//!          [ extra attributes : i_extra_isize / 4 slots ]   F2FS_EXTRA_ATTR
//!          [ data block addresses, or inline data/dentries  ]
//!          [ inline xattrs : inline_xattr_addrs slots       ]   at the tail
//! 0xFD4  i_nid[5]      direct ×2, indirect ×2, double indirect
//! 0xFE8  node_footer
//! ```
//!
//! so how many block addresses the inode itself holds, and where inline
//! data starts, depends on the inode's `i_inline` flags, its
//! `i_extra_isize`, and the superblock's `flexible_inline_xattr` feature
//! (kernel `do_read_inode`, `addrs_per_page`, `inline_data_addr`).
//! Inline data / dentries start one slot past the first address
//! (`DEF_INLINE_RESERVED_SIZE`).
//!
//! Reference: `include/linux/f2fs_fs.h` (`struct f2fs_inode`), FAST '15
//! paper §2.2, kernel docs §"Index Structure".

use super::constants::{
    ADDRS_PER_BLOCK, ADDRS_PER_INODE, DEFAULT_INLINE_XATTR_ADDRS, F2FS_BLKSIZE, F2FS_COMPR_FL,
    F2FS_EXTRA_ATTR, F2FS_INLINE_DATA, F2FS_INLINE_DENTRY, F2FS_INLINE_XATTR, F2FS_SLOT_LEN,
    FADVISE_ENCRYPT_BIT, NIDS_PER_INODE, S_IFMT, S_IFREG, SIZE_OF_DIR_ENTRY,
};

#[cfg(test)]
use super::constants::F2FS_BLK_CSUM_OFFSET;

/// The inode-block metadata we care about for read.
#[derive(Debug, Clone)]
pub struct F2fsInode {
    pub mode: u16,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub blocks: u64,
    pub generation: u32,
    pub flags: u32,
    pub inline_flags: u8,
    /// The raw 923 `u32` slots at 0x168. Data block addresses are only
    /// the part [`Self::data_addr`] indexes; the rest is extra
    /// attributes, inline payload or inline xattrs.
    pub i_addr: [u32; ADDRS_PER_INODE],
    /// 5 node IDs: indices 0 and 1 are direct, 2 and 3 are indirect, 4 is triple-indirect.
    pub i_nid: [u32; NIDS_PER_INODE],
    /// `i_advise` (encryption, verity and hot/cold hint bits).
    pub advise: u8,
    pub atime_nsec: u32,
    pub ctime_nsec: u32,
    pub mtime_nsec: u32,
    /// Hash-table depth of a directory.
    pub current_depth: u32,
    /// Node holding the xattrs that do not fit inline; 0 for none.
    pub xattr_nid: u32,
    /// Parent inode number.
    pub pino: u32,
    pub dir_level: u8,
    /// Bytes of extra attributes at the head of `i_addr`; 0 without
    /// `F2FS_EXTRA_ATTR`.
    pub extra_isize: u16,
    /// `u32` slots reserved at the tail of `i_addr` for inline xattrs.
    pub inline_xattr_addrs: u16,
    pub projid: u32,
    /// Creation time, seconds; 0 when the inode does not record it.
    pub crtime: u64,
    /// Blocks the compressed clusters of this file saved.
    pub compr_blocks: u64,
    pub compress_algorithm: u8,
    pub log_cluster_size: u8,
    /// Bit 0: per-cluster checksums; bits 8..: compression level.
    pub compress_flag: u16,
}

impl Default for F2fsInode {
    fn default() -> Self {
        Self {
            mode: 0,
            size: 0,
            uid: 0,
            gid: 0,
            links: 0,
            atime: 0,
            ctime: 0,
            mtime: 0,
            blocks: 0,
            generation: 0,
            flags: 0,
            inline_flags: 0,
            i_addr: [0; ADDRS_PER_INODE],
            i_nid: [0; NIDS_PER_INODE],
            advise: 0,
            atime_nsec: 0,
            ctime_nsec: 0,
            mtime_nsec: 0,
            current_depth: 0,
            xattr_nid: 0,
            pino: 0,
            dir_level: 0,
            extra_isize: 0,
            inline_xattr_addrs: 0,
            projid: 0,
            crtime: 0,
            compr_blocks: 0,
            compress_algorithm: 0,
            log_cluster_size: 0,
            compress_flag: 0,
        }
    }
}

/// Geometry of an inline-dentry area (`make_dentry_ptr_inline`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineDentryLayout {
    /// Dentry slots.
    pub nr: usize,
    /// Offset of the dentry array within the inline payload.
    pub dentries_off: usize,
    /// Offset of the filename slots within the inline payload.
    pub names_off: usize,
}

impl F2fsInode {
    #[inline]
    pub fn is_inline_data(&self) -> bool {
        self.inline_flags & F2FS_INLINE_DATA != 0
    }

    #[inline]
    pub fn is_inline_dentry(&self) -> bool {
        self.inline_flags & F2FS_INLINE_DENTRY != 0
    }

    #[inline]
    pub fn has_inline_xattr(&self) -> bool {
        self.inline_flags & F2FS_INLINE_XATTR != 0
    }

    /// Whether names / contents / the symlink target are encrypted.
    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.advise & FADVISE_ENCRYPT_BIT != 0
    }

    /// Index in `i_addr` of the first slot past the extra attributes.
    #[inline]
    fn addr_base(&self) -> usize {
        self.extra_isize as usize / 4
    }

    /// Blocks per compression cluster when this is a compressed regular
    /// file (`F2FS_COMPR_FL` on an inode whose extra attributes carry
    /// the compression fields), else `None`.
    pub fn cluster_size(&self) -> Option<u32> {
        (self.mode & S_IFMT == S_IFREG
            && self.flags & F2FS_COMPR_FL != 0
            && self.extra_isize as usize >= EXTRA_COMPRESS_END)
            .then(|| 1u32 << (self.log_cluster_size & 0x1F))
    }

    /// Data block addresses held in the inode itself
    /// (`ADDRS_PER_INODE(inode)`): what is left of `i_addr` after the
    /// extra attributes and the inline xattr area, rounded down to whole
    /// clusters for a compressed file.
    pub fn addrs_per_inode(&self) -> usize {
        let n = ADDRS_PER_INODE
            .saturating_sub(self.addr_base())
            .saturating_sub(self.inline_xattr_addrs as usize);
        match self.cluster_size() {
            Some(cs) => n - n % cs as usize,
            None => n,
        }
    }

    /// Data block addresses used in each direct node block
    /// (`ADDRS_PER_BLOCK(inode)`).
    pub fn addrs_per_block(&self) -> usize {
        match self.cluster_size() {
            Some(cs) => ADDRS_PER_BLOCK - ADDRS_PER_BLOCK % cs as usize,
            None => ADDRS_PER_BLOCK,
        }
    }

    /// The `idx`-th in-inode data block address; 0 past the array.
    #[inline]
    pub fn data_addr(&self, idx: usize) -> u32 {
        self.addr_base()
            .checked_add(idx)
            .and_then(|i| self.i_addr.get(i))
            .copied()
            .unwrap_or(0)
    }

    /// Capacity of the inline data / dentry area in bytes
    /// (`MAX_INLINE_DATA`).
    pub fn max_inline_data(&self) -> usize {
        4 * ADDRS_PER_INODE
            .saturating_sub(self.addr_base())
            .saturating_sub(self.inline_xattr_addrs as usize)
            .saturating_sub(1)
    }

    /// Raw bytes view of the inline-data / inline-dentry payload region
    /// inside the inode block. The literal data starts at
    /// `i_addr[extra + DEF_INLINE_RESERVED_SIZE]`, NOT at the first
    /// address slot — `inline_data_addr` skips one `__le32`. Empty when
    /// `block` is too short to hold it.
    pub fn inline_payload<'a>(&self, block: &'a [u8]) -> &'a [u8] {
        let off = I_ADDR_OFFSET + self.addr_base() * 4 + 4;
        block
            .get(off..off + self.max_inline_data())
            .unwrap_or_default()
    }

    /// The inline xattr area at the tail of `i_addr`; empty when the
    /// inode has no `F2FS_INLINE_XATTR`.
    pub fn inline_xattr_region<'a>(&self, block: &'a [u8]) -> &'a [u8] {
        if !self.has_inline_xattr() {
            return &[];
        }
        let slots = (self.inline_xattr_addrs as usize).min(ADDRS_PER_INODE);
        let off = I_ADDR_OFFSET + (ADDRS_PER_INODE - slots) * 4;
        block.get(off..off + slots * 4).unwrap_or_default()
    }

    /// Slot geometry of this inode's inline dentry area: as many slots
    /// as fit a bitmap bit, an 11-byte dentry and an 8-byte name slot
    /// each, the remainder being reserved bytes after the bitmap.
    pub fn inline_dentry_layout(&self) -> InlineDentryLayout {
        let max = self.max_inline_data();
        let nr = max * 8 / ((SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) * 8 + 1);
        let bitmap = nr.div_ceil(8);
        let reserved = max - (nr * (SIZE_OF_DIR_ENTRY + F2FS_SLOT_LEN) + bitmap);
        InlineDentryLayout {
            nr,
            dentries_off: bitmap + reserved,
            names_off: bitmap + reserved + nr * SIZE_OF_DIR_ENTRY,
        }
    }
}

/// Offset of `i_addr[0]` inside an inode block, matching the kernel's
/// `struct f2fs_inode` packed layout: 92 bytes of fixed fields (mode,
/// uid, timestamps, etc.) + 255 bytes `i_name` + 1 byte `i_dir_level`
/// + 12 bytes `f2fs_extent` = 360 = 0x168.
pub(crate) const I_ADDR_OFFSET: usize = 0x168;

/// End offsets, within the extra-attribute area, of the optional fields
/// (`F2FS_FITS_IN_INODE`).
const EXTRA_PROJID_END: usize = 8;
const EXTRA_CRTIME_END: usize = 20;
const EXTRA_COMPRESS_END: usize = 36;

/// Decode a 4 KiB inode block of a volume without the
/// `flexible_inline_xattr` feature.
pub fn decode_inode_block(buf: &[u8]) -> crate::Result<F2fsInode> {
    decode_inode_block_with(buf, false)
}

/// Decode a 4 KiB inode block. `flexible_inline_xattr` is the
/// superblock feature of that name: with it the inline xattr area's
/// size is the inode's own `i_inline_xattr_size`, without it the fixed
/// 50 slots.
pub fn decode_inode_block_with(
    buf: &[u8],
    flexible_inline_xattr: bool,
) -> crate::Result<F2fsInode> {
    if buf.len() < F2FS_BLKSIZE {
        return Err(crate::Error::InvalidImage(
            "f2fs: short read on inode block".into(),
        ));
    }
    let r16 = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]);
    let r32 = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    let r64 = |o: usize| (r32(o) as u64) | ((r32(o + 4) as u64) << 32);

    // Inode-block prefix layout (`struct f2fs_inode`):
    //   0x00 u16 i_mode
    //   0x02 u8  i_advise
    //   0x03 u8  i_inline
    //   0x04 u32 i_uid
    //   0x08 u32 i_gid
    //   0x0C u32 i_links
    //   0x10 u64 i_size
    //   0x18 u64 i_blocks
    //   0x20 u64 i_atime
    //   0x28 u64 i_ctime
    //   0x30 u64 i_mtime
    //   0x38 u32 i_atime_nsec
    //   0x3C u32 i_ctime_nsec
    //   0x40 u32 i_mtime_nsec
    //   0x44 u32 i_generation
    //   0x48 u32 i_current_depth
    //   0x4C u32 i_xattr_nid
    //   0x50 u32 i_flags
    //   0x54 u32 i_pino
    //   0x58 u32 i_namelen
    //   0x5C u8  i_name[255]
    //   0x15B u8 i_dir_level
    //   0x15C    i_ext (12 bytes)
    //   0x168 u32 i_addr[923], opening with the extra attributes:
    //         +0  u16 i_extra_isize      +2  u16 i_inline_xattr_size
    //         +4  u32 i_projid           +8  u32 i_inode_checksum
    //         +12 u64 i_crtime           +20 u32 i_crtime_nsec
    //         +24 u64 i_compr_blocks     +32 u8  i_compress_algorithm
    //         +33 u8  i_log_cluster_size +34 u16 i_compress_flag
    //   0xFD4 u32 i_nid[5]
    let inline_flags = buf[0x03];
    let has_extra = inline_flags & F2FS_EXTRA_ATTR != 0;
    let extra_isize = if has_extra { r16(I_ADDR_OFFSET) } else { 0 };
    let inline_xattr_addrs = if has_extra && flexible_inline_xattr {
        r16(I_ADDR_OFFSET + 2)
    } else if inline_flags & (F2FS_INLINE_XATTR | F2FS_INLINE_DENTRY) != 0 {
        DEFAULT_INLINE_XATTR_ADDRS
    } else {
        0
    };
    // The extra attributes, at least one address / inline slot, and the
    // inline xattrs must all fit `i_addr`.
    if !extra_isize.is_multiple_of(4)
        || extra_isize as usize / 4 + inline_xattr_addrs as usize + 1 >= ADDRS_PER_INODE
    {
        return Err(crate::Error::InvalidImage(format!(
            "f2fs: inode layout does not fit (i_extra_isize {extra_isize}, \
             {inline_xattr_addrs} inline xattr slots)"
        )));
    }
    let extra = |end: usize| extra_isize as usize >= end;

    let mut i_addr = [0u32; ADDRS_PER_INODE];
    for (i, slot) in i_addr.iter_mut().enumerate() {
        *slot = r32(I_ADDR_OFFSET + i * 4);
    }
    let nid_off = I_ADDR_OFFSET + ADDRS_PER_INODE * 4;
    let mut i_nid = [0u32; NIDS_PER_INODE];
    for (i, slot) in i_nid.iter_mut().enumerate() {
        *slot = r32(nid_off + i * 4);
    }

    let x = I_ADDR_OFFSET;
    let has_compress = extra(EXTRA_COMPRESS_END);
    let inode = F2fsInode {
        mode: r16(0x00),
        advise: buf[0x02],
        inline_flags,
        uid: r32(0x04),
        gid: r32(0x08),
        links: r32(0x0C),
        size: r64(0x10),
        blocks: r64(0x18),
        atime: r64(0x20) as u32,
        ctime: r64(0x28) as u32,
        mtime: r64(0x30) as u32,
        atime_nsec: r32(0x38),
        ctime_nsec: r32(0x3C),
        mtime_nsec: r32(0x40),
        generation: r32(0x44),
        current_depth: r32(0x48),
        xattr_nid: r32(0x4C),
        flags: r32(0x50),
        pino: r32(0x54),
        dir_level: buf[0x15B],
        extra_isize,
        inline_xattr_addrs,
        projid: if extra(EXTRA_PROJID_END) {
            r32(x + 4)
        } else {
            0
        },
        crtime: if extra(EXTRA_CRTIME_END) {
            r64(x + 12)
        } else {
            0
        },
        compr_blocks: if has_compress { r64(x + 24) } else { 0 },
        compress_algorithm: if has_compress { buf[x + 32] } else { 0 },
        log_cluster_size: if has_compress { buf[x + 33] } else { 0 },
        compress_flag: if has_compress { r16(x + 34) } else { 0 },
        i_addr,
        i_nid,
    };
    if let Some(cs) = inode.cluster_size()
        && !(MIN_COMPRESS_LOG_SIZE..=MAX_COMPRESS_LOG_SIZE).contains(&cs.trailing_zeros())
    {
        return Err(crate::Error::InvalidImage(format!(
            "f2fs: compressed inode has log_cluster_size {}",
            inode.log_cluster_size
        )));
    }
    Ok(inode)
}

/// Bounds of `i_log_cluster_size` (`MIN_COMPRESS_LOG_SIZE` /
/// `MAX_COMPRESS_LOG_SIZE`).
pub const MIN_COMPRESS_LOG_SIZE: u32 = 2;
pub const MAX_COMPRESS_LOG_SIZE: u32 = 8;

/// Decode a direct node block — 1018 u32 data-block pointers, then a
/// trailing footer we ignore.
pub fn decode_direct_node(buf: &[u8]) -> crate::Result<Vec<u32>> {
    if buf.len() < F2FS_BLKSIZE {
        return Err(crate::Error::InvalidImage(
            "f2fs: short read on direct node block".into(),
        ));
    }
    let mut out = Vec::with_capacity(super::constants::ADDRS_PER_BLOCK);
    for i in 0..super::constants::ADDRS_PER_BLOCK {
        let o = i * 4;
        out.push(u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()));
    }
    Ok(out)
}

/// Decode an indirect node block — 1018 u32 node IDs.
pub fn decode_indirect_node(buf: &[u8]) -> crate::Result<Vec<u32>> {
    if buf.len() < F2FS_BLKSIZE {
        return Err(crate::Error::InvalidImage(
            "f2fs: short read on indirect node block".into(),
        ));
    }
    let mut out = Vec::with_capacity(super::constants::NIDS_PER_BLOCK);
    for i in 0..super::constants::NIDS_PER_BLOCK {
        let o = i * 4;
        out.push(u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()));
    }
    Ok(out)
}

/// Test helper: produce a 4 KiB inode block given a populated [`F2fsInode`].
/// Used by the integrated tests to round-trip a synthetic image through
/// [`decode_inode_block`].
#[cfg(test)]
pub(crate) fn encode_inode_block(ino: &F2fsInode) -> Vec<u8> {
    let mut buf = vec![0u8; F2FS_BLKSIZE];
    buf[0x00..0x02].copy_from_slice(&ino.mode.to_le_bytes());
    buf[0x03] = ino.inline_flags;
    buf[0x04..0x08].copy_from_slice(&ino.uid.to_le_bytes());
    buf[0x08..0x0C].copy_from_slice(&ino.gid.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&ino.links.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&ino.size.to_le_bytes());
    buf[0x18..0x20].copy_from_slice(&ino.blocks.to_le_bytes());
    buf[0x20..0x28].copy_from_slice(&(ino.atime as u64).to_le_bytes());
    buf[0x28..0x30].copy_from_slice(&(ino.ctime as u64).to_le_bytes());
    buf[0x30..0x38].copy_from_slice(&(ino.mtime as u64).to_le_bytes());
    buf[0x44..0x48].copy_from_slice(&ino.generation.to_le_bytes());
    buf[0x50..0x54].copy_from_slice(&ino.flags.to_le_bytes());
    for (i, a) in ino.i_addr.iter().enumerate() {
        let o = I_ADDR_OFFSET + i * 4;
        buf[o..o + 4].copy_from_slice(&a.to_le_bytes());
    }
    let nid_off = I_ADDR_OFFSET + ADDRS_PER_INODE * 4;
    for (i, a) in ino.i_nid.iter().enumerate() {
        let o = nid_off + i * 4;
        buf[o..o + 4].copy_from_slice(&a.to_le_bytes());
    }
    // CRC32 footer.
    let crc = super::constants::f2fs_crc32(&buf[..F2FS_BLK_CSUM_OFFSET]);
    buf[F2FS_BLK_CSUM_OFFSET..F2FS_BLK_CSUM_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    buf
}

/// Test helper: build a direct-node block from a slice of u32 pointers.
#[cfg(test)]
pub(crate) fn encode_direct_node(ptrs: &[u32]) -> Vec<u8> {
    let mut buf = vec![0u8; F2FS_BLKSIZE];
    for (i, p) in ptrs.iter().enumerate() {
        if i >= super::constants::ADDRS_PER_BLOCK {
            break;
        }
        let o = i * 4;
        buf[o..o + 4].copy_from_slice(&p.to_le_bytes());
    }
    buf
}

/// Test helper: build an indirect-node block from a slice of nids.
#[cfg(test)]
pub(crate) fn encode_indirect_node(nids: &[u32]) -> Vec<u8> {
    let mut buf = vec![0u8; F2FS_BLKSIZE];
    for (i, p) in nids.iter().enumerate() {
        if i >= super::constants::NIDS_PER_BLOCK {
            break;
        }
        let o = i * 4;
        buf[o..o + 4].copy_from_slice(&p.to_le_bytes());
    }
    buf
}
