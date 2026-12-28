//! F2FS regular-file streaming reader.
//!
//! Walks the inode's own address slots → direct node → indirect node →
//! double / triple indirect pointer chains to map a logical block index
//! to a physical block, then pulls 4 KiB at a time from the device.
//! Honours inline data, compressed clusters ([`super::compress`]) and
//! fscrypt content encryption ([`crate::fs::fscrypt`]).
//!
//! How many addresses the inode and each direct node contribute depends
//! on the inode's layout (`ADDRS_PER_INODE(inode)` /
//! `ADDRS_PER_BLOCK(inode)`, see [`super::inode`]).
//!
//! Reference: kernel docs §"Index Structure" + FAST '15 Figure 2, kernel
//! `get_node_path()`.
//!
//! Streaming invariant: a plain file keeps one 4 KiB block plus the node
//! blocks of the current mapping resident; a compressed file
//! additionally keeps one decoded cluster (at most 1 MiB).

use std::io::{Read, Seek, SeekFrom};

use super::compress;
use super::constants::{
    COMPRESS_ADDR, COMPRESS_CHKSUM, F2FS_BLKSIZE, NID_DIRECT_1, NID_DIRECT_2, NID_INDIRECT_1,
    NID_INDIRECT_2, NID_TRIPLE_INDIRECT, NIDS_PER_BLOCK, NULL_ADDR, is_valid_data_addr,
};
use super::device::Span;
use super::inode::{F2fsInode, decode_direct_node, decode_indirect_node};
use super::nat::lookup_node;
use crate::Result;
use crate::block::BlockDevice;
use crate::fs::fscrypt::FileKey;

use super::checkpoint::Checkpoint;
use super::superblock::Superblock;

/// Resolve the physical block address for the `idx`-th 4 KiB block of a
/// file. Returns `NULL_ADDR` for an unallocated hole (caller fills zero),
/// one of the other special addresses (`NEW_ADDR`, `COMPRESS_ADDR`), or
/// the on-disk block number.
pub fn logical_to_physical(
    dev: &mut dyn BlockDevice,
    sb: &Superblock,
    cp: &Checkpoint,
    inode: &F2fsInode,
    idx: u64,
) -> Result<u32> {
    map_block(dev, sb, cp, inode, idx, &mut NodeCache::default())
}

/// The node blocks a mapping last went through, decoded, so that mapping
/// neighbouring logical blocks costs no further NAT or node reads: one
/// direct node covers 1018 consecutive blocks.
#[derive(Debug, Default)]
pub(crate) struct NodeCache {
    /// Last direct node: `(nid, data-block pointers)`.
    direct: Option<(u32, Vec<u32>)>,
    /// Last indirect node one level above a direct node: `(nid, nids)`.
    indirect: Option<(u32, Vec<u32>)>,
    /// Last top-level node of the triple-indirect tree: `(nid, nids)`.
    top: Option<(u32, Vec<u32>)>,
}

/// Entry `index` of node `nid`, decoding the node through `slot`.
fn cached_entry(
    dev: &mut dyn BlockDevice,
    sb: &Superblock,
    cp: &Checkpoint,
    nid: u32,
    slot: &mut Option<(u32, Vec<u32>)>,
    decode: fn(&[u8]) -> Result<Vec<u32>>,
    index: usize,
) -> Result<u32> {
    let entries = match slot {
        Some((n, entries)) if *n == nid => entries,
        _ => {
            let blk = lookup_node(dev, sb, cp, nid)?.block;
            let mut buf = vec![0u8; F2FS_BLKSIZE];
            dev.read_at(blk as u64 * sb.block_size() as u64, &mut buf)?;
            &slot.insert((nid, decode(&buf)?)).1
        }
    };
    entries
        .get(index)
        .copied()
        .ok_or_else(|| crate::Error::InvalidImage(format!("f2fs: node {nid} has no entry {index}")))
}

/// [`logical_to_physical`] through a [`NodeCache`].
pub(crate) fn map_block(
    dev: &mut dyn BlockDevice,
    sb: &Superblock,
    cp: &Checkpoint,
    inode: &F2fsInode,
    idx: u64,
    cache: &mut NodeCache,
) -> Result<u32> {
    // Region 1: direct in-inode pointers.
    let in_inode = inode.addrs_per_inode() as u64;
    if idx < in_inode {
        return Ok(inode.data_addr(idx as usize));
    }
    let mut rel = idx - in_inode;
    let per_block = inode.addrs_per_block() as u64;
    let nids = NIDS_PER_BLOCK as u64;

    // Region 2: two direct node blocks.
    for nid_idx in [NID_DIRECT_1, NID_DIRECT_2] {
        if rel < per_block {
            return via_direct(dev, sb, cp, inode.i_nid[nid_idx], rel as usize, cache);
        }
        rel -= per_block;
    }

    // Region 3: two indirect node blocks (each 1018 direct nodes).
    let indirect_span = nids * per_block;
    for nid_idx in [NID_INDIRECT_1, NID_INDIRECT_2] {
        if rel < indirect_span {
            let outer = (rel / per_block) as usize;
            let inner = (rel % per_block) as usize;
            return via_indirect(dev, sb, cp, inode.i_nid[nid_idx], outer, inner, cache);
        }
        rel -= indirect_span;
    }

    // Region 4: one triple-indirect node block.
    if rel < nids * indirect_span {
        let outer = (rel / indirect_span) as usize;
        let mid = ((rel / per_block) % nids) as usize;
        let inner = (rel % per_block) as usize;
        // Top indirect block → 1018 nids of indirect blocks.
        let top_nid = inode.i_nid[NID_TRIPLE_INDIRECT];
        if top_nid == 0 {
            return Ok(NULL_ADDR);
        }
        let mid_nid = cached_entry(
            dev,
            sb,
            cp,
            top_nid,
            &mut cache.top,
            decode_indirect_node,
            outer,
        )?;
        return via_indirect(dev, sb, cp, mid_nid, mid, inner, cache);
    }

    Err(crate::Error::InvalidImage(format!(
        "f2fs: logical block {idx} exceeds maximum file size"
    )))
}

fn via_direct(
    dev: &mut dyn BlockDevice,
    sb: &Superblock,
    cp: &Checkpoint,
    nid: u32,
    inner: usize,
    cache: &mut NodeCache,
) -> Result<u32> {
    if nid == 0 {
        return Ok(NULL_ADDR);
    }
    cached_entry(
        dev,
        sb,
        cp,
        nid,
        &mut cache.direct,
        decode_direct_node,
        inner,
    )
}

fn via_indirect(
    dev: &mut dyn BlockDevice,
    sb: &Superblock,
    cp: &Checkpoint,
    nid: u32,
    outer: usize,
    inner: usize,
    cache: &mut NodeCache,
) -> Result<u32> {
    if nid == 0 {
        return Ok(NULL_ADDR);
    }
    let direct = cached_entry(
        dev,
        sb,
        cp,
        nid,
        &mut cache.indirect,
        decode_indirect_node,
        outer,
    )?;
    via_direct(dev, sb, cp, direct, inner, cache)
}

/// Decrypt one filesystem block of file contents in place. `lblk` is
/// its logical block number; a policy with a smaller data unit splits
/// the block into units numbered from `lblk << (12 - log2_unit)`.
pub(crate) fn decrypt_data_block(key: &FileKey, lblk: u64, buf: &mut [u8]) -> Result<()> {
    let bits = match key.log2_data_unit_size() {
        0 => 12,
        b @ 9..=12 => b as u32,
        b => {
            return Err(crate::Error::InvalidImage(format!(
                "f2fs: fscrypt data unit size 2^{b} does not fit a 4 KiB block"
            )));
        }
    };
    let first = lblk.checked_shl(12 - bits).unwrap_or(0);
    for (i, unit) in buf.chunks_mut(1usize << bits).enumerate() {
        key.decrypt_block(first.wrapping_add(i as u64), unit)?;
    }
    Ok(())
}

/// Streaming `Read`er over a regular file's body. Pulls one 4 KiB block
/// at a time (one cluster at a time for compressed files).
pub struct FileReader<'a> {
    pub(crate) dev: Span<'a>,
    pub(crate) sb: Superblock,
    pub(crate) cp: Checkpoint,
    pub(crate) inode: F2fsInode,
    pub(crate) inode_block: Vec<u8>,
    pub(crate) pos: u64,
    pub(crate) block_buf: Vec<u8>,
    pub(crate) cached_block: u64,
    /// Node blocks the last mapping went through.
    pub(crate) nodes: NodeCache,
    /// Content key of an encrypted file.
    key: Option<FileKey>,
    /// Last decoded compressed cluster: `(cluster index, bytes)`.
    cluster: Option<(u64, Vec<u8>)>,
}

impl<'a> FileReader<'a> {
    pub(crate) fn new(
        dev: Span<'a>,
        sb: Superblock,
        cp: Checkpoint,
        inode_block: Vec<u8>,
        inode: F2fsInode,
        key: Option<FileKey>,
    ) -> Self {
        Self {
            dev,
            sb,
            cp,
            inode,
            inode_block,
            pos: 0,
            block_buf: vec![0u8; F2FS_BLKSIZE],
            cached_block: u64::MAX,
            nodes: NodeCache::default(),
            key,
            cluster: None,
        }
    }

    /// Read physical block `phys` (the block stored for logical block
    /// `lblk`) into `out`, decrypting it when the file is encrypted.
    fn read_phys(&mut self, phys: u32, lblk: u64, out: &mut [u8]) -> Result<()> {
        self.dev
            .read_at(phys as u64 * self.sb.block_size() as u64, out)?;
        if let Some(key) = &self.key {
            decrypt_data_block(key, lblk, out)?;
        }
        Ok(())
    }

    /// Decode the compressed cluster starting at logical block `start`
    /// (whose first slot holds `COMPRESS_ADDR`).
    fn load_cluster(&mut self, start: u64, cluster_blocks: u64) -> Result<Vec<u8>> {
        let mut raw = Vec::new();
        for i in 1..cluster_blocks {
            let lblk = start + i;
            let phys = self.map(lblk)?;
            if !is_valid_data_addr(phys) {
                break;
            }
            let at = raw.len();
            raw.resize(at + F2FS_BLKSIZE, 0);
            // The compressed blocks are encrypted as the logical blocks
            // whose slots they occupy.
            self.read_phys(phys, lblk, &mut raw[at..])?;
        }
        if raw.is_empty() {
            return Err(crate::Error::InvalidImage(format!(
                "f2fs: compressed cluster at block {start} has no data blocks"
            )));
        }
        compress::decompress_cluster(
            self.inode.compress_algorithm,
            self.inode.compress_flag & COMPRESS_CHKSUM != 0,
            &raw,
            cluster_blocks as usize * F2FS_BLKSIZE,
        )
    }

    fn fill_logical_block(&mut self, idx: u64) -> Result<()> {
        if self.cached_block == idx {
            return Ok(());
        }
        // Invalidate first: a failure below must not leave a stale
        // block looking current.
        self.cached_block = u64::MAX;
        if self.inode.is_inline_data() {
            // The whole file lives in the inode's literal area, which
            // is shorter than a block.
            self.block_buf.fill(0);
            if idx == 0 {
                let payload = self.inode.inline_payload(&self.inode_block);
                let n = payload.len().min(F2FS_BLKSIZE);
                self.block_buf[..n].copy_from_slice(&payload[..n]);
            }
            self.cached_block = idx;
            return Ok(());
        }
        if let Some(cs) = self.inode.cluster_size() {
            let cs = cs as u64;
            let cluster = idx / cs;
            let start = cluster * cs;
            let cached = self.cluster.as_ref().is_some_and(|(c, _)| *c == cluster);
            if !cached && self.map(start)? == COMPRESS_ADDR {
                let data = self.load_cluster(start, cs)?;
                self.cluster = Some((cluster, data));
            }
            if let Some((c, data)) = &self.cluster
                && *c == cluster
            {
                let off = (idx - start) as usize * F2FS_BLKSIZE;
                let src = data.get(off..off + F2FS_BLKSIZE).ok_or_else(|| {
                    crate::Error::InvalidImage("f2fs: decoded cluster is short".into())
                })?;
                self.block_buf.copy_from_slice(src);
                self.cached_block = idx;
                return Ok(());
            }
        }
        let phys = self.map(idx)?;
        if phys == COMPRESS_ADDR {
            return Err(crate::Error::InvalidImage(format!(
                "f2fs: block {idx} holds a compressed-cluster marker outside a cluster head"
            )));
        }
        if is_valid_data_addr(phys) {
            let mut buf = std::mem::take(&mut self.block_buf);
            let r = self.read_phys(phys, idx, &mut buf);
            self.block_buf = buf;
            r?;
        } else {
            self.block_buf.fill(0);
        }
        self.cached_block = idx;
        Ok(())
    }

    /// Physical block of logical block `idx`.
    fn map(&mut self, idx: u64) -> Result<u32> {
        map_block(
            &mut self.dev,
            &self.sb,
            &self.cp,
            &self.inode,
            idx,
            &mut self.nodes,
        )
    }

    /// Serve a block-aligned read of whole blocks straight into `out`,
    /// one device read per physically contiguous run. Returns 0 when the
    /// read doesn't qualify (inline data, compressed or encrypted file,
    /// a hole, a partial last block), leaving it to the block-at-a-time
    /// path.
    fn read_run(&mut self, out: &mut [u8]) -> Result<usize> {
        let bs = F2FS_BLKSIZE as u64;
        if self.inode.is_inline_data()
            || self.key.is_some()
            || self.inode.cluster_size().is_some()
            || !self.pos.is_multiple_of(bs)
        {
            return Ok(0);
        }
        let whole = (self.inode.size - self.pos) / bs;
        let want = (out.len() as u64 / bs).min(whole);
        if want < 2 {
            return Ok(0);
        }
        let idx = self.pos / bs;
        let first = self.map(idx)?;
        if !is_valid_data_addr(first) {
            return Ok(0);
        }
        let mut run = 1u64;
        while run < want {
            let next = self.map(idx + run)?;
            if next != first.wrapping_add(run as u32) || !is_valid_data_addr(next) {
                break;
            }
            run += 1;
        }
        let n = (run * bs) as usize;
        self.dev
            .read_at(first as u64 * self.sb.block_size() as u64, &mut out[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<'a> Read for FileReader<'a> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let total = self.inode.size;
        if self.pos >= total || out.is_empty() {
            return Ok(0);
        }
        let n = self.read_run(out).map_err(std::io::Error::other)?;
        if n > 0 {
            return Ok(n);
        }
        let bs = F2FS_BLKSIZE as u64;
        let idx = self.pos / bs;
        let off = (self.pos % bs) as usize;
        self.fill_logical_block(idx)
            .map_err(std::io::Error::other)?;
        let remaining_in_block = F2FS_BLKSIZE - off;
        let remaining_in_file = (total - self.pos).min(usize::MAX as u64) as usize;
        let n = out.len().min(remaining_in_block).min(remaining_in_file);
        out[..n].copy_from_slice(&self.block_buf[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<'a> Seek for FileReader<'a> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let total = self.inode.size as i128;
        let new = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => total + d as i128,
        };
        self.pos = u64::try_from(new).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "f2fs: seek out of range")
        })?;
        Ok(self.pos)
    }
}

impl<'a> FileReader<'a> {
    /// Logical file length in bytes (for [`crate::fs::FileReadHandle`]).
    pub fn file_len(&self) -> u64 {
        self.inode.size
    }
}

impl<'a> crate::fs::FileReadHandle for FileReader<'a> {
    fn len(&self) -> u64 {
        self.inode.size
    }
}
