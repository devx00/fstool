//! dm-verity data the updater computes instead of downloading: the hash
//! tree (`hash_tree_*` manifest fields, AOSP `libverity_tree`) and the
//! Reed-Solomon forward error correction data (`fec_*` fields, AOSP
//! `libfec` as driven by update_engine's `verity_writer_android.cc`).
//!
//! Hash tree: every data block is hashed as `H(salt || block)`; the digests
//! (padded to a power of two) fill the lowest level, which is zero-padded to
//! a block and hashed the same way, until one block remains. Levels are
//! stored top first.
//!
//! FEC: RS(255, 255 - roots) over GF(2^8) (polynomial 0x11d, first root
//! alpha^0). Codeword `k` of round `i` takes byte `k` of blocks
//! `i + j * rounds` for `j` in `0..255 - roots`; its parity bytes are stored
//! at `(i * block_size + k) * roots`.

use super::{FileReader, Part, invalid, unsupported};
use crate::Result;
use purecrypto::hash::{Digest, Sha1, Sha256};
use std::sync::Arc;

/// Largest region a tree or parity computation will read.
const MAX_DATA: u64 = 64 << 30;
/// Blocks read per device access.
const BATCH: usize = 64;

#[derive(Clone, Copy)]
enum Algorithm {
    Sha1,
    Sha256,
}

impl Algorithm {
    /// Digest size, padded to a power of two as in the on-disk tree.
    fn slot(self) -> usize {
        32
    }

    fn hash(self, salt: &[u8], block: &[u8], out: &mut [u8]) {
        match self {
            Algorithm::Sha1 => {
                let mut h = Sha1::new();
                h.update(salt);
                h.update(block);
                let d = h.finalize();
                out[..20].copy_from_slice(d.as_ref());
            }
            Algorithm::Sha256 => {
                let mut h = Sha256::new();
                h.update(salt);
                h.update(block);
                let d = h.finalize();
                out[..32].copy_from_slice(d.as_ref());
            }
        }
    }
}

struct Region {
    start: u64,
    len: u64,
}

/// Byte range of an extent, bounded and inside the partition.
fn region(part: &Part, e: &super::manifest::Extent) -> Result<Region> {
    let start = e.start_block.checked_mul(part.block_size);
    let len = e.num_blocks.checked_mul(part.block_size);
    match (start, len) {
        (Some(start), Some(len))
            if len <= MAX_DATA && start.checked_add(len).is_some_and(|e| e <= part.size) =>
        {
            Ok(Region { start, len })
        }
        _ => Err(invalid("verity extent outside the partition")),
    }
}

fn overlaps(a: &Region, b: &Region) -> bool {
    a.start < b.start + b.len && b.start < a.start + a.len
}

/// The hash tree of a partition, computed on first use.
pub(super) fn hash_tree(r: &mut FileReader<'_>, part: &Arc<Part>) -> Result<Arc<Vec<u8>>> {
    if let Ok(guard) = part.hash_tree.lock()
        && let Some(tree) = guard.as_ref()
    {
        return Ok(tree.clone());
    }
    let (Some(data), Some(tree)) = (
        &part.update.hash_tree_data_extent,
        &part.update.hash_tree_extent,
    ) else {
        return Err(invalid("hash tree extent without a data extent"));
    };
    let (data, tree) = (region(part, data)?, region(part, tree)?);
    if overlaps(&data, &tree) {
        return Err(invalid("hash tree overlaps the data it covers"));
    }
    if let Some(fec) = &part.update.fec_extent
        && overlaps(&data, &region(part, fec)?)
    {
        return Err(invalid("FEC data overlaps the hashed data"));
    }
    let algo = match part.update.hash_tree_algorithm.as_str() {
        "sha1" => Algorithm::Sha1,
        "sha256" => Algorithm::Sha256,
        other => return Err(unsupported(&format!("hash tree algorithm {other:?}"))),
    };
    let salt = &part.update.hash_tree_salt;
    let bs = part.block_size as usize;
    let slot = algo.slot();

    // Lowest level: one digest per data block.
    let blocks = (data.len / part.block_size) as usize;
    let level_len = |entries: usize| (entries * slot).div_ceil(bs) * bs;
    let mut level = vec![0u8; level_len(blocks)];
    let mut buf = vec![0u8; bs * BATCH];
    let mut done = 0usize;
    while done < blocks {
        let n = (blocks - done).min(BATCH);
        let chunk = &mut buf[..n * bs];
        r.read_at(data.start + (done * bs) as u64, chunk)?;
        for (i, block) in chunk.chunks_exact(bs).enumerate() {
            let at = (done + i) * slot;
            algo.hash(salt, block, &mut level[at..at + slot]);
        }
        done += n;
    }
    let mut levels = vec![level];
    while let Some(last) = levels.last()
        && last.len() > bs
    {
        let entries = last.len() / bs;
        let mut next = vec![0u8; level_len(entries)];
        for (i, block) in last.chunks_exact(bs).enumerate() {
            algo.hash(salt, block, &mut next[i * slot..(i + 1) * slot]);
        }
        levels.push(next);
    }
    let total: usize = levels.iter().map(Vec::len).sum();
    if total as u64 != tree.len {
        return Err(invalid("hash tree size does not match its extent"));
    }
    let mut out = Vec::with_capacity(total);
    for level in levels.iter().rev() {
        out.extend_from_slice(level);
    }
    let out = Arc::new(out);
    if let Ok(mut guard) = part.hash_tree.lock() {
        *guard = Some(out.clone());
    }
    Ok(out)
}

/// Systematic Reed-Solomon encoder over GF(2^8) (Karn's `encode_rs_char`).
struct ReedSolomon {
    alpha_to: [u8; 256],
    index_of: [u8; 256],
    /// Generator polynomial in index form.
    genpoly: Vec<u8>,
    roots: usize,
}

const NN: usize = 255;
/// Index-form marker for the zero element.
const A0: u8 = 255;

impl ReedSolomon {
    fn new(roots: usize) -> Self {
        let mut alpha_to = [0u8; 256];
        let mut index_of = [0u8; 256];
        index_of[0] = A0;
        let mut sr = 1u32;
        for (i, slot) in alpha_to.iter_mut().enumerate().take(NN) {
            index_of[sr as usize] = i as u8;
            *slot = sr as u8;
            sr <<= 1;
            if sr & 0x100 != 0 {
                sr ^= 0x11d;
            }
            sr &= 0xff;
        }
        // Roots alpha^0 .. alpha^(roots - 1).
        let mut g = vec![0u8; roots + 1];
        g[0] = 1;
        for (i, root) in (0..roots).enumerate() {
            g[i + 1] = 1;
            for j in (1..=i).rev() {
                g[j] = if g[j] != 0 {
                    g[j - 1] ^ alpha_to[(usize::from(index_of[g[j] as usize]) + root) % NN]
                } else {
                    g[j - 1]
                };
            }
            g[0] = alpha_to[(usize::from(index_of[g[0] as usize]) + root) % NN];
        }
        let genpoly = g.iter().map(|&c| index_of[c as usize]).collect();
        Self {
            alpha_to,
            index_of,
            genpoly,
            roots,
        }
    }

    /// Parity of one codeword: `data` holds `255 - roots` symbols.
    fn encode(&self, data: &[u8], parity: &mut [u8]) {
        let roots = self.roots;
        parity.fill(0);
        for &d in data {
            let feedback = self.index_of[(d ^ parity[0]) as usize];
            if feedback != A0 {
                for (j, p) in parity.iter_mut().enumerate().skip(1) {
                    *p ^= self.alpha_to
                        [(usize::from(feedback) + usize::from(self.genpoly[roots - j])) % NN];
                }
            }
            parity.copy_within(1.., 0);
            parity[roots - 1] = if feedback != A0 {
                self.alpha_to[(usize::from(feedback) + usize::from(self.genpoly[0])) % NN]
            } else {
                0
            };
        }
    }
}

/// The FEC parity data of a partition, computed on first use.
pub(super) fn fec(r: &mut FileReader<'_>, part: &Arc<Part>) -> Result<Arc<Vec<u8>>> {
    if let Ok(guard) = part.fec.lock()
        && let Some(fec) = guard.as_ref()
    {
        return Ok(fec.clone());
    }
    let (Some(data), Some(out)) = (&part.update.fec_data_extent, &part.update.fec_extent) else {
        return Err(invalid("FEC extent without a data extent"));
    };
    let (data, out) = (region(part, data)?, region(part, out)?);
    if overlaps(&data, &out) {
        return Err(invalid("FEC data overlaps the data it covers"));
    }
    let roots = part.update.fec_roots as usize;
    if roots == 0 || roots >= NN {
        return Err(invalid("invalid FEC root count"));
    }
    let bs = part.block_size as usize;
    let rs_n = NN - roots;
    let rounds = (data.len / part.block_size).div_ceil(rs_n as u64);
    if rounds
        .checked_mul((roots * bs) as u64)
        .is_none_or(|total| total != out.len)
    {
        return Err(invalid("FEC size does not match its extent"));
    }
    let rs = ReedSolomon::new(roots);
    // Bounded by the extent, itself inside the partition and under the cap.
    let mut result = vec![0u8; out.len as usize];
    let mut blocks = vec![0u8; bs * rs_n];
    let mut word = vec![0u8; rs_n];
    for (i, round) in result.chunks_exact_mut(roots * bs).enumerate() {
        for j in 0..rs_n {
            let offset = (i as u64 + j as u64 * rounds) * part.block_size;
            let block = &mut blocks[j * bs..(j + 1) * bs];
            if offset < data.len {
                r.read_at(data.start + offset, block)?;
            } else {
                block.fill(0);
            }
        }
        for (k, parity) in round.chunks_exact_mut(roots).enumerate() {
            for (j, w) in word.iter_mut().enumerate() {
                *w = blocks[j * bs + k];
            }
            rs.encode(&word, parity);
        }
    }
    let result = Arc::new(result);
    if let Ok(mut guard) = part.fec.lock() {
        *guard = Some(result.clone());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reed_solomon_parity_is_a_codeword() {
        // The codeword polynomial must vanish at every generator root.
        let rs = ReedSolomon::new(2);
        let data: Vec<u8> = (0..253u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut parity = [0u8; 2];
        rs.encode(&data, &mut parity);
        let mul = |a: u8, b: u8| {
            if a == 0 || b == 0 {
                0
            } else {
                rs.alpha_to[(usize::from(rs.index_of[a as usize])
                    + usize::from(rs.index_of[b as usize]))
                    % NN]
            }
        };
        for root in 0..2usize {
            let x = rs.alpha_to[root];
            let value = data
                .iter()
                .chain(&parity)
                .fold(0u8, |acc, &c| mul(acc, x) ^ c);
            assert_eq!(value, 0, "root {root}");
        }
        // All-zero data has all-zero parity.
        rs.encode(&[0; 253], &mut parity);
        assert_eq!(parity, [0, 0]);
    }
}
