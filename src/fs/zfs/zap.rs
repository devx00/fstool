//! ZAP objects: the single-block microzap and the hashed fat ZAP.

use std::collections::HashSet;

use super::pool::{Dnode, Objset, Pool};
use super::{En, bad};
use crate::Result;
use crate::block::BlockDevice;

const ZBT_LEAF: u64 = 1 << 63;
const ZBT_HEADER: u64 = (1 << 63) + 1;
const ZBT_MICRO: u64 = (1 << 63) + 3;
const ZAP_MAGIC: u64 = 0x2_F52A_B2AB;
const LEAF_MAGIC: u32 = 0x2AB_1EAF;
const CHUNK: usize = 24;
const CHUNK_ENTRY: u8 = 252;
const CHUNK_ARRAY: u8 = 251;
const FLAG_HASH64: u64 = 1;
const FLAG_UINT64_KEY: u64 = 2;
const FLAG_PRE_HASHED: u64 = 4;
/// Largest external pointer table walked, in blocks.
const MAX_PTRTBL_BLOCKS: u64 = 1 << 12;

pub(crate) struct ZapEntry {
    pub name: Vec<u8>,
    /// Size of one value integer in bytes (1, 2, 4 or 8).
    pub intlen: u8,
    /// The value: big-endian integers of `intlen` bytes each.
    pub value: Vec<u8>,
}

impl ZapEntry {
    /// The first value integer.
    pub fn first(&self) -> u64 {
        self.value
            .iter()
            .take(usize::from(self.intlen))
            .fold(0u64, |a, &b| a << 8 | u64::from(b))
    }
}

const fn crc64_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut j = 0;
        while j < 8 {
            c = (c >> 1) ^ ((c & 1).wrapping_neg() & 0xC96C_5795_D787_0F42);
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
const CRC64: [u64; 256] = crc64_table();

fn zap_hash(salt: u64, flags: u64, name: &[u8]) -> u64 {
    let mut h = salt;
    for &c in name {
        h = (h >> 8) ^ CRC64[((h ^ u64::from(c)) & 0xff) as usize];
    }
    let bits = if flags & FLAG_HASH64 != 0 { 48 } else { 28 };
    h & !((1u64 << (64 - bits)) - 1)
}

/// Visit the entries of one leaf block; `want` narrows to one hash + name.
fn leaf_entries(
    data: &[u8],
    en: En,
    u64_keys: bool,
    want: Option<(u64, &[u8])>,
    out: &mut Vec<ZapEntry>,
) -> Result<()> {
    if data.len() < 1024 || en.u64(data, 0)? != ZBT_LEAF || en.u32(data, 24)? != LEAF_MAGIC {
        return Err(bad("bad ZAP leaf block"));
    }
    let nhash = data.len() / 32;
    let base = 48 + 2 * nhash;
    let nchunks = (data.len() - base) / CHUNK;
    // Chunk links are u16s in the leaf's byte order.
    let link = |raw: &[u8]| usize::from(en.w16(raw));
    for i in 0..nchunks {
        let c = &data[base + i * CHUNK..base + (i + 1) * CHUNK];
        if c[0] != CHUNK_ENTRY {
            continue;
        }
        let intlen = c[1];
        let name_ints = link(&c[6..]);
        let value_ints = link(&c[10..]);
        let hash = en.w64(&c[16..]);
        if !matches!(intlen, 1 | 2 | 4 | 8) {
            return Err(bad("ZAP entry with an impossible integer size"));
        }
        if matches!(want, Some((h, _)) if h != hash) {
            continue;
        }
        let name_len = name_ints * if u64_keys { 8 } else { 1 };
        let mut name = leaf_array_en(data, en, base, nchunks, link(&c[4..]), name_len)?;
        if !u64_keys && name.last() == Some(&0) {
            name.pop();
        }
        if matches!(want, Some((_, n)) if n != name.as_slice()) {
            continue;
        }
        let value = leaf_array_en(
            data,
            en,
            base,
            nchunks,
            link(&c[8..]),
            value_ints * usize::from(intlen),
        )?;
        out.push(ZapEntry {
            name,
            intlen,
            value,
        });
    }
    Ok(())
}

/// Collect `len` bytes from the array chunk chain starting at `chunk`.
/// The links are u16s in the leaf's byte order; the payload is order-free.
fn leaf_array_en(
    data: &[u8],
    en: En,
    base: usize,
    nchunks: usize,
    chunk: usize,
    len: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(len.min(nchunks * 21));
    let mut chunk = chunk;
    let mut steps = 0usize;
    while out.len() < len {
        if chunk >= nchunks || steps > nchunks {
            return Err(bad("broken ZAP leaf chunk chain"));
        }
        steps += 1;
        let c = &data[base + chunk * CHUNK..base + (chunk + 1) * CHUNK];
        if c[0] != CHUNK_ARRAY {
            return Err(bad("ZAP leaf chain leaves its array chunks"));
        }
        let take = (len - out.len()).min(21);
        out.extend_from_slice(&c[1..1 + take]);
        chunk = usize::from(en.w16(&c[22..]));
    }
    Ok(out)
}

struct Fat {
    en: En,
    block0: std::sync::Arc<Vec<u8>>,
    ptr_blk: u64,
    ptr_blocks: u64,
    shift: u32,
    salt: u64,
    normflags: u64,
    flags: u64,
}

impl Pool {
    fn fat_ptr(
        &mut self,
        dev: &mut dyn BlockDevice,
        os: &Objset,
        dn: &Dnode,
        fat: &Fat,
        idx: u64,
    ) -> Result<u64> {
        let bs = fat.block0.len() as u64;
        if fat.ptr_blocks == 0 {
            let at = bs / 2 + idx * 8;
            return fat.en.u64(&fat.block0, at as usize);
        }
        let per = bs / 8;
        let blk = fat.ptr_blk + idx / per;
        match self.block(dev, dn, blk, os.key.as_deref())? {
            Some(b) => b.en.u64(&b.data, ((idx % per) * 8) as usize),
            None => Ok(0),
        }
    }

    fn fat_open(
        &mut self,
        dev: &mut dyn BlockDevice,
        os: &Objset,
        dn: &Dnode,
    ) -> Result<Option<(Fat, bool)>> {
        let Some(blk) = self.block(dev, dn, 0, os.key.as_deref())? else {
            return Ok(None);
        };
        let (data, en) = (blk.data, blk.en);
        match en.u64(&data, 0)? {
            ZBT_MICRO => Ok(Some((
                Fat {
                    en,
                    block0: data,
                    ptr_blk: 0,
                    ptr_blocks: 0,
                    shift: 0,
                    salt: 0,
                    normflags: 0,
                    flags: 0,
                },
                true,
            ))),
            ZBT_HEADER => {
                if data.len() < 1024 || !data.len().is_power_of_two() {
                    return Err(bad("bad ZAP header block size"));
                }
                if en.u64(&data, 8)? != ZAP_MAGIC {
                    return Err(bad("bad ZAP header magic"));
                }
                let ptr_blocks = en.u64(&data, 24)?;
                let shift = en.u64(&data, 32)?;
                let embedded_shift = u64::from(data.len().trailing_zeros()) - 4;
                if ptr_blocks > MAX_PTRTBL_BLOCKS
                    || shift > 40
                    || (ptr_blocks == 0 && shift != embedded_shift)
                {
                    return Err(bad("bad ZAP pointer table"));
                }
                let per_block = (data.len() / 8) as u64;
                if ptr_blocks != 0 && (1u64 << shift) > ptr_blocks.saturating_mul(per_block) {
                    return Err(bad("ZAP pointer table larger than its blocks"));
                }
                let fat = Fat {
                    en,
                    ptr_blk: en.u64(&data, 16)?,
                    ptr_blocks,
                    shift: shift as u32,
                    salt: en.u64(&data, 80)?,
                    normflags: en.u64(&data, 88)?,
                    flags: en.u64(&data, 96)?,
                    block0: data,
                };
                if fat.ptr_blk.checked_add(ptr_blocks).is_none() {
                    return Err(bad("bad ZAP pointer table"));
                }
                Ok(Some((fat, false)))
            }
            _ => Err(bad("object is not a ZAP")),
        }
    }

    fn micro_entries(fat: &Fat, want: Option<&[u8]>, out: &mut Vec<ZapEntry>) {
        for e in fat.block0.chunks_exact(64).skip(1) {
            let name = &e[14..];
            let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            if len == 0 || matches!(want, Some(n) if n != &name[..len]) {
                continue;
            }
            out.push(ZapEntry {
                name: name[..len].to_vec(),
                intlen: 8,
                value: fat.en.w64(e).to_be_bytes().to_vec(),
            });
        }
    }

    /// Every entry of the ZAP object `dn`. An object without data is an
    /// empty ZAP.
    pub fn zap_list(
        &mut self,
        dev: &mut dyn BlockDevice,
        os: &Objset,
        dn: &Dnode,
    ) -> Result<Vec<ZapEntry>> {
        let mut out = Vec::new();
        let Some((fat, micro)) = self.fat_open(dev, os, dn)? else {
            return Ok(out);
        };
        if micro {
            Self::micro_entries(&fat, None, &mut out);
            return Ok(out);
        }
        let u64_keys = fat.flags & FLAG_UINT64_KEY != 0;
        let mut seen = HashSet::new();
        let mut leaves = Vec::new();
        let total = 1u64 << fat.shift;
        if fat.ptr_blocks == 0 {
            for idx in 0..total {
                leaves.push(self.fat_ptr(dev, os, dn, &fat, idx)?);
            }
        } else {
            // Walk the external table a block at a time.
            let mut left = total;
            for b in 0..fat.ptr_blocks {
                if left == 0 {
                    break;
                }
                let blk = self.block(dev, dn, fat.ptr_blk + b, os.key.as_deref())?;
                let per = (fat.block0.len() / 8) as u64;
                let n = left.min(per);
                left -= n;
                let Some(blk) = blk else {
                    continue;
                };
                for c in blk.data.chunks_exact(8).take(n as usize) {
                    let leaf = blk.en.w64(c);
                    if leaf != 0 && seen.insert(leaf) {
                        leaves.push(leaf);
                    }
                }
            }
            seen.clear();
        }
        for leaf in leaves {
            if leaf == 0 || !seen.insert(leaf) {
                continue;
            }
            let blk = self
                .block(dev, dn, leaf, os.key.as_deref())?
                .ok_or_else(|| bad("ZAP leaf is a hole"))?;
            leaf_entries(&blk.data, blk.en, u64_keys, None, &mut out)?;
        }
        Ok(out)
    }

    /// The entry called `name`, if any.
    pub fn zap_lookup(
        &mut self,
        dev: &mut dyn BlockDevice,
        os: &Objset,
        dn: &Dnode,
        name: &[u8],
    ) -> Result<Option<ZapEntry>> {
        let Some((fat, micro)) = self.fat_open(dev, os, dn)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        if micro {
            Self::micro_entries(&fat, Some(name), &mut out);
            return Ok(out.pop());
        }
        if fat.normflags != 0 || fat.flags & (FLAG_UINT64_KEY | FLAG_PRE_HASHED) != 0 {
            // The hash covers a normalised or binary key; scan instead.
            let all = self.zap_list(dev, os, dn)?;
            return Ok(all.into_iter().find(|e| e.name == name));
        }
        let hash = zap_hash(fat.salt, fat.flags, name);
        let idx = if fat.shift == 0 {
            0
        } else {
            hash >> (64 - fat.shift)
        };
        let leaf = self.fat_ptr(dev, os, dn, &fat, idx)?;
        if leaf == 0 {
            return Ok(None);
        }
        let blk = self
            .block(dev, dn, leaf, os.key.as_deref())?
            .ok_or_else(|| bad("ZAP leaf is a hole"))?;
        leaf_entries(&blk.data, blk.en, false, Some((hash, name)), &mut out)?;
        Ok(out.pop())
    }
}
