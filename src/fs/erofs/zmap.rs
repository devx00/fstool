//! Map a logical offset of a compressed inode to its extent.
//!
//! After the inode and its xattrs comes an 8-byte map header and one of
//! three indexes:
//!
//! * **full** (layout 1): an 8-byte record per logical cluster (lcluster).
//! * **compact** (layout 3): the same information in 2 or 4 bytes per
//!   lcluster, in packs of 16 or 2 sharing a 32-bit base block address.
//! * **encoded extents** (layout 1 with the extents flag): one record of
//!   4 to 32 bytes per extent with byte-granular physical addresses.
//!
//! In the lcluster forms a HEAD or PLAIN record starts an extent at
//! `clusterofs` inside its lcluster; NONHEAD records continue it and
//! point back to their head. The extent's compressed size is one
//! lcluster unless the first NONHEAD record carries a block count (big
//! pclusters). The last extent may live inline after the index (tail
//! packing) or in the packed inode (fragment).

use super::decomp::Alg;
use super::{Inode, State, align_up, invalid, le16, le32, le64};
use crate::block::BlockDevice;
use crate::{Error, Result};
use std::sync::{Mutex, PoisonError};

const ADVISE_COMPACTED_2B: u16 = 0x01;
const ADVISE_EXTENTS: u16 = 0x01;
const ADVISE_BIG_PCLUSTER_1: u16 = 0x02;
const ADVISE_BIG_PCLUSTER_2: u16 = 0x04;
const ADVISE_INLINE_PCLUSTER: u16 = 0x08;
const ADVISE_INTERLACED_PCLUSTER: u16 = 0x10;
const ADVISE_FRAGMENT_PCLUSTER: u16 = 0x20;

const TYPE_PLAIN: u8 = 0;
const TYPE_HEAD1: u8 = 1;
const TYPE_NONHEAD: u8 = 2;
const TYPE_HEAD2: u8 = 3;

/// A NONHEAD record whose distance field holds the pcluster block count.
const D0_CBLKCNT: u32 = 1 << 11;
const LI_PARTIAL_REF: u16 = 1 << 15;
const LI_HOLE: u16 = 1 << 14;

const EXTENT_PLEN_PARTIAL: u32 = 1 << 27;
const EXTENT_PLEN_FMT_BIT: u32 = 28;
const EXTENT_PLEN_MASK: u32 = (2 << 20) - 1;

/// Largest encoded and decoded size of one pcluster.
const PCLUSTER_MAX_SIZE: u64 = 1 << 20;
const PCLUSTER_MAX_DSIZE: u64 = 12 << 20;

enum Index {
    /// The whole file is a fragment of the packed inode.
    Fragment,
    Compact,
    Full,
    Extents {
        count: u64,
        record: u64,
    },
}

/// The decoded map header of a compressed inode.
pub(super) struct ZInode {
    index: Index,
    advise: u16,
    lcbits: u8,
    algs: [u8; 2],
    /// Size and position of the tail-packed inline pcluster.
    idata_size: u16,
    idata_pos: u64,
    fragment_off: u64,
    /// The lcluster heading the last extent (inline or fragment).
    tail_head: Option<u64>,
    /// First byte after the map header.
    base: u64,
    lclusters: u64,
    size: u64,
    mbox: bool,
    /// For 4-byte extent records, which only store lengths: an lcluster
    /// and the physical address its record starts at.
    cursor: Mutex<(u64, u64)>,
}

pub(super) enum Kind {
    Hole,
    /// Stored in the packed inode at this offset.
    Fragment {
        off: u64,
    },
    Data {
        pa: u64,
        plen: u32,
        /// Stored in the inode's metadata space rather than in data blocks.
        inline: bool,
        alg: Alg,
        partial: bool,
    },
}

pub(super) struct Extent {
    pub la: u64,
    pub llen: u64,
    pub kind: Kind,
}

/// Metadata access through a small read-ahead window.
struct Meta<'a> {
    fs: &'a State,
    dev: &'a mut dyn BlockDevice,
    mbox: bool,
    depth: u8,
    limit: u64,
    start: u64,
    len: usize,
    buf: [u8; Meta::WINDOW],
}

impl<'a> Meta<'a> {
    const WINDOW: usize = 512;
    const ALIGN: u64 = 64;

    fn new(fs: &'a State, dev: &'a mut dyn BlockDevice, mbox: bool, depth: u8) -> Self {
        Self {
            fs,
            dev,
            mbox,
            depth,
            limit: fs.space_len(State::meta_space(mbox)),
            start: 0,
            len: 0,
            buf: [0; Self::WINDOW],
        }
    }

    /// `n` bytes (at most [`Self::ALIGN`]) at `pos`.
    fn get(&mut self, pos: u64, n: usize) -> Result<&[u8]> {
        let end = pos
            .checked_add(n as u64)
            .filter(|end| *end <= self.limit)
            .ok_or_else(|| invalid("cluster index outside metadata"))?;
        if pos < self.start || end > self.start + self.len as u64 {
            self.start = pos & !(Self::ALIGN - 1);
            self.len = (self.limit - self.start).min(Self::WINDOW as u64) as usize;
            let (fs, mbox, depth) = (self.fs, self.mbox, self.depth);
            fs.read_meta(
                &mut *self.dev,
                mbox,
                self.start,
                &mut self.buf[..self.len],
                depth,
            )?;
        }
        let at = (pos - self.start) as usize;
        self.buf
            .get(at..at + n)
            .ok_or_else(|| invalid("cluster index outside metadata"))
    }
}

/// One decoded lcluster record.
#[derive(Clone, Copy)]
struct Lcluster {
    ty: u8,
    clusterofs: u32,
    /// Distance back to the head, and forward to the next head.
    delta: [u32; 2],
    /// Compressed block count carried by the first NONHEAD record.
    cblks: Option<u32>,
    pblk: u64,
    partial: bool,
    hole: bool,
}

impl Lcluster {
    fn head(&self) -> bool {
        self.ty != TYPE_NONHEAD
    }
}

impl ZInode {
    fn big(&self, ty: u8) -> bool {
        let flag = if ty == TYPE_HEAD1 {
            ADVISE_BIG_PCLUSTER_1
        } else {
            ADVISE_BIG_PCLUSTER_2
        };
        self.advise & flag != 0
    }

    /// Position and width (shift) of a compact record.
    fn compact_pos(&self, lcn: u64) -> (u64, u32) {
        // 4-byte records up to the next 32-byte boundary, then 2-byte
        // records in whole packs of 16, then 4-byte records again.
        let initial = ((32 - self.base % 32) / 4) & 7;
        let short = if self.advise & ADVISE_COMPACTED_2B != 0 && initial < self.lclusters {
            (self.lclusters - initial) / 16 * 16
        } else {
            0
        };
        if lcn < initial {
            (self.base + lcn * 4, 2)
        } else if lcn - initial < short {
            (self.base + initial * 4 + (lcn - initial) * 2, 1)
        } else {
            (
                self.base + initial * 4 + short * 2 + (lcn - initial - short) * 4,
                2,
            )
        }
    }

    fn load(&self, m: &mut Meta<'_>, lcn: u64) -> Result<Lcluster> {
        if lcn >= self.lclusters {
            return Err(invalid("logical cluster outside the file"));
        }
        let lc = match self.index {
            Index::Compact => self.load_compact(m, lcn)?,
            _ => self.load_full(m, lcn)?,
        };
        if lc.head() && lc.clusterofs >= 1 << self.lcbits {
            return Err(invalid("cluster offset outside its logical cluster"));
        }
        Ok(lc)
    }

    fn load_full(&self, m: &mut Meta<'_>, lcn: u64) -> Result<Lcluster> {
        let rec = m.get(self.base + 8 + lcn * 8, 8)?;
        let advise = le16(rec, 0);
        let ty = (advise & 3) as u8;
        let mut lc = Lcluster {
            ty,
            clusterofs: 1 << self.lcbits,
            delta: [0; 2],
            cblks: None,
            pblk: 0,
            partial: false,
            hole: false,
        };
        if ty == TYPE_NONHEAD {
            let d0 = u32::from(le16(rec, 4));
            lc.delta = [d0, u32::from(le16(rec, 6))];
            if d0 & D0_CBLKCNT != 0 {
                if self.advise & (ADVISE_BIG_PCLUSTER_1 | ADVISE_BIG_PCLUSTER_2) == 0 {
                    return Err(invalid("block count record without big pclusters"));
                }
                lc.cblks = Some(d0 & !D0_CBLKCNT);
                lc.delta[0] = 1;
            }
        } else {
            lc.clusterofs = u32::from(le16(rec, 2));
            lc.partial = advise & LI_PARTIAL_REF != 0;
            lc.hole = advise & LI_HOLE != 0;
            lc.pblk = u64::from(le32(rec, 4));
        }
        Ok(lc)
    }

    fn load_compact(&self, m: &mut Meta<'_>, lcn: u64) -> Result<Lcluster> {
        let (pos, shift) = self.compact_pos(lcn);
        let lcbits = u32::from(self.lcbits);
        let (count, size) = match shift {
            2 if lcbits <= 14 => (2usize, 8usize),
            1 if lcbits <= 12 => (16, 32),
            _ => {
                return Err(Error::Unsupported(
                    "erofs: compact index with oversized logical clusters".into(),
                ));
            }
        };
        // Packs are aligned to their size; a record is `bits` wide with
        // the type above `lobits` of offset or distance.
        let start = pos & !(size as u64 - 1);
        let mut pack = [0; 36];
        pack[..size].copy_from_slice(m.get(start, size)?);
        let lobits = lcbits.max(12);
        let bits = (size - 4) * 8 / count;
        let at = |i: usize| {
            let v = le32(&pack, bits * i / 8) >> (bits * i % 8);
            (v & ((1 << lobits) - 1), (v >> lobits & 3) as u8)
        };
        let base = u64::from(le32(&pack, size - 4));
        let i = ((pos - start) >> shift) as usize;
        let (lo, ty) = at(i);
        let mut lc = Lcluster {
            ty,
            clusterofs: lo,
            delta: [0; 2],
            cblks: None,
            pblk: 0,
            partial: false,
            hole: false,
        };
        let big = self.advise & ADVISE_BIG_PCLUSTER_1 != 0;
        if ty == TYPE_NONHEAD {
            lc.clusterofs = 1 << lcbits;
            // Distance to the next head: the run of NONHEAD records up
            // to the end of the pack, whose last record stores how far
            // the run continues beyond it.
            let mut ahead = 0;
            for j in i..count {
                let (l, t) = at(j);
                if t != TYPE_NONHEAD {
                    break;
                }
                ahead += 1;
                if j + 1 == count && l & D0_CBLKCNT == 0 {
                    ahead += l.saturating_sub(1);
                }
            }
            lc.delta[1] = ahead;
            if lo & D0_CBLKCNT != 0 {
                if !big {
                    return Err(invalid("block count record without big pclusters"));
                }
                lc.cblks = Some(lo & !D0_CBLKCNT);
                lc.delta[0] = 1;
            } else if i + 1 != count {
                lc.delta[0] = lo;
            } else {
                // The last record of a pack holds the forward distance;
                // derive the backward one from its predecessor.
                lc.delta[0] = match at(i - 1) {
                    (_, t) if t != TYPE_NONHEAD => 1,
                    (l, _) if l & D0_CBLKCNT != 0 => 2,
                    (l, _) => l + 1,
                };
            }
            return Ok(lc);
        }
        // The block address is the pack's base plus the pclusters that
        // start earlier in the pack.
        let mut i = i as i64;
        let mut blocks: u64 = if big { 0 } else { 1 };
        while i > 0 {
            i -= 1;
            let (l, t) = at(i as usize);
            if !big {
                if t == TYPE_NONHEAD {
                    i -= i64::from(l);
                }
                if i >= 0 {
                    blocks += 1;
                }
            } else if t != TYPE_NONHEAD {
                blocks += 1;
            } else if l & D0_CBLKCNT != 0 {
                i -= 1;
                blocks += u64::from(l & !D0_CBLKCNT);
            } else if l <= 1 {
                return Err(invalid("invalid distance in a big pcluster"));
            } else {
                i -= i64::from(l) - 2;
            }
        }
        lc.pblk = base + blocks;
        Ok(lc)
    }

    /// The head record of the extent covering `ofs`, its lcluster, and
    /// the record of `ofs`'s own lcluster.
    fn find_head(&self, m: &mut Meta<'_>, ofs: u64) -> Result<(u64, Lcluster, Lcluster)> {
        let lcn = ofs >> self.lcbits;
        let within = (ofs & ((1 << self.lcbits) - 1)) as u32;
        let first = self.load(m, lcn)?;
        if first.head() && within >= first.clusterofs {
            return Ok((lcn, first, first));
        }
        // The extent starts in an earlier lcluster.
        let mut back = if first.head() { 1 } else { first.delta[0] };
        let mut cur = lcn;
        loop {
            if back == 0 || u64::from(back) > cur {
                return Err(invalid("bogus lookback distance"));
            }
            cur -= u64::from(back);
            let lc = self.load(m, cur)?;
            if lc.head() {
                return Ok((cur, lc, first));
            }
            back = lc.delta[0];
        }
    }

    fn alg(&self, ty: u8, inline: bool) -> Result<Alg> {
        match ty {
            TYPE_PLAIN if self.advise & ADVISE_INTERLACED_PCLUSTER != 0 && !inline => {
                Ok(Alg::Interlaced)
            }
            TYPE_PLAIN => Ok(Alg::Shifted),
            TYPE_HEAD1 => Alg::from_id(self.algs[0]),
            TYPE_HEAD2 => Alg::from_id(self.algs[1]),
            _ => Err(invalid("extent without a head cluster")),
        }
    }

    fn map_lclusters(&self, m: &mut Meta<'_>, ofs: u64) -> Result<Extent> {
        let lcbits = self.lcbits;
        let lcn = ofs >> lcbits;
        let (head_lcn, head, first) = self.find_head(m, ofs)?;
        let la = head_lcn << lcbits | u64::from(head.clusterofs);
        let end = if first.head() && head_lcn != lcn {
            lcn << lcbits | u64::from(first.clusterofs)
        } else {
            // Up to the next head or the end of the file.
            let mut next = lcn + u64::from(first.delta[1].max(1));
            loop {
                if next >= self.lclusters {
                    break self.size;
                }
                let lc = self.load(m, next)?;
                if lc.head() {
                    break next << lcbits | u64::from(lc.clusterofs);
                }
                next += u64::from(lc.delta[1].max(1));
            }
        }
        .min(self.size);
        if la > ofs || end <= ofs {
            return Err(invalid("inconsistent cluster index"));
        }
        let bs = m.fs.block_size();
        let tail = self.tail_head == Some(head_lcn);
        let kind = if tail && self.idata_size != 0 {
            if self.idata_pos % bs + u64::from(self.idata_size) > bs {
                return Err(invalid("inline pcluster crosses a block boundary"));
            }
            Kind::Data {
                pa: self.idata_pos,
                plen: u32::from(self.idata_size),
                inline: true,
                alg: self.alg(head.ty, true)?,
                partial: head.partial,
            }
        } else if tail && self.advise & ADVISE_FRAGMENT_PCLUSTER != 0 {
            Kind::Fragment {
                off: self.fragment_off,
            }
        } else {
            let blocks = self.compressed_blocks(m, head_lcn, &head)?;
            if head.hole || blocks == 0 {
                Kind::Hole
            } else {
                Kind::Data {
                    pa: head.pblk << m.fs.blkbits,
                    plen: u32::try_from(blocks << m.fs.blkbits)
                        .map_err(|_| invalid("oversized pcluster"))?,
                    inline: false,
                    alg: self.alg(head.ty, false)?,
                    partial: head.partial,
                }
            }
        };
        Ok(Extent {
            la,
            llen: end - la,
            kind,
        })
    }

    /// Size of the pcluster headed at `lcn`, in blocks.
    fn compressed_blocks(&self, m: &mut Meta<'_>, lcn: u64, head: &Lcluster) -> Result<u64> {
        let one = 1 << (self.lcbits - m.fs.blkbits);
        if !self.big(head.ty) || lcn + 1 >= self.lclusters {
            return Ok(one);
        }
        let next = self.load(m, lcn + 1)?;
        Ok(next.cblks.map_or(one, u64::from))
    }

    fn map_extents(&self, m: &mut Meta<'_>, ofs: u64, count: u64, record: u64) -> Result<Extent> {
        let lcsize = 1u64 << self.lcbits;
        let mut pos = align_up(self.base, record)?;
        // `plen` and `pa` of the extent found, its start and end, and
        // whether it is the last one.
        let (plen, pa, la, end, last);
        if record <= 8 {
            // One record per lcluster.
            let lcn = ofs >> self.lcbits;
            if record == 4 {
                // Lengths only: addresses accumulate from the 8-byte
                // start address in front of the records.
                let mut cursor = self.cursor.lock().unwrap_or_else(PoisonError::into_inner);
                let (mut at, mut addr) = *cursor;
                if at == 0 || at > lcn {
                    (at, addr) = (0, le64(m.get(pos, 8)?, 0));
                }
                pos += 8;
                while at < lcn {
                    let len = le32(m.get(pos + at * 4, 4)?, 0) & EXTENT_PLEN_MASK;
                    addr = addr
                        .checked_add(u64::from(len))
                        .ok_or_else(|| invalid("extent address overflow"))?;
                    at += 1;
                }
                *cursor = (at, addr);
                plen = le32(m.get(pos + lcn * 4, 4)?, 0);
                pa = addr;
            } else {
                let rec = m.get(pos + lcn * 8, 8)?;
                plen = le32(rec, 0);
                pa = u64::from(le32(rec, 4));
            }
            la = lcn << self.lcbits;
            end = (la + lcsize).min(self.size);
            last = lcn + 1 >= self.lclusters;
        } else {
            let start = |m: &mut Meta<'_>, i: u64| -> Result<u64> {
                let rec = m.get(pos + i * record, record as usize)?;
                let high = if record > 16 { le32(rec, 16) } else { 0 };
                Ok(u64::from(le32(rec, 12)) | u64::from(high) << 32)
            };
            // The last extent starting at or before `ofs`.
            let (mut lo, mut hi) = (0, count);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if start(m, mid)? <= ofs {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            end = if lo < count {
                start(m, lo)?.min(self.size)
            } else {
                self.size
            };
            if lo == 0 {
                // Nothing mapped before the first extent.
                return Ok(Extent {
                    la: ofs,
                    llen: end
                        .checked_sub(ofs)
                        .filter(|n| *n != 0)
                        .ok_or_else(|| invalid("extents out of order"))?,
                    kind: Kind::Hole,
                });
            }
            let rec = m.get(pos + (lo - 1) * record, record as usize)?;
            plen = le32(rec, 0);
            pa = u64::from(le32(rec, 4)) | u64::from(le32(rec, 8)) << 32;
            la = start(m, lo - 1)?;
            last = lo == count;
        }
        if la > ofs || end <= ofs {
            return Err(invalid("extents out of order"));
        }
        let bs = m.fs.block_size();
        let kind = if last && self.advise & ADVISE_FRAGMENT_PCLUSTER != 0 {
            Kind::Fragment {
                off: u64::from(plen) | if record > 4 { pa << 32 } else { 0 },
            }
        } else if plen & EXTENT_PLEN_MASK != 0 {
            let len = plen & EXTENT_PLEN_MASK;
            let alg = match (plen >> EXTENT_PLEN_FMT_BIT) as u8 {
                0 if self.advise & ADVISE_INTERLACED_PCLUSTER != 0
                    && (pa | u64::from(len)) & (bs - 1) == 0 =>
                {
                    Alg::Interlaced
                }
                0 => Alg::Shifted,
                fmt => Alg::from_id(fmt - 1)?,
            };
            Kind::Data {
                pa,
                plen: len,
                inline: false,
                alg,
                partial: plen & EXTENT_PLEN_PARTIAL != 0,
            }
        } else {
            Kind::Hole
        };
        Ok(Extent {
            la,
            llen: end - la,
            kind,
        })
    }
}

/// Read and validate the map header of a non-empty compressed inode.
pub(super) fn init(
    fs: &State,
    dev: &mut dyn BlockDevice,
    inode: &Inode,
    depth: u8,
) -> Result<ZInode> {
    let header = align_up(inode.body, 8)?;
    let mut h = [0; 8];
    fs.read_meta(dev, inode.mbox, header, &mut h, depth)?;
    let size = inode.attrs.size;
    let mut z = ZInode {
        index: Index::Fragment,
        advise: ADVISE_FRAGMENT_PCLUSTER,
        lcbits: fs.blkbits,
        algs: [0; 2],
        idata_size: 0,
        idata_pos: 0,
        fragment_off: le64(&h, 0) & !(1 << 63),
        tail_head: None,
        base: header + 8,
        lclusters: 0,
        size,
        mbox: inode.mbox,
        cursor: Mutex::new((0, 0)),
    };
    // The top bit of the header marks a file stored whole in the packed
    // inode; the other bits are its offset there.
    if h[7] & 0x80 != 0 {
        return Ok(z);
    }
    z.advise = le16(&h, 4);
    z.lcbits = fs.blkbits + (h[7] & 15);
    if z.lcbits > 24 {
        return Err(Error::Unsupported(format!(
            "erofs: logical clusters of 2^{} bytes",
            z.lcbits
        )));
    }
    z.lclusters = size.div_ceil(1 << z.lcbits);
    z.fragment_off = 0;
    let full = inode.layout == super::LAYOUT_COMPRESSED_FULL;
    if full && z.advise & ADVISE_EXTENTS != 0 {
        z.index = Index::Extents {
            count: u64::from(le32(&h, 0)) | u64::from(le16(&h, 6)) << 32,
            record: 4 << (z.advise >> 1 & 3),
        };
        return Ok(z);
    }
    z.index = if full { Index::Full } else { Index::Compact };
    z.algs = [h[6] & 15, h[6] >> 4];
    if z.advise & ADVISE_FRAGMENT_PCLUSTER != 0 {
        z.fragment_off = u64::from(le32(&h, 0));
    } else if z.advise & ADVISE_INLINE_PCLUSTER != 0 {
        z.idata_size = le16(&h, 2);
    }
    let big = (
        z.advise & ADVISE_BIG_PCLUSTER_1 != 0,
        z.advise & ADVISE_BIG_PCLUSTER_2 != 0,
    );
    if !full && big.0 != big.1 {
        return Err(invalid("inconsistent big pcluster flags"));
    }
    // The index ends where the inline pcluster starts.
    let index_end = if full {
        z.lclusters
            .checked_mul(8)
            .and_then(|n| n.checked_add(z.base + 8))
    } else {
        let (pos, shift) = z.compact_pos(z.lclusters - 1);
        let pack = if shift == 1 { 32 } else { 8 };
        (pos & !(pack - 1)).checked_add(pack)
    }
    .filter(|end| *end <= fs.space_len(State::meta_space(inode.mbox)))
    .ok_or_else(|| invalid("cluster index outside metadata"))?;
    if z.idata_size != 0 || z.advise & ADVISE_FRAGMENT_PCLUSTER != 0 {
        let mut m = Meta::new(fs, dev, inode.mbox, depth);
        let (lcn, head, _) = z.find_head(&mut m, size - 1)?;
        z.tail_head = Some(lcn);
        z.idata_pos = index_end;
        if full && z.advise & ADVISE_FRAGMENT_PCLUSTER != 0 {
            // The address field of the tail's head extends the offset.
            z.fragment_off |= head.pblk << 32;
        }
    }
    Ok(z)
}

/// The extent covering `ofs`, which must lie inside the file.
pub(super) fn map(
    fs: &State,
    dev: &mut dyn BlockDevice,
    z: &ZInode,
    ofs: u64,
    depth: u8,
) -> Result<Extent> {
    let mut m = Meta::new(fs, dev, z.mbox, depth);
    let ext = match z.index {
        Index::Fragment => Extent {
            la: 0,
            llen: z.size,
            kind: Kind::Fragment {
                off: z.fragment_off,
            },
        },
        Index::Extents { count, record } => z.map_extents(&mut m, ofs, count, record)?,
        _ => z.map_lclusters(&mut m, ofs)?,
    };
    if let Kind::Data { plen, alg, .. } = ext.kind {
        let llen_max = if alg.compressed() {
            PCLUSTER_MAX_DSIZE
        } else {
            u64::from(plen)
        };
        if u64::from(plen) > PCLUSTER_MAX_SIZE || ext.llen > llen_max {
            return Err(invalid("extent larger than a pcluster can hold"));
        }
    }
    Ok(ext)
}
