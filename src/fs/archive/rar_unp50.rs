//! RAR 5 / RAR 7 decompressor ("unpack50"/"unpack70"): LZ77 + Huffman in
//! checksummed blocks, dictionaries from 128 KiB up to 64 GiB, and four
//! named filters (delta, x86 E8, x86 E8/E9, ARM). Structure after the
//! published RAR 5 format notes and libarchive's BSD-licensed reader.

#![allow(clippy::while_let_loop)]

use std::collections::VecDeque;

use super::rar_bits::{BitIn, Huff, Rd, Src, Window, corrupt};
use super::rar_filter as filter;
use crate::Result;

const CHUNK: u64 = 64 * 1024;
const NC: usize = 306;
const DC_V5: usize = 64;
const DC_V7: usize = 80;
const LDC: usize = 16;
const RC: usize = 44;
const BC: usize = 20;
/// Largest block a filter may cover.
const MAX_FILTER_BLOCK: u64 = 0x40_0000;
const MAX_PENDING: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Delta(u8),
    E8,
    E8E9,
    Arm,
    None,
}

struct Pending {
    start: u64,
    len: u64,
    kind: Kind,
}

pub(super) struct Unpack50 {
    win: Window,
    bits: BitIn,
    flushed: u64,
    member_start: u64,
    /// RAR 7 streams have 80 distance slots instead of 64.
    wide: bool,

    main: Huff,
    dist: Huff,
    low: Huff,
    rep: Huff,
    tables_read: bool,
    old_dist: [u64; 4],
    last_len: u32,

    in_block: bool,
    last_block: bool,
    /// Bit position (within the member's packed data) where the block ends.
    block_end: u64,

    pending: VecDeque<Pending>,
    finished: bool,
}

impl Unpack50 {
    /// `dict` is the dictionary size; `max_alloc` caps the memory the
    /// window may actually take.
    pub(super) fn new(dict: u64, max_alloc: u64) -> Self {
        Self {
            win: Window::with_limit(dict, max_alloc),
            bits: BitIn::new(),
            flushed: 0,
            member_start: 0,
            wide: false,
            main: Huff::new(),
            dist: Huff::new(),
            low: Huff::new(),
            rep: Huff::new(),
            tables_read: false,
            old_dist: [0; 4],
            last_len: 0,
            in_block: false,
            last_block: false,
            block_end: 0,
            pending: VecDeque::new(),
            finished: false,
        }
    }

    pub(super) fn begin(&mut self, solid: bool, wide: bool) {
        if !solid {
            self.win = Window::with_limit(self.win.size(), self.win.limit());
            self.tables_read = false;
            self.old_dist = [0; 4];
            self.last_len = 0;
        }
        self.wide = wide;
        self.pending.clear();
        self.bits.reset();
        self.flushed = self.win.total;
        self.member_start = self.win.total;
        self.in_block = false;
        self.last_block = false;
        self.finished = false;
    }

    pub(super) fn run(&mut self, src: &mut dyn Src, out: &mut Vec<u8>) -> Result<bool> {
        let mut bits = std::mem::replace(&mut self.bits, BitIn::new());
        let res = self.run_inner(&mut Rd { b: &mut bits, src });
        self.bits = bits;
        let done = res?;
        self.flush(out, done)?;
        Ok(done)
    }

    fn run_inner(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        if self.finished {
            return Ok(true);
        }
        let stop = self.win.total.saturating_add(CHUNK);
        loop {
            if self.win.total >= stop {
                return Ok(false);
            }
            if !self.in_block || rd.used() >= self.block_end {
                if (self.in_block && self.last_block) || rd.at_end()? {
                    self.finished = true;
                    return Ok(true);
                }
                self.read_block_header(rd)?;
                continue;
            }
            self.symbol(rd)?;
        }
    }

    fn read_block_header(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        rd.align();
        let flags = rd.bits(8)?;
        let stored_sum = rd.bits(8)?;
        let count = ((flags >> 3) & 3) + 1;
        if count == 4 {
            return Err(corrupt("block header size field"));
        }
        let mut sum = 0x5A ^ flags;
        let mut size = 0u64;
        for i in 0..count {
            let b = rd.bits(8)?;
            sum ^= b;
            size |= (b as u64) << (8 * i);
        }
        if sum != stored_sum {
            return Err(corrupt("block header checksum"));
        }
        let last_bits = (flags & 7) as u64 + 1;
        self.block_end = (rd.used() + size * 8 + last_bits).saturating_sub(8);
        self.last_block = flags & 0x40 != 0;
        self.in_block = true;
        if flags & 0x80 != 0 {
            self.read_tables(rd)?;
        } else if !self.tables_read {
            return Err(corrupt("block without Huffman tables"));
        }
        Ok(())
    }

    fn read_tables(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let mut pre = [0u8; BC];
        let mut i = 0usize;
        while i < BC {
            let l = rd.bits(4)? as u8;
            if l == 15 {
                let zeros = rd.bits(4)? as usize;
                if zeros == 0 {
                    pre[i] = 15;
                    i += 1;
                } else {
                    i = (i + zeros + 2).min(BC);
                }
            } else {
                pre[i] = l;
                i += 1;
            }
        }
        let mut code = Huff::new();
        code.build(&pre);
        let dc = if self.wide { DC_V7 } else { DC_V5 };
        let size = NC + dc + LDC + RC;
        let mut table = [0u8; NC + DC_V7 + LDC + RC];
        let mut i = 0usize;
        while i < size {
            let sym = code.decode(rd)?;
            if sym < 16 {
                table[i] = sym as u8;
                i += 1;
            } else if sym < 18 {
                let n = if sym == 16 {
                    rd.bits(3)? + 3
                } else {
                    rd.bits(7)? + 11
                };
                if i == 0 {
                    return Err(corrupt("code length repeat with nothing to repeat"));
                }
                for _ in 0..n {
                    if i >= size {
                        break;
                    }
                    table[i] = table[i - 1];
                    i += 1;
                }
            } else {
                let n = if sym == 18 {
                    rd.bits(3)? + 3
                } else {
                    rd.bits(7)? + 11
                };
                i = (i + n as usize).min(size);
            }
        }
        self.main.build(&table[..NC]);
        self.dist.build(&table[NC..NC + dc]);
        self.low.build(&table[NC + dc..NC + dc + LDC]);
        self.rep.build(&table[NC + dc + LDC..size]);
        self.tables_read = true;
        Ok(())
    }

    fn length(rd: &mut Rd<'_>, slot: u32) -> Result<u32> {
        if slot < 8 {
            return Ok(slot + 2);
        }
        let bits = slot / 4 - 1;
        Ok(2 + ((4 | (slot & 3)) << bits) + rd.bits(bits)?)
    }

    fn symbol(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let sym = self.main.decode(rd)?;
        if sym < 256 {
            return self.win.put(sym as u8);
        }
        if sym >= 262 {
            let mut len = Self::length(rd, sym - 262)?;
            let slot = self.dist.decode(rd)?;
            let mut dist: u64 = 1;
            if slot < 4 {
                dist += slot as u64;
            } else {
                let bits = slot / 2 - 1;
                dist += ((2 | (slot & 1)) as u64) << bits;
                if bits >= 4 {
                    if bits > 4 {
                        dist += rd.bits64(bits - 4)? << 4;
                    }
                    dist += self.low.decode(rd)? as u64;
                } else {
                    dist += rd.bits(bits)? as u64;
                }
            }
            if dist > 0x100 {
                len += 1;
                if dist > 0x2000 {
                    len += 1;
                    if dist > 0x40000 {
                        len += 1;
                    }
                }
            }
            self.old_dist.copy_within(0..3, 1);
            self.old_dist[0] = dist;
            self.last_len = len;
            return self.win.copy(dist, len);
        }
        match sym {
            256 => self.declare_filter(rd),
            257 => {
                if self.last_len != 0 {
                    self.win.copy(self.old_dist[0], self.last_len)?;
                }
                Ok(())
            }
            _ => {
                let n = (sym - 258) as usize;
                let dist = self.old_dist[n];
                self.old_dist.copy_within(0..n, 1);
                self.old_dist[0] = dist;
                let slot = self.rep.decode(rd)?;
                let len = Self::length(rd, slot)?;
                self.last_len = len;
                if dist == 0 {
                    return Err(corrupt("repeated distance before any match"));
                }
                self.win.copy(dist, len)
            }
        }
    }

    fn filter_number(rd: &mut Rd<'_>) -> Result<u64> {
        let count = rd.bits(2)? + 1;
        let mut v = 0u64;
        for i in 0..count {
            v |= (rd.bits(8)? as u64) << (8 * i);
        }
        Ok(v)
    }

    fn declare_filter(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let start = self.win.total + Self::filter_number(rd)?;
        let mut len = Self::filter_number(rd)?;
        if len > MAX_FILTER_BLOCK {
            len = 0;
        }
        let kind = match rd.bits(3)? {
            0 => Kind::Delta(rd.bits(5)? as u8 + 1),
            1 => Kind::E8,
            2 => Kind::E8E9,
            3 => Kind::Arm,
            _ => Kind::None,
        };
        if len > self.win.size() {
            return Err(corrupt("filter block larger than the dictionary"));
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(corrupt("too many pending filters"));
        }
        self.pending.push_back(Pending { start, len, kind });
        Ok(())
    }

    fn flush(&mut self, out: &mut Vec<u8>, all: bool) -> Result<()> {
        let total = self.win.total;
        loop {
            let Some(f) = self.pending.front() else {
                break;
            };
            if f.start < self.flushed || f.len == 0 {
                self.pending.pop_front();
                continue;
            }
            if f.start >= total {
                break;
            }
            self.win.extract(self.flushed, f.start, out)?;
            self.flushed = f.start;
            let end = f.start + f.len;
            if end > total {
                if all {
                    self.pending.pop_front();
                    continue;
                }
                return Ok(());
            }
            let file_off = (f.start - self.member_start) as u32;
            let at = out.len();
            self.win.extract(f.start, end, out)?;
            #[cfg(test)]
            super::rar_bits::probe::hit(match f.kind {
                Kind::Delta(_) => "v50.delta",
                Kind::E8 => "v50.e8",
                Kind::E8E9 => "v50.e8e9",
                Kind::Arm => "v50.arm",
                Kind::None => "v50.unknown",
            });
            match f.kind {
                Kind::Delta(channels) => {
                    let fixed = filter::delta(&out[at..], channels as usize);
                    out.truncate(at);
                    out.extend_from_slice(&fixed);
                }
                Kind::E8 => filter::x86(&mut out[at..], file_off, false, true),
                Kind::E8E9 => filter::x86(&mut out[at..], file_off, true, true),
                Kind::Arm => filter::arm(&mut out[at..], file_off),
                Kind::None => {}
            }
            self.flushed = end;
            self.pending.pop_front();
        }
        if self.flushed < total {
            let upto = match self.pending.front() {
                Some(f) if f.start < total => f.start,
                _ => total,
            };
            self.win.extract(self.flushed, upto, out)?;
            self.flushed = upto;
        }
        if all {
            self.pending.clear();
        }
        Ok(())
    }
}
