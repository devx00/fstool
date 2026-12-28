//! RAR 2.9/3.x/4.x decompressor ("unpack29"): LZ77 + Huffman blocks and
//! PPMd var.H blocks over a 4 MiB window, with post-processing filters
//! declared in the stream. Structure after the format as documented by
//! libarchive's BSD-licensed reader.

#![allow(clippy::while_let_loop)]

use std::collections::VecDeque;

use super::rar_bits::{BitIn, Huff, Rd, Src, Window, corrupt};
use super::rar_filter::{self as filter, Std3};
use super::rar_ppmd::{self as ppmd, Ppmd7};
use super::rar_unp20::{LEN_BASE, LEN_BITS, SHORT_BASE, SHORT_BITS};
use crate::{Error, Result};

const WINDOW: u64 = 0x40_0000;
const WINDOW_MASK: u64 = WINDOW - 1;
const CHUNK: u64 = 64 * 1024;

const NC: usize = 299;
const DC: usize = 60;
const LDC: usize = 17;
const RC: usize = 28;
const BC: usize = 20;
const TABLE: usize = NC + DC + LDC + RC;

/// Size of the filter virtual machine's memory; no filter block is larger.
const VM_MEMORY: u32 = 0x4_0000;
const VM_GLOBAL_ADDR: u32 = 0x3_C000;
const MAX_PROGRAMS: usize = 1024;
const MAX_PENDING: usize = 8192;

/// Distance slot bases and extra-bit counts.
const fn dist_tables() -> ([u32; DC], [u8; DC]) {
    const COUNTS: [u8; 19] = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    let mut base = [0u32; DC];
    let mut bits = [0u8; DC];
    let mut slot = 0;
    let mut dist = 0u32;
    let mut b = 0;
    while b < COUNTS.len() {
        let mut k = 0;
        while k < COUNTS[b] {
            base[slot] = dist;
            bits[slot] = b as u8;
            dist += 1 << b;
            slot += 1;
            k += 1;
        }
        b += 1;
    }
    (base, bits)
}

static DIST: ([u32; DC], [u8; DC]) = dist_tables();

/// RAR's carry-less range coder state for PPMd blocks.
#[derive(Clone, Copy, Default)]
struct RangeState {
    low: u32,
    code: u32,
    range: u32,
}

struct RangeCoder<'a, 'b> {
    st: &'a mut RangeState,
    rd: &'a mut Rd<'b>,
    failed: Option<Error>,
}

impl RangeCoder<'_, '_> {
    fn normalize(&mut self) {
        const TOP: u32 = 1 << 24;
        const BOT: u32 = 1 << 15;
        let st = &mut *self.st;
        for _ in 0..8 {
            if (st.low ^ st.low.wrapping_add(st.range)) >= TOP {
                if st.range >= BOT {
                    return;
                }
                st.range = st.low.wrapping_neg() & (BOT - 1);
            }
            let byte = match self.rd.bits(8) {
                Ok(v) => v,
                Err(e) => {
                    self.failed.get_or_insert(e);
                    return;
                }
            };
            st.code = (st.code << 8) | byte;
            st.range <<= 8;
            st.low <<= 8;
        }
    }
}

impl ppmd::RangeDec for RangeCoder<'_, '_> {
    fn get_threshold(&mut self, total: u32) -> u32 {
        if total == 0 {
            self.failed.get_or_insert_with(|| corrupt("PPMd model"));
            return 0;
        }
        self.st.range /= total;
        if self.st.range == 0 {
            self.failed.get_or_insert_with(|| corrupt("PPMd range"));
            return 0;
        }
        self.st.code.wrapping_sub(self.st.low) / self.st.range
    }

    fn decode(&mut self, start: u32, size: u32) {
        self.st.low = self.st.low.wrapping_add(start.wrapping_mul(self.st.range));
        self.st.range = self.st.range.wrapping_mul(size);
        self.normalize();
    }

    fn decode_bit(&mut self, size0: u32) -> u32 {
        const BIN_SCALE: u32 = 1 << 14;
        let value = self.get_threshold(BIN_SCALE);
        if value < size0 {
            self.decode(0, size0);
            0
        } else {
            self.decode(size0, BIN_SCALE.saturating_sub(size0));
            1
        }
    }

    fn err(&self) -> bool {
        self.failed.is_some()
    }
}

struct Program {
    kind: Std3,
    /// Block length of the last use, reused when a declaration omits it.
    last_len: u32,
    uses: u32,
}

struct Pending {
    start: u64,
    len: u32,
    kind: Std3,
    regs: [u32; 7],
}

pub(super) struct Unpack29 {
    win: Window,
    bits: BitIn,
    flushed: u64,
    member_start: u64,

    main: Huff,
    dist: Huff,
    low: Huff,
    rep: Huff,
    lengths: [u8; TABLE],
    /// LZ tables carry over into the next solid member.
    tables_read: bool,
    old_dist: [u32; 4],
    last_len: u32,
    prev_low: u32,
    low_repeat: u32,

    ppm_block: bool,
    model: Option<Box<Ppmd7>>,
    escape: u8,
    range: RangeState,

    programs: Vec<Program>,
    last_program: usize,
    pending: VecDeque<Pending>,

    need_header: bool,
    finished: bool,
}

impl Unpack29 {
    pub(super) fn new() -> Self {
        Self {
            win: Window::new(WINDOW),
            bits: BitIn::new(),
            flushed: 0,
            member_start: 0,
            main: Huff::new(),
            dist: Huff::new(),
            low: Huff::new(),
            rep: Huff::new(),
            lengths: [0; TABLE],
            tables_read: false,
            old_dist: [0; 4],
            last_len: 0,
            prev_low: 0,
            low_repeat: 0,
            ppm_block: false,
            model: None,
            escape: 2,
            range: RangeState::default(),
            programs: Vec::new(),
            last_program: 0,
            pending: VecDeque::new(),
            need_header: true,
            finished: false,
        }
    }

    pub(super) fn begin(&mut self, solid: bool) {
        if !solid {
            self.win = Window::new(WINDOW);
            self.tables_read = false;
            self.lengths = [0; TABLE];
            self.old_dist = [0; 4];
            self.last_len = 0;
            self.prev_low = 0;
            self.low_repeat = 0;
            self.ppm_block = false;
            self.escape = 2;
            self.model = None;
            self.programs.clear();
            self.last_program = 0;
        }
        // Scheduled filters never span a member boundary.
        self.pending.clear();
        self.bits.reset();
        self.flushed = self.win.total;
        self.member_start = self.win.total;
        self.need_header = !self.tables_read;
        self.finished = false;
    }

    pub(super) fn run(&mut self, src: &mut dyn Src, out: &mut Vec<u8>) -> Result<bool> {
        let mut bits = std::mem::replace(&mut self.bits, BitIn::new());
        let res = self.run_inner(&mut Rd { b: &mut bits, src });
        self.bits = bits;
        match res {
            Ok(done) => {
                self.flush(out, done)?;
                Ok(done)
            }
            Err(e) => {
                // Hand out what decoded cleanly before the damage.
                self.pending.clear();
                let _ = self.flush(out, true);
                Err(e)
            }
        }
    }

    fn run_inner(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        if self.finished {
            return Ok(true);
        }
        let stop = self.win.total.saturating_add(CHUNK);
        if self.need_header {
            self.read_header(rd)?;
            self.need_header = false;
        }
        loop {
            if self.win.total >= stop {
                return Ok(false);
            }
            if rd.at_end()? {
                self.finished = true;
                return Ok(true);
            }
            let more = if self.ppm_block {
                self.ppm_step(rd)?
            } else {
                self.lz_step(rd)?
            };
            if !more {
                self.finished = true;
                return Ok(true);
            }
        }
    }

    /// Block header: byte-aligned, then either a PPMd block description
    /// or the Huffman tables of an LZ block.
    fn read_header(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        rd.align();
        if rd.bits(1)? != 0 {
            return self.read_ppm_header(rd);
        }
        self.ppm_block = false;
        self.prev_low = 0;
        self.low_repeat = 0;
        if rd.bits(1)? == 0 {
            self.lengths = [0; TABLE];
        }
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
        let mut table = [0u8; TABLE];
        let mut i = 0usize;
        while i < TABLE {
            let sym = code.decode(rd)?;
            if sym < 16 {
                table[i] = (sym as u8 + self.lengths[i]) & 15;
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
                    if i >= TABLE {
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
                i = (i + n as usize).min(TABLE);
            }
        }
        self.main.build(&table[..NC]);
        self.dist.build(&table[NC..NC + DC]);
        self.low.build(&table[NC + DC..NC + DC + LDC]);
        self.rep.build(&table[NC + DC + LDC..]);
        self.lengths = table;
        self.tables_read = true;
        Ok(())
    }

    fn read_ppm_header(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let flags = rd.bits(7)?;
        // A PPMd block leaves no LZ tables in effect: the next member
        // starts with its own block header.
        self.tables_read = false;
        let mut arena_mb = 0u32;
        if flags & 0x20 != 0 {
            arena_mb = rd.bits(8)? + 1;
        }
        if flags & 0x40 != 0 {
            self.escape = rd.bits(8)? as u8;
        }
        // The range coder starts on the bytes right after the header.
        rd.align();
        let mut code = 0u32;
        for _ in 0..4 {
            code = (code << 8) | rd.bits(8)?;
        }
        self.range = RangeState {
            low: 0,
            code,
            range: u32::MAX,
        };
        if flags & 0x20 != 0 {
            let mut order = (flags & 0x1F) + 1;
            if order > 16 {
                order = 16 + (order - 16) * 3;
            }
            if order < 2 {
                self.model = None;
                return Err(corrupt("PPMd model order"));
            }
            // Drop the old arena first so two are never alive at once.
            self.model = None;
            let mut m = Ppmd7::new(arena_mb << 20).map_err(|e| match e {
                ppmd::Error::Unsupported => {
                    Error::Unsupported("rar: PPMd model does not fit in memory".into())
                }
                _ => corrupt("PPMd model size"),
            })?;
            m.init(order);
            self.model = Some(Box::new(m));
        } else if self.model.is_none() {
            return Err(corrupt(
                "PPMd block continues a model that was never set up",
            ));
        }
        #[cfg(test)]
        super::rar_bits::probe::hit(if flags & 0x20 != 0 {
            "v29.ppm_block"
        } else {
            "v29.ppm_continue"
        });
        self.ppm_block = true;
        Ok(())
    }

    fn ppm_byte(&mut self, rd: &mut Rd<'_>) -> Result<u8> {
        let model = self
            .model
            .as_deref_mut()
            .ok_or_else(|| corrupt("PPMd block without a model"))?;
        let mut rc = RangeCoder {
            st: &mut self.range,
            rd,
            failed: None,
        };
        let sym = model.decode_symbol(&mut rc);
        if let Some(e) = rc.failed {
            return Err(e);
        }
        sym.map_err(|_| corrupt("PPMd data"))
    }

    /// One PPMd symbol or escape sequence; `Ok(false)` ends the member.
    fn ppm_step(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        let ch = self.ppm_byte(rd)?;
        if ch != self.escape {
            self.win.put(ch)?;
            return Ok(true);
        }
        match self.ppm_byte(rd)? {
            0 => {
                self.read_header(rd)?;
            }
            2 => return Ok(false),
            3 => {
                let first = self.ppm_byte(rd)?;
                let len = match (first & 7) + 1 {
                    7 => self.ppm_byte(rd)? as usize + 7,
                    8 => {
                        let hi = self.ppm_byte(rd)? as usize;
                        hi << 8 | self.ppm_byte(rd)? as usize
                    }
                    n => n as usize,
                };
                let mut code = Vec::with_capacity(len);
                for _ in 0..len {
                    code.push(self.ppm_byte(rd)?);
                }
                self.declare_filter(first, &code)?;
            }
            4 => {
                let mut dist = 0u32;
                for _ in 0..3 {
                    dist = (dist << 8) | self.ppm_byte(rd)? as u32;
                }
                let len = self.ppm_byte(rd)? as u32;
                self.win.copy(dist as u64 + 2, len + 32)?;
            }
            5 => {
                let len = self.ppm_byte(rd)? as u32;
                self.win.copy(1, len + 4)?;
            }
            _ => self.win.put(self.escape)?,
        }
        Ok(true)
    }

    fn push_dist(&mut self, dist: u32) {
        self.old_dist.copy_within(0..3, 1);
        self.old_dist[0] = dist;
    }

    /// One LZ symbol; `Ok(false)` ends the member.
    fn lz_step(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        let sym = self.main.decode(rd)? as usize;
        if sym < 256 {
            self.win.put(sym as u8)?;
            return Ok(true);
        }
        if sym >= 271 {
            let n = (sym - 271).min(27);
            let mut len = LEN_BASE[n] as u32 + 3 + rd.bits(LEN_BITS[n] as u32)?;
            let slot = (self.dist.decode(rd)? as usize).min(DC - 1);
            let mut dist = DIST.0[slot] + 1;
            let bits = DIST.1[slot] as u32;
            if bits > 0 {
                if slot > 9 {
                    if bits > 4 {
                        dist += rd.bits(bits - 4)? << 4;
                    }
                    if self.low_repeat > 0 {
                        self.low_repeat -= 1;
                        dist += self.prev_low;
                    } else {
                        let low = self.low.decode(rd)?;
                        if low == 16 {
                            self.low_repeat = 15;
                            dist += self.prev_low;
                        } else {
                            dist += low;
                            self.prev_low = low;
                        }
                    }
                } else {
                    dist += rd.bits(bits)?;
                }
            }
            if dist >= 0x2000 {
                len += 1;
                if dist >= 0x40000 {
                    len += 1;
                }
            }
            self.push_dist(dist);
            self.last_len = len;
            self.win.copy(dist as u64, len)?;
            return Ok(true);
        }
        match sym {
            256 => {
                // End of block: either the member ends here, or new
                // tables follow.
                if rd.bits(1)? != 0 {
                    self.read_header(rd)?;
                    return Ok(true);
                }
                let new_table = rd.bits(1)? != 0;
                self.tables_read = !new_table;
                return Ok(false);
            }
            257 => {
                let first = rd.bits(8)? as u8;
                let len = match (first & 7) + 1 {
                    7 => rd.bits(8)? as usize + 7,
                    8 => rd.bits(16)? as usize,
                    n => n as usize,
                };
                let mut code = Vec::with_capacity(len);
                for _ in 0..len {
                    code.push(rd.bits(8)? as u8);
                }
                self.declare_filter(first, &code)?;
            }
            258 => {
                if self.last_len != 0 {
                    self.win.copy(self.old_dist[0] as u64, self.last_len)?;
                }
            }
            259..=262 => {
                let n = sym - 259;
                let dist = self.old_dist[n];
                self.old_dist.copy_within(0..n, 1);
                self.old_dist[0] = dist;
                let l = (self.rep.decode(rd)? as usize).min(27);
                let len = LEN_BASE[l] as u32 + 2 + rd.bits(LEN_BITS[l] as u32)?;
                self.last_len = len;
                if dist == 0 {
                    return Err(corrupt("repeated distance before any match"));
                }
                self.win.copy(dist as u64, len)?;
            }
            _ => {
                let n = sym - 263;
                let dist = SHORT_BASE[n] as u32 + 1 + rd.bits(SHORT_BITS[n] as u32)?;
                self.push_dist(dist);
                self.last_len = 2;
                self.win.copy(dist as u64, 2)?;
            }
        }
        Ok(true)
    }

    /// Parse a filter declaration: which program, where its block starts
    /// and how long it is, and the program's registers.
    fn declare_filter(&mut self, first: u8, code: &[u8]) -> Result<()> {
        let mut r = MemBits { data: code, bit: 0 };
        let num = if first & 0x80 != 0 {
            let n = r.number()?;
            if n == 0 {
                self.pending.clear();
                self.programs.clear();
                0
            } else {
                (n - 1) as usize
            }
        } else {
            self.last_program
        };
        if num > self.programs.len() || num >= MAX_PROGRAMS {
            return Err(corrupt("filter program number"));
        }
        self.last_program = num;
        let is_new = num == self.programs.len();

        let mut start = r.number()? as u64;
        if first & 0x40 != 0 {
            start += 258;
        }
        let start = self.win.total + (start & WINDOW_MASK);
        let len = if first & 0x20 != 0 {
            r.number()?
        } else {
            self.programs.get(num).map(|p| p.last_len).unwrap_or(0)
        };
        if len > VM_MEMORY {
            return Err(corrupt("filter block larger than the filter memory"));
        }
        let uses = match self.programs.get_mut(num) {
            Some(p) => {
                p.uses += 1;
                p.uses
            }
            None => 0,
        };
        let mut regs = [0u32, 0, 0, VM_GLOBAL_ADDR, len, uses, 0];
        if first & 0x10 != 0 {
            let mask = r.bits(7)?;
            for (i, reg) in regs.iter_mut().enumerate() {
                if mask & (1 << i) != 0 {
                    *reg = r.number()?;
                }
            }
        }
        if is_new {
            let size = r.number()? as usize;
            if size == 0 || size > 0x10000 {
                return Err(corrupt("filter program size"));
            }
            let mut prog = Vec::with_capacity(size);
            for _ in 0..size {
                prog.push(r.bits(8)? as u8);
            }
            // The first byte is the XOR of the rest.
            let sum = prog.iter().skip(1).fold(0u8, |a, b| a ^ b);
            if prog.first() != Some(&sum) {
                return Err(corrupt("filter program checksum"));
            }
            let kind = Std3::identify(&prog).ok_or_else(|| {
                Error::Unsupported(
                    "rar: archive uses a filter program that is not one of the standard RAR filters"
                        .into(),
                )
            })?;
            self.programs.push(Program {
                kind,
                last_len: len,
                uses: 0,
            });
        }
        let prog = self
            .programs
            .get_mut(num)
            .ok_or_else(|| corrupt("filter program number"))?;
        prog.last_len = len;
        let kind = prog.kind;
        // Optional global data only feeds programs that are not standard.
        if self.pending.len() >= MAX_PENDING {
            return Err(corrupt("too many pending filters"));
        }
        self.pending.push_back(Pending {
            start,
            len,
            kind,
            regs,
        });
        Ok(())
    }

    fn apply(f: &Pending, data: Vec<u8>, file_off: u32) -> Vec<u8> {
        // Standard programs take the data size from register 4.
        let size = f.regs[4] as usize;
        if size != data.len() {
            return data;
        }
        match f.kind {
            Std3::E8 | Std3::E8E9 => {
                let mut d = data;
                filter::x86(&mut d, file_off, f.kind == Std3::E8E9, false);
                d
            }
            Std3::Itanium => {
                let mut d = data;
                filter::itanium(&mut d, file_off);
                d
            }
            Std3::Delta => filter::delta(&data, f.regs[0] as usize),
            Std3::Rgb => filter::rgb(&data, f.regs[0] as usize, f.regs[1] as usize),
            Std3::Audio => filter::audio(&data, f.regs[0] as usize),
            Std3::Upcase => filter::upcase(&data),
        }
    }

    /// Move decoded bytes to `out`, running the filters whose blocks are
    /// complete. With `all`, incomplete filters are abandoned.
    fn flush(&mut self, out: &mut Vec<u8>, all: bool) -> Result<()> {
        let total = self.win.total;
        loop {
            let Some(f) = self.pending.front() else {
                break;
            };
            if f.start < self.flushed {
                // Overlaps data already handed out: nothing left to filter.
                self.pending.pop_front();
                continue;
            }
            if f.start >= total {
                break;
            }
            self.win.extract(self.flushed, f.start, out)?;
            self.flushed = f.start;
            let end = f.start + f.len as u64;
            if end > total {
                if all {
                    self.pending.pop_front();
                    continue;
                }
                return Ok(());
            }
            let (start, len) = (f.start, f.len);
            let file_off = (start - self.member_start) as u32;
            let mut data = Vec::with_capacity(len as usize);
            self.win.extract(start, end, &mut data)?;
            // Filters stacked on the same block run one after another.
            while let Some(f) = self.pending.front() {
                if f.start != start || f.len != len {
                    break;
                }
                #[cfg(test)]
                super::rar_bits::probe::hit(match f.kind {
                    Std3::E8 => "v29.e8",
                    Std3::E8E9 => "v29.e8e9",
                    Std3::Itanium => "v29.itanium",
                    Std3::Delta => "v29.delta",
                    Std3::Rgb => "v29.rgb",
                    Std3::Audio => "v29.audio",
                    Std3::Upcase => "v29.upcase",
                });
                data = Self::apply(f, data, file_off);
                self.pending.pop_front();
            }
            out.extend_from_slice(&data);
            self.flushed = end;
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

/// MSB-first bit reader over a filter declaration.
struct MemBits<'a> {
    data: &'a [u8],
    bit: usize,
}

impl MemBits<'_> {
    fn bits(&mut self, n: u32) -> Result<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = self
                .data
                .get(self.bit / 8)
                .ok_or_else(|| corrupt("filter declaration ends early"))?;
            v = (v << 1) | ((byte >> (7 - self.bit % 8)) & 1) as u32;
            self.bit += 1;
        }
        Ok(v)
    }

    /// The filter machine's variable-length number.
    fn number(&mut self) -> Result<u32> {
        Ok(match self.bits(2)? {
            0 => self.bits(4)?,
            1 => {
                let v = self.bits(8)?;
                if v >= 16 {
                    v
                } else {
                    0xFFFF_FF00 | (v << 4) | self.bits(4)?
                }
            }
            2 => self.bits(16)?,
            _ => self.bits(32)?,
        })
    }
}
