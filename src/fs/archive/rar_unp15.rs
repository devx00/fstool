//! RAR 1.3/1.5 decompressor ("unpack15").
//!
//! An LZ77 coder with a 64 KiB window whose literals, match places and
//! flag bytes go through adaptive, move-to-front style frequency tables
//! and a handful of fixed prefix codes selected by running averages. The
//! format has no end marker: decoding stops at the declared size. Written
//! from the behaviour of the format (the fixed code tables below are format
//! constants), not from any other implementation's source.

use super::rar_bits::{BitIn, Rd, Src, Window};
use crate::Result;

const WINDOW: u64 = 0x10000;
/// Output handed back per call.
const CHUNK: u64 = 16 * 1024;

/// One fixed prefix code: codes of length `start` first, each next length
/// beginning where `bounds` says, and `base[len]` numbering the values.
struct Code {
    start: u32,
    bounds: &'static [u32],
    base: [u32; 13],
}

static LEN_A: Code = Code {
    start: 2,
    bounds: &[
        0x8000, 0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf200, 0xffff,
    ],
    base: [0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32],
};
static LEN_B: Code = Code {
    start: 3,
    bounds: &[
        0xa000, 0xc000, 0xd000, 0xe000, 0xea00, 0xee00, 0xf000, 0xf200, 0xf240, 0xffff,
    ],
    base: [0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36],
};
static PLACE_0: Code = Code {
    start: 4,
    bounds: &[
        0x8000, 0xc000, 0xe000, 0xf200, 0xf200, 0xf200, 0xf200, 0xf200, 0xffff,
    ],
    base: [0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33],
};
static PLACE_1: Code = Code {
    start: 5,
    bounds: &[
        0x2000, 0xc000, 0xe000, 0xf000, 0xf200, 0xf200, 0xf7e0, 0xffff,
    ],
    base: [0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127],
};
static PLACE_2: Code = Code {
    start: 5,
    bounds: &[
        0x1000, 0x2400, 0x8000, 0xc000, 0xfa00, 0xffff, 0xffff, 0xffff,
    ],
    base: [0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0],
};
static PLACE_3: Code = Code {
    start: 6,
    bounds: &[0x800, 0x2400, 0xee00, 0xfe80, 0xffff, 0xffff, 0xffff],
    base: [0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0],
};
static PLACE_4: Code = Code {
    start: 8,
    bounds: &[0xff00, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff],
    base: [0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0],
};

/// Short-match selector codes: bit length and left-aligned pattern. Entry
/// `var` of each set is one bit longer while the `long_code` toggle is on.
struct ShortCode {
    len: [u32; 15],
    pat: [u32; 15],
    var: usize,
}

static SHORT_A: ShortCode = ShortCode {
    len: [1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4],
    pat: [
        0, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
    ],
    var: 1,
};
static SHORT_B: ShortCode = ShortCode {
    len: [2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4],
    pat: [
        0, 0x40, 0x60, 0xa0, 0xd0, 0xe0, 0xf0, 0xf8, 0xfc, 0xc0, 0x80, 0x90, 0x98, 0x9c, 0xb0,
    ],
    var: 3,
};

/// An adaptive table: 256 entries of `value << 8 | rank`, plus for each
/// rank the place its next promotion goes to.
struct Adaptive {
    set: [u16; 256],
    place: [u8; 256],
}

impl Adaptive {
    fn new() -> Self {
        Self {
            set: [0; 256],
            place: [0; 256],
        }
    }

    /// Re-rank after a counter saturates: eight bands of 32 entries.
    fn rebalance(&mut self) {
        for (i, v) in self.set.iter_mut().enumerate() {
            *v = (*v & 0xFF00) | (7 - (i / 32)) as u16;
        }
        self.place = [0; 256];
        for rank in 0..7usize {
            self.place[rank] = ((7 - rank) * 32) as u8;
        }
    }
}

pub(super) struct Unpack15 {
    win: Window,
    bits: BitIn,
    /// Window position up to which output was handed out.
    flushed: u64,
    /// Window position where the current member ends.
    end: u64,

    lit: Adaptive,
    far: Adaptive,
    flags: Adaptive,
    near: [u8; 256],

    flag_buf: u32,
    flags_left: i32,
    literal_run: bool,
    repeat_count: u32,
    literals_in_row: u32,
    long_code: u32,
    avg_lit_place: u32,
    avg_far_place: u32,
    avg_short_len: u32,
    avg_long_len: u32,
    avg_zero_len: u32,
    len_bonus_dist: u32,
    lit_weight: u32,
    match_weight: u32,

    old_dist: [u32; 4],
    old_at: usize,
    last_dist: u32,
    last_len: u32,
    fresh: bool,
}

impl Unpack15 {
    pub(super) fn new() -> Self {
        let mut d = Self {
            win: Window::new(WINDOW),
            bits: BitIn::new(),
            flushed: 0,
            end: 0,
            lit: Adaptive::new(),
            far: Adaptive::new(),
            flags: Adaptive::new(),
            near: [0; 256],
            flag_buf: 0,
            flags_left: 0,
            literal_run: false,
            repeat_count: 0,
            literals_in_row: 0,
            long_code: 0,
            avg_lit_place: 0,
            avg_far_place: 0,
            avg_short_len: 0,
            avg_long_len: 0,
            avg_zero_len: 0,
            len_bonus_dist: 0,
            lit_weight: 0,
            match_weight: 0,
            old_dist: [0; 4],
            old_at: 0,
            last_dist: 0,
            last_len: 0,
            fresh: true,
        };
        d.reset_model();
        d
    }

    fn reset_model(&mut self) {
        self.win = Window::new(WINDOW);
        self.flushed = 0;
        self.avg_far_place = 0;
        self.avg_short_len = 0;
        self.avg_long_len = 0;
        self.avg_zero_len = 0;
        self.literals_in_row = 0;
        self.long_code = 0;
        self.avg_lit_place = 0x3500;
        self.len_bonus_dist = 0x2001;
        self.lit_weight = 0x80;
        self.match_weight = 0x80;
        self.old_dist = [0; 4];
        self.old_at = 0;
        self.last_dist = 0;
        self.last_len = 0;
        for i in 0..256usize {
            self.lit.set[i] = (i as u16) << 8;
            self.far.set[i] = (i as u16) << 8;
            self.near[i] = i as u8;
            self.flags.set[i] = ((i as u16).wrapping_neg() & 0xFF) << 8;
        }
        self.lit.place = [0; 256];
        self.flags.place = [0; 256];
        self.far.rebalance();
    }

    /// Start the next member. A solid member continues the window and the
    /// adaptive tables of the one before it.
    pub(super) fn begin(&mut self, unp_size: u64, solid: bool) {
        if !solid {
            self.reset_model();
        }
        self.bits.reset();
        self.flushed = self.win.total;
        self.end = self.win.total.saturating_add(unp_size);
        self.flag_buf = 0;
        self.flags_left = 0;
        self.literal_run = false;
        self.repeat_count = 0;
        self.fresh = true;
    }

    /// Decode some output into `out`; `Ok(true)` once the member is done.
    pub(super) fn run(&mut self, src: &mut dyn Src, out: &mut Vec<u8>) -> Result<bool> {
        let mut bits = std::mem::replace(&mut self.bits, BitIn::new());
        let res = self.run_inner(&mut Rd { b: &mut bits, src });
        self.bits = bits;
        let done = res?;
        let upto = self.win.total;
        self.win.extract(self.flushed, upto, out)?;
        self.flushed = upto;
        Ok(done)
    }

    fn run_inner(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        let stop = self.win.total.saturating_add(CHUNK);
        if self.fresh {
            self.fresh = false;
            if self.win.total < self.end {
                self.load_flags(rd)?;
                self.flags_left = 8;
            }
        }
        while self.win.total < self.end {
            if self.win.total >= stop {
                return Ok(false);
            }
            if rd.at_end()? {
                return Ok(true);
            }
            if self.literal_run {
                self.literal(rd)?;
                continue;
            }
            if self.next_flag(rd)? {
                if self.match_weight > self.lit_weight {
                    self.long_match(rd)?;
                } else {
                    self.literal(rd)?;
                }
            } else if self.next_flag(rd)? {
                if self.match_weight > self.lit_weight {
                    self.literal(rd)?;
                } else {
                    self.long_match(rd)?;
                }
            } else {
                self.short_match(rd)?;
            }
        }
        Ok(true)
    }

    fn next_flag(&mut self, rd: &mut Rd<'_>) -> Result<bool> {
        self.flags_left -= 1;
        if self.flags_left < 0 {
            self.load_flags(rd)?;
            self.flags_left = 7;
        }
        let set = self.flag_buf & 0x80 != 0;
        self.flag_buf <<= 1;
        Ok(set)
    }

    fn number(rd: &mut Rd<'_>, code: &Code) -> Result<u32> {
        let v = rd.peek(16)? & 0xFFF0;
        let mut len = code.start;
        let mut below = 0u32;
        for &b in code.bounds {
            if b > v {
                break;
            }
            below = b;
            len += 1;
        }
        rd.skip(len)?;
        let base = code.base.get(len as usize).copied().unwrap_or(0);
        Ok(((v - below) >> (16 - len.min(16))) + base)
    }

    fn load_flags(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let at = (Self::number(rd, &PLACE_2)? & 0xFF) as usize;
        let (value, to) = loop {
            let v = self.flags.set[at];
            self.flag_buf = (v >> 8) as u32;
            let rank = (v & 0xFF) as usize;
            let to = self.flags.place[rank] as usize;
            self.flags.place[rank] = self.flags.place[rank].wrapping_add(1);
            let bumped = v.wrapping_add(1);
            if bumped & 0xFF != 0 {
                break (bumped, to);
            }
            self.flags.rebalance();
        };
        self.flags.set[at] = self.flags.set[to];
        self.flags.set[to] = value;
        Ok(())
    }

    fn copy(&mut self, dist: u32, len: u32) -> Result<()> {
        // A zero distance addresses the byte a whole window back.
        let dist = if dist == 0 { WINDOW } else { dist as u64 };
        self.win.copy(dist.min(WINDOW), len)
    }

    fn remember(&mut self, dist: u32, len: u32) {
        self.old_dist[self.old_at] = dist;
        self.old_at = (self.old_at + 1) & 3;
        self.last_dist = dist;
        self.last_len = len;
    }

    fn literal(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        let raw = rd.peek(16)?;
        let code = match self.avg_lit_place {
            p if p > 0x75ff => &PLACE_4,
            p if p > 0x5dff => &PLACE_3,
            p if p > 0x35ff => &PLACE_2,
            p if p > 0x0dff => &PLACE_1,
            _ => &PLACE_0,
        };
        let mut at = Self::number(rd, code)? & 0xFF;
        if self.literal_run {
            if at == 0 && raw > 0xFFF {
                at = 0x100;
            }
            if at == 0 {
                // Escape out of the literal run.
                if rd.bits(1)? != 0 {
                    self.literals_in_row = 0;
                    self.literal_run = false;
                    return Ok(());
                }
                let len = if rd.bits(1)? != 0 { 4 } else { 3 };
                let hi = Self::number(rd, &PLACE_2)?;
                let dist = (hi << 5) | rd.bits(5)?;
                return self.copy(dist, len);
            }
            at -= 1;
        } else {
            let n = self.literals_in_row;
            self.literals_in_row += 1;
            if n >= 16 && self.flags_left == 0 {
                self.literal_run = true;
                #[cfg(test)]
                super::rar_bits::probe::hit("v15.literal_run");
            }
        }
        let at = (at & 0xFF) as usize;
        self.avg_lit_place += at as u32;
        self.avg_lit_place -= self.avg_lit_place >> 8;
        self.lit_weight += 16;
        if self.lit_weight > 0xFF {
            self.lit_weight = 0x90;
            self.match_weight >>= 1;
        }
        self.win.put((self.lit.set[at] >> 8) as u8)?;
        let (value, to) = loop {
            let v = self.lit.set[at];
            let rank = (v & 0xFF) as usize;
            let to = self.lit.place[rank] as usize;
            self.lit.place[rank] = self.lit.place[rank].wrapping_add(1);
            let bumped = v.wrapping_add(1);
            if bumped & 0xFF <= 0xA1 {
                break (bumped, to);
            }
            self.lit.rebalance();
        };
        self.lit.set[at] = self.lit.set[to];
        self.lit.set[to] = value;
        Ok(())
    }

    fn long_match(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        self.literals_in_row = 0;
        self.match_weight += 16;
        if self.match_weight > 0xFF {
            self.match_weight = 0x90;
            self.lit_weight >>= 1;
        }
        let was_long = self.avg_long_len;

        let raw = rd.peek(16)?;
        let mut len = if self.avg_long_len >= 122 {
            Self::number(rd, &LEN_B)?
        } else if self.avg_long_len >= 64 {
            Self::number(rd, &LEN_A)?
        } else if raw < 0x100 {
            // Eight zero bits escape to a length given by the next byte.
            rd.skip(16)?;
            raw
        } else {
            // Unary: the count of leading zero bits.
            let zeros = (raw << 16).leading_zeros();
            rd.skip(zeros + 1)?;
            zeros
        };
        self.avg_long_len += len;
        self.avg_long_len -= self.avg_long_len >> 5;

        let code = match self.avg_far_place {
            p if p > 0x28ff => &PLACE_2,
            p if p > 0x6ff => &PLACE_1,
            _ => &PLACE_0,
        };
        let place = Self::number(rd, code)?;
        self.avg_far_place += place;
        self.avg_far_place -= self.avg_far_place >> 8;
        let at = (place & 0xFF) as usize;
        let (value, to) = loop {
            let v = self.far.set[at];
            let rank = (v & 0xFF) as usize;
            let to = self.far.place[rank] as usize;
            self.far.place[rank] = self.far.place[rank].wrapping_add(1);
            let bumped = v.wrapping_add(1);
            if bumped & 0xFF != 0 {
                break (bumped, to);
            }
            self.far.rebalance();
        };
        self.far.set[at] = self.far.set[to];
        self.far.set[to] = value;

        let dist = ((value as u32 & 0xFF00) | rd.bits(7)? << 1) >> 1;

        let was_zero = self.avg_zero_len;
        if len != 1 && len != 4 {
            if len == 0 && dist <= self.len_bonus_dist {
                self.avg_zero_len += 1;
                self.avg_zero_len -= self.avg_zero_len >> 8;
            } else if self.avg_zero_len > 0 {
                self.avg_zero_len -= 1;
            }
        }
        len += 3;
        if dist >= self.len_bonus_dist {
            len += 1;
        }
        if dist <= 256 {
            len += 8;
        }
        self.len_bonus_dist =
            if was_zero > 0xb0 || (self.avg_lit_place >= 0x2a00 && was_long < 0x40) {
                0x7f00
            } else {
                0x2001
            };
        self.remember(dist, len);
        self.copy(dist, len)
    }

    fn short_match(&mut self, rd: &mut Rd<'_>) -> Result<()> {
        self.literals_in_row = 0;
        if self.repeat_count == 2 {
            if rd.bits(1)? != 0 {
                return self.copy(self.last_dist, self.last_len);
            }
            self.repeat_count = 0;
        }
        let raw = rd.peek(8)?;
        let set = if self.avg_short_len < 37 {
            &SHORT_A
        } else {
            &SHORT_B
        };
        let mut sel = 0usize;
        let mut sel_len = 0u32;
        for i in 0..15 {
            let l = set.len[i] + if i == set.var { self.long_code } else { 0 };
            if (raw ^ set.pat[i]) & !(0xFFu32 >> l) & 0xFF == 0 {
                sel = i;
                sel_len = l;
                break;
            }
        }
        if sel_len == 0 {
            // Unreachable with a complete code; consume a byte so a damaged
            // stream cannot stall.
            sel_len = 8;
            sel = 8;
        }
        rd.skip(sel_len)?;

        if sel >= 9 {
            if sel == 9 {
                self.repeat_count += 1;
                return self.copy(self.last_dist, self.last_len);
            }
            self.repeat_count = 0;
            if sel == 14 {
                let len = Self::number(rd, &LEN_B)? + 5;
                let dist = rd.bits(15)? | 0x8000;
                self.last_len = len;
                self.last_dist = dist;
                return self.copy(dist, len);
            }
            let dist = self.old_dist[(self.old_at.wrapping_sub(sel - 9)) & 3];
            let mut len = Self::number(rd, &LEN_A)? + 2;
            if len == 0x101 && sel == 10 {
                self.long_code ^= 1;
                return Ok(());
            }
            if dist > 256 {
                len += 1;
            }
            if dist >= self.len_bonus_dist {
                len += 1;
            }
            self.remember(dist, len);
            return self.copy(dist, len);
        }

        self.repeat_count = 0;
        self.avg_short_len += sel as u32;
        self.avg_short_len -= self.avg_short_len >> 4;
        let at = (Self::number(rd, &PLACE_2)? & 0xFF) as usize;
        let dist = self.near[at] as u32;
        if at > 0 {
            self.near.swap(at, at - 1);
        }
        let len = sel as u32 + 2;
        let dist = dist + 1;
        self.remember(dist, len);
        self.copy(dist, len)
    }
}
