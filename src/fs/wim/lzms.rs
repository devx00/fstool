//! LZMS, the compression format of solid WIM resources (ESD files).
//!
//! Microsoft has not published the format. This decoder is written from
//! the prose description that accompanies wimlib's LZMS decompressor and
//! from the format's constants; the Huffman code construction follows the
//! algorithm of wimlib's MIT-licensed `compress_common.c` (Eric Biggers),
//! which the format requires to be reproduced exactly.
//!
//! A chunk is a sequence of 16-bit little-endian units read from both
//! ends: a binary range coder runs forwards and selects the item types, a
//! bit stream runs backwards and carries Huffman symbols and verbatim
//! bits. Items are literals, LZ matches and delta matches; each match kind
//! keeps a queue of three recent sources whose updates lag one item. Five
//! adaptive Huffman codes are rebuilt from running symbol counts. The
//! output is finally passed through the inverse of an x86 address filter.

use super::huff::{CodecResult, Huff, lz_copy};
use std::sync::LazyLock;

const MAX_CODEWORD_LEN: usize = 15;
const NUM_LENGTH_SYMS: usize = 54;
const NUM_OFFSET_SYMS: usize = 799;
const NUM_DELTA_POWERS: usize = 8;

/// Largest buffer the format can describe.
pub(super) const MAX_CHUNK: u32 = 1 << 30;

/// (extra bits, number of consecutive slots) for the offset slots.
const OFFSET_RUNS: [(u8, u16); 21] = [
    (0, 8),
    (2, 9),
    (3, 7),
    (4, 10),
    (5, 15),
    (6, 15),
    (7, 20),
    (8, 20),
    (9, 30),
    (10, 33),
    (11, 40),
    (12, 42),
    (13, 45),
    (14, 60),
    (15, 73),
    (16, 80),
    (17, 85),
    (18, 95),
    (19, 105),
    (20, 6),
    (30, 1),
];
/// The same for the length slots.
const LENGTH_RUNS: [(u8, u16); 13] = [
    (0, 26),
    (1, 4),
    (2, 6),
    (3, 4),
    (4, 5),
    (5, 2),
    (6, 1),
    (7, 1),
    (8, 1),
    (9, 1),
    (10, 1),
    (16, 1),
    (30, 1),
];

/// Slot tables: `base[slot]` is the smallest value of the slot and
/// `bits[slot]` the number of verbatim bits that follow its symbol.
struct Slots {
    base: Vec<u32>,
    bits: Vec<u8>,
}

impl Slots {
    fn new(runs: &[(u8, u16)]) -> Self {
        let (mut base, mut bits) = (Vec::new(), Vec::new());
        let mut next = 1u32;
        for &(b, count) in runs {
            for _ in 0..count {
                base.push(next);
                bits.push(b);
                next = next.saturating_add(1 << b);
            }
        }
        Self { base, bits }
    }
}

static OFFSET_SLOTS: LazyLock<Slots> = LazyLock::new(|| Slots::new(&OFFSET_RUNS));
static LENGTH_SLOTS: LazyLock<Slots> = LazyLock::new(|| Slots::new(&LENGTH_RUNS));

/// One adaptive probability: the share of zero bits among the last 64
/// bits decoded in its context.
#[derive(Clone, Copy)]
struct Prob {
    zeros: u32,
    recent: u64,
}

/// A binary decision class: its probabilities, indexed by the bits most
/// recently decoded in it.
struct Context {
    probs: Vec<Prob>,
    state: usize,
}

impl Context {
    fn new(states: usize) -> Self {
        Self {
            probs: vec![
                Prob {
                    zeros: 48,
                    recent: 0x5555_5555,
                };
                states
            ],
            state: 0,
        }
    }
}

struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut rd = Self {
            data,
            pos: 0,
            range: 0xffff_ffff,
            code: 0,
        };
        rd.code = rd.unit() << 16;
        rd.code |= rd.unit();
        rd
    }

    fn unit(&mut self) -> u32 {
        match self.data.get(self.pos..self.pos + 2) {
            Some(b) => {
                self.pos += 2;
                u32::from(u16::from_le_bytes([b[0], b[1]]))
            }
            None => 0,
        }
    }

    fn bit(&mut self, cx: &mut Context) -> bool {
        let mask = cx.probs.len() - 1;
        let state = cx.state & mask;
        let p = &mut cx.probs[state];
        let prob = p.zeros.clamp(1, 63);
        if self.range <= 0xffff {
            self.range <<= 16;
            self.code = self.code << 16 | self.unit();
        }
        let bound = (self.range >> 6) * prob;
        let bit = self.code >= bound;
        if bit {
            self.range -= bound;
            self.code -= bound;
        } else {
            self.range = bound;
        }
        // Drop the oldest bit of the 64-bit history and append the new one.
        p.zeros = (p.zeros + u32::from(!bit)).saturating_sub(u32::from(p.recent >> 63 == 0));
        p.recent = p.recent << 1 | u64::from(bit);
        cx.state = (state << 1 | usize::from(bit)) & mask;
        bit
    }
}

/// The backwards bit stream.
struct BackReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl<'a> BackReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: data.len(),
            buf: 0,
            n: 0,
        }
    }

    /// Make `k <= 32` bits available; zeros once the data is used up.
    fn ensure(&mut self, k: u32) {
        while self.n < k {
            let w = if self.pos >= 2 {
                self.pos -= 2;
                u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]])
            } else {
                0
            };
            self.buf |= u64::from(w) << (48 - self.n);
            self.n += 16;
        }
    }

    fn consume(&mut self, k: u32) {
        self.buf <<= k;
        self.n -= k;
    }

    fn bits(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.ensure(k);
        let v = (self.buf >> (64 - k)) as u32;
        self.consume(k);
        v
    }
}

/// Codeword lengths of the Huffman code the format prescribes for the
/// given symbol frequencies: the classic two-queue construction over the
/// symbols sorted by (frequency, symbol), ties going to leaves, done in
/// place in one array, followed by a length limit that is never reached
/// for LZMS. `work` is scratch space.
fn code_lengths(freqs: &[u32], lens: &mut [u8], work: &mut Vec<u64>) {
    const SYM_BITS: u32 = 10;
    const SYM_MASK: u64 = (1 << SYM_BITS) - 1;
    lens.fill(0);
    let a = work;
    a.clear();
    a.extend(
        freqs
            .iter()
            .enumerate()
            .filter(|&(_, &f)| f != 0)
            .map(|(sym, &f)| u64::from(f) << SYM_BITS | sym as u64),
    );
    a.sort_unstable();
    let n = a.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        // A lone symbol still gets a 1-bit codeword, next to a dummy.
        let sym = (a[0] & SYM_MASK) as usize;
        lens[0] = 1;
        if let Some(l) = lens.get_mut(sym.max(1)) {
            *l = 1;
        }
        return;
    }
    // Phase 1: build the tree. `a[..e]` become internal nodes holding
    // their frequency; nodes that got a parent hold the parent's index
    // instead. `i` is the next unused leaf, `b` the next parentless
    // internal node.
    let last = n - 1;
    let (mut i, mut b, mut e) = (0, 0, 0);
    let freq = |v: u64| v >> SYM_BITS;
    loop {
        let new_freq;
        if i < last && (b == e || freq(a[i + 1]) <= freq(a[b])) {
            new_freq = freq(a[i]) + freq(a[i + 1]);
            i += 2;
        } else if b + 2 <= e && (i > last || freq(a[b + 1]) < freq(a[i])) {
            new_freq = freq(a[b]) + freq(a[b + 1]);
            a[b] = (e as u64) << SYM_BITS | (a[b] & SYM_MASK);
            a[b + 1] = (e as u64) << SYM_BITS | (a[b + 1] & SYM_MASK);
            b += 2;
        } else {
            new_freq = freq(a[i]) + freq(a[b]);
            a[b] = (e as u64) << SYM_BITS | (a[b] & SYM_MASK);
            i += 1;
            b += 1;
        }
        a[e] = new_freq << SYM_BITS | (a[e] & SYM_MASK);
        e += 1;
        if e >= last {
            break;
        }
    }
    // Phase 2: walk the internal nodes from the root down, replacing each
    // parent index by the node's depth and counting the leaves per depth.
    let mut counts = [0u32; MAX_CODEWORD_LEN + 2];
    counts[1] = 2;
    let root = n - 2;
    a[root] &= SYM_MASK;
    for node in (0..root).rev() {
        let parent = (a[node] >> SYM_BITS) as usize;
        let depth = (a[parent] >> SYM_BITS) as usize + 1;
        a[node] = (depth as u64) << SYM_BITS | (a[node] & SYM_MASK);
        let mut len = depth;
        if len >= MAX_CODEWORD_LEN {
            len = MAX_CODEWORD_LEN - 1;
            while len > 1 && counts[len] == 0 {
                len -= 1;
            }
        }
        counts[len] = counts[len].saturating_sub(1);
        counts[len + 1] += 2;
    }
    // Phase 3: the rarest symbols get the longest codewords.
    let mut next = 0;
    for len in (1..=MAX_CODEWORD_LEN).rev() {
        for _ in 0..counts[len] {
            if let Some(&v) = a.get(next) {
                lens[(v & SYM_MASK) as usize] = len as u8;
            }
            next += 1;
        }
    }
}

/// A Huffman code that is rebuilt from its own symbol statistics.
struct Adaptive {
    freqs: Vec<u32>,
    lens: Vec<u8>,
    code: Huff,
    period: u32,
    left: u32,
}

impl Adaptive {
    fn new(num_syms: usize, period: u32, work: &mut Vec<u64>) -> CodecResult<Self> {
        let mut c = Self {
            freqs: vec![1; num_syms],
            lens: vec![0; num_syms],
            code: Huff::new(),
            period,
            left: period,
        };
        c.rebuild(work)?;
        Ok(c)
    }

    fn rebuild(&mut self, work: &mut Vec<u64>) -> CodecResult<()> {
        code_lengths(&self.freqs, &mut self.lens, work);
        self.left = self.period;
        self.code.build(&self.lens, true)
    }

    fn decode(&mut self, br: &mut BackReader<'_>, work: &mut Vec<u64>) -> CodecResult<usize> {
        br.ensure(16);
        let (sym, len) = self
            .code
            .decode((br.buf >> 48) as u32)
            .ok_or("invalid LZMS codeword")?;
        br.consume(len);
        let sym = usize::from(sym);
        *self.freqs.get_mut(sym).ok_or("invalid LZMS symbol")? += 1;
        self.left -= 1;
        if self.left == 0 {
            self.rebuild(work)?;
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
        }
        Ok(sym)
    }
}

/// A queue of recent match sources. A source enters at the front only
/// after the item following the one that used it; a source reused from the
/// queue leaves it at once and waits the same way.
struct Recent<T: Copy> {
    queue: [T; 4],
    pending: Option<T>,
    used: Option<T>,
}

impl<T: Copy> Recent<T> {
    fn new(queue: [T; 4]) -> Self {
        Self {
            queue,
            pending: None,
            used: None,
        }
    }

    fn explicit(&mut self, v: T) {
        self.used = Some(v);
    }

    fn repeat(&mut self, idx: usize) -> T {
        let v = self.queue[idx];
        self.queue.copy_within(idx + 1.., idx);
        self.used = Some(v);
        v
    }

    /// Called after every item, whatever its type.
    fn end_item(&mut self) {
        if let Some(p) = self.pending.take() {
            self.queue.copy_within(..3, 1);
            self.queue[0] = p;
        }
        self.pending = self.used.take();
    }
}

fn repeat_index(rd: &mut RangeDecoder<'_>, cx: &mut [Context; 2]) -> usize {
    if !rd.bit(&mut cx[0]) {
        0
    } else if !rd.bit(&mut cx[1]) {
        1
    } else {
        2
    }
}

/// Decompress one chunk into `out`, whose length is the uncompressed size.
pub(super) fn decompress(input: &[u8], out: &mut [u8]) -> CodecResult<()> {
    if input.len() < 4 || input.len() & 1 == 1 {
        return Err("LZMS chunk is not a whole number of 16-bit units");
    }
    if out.len() > MAX_CHUNK as usize {
        return Err("LZMS chunk too large");
    }
    let offsets: &Slots = &OFFSET_SLOTS;
    let lengths: &Slots = &LENGTH_SLOTS;
    // Only the offset slots that can occur in a buffer this long are coded.
    let num_offset_slots = if out.len() < 2 {
        0
    } else {
        offsets
            .base
            .partition_point(|&b| (b as usize) < out.len())
            .min(NUM_OFFSET_SYMS)
    };

    let mut work = Vec::new();
    let mut literal = Adaptive::new(256, 1024, &mut work)?;
    let mut lz_offset = Adaptive::new(num_offset_slots, 1024, &mut work)?;
    let mut length = Adaptive::new(NUM_LENGTH_SYMS, 512, &mut work)?;
    let mut delta_offset = Adaptive::new(num_offset_slots, 1024, &mut work)?;
    let mut delta_power = Adaptive::new(NUM_DELTA_POWERS, 512, &mut work)?;

    let mut main_cx = Context::new(16);
    let mut match_cx = Context::new(32);
    let mut lz_cx = Context::new(64);
    let mut delta_cx = Context::new(64);
    let mut lz_rep_cx = [Context::new(64), Context::new(64)];
    let mut delta_rep_cx = [Context::new(64), Context::new(64)];

    let mut lz_recent = Recent::new([1u32, 2, 3, 4]);
    let mut delta_recent = Recent::new([(0u32, 1u32), (0, 2), (0, 3), (0, 4)]);

    let mut rd = RangeDecoder::new(input);
    let mut br = BackReader::new(input);
    let slot_value = |slots: &Slots, slot: usize, br: &mut BackReader<'_>| -> CodecResult<u32> {
        let base = *slots.base.get(slot).ok_or("invalid LZMS slot")?;
        let bits = *slots.bits.get(slot).ok_or("invalid LZMS slot")?;
        base.checked_add(br.bits(u32::from(bits)))
            .ok_or("LZMS value overflow")
    };

    let mut pos = 0;
    while pos < out.len() {
        if !rd.bit(&mut main_cx) {
            out[pos] = literal.decode(&mut br, &mut work)? as u8;
            pos += 1;
        } else if !rd.bit(&mut match_cx) {
            let offset = if !rd.bit(&mut lz_cx) {
                let slot = lz_offset.decode(&mut br, &mut work)?;
                let v = slot_value(offsets, slot, &mut br)?;
                lz_recent.explicit(v);
                v
            } else {
                lz_recent.repeat(repeat_index(&mut rd, &mut lz_rep_cx))
            };
            let slot = length.decode(&mut br, &mut work)?;
            let len = slot_value(lengths, slot, &mut br)?;
            lz_copy(out, &mut pos, offset as usize, len as usize)?;
        } else {
            let (power, raw_offset) = if !rd.bit(&mut delta_cx) {
                let power = delta_power.decode(&mut br, &mut work)? as u32;
                let slot = delta_offset.decode(&mut br, &mut work)?;
                let pair = (power, slot_value(offsets, slot, &mut br)?);
                delta_recent.explicit(pair);
                pair
            } else {
                delta_recent.repeat(repeat_index(&mut rd, &mut delta_rep_cx))
            };
            let slot = length.decode(&mut br, &mut work)?;
            let len = slot_value(lengths, slot, &mut br)? as usize;
            // A[i] = B[i] + C[i] - D[i], with B `offset` and C `span` bytes
            // back and D both.
            let span = 1u64 << (power & 31);
            let offset = u64::from(raw_offset) << (power & 31);
            if offset + span > pos as u64 {
                return Err("delta match before start of data");
            }
            if len > out.len() - pos {
                return Err("match overruns output");
            }
            let (span, offset) = (span as usize, offset as usize);
            for i in pos..pos + len {
                out[i] = out[i - offset]
                    .wrapping_add(out[i - span])
                    .wrapping_sub(out[i - offset - span]);
            }
            pos += len;
        }
        lz_recent.end_item();
        delta_recent.end_item();
    }
    undo_x86_filter(out);
    Ok(())
}

/// Undo the compressor's x86 filter, which replaced the relative operand
/// of likely call and RIP-relative instructions by an absolute one. The
/// filter decides from the data alone where machine code probably is: an
/// operand counts as confirmed when another candidate referred to the same
/// low 16 address bits within the last 65535 bytes, and translation stays
/// on for 1023 bytes (511 for the common `call`) after each confirmation.
fn undo_x86_filter(data: &mut [u8]) {
    let size = data.len();
    if size <= 17 {
        return;
    }
    let mut last_use = vec![-65536i64; 65536];
    let mut last_x86 = -1024i64;
    let tail = size - 16;
    let mut p = 1;
    while p < tail {
        let (opcode_len, window) = match data[p] {
            // REX.W lea / mov with a RIP-relative operand.
            0x48 | 0x4c
                if data[p + 2] & 7 == 5
                    && (data[p + 1] == 0x8d
                        || (data[p + 1] == 0x8b
                            && data[p] & 4 == 0
                            && data[p + 2] & 0xf0 == 0)) =>
            {
                (3, 1023)
            }
            // call rel32
            0xe8 => (1, 511),
            // jmp rel32 is deliberately left alone, operand included.
            0xe9 => {
                p += 5;
                continue;
            }
            // lock add [rip+disp32], imm8
            0xf0 if data[p + 1] == 0x83 && data[p + 2] == 0x05 => (3, 1023),
            // call [rip+disp32]
            0xff if data[p + 1] == 0x15 => (2, 1023),
            _ => {
                p += 1;
                continue;
            }
        };
        let at = p as i64;
        let q = p + opcode_len;
        if at - last_x86 <= window {
            let abs = u32::from_le_bytes([data[q], data[q + 1], data[q + 2], data[q + 3]]);
            data[q..q + 4].copy_from_slice(&abs.wrapping_sub(p as u32).to_le_bytes());
        }
        let target = (p as u16).wrapping_add(u16::from_le_bytes([data[q], data[q + 1]]));
        let seen = at + opcode_len as i64 + 3;
        let slot = &mut last_use[usize::from(target)];
        if seen - *slot <= 65535 {
            last_x86 = seen;
        }
        *slot = seen;
        p = q + 4;
    }
}
