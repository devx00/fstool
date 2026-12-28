//! LZMA block decoding for the SquashFS variants that are not a plain
//! `.lzma` stream.
//!
//! SquashFS 4 compressor id 2 stores each block as a classic 13-byte
//! LZMA header (properties byte, dictionary size, 64-bit size) followed
//! by the raw stream; that form goes through `compcol`. Before 4.0 LZMA
//! was never part of the official format, and every vendor patch framed
//! the raw stream differently. This module recognises the framings
//! documented by sasquatch (`lzma_wrapper.c`, `LZMA_Lib/ZLib.cpp`,
//! `lzmalt/7zlzma.c`):
//!
//! | form | header | end of data |
//! |------|--------|-------------|
//! | standard | props, dict(4), size(8) | size |
//! | standard, no valid size | props, dict(4) | end marker |
//! | Broadcom `lzmalt` | props, dict(4), optionally after 4 junk bytes | expected size, no marker |
//! | DD-WRT | pb, lc, lp, pad | end marker |
//! | `7zip` tagged | `"7zip"`, fixed lc=3 lp=0 pb=2 | end marker |
//! | squashfs7z | size(4), props, dict(4) | size |
//! | Linksys E2100 | none, fixed lc=0 lp=0 pb=2 | end marker |
//! | anything else | search lc/lp/pb in 0..=4 and offsets 0..=10 | end marker |
//!
//! The raw decoder here is written against the LZMA specification; it
//! differs from a general-purpose decoder only in what a block decoder
//! needs: the output buffer is the dictionary, and it reports *how* the
//! stream ended so a guessed framing can be told from the right one.

use std::sync::Mutex;
use std::sync::PoisonError;

use crate::Result;

/// How a raw LZMA stream stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The end-of-stream marker was decoded.
    Marker,
    /// The output buffer filled exactly when the range coder finished and
    /// the input ran out: a complete stream without a marker.
    Clean,
    /// The output buffer filled but the stream goes on (or the range coder
    /// is not in its final state).
    Full,
    /// The input ran out before the output buffer filled.
    Input,
}

/// Literal/position properties of a raw stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Props {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
}

impl Props {
    /// Decode the classic properties byte `(pb * 5 + lp) * 9 + lc`.
    pub fn from_byte(b: u8) -> Option<Self> {
        if b >= 9 * 5 * 5 {
            return None;
        }
        Some(Self {
            lc: b % 9,
            lp: (b / 9) % 5,
            pb: b / 45,
        })
    }
}

const PROB_INIT: u16 = 1024;
const STATES: usize = 12;
const POS_STATES: usize = 16;

#[derive(Clone, Copy)]
struct Rc<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
    /// A byte past the end of `src` was needed.
    eof: bool,
}

impl<'a> Rc<'a> {
    fn new(src: &'a [u8]) -> Option<Self> {
        // The first byte of a range-coded stream is always zero.
        let head = src.get(..5)?;
        if head[0] != 0 {
            return None;
        }
        Some(Self {
            src,
            pos: 5,
            range: u32::MAX,
            code: u32::from_be_bytes([head[1], head[2], head[3], head[4]]),
            eof: false,
        })
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < (1 << 24) {
            let b = match self.src.get(self.pos) {
                Some(&b) => {
                    self.pos += 1;
                    b
                }
                None => {
                    self.eof = true;
                    0
                }
            };
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(b);
        }
    }

    #[inline]
    fn bit(&mut self, p: &mut u16) -> u32 {
        self.normalize();
        let bound = (self.range >> 11) * u32::from(*p);
        if self.code < bound {
            self.range = bound;
            *p += (2048 - *p) >> 5;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> 5;
            1
        }
    }

    fn direct(&mut self, count: u32) -> u32 {
        let mut r = 0u32;
        for _ in 0..count {
            self.normalize();
            self.range >>= 1;
            let b = u32::from(self.code >= self.range);
            if b == 1 {
                self.code -= self.range;
            }
            r = (r << 1) | b;
        }
        r
    }

    /// MSB-first bit tree of `bits` levels over `probs` (1-based nodes).
    fn tree(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        for _ in 0..bits {
            let b = match probs.get_mut(m) {
                Some(p) => self.bit(p),
                None => 0,
            };
            m = (m << 1) | b as usize;
        }
        m as u32 - (1 << bits)
    }

    /// LSB-first bit tree; node `m` lives at `probs[m - 1]`.
    fn tree_rev(&mut self, probs: &mut [u16], bits: u32) -> u32 {
        let mut m = 1usize;
        let mut r = 0u32;
        for i in 0..bits {
            let b = match probs.get_mut(m - 1) {
                Some(p) => self.bit(p),
                None => 0,
            };
            m = (m << 1) | b as usize;
            r |= b << i;
        }
        r
    }
}

struct LenCoder {
    choice: [u16; 2],
    low: [[u16; 8]; POS_STATES],
    mid: [[u16; 8]; POS_STATES],
    high: [u16; 256],
}

impl LenCoder {
    fn new() -> Self {
        Self {
            choice: [PROB_INIT; 2],
            low: [[PROB_INIT; 8]; POS_STATES],
            mid: [[PROB_INIT; 8]; POS_STATES],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut Rc<'_>, pos_state: usize) -> u32 {
        if rc.bit(&mut self.choice[0]) == 0 {
            rc.tree(&mut self.low[pos_state], 3)
        } else if rc.bit(&mut self.choice[1]) == 0 {
            8 + rc.tree(&mut self.mid[pos_state], 3)
        } else {
            16 + rc.tree(&mut self.high, 8)
        }
    }
}

/// Decode the raw LZMA stream `src` into `out`, stopping at the end
/// marker, when `out` is full, or when `src` runs out. Returns the bytes
/// produced and how the stream stopped; `None` for a corrupt stream.
pub(crate) fn decode_raw(src: &[u8], props: Props, out: &mut [u8]) -> Option<(usize, End)> {
    if props.lc > 8 || props.lp > 4 || props.pb > 4 {
        return None;
    }
    let mut rc = Rc::new(src)?;
    let (lc, lp) = (u32::from(props.lc), u32::from(props.lp));
    let pos_mask = (1usize << props.pb) - 1;
    let lp_mask = (1usize << lp) - 1;
    let mut lit = vec![PROB_INIT; 0x300usize << (lc + lp)];
    let mut is_match = [[PROB_INIT; POS_STATES]; STATES];
    let mut is_rep = [PROB_INIT; STATES];
    let mut is_rep_g0 = [PROB_INIT; STATES];
    let mut is_rep_g1 = [PROB_INIT; STATES];
    let mut is_rep_g2 = [PROB_INIT; STATES];
    let mut is_rep0_long = [[PROB_INIT; POS_STATES]; STATES];
    let mut pos_slot = [[PROB_INIT; 64]; 4];
    let mut pos_special = [PROB_INIT; 115];
    let mut align = [PROB_INIT; 16];
    let mut len_coder = LenCoder::new();
    let mut rep_len_coder = LenCoder::new();

    let mut state = 0usize;
    let mut reps = [0u32; 4];
    let mut n = 0usize;
    let mut probed_end = false;

    loop {
        if n == out.len() && !probed_end {
            probed_end = true;
            let mut fin = rc;
            fin.normalize();
            if !fin.eof && fin.code == 0 && fin.pos == src.len() {
                return Some((n, End::Clean));
            }
        }
        let full = n == out.len();
        let pos_state = n & pos_mask;
        if rc.bit(&mut is_match[state][pos_state]) == 0 {
            if full {
                return Some((n, End::Full));
            }
            let prev = if n == 0 { 0 } else { out[n - 1] };
            let ctx = ((n & lp_mask) << lc) + (usize::from(prev) >> (8 - lc));
            let probs = lit.get_mut(ctx * 0x300..ctx * 0x300 + 0x300)?;
            let mut sym = 1usize;
            if state >= 7 {
                let dist = reps[0] as usize;
                if dist >= n {
                    return if rc.eof { Some((n, End::Input)) } else { None };
                }
                let mut mb = usize::from(out[n - dist - 1]);
                while sym < 0x100 {
                    let mbit = (mb >> 7) & 1;
                    mb <<= 1;
                    let b = rc.bit(&mut probs[((1 + mbit) << 8) + sym]) as usize;
                    sym = (sym << 1) | b;
                    if mbit != b {
                        break;
                    }
                }
            }
            while sym < 0x100 {
                sym = (sym << 1) | rc.bit(&mut probs[sym]) as usize;
            }
            if rc.eof {
                return Some((n, End::Input));
            }
            out[n] = sym as u8;
            n += 1;
            state = match state {
                0..=3 => 0,
                4..=9 => state - 3,
                _ => state - 6,
            };
            continue;
        }
        let len;
        if rc.bit(&mut is_rep[state]) != 0 {
            if rc.bit(&mut is_rep_g0[state]) == 0 {
                if rc.bit(&mut is_rep0_long[state][pos_state]) == 0 {
                    // Short rep: one byte from distance rep0.
                    if rc.eof {
                        return Some((n, End::Input));
                    }
                    if full {
                        return Some((n, End::Full));
                    }
                    let dist = reps[0] as usize;
                    if dist >= n {
                        return None;
                    }
                    out[n] = out[n - dist - 1];
                    n += 1;
                    state = if state < 7 { 9 } else { 11 };
                    continue;
                }
            } else {
                let dist;
                if rc.bit(&mut is_rep_g1[state]) == 0 {
                    dist = reps[1];
                } else {
                    if rc.bit(&mut is_rep_g2[state]) == 0 {
                        dist = reps[2];
                    } else {
                        dist = reps[3];
                        reps[3] = reps[2];
                    }
                    reps[2] = reps[1];
                }
                reps[1] = reps[0];
                reps[0] = dist;
            }
            len = rep_len_coder.decode(&mut rc, pos_state);
            state = if state < 7 { 8 } else { 11 };
        } else {
            reps[3] = reps[2];
            reps[2] = reps[1];
            reps[1] = reps[0];
            len = len_coder.decode(&mut rc, pos_state);
            state = if state < 7 { 7 } else { 10 };
            let slot = rc.tree(&mut pos_slot[len.min(3) as usize], 6);
            if slot < 4 {
                reps[0] = slot;
            } else {
                let direct = (slot >> 1) - 1;
                let mut dist = (2 | (slot & 1)) << direct;
                if slot < 14 {
                    let base = (dist - slot) as usize;
                    dist += rc.tree_rev(pos_special.get_mut(base..)?, direct);
                } else {
                    dist = dist.wrapping_add(rc.direct(direct - 4) << 4);
                    dist = dist.wrapping_add(rc.tree_rev(&mut align, 4));
                }
                reps[0] = dist;
            }
            if reps[0] == u32::MAX {
                return Some(if rc.eof {
                    (n, End::Input)
                } else {
                    (n, End::Marker)
                });
            }
        }
        if rc.eof {
            return Some((n, End::Input));
        }
        if full {
            return Some((n, End::Full));
        }
        let dist = reps[0] as usize;
        if dist >= n {
            return None;
        }
        let count = (len as usize + 2).min(out.len() - n);
        for _ in 0..count {
            out[n] = out[n - dist - 1];
            n += 1;
        }
    }
}

/// Stream parameters found by the brute-force search, kept for the next
/// block of the same image.
#[derive(Debug, Clone, Copy)]
struct Found {
    props: Props,
    offset: usize,
}

/// Per-image memory of the vendor-LZMA search.
#[derive(Debug, Default)]
pub(crate) struct Memo {
    found: Option<Found>,
    /// Exhaustive searches that found nothing; bounds the work a damaged
    /// image can ask for.
    failed_searches: u8,
}

/// Exhaustive searches allowed to fail per image before giving up on the
/// search for good.
const MAX_FAILED_SEARCHES: u8 = 2;
/// Largest literal/position parameter and stream offset tried by the
/// search (the ranges sasquatch uses).
const SEARCH_MAX_PARAM: u8 = 4;
const SEARCH_MAX_OFFSET: usize = 10;

/// A guessed framing is right when the stream ends with a marker, or ends
/// cleanly at exactly the size the caller knows the block has.
fn convincing(n: usize, end: End, cap: usize, exact: bool) -> bool {
    match end {
        End::Marker => !exact || n == cap,
        End::Clean => exact,
        End::Full | End::Input => false,
    }
}

fn try_raw(src: &[u8], offset: usize, props: Props, out: &mut [u8], exact: bool) -> Option<usize> {
    let (n, end) = decode_raw(src.get(offset..)?, props, out)?;
    convincing(n, end, out.len(), exact).then_some(n)
}

/// Decode one LZMA-compressed SquashFS block of any known vendor framing
/// into `out`. `out.len()` is the largest size the block may decode to,
/// and its exact size when `exact`. `unverified_ok` allows the `lzmalt`
/// framing, whose streams carry nothing to check a guess against. Returns
/// the decoded length.
pub(crate) fn decode_block(
    src: &[u8],
    out: &mut [u8],
    exact: bool,
    unverified_ok: bool,
    memo: Option<&Mutex<Memo>>,
) -> Result<usize> {
    let bad = || crate::Error::InvalidImage("squashfs: LZMA block is corrupt".into());
    let lock = |m: &Mutex<Memo>| -> (Option<Found>, u8) {
        let g = m.lock().unwrap_or_else(PoisonError::into_inner);
        (g.found, g.failed_searches)
    };
    let (found, failed) = memo.map(lock).unwrap_or((None, MAX_FAILED_SEARCHES));

    if let Some(f) = found
        && let Some(n) = try_raw(src, f.offset, f.props, out, exact)
    {
        return Ok(n);
    }
    let head = src.first().copied().and_then(Props::from_byte);
    // Standard header carrying the decoded size.
    if let (Some(p), Some(size)) = (head, src.get(5..13)) {
        let size = u64::from_le_bytes([
            size[0], size[1], size[2], size[3], size[4], size[5], size[6], size[7],
        ]);
        let fits = usize::try_from(size)
            .ok()
            .filter(|&s| s <= out.len() && (!exact || s == out.len()));
        if let Some(size) = fits
            && let Some((n, _)) = decode_raw(&src[13..], p, &mut out[..size])
            && n == size
        {
            return Ok(n);
        }
    }
    // Properties + dictionary size, then the stream.
    if let Some(p) = head
        && let Some(n) = try_raw(src, 5, p, out, exact)
    {
        return Ok(n);
    }
    // DD-WRT: pb, lc, lp in the first four bytes.
    if let Some(&[pb, lc, lp, _]) = src.get(..4).and_then(|h| <&[u8; 4]>::try_from(h).ok())
        && pb <= 4
        && lc <= 4
        && lp <= 4
        && lc + lp <= 4
        && let Some(n) = try_raw(src, 4, Props { lc, lp, pb }, out, exact)
    {
        return Ok(n);
    }
    const DEFAULT: Props = Props {
        lc: 3,
        lp: 0,
        pb: 2,
    };
    const LINKSYS: Props = Props {
        lc: 0,
        lp: 0,
        pb: 2,
    };
    if src.starts_with(b"7zip")
        && let Some(n) = try_raw(src, 4, DEFAULT, out, exact)
    {
        return Ok(n);
    }
    // squashfs7z: the decoded size, then properties + dictionary size.
    if let (Some(size), Some(p), Some(body)) = (
        src.get(..4),
        src.get(4).copied().and_then(Props::from_byte),
        src.get(9..),
    ) {
        let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
        if size > 0
            && size <= out.len()
            && (!exact || size == out.len())
            && let Some((n, _)) = decode_raw(body, p, &mut out[..size])
            && n == size
        {
            return Ok(n);
        }
    }
    for p in [DEFAULT, LINKSYS] {
        if let Some(n) = try_raw(src, 0, p, out, exact) {
            return Ok(n);
        }
    }
    if let Some(m) = memo
        && failed < MAX_FAILED_SEARCHES
    {
        for offset in 0..=SEARCH_MAX_OFFSET {
            // Cheap reject: a stream starts with a zero byte.
            if src.get(offset) != Some(&0) {
                continue;
            }
            for lc in 0..=SEARCH_MAX_PARAM {
                for lp in 0..=SEARCH_MAX_PARAM {
                    for pb in 0..=SEARCH_MAX_PARAM {
                        let props = Props { lc, lp, pb };
                        if let Some(n) = try_raw(src, offset, props, out, exact) {
                            m.lock().unwrap_or_else(PoisonError::into_inner).found =
                                Some(Found { props, offset });
                            return Ok(n);
                        }
                    }
                }
            }
        }
        let mut g = m.lock().unwrap_or_else(PoisonError::into_inner);
        g.failed_searches = g.failed_searches.saturating_add(1);
    }
    // Broadcom `lzmalt`: a 5-byte header (sometimes after four junk
    // bytes), no end marker and no size. Nothing in the stream says where
    // it ends, so take what decodes; a block of unknown size may carry a
    // few bytes past its real end, which nothing addresses.
    for offset in [0usize, 4] {
        if unverified_ok
            && let Some(p) = src.get(offset).copied().and_then(Props::from_byte)
            && let Some(body) = src.get(offset + 5..)
            && let Some((n, _)) = decode_raw(body, p, out)
            && n > 0
            && (!exact || n == out.len())
        {
            return Ok(n);
        }
    }
    Err(bad())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal LZMA encoder (literals and rep0 matches only) so the
    /// decoder's stream-end reporting can be tested without a codec
    /// feature; real streams are covered by the fixture tests.
    struct Enc {
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        out: Vec<u8>,
    }

    impl Enc {
        fn new() -> Self {
            Self {
                low: 0,
                range: u32::MAX,
                cache: 0,
                cache_size: 1,
                out: Vec::new(),
            }
        }
        fn shift_low(&mut self) {
            if self.low < 0xFF00_0000 || self.low > 0xFFFF_FFFF {
                let carry = (self.low >> 32) as u8;
                let mut c = self.cache;
                loop {
                    self.out.push(c.wrapping_add(carry));
                    c = 0xFF;
                    self.cache_size -= 1;
                    if self.cache_size == 0 {
                        break;
                    }
                }
                self.cache = (self.low >> 24) as u8;
            }
            self.cache_size += 1;
            self.low = (self.low & 0x00FF_FFFF) << 8;
        }
        fn bit(&mut self, p: &mut u16, b: u32) {
            let bound = (self.range >> 11) * u32::from(*p);
            if b == 0 {
                self.range = bound;
                *p += (2048 - *p) >> 5;
            } else {
                self.low += u64::from(bound);
                self.range -= bound;
                *p -= *p >> 5;
            }
            while self.range < (1 << 24) {
                self.range <<= 8;
                self.shift_low();
            }
        }
        fn finish(mut self) -> Vec<u8> {
            for _ in 0..5 {
                self.shift_low();
            }
            self.out
        }
    }

    /// [`encode_with`] for lc=lp=pb=0.
    fn encode_literals(data: &[u8], marker: bool) -> Vec<u8> {
        encode_with(data, marker, P0)
    }

    /// Encode `data` as literals only (`lp` must be 0), optionally followed
    /// by the end marker.
    fn encode_with(data: &[u8], marker: bool, props: Props) -> Vec<u8> {
        assert_eq!(props.lp, 0);
        let pos_mask = (1usize << props.pb) - 1;
        let mut e = Enc::new();
        let mut is_match = [[PROB_INIT; POS_STATES]; STATES];
        let mut lit = vec![PROB_INIT; 0x300 << props.lc];
        let mut prev = 0u8;
        for (n, &byte) in data.iter().enumerate() {
            e.bit(&mut is_match[0][n & pos_mask], 0);
            let ctx = (usize::from(prev) >> (8 - props.lc)) * 0x300;
            prev = byte;
            let mut sym = 1usize;
            for i in (0..8).rev() {
                let b = u32::from(byte >> i) & 1;
                e.bit(&mut lit[ctx + sym], b);
                sym = (sym << 1) | b as usize;
            }
        }
        if marker {
            // match, not rep, len 2 (low tree 0), slot 63, 26 direct bits
            // of ones, align 15: distance 0xFFFF_FFFF.
            let mut is_rep = [PROB_INIT; STATES];
            let mut choice = PROB_INIT;
            let mut low = [PROB_INIT; 8];
            let mut slot = [PROB_INIT; 64];
            let mut align = [PROB_INIT; 16];
            e.bit(&mut is_match[0][data.len() & pos_mask], 1);
            e.bit(&mut is_rep[0], 0);
            e.bit(&mut choice, 0);
            let mut m = 1usize;
            for _ in 0..3 {
                e.bit(&mut low[m], 0);
                m <<= 1;
            }
            let mut m = 1usize;
            for _ in 0..6 {
                e.bit(&mut slot[m], 1);
                m = (m << 1) | 1;
            }
            for _ in 0..26 {
                e.range >>= 1;
                e.low += u64::from(e.range);
                while e.range < (1 << 24) {
                    e.range <<= 8;
                    e.shift_low();
                }
            }
            let mut m = 1usize;
            for _ in 0..4 {
                e.bit(&mut align[m - 1], 1);
                m = (m << 1) | 1;
            }
        }
        e.finish()
    }

    const P0: Props = Props {
        lc: 0,
        lp: 0,
        pb: 0,
    };

    #[test]
    fn marker_and_clean_ends_are_told_apart() {
        let data = b"squashfs lzma block: the quick brown fox";
        let with = encode_literals(data, true);
        let mut out = [0u8; 64];
        assert_eq!(
            decode_raw(&with, P0, &mut out),
            Some((data.len(), End::Marker))
        );
        assert_eq!(&out[..data.len()], data);

        let without = encode_literals(data, false);
        let mut exact = vec![0u8; data.len()];
        assert_eq!(
            decode_raw(&without, P0, &mut exact),
            Some((data.len(), End::Clean))
        );
        assert_eq!(exact, data);
        // A buffer shorter than the stream: full, not clean.
        let mut short = [0u8; 10];
        assert_eq!(decode_raw(&without, P0, &mut short), Some((10, End::Full)));
        // Truncated input stops at the input, never panics.
        for cut in 0..without.len() {
            let mut o = [0u8; 64];
            if let Some((n, _)) = decode_raw(&without[..cut], P0, &mut o) {
                assert!(n <= data.len());
                assert_eq!(&o[..n], &data[..n]);
            }
        }
    }

    #[test]
    fn vendor_framings_decode() {
        let data = b"vendor framed lzma data, vendor framed lzma data";
        let raw = encode_literals(data, true);
        let memo = Mutex::new(Memo::default());
        let check = |framed: &[u8]| {
            let mut out = [0u8; 100];
            let n = decode_block(framed, &mut out, false, true, Some(&memo)).unwrap();
            assert_eq!(&out[..n], data);
        };
        // DD-WRT: pb, lc, lp, pad.
        check(&[&[0u8, 0, 0, 0][..], &raw].concat());
        // Properties + dictionary, end marker, no size.
        check(&[&[0u8, 0, 0, 0x80, 0][..], &raw].concat());
        // Standard header with the size.
        let mut std = vec![0u8, 0, 0, 0x80, 0];
        std.extend_from_slice(&(data.len() as u64).to_le_bytes());
        std.extend_from_slice(&raw);
        check(&std);
        // squashfs7z: decoded size, properties + dictionary.
        let mut z = (data.len() as u32).to_le_bytes().to_vec();
        z.extend_from_slice(&[0, 0, 0, 0x80, 0]);
        z.extend_from_slice(&raw);
        check(&z);
        // "7zip" tag with the fixed default properties.
        let default = Props {
            lc: 3,
            lp: 0,
            pb: 2,
        };
        check(&[&b"7zip"[..], &encode_with(data, true, default)].concat());
        // No header at all: the default and the Linksys properties.
        check(&encode_with(data, true, default));
        let linksys = Props {
            lc: 0,
            lp: 0,
            pb: 2,
        };
        check(&encode_with(data, true, linksys));
        // Unknown framing: found by the search (offset 7), then remembered.
        let odd = [&[1u8, 2, 3, 4, 5, 6, 7][..], &raw].concat();
        check(&odd);
        assert!(memo.lock().unwrap().found.is_some());
        check(&odd);
        // lzmalt: header, no marker, size known to the caller.
        let bare = encode_literals(data, false);
        let lt = [&[0u8, 0, 0, 0x80, 0][..], &bare].concat();
        let mut out = vec![0u8; data.len()];
        assert_eq!(
            decode_block(&lt, &mut out, true, true, None).unwrap(),
            data.len()
        );
        assert_eq!(out, data);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let memo = Mutex::new(Memo::default());
        let mut x = 12345u32;
        for len in [0usize, 1, 4, 5, 13, 64, 300] {
            let junk: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1103515245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            let mut out = [0u8; 256];
            let _ = decode_block(&junk, &mut out, false, true, Some(&memo));
            let _ = decode_block(&junk, &mut out, true, false, None);
        }
    }
}
