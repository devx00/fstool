//! Shared plumbing of the RAR decompressors: the packed-byte source, an
//! MSB-first bit reader over it, the canonical Huffman decoder all RAR
//! generations from 2.0 on use, and the sliding window.

#![allow(clippy::needless_range_loop, clippy::items_after_test_module)]

use crate::{Error, Result};

/// Test-only counters of the decoder paths a fixture exercised, so the
/// unit tests can assert that a fixture really contains what it is there
/// to test (a filter, a PPMd block, an audio block…).
#[cfg(test)]
pub(super) mod probe {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static HITS: RefCell<BTreeMap<&'static str, u32>> = const { RefCell::new(BTreeMap::new()) };
    }

    pub fn hit(name: &'static str) {
        HITS.with(|h| *h.borrow_mut().entry(name).or_insert(0) += 1);
    }

    /// The counters since the last call, resetting them.
    pub fn take() -> BTreeMap<&'static str, u32> {
        HITS.with(|h| std::mem::take(&mut *h.borrow_mut()))
    }
}

/// Where a decompressor pulls the packed bytes of the current member from.
/// `Ok(0)` means the member's packed data is exhausted.
pub(super) trait Src {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize>;
}

pub(super) fn corrupt(what: &str) -> Error {
    Error::InvalidImage(format!("rar: {what}"))
}

const IN_BUF: usize = 32 * 1024;
/// Zero bytes a decoder may read past the end of the packed data before
/// the stream counts as truncated. RAR decoders look a few bytes ahead of
/// the last symbol, so a small overrun is normal.
const MAX_OVERRUN: u32 = 16;

/// Buffered bit-reader state. It lives in the decoder (so a decode can be
/// suspended between output chunks) and is driven through [`Rd`], which
/// pairs it with the packed source for the duration of one call.
pub(super) struct BitIn {
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    acc: u64,
    /// Valid low bits of `acc`.
    n: u32,
    eof: bool,
    /// Zero bytes supplied past the end of the source.
    over: u32,
    /// Bits consumed since the last [`BitIn::reset`].
    used: u64,
}

impl BitIn {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            len: 0,
            acc: 0,
            n: 0,
            eof: false,
            over: 0,
            used: 0,
        }
    }

    /// Forget everything buffered: the next member's packed data starts on
    /// a fresh byte boundary.
    pub(super) fn reset(&mut self) {
        self.pos = 0;
        self.len = 0;
        self.acc = 0;
        self.n = 0;
        self.eof = false;
        self.over = 0;
        self.used = 0;
    }
}

pub(super) struct Rd<'a> {
    pub b: &'a mut BitIn,
    pub src: &'a mut dyn Src,
}

impl Rd<'_> {
    fn refill(&mut self) -> Result<bool> {
        if self.b.eof {
            return Ok(false);
        }
        if self.b.buf.len() != IN_BUF {
            self.b.buf = vec![0u8; IN_BUF];
        }
        let n = self.src.read(&mut self.b.buf)?;
        self.b.pos = 0;
        self.b.len = n.min(IN_BUF);
        if n == 0 {
            self.b.eof = true;
            return Ok(false);
        }
        Ok(true)
    }

    #[inline]
    fn next_byte(&mut self) -> Result<u8> {
        if self.b.pos >= self.b.len && !self.refill()? {
            self.b.over += 1;
            if self.b.over > MAX_OVERRUN {
                return Err(corrupt("packed data ends early"));
            }
            return Ok(0);
        }
        let v = self.b.buf.get(self.b.pos).copied().unwrap_or(0);
        self.b.pos += 1;
        Ok(v)
    }

    #[inline]
    fn fill(&mut self, n: u32) -> Result<()> {
        while self.b.n < n {
            let v = self.next_byte()?;
            self.b.acc = (self.b.acc << 8) | v as u64;
            self.b.n += 8;
        }
        Ok(())
    }

    /// The next `n` (at most 32) bits without consuming them.
    #[inline]
    pub(super) fn peek(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n)?;
        Ok(((self.b.acc >> (self.b.n - n)) & ((1u64 << n) - 1)) as u32)
    }

    /// Consume `n` (at most 32) bits.
    #[inline]
    pub(super) fn skip(&mut self, n: u32) -> Result<()> {
        self.fill(n)?;
        self.b.n -= n;
        self.b.used += n as u64;
        Ok(())
    }

    #[inline]
    pub(super) fn bits(&mut self, n: u32) -> Result<u32> {
        let v = self.peek(n)?;
        self.skip(n)?;
        Ok(v)
    }

    /// Up to 64 bits.
    pub(super) fn bits64(&mut self, n: u32) -> Result<u64> {
        if n <= 32 {
            return Ok(self.bits(n)? as u64);
        }
        let hi = self.bits(n - 32)? as u64;
        Ok((hi << 32) | self.bits(32)? as u64)
    }

    /// Drop the rest of the current byte.
    pub(super) fn align(&mut self) {
        let r = self.b.n % 8;
        self.b.n -= r;
        self.b.used += r as u64;
    }

    /// Bits consumed since the reader was reset.
    pub(super) fn used(&self) -> u64 {
        self.b.used
    }

    /// Whether every real bit of the packed data has been consumed.
    pub(super) fn at_end(&mut self) -> Result<bool> {
        if self.b.n > self.b.over * 8 {
            return Ok(false);
        }
        if self.b.pos < self.b.len {
            return Ok(false);
        }
        Ok(!self.refill()?)
    }

    /// Whether fewer than `bytes` whole bytes of packed data remain.
    pub(super) fn fewer_than(&mut self, bytes: usize) -> Result<bool> {
        let mut have = (self.b.n / 8).saturating_sub(self.b.over) as usize;
        have += self.b.len - self.b.pos.min(self.b.len);
        if have >= bytes {
            return Ok(false);
        }
        if self.b.eof {
            return Ok(true);
        }
        // Pull whole bytes into the accumulator until the buffer can be
        // refilled without losing anything, then look again.
        while self.b.pos < self.b.len && self.b.n <= 56 {
            let v = self.b.buf.get(self.b.pos).copied().unwrap_or(0);
            self.b.pos += 1;
            self.b.acc = (self.b.acc << 8) | v as u64;
            self.b.n += 8;
        }
        if self.b.pos < self.b.len {
            return Ok(false);
        }
        if !self.refill()? {
            return Ok(true);
        }
        Ok((self.b.n / 8) as usize + self.b.len < bytes)
    }
}

/// Canonical, MSB-first Huffman decoder for code lengths up to 15 bits.
pub(super) struct Huff {
    /// `limit[l]`: first code value, left-aligned to 16 bits, that is too
    /// large for a code of length `l`.
    limit: [u32; 17],
    /// Index into `syms` of the first symbol of each length.
    first: [u32; 17],
    syms: Vec<u16>,
    quick: Vec<u16>,
}

const QUICK_BITS: u32 = 9;

impl Huff {
    pub(super) fn new() -> Self {
        Self {
            limit: [0; 17],
            first: [0; 17],
            syms: Vec::new(),
            quick: Vec::new(),
        }
    }

    /// Build from one code length (0..=15) per symbol.
    pub(super) fn build(&mut self, lens: &[u8]) {
        let mut count = [0u32; 17];
        for &l in lens {
            count[(l & 15) as usize] += 1;
        }
        count[0] = 0;
        let mut code = 0u32;
        let mut idx = 0u32;
        for l in 1..16 {
            self.first[l] = idx;
            code = code.saturating_add(count[l] << (16 - l));
            self.limit[l] = code.min(0x10000);
            idx += count[l];
        }
        self.limit[16] = 0x10000;
        self.first[16] = idx;
        self.syms.clear();
        self.syms.resize(idx as usize, 0);
        let mut next = self.first;
        for (s, &l) in lens.iter().enumerate() {
            let l = (l & 15) as usize;
            if l != 0 {
                if let Some(slot) = self.syms.get_mut(next[l] as usize) {
                    *slot = s as u16;
                }
                next[l] += 1;
            }
        }
        // Quick table: symbol and length for codes of at most QUICK_BITS.
        self.quick.clear();
        self.quick.resize(1 << QUICK_BITS, 0);
        let mut prev = 0u32;
        for l in 1..=QUICK_BITS as usize {
            let lim = self.limit[l];
            let mut c = prev;
            let step = 1u32 << (16 - l);
            let mut k = self.first[l];
            while c < lim {
                let sym = self.syms.get(k as usize).copied().unwrap_or(0);
                let lo = (c >> (16 - QUICK_BITS)) as usize;
                let hi = ((c + step) >> (16 - QUICK_BITS)) as usize;
                for slot in self.quick.iter_mut().take(hi).skip(lo) {
                    // A symbol never exceeds 1023 here; lengths fit 4 bits.
                    *slot = (sym << 4) | l as u16;
                }
                c += step;
                k += 1;
            }
            prev = lim;
        }
    }

    #[inline]
    pub(super) fn decode(&self, rd: &mut Rd<'_>) -> Result<u32> {
        let v = rd.peek(16)?;
        if let Some(&q) = self.quick.get((v >> (16 - QUICK_BITS)) as usize)
            && q != 0
        {
            rd.skip((q & 15) as u32)?;
            return Ok((q >> 4) as u32);
        }
        let mut l = QUICK_BITS as usize + 1;
        while l < 16 && v >= self.limit[l] {
            l += 1;
        }
        if l >= 16 {
            // No code matches: an incomplete table. Consume the longest
            // code so decoding cannot stall, and yield the first symbol.
            rd.skip(15)?;
            return Ok(self.syms.first().copied().unwrap_or(0) as u32);
        }
        rd.skip(l as u32)?;
        let idx = self.first[l] + ((v - self.limit[l - 1]) >> (16 - l));
        Ok(self.syms.get(idx as usize).copied().unwrap_or(0) as u32)
    }
}

/// The LZ sliding window. Its logical size is fixed, but the backing
/// buffer grows only as output is produced, so a header that declares a
/// huge dictionary costs nothing until that much data really decodes.
pub(super) struct Window {
    buf: Vec<u8>,
    /// Logical size: positions wrap here.
    size: u64,
    /// Total bytes ever written (absolute stream position).
    pub total: u64,
    /// `total % size`.
    pos: usize,
    /// Most bytes the backing buffer may grow to.
    limit: u64,
}

impl Window {
    pub(super) fn new(size: u64) -> Self {
        Self::with_limit(size, size)
    }

    /// A window of logical size `size` whose buffer may take at most
    /// `limit` bytes; decoding more than that fails cleanly.
    pub(super) fn with_limit(size: u64, limit: u64) -> Self {
        Self {
            buf: Vec::new(),
            size: size.clamp(1, (usize::MAX / 2) as u64),
            total: 0,
            pos: 0,
            limit,
        }
    }

    pub(super) fn size(&self) -> u64 {
        self.size
    }

    pub(super) fn limit(&self) -> u64 {
        self.limit
    }

    #[inline]
    fn slot(&mut self) -> Result<&mut u8> {
        if self.pos >= self.buf.len() {
            if self.buf.len() as u64 >= self.limit {
                return Err(Error::Unsupported(format!(
                    "rar: member needs a dictionary over the {} byte limit (raise RarOptions::max_dictionary)",
                    self.limit
                )));
            }
            let cap = self.size.min(self.limit);
            let want = (self.buf.len().max(64 * 1024) as u64 * 2).min(cap) as usize;
            let add = want.saturating_sub(self.buf.len()).max(1);
            self.buf
                .try_reserve_exact(add)
                .map_err(|_| Error::Unsupported("rar: dictionary does not fit in memory".into()))?;
            self.buf.resize(self.buf.len() + add, 0);
        }
        self.buf
            .get_mut(self.pos)
            .ok_or_else(|| corrupt("window position out of range"))
    }

    #[inline]
    pub(super) fn put(&mut self, v: u8) -> Result<()> {
        *self.slot()? = v;
        self.pos += 1;
        if self.pos as u64 >= self.size {
            self.pos = 0;
        }
        self.total += 1;
        Ok(())
    }

    /// Copy `len` bytes from `dist` bytes back. A distance reaching before
    /// the start of the data reads zeros, as the reference decoder's
    /// zero-filled window does.
    pub(super) fn copy(&mut self, dist: u64, len: u32) -> Result<()> {
        if dist == 0 || dist > self.size {
            return Err(corrupt("match distance outside the dictionary"));
        }
        let size = self.size as usize;
        let dist = dist as usize;
        let mut from = if self.pos >= dist {
            self.pos - dist
        } else {
            self.pos + size - dist
        };
        for _ in 0..len {
            let v = self.buf.get(from).copied().unwrap_or(0);
            self.put(v)?;
            from += 1;
            if from >= size {
                from = 0;
            }
        }
        Ok(())
    }

    /// Append `[from, to)` (absolute positions, at most one window back)
    /// to `out`.
    pub(super) fn extract(&self, from: u64, to: u64, out: &mut Vec<u8>) -> Result<()> {
        if from > to || to > self.total || self.total - from > self.size {
            return Err(corrupt("window range out of reach"));
        }
        let size = self.size as usize;
        let mut at = (from % self.size) as usize;
        let mut left = (to - from) as usize;
        while left > 0 {
            let run = left.min(size - at);
            let chunk = self
                .buf
                .get(at..at + run)
                .ok_or_else(|| corrupt("window range not yet written"))?;
            out.extend_from_slice(chunk);
            left -= run;
            at = 0;
        }
        Ok(())
    }
}
