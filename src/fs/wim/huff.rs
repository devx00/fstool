//! Canonical Huffman decoding, the forward bit reader and the match copy
//! shared by the LZX and LZMS decoders.

/// Longest codeword any WIM codec uses.
pub(super) const MAX_LEN: usize = 16;
const TABLE_BITS: u32 = 10;

pub(super) type CodecResult<T> = core::result::Result<T, &'static str>;

/// Decoder for a canonical prefix code whose codewords are read most
/// significant bit first. Codewords of up to `TABLE_BITS` bits resolve
/// through one table lookup; longer ones through the per-length ranges of
/// the canonical ordering.
pub(super) struct Huff {
    /// `symbol << 4 | length`, or 0 for a prefix that needs the slow path.
    table: Vec<u16>,
    /// First codeword of each length.
    first: [u32; MAX_LEN + 1],
    count: [u32; MAX_LEN + 1],
    /// Index into `syms` of the first symbol of each length.
    start: [u32; MAX_LEN + 1],
    /// Symbols ordered by (length, symbol).
    syms: Vec<u16>,
    max_len: usize,
}

impl Huff {
    pub(super) fn new() -> Self {
        Self {
            table: vec![0; 1 << TABLE_BITS],
            first: [0; MAX_LEN + 1],
            count: [0; MAX_LEN + 1],
            start: [0; MAX_LEN + 1],
            syms: Vec::new(),
            max_len: 0,
        }
    }

    /// Build the decoder from per-symbol codeword lengths (0 = unused).
    /// An over-subscribed code is always rejected. An incomplete code is
    /// accepted when it is empty or `allow_incomplete` is set; its unused
    /// codewords then fail to decode.
    pub(super) fn build(&mut self, lens: &[u8], allow_incomplete: bool) -> CodecResult<()> {
        if lens.len() > 4096 {
            return Err("too many Huffman symbols");
        }
        self.count = [0; MAX_LEN + 1];
        self.max_len = 0;
        for &l in lens {
            let l = usize::from(l);
            if l > MAX_LEN {
                return Err("Huffman codeword too long");
            }
            if l != 0 {
                self.count[l] += 1;
                self.max_len = self.max_len.max(l);
            }
        }
        let mut space: i64 = 1;
        for len in 1..=MAX_LEN {
            space = space * 2 - i64::from(self.count[len]);
            if space < 0 {
                return Err("over-subscribed Huffman code");
            }
        }
        if space != 0 && self.max_len != 0 && !allow_incomplete {
            return Err("incomplete Huffman code");
        }
        let mut code = 0u32;
        let mut index = 0u32;
        for len in 1..=MAX_LEN {
            code = (code + self.count[len - 1]) << 1;
            self.first[len] = code;
            self.start[len] = index;
            index += self.count[len];
        }
        self.syms.clear();
        self.syms.resize(index as usize, 0);
        self.table.fill(0);
        let mut next_index = self.start;
        let mut next_code = self.first;
        for (sym, &l) in lens.iter().enumerate() {
            let len = usize::from(l);
            if len == 0 {
                continue;
            }
            if let Some(slot) = self.syms.get_mut(next_index[len] as usize) {
                *slot = sym as u16;
            }
            next_index[len] += 1;
            let code = next_code[len];
            next_code[len] += 1;
            if len as u32 <= TABLE_BITS {
                let shift = TABLE_BITS - len as u32;
                let lo = (code << shift) as usize;
                let hi = lo + (1usize << shift);
                if let Some(range) = self.table.get_mut(lo..hi) {
                    range.fill((sym as u16) << 4 | len as u16);
                }
            }
        }
        Ok(())
    }

    /// Decode one symbol from the next 16 bits of the stream (`bits` holds
    /// them in its low half, first bit highest). Returns the symbol and the
    /// number of bits it used.
    pub(super) fn decode(&self, bits: u32) -> Option<(u16, u32)> {
        let bits = bits & 0xffff;
        let e = *self.table.get((bits >> (16 - TABLE_BITS)) as usize)?;
        if e != 0 {
            return Some((e >> 4, u32::from(e & 15)));
        }
        for len in (TABLE_BITS as usize + 1)..=self.max_len {
            let code = bits >> (16 - len);
            let d = code.wrapping_sub(self.first[len]);
            if d < self.count[len] {
                let sym = *self.syms.get((self.start[len] + d) as usize)?;
                return Some((sym, len as u32));
            }
        }
        None
    }
}

/// Reader for a stream of little-endian 16-bit units whose bits are used
/// from the top down (LZX). Units are pulled only when a request
/// needs them, because the format interleaves byte-aligned data with the
/// bit stream. Reading past the end yields zero bits; callers are bounded
/// by the output size, so that cannot loop.
pub(super) struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    n: u32,
}

impl<'a> BitReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            n: 0,
        }
    }

    /// Make at least `k <= 17` bits available.
    pub(super) fn ensure(&mut self, k: u32) {
        while self.n < k {
            let w = self.u16le();
            self.buf |= w << (16 - self.n);
            self.n += 16;
        }
    }

    fn consume(&mut self, k: u32) {
        self.buf = self.buf.checked_shl(k).unwrap_or(0);
        self.n = self.n.saturating_sub(k);
    }

    /// Read `k <= 17` bits.
    pub(super) fn bits(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.ensure(k);
        let v = self.buf >> (32 - k);
        self.consume(k);
        v
    }

    pub(super) fn sym(&mut self, h: &Huff) -> CodecResult<u16> {
        self.ensure(16);
        let (sym, len) = h.decode(self.buf >> 16).ok_or("invalid Huffman codeword")?;
        self.consume(len);
        Ok(sym)
    }

    /// Next byte of the underlying stream, bypassing the bit buffer.
    pub(super) fn byte(&mut self) -> u32 {
        let b = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1);
        u32::from(b)
    }

    /// Next 16-bit unit of the underlying stream, bypassing the bit buffer.
    pub(super) fn u16le(&mut self) -> u32 {
        let lo = self.byte();
        let hi = self.byte();
        hi << 8 | lo
    }

    /// LZX alignment before an uncompressed block: drop the rest of the
    /// current unit, or a whole unit when already aligned.
    pub(super) fn align(&mut self) {
        self.ensure(1);
        self.buf = 0;
        self.n = 0;
    }

    /// Take `len` raw bytes at the current stream position. Only valid
    /// while the bit buffer is empty.
    pub(super) fn raw(&mut self, len: usize) -> CodecResult<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or("truncated input")?;
        let s = self.data.get(self.pos..end).ok_or("truncated input")?;
        self.pos = end;
        Ok(s)
    }
}

/// Copy an LZ77 match of `len` bytes from `offset` bytes back, ending at
/// `*pos + len`. Source and destination may overlap.
pub(super) fn lz_copy(
    out: &mut [u8],
    pos: &mut usize,
    offset: usize,
    len: usize,
) -> CodecResult<()> {
    let o = *pos;
    if offset == 0 || offset > o {
        return Err("match offset before start of data");
    }
    if len > out.len().saturating_sub(o) {
        return Err("match overruns output");
    }
    if offset >= len {
        out.copy_within(o - offset..o - offset + len, o);
    } else {
        for i in o..o + len {
            out[i] = out[i - offset];
        }
    }
    *pos = o + len;
    Ok(())
}
