//! DEFLATE (RFC 1951) bit-level primitives shared by the puffin transform
//! and by imgdiff patching: bit reader/writer, Huffman code construction,
//! block header parsing and a bounded inflater.

use crate::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("deflate: {reason}"))
}

/// Order in which code-length code lengths are stored.
pub(crate) const PERMUTATION: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
pub(crate) const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
pub(crate) const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
pub(crate) const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
pub(crate) const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const MAX_BITS: usize = 15;

/// LSB-first bit reader over a byte slice.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    /// Position in bits.
    pos: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn bits_left(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.pos)
    }

    /// Bytes touched so far (a partially read byte counts).
    pub(crate) fn bytes_used(&self) -> usize {
        self.pos.div_ceil(8)
    }

    /// The next `n <= 16` bits without consuming them; bits past the end
    /// read as zero.
    pub(crate) fn peek(&self, n: usize) -> u32 {
        let byte = self.pos / 8;
        let mut acc = 0u32;
        for i in 0..4 {
            acc |= u32::from(self.data.get(byte + i).copied().unwrap_or(0)) << (8 * i);
        }
        (acc >> (self.pos % 8)) & ((1u32 << n) - 1)
    }

    pub(crate) fn skip(&mut self, n: usize) -> Result<()> {
        if n > self.bits_left() {
            return Err(invalid("unexpected end of stream"));
        }
        self.pos += n;
        Ok(())
    }

    /// Consume `n <= 16` bits.
    pub(crate) fn take(&mut self, n: usize) -> Result<u32> {
        let v = self.peek(n);
        self.skip(n)?;
        Ok(v)
    }

    /// The bits up to the next byte boundary (without consuming them).
    pub(crate) fn boundary_bits(&self) -> u32 {
        self.peek((8 - self.pos % 8) % 8)
    }

    pub(crate) fn align(&mut self) {
        self.pos = self.pos.div_ceil(8) * 8;
    }

    /// Consume `n` whole bytes; the reader must be byte-aligned.
    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let start = self.pos / 8;
        let out = start
            .checked_add(n)
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| invalid("unexpected end of stream"))?;
        self.pos += n * 8;
        Ok(out)
    }
}

/// LSB-first bit writer into a growing buffer.
#[derive(Default)]
pub(crate) struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
}

impl BitWriter {
    /// Append the low `n <= 32` bits of `value`.
    pub(crate) fn put(&mut self, n: u32, value: u32) {
        if n == 0 {
            return;
        }
        let mask = if n >= 32 { u32::MAX } else { (1u32 << n) - 1 };
        self.acc |= u64::from(value & mask) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }

    /// Fill up to the next byte boundary with the low bits of `bits`.
    pub(crate) fn put_boundary(&mut self, bits: u32) {
        self.put((8 - self.nbits) % 8, bits);
    }

    /// Append whole bytes; the writer must be byte-aligned.
    pub(crate) fn put_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if self.nbits != 0 {
            return Err(invalid("internal: unaligned byte write"));
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// Zero-pad to a byte boundary and return the bytes.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.put_boundary(0);
        self.out
    }
}

/// Canonical Huffman codes of `lens`, bit-reversed for LSB-first output.
/// Rejects sets with more codes of one length than that length can hold.
fn reversed_codes(lens: &[u8]) -> Result<(Vec<u16>, usize)> {
    let mut count = [0u16; MAX_BITS + 1];
    for &l in lens {
        *count
            .get_mut(l as usize)
            .ok_or_else(|| invalid("code length out of range"))? += 1;
    }
    let max_bits = (1..=MAX_BITS).rev().find(|&b| count[b] != 0).unwrap_or(0);
    for (bits, &c) in count.iter().enumerate().skip(1) {
        if u32::from(c) > 1 << bits {
            return Err(invalid("oversubscribed code lengths"));
        }
    }
    count[0] = 0;
    let mut next = [0u16; MAX_BITS + 1];
    let mut code = 0u16;
    for bits in 1..=MAX_BITS {
        code = code.wrapping_add(count[bits - 1]) << 1;
        next[bits] = code;
    }
    let mut codes = vec![0u16; lens.len()];
    for (i, &l) in lens.iter().enumerate() {
        if l != 0 {
            let l = l as usize;
            codes[i] = next[l].reverse_bits() >> (16 - l);
            next[l] = next[l].wrapping_add(1);
        }
    }
    Ok((codes, max_bits))
}

/// Huffman decoder: a flat table indexed by the next `max_bits` bits.
pub(crate) struct Decoder {
    /// `symbol | 0x8000` for assigned slots.
    table: Vec<u16>,
    lens: Vec<u8>,
    max_bits: usize,
}

impl Decoder {
    pub(crate) fn new(lens: &[u8]) -> Result<Self> {
        let (codes, max_bits) = reversed_codes(lens)?;
        let mut table = vec![0u16; 1 << max_bits];
        // Longer codes first, so a (malformed) shorter prefix cannot hide
        // them; a well-formed code set never collides.
        let mut order: Vec<usize> = (0..lens.len()).filter(|&i| lens[i] != 0).collect();
        order.sort_by_key(|&i| std::cmp::Reverse(lens[i]));
        for i in order {
            let len = lens[i] as usize;
            let code = codes[i] as usize & ((1 << max_bits) - 1);
            let entry = i as u16 | 0x8000;
            if let Some(slot) = table.get_mut(code) {
                *slot = entry;
            }
            for fill in 1..1usize << (max_bits - len) {
                if let Some(slot) = table.get_mut((fill << len) | code)
                    && *slot & 0x8000 == 0
                {
                    *slot = entry;
                }
            }
        }
        Ok(Self {
            table,
            lens: lens.to_vec(),
            max_bits,
        })
    }

    /// Decode one symbol.
    pub(crate) fn read(&self, br: &mut BitReader<'_>) -> Result<u16> {
        let entry = self
            .table
            .get(br.peek(self.max_bits) as usize)
            .copied()
            .unwrap_or(0);
        if entry & 0x8000 == 0 || self.max_bits == 0 {
            return Err(invalid("invalid Huffman code"));
        }
        let sym = entry & 0x7fff;
        br.skip(self.lens[sym as usize] as usize)?;
        Ok(sym)
    }
}

/// Huffman encoder: the reversed code and length of every symbol.
pub(crate) struct Encoder {
    codes: Vec<u16>,
    lens: Vec<u8>,
}

impl Encoder {
    pub(crate) fn new(lens: &[u8]) -> Result<Self> {
        Ok(Self {
            codes: reversed_codes(lens)?.0,
            lens: lens.to_vec(),
        })
    }

    /// Write the code of `sym`; a symbol without a code writes nothing, as
    /// in puffin.
    pub(crate) fn write(&self, bw: &mut BitWriter, sym: usize) -> Result<()> {
        let (Some(&code), Some(&len)) = (self.codes.get(sym), self.lens.get(sym)) else {
            return Err(invalid("symbol outside the Huffman table"));
        };
        bw.put(u32::from(len), u32::from(code));
        Ok(())
    }
}

/// Code lengths of the fixed literal/length and distance codes.
pub(crate) fn fixed_lengths() -> (Vec<u8>, Vec<u8>) {
    let mut lit = vec![8u8; 288];
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    (lit, vec![5u8; 30])
}

/// Parse the header of a dynamic block (after BFINAL/BTYPE) and return the
/// literal/length and distance code lengths. When `meta` is given, the
/// header is also appended to it in puffin's byte-oriented form:
/// `HLIT, HDIST, HCLEN`, the code-length code lengths as nibbles, then one
/// byte per code-length symbol (`0..=15` literal, `16 + n` repeat previous,
/// `20 + n` short zero run, `28 + n` long zero run).
pub(crate) fn read_dynamic_header(
    br: &mut BitReader<'_>,
    mut meta: Option<&mut Vec<u8>>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let hlit = br.take(5)? as usize;
    let hdist = br.take(5)? as usize;
    let hclen = br.take(4)? as usize;
    let (num_lit, num_dist, num_codes) = (hlit + 257, hdist + 1, hclen + 4);
    if num_lit > 286 || num_dist > 30 {
        return Err(invalid("too many Huffman codes"));
    }
    if let Some(m) = meta.as_deref_mut() {
        m.extend_from_slice(&[hlit as u8, hdist as u8, hclen as u8]);
    }
    let mut code_lens = [0u8; 19];
    let mut nibble = None;
    for &slot in PERMUTATION.iter().take(num_codes) {
        let len = br.take(3)? as u8;
        code_lens[slot as usize] = len;
        if let Some(m) = meta.as_deref_mut() {
            match nibble.take() {
                Some(hi) => m.push(hi << 4 | len),
                None => nibble = Some(len),
            }
        }
    }
    if let (Some(m), Some(hi)) = (meta.as_deref_mut(), nibble) {
        m.push(hi << 4);
    }
    let code = Decoder::new(&code_lens)?;
    let total = num_lit + num_dist;
    let mut lens: Vec<u8> = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = code.read(br)?;
        let (byte, count, value) = match sym {
            0..=15 => (sym as u8, 1, sym as u8),
            16 => {
                let prev = *lens
                    .last()
                    .ok_or_else(|| invalid("repeat without a length"))?;
                let extra = br.take(2)?;
                (16 + extra as u8, 3 + extra as usize, prev)
            }
            17 => {
                let extra = br.take(3)?;
                (20 + extra as u8, 3 + extra as usize, 0)
            }
            18 => {
                let extra = br.take(7)?;
                (28 + extra as u8, 11 + extra as usize, 0)
            }
            _ => return Err(invalid("invalid code-length symbol")),
        };
        if let Some(m) = meta.as_deref_mut() {
            m.push(byte);
        }
        lens.extend(std::iter::repeat_n(value, count));
    }
    if lens.len() != total {
        return Err(invalid("code lengths overrun the table"));
    }
    let dist = lens.split_off(num_lit);
    Ok((lens, dist))
}

/// Inflate a raw DEFLATE stream. The output may not exceed `max_out`
/// bytes. Returns the data and the number of input bytes consumed.
// Only the block-based OTA reader inflates; it shares this file.
#[cfg_attr(not(feature = "android-block-ota"), allow(dead_code))]
pub(crate) fn inflate(data: &[u8], max_out: usize) -> Result<(Vec<u8>, usize)> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::new();
    let too_big = || invalid("output exceeds the declared size");
    loop {
        let last = br.take(1)? != 0;
        match br.take(2)? {
            0 => {
                br.align();
                let len = br.take(16)?;
                if len ^ br.take(16)? != 0xffff {
                    return Err(invalid("stored block length mismatch"));
                }
                let raw = br.bytes(len as usize)?;
                if raw.len() > max_out - out.len() {
                    return Err(too_big());
                }
                out.extend_from_slice(raw);
            }
            ty @ (1 | 2) => {
                let (lit, dist) = if ty == 1 {
                    fixed_lengths()
                } else {
                    read_dynamic_header(&mut br, None)?
                };
                let (lit, dist) = (Decoder::new(&lit)?, Decoder::new(&dist)?);
                loop {
                    let sym = lit.read(&mut br)? as usize;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(too_big());
                        }
                        out.push(sym as u8);
                        continue;
                    }
                    if sym == 256 {
                        break;
                    }
                    let li = sym - 257;
                    let (Some(&base), Some(&extra)) = (LENGTH_BASE.get(li), LENGTH_EXTRA.get(li))
                    else {
                        return Err(invalid("invalid length symbol"));
                    };
                    let len = base as usize + br.take(extra as usize)? as usize;
                    let di = dist.read(&mut br)? as usize;
                    let (Some(&base), Some(&extra)) = (DIST_BASE.get(di), DIST_EXTRA.get(di))
                    else {
                        return Err(invalid("invalid distance symbol"));
                    };
                    let distance = base as usize + br.take(extra as usize)? as usize;
                    if distance > out.len() {
                        return Err(invalid("distance reaches before the output"));
                    }
                    if len > max_out - out.len() {
                        return Err(too_big());
                    }
                    let start = out.len() - distance;
                    for i in 0..len {
                        let b = out[start + i];
                        out.push(b);
                    }
                }
            }
            _ => return Err(invalid("reserved block type")),
        }
        if last {
            break;
        }
    }
    Ok((out, br.bytes_used()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflates_stored_fixed_and_dynamic_blocks() {
        // `printf hello | gzip -1` style fixed block of "hello hello hello".
        // Stored block.
        let stored = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&stored, 5).unwrap(), (b"hello".to_vec(), 10));
        assert!(inflate(&stored, 4).is_err());
        // zlib level 9 raw deflate of b"abcabcabcabcabcabc\n" * 3 (fixed).
        let fixed = [75, 76, 74, 78, 68, 69, 92, 137, 68, 9, 1, 0];
        let want = b"abcabcabcabcabcabc\n".repeat(3);
        assert_eq!(inflate(&fixed, want.len()).unwrap().0, want);
        assert!(inflate(&fixed[..5], 100).is_err());
        assert!(inflate(&[0x07], 100).is_err());
    }

    #[test]
    fn bit_writer_round_trips_reader() {
        let mut w = BitWriter::default();
        w.put(3, 0b101);
        w.put(13, 0x1abc);
        w.put_boundary(0);
        w.put_bytes(b"xy").unwrap();
        w.put(1, 1);
        let bytes = w.finish();
        let mut r = BitReader::new(&bytes);
        assert_eq!(r.take(3).unwrap(), 0b101);
        assert_eq!(r.take(13).unwrap(), 0x1abc);
        r.align();
        assert_eq!(r.bytes(2).unwrap(), b"xy");
        assert_eq!(r.take(1).unwrap(), 1);
        assert!(r.take(8).is_err());
    }
}
