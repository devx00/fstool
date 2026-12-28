//! Decoders for the per-node compressors of JFFS2.
//!
//! zlib, LZO and LZMA go through [`crate::compression`]; RTIME and the two
//! "rubin" arithmetic coders exist nowhere else and are decoded here.

use crate::compression::{self, Algo};
use crate::{Error, Result};

pub(super) const NONE: u8 = 0;
pub(super) const ZERO: u8 = 1;
const RTIME: u8 = 2;
const RUBINMIPS: u8 = 3;
const COPY: u8 = 4;
const DYNRUBIN: u8 = 5;
const ZLIB: u8 = 6;
const LZO: u8 = 7;
/// Not in mainline: the id OpenWrt's JFFS2 LZMA patch uses.
const LZMA: u8 = 8;

/// Probability scale and the fixed per-bit zero counts of RUBINMIPS.
const MIPS_DIVIDER: u64 = 1043;
const MIPS_BITS: [u64; 8] = [277, 249, 290, 267, 229, 341, 212, 241];
/// DYNRUBIN stores its eight per-bit counts in front of the bit stream,
/// scaled to this divider.
const DYN_DIVIDER: u64 = 256;
const DYN_HEADER: usize = 8;

/// Dictionary size of the OpenWrt LZMA encoder (lc = lp = pb = 0).
const LZMA_DICT: u32 = 0x2000;

fn corrupt(what: &str) -> Error {
    Error::InvalidImage(format!("jffs2: {what}"))
}

/// Expand one node body to exactly `dsize` bytes.
pub(super) fn decompress(compr: u8, src: &[u8], dsize: usize) -> Result<Vec<u8>> {
    let out = match compr {
        // COPY was reserved for "stored" data and never produced by the
        // Linux driver; it can only mean the same as NONE.
        NONE | COPY => src
            .get(..dsize)
            .ok_or_else(|| corrupt("stored node shorter than its data"))?
            .to_vec(),
        ZERO => vec![0; dsize],
        RTIME => rtime(src, dsize)?,
        RUBINMIPS => rubin(MIPS_DIVIDER, MIPS_BITS, src, dsize)?,
        DYNRUBIN => {
            let (head, body) = src
                .split_at_checked(DYN_HEADER)
                .ok_or_else(|| corrupt("dynrubin node shorter than its header"))?;
            let mut bits = [0u64; 8];
            for (bit, &b) in bits.iter_mut().zip(head) {
                *bit = u64::from(b);
            }
            rubin(DYN_DIVIDER, bits, body, dsize)?
        }
        ZLIB => compression::decompress(Algo::Zlib, src, dsize)?,
        LZO => compression::decompress(Algo::Lzo, src, dsize)?,
        LZMA => {
            // The node holds a bare LZMA1 stream; give it the `.lzma`
            // header the encoder's fixed parameters imply.
            let mut framed = Vec::with_capacity(src.len().saturating_add(13));
            framed.push(0); // (pb * 5 + lp) * 9 + lc
            framed.extend_from_slice(&LZMA_DICT.to_le_bytes());
            framed.extend_from_slice(&(dsize as u64).to_le_bytes());
            framed.extend_from_slice(src);
            compression::decompress(Algo::Lzma, &framed, dsize)?
        }
        other => {
            return Err(Error::Unsupported(format!(
                "jffs2: unknown compressor {other:#04x}"
            )));
        }
    };
    if out.len() != dsize {
        return Err(corrupt("node decompressed to the wrong length"));
    }
    Ok(out)
}

/// RTIME: every literal byte is followed by a count of bytes to repeat
/// from just after the previous occurrence of that same literal.
fn rtime(src: &[u8], dsize: usize) -> Result<Vec<u8>> {
    let short = || corrupt("truncated rtime stream");
    let mut last = [0usize; 256];
    let mut out = Vec::with_capacity(dsize);
    let mut pairs = src.chunks_exact(2);
    while out.len() < dsize {
        let pair = pairs.next().ok_or_else(short)?;
        let (value, repeat) = (pair[0], usize::from(pair[1]));
        out.push(value);
        let from = core::mem::replace(&mut last[usize::from(value)], out.len());
        // The source may run into the bytes being produced, so copy
        // one by one; never past the declared size.
        for i in from..from.saturating_add(repeat.min(dsize - out.len())) {
            let b = *out.get(i).ok_or_else(short)?;
            out.push(b);
        }
    }
    Ok(out)
}

const RUBIN_UPPER: u64 = 1 << 15;
const RUBIN_LOWER: u64 = RUBIN_UPPER - 1;

/// Binary arithmetic decoder shared by RUBINMIPS and DYNRUBIN. Bit `i` of
/// every byte is coded with its own fixed probability: `zeros[i]` out of
/// `divider` that it is set.
struct Rubin<'a> {
    src: &'a [u8],
    /// Next input bit, counted from the most significant bit of byte 0.
    at: usize,
    low: u64,
    range: u64,
    code: u64,
}

impl Rubin<'_> {
    /// Input past the end reads as zero bits, as trailing zero bits are
    /// not stored.
    fn pull(&mut self) -> u64 {
        let bit = self
            .src
            .get(self.at >> 3)
            .map_or(0, |b| (b >> (7 - (self.at & 7))) & 1);
        self.at = self.at.saturating_add(1);
        u64::from(bit)
    }

    fn bit(&mut self, clear: u64, set: u64) -> Result<bool> {
        if self.range == 0 {
            return Err(corrupt("corrupt rubin stream"));
        }
        while self.low >= RUBIN_UPPER || self.low + self.range <= RUBIN_UPPER {
            self.low = (self.low & RUBIN_LOWER) << 1;
            self.range <<= 1;
            self.code = ((self.code & RUBIN_LOWER) << 1) | self.pull();
        }
        let mut split = clear * self.range / (clear + set);
        if split == 0 {
            split = 1;
        }
        if split >= self.range {
            split = self.range - 1;
        }
        let symbol = self.code >= self.low + split;
        if symbol {
            self.low += split;
            split = self.range - split;
        }
        self.range = split;
        Ok(symbol)
    }
}

fn rubin(divider: u64, set: [u64; 8], src: &[u8], dsize: usize) -> Result<Vec<u8>> {
    let mut dec = Rubin {
        src,
        at: 0,
        low: 0,
        range: 2 * RUBIN_UPPER,
        code: 0,
    };
    for _ in 0..16 {
        dec.code = (dec.code << 1) | dec.pull();
    }
    let mut out = Vec::with_capacity(dsize);
    for _ in 0..dsize {
        let mut byte = 0u8;
        for (i, &set) in set.iter().enumerate() {
            // `set <= divider` for both coders, and `divider > 0`.
            if dec.bit(divider.saturating_sub(set), set)? {
                byte |= 1 << i;
            }
        }
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtime_repeats_and_overlaps() {
        // 'a', then 'b', then 'a' repeating "ba" twice over itself.
        let src = [b'a', 0, b'b', 0, b'a', 4];
        assert_eq!(rtime(&src, 7).unwrap(), b"abababa");
        // The repeat is clipped to the declared size.
        assert_eq!(rtime(&src, 5).unwrap(), b"ababa");
        assert!(rtime(&src, 8).is_err());
        assert!(rtime(b"a", 1).is_err());
    }

    #[test]
    fn stored_and_zero() {
        assert_eq!(decompress(NONE, b"abcd", 3).unwrap(), b"abc");
        assert_eq!(decompress(COPY, b"abcd", 4).unwrap(), b"abcd");
        assert!(decompress(NONE, b"ab", 3).is_err());
        assert_eq!(decompress(ZERO, b"", 3).unwrap(), [0, 0, 0]);
        assert!(matches!(
            decompress(0x55, b"", 1),
            Err(Error::Unsupported(_))
        ));
    }

    #[test]
    fn rubin_never_panics_on_noise() {
        let mut x = 7u32;
        let noise: Vec<u8> = (0..300)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect();
        for len in [0, 1, 7, 8, 9, 300] {
            assert_eq!(
                decompress(RUBINMIPS, &noise[..len], 500).unwrap().len(),
                500
            );
            let _ = decompress(DYNRUBIN, &noise[..len], 500);
        }
    }
}
