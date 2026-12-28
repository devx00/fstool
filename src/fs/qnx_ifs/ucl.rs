//! UCL NRV2B decompression (the `ucl_nrv2b_decompress_8` bit-stream).
//!
//! The stream interleaves literal bytes with a bit buffer that is refilled
//! one byte at a time, most significant bit first:
//!
//! ```text
//! 1                      literal byte follows
//! 0 <offset> <length>    match
//! ```
//!
//! A match offset is a variable-length number (two bits per step: a value
//! bit and a continue bit) whose value 2 means "reuse the last offset";
//! anything else supplies the high bits, with the low eight in the next
//! byte. The offset `0xffff_ffff` ends the stream. Lengths are two bits,
//! or a variable-length number when both are zero, and matches further
//! back than 0xd00 are one byte longer.

use crate::{Error, Result};

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("ucl: {reason}"))
}

struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    /// Bit buffer: the pending bits followed by a single marker bit.
    bb: u32,
}

impl Bits<'_> {
    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .src
            .get(self.pos)
            .ok_or_else(|| invalid("truncated stream"))?;
        self.pos += 1;
        Ok(b)
    }

    fn bit(&mut self) -> Result<u32> {
        self.bb = if self.bb & 0x7f != 0 {
            self.bb << 1
        } else {
            (u32::from(self.byte()?) << 1) | 1
        };
        Ok((self.bb >> 8) & 1)
    }
}

/// Decompress one NRV2B stream. `dst_len` is the largest output accepted:
/// the result may be shorter, and a stream that would produce more is an
/// error. Input after the end marker is ignored.
pub(crate) fn nrv2b_decompress(src: &[u8], dst_len: usize) -> Result<Vec<u8>> {
    let mut bits = Bits { src, pos: 0, bb: 0 };
    // Grown as data arrives, so a small stream cannot reserve `dst_len`.
    let mut out: Vec<u8> = Vec::new();
    let mut last_off: u64 = 1;
    loop {
        while bits.bit()? == 1 {
            if out.len() >= dst_len {
                return Err(invalid("output larger than declared"));
            }
            let b = bits.byte()?;
            out.push(b);
        }
        let mut off: u64 = 1;
        loop {
            off = off * 2 + u64::from(bits.bit()?);
            if off > 0x0100_0002 {
                return Err(invalid("match offset out of range"));
            }
            if bits.bit()? == 1 {
                break;
            }
        }
        if off == 2 {
            off = last_off;
        } else {
            // `off >= 3` here: the loop above yields at least 2.
            let v = (off - 3) * 256 + u64::from(bits.byte()?);
            if v == 0xffff_ffff {
                break;
            }
            off = v + 1;
            last_off = off;
        }
        let mut len = u64::from(bits.bit()?);
        len = len * 2 + u64::from(bits.bit()?);
        if len == 0 {
            len = 1;
            loop {
                len = len * 2 + u64::from(bits.bit()?);
                if len > dst_len as u64 {
                    return Err(invalid("output larger than declared"));
                }
                if bits.bit()? == 1 {
                    break;
                }
            }
            len += 2;
        }
        if off > 0xd00 {
            len += 1;
        }
        len += 1;
        if off > out.len() as u64 {
            return Err(invalid("match before the start of the output"));
        }
        if len > (dst_len - out.len()) as u64 {
            return Err(invalid("output larger than declared"));
        }
        // Both fit in `usize`: they are bounded by `out.len()` and `dst_len`.
        let (off, len) = (off as usize, len as usize);
        let start = out.len() - off;
        if off >= len {
            out.extend_from_within(start..start + len);
        } else {
            // Overlapping match: the copy feeds on its own output.
            out.reserve(len);
            for i in 0..len {
                let b = out.get(start + i).copied().unwrap_or(0);
                out.push(b);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::nrv2b_decompress;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// Far-match input: the tail repeats bytes from more than 0xd00 back.
    fn far() -> Vec<u8> {
        let mut b: Vec<u8> = (0..4096u32)
            .map(|i| {
                if i % 7 == 0 {
                    b'x'
                } else {
                    ((i * i) >> 3) as u8
                }
            })
            .collect();
        b.copy_within(10..210, 3600);
        b
    }

    // Streams written by `ucl_nrv2b_99_compress(.., level 9)` from libucl
    // 1.03 (Debian libucl-dev 1.03+repack-6+b3).
    const EMPTY: &str = "00000000000480ff";
    const ONE: &str = "8061000000000240ff";
    const RUN: &str = "90612204000000000012ff";
    const TEXT: &str = "ff7468652071756963ff6b2062726f776e20ff666f78206a756d70fe73206f76657220ff1e6c617a79fd20646f673b20812c1f636174fb2e20616263022100000000000480ff";
    const TEXT_PLAIN: &[u8] = b"the quick brown fox jumps over the lazy dog; the quick brown fox jumps over the lazy cat. abcabcabcabcabcabc";
    const FAR: &str = include_str!("ucl_far.hex");

    #[test]
    fn reference_vectors() {
        assert_eq!(nrv2b_decompress(&hex(EMPTY), 0).unwrap(), b"");
        assert_eq!(nrv2b_decompress(&hex(ONE), 1).unwrap(), b"a");
        assert_eq!(nrv2b_decompress(&hex(RUN), 300).unwrap(), vec![b'a'; 300]);
        assert_eq!(nrv2b_decompress(&hex(TEXT), 4096).unwrap(), TEXT_PLAIN);
        assert_eq!(nrv2b_decompress(&hex(FAR.trim()), 4096).unwrap(), far());
    }

    #[test]
    fn limits_and_damage() {
        assert!(nrv2b_decompress(&hex(RUN), 299).is_err());
        assert!(nrv2b_decompress(&hex(TEXT), TEXT_PLAIN.len() - 1).is_err());
        assert!(nrv2b_decompress(&[], 16).is_err());
        let text = hex(TEXT);
        for cut in 0..text.len() {
            assert!(nrv2b_decompress(&text[..cut], 4096).is_err(), "cut {cut}");
        }
        let far = hex(FAR.trim());
        for i in 0..far.len() {
            for bit in [0x01, 0x10, 0x80] {
                let mut bad = far.clone();
                bad[i] ^= bit;
                if let Ok(out) = nrv2b_decompress(&bad, 8192) {
                    assert!(out.len() <= 8192);
                }
            }
        }
    }
}
