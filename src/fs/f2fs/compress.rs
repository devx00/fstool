//! F2FS compressed clusters.
//!
//! A compressed file is cut into clusters of `1 << i_log_cluster_size`
//! blocks. A cluster that compressed well enough is stored as
//!
//! ```text
//! slot 0        COMPRESS_ADDR
//! slot 1..=n    the n blocks holding the compressed payload
//! slot n+1..    NULL_ADDR, or NEW_ADDR while the saved blocks are
//!               still reserved for the file
//! ```
//!
//! and the payload opens with `struct compress_data`: `clen` (u32),
//! `chksum` (u32, the F2FS CRC32 of the `clen` payload bytes when the
//! inode's `COMPRESS_CHKSUM` flag is set), 16 reserved bytes, then the
//! codec stream, which always decodes to the whole cluster. A cluster
//! whose first slot is anything else is stored as plain blocks.
//!
//! LZO, LZ4 (LZ4HC produces the same stream) and zstd decode through
//! `compcol` behind the crate's `lzo` / `lz4` / `zstd` features. LZO-RLE
//! is LZO1X with a version header and a zero-run instruction that
//! `compcol`'s decoder does not implement, so it is decoded by
//! [`lzo1x_decompress`] below (written from
//! `Documentation/staging/lzo.rst`).
//!
//! Reference: kernel `fs/f2fs/compress.c`, `fs/f2fs/f2fs.h`.

use super::constants::{
    COMPRESS_LZ4, COMPRESS_LZO, COMPRESS_LZORLE, COMPRESS_ZSTD, F2FS_BLKSIZE, f2fs_crc32,
};
use crate::compression::{Algo, decompress};
use crate::{Error, Result};

/// `sizeof(struct compress_data)` up to `cdata`.
pub(crate) const COMPRESS_HEADER_SIZE: usize = 24;

/// Largest cluster in bytes (`1 << MAX_COMPRESS_LOG_SIZE` blocks).
pub(crate) const MAX_CLUSTER_BYTES: usize = F2FS_BLKSIZE << 8;

/// Name of a compression algorithm id, for messages.
pub(crate) fn algorithm_name(algo: u8) -> &'static str {
    match algo {
        COMPRESS_LZO => "lzo",
        COMPRESS_LZ4 => "lz4",
        COMPRESS_ZSTD => "zstd",
        COMPRESS_LZORLE => "lzo-rle",
        _ => "unknown",
    }
}

/// Decode the payload of one compressed cluster. `raw` is the cluster's
/// compressed blocks concatenated; the result is exactly `out_len`
/// bytes (the whole cluster).
pub(crate) fn decompress_cluster(
    algo: u8,
    verify_chksum: bool,
    raw: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let bad = |m: String| Error::InvalidImage(format!("f2fs: compressed cluster: {m}"));
    if out_len > MAX_CLUSTER_BYTES {
        return Err(bad(format!("cluster of {out_len} bytes")));
    }
    let head = raw
        .get(..COMPRESS_HEADER_SIZE)
        .ok_or_else(|| bad("shorter than its header".into()))?;
    let clen = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let chksum = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let cdata = raw
        .get(COMPRESS_HEADER_SIZE..)
        .and_then(|d| d.get(..clen))
        .filter(|d| !d.is_empty())
        .ok_or_else(|| bad(format!("clen {clen} does not fit its {} bytes", raw.len())))?;
    if verify_chksum {
        let got = f2fs_crc32(cdata);
        if got != chksum {
            return Err(bad(format!(
                "checksum mismatch (stored {chksum:08x}, computed {got:08x})"
            )));
        }
    }
    let out = match algo {
        COMPRESS_LZO => decompress(Algo::Lzo, cdata, out_len)?,
        COMPRESS_LZ4 => decompress(Algo::Lz4, cdata, out_len)?,
        COMPRESS_ZSTD => decompress(Algo::Zstd, cdata, out_len)?,
        COMPRESS_LZORLE => lzo1x_decompress(cdata, out_len)?,
        other => {
            return Err(Error::Unsupported(format!(
                "f2fs: compression algorithm {other}"
            )));
        }
    };
    if out.len() != out_len {
        return Err(bad(format!(
            "{} stream decoded to {} bytes, cluster is {out_len}",
            algorithm_name(algo),
            out.len()
        )));
    }
    Ok(out)
}

/// Decode an LZO1X stream, including the LZO-RLE extension (a leading
/// `17, version` pair; with version ≥ 1 the long-distance instruction
/// whose distance bits are all ones encodes a run of zeros). Output
/// past `max_out` is an error.
pub(crate) fn lzo1x_decompress(input: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let corrupt = || Error::InvalidImage("f2fs: corrupt LZO stream".into());
    let mut out: Vec<u8> = Vec::with_capacity(max_out.min(MAX_CLUSTER_BYTES));
    let mut ip = 0usize;

    let mut version = 0u8;
    if input.len() >= 5 && input[0] == 17 {
        version = input[1];
        ip = 2;
    }

    // Copy `n` literal bytes from the input.
    let literals = |out: &mut Vec<u8>, ip: &mut usize, n: usize| -> Result<()> {
        let end = ip.checked_add(n).ok_or_else(corrupt)?;
        let src = input.get(*ip..end).ok_or_else(corrupt)?;
        if out.len() + n > max_out {
            return Err(corrupt());
        }
        out.extend_from_slice(src);
        *ip = end;
        Ok(())
    };
    // Copy `len` bytes from `dist` back in the output; the ranges may
    // overlap, repeating the bytes in between.
    let copy = |out: &mut Vec<u8>, dist: usize, len: usize| -> Result<()> {
        if dist == 0 || dist > out.len() || out.len() + len > max_out {
            return Err(corrupt());
        }
        let start = out.len() - dist;
        for i in 0..len {
            let b = out[start + i];
            out.push(b);
        }
        Ok(())
    };
    // A length continued in following bytes: each zero byte adds 255,
    // the first non-zero byte ends it.
    let extended = |ip: &mut usize, base: usize| -> Result<usize> {
        let mut len = base;
        loop {
            let b = *input.get(*ip).ok_or_else(corrupt)?;
            *ip += 1;
            if b != 0 {
                return Ok(len + b as usize);
            }
            len += 255;
        }
    };
    let byte = |ip: &mut usize| -> Result<usize> {
        let b = *input.get(*ip).ok_or_else(corrupt)?;
        *ip += 1;
        Ok(b as usize)
    };
    let le16 = |ip: usize| -> Result<usize> {
        let b = input.get(ip..ip + 2).ok_or_else(corrupt)?;
        Ok(b[0] as usize | (b[1] as usize) << 8)
    };

    // Literals the previous instruction ended with: 0..=3, or 4 after a
    // literal-run instruction.
    let mut state = 0usize;
    let first = *input.get(ip).ok_or_else(corrupt)?;
    if first > 17 {
        ip += 1;
        let n = first as usize - 17;
        literals(&mut out, &mut ip, n)?;
        state = n.min(4);
    }

    loop {
        let t = byte(&mut ip)?;
        let trailing;
        if t < 16 {
            if state == 0 {
                let len = if t == 0 { extended(&mut ip, 15)? } else { t };
                literals(&mut out, &mut ip, len + 3)?;
                state = 4;
                continue;
            }
            let h = byte(&mut ip)?;
            if state == 4 {
                copy(&mut out, (h << 2) + (t >> 2) + 2049, 3)?;
            } else {
                copy(&mut out, (h << 2) + (t >> 2) + 1, 2)?;
            }
            trailing = t & 3;
        } else if t < 32 {
            let next = le16(ip)?;
            if version >= 1 && t & 0xF8 == 0x18 && next & 0xFFFC == 0xFFFC {
                // Zero run.
                let x = *input.get(ip + 2).ok_or_else(corrupt)? as usize;
                let run = ((x << 3) | (t & 7)) + 4;
                if out.len() + run > max_out {
                    return Err(corrupt());
                }
                out.resize(out.len() + run, 0);
                ip += 3;
                trailing = next & 3;
            } else {
                let len = if t & 7 == 0 {
                    extended(&mut ip, 7)?
                } else {
                    t & 7
                };
                let next = le16(ip)?;
                ip += 2;
                let dist = 16384 + ((t & 8) << 11) + (next >> 2);
                if dist == 16384 {
                    // End-of-stream marker.
                    return Ok(out);
                }
                copy(&mut out, dist, len + 2)?;
                trailing = next & 3;
            }
        } else if t < 64 {
            let len = if t & 31 == 0 {
                extended(&mut ip, 31)?
            } else {
                t & 31
            };
            let next = le16(ip)?;
            ip += 2;
            copy(&mut out, (next >> 2) + 1, len + 2)?;
            trailing = next & 3;
        } else {
            let len = if t < 128 {
                3 + ((t >> 5) & 1)
            } else {
                5 + ((t >> 5) & 3)
            };
            let h = byte(&mut ip)?;
            copy(&mut out, (h << 3) + ((t >> 2) & 7) + 1, len)?;
            trailing = t & 3;
        }
        literals(&mut out, &mut ip, trailing)?;
        state = trailing;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-assembled LZO1X streams exercising each instruction class.
    #[test]
    fn lzo1x_instructions() {
        // First byte 17+5: five literals; then the 3-byte copy
        // 0b010_100_00 with distance (h << 3) + 4 + 1 = 5; then the end
        // marker.
        let s = [22, b'a', b'b', b'c', b'd', b'e', 0x50, 0x00, 0x11, 0, 0];
        assert_eq!(lzo1x_decompress(&s, 64).unwrap(), b"abcdeabc");
        // The same output must not fit a smaller bound.
        assert!(lzo1x_decompress(&s, 7).is_err());

        // Long literal run through the state-0 instruction: t=1 -> 4
        // literals, then M3 (0x20|2: len 4, distance 1) repeating 'z'.
        let s = [1, b'w', b'x', b'y', b'z', 0x22, 0x00, 0x00, 0x11, 0, 0];
        assert_eq!(lzo1x_decompress(&s, 64).unwrap(), b"wxyzzzzz");

        // Truncated and garbage inputs fail cleanly.
        assert!(lzo1x_decompress(&[], 64).is_err());
        assert!(lzo1x_decompress(&s[..6], 64).is_err());
        // Copy from before the start of the output.
        assert!(lzo1x_decompress(&[18, b'a', 0x40, 0x09, 0x11, 0, 0], 64).is_err());
    }

    /// LZO-RLE: version header, then a zero-run instruction
    /// `0b0001_1LLL, 0xFC|S, 0xFF, X` = `((X << 3) | L) + 4` zeros.
    #[test]
    fn lzo_rle_zero_run() {
        let s = [
            17, 1, // bitstream version 1
            19, b'h', b'i', // two literals
            0x1B, 0xFD, 0xFF, 2, // run of ((2 << 3) | 3) + 4 = 23 zeros, 1 trailing literal
            b'!', 0x11, 0, 0,
        ];
        let mut want = b"hi".to_vec();
        want.extend([0u8; 23]);
        want.push(b'!');
        assert_eq!(lzo1x_decompress(&s, 64).unwrap(), want);
        // Without the version header the same bytes are a (bogus)
        // long-distance copy, as in plain LZO1X.
        assert!(lzo1x_decompress(&s[2..], 64).is_err());
    }

    #[test]
    fn cluster_header_is_validated() {
        let mut raw = vec![0u8; 4096];
        // clen larger than the cluster's blocks.
        raw[..4].copy_from_slice(&5000u32.to_le_bytes());
        assert!(decompress_cluster(COMPRESS_LZORLE, false, &raw, 16384).is_err());
        // clen 0.
        raw[..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(decompress_cluster(COMPRESS_LZORLE, false, &raw, 16384).is_err());
        // Unknown algorithm, oversized cluster, short buffer.
        raw[..4].copy_from_slice(&16u32.to_le_bytes());
        assert!(matches!(
            decompress_cluster(9, false, &raw, 16384),
            Err(Error::Unsupported(_))
        ));
        assert!(decompress_cluster(COMPRESS_LZORLE, false, &raw, MAX_CLUSTER_BYTES + 1).is_err());
        assert!(decompress_cluster(COMPRESS_LZORLE, false, &raw[..10], 16384).is_err());

        // A valid LZO-RLE payload of 16384 zeros: header, 4 literals...
        // simplest is one literal then zero runs. 16383 = 7 * 2051 + 2026.
        let mut c = vec![17, 1, 18, 0];
        let mut left = 16383usize;
        while left > 0 {
            let run = left.min(2051);
            let v = run - 4;
            c.extend([0x18 | (v & 7) as u8, 0xFC, 0xFF, (v >> 3) as u8]);
            left -= run;
        }
        c.extend([0x11, 0, 0]);
        let mut raw = vec![0u8; 4096];
        raw[..4].copy_from_slice(&(c.len() as u32).to_le_bytes());
        raw[4..8].copy_from_slice(&f2fs_crc32(&c).to_le_bytes());
        raw[24..24 + c.len()].copy_from_slice(&c);
        let out = decompress_cluster(COMPRESS_LZORLE, true, &raw, 16384).unwrap();
        assert_eq!(out, vec![0u8; 16384]);
        // A flipped payload byte fails the checksum; a wrong cluster
        // size fails the length check.
        let mut bad = raw.clone();
        bad[30] ^= 1;
        assert!(decompress_cluster(COMPRESS_LZORLE, true, &bad, 16384).is_err());
        assert!(decompress_cluster(COMPRESS_LZORLE, false, &raw, 8192).is_err());
    }
}
