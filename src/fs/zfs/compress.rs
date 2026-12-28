//! Block decompression: lzjb, zle, lz4, gzip-1..9 and zstd.

use super::bad;
use crate::{Error, Result};

const OFF: u8 = 2;
const LZJB: u8 = 3;
const EMPTY: u8 = 4;
const GZIP_1: u8 = 5;
const GZIP_9: u8 = 13;
const ZLE: u8 = 14;
const LZ4: u8 = 15;
const ZSTD: u8 = 16;

pub(crate) fn name(kind: u8) -> &'static str {
    match kind {
        OFF => "off",
        LZJB => "lzjb",
        EMPTY => "empty",
        GZIP_1..=GZIP_9 => "gzip",
        ZLE => "zle",
        LZ4 => "lz4",
        ZSTD => "zstd",
        _ => "unknown",
    }
}

/// Whether blocks of this kind are stored verbatim.
pub(crate) fn is_raw(kind: u8) -> bool {
    matches!(kind, OFF | EMPTY)
}

/// Expand `src` into exactly `lsize` bytes.
pub(crate) fn decompress(kind: u8, src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    let out = match kind {
        OFF | EMPTY => {
            let mut v = src.to_vec();
            v.resize(lsize, 0);
            v
        }
        LZJB => lzjb(src, lsize)?,
        ZLE => zle(src, lsize)?,
        LZ4 => lz4(src, lsize)?,
        GZIP_1..=GZIP_9 => gzip(src, lsize)?,
        ZSTD => zstd(src, lsize)?,
        other => {
            return Err(Error::Unsupported(format!(
                "zfs: compression algorithm {other}"
            )));
        }
    };
    if out.len() != lsize {
        return Err(bad(&format!(
            "{} block expanded to {} bytes, expected {lsize}",
            name(kind),
            out.len()
        )));
    }
    Ok(out)
}

fn lzjb(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(lsize);
    let mut bytes = src.iter().copied();
    let mut next = || bytes.next().ok_or_else(|| bad("truncated lzjb block"));
    let mut map = 0u8;
    let mut mask = 0u8;
    while out.len() < lsize {
        mask = mask.wrapping_shl(1);
        if mask == 0 {
            mask = 1;
            map = next()?;
        }
        if map & mask == 0 {
            out.push(next()?);
            continue;
        }
        let (a, b) = (usize::from(next()?), usize::from(next()?));
        let len = (a >> 2) + 3;
        let dist = ((a << 8) | b) & 0x3ff;
        if dist == 0 || dist > out.len() {
            return Err(bad("lzjb match before start of block"));
        }
        let from = out.len() - dist;
        for i in 0..len.min(lsize - out.len()) {
            out.push(out[from + i]);
        }
    }
    Ok(out)
}

fn zle(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    const LEVEL: usize = 64;
    let mut out = Vec::with_capacity(lsize);
    let mut pos = 0usize;
    while pos < src.len() && out.len() < lsize {
        let len = 1 + usize::from(src[pos]);
        pos += 1;
        if len <= LEVEL {
            let lit = src
                .get(pos..pos + len)
                .ok_or_else(|| bad("truncated zle block"))?;
            out.extend_from_slice(&lit[..len.min(lsize - out.len())]);
            pos += len;
        } else {
            let zeros = (len - LEVEL).min(lsize - out.len());
            out.resize(out.len() + zeros, 0);
        }
    }
    Ok(out)
}

fn be32(src: &[u8], at: usize) -> Result<usize> {
    let b = src
        .get(at..at + 4)
        .ok_or_else(|| bad("truncated compressed block header"))?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
}

fn lz4(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    let clen = be32(src, 0)?;
    let body = src
        .get(4..4usize.saturating_add(clen))
        .ok_or_else(|| bad("lz4 block length exceeds the block"))?;
    let mut out = Vec::new();
    compcol::lz4::block::decode_block(body, &mut out, lsize)
        .map_err(|e| bad(&format!("lz4 decode failed: {e}")))?;
    Ok(out)
}

/// Drive a streaming compcol decoder until `lsize` bytes are out.
#[cfg(any(feature = "gzip", feature = "zstd"))]
fn drain<D: compcol::Decoder>(mut dec: D, src: &[u8], lsize: usize, what: &str) -> Result<Vec<u8>> {
    use compcol::Status;
    let fail = |e: compcol::Error| bad(&format!("{what} decode failed: {e}"));
    let mut out = vec![0u8; lsize];
    let mut written = 0usize;
    let mut consumed = 0usize;
    loop {
        let (p, status) = dec
            .decode(src.get(consumed..).unwrap_or(&[]), &mut out[written..])
            .map_err(fail)?;
        consumed += p.consumed;
        written += p.written;
        match status {
            Status::StreamEnd => break,
            Status::OutputFull if written >= lsize => break,
            Status::OutputFull if p.written == 0 && p.consumed == 0 => break,
            Status::OutputFull => continue,
            Status::InputEmpty => {
                loop {
                    let (p, status) = dec.finish(&mut out[written..]).map_err(fail)?;
                    written += p.written;
                    if matches!(status, Status::StreamEnd) || p.written == 0 || written >= lsize {
                        break;
                    }
                }
                break;
            }
        }
    }
    out.truncate(written);
    Ok(out)
}

#[cfg(feature = "gzip")]
fn gzip(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    drain(compcol::zlib::Zlib::decoder(), src, lsize, "gzip")
}

#[cfg(not(feature = "gzip"))]
fn gzip(_: &[u8], _: usize) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "zfs: gzip-compressed blocks need the `gzip` feature".into(),
    ))
}

#[cfg(feature = "zstd")]
fn zstd(src: &[u8], lsize: usize) -> Result<Vec<u8>> {
    use compcol::Algorithm;
    // Header: compressed length, then version and level; the frame that
    // follows is written without the zstd magic number.
    let clen = be32(src, 0)?;
    let body = src
        .get(8..8usize.saturating_add(clen))
        .ok_or_else(|| bad("zstd block length exceeds the block"))?;
    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    frame.extend_from_slice(body);
    drain(compcol::zstd::Zstd::decoder(), &frame, lsize, "zstd")
}

#[cfg(not(feature = "zstd"))]
fn zstd(_: &[u8], _: usize) -> Result<Vec<u8>> {
    Err(Error::Unsupported(
        "zfs: zstd-compressed blocks need the `zstd` feature".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzjb_literals_and_match() {
        // Map 0b0000_1000: three literals, then a match of 3+3 at distance 3.
        let src = [0x08, b'a', b'b', b'c', 0x0c, 0x03];
        assert_eq!(lzjb(&src, 9).unwrap(), b"abcabcabc");
        assert!(lzjb(&[0x01, 0x00, 0x05], 4).is_err());
        assert!(lzjb(&[0x00, b'a'], 4).is_err());
    }

    #[test]
    fn zle_runs() {
        // Two literals, then a run of 5 zeros (63 + 5 = 68).
        assert_eq!(zle(&[1, 7, 8, 68], 7).unwrap(), [7, 8, 0, 0, 0, 0, 0]);
        assert!(zle(&[5, 1], 8).is_err());
    }
}
