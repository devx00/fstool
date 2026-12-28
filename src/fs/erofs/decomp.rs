//! Decode one EROFS physical cluster.
//!
//! A pcluster holds either plain data (*shifted*: stored from the first
//! byte; *interlaced*: stored at the offset it has inside its logical
//! block, wrapping around) or one compressed stream. Compressed streams
//! are right-aligned in the pcluster behind zero padding ("0padding");
//! images older than that feature store LZ4 from the first byte followed
//! by arbitrary data, which is why LZ4 is always decoded up to the wanted
//! output length rather than to the end of its input.
//!
//! LZ4 blocks are decoded here: an extent may reference only a prefix of
//! what its pcluster decodes to (deduplication), and the decoder must
//! stop there. MicroLZMA, DEFLATE and Zstandard go through `compcol`.

use super::invalid;
use crate::{Error, Result};

/// Largest LZMA dictionary the format allows.
pub(super) const LZMA_MAX_DICT: u32 = 8 << 20;

/// The compression parameters of the superblock.
pub(super) struct Config {
    /// Compressed streams sit behind leading zero bytes.
    pub zero_padding: bool,
    pub lz4_max_distance: u16,
    pub lzma_dict: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            zero_padding: false,
            lz4_max_distance: 0,
            lzma_dict: LZMA_MAX_DICT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Alg {
    Shifted,
    Interlaced,
    Lz4,
    Lzma,
    Deflate,
    Zstd,
}

impl Alg {
    /// The on-disk algorithm number of a compressed cluster.
    pub(super) fn from_id(id: u8) -> Result<Self> {
        Ok(match id {
            0 => Self::Lz4,
            1 => Self::Lzma,
            2 => Self::Deflate,
            3 => Self::Zstd,
            _ => {
                return Err(Error::Unsupported(format!(
                    "erofs: unknown compression algorithm {id}"
                )));
            }
        })
    }

    pub(super) fn compressed(self) -> bool {
        !matches!(self, Self::Shifted | Self::Interlaced)
    }
}

/// How an extent maps onto its pcluster.
pub(super) struct Layout {
    pub block_size: usize,
    /// Offset of the pcluster's first byte inside its block.
    pub in_offset: usize,
    /// Logical offset of the extent.
    pub la: u64,
    /// Decoded length of the extent.
    pub len: usize,
    /// The extent is a prefix of what the pcluster decodes to.
    pub partial: bool,
}

/// Decode an extent of `layout.len` bytes from the pcluster bytes `src`.
pub(super) fn decode(cfg: &Config, alg: Alg, src: &[u8], layout: &Layout) -> Result<Vec<u8>> {
    let len = layout.len;
    let bs = layout.block_size;
    let short = || invalid("not enough plain data in a cluster");
    match alg {
        Alg::Shifted => return Ok(src.get(..len).ok_or_else(short)?.to_vec()),
        Alg::Interlaced => {
            // The piece up to the end of the logical block is stored at
            // the end of the pcluster, the rest at its start.
            let first = bs - (layout.la % bs as u64) as usize;
            let at = src.len().checked_sub(first).ok_or_else(short)?;
            let head = first.min(len);
            let mut out = Vec::with_capacity(len);
            out.extend_from_slice(src.get(at..at + head).ok_or_else(short)?);
            out.extend_from_slice(src.get(..len - head).ok_or_else(short)?);
            return Ok(out);
        }
        _ => {}
    }
    let src = if cfg.zero_padding || alg != Alg::Lz4 {
        let scan = src.len().min(bs - layout.in_offset % bs);
        let pad = src
            .iter()
            .take(scan)
            .position(|b| *b != 0)
            .ok_or_else(|| invalid("compressed data start not found"))?;
        src.get(pad..).unwrap_or_default()
    } else {
        src
    };
    let mut out = vec![0; len];
    let done = match alg {
        Alg::Lz4 => lz4_block(src, &mut out),
        Alg::Lzma => lzma(cfg, src, &mut out, layout.partial)?,
        Alg::Deflate => deflate(src, &mut out)?,
        _ => zstd(src, &mut out)?,
    };
    if done != Some(len) {
        return Err(invalid("corrupt or short compressed cluster"));
    }
    Ok(out)
}

/// Decode one LZ4 block until `out` is full or the block ends, like
/// `LZ4_decompress_safe_partial`. Returns the bytes produced, or `None`
/// for a malformed block.
fn lz4_block(src: &[u8], out: &mut [u8]) -> Option<usize> {
    fn length(src: &[u8], ip: &mut usize, nibble: u8) -> Option<usize> {
        let mut len = usize::from(nibble);
        if nibble == 15 {
            loop {
                let b = *src.get(*ip)?;
                *ip += 1;
                len = len.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        Some(len)
    }
    let (mut ip, mut op) = (0, 0);
    loop {
        let token = *src.get(ip)?;
        ip += 1;
        let literals = length(src, &mut ip, token >> 4)?;
        let n = literals.min(out.len() - op);
        out.get_mut(op..op + n)?
            .copy_from_slice(src.get(ip..ip.checked_add(n)?)?);
        op += n;
        if op == out.len() {
            return Some(op);
        }
        ip += literals;
        if ip >= src.len() {
            // The last sequence of a block is literals only.
            return Some(op);
        }
        let offset = usize::from(u16::from_le_bytes([*src.get(ip)?, *src.get(ip + 1)?]));
        ip += 2;
        if offset == 0 || offset > op {
            return None;
        }
        let n = length(src, &mut ip, token & 15)?
            .checked_add(4)?
            .min(out.len() - op);
        // The match may overlap its own output: each pass copies what
        // is already there, doubling the run.
        let start = op - offset;
        let mut done = 0;
        while done < n {
            let step = (n - done).min(offset + done);
            out.copy_within(start..start + step, op + done);
            done += step;
        }
        op += n;
        if op == out.len() {
            return Some(op);
        }
    }
}

/// Feed `parts` to a decoder until `out` is full or the stream ends.
/// `None` for a decoding error.
#[cfg(any(feature = "lzma", feature = "gzip", feature = "zstd"))]
fn drive<D: compcol::Decoder>(mut dec: D, parts: &[&[u8]], out: &mut [u8]) -> Option<usize> {
    use compcol::Status;
    let mut written = 0;
    for part in parts {
        let mut part = *part;
        while !part.is_empty() {
            let (p, status) = dec.decode(part, out.get_mut(written..)?).ok()?;
            written += p.written;
            part = part.get(p.consumed..)?;
            if written == out.len() || status == Status::StreamEnd {
                return Some(written);
            }
            if p.consumed == 0 && p.written == 0 {
                return None;
            }
        }
    }
    loop {
        let (p, status) = dec.finish(out.get_mut(written..)?).ok()?;
        written += p.written;
        if written == out.len() || status == Status::StreamEnd || p.written == 0 {
            return Some(written);
        }
    }
}

/// MicroLZMA: a raw LZMA1 stream without end marker whose first byte
/// (always zero in LZMA) carries the inverted properties byte instead.
#[cfg(feature = "lzma")]
fn lzma(cfg: &Config, src: &[u8], out: &mut [u8], partial: bool) -> Result<Option<usize>> {
    use compcol::Algorithm;
    let Some((&props, rest)) = src.split_first() else {
        return Ok(None);
    };
    let len = out.len();
    // Presented to the decoder as a `.lzma` stream. A declared size makes
    // it insist on a cleanly ended stream, which a partially referenced
    // pcluster is not; without one it stops when the output is full, but
    // reports a stream ending exactly there as truncated. Try the form
    // the extent asks for first.
    let mut attempt = |sized: bool| {
        let mut header = [0xff; 13];
        header[0] = !props;
        header[1..5].copy_from_slice(&cfg.lzma_dict.to_le_bytes());
        if sized {
            header[5..].copy_from_slice(&(len as u64).to_le_bytes());
        }
        let config = compcol::lzma::DecoderConfig::with_max_dict_size(u64::from(LZMA_MAX_DICT));
        let dec = compcol::lzma::Lzma::decoder_with(config);
        drive(dec, &[&header, &[0], rest], out)
    };
    Ok(match attempt(!partial) {
        Some(n) if n == len => Some(n),
        _ => attempt(partial),
    })
}

#[cfg(not(feature = "lzma"))]
fn lzma(_: &Config, _: &[u8], _: &mut [u8], _: bool) -> Result<Option<usize>> {
    Err(Error::Unsupported(
        "erofs: LZMA-compressed data needs the `lzma` feature".into(),
    ))
}

#[cfg(feature = "gzip")]
fn deflate(src: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
    use compcol::Algorithm;
    Ok(drive(compcol::deflate::Deflate::decoder(), &[src], out))
}

#[cfg(not(feature = "gzip"))]
fn deflate(_: &[u8], _: &mut [u8]) -> Result<Option<usize>> {
    Err(Error::Unsupported(
        "erofs: DEFLATE-compressed data needs the `gzip` feature".into(),
    ))
}

#[cfg(feature = "zstd")]
fn zstd(src: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
    use compcol::Algorithm;
    Ok(drive(compcol::zstd::Zstd::decoder(), &[src], out))
}

#[cfg(not(feature = "zstd"))]
fn zstd(_: &[u8], _: &mut [u8]) -> Result<Option<usize>> {
    Err(Error::Unsupported(
        "erofs: Zstandard-compressed data needs the `zstd` feature".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lz4(src: &[u8], len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0; len];
        let n = lz4_block(src, &mut out)?;
        out.truncate(n);
        Some(out)
    }

    // Blocks cut out of frames written by the reference `lz4` 1.10.0
    // (`lz4 -1 --no-frame-crc -BD`, `-9` for the last).
    #[test]
    fn lz4_reference_blocks() {
        let abc = [
            0x3f, 0x61, 0x62, 0x63, 0x03, 0x00, 0x26, 0x80, 0x78, 0x79, 0x7a, 0x31, 0x32, 0x33,
            0x34, 0x35,
        ];
        let plain = [b"abc".repeat(20), b"xyz12345".to_vec()].concat();
        assert_eq!(lz4(&abc, 68).unwrap(), plain);
        // A prefix stops inside the overlapping match or in the literals;
        // a longer buffer is filled up to the end of the block.
        for n in [0, 1, 2, 3, 4, 7, 59, 60, 61, 67] {
            assert_eq!(lz4(&abc, n).unwrap(), plain[..n], "{n}");
        }
        assert_eq!(lz4(&abc, 500).unwrap(), plain);
        let zeros = [
            0x1f, 0x00, 0x01, 0x00, 0xff, 0x14, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(lz4(&zeros, 300).unwrap(), vec![0; 300]);
        assert_eq!(lz4(&zeros, 100).unwrap(), vec![0; 100]);
        let text = [
            0xf0, 0x10, 0x74, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69, 0x63, 0x6b, 0x20, 0x62, 0x72,
            0x6f, 0x77, 0x6e, 0x20, 0x66, 0x6f, 0x78, 0x20, 0x6a, 0x75, 0x6d, 0x70, 0x73, 0x20,
            0x6f, 0x76, 0x65, 0x72, 0x20, 0x1f, 0x00, 0xac, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x64,
            0x6f, 0x67, 0x3b, 0x20, 0x2d, 0x00, 0x3f, 0x64, 0x6f, 0x67, 0x2d, 0x00, 0x02, 0x32,
            0x66, 0x6f, 0x78, 0x2d, 0x00, 0x80, 0x6c, 0x61, 0x7a, 0x79, 0x20, 0x66, 0x6f, 0x78,
        ];
        let plain = b"the quick brown fox jumps over the lazy dog; the quick brown dog jumps \
                      over the lazy fox; the lazy fox";
        assert_eq!(lz4(&text, 102).unwrap(), plain);
        assert_eq!(lz4(&text, 50).unwrap(), plain[..50]);
    }

    #[test]
    fn lz4_rejects_malformed_blocks() {
        assert!(lz4(&[], 4).is_none());
        // Match before any output, zero offset, truncated offset or length.
        assert!(lz4(&[0x00, 0x01, 0x00], 8).is_none());
        assert!(lz4(&[0x10, b'a', 0x00, 0x00], 8).is_none());
        assert!(lz4(&[0x10, b'a', 0x01], 8).is_none());
        assert!(lz4(&[0x1f, b'a', 0x01, 0x00, 0xff], 600).is_none());
        // Literal run longer than the input.
        assert!(lz4(&[0x50, b'a'], 8).is_none());
        assert!(lz4(&[0xf0, 0xff, 0xff], 4096).is_none());
    }

    #[test]
    fn plain_layouts() {
        let cfg = Config::default();
        let layout = |la, len| Layout {
            block_size: 8,
            in_offset: 0,
            la,
            len,
            partial: false,
        };
        let src = *b"34567012";
        assert_eq!(
            decode(&cfg, Alg::Shifted, &src, &layout(0, 5)).unwrap(),
            b"34567"
        );
        // Logical offset 5 in its block: three bytes at the end, then the start.
        assert_eq!(
            decode(&cfg, Alg::Interlaced, &src, &layout(21, 8)).unwrap(),
            b"01234567"
        );
        assert_eq!(
            decode(&cfg, Alg::Interlaced, &src, &layout(21, 2)).unwrap(),
            b"01"
        );
        assert!(decode(&cfg, Alg::Shifted, &src, &layout(0, 9)).is_err());
        assert!(decode(&cfg, Alg::Interlaced, &src[..2], &layout(21, 2)).is_err());
        // An all-zero compressed cluster has no start.
        let padded = Config {
            zero_padding: true,
            ..Config::default()
        };
        assert!(decode(&padded, Alg::Lz4, &[0; 8], &layout(0, 4)).is_err());
        assert_eq!(
            decode(&padded, Alg::Lz4, &[0, 0, 0x20, b'h', b'i'], &layout(0, 2)).unwrap(),
            b"hi"
        );
    }
}
