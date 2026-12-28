//! Payload decompression for U-Boot images.
//!
//! U-Boot's `IH_COMP_*` identifiers name container formats, not bare
//! codecs: `lzo` is an lzop file, `lz4` an LZ4 frame and `lzma` an
//! LZMA-alone stream. The codecs themselves come from
//! [`crate::compression`], which reports a disabled codec as
//! `Error::Unsupported` naming the Cargo feature.

use crate::compression::{self, Algo};
use crate::{Error, Result};
use std::io::Read;

/// Compression of an image payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Bzip2,
    Lzma,
    /// lzop container around LZO1X blocks.
    Lzo,
    /// LZ4 frame (or the legacy `lz4 -l` frame).
    Lz4,
    Zstd,
    /// An `IH_COMP_*` value this reader does not know.
    Unknown(u8),
}

impl Compression {
    /// Map a legacy-header `ih_comp` byte.
    pub fn from_id(id: u8) -> Self {
        match id {
            0 => Self::None,
            1 => Self::Gzip,
            2 => Self::Bzip2,
            3 => Self::Lzma,
            4 => Self::Lzo,
            5 => Self::Lz4,
            6 => Self::Zstd,
            other => Self::Unknown(other),
        }
    }

    /// Map a FIT `compression` string; `None` for an unknown name.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "none" | "" => Self::None,
            "gzip" => Self::Gzip,
            "bzip2" => Self::Bzip2,
            "lzma" => Self::Lzma,
            "lzo" => Self::Lzo,
            "lz4" => Self::Lz4,
            "zstd" => Self::Zstd,
            _ => return None,
        })
    }

    /// The name `mkimage` uses.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Lzma => "lzma",
            Self::Lzo => "lzo",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::Unknown(_) => "unknown",
        }
    }
}

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("uboot: {reason}"))
}

fn le32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn be32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Decompress `data`, producing at most `max_out` bytes.
pub(crate) fn decompress(comp: Compression, data: &[u8], max_out: usize) -> Result<Vec<u8>> {
    match comp {
        Compression::None => Ok(data.to_vec()),
        Compression::Gzip => compression::decompress(Algo::Gzip, data, max_out),
        Compression::Bzip2 => compression::decompress(Algo::Bzip2, data, max_out),
        Compression::Lzma => compression::decompress(Algo::Lzma, data, max_out),
        Compression::Zstd => compression::decompress(Algo::Zstd, data, max_out),
        Compression::Lzo => lzop(data, max_out),
        Compression::Lz4 => lz4(data, max_out),
        Compression::Unknown(id) => Err(Error::Unsupported(format!(
            "uboot: unknown compression id {id}"
        ))),
    }
}

const LZOP_MAGIC: &[u8; 9] = b"\x89LZO\x00\x0d\x0a\x1a\x0a";
const LZOP_ADLER32_D: u32 = 0x0001;
const LZOP_ADLER32_C: u32 = 0x0002;
const LZOP_EXTRA_FIELD: u32 = 0x0040;
const LZOP_CRC32_D: u32 = 0x0100;
const LZOP_CRC32_C: u32 = 0x0200;
const LZOP_FILTER: u32 = 0x0800;

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    // 5552 is the largest block for which `b` cannot overflow a u32.
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

/// Decode an lzop file: a header, then blocks of
/// `dst_len | src_len | checksums | data` ended by a zero `dst_len`.
/// A payload without the lzop magic is tried as one raw LZO1X block.
fn lzop(data: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if !data.starts_with(LZOP_MAGIC) {
        return compression::decompress(Algo::Lzo, data, max_out);
    }
    let short = || invalid("truncated lzop stream");
    let u16_at = |off: usize| -> Result<u16> {
        let b = data.get(off..off + 2).ok_or_else(short)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    };
    let mut pos = LZOP_MAGIC.len();
    let version = u16_at(pos)?;
    // version, library version
    pos += 4;
    if version >= 0x0940 {
        // version needed to extract
        pos += 2;
    }
    // method
    pos += 1;
    if version >= 0x0940 {
        // level
        pos += 1;
    }
    let flags = be32(data, pos).ok_or_else(short)?;
    pos += 4;
    if flags & LZOP_FILTER != 0 {
        pos += 4;
    }
    // mode, mtime low
    pos += 8;
    if version >= 0x0940 {
        // mtime high
        pos += 4;
    }
    let name_len = usize::from(*data.get(pos).ok_or_else(short)?);
    // name length, name, header checksum
    pos += 1 + name_len + 4;
    if flags & LZOP_EXTRA_FIELD != 0 {
        let extra = be32(data, pos).ok_or_else(short)? as usize;
        pos = pos
            .checked_add(extra)
            .and_then(|p| p.checked_add(8))
            .ok_or_else(short)?;
    }
    let mut out = Vec::new();
    loop {
        let dst_len = be32(data, pos).ok_or_else(short)? as usize;
        pos += 4;
        if dst_len == 0 {
            break;
        }
        let src_len = be32(data, pos).ok_or_else(short)? as usize;
        pos += 4;
        if src_len == 0 || src_len > dst_len {
            return Err(invalid("bad lzop block size"));
        }
        if dst_len > max_out.saturating_sub(out.len()) {
            return Err(invalid("lzop output exceeds the size limit"));
        }
        let mut adler = None;
        let mut crc = None;
        if flags & LZOP_ADLER32_D != 0 {
            adler = Some(be32(data, pos).ok_or_else(short)?);
            pos += 4;
        }
        if flags & LZOP_CRC32_D != 0 {
            crc = Some(be32(data, pos).ok_or_else(short)?);
            pos += 4;
        }
        if src_len < dst_len {
            if flags & LZOP_ADLER32_C != 0 {
                pos += 4;
            }
            if flags & LZOP_CRC32_C != 0 {
                pos += 4;
            }
        }
        let end = pos.checked_add(src_len).ok_or_else(short)?;
        let src = data.get(pos..end).ok_or_else(short)?;
        pos = end;
        let at = out.len();
        if src_len == dst_len {
            out.extend_from_slice(src);
        } else {
            let block = compression::decompress(Algo::Lzo, src, dst_len)?;
            if block.len() != dst_len {
                return Err(invalid("lzop block has the wrong decoded size"));
            }
            out.extend_from_slice(&block);
        }
        let block = out.get(at..).unwrap_or_default();
        if adler.is_some_and(|sum| sum != adler32(block))
            || crc.is_some_and(|sum| sum != crate::crc::crc32(block))
        {
            return Err(invalid("lzop block checksum mismatch"));
        }
    }
    Ok(out)
}

const LZ4_FRAME_MAGIC: u32 = 0x184d_2204;
const LZ4_LEGACY_MAGIC: u32 = 0x184c_2102;
/// Largest decoded block of the legacy LZ4 frame.
const LZ4_LEGACY_BLOCK: usize = 8 << 20;

/// Decode an LZ4 frame, the legacy frame written by `lz4 -l`, or, failing
/// both magics, one raw LZ4 block.
fn lz4(data: &[u8], max_out: usize) -> Result<Vec<u8>> {
    match le32(data, 0) {
        Some(LZ4_FRAME_MAGIC) => {
            let reader = compression::make_reader(Algo::Lz4, data)?;
            let mut out = Vec::new();
            reader
                .take(max_out as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| Error::InvalidImage(format!("uboot: lz4 decode failed: {e}")))?;
            if out.len() > max_out {
                return Err(invalid("lz4 output exceeds the size limit"));
            }
            Ok(out)
        }
        Some(LZ4_LEGACY_MAGIC) => {
            let mut out = Vec::new();
            let mut pos = 4usize;
            while let Some(len) = le32(data, pos) {
                if len == LZ4_LEGACY_MAGIC {
                    // Concatenated legacy frames.
                    pos += 4;
                    continue;
                }
                let start = pos + 4;
                let Some(src) = start
                    .checked_add(len as usize)
                    .and_then(|end| data.get(start..end))
                else {
                    // Trailing bytes that are not a block (padding).
                    break;
                };
                let room = max_out.saturating_sub(out.len());
                let block = compression::decompress(Algo::Lz4, src, room.min(LZ4_LEGACY_BLOCK))?;
                out.extend_from_slice(&block);
                pos = start + len as usize;
            }
            Ok(out)
        }
        _ => compression::decompress(Algo::Lz4, data, max_out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adler32_reference_vectors() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"a"), 0x0062_0062);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
        assert_eq!(adler32(&[0xff; 100_000]), 0x149a_302c);
    }

    #[test]
    fn names_round_trip() {
        for id in 0..7 {
            let c = Compression::from_id(id);
            assert_eq!(Compression::from_name(c.name()), Some(c));
        }
        assert_eq!(Compression::from_id(9), Compression::Unknown(9));
        assert_eq!(Compression::from_name("xz"), None);
    }
}
