//! Block decompression and on-disk byte order for every SquashFS version.
//!
//! A [`Codec`] is what every table reader needs to turn bytes on the
//! device into decoded blocks: the compressor, the image's byte order and
//! metadata-block framing ([`Layout`]), and — for images whose compressor
//! is not recorded on disk — what earlier blocks taught us about it.
//!
//! SquashFS 4 names its compressor in the superblock. Versions 1–3 do
//! not: officially they are always zlib, but most firmware built on them
//! uses one of several incompatible LZMA patches, some of them under the
//! stock magic. So for those versions each block is tried as zlib when it
//! starts like a zlib stream, and as vendor LZMA ([`super::lzma`])
//! otherwise; the method that worked is tried first on the next block.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use super::Compression;
use super::lzma;
use crate::Result;
use crate::compression::Algo;

/// Version-dependent framing of an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    pub major: u16,
    pub minor: u16,
    /// Multi-byte fields are big-endian and bitfields are packed from the
    /// most significant bit (versions 1–3 only).
    pub big_endian: bool,
    /// Every metadata block carries one extra byte after its length word
    /// (the `-check_data` option of versions 1–3).
    pub check_data: bool,
}

impl Layout {
    pub const V4: Layout = Layout {
        major: 4,
        minor: 0,
        big_endian: false,
        check_data: false,
    };

    pub fn is_legacy(&self) -> bool {
        self.major < 4
    }

    pub fn u16(&self, b: [u8; 2]) -> u16 {
        if self.big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    }

    pub fn u32(&self, b: [u8; 4]) -> u32 {
        if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    }

    pub fn u64(&self, b: [u8; 8]) -> u64 {
        if self.big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        }
    }
}

const METHOD_UNKNOWN: u8 = 0;
const METHOD_ZLIB: u8 = 1;
const METHOD_LZMA: u8 = 2;
const METHOD_XZ: u8 = 3;

/// What decoding earlier blocks of an image established.
#[derive(Debug, Default)]
struct Memo {
    lzma: Mutex<lzma::Memo>,
    /// Compressor that decoded the last block of a version 1–3 image.
    method: AtomicU8,
}

/// Everything needed to decode a block of one image. Cheap to clone.
#[derive(Debug, Clone)]
pub(crate) struct Codec {
    pub compression: Compression,
    pub layout: Layout,
    memo: Option<Arc<Memo>>,
}

impl From<Compression> for Codec {
    /// A version 4 codec without per-image memory.
    fn from(compression: Compression) -> Self {
        Self {
            compression,
            layout: Layout::V4,
            memo: None,
        }
    }
}

impl From<&Codec> for Codec {
    fn from(c: &Codec) -> Self {
        c.clone()
    }
}

fn algo_of(c: Compression) -> Result<Algo> {
    Ok(match c {
        // SquashFS compressor id 1 is named "gzip" but stores bare zlib
        // streams.
        Compression::Gzip => Algo::Zlib,
        Compression::Lzma => Algo::Lzma,
        Compression::Lzo => Algo::Lzo,
        Compression::Xz => Algo::Xz,
        Compression::Lz4 => Algo::Lz4,
        Compression::Zstd => Algo::Zstd,
        Compression::Unknown(id) => {
            return Err(crate::Error::InvalidImage(format!(
                "squashfs: unknown compressor id {id}"
            )));
        }
    })
}

/// `true` when `src` starts with a zlib header (deflate, valid check
/// bits).
fn looks_like_zlib(src: &[u8]) -> bool {
    matches!(src, [cmf, flg, ..] if cmf & 0x0F == 8 && cmf >> 4 <= 7
        && u16::from_be_bytes([*cmf, *flg]) % 31 == 0)
}

const XZ_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0];

impl Codec {
    /// The codec of an opened image, with memory shared by its clones.
    pub fn new(compression: Compression, layout: Layout) -> Self {
        Self {
            compression,
            layout,
            memo: Some(Arc::new(Memo::default())),
        }
    }

    /// For a version 1–3 image: the compressor the blocks decoded so far
    /// turned out to use, if any was compressed.
    pub fn detected(&self) -> Option<Compression> {
        match self.memo.as_ref()?.method.load(Ordering::Relaxed) {
            METHOD_ZLIB => Some(Compression::Gzip),
            METHOD_LZMA => Some(Compression::Lzma),
            METHOD_XZ => Some(Compression::Xz),
            _ => None,
        }
    }

    fn lzma_memo(&self) -> Option<&Mutex<lzma::Memo>> {
        self.memo.as_deref().map(|m| &m.lzma)
    }

    /// Decode the compressed block `src` into `out`. `out.len()` is the
    /// largest size the block may decode to — more is an error — and its
    /// exact size when `exact`. Returns the decoded length.
    pub fn decompress_into(&self, src: &[u8], out: &mut [u8], exact: bool) -> Result<usize> {
        if self.layout.is_legacy() {
            return self.decompress_legacy(src, out, exact);
        }
        let algo = algo_of(self.compression)?;
        match crate::compression::decompress_into(algo, src, out) {
            // Vendor builds of 4.x LZMA images do not all write the
            // standard header; let the adaptive decoder have a look.
            Err(crate::Error::InvalidImage(_)) if algo == Algo::Lzma => {
                lzma::decode_block(src, out, exact, true, self.lzma_memo())
            }
            r => r,
        }
    }

    fn decompress_legacy(&self, src: &[u8], out: &mut [u8], exact: bool) -> Result<usize> {
        let method = self.memo.as_deref().map(|m| &m.method);
        let last = method.map_or(METHOD_UNKNOWN, |m| m.load(Ordering::Relaxed));
        let remember = |v: u8| {
            if let Some(m) = method {
                m.store(v, Ordering::Relaxed);
            }
        };
        let zlib = looks_like_zlib(src);
        let mut first_err = None;
        if zlib && last != METHOD_LZMA {
            match crate::compression::decompress_into(Algo::Zlib, src, out) {
                Ok(n) => {
                    remember(METHOD_ZLIB);
                    return Ok(n);
                }
                Err(e) => first_err = Some(e),
            }
        }
        if src.starts_with(&XZ_MAGIC) {
            match crate::compression::decompress_into(Algo::Xz, src, out) {
                Ok(n) => {
                    remember(METHOD_XZ);
                    return Ok(n);
                }
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        if !Algo::Lzma.enabled() {
            return Err(first_err.unwrap_or_else(|| {
                crate::Error::Unsupported(
                    "squashfs: block is not zlib; vendor LZMA needs `--features lzma`".into(),
                )
            }));
        }
        // The sqlzma fork stores each block as zlib or LZMA, whichever came
        // out smaller, so a zlib image can still hold LZMA blocks. A block
        // that started like zlib and failed is more likely damaged, though:
        // do not let the one LZMA framing that cannot be verified claim it.
        match lzma::decode_block(src, out, exact, !zlib, self.lzma_memo()) {
            Ok(n) => {
                remember(METHOD_LZMA);
                return Ok(n);
            }
            Err(e) => first_err = first_err.or(Some(e)),
        }
        if zlib && last == METHOD_LZMA {
            match crate::compression::decompress_into(Algo::Zlib, src, out) {
                Ok(n) => {
                    remember(METHOD_ZLIB);
                    return Ok(n);
                }
                Err(e) => first_err = first_err.or(Some(e)),
            }
        }
        Err(first_err
            .unwrap_or_else(|| crate::Error::InvalidImage("squashfs: undecodable block".into())))
    }
}
