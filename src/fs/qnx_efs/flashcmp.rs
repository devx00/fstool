//! The `flashcmp` / `deflate` compressed-file container.
//!
//! A compressed file is an ordinary flash file whose body is (all fields
//! little-endian regardless of the filesystem's byte order):
//!
//! ```text
//! file header  "iwlyfmbp" | usize u32 | blksize u16 | cmptype u8 | flags u8
//! block        prev u16 | next u16 | pusize u16 | usize u16 | data[next - 8]
//! ...
//! end marker   prev | next = 0 | pusize | usize = 0
//! ```
//!
//! `next` is the distance to the following block header, `usize` the number
//! of bytes the block inflates to (at most `blksize`). `cmptype` 0 is one
//! LZO1X stream per block, 1 one UCL NRV2B (8-bit) stream per block.

use crate::compression::{self, Algo};
use crate::{Error, Result};

const SIGNATURE: &[u8; 8] = b"iwlyfmbp";
const FILE_HEADER: u64 = 16;
const BLOCK_HEADER: u64 = 8;
const CMP_LZO: u8 = 0;
const CMP_UCL: u8 = 1;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("qnx-efs: flashcmp: {reason}"))
}

fn le16(b: &[u8], off: usize) -> u16 {
    match b.get(off..off.saturating_add(2)) {
        Some(s) => u16::from_le_bytes([s[0], s[1]]),
        None => 0,
    }
}

/// Random-access source of the stored (compressed) file body.
pub(super) type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> Result<()> + 'a;

struct Block {
    /// Offset of the compressed bytes in the stored file.
    src: u64,
    stored: u16,
    /// Offset of the block's first byte in the inflated file.
    start: u64,
    plain: u16,
}

/// The block index of one compressed file, plus the last inflated block.
pub(super) struct Stream {
    kind: u8,
    blocks: Vec<Block>,
    len: u64,
    cache: Option<(usize, Vec<u8>)>,
}

/// Whether a stored file of `stored` bytes starting with `head` is a
/// flashcmp stream, by the test the `deflate` utility itself applies:
/// signature plus a power-of-two block size between 4 KiB and 32 KiB.
fn is_stream(head: &[u8; FILE_HEADER as usize]) -> bool {
    let blksize = le16(head, 12);
    &head[..8] == SIGNATURE && blksize.is_power_of_two() && (4096..=32768).contains(&blksize)
}

impl Stream {
    /// Index the stream stored in a file of `stored` bytes, or `None`
    /// when the file is not a flashcmp stream.
    pub(super) fn parse(stored: u64, read: &mut ReadAt<'_>) -> Result<Option<Self>> {
        if stored < FILE_HEADER + BLOCK_HEADER {
            return Ok(None);
        }
        let mut head = [0; FILE_HEADER as usize];
        read(0, &mut head)?;
        if !is_stream(&head) {
            return Ok(None);
        }
        let mut blocks = Vec::new();
        let (mut off, mut len) = (FILE_HEADER, 0u64);
        // Every block advances by at least its header, so this ends.
        loop {
            if stored.saturating_sub(off) < BLOCK_HEADER {
                return Err(invalid("missing end marker"));
            }
            let mut h = [0; BLOCK_HEADER as usize];
            read(off, &mut h)?;
            let (next, plain) = (u64::from(le16(&h, 2)), le16(&h, 6));
            if next == 0 {
                break;
            }
            if next < BLOCK_HEADER || next > stored - off {
                return Err(invalid("block runs past the file"));
            }
            blocks.push(Block {
                src: off + BLOCK_HEADER,
                // `next` came from a u16.
                stored: (next - BLOCK_HEADER) as u16,
                start: len,
                plain,
            });
            len += u64::from(plain);
            off += next;
        }
        Ok(Some(Self {
            kind: head[14],
            blocks,
            len,
            cache: None,
        }))
    }

    /// Size of the inflated file.
    pub(super) fn len(&self) -> u64 {
        self.len
    }

    fn inflate(&self, block: &Block, read: &mut ReadAt<'_>) -> Result<Vec<u8>> {
        let mut src = vec![0; usize::from(block.stored)];
        read(block.src, &mut src)?;
        let want = usize::from(block.plain);
        let out = match self.kind {
            CMP_LZO => compression::decompress(Algo::Lzo, &src, want)?,
            CMP_UCL => crate::fs::qnx_ifs::ucl::nrv2b_decompress(&src, want)?,
            other => {
                return Err(Error::Unsupported(format!(
                    "qnx-efs: flashcmp compression type {other} (only LZO = 0 and UCL = 1 are defined)"
                )));
            }
        };
        if out.len() != want {
            return Err(invalid("block inflates to the wrong size"));
        }
        Ok(out)
    }

    /// Copy inflated bytes at `pos` into `buf`; returns how many (0 at the
    /// end of the file).
    pub(super) fn read(
        &mut self,
        pos: u64,
        buf: &mut [u8],
        read: &mut ReadAt<'_>,
    ) -> Result<usize> {
        if pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        // Zero-length blocks share a start; take the last one at or before `pos`.
        let idx = self
            .blocks
            .partition_point(|b| b.start <= pos)
            .saturating_sub(1);
        let Some(block) = self.blocks.get(idx) else {
            return Ok(0);
        };
        if self.cache.as_ref().is_none_or(|(i, _)| *i != idx) {
            let data = self.inflate(block, read)?;
            self.cache = Some((idx, data));
        }
        let Some((_, data)) = &self.cache else {
            return Ok(0);
        };
        let skip = (pos - block.start) as usize;
        let src = data.get(skip..).unwrap_or(&[]);
        let n = src.len().min(buf.len());
        buf[..n].copy_from_slice(&src[..n]);
        Ok(n)
    }
}
