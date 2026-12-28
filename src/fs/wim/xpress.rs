//! XPRESS (LZ77 + Huffman, [MS-XCA] 2.2) as used for WIM chunks, decoded by
//! `compcol`. A WIM chunk is the bare MS-XCA stream of at most 64 KiB, so
//! it is exactly one block; `compcol` wants the uncompressed length in
//! front of it.

use super::huff::CodecResult;
use compcol::{Decoder as _, Status};

/// Largest XPRESS chunk of the format.
pub(super) const MAX_CHUNK: u32 = 1 << 16;

/// Decompress one chunk into `out`, whose length is the uncompressed size.
pub(super) fn decompress(input: &[u8], out: &mut [u8]) -> CodecResult<()> {
    if out.len() > MAX_CHUNK as usize {
        return Err("XPRESS chunk too large");
    }
    let mut framed = Vec::with_capacity(input.len() + 4);
    framed.extend_from_slice(&(out.len() as u32).to_le_bytes());
    framed.extend_from_slice(input);
    let mut dec = compcol::xpress_huffman::Decoder::new();
    let (mut consumed, mut written) = (0, 0);
    let mut finishing = false;
    while written < out.len() {
        let dst = &mut out[written..];
        let (p, status) = if finishing {
            dec.finish(dst)
        } else {
            dec.decode(&framed[consumed..], dst)
        }
        .map_err(|_| "invalid XPRESS data")?;
        consumed += p.consumed;
        written += p.written;
        match status {
            Status::StreamEnd => break,
            _ if finishing && p.written == 0 => break,
            Status::InputEmpty if consumed == framed.len() => finishing = true,
            _ if p.written == 0 && p.consumed == 0 => return Err("XPRESS decoder stalled"),
            _ => {}
        }
    }
    if written == out.len() {
        Ok(())
    } else {
        Err("truncated XPRESS data")
    }
}
