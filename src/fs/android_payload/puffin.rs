//! Apply puffin patches (`PUF1`), the format behind `PUFFDIFF` and
//! `ZUCCHINI` install operations (AOSP `external/puffin`).
//!
//! A patch names the DEFLATE streams inside the source and target files as
//! bit extents. Applying it "puffs" the source (each stream is rewritten as
//! a byte-oriented description of its blocks, Huffman tables and LZ77
//! symbols), applies an ordinary bsdiff or zucchini patch to that puffed
//! form, and "huffs" the result back into bit-exact DEFLATE streams.
//!
//! ```text
//! "PUF1" | header size u32 BE | PatchHeader protobuf | raw patch
//! puff stream, per block:
//!   metadata   u16 BE (len - 1), then F|TYPE|skipped-bits byte and, for
//!              dynamic blocks, the code lengths (see `deflate`)
//!   literals   0LLLLLLL (len - 1 < 127) or 0x7f + u16 BE (len - 128), bytes
//!   len/dist   1LLLLLLL (len - 3 < 127) or 0xff + (len - 130), u16 BE (dist - 1)
//!   end        0xff 0x81
//! ```

use super::deflate::{
    self, BitReader, BitWriter, DIST_BASE, DIST_EXTRA, Decoder, Encoder, LENGTH_BASE, LENGTH_EXTRA,
    PERMUTATION,
};
use super::proto::Reader;
use super::{bspatch, zucchini};
use crate::compression::{self, Algo};
use crate::{Error, Result};
use std::io::Read;

/// Longest run of literals one puff record can hold.
const MAX_LITERALS: usize = (1 << 16) + 127;
/// A puffed stream can be larger than its DEFLATE form: a length/distance
/// pair of two bits becomes three bytes.
const PUFF_EXPANSION: usize = 16;
/// Most block-metadata bytes: header, three counts, 19 nibbles, 316 lengths.
const MAX_METADATA: usize = 1 + 3 + 286 + 30 + 19;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("puffin: {reason}"))
}

#[derive(Clone, Copy)]
struct Extent {
    offset: u64,
    length: u64,
}

#[derive(Default)]
struct StreamInfo {
    /// DEFLATE streams, in bits.
    deflates: Vec<Extent>,
    /// Their puffed forms, in bytes of the puff stream.
    puffs: Vec<Extent>,
    puff_length: u64,
}

fn bit_extent(buf: &[u8]) -> Result<Extent> {
    let mut e = Extent {
        offset: 0,
        length: 0,
    };
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => e.offset = v.uint()?,
            2 => e.length = v.uint()?,
            _ => {}
        }
    }
    Ok(e)
}

fn stream_info(buf: &[u8]) -> Result<StreamInfo> {
    let mut s = StreamInfo::default();
    let mut r = Reader::new(buf);
    while let Some((f, v)) = r.next()? {
        match f {
            1 => s.deflates.push(bit_extent(v.bytes()?)?),
            2 => {
                // Stored in bits like the deflates; always whole bytes.
                let e = bit_extent(v.bytes()?)?;
                s.puffs.push(Extent {
                    offset: e.offset / 8,
                    length: e.length / 8,
                });
            }
            3 => s.puff_length = v.uint()?,
            _ => {}
        }
    }
    Ok(s)
}

impl StreamInfo {
    /// Validate the extent lists and append the end sentinels puffin uses.
    fn prepare(&mut self) -> Result<()> {
        if self.puffs.len() != self.deflates.len() {
            return Err(invalid("deflate and puff lists differ in length"));
        }
        let sane = |list: &[Extent]| {
            list.iter()
                .all(|e| e.offset.checked_add(e.length).is_some())
                && list
                    .windows(2)
                    .all(|w| w[0].offset + w[0].length <= w[1].offset)
        };
        if !sane(&self.deflates) || !sane(&self.puffs) {
            return Err(invalid("extents overlap or overflow"));
        }
        let mut stream_size = self.puff_length;
        if let (Some(d), Some(p)) = (self.deflates.last(), self.puffs.last()) {
            let puff_end = p.offset + p.length;
            if self.puff_length < puff_end {
                return Err(invalid("puff extent past the puff stream"));
            }
            stream_size = ((d.offset + d.length) / 8)
                .checked_add(self.puff_length - puff_end)
                .ok_or_else(|| invalid("stream size overflow"))?;
        }
        self.deflates.push(Extent {
            offset: stream_size
                .checked_mul(8)
                .ok_or_else(|| invalid("stream size overflow"))?,
            length: 0,
        });
        self.puffs.push(Extent {
            offset: self.puff_length,
            length: 0,
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Puff records
// ---------------------------------------------------------------------------

/// Writes puff records, merging consecutive literals the way puffin does.
struct PuffWriter<'a> {
    out: &'a mut Vec<u8>,
    literals: Vec<u8>,
}

impl PuffWriter<'_> {
    fn flush(&mut self) {
        let n = self.literals.len();
        if n == 0 {
            return;
        }
        if n <= 127 {
            self.out.push((n - 1) as u8);
        } else {
            self.out.push(127);
            self.out
                .extend_from_slice(&((n - 128) as u16).to_be_bytes());
        }
        self.out.append(&mut self.literals);
    }

    fn literal(&mut self, byte: u8) {
        self.literals.push(byte);
        if self.literals.len() == MAX_LITERALS {
            self.flush();
        }
    }

    fn literals(&mut self, bytes: &[u8]) {
        // Only stored blocks insert runs; their length fits one record.
        self.literals.extend_from_slice(bytes);
        if self.literals.len() >= MAX_LITERALS {
            self.flush();
        }
    }

    fn len_dist(&mut self, len: usize, dist: usize) {
        self.flush();
        if len < 130 {
            self.out.push(0x80 | (len - 3) as u8);
        } else {
            self.out.push(0xff);
            self.out.push((len - 130) as u8);
        }
        self.out
            .extend_from_slice(&((dist - 1) as u16).to_be_bytes());
    }

    fn metadata(&mut self, meta: &[u8]) {
        self.flush();
        self.out
            .extend_from_slice(&((meta.len() - 1) as u16).to_be_bytes());
        self.out.extend_from_slice(meta);
    }

    fn end_of_block(&mut self) {
        self.flush();
        self.out.extend_from_slice(&[0xff, 129]);
    }
}

/// Puff every DEFLATE block the reader holds, appending to `out`.
fn puff_deflate(br: &mut BitReader<'_>, out: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut pw = PuffWriter {
        out,
        literals: Vec::new(),
    };
    while br.bits_left() >= 8 {
        if pw.out.len() + pw.literals.len() > limit {
            return Err(invalid("puffed stream exceeds its declared size"));
        }
        let final_bit = br.take(1)? as u8;
        let ty = br.take(2)? as u8;
        let header = (final_bit << 7) | (ty << 5);
        let (lit, dist) = match ty {
            0 => {
                let skipped = br.boundary_bits() as u8;
                br.align();
                let len = br.take(16)?;
                if len ^ br.take(16)? != 0xffff {
                    return Err(invalid("stored block length mismatch"));
                }
                pw.metadata(&[header | skipped]);
                pw.literals(br.bytes(len as usize)?);
                pw.end_of_block();
                continue;
            }
            1 => {
                pw.metadata(&[header]);
                deflate::fixed_lengths()
            }
            2 => {
                let mut meta = vec![header];
                let lens = deflate::read_dynamic_header(br, Some(&mut meta))?;
                pw.metadata(&meta);
                lens
            }
            _ => return Err(invalid("reserved block type")),
        };
        let (lit, dist) = (Decoder::new(&lit)?, Decoder::new(&dist)?);
        loop {
            if pw.out.len() + pw.literals.len() > limit {
                return Err(invalid("puffed stream exceeds its declared size"));
            }
            let sym = lit.read(br)? as usize;
            if sym < 256 {
                pw.literal(sym as u8);
            } else if sym == 256 {
                pw.end_of_block();
                break;
            } else {
                let li = sym - 257;
                let (Some(&base), Some(&extra)) = (LENGTH_BASE.get(li), LENGTH_EXTRA.get(li))
                else {
                    return Err(invalid("invalid length symbol"));
                };
                let len = base as usize + br.take(extra as usize)? as usize;
                let di = dist.read(br)? as usize;
                let (Some(&base), Some(&extra)) = (DIST_BASE.get(di), DIST_EXTRA.get(di)) else {
                    return Err(invalid("invalid distance symbol"));
                };
                let distance = base as usize + br.take(extra as usize)? as usize;
                pw.len_dist(len, distance);
            }
        }
    }
    pw.flush();
    Ok(())
}

enum Record<'a> {
    Literals(&'a [u8]),
    LenDist(usize, usize),
    EndOfBlock,
}

struct PuffReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> PuffReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let out = self
            .pos
            .checked_add(n)
            .and_then(|end| self.buf.get(self.pos..end))
            .ok_or_else(|| invalid("truncated puff record"))?;
        self.pos += n;
        Ok(out)
    }

    fn be16(&mut self) -> Result<usize> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn metadata(&mut self) -> Result<&'a [u8]> {
        let len = self.be16()? + 1;
        if len > MAX_METADATA {
            return Err(invalid("block metadata too long"));
        }
        self.take(len)
    }

    fn record(&mut self) -> Result<Record<'a>> {
        let head = self.take(1)?[0];
        let low = usize::from(head & 0x7f);
        if head & 0x80 != 0 {
            let len = if low < 127 {
                low + 3
            } else {
                usize::from(self.take(1)?[0]) + 130
            };
            if len == 259 {
                return Ok(Record::EndOfBlock);
            }
            if len > 259 {
                return Err(invalid("match length out of range"));
            }
            let dist = self.be16()?;
            if dist >= 1 << 15 {
                return Err(invalid("match distance out of range"));
            }
            Ok(Record::LenDist(len, dist + 1))
        } else {
            let len = if low < 127 {
                low + 1
            } else {
                self.be16()? + 128
            };
            Ok(Record::Literals(self.take(len)?))
        }
    }
}

/// Rebuild a dynamic block header from puff metadata and return the
/// literal/length and distance encoders.
fn write_dynamic_header(meta: &[u8], bw: &mut BitWriter) -> Result<(Encoder, Encoder)> {
    let [hlit, hdist, hclen, rest @ ..] = meta else {
        return Err(invalid("dynamic block metadata too short"));
    };
    let (num_lit, num_dist, num_codes) = (
        usize::from(*hlit) + 257,
        usize::from(*hdist) + 1,
        usize::from(*hclen) + 4,
    );
    if num_lit > 286 || num_dist > 30 || num_codes > 19 {
        return Err(invalid("too many Huffman codes"));
    }
    bw.put(5, u32::from(*hlit));
    bw.put(5, u32::from(*hdist));
    bw.put(4, u32::from(*hclen));
    let nibbles = num_codes.div_ceil(2);
    if rest.len() < nibbles {
        return Err(invalid("dynamic block metadata too short"));
    }
    let mut code_lens = [0u8; 19];
    for (i, &slot) in PERMUTATION.iter().take(num_codes).enumerate() {
        let byte = rest[i / 2];
        let len = if i % 2 == 0 { byte >> 4 } else { byte & 0x0f };
        if len > 7 {
            return Err(invalid("code-length code length out of range"));
        }
        code_lens[slot as usize] = len;
        bw.put(3, u32::from(len));
    }
    let code = Encoder::new(&code_lens)?;
    let total = num_lit + num_dist;
    let mut lens: Vec<u8> = Vec::with_capacity(total);
    let mut stream = rest[nibbles..].iter();
    while lens.len() < total {
        let &p = stream
            .next()
            .ok_or_else(|| invalid("dynamic block metadata too short"))?;
        let (sym, bits, extra, count, value) = match p {
            0..=15 => (usize::from(p), 0, 0, 1, p),
            16..=19 => {
                let prev = *lens
                    .last()
                    .ok_or_else(|| invalid("repeat without a length"))?;
                (16, 2, p - 16, 3 + usize::from(p - 16), prev)
            }
            20..=27 => (17, 3, p - 20, 3 + usize::from(p - 20), 0),
            28..=155 => (18, 7, p - 28, 11 + usize::from(p - 28), 0),
            _ => return Err(invalid("invalid code-length record")),
        };
        code.write(bw, sym)?;
        bw.put(bits, u32::from(extra));
        lens.extend(std::iter::repeat_n(value, count));
    }
    if lens.len() != total || stream.next().is_some() {
        return Err(invalid("code lengths do not fit the tables"));
    }
    let dist = lens.split_off(num_lit);
    Ok((Encoder::new(&lens)?, Encoder::new(&dist)?))
}

/// Index of the last entry of `bases` that is `<= value`.
fn base_index(bases: &[u16], value: usize) -> usize {
    bases
        .partition_point(|&b| usize::from(b) <= value)
        .saturating_sub(1)
}

/// Turn the puff records of one DEFLATE stream back into bits.
fn huff_deflate(puff: &[u8], bw: &mut BitWriter) -> Result<()> {
    let mut pr = PuffReader { buf: puff, pos: 0 };
    while pr.pos < puff.len() {
        let meta = pr.metadata()?;
        let header = meta[0];
        let ty = (header >> 5) & 3;
        bw.put(1, u32::from(header >> 7));
        bw.put(2, u32::from(ty));
        let (lit, dist) = match ty {
            0 => {
                bw.put_boundary(u32::from(header & 0x1f));
                match pr.record()? {
                    Record::Literals(bytes) => {
                        bw.put(16, bytes.len() as u32);
                        bw.put(16, !(bytes.len() as u32));
                        bw.put_bytes(bytes)?;
                        if !matches!(pr.record()?, Record::EndOfBlock) {
                            return Err(invalid("stored block did not end"));
                        }
                    }
                    Record::EndOfBlock => {
                        bw.put(16, 0);
                        bw.put(16, 0xffff);
                    }
                    Record::LenDist(..) => return Err(invalid("match in a stored block")),
                }
                continue;
            }
            1 => {
                let (lit, dist) = deflate::fixed_lengths();
                (Encoder::new(&lit)?, Encoder::new(&dist)?)
            }
            2 => write_dynamic_header(&meta[1..], bw)?,
            _ => return Err(invalid("reserved block type")),
        };
        loop {
            match pr.record()? {
                Record::Literals(bytes) => {
                    for &b in bytes {
                        lit.write(bw, usize::from(b))?;
                    }
                }
                Record::LenDist(len, distance) => {
                    let li = base_index(&LENGTH_BASE, len);
                    lit.write(bw, li + 257)?;
                    bw.put(
                        u32::from(LENGTH_EXTRA[li]),
                        (len - usize::from(LENGTH_BASE[li])) as u32,
                    );
                    let di = base_index(&DIST_BASE, distance);
                    dist.write(bw, di)?;
                    bw.put(
                        u32::from(DIST_EXTRA[di]),
                        (distance - usize::from(DIST_BASE[di])) as u32,
                    );
                }
                Record::EndOfBlock => {
                    lit.write(bw, 256)?;
                    break;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Whole streams
// ---------------------------------------------------------------------------

fn to_usize(v: u64) -> Result<usize> {
    usize::try_from(v).map_err(|_| invalid("offset out of range"))
}

/// The puffed view of `src`: raw bytes between DEFLATE streams, puff
/// records in their place. Bytes shared with a stream keep only their
/// non-DEFLATE bits.
fn puff_stream(src: &[u8], info: &StreamInfo) -> Result<Vec<u8>> {
    let puff_len = to_usize(info.puff_length)?;
    if puff_len
        > src
            .len()
            .saturating_mul(PUFF_EXPANSION)
            .saturating_add(1024)
    {
        return Err(invalid("implausible puff stream size"));
    }
    let mut out: Vec<u8> = Vec::with_capacity(puff_len);
    let mut bit_pos = 0u64;
    for (d, p) in info.deflates.iter().zip(&info.puffs) {
        let puff_start = to_usize(p.offset)?;
        if out.len() < puff_start {
            // Raw bytes, including the ones a stream starts or ends in.
            let start = to_usize(bit_pos / 8)?;
            let end = to_usize(d.offset.div_ceil(8))?;
            let raw = src
                .get(start..end)
                .filter(|r| r.len() == puff_start - out.len())
                .ok_or_else(|| invalid("raw region does not match the puff layout"))?;
            let first = out.len();
            out.extend_from_slice(raw);
            if (end as u64) * 8 > d.offset
                && let Some(last) = out.last_mut()
            {
                *last &= (1u8 << (d.offset & 7)) - 1;
            }
            if (start as u64) * 8 < bit_pos
                && let Some(b) = out.get_mut(first)
            {
                *b >>= bit_pos & 7;
            }
        } else if out.len() > puff_start {
            return Err(invalid("puff extents out of order"));
        }
        if p.length == 0 && d.length == 0 {
            // End sentinel (or an empty extent): nothing to puff.
            bit_pos = bit_pos.max(d.offset);
            continue;
        }
        let start = to_usize(d.offset / 8)?;
        let end = to_usize((d.offset + d.length).div_ceil(8))?;
        let bytes = src
            .get(start..end)
            .ok_or_else(|| invalid("deflate extent past the source"))?;
        let mut br = BitReader::new(bytes);
        br.skip((d.offset & 7) as usize)?;
        let before = out.len();
        let want = to_usize(p.length)?;
        puff_deflate(&mut br, &mut out, before.saturating_add(want))?;
        if br.bytes_used() != bytes.len() || out.len() - before != want {
            return Err(invalid("deflate stream does not match its puff extent"));
        }
        bit_pos = d.offset + d.length;
    }
    if out.len() != puff_len {
        return Err(invalid("puff stream size mismatch"));
    }
    Ok(out)
}

/// The inverse of [`puff_stream`] for the target file.
fn huff_stream(puffed: &[u8], info: &StreamInfo, max_out: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut p = 0usize;
    let mut bit_pos = 0u64;
    // Low bits of a byte shared by two streams, not yet written.
    let mut last_byte = 0u8;
    let count = info.deflates.len();
    for (i, (d, puff)) in info.deflates.iter().zip(&info.puffs).enumerate() {
        if p >= puffed.len() {
            break;
        }
        if bit_pos < (d.offset & !7) {
            if bit_pos & 7 != 0 {
                return Err(invalid("raw region starts inside a byte"));
            }
            let n = to_usize(d.offset / 8 - bit_pos / 8)?.min(puffed.len() - p);
            out.extend_from_slice(&puffed[p..p + n]);
            p += n;
            bit_pos += n as u64 * 8;
            if p >= puffed.len() {
                break;
            }
        }
        if bit_pos < d.offset {
            // The byte the stream starts in: its low bits are raw.
            last_byte |= puffed[p] << (bit_pos & 7);
            p += 1;
            if p as u64 != puff.offset {
                return Err(invalid("puff extent does not follow its raw byte"));
            }
        }
        let end_bit = d.offset + d.length;
        // A trailing raw byte completes the stream's last byte when the
        // next stream does not start inside it.
        let extra = usize::from(
            i + 1 < count
                && end_bit & 7 != 0
                && info
                    .deflates
                    .get(i + 1)
                    .is_some_and(|n| end_bit.div_ceil(8) * 8 <= n.offset),
        );
        let len = to_usize(puff.length)?;
        let body = p
            .checked_add(len)
            .and_then(|end| puffed.get(p..end))
            .ok_or_else(|| invalid("puff extent past the puff stream"))?;
        let mut bw = BitWriter::default();
        bw.put((d.offset & 7) as u32, u32::from(last_byte));
        last_byte = 0;
        huff_deflate(body, &mut bw)?;
        let mut bytes = bw.finish();
        if bytes.len() as u64 != end_bit.div_ceil(8) - d.offset / 8 {
            return Err(invalid("huffed stream does not match its deflate extent"));
        }
        p += len;
        bit_pos = end_bit;
        if extra == 1 {
            let raw = *puffed
                .get(p)
                .ok_or_else(|| invalid("puff stream ends inside a byte"))?;
            if let Some(last) = bytes.last_mut() {
                *last |= raw << (bit_pos & 7);
            }
            p += 1;
            bit_pos = bit_pos.div_ceil(8) * 8;
        } else if bit_pos & 7 != 0 {
            last_byte = bytes.pop().unwrap_or(0);
        }
        out.extend_from_slice(&bytes);
        if out.len() > max_out {
            return Err(invalid("output exceeds the operation's extents"));
        }
    }
    if p != puffed.len() {
        return Err(invalid("trailing data in the puff stream"));
    }
    if bit_pos & 7 != 0 {
        // The file ends inside the last stream's final byte.
        out.push(last_byte);
    }
    if out.len() > max_out {
        return Err(invalid("output exceeds the operation's extents"));
    }
    Ok(out)
}

/// Apply a puffin patch to `src`; the result may not exceed `max_out`.
pub(super) fn puffpatch(src: &[u8], patch: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if patch.starts_with(b"Zucc") {
        return zucchini::apply(src, patch, max_out);
    }
    let head = patch
        .get(..8)
        .filter(|h| &h[..4] == b"PUF1")
        .ok_or_else(|| invalid("bad patch magic"))?;
    let header_size = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    let header = patch
        .get(8..8usize.saturating_add(header_size))
        .ok_or_else(|| invalid("truncated patch header"))?;
    let raw = &patch[8 + header_size..];
    let (mut src_info, mut dst_info, mut kind) =
        (StreamInfo::default(), StreamInfo::default(), 0u64);
    let mut r = Reader::new(header);
    while let Some((f, v)) = r.next()? {
        match f {
            2 => src_info = stream_info(v.bytes()?)?,
            3 => dst_info = stream_info(v.bytes()?)?,
            4 => kind = v.uint()?,
            _ => {}
        }
    }
    src_info.prepare()?;
    dst_info.prepare()?;
    let max_puff = max_out.saturating_mul(PUFF_EXPANSION).saturating_add(1024);
    if dst_info.puff_length > max_puff as u64 {
        return Err(invalid("implausible target puff stream size"));
    }
    let puffed_src = puff_stream(src, &src_info)?;
    let puffed_dst = match kind {
        0 => bspatch::bspatch(&puffed_src, raw, dst_info.puff_length)?,
        1 => {
            // The zucchini patch is brotli-compressed inside the container.
            let mut plain = Vec::new();
            let cap = max_puff.saturating_mul(2).saturating_add(1 << 20);
            compression::make_reader(Algo::Brotli, raw)?
                .take(cap as u64 + 1)
                .read_to_end(&mut plain)
                .map_err(|e| invalid(&format!("brotli stream: {e}")))?;
            if plain.len() > cap {
                return Err(invalid("zucchini patch expands implausibly"));
            }
            zucchini::apply(&puffed_src, &plain, max_puff)?
        }
        other => {
            return Err(Error::Unsupported(format!(
                "puffin: inner patch type {other}"
            )));
        }
    };
    if puffed_dst.len() as u64 != dst_info.puff_length {
        return Err(invalid("patched puff stream has the wrong size"));
    }
    huff_stream(&puffed_dst, &dst_info, max_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Puff a whole buffer as one stream and huff it back.
    fn round_trip(deflate: &[u8]) -> Vec<u8> {
        let mut puffed = Vec::new();
        let mut br = BitReader::new(deflate);
        puff_deflate(&mut br, &mut puffed, usize::MAX).unwrap();
        let mut bw = BitWriter::default();
        huff_deflate(&puffed, &mut bw).unwrap();
        let out = bw.finish();
        assert_eq!(out, deflate);
        puffed
    }

    #[test]
    fn puff_and_huff_are_inverse() {
        // Raw deflate streams from zlib 1.3 (python `zlib.compressobj(9,
        // DEFLATED, -15)`): a fixed block and a stored block.
        let fixed = [75, 76, 74, 78, 68, 69, 92, 137, 68, 9, 1, 0];
        let puffed = round_trip(&fixed);
        // metadata(1) "abc" literals, a match, then more.
        assert_eq!(&puffed[..3], &[0, 0, 0xa0]);
        assert_eq!(&puffed[4..7], b"abc");
        let stored = [0x01, 0x05, 0x00, 0xfa, 0xff, b'h', b'e', b'l', b'l', b'o'];
        let puffed = round_trip(&stored);
        assert_eq!(
            puffed,
            [0, 0, 0x80, 4, b'h', b'e', b'l', b'l', b'o', 0xff, 129]
        );
    }

    #[test]
    fn malformed_puff_is_rejected() {
        for bad in [
            &[0u8, 0][..],                  // metadata length without body
            &[0, 0, 0xa0],                  // block without an end
            &[0, 0, 0xa0, 0x80, 0, 0],      // match, then nothing
            &[0, 0, 0xc0, 0xff, 129],       // dynamic block without tables
            &[0, 0, 0xe0, 0xff, 129],       // reserved block type
            &[0, 0, 0xa0, 0xff, 200, 0, 0], // length > 258
        ] {
            let mut bw = BitWriter::default();
            assert!(huff_deflate(bad, &mut bw).is_err(), "{bad:?}");
        }
    }
}
