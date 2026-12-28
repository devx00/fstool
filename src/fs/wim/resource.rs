//! WIM header, resource headers and reading of (chunked, solid, pipable)
//! resources.

use super::{lzms, lzx, xpress};
use crate::block::BlockDevice;
use crate::{Error, Result};

pub(super) const HEADER_SIZE: u64 = 208;
pub(super) const MAGIC: &[u8; 8] = b"MSWIM\0\0\0";
pub(super) const PIPABLE_MAGIC: &[u8; 8] = b"WLPWM\0\0\0";

pub(super) const VERSION_DEFAULT: u32 = 0x10d00;
pub(super) const VERSION_SOLID: u32 = 0xe00;

const HDR_FLAG_COMPRESSION: u32 = 0x2;
const HDR_FLAG_COMPRESS_XPRESS: u32 = 0x2_0000;
const HDR_FLAG_COMPRESS_LZX: u32 = 0x4_0000;
const HDR_FLAG_COMPRESS_LZMS: u32 = 0x8_0000;
const HDR_FLAG_COMPRESS_XPRESS_2: u32 = 0x20_0000;

pub(super) const RES_FLAG_METADATA: u8 = 0x02;
pub(super) const RES_FLAG_COMPRESSED: u8 = 0x04;
pub(super) const RES_FLAG_SOLID: u8 = 0x10;

/// `uncompressed_size` of the blob table entry that introduces a solid
/// resource rather than a blob.
pub(super) const SOLID_MAGIC: u64 = 0x1_0000_0000;

/// Upper bound on the chunks of one solid resource (16 MiB of table).
const MAX_SOLID_CHUNKS: u64 = 1 << 22;
/// Smallest chunk size of the format; also keeps chunk counts in check.
const MIN_CHUNK: u32 = 4096;

pub(super) fn invalid(reason: impl core::fmt::Display) -> Error {
    Error::InvalidImage(format!("wim: {reason}"))
}

fn overflow() -> Error {
    invalid("resource geometry overflows")
}

pub(super) fn bytes<const N: usize>(b: &[u8], off: usize) -> Result<[u8; N]> {
    off.checked_add(N)
        .and_then(|end| b.get(off..end))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| invalid("structure extends past its buffer"))
}

pub(super) fn le16(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(bytes(b, off)?))
}

pub(super) fn le32(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(b, off)?))
}

pub(super) fn le64(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(bytes(b, off)?))
}

/// Read exactly `buf.len()` bytes, refusing ranges outside the device.
pub(super) fn read_at(dev: &mut dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<()> {
    check_range(dev, offset, buf.len() as u64)?;
    dev.read_at(offset, buf)
}

fn check_range(dev: &mut dyn BlockDevice, offset: u64, len: u64) -> Result<()> {
    let size = dev.total_size();
    match offset.checked_add(len) {
        Some(end) if end <= size => Ok(()),
        _ => Err(Error::OutOfBounds { offset, len, size }),
    }
}

/// Compression format of a WIM file or of one solid resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Stored.
    None,
    /// XPRESS (LZ77 + Huffman).
    Xpress,
    /// LZX, WIM flavour.
    Lzx,
    /// LZMS.
    Lzms,
}

/// The 24-byte resource header found in the WIM header and the blob table.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ResHdr {
    pub size: u64,
    pub flags: u8,
    pub offset: u64,
    pub usize: u64,
}

impl ResHdr {
    pub(super) fn parse(b: &[u8], off: usize) -> Result<Self> {
        let first = le64(b, off)?;
        Ok(Self {
            size: first & 0x00ff_ffff_ffff_ffff,
            flags: (first >> 56) as u8,
            offset: le64(b, off + 8)?,
            usize: le64(b, off + 16)?,
        })
    }
}

pub(super) struct Header {
    pub pipable: bool,
    pub version: u32,
    pub flags: u32,
    pub chunk_size: u32,
    pub compression: Compression,
    pub guid: [u8; 16],
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    pub blob_table: ResHdr,
    pub xml: ResHdr,
    pub boot_index: u32,
    pub integrity: ResHdr,
}

/// `Ok(None)` when the device does not start with a WIM header.
pub(super) fn read_header(dev: &mut dyn BlockDevice) -> Result<Option<Header>> {
    let total = dev.total_size();
    if total < HEADER_SIZE {
        return Ok(None);
    }
    let mut b = [0u8; HEADER_SIZE as usize];
    dev.read_at(0, &mut b)?;
    let pipable = match &bytes::<8>(&b, 0)? {
        MAGIC => false,
        PIPABLE_MAGIC => true,
        _ => return Ok(None),
    };
    if le32(&b, 8)? != HEADER_SIZE as u32 {
        return Ok(None);
    }
    if pipable {
        // A pipable WIM starts with a provisional header; the complete one
        // is the last thing written.
        dev.read_at(total - HEADER_SIZE, &mut b)?;
        if &bytes::<8>(&b, 0)? != PIPABLE_MAGIC || le32(&b, 8)? != HEADER_SIZE as u32 {
            return Err(invalid(
                "pipable WIM has no trailing header (truncated file?)",
            ));
        }
    }
    let version = le32(&b, 12)?;
    let flags = le32(&b, 16)?;
    let compression = if flags & HDR_FLAG_COMPRESSION == 0 {
        Compression::None
    } else if flags & HDR_FLAG_COMPRESS_LZX != 0 {
        Compression::Lzx
    } else if flags & (HDR_FLAG_COMPRESS_XPRESS | HDR_FLAG_COMPRESS_XPRESS_2) != 0 {
        Compression::Xpress
    } else if flags & HDR_FLAG_COMPRESS_LZMS != 0 {
        Compression::Lzms
    } else {
        return Err(invalid("compression flag set without a known format"));
    };
    Ok(Some(Header {
        pipable,
        version,
        flags,
        chunk_size: le32(&b, 20)?,
        compression,
        guid: bytes(&b, 24)?,
        part_number: le16(&b, 40)?,
        total_parts: le16(&b, 42)?,
        image_count: le32(&b, 44)?,
        blob_table: ResHdr::parse(&b, 48)?,
        xml: ResHdr::parse(&b, 72)?,
        boot_index: le32(&b, 120)?,
        integrity: ResHdr::parse(&b, 124)?,
    }))
}

/// How the bytes of a resource are stored.
#[derive(Debug, Clone, Copy)]
pub(super) enum Layout {
    /// Verbatim.
    Raw,
    /// Independent chunks located through a table of chunk offsets, which
    /// precedes the chunks or, in a pipable WIM, follows them (each chunk
    /// then carrying a 4-byte header).
    Chunked {
        codec: Compression,
        chunk_size: u32,
        pipable: bool,
    },
    /// Solid resource: a 16-byte header, a table of chunk sizes, chunks.
    Solid { codec: Compression, chunk_size: u32 },
}

/// A located resource.
#[derive(Debug, Clone, Copy)]
pub(super) struct Res {
    /// Index of the device holding it: 0 is the device passed to each call,
    /// `n` the `n`-th extra part.
    pub dev: u16,
    pub offset: u64,
    pub csize: u64,
    pub usize: u64,
    pub layout: Layout,
}

pub(super) fn check_chunk_size(codec: Compression, chunk_size: u32, limit: u32) -> Result<()> {
    let max = match codec {
        Compression::None => u32::MAX,
        Compression::Xpress => xpress::MAX_CHUNK,
        Compression::Lzx => lzx::MAX_CHUNK,
        Compression::Lzms => lzms::MAX_CHUNK,
    };
    if chunk_size < MIN_CHUNK || chunk_size > max {
        return Err(invalid(format!(
            "chunk size {chunk_size} is invalid for {codec:?}"
        )));
    }
    if chunk_size > limit {
        return Err(Error::Unsupported(format!(
            "wim: chunk size {chunk_size} exceeds the configured limit of {limit} bytes \
             (Options::max_chunk_size)"
        )));
    }
    Ok(())
}

impl Res {
    /// Descriptor for a non-solid resource of a file with header `h`.
    pub(super) fn plain(h: &Header, dev: u16, r: &ResHdr, max_chunk: u32) -> Result<Self> {
        let layout = if r.flags & RES_FLAG_COMPRESSED != 0 {
            if h.compression == Compression::None {
                return Err(invalid("compressed resource in an uncompressed WIM"));
            }
            check_chunk_size(h.compression, h.chunk_size, max_chunk)?;
            Layout::Chunked {
                codec: h.compression,
                chunk_size: h.chunk_size,
                pipable: h.pipable,
            }
        } else {
            if r.usize > r.size {
                return Err(invalid("stored resource shorter than its data"));
            }
            Layout::Raw
        };
        Ok(Self {
            dev,
            offset: r.offset,
            csize: r.size,
            usize: r.usize,
            layout,
        })
    }

    /// Descriptor for the solid resource introduced by blob table entry `r`,
    /// read from the resource's own header.
    pub(super) fn solid(
        device: &mut dyn BlockDevice,
        dev: u16,
        r: &ResHdr,
        max_chunk: u32,
    ) -> Result<Self> {
        if r.size < 16 {
            return Err(invalid("solid resource shorter than its header"));
        }
        let mut b = [0u8; 16];
        read_at(device, r.offset, &mut b)?;
        let chunk_size = le32(&b, 8)?;
        let codec = match le32(&b, 12)? {
            0 => Compression::None,
            1 => Compression::Xpress,
            2 => Compression::Lzx,
            3 => Compression::Lzms,
            other => {
                return Err(invalid(format!(
                    "solid resource uses unknown compression format {other}"
                )));
            }
        };
        check_chunk_size(codec, chunk_size, max_chunk)?;
        Ok(Self {
            dev,
            offset: r.offset,
            csize: r.size,
            usize: le64(&b, 0)?,
            layout: Layout::Solid { codec, chunk_size },
        })
    }
}

/// The device a call was given plus the extra parts of a split WIM.
pub(super) struct Devices<'a> {
    pub primary: &'a mut dyn BlockDevice,
    pub extra: &'a mut [Box<dyn BlockDevice>],
}

impl Devices<'_> {
    pub(super) fn get(&mut self, idx: u16) -> Result<&mut dyn BlockDevice> {
        if idx == 0 {
            return Ok(&mut *self.primary);
        }
        match self.extra.get_mut(usize::from(idx) - 1) {
            Some(b) => Ok(&mut **b),
            None => Err(invalid("resource refers to a missing part")),
        }
    }
}

/// The most recently decoded chunk and the chunk table of the most
/// recently used solid resource. One chunk is all that is ever held of a
/// compressed resource, whatever its size.
pub(super) struct ChunkCache {
    pub max_chunk: u32,
    solid: Option<((u16, u64), Vec<u64>)>,
    key: Option<(u16, u64, u64)>,
    data: Vec<u8>,
    scratch: Vec<u8>,
}

impl ChunkCache {
    pub(super) fn new(max_chunk: u32) -> Self {
        Self {
            max_chunk,
            solid: None,
            key: None,
            data: Vec::new(),
            scratch: Vec::new(),
        }
    }

    /// Cumulative chunk offsets of a solid resource, relative to its first
    /// chunk; `chunks + 1` entries.
    fn solid_table(&mut self, devs: &mut Devices<'_>, res: &Res, chunks: u64) -> Result<&[u64]> {
        let key = (res.dev, res.offset);
        if self.solid.as_ref().is_none_or(|(k, _)| *k != key) {
            self.solid = None;
            if chunks > MAX_SOLID_CHUNKS {
                return Err(Error::Unsupported(format!(
                    "wim: solid resource with {chunks} chunks"
                )));
            }
            let table_len = chunks * 4;
            let data_len = res
                .csize
                .checked_sub(16 + table_len)
                .ok_or_else(|| invalid("solid chunk table exceeds its resource"))?;
            let dev = devs.get(res.dev)?;
            let table_off = res.offset.checked_add(16).ok_or_else(overflow)?;
            check_range(dev, table_off, table_len)?;
            let mut raw = vec![0u8; table_len as usize];
            dev.read_at(table_off, &mut raw)?;
            let mut offsets = Vec::with_capacity(chunks as usize + 1);
            let mut at = 0u64;
            offsets.push(at);
            for c in raw.chunks_exact(4) {
                at += u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
                offsets.push(at);
            }
            if at > data_len {
                return Err(invalid("solid chunks exceed their resource"));
            }
            self.solid = Some((key, offsets));
        }
        match &self.solid {
            Some((_, t)) => Ok(t),
            None => Err(invalid("solid chunk table unavailable")),
        }
    }

    /// Decode chunk `ci` of `res` into `self.data`.
    fn load(&mut self, devs: &mut Devices<'_>, res: &Res, ci: u64) -> Result<()> {
        let key = (res.dev, res.offset, ci);
        if self.key == Some(key) {
            return Ok(());
        }
        self.key = None;
        let (codec, chunk_size) = match res.layout {
            Layout::Raw => return Err(invalid("stored resource has no chunks")),
            Layout::Chunked {
                codec, chunk_size, ..
            }
            | Layout::Solid { codec, chunk_size } => (codec, chunk_size),
        };
        if chunk_size == 0 || chunk_size > self.max_chunk {
            return Err(invalid("chunk size out of range"));
        }
        let cs = u64::from(chunk_size);
        let chunks = res.usize.div_ceil(cs);
        if ci >= chunks {
            return Err(invalid("chunk index past the end of its resource"));
        }
        let ulen = (res.usize - ci * cs).min(cs) as usize;
        let (file_off, clen) = match res.layout {
            Layout::Solid { .. } => {
                let table = self.solid_table(devs, res, chunks)?;
                let a = *table.get(ci as usize).ok_or_else(overflow)?;
                let b = *table.get(ci as usize + 1).ok_or_else(overflow)?;
                let base = res
                    .offset
                    .checked_add(16 + chunks * 4)
                    .ok_or_else(overflow)?;
                (base.checked_add(a).ok_or_else(overflow)?, b - a)
            }
            Layout::Chunked { pipable, .. } => {
                let entry_size: u64 = if res.usize > u64::from(u32::MAX) {
                    8
                } else {
                    4
                };
                let table_len = (chunks - 1).checked_mul(entry_size).ok_or_else(overflow)?;
                let headers = if pipable {
                    chunks.checked_mul(4).ok_or_else(overflow)?
                } else {
                    0
                };
                let data_len = res
                    .csize
                    .checked_sub(table_len)
                    .and_then(|v| v.checked_sub(headers))
                    .ok_or_else(|| invalid("chunk table exceeds its resource"))?;
                let table_off = if pipable {
                    res.offset
                        .checked_add(res.csize - table_len)
                        .ok_or_else(overflow)?
                } else {
                    res.offset
                };
                let dev = devs.get(res.dev)?;
                // Entry `i` is the offset of chunk `i`; the first is
                // implicit and the end of the last is the data length.
                let mut entry = |i: u64| -> Result<u64> {
                    if i == 0 {
                        return Ok(0);
                    }
                    if i == chunks {
                        return Ok(data_len);
                    }
                    let at = table_off
                        .checked_add((i - 1) * entry_size)
                        .ok_or_else(overflow)?;
                    let mut raw = [0u8; 8];
                    read_at(dev, at, &mut raw[..entry_size as usize])?;
                    Ok(u64::from_le_bytes(raw))
                };
                let a = entry(ci)?;
                let b = entry(ci + 1)?;
                if b <= a || b > data_len {
                    return Err(invalid("chunk offsets are not increasing"));
                }
                let base = if pipable {
                    res.offset.checked_add((ci + 1) * 4)
                } else {
                    res.offset.checked_add(table_len)
                }
                .ok_or_else(overflow)?;
                (base.checked_add(a).ok_or_else(overflow)?, b - a)
            }
            Layout::Raw => return Err(invalid("stored resource has no chunks")),
        };
        if clen == 0 || clen > ulen as u64 {
            return Err(invalid("compressed chunk size out of range"));
        }
        let dev = devs.get(res.dev)?;
        check_range(dev, file_off, clen)?;
        self.data.clear();
        self.data.resize(ulen, 0);
        if clen == ulen as u64 {
            // A chunk that did not shrink is stored as is.
            return dev.read_at(file_off, &mut self.data).map(|()| {
                self.key = Some(key);
            });
        }
        self.scratch.clear();
        self.scratch.resize(clen as usize, 0);
        dev.read_at(file_off, &mut self.scratch)?;
        match codec {
            Compression::None => Err("compressed chunk in a stored solid resource"),
            Compression::Xpress => xpress::decompress(&self.scratch, &mut self.data),
            Compression::Lzx => lzx::decompress(&self.scratch, &mut self.data, chunk_size),
            Compression::Lzms => lzms::decompress(&self.scratch, &mut self.data),
        }
        .map_err(invalid)?;
        self.key = Some(key);
        Ok(())
    }

    /// Read `buf.len()` uncompressed bytes of `res` starting at `pos`.
    pub(super) fn read(
        &mut self,
        devs: &mut Devices<'_>,
        res: &Res,
        mut pos: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        match pos.checked_add(buf.len() as u64) {
            Some(end) if end <= res.usize => {}
            _ => return Err(invalid("read past the end of a resource")),
        }
        let chunk_size = match res.layout {
            Layout::Raw => {
                let at = res.offset.checked_add(pos).ok_or_else(overflow)?;
                return read_at(devs.get(res.dev)?, at, buf);
            }
            Layout::Chunked { chunk_size, .. } | Layout::Solid { chunk_size, .. } => {
                u64::from(chunk_size.max(1))
            }
        };
        let mut done = 0;
        while done < buf.len() {
            self.load(devs, res, pos / chunk_size)?;
            let within = (pos % chunk_size) as usize;
            let avail = self
                .data
                .get(within..)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("chunk shorter than expected"))?;
            let n = avail.len().min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&avail[..n]);
            done += n;
            pos += n as u64;
        }
        Ok(())
    }

    /// Read a whole resource of at most `limit` bytes. Memory grows only
    /// as data is actually decoded.
    pub(super) fn read_all(
        &mut self,
        devs: &mut Devices<'_>,
        res: &Res,
        limit: u64,
        what: &str,
    ) -> Result<Vec<u8>> {
        if res.usize > limit {
            return Err(Error::Unsupported(format!(
                "wim: {what} of {} bytes exceeds the limit of {limit} bytes",
                res.usize
            )));
        }
        let chunk_size = match res.layout {
            Layout::Raw => {
                let dev = devs.get(res.dev)?;
                check_range(dev, res.offset, res.usize)?;
                let mut out = vec![0u8; res.usize as usize];
                dev.read_at(res.offset, &mut out)?;
                return Ok(out);
            }
            Layout::Chunked { chunk_size, .. } | Layout::Solid { chunk_size, .. } => {
                u64::from(chunk_size.max(1))
            }
        };
        let mut out = Vec::new();
        for ci in 0..res.usize.div_ceil(chunk_size) {
            self.load(devs, res, ci)?;
            out.extend_from_slice(&self.data);
        }
        Ok(out)
    }
}
