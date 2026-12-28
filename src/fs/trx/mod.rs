//! Read Broadcom TRX firmware containers (`HDR0`).
//!
//! ```text
//! magic "HDR0" | len | crc32 | flags (u16) version (u16) | offsets[3 or 4]
//! ```
//!
//! Every field is little-endian. Version 1 has three partition offsets (a
//! 28-byte header), version 2 four (32 bytes). A zero offset marks an
//! unused slot; a partition runs to the next higher offset or to `len`.
//! The CRC is the reflected CRC-32 seeded with `!0` and *not* inverted at
//! the end, over everything from the flags word to `len`. For version 2
//! the builder computes it with bytes 22..30 of the fourth partition (the
//! CFE "stable/try" flags of its bin-header) set to `ff`. Bytes after
//! `len` are not part of the image.
//!
//! The image is presented as a flat directory of `part<slot>` files. TRX
//! records no compression, but a partition is commonly one compressed
//! stream (an LZMA or gzip kernel): when a partition starts with a known
//! stream magic and decodes cleanly, the file is the decoded stream;
//! otherwise it is the stored bytes. [`Trx::open_raw`] always returns the
//! stored bytes and [`Options::decode`] turns decoding off.
//!
//! The length is validated at open; the CRC is checked the first time a
//! partition is opened or sized, unless [`Options::lenient`] is set.

use crate::block::BlockDevice;
use crate::compression::{self, Algo};
use crate::fs::{DirEntry, EntryKind, FileAttrs, FileReadHandle};
use crate::{Error, Result};
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::Arc;

readonly_filesystem!(Trx, "trx");

/// `HDR0`, little-endian.
pub const MAGIC: u32 = 0x3052_4448;
/// Header flag: the image was written without a TRX header.
pub const FLAG_NO_HEADER: u16 = 1;
const V1_HEADER: u64 = 28;
const V2_HEADER: u64 = 32;
/// First byte the CRC covers (the flags/version word).
const CRC_START: u64 = 12;
/// Span inside the fourth partition of a version 2 image that the builder
/// overwrites with `ff` while computing the CRC.
const V2_FLAGS: core::ops::Range<u64> = 22..30;
const CHUNK: usize = 64 * 1024;
/// Bytes examined to recognise a compressed stream.
const SNIFF: usize = 16;

fn invalid(reason: &str) -> Error {
    Error::InvalidImage(format!("trx: {reason}"))
}

fn le32(buf: &[u8], off: usize) -> u32 {
    let mut word = [0; 4];
    if let Some(src) = buf.get(off..off.saturating_add(4)) {
        word.copy_from_slice(src);
    }
    u32::from_le_bytes(word)
}

/// How an image is opened.
#[derive(Debug, Clone)]
pub struct Options {
    /// Skip the CRC check.
    pub lenient: bool,
    /// Present a partition that is one compressed stream decoded.
    pub decode: bool,
    /// Upper bound on the decoded size of one partition.
    pub max_decoded_size: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            lenient: false,
            decode: true,
            max_decoded_size: 1 << 30,
        }
    }
}

/// The TRX header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Length of the image, header included.
    pub len: u32,
    pub crc32: u32,
    pub flags: u16,
    /// 1 or 2.
    pub version: u16,
    /// Partition offsets from the start of the header; 0 for an unused
    /// slot. Three entries for version 1, four for version 2.
    pub offsets: Vec<u32>,
}

impl Header {
    /// Size of the header in bytes.
    pub fn size(&self) -> u64 {
        if self.version >= 2 {
            V2_HEADER
        } else {
            V1_HEADER
        }
    }

    fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < V1_HEADER as usize || le32(raw, 0) != MAGIC {
            return None;
        }
        let word = le32(raw, 12);
        let version = (word >> 16) as u16;
        let slots = match version {
            1 => 3,
            2 => 4,
            _ => return None,
        };
        if raw.len() < 16 + slots * 4 {
            return None;
        }
        Some(Self {
            len: le32(raw, 4),
            crc32: le32(raw, 8),
            flags: word as u16,
            version,
            offsets: (0..slots).map(|i| le32(raw, 16 + i * 4)).collect(),
        })
    }
}

/// One partition of the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// File name in the root directory (`part<slot>`).
    pub name: String,
    /// Index of the header offset slot.
    pub slot: usize,
    /// Device offset of the stored bytes.
    pub offset: u64,
    /// Stored length, alignment padding included.
    pub len: u64,
}

struct Node {
    attrs: FileAttrs,
}

/// An opened TRX image.
pub struct Trx {
    total: u64,
    opts: Options,
    header: Header,
    parts: Vec<Partition>,
    crc_ok: bool,
    /// Per partition: decoded size, once known.
    sizes: Vec<Option<u64>>,
    /// The most recently decoded partition.
    cache: Option<(usize, Arc<Vec<u8>>)>,
}

fn read_header(dev: &mut dyn BlockDevice) -> Result<Option<Header>> {
    let total = dev.total_size();
    if total < V1_HEADER {
        return Ok(None);
    }
    let mut raw = [0u8; V2_HEADER as usize];
    let n = total.min(V2_HEADER) as usize;
    dev.read_at(0, &mut raw[..n])?;
    Ok(Header::parse(&raw[..n]))
}

/// Whether the device starts with a version 1 or 2 TRX header whose
/// length is plausible.
pub fn probe(dev: &mut dyn BlockDevice) -> Result<bool> {
    Ok(read_header(dev)?.is_some_and(|h| u64::from(h.len) >= h.size()))
}

/// Open a TRX image; see [`Trx::open`].
pub fn open(dev: &mut dyn BlockDevice) -> Result<Trx> {
    Trx::open(dev)
}

/// What a partition decodes to.
enum Decoded {
    Stored,
    Mem(Arc<Vec<u8>>),
}

impl Trx {
    /// Open with default [`Options`]: CRC enforced, streams decoded.
    pub fn open(dev: &mut dyn BlockDevice) -> Result<Self> {
        Self::open_with(dev, Options::default())
    }

    /// Open with explicit options.
    pub fn open_with(dev: &mut dyn BlockDevice, opts: Options) -> Result<Self> {
        let total = dev.total_size();
        let header =
            read_header(dev)?.ok_or_else(|| invalid("bad magic or unsupported version"))?;
        let len = u64::from(header.len);
        if len < header.size() {
            return Err(invalid("length is smaller than the header"));
        }
        if len > total {
            return Err(invalid("image is larger than its device"));
        }
        let mut parts = Vec::new();
        for (slot, &off) in header.offsets.iter().enumerate() {
            let off = u64::from(off);
            if off == 0 {
                continue;
            }
            if off < header.size() || off > len {
                return Err(invalid("partition offset lies outside the image"));
            }
            // The partition ends where the next one (by offset) starts.
            let end = header
                .offsets
                .iter()
                .map(|&o| u64::from(o))
                .filter(|&o| o > off)
                .min()
                .unwrap_or(len)
                .min(len);
            parts.push(Partition {
                name: format!("part{slot}"),
                slot,
                offset: off,
                len: end - off,
            });
        }
        Ok(Self {
            total,
            opts,
            header,
            sizes: vec![None; parts.len()],
            parts,
            crc_ok: false,
            cache: None,
        })
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The partitions, in slot order.
    pub fn partitions(&self) -> &[Partition] {
        &self.parts
    }

    /// Bytes on the device after the image (`len`).
    pub fn trailing(&self) -> u64 {
        self.total - u64::from(self.header.len)
    }

    /// Check the header CRC now, regardless of [`Options::lenient`].
    pub fn verify(&mut self, dev: &mut dyn BlockDevice) -> Result<()> {
        if self.crc_ok {
            return Ok(());
        }
        let len = u64::from(self.header.len);
        // Version 2: the builder checksums the image with part of the
        // fourth partition forced to ff. Accept the plain CRC as well.
        let masked = match self.header.offsets.get(3) {
            Some(&off) if self.header.version == 2 && off != 0 => {
                let start = u64::from(off) + V2_FLAGS.start;
                let end = u64::from(off) + V2_FLAGS.end;
                (end <= len).then_some(start..end)
            }
            _ => None,
        };
        let (mut plain, mut forced) = (u32::MAX, u32::MAX);
        let mut buf = vec![0u8; CHUNK.min((len - CRC_START) as usize)];
        let mut pos = CRC_START;
        while pos < len {
            let n = (len - pos).min(CHUNK as u64) as usize;
            let chunk = buf.get_mut(..n).unwrap_or_default();
            dev.read_at(pos, chunk)?;
            plain = crate::crc::crc32_ieee_raw(plain, chunk);
            if let Some(range) = &masked {
                for (i, b) in chunk.iter_mut().enumerate() {
                    if range.contains(&(pos + i as u64)) {
                        *b = 0xff;
                    }
                }
                forced = crate::crc::crc32_ieee_raw(forced, chunk);
            }
            pos += n as u64;
        }
        let stored = self.header.crc32;
        if stored != plain && (masked.is_none() || stored != forced) {
            return Err(invalid(&format!(
                "CRC mismatch (stored {stored:08x}, computed {plain:08x})"
            )));
        }
        self.crc_ok = true;
        Ok(())
    }

    fn index_of(&self, path: &str) -> Result<Option<usize>> {
        let mut names = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        let Some(name) = names.next() else {
            return Ok(None);
        };
        let missing = || Error::InvalidArgument(format!("trx: missing {path:?}"));
        if names.next().is_some() {
            return Err(missing());
        }
        self.parts
            .iter()
            .position(|p| p.name == name)
            .map(Some)
            .ok_or_else(missing)
    }

    fn part(&self, path: &str) -> Result<(usize, &Partition)> {
        let idx = self
            .index_of(path)?
            .ok_or_else(|| Error::InvalidArgument("trx: expected a regular file".into()))?;
        let part = self
            .parts
            .get(idx)
            .ok_or_else(|| invalid("no such partition"))?;
        Ok((idx, part))
    }

    /// The compressed-stream format a partition starts with, if any.
    pub fn compression(&self, dev: &mut dyn BlockDevice, path: &str) -> Result<Option<Algo>> {
        let (_, part) = self.part(path)?;
        sniff(dev, part)
    }

    /// Open the stored bytes of a partition. The CRC is not checked.
    pub fn open_raw<'a>(&self, dev: &'a mut dyn BlockDevice, path: &str) -> Result<FileReader<'a>> {
        let (_, part) = self.part(path)?;
        Ok(FileReader {
            dev,
            src: Source::Dev(part.offset),
            len: part.len,
            pos: 0,
        })
    }

    fn decode(&mut self, dev: &mut dyn BlockDevice, idx: usize) -> Result<Decoded> {
        if !self.opts.lenient {
            self.verify(dev)?;
        }
        if !self.opts.decode {
            return Ok(Decoded::Stored);
        }
        if let Some((hit, data)) = &self.cache
            && *hit == idx
        {
            return Ok(Decoded::Mem(data.clone()));
        }
        let part = self
            .parts
            .get(idx)
            .ok_or_else(|| invalid("no such partition"))?;
        let Some(algo) = sniff(dev, part)? else {
            return Ok(Decoded::Stored);
        };
        // Bounded by the image length, which was checked against the device.
        let len = usize::try_from(part.len).map_err(|_| invalid("partition is too large"))?;
        let mut stored = Vec::new();
        if stored.try_reserve_exact(len).is_err() {
            return Ok(Decoded::Stored);
        }
        stored.resize(len, 0);
        dev.read_at(part.offset, &mut stored)?;
        let max = usize::try_from(self.opts.max_decoded_size).unwrap_or(usize::MAX);
        // Anything that does not decode cleanly (a false magic, a disabled
        // codec, an oversized stream) is served as stored.
        match compression::decompress(algo, &stored, max) {
            Ok(data) => {
                let data = Arc::new(data);
                self.cache = Some((idx, data.clone()));
                Ok(Decoded::Mem(data))
            }
            Err(_) => Ok(Decoded::Stored),
        }
    }

    fn decoded_size(&mut self, dev: &mut dyn BlockDevice, idx: usize) -> Result<u64> {
        if let Some(size) = self.sizes.get(idx).copied().flatten() {
            return Ok(size);
        }
        let size = match self.decode(dev, idx)? {
            Decoded::Stored => self.parts.get(idx).map_or(0, |p| p.len),
            Decoded::Mem(m) => m.len() as u64,
        };
        if let Some(slot) = self.sizes.get_mut(idx) {
            *slot = Some(size);
        }
        Ok(size)
    }

    fn attrs(&self, idx: Option<usize>, size: u64) -> FileAttrs {
        let (kind, mode, nlink, inode) = match idx {
            None => (EntryKind::Dir, 0o555, 2, 1),
            Some(i) => (EntryKind::Regular, 0o444, 1, i as u32 + 2),
        };
        FileAttrs {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size,
            blocks: size.div_ceil(512),
            nlink,
            atime: 0,
            mtime: 0,
            ctime: 0,
            rdev: 0,
            inode,
        }
    }

    /// Resolve a path: the root or one partition. Sizing a partition
    /// checks the CRC (unless lenient) and decodes it.
    fn lookup(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Node> {
        let attrs = match self.index_of(path)? {
            None => self.attrs(None, 0),
            Some(idx) => {
                let size = self.decoded_size(dev, idx)?;
                self.attrs(Some(idx), size)
            }
        };
        Ok(Node { attrs })
    }

    /// List the root directory. When the CRC check fails the partitions are
    /// still listed, with size 0; opening one reports the reason.
    pub fn list_path(&mut self, dev: &mut dyn BlockDevice, path: &str) -> Result<Vec<DirEntry>> {
        if self.index_of(path)?.is_some() {
            return Err(Error::InvalidArgument("trx: not a directory".into()));
        }
        let mut entries = Vec::with_capacity(self.parts.len());
        for idx in 0..self.parts.len() {
            let size = self.decoded_size(dev, idx).unwrap_or(0);
            if let Some(p) = self.parts.get(idx) {
                entries.push(DirEntry {
                    name: p.name.clone(),
                    inode: idx as u32 + 2,
                    kind: EntryKind::Regular,
                    size,
                });
            }
        }
        Ok(entries)
    }

    /// Open a partition (decoded when it is a compressed stream) as a
    /// seekable reader.
    pub fn open_file_reader<'a>(
        &mut self,
        dev: &'a mut dyn BlockDevice,
        path: &str,
    ) -> Result<FileReader<'a>> {
        let (idx, _) = self.part(path)?;
        let (src, len) = match self.decode(dev, idx)? {
            Decoded::Stored => {
                let part = self
                    .parts
                    .get(idx)
                    .ok_or_else(|| invalid("no such partition"))?;
                (Source::Dev(part.offset), part.len)
            }
            Decoded::Mem(m) => {
                let len = m.len() as u64;
                (Source::Mem(m), len)
            }
        };
        Ok(FileReader {
            dev,
            src,
            len,
            pos: 0,
        })
    }

    /// The format has no symbolic links.
    pub fn read_symlink(&mut self, _: &mut dyn BlockDevice, path: &str) -> Result<String> {
        self.index_of(path)?;
        Err(Error::InvalidArgument(
            "trx: expected a symbolic link".into(),
        ))
    }

    fn stats(&self) -> crate::fs::StatFs {
        crate::fs::StatFs {
            block_size: 512,
            blocks: u64::from(self.header.len).div_ceil(512),
            blocks_free: 0,
            blocks_avail: 0,
            inodes: self.parts.len() as u64 + 1,
            inodes_free: 0,
            name_max: 255,
        }
    }
}

/// Recognise a whole-partition compressed stream by its magic. LZ4 is
/// left alone: the block decoder cannot read the frame format.
fn sniff(dev: &mut dyn BlockDevice, part: &Partition) -> Result<Option<Algo>> {
    let mut head = [0u8; SNIFF];
    let n = part.len.min(SNIFF as u64) as usize;
    let head = head.get_mut(..n).unwrap_or_default();
    dev.read_at(part.offset, head)?;
    Ok(compression::detect_magic(head).filter(|a| !matches!(a, Algo::Lz4 | Algo::Lzo)))
}

enum Source {
    /// Device offset of the first byte.
    Dev(u64),
    Mem(Arc<Vec<u8>>),
}

/// Seekable reader over one partition, decoded or raw.
pub struct FileReader<'a> {
    dev: &'a mut dyn BlockDevice,
    src: Source,
    len: u64,
    pos: u64,
}

impl FileReadHandle for FileReader<'_> {
    fn len(&self) -> u64 {
        self.len
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.len.saturating_sub(self.pos).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let dst = buf.get_mut(..n).unwrap_or_default();
        match &self.src {
            // The partition was checked against the device size at open.
            Source::Dev(start) => self
                .dev
                .read_at(start + self.pos, dst)
                .map_err(io::Error::other)?,
            Source::Mem(data) => {
                let at = self.pos as usize;
                let src = data
                    .get(at..at + n)
                    .ok_or_else(|| io::Error::other("trx: read past the partition"))?;
                dst.copy_from_slice(src);
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let new = match from {
            SeekFrom::Start(x) => i128::from(x),
            SeekFrom::Current(x) => i128::from(self.pos) + i128::from(x),
            SeekFrom::End(x) => i128::from(self.len) + i128::from(x),
        };
        self.pos = u64::try_from(new)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "trx: invalid file offset"))?;
        Ok(self.pos)
    }
}
